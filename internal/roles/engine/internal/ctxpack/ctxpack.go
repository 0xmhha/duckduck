// SPDX-License-Identifier: AGPL-3.0-only
// Package ctxpack implements CP-36 (Context Packing):
// deterministic F-911 token-budget partitioning (40% of ModelMaxInputTokens, 30/20/50
// Chat/Memory/Knowledge split with chat->memory->knowledge rollover), slot-Priority
// merge ordering (OD-12), F-914 third-party memory relevance gating, per-chunk GP-2
// guard inspection with AgentID attribution (F-470, fail-closed), D-C4 rejection,
// and ExternalReadMark / SensitiveReadMark / SuspiciousReadMark propagation
// (OD-37, OD-77, OD-141).
package ctxpack

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

const (
	// DefaultCharBudget is the legacy explicit fallback character budget (CP-36).
	DefaultCharBudget = 4000
	// DefaultFallbackTokens is the conservative fallback context token budget when
	// ModelMaxInputTokens is unknown (F-911, M-05 §6.1).
	DefaultFallbackTokens = 4096
	// CharsPerToken converts token budgets to deterministic character budgets.
	CharsPerToken = 4
	// ContextBudgetPercent caps total context at 40% of ModelMaxInputTokens (F-911).
	ContextBudgetPercent = 40
	// Bucket quota percentages summing to 100% (F-911).
	ChatBudgetPercent      = 30
	MemoryBudgetPercent    = 20
	KnowledgeBudgetPercent = 50
	// ThirdPartyMinRelevance is the F-914 minimum score threshold when SubjectLabel is not mentioned.
	ThirdPartyMinRelevance = 0.25
	// ExpiredAttachmentPlaceholder substitutes 24h-expired temporary chat attachments (F-901, F-911).
	ExpiredAttachmentPlaceholder = "지워진 임시 자료"
)

var ErrGuardUnavailable = errors.New("ctxpack: guard GP-2 check failed (fail-closed)")

// GuardChecker is the narrow contract required by CP-36 to inspect snippets at GP-2.
type GuardChecker interface {
	Check(ctx context.Context, req rpc.GuardCheckReq) (*rpc.GuardCheckResp, error)
}

// PackRequest carries candidate chat history, prior summary, memory, knowledge snippets,
// slot block priorities, and budget parameters for F-911 / F-914 / F-470.
type PackRequest struct {
	WorkspaceID           string
	AgentID               string
	RunID                 string
	StepID                string
	TriggerKind           string
	QueryText             string
	ModelMaxInputTokens   int
	ChatHistoryLoadFailed bool
	KnowledgeSearchFailed bool
	Blocks                []rpc.RuntimeBlock
	ChatHistory           []rpc.ChatMessage
	PriorSummary          *rpc.ContextSnippet
	KnowledgeSnippets     []rpc.ContextSnippet
	MemorySnippets        []rpc.ContextSnippet
	ExtraRules            []rpc.ExtraGuardRule
	CharBudget            int // > 0 overrides F-911 ModelMaxInputTokens budget calculation
}

// PackResult is the deterministic output of CP-36 context packing.
type PackResult struct {
	Snippets            []rpc.ContextSnippet // Combined packed items (Chat + Preference + Reference + Knowledge)
	ChatSnippets        []rpc.ContextSnippet
	PreferenceMemories  []rpc.ContextSnippet
	ReferenceMemories   []rpc.ContextSnippet
	KnowledgeSnippets   []rpc.ContextSnippet
	UsedItemIDs         []string
	DroppedCounts       map[string]int
	TotalChars          int
	DroppedBlocked      int
	DroppedBudget       int
	ExternalReadMark    bool
	SensitiveReadMark   bool
	SuspiciousReadMark  bool
	MissingPriorHistory bool
	DegradedReasons     []string
}

// IsSensitiveDataClass reports whether dc is D-C2 or higher (D-C2, D-C3, D-C4) per OD-77.
func IsSensitiveDataClass(dc manifest.DataClass) bool {
	switch dc {
	case manifest.DataClassC2, manifest.DataClassC3, manifest.DataClassC4:
		return true
	default:
		return false
	}
}

// DataClassRank orders sensitivity levels monotonically: D-C0(0) < D-C1(1) < D-C2(2) < D-C3(3) < D-C4(4).
func DataClassRank(dc manifest.DataClass) int {
	switch dc {
	case manifest.DataClassC0:
		return 0
	case manifest.DataClassC1:
		return 1
	case manifest.DataClassC2:
		return 2
	case manifest.DataClassC3:
		return 3
	case manifest.DataClassC4:
		return 4
	default:
		return -1
	}
}

// MaxDataClass returns the more sensitive of two DataClass labels.
// Per F-403 / F-432 (DP-02), if both labels are missing/invalid it defaults to D-C2 (NEVER D-C0!).
func MaxDataClass(a, b manifest.DataClass) manifest.DataClass {
	if DataClassRank(b) > DataClassRank(a) {
		return b
	}
	if DataClassRank(a) >= 0 {
		return a
	}
	return manifest.DataClassC2
}

type rankedSnippet struct {
	snippet   rpc.ContextSnippet
	priority  int
	usageRank int
	origIdx   int
}

// ComputeBudgets calculates deterministic total and per-bucket character budgets (F-911).
// When charBudgetOverride > 0, it is used directly for backward compatibility;
// otherwise totalTokens = ModelMaxInputTokens * 40 / 100 (fallback 4096 tokens) -> totalChars = totalTokens * 4,
// split 30% Chat / 20% Memory / 50% Knowledge.
func ComputeBudgets(charBudgetOverride, modelMaxInputTokens int) (totalChars, chatQuota, memQuota, knowQuota int) {
	if charBudgetOverride > 0 {
		totalChars = charBudgetOverride
	} else {
		totalTokens := DefaultFallbackTokens
		if modelMaxInputTokens > 0 {
			totalTokens = (modelMaxInputTokens * ContextBudgetPercent) / 100
			if totalTokens <= 0 {
				totalTokens = 1
			}
		}
		totalChars = totalTokens * CharsPerToken
	}
	chatQuota = (totalChars * ChatBudgetPercent) / 100
	memQuota = (totalChars * MemoryBudgetPercent) / 100
	knowQuota = totalChars - chatQuota - memQuota
	return totalChars, chatQuota, memQuota, knowQuota
}

// Pack routes ChatHistory, PriorSummary, MemorySnippets, and KnowledgeSnippets through GP-2
// (with AgentID per F-470), enforces deterministic F-911 30/20/50 budgets with rollover
// (chat -> memory -> knowledge), applies F-914 third-party memory relevance gating,
// rejects D-C4, and propagates ExternalReadMark / SensitiveReadMark / SuspiciousReadMark.
//
// Fail-closed: if guard GP-2 is unavailable or returns an error, Pack returns an error
// with zero unguarded snippets and MissingPriorHistory = true (QA-02, OD-141).
func Pack(ctx context.Context, guard GuardChecker, req PackRequest) (*PackResult, error) {
	if guard == nil {
		return &PackResult{
			MissingPriorHistory: true,
			DroppedCounts:       map[string]int{"gp2_error": 1},
			DegradedReasons:     []string{"gp2_unavailable"},
		}, fmt.Errorf("%w: nil guard client", ErrGuardUnavailable)
	}

	_, chatQuota, memQuota, knowQuota := ComputeBudgets(req.CharBudget, req.ModelMaxInputTokens)
	res := &PackResult{
		DroppedCounts: make(map[string]int),
	}
	if req.ChatHistoryLoadFailed {
		res.MissingPriorHistory = true
		res.DroppedCounts["chat_history_load_failed"]++
		res.DegradedReasons = append(res.DegradedReasons, "chat_history_load_failed")
	}
	if req.KnowledgeSearchFailed {
		res.DroppedCounts["knowledge_search_failed"]++
		res.DegradedReasons = append(res.DegradedReasons, "자료를 찾지 못함")
	}

	gp2Calls := 0
	checkGP2 := func(sn rpc.ContextSnippet, forceExternal bool) (rpc.ContextSnippet, bool, error) {
		if sn.DataClass == manifest.DataClassC4 {
			res.DroppedBlocked++
			res.DroppedCounts["dc4_rejected"]++
			return rpc.ContextSnippet{}, false, nil
		}
		if !sn.DataClass.Valid() {
			// F-403 / F-432 (DP-02): unlabeled snippet defaults to D-C2.
			sn.DataClass = manifest.DataClassC2
		}
		if forceExternal || !sn.Provenance.Valid() {
			// OD-37 / DP-01: knowledge and unlabeled items default to external.
			sn.Provenance = manifest.ProvenanceExternal
		}

		gp2Calls++
		resp, err := guard.Check(ctx, rpc.GuardCheckReq{
			GP:          rpc.GP2,
			WorkspaceID: req.WorkspaceID,
			AgentID:     req.AgentID,
			RunID:       req.RunID,
			StepID:      req.StepID,
			Provenance:  sn.Provenance,
			DataClass:   sn.DataClass,
			Content:     sn.Text,
			ExtraRules:  req.ExtraRules,
		})
		if err != nil {
			// Fail-closed: discard all context and abort on guard error (QA-02, OD-141).
			return rpc.ContextSnippet{}, false, fmt.Errorf("%w: %v", ErrGuardUnavailable, err)
		}
		if resp == nil || resp.Verdict == rpc.VerdictBlock {
			res.DroppedBlocked++
			res.DroppedCounts["gp2_blocked"]++
			return rpc.ContextSnippet{}, false, nil
		}

		effClass := MaxDataClass(sn.DataClass, resp.DataClass)
		if effClass == manifest.DataClassC4 {
			res.DroppedBlocked++
			res.DroppedCounts["dc4_rejected"]++
			return rpc.ContextSnippet{}, false, nil
		}

		cleanText := resp.SanitizedText
		if cleanText == "" && resp.Verdict == rpc.VerdictAllow {
			cleanText = sn.Text
		}
		if strings.TrimSpace(cleanText) == "" {
			res.DroppedBlocked++
			res.DroppedCounts["gp2_blocked"]++
			return rpc.ContextSnippet{}, false, nil
		}

		effProv := sn.Provenance
		if forceExternal || !effProv.Valid() || resp.Provenance == manifest.ProvenanceExternal || resp.InjectionTaint {
			effProv = manifest.ProvenanceExternal
		}

		sn.Text = cleanText
		sn.Provenance = effProv
		sn.DataClass = effClass
		if resp.InjectionTaint {
			sn.Suspicion = true
		}
		return sn, true, nil
	}

	failClosed := func(err error) (*PackResult, error) {
		return &PackResult{
			MissingPriorHistory: true,
			DroppedCounts:       map[string]int{"gp2_error": 1},
			DegradedReasons:     []string{"gp2_unavailable"},
		}, err
	}

	// --- 1. Chat History & Prior Summary (F-911) ---
	var checkedChat []rpc.ContextSnippet
	var checkedSummary *rpc.ContextSnippet

	if !req.ChatHistoryLoadFailed {
		for i, m := range req.ChatHistory {
			role := strings.ToLower(strings.TrimSpace(m.Role))
			switch role {
			case "user", "assistant", "tool":
			default:
				res.DroppedCounts["chat_invalid_role"]++
				continue
			}
			if m.ExcludeFromContext {
				res.DroppedCounts["chat_excluded"]++
				continue
			}

			content := m.Content
			if m.ExpiredAttachment {
				content = ExpiredAttachmentPlaceholder
			}
			if strings.TrimSpace(content) == "" {
				continue
			}

			prov := m.Provenance
			forceExt := false
			if role == "tool" || !prov.Valid() {
				prov = manifest.ProvenanceExternal
				forceExt = true
			}
			id := strings.TrimSpace(m.ID)
			if id == "" {
				id = fmt.Sprintf("chat:%d", i)
			}

			cand := rpc.ContextSnippet{
				ID:         id,
				Source:     "chat",
				Text:       content,
				Provenance: prov,
				DataClass:  m.DataClass,
			}
			checked, ok, err := checkGP2(cand, forceExt)
			if err != nil {
				return failClosed(err)
			}
			if ok {
				checkedChat = append(checkedChat, checked)
			}
		}

		if req.PriorSummary != nil && strings.TrimSpace(req.PriorSummary.Text) != "" {
			sumCand := *req.PriorSummary
			if strings.TrimSpace(sumCand.Source) == "" {
				sumCand.Source = "summary"
			}
			if strings.TrimSpace(sumCand.ID) == "" {
				sumCand.ID = "summary:prior"
			}
			checked, ok, err := checkGP2(sumCand, false)
			if err != nil {
				return failClosed(err)
			}
			if ok {
				checkedSummary = &checked
			}
		}
	}

	// Pack chat newest-first within chatQuota; include PriorSummary if older turns overflow.
	chatUsed := 0
	chatOverflowed := false
	var selectedChatRev []rpc.ContextSnippet
	for i := len(checkedChat) - 1; i >= 0; i-- {
		sn := checkedChat[i]
		rLen := len([]rune(sn.Text))
		if !chatOverflowed && chatUsed+rLen <= chatQuota {
			selectedChatRev = append(selectedChatRev, sn)
			chatUsed += rLen
		} else {
			chatOverflowed = true
			res.DroppedBudget++
			res.DroppedCounts["chat_budget"]++
		}
	}
	slices.Reverse(selectedChatRev)

	if chatOverflowed && checkedSummary != nil {
		sumLen := len([]rune(checkedSummary.Text))
		if chatUsed+sumLen <= chatQuota {
			res.ChatSnippets = append(res.ChatSnippets, *checkedSummary)
			chatUsed += sumLen
		} else {
			res.DroppedBudget++
			res.DroppedCounts["summary_budget"]++
		}
	}
	res.ChatSnippets = append(res.ChatSnippets, selectedChatRev...)
	chatLeftover := chatQuota - chatUsed
	if chatLeftover < 0 {
		chatLeftover = 0
	}

	// --- 2. Memory Snippets (F-911 / F-914) ---
	memCandidates := make([]rankedSnippet, 0, len(req.MemorySnippets))
	for i, sn := range req.MemorySnippets {
		if strings.TrimSpace(sn.Text) == "" {
			continue
		}
		if strings.TrimSpace(sn.Source) == "" {
			sn.Source = "memory"
		}
		if strings.TrimSpace(sn.ID) == "" {
			sn.ID = fmt.Sprintf("mem:%d", i)
		}
		checked, ok, err := checkGP2(sn, false)
		if err != nil {
			return failClosed(err)
		}
		if !ok {
			continue
		}

		// F-914: third-party memories require lexical SubjectLabel match against QueryText OR Score >= 0.25.
		if strings.EqualFold(strings.TrimSpace(checked.Subject), "third_party") {
			if !matchesThirdPartyRelevance(checked, req.QueryText) {
				res.DroppedCounts["third_party_irrelevant"]++
				continue
			}
		}

		// F-907 & F-914: Only owner-provenance self memories may carry "preference" usage.
		usageRank := 1
		if checked.Provenance == manifest.ProvenanceOwner &&
			strings.EqualFold(strings.TrimSpace(checked.Usage), "preference") &&
			!strings.EqualFold(strings.TrimSpace(checked.Subject), "third_party") {
			checked.Usage = "preference"
			usageRank = 0
		} else {
			checked.Usage = "reference"
		}

		memCandidates = append(memCandidates, rankedSnippet{
			snippet:   checked,
			usageRank: usageRank,
			origIdx:   i,
		})
	}

	// Deterministic Memory sort: preference first -> Score desc -> ID asc -> origIdx asc.
	slices.SortStableFunc(memCandidates, func(a, b rankedSnippet) int {
		if c := cmp.Compare(a.usageRank, b.usageRank); c != 0 {
			return c
		}
		if c := cmp.Compare(b.snippet.Score, a.snippet.Score); c != 0 {
			return c
		}
		if c := cmp.Compare(a.snippet.ID, b.snippet.ID); c != 0 {
			return c
		}
		return cmp.Compare(a.origIdx, b.origIdx)
	})

	memBudget := memQuota + chatLeftover
	memUsed := 0
	for _, cand := range memCandidates {
		sn := cand.snippet
		rLen := len([]rune(sn.Text))
		if memUsed+rLen > memBudget {
			res.DroppedBudget++
			res.DroppedCounts["memory_budget"]++
			continue
		}
		if sn.Usage == "preference" {
			res.PreferenceMemories = append(res.PreferenceMemories, sn)
		} else {
			res.ReferenceMemories = append(res.ReferenceMemories, sn)
		}
		memUsed += rLen
	}
	memLeftover := memBudget - memUsed
	if memLeftover < 0 {
		memLeftover = 0
	}

	// --- 3. Knowledge Snippets (OD-12 Priority -> Score desc -> ID asc, F-911) ---
	blockPriorities := buildContextBlockPriorities(req.Blocks)
	knowCandidates := make([]rankedSnippet, 0, len(req.KnowledgeSnippets))
	for i, sn := range req.KnowledgeSnippets {
		if strings.TrimSpace(sn.Text) == "" {
			continue
		}
		sn.Source = "knowledge"
		sn.Provenance = manifest.ProvenanceExternal // OD-37: ALWAYS external
		if strings.TrimSpace(sn.ID) == "" {
			sn.ID = fmt.Sprintf("knowledge:%d", i)
		}
		knowCandidates = append(knowCandidates, rankedSnippet{
			snippet:  sn,
			priority: resolveSnippetPriority(sn, blockPriorities, 1000),
			origIdx:  i,
		})
	}

	// Deterministic Knowledge sort: Block Priority asc -> Score desc -> ID asc -> origIdx asc.
	slices.SortStableFunc(knowCandidates, func(a, b rankedSnippet) int {
		if c := cmp.Compare(a.priority, b.priority); c != 0 {
			return c
		}
		if c := cmp.Compare(b.snippet.Score, a.snippet.Score); c != 0 {
			return c
		}
		if c := cmp.Compare(a.snippet.ID, b.snippet.ID); c != 0 {
			return c
		}
		return cmp.Compare(a.origIdx, b.origIdx)
	})

	knowBudget := knowQuota + memLeftover
	knowUsed := 0
	for _, cand := range knowCandidates {
		checked, ok, err := checkGP2(cand.snippet, true)
		if err != nil {
			return failClosed(err)
		}
		if !ok {
			continue
		}
		remaining := knowBudget - knowUsed
		if remaining <= 0 {
			res.DroppedBudget++
			res.DroppedCounts["knowledge_budget"]++
			continue
		}
		runes := []rune(checked.Text)
		if len(runes) > remaining {
			if len(res.KnowledgeSnippets) == 0 && len(res.ChatSnippets) == 0 &&
				len(res.PreferenceMemories) == 0 && len(res.ReferenceMemories) == 0 {
				// Fit prefix of highest-priority snippet within budget without exceeding it.
				checked.Text = string(runes[:remaining])
				runes = runes[:remaining]
			} else {
				res.DroppedBudget++
				res.DroppedCounts["knowledge_budget"]++
				continue
			}
		}
		res.KnowledgeSnippets = append(res.KnowledgeSnippets, checked)
		knowUsed += len(runes)
	}

	// Even when no candidates exist, invoke a GP-2 gate check so Stage 3 always
	// verifies guard reachability fail-closed with AgentID (QA-02, F-470).
	if gp2Calls == 0 {
		if _, err := guard.Check(ctx, rpc.GuardCheckReq{
			GP:          rpc.GP2,
			WorkspaceID: req.WorkspaceID,
			AgentID:     req.AgentID,
			RunID:       req.RunID,
			StepID:      req.StepID,
			Provenance:  manifest.ProvenancePlatform,
			DataClass:   manifest.DataClassC0,
			Content:     "",
			ExtraRules:  req.ExtraRules,
		}); err != nil {
			return failClosed(fmt.Errorf("%w: %v", ErrGuardUnavailable, err))
		}
	}

	// Combine buckets, propagate security marks strictly from included items, and collect UsedItemIDs.
	seenIDs := make(map[string]struct{})
	appendIncluded := func(list []rpc.ContextSnippet) {
		for _, sn := range list {
			res.Snippets = append(res.Snippets, sn)
			if sn.ID != "" {
				if _, dup := seenIDs[sn.ID]; !dup {
					seenIDs[sn.ID] = struct{}{}
					res.UsedItemIDs = append(res.UsedItemIDs, sn.ID)
				}
			}
			if sn.Provenance == manifest.ProvenanceExternal {
				res.ExternalReadMark = true
			}
			if sn.Suspicion {
				res.SuspiciousReadMark = true
				res.ExternalReadMark = true
			}
			// OD-77: D-C2+ data read from storage/knowledge/memory/chat sets SensitiveReadMark.
			if IsSensitiveDataClass(sn.DataClass) {
				res.SensitiveReadMark = true
			}
		}
	}
	appendIncluded(res.ChatSnippets)
	appendIncluded(res.PreferenceMemories)
	appendIncluded(res.ReferenceMemories)
	appendIncluded(res.KnowledgeSnippets)

	res.TotalChars = chatUsed + memUsed + knowUsed
	if len(res.DroppedCounts) == 0 {
		res.DroppedCounts = nil
	}
	return res, nil
}

// matchesThirdPartyRelevance implements the F-914 relevance gate for third-party memories:
// requires either a lexical match against SubjectLabel in queryText or Score >= 0.25.
func matchesThirdPartyRelevance(sn rpc.ContextSnippet, queryText string) bool {
	if sn.Score >= ThirdPartyMinRelevance {
		return true
	}
	label := strings.TrimSpace(sn.SubjectLabel)
	if label == "" || strings.TrimSpace(queryText) == "" {
		return false
	}
	return strings.Contains(strings.ToLower(queryText), strings.ToLower(label))
}

func buildContextBlockPriorities(blocks []rpc.RuntimeBlock) map[string]int {
	m := make(map[string]int)
	for _, b := range blocks {
		if !b.Enabled {
			continue
		}
		if b.Kind != manifest.BlockKindKnowledge && b.Slot != manifest.SlotContext {
			continue
		}
		if b.BlockID != "" {
			if prev, ok := m[b.BlockID]; !ok || b.Priority < prev {
				m[b.BlockID] = b.Priority
			}
		}
		if b.Name != "" {
			if prev, ok := m[b.Name]; !ok || b.Priority < prev {
				m[b.Name] = b.Priority
			}
		}
		if b.PluginID != "" {
			if prev, ok := m[b.PluginID]; !ok || b.Priority < prev {
				m[b.PluginID] = b.Priority
			}
		}
	}
	return m
}

func resolveSnippetPriority(sn rpc.ContextSnippet, blockPriorities map[string]int, fallback int) int {
	if len(blockPriorities) == 0 {
		return fallback
	}
	if sn.BlockID != "" {
		if prio, ok := blockPriorities[sn.BlockID]; ok {
			return prio
		}
	}
	best := math.MaxInt
	// Match exact ID, source, or prefix "<block_id>:" / "<block_id>/"
	for key, prio := range blockPriorities {
		if sn.ID == key || sn.Source == key ||
			strings.HasPrefix(sn.ID, key+":") || strings.HasPrefix(sn.ID, key+"/") {
			if prio < best {
				best = prio
			}
		}
	}
	if best != math.MaxInt {
		return best
	}
	return fallback
}
