// SPDX-License-Identifier: AGPL-3.0-only
// Package ctxpack implements CP-36 (Context Packing):
// deterministic slot-Priority merge ordering (OD-12), per-snippet GP-2 guard
// inspection (fail-closed), character budget enforcement (default 4,000 chars),
// and ExternalReadMark / SensitiveReadMark propagation (OD-37, OD-77, OD-141).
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

// DefaultCharBudget is the default maximum packed context length in characters (CP-36).
const DefaultCharBudget = 4000

var ErrGuardUnavailable = errors.New("ctxpack: guard GP-2 check failed (fail-closed)")

// GuardChecker is the narrow contract required by CP-36 to inspect snippets at GP-2.
type GuardChecker interface {
	Check(ctx context.Context, req rpc.GuardCheckReq) (*rpc.GuardCheckResp, error)
}

// PackRequest carries candidate knowledge/memory snippets and slot block priorities.
type PackRequest struct {
	WorkspaceID       string
	RunID             string
	StepID            string
	Blocks            []rpc.RuntimeBlock
	KnowledgeSnippets []rpc.ContextSnippet
	MemorySnippets    []rpc.ContextSnippet
	ExtraRules        []rpc.ExtraGuardRule
	CharBudget        int // <= 0 uses DefaultCharBudget (4000)
}

// PackResult is the deterministic output of CP-36 context packing.
type PackResult struct {
	Snippets            []rpc.ContextSnippet
	TotalChars          int
	DroppedBlocked      int
	DroppedBudget       int
	ExternalReadMark    bool
	SensitiveReadMark   bool
	SuspiciousReadMark  bool
	MissingPriorHistory bool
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
	snippet  rpc.ContextSnippet
	priority int
	source   string
	origIdx  int
}

// Pack sorts Knowledge/Memory snippets deterministically by slot Priority (OD-12 merge mode),
// checks every candidate snippet through guard GP-2, enforces the character budget (default 4,000),
// and propagates ExternalReadMark / SensitiveReadMark (OD-37, OD-77).
//
// Fail-closed: if guard GP-2 is unavailable or returns an error, Pack returns an error
// with zero unguarded snippets and MissingPriorHistory = true (QA-02, OD-141).
func Pack(ctx context.Context, guard GuardChecker, req PackRequest) (*PackResult, error) {
	if guard == nil {
		return &PackResult{MissingPriorHistory: true}, fmt.Errorf("%w: nil guard client", ErrGuardUnavailable)
	}
	budget := req.CharBudget
	if budget <= 0 {
		budget = DefaultCharBudget
	}

	// Build priority lookup from enabled context/knowledge blocks (OD-12 merge mode).
	blockPriorities := buildContextBlockPriorities(req.Blocks)

	candidates := make([]rankedSnippet, 0, len(req.KnowledgeSnippets)+len(req.MemorySnippets))
	for i, sn := range req.KnowledgeSnippets {
		if strings.TrimSpace(sn.Text) == "" {
			continue
		}
		sn.Source = "knowledge"
		// OD-37: knowledge snippets are strictly forced to external provenance.
		sn.Provenance = manifest.ProvenanceExternal
		// F-403 / F-432 (DP-02): unlabeled snippet defaults to D-C2.
		if !sn.DataClass.Valid() {
			sn.DataClass = manifest.DataClassC2
		}
		candidates = append(candidates, rankedSnippet{
			snippet:  sn,
			priority: resolveSnippetPriority(sn, blockPriorities, 1000),
			source:   "knowledge",
			origIdx:  i,
		})
	}
	for i, sn := range req.MemorySnippets {
		if strings.TrimSpace(sn.Text) == "" {
			continue
		}
		if sn.Source == "" {
			sn.Source = "memory"
		}
		if !sn.Provenance.Valid() {
			// DP-01: missing provenance fails closed to external.
			sn.Provenance = manifest.ProvenanceExternal
		}
		// F-403 / F-432 (DP-02): unlabeled snippet defaults to D-C2.
		if !sn.DataClass.Valid() {
			sn.DataClass = manifest.DataClassC2
		}
		candidates = append(candidates, rankedSnippet{
			snippet:  sn,
			priority: resolveSnippetPriority(sn, blockPriorities, 500),
			source:   sn.Source,
			origIdx:  i,
		})
	}

	// Deterministic sort: ascending Priority -> source -> snippet ID -> original index.
	slices.SortStableFunc(candidates, func(a, b rankedSnippet) int {
		if c := cmp.Compare(a.priority, b.priority); c != 0 {
			return c
		}
		if c := cmp.Compare(a.source, b.source); c != 0 {
			return c
		}
		if c := cmp.Compare(a.snippet.ID, b.snippet.ID); c != 0 {
			return c
		}
		return cmp.Compare(a.origIdx, b.origIdx)
	})

	res := &PackResult{}

	// Even when no snippets exist, invoke a GP-2 gate check so Stage 3 always
	// verifies guard reachability fail-closed (QA-02).
	if len(candidates) == 0 {
		if _, err := guard.Check(ctx, rpc.GuardCheckReq{
			GP:          rpc.GP2,
			WorkspaceID: req.WorkspaceID,
			RunID:       req.RunID,
			StepID:      req.StepID,
			Provenance:  manifest.ProvenancePlatform,
			DataClass:   manifest.DataClassC0,
			Content:     "",
			ExtraRules:  req.ExtraRules,
		}); err != nil {
			res.MissingPriorHistory = true
			return res, fmt.Errorf("%w: %v", ErrGuardUnavailable, err)
		}
		return res, nil
	}

	for _, cand := range candidates {
		sn := cand.snippet
		resp, err := guard.Check(ctx, rpc.GuardCheckReq{
			GP:          rpc.GP2,
			WorkspaceID: req.WorkspaceID,
			RunID:       req.RunID,
			StepID:      req.StepID,
			Provenance:  sn.Provenance,
			DataClass:   sn.DataClass,
			Content:     sn.Text,
			ExtraRules:  req.ExtraRules,
		})
		if err != nil {
			// Fail-closed: discard all context and abort on guard error (QA-02, OD-141).
			return &PackResult{MissingPriorHistory: true}, fmt.Errorf("%w: %v", ErrGuardUnavailable, err)
		}
		if resp == nil || resp.Verdict == rpc.VerdictBlock {
			res.DroppedBlocked++
			continue
		}

		cleanText := resp.SanitizedText
		if cleanText == "" && resp.Verdict == rpc.VerdictAllow {
			cleanText = sn.Text
		}
		if strings.TrimSpace(cleanText) == "" {
			res.DroppedBlocked++
			continue
		}

		remaining := budget - res.TotalChars
		if remaining <= 0 {
			res.DroppedBudget++
			continue
		}
		runes := []rune(cleanText)
		if len(runes) > remaining {
			if len(res.Snippets) == 0 {
				// Fit prefix of highest-priority snippet within budget without exceeding it.
				cleanText = string(runes[:remaining])
				runes = runes[:remaining]
			} else {
				res.DroppedBudget++
				continue
			}
		}

		// Merge provenance & sensitivity labels (OD-37, OD-77, DP-01).
		effProv := sn.Provenance
		if sn.Source == "knowledge" || !effProv.Valid() || resp.Provenance == manifest.ProvenanceExternal {
			effProv = manifest.ProvenanceExternal
		}
		effClass := MaxDataClass(sn.DataClass, resp.DataClass)

		sn.Text = cleanText
		sn.Provenance = effProv
		sn.DataClass = effClass

		res.Snippets = append(res.Snippets, sn)
		res.TotalChars += len(runes)

		if effProv == manifest.ProvenanceExternal {
			res.ExternalReadMark = true
		}
		if resp.InjectionTaint {
			res.SuspiciousReadMark = true
			res.ExternalReadMark = true
		}
		// OD-77: D-C2+ data read from storage/knowledge/memory/external sets SensitiveReadMark.
		if IsSensitiveDataClass(effClass) {
			res.SensitiveReadMark = true
		}
	}

	return res, nil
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
