// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/lib/envelope"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

// ErrExternalCannotOverwriteOwner is returned if an external write attempts to overwrite an owner memory (F-907).
var ErrExternalCannotOverwriteOwner = errors.New("knowledge: external memory cannot overwrite owner memory")

// MemoryItem represents a single CP-35 / F-906..F-914 Agent Memory record (D-11).
type MemoryItem struct {
	ID                     string              `json:"id"`
	WorkspaceID            string              `json:"workspace_id"`
	AgentID                string              `json:"agent_id"`
	AgentName              string              `json:"agent_name,omitempty"`
	Content                string              `json:"content"`
	Provenance             manifest.Provenance `json:"provenance"` // "owner" | "external" | "model"
	Usage                  string              `json:"usage"`      // "reference" | "preference"
	Status                 string              `json:"status"`     // "active" | "held" | "superseded" | "deleting"
	Subject                string              `json:"subject"`    // "self" | "third_party"
	SubjectLabel           string              `json:"subject_label,omitempty"`
	DataClass              manifest.DataClass  `json:"data_class"` // "D-C1" | "D-C2" | "D-C3"
	SourceConnectionID     string              `json:"source_connection_id,omitempty"`
	SourceConnectionIDs    []string            `json:"source_connection_ids,omitempty"`
	SourceDetail           string              `json:"source_detail,omitempty"`
	ConnectionDisconnected bool                `json:"connection_disconnected,omitempty"`
	OriginDocIDs           []string            `json:"origin_doc_ids,omitempty"`
	OriginRefIDs           []string            `json:"origin_ref_ids,omitempty"`
	RunID                  string              `json:"run_id,omitempty"`
	StepID                 string              `json:"step_id,omitempty"`
	ConfirmedByOwner       bool                `json:"confirmed_by_owner,omitempty"`
	ConfirmedAt            *time.Time          `json:"confirmed_at,omitempty"`
	ReplacesID             string              `json:"replaces_id,omitempty"`
	Pinned                 bool                `json:"pinned,omitempty"`
	Suspicion              bool                `json:"suspicion,omitempty"`
	KeyScope               rpc.KeyScope        `json:"key_scope,omitempty"`
	ExpiringSoon           bool                `json:"expiring_soon,omitempty"`
	ExpiresAt              time.Time           `json:"expires_at"`
	CreatedAt              time.Time           `json:"created_at"`
	UpdatedAt              time.Time           `json:"updated_at,omitempty"`
}

// StoredMemory holds an at-rest encrypted memory record (Content is stripped from Meta).
type StoredMemory struct {
	Meta           MemoryItem `json:"meta"`
	WrappedDEK     []byte     `json:"wrapped_dek,omitempty"`
	KeyVersion     int        `json:"key_version"`
	CiphertextBody []byte     `json:"ciphertext_body"`
}

// DeletedMemRef identifies a memory scheduled for deletion through CP-13 Deletion Coordinator.
type DeletedMemRef struct {
	WorkspaceID string
	MemoryID    string
}

// ForgetReceipt reports the result of an F-913 forget request, always including OD-69 audit retention notice.
type ForgetReceipt struct {
	DeletedIDs     []string `json:"deleted_ids"`
	DeletedCount   int      `json:"deleted_count"`
	RetainedNotice string   `json:"retained_notice"`
}

// AddMemoryOptions provides full F-906/F-907/F-909/F-914 fields for AddMemoryDetailed.
type AddMemoryOptions struct {
	ID                  string
	WorkspaceID         string
	AgentID             string
	AgentName           string
	Content             string
	Provenance          manifest.Provenance
	Usage               string // "reference" | "preference"
	Subject             string // "self" | "third_party"
	SubjectLabel        string
	DataClass           manifest.DataClass
	SourceConnectionID  string
	SourceConnectionIDs []string
	SourceDetail        string
	OriginDocIDs        []string
	OriginRefIDs        []string
	RunID               string
	StepID              string
	Suspicion           bool
	EnforceDailyCap     bool
	MaxDailyCap         int
}

// MemoryFilter specifies filtering criteria for ListMemoriesFiltered (F-909).
type MemoryFilter struct {
	WorkspaceID       string
	AgentID           string
	Usage             string
	Provenance        manifest.Provenance
	Subject           string
	SubjectLabel      string
	Status            string
	IncludeSuperseded bool
	IncludeExpired    bool
	OnlySuspicious    bool
	OnlyExpiringSoon  bool
	ConnectionID      string
	OnlyDisconnected  bool
}

// MemorySearchFilter configures F-914 relevance-gated memory retrieval for Context assembly.
type MemorySearchFilter struct {
	WorkspaceID        string
	AgentID            string
	QueryText          string
	ExcludeExternal    bool
	ExcludeThirdParty  bool
	ExcludeSuspicious  bool
	MaxResults         int
	MinScore           float64
	ThirdPartyMinScore float64 // defaults to DefaultThirdPartyMinRel (0.25)
}

// MemorySearchHit pairs a decrypted active memory with its relevance score.
type MemorySearchHit struct {
	Item  *MemoryItem `json:"item"`
	Score float64     `json:"score"`
}

// DisconnectPreviewResult summarizes assets affected when disconnecting an external connection (F-912 / OD-52 / OD-71).
type DisconnectPreviewResult struct {
	ConnectionID          string   `json:"connection_id"`
	DocumentCount         int      `json:"document_count"`
	DocumentChunkCount    int      `json:"document_chunk_count"`
	MemoryCount           int      `json:"memory_count"`
	MemoryChunkCount      int      `json:"memory_chunk_count"`
	ConfirmedMemoryCount  int      `json:"confirmed_memory_count"`
	ThirdPartyMemoryCount int      `json:"third_party_memory_count"`
	SummaryCount          int      `json:"summary_count"`
	DocumentIDs           []string `json:"document_ids,omitempty"`
	MemoryIDs             []string `json:"memory_ids,omitempty"`
	SummaryIDs            []string `json:"summary_ids,omitempty"`
}

func effectiveMemStatus(m MemoryItem) string {
	if m.Status == "" {
		return MemStatusActive
	}
	return m.Status
}

func cloneMemoryItem(m MemoryItem) MemoryItem {
	cp := m
	cp.SourceConnectionIDs = cloneStrings(m.SourceConnectionIDs)
	cp.OriginDocIDs = cloneStrings(m.OriginDocIDs)
	cp.OriginRefIDs = cloneStrings(m.OriginRefIDs)
	if m.ConfirmedAt != nil {
		t := *m.ConfirmedAt
		cp.ConfirmedAt = &t
	}
	return cp
}

func cloneStoredMemory(sm *StoredMemory) *StoredMemory {
	if sm == nil {
		return nil
	}
	cp := *sm
	cp.Meta = cloneMemoryItem(sm.Meta)
	cp.WrappedDEK = append([]byte(nil), sm.WrappedDEK...)
	cp.CiphertextBody = append([]byte(nil), sm.CiphertextBody...)
	return &cp
}

func computeExpiringSoon(expiresAt, now time.Time) bool {
	if expiresAt.IsZero() {
		return false
	}
	return expiresAt.Sub(now) <= ExpiringSoonWindow
}

func memoryHasConnection(m MemoryItem, connID string) bool {
	if connID == "" {
		return false
	}
	return m.SourceConnectionID == connID || slices.Contains(m.SourceConnectionIDs, connID)
}

func dailyCapKey(wsID, agentID string, now time.Time) string {
	return wsID + "|" + agentID + "|" + now.UTC().Format("2006-01-02")
}

// CheckAndConsumeDailyCap checks and increments the daily memory write counter for (wsID, agentID) (F-907).
// When maxPerDay <= 0, DefaultDailyMemoryCap (50) is enforced.
func (s *Service) CheckAndConsumeDailyCap(wsID, agentID string, maxPerDay int) (bool, int) {
	if maxPerDay <= 0 {
		maxPerDay = DefaultDailyMemoryCap
	}
	key := dailyCapKey(wsID, agentID, s.clock().UTC())
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.dailyMemCount[key]
	if cur >= maxPerDay {
		return false, cur
	}
	cur++
	s.dailyMemCount[key] = cur
	return true, cur
}

// DailyMemoryCount returns the current daily memory count for (wsID, agentID).
func (s *Service) DailyMemoryCount(wsID, agentID string) int {
	key := dailyCapKey(wsID, agentID, s.clock().UTC())
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.dailyMemCount[key]
}

// AddMemory stores an encrypted Agent Memory item (D-11) enforcing F-908 fail-closed provenance
// (invalid provenance -> external, NEVER owner), F-907 sanitization, OD-67 expiry (30d/180d),
// F-914 third-party PII rules + non-owner rejection + D-C3 key separation, and F-903 indexing.
func (s *Service) AddMemory(ctx context.Context, wsID, agentID, agentName, content string, provenance manifest.Provenance, subject, sourceConnID string) (*MemoryItem, error) {
	return s.AddMemoryDetailed(ctx, AddMemoryOptions{
		WorkspaceID:        wsID,
		AgentID:            agentID,
		AgentName:          agentName,
		Content:            content,
		Provenance:         provenance,
		Subject:            subject,
		SourceConnectionID: sourceConnID,
	})
}

// AddMemoryDetailed stores an encrypted Agent Memory item with full PR-F F-906..F-914 controls.
func (s *Service) AddMemoryDetailed(ctx context.Context, opts AddMemoryOptions) (*MemoryItem, error) {
	rawTrimmed := strings.TrimSpace(opts.Content)
	if rawTrimmed == "" {
		return nil, ErrEmptyContent
	}
	if opts.DataClass == manifest.DataClassC4 {
		return nil, ErrMemoryForbiddenContent
	}

	// F-908 CRITICAL FIX: Invalid or missing provenance MUST default to external (NEVER owner!).
	provenance := opts.Provenance
	if !provenance.Valid() {
		provenance = manifest.ProvenanceExternal
	}

	// F-907: Sanitize placeholders & raw RRN/card/bank; reject OD-48 OTP/reset/login links and D-C4 secrets.
	clean, rejectedReason := SanitizeMemoryText(rawTrimmed)
	if rejectedReason != "" {
		return nil, fmt.Errorf("%w: %s", ErrMemoryForbiddenContent, rejectedReason)
	}
	if strings.TrimSpace(clean) == "" {
		return nil, ErrEmptyContent
	}

	// F-914: Evaluate subject, SubjectLabel, and DataClass across both raw and sanitized text.
	subject, subjectLabel, dataClass := classifyMemory(rawTrimmed, clean, opts.Subject, opts.SubjectLabel, opts.DataClass)

	// F-914 MUST 1: Third-party personal information from non-owner provenance MUST be rejected!
	if subject == "third_party" && provenance != manifest.ProvenanceOwner {
		return nil, ErrThirdPartyExternalRejected
	}

	// F-907 & F-914 & F-915: Usage determination.
	// External and third_party memories are ALWAYS "reference" (deterministic rule).
	usage := MemUsageReference
	if provenance == manifest.ProvenanceOwner && subject == "self" && opts.Usage == MemUsagePreference && isPreferenceEligible(rawTrimmed, clean) {
		usage = MemUsagePreference
	}

	// F-907: External MUST NEVER overwrite an existing owner memory.
	if opts.ID != "" {
		s.mu.RLock()
		existing := s.memories[opts.WorkspaceID][opts.ID]
		s.mu.RUnlock()
		if existing != nil && existing.Meta.Provenance == manifest.ProvenanceOwner && provenance == manifest.ProvenanceExternal {
			return nil, ErrExternalCannotOverwriteOwner
		}
	}

	// Check duplicate active memory in same (wsID, agentID) so external cannot overwrite owner and
	// identical content is deduplicated (F-907 step 9).
	if dup, ok := s.findDuplicateActiveMemory(ctx, opts.WorkspaceID, opts.AgentID, clean); ok {
		if dup.Provenance == manifest.ProvenanceOwner && provenance == manifest.ProvenanceExternal {
			// F-907 MUST NOT: external NEVER overwrites or alters owner memory.
			return dup, nil
		}
		if dup.Provenance == provenance {
			return dup, nil
		}
	}

	// F-907: Optional daily cap enforcement.
	if opts.EnforceDailyCap || opts.MaxDailyCap > 0 {
		allowed, _ := s.CheckAndConsumeDailyCap(opts.WorkspaceID, opts.AgentID, opts.MaxDailyCap)
		if !allowed {
			return nil, ErrDailyMemoryCapExceeded
		}
	}

	now := s.clock().UTC()
	ttl := computeMemoryTTL(provenance, dataClass)

	memID := strings.TrimSpace(opts.ID)
	if memID == "" {
		memID = newID("mem")
	}

	// F-914 D-C3 key separation: encrypt D-C3 memories with workspaceC3DEK (KeyScopeDC3Field),
	// non-D-C3 memories with workspaceDEK (KeyScopeWorkspace).
	ct, wrapped, keyVer, keyScope, dek, table, scope, err := s.encryptMemoryBody(ctx, opts.WorkspaceID, memID, dataClass, clean)
	if err != nil {
		return nil, err
	}

	primaryConn, allConns := normalizeConnIDs(opts.SourceConnectionID, opts.SourceConnectionIDs)
	meta := MemoryItem{
		ID:                  memID,
		WorkspaceID:         opts.WorkspaceID,
		AgentID:             opts.AgentID,
		AgentName:           opts.AgentName,
		Provenance:          provenance,
		Usage:               usage,
		Status:              MemStatusActive,
		Subject:             subject,
		SubjectLabel:        subjectLabel,
		DataClass:           dataClass,
		SourceConnectionID:  primaryConn,
		SourceConnectionIDs: allConns,
		SourceDetail:        strings.TrimSpace(opts.SourceDetail),
		OriginDocIDs:        dedupStrings(opts.OriginDocIDs),
		OriginRefIDs:        dedupStrings(opts.OriginRefIDs),
		RunID:               strings.TrimSpace(opts.RunID),
		StepID:              strings.TrimSpace(opts.StepID),
		Suspicion:           opts.Suspicion,
		KeyScope:            keyScope,
		ExpiresAt:           now.Add(ttl),
		CreatedAt:           now,
		UpdatedAt:           now,
	}

	s.mu.Lock()
	if s.memories[opts.WorkspaceID] == nil {
		s.memories[opts.WorkspaceID] = make(map[string]*StoredMemory)
	}
	s.memories[opts.WorkspaceID][memID] = &StoredMemory{
		Meta:           cloneMemoryItem(meta),
		WrappedDEK:     wrapped,
		KeyVersion:     keyVer,
		CiphertextBody: ct,
	}
	activeVer := s.activeIndexVersionLocked(opts.WorkspaceID)
	s.bumpIndexStateLocked(opts.WorkspaceID)
	s.mu.Unlock()

	// F-903: Index active memory chunks under active IndexVersion (SourceKind = "memory").
	chunkTable, chunkScope := "app.knowledge_chunk", "workspace"
	if keyScope == rpc.KeyScopeDC3Field {
		chunkTable, chunkScope = table, scope
	}
	_, _ = s.upsertMemoryChunks(ctx, meta, clean, activeVer, dek, wrapped, keyVer, chunkTable, chunkScope)

	ret := cloneMemoryItem(meta)
	ret.Content = clean
	ret.ExpiringSoon = computeExpiringSoon(ret.ExpiresAt, now)
	return &ret, nil
}

func (s *Service) findDuplicateActiveMemory(ctx context.Context, wsID, agentID, clean string) (*MemoryItem, bool) {
	items, err := s.ListMemoriesFiltered(ctx, MemoryFilter{
		WorkspaceID: wsID,
		AgentID:     agentID,
		Status:      MemStatusActive,
	})
	if err != nil {
		return nil, false
	}
	norm := strings.ToLower(strings.TrimSpace(clean))
	for _, it := range items {
		if strings.ToLower(strings.TrimSpace(it.Content)) == norm {
			return it, true
		}
	}
	return nil, false
}

func computeMemoryTTL(provenance manifest.Provenance, dataClass manifest.DataClass) time.Duration {
	if provenance == manifest.ProvenanceExternal || dataClass == manifest.DataClassC3 {
		return ExpiryExternalOrC3
	}
	return ExpiryOwnerDefault
}

func (s *Service) encryptMemoryBody(ctx context.Context, wsID, memID string, dataClass manifest.DataClass, clean string) (ct, wrapped []byte, keyVer int, keyScope rpc.KeyScope, dek []byte, table, scope string, err error) {
	if dataClass == manifest.DataClassC3 {
		dek, wrapped, keyVer, err = s.workspaceC3DEK(ctx, wsID)
		if err != nil {
			return nil, nil, 0, "", nil, "", "", err
		}
		keyScope = rpc.KeyScopeDC3Field
		table = "app.c3_side_value"
		scope = "dc3_field"
	} else {
		dek, wrapped, keyVer, err = s.workspaceDEK(ctx, wsID)
		if err != nil {
			return nil, nil, 0, "", nil, "", "", err
		}
		keyScope = rpc.KeyScopeWorkspace
		table = "app.agent_memory"
		scope = "workspace"
	}
	ct, err = envelope.EncryptBody(table, scope, wsID, memID, dek, map[string]string{"content": clean})
	if err != nil {
		return nil, nil, 0, "", nil, "", "", fmt.Errorf("knowledge: encrypt memory: %w", err)
	}
	return ct, wrapped, keyVer, keyScope, dek, table, scope, nil
}

func (s *Service) decryptMemoryBody(sm *StoredMemory, wsID string, wsDEK, c3DEK []byte) (string, error) {
	var body map[string]string
	var err error
	if sm.Meta.KeyScope == rpc.KeyScopeDC3Field {
		if len(c3DEK) != envelope.DEKSize {
			return "", errors.New("knowledge: missing D-C3 DEK")
		}
		err = envelope.DecryptBody("app.c3_side_value", "dc3_field", wsID, sm.Meta.ID, c3DEK, sm.CiphertextBody, &body)
	} else {
		if len(wsDEK) != envelope.DEKSize {
			return "", errors.New("knowledge: missing workspace DEK")
		}
		err = envelope.DecryptBody("app.agent_memory", "workspace", wsID, sm.Meta.ID, wsDEK, sm.CiphertextBody, &body)
	}
	if err != nil {
		return "", err
	}
	return body["content"], nil
}

// AutoRememberFromRun writes an automatic memory item after a completed normal Run (OD-134).
// Strictly skips test runs (OD-43) and forget commands.
func (s *Service) AutoRememberFromRun(ctx context.Context, wsID, agentID, agentName, userMsg string, isTestRun bool) (*MemoryItem, error) {
	if isTestRun || IsForgetRequest(userMsg) {
		return nil, nil
	}
	trimmed := strings.TrimSpace(userMsg)
	if len([]rune(trimmed)) < 4 {
		return nil, nil
	}
	// Only auto-remember declarative/preference/fact inputs or explicit remember cues.
	if !shouldAutoRemember(trimmed) {
		return nil, nil
	}
	return s.AddMemory(ctx, wsID, agentID, agentName, trimmed, manifest.ProvenanceOwner, "self", "")
}

// GetMemory decrypts and returns a single memory item (including held or superseded items) by ID.
func (s *Service) GetMemory(ctx context.Context, wsID, memID string) (*MemoryItem, error) {
	s.mu.RLock()
	sm := s.memories[wsID][memID]
	if sm == nil {
		s.mu.RUnlock()
		return nil, ErrMemoryNotFound
	}
	cp := cloneStoredMemory(sm)
	s.mu.RUnlock()

	var wsDEK, c3DEK []byte
	var err error
	if cp.Meta.KeyScope == rpc.KeyScopeDC3Field {
		c3DEK, _, _, err = s.workspaceC3DEK(ctx, wsID)
	} else {
		wsDEK, _, _, err = s.workspaceDEK(ctx, wsID)
	}
	if err != nil {
		return nil, err
	}
	content, err := s.decryptMemoryBody(cp, wsID, wsDEK, c3DEK)
	if err != nil {
		return nil, err
	}
	now := s.clock().UTC()
	item := cloneMemoryItem(cp.Meta)
	if !item.Provenance.Valid() {
		item.Provenance = manifest.ProvenanceExternal
	}
	if item.Status == "" {
		item.Status = MemStatusActive
	}
	if item.Usage == "" {
		item.Usage = MemUsageReference
	}
	item.Content = content
	item.ExpiringSoon = computeExpiringSoon(item.ExpiresAt, now)
	return &item, nil
}

// ListMemories returns all unexpired, non-superseded, non-deleting decrypted memories for wsID
// (optionally filtered by agentID), computing ExpiringSoon on read.
func (s *Service) ListMemories(ctx context.Context, wsID, agentID string) ([]*MemoryItem, error) {
	return s.ListMemoriesFiltered(ctx, MemoryFilter{
		WorkspaceID: wsID,
		AgentID:     agentID,
	})
}

// ListMemoriesFiltered returns decrypted memories matching filter (F-909), computing ExpiringSoon on read.
func (s *Service) ListMemoriesFiltered(ctx context.Context, filter MemoryFilter) ([]*MemoryItem, error) {
	wsID := filter.WorkspaceID
	now := s.clock().UTC()

	s.mu.RLock()
	rawList := make([]*StoredMemory, 0, len(s.memories[wsID]))
	needWS := false
	needC3 := false
	for _, sm := range s.memories[wsID] {
		if sm == nil {
			continue
		}
		meta := sm.Meta
		st := effectiveMemStatus(meta)
		if filter.Status != "" {
			if st != filter.Status {
				continue
			}
		} else {
			if st == MemStatusDeleting {
				continue
			}
			if st == MemStatusSuperseded && !filter.IncludeSuperseded {
				continue
			}
		}
		if filter.AgentID != "" && meta.AgentID != filter.AgentID {
			continue
		}
		if !filter.IncludeExpired && !meta.ExpiresAt.IsZero() && !now.Before(meta.ExpiresAt) {
			continue
		}
		if filter.Usage != "" && meta.Usage != filter.Usage {
			continue
		}
		prov := meta.Provenance
		if !prov.Valid() {
			prov = manifest.ProvenanceExternal
		}
		if filter.Provenance != "" && prov != filter.Provenance {
			continue
		}
		if filter.Subject != "" && meta.Subject != filter.Subject {
			continue
		}
		if filter.SubjectLabel != "" && !strings.EqualFold(strings.TrimSpace(meta.SubjectLabel), strings.TrimSpace(filter.SubjectLabel)) {
			continue
		}
		if filter.OnlySuspicious && !meta.Suspicion {
			continue
		}
		if filter.OnlyExpiringSoon && !computeExpiringSoon(meta.ExpiresAt, now) {
			continue
		}
		if filter.ConnectionID != "" && !memoryHasConnection(meta, filter.ConnectionID) {
			continue
		}
		if filter.OnlyDisconnected && !meta.ConnectionDisconnected {
			continue
		}
		if meta.KeyScope == rpc.KeyScopeDC3Field {
			needC3 = true
		} else {
			needWS = true
		}
		rawList = append(rawList, cloneStoredMemory(sm))
	}
	s.mu.RUnlock()

	if len(rawList) == 0 {
		return nil, nil
	}

	var wsDEK, c3DEK []byte
	var err error
	if needWS {
		wsDEK, _, _, err = s.workspaceDEK(ctx, wsID)
		if err != nil {
			return nil, err
		}
	}
	if needC3 {
		c3DEK, _, _, err = s.workspaceC3DEK(ctx, wsID)
		if err != nil {
			return nil, err
		}
	}

	out := make([]*MemoryItem, 0, len(rawList))
	for _, sm := range rawList {
		content, decErr := s.decryptMemoryBody(sm, wsID, wsDEK, c3DEK)
		if decErr != nil {
			continue
		}
		item := cloneMemoryItem(sm.Meta)
		if !item.Provenance.Valid() {
			item.Provenance = manifest.ProvenanceExternal
		}
		if item.Status == "" {
			item.Status = MemStatusActive
		}
		if item.Usage == "" {
			item.Usage = MemUsageReference
		}
		item.Content = content
		item.ExpiringSoon = computeExpiringSoon(item.ExpiresAt, now)
		out = append(out, &item)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// SearchRelevantMemories implements F-914 relevance-gated retrieval for Context assembly.
// Only active, unexpired memories are considered.
// For subject == "third_party", a memory is included ONLY when QueryText contains SubjectLabel
// OR its lexical/cosine relevance score >= 0.25 (ThirdPartyMinScore).
func (s *Service) SearchRelevantMemories(ctx context.Context, filter MemorySearchFilter) ([]MemorySearchHit, error) {
	items, err := s.ListMemoriesFiltered(ctx, MemoryFilter{
		WorkspaceID: filter.WorkspaceID,
		AgentID:     filter.AgentID,
		Status:      MemStatusActive,
	})
	if err != nil || len(items) == 0 {
		return nil, err
	}

	tpThreshold := filter.ThirdPartyMinScore
	if tpThreshold <= 0 {
		tpThreshold = DefaultThirdPartyMinRel
	}

	lowQuery := strings.ToLower(strings.TrimSpace(filter.QueryText))
	qTokens := uniqueTokens(lowQuery)
	qVec := ComputeEmbedding(filter.QueryText)

	hits := make([]MemorySearchHit, 0, len(items))
	for _, it := range items {
		if filter.ExcludeExternal && it.Provenance == manifest.ProvenanceExternal {
			continue
		}
		if filter.ExcludeThirdParty && it.Subject == "third_party" {
			continue
		}
		if filter.ExcludeSuspicious && it.Suspicion {
			continue
		}

		score := 0.0
		lowContent := strings.ToLower(it.Content)
		if len(qTokens) > 0 {
			cos := cosineSimilarity(qVec, ComputeEmbedding(it.Content))
			matched := 0
			for _, qt := range qTokens {
				if strings.Contains(lowContent, qt) {
					matched++
				}
			}
			lex := float64(matched) / float64(len(qTokens))
			score = 0.55*cos + 0.45*lex
		}

		labelHit := it.SubjectLabel != "" && lowQuery != "" && strings.Contains(lowQuery, strings.ToLower(it.SubjectLabel))
		if labelHit {
			score = math.Max(score, 0.75)
		}

		// F-914 MUST: Third-party memories MUST ONLY be included when relevant to the query!
		if it.Subject == "third_party" {
			if !labelHit && score < tpThreshold {
				continue
			}
		} else if filter.MinScore > 0 && score < filter.MinScore {
			continue
		}

		hits = append(hits, MemorySearchHit{Item: it, Score: score})
	}

	// F-911 ordering: preference first, then relevance score descending, then deterministic ID tie-break.
	sort.Slice(hits, func(i, j int) bool {
		pi := hits[i].Item.Usage == MemUsagePreference
		pj := hits[j].Item.Usage == MemUsagePreference
		if pi != pj {
			return pi
		}
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		return hits[i].Item.ID < hits[j].Item.ID
	})

	if filter.MaxResults > 0 && len(hits) > filter.MaxResults {
		hits = hits[:filter.MaxResults]
	}
	return hits, nil
}

// ConfirmMemorySingle performs F-906/F-908/F-909 single-item owner confirmation:
// creates a NEW owner memory item inheriting SourceConnectionIDs & lineage, and marks the
// original memory as "superseded" while preserving its original Provenance untouched.
func (s *Service) ConfirmMemorySingle(ctx context.Context, wsID, memID string) (*MemoryItem, error) {
	orig, err := s.GetMemory(ctx, wsID, memID)
	if err != nil {
		return nil, err
	}

	now := s.clock().UTC()
	newMemID := newID("mem")
	ttl := computeMemoryTTL(manifest.ProvenanceOwner, orig.DataClass)

	ct, wrapped, keyVer, keyScope, dek, table, scope, err := s.encryptMemoryBody(ctx, wsID, newMemID, orig.DataClass, orig.Content)
	if err != nil {
		return nil, err
	}

	confirmedAt := now
	primaryConn, allConns := normalizeConnIDs(orig.SourceConnectionID, orig.SourceConnectionIDs)
	newMeta := MemoryItem{
		ID:                     newMemID,
		WorkspaceID:            wsID,
		AgentID:                orig.AgentID,
		AgentName:              orig.AgentName,
		Provenance:             manifest.ProvenanceOwner,
		Usage:                  orig.Usage,
		Status:                 MemStatusActive,
		Subject:                orig.Subject,
		SubjectLabel:           orig.SubjectLabel,
		DataClass:              orig.DataClass,
		SourceConnectionID:     primaryConn,
		SourceConnectionIDs:    allConns,
		SourceDetail:           orig.SourceDetail,
		ConnectionDisconnected: orig.ConnectionDisconnected,
		OriginDocIDs:           cloneStrings(orig.OriginDocIDs),
		OriginRefIDs:           cloneStrings(orig.OriginRefIDs),
		RunID:                  orig.RunID,
		StepID:                 orig.StepID,
		ConfirmedByOwner:       true,
		ConfirmedAt:            &confirmedAt,
		ReplacesID:             orig.ID,
		Pinned:                 orig.Pinned,
		Suspicion:              false,
		KeyScope:               keyScope,
		ExpiresAt:              now.Add(ttl),
		CreatedAt:              now,
		UpdatedAt:              now,
	}

	s.mu.Lock()
	if s.memories[wsID] == nil || s.memories[wsID][memID] == nil {
		s.mu.Unlock()
		return nil, ErrMemoryNotFound
	}
	// Mark original as superseded while preserving its original Provenance!
	s.memories[wsID][memID].Meta.Status = MemStatusSuperseded
	s.memories[wsID][memID].Meta.UpdatedAt = now
	s.memories[wsID][newMemID] = &StoredMemory{
		Meta:           cloneMemoryItem(newMeta),
		WrappedDEK:     wrapped,
		KeyVersion:     keyVer,
		CiphertextBody: ct,
	}
	activeVer := s.activeIndexVersionLocked(wsID)
	s.bumpIndexStateLocked(wsID)
	s.mu.Unlock()

	// Evict superseded original's chunks and index the new owner item's chunks.
	s.index.DeleteByDocument(ctx, wsID, memID)
	chunkTable, chunkScope := "app.knowledge_chunk", "workspace"
	if keyScope == rpc.KeyScopeDC3Field {
		chunkTable, chunkScope = table, scope
	}
	_, _ = s.upsertMemoryChunks(ctx, newMeta, orig.Content, activeVer, dek, wrapped, keyVer, chunkTable, chunkScope)

	ret := cloneMemoryItem(newMeta)
	ret.Content = orig.Content
	ret.ExpiringSoon = computeExpiringSoon(ret.ExpiresAt, now)
	return &ret, nil
}

// UpdateMemory re-encrypts an existing memory item after F-907 sanitization and sensitivity re-evaluation.
// Per F-909: if the original memory has external provenance, UpdateMemory NEVER mutates its provenance
// in place — instead it creates a NEW owner item (inheriting SourceConnectionIDs & ReplacesID) and
// marks the original item as "superseded"!
func (s *Service) UpdateMemory(ctx context.Context, wsID, memoryID, newContent string) (*MemoryItem, error) {
	rawTrimmed := strings.TrimSpace(newContent)
	if rawTrimmed == "" {
		return nil, ErrEmptyContent
	}
	clean, rejectedReason := SanitizeMemoryText(rawTrimmed)
	if rejectedReason != "" {
		return nil, fmt.Errorf("%w: %s", ErrMemoryForbiddenContent, rejectedReason)
	}
	if strings.TrimSpace(clean) == "" {
		return nil, ErrEmptyContent
	}

	s.mu.RLock()
	var existingMeta MemoryItem
	exists := false
	if s.memories[wsID] != nil {
		if sm := s.memories[wsID][memoryID]; sm != nil {
			existingMeta = cloneMemoryItem(sm.Meta)
			exists = true
		}
	}
	s.mu.RUnlock()
	if !exists {
		return nil, ErrMemoryNotFound
	}

	origProv := existingMeta.Provenance
	if !origProv.Valid() {
		origProv = manifest.ProvenanceExternal
	}

	subject, subjectLabel, dataClass := classifyMemory(rawTrimmed, clean, existingMeta.Subject, existingMeta.SubjectLabel, "")
	now := s.clock().UTC()

	// F-909 MUST NOT: never mutate external -> owner in place; create a NEW owner item & supersede original!
	if origProv == manifest.ProvenanceExternal {
		newMemID := newID("mem")
		usage := existingMeta.Usage
		if usage == "" || subject == "third_party" {
			usage = MemUsageReference
		}
		ttl := computeMemoryTTL(manifest.ProvenanceOwner, dataClass)
		ct, wrapped, keyVer, keyScope, dek, table, scope, err := s.encryptMemoryBody(ctx, wsID, newMemID, dataClass, clean)
		if err != nil {
			return nil, err
		}

		confirmedAt := now
		primaryConn, allConns := normalizeConnIDs(existingMeta.SourceConnectionID, existingMeta.SourceConnectionIDs)
		newMeta := MemoryItem{
			ID:                     newMemID,
			WorkspaceID:            wsID,
			AgentID:                existingMeta.AgentID,
			AgentName:              existingMeta.AgentName,
			Provenance:             manifest.ProvenanceOwner,
			Usage:                  usage,
			Status:                 MemStatusActive,
			Subject:                subject,
			SubjectLabel:           subjectLabel,
			DataClass:              dataClass,
			SourceConnectionID:     primaryConn,
			SourceConnectionIDs:    allConns,
			SourceDetail:           existingMeta.SourceDetail,
			ConnectionDisconnected: existingMeta.ConnectionDisconnected,
			OriginDocIDs:           cloneStrings(existingMeta.OriginDocIDs),
			OriginRefIDs:           cloneStrings(existingMeta.OriginRefIDs),
			RunID:                  existingMeta.RunID,
			StepID:                 existingMeta.StepID,
			ConfirmedByOwner:       true,
			ConfirmedAt:            &confirmedAt,
			ReplacesID:             existingMeta.ID,
			Pinned:                 existingMeta.Pinned,
			Suspicion:              false,
			KeyScope:               keyScope,
			ExpiresAt:              now.Add(ttl),
			CreatedAt:              now,
			UpdatedAt:              now,
		}

		s.mu.Lock()
		if s.memories[wsID] == nil || s.memories[wsID][memoryID] == nil {
			s.mu.Unlock()
			return nil, ErrMemoryNotFound
		}
		s.memories[wsID][memoryID].Meta.Status = MemStatusSuperseded
		s.memories[wsID][memoryID].Meta.UpdatedAt = now
		s.memories[wsID][newMemID] = &StoredMemory{
			Meta:           cloneMemoryItem(newMeta),
			WrappedDEK:     wrapped,
			KeyVersion:     keyVer,
			CiphertextBody: ct,
		}
		activeVer := s.activeIndexVersionLocked(wsID)
		s.bumpIndexStateLocked(wsID)
		s.mu.Unlock()

		s.index.DeleteByDocument(ctx, wsID, memoryID)
		chunkTable, chunkScope := "app.knowledge_chunk", "workspace"
		if keyScope == rpc.KeyScopeDC3Field {
			chunkTable, chunkScope = table, scope
		}
		_, _ = s.upsertMemoryChunks(ctx, newMeta, clean, activeVer, dek, wrapped, keyVer, chunkTable, chunkScope)

		ret := cloneMemoryItem(newMeta)
		ret.Content = clean
		ret.ExpiringSoon = computeExpiringSoon(ret.ExpiresAt, now)
		return &ret, nil
	}

	// Existing item is owner/model -> re-encrypt in place under matching scope key.
	ttl := computeMemoryTTL(origProv, dataClass)
	ct, wrapped, keyVer, keyScope, dek, table, scope, err := s.encryptMemoryBody(ctx, wsID, memoryID, dataClass, clean)
	if err != nil {
		return nil, err
	}

	updatedMeta := cloneMemoryItem(existingMeta)
	updatedMeta.Provenance = origProv
	updatedMeta.Subject = subject
	updatedMeta.SubjectLabel = subjectLabel
	updatedMeta.DataClass = dataClass
	if subject == "third_party" {
		updatedMeta.Usage = MemUsageReference
	} else if updatedMeta.Usage == "" {
		updatedMeta.Usage = MemUsageReference
	}
	if updatedMeta.Status == "" {
		updatedMeta.Status = MemStatusActive
	}
	updatedMeta.KeyScope = keyScope
	updatedMeta.ExpiresAt = now.Add(ttl)
	updatedMeta.UpdatedAt = now
	updatedMeta.Content = "" // never store plaintext content in Meta at rest

	s.mu.Lock()
	if s.memories[wsID] == nil || s.memories[wsID][memoryID] == nil {
		s.mu.Unlock()
		return nil, ErrMemoryNotFound
	}
	s.memories[wsID][memoryID] = &StoredMemory{
		Meta:           cloneMemoryItem(updatedMeta),
		WrappedDEK:     wrapped,
		KeyVersion:     keyVer,
		CiphertextBody: ct,
	}
	activeVer := s.activeIndexVersionLocked(wsID)
	s.bumpIndexStateLocked(wsID)
	s.mu.Unlock()

	s.index.DeleteByDocument(ctx, wsID, memoryID)
	if effectiveMemStatus(updatedMeta) == MemStatusActive {
		chunkTable, chunkScope := "app.knowledge_chunk", "workspace"
		if keyScope == rpc.KeyScopeDC3Field {
			chunkTable, chunkScope = table, scope
		}
		_, _ = s.upsertMemoryChunks(ctx, updatedMeta, clean, activeVer, dek, wrapped, keyVer, chunkTable, chunkScope)
	}

	ret := cloneMemoryItem(updatedMeta)
	ret.Content = clean
	ret.ExpiringSoon = computeExpiringSoon(ret.ExpiresAt, now)
	return &ret, nil
}

// ExtendMemory implements F-909 "계속 기억": recalculates ExpiresAt from now using OD-67 TTL rules
// and optionally marks the item as Pinned.
func (s *Service) ExtendMemory(ctx context.Context, wsID, memID string, pin bool) (*MemoryItem, error) {
	now := s.clock().UTC()
	s.mu.Lock()
	sm := s.memories[wsID][memID]
	if sm == nil {
		s.mu.Unlock()
		return nil, ErrMemoryNotFound
	}
	prov := sm.Meta.Provenance
	if !prov.Valid() {
		prov = manifest.ProvenanceExternal
	}
	ttl := computeMemoryTTL(prov, sm.Meta.DataClass)
	sm.Meta.ExpiresAt = now.Add(ttl)
	sm.Meta.Pinned = pin
	sm.Meta.UpdatedAt = now
	s.mu.Unlock()

	return s.GetMemory(ctx, wsID, memID)
}

// SetMemoryHold toggles a memory item between "held" and "active" (F-909).
// Held memories are immediately evicted from VectorIndex and excluded from Context retrieval;
// un-holding restores active status and re-indexes the memory chunks.
func (s *Service) SetMemoryHold(wsID, memID string, hold bool) error {
	now := s.clock().UTC()
	s.mu.Lock()
	sm := s.memories[wsID][memID]
	if sm == nil {
		s.mu.Unlock()
		return ErrMemoryNotFound
	}
	if hold {
		sm.Meta.Status = MemStatusHeld
	} else {
		sm.Meta.Status = MemStatusActive
	}
	sm.Meta.UpdatedAt = now
	cp := cloneStoredMemory(sm)
	activeVer := s.activeIndexVersionLocked(wsID)
	s.bumpIndexStateLocked(wsID)
	s.mu.Unlock()

	ctx := context.Background()
	if hold {
		s.index.DeleteByDocument(ctx, wsID, memID)
		return nil
	}

	// Re-index when restored to active.
	var wsDEK, c3DEK, dek, wrapped []byte
	var keyVer int
	var err error
	table, scope := "app.knowledge_chunk", "workspace"
	if cp.Meta.KeyScope == rpc.KeyScopeDC3Field {
		c3DEK, wrapped, keyVer, err = s.workspaceC3DEK(ctx, wsID)
		dek = c3DEK
		table, scope = "app.c3_side_value", "dc3_field"
	} else {
		wsDEK, wrapped, keyVer, err = s.workspaceDEK(ctx, wsID)
		dek = wsDEK
	}
	if err == nil {
		if content, decErr := s.decryptMemoryBody(cp, wsID, wsDEK, c3DEK); decErr == nil {
			s.index.DeleteByDocument(ctx, wsID, memID)
			_, _ = s.upsertMemoryChunks(ctx, cp.Meta, content, activeVer, dek, wrapped, keyVer, table, scope)
		}
	}
	return nil
}

// DeleteMemory immediately physically deletes a single memory item and evicts its chunks (F-913 UI Forget).
func (s *Service) DeleteMemory(wsID, memoryID string) error {
	s.mu.Lock()
	if s.memories[wsID] == nil || s.memories[wsID][memoryID] == nil {
		s.mu.Unlock()
		return ErrMemoryNotFound
	}
	delete(s.memories[wsID], memoryID)
	s.bumpIndexStateLocked(wsID)
	s.mu.Unlock()

	s.index.DeleteByDocument(context.Background(), wsID, memoryID)
	return nil
}

// DeleteByAgent deletes all memories and conversation summaries belonging to agentID (F-103 / F-912 cascade delete).
func (s *Service) DeleteByAgent(wsID, agentID string) []string {
	s.mu.Lock()
	var deleted []string
	for id, sm := range s.memories[wsID] {
		if sm != nil && sm.Meta.AgentID == agentID {
			delete(s.memories[wsID], id)
			deleted = append(deleted, id)
		}
	}
	for convID, ss := range s.summaries[wsID] {
		if ss != nil && ss.AgentID == agentID {
			delete(s.summaries[wsID], convID)
		}
	}
	if len(deleted) > 0 {
		s.bumpIndexStateLocked(wsID)
	}
	s.mu.Unlock()

	ctx := context.Background()
	for _, id := range deleted {
		s.index.DeleteByDocument(ctx, wsID, id)
	}
	return deleted
}

// DeleteByConnection deletes all memories sourced from connID (checking both SourceConnectionID
// and SourceConnectionIDs per F-912/OD-52) and evicts their vector chunks.
func (s *Service) DeleteByConnection(wsID, connID string) []string {
	if strings.TrimSpace(connID) == "" {
		return nil
	}
	s.mu.Lock()
	var deleted []string
	for id, sm := range s.memories[wsID] {
		if sm != nil && memoryHasConnection(sm.Meta, connID) {
			delete(s.memories[wsID], id)
			deleted = append(deleted, id)
		}
	}
	if len(deleted) > 0 {
		s.bumpIndexStateLocked(wsID)
	}
	s.mu.Unlock()

	ctx := context.Background()
	for _, id := range deleted {
		s.index.DeleteByDocument(ctx, wsID, id)
	}
	return deleted
}

// DeleteMemoriesBySubject physically deletes every memory in wsID with matching SubjectLabel
// ("이 사람에 대한 기억 모두 지우기", F-914 AC-914-3) and evicts their vector chunks.
func (s *Service) DeleteMemoriesBySubject(wsID, subjectLabel string) []string {
	target := strings.TrimSpace(subjectLabel)
	if target == "" {
		return nil
	}
	s.mu.Lock()
	var deleted []string
	for id, sm := range s.memories[wsID] {
		if sm != nil && strings.EqualFold(strings.TrimSpace(sm.Meta.SubjectLabel), target) {
			delete(s.memories[wsID], id)
			deleted = append(deleted, id)
		}
	}
	if len(deleted) > 0 {
		s.bumpIndexStateLocked(wsID)
	}
	s.mu.Unlock()

	ctx := context.Background()
	for _, id := range deleted {
		s.index.DeleteByDocument(ctx, wsID, id)
	}
	return deleted
}

// MarkConnectionMemoriesDisconnected marks all memories referencing connID with ConnectionDisconnected = true
// when the user opts to keep them on external service disconnect (F-912 step 9 / OD-52).
func (s *Service) MarkConnectionMemoriesDisconnected(wsID, connID string) int {
	connID = strings.TrimSpace(connID)
	if connID == "" {
		return 0
	}
	now := s.clock().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	updated := 0
	for _, sm := range s.memories[wsID] {
		if sm != nil && memoryHasConnection(sm.Meta, connID) {
			sm.Meta.ConnectionDisconnected = true
			sm.Meta.UpdatedAt = now
			updated++
		}
	}
	return updated
}

// DisconnectPreview counts all documents, chunks, memories (with confirmed & third-party breakdown),
// and conversation summaries tied to connID without mutating state (F-912 / OD-52 / OD-71).
func (s *Service) DisconnectPreview(wsID, connID string) DisconnectPreviewResult {
	res := DisconnectPreviewResult{ConnectionID: connID}
	connID = strings.TrimSpace(connID)
	if connID == "" {
		return res
	}

	s.mu.RLock()
	docIDSet := make(map[string]struct{})
	for id, d := range s.docs[wsID] {
		if d != nil && d.ConnectionID == connID {
			res.DocumentCount++
			res.DocumentIDs = append(res.DocumentIDs, id)
			docIDSet[id] = struct{}{}
		}
	}
	memIDSet := make(map[string]struct{})
	for id, sm := range s.memories[wsID] {
		if sm != nil && memoryHasConnection(sm.Meta, connID) {
			res.MemoryCount++
			res.MemoryIDs = append(res.MemoryIDs, id)
			memIDSet[id] = struct{}{}
			if sm.Meta.ConfirmedByOwner {
				res.ConfirmedMemoryCount++
			}
			if sm.Meta.Subject == "third_party" {
				res.ThirdPartyMemoryCount++
			}
		}
	}
	for _, ss := range s.summaries[wsID] {
		if ss != nil && slices.Contains(ss.SourceConnectionIDs, connID) {
			res.SummaryCount++
			res.SummaryIDs = append(res.SummaryIDs, ss.ID)
		}
	}
	s.mu.RUnlock()

	if vIdx, ok := s.index.(VersionedVectorIndex); ok {
		for _, c := range vIdx.ChunksForWorkspace(wsID) {
			if _, isDoc := docIDSet[c.DocID]; isDoc || (c.SourceKind == ChunkSourceDocument && c.ConnectionID == connID) {
				res.DocumentChunkCount++
			} else if _, isMem := memIDSet[c.DocID]; isMem || (c.SourceKind == ChunkSourceMemory && c.ConnectionID == connID) {
				res.MemoryChunkCount++
			}
		}
	}

	sort.Strings(res.DocumentIDs)
	sort.Strings(res.MemoryIDs)
	sort.Strings(res.SummaryIDs)
	return res
}

// ListExpiredMemories returns expired memories (30d/180d, OD-67) without deleting them,
// so CP-13 routes each deletion through DeleteItem -> D-94.
func (s *Service) ListExpiredMemories(now time.Time) []DeletedMemRef {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var expired []DeletedMemRef
	for wsID, wsMap := range s.memories {
		for id, sm := range wsMap {
			if sm != nil && !sm.Meta.ExpiresAt.IsZero() && !now.Before(sm.Meta.ExpiresAt) {
				expired = append(expired, DeletedMemRef{WorkspaceID: wsID, MemoryID: id})
			}
		}
	}
	return expired
}

// PruneExpired physically removes expired memories (30d/180d, OD-67) and evicts their chunks.
func (s *Service) PruneExpired(now time.Time) []string {
	type delPair struct {
		wsID  string
		memID string
	}
	var pairs []delPair
	s.mu.Lock()
	for wsID, wsMap := range s.memories {
		changed := false
		for id, sm := range wsMap {
			if sm != nil && !sm.Meta.ExpiresAt.IsZero() && !now.Before(sm.Meta.ExpiresAt) {
				delete(wsMap, id)
				pairs = append(pairs, delPair{wsID: wsID, memID: id})
				changed = true
			}
		}
		if changed {
			s.bumpIndexStateLocked(wsID)
		}
	}
	s.mu.Unlock()

	ctx := context.Background()
	deleted := make([]string, 0, len(pairs))
	for _, p := range pairs {
		s.index.DeleteByDocument(ctx, p.wsID, p.memID)
		deleted = append(deleted, p.memID)
	}
	return deleted
}

// MatchMemoriesForForget finds memory IDs matching an F-913 forget request without deleting them,
// allowing core to delete each ID through CP-13 retention.DeleteItem -> D-94.
func (s *Service) MatchMemoriesForForget(ctx context.Context, wsID, agentID, rawMessage string) ([]string, error) {
	items, err := s.ListMemories(ctx, wsID, agentID)
	if err != nil {
		return nil, err
	}
	keywords := extractForgetKeywords(rawMessage)
	var toDelete []string
	if len(keywords) > 0 {
		for _, item := range items {
			lowContent := strings.ToLower(item.Content)
			lowLabel := strings.ToLower(item.SubjectLabel)
			for _, kw := range keywords {
				if strings.Contains(lowContent, kw) || (lowLabel != "" && strings.Contains(lowLabel, kw)) {
					toDelete = append(toDelete, item.ID)
					break
				}
			}
		}
	} else if len(items) > 0 {
		toDelete = append(toDelete, items[0].ID)
	}
	return toDelete, nil
}

// IsForgetRequest reports whether a chat message is a natural-language "잊어줘" / "forget" request (F-913).
func IsForgetRequest(msg string) bool {
	low := strings.ToLower(strings.TrimSpace(msg))
	if low == "" {
		return false
	}
	cues := []string{
		"잊어줘", "잊어 줘", "잊어버려", "기억 지워", "기억 삭제", "기억을 지워", "기억을 삭제",
		"forget this", "forget that", "forget it", "forget my", "please forget", "forget about",
	}
	for _, cue := range cues {
		if strings.Contains(low, cue) {
			return true
		}
	}
	return low == "forget"
}

// Forget executes a natural-language F-913 forget request, deleting matching memories
// when specific keywords are provided (returning deleted_count=0 if none match — NEVER
// wiping unrelated memories as a fallback), or deleting ONLY the single most recent
// memory when no specific keyword is given (e.g., "이거 잊어줘", "방금 거 잊어줘"),
// and returning an OD-69 receipt explaining that Run audit records remain.
func (s *Service) Forget(ctx context.Context, wsID, agentID, rawMessage string) (ForgetReceipt, error) {
	toDelete, err := s.MatchMemoriesForForget(ctx, wsID, agentID, rawMessage)
	if err != nil {
		return ForgetReceipt{}, err
	}

	if len(toDelete) > 0 {
		s.mu.Lock()
		wsMems := s.memories[wsID]
		for _, id := range toDelete {
			delete(wsMems, id)
		}
		s.bumpIndexStateLocked(wsID)
		s.mu.Unlock()

		for _, id := range toDelete {
			s.index.DeleteByDocument(ctx, wsID, id)
		}
	}

	return ForgetReceipt{
		DeletedIDs:     toDelete,
		DeletedCount:   len(toDelete),
		RetainedNotice: RetainedAuditNoticeKo,
	}, nil
}

// --- F-907 Sanitization & F-914 PII / Third-Party Classification Helpers ---

var (
	piiEmailRe = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
	piiPhoneRe = regexp.MustCompile(`\b01[016789]-?\d{3,4}-?\d{4}\b|\+\d{1,3}[- ]\d{2,4}[- ]\d{3,4}[- ]\d{4}`)
	piiRRNRe   = regexp.MustCompile(`\b\d{6}-[1-4]\d{6}\b`)
	piiCardRe  = regexp.MustCompile(`\b(?:\d{4}[-\s]?){3}\d{4}\b`)
	piiBankRe  = regexp.MustCompile(`\b\d{3,4}-\d{2,6}-\d{4,7}(?:-\d{1,3})?\b`)
	piiURLRe   = regexp.MustCompile(`(?i)https?://[^\s]+`)
	piiGPSRe   = regexp.MustCompile(`\b-?\d{1,2}\.\d{4,}\s*,\s*-?\d{1,3}\.\d{4,}\b`)

	// TH-61 placeholders to strip to static markers.
	placeholderPIIRe    = regexp.MustCompile(`\{\{\s*pii:([^}\s]+)\s*\}\}`)
	placeholderUpperRe  = regexp.MustCompile(`\{\{\s*PII_([A-Za-z0-9_\-]+)\s*\}\}`)
	placeholderSecretRe = regexp.MustCompile(`\{\{\s*(?:SECRET|secret)(?:_|:)([A-Za-z0-9_\-:]+)\s*\}\}`)

	// OD-48 ephemeral credentials (OTP / verification code / password-reset / magic-login links).
	od48OTPRe = regexp.MustCompile(`(?i)(?:인증\s*번호|인증\s*코드|보안\s*코드|일회용\s*(?:비밀번호|코드|인증)|확인\s*코드|\botp\b|one[- ]time[- ](?:code|password|passcode)|verification[- ]code|auth(?:entication)?[- ]code|2fa[- ]code|security[- ]code)\s*(?:는|은|가|:|=|is|입니다)?\s*[\[\(#]?\d{4,8}[\]\)]?`)
	od48LinkRe = regexp.MustCompile(`(?i)https?://[^\s]*(?:reset[-_]?password|password[-_]?reset|forgot[-_]?password|magic[-_]?link|magic[-_]?login|login[-_]?token|one[-_]?time[-_]?login|verify[-_]?login|signin[-_]?token|recovery[-_]?token|auth/magic|reset_token=|magic_token=|otp=)[^\s]*`)
	od48LinkPhraseRe = regexp.MustCompile(`(?i)(?:비밀번호\s*재설정|패스워드\s*재설정|로그인\s*링크|매직\s*링크|password\s*reset|magic\s*login|magic\s*link|login\s*link)`)

	// D-C4 secrets (API keys, cloud keys, private keys, inline password/secret assignments).
	dc4SecretPatterns = []*regexp.Regexp{
		regexp.MustCompile(`\bsk-(?:proj-|ant-)?[A-Za-z0-9_\-]{16,}\b`),
		regexp.MustCompile(`\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{12,}\b`),
		regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b`),
		regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}\b`),
		regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9\-]{10,}\b`),
		regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
		regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{25,}\b`),
		regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),
		regexp.MustCompile(`(?i)(?:api[_-]?key|secret[_-]?key|access[_-]?token|refresh[_-]?token|private[_-]?key|bearer\s+token|password|passwd|비밀번호|패스워드)\s*[:=]\s*[^\s]{6,}`),
	}

	// F-914 SubjectLabel extractors.
	koPrefixSubjectRe = regexp.MustCompile(`(?:친구|동료|고객|거래처|가족|배우자|상사|후배|선배|지인)\s+([가-힣]{2,5}|[A-Za-z][A-Za-z0-9_-]{1,20})`)
	koSuffixSubjectRe = regexp.MustCompile(`([가-힣]{1,4}|[A-Za-z][A-Za-z0-9_-]{1,20})\s*(팀장님|팀장|과장님|과장|부장님|부장|대리님|대리|대표님|대표|사장님|사장|씨|님)`)
	enPrefixSubjectRe = regexp.MustCompile(`(?i)\b(?:friend|colleague|coworker|manager|client|customer|spouse|wife|husband)\s+([A-Z][a-z]{1,20})\b`)
)

// SanitizeMemoryText enforces F-907 memory sanitization:
//   - Rejects OD-48 OTP / verification codes / password-reset / magic-login links and D-C4 secrets
//     (returning rejectedReason != "").
//   - Strips TH-61 cross-run placeholders ({{pii:...}}, {{PII_...}}, {{SECRET_...}}) and raw
//     RRN / credit card / bank account numbers to deterministic static Korean markers
//     ("[주민등록번호 가림]", "[카드번호 가림]", "[계좌번호 가림]", etc.).
func SanitizeMemoryText(text string) (clean string, rejectedReason string) {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return "", "empty_content"
	}

	// 1. Reject OD-48 OTP / password-reset / magic-login links.
	if od48OTPRe.MatchString(trimmed) {
		return "", "od48_otp_code"
	}
	if od48LinkRe.MatchString(trimmed) {
		return "", "od48_ephemeral_login_or_reset_link"
	}
	if piiURLRe.MatchString(trimmed) && od48LinkPhraseRe.MatchString(trimmed) {
		return "", "od48_ephemeral_login_or_reset_link"
	}

	// 2. Reject D-C4 secrets.
	for _, pat := range dc4SecretPatterns {
		if pat.MatchString(trimmed) {
			return "", "d_c4_secret"
		}
	}

	// 3. Strip {{pii:...}}, {{PII_...}}, {{SECRET_...}} placeholders to static markers (TH-61).
	out := placeholderPIIRe.ReplaceAllStringFunc(trimmed, func(m string) string {
		sub := placeholderPIIRe.FindStringSubmatch(m)
		if len(sub) < 2 {
			return "[개인정보 가림]"
		}
		return staticMarkerForPlaceholder(sub[1])
	})
	out = placeholderUpperRe.ReplaceAllStringFunc(out, func(m string) string {
		sub := placeholderUpperRe.FindStringSubmatch(m)
		if len(sub) < 2 {
			return "[개인정보 가림]"
		}
		return staticMarkerForPlaceholder(sub[1])
	})
	out = placeholderSecretRe.ReplaceAllString(out, "[비밀정보 가림]")

	// 4. Strip raw RRN, credit card, and bank account numbers to static markers (SR-65 / OD-108).
	out = piiRRNRe.ReplaceAllString(out, "[주민등록번호 가림]")
	out = piiCardRe.ReplaceAllString(out, "[카드번호 가림]")
	out = piiBankRe.ReplaceAllStringFunc(out, func(m string) string {
		// Do not misclassify Korean mobile phone numbers (010/011/016/017/018/019-xxxx-xxxx) as bank accounts.
		if piiPhoneRe.MatchString(m) {
			return m
		}
		return "[계좌번호 가림]"
	})

	return strings.TrimSpace(out), ""
}

func staticMarkerForPlaceholder(kind string) string {
	low := strings.ToLower(kind)
	switch {
	case strings.Contains(low, "rrn") || strings.Contains(low, "resident") || strings.Contains(low, "ssn"):
		return "[주민등록번호 가림]"
	case strings.Contains(low, "card"):
		return "[카드번호 가림]"
	case strings.Contains(low, "bank") || strings.Contains(low, "acct") || strings.Contains(low, "account"):
		return "[계좌번호 가림]"
	case strings.Contains(low, "phone") || strings.Contains(low, "tel") || strings.Contains(low, "mobile"):
		return "[전화번호 가림]"
	case strings.Contains(low, "email") || strings.Contains(low, "mail"):
		return "[이메일 가림]"
	case strings.Contains(low, "secret") || strings.Contains(low, "token") || strings.Contains(low, "key"):
		return "[비밀정보 가림]"
	default:
		return "[개인정보 가림]"
	}
}

func containsSensitivePII(s string) bool {
	return piiRRNRe.MatchString(s) ||
		piiPhoneRe.MatchString(s) ||
		piiCardRe.MatchString(s) ||
		containsBankAccount(s) ||
		strings.Contains(s, "[주민등록번호 가림]") ||
		strings.Contains(s, "[카드번호 가림]") ||
		strings.Contains(s, "[계좌번호 가림]")
}

func containsBankAccount(s string) bool {
	for _, m := range piiBankRe.FindAllString(s, -1) {
		if !piiPhoneRe.MatchString(m) {
			return true
		}
	}
	return false
}

func hasC3PersonalAttribute(s string) bool {
	if containsSensitivePII(s) || piiGPSRe.MatchString(s) {
		return true
	}
	low := strings.ToLower(s)
	c3Cues := []string{
		// Health / Allergy
		"알레르기", "알러지", "병원", "질환", "질병", "건강", "지병", "수술", "진단", "처방",
		"당뇨", "고혈압", "천식", "암", "우울증", "임신", "치료", "약물", "복용", "의원", "클리닉",
		"allergy", "allergic", "hospital", "disease", "diagnosis", "medical", "health",
		"diabetes", "asthma", "medication", "prescription", "illness",
		// Religion / Belief / Political
		"종교", "신념", "기독교", "천주교", "불교", "이슬람", "개신교", "교회", "성당", "사찰", "정당", "정치",
		"religion", "belief", "christian", "catholic", "buddhist", "muslim", "church", "political",
		// Precise location / Home address
		"위도", "경도", "좌표", "집 주소", "자택 주소", "거주지", "상세 주소", "아파트", "도로명", "번지",
		"home address", "street address",
		// Direct sensitive contact/ID cues
		"연락처", "전화번호", "휴대폰", "핸드폰", "주민번호", "주민등록번호", "phone", "mobile",
	}
	for _, c := range c3Cues {
		if strings.Contains(low, c) {
			return true
		}
	}
	return false
}

func hasGeneralPersonalAttribute(s string) bool {
	if hasC3PersonalAttribute(s) || piiEmailRe.MatchString(s) {
		return true
	}
	low := strings.ToLower(s)
	c2Cues := []string{
		"이메일", "주소", "위치", "생일", "생년월일", "기념일", "직장", "회사", "학교", "전공",
		"취미", "좋아", "선호", "싫어", "출신", "나이", "연령",
		"email", "address", "location", "birthday", "likes", "prefers", "hobby", "works at", "company",
	}
	for _, c := range c2Cues {
		if strings.Contains(low, c) {
			return true
		}
	}
	return false
}

func isExcludedHonorificBase(base string) bool {
	switch strings.TrimSpace(base) {
	case "", "아", "글", "사용자", "본인", "나", "저", "에이전트", "비서", "관리자":
		return true
	default:
		return false
	}
}

func hasThirdPartyCue(s string) bool {
	low := strings.ToLower(s)
	cues := []string{
		"친구", "동료", "팀장", "과장", "부장", "대리", "대표", "사장", "상사", "후배", "선배",
		"고객", "거래처", "가족", "어머니", "엄마", "아버지", "아빠", "배우자", "아내", "남편",
		"동생", "형", "누나", "오빠", "언니", "아들", "딸", "지인",
		"friend", "colleague", "coworker", "manager", "client", "customer",
		"family", "mother", "mom", "father", "dad", "spouse", "wife", "husband",
	}
	for _, c := range cues {
		if strings.Contains(low, c) {
			return true
		}
	}
	// Suffix honorifics ("김철수 씨", "민수님") checked via regex, excluding self/generic words.
	for _, m := range koSuffixSubjectRe.FindAllStringSubmatch(s, -1) {
		if len(m) >= 3 && !isExcludedHonorificBase(m[1]) {
			return true
		}
	}
	return false
}

func looksLikeThirdPartyPII(s string) bool {
	return hasThirdPartyCue(s) && hasGeneralPersonalAttribute(s)
}

func extractSubjectLabel(s string) string {
	// 1. Prefix relationship cue + name (e.g. "친구 민수는 땅콩 알레르기가 있어" -> "민수").
	if m := koPrefixSubjectRe.FindStringSubmatch(s); len(m) >= 2 {
		if lbl := stripKoreanParticle(m[1]); lbl != "" {
			return lbl
		}
	}
	// 2. Name + title/honorific suffix (e.g. "김철수 팀장님 연락처는..." -> "김철수", "김 과장" -> "김 과장").
	for _, m := range koSuffixSubjectRe.FindAllStringSubmatch(s, -1) {
		if len(m) >= 3 && !isExcludedHonorificBase(m[1]) {
			name := strings.TrimSpace(m[1])
			title := strings.TrimSpace(m[2])
			if len([]rune(name)) == 1 && title != "씨" && title != "님" {
				return name + " " + title
			}
			return name
		}
	}
	// 3. English prefix cue + proper name (e.g. "friend Bob has peanut allergy" -> "Bob").
	if m := enPrefixSubjectRe.FindStringSubmatch(s); len(m) >= 2 {
		return strings.TrimSpace(m[1])
	}
	// 4. Family role fallback when no personal name is present.
	familyRoles := []string{"어머니", "엄마", "아버지", "아빠", "배우자", "아내", "남편", "아들", "딸", "동생"}
	for _, role := range familyRoles {
		if strings.Contains(s, role) {
			return role
		}
	}
	return ""
}

func stripKoreanParticle(tok string) string {
	tok = strings.TrimSpace(tok)
	runes := []rune(tok)
	if len(runes) <= 2 {
		return tok
	}
	// Two-char particles first.
	twoChar := []string{"에게", "한테", "께서", "부터", "까지"}
	for _, p := range twoChar {
		if strings.HasSuffix(tok, p) && len([]rune(strings.TrimSuffix(tok, p))) >= 2 {
			return strings.TrimSuffix(tok, p)
		}
	}
	// One-char particles.
	oneChar := []string{"은", "는", "이", "가", "의", "을", "를", "도", "씨", "님"}
	for _, p := range oneChar {
		if strings.HasSuffix(tok, p) && len([]rune(strings.TrimSuffix(tok, p))) >= 2 {
			return strings.TrimSuffix(tok, p)
		}
	}
	return tok
}

func classifyMemory(rawText, cleanText, subjectHint, labelHint string, requestedClass manifest.DataClass) (subject, subjectLabel string, dataClass manifest.DataClass) {
	subject = strings.TrimSpace(subjectHint)
	if subject == "" {
		subject = "self"
	}
	subjectLabel = strings.TrimSpace(labelHint)
	if subjectLabel != "" {
		subject = "third_party"
	}

	if subject != "third_party" && (looksLikeThirdPartyPII(rawText) || looksLikeThirdPartyPII(cleanText)) {
		subject = "third_party"
	}
	if subject == "third_party" && subjectLabel == "" {
		subjectLabel = extractSubjectLabel(rawText)
		if subjectLabel == "" {
			subjectLabel = extractSubjectLabel(cleanText)
		}
	}

	// Minimum DataClass for memories is D-C2 (F-907 step 7 & F-914 step 3).
	dataClass = manifest.DataClassC2
	if requestedClass.Valid() && requestedClass != manifest.DataClassC4 {
		dataClass = maxDataClass(dataClass, requestedClass)
	}
	if hasC3PersonalAttribute(rawText) || hasC3PersonalAttribute(cleanText) {
		dataClass = manifest.DataClassC3
	}
	return subject, subjectLabel, dataClass
}

// isPreferenceEligible enforces F-915 deterministic format rules for "preference" usage:
// no URL, email, phone, card, bank, RRN, or GPS coordinates.
func isPreferenceEligible(rawText, cleanText string) bool {
	if piiURLRe.MatchString(rawText) || piiEmailRe.MatchString(rawText) || piiPhoneRe.MatchString(rawText) ||
		containsSensitivePII(rawText) || containsSensitivePII(cleanText) || piiGPSRe.MatchString(rawText) {
		return false
	}
	return true
}

func shouldAutoRemember(s string) bool {
	low := strings.ToLower(s)
	cues := []string{
		"기억해", "메모해", "좋아해", "선호", "내 이름", "연락처", "이메일", "매주", "매일", "항상",
		"remember", "prefer", "my name", "always", "favorite", "contact", "email", "phone",
	}
	for _, c := range cues {
		if strings.Contains(low, c) {
			return true
		}
	}
	return false
}

func extractForgetKeywords(msg string) []string {
	low := strings.ToLower(msg)
	stopWords := map[string]bool{
		"이거": true, "이것": true, "방금": true, "그거": true, "그것": true, "저거": true, "말한": true, "내용": true,
		"기억": true, "기억을": true, "기억해": true, "잊어줘": true, "잊어": true, "줘": true, "좀": true, "제발": true,
		"잊어버려": true, "지워": true, "지워줘": true, "삭제": true, "삭제해": true, "전부": true, "모두": true,
		"관련": true, "대한": true, "지난번에": true, "지난번": true, "아까": true,
		"forget": true, "this": true, "that": true, "it": true, "my": true, "please": true, "about": true, "all": true,
		"just": true, "last": true, "recent": true,
	}
	var out []string
	seen := make(map[string]struct{})
	for _, tok := range tokenize(low) {
		if len([]rune(tok)) >= 2 && !stopWords[tok] {
			if _, dup := seen[tok]; !dup {
				seen[tok] = struct{}{}
				out = append(out, tok)
			}
		}
	}
	return out
}

func uniqueTokens(s string) []string {
	raw := tokenize(s)
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, t := range raw {
		if _, dup := seen[t]; dup {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	return out
}
