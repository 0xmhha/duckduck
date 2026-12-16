// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/lib/envelope"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

// StoredSummary holds an at-rest encrypted prior conversation summary (E-107, F-911).
type StoredSummary struct {
	ID                  string              `json:"id"`
	WorkspaceID         string              `json:"workspace_id"`
	AgentID             string              `json:"agent_id"`
	ConversationID      string              `json:"conversation_id"`
	CoveredMessageIDs   []string            `json:"covered_message_ids,omitempty"`
	Provenance          manifest.Provenance `json:"provenance"`
	DataClass           manifest.DataClass  `json:"data_class"`
	SourceConnectionIDs []string            `json:"source_connection_ids,omitempty"`
	KeyScope            rpc.KeyScope        `json:"key_scope,omitempty"`
	WrappedDEK          []byte              `json:"wrapped_dek,omitempty"`
	KeyVersion          int                 `json:"key_version,omitempty"`
	ExpiresAt           time.Time           `json:"expires_at"`
	CreatedAt           time.Time           `json:"created_at"`
	UpdatedAt           time.Time           `json:"updated_at,omitempty"`
	Ciphertext          []byte              `json:"ciphertext"`
}

// ConversationSummary is the decrypted view of an E-107 prior conversation summary (F-911).
type ConversationSummary struct {
	ID                  string              `json:"id"`
	WorkspaceID         string              `json:"workspace_id"`
	AgentID             string              `json:"agent_id"`
	ConversationID      string              `json:"conversation_id"`
	Text                string              `json:"text"`
	CoveredMessageIDs   []string            `json:"covered_message_ids,omitempty"`
	Provenance          manifest.Provenance `json:"provenance"`
	DataClass           manifest.DataClass  `json:"data_class"`
	SourceConnectionIDs []string            `json:"source_connection_ids,omitempty"`
	KeyScope            rpc.KeyScope        `json:"key_scope,omitempty"`
	ExpiresAt           time.Time           `json:"expires_at"`
	CreatedAt           time.Time           `json:"created_at"`
	UpdatedAt           time.Time           `json:"updated_at,omitempty"`
}

// ForgetCandidate represents a single previewed memory or uploader-owned document matched by
// an F-913 forget request BEFORE user confirmation (0 deletions).
type ForgetCandidate struct {
	Kind         string              `json:"kind"` // "memory" | "document"
	ID           string              `json:"id"`
	Title        string              `json:"title,omitempty"`
	Preview      string              `json:"preview"`
	Provenance   manifest.Provenance `json:"provenance"`
	DataClass    manifest.DataClass  `json:"data_class"`
	SubjectLabel string              `json:"subject_label,omitempty"`
	CreatedAt    time.Time           `json:"created_at"`
}

// ForgetCandidateMatch holds all matched F-913 forget candidates for confirmation card rendering.
type ForgetCandidateMatch struct {
	Query            string            `json:"query"`
	Memories         []ForgetCandidate `json:"memories"`
	Documents        []ForgetCandidate `json:"documents"`
	TotalCount       int               `json:"total_count"`
	ExceedsCardLimit bool              `json:"exceeds_card_limit,omitempty"` // F-913 step 8: > 20 items
}

func cloneStoredSummary(ss *StoredSummary) *StoredSummary {
	if ss == nil {
		return nil
	}
	cp := *ss
	cp.CoveredMessageIDs = cloneStrings(ss.CoveredMessageIDs)
	cp.SourceConnectionIDs = cloneStrings(ss.SourceConnectionIDs)
	cp.WrappedDEK = append([]byte(nil), ss.WrappedDEK...)
	cp.Ciphertext = append([]byte(nil), ss.Ciphertext...)
	return &cp
}

// UpsertConversationSummary encrypts and stores (or updates) an E-107 prior conversation summary (F-911).
// Enforces F-908 fail-closed provenance, F-907 sanitization, OD-67/OD-109 30d D-C3/external expiry,
// and F-914 D-C3 key separation.
func (s *Service) UpsertConversationSummary(ctx context.Context, input ConversationSummary) (*ConversationSummary, error) {
	wsID := strings.TrimSpace(input.WorkspaceID)
	convID := strings.TrimSpace(input.ConversationID)
	if wsID == "" || convID == "" {
		return nil, errors.New("knowledge: workspace_id and conversation_id are required for summary")
	}
	rawText := strings.TrimSpace(input.Text)
	if rawText == "" {
		return nil, ErrEmptyContent
	}
	if input.DataClass == manifest.DataClassC4 {
		return nil, ErrMemoryForbiddenContent
	}

	// F-911: apply F-907 common rule 5 sanitization to summary text.
	clean, rejectedReason := SanitizeMemoryText(rawText)
	if rejectedReason != "" {
		return nil, fmt.Errorf("%w: %s", ErrMemoryForbiddenContent, rejectedReason)
	}
	if strings.TrimSpace(clean) == "" {
		return nil, ErrEmptyContent
	}

	// F-908 fail-closed provenance default.
	prov := input.Provenance
	if !prov.Valid() {
		prov = manifest.ProvenanceExternal
	}

	dc := manifest.DataClassC2
	if input.DataClass.Valid() {
		dc = maxDataClass(dc, input.DataClass)
	}
	if containsSensitivePII(rawText) || containsSensitivePII(clean) {
		dc = manifest.DataClassC3
	}

	now := s.clock().UTC()
	expiresAt := input.ExpiresAt
	if expiresAt.IsZero() {
		expiresAt = now.Add(computeMemoryTTL(prov, dc))
	}

	s.mu.RLock()
	existing := s.summaries[wsID][convID]
	var summaryID string
	var createdAt time.Time
	if existing != nil {
		summaryID = existing.ID
		createdAt = existing.CreatedAt
	}
	s.mu.RUnlock()

	if summaryID == "" {
		summaryID = strings.TrimSpace(input.ID)
		if summaryID == "" {
			summaryID = newID("sum")
		}
		createdAt = now
	}

	var ct, wrapped []byte
	var keyVer int
	var keyScope rpc.KeyScope
	var err error
	if dc == manifest.DataClassC3 {
		c3DEK, w, kv, keyErr := s.workspaceC3DEK(ctx, wsID)
		if keyErr != nil {
			return nil, keyErr
		}
		wrapped, keyVer = w, kv
		keyScope = rpc.KeyScopeDC3Field
		ct, err = envelope.EncryptBody("app.c3_side_value", "dc3_field", wsID, summaryID, c3DEK, map[string]string{"text": clean})
	} else {
		wsDEK, w, kv, keyErr := s.workspaceDEK(ctx, wsID)
		if keyErr != nil {
			return nil, keyErr
		}
		wrapped, keyVer = w, kv
		keyScope = rpc.KeyScopeWorkspace
		ct, err = envelope.EncryptBody("app.conversation_summary", "workspace", wsID, summaryID, wsDEK, map[string]string{"text": clean})
	}
	if err != nil {
		return nil, fmt.Errorf("knowledge: encrypt conversation summary: %w", err)
	}

	stored := &StoredSummary{
		ID:                  summaryID,
		WorkspaceID:         wsID,
		AgentID:             strings.TrimSpace(input.AgentID),
		ConversationID:      convID,
		CoveredMessageIDs:   dedupStrings(input.CoveredMessageIDs),
		Provenance:          prov,
		DataClass:           dc,
		SourceConnectionIDs: dedupStrings(input.SourceConnectionIDs),
		KeyScope:            keyScope,
		WrappedDEK:          wrapped,
		KeyVersion:          keyVer,
		ExpiresAt:           expiresAt,
		CreatedAt:           createdAt,
		UpdatedAt:           now,
		Ciphertext:          ct,
	}

	s.mu.Lock()
	if s.summaries[wsID] == nil {
		s.summaries[wsID] = make(map[string]*StoredSummary)
	}
	s.summaries[wsID][convID] = stored
	s.mu.Unlock()

	return &ConversationSummary{
		ID:                  stored.ID,
		WorkspaceID:         stored.WorkspaceID,
		AgentID:             stored.AgentID,
		ConversationID:      stored.ConversationID,
		Text:                clean,
		CoveredMessageIDs:   cloneStrings(stored.CoveredMessageIDs),
		Provenance:          stored.Provenance,
		DataClass:           stored.DataClass,
		SourceConnectionIDs: cloneStrings(stored.SourceConnectionIDs),
		KeyScope:            stored.KeyScope,
		ExpiresAt:           stored.ExpiresAt,
		CreatedAt:           stored.CreatedAt,
		UpdatedAt:           stored.UpdatedAt,
	}, nil
}

// GetConversationSummary decrypts and returns the active, unexpired summary for (wsID, convID) (F-911).
// Returns (nil, false, nil) if none exists or if the summary has expired at read time.
func (s *Service) GetConversationSummary(ctx context.Context, wsID, convID string) (*ConversationSummary, bool, error) {
	now := s.clock().UTC()
	s.mu.RLock()
	ss := s.summaries[wsID][convID]
	if ss == nil {
		s.mu.RUnlock()
		return nil, false, nil
	}
	if !ss.ExpiresAt.IsZero() && !now.Before(ss.ExpiresAt) {
		s.mu.RUnlock()
		return nil, false, nil
	}
	cp := cloneStoredSummary(ss)
	s.mu.RUnlock()

	var body map[string]string
	var err error
	if cp.KeyScope == rpc.KeyScopeDC3Field {
		c3DEK, _, _, keyErr := s.workspaceC3DEK(ctx, wsID)
		if keyErr != nil {
			return nil, false, keyErr
		}
		err = envelope.DecryptBody("app.c3_side_value", "dc3_field", wsID, cp.ID, c3DEK, cp.Ciphertext, &body)
	} else {
		wsDEK, _, _, keyErr := s.workspaceDEK(ctx, wsID)
		if keyErr != nil {
			return nil, false, keyErr
		}
		err = envelope.DecryptBody("app.conversation_summary", "workspace", wsID, cp.ID, wsDEK, cp.Ciphertext, &body)
	}
	if err != nil {
		return nil, false, fmt.Errorf("knowledge: decrypt conversation summary: %w", err)
	}

	prov := cp.Provenance
	if !prov.Valid() {
		prov = manifest.ProvenanceExternal
	}
	return &ConversationSummary{
		ID:                  cp.ID,
		WorkspaceID:         cp.WorkspaceID,
		AgentID:             cp.AgentID,
		ConversationID:      cp.ConversationID,
		Text:                body["text"],
		CoveredMessageIDs:   cloneStrings(cp.CoveredMessageIDs),
		Provenance:          prov,
		DataClass:           cp.DataClass,
		SourceConnectionIDs: cloneStrings(cp.SourceConnectionIDs),
		KeyScope:            cp.KeyScope,
		ExpiresAt:           cp.ExpiresAt,
		CreatedAt:           cp.CreatedAt,
		UpdatedAt:           cp.UpdatedAt,
	}, true, nil
}

// InvalidateSummariesForMessages immediately deletes any conversation summary in wsID that
// covers at least one message in messageIDs (F-911 / SR-64 / OD-69 / OD-109).
func (s *Service) InvalidateSummariesForMessages(wsID string, messageIDs []string) []string {
	if len(messageIDs) == 0 {
		return nil
	}
	targets := make(map[string]struct{}, len(messageIDs))
	for _, id := range messageIDs {
		if t := strings.TrimSpace(id); t != "" {
			targets[t] = struct{}{}
		}
	}
	if len(targets) == 0 {
		return nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	var invalidated []string
	for convID, ss := range s.summaries[wsID] {
		if ss == nil {
			continue
		}
		hit := false
		for _, mid := range ss.CoveredMessageIDs {
			if _, ok := targets[mid]; ok {
				hit = true
				break
			}
		}
		if hit {
			invalidated = append(invalidated, ss.ID)
			delete(s.summaries[wsID], convID)
		}
	}
	sort.Strings(invalidated)
	return invalidated
}

// DeleteSummariesForConnection deletes every conversation summary in wsID referencing connID (F-911 / OD-52 / OD-71).
func (s *Service) DeleteSummariesForConnection(wsID, connID string) []string {
	connID = strings.TrimSpace(connID)
	if connID == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var deleted []string
	for convID, ss := range s.summaries[wsID] {
		if ss != nil && slices.Contains(ss.SourceConnectionIDs, connID) {
			deleted = append(deleted, ss.ID)
			delete(s.summaries[wsID], convID)
		}
	}
	sort.Strings(deleted)
	return deleted
}

// PruneExpiredSummaries physically deletes expired conversation summaries across all workspaces (F-911 / OD-67).
func (s *Service) PruneExpiredSummaries(now time.Time) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var deleted []string
	for _, wsMap := range s.summaries {
		for convID, ss := range wsMap {
			if ss != nil && !ss.ExpiresAt.IsZero() && !now.Before(ss.ExpiresAt) {
				deleted = append(deleted, ss.ID)
				delete(wsMap, convID)
			}
		}
	}
	sort.Strings(deleted)
	return deleted
}

// MatchForgetCandidates implements F-913 read-only candidate matching BEFORE confirmation card approval.
// It returns matched memories and uploader-owned documents (with safe previews) and performs ZERO deletions!
func (s *Service) MatchForgetCandidates(ctx context.Context, wsID, agentID, actorAccountID, query string) (ForgetCandidateMatch, error) {
	res := ForgetCandidateMatch{Query: query}
	wsID = strings.TrimSpace(wsID)
	actorAccountID = strings.TrimSpace(actorAccountID)
	if wsID == "" || actorAccountID == "" {
		return res, nil
	}

	keywords := extractForgetKeywords(query)

	// 1. Match unexpired, non-superseded memories for (wsID, agentID) — read-only.
	mems, err := s.ListMemories(ctx, wsID, agentID)
	if err != nil {
		return res, err
	}
	if len(keywords) > 0 {
		for _, m := range mems {
			lowContent := strings.ToLower(m.Content)
			lowLabel := strings.ToLower(m.SubjectLabel)
			matched := false
			for _, kw := range keywords {
				if strings.Contains(lowContent, kw) || (lowLabel != "" && strings.Contains(lowLabel, kw)) {
					matched = true
					break
				}
			}
			if matched {
				res.Memories = append(res.Memories, ForgetCandidate{
					Kind:         "memory",
					ID:           m.ID,
					Title:        m.AgentName,
					Preview:      makePreview(m.Content, 120),
					Provenance:   m.Provenance,
					DataClass:    m.DataClass,
					SubjectLabel: m.SubjectLabel,
					CreatedAt:    m.CreatedAt,
				})
			}
		}
	} else if len(mems) > 0 {
		// Generic forget ("이거 잊어줘"): preview ONLY the single most recent memory of this agent.
		m := mems[0]
		res.Memories = append(res.Memories, ForgetCandidate{
			Kind:         "memory",
			ID:           m.ID,
			Title:        m.AgentName,
			Preview:      makePreview(m.Content, 120),
			Provenance:   m.Provenance,
			DataClass:    m.DataClass,
			SubjectLabel: m.SubjectLabel,
			CreatedAt:    m.CreatedAt,
		})
	}

	// 2. Match uploader-owned documents in wsID (STRICTLY UploadedBy == actorAccountID) — read-only.
	// Only match documents when specific keywords are present so generic "이거 잊어줘" never proposes
	// deleting unrelated uploaded files.
	if len(keywords) > 0 {
		docs := s.ListDocuments(wsID)
		for _, d := range docs {
			if d.UploadedBy == "" || d.UploadedBy != actorAccountID {
				continue
			}
			lowName := strings.ToLower(d.Filename)
			extracted := ""
			if content, cErr := s.GetDocumentContent(ctx, wsID, d.ID); cErr == nil && content != nil {
				extracted = content.ExtractedText
			}
			lowText := strings.ToLower(extracted)
			matched := false
			for _, kw := range keywords {
				if strings.Contains(lowName, kw) || strings.Contains(lowText, kw) {
					matched = true
					break
				}
			}
			if matched {
				previewSrc := extracted
				if previewSrc == "" {
					previewSrc = d.Filename
				}
				res.Documents = append(res.Documents, ForgetCandidate{
					Kind:       "document",
					ID:         d.ID,
					Title:      d.Filename,
					Preview:    makePreview(previewSrc, 120),
					Provenance: d.Provenance,
					DataClass:  d.DataClass,
					CreatedAt:  d.CreatedAt,
				})
			}
		}
	}

	res.TotalCount = len(res.Memories) + len(res.Documents)
	res.ExceedsCardLimit = res.TotalCount > DefaultForgetCardMaxItem
	return res, nil
}
