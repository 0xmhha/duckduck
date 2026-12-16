// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/lib/envelope"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

// Document represents an uploaded workspace knowledge file (always external provenance, OD-68).
// Regular knowledge documents (Temporary == false) NEVER auto-expire (even D-C3, OD-144).
// Temporary chat attachments (Temporary == true) expire 24 hours after last reference (OD-162).
type Document struct {
	ID                string              `json:"id"`
	WorkspaceID       string              `json:"workspace_id"`
	Filename          string              `json:"filename"`
	SizeBytes         int                 `json:"size_bytes"`
	ChunkCount        int                 `json:"chunk_count"`
	Version           int                 `json:"version"`
	Provenance        manifest.Provenance `json:"provenance"` // ALWAYS "external" (OD-68)
	DataClass         manifest.DataClass  `json:"data_class"`
	Temporary         bool                `json:"temporary,omitempty"`       // OD-162 temporary chat attachment
	ConversationID    string              `json:"conversation_id,omitempty"` // F-821 chat attachment link
	ConnectionID      string              `json:"connection_id,omitempty"`   // OD-71 synced external connection source
	UploadedBy        string              `json:"uploaded_by,omitempty"`
	CollectionID      string              `json:"collection_id,omitempty"`
	AgentIDs          []string            `json:"agent_ids,omitempty"`
	ViewerAccountIDs  []string            `json:"viewer_account_ids,omitempty"`
	Status            string              `json:"status"` // active|held|quarantined|indexing|deleting
	HiddenSegments    []string            `json:"hidden_segments,omitempty"`
	InspectionSummary []string            `json:"inspection_summary,omitempty"`
	Suspicion         bool                `json:"suspicion,omitempty"`
	KeyScope          rpc.KeyScope        `json:"key_scope,omitempty"`
	CiphertextBody    []byte              `json:"ciphertext_body,omitempty"`
	LastUsedAt        time.Time           `json:"last_used_at,omitempty"`
	ExpiresAt         *time.Time          `json:"expires_at,omitempty"` // nil for regular D-12 docs (OD-144)
	CreatedAt         time.Time           `json:"created_at"`
	UpdatedAt         time.Time           `json:"updated_at,omitempty"`
}

type docBodyPayload struct {
	ExtractedText string `json:"extracted_text"`
}

// DocumentContent holds the decrypted extracted body plus inspection & lineage metadata (F-905).
type DocumentContent struct {
	Document           Document `json:"document"`
	ExtractedText      string   `json:"extracted_text"`
	HiddenSegments     []string `json:"hidden_segments,omitempty"`
	InspectionSummary  []string `json:"inspection_summary,omitempty"`
	DerivedMemoryCount int      `json:"derived_memory_count"`
}

// UploadOptions supplies optional correlation, visibility, inspection, and temporary-attachment attributes.
type UploadOptions struct {
	DocID             string
	Temporary         bool
	ConversationID    string
	ConnectionID      string
	UploadedBy        string
	CollectionID      string
	AgentIDs          []string
	ViewerAccountIDs  []string
	Status            string
	HiddenSegments    []string
	InspectionSummary []string
	DataClass         manifest.DataClass
	Suspicion         bool
}

// DeletedDocRef identifies a document scheduled for deletion through CP-13 Deletion Coordinator.
type DeletedDocRef struct {
	WorkspaceID    string
	DocID          string
	ConversationID string
}

func validDocStatus(st string) bool {
	switch st {
	case DocStatusActive, DocStatusHeld, DocStatusQuarantined, DocStatusIndexing, DocStatusDeleting:
		return true
	default:
		return false
	}
}

func effectiveDocStatus(d *Document) string {
	if d == nil || d.Status == "" {
		return DocStatusActive
	}
	return d.Status
}

func cloneDocument(d *Document) *Document {
	if d == nil {
		return nil
	}
	cp := *d
	cp.AgentIDs = cloneStrings(d.AgentIDs)
	cp.ViewerAccountIDs = cloneStrings(d.ViewerAccountIDs)
	cp.HiddenSegments = cloneStrings(d.HiddenSegments)
	cp.InspectionSummary = cloneStrings(d.InspectionSummary)
	cp.CiphertextBody = append([]byte(nil), d.CiphertextBody...)
	if d.ExpiresAt != nil {
		exp := *d.ExpiresAt
		cp.ExpiresAt = &exp
	}
	return &cp
}

// UploadDocument stores a regular knowledge document (never auto-expiring, OD-144) with mandatory
// external provenance (OD-68), encrypts its extracted body, splits it into chunks, encrypts each
// chunk, and indexes it in VectorIndex.
func (s *Service) UploadDocument(ctx context.Context, wsID, filename, content string) (*Document, error) {
	return s.UploadDocumentWithOptions(ctx, wsID, filename, content, UploadOptions{})
}

// UploadDocumentWithOptions stores a knowledge document or 24h temporary chat attachment (OD-162)
// with optional pre-assigned DocID, ConnectionID, bindings, and inspection metadata.
func (s *Service) UploadDocumentWithOptions(ctx context.Context, wsID, filename, content string, opts UploadOptions) (*Document, error) {
	return s.UploadDocumentDetailed(ctx, wsID, filename, content, opts)
}

// UploadDocumentDetailed stores a knowledge document with full F-901/F-905 metadata and encrypted
// extracted body. HiddenSegments are persisted separately and NEVER indexed into EncryptedChunks.
func (s *Service) UploadDocumentDetailed(ctx context.Context, wsID, filename, cleanText string, opts UploadOptions) (*Document, error) {
	trimmed := strings.TrimSpace(cleanText)
	if trimmed == "" {
		return nil, ErrEmptyContent
	}
	if strings.TrimSpace(filename) == "" {
		filename = "document.txt"
	}

	status := strings.TrimSpace(opts.Status)
	if status == "" {
		status = DocStatusActive
	}
	if !validDocStatus(status) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidDocStatus, status)
	}

	docID := strings.TrimSpace(opts.DocID)
	if docID == "" {
		docID = newID("doc")
	}

	dataClass := manifest.DataClassC1
	if opts.DataClass.Valid() {
		dataClass = opts.DataClass
	}
	if containsSensitivePII(trimmed) {
		dataClass = maxDataClass(dataClass, manifest.DataClassC3)
	}

	wsDEK, wsWrapped, wsKeyVer, err := s.workspaceDEK(ctx, wsID)
	if err != nil {
		return nil, err
	}

	// Encrypt extracted clean text body using D-C3 key separation when DataClass == D-C3.
	keyScope := rpc.KeyScopeWorkspace
	var bodyCT []byte
	if dataClass == manifest.DataClassC3 {
		c3DEK, _, _, c3Err := s.workspaceC3DEK(ctx, wsID)
		if c3Err != nil {
			return nil, c3Err
		}
		keyScope = rpc.KeyScopeDC3Field
		bodyCT, err = envelope.EncryptBody("app.c3_side_value", "dc3_field", wsID, docID, c3DEK, docBodyPayload{ExtractedText: trimmed})
	} else {
		bodyCT, err = envelope.EncryptBody("app.knowledge_document", "workspace", wsID, docID, wsDEK, docBodyPayload{ExtractedText: trimmed})
	}
	if err != nil {
		return nil, fmt.Errorf("knowledge: encrypt document body: %w", err)
	}

	now := s.clock().UTC()
	var expiresAt *time.Time
	if opts.Temporary {
		exp := now.Add(ExpiryTempAttachment)
		expiresAt = &exp
	}

	doc := &Document{
		ID:                docID,
		WorkspaceID:       wsID,
		Filename:          filename,
		SizeBytes:         len(cleanText),
		Version:           1,
		Provenance:        manifest.ProvenanceExternal, // ALWAYS external per OD-68
		DataClass:         dataClass,
		Temporary:         opts.Temporary,
		ConversationID:    strings.TrimSpace(opts.ConversationID),
		ConnectionID:      strings.TrimSpace(opts.ConnectionID),
		UploadedBy:        strings.TrimSpace(opts.UploadedBy),
		CollectionID:      strings.TrimSpace(opts.CollectionID),
		AgentIDs:          dedupStrings(opts.AgentIDs),
		ViewerAccountIDs:  dedupStrings(opts.ViewerAccountIDs),
		Status:            status,
		HiddenSegments:    cloneStrings(opts.HiddenSegments),
		InspectionSummary: cloneStrings(opts.InspectionSummary),
		Suspicion:         opts.Suspicion,
		KeyScope:          keyScope,
		CiphertextBody:    bodyCT,
		LastUsedAt:        now,
		ExpiresAt:         expiresAt,
		CreatedAt:         now,
		UpdatedAt:         now,
	}

	// F-901 MUST: HiddenSegments are NEVER indexed — only cleanText (trimmed) is chunked & indexed.
	activeVer := s.GetActiveIndexVersion(wsID)
	if status == DocStatusActive {
		chunkCount, idxErr := s.upsertDocumentChunks(ctx, doc, trimmed, activeVer, wsDEK, wsWrapped, wsKeyVer)
		if idxErr != nil {
			s.index.DeleteByDocument(ctx, wsID, docID)
			return nil, idxErr
		}
		doc.ChunkCount = chunkCount
	}

	s.mu.Lock()
	if s.docs[wsID] == nil {
		s.docs[wsID] = make(map[string]*Document)
	}
	s.docs[wsID][docID] = doc
	s.bumpIndexStateLocked(wsID)
	s.mu.Unlock()

	return cloneDocument(doc), nil
}

// GetDocument returns a document if it exists in wsID.
func (s *Service) GetDocument(wsID, docID string) (*Document, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.docs[wsID][docID]
	if !ok || d == nil {
		return nil, false
	}
	return cloneDocument(d), true
}

// GetDocumentContent decrypts the stored extracted body of (wsID, docID) and returns
// its HiddenSegments, InspectionSummary, and DerivedMemoryCount (F-905).
func (s *Service) GetDocumentContent(ctx context.Context, wsID, docID string) (*DocumentContent, error) {
	now := s.clock().UTC()
	s.mu.RLock()
	d := s.docs[wsID][docID]
	if d == nil {
		s.mu.RUnlock()
		return nil, ErrDocNotFound
	}
	docCopy := cloneDocument(d)
	derivedCount := 0
	for _, sm := range s.memories[wsID] {
		if sm == nil {
			continue
		}
		st := effectiveMemStatus(sm.Meta)
		if st == MemStatusSuperseded || st == MemStatusDeleting {
			continue
		}
		if !sm.Meta.ExpiresAt.IsZero() && !now.Before(sm.Meta.ExpiresAt) {
			continue
		}
		if slices.Contains(sm.Meta.OriginDocIDs, docID) {
			derivedCount++
		}
	}
	s.mu.RUnlock()

	var extracted string
	if len(docCopy.CiphertextBody) > 0 {
		var body docBodyPayload
		var err error
		if docCopy.KeyScope == rpc.KeyScopeDC3Field {
			c3DEK, _, _, keyErr := s.workspaceC3DEK(ctx, wsID)
			if keyErr != nil {
				return nil, keyErr
			}
			err = envelope.DecryptBody("app.c3_side_value", "dc3_field", wsID, docCopy.ID, c3DEK, docCopy.CiphertextBody, &body)
		} else {
			wsDEK, _, _, keyErr := s.workspaceDEK(ctx, wsID)
			if keyErr != nil {
				return nil, keyErr
			}
			err = envelope.DecryptBody("app.knowledge_document", "workspace", wsID, docCopy.ID, wsDEK, docCopy.CiphertextBody, &body)
		}
		if err != nil {
			return nil, fmt.Errorf("knowledge: decrypt document content: %w", err)
		}
		extracted = body.ExtractedText
	}

	return &DocumentContent{
		Document:           *docCopy,
		ExtractedText:      extracted,
		HiddenSegments:     cloneStrings(docCopy.HiddenSegments),
		InspectionSummary:  cloneStrings(docCopy.InspectionSummary),
		DerivedMemoryCount: derivedCount,
	}, nil
}

// ReplaceDocument replaces a document with a new inspected revision (F-905), bumping Version,
// re-encrypting the extracted body, evicting old chunks, indexing new chunks under the active
// IndexVersion (NEVER indexing hiddenSpans), and incrementing indexStateID.
func (s *Service) ReplaceDocument(
	ctx context.Context,
	wsID, docID, filename, cleanText string,
	hiddenSpans, inspectionSummary []string,
	dataClass manifest.DataClass,
	suspicion bool,
) (*Document, error) {
	trimmed := strings.TrimSpace(cleanText)
	if trimmed == "" {
		return nil, ErrEmptyContent
	}

	s.mu.RLock()
	existing := s.docs[wsID][docID]
	if existing == nil {
		s.mu.RUnlock()
		return nil, ErrDocNotFound
	}
	docCopy := cloneDocument(existing)
	activeVer := s.activeIndexVersionLocked(wsID)
	s.mu.RUnlock()

	if strings.TrimSpace(filename) != "" {
		docCopy.Filename = strings.TrimSpace(filename)
	}
	if !dataClass.Valid() {
		dataClass = manifest.DataClassC1
	}
	if containsSensitivePII(trimmed) {
		dataClass = maxDataClass(dataClass, manifest.DataClassC3)
	}

	wsDEK, wsWrapped, wsKeyVer, err := s.workspaceDEK(ctx, wsID)
	if err != nil {
		return nil, err
	}

	keyScope := rpc.KeyScopeWorkspace
	var bodyCT []byte
	if dataClass == manifest.DataClassC3 {
		c3DEK, _, _, c3Err := s.workspaceC3DEK(ctx, wsID)
		if c3Err != nil {
			return nil, c3Err
		}
		keyScope = rpc.KeyScopeDC3Field
		bodyCT, err = envelope.EncryptBody("app.c3_side_value", "dc3_field", wsID, docID, c3DEK, docBodyPayload{ExtractedText: trimmed})
	} else {
		bodyCT, err = envelope.EncryptBody("app.knowledge_document", "workspace", wsID, docID, wsDEK, docBodyPayload{ExtractedText: trimmed})
	}
	if err != nil {
		return nil, fmt.Errorf("knowledge: encrypt replaced document body: %w", err)
	}

	now := s.clock().UTC()
	if docCopy.Version <= 0 {
		docCopy.Version = 1
	}
	docCopy.Version++
	docCopy.SizeBytes = len(cleanText)
	docCopy.Provenance = manifest.ProvenanceExternal // OD-68
	docCopy.DataClass = dataClass
	docCopy.HiddenSegments = cloneStrings(hiddenSpans)
	docCopy.InspectionSummary = cloneStrings(inspectionSummary)
	docCopy.Suspicion = suspicion
	docCopy.KeyScope = keyScope
	docCopy.CiphertextBody = bodyCT
	docCopy.UpdatedAt = now

	// Evict old chunks and re-index cleanText ONLY under activeVer (if document is active).
	s.index.DeleteByDocument(ctx, wsID, docID)
	if effectiveDocStatus(docCopy) == DocStatusActive {
		chunkCount, idxErr := s.upsertDocumentChunks(ctx, docCopy, trimmed, activeVer, wsDEK, wsWrapped, wsKeyVer)
		if idxErr != nil {
			s.index.DeleteByDocument(ctx, wsID, docID)
			return nil, idxErr
		}
		docCopy.ChunkCount = chunkCount
	} else {
		docCopy.ChunkCount = 0
	}

	s.mu.Lock()
	if s.docs[wsID] == nil || s.docs[wsID][docID] == nil {
		s.mu.Unlock()
		return nil, ErrDocNotFound
	}
	s.docs[wsID][docID] = docCopy
	s.bumpIndexStateLocked(wsID)
	s.mu.Unlock()

	return cloneDocument(docCopy), nil
}

// UpdateDocumentMeta updates mutable metadata/visibility/status of a document (F-905).
// Passing nil for agentIDs or viewerAccountIDs preserves the existing slice; passing a non-nil
// empty slice clears it. Non-active statuses (held, quarantined, indexing, deleting) immediately
// evict chunks so they are excluded from all searches; restoring to active re-indexes from
// the encrypted extracted body.
func (s *Service) UpdateDocumentMeta(wsID, docID, filename string, agentIDs, viewerAccountIDs []string, status string) (*Document, error) {
	status = strings.TrimSpace(status)
	if status != "" && !validDocStatus(status) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidDocStatus, status)
	}

	s.mu.Lock()
	d := s.docs[wsID][docID]
	if d == nil {
		s.mu.Unlock()
		return nil, ErrDocNotFound
	}
	prevStatus := effectiveDocStatus(d)
	if strings.TrimSpace(filename) != "" {
		d.Filename = strings.TrimSpace(filename)
	}
	if agentIDs != nil {
		d.AgentIDs = dedupStrings(agentIDs)
	}
	if viewerAccountIDs != nil {
		d.ViewerAccountIDs = dedupStrings(viewerAccountIDs)
	}
	if status != "" {
		d.Status = status
	}
	newStatus := effectiveDocStatus(d)
	d.UpdatedAt = s.clock().UTC()
	docCopy := cloneDocument(d)
	activeVer := s.activeIndexVersionLocked(wsID)
	s.bumpIndexStateLocked(wsID)
	s.mu.Unlock()

	ctx := context.Background()
	if newStatus != DocStatusActive {
		// Evict chunks immediately so held/quarantined/deleting docs cannot appear in search.
		s.index.DeleteByDocument(ctx, wsID, docID)
		s.mu.Lock()
		if cur := s.docs[wsID][docID]; cur != nil {
			cur.ChunkCount = 0
			docCopy.ChunkCount = 0
		}
		s.mu.Unlock()
	} else if prevStatus != DocStatusActive && len(docCopy.CiphertextBody) > 0 {
		// Restored to active: re-index from encrypted extracted body.
		var body docBodyPayload
		var decErr error
		wsDEK, wsWrapped, wsKeyVer, keyErr := s.workspaceDEK(ctx, wsID)
		if keyErr == nil {
			if docCopy.KeyScope == rpc.KeyScopeDC3Field {
				if c3DEK, _, _, c3Err := s.workspaceC3DEK(ctx, wsID); c3Err == nil {
					decErr = envelope.DecryptBody("app.c3_side_value", "dc3_field", wsID, docCopy.ID, c3DEK, docCopy.CiphertextBody, &body)
				}
			} else {
				decErr = envelope.DecryptBody("app.knowledge_document", "workspace", wsID, docCopy.ID, wsDEK, docCopy.CiphertextBody, &body)
			}
			if decErr == nil && strings.TrimSpace(body.ExtractedText) != "" {
				s.index.DeleteByDocument(ctx, wsID, docID)
				if n, idxErr := s.upsertDocumentChunks(ctx, docCopy, body.ExtractedText, activeVer, wsDEK, wsWrapped, wsKeyVer); idxErr == nil {
					s.mu.Lock()
					if cur := s.docs[wsID][docID]; cur != nil {
						cur.ChunkCount = n
						docCopy.ChunkCount = n
					}
					s.mu.Unlock()
				}
			}
		}
	} else if vIdx, ok := s.index.(VersionedVectorIndex); ok {
		vIdx.UpdateDocumentChunksMeta(wsID, docID, docCopy.Filename, docCopy.AgentIDs, docCopy.ViewerAccountIDs)
	}

	return docCopy, nil
}

// UnbindAgentFromDocuments removes agentID from Document.AgentIDs across wsID WITHOUT deleting
// any document or collection (F-103 / F-912 / OD-162).
func (s *Service) UnbindAgentFromDocuments(wsID, agentID string) int {
	agentID = strings.TrimSpace(agentID)
	if agentID == "" {
		return 0
	}

	type updatedRef struct {
		docID    string
		filename string
		agents   []string
		viewers  []string
	}
	var updated []updatedRef

	s.mu.Lock()
	for id, d := range s.docs[wsID] {
		if d == nil || !slices.Contains(d.AgentIDs, agentID) {
			continue
		}
		kept := make([]string, 0, len(d.AgentIDs)-1)
		for _, a := range d.AgentIDs {
			if a != agentID {
				kept = append(kept, a)
			}
		}
		d.AgentIDs = kept
		d.UpdatedAt = s.clock().UTC()
		updated = append(updated, updatedRef{
			docID:    id,
			filename: d.Filename,
			agents:   cloneStrings(d.AgentIDs),
			viewers:  cloneStrings(d.ViewerAccountIDs),
		})
	}
	if len(updated) > 0 {
		s.bumpIndexStateLocked(wsID)
	}
	s.mu.Unlock()

	if vIdx, ok := s.index.(VersionedVectorIndex); ok {
		for _, u := range updated {
			vIdx.UpdateDocumentChunksMeta(wsID, u.docID, u.filename, u.agents, u.viewers)
		}
	}
	return len(updated)
}

// TouchTempAttachment extends a temporary chat attachment's expiry to now + 24h (OD-162).
func (s *Service) TouchTempAttachment(wsID, docID string) (*Document, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.docs[wsID][docID]
	if d == nil {
		return nil, ErrDocNotFound
	}
	now := s.clock().UTC()
	d.LastUsedAt = now
	if d.Temporary {
		exp := now.Add(ExpiryTempAttachment)
		d.ExpiresAt = &exp
	}
	return cloneDocument(d), nil
}

// PromoteTempAttachment converts a temporary chat attachment into a permanent knowledge document
// (Temporary = false, ExpiresAt = nil) per F-901 / OD-144.
func (s *Service) PromoteTempAttachment(wsID, docID string) (*Document, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := s.docs[wsID][docID]
	if d == nil {
		return nil, ErrDocNotFound
	}
	now := s.clock().UTC()
	d.Temporary = false
	d.ExpiresAt = nil
	d.UpdatedAt = now
	return cloneDocument(d), nil
}

// DeleteDocument immediately and physically removes a knowledge document and ALL its chunks from VectorIndex (QA-18).
func (s *Service) DeleteDocument(ctx context.Context, wsID, docID string) error {
	s.mu.Lock()
	wsDocs := s.docs[wsID]
	if wsDocs == nil || wsDocs[docID] == nil {
		s.mu.Unlock()
		return ErrDocNotFound
	}
	delete(wsDocs, docID)
	s.bumpIndexStateLocked(wsID)
	s.mu.Unlock()

	// Synchronous immediate index eviction so any follow-up search returns 0 hits (QA-18).
	s.index.DeleteByDocument(ctx, wsID, docID)
	return nil
}

// DeleteDocumentsByConnection removes synced knowledge documents & chunks sourced from connID (OD-71).
func (s *Service) DeleteDocumentsByConnection(ctx context.Context, wsID, connID string) []string {
	if strings.TrimSpace(connID) == "" {
		return nil
	}
	s.mu.Lock()
	var deleted []string
	for id, d := range s.docs[wsID] {
		if d != nil && d.ConnectionID == connID {
			delete(s.docs[wsID], id)
			deleted = append(deleted, id)
		}
	}
	if len(deleted) > 0 {
		s.bumpIndexStateLocked(wsID)
	}
	s.mu.Unlock()
	for _, id := range deleted {
		s.index.DeleteByDocument(ctx, wsID, id)
	}
	return deleted
}

// DeleteDerivedMemoriesForDoc physically deletes every memory in wsID derived from docID
// (OriginDocIDs contains docID) and evicts their vector chunks (F-905 default cascade).
func (s *Service) DeleteDerivedMemoriesForDoc(wsID, docID string) []string {
	if strings.TrimSpace(docID) == "" {
		return nil
	}
	s.mu.Lock()
	var deleted []string
	for id, sm := range s.memories[wsID] {
		if sm != nil && slices.Contains(sm.Meta.OriginDocIDs, docID) {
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

// MarkDerivedMemoriesSourceDeleted keeps memories derived from docID when the user opts out of
// cascade delete, replacing the source reference with "지운 문서" while preserving Provenance (F-905 MUST 2).
func (s *Service) MarkDerivedMemoriesSourceDeleted(wsID, docID string) int {
	if strings.TrimSpace(docID) == "" {
		return 0
	}
	now := s.clock().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	updated := 0
	for _, sm := range s.memories[wsID] {
		if sm == nil || !slices.Contains(sm.Meta.OriginDocIDs, docID) {
			continue
		}
		kept := make([]string, 0, len(sm.Meta.OriginDocIDs)-1)
		for _, oid := range sm.Meta.OriginDocIDs {
			if oid != docID {
				kept = append(kept, oid)
			}
		}
		sm.Meta.OriginDocIDs = kept
		sm.Meta.SourceDetail = DeletedDocSourceLabel
		sm.Meta.UpdatedAt = now
		// NOTE: Provenance is intentionally preserved untouched (NEVER upgraded to owner).
		updated++
	}
	return updated
}

// ListDocuments returns all non-deleting knowledge documents in wsID ordered newest first,
// immediately excluding expired 24h temporary attachments (OD-162).
func (s *Service) ListDocuments(wsID string) []*Document {
	now := s.clock().UTC()
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Document, 0, len(s.docs[wsID]))
	for _, d := range s.docs[wsID] {
		if d == nil || effectiveDocStatus(d) == DocStatusDeleting {
			continue
		}
		if d.Temporary && d.ExpiresAt != nil && !now.Before(*d.ExpiresAt) {
			continue
		}
		out = append(out, cloneDocument(d))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// ListExpiredTempAttachments returns expired temporary chat attachments (24h, OD-162) without deleting them,
// so CP-13 routes each deletion through DeleteItem -> D-94 + sandboxd cleanup.
// Regular knowledge documents (Temporary == false) are NEVER returned (OD-144).
func (s *Service) ListExpiredTempAttachments(now time.Time) []DeletedDocRef {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var expired []DeletedDocRef
	for wsID, docMap := range s.docs {
		for id, d := range docMap {
			if d != nil && d.Temporary && d.ExpiresAt != nil && !now.Before(*d.ExpiresAt) {
				expired = append(expired, DeletedDocRef{
					WorkspaceID:    wsID,
					DocID:          id,
					ConversationID: d.ConversationID,
				})
			}
		}
	}
	return expired
}
