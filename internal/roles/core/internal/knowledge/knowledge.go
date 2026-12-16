// SPDX-License-Identifier: AGPL-3.0-only
// Package knowledge implements DuckDuck's CP-34 (Knowledge Documents + Encrypted
// VectorIndex Hybrid Cosine/BM25 Search + Immediate Physical Delete QA-18) and
// CP-35 (Agent Memory D-11, Provenance & 30d/180d Expiry OD-67, 3rd-party PII
// Promotion F-914, and "잊어줘"/"forget" Natural-Language & UI Forget F-913/OD-69).
package knowledge

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	keyscore "github.com/0xmhha/duckduck/internal/contracts/keysclient/core"
	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/lib/envelope"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

const (
	EmbeddingDim = 64

	DefaultChunkRunes   = 400
	DefaultChunkOverlap = 60

	ExpiryExternalOrC3   = 30 * 24 * time.Hour  // OD-67: external provenance or D-C3 -> 30d
	ExpiryOwnerDefault   = 180 * 24 * time.Hour // OD-67: owner preference/fact -> 180d
	ExpiryTempAttachment = 24 * time.Hour       // OD-162 / F-821: temporary chat attachment -> 24h

	RetainedAuditNoticeKo = "실행 기록과 감사 로그는 보안 보관 규칙에 따라 남아요."
)

var (
	ErrDocNotFound    = errors.New("knowledge: document not found")
	ErrMemoryNotFound = errors.New("knowledge: memory item not found")
	ErrEmptyContent   = errors.New("knowledge: content must not be empty")
)

// KeysClient captures the keysclient/core subset used for workspace DEK wrapping.
type KeysClient interface {
	WrapDEK(ctx context.Context, req rpc.WrapDEKReq) (*rpc.WrapDEKResp, error)
	UnwrapDEK(ctx context.Context, req rpc.UnwrapDEKReq) (*rpc.UnwrapDEKResp, error)
}

var _ KeysClient = (*keyscore.Client)(nil)

// Document represents an uploaded workspace knowledge file (always external provenance, OD-68).
// Regular knowledge documents (Temporary == false) NEVER auto-expire (even D-C3, OD-144).
// Temporary chat attachments (Temporary == true) expire 24 hours after last reference (OD-162).
type Document struct {
	ID             string              `json:"id"`
	WorkspaceID    string              `json:"workspace_id"`
	Filename       string              `json:"filename"`
	SizeBytes      int                 `json:"size_bytes"`
	ChunkCount     int                 `json:"chunk_count"`
	Provenance     manifest.Provenance `json:"provenance"` // ALWAYS "external" (OD-68)
	DataClass      manifest.DataClass  `json:"data_class"`
	Temporary      bool                `json:"temporary,omitempty"`       // OD-162 temporary chat attachment
	ConversationID string              `json:"conversation_id,omitempty"` // F-821 chat attachment link
	ConnectionID   string              `json:"connection_id,omitempty"`   // OD-71 synced external connection source
	LastUsedAt     time.Time           `json:"last_used_at,omitempty"`
	ExpiresAt      *time.Time          `json:"expires_at,omitempty"` // nil for regular D-12 docs (OD-144)
	CreatedAt      time.Time           `json:"created_at"`
}

// UploadOptions supplies optional correlation & temporary-attachment attributes for UploadDocumentWithOptions.
type UploadOptions struct {
	DocID          string
	Temporary      bool
	ConversationID string
	ConnectionID   string
}

// DeletedDocRef identifies a document scheduled for deletion through CP-13 Deletion Coordinator.
type DeletedDocRef struct {
	WorkspaceID    string
	DocID          string
	ConversationID string
}

// DeletedMemRef identifies a memory scheduled for deletion through CP-13 Deletion Coordinator.
type DeletedMemRef struct {
	WorkspaceID string
	MemoryID    string
}

// SearchHit is one decrypted hybrid vector+BM25 match from VectorIndex.
type SearchHit struct {
	DocID      string              `json:"doc_id"`
	ChunkID    string              `json:"chunk_id"`
	Filename   string              `json:"filename"`
	Text       string              `json:"text"`
	Provenance manifest.Provenance `json:"provenance"`
	DataClass  manifest.DataClass  `json:"data_class"`
	Score      float64             `json:"score"`
	Cosine     float64             `json:"cosine"`
	BM25       float64             `json:"bm25"`
}

// EncryptedChunk is the at-rest AES-256-GCM encrypted unit stored inside VectorIndex (ADR-037).
type EncryptedChunk struct {
	ChunkID        string              `json:"chunk_id"`
	WorkspaceID    string              `json:"workspace_id"`
	DocID          string              `json:"doc_id"`
	Filename       string              `json:"filename"`
	Provenance     manifest.Provenance `json:"provenance"`
	DataClass      manifest.DataClass  `json:"data_class"`
	WrappedDEK     []byte              `json:"wrapped_dek"`
	KeyVersion     int                 `json:"key_version"`
	CiphertextBody []byte              `json:"ciphertext_body"`
	TokenCount     int                 `json:"token_count"`
}

type chunkPlainPayload struct {
	Text   string    `json:"text"`
	Vector []float32 `json:"vector"`
	Terms  map[string]int `json:"terms"`
}

// VectorIndex defines DuckDuck's encrypted app-side vector + lexical retrieval interface (ADR-037, SP-02).
type VectorIndex interface {
	Upsert(ctx context.Context, chunk *EncryptedChunk) error
	DeleteByDocument(ctx context.Context, workspaceID, docID string) int
	Search(ctx context.Context, workspaceID, query string, dek []byte, topK int) ([]SearchHit, error)
	ChunkCount(workspaceID string) int
}

// InMemoryEncryptedVectorIndex implements VectorIndex with AES-256-GCM encrypted chunk payloads
// and app-side cosine similarity + BM25 lexical hybrid scoring (ADR-037, SP-02).
type InMemoryEncryptedVectorIndex struct {
	mu       sync.RWMutex
	byWS     map[string][]*EncryptedChunk // workspaceID -> encrypted chunks
}

// NewEncryptedVectorIndex constructs a new encrypted in-memory VectorIndex.
func NewEncryptedVectorIndex() *InMemoryEncryptedVectorIndex {
	return &InMemoryEncryptedVectorIndex{
		byWS: make(map[string][]*EncryptedChunk),
	}
}

func (idx *InMemoryEncryptedVectorIndex) Upsert(_ context.Context, chunk *EncryptedChunk) error {
	if chunk == nil || chunk.WorkspaceID == "" || chunk.ChunkID == "" {
		return errors.New("knowledge: invalid chunk")
	}
	idx.mu.Lock()
	defer idx.mu.Unlock()
	list := idx.byWS[chunk.WorkspaceID]
	for i, existing := range list {
		if existing.ChunkID == chunk.ChunkID {
			list[i] = chunk
			return nil
		}
	}
	idx.byWS[chunk.WorkspaceID] = append(list, chunk)
	return nil
}

// DeleteByDocument physically removes every chunk for (workspaceID, docID) immediately (QA-18).
func (idx *InMemoryEncryptedVectorIndex) DeleteByDocument(_ context.Context, workspaceID, docID string) int {
	idx.mu.Lock()
	defer idx.mu.Unlock()
	list := idx.byWS[workspaceID]
	if len(list) == 0 {
		return 0
	}
	kept := list[:0]
	removed := 0
	for _, c := range list {
		if c.DocID == docID {
			removed++
			continue
		}
		kept = append(kept, c)
	}
	if len(kept) == 0 {
		delete(idx.byWS, workspaceID)
	} else {
		idx.byWS[workspaceID] = kept
	}
	return removed
}

func (idx *InMemoryEncryptedVectorIndex) ChunkCount(workspaceID string) int {
	idx.mu.RLock()
	defer idx.mu.RUnlock()
	return len(idx.byWS[workspaceID])
}

// ExportChunks returns a deep copy of all encrypted vector chunks for snapshot persistence.
func (idx *InMemoryEncryptedVectorIndex) ExportChunks() map[string][]*EncryptedChunk {
	idx.mu.RLock()
	defer idx.mu.RUnlock()
	out := make(map[string][]*EncryptedChunk, len(idx.byWS))
	for wsID, list := range idx.byWS {
		cpList := make([]*EncryptedChunk, len(list))
		for i, c := range list {
			cp := *c
			cp.WrappedDEK = append([]byte(nil), c.WrappedDEK...)
			cp.CiphertextBody = append([]byte(nil), c.CiphertextBody...)
			cpList[i] = &cp
		}
		out[wsID] = cpList
	}
	return out
}

// ImportChunks restores persisted encrypted vector chunks.
func (idx *InMemoryEncryptedVectorIndex) ImportChunks(byWS map[string][]*EncryptedChunk) {
	idx.mu.Lock()
	defer idx.mu.Unlock()
	restored := make(map[string][]*EncryptedChunk, len(byWS))
	for wsID, list := range byWS {
		cpList := make([]*EncryptedChunk, 0, len(list))
		for _, c := range list {
			if c == nil {
				continue
			}
			cp := *c
			cp.WrappedDEK = append([]byte(nil), c.WrappedDEK...)
			cp.CiphertextBody = append([]byte(nil), c.CiphertextBody...)
			cpList = append(cpList, &cp)
		}
		restored[wsID] = cpList
	}
	idx.byWS = restored
}

// Search decrypts workspace chunks app-side using dek and scores them with hybrid
// cosine similarity + BM25 lexical ranking (ADR-037, SP-02).
func (idx *InMemoryEncryptedVectorIndex) Search(_ context.Context, workspaceID, query string, dek []byte, topK int) ([]SearchHit, error) {
	if topK <= 0 {
		topK = 5
	}
	idx.mu.RLock()
	chunks := append([]*EncryptedChunk(nil), idx.byWS[workspaceID]...)
	idx.mu.RUnlock()

	if len(chunks) == 0 {
		return nil, nil
	}

	qTokens := tokenize(query)
	qVec := ComputeEmbedding(query)

	type decodedItem struct {
		chunk   *EncryptedChunk
		payload chunkPlainPayload
	}
	decoded := make([]decodedItem, 0, len(chunks))
	totalTokens := 0
	df := make(map[string]int, len(qTokens))

	for _, c := range chunks {
		var p chunkPlainPayload
		if err := envelope.DecryptBody("app.knowledge_chunk", "workspace", workspaceID, c.ChunkID, dek, c.CiphertextBody, &p); err != nil {
			continue
		}
		decoded = append(decoded, decodedItem{chunk: c, payload: p})
		totalTokens += max(1, c.TokenCount)
		for _, qt := range qTokens {
			if p.Terms[qt] > 0 {
				df[qt]++
			}
		}
	}

	if len(decoded) == 0 {
		return nil, nil
	}

	nDocs := float64(len(decoded))
	avgDocLen := float64(totalTokens) / nDocs
	const k1 = 1.2
	const b = 0.75

	hits := make([]SearchHit, 0, len(decoded))
	maxBM25 := 0.0
	rawBM25 := make([]float64, len(decoded))

	for i, d := range decoded {
		bm := 0.0
		dl := float64(max(1, d.chunk.TokenCount))
		seenQ := make(map[string]struct{}, len(qTokens))
		for _, qt := range qTokens {
			if _, dup := seenQ[qt]; dup {
				continue
			}
			seenQ[qt] = struct{}{}
			tf := float64(d.payload.Terms[qt])
			if tf == 0 {
				continue
			}
			docFreq := float64(df[qt])
			idf := math.Log(1.0 + (nDocs-docFreq+0.5)/(docFreq+0.5))
			bm += idf * (tf * (k1 + 1.0)) / (tf + k1*(1.0-b+b*(dl/avgDocLen)))
		}
		rawBM25[i] = bm
		if bm > maxBM25 {
			maxBM25 = bm
		}
	}

	for i, d := range decoded {
		cos := cosineSimilarity(qVec, d.payload.Vector)
		normBM := 0.0
		if maxBM25 > 0 {
			normBM = rawBM25[i] / maxBM25
		}
		score := 0.55*cos + 0.45*normBM
		if score <= 0.01 && len(qTokens) > 0 {
			continue
		}
		hits = append(hits, SearchHit{
			DocID:      d.chunk.DocID,
			ChunkID:    d.chunk.ChunkID,
			Filename:   d.chunk.Filename,
			Text:       d.payload.Text,
			Provenance: d.chunk.Provenance,
			DataClass:  d.chunk.DataClass,
			Score:      score,
			Cosine:     cos,
			BM25:       rawBM25[i],
		})
	}

	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		return hits[i].ChunkID < hits[j].ChunkID
	})
	if len(hits) > topK {
		hits = hits[:topK]
	}
	return hits, nil
}

// MemoryItem represents a single CP-35 Agent Memory record (D-11).
type MemoryItem struct {
	ID                 string              `json:"id"`
	WorkspaceID        string              `json:"workspace_id"`
	AgentID            string              `json:"agent_id"`
	AgentName          string              `json:"agent_name,omitempty"`
	Content            string              `json:"content"`
	Provenance         manifest.Provenance `json:"provenance"` // "owner" | "external" | "model"
	Subject            string              `json:"subject"`    // "self" | "third_party"
	DataClass          manifest.DataClass  `json:"data_class"` // "D-C1" | "D-C2" | "D-C3"
	SourceConnectionID string              `json:"source_connection_id,omitempty"`
	ExpiresAt          time.Time           `json:"expires_at"`
	CreatedAt          time.Time           `json:"created_at"`
	UpdatedAt          time.Time           `json:"updated_at,omitempty"`
}

// StoredMemory holds an at-rest encrypted memory record (Content is stripped from Meta).
type StoredMemory struct {
	Meta           MemoryItem `json:"meta"`
	WrappedDEK     []byte     `json:"wrapped_dek,omitempty"`
	KeyVersion     int        `json:"key_version"`
	CiphertextBody []byte     `json:"ciphertext_body"`
}

// WorkspaceDEKRecord persists either the keys-wrapped workspace DEK or local fallback DEK
// (stored inside core_state.enc which is itself AES-256-GCM encrypted).
type WorkspaceDEKRecord struct {
	WrappedDEK []byte `json:"wrapped_dek,omitempty"`
	KeyVersion int    `json:"key_version"`
	LocalDEK   []byte `json:"local_dek,omitempty"`
}

// Snapshot holds serializable encrypted knowledge documents, vector chunks, memories, and wrapped workspace DEKs.
type Snapshot struct {
	WorkspaceDEKs map[string]WorkspaceDEKRecord       `json:"workspace_deks,omitempty"`
	Documents     map[string]map[string]*Document     `json:"documents,omitempty"`
	Chunks        map[string][]*EncryptedChunk        `json:"chunks,omitempty"`
	Memories      map[string]map[string]*StoredMemory `json:"memories,omitempty"`
}

// ForgetReceipt reports the result of an F-913 forget request, always including OD-69 audit retention notice.
type ForgetReceipt struct {
	DeletedIDs     []string `json:"deleted_ids"`
	DeletedCount   int      `json:"deleted_count"`
	RetainedNotice string   `json:"retained_notice"`
}

// Config configures the Knowledge & Memory Service (CP-34, CP-35).
type Config struct {
	KeysClient KeysClient
	Index      VectorIndex
	Clock      func() time.Time
}

// Service implements CP-34 (Knowledge + VectorIndex) and CP-35 (Agent Memory + Forget).
type Service struct {
	keys  KeysClient
	index VectorIndex
	clock func() time.Time

	mu       sync.RWMutex
	wsDEKs   map[string][]byte                    // workspaceID -> cached 32-byte workspace DEK
	wsWrap   map[string]wrappedDEKMeta            // workspaceID -> wrapped DEK metadata
	docs     map[string]map[string]*Document      // workspaceID -> docID -> Document
	memories map[string]map[string]*StoredMemory  // workspaceID -> memID -> encrypted memory
}

type wrappedDEKMeta struct {
	wrapped []byte
	keyVer  int
}

// NewService constructs a Knowledge & Memory Service.
func NewService(cfg Config) *Service {
	idx := cfg.Index
	if idx == nil {
		idx = NewEncryptedVectorIndex()
	}
	clk := cfg.Clock
	if clk == nil {
		clk = time.Now
	}
	return &Service{
		keys:     cfg.KeysClient,
		index:    idx,
		clock:    clk,
		wsDEKs:   make(map[string][]byte),
		wsWrap:   make(map[string]wrappedDEKMeta),
		docs:     make(map[string]map[string]*Document),
		memories: make(map[string]map[string]*StoredMemory),
	}
}

// VectorIndex exposes the underlying VectorIndex for direct benchmarking (SP-02).
func (s *Service) VectorIndex() VectorIndex {
	return s.index
}

// UploadDocument stores a regular knowledge document (never auto-expiring, OD-144) with mandatory
// external provenance (OD-68), splits it into chunks, encrypts each chunk, and indexes it in VectorIndex.
func (s *Service) UploadDocument(ctx context.Context, wsID, filename, content string) (*Document, error) {
	return s.UploadDocumentWithOptions(ctx, wsID, filename, content, UploadOptions{})
}

// UploadDocumentWithOptions stores a knowledge document or 24h temporary chat attachment (OD-162)
// with optional pre-assigned DocID and ConnectionID correlation (F-552/OD-71).
func (s *Service) UploadDocumentWithOptions(ctx context.Context, wsID, filename, content string, opts UploadOptions) (*Document, error) {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return nil, ErrEmptyContent
	}
	if strings.TrimSpace(filename) == "" {
		filename = "document.txt"
	}

	dek, wrapped, keyVer, err := s.workspaceDEK(ctx, wsID)
	if err != nil {
		return nil, err
	}

	docID := strings.TrimSpace(opts.DocID)
	if docID == "" {
		docID = newID("doc")
	}
	chunksText := splitChunks(trimmed, DefaultChunkRunes, DefaultChunkOverlap)
	dataClass := manifest.DataClassC1
	if containsSensitivePII(trimmed) {
		dataClass = manifest.DataClassC3
	}

	for i, ch := range chunksText {
		chunkID := fmt.Sprintf("%s-c%04d", docID, i)
		toks := tokenize(ch)
		terms := make(map[string]int, len(toks))
		for _, t := range toks {
			terms[t]++
		}
		payload := chunkPlainPayload{
			Text:   ch,
			Vector: ComputeEmbedding(ch),
			Terms:  terms,
		}
		ct, err := envelope.EncryptBody("app.knowledge_chunk", "workspace", wsID, chunkID, dek, payload)
		if err != nil {
			return nil, fmt.Errorf("knowledge: encrypt chunk: %w", err)
		}
		if err := s.index.Upsert(ctx, &EncryptedChunk{
			ChunkID:        chunkID,
			WorkspaceID:    wsID,
			DocID:          docID,
			Filename:       filename,
			Provenance:     manifest.ProvenanceExternal, // ALWAYS external per OD-68
			DataClass:      dataClass,
			WrappedDEK:     wrapped,
			KeyVersion:     keyVer,
			CiphertextBody: ct,
			TokenCount:     len(toks),
		}); err != nil {
			return nil, err
		}
	}

	now := s.clock().UTC()
	var expiresAt *time.Time
	if opts.Temporary {
		exp := now.Add(ExpiryTempAttachment)
		expiresAt = &exp
	}
	doc := &Document{
		ID:             docID,
		WorkspaceID:    wsID,
		Filename:       filename,
		SizeBytes:      len(content),
		ChunkCount:     len(chunksText),
		Provenance:     manifest.ProvenanceExternal, // OD-68
		DataClass:      dataClass,
		Temporary:      opts.Temporary,
		ConversationID: strings.TrimSpace(opts.ConversationID),
		ConnectionID:   strings.TrimSpace(opts.ConnectionID),
		LastUsedAt:     now,
		ExpiresAt:      expiresAt,
		CreatedAt:      now,
	}

	s.mu.Lock()
	if s.docs[wsID] == nil {
		s.docs[wsID] = make(map[string]*Document)
	}
	s.docs[wsID][docID] = doc
	s.mu.Unlock()

	cp := *doc
	return &cp, nil
}

// SearchKnowledge performs encrypted app-side hybrid cosine + BM25 search scoped strictly to wsID,
// immediately excluding expired 24h temporary attachments at read time (OD-162).
func (s *Service) SearchKnowledge(ctx context.Context, wsID, query string, topK int) ([]SearchHit, error) {
	dek, _, _, err := s.workspaceDEK(ctx, wsID)
	if err != nil {
		return nil, err
	}
	now := s.clock().UTC()
	s.mu.RLock()
	expiredDocs := make(map[string]struct{})
	for id, d := range s.docs[wsID] {
		if d != nil && d.Temporary && d.ExpiresAt != nil && !now.Before(*d.ExpiresAt) {
			expiredDocs[id] = struct{}{}
		}
	}
	s.mu.RUnlock()

	fetchK := topK
	if fetchK <= 0 {
		fetchK = 5
	}
	hits, err := s.index.Search(ctx, wsID, query, dek, fetchK+len(expiredDocs)*4)
	if err != nil {
		return nil, err
	}
	if len(expiredDocs) == 0 {
		if len(hits) > fetchK {
			hits = hits[:fetchK]
		}
		return hits, nil
	}
	filtered := make([]SearchHit, 0, len(hits))
	for _, h := range hits {
		if _, isExp := expiredDocs[h.DocID]; isExp {
			continue
		}
		filtered = append(filtered, h)
		if len(filtered) >= fetchK {
			break
		}
	}
	return filtered, nil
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
	s.mu.Unlock()

	// Synchronous immediate index eviction so any follow-up search returns 0 hits (QA-18).
	s.index.DeleteByDocument(ctx, wsID, docID)
	return nil
}

// ListDocuments returns all active knowledge documents in wsID ordered newest first,
// immediately excluding expired 24h temporary attachments (OD-162).
func (s *Service) ListDocuments(wsID string) []*Document {
	now := s.clock().UTC()
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Document, 0, len(s.docs[wsID]))
	for _, d := range s.docs[wsID] {
		if d.Temporary && d.ExpiresAt != nil && !now.Before(*d.ExpiresAt) {
			continue
		}
		cp := *d
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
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
	s.mu.Unlock()
	for _, id := range deleted {
		s.index.DeleteByDocument(ctx, wsID, id)
	}
	return deleted
}

// DeleteWorkspace physically deletes all documents, vector chunks, memories, and cached DEKs for wsID (F-819).
func (s *Service) DeleteWorkspace(ctx context.Context, wsID string) (docsDeleted int, memsDeleted int) {
	s.mu.Lock()
	var docIDs []string
	for id := range s.docs[wsID] {
		docIDs = append(docIDs, id)
	}
	docsDeleted = len(docIDs)
	memsDeleted = len(s.memories[wsID])
	delete(s.docs, wsID)
	delete(s.memories, wsID)
	if dek, ok := s.wsDEKs[wsID]; ok {
		envelope.Zeroize(dek)
		delete(s.wsDEKs, wsID)
	}
	delete(s.wsWrap, wsID)
	s.mu.Unlock()

	for _, id := range docIDs {
		s.index.DeleteByDocument(ctx, wsID, id)
	}
	return docsDeleted, memsDeleted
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
			for _, kw := range keywords {
				if strings.Contains(lowContent, kw) {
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

// GetDocument returns a document if it exists in wsID.
func (s *Service) GetDocument(wsID, docID string) (*Document, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.docs[wsID][docID]
	if !ok {
		return nil, false
	}
	cp := *d
	return &cp, true
}

// AddMemory stores an encrypted Agent Memory item (D-11) enforcing OD-67 expiry (30d/180d)
// and F-914 automatic 3rd-party PII promotion to D-C3 / 30d.
func (s *Service) AddMemory(ctx context.Context, wsID, agentID, agentName, content string, provenance manifest.Provenance, subject, sourceConnID string) (*MemoryItem, error) {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return nil, ErrEmptyContent
	}
	if !provenance.Valid() {
		provenance = manifest.ProvenanceOwner
	}
	if subject == "" {
		subject = "self"
	}

	dataClass := manifest.DataClassC1
	// F-914: 3rd-party PII promotion -> D-C3 + 30d expiry!
	if subject == "third_party" || looksLikeThirdPartyPII(trimmed) {
		subject = "third_party"
		dataClass = manifest.DataClassC3
	} else if containsSensitivePII(trimmed) {
		dataClass = manifest.DataClassC3
	}

	now := s.clock().UTC()
	ttl := ExpiryOwnerDefault
	if provenance == manifest.ProvenanceExternal || dataClass == manifest.DataClassC3 {
		ttl = ExpiryExternalOrC3
	}

	memID := newID("mem")
	dek, wrapped, keyVer, err := s.workspaceDEK(ctx, wsID)
	if err != nil {
		return nil, err
	}
	ct, err := envelope.EncryptBody("app.agent_memory", "workspace", wsID, memID, dek, map[string]string{"content": trimmed})
	if err != nil {
		return nil, fmt.Errorf("knowledge: encrypt memory: %w", err)
	}

	meta := MemoryItem{
		ID:                 memID,
		WorkspaceID:        wsID,
		AgentID:            agentID,
		AgentName:          agentName,
		Provenance:         provenance,
		Subject:            subject,
		DataClass:          dataClass,
		SourceConnectionID: sourceConnID,
		ExpiresAt:          now.Add(ttl),
		CreatedAt:          now,
	}

	s.mu.Lock()
	if s.memories[wsID] == nil {
		s.memories[wsID] = make(map[string]*StoredMemory)
	}
	s.memories[wsID][memID] = &StoredMemory{
		Meta:           meta,
		WrappedDEK:     wrapped,
		KeyVersion:     keyVer,
		CiphertextBody: ct,
	}
	s.mu.Unlock()

	ret := meta
	ret.Content = trimmed
	return &ret, nil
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

// ListMemories returns all unexpired decrypted memories for wsID (optionally filtered by agentID).
func (s *Service) ListMemories(ctx context.Context, wsID, agentID string) ([]*MemoryItem, error) {
	dek, _, _, err := s.workspaceDEK(ctx, wsID)
	if err != nil {
		return nil, err
	}
	now := s.clock().UTC()

	s.mu.RLock()
	rawList := make([]*StoredMemory, 0, len(s.memories[wsID]))
	for _, sm := range s.memories[wsID] {
		if agentID != "" && sm.Meta.AgentID != agentID {
			continue
		}
		if !sm.Meta.ExpiresAt.IsZero() && !now.Before(sm.Meta.ExpiresAt) {
			continue
		}
		rawList = append(rawList, sm)
	}
	s.mu.RUnlock()

	out := make([]*MemoryItem, 0, len(rawList))
	for _, sm := range rawList {
		var body map[string]string
		if err := envelope.DecryptBody("app.agent_memory", "workspace", wsID, sm.Meta.ID, dek, sm.CiphertextBody, &body); err != nil {
			continue
		}
		item := sm.Meta
		item.Content = body["content"]
		out = append(out, &item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// UpdateMemory re-encrypts an existing memory item with the workspace DEK & deterministic AAD,
// re-evaluating sensitivity/expiry rules and updating its content & UpdatedAt timestamp.
func (s *Service) UpdateMemory(ctx context.Context, wsID, memoryID, newContent string) (*MemoryItem, error) {
	trimmed := strings.TrimSpace(newContent)
	if trimmed == "" {
		return nil, ErrEmptyContent
	}

	s.mu.RLock()
	var existingMeta MemoryItem
	exists := false
	if s.memories[wsID] != nil {
		if sm := s.memories[wsID][memoryID]; sm != nil {
			existingMeta = sm.Meta
			exists = true
		}
	}
	s.mu.RUnlock()
	if !exists {
		return nil, ErrMemoryNotFound
	}

	subject := existingMeta.Subject
	if subject == "" {
		subject = "self"
	}
	dataClass := manifest.DataClassC1
	if subject == "third_party" || looksLikeThirdPartyPII(trimmed) {
		subject = "third_party"
		dataClass = manifest.DataClassC3
	} else if containsSensitivePII(trimmed) {
		dataClass = manifest.DataClassC3
	}

	now := s.clock().UTC()
	ttl := ExpiryOwnerDefault
	if existingMeta.Provenance == manifest.ProvenanceExternal || dataClass == manifest.DataClassC3 {
		ttl = ExpiryExternalOrC3
	}

	dek, wrapped, keyVer, err := s.workspaceDEK(ctx, wsID)
	if err != nil {
		return nil, err
	}
	ct, err := envelope.EncryptBody("app.agent_memory", "workspace", wsID, memoryID, dek, map[string]string{"content": trimmed})
	if err != nil {
		return nil, fmt.Errorf("knowledge: encrypt updated memory: %w", err)
	}

	updatedMeta := existingMeta
	updatedMeta.Subject = subject
	updatedMeta.DataClass = dataClass
	updatedMeta.ExpiresAt = now.Add(ttl)
	updatedMeta.UpdatedAt = now
	updatedMeta.Content = "" // never store plaintext content in Meta at rest

	s.mu.Lock()
	if s.memories[wsID] == nil || s.memories[wsID][memoryID] == nil {
		s.mu.Unlock()
		return nil, ErrMemoryNotFound
	}
	s.memories[wsID][memoryID] = &StoredMemory{
		Meta:           updatedMeta,
		WrappedDEK:     wrapped,
		KeyVersion:     keyVer,
		CiphertextBody: ct,
	}
	s.mu.Unlock()

	ret := updatedMeta
	ret.Content = trimmed
	return &ret, nil
}

// DeleteMemory immediately physically deletes a single memory item (F-913 UI Forget).
func (s *Service) DeleteMemory(wsID, memoryID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.memories[wsID] == nil || s.memories[wsID][memoryID] == nil {
		return ErrMemoryNotFound
	}
	delete(s.memories[wsID], memoryID)
	return nil
}

// DeleteByAgent deletes all memories belonging to agentID (F-103 cascade delete).
func (s *Service) DeleteByAgent(wsID, agentID string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var deleted []string
	for id, sm := range s.memories[wsID] {
		if sm.Meta.AgentID == agentID {
			delete(s.memories[wsID], id)
			deleted = append(deleted, id)
		}
	}
	return deleted
}

// DeleteByConnection deletes all memories sourced from connID when disconnecting an external service.
func (s *Service) DeleteByConnection(wsID, connID string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var deleted []string
	for id, sm := range s.memories[wsID] {
		if sm.Meta.SourceConnectionID == connID {
			delete(s.memories[wsID], id)
			deleted = append(deleted, id)
		}
	}
	return deleted
}

// PruneExpired physically removes expired memories (30d/180d, OD-67) during daily retention.
func (s *Service) PruneExpired(now time.Time) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var deleted []string
	for _, wsMap := range s.memories {
		for id, sm := range wsMap {
			if !sm.Meta.ExpiresAt.IsZero() && !now.Before(sm.Meta.ExpiresAt) {
				delete(wsMap, id)
				deleted = append(deleted, id)
			}
		}
	}
	return deleted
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
	items, err := s.ListMemories(ctx, wsID, agentID)
	if err != nil {
		return ForgetReceipt{}, err
	}

	keywords := extractForgetKeywords(rawMessage)
	var toDelete []string

	if len(keywords) > 0 {
		for _, item := range items {
			lowContent := strings.ToLower(item.Content)
			for _, kw := range keywords {
				if strings.Contains(lowContent, kw) {
					toDelete = append(toDelete, item.ID)
					break
				}
			}
		}
	} else if len(items) > 0 {
		// Generic phrase ("이거 잊어줘", "방금 거 잊어줘"): delete ONLY the single most recent memory of this agent.
		toDelete = append(toDelete, items[0].ID)
	}

	if len(toDelete) > 0 {
		s.mu.Lock()
		wsMems := s.memories[wsID]
		for _, id := range toDelete {
			delete(wsMems, id)
		}
		s.mu.Unlock()
	}

	return ForgetReceipt{
		DeletedIDs:     toDelete,
		DeletedCount:   len(toDelete),
		RetainedNotice: RetainedAuditNoticeKo,
	}, nil
}

// ExportSnapshot returns a deep copy of all encrypted documents, vector chunks, memories, and workspace DEK metadata.
func (s *Service) ExportSnapshot() Snapshot {
	s.mu.RLock()
	snap := Snapshot{
		WorkspaceDEKs: make(map[string]WorkspaceDEKRecord),
		Documents:     make(map[string]map[string]*Document, len(s.docs)),
		Memories:      make(map[string]map[string]*StoredMemory, len(s.memories)),
	}
	seenWS := make(map[string]struct{})
	for wsID := range s.wsWrap {
		seenWS[wsID] = struct{}{}
	}
	for wsID := range s.wsDEKs {
		seenWS[wsID] = struct{}{}
	}
	for wsID := range seenWS {
		meta := s.wsWrap[wsID]
		rec := WorkspaceDEKRecord{KeyVersion: meta.keyVer}
		if len(meta.wrapped) > 0 {
			rec.WrappedDEK = append([]byte(nil), meta.wrapped...)
		} else if dek := s.wsDEKs[wsID]; len(dek) > 0 {
			if rec.KeyVersion <= 0 {
				rec.KeyVersion = 1
			}
			rec.LocalDEK = append([]byte(nil), dek...)
		}
		snap.WorkspaceDEKs[wsID] = rec
	}
	for wsID, docMap := range s.docs {
		cpMap := make(map[string]*Document, len(docMap))
		for id, d := range docMap {
			cp := *d
			cpMap[id] = &cp
		}
		snap.Documents[wsID] = cpMap
	}
	for wsID, memMap := range s.memories {
		cpMap := make(map[string]*StoredMemory, len(memMap))
		for id, sm := range memMap {
			cp := *sm
			cp.WrappedDEK = append([]byte(nil), sm.WrappedDEK...)
			cp.CiphertextBody = append([]byte(nil), sm.CiphertextBody...)
			cpMap[id] = &cp
		}
		snap.Memories[wsID] = cpMap
	}
	s.mu.RUnlock()

	if memIdx, ok := s.index.(*InMemoryEncryptedVectorIndex); ok {
		snap.Chunks = memIdx.ExportChunks()
	}
	return snap
}

// ImportSnapshot restores persisted encrypted documents, vector chunks, memories, and workspace DEK metadata.
func (s *Service) ImportSnapshot(snap Snapshot) {
	s.mu.Lock()
	if snap.WorkspaceDEKs != nil {
		s.wsDEKs = make(map[string][]byte)
		s.wsWrap = make(map[string]wrappedDEKMeta, len(snap.WorkspaceDEKs))
		for wsID, rec := range snap.WorkspaceDEKs {
			s.wsWrap[wsID] = wrappedDEKMeta{
				wrapped: append([]byte(nil), rec.WrappedDEK...),
				keyVer:  rec.KeyVersion,
			}
			if len(rec.WrappedDEK) == 0 && len(rec.LocalDEK) == envelope.DEKSize {
				s.wsDEKs[wsID] = append([]byte(nil), rec.LocalDEK...)
			}
		}
	}
	if snap.Documents != nil {
		docs := make(map[string]map[string]*Document, len(snap.Documents))
		for wsID, docMap := range snap.Documents {
			cpMap := make(map[string]*Document, len(docMap))
			for id, d := range docMap {
				if d == nil {
					continue
				}
				cp := *d
				cpMap[id] = &cp
			}
			docs[wsID] = cpMap
		}
		s.docs = docs
	}
	if snap.Memories != nil {
		mems := make(map[string]map[string]*StoredMemory, len(snap.Memories))
		for wsID, memMap := range snap.Memories {
			cpMap := make(map[string]*StoredMemory, len(memMap))
			for id, sm := range memMap {
				if sm == nil {
					continue
				}
				cp := *sm
				cp.WrappedDEK = append([]byte(nil), sm.WrappedDEK...)
				cp.CiphertextBody = append([]byte(nil), sm.CiphertextBody...)
				cpMap[id] = &cp
			}
			mems[wsID] = cpMap
		}
		s.memories = mems
	}
	s.mu.Unlock()

	if snap.Chunks != nil {
		if memIdx, ok := s.index.(*InMemoryEncryptedVectorIndex); ok {
			memIdx.ImportChunks(snap.Chunks)
		}
	}
}

func (s *Service) workspaceDEK(ctx context.Context, wsID string) ([]byte, []byte, int, error) {
	s.mu.RLock()
	if dek, ok := s.wsDEKs[wsID]; ok {
		meta := s.wsWrap[wsID]
		s.mu.RUnlock()
		return dek, meta.wrapped, meta.keyVer, nil
	}
	existingWrap, hasWrap := s.wsWrap[wsID]
	s.mu.RUnlock()

	// If a wrapped workspace DEK was restored from snapshot, unwrap it via keys role on demand!
	if hasWrap && len(existingWrap.wrapped) > 0 {
		if s.keys == nil {
			return nil, nil, 0, errors.New("knowledge: keys client unavailable to unwrap persisted workspace DEK")
		}
		unwrapResp, err := s.keys.UnwrapDEK(ctx, rpc.UnwrapDEKReq{
			Scope:      rpc.KeyScopeWorkspace,
			ScopeID:    wsID,
			Table:      "app.knowledge_chunk",
			RecordID:   "ws-dek-" + wsID,
			WrappedDEK: existingWrap.wrapped,
			KeyVersion: existingWrap.keyVer,
		})
		if err != nil {
			return nil, nil, 0, fmt.Errorf("knowledge: unwrap workspace DEK: %w", err)
		}
		dek := append([]byte(nil), unwrapResp.PlaintextDEK...)
		s.mu.Lock()
		if cached, ok := s.wsDEKs[wsID]; ok {
			meta := s.wsWrap[wsID]
			s.mu.Unlock()
			envelope.Zeroize(dek)
			return cached, meta.wrapped, meta.keyVer, nil
		}
		s.wsDEKs[wsID] = dek
		s.mu.Unlock()
		return dek, existingWrap.wrapped, existingWrap.keyVer, nil
	}

	dek, err := envelope.GenerateDEK()
	if err != nil {
		return nil, nil, 0, err
	}
	var wrapped []byte
	keyVer := 1
	if s.keys != nil {
		resp, err := s.keys.WrapDEK(ctx, rpc.WrapDEKReq{
			Scope:        rpc.KeyScopeWorkspace,
			ScopeID:      wsID,
			Table:        "app.knowledge_chunk",
			RecordID:     "ws-dek-" + wsID,
			PlaintextDEK: dek,
		})
		if err != nil {
			envelope.Zeroize(dek)
			return nil, nil, 0, fmt.Errorf("knowledge: wrap workspace DEK: %w", err)
		}
		wrapped = resp.WrappedDEK
		keyVer = resp.KeyVersion
	}

	s.mu.Lock()
	if existing, ok := s.wsDEKs[wsID]; ok {
		meta := s.wsWrap[wsID]
		s.mu.Unlock()
		envelope.Zeroize(dek)
		return existing, meta.wrapped, meta.keyVer, nil
	}
	s.wsDEKs[wsID] = dek
	s.wsWrap[wsID] = wrappedDEKMeta{wrapped: wrapped, keyVer: keyVer}
	s.mu.Unlock()
	return dek, wrapped, keyVer, nil
}

// ComputeEmbedding generates a deterministic, L2-normalized 64-dim signed feature-hashed
// embedding supporting both Korean & English words and character bigrams (pure stdlib).
func ComputeEmbedding(text string) []float32 {
	vec := make([]float32, EmbeddingDim)
	tokens := tokenize(text)
	addFeature := func(feat string, weight float64) {
		h := fnv.New64a()
		_, _ = h.Write([]byte(feat))
		v := h.Sum64()
		idx := int(v % EmbeddingDim)
		sign := float32(1.0)
		if (v>>63)&1 == 1 {
			sign = -1.0
		}
		vec[idx] += sign * float32(weight)
	}
	for _, tok := range tokens {
		addFeature("w:"+tok, 1.0)
		runes := []rune(tok)
		for i := 0; i+1 < len(runes); i++ {
			addFeature("bg:"+string(runes[i:i+2]), 0.35)
		}
	}
	var normSq float64
	for _, x := range vec {
		normSq += float64(x) * float64(x)
	}
	if normSq > 0 {
		inv := float32(1.0 / math.Sqrt(normSq))
		for i := range vec {
			vec[i] *= inv
		}
	}
	return vec
}

func cosineSimilarity(a, b []float32) float64 {
	if len(a) == 0 || len(a) != len(b) {
		return 0
	}
	var dot float64
	for i := range a {
		dot += float64(a[i]) * float64(b[i])
	}
	if dot < 0 {
		return 0
	}
	return dot
}

func tokenize(s string) []string {
	low := strings.ToLower(s)
	var out []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			tok := cur.String()
			out = append(out, tok)
			cur.Reset()
		}
	}
	for _, r := range low {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return out
}

func splitChunks(text string, maxRunes, overlap int) []string {
	runes := []rune(text)
	if len(runes) <= maxRunes {
		return []string{text}
	}
	var chunks []string
	step := max(1, maxRunes-overlap)
	for start := 0; start < len(runes); start += step {
		end := min(len(runes), start+maxRunes)
		chunk := strings.TrimSpace(string(runes[start:end]))
		if chunk != "" {
			chunks = append(chunks, chunk)
		}
		if end == len(runes) {
			break
		}
	}
	return chunks
}

var (
	piiEmailRe = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
	piiPhoneRe = regexp.MustCompile(`\b01[016789]-?\d{3,4}-?\d{4}\b|\+\d{1,3}[- ]\d{2,4}[- ]\d{3,4}[- ]\d{4}`)
	piiRRNRe   = regexp.MustCompile(`\b\d{6}-[1-4]\d{6}\b`)
	piiCardRe  = regexp.MustCompile(`\b(?:\d{4}[-\s]?){3}\d{4}\b`)
)

func containsSensitivePII(s string) bool {
	return piiRRNRe.MatchString(s) || piiPhoneRe.MatchString(s) || piiCardRe.MatchString(s)
}

func looksLikeThirdPartyPII(s string) bool {
	hasPII := piiEmailRe.MatchString(s) || piiPhoneRe.MatchString(s) || piiRRNRe.MatchString(s) || piiCardRe.MatchString(s)
	if !hasPII {
		return false
	}
	low := strings.ToLower(s)
	thirdPartyCues := []string{"님", "씨", "팀장", "대표", "친구", "동료", "고객", "거래처", "연락처", "전화번호", "colleague", "client", "friend", "contact"}
	for _, c := range thirdPartyCues {
		if strings.Contains(low, c) {
			return true
		}
	}
	return false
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
		"forget": true, "this": true, "that": true, "it": true, "my": true, "please": true, "about": true, "all": true,
		"just": true, "last": true, "recent": true,
	}
	var out []string
	for _, tok := range tokenize(low) {
		if len([]rune(tok)) >= 2 && !stopWords[tok] {
			out = append(out, tok)
		}
	}
	return out
}

func newID(prefix string) string {
	var b [8]byte
	_, _ = io.ReadFull(rand.Reader, b[:])
	return prefix + "-" + hex.EncodeToString(b[:])
}
