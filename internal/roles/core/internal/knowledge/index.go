// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/lib/envelope"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

// SearchHit is one decrypted hybrid vector+BM25 match from VectorIndex.
type SearchHit struct {
	DocID        string              `json:"doc_id"`
	ChunkID      string              `json:"chunk_id"`
	Filename     string              `json:"filename"`
	Text         string              `json:"text"`
	Provenance   manifest.Provenance `json:"provenance"`
	DataClass    manifest.DataClass  `json:"data_class"`
	CollectionID string              `json:"collection_id,omitempty"`
	SourceKind   string              `json:"source_kind,omitempty"`
	Suspicion    bool                `json:"suspicion,omitempty"`
	Score        float64             `json:"score"`
	Cosine       float64             `json:"cosine"`
	BM25         float64             `json:"bm25"`
}

// EncryptedChunk is the at-rest AES-256-GCM encrypted unit stored inside VectorIndex (ADR-037, F-903).
type EncryptedChunk struct {
	ChunkID          string              `json:"chunk_id"`
	WorkspaceID      string              `json:"workspace_id"`
	DocID            string              `json:"doc_id"`
	Filename         string              `json:"filename"`
	IndexVersion     int                 `json:"index_version"`
	SourceKind       string              `json:"source_kind"` // "document" | "memory"
	CollectionID     string              `json:"collection_id,omitempty"`
	AgentIDs         []string            `json:"agent_ids,omitempty"`
	ViewerAccountIDs []string            `json:"viewer_account_ids,omitempty"`
	ConnectionID     string              `json:"connection_id,omitempty"`
	Suspicion        bool                `json:"suspicion,omitempty"`
	KeyScope         rpc.KeyScope        `json:"key_scope,omitempty"`
	Provenance       manifest.Provenance `json:"provenance"`
	DataClass        manifest.DataClass  `json:"data_class"`
	WrappedDEK       []byte              `json:"wrapped_dek"`
	KeyVersion       int                 `json:"key_version"`
	CiphertextBody   []byte              `json:"ciphertext_body"`
	TokenCount       int                 `json:"token_count"`
}

type chunkPlainPayload struct {
	Text   string         `json:"text"`
	Vector []float32      `json:"vector"`
	Terms  map[string]int `json:"terms"`
}

// SearchFilter captures F-904 pre-rank agent-level & actor-level knowledge search bounds.
type SearchFilter struct {
	WorkspaceID          string
	AgentID              string
	ActorAccountID       string
	ConversationID       string
	Query                string
	AllowedDocIDs        []string
	AllowedCollectionIDs []string
	ExcludeSuspicious    bool
	TopK                 int
}

// VectorIndex defines DuckDuck's encrypted app-side vector + lexical retrieval interface (ADR-037, SP-02).
type VectorIndex interface {
	Upsert(ctx context.Context, chunk *EncryptedChunk) error
	DeleteByDocument(ctx context.Context, workspaceID, docID string) int
	Search(ctx context.Context, workspaceID, query string, dek []byte, topK int) ([]SearchHit, error)
	ChunkCount(workspaceID string) int
}

// VersionedVectorIndex extends VectorIndex with F-903 atomic index versioning and F-904 pre-rank filtering.
type VersionedVectorIndex interface {
	VectorIndex
	SetActiveVersion(workspaceID string, version int)
	ActiveVersion(workspaceID string) int
	DeleteByVersion(ctx context.Context, workspaceID string, version int) int
	PurgeExceptVersion(ctx context.Context, workspaceID string, keepVersion int) int
	ChunkCountByVersion(workspaceID string, version int) int
	SearchFiltered(ctx context.Context, workspaceID, query string, dek []byte, topK int, activeVersion int, pred func(*EncryptedChunk) bool) ([]SearchHit, error)
	UpdateDocumentChunksMeta(workspaceID, docID, filename string, agentIDs, viewerAccountIDs []string) int
	ChunksForWorkspace(workspaceID string) []*EncryptedChunk
}

// InMemoryEncryptedVectorIndex implements VectorIndex and VersionedVectorIndex with
// AES-256-GCM encrypted chunk payloads and app-side cosine similarity + BM25 lexical hybrid scoring.
type InMemoryEncryptedVectorIndex struct {
	mu        sync.RWMutex
	byWS      map[string][]*EncryptedChunk // workspaceID -> encrypted chunks
	activeVer map[string]int               // workspaceID -> active IndexVersion (default 1)
}

var _ VersionedVectorIndex = (*InMemoryEncryptedVectorIndex)(nil)

// NewEncryptedVectorIndex constructs a new encrypted in-memory VectorIndex.
func NewEncryptedVectorIndex() *InMemoryEncryptedVectorIndex {
	return &InMemoryEncryptedVectorIndex{
		byWS:      make(map[string][]*EncryptedChunk),
		activeVer: make(map[string]int),
	}
}

func (idx *InMemoryEncryptedVectorIndex) activeVersionLocked(workspaceID string) int {
	if v := idx.activeVer[workspaceID]; v > 0 {
		return v
	}
	return 1
}

func (idx *InMemoryEncryptedVectorIndex) ActiveVersion(workspaceID string) int {
	idx.mu.RLock()
	defer idx.mu.RUnlock()
	return idx.activeVersionLocked(workspaceID)
}

func (idx *InMemoryEncryptedVectorIndex) SetActiveVersion(workspaceID string, version int) {
	if version <= 0 {
		version = 1
	}
	idx.mu.Lock()
	defer idx.mu.Unlock()
	idx.activeVer[workspaceID] = version
}

func (idx *InMemoryEncryptedVectorIndex) Upsert(_ context.Context, chunk *EncryptedChunk) error {
	if chunk == nil || chunk.WorkspaceID == "" || chunk.ChunkID == "" {
		return errors.New("knowledge: invalid chunk")
	}
	idx.mu.Lock()
	defer idx.mu.Unlock()

	cp := cloneChunk(chunk)
	if cp.IndexVersion <= 0 {
		cp.IndexVersion = idx.activeVersionLocked(cp.WorkspaceID)
	}
	if cp.SourceKind == "" {
		cp.SourceKind = ChunkSourceDocument
	}

	list := idx.byWS[cp.WorkspaceID]
	for i, existing := range list {
		if existing.ChunkID == cp.ChunkID {
			list[i] = cp
			return nil
		}
	}
	idx.byWS[cp.WorkspaceID] = append(list, cp)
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

// DeleteByVersion removes every chunk in workspaceID with IndexVersion == version (F-903 rollback).
func (idx *InMemoryEncryptedVectorIndex) DeleteByVersion(_ context.Context, workspaceID string, version int) int {
	idx.mu.Lock()
	defer idx.mu.Unlock()
	list := idx.byWS[workspaceID]
	if len(list) == 0 {
		return 0
	}
	kept := list[:0]
	removed := 0
	for _, c := range list {
		if c.IndexVersion == version {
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

// PurgeExceptVersion removes every chunk in workspaceID whose IndexVersion != keepVersion (F-903 post-swap GC).
func (idx *InMemoryEncryptedVectorIndex) PurgeExceptVersion(_ context.Context, workspaceID string, keepVersion int) int {
	idx.mu.Lock()
	defer idx.mu.Unlock()
	list := idx.byWS[workspaceID]
	if len(list) == 0 {
		return 0
	}
	kept := list[:0]
	removed := 0
	for _, c := range list {
		if c.IndexVersion != keepVersion {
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

func (idx *InMemoryEncryptedVectorIndex) ChunkCountByVersion(workspaceID string, version int) int {
	idx.mu.RLock()
	defer idx.mu.RUnlock()
	count := 0
	for _, c := range idx.byWS[workspaceID] {
		if c.IndexVersion == version {
			count++
		}
	}
	return count
}

func (idx *InMemoryEncryptedVectorIndex) UpdateDocumentChunksMeta(workspaceID, docID, filename string, agentIDs, viewerAccountIDs []string) int {
	idx.mu.Lock()
	defer idx.mu.Unlock()
	updated := 0
	for _, c := range idx.byWS[workspaceID] {
		if c.DocID != docID {
			continue
		}
		if filename != "" {
			c.Filename = filename
		}
		if agentIDs != nil {
			c.AgentIDs = cloneStrings(agentIDs)
		}
		if viewerAccountIDs != nil {
			c.ViewerAccountIDs = cloneStrings(viewerAccountIDs)
		}
		updated++
	}
	return updated
}

func (idx *InMemoryEncryptedVectorIndex) ChunksForWorkspace(workspaceID string) []*EncryptedChunk {
	idx.mu.RLock()
	defer idx.mu.RUnlock()
	list := idx.byWS[workspaceID]
	out := make([]*EncryptedChunk, len(list))
	for i, c := range list {
		out[i] = cloneChunk(c)
	}
	return out
}

// ExportChunks returns a deep copy of all encrypted vector chunks for snapshot persistence.
func (idx *InMemoryEncryptedVectorIndex) ExportChunks() map[string][]*EncryptedChunk {
	idx.mu.RLock()
	defer idx.mu.RUnlock()
	out := make(map[string][]*EncryptedChunk, len(idx.byWS))
	for wsID, list := range idx.byWS {
		cpList := make([]*EncryptedChunk, len(list))
		for i, c := range list {
			cpList[i] = cloneChunk(c)
		}
		out[wsID] = cpList
	}
	return out
}

// ImportChunks restores persisted encrypted vector chunks, normalizing legacy defaults.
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
			cp := cloneChunk(c)
			if cp.IndexVersion <= 0 {
				cp.IndexVersion = 1
			}
			if cp.SourceKind == "" {
				cp.SourceKind = ChunkSourceDocument
			}
			cpList = append(cpList, cp)
		}
		restored[wsID] = cpList
	}
	idx.byWS = restored
}

// Search decrypts active-version workspace chunks app-side using dek and scores them with hybrid
// cosine similarity + BM25 lexical ranking (ADR-037, SP-02, F-903).
// Strictly filters to chunks where c.IndexVersion == activeVer (NEVER mixes versions).
func (idx *InMemoryEncryptedVectorIndex) Search(ctx context.Context, workspaceID, query string, dek []byte, topK int) ([]SearchHit, error) {
	activeVer := idx.ActiveVersion(workspaceID)
	return idx.SearchFiltered(ctx, workspaceID, query, dek, topK, activeVer, nil)
}

// SearchFiltered enforces F-903 version isolation AND F-904 pre-rank filtering strictly BEFORE
// decrypting any chunk payload or computing corpus BM25/cosine statistics.
func (idx *InMemoryEncryptedVectorIndex) SearchFiltered(_ context.Context, workspaceID, query string, dek []byte, topK int, activeVersion int, pred func(*EncryptedChunk) bool) ([]SearchHit, error) {
	if topK <= 0 {
		topK = 5
	}
	idx.mu.RLock()
	if activeVersion <= 0 {
		activeVersion = idx.activeVersionLocked(workspaceID)
	}
	raw := idx.byWS[workspaceID]
	chunks := make([]*EncryptedChunk, 0, len(raw))
	for _, c := range raw {
		// F-903 MUST: strictly match active IndexVersion (never mix versions in a single search).
		if c.IndexVersion != activeVersion {
			continue
		}
		// F-904 MUST: pre-rank predicate runs BEFORE decryption and BEFORE BM25/cosine scoring.
		if pred != nil && !pred(c) {
			continue
		}
		chunks = append(chunks, c)
	}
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
		seen := make(map[string]struct{}, len(qTokens))
		for _, qt := range qTokens {
			if _, dup := seen[qt]; dup {
				continue
			}
			seen[qt] = struct{}{}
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
			DocID:        d.chunk.DocID,
			ChunkID:      d.chunk.ChunkID,
			Filename:     d.chunk.Filename,
			Text:         d.payload.Text,
			Provenance:   d.chunk.Provenance,
			DataClass:    d.chunk.DataClass,
			CollectionID: d.chunk.CollectionID,
			SourceKind:   d.chunk.SourceKind,
			Suspicion:    d.chunk.Suspicion,
			Score:        score,
			Cosine:       cos,
			BM25:         rawBM25[i],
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

func cloneChunk(c *EncryptedChunk) *EncryptedChunk {
	if c == nil {
		return nil
	}
	cp := *c
	cp.AgentIDs = cloneStrings(c.AgentIDs)
	cp.ViewerAccountIDs = cloneStrings(c.ViewerAccountIDs)
	cp.WrappedDEK = append([]byte(nil), c.WrappedDEK...)
	cp.CiphertextBody = append([]byte(nil), c.CiphertextBody...)
	return &cp
}

func (s *Service) activeIndexVersionLocked(wsID string) int {
	if v := s.activeIndexVer[wsID]; v > 0 {
		return v
	}
	return 1
}

// GetActiveIndexVersion returns the active IndexVersion for wsID (defaults to 1).
func (s *Service) GetActiveIndexVersion(wsID string) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.activeIndexVersionLocked(wsID)
}

// GetIndexStateID returns a deterministic monotonic index state identifier for wsID (F-903 / R-04).
func (s *Service) GetIndexStateID(wsID string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ver := s.activeIndexVersionLocked(wsID)
	seq := s.indexStateID[wsID]
	return fmt.Sprintf("idx-v%d-s%d", ver, seq)
}

func (s *Service) bumpIndexStateLocked(wsID string) {
	if s.activeIndexVer[wsID] <= 0 {
		s.activeIndexVer[wsID] = 1
	}
	s.indexStateID[wsID]++
}

func (s *Service) bumpIndexState(wsID string) {
	s.mu.Lock()
	s.bumpIndexStateLocked(wsID)
	s.mu.Unlock()
}

// SearchKnowledge performs encrypted app-side hybrid cosine + BM25 search scoped strictly to wsID,
// immediately excluding expired 24h temporary attachments, non-active documents, memory chunks,
// and non-active index versions at read time (backward-compatible legacy signature).
func (s *Service) SearchKnowledge(ctx context.Context, wsID, query string, topK int) ([]SearchHit, error) {
	dek, _, _, err := s.workspaceDEK(ctx, wsID)
	if err != nil {
		return nil, err
	}
	now := s.clock().UTC()

	s.mu.RLock()
	activeVer := s.activeIndexVersionLocked(wsID)
	allowedDocs := make(map[string]struct{}, len(s.docs[wsID]))
	for id, d := range s.docs[wsID] {
		if d == nil || effectiveDocStatus(d) != DocStatusActive {
			continue
		}
		if d.Temporary && d.ExpiresAt != nil && !now.Before(*d.ExpiresAt) {
			continue
		}
		allowedDocs[id] = struct{}{}
	}
	s.mu.RUnlock()

	if len(allowedDocs) == 0 {
		return nil, nil
	}

	fetchK := topK
	if fetchK <= 0 {
		fetchK = 5
	}

	if vIdx, ok := s.index.(VersionedVectorIndex); ok {
		return vIdx.SearchFiltered(ctx, wsID, query, dek, fetchK, activeVer, func(c *EncryptedChunk) bool {
			if c.SourceKind != "" && c.SourceKind != ChunkSourceDocument {
				return false
			}
			_, allowed := allowedDocs[c.DocID]
			return allowed
		})
	}

	// Fallback for non-versioned custom VectorIndex implementations.
	hits, err := s.index.Search(ctx, wsID, query, dek, fetchK*4)
	if err != nil {
		return nil, err
	}
	filtered := make([]SearchHit, 0, min(fetchK, len(hits)))
	for _, h := range hits {
		if h.SourceKind != "" && h.SourceKind != ChunkSourceDocument {
			continue
		}
		if _, ok := allowedDocs[h.DocID]; !ok {
			continue
		}
		filtered = append(filtered, h)
		if len(filtered) >= fetchK {
			break
		}
	}
	return filtered, nil
}

// SearchKnowledgeFiltered implements F-904 pre-rank agent-level and actor-level knowledge search
// returning matched hits and the current workspace indexStateID.
//
// Pre-rank filtering rules (evaluated BEFORE decrypting or scoring any chunk):
//  1. Empty WorkspaceID or ActorAccountID -> fail-closed empty slice.
//  2. doc.WorkspaceID == wsID and doc.Status == "active".
//  3. If doc.Temporary: require !expired AND doc.ConversationID == filter.ConversationID
//     AND actor in doc.ViewerAccountIDs (or uploader).
//  4. Else (regular doc): require filter.AgentID in doc.AgentIDs
//     OR doc.ID in filter.AllowedDocIDs
//     OR (doc.CollectionID != "" && doc.CollectionID in filter.AllowedCollectionIDs).
//     Unbound agents MUST receive 0 hits.
//  5. len(doc.ViewerAccountIDs) == 0 || actor in doc.ViewerAccountIDs.
//  6. Exclude doc.Suspicion when filter.ExcludeSuspicious is true.
func (s *Service) SearchKnowledgeFiltered(ctx context.Context, filter SearchFilter) ([]SearchHit, string, error) {
	wsID := strings.TrimSpace(filter.WorkspaceID)
	actorID := strings.TrimSpace(filter.ActorAccountID)
	indexState := s.GetIndexStateID(wsID)

	// Rule 1: Fail-closed when workspace or actor is missing.
	if wsID == "" || actorID == "" {
		return nil, indexState, nil
	}

	now := s.clock().UTC()
	s.mu.RLock()
	activeVer := s.activeIndexVersionLocked(wsID)
	indexState = fmt.Sprintf("idx-v%d-s%d", activeVer, s.indexStateID[wsID])

	allowedDocs := make(map[string]struct{})
	for id, d := range s.docs[wsID] {
		if d == nil {
			continue
		}
		// Rule 2: Workspace & active status.
		if d.WorkspaceID != wsID || effectiveDocStatus(d) != DocStatusActive {
			continue
		}
		// Rule 6: Suspicion filter.
		if filter.ExcludeSuspicious && d.Suspicion {
			continue
		}
		if d.Temporary {
			// Rule 3: Temporary attachment boundary.
			if d.ExpiresAt != nil && !now.Before(*d.ExpiresAt) {
				continue
			}
			if strings.TrimSpace(filter.ConversationID) == "" || d.ConversationID != filter.ConversationID {
				continue
			}
			actorAllowed := slices.Contains(d.ViewerAccountIDs, actorID) ||
				(d.UploadedBy != "" && d.UploadedBy == actorID)
			if !actorAllowed {
				continue
			}
		} else {
			// Rule 4: Regular doc requires explicit agent, doc, or collection binding.
			bound := (filter.AgentID != "" && slices.Contains(d.AgentIDs, filter.AgentID)) ||
				slices.Contains(filter.AllowedDocIDs, d.ID) ||
				(d.CollectionID != "" && slices.Contains(filter.AllowedCollectionIDs, d.CollectionID))
			if !bound {
				continue
			}
			// Rule 5: Viewer account boundary.
			if len(d.ViewerAccountIDs) > 0 && !slices.Contains(d.ViewerAccountIDs, actorID) {
				continue
			}
		}
		allowedDocs[id] = struct{}{}
	}
	s.mu.RUnlock()

	if len(allowedDocs) == 0 {
		return nil, indexState, nil
	}

	dek, _, _, err := s.workspaceDEK(ctx, wsID)
	if err != nil {
		return nil, indexState, err
	}

	topK := filter.TopK
	if topK <= 0 {
		topK = 20 // F-904 default K
	}

	if vIdx, ok := s.index.(VersionedVectorIndex); ok {
		hits, err := vIdx.SearchFiltered(ctx, wsID, filter.Query, dek, topK, activeVer, func(c *EncryptedChunk) bool {
			if c.SourceKind != "" && c.SourceKind != ChunkSourceDocument {
				return false
			}
			_, ok := allowedDocs[c.DocID]
			return ok
		})
		return hits, indexState, err
	}

	hits, err := s.index.Search(ctx, wsID, filter.Query, dek, topK*4)
	if err != nil {
		return nil, indexState, err
	}
	filtered := make([]SearchHit, 0, min(topK, len(hits)))
	for _, h := range hits {
		if h.SourceKind != "" && h.SourceKind != ChunkSourceDocument {
			continue
		}
		if _, ok := allowedDocs[h.DocID]; !ok {
			continue
		}
		filtered = append(filtered, h)
		if len(filtered) >= topK {
			break
		}
	}
	return filtered, indexState, nil
}

// ReindexWorkspace atomically re-chunks and re-encrypts every active Document and every active
// unexpired Memory in wsID under nextVer = activeVer + 1 (F-903).
//
// On success: swaps activeIndexVer[wsID] = nextVer, increments indexStateID[wsID], and purges old version chunks.
// On error: rolls back all partial nextVer chunks so activeVer stays intact and searchable.
func (s *Service) ReindexWorkspace(ctx context.Context, wsID string) (newVersion int, indexedChunks int, err error) {
	s.reindexMu.Lock()
	defer s.reindexMu.Unlock()

	now := s.clock().UTC()

	s.mu.RLock()
	curVer := s.activeIndexVersionLocked(wsID)
	nextVer := curVer + 1

	docIDs := make([]string, 0, len(s.docs[wsID]))
	docSnaps := make(map[string]*Document, len(s.docs[wsID]))
	for id, d := range s.docs[wsID] {
		if d == nil || effectiveDocStatus(d) != DocStatusActive {
			continue
		}
		if d.Temporary && d.ExpiresAt != nil && !now.Before(*d.ExpiresAt) {
			continue
		}
		docIDs = append(docIDs, id)
		docSnaps[id] = cloneDocument(d)
	}
	sort.Strings(docIDs)

	memIDs := make([]string, 0, len(s.memories[wsID]))
	memSnaps := make(map[string]*StoredMemory, len(s.memories[wsID]))
	for id, sm := range s.memories[wsID] {
		if sm == nil || effectiveMemStatus(sm.Meta) != MemStatusActive {
			continue
		}
		if !sm.Meta.ExpiresAt.IsZero() && !now.Before(sm.Meta.ExpiresAt) {
			continue
		}
		memIDs = append(memIDs, id)
		memSnaps[id] = cloneStoredMemory(sm)
	}
	sort.Strings(memIDs)
	s.mu.RUnlock()

	rollback := func(cause error) (int, int, error) {
		if vIdx, ok := s.index.(VersionedVectorIndex); ok {
			vIdx.DeleteByVersion(ctx, wsID, nextVer)
		}
		return curVer, 0, cause
	}

	// Purge any orphaned partial nextVer chunks left behind by an interrupted prior attempt.
	if vIdx, ok := s.index.(VersionedVectorIndex); ok {
		vIdx.DeleteByVersion(ctx, wsID, nextVer)
	}

	wsDEK, wsWrapped, wsKeyVer, err := s.workspaceDEK(ctx, wsID)
	if err != nil {
		return rollback(err)
	}

	var c3DEK, c3Wrapped []byte
	var c3KeyVer int
	needC3 := false
	for _, id := range docIDs {
		if docSnaps[id].KeyScope == rpc.KeyScopeDC3Field {
			needC3 = true
			break
		}
	}
	if !needC3 {
		for _, id := range memIDs {
			if memSnaps[id].Meta.KeyScope == rpc.KeyScopeDC3Field || memSnaps[id].Meta.DataClass == manifest.DataClassC3 {
				needC3 = true
				break
			}
		}
	}
	if needC3 {
		c3DEK, c3Wrapped, c3KeyVer, err = s.workspaceC3DEK(ctx, wsID)
		if err != nil {
			return rollback(err)
		}
	}

	docChunkCounts := make(map[string]int, len(docIDs))
	totalChunks := 0

	// 1. Re-chunk and re-encrypt all active Documents (NEVER indexing HiddenSegments).
	for _, id := range docIDs {
		d := docSnaps[id]
		var body docBodyPayload
		if len(d.CiphertextBody) == 0 {
			continue
		}
		if d.KeyScope == rpc.KeyScopeDC3Field {
			err = envelope.DecryptBody("app.c3_side_value", "dc3_field", wsID, d.ID, c3DEK, d.CiphertextBody, &body)
		} else {
			err = envelope.DecryptBody("app.knowledge_document", "workspace", wsID, d.ID, wsDEK, d.CiphertextBody, &body)
		}
		if err != nil {
			return rollback(fmt.Errorf("knowledge: reindex decrypt doc %s: %w", d.ID, err))
		}
		n, idxErr := s.upsertDocumentChunks(ctx, d, body.ExtractedText, nextVer, wsDEK, wsWrapped, wsKeyVer)
		if idxErr != nil {
			return rollback(idxErr)
		}
		docChunkCounts[d.ID] = n
		totalChunks += n
	}

	// 2. Re-chunk and re-encrypt all active Memories (SourceKind = "memory").
	for _, id := range memIDs {
		sm := memSnaps[id]
		content, decErr := s.decryptMemoryBody(sm, wsID, wsDEK, c3DEK)
		if decErr != nil {
			return rollback(fmt.Errorf("knowledge: reindex decrypt memory %s: %w", sm.Meta.ID, decErr))
		}
		dek, wrapped, keyVer := wsDEK, wsWrapped, wsKeyVer
		table, scope := "app.knowledge_chunk", "workspace"
		if sm.Meta.DataClass == manifest.DataClassC3 || sm.Meta.KeyScope == rpc.KeyScopeDC3Field {
			dek, wrapped, keyVer = c3DEK, c3Wrapped, c3KeyVer
			table, scope = "app.c3_side_value", "dc3_field"
		}
		n, idxErr := s.upsertMemoryChunks(ctx, sm.Meta, content, nextVer, dek, wrapped, keyVer, table, scope)
		if idxErr != nil {
			return rollback(idxErr)
		}
		totalChunks += n
	}

	// 3. Atomically swap active index version & bump indexStateID.
	s.mu.Lock()
	s.activeIndexVer[wsID] = nextVer
	s.indexStateID[wsID]++
	for docID, cnt := range docChunkCounts {
		if d := s.docs[wsID][docID]; d != nil {
			d.ChunkCount = cnt
		}
	}
	if vIdx, ok := s.index.(VersionedVectorIndex); ok {
		vIdx.SetActiveVersion(wsID, nextVer)
	}
	s.mu.Unlock()

	// 4. Purge old version chunks now that activeVer is swapped.
	if vIdx, ok := s.index.(VersionedVectorIndex); ok {
		vIdx.PurgeExceptVersion(ctx, wsID, nextVer)
	}

	return nextVer, totalChunks, nil
}

func (s *Service) upsertDocumentChunks(ctx context.Context, doc *Document, cleanText string, indexVer int, dek, wrapped []byte, keyVer int) (int, error) {
	chunksText := splitChunks(strings.TrimSpace(cleanText), DefaultChunkRunes, DefaultChunkOverlap)
	for i, ch := range chunksText {
		chunkID := fmt.Sprintf("%s-iv%d-c%04d", doc.ID, indexVer, i)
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
		ct, err := envelope.EncryptBody("app.knowledge_chunk", "workspace", doc.WorkspaceID, chunkID, dek, payload)
		if err != nil {
			return i, fmt.Errorf("knowledge: encrypt doc chunk: %w", err)
		}
		if err := s.index.Upsert(ctx, &EncryptedChunk{
			ChunkID:          chunkID,
			WorkspaceID:      doc.WorkspaceID,
			DocID:            doc.ID,
			Filename:         doc.Filename,
			IndexVersion:     indexVer,
			SourceKind:       ChunkSourceDocument,
			CollectionID:     doc.CollectionID,
			AgentIDs:         cloneStrings(doc.AgentIDs),
			ViewerAccountIDs: cloneStrings(doc.ViewerAccountIDs),
			ConnectionID:     doc.ConnectionID,
			Suspicion:        doc.Suspicion,
			KeyScope:         rpc.KeyScopeWorkspace,
			Provenance:       manifest.ProvenanceExternal, // ALWAYS external per OD-68
			DataClass:        doc.DataClass,
			WrappedDEK:       wrapped,
			KeyVersion:       keyVer,
			CiphertextBody:   ct,
			TokenCount:       len(toks),
		}); err != nil {
			return i, err
		}
	}
	return len(chunksText), nil
}

func (s *Service) upsertMemoryChunks(ctx context.Context, meta MemoryItem, cleanText string, indexVer int, dek, wrapped []byte, keyVer int, table, scope string) (int, error) {
	chunksText := splitChunks(strings.TrimSpace(cleanText), DefaultChunkRunes, DefaultChunkOverlap)
	var agentIDs []string
	if meta.AgentID != "" {
		agentIDs = []string{meta.AgentID}
	}
	keyScope := meta.KeyScope
	if keyScope == "" {
		keyScope = rpc.KeyScopeWorkspace
	}
	for i, ch := range chunksText {
		chunkID := fmt.Sprintf("%s-iv%d-c%04d", meta.ID, indexVer, i)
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
		ct, err := envelope.EncryptBody(table, scope, meta.WorkspaceID, chunkID, dek, payload)
		if err != nil {
			return i, fmt.Errorf("knowledge: encrypt memory chunk: %w", err)
		}
		if err := s.index.Upsert(ctx, &EncryptedChunk{
			ChunkID:        chunkID,
			WorkspaceID:    meta.WorkspaceID,
			DocID:          meta.ID,
			Filename:       meta.AgentName,
			IndexVersion:   indexVer,
			SourceKind:     ChunkSourceMemory,
			AgentIDs:       agentIDs,
			ConnectionID:   meta.SourceConnectionID,
			Suspicion:      meta.Suspicion,
			KeyScope:       keyScope,
			Provenance:     meta.Provenance,
			DataClass:      meta.DataClass,
			WrappedDEK:     wrapped,
			KeyVersion:     keyVer,
			CiphertextBody: ct,
			TokenCount:     len(toks),
		}); err != nil {
			return i, err
		}
	}
	return len(chunksText), nil
}
