// SPDX-License-Identifier: AGPL-3.0-only
// Package knowledge implements DuckDuck's CP-34 (Knowledge Documents + Encrypted
// VectorIndex Hybrid Cosine/BM25 Search + Immediate Physical Delete QA-18) and
// CP-35 / PR-F F-900..F-914 guarantees:
//   - F-901 / F-905: Document extracted body encryption, HiddenSegments isolation,
//     replace/versioning, hold/quarantine, temporary attachment touch/promote, derived cascade
//   - F-903: Versioned EncryptedChunk IndexVersion, monotonic indexStateID, atomic ReindexWorkspace
//   - F-904: Pre-rank agent-level & actor-level knowledge binding boundary (fail-closed)
//   - F-906 / F-907 / F-908: Fail-closed external provenance default, placeholder/PII sanitization,
//     OD-48/D-C4 rejection, external->reference/30d lock, daily cap tracking
//   - F-909: Single-item owner confirmation, external-edit superseding, extend/hold/subject delete
//   - F-911: Encrypted ConversationSummary (E-107) with message & connection invalidation
//   - F-912: Workspace/agent/actor boundaries, agent unbind without doc deletion, disconnect preview
//   - F-913: Non-destructive forget candidate matching across memories & uploader-owned documents
//   - F-914: D-C3 separate key scope (KeyScopeDC3Field), third-party PII non-owner rejection,
//     SubjectLabel extraction, and relevance-gated retrieval.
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
	"slices"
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
	ExpiringSoonWindow   = 7 * 24 * time.Hour   // F-909: show "곧 잊어요" within 7 days of expiry

	DefaultDailyMemoryCap    = 50   // F-907: default 50 memories/day per agent
	DefaultThirdPartyMinRel  = 0.25 // F-914: relevance threshold for third-party memory retrieval
	DefaultForgetCardMaxItem = 20   // F-913: redirect to filtered memory screen when > 20 items

	RetainedAuditNoticeKo = "실행 기록과 감사 로그는 보안 보관 규칙에 따라 남아요."
	DeletedDocSourceLabel = "지운 문서"
)

// Document lifecycle statuses (F-901 / F-905).
const (
	DocStatusActive      = "active"
	DocStatusHeld        = "held"
	DocStatusQuarantined = "quarantined"
	DocStatusIndexing    = "indexing"
	DocStatusDeleting    = "deleting"
)

// Chunk source kinds (F-903).
const (
	ChunkSourceDocument = "document"
	ChunkSourceMemory   = "memory"
)

// Memory usage and lifecycle statuses (F-907 / F-909).
const (
	MemUsageReference  = "reference"
	MemUsagePreference = "preference"

	MemStatusActive     = "active"
	MemStatusHeld       = "held"
	MemStatusSuperseded = "superseded"
	MemStatusDeleting   = "deleting"
)

var (
	ErrDocNotFound                = errors.New("knowledge: document not found")
	ErrMemoryNotFound             = errors.New("knowledge: memory item not found")
	ErrEmptyContent               = errors.New("knowledge: content must not be empty")
	ErrInvalidDocStatus           = errors.New("knowledge: invalid document status")
	ErrThirdPartyExternalRejected = errors.New("knowledge: third-party memory from non-owner provenance rejected")
	ErrMemoryForbiddenContent     = errors.New("knowledge: forbidden memory content (D-C4 secret or OD-48 ephemeral credential)")
	ErrDailyMemoryCapExceeded     = errors.New("knowledge: daily memory cap exceeded")
)

// KeysClient captures the keysclient/core subset used for workspace and D-C3 DEK wrapping.
type KeysClient interface {
	WrapDEK(ctx context.Context, req rpc.WrapDEKReq) (*rpc.WrapDEKResp, error)
	UnwrapDEK(ctx context.Context, req rpc.UnwrapDEKReq) (*rpc.UnwrapDEKResp, error)
}

var _ KeysClient = (*keyscore.Client)(nil)

// WorkspaceDEKRecord persists either the keys-wrapped DEK or local fallback DEK
// (stored inside core_state.enc which is itself AES-256-GCM encrypted).
type WorkspaceDEKRecord struct {
	WrappedDEK []byte `json:"wrapped_dek,omitempty"`
	KeyVersion int    `json:"key_version"`
	LocalDEK   []byte `json:"local_dek,omitempty"`
}

// Snapshot holds serializable encrypted knowledge documents, vector chunks, memories,
// summaries, index state versions, daily caps, and wrapped workspace/D-C3 DEKs.
type Snapshot struct {
	WorkspaceDEKs       map[string]WorkspaceDEKRecord        `json:"workspace_deks,omitempty"`
	WorkspaceC3DEKs     map[string]WorkspaceDEKRecord        `json:"workspace_c3_deks,omitempty"`
	ActiveIndexVersions map[string]int                       `json:"active_index_versions,omitempty"`
	IndexStateIDs       map[string]int64                     `json:"index_state_ids,omitempty"`
	Documents           map[string]map[string]*Document      `json:"documents,omitempty"`
	Chunks              map[string][]*EncryptedChunk         `json:"chunks,omitempty"`
	Memories            map[string]map[string]*StoredMemory  `json:"memories,omitempty"`
	Summaries           map[string]map[string]*StoredSummary `json:"summaries,omitempty"`
	DailyMemCount       map[string]int                       `json:"daily_mem_count,omitempty"`
}

// Config configures the Knowledge & Memory Service (CP-34, CP-35, F-900..F-914).
type Config struct {
	KeysClient KeysClient
	Index      VectorIndex
	Clock      func() time.Time
}

type wrappedDEKMeta struct {
	wrapped []byte
	keyVer  int
}

// Service implements CP-34 (Knowledge + VectorIndex), CP-35 (Agent Memory + Forget),
// and PR-F F-900..F-914 guarantees.
type Service struct {
	keys  KeysClient
	index VectorIndex
	clock func() time.Time

	reindexMu sync.Mutex // serializes ReindexWorkspace without blocking readers

	mu             sync.RWMutex
	wsDEKs         map[string][]byte                    // workspaceID -> cached 32-byte workspace DEK
	wsWrap         map[string]wrappedDEKMeta            // workspaceID -> wrapped workspace DEK metadata
	wsC3DEKs       map[string][]byte                    // workspaceID -> cached 32-byte D-C3 field DEK (F-914)
	wsC3Wrap       map[string]wrappedDEKMeta            // workspaceID -> wrapped D-C3 field DEK metadata
	activeIndexVer map[string]int                       // workspaceID -> active EncryptedChunk IndexVersion (default 1)
	indexStateID   map[string]int64                     // workspaceID -> monotonic index state counter (F-903)
	docs           map[string]map[string]*Document      // workspaceID -> docID -> Document
	memories       map[string]map[string]*StoredMemory  // workspaceID -> memID -> encrypted memory
	summaries      map[string]map[string]*StoredSummary // workspaceID -> conversationID -> encrypted summary (F-911)
	dailyMemCount  map[string]int                       // "wsID|agentID|YYYY-MM-DD" -> daily write count (F-907)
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
		keys:           cfg.KeysClient,
		index:          idx,
		clock:          clk,
		wsDEKs:         make(map[string][]byte),
		wsWrap:         make(map[string]wrappedDEKMeta),
		wsC3DEKs:       make(map[string][]byte),
		wsC3Wrap:       make(map[string]wrappedDEKMeta),
		activeIndexVer: make(map[string]int),
		indexStateID:   make(map[string]int64),
		docs:           make(map[string]map[string]*Document),
		memories:       make(map[string]map[string]*StoredMemory),
		summaries:      make(map[string]map[string]*StoredSummary),
		dailyMemCount:  make(map[string]int),
	}
}

// VectorIndex exposes the underlying VectorIndex for direct benchmarking (SP-02).
func (s *Service) VectorIndex() VectorIndex {
	return s.index
}

// DeleteWorkspace physically deletes all documents, vector chunks, memories, summaries,
// index state, daily counters, and cached workspace + D-C3 DEKs for wsID (F-819 / F-912).
func (s *Service) DeleteWorkspace(ctx context.Context, wsID string) (docsDeleted int, memsDeleted int) {
	s.mu.Lock()
	var docIDs []string
	for id := range s.docs[wsID] {
		docIDs = append(docIDs, id)
	}
	var memIDs []string
	for id := range s.memories[wsID] {
		memIDs = append(memIDs, id)
	}
	docsDeleted = len(docIDs)
	memsDeleted = len(memIDs)
	delete(s.docs, wsID)
	delete(s.memories, wsID)
	delete(s.summaries, wsID)
	delete(s.activeIndexVer, wsID)
	delete(s.indexStateID, wsID)
	prefix := wsID + "|"
	for k := range s.dailyMemCount {
		if strings.HasPrefix(k, prefix) {
			delete(s.dailyMemCount, k)
		}
	}
	if dek, ok := s.wsDEKs[wsID]; ok {
		envelope.Zeroize(dek)
		delete(s.wsDEKs, wsID)
	}
	delete(s.wsWrap, wsID)
	if c3dek, ok := s.wsC3DEKs[wsID]; ok {
		envelope.Zeroize(c3dek)
		delete(s.wsC3DEKs, wsID)
	}
	delete(s.wsC3Wrap, wsID)
	s.mu.Unlock()

	for _, id := range docIDs {
		s.index.DeleteByDocument(ctx, wsID, id)
	}
	for _, id := range memIDs {
		s.index.DeleteByDocument(ctx, wsID, id)
	}
	return docsDeleted, memsDeleted
}

// ExportSnapshot returns a deep copy of all encrypted documents, vector chunks, memories,
// summaries, index state versions, daily caps, and DEK metadata.
func (s *Service) ExportSnapshot() Snapshot {
	s.mu.RLock()
	snap := Snapshot{
		WorkspaceDEKs:       exportDEKMap(s.wsDEKs, s.wsWrap),
		WorkspaceC3DEKs:     exportDEKMap(s.wsC3DEKs, s.wsC3Wrap),
		ActiveIndexVersions: make(map[string]int, len(s.activeIndexVer)),
		IndexStateIDs:       make(map[string]int64, len(s.indexStateID)),
		Documents:           make(map[string]map[string]*Document, len(s.docs)),
		Memories:            make(map[string]map[string]*StoredMemory, len(s.memories)),
		Summaries:           make(map[string]map[string]*StoredSummary, len(s.summaries)),
		DailyMemCount:       make(map[string]int, len(s.dailyMemCount)),
	}
	for wsID, ver := range s.activeIndexVer {
		snap.ActiveIndexVersions[wsID] = ver
	}
	for wsID, st := range s.indexStateID {
		snap.IndexStateIDs[wsID] = st
	}
	for wsID, docMap := range s.docs {
		cpMap := make(map[string]*Document, len(docMap))
		for id, d := range docMap {
			cpMap[id] = cloneDocument(d)
		}
		snap.Documents[wsID] = cpMap
	}
	for wsID, memMap := range s.memories {
		cpMap := make(map[string]*StoredMemory, len(memMap))
		for id, sm := range memMap {
			cpMap[id] = cloneStoredMemory(sm)
		}
		snap.Memories[wsID] = cpMap
	}
	for wsID, sumMap := range s.summaries {
		cpMap := make(map[string]*StoredSummary, len(sumMap))
		for convID, ss := range sumMap {
			cpMap[convID] = cloneStoredSummary(ss)
		}
		snap.Summaries[wsID] = cpMap
	}
	for k, v := range s.dailyMemCount {
		snap.DailyMemCount[k] = v
	}
	s.mu.RUnlock()

	if memIdx, ok := s.index.(*InMemoryEncryptedVectorIndex); ok {
		snap.Chunks = memIdx.ExportChunks()
	}
	return snap
}

// ImportSnapshot restores persisted encrypted documents, vector chunks, memories,
// summaries, index state versions, daily caps, and DEK metadata.
func (s *Service) ImportSnapshot(snap Snapshot) {
	s.mu.Lock()
	if snap.WorkspaceDEKs != nil {
		s.wsDEKs, s.wsWrap = importDEKMap(snap.WorkspaceDEKs)
	}
	if snap.WorkspaceC3DEKs != nil {
		s.wsC3DEKs, s.wsC3Wrap = importDEKMap(snap.WorkspaceC3DEKs)
	}
	if snap.ActiveIndexVersions != nil {
		vers := make(map[string]int, len(snap.ActiveIndexVersions))
		for wsID, ver := range snap.ActiveIndexVersions {
			if ver <= 0 {
				ver = 1
			}
			vers[wsID] = ver
		}
		s.activeIndexVer = vers
	}
	if snap.IndexStateIDs != nil {
		states := make(map[string]int64, len(snap.IndexStateIDs))
		for wsID, st := range snap.IndexStateIDs {
			states[wsID] = st
		}
		s.indexStateID = states
	}
	if snap.Documents != nil {
		docs := make(map[string]map[string]*Document, len(snap.Documents))
		for wsID, docMap := range snap.Documents {
			cpMap := make(map[string]*Document, len(docMap))
			for id, d := range docMap {
				if d == nil {
					continue
				}
				cp := cloneDocument(d)
				if cp.Status == "" {
					cp.Status = DocStatusActive
				}
				if cp.Version <= 0 {
					cp.Version = 1
				}
				cp.Provenance = manifest.ProvenanceExternal // OD-68 invariant
				cpMap[id] = cp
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
				cp := cloneStoredMemory(sm)
				if !cp.Meta.Provenance.Valid() {
					cp.Meta.Provenance = manifest.ProvenanceExternal // F-908 fail-closed
				}
				if cp.Meta.Status == "" {
					cp.Meta.Status = MemStatusActive
				}
				if cp.Meta.Usage == "" {
					cp.Meta.Usage = MemUsageReference
				}
				cp.Meta.SourceConnectionID, cp.Meta.SourceConnectionIDs = normalizeConnIDs(cp.Meta.SourceConnectionID, cp.Meta.SourceConnectionIDs)
				cpMap[id] = cp
			}
			mems[wsID] = cpMap
		}
		s.memories = mems
	}
	if snap.Summaries != nil {
		sums := make(map[string]map[string]*StoredSummary, len(snap.Summaries))
		for wsID, sumMap := range snap.Summaries {
			cpMap := make(map[string]*StoredSummary, len(sumMap))
			for convID, ss := range sumMap {
				if ss == nil {
					continue
				}
				cp := cloneStoredSummary(ss)
				if !cp.Provenance.Valid() {
					cp.Provenance = manifest.ProvenanceExternal // F-908 fail-closed
				}
				cpMap[convID] = cp
			}
			sums[wsID] = cpMap
		}
		s.summaries = sums
	}
	if snap.DailyMemCount != nil {
		counts := make(map[string]int, len(snap.DailyMemCount))
		for k, v := range snap.DailyMemCount {
			counts[k] = v
		}
		s.dailyMemCount = counts
	}
	versCopy := make(map[string]int, len(s.activeIndexVer))
	for wsID, ver := range s.activeIndexVer {
		versCopy[wsID] = ver
	}
	s.mu.Unlock()

	if snap.Chunks != nil {
		if memIdx, ok := s.index.(*InMemoryEncryptedVectorIndex); ok {
			memIdx.ImportChunks(snap.Chunks)
		}
	}
	if vIdx, ok := s.index.(VersionedVectorIndex); ok {
		for wsID, ver := range versCopy {
			vIdx.SetActiveVersion(wsID, ver)
		}
	}
}

func exportDEKMap(plain map[string][]byte, wraps map[string]wrappedDEKMeta) map[string]WorkspaceDEKRecord {
	out := make(map[string]WorkspaceDEKRecord)
	seen := make(map[string]struct{})
	for wsID := range wraps {
		seen[wsID] = struct{}{}
	}
	for wsID := range plain {
		seen[wsID] = struct{}{}
	}
	for wsID := range seen {
		meta := wraps[wsID]
		rec := WorkspaceDEKRecord{KeyVersion: meta.keyVer}
		if len(meta.wrapped) > 0 {
			rec.WrappedDEK = append([]byte(nil), meta.wrapped...)
		} else if dek := plain[wsID]; len(dek) > 0 {
			if rec.KeyVersion <= 0 {
				rec.KeyVersion = 1
			}
			rec.LocalDEK = append([]byte(nil), dek...)
		}
		out[wsID] = rec
	}
	return out
}

func importDEKMap(records map[string]WorkspaceDEKRecord) (map[string][]byte, map[string]wrappedDEKMeta) {
	plain := make(map[string][]byte)
	wraps := make(map[string]wrappedDEKMeta, len(records))
	for wsID, rec := range records {
		wraps[wsID] = wrappedDEKMeta{
			wrapped: append([]byte(nil), rec.WrappedDEK...),
			keyVer:  rec.KeyVersion,
		}
		if len(rec.WrappedDEK) == 0 && len(rec.LocalDEK) == envelope.DEKSize {
			plain[wsID] = append([]byte(nil), rec.LocalDEK...)
		}
	}
	return plain, wraps
}

func (s *Service) workspaceDEK(ctx context.Context, wsID string) ([]byte, []byte, int, error) {
	return s.scopedDEK(ctx, wsID, rpc.KeyScopeWorkspace, "app.knowledge_chunk", "ws-dek-"+wsID, false)
}

// workspaceC3DEK returns the separate D-C3 field-level 32-byte DEK for wsID (F-914).
// It uses rpc.KeyScopeDC3Field, table "app.c3_side_value", and record "ws-dc3-dek-"+wsID,
// and generates a distinct 32-byte key in local fallback mode as well.
func (s *Service) workspaceC3DEK(ctx context.Context, wsID string) ([]byte, []byte, int, error) {
	return s.scopedDEK(ctx, wsID, rpc.KeyScopeDC3Field, "app.c3_side_value", "ws-dc3-dek-"+wsID, true)
}

func (s *Service) scopedDEK(ctx context.Context, wsID string, scope rpc.KeyScope, table, recordID string, isC3 bool) ([]byte, []byte, int, error) {
	s.mu.RLock()
	deks := s.wsDEKs
	wraps := s.wsWrap
	if isC3 {
		deks = s.wsC3DEKs
		wraps = s.wsC3Wrap
	}
	if dek, ok := deks[wsID]; ok {
		meta := wraps[wsID]
		s.mu.RUnlock()
		return dek, meta.wrapped, meta.keyVer, nil
	}
	existingWrap, hasWrap := wraps[wsID]
	s.mu.RUnlock()

	// If a wrapped DEK was restored from snapshot, unwrap it via keys role on demand.
	if hasWrap && len(existingWrap.wrapped) > 0 {
		if s.keys == nil {
			return nil, nil, 0, fmt.Errorf("knowledge: keys client unavailable to unwrap persisted %s DEK", scope)
		}
		unwrapResp, err := s.keys.UnwrapDEK(ctx, rpc.UnwrapDEKReq{
			Scope:      scope,
			ScopeID:    wsID,
			Table:      table,
			RecordID:   recordID,
			WrappedDEK: existingWrap.wrapped,
			KeyVersion: existingWrap.keyVer,
		})
		if err != nil {
			return nil, nil, 0, fmt.Errorf("knowledge: unwrap %s DEK: %w", scope, err)
		}
		dek := append([]byte(nil), unwrapResp.PlaintextDEK...)
		s.mu.Lock()
		deks = s.wsDEKs
		wraps = s.wsWrap
		if isC3 {
			deks = s.wsC3DEKs
			wraps = s.wsC3Wrap
		}
		if cached, ok := deks[wsID]; ok {
			meta := wraps[wsID]
			s.mu.Unlock()
			envelope.Zeroize(dek)
			return cached, meta.wrapped, meta.keyVer, nil
		}
		deks[wsID] = dek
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
			Scope:        scope,
			ScopeID:      wsID,
			Table:        table,
			RecordID:     recordID,
			PlaintextDEK: dek,
		})
		if err != nil {
			envelope.Zeroize(dek)
			return nil, nil, 0, fmt.Errorf("knowledge: wrap %s DEK: %w", scope, err)
		}
		wrapped = resp.WrappedDEK
		keyVer = resp.KeyVersion
	}

	s.mu.Lock()
	deks = s.wsDEKs
	wraps = s.wsWrap
	if isC3 {
		deks = s.wsC3DEKs
		wraps = s.wsC3Wrap
	}
	if existing, ok := deks[wsID]; ok {
		meta := wraps[wsID]
		s.mu.Unlock()
		envelope.Zeroize(dek)
		return existing, meta.wrapped, meta.keyVer, nil
	}
	deks[wsID] = dek
	wraps[wsID] = wrappedDEKMeta{wrapped: wrapped, keyVer: keyVer}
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

func newID(prefix string) string {
	var b [8]byte
	_, _ = io.ReadFull(rand.Reader, b[:])
	return prefix + "-" + hex.EncodeToString(b[:])
}

func cloneStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func dedupStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, item := range in {
		trimmed := strings.TrimSpace(item)
		if trimmed == "" || slices.Contains(out, trimmed) {
			continue
		}
		out = append(out, trimmed)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func normalizeConnIDs(single string, list []string) (string, []string) {
	all := make([]string, 0, len(list)+1)
	if s := strings.TrimSpace(single); s != "" {
		all = append(all, s)
	}
	for _, id := range list {
		if t := strings.TrimSpace(id); t != "" && !slices.Contains(all, t) {
			all = append(all, t)
		}
	}
	if len(all) == 0 {
		return "", nil
	}
	return all[0], all
}

func dataClassRank(dc manifest.DataClass) int {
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

func maxDataClass(a, b manifest.DataClass) manifest.DataClass {
	if dataClassRank(a) >= dataClassRank(b) {
		return a
	}
	return b
}

func makePreview(s string, maxRunes int) string {
	trimmed := strings.TrimSpace(s)
	runes := []rune(trimmed)
	if maxRunes <= 0 || len(runes) <= maxRunes {
		return trimmed
	}
	return string(runes[:maxRunes]) + "…"
}
