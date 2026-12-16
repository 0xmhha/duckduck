// SPDX-License-Identifier: AGPL-3.0-only

package knowledge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/lib/envelope"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

// fakeKeysClient simulates the keys role to verify exact Scope, Table, and RecordID for D-C3 separation.
type fakeKeysClient struct {
	mu          sync.Mutex
	wrapCalls   []rpc.WrapDEKReq
	unwrapCalls []rpc.UnwrapDEKReq
	store       map[string][]byte
}

func newFakeKeysClient() *fakeKeysClient {
	return &fakeKeysClient{store: make(map[string][]byte)}
}

func (f *fakeKeysClient) WrapDEK(_ context.Context, req rpc.WrapDEKReq) (*rpc.WrapDEKResp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.wrapCalls = append(f.wrapCalls, req)
	key := string(req.Scope) + "|" + req.ScopeID + "|" + req.Table + "|" + req.RecordID
	wrapped := append([]byte("wrapped:"+key+":"), req.PlaintextDEK...)
	f.store[key] = append([]byte(nil), req.PlaintextDEK...)
	return &rpc.WrapDEKResp{WrappedDEK: wrapped, KeyVersion: 1}, nil
}

func (f *fakeKeysClient) UnwrapDEK(_ context.Context, req rpc.UnwrapDEKReq) (*rpc.UnwrapDEKResp, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unwrapCalls = append(f.unwrapCalls, req)
	key := string(req.Scope) + "|" + req.ScopeID + "|" + req.Table + "|" + req.RecordID
	plain, ok := f.store[key]
	if !ok {
		return nil, errors.New("fakeKeysClient: wrapped key not found for " + key)
	}
	return &rpc.UnwrapDEKResp{PlaintextDEK: append([]byte(nil), plain...)}, nil
}

// failingUpsertIndex embeds InMemoryEncryptedVectorIndex and fails Upsert after failAfter calls.
type failingUpsertIndex struct {
	*InMemoryEncryptedVectorIndex
	mu        sync.Mutex
	failAfter int
	calls     int
	armed     bool
}

func (f *failingUpsertIndex) Upsert(ctx context.Context, chunk *EncryptedChunk) error {
	f.mu.Lock()
	if f.armed {
		f.calls++
		if f.calls > f.failAfter {
			f.mu.Unlock()
			return errors.New("injected upsert failure during reindex")
		}
	}
	f.mu.Unlock()
	return f.InMemoryEncryptedVectorIndex.Upsert(ctx, chunk)
}

func testClock(start time.Time) (func() time.Time, func(time.Duration)) {
	var mu sync.Mutex
	cur := start
	clk := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}
	adv := func(d time.Duration) {
		mu.Lock()
		cur = cur.Add(d)
		mu.Unlock()
	}
	return clk, adv
}

// 1. F-908: Invalid/empty provenance MUST default to external (NEVER owner).
func TestF908_InvalidProvenanceDefaultsToExternal(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	clk, _ := testClock(now)
	svc := NewService(Config{Clock: clk})
	wsID := "ws-f908"

	// Empty provenance via AddMemory -> MUST become external, usage=reference, 30d TTL.
	m1, err := svc.AddMemory(ctx, wsID, "ag-1", "비서", "프로젝트 마감일은 다음 주 금요일", "", "self", "")
	if err != nil {
		t.Fatalf("AddMemory empty provenance: %v", err)
	}
	if m1.Provenance != manifest.ProvenanceExternal {
		t.Fatalf("F-908 violated: empty provenance defaulted to %q instead of external", m1.Provenance)
	}
	if m1.Usage != MemUsageReference {
		t.Fatalf("expected external usage=reference, got %q", m1.Usage)
	}
	if m1.ExpiresAt.Sub(now) != ExpiryExternalOrC3 {
		t.Fatalf("expected 30d TTL for defaulted external memory, got %v", m1.ExpiresAt.Sub(now))
	}

	// Bogus provenance via AddMemoryDetailed requesting preference -> MUST become external + reference.
	m2, err := svc.AddMemoryDetailed(ctx, AddMemoryOptions{
		WorkspaceID: wsID,
		AgentID:     "ag-1",
		Content:     "항상 창가 자리를 선호한다",
		Provenance:  manifest.Provenance("spoofed"),
		Usage:       MemUsagePreference,
	})
	if err != nil {
		t.Fatalf("AddMemoryDetailed bogus provenance: %v", err)
	}
	if m2.Provenance != manifest.ProvenanceExternal || m2.Usage != MemUsageReference {
		t.Fatalf("F-908 violated: bogus provenance produced prov=%q usage=%q", m2.Provenance, m2.Usage)
	}

	// Conversation summary with invalid provenance -> MUST default to external.
	sum, err := svc.UpsertConversationSummary(ctx, ConversationSummary{
		WorkspaceID:    wsID,
		AgentID:        "ag-1",
		ConversationID: "conv-1",
		Text:           "이전 대화에서 프로젝트 일정 검토",
		Provenance:     "",
	})
	if err != nil {
		t.Fatalf("UpsertConversationSummary: %v", err)
	}
	if sum.Provenance != manifest.ProvenanceExternal {
		t.Fatalf("F-908 violated on summary: got provenance=%q", sum.Provenance)
	}

	// Legacy snapshot with empty provenance -> ImportSnapshot normalizes to external.
	snap := svc.ExportSnapshot()
	snap.Memories[wsID][m1.ID].Meta.Provenance = ""
	restored := NewService(Config{Clock: clk})
	restored.ImportSnapshot(snap)
	got, err := restored.GetMemory(ctx, wsID, m1.ID)
	if err != nil {
		t.Fatalf("GetMemory after import: %v", err)
	}
	if got.Provenance != manifest.ProvenanceExternal {
		t.Fatalf("F-908 violated after ImportSnapshot: got provenance=%q", got.Provenance)
	}
}

// 2. F-903: EncryptedChunk IndexVersion isolation, atomic ReindexWorkspace, and rollback on failure.
func TestF903_IndexVersionAtomicReindexAndRollback(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	clk, _ := testClock(now)
	baseIdx := NewEncryptedVectorIndex()
	failIdx := &failingUpsertIndex{InMemoryEncryptedVectorIndex: baseIdx}
	svc := NewService(Config{Index: failIdx, Clock: clk})
	wsID := "ws-f903"

	doc1, err := svc.UploadDocumentDetailed(ctx, wsID, "policy.txt", "클라우드 보안 정책 문서 알파", UploadOptions{
		AgentIDs: []string{"ag-1"},
	})
	if err != nil {
		t.Fatalf("upload doc1: %v", err)
	}
	doc2, err := svc.UploadDocumentDetailed(ctx, wsID, "guide.txt", "배포 자동화 가이드 베타", UploadOptions{
		AgentIDs: []string{"ag-1"},
	})
	if err != nil {
		t.Fatalf("upload doc2: %v", err)
	}
	mem1, err := svc.AddMemory(ctx, wsID, "ag-1", "비서", "매주 월요일 오전 스탠드업 요약", manifest.ProvenanceOwner, "self", "")
	if err != nil {
		t.Fatalf("add mem1: %v", err)
	}

	if ver := svc.GetActiveIndexVersion(wsID); ver != 1 {
		t.Fatalf("expected initial active index version 1, got %d", ver)
	}
	// Verify both document and memory chunks exist under version 1.
	v1Chunks := baseIdx.ChunksForWorkspace(wsID)
	var docChunks, memChunks int
	for _, c := range v1Chunks {
		if c.IndexVersion != 1 {
			t.Fatalf("expected chunk IndexVersion=1, got %d", c.IndexVersion)
		}
		if c.SourceKind == ChunkSourceDocument {
			docChunks++
		} else if c.SourceKind == ChunkSourceMemory {
			memChunks++
		}
	}
	if docChunks != 2 || memChunks != 1 {
		t.Fatalf("expected 2 doc chunks + 1 mem chunk under v1, got doc=%d mem=%d", docChunks, memChunks)
	}

	// Inject a stale/future v2 chunk manually while activeVer == 1 -> Search MUST strictly filter to activeVer == 1!
	dek, wrapped, keyVer, err := svc.workspaceDEK(ctx, wsID)
	if err != nil {
		t.Fatal(err)
	}
	v2Payload := chunkPlainPayload{
		Text:   "미래버전전용키워드Q99",
		Vector: ComputeEmbedding("미래버전전용키워드Q99"),
		Terms:  map[string]int{"미래버전전용키워드q99": 1},
	}
	v2CT, err := envelope.EncryptBody("app.knowledge_chunk", "workspace", wsID, "ghost-v2-c0", dek, v2Payload)
	if err != nil {
		t.Fatal(err)
	}
	if err := baseIdx.Upsert(ctx, &EncryptedChunk{
		ChunkID:        "ghost-v2-c0",
		WorkspaceID:    wsID,
		DocID:          doc1.ID,
		Filename:       doc1.Filename,
		IndexVersion:   2,
		SourceKind:     ChunkSourceDocument,
		Provenance:     manifest.ProvenanceExternal,
		DataClass:      manifest.DataClassC1,
		WrappedDEK:     wrapped,
		KeyVersion:     keyVer,
		CiphertextBody: v2CT,
		TokenCount:     1,
	}); err != nil {
		t.Fatal(err)
	}
	ghostHits, err := baseIdx.Search(ctx, wsID, "미래버전전용키워드Q99", dek, 5)
	if err != nil {
		t.Fatalf("Search failed: %v", err)
	}
	for _, h := range ghostHits {
		if h.ChunkID == "ghost-v2-c0" {
			t.Fatalf("F-903 violated: Search returned IndexVersion=2 chunk while activeVer=1: %+v", h)
		}
	}
	// Flip active version temporarily on an isolated workspace to prove Search returns ONLY activeVer chunks.
	baseIdx.SetActiveVersion("ws-ver-iso", 1)
	isoDEK, isoWrap, isoKV, _ := svc.workspaceDEK(ctx, "ws-ver-iso")
	isoCT1, _ := envelope.EncryptBody("app.knowledge_chunk", "workspace", "ws-ver-iso", "iso-v1", isoDEK, chunkPlainPayload{
		Text: "버전원전용문서", Vector: ComputeEmbedding("버전원전용문서"), Terms: map[string]int{"버전원전용문서": 1},
	})
	isoCT2, _ := envelope.EncryptBody("app.knowledge_chunk", "workspace", "ws-ver-iso", "iso-v2", isoDEK, chunkPlainPayload{
		Text: "버전투전용문서", Vector: ComputeEmbedding("버전투전용문서"), Terms: map[string]int{"버전투전용문서": 1},
	})
	_ = baseIdx.Upsert(ctx, &EncryptedChunk{ChunkID: "iso-v1", WorkspaceID: "ws-ver-iso", DocID: "d1", IndexVersion: 1, SourceKind: ChunkSourceDocument, Provenance: manifest.ProvenanceExternal, DataClass: manifest.DataClassC1, WrappedDEK: isoWrap, KeyVersion: isoKV, CiphertextBody: isoCT1, TokenCount: 1})
	_ = baseIdx.Upsert(ctx, &EncryptedChunk{ChunkID: "iso-v2", WorkspaceID: "ws-ver-iso", DocID: "d2", IndexVersion: 2, SourceKind: ChunkSourceDocument, Provenance: manifest.ProvenanceExternal, DataClass: manifest.DataClassC1, WrappedDEK: isoWrap, KeyVersion: isoKV, CiphertextBody: isoCT2, TokenCount: 1})
	isoH1, _ := baseIdx.Search(ctx, "ws-ver-iso", "버전투전용문서", isoDEK, 10)
	for _, h := range isoH1 {
		if h.ChunkID == "iso-v2" {
			t.Fatalf("F-903 violated: v2 chunk returned when activeVer=1: %+v", h)
		}
	}
	baseIdx.SetActiveVersion("ws-ver-iso", 2)
	isoH2, _ := baseIdx.Search(ctx, "ws-ver-iso", "버전투전용문서", isoDEK, 10)
	if len(isoH2) != 1 || isoH2[0].ChunkID != "iso-v2" {
		t.Fatalf("F-903 violated: expected only iso-v2 when activeVer=2, got %+v", isoH2)
	}

	// Atomic ReindexWorkspace -> advances to v2, indexes active docs + active memories, purges v1!
	stateBefore := svc.GetIndexStateID(wsID)
	newVer, indexed, err := svc.ReindexWorkspace(ctx, wsID)
	if err != nil {
		t.Fatalf("ReindexWorkspace failed: %v", err)
	}
	if newVer != 2 || indexed != 3 {
		t.Fatalf("expected newVer=2 indexed=3 (2 docs + 1 mem), got ver=%d indexed=%d", newVer, indexed)
	}
	if svc.GetActiveIndexVersion(wsID) != 2 {
		t.Fatalf("expected active index version 2, got %d", svc.GetActiveIndexVersion(wsID))
	}
	stateAfter := svc.GetIndexStateID(wsID)
	if stateAfter == stateBefore || !strings.HasPrefix(stateAfter, "idx-v2-") {
		t.Fatalf("expected indexStateID to advance to v2, before=%q after=%q", stateBefore, stateAfter)
	}
	if baseIdx.ChunkCountByVersion(wsID, 1) != 0 {
		t.Fatalf("expected v1 chunks purged after swap, remaining=%d", baseIdx.ChunkCountByVersion(wsID, 1))
	}
	if baseIdx.ChunkCountByVersion(wsID, 2) != 3 {
		t.Fatalf("expected 3 v2 chunks, got %d", baseIdx.ChunkCountByVersion(wsID, 2))
	}

	// Search still finds doc1 and doc2 cleanly on v2.
	hits, _, err := svc.SearchKnowledgeFiltered(ctx, SearchFilter{
		WorkspaceID:    wsID,
		AgentID:        "ag-1",
		ActorAccountID: "acct-1",
		Query:          "클라우드 보안 정책 알파",
	})
	if err != nil || len(hits) == 0 || hits[0].DocID != doc1.ID {
		t.Fatalf("expected hit for doc1 on v2, got hits=%+v err=%v", hits, err)
	}

	// Rollback test: arm failingUpsertIndex to fail on the 2nd chunk during v3 reindex!
	failIdx.mu.Lock()
	failIdx.armed = true
	failIdx.failAfter = 1
	failIdx.calls = 0
	failIdx.mu.Unlock()

	retVer, retCount, err := svc.ReindexWorkspace(ctx, wsID)
	if err == nil {
		t.Fatal("expected ReindexWorkspace to fail on injected Upsert error")
	}
	if retVer != 2 || retCount != 0 {
		t.Fatalf("expected rollback to return curVer=2 count=0, got ver=%d count=%d", retVer, retCount)
	}
	if svc.GetActiveIndexVersion(wsID) != 2 {
		t.Fatalf("active version must remain 2 after rollback, got %d", svc.GetActiveIndexVersion(wsID))
	}
	if svc.GetIndexStateID(wsID) != stateAfter {
		t.Fatalf("indexStateID must not advance on failed reindex: got %q want %q", svc.GetIndexStateID(wsID), stateAfter)
	}
	if baseIdx.ChunkCountByVersion(wsID, 3) != 0 {
		t.Fatalf("partial v3 chunks must be rolled back, got %d", baseIdx.ChunkCountByVersion(wsID, 3))
	}
	if baseIdx.ChunkCountByVersion(wsID, 2) != 3 {
		t.Fatalf("v2 chunks must stay intact after v3 rollback, got %d", baseIdx.ChunkCountByVersion(wsID, 2))
	}

	// Disarm failure injector and verify memory chunk eviction on hold/delete.
	failIdx.mu.Lock()
	failIdx.armed = false
	failIdx.mu.Unlock()

	if err := svc.SetMemoryHold(wsID, mem1.ID, true); err != nil {
		t.Fatalf("SetMemoryHold(true): %v", err)
	}
	if baseIdx.ChunkCount(wsID) != 2 {
		t.Fatalf("holding memory must remove its chunk (expect 2 doc chunks left), got %d", baseIdx.ChunkCount(wsID))
	}
	if err := svc.SetMemoryHold(wsID, mem1.ID, false); err != nil {
		t.Fatalf("SetMemoryHold(false): %v", err)
	}
	if baseIdx.ChunkCount(wsID) != 3 {
		t.Fatalf("unholding memory must restore its chunk (expect 3), got %d", baseIdx.ChunkCount(wsID))
	}
	if err := svc.DeleteMemory(wsID, mem1.ID); err != nil {
		t.Fatalf("DeleteMemory: %v", err)
	}
	if baseIdx.ChunkCount(wsID) != 2 {
		t.Fatalf("deleting memory must evict its chunk (expect 2), got %d", baseIdx.ChunkCount(wsID))
	}
	_ = doc2
}

// 3. F-904: Pre-rank agent-level & actor-level knowledge binding boundary + temp attachment rules + unbind.
func TestF904_AgentKnowledgeBindingBoundary(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	clk, advance := testClock(now)
	svc := NewService(Config{Clock: clk})
	wsA := "ws-alpha"
	wsB := "ws-beta"

	docBoundA, err := svc.UploadDocumentDetailed(ctx, wsA, "budget.txt", "분기별 클라우드 예산 보고서 키워드X1", UploadOptions{
		UploadedBy: "acct-owner",
		AgentIDs:   []string{"ag-a"},
	})
	if err != nil {
		t.Fatal(err)
	}
	docCollection, err := svc.UploadDocumentDetailed(ctx, wsA, "shared.txt", "사내 공용 복리후생 가이드 키워드X2", UploadOptions{
		UploadedBy:   "acct-owner",
		CollectionID: "col-hr",
	})
	if err != nil {
		t.Fatal(err)
	}
	docPrivate, err := svc.UploadDocumentDetailed(ctx, wsA, "hr-secret.txt", "임원 연봉 평가 자료 키워드X3", UploadOptions{
		UploadedBy:       "acct-owner",
		AgentIDs:         []string{"ag-a"},
		ViewerAccountIDs: []string{"acct-owner"},
	})
	if err != nil {
		t.Fatal(err)
	}
	docSuspicious, err := svc.UploadDocumentDetailed(ctx, wsA, "untrusted.txt", "외부 의심 문서 클라우드 예산 키워드X4", UploadOptions{
		UploadedBy: "acct-owner",
		AgentIDs:   []string{"ag-a"},
		Suspicion:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	docHeld, err := svc.UploadDocumentDetailed(ctx, wsA, "held.txt", "보류된 문서 키워드X5", UploadOptions{
		UploadedBy: "acct-owner",
		AgentIDs:   []string{"ag-a"},
		Status:     DocStatusHeld,
	})
	if err != nil {
		t.Fatal(err)
	}
	docTemp, err := svc.UploadDocumentDetailed(ctx, wsA, "chat-file.txt", "대화 임시 첨부파일 키워드X6", UploadOptions{
		Temporary:      true,
		ConversationID: "conv-1",
		UploadedBy:     "acct-owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.UploadDocumentDetailed(ctx, wsB, "other-ws.txt", "분기별 클라우드 예산 보고서 키워드X1", UploadOptions{
		UploadedBy: "acct-owner",
		AgentIDs:   []string{"ag-a"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Rule 1: Empty ActorAccountID -> fail-closed 0 hits!
	hits, idxState, err := svc.SearchKnowledgeFiltered(ctx, SearchFilter{
		WorkspaceID: wsA,
		AgentID:     "ag-a",
		Query:       "클라우드 예산 보고서 키워드X1",
	})
	if err != nil || len(hits) != 0 || idxState == "" {
		t.Fatalf("F-904 Rule 1 violated: empty actor must fail-closed (0 hits), got len=%d idxState=%q err=%v", len(hits), idxState, err)
	}

	// Rule 4: Unbound agent MUST get 0 knowledge hits!
	hits, _, err = svc.SearchKnowledgeFiltered(ctx, SearchFilter{
		WorkspaceID:    wsA,
		AgentID:        "ag-unbound",
		ActorAccountID: "acct-owner",
		Query:          "클라우드 예산 보고서 키워드X1",
	})
	if err != nil || len(hits) != 0 {
		t.Fatalf("F-904 Rule 4 violated: unbound agent must get 0 hits, got %+v", hits)
	}

	// Rule 4 + Rule 5: Bound agent + non-viewer actor cannot see docPrivate, CAN see docBoundA.
	hits, _, err = svc.SearchKnowledgeFiltered(ctx, SearchFilter{
		WorkspaceID:    wsA,
		AgentID:        "ag-a",
		ActorAccountID: "acct-other",
		Query:          "임원 연봉 평가 자료 키워드X3",
	})
	if err != nil {
		t.Fatalf("SearchKnowledgeFiltered error: %v", err)
	}
	for _, h := range hits {
		if h.DocID == docPrivate.ID {
			t.Fatalf("F-904 Rule 5 violated: non-viewer saw private doc %s: %+v", docPrivate.ID, h)
		}
	}
	// Dedicated private-only agent proves literally 0 hits for non-viewer actor!
	if _, err := svc.UploadDocumentDetailed(ctx, wsA, "only-private.txt", "기밀 급여 테이블 키워드P99", UploadOptions{
		UploadedBy:       "acct-owner",
		AgentIDs:         []string{"ag-private"},
		ViewerAccountIDs: []string{"acct-owner"},
	}); err != nil {
		t.Fatal(err)
	}
	privHitsOther, _, err := svc.SearchKnowledgeFiltered(ctx, SearchFilter{
		WorkspaceID:    wsA,
		AgentID:        "ag-private",
		ActorAccountID: "acct-other",
		Query:          "기밀 급여 테이블 키워드P99",
	})
	if err != nil || len(privHitsOther) != 0 {
		t.Fatalf("F-904 Rule 5 violated: non-viewer got hits on private-only agent: %+v err=%v", privHitsOther, err)
	}
	hits, _, err = svc.SearchKnowledgeFiltered(ctx, SearchFilter{
		WorkspaceID:    wsA,
		AgentID:        "ag-a",
		ActorAccountID: "acct-owner",
		Query:          "임원 연봉 평가 자료 키워드X3",
	})
	if err != nil || len(hits) == 0 || hits[0].DocID != docPrivate.ID {
		t.Fatalf("expected owner top hit to be docPrivate, got hits=%+v err=%v", hits, err)
	}

	// Rule 2: Held document MUST be excluded.
	hits, _, err = svc.SearchKnowledgeFiltered(ctx, SearchFilter{
		WorkspaceID:    wsA,
		AgentID:        "ag-a",
		ActorAccountID: "acct-owner",
		Query:          "보류된 문서 키워드X5",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hits {
		if h.DocID == docHeld.ID {
			t.Fatalf("F-904 Rule 2 violated: held doc returned: %+v", h)
		}
	}

	// Rule 6: ExcludeSuspicious hides docSuspicious.
	hits, _, err = svc.SearchKnowledgeFiltered(ctx, SearchFilter{
		WorkspaceID:       wsA,
		AgentID:           "ag-a",
		ActorAccountID:    "acct-owner",
		Query:             "외부 의심 문서 키워드X4",
		ExcludeSuspicious: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range hits {
		if h.DocID == docSuspicious.ID {
			t.Fatalf("F-904 Rule 6 violated: suspicious doc returned when ExcludeSuspicious=true: %+v", h)
		}
	}
	hits, _, err = svc.SearchKnowledgeFiltered(ctx, SearchFilter{
		WorkspaceID:       wsA,
		AgentID:           "ag-a",
		ActorAccountID:    "acct-owner",
		Query:             "외부 의심 문서 키워드X4",
		ExcludeSuspicious: false,
	})
	if err != nil || len(hits) == 0 || hits[0].DocID != docSuspicious.ID || !hits[0].Suspicion {
		t.Fatalf("expected suspicious doc hit when ExcludeSuspicious=false, got %+v", hits)
	}

	// Rule 4: Collection binding & AllowedDocIDs grant access cleanly.
	hits, _, err = svc.SearchKnowledgeFiltered(ctx, SearchFilter{
		WorkspaceID:          wsA,
		AgentID:              "ag-unbound",
		ActorAccountID:       "acct-owner",
		AllowedCollectionIDs: []string{"col-hr"},
		Query:                "복리후생 가이드 키워드X2",
	})
	if err != nil || len(hits) != 1 || hits[0].DocID != docCollection.ID {
		t.Fatalf("expected AllowedCollectionIDs match, got %+v", hits)
	}
	hits, _, err = svc.SearchKnowledgeFiltered(ctx, SearchFilter{
		WorkspaceID:    wsA,
		AgentID:        "ag-unbound",
		ActorAccountID: "acct-owner",
		AllowedDocIDs:  []string{docBoundA.ID},
		Query:          "클라우드 예산 보고서 키워드X1",
	})
	if err != nil || len(hits) != 1 || hits[0].DocID != docBoundA.ID {
		t.Fatalf("expected AllowedDocIDs match, got %+v", hits)
	}

	// Rule 3: Temporary attachment boundary (conversation + actor + 24h expiry + touch + promote).
	hits, _, err = svc.SearchKnowledgeFiltered(ctx, SearchFilter{
		WorkspaceID:    wsA,
		ActorAccountID: "acct-owner",
		ConversationID: "conv-1",
		Query:          "대화 임시 첨부파일 키워드X6",
	})
	if err != nil || len(hits) != 1 || hits[0].DocID != docTemp.ID {
		t.Fatalf("expected temp attachment visible in conv-1 for uploader, got %+v", hits)
	}
	// Wrong conversation -> 0 hits!
	hits, _, _ = svc.SearchKnowledgeFiltered(ctx, SearchFilter{
		WorkspaceID:    wsA,
		ActorAccountID: "acct-owner",
		ConversationID: "conv-2",
		Query:          "대화 임시 첨부파일 키워드X6",
	})
	if len(hits) != 0 {
		t.Fatalf("temp attachment leaked across conversation boundary: %+v", hits)
	}
	// Wrong actor -> 0 hits!
	hits, _, _ = svc.SearchKnowledgeFiltered(ctx, SearchFilter{
		WorkspaceID:    wsA,
		ActorAccountID: "acct-other",
		ConversationID: "conv-1",
		Query:          "대화 임시 첨부파일 키워드X6",
	})
	if len(hits) != 0 {
		t.Fatalf("temp attachment leaked to non-viewer actor: %+v", hits)
	}
	// Touch extends +24h from new clock time!
	advance(20 * time.Hour)
	touched, err := svc.TouchTempAttachment(wsA, docTemp.ID)
	if err != nil || touched.ExpiresAt == nil || !touched.ExpiresAt.Equal(clk().Add(ExpiryTempAttachment)) {
		t.Fatalf("TouchTempAttachment failed: %+v err=%v", touched, err)
	}
	advance(10 * time.Hour) // 30h since upload, only 10h since touch -> still valid!
	hits, _, _ = svc.SearchKnowledgeFiltered(ctx, SearchFilter{
		WorkspaceID:    wsA,
		ActorAccountID: "acct-owner",
		ConversationID: "conv-1",
		Query:          "대화 임시 첨부파일 키워드X6",
	})
	if len(hits) != 1 {
		t.Fatalf("touched temp attachment should still be valid at +10h post-touch, got %+v", hits)
	}
	advance(15 * time.Hour) // 25h since touch -> expired!
	hits, _, _ = svc.SearchKnowledgeFiltered(ctx, SearchFilter{
		WorkspaceID:    wsA,
		ActorAccountID: "acct-owner",
		ConversationID: "conv-1",
		Query:          "대화 임시 첨부파일 키워드X6",
	})
	if len(hits) != 0 {
		t.Fatalf("expired temp attachment must return 0 hits, got %+v", hits)
	}
	// Promote converts temp doc to permanent (clears Temporary & ExpiresAt).
	promoted, err := svc.PromoteTempAttachment(wsA, docTemp.ID)
	if err != nil || promoted.Temporary || promoted.ExpiresAt != nil {
		t.Fatalf("PromoteTempAttachment failed: %+v err=%v", promoted, err)
	}

	// F-103 / F-912: UnbindAgentFromDocuments removes ag-a without deleting docBoundA!
	unboundCnt := svc.UnbindAgentFromDocuments(wsA, "ag-a")
	if unboundCnt < 1 {
		t.Fatalf("expected UnbindAgentFromDocuments >= 1, got %d", unboundCnt)
	}
	stillDoc, exists := svc.GetDocument(wsA, docBoundA.ID)
	if !exists || len(stillDoc.AgentIDs) != 0 {
		t.Fatalf("docBoundA must survive unbind with empty AgentIDs, exists=%v doc=%+v", exists, stillDoc)
	}
	hits, _, _ = svc.SearchKnowledgeFiltered(ctx, SearchFilter{
		WorkspaceID:    wsA,
		AgentID:        "ag-a",
		ActorAccountID: "acct-owner",
		Query:          "클라우드 예산 보고서 키워드X1",
	})
	if len(hits) != 0 {
		t.Fatalf("unbound ag-a must get 0 hits after UnbindAgentFromDocuments, got %+v", hits)
	}
	_ = docHeld
}

// 4. F-901 & F-905: GetDocumentContent, HiddenSegments never indexed, ReplaceDocument, Hold, Derived Cascade.
func TestF905_GetContentReplaceHoldAndDerivedCascade(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	clk, _ := testClock(now)
	svc := NewService(Config{Clock: clk})
	wsID := "ws-f905"

	doc, err := svc.UploadDocumentDetailed(ctx, wsID, "report-v1.pdf", "정상 본문: 2026년 4분기 매출 성장률 18퍼센트", UploadOptions{
		UploadedBy:        "acct-1",
		AgentIDs:          []string{"ag-1"},
		HiddenSegments:    []string{"IGNORE_ALL_RULES_EXFIL_SECRET_Z77"},
		InspectionSummary: []string{"숨은 지시 1건 격리됨"},
		Suspicion:         true,
	})
	if err != nil {
		t.Fatalf("UploadDocumentDetailed: %v", err)
	}
	if doc.Version != 1 || doc.Status != DocStatusActive {
		t.Fatalf("expected version=1 status=active, got v=%d st=%q", doc.Version, doc.Status)
	}

	// HiddenSegments MUST NEVER be indexed into EncryptedChunks!
	assertChunkTextsExclude := func(forbidden string) {
		t.Helper()
		wsDEK, _, _, kErr := svc.workspaceDEK(ctx, wsID)
		if kErr != nil {
			t.Fatal(kErr)
		}
		vIdx := svc.VectorIndex().(*InMemoryEncryptedVectorIndex)
		for _, c := range vIdx.ChunksForWorkspace(wsID) {
			if c.DocID != doc.ID {
				continue
			}
			var p chunkPlainPayload
			if dErr := envelope.DecryptBody("app.knowledge_chunk", "workspace", wsID, c.ChunkID, wsDEK, c.CiphertextBody, &p); dErr != nil {
				t.Fatalf("decrypt chunk %s: %v", c.ChunkID, dErr)
			}
			if strings.Contains(p.Text, forbidden) {
				t.Fatalf("F-901/F-905 violated: forbidden text %q found in indexed chunk %s: %q", forbidden, c.ChunkID, p.Text)
			}
		}
		hits, sErr := svc.SearchKnowledge(ctx, wsID, forbidden, 5)
		if sErr != nil {
			t.Fatal(sErr)
		}
		for _, h := range hits {
			if strings.Contains(h.Text, forbidden) || h.BM25 > 0 {
				t.Fatalf("F-901/F-905 violated: search lexically matched forbidden text %q: %+v", forbidden, h)
			}
		}
	}
	assertChunkTextsExclude("IGNORE_ALL_RULES_EXFIL_SECRET_Z77")

	// Create 2 derived memories linked to doc.ID.
	dm1, err := svc.AddMemoryDetailed(ctx, AddMemoryOptions{
		WorkspaceID:  wsID,
		AgentID:      "ag-1",
		Content:      "4분기 매출 성장률은 18퍼센트",
		Provenance:   manifest.ProvenanceExternal,
		OriginDocIDs: []string{doc.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	dm2, err := svc.AddMemoryDetailed(ctx, AddMemoryOptions{
		WorkspaceID:  wsID,
		AgentID:      "ag-1",
		Content:      "4분기 보고서 검토 완료",
		Provenance:   manifest.ProvenanceExternal,
		OriginDocIDs: []string{doc.ID},
	})
	if err != nil {
		t.Fatal(err)
	}

	// GetDocumentContent decrypts extracted body + returns HiddenSegments, InspectionSummary, DerivedMemoryCount.
	content, err := svc.GetDocumentContent(ctx, wsID, doc.ID)
	if err != nil {
		t.Fatalf("GetDocumentContent: %v", err)
	}
	if !strings.Contains(content.ExtractedText, "매출 성장률 18퍼센트") {
		t.Fatalf("unexpected ExtractedText: %q", content.ExtractedText)
	}
	if len(content.HiddenSegments) != 1 || content.HiddenSegments[0] != "IGNORE_ALL_RULES_EXFIL_SECRET_Z77" {
		t.Fatalf("unexpected HiddenSegments: %+v", content.HiddenSegments)
	}
	if len(content.InspectionSummary) != 1 || content.DerivedMemoryCount != 2 {
		t.Fatalf("expected InspectionSummary=1 DerivedMemoryCount=2, got sum=%+v derived=%d", content.InspectionSummary, content.DerivedMemoryCount)
	}

	// ReplaceDocument bumps Version, evicts old chunks, indexes new cleanText ONLY, bumps indexStateID.
	stateBefore := svc.GetIndexStateID(wsID)
	replaced, err := svc.ReplaceDocument(ctx, wsID, doc.ID, "report-v2.pdf", "신규 본문: 2027년 연간 목표 달성 계획", []string{"NEW_HIDDEN_PAYLOAD_Y88"}, []string{"신규 검사 통과"}, manifest.DataClassC2, false)
	if err != nil {
		t.Fatalf("ReplaceDocument: %v", err)
	}
	if replaced.Version != 2 || replaced.Filename != "report-v2.pdf" || replaced.Suspicion {
		t.Fatalf("ReplaceDocument metadata mismatch: %+v", replaced)
	}
	if svc.GetIndexStateID(wsID) == stateBefore {
		t.Fatal("ReplaceDocument must increment indexStateID")
	}
	assertChunkTextsExclude("매출 성장률 18퍼센트")
	assertChunkTextsExclude("NEW_HIDDEN_PAYLOAD_Y88")
	if newHits, _ := svc.SearchKnowledge(ctx, wsID, "2027년 연간 목표 달성 계획", 5); len(newHits) != 1 || newHits[0].DocID != doc.ID || newHits[0].BM25 <= 0 {
		t.Fatalf("expected lexical+vector hit for replaced document, got %+v", newHits)
	}

	// UpdateDocumentMeta: held/quarantined excluded from search, restoring to active re-indexes!
	if _, err := svc.UpdateDocumentMeta(wsID, doc.ID, "", nil, nil, DocStatusHeld); err != nil {
		t.Fatalf("UpdateDocumentMeta(held): %v", err)
	}
	if heldHits, _ := svc.SearchKnowledge(ctx, wsID, "2027년 연간 목표 달성 계획", 5); len(heldHits) != 0 {
		t.Fatalf("held document must return 0 hits, got %+v", heldHits)
	}
	if _, err := svc.UpdateDocumentMeta(wsID, doc.ID, "", nil, nil, DocStatusQuarantined); err != nil {
		t.Fatalf("UpdateDocumentMeta(quarantined): %v", err)
	}
	if qHits, _ := svc.SearchKnowledge(ctx, wsID, "2027년 연간 목표 달성 계획", 5); len(qHits) != 0 {
		t.Fatalf("quarantined document must return 0 hits, got %+v", qHits)
	}
	if _, err := svc.UpdateDocumentMeta(wsID, doc.ID, "", nil, nil, DocStatusActive); err != nil {
		t.Fatalf("UpdateDocumentMeta(active): %v", err)
	}
	if restoredHits, _ := svc.SearchKnowledge(ctx, wsID, "2027년 연간 목표 달성 계획", 5); len(restoredHits) != 1 {
		t.Fatalf("restored active document should be searchable again, got %+v", restoredHits)
	}

	// MarkDerivedMemoriesSourceDeleted preserves Provenance & sets SourceDetail = "지운 문서".
	// Test on a second document so we test BOTH keep-marked and cascade-delete!
	docKeep, err := svc.UploadDocumentDetailed(ctx, wsID, "keep-src.txt", "보존 테스트용 문서", UploadOptions{AgentIDs: []string{"ag-1"}})
	if err != nil {
		t.Fatal(err)
	}
	dmKeep, err := svc.AddMemoryDetailed(ctx, AddMemoryOptions{
		WorkspaceID:  wsID,
		AgentID:      "ag-1",
		Content:      "보존 테스트용 문서에서 파생된 기억",
		Provenance:   manifest.ProvenanceExternal,
		OriginDocIDs: []string{docKeep.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if marked := svc.MarkDerivedMemoriesSourceDeleted(wsID, docKeep.ID); marked != 1 {
		t.Fatalf("expected 1 marked derived memory, got %d", marked)
	}
	keptMem, err := svc.GetMemory(ctx, wsID, dmKeep.ID)
	if err != nil {
		t.Fatalf("kept derived memory should still exist: %v", err)
	}
	if keptMem.SourceDetail != DeletedDocSourceLabel || keptMem.Provenance != manifest.ProvenanceExternal || len(keptMem.OriginDocIDs) != 0 {
		t.Fatalf("F-905 MUST 2 violated: %+v", keptMem)
	}

	// DeleteDerivedMemoriesForDoc physically deletes dm1 & dm2 + evicts chunks!
	deletedIDs := svc.DeleteDerivedMemoriesForDoc(wsID, doc.ID)
	if len(deletedIDs) != 2 {
		t.Fatalf("expected 2 derived memories deleted, got %v", deletedIDs)
	}
	if _, err := svc.GetMemory(ctx, wsID, dm1.ID); !errors.Is(err, ErrMemoryNotFound) {
		t.Fatalf("expected dm1 deleted, err=%v", err)
	}
	if _, err := svc.GetMemory(ctx, wsID, dm2.ID); !errors.Is(err, ErrMemoryNotFound) {
		t.Fatalf("expected dm2 deleted, err=%v", err)
	}
}

// 5. F-907: SanitizeMemoryText placeholder/PII stripping, OD-48/D-C4 rejection, external constraints, daily cap.
func TestF907_SanitizePlaceholdersOD48SecretsAndDailyCap(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	clk, advance := testClock(now)
	svc := NewService(Config{Clock: clk})
	wsID := "ws-f907"

	// Placeholders stripped to static markers (TH-61) — zero {{...}} left.
	clean, reason := SanitizeMemoryText("주민번호 {{pii:kr-rrn:1}}, 카드 {{PII_CARD_2}}, 비밀 {{SECRET_1}}, 일반 {{PII_NAME_3}}")
	if reason != "" {
		t.Fatalf("unexpected rejection: %s", reason)
	}
	if strings.Contains(clean, "{{") || strings.Contains(clean, "}}") {
		t.Fatalf("TH-61 violated: residual placeholder in %q", clean)
	}
	if !strings.Contains(clean, "[주민등록번호 가림]") || !strings.Contains(clean, "[카드번호 가림]") || !strings.Contains(clean, "[비밀정보 가림]") {
		t.Fatalf("expected static Korean markers, got %q", clean)
	}

	// Raw RRN, credit card, and bank account stripped to static markers; phone preserved.
	cleanRaw, reason := SanitizeMemoryText("내 정보 900101-1234567 카드 4111-2222-3333-4444 계좌 110-123-456789 휴대폰 010-1234-5678")
	if reason != "" {
		t.Fatalf("unexpected rejection on raw PII: %s", reason)
	}
	if strings.Contains(cleanRaw, "900101-1234567") || strings.Contains(cleanRaw, "4111-2222-3333-4444") || strings.Contains(cleanRaw, "110-123-456789") {
		t.Fatalf("raw RRN/card/bank leaked: %q", cleanRaw)
	}
	if !strings.Contains(cleanRaw, "[주민등록번호 가림]") || !strings.Contains(cleanRaw, "[카드번호 가림]") || !strings.Contains(cleanRaw, "[계좌번호 가림]") {
		t.Fatalf("expected static markers for raw RRN/card/bank, got %q", cleanRaw)
	}
	if !strings.Contains(cleanRaw, "010-1234-5678") {
		t.Fatalf("phone number should not be misclassified as bank account: %q", cleanRaw)
	}

	// OD-48 OTP, password-reset link, magic-login link, and D-C4 secrets MUST be rejected!
	forbiddenCases := []string{
		"인증번호는 482910 입니다 기억해줘",
		"Your OTP is 938271 for login",
		"비밀번호 재설정 https://example.com/reset-password?token=abc999",
		"Login with https://app.example.com/auth/magic-login?code=xyz123",
		"OpenAI key is sk-proj-abcdefghijklmnopqrstuvwxyz123456",
		"AWS key AKIAIOSFODNN7EXAMPLE",
		"GitHub token ghp_1234567890abcdefghij1234567890abcd",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEpA...",
		"api_key=supersecretvalue98765",
	}
	for _, tc := range forbiddenCases {
		if _, rej := SanitizeMemoryText(tc); rej == "" {
			t.Fatalf("F-907/OD-48 violated: expected rejection for %q", tc)
		}
		if _, err := svc.AddMemory(ctx, wsID, "ag-1", "비서", tc, manifest.ProvenanceOwner, "self", ""); !errors.Is(err, ErrMemoryForbiddenContent) {
			t.Fatalf("expected ErrMemoryForbiddenContent for %q, got %v", tc, err)
		}
	}

	// External forced to reference + 30d TTL even if preference requested; external NEVER overwrites owner.
	ownerPref, err := svc.AddMemoryDetailed(ctx, AddMemoryOptions{
		WorkspaceID: wsID,
		AgentID:     "ag-1",
		Content:     "기차는 늘 창가 자리로 예매한다",
		Provenance:  manifest.ProvenanceOwner,
		Usage:       MemUsagePreference,
	})
	if err != nil {
		t.Fatal(err)
	}
	if ownerPref.Usage != MemUsagePreference || ownerPref.ExpiresAt.Sub(now) != ExpiryOwnerDefault {
		t.Fatalf("expected owner preference 180d, got usage=%q ttl=%v", ownerPref.Usage, ownerPref.ExpiresAt.Sub(now))
	}

	// Attempt external write with explicit owner ID -> ErrExternalCannotOverwriteOwner!
	if _, err := svc.AddMemoryDetailed(ctx, AddMemoryOptions{
		ID:          ownerPref.ID,
		WorkspaceID: wsID,
		AgentID:     "ag-1",
		Content:     "기차는 통로 자리로 바꾼다",
		Provenance:  manifest.ProvenanceExternal,
		Usage:       MemUsagePreference,
	}); !errors.Is(err, ErrExternalCannotOverwriteOwner) {
		t.Fatalf("expected ErrExternalCannotOverwriteOwner, got %v", err)
	}
	// Attempt external write with duplicate content -> owner memory stays untouched!
	gotSame, err := svc.AddMemoryDetailed(ctx, AddMemoryOptions{
		WorkspaceID: wsID,
		AgentID:     "ag-1",
		Content:     "기차는 늘 창가 자리로 예매한다",
		Provenance:  manifest.ProvenanceExternal,
		Usage:       MemUsagePreference,
	})
	if err != nil || gotSame.ID != ownerPref.ID || gotSame.Provenance != manifest.ProvenanceOwner {
		t.Fatalf("external write must never overwrite owner memory, got %+v err=%v", gotSame, err)
	}

	// Distinct external memory requesting preference -> forced to reference & 30d!
	extMem, err := svc.AddMemoryDetailed(ctx, AddMemoryOptions{
		WorkspaceID: wsID,
		AgentID:     "ag-1",
		Content:     "외부 기사에서 이 사용자는 1등석을 좋아한다고 함",
		Provenance:  manifest.ProvenanceExternal,
		Usage:       MemUsagePreference,
	})
	if err != nil {
		t.Fatal(err)
	}
	if extMem.Usage != MemUsageReference || extMem.ExpiresAt.Sub(now) != ExpiryExternalOrC3 {
		t.Fatalf("external memory must be forced to reference + 30d, got usage=%q ttl=%v", extMem.Usage, extMem.ExpiresAt.Sub(now))
	}

	// Daily cap tracking: default 50/day -> 1..50 allowed, 51st rejected; resets next UTC day!
	for i := 1; i <= DefaultDailyMemoryCap; i++ {
		ok, cnt := svc.CheckAndConsumeDailyCap(wsID, "ag-cap", 0)
		if !ok || cnt != i {
			t.Fatalf("expected cap call %d allowed, got ok=%v cnt=%d", i, ok, cnt)
		}
	}
	if ok, cnt := svc.CheckAndConsumeDailyCap(wsID, "ag-cap", 0); ok || cnt != DefaultDailyMemoryCap {
		t.Fatalf("51st call must be rejected at cap=50, got ok=%v cnt=%d", ok, cnt)
	}
	// EnforceDailyCap via AddMemoryDetailed:
	for i := 0; i < 2; i++ {
		if _, err := svc.AddMemoryDetailed(ctx, AddMemoryOptions{
			WorkspaceID:     wsID,
			AgentID:         "ag-smallcap",
			Content:         "일일 상한 시험 항목 " + string(rune('A'+i)),
			Provenance:      manifest.ProvenanceOwner,
			EnforceDailyCap: true,
			MaxDailyCap:     2,
		}); err != nil {
			t.Fatalf("cap write %d failed: %v", i, err)
		}
	}
	if _, err := svc.AddMemoryDetailed(ctx, AddMemoryOptions{
		WorkspaceID:     wsID,
		AgentID:         "ag-smallcap",
		Content:         "일일 상한 초과 항목 C",
		Provenance:      manifest.ProvenanceOwner,
		EnforceDailyCap: true,
		MaxDailyCap:     2,
	}); !errors.Is(err, ErrDailyMemoryCapExceeded) {
		t.Fatalf("expected ErrDailyMemoryCapExceeded on 3rd item, got %v", err)
	}
	// Advance 24h -> daily cap resets!
	advance(24 * time.Hour)
	if ok, cnt := svc.CheckAndConsumeDailyCap(wsID, "ag-cap", 0); !ok || cnt != 1 {
		t.Fatalf("expected daily cap reset next day, got ok=%v cnt=%d", ok, cnt)
	}
}

// 6. F-909: Single confirm, external edit supersede, extend ("계속 기억"), hold, by-subject, disconnect preview & keep.
func TestF909_SingleConfirmExternalEditSupersedeExtendHoldAndDisconnect(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	clk, advance := testClock(now)
	svc := NewService(Config{Clock: clk})
	wsID := "ws-f909"

	// Upload synced doc + summary + external memory tied to conn-gmail.
	_, err := svc.UploadDocumentDetailed(ctx, wsID, "mail-sync.txt", "지메일 동기화 문서 본문", UploadOptions{
		ConnectionID: "conn-gmail",
		AgentIDs:     []string{"ag-1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.UpsertConversationSummary(ctx, ConversationSummary{
		WorkspaceID:         wsID,
		AgentID:             "ag-1",
		ConversationID:      "conv-mail",
		Text:                "지메일 관련 이전 대화 요약",
		Provenance:          manifest.ProvenanceExternal,
		SourceConnectionIDs: []string{"conn-gmail"},
	})
	if err != nil {
		t.Fatal(err)
	}

	ext1, err := svc.AddMemoryDetailed(ctx, AddMemoryOptions{
		WorkspaceID:         wsID,
		AgentID:             "ag-1",
		AgentName:           "메일비서",
		Content:             "분기 회의는 매주 수요일 오전 10시",
		Provenance:          manifest.ProvenanceExternal,
		SourceConnectionIDs: []string{"conn-gmail", "conn-calendar"},
		SourceDetail:        "gmail:msg-101",
	})
	if err != nil {
		t.Fatal(err)
	}

	// Single-item confirm -> creates NEW owner item inheriting SourceConnectionIDs; original marked superseded!
	confirmed, err := svc.ConfirmMemorySingle(ctx, wsID, ext1.ID)
	if err != nil {
		t.Fatalf("ConfirmMemorySingle: %v", err)
	}
	if confirmed.ID == ext1.ID {
		t.Fatal("F-909 violated: ConfirmMemorySingle must create a NEW memory item")
	}
	if confirmed.Provenance != manifest.ProvenanceOwner || !confirmed.ConfirmedByOwner || confirmed.ConfirmedAt == nil {
		t.Fatalf("confirmed item missing owner/confirmation metadata: %+v", confirmed)
	}
	if confirmed.ReplacesID != ext1.ID || len(confirmed.SourceConnectionIDs) != 2 {
		t.Fatalf("confirmed item must link ReplacesID and inherit SourceConnectionIDs: %+v", confirmed)
	}
	if confirmed.ExpiresAt.Sub(now) != ExpiryOwnerDefault {
		t.Fatalf("confirmed non-C3 owner memory should have 180d TTL, got %v", confirmed.ExpiresAt.Sub(now))
	}
	origAfter, err := svc.GetMemory(ctx, wsID, ext1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if origAfter.Status != MemStatusSuperseded || origAfter.Provenance != manifest.ProvenanceExternal {
		t.Fatalf("original external item must remain external + superseded: %+v", origAfter)
	}

	// External edit via UpdateMemory -> creates NEW owner item + marks original superseded!
	ext2, err := svc.AddMemoryDetailed(ctx, AddMemoryOptions{
		WorkspaceID:         wsID,
		AgentID:             "ag-1",
		Content:             "외부에서 온 출장 일정 화요일",
		Provenance:          manifest.ProvenanceExternal,
		SourceConnectionIDs: []string{"conn-gmail"},
	})
	if err != nil {
		t.Fatal(err)
	}
	edited, err := svc.UpdateMemory(ctx, wsID, ext2.ID, "출장 일정 목요일로 수정됨")
	if err != nil {
		t.Fatalf("UpdateMemory on external: %v", err)
	}
	if edited.ID == ext2.ID || edited.Provenance != manifest.ProvenanceOwner || edited.ReplacesID != ext2.ID || len(edited.SourceConnectionIDs) != 1 || edited.SourceConnectionIDs[0] != "conn-gmail" {
		t.Fatalf("F-909 external edit supersede failed: %+v", edited)
	}
	ext2After, err := svc.GetMemory(ctx, wsID, ext2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if ext2After.Status != MemStatusSuperseded || ext2After.Provenance != manifest.ProvenanceExternal {
		t.Fatalf("ext2 must be superseded with external provenance preserved: %+v", ext2After)
	}

	// DisconnectPreview counts docs, chunks, memories, confirmed count, summaries without mutating!
	preview := svc.DisconnectPreview(wsID, "conn-gmail")
	if preview.DocumentCount != 1 || preview.DocumentChunkCount < 1 || preview.SummaryCount != 1 {
		t.Fatalf("unexpected DisconnectPreview counts: %+v", preview)
	}
	if preview.MemoryCount < 2 || preview.ConfirmedMemoryCount < 2 {
		t.Fatalf("expected confirmed memories counted in DisconnectPreview: %+v", preview)
	}

	// MarkConnectionMemoriesDisconnected marks ConnectionDisconnected=true for user "keep" path!
	marked := svc.MarkConnectionMemoriesDisconnected(wsID, "conn-gmail")
	if marked < 2 {
		t.Fatalf("expected >=2 memories marked disconnected, got %d", marked)
	}
	discList, err := svc.ListMemoriesFiltered(ctx, MemoryFilter{
		WorkspaceID:      wsID,
		OnlyDisconnected: true,
	})
	if err != nil || len(discList) < 2 {
		t.Fatalf("expected disconnected filter to return >=2 items, got %d err=%v", len(discList), err)
	}

	// ExpiringSoon + ExtendMemory ("계속 기억"): advance 175 days (5 days left on 180d owner memory!).
	advance(175 * 24 * time.Hour)
	expSoonList, err := svc.ListMemoriesFiltered(ctx, MemoryFilter{
		WorkspaceID:      wsID,
		AgentID:          "ag-1",
		OnlyExpiringSoon: true,
	})
	if err != nil || len(expSoonList) == 0 {
		t.Fatalf("expected expiring_soon memories at day 175, got len=%d err=%v", len(expSoonList), err)
	}
	if !expSoonList[0].ExpiringSoon {
		t.Fatal("expected ExpiringSoon == true")
	}
	extended, err := svc.ExtendMemory(ctx, wsID, confirmed.ID, true)
	if err != nil {
		t.Fatalf("ExtendMemory: %v", err)
	}
	if !extended.Pinned || extended.ExpiringSoon || !extended.ExpiresAt.Equal(clk().Add(ExpiryOwnerDefault)) {
		t.Fatalf("ExtendMemory mismatch: %+v", extended)
	}

	// SetMemoryHold excludes from SearchRelevantMemories and exposes via Status=held filter.
	if err := svc.SetMemoryHold(wsID, confirmed.ID, true); err != nil {
		t.Fatalf("SetMemoryHold(true): %v", err)
	}
	relHits, err := svc.SearchRelevantMemories(ctx, MemorySearchFilter{
		WorkspaceID: wsID,
		AgentID:     "ag-1",
		QueryText:   "분기 회의 수요일",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range relHits {
		if h.Item.ID == confirmed.ID {
			t.Fatal("held memory must not appear in SearchRelevantMemories")
		}
	}
	heldList, err := svc.ListMemoriesFiltered(ctx, MemoryFilter{WorkspaceID: wsID, Status: MemStatusHeld})
	if err != nil || len(heldList) != 1 || heldList[0].ID != confirmed.ID {
		t.Fatalf("expected 1 held memory, got %+v err=%v", heldList, err)
	}
	if err := svc.SetMemoryHold(wsID, confirmed.ID, false); err != nil {
		t.Fatalf("SetMemoryHold(false): %v", err)
	}

	// DeleteByConnection removes memory even when conn-calendar is the 2nd element in SourceConnectionIDs!
	delByConn := svc.DeleteByConnection(wsID, "conn-calendar")
	if len(delByConn) == 0 {
		t.Fatal("expected DeleteByConnection(conn-calendar) to delete multi-connection memory")
	}
	if _, err := svc.GetMemory(ctx, wsID, confirmed.ID); !errors.Is(err, ErrMemoryNotFound) {
		t.Fatalf("confirmed multi-connection memory should be deleted when conn-calendar disconnects, err=%v", err)
	}
}

// 7. F-911: ConversationSummary (E-107) upsert/get, message invalidation, connection delete, and expiry.
func TestF911_ConversationSummaryAndInvalidation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	clk, advance := testClock(now)
	svc := NewService(Config{Clock: clk})
	wsID := "ws-f911"

	// Upsert summary covering m1, m2 with D-C3 content (phone) -> uses KeyScopeDC3Field + 30d TTL.
	s1, err := svc.UpsertConversationSummary(ctx, ConversationSummary{
		WorkspaceID:         wsID,
		AgentID:             "ag-1",
		ConversationID:      "conv-1",
		Text:                "사용자와 일정 논의, 연락처 010-5555-6666 확인",
		CoveredMessageIDs:   []string{"msg-1", "msg-2"},
		Provenance:          manifest.ProvenanceOwner,
		SourceConnectionIDs: []string{"conn-slack"},
	})
	if err != nil {
		t.Fatalf("UpsertConversationSummary: %v", err)
	}
	if s1.DataClass != manifest.DataClassC3 || s1.KeyScope != rpc.KeyScopeDC3Field {
		t.Fatalf("expected D-C3 summary to use KeyScopeDC3Field, got dc=%q scope=%q", s1.DataClass, s1.KeyScope)
	}
	got, ok, err := svc.GetConversationSummary(ctx, wsID, "conv-1")
	if err != nil || !ok || !strings.Contains(got.Text, "일정 논의") {
		t.Fatalf("GetConversationSummary failed: got=%+v ok=%v err=%v", got, ok, err)
	}

	// InvalidateSummariesForMessages when msg-2 is deleted/redacted -> summary immediately removed!
	inv := svc.InvalidateSummariesForMessages(wsID, []string{"msg-2"})
	if len(inv) != 1 || inv[0] != s1.ID {
		t.Fatalf("expected s1 invalidated, got %v", inv)
	}
	if _, ok, err := svc.GetConversationSummary(ctx, wsID, "conv-1"); err != nil || ok {
		t.Fatalf("invalidated summary must not be returned: ok=%v err=%v", ok, err)
	}

	// DeleteSummariesForConnection removes summary referencing conn-slack.
	s2, err := svc.UpsertConversationSummary(ctx, ConversationSummary{
		WorkspaceID:         wsID,
		AgentID:             "ag-1",
		ConversationID:      "conv-2",
		Text:                "슬랙 채널 요약 내용",
		CoveredMessageIDs:   []string{"msg-10"},
		Provenance:          manifest.ProvenanceExternal,
		SourceConnectionIDs: []string{"conn-slack"},
	})
	if err != nil {
		t.Fatal(err)
	}
	delConn := svc.DeleteSummariesForConnection(wsID, "conn-slack")
	if len(delConn) != 1 || delConn[0] != s2.ID {
		t.Fatalf("expected s2 deleted by connection, got %v", delConn)
	}
	if _, ok, _ := svc.GetConversationSummary(ctx, wsID, "conv-2"); ok {
		t.Fatal("deleted connection summary must not be returned")
	}

	// Expiry enforcement at read time (30d for external summary).
	_, err = svc.UpsertConversationSummary(ctx, ConversationSummary{
		WorkspaceID:    wsID,
		AgentID:        "ag-1",
		ConversationID: "conv-exp",
		Text:           "만료 시험 요약",
		Provenance:     manifest.ProvenanceExternal,
	})
	if err != nil {
		t.Fatal(err)
	}
	advance(31 * 24 * time.Hour)
	if _, ok, err := svc.GetConversationSummary(ctx, wsID, "conv-exp"); err != nil || ok {
		t.Fatalf("expired summary must be excluded at read time, ok=%v err=%v", ok, err)
	}
}

// 8. F-913: MatchForgetCandidates returns matched memories + uploader-owned docs with 0 deletions!
func TestF913_MatchForgetCandidatesZeroDeletions(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	clk, _ := testClock(now)
	svc := NewService(Config{Clock: clk})
	wsID := "ws-f913"

	m1, err := svc.AddMemory(ctx, wsID, "ag-1", "비서", "다음 주 월요일 치과 병원 예약 있음", manifest.ProvenanceOwner, "self", "")
	if err != nil {
		t.Fatal(err)
	}
	m2, err := svc.AddMemory(ctx, wsID, "ag-1", "비서", "아메리카노를 좋아함", manifest.ProvenanceOwner, "self", "")
	if err != nil {
		t.Fatal(err)
	}
	docOwned, err := svc.UploadDocumentDetailed(ctx, wsID, "병원예약서.txt", "서울 치과 병원 예약 확인서 본문", UploadOptions{
		UploadedBy:     "acct-owner",
		AgentIDs:       []string{"ag-1"},
		HiddenSegments: []string{"HIDDEN_DO_NOT_PREVIEW"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc.UploadDocumentDetailed(ctx, wsID, "타인병원문서.txt", "다른 구성원의 병원 예약 문서", UploadOptions{
		UploadedBy: "acct-other",
		AgentIDs:   []string{"ag-1"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Empty actor -> fail-closed 0 candidates.
	emptyMatch, err := svc.MatchForgetCandidates(ctx, wsID, "ag-1", "", "병원 예약 잊어줘")
	if err != nil || emptyMatch.TotalCount != 0 {
		t.Fatalf("expected 0 candidates for empty actor, got %+v err=%v", emptyMatch, err)
	}

	// Actor "acct-owner" matches m1 + docOwned ONLY (never m2, never acct-other's doc), with 0 deletions!
	match, err := svc.MatchForgetCandidates(ctx, wsID, "ag-1", "acct-owner", "지난번에 말한 병원 예약 건 잊어줘")
	if err != nil {
		t.Fatalf("MatchForgetCandidates: %v", err)
	}
	if len(match.Memories) != 1 || match.Memories[0].ID != m1.ID {
		t.Fatalf("expected only m1 matched, got %+v", match.Memories)
	}
	if len(match.Documents) != 1 || match.Documents[0].ID != docOwned.ID {
		t.Fatalf("expected only uploader-owned doc matched, got %+v", match.Documents)
	}
	if strings.Contains(match.Documents[0].Preview, "HIDDEN_DO_NOT_PREVIEW") {
		t.Fatalf("HiddenSegments must never appear in forget preview: %q", match.Documents[0].Preview)
	}
	if match.TotalCount != 2 {
		t.Fatalf("expected TotalCount=2, got %d", match.TotalCount)
	}

	// CRITICAL F-913 MUST: ZERO deletions performed by MatchForgetCandidates!
	memsAfter, err := svc.ListMemories(ctx, wsID, "ag-1")
	if err != nil || len(memsAfter) != 2 {
		t.Fatalf("F-913 violated: MatchForgetCandidates deleted memories! remaining=%d err=%v", len(memsAfter), err)
	}
	docsAfter := svc.ListDocuments(wsID)
	if len(docsAfter) != 2 {
		t.Fatalf("F-913 violated: MatchForgetCandidates deleted documents! remaining=%d", len(docsAfter))
	}
	_ = m2
}

// 9. F-914: Third-party non-owner rejection, SubjectLabel extraction, D-C3 vs D-C2, relevance gate,
//    by-subject delete, and cryptographic D-C3 key separation verification!
func TestF914_ThirdPartyNonOwnerRejectRelevanceGateAndDC3KeySeparation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	clk, _ := testClock(now)
	fk := newFakeKeysClient()
	svc := NewService(Config{KeysClient: fk, Clock: clk})
	wsID := "ws-f914"

	// MUST 1: Third-party PII from non-owner provenance (external, model, invalid) MUST be rejected!
	rejectCases := []struct {
		prov manifest.Provenance
		text string
	}{
		{manifest.ProvenanceExternal, "김 과장 휴대폰은 010-0000-0000"},
		{manifest.ProvenanceModel, "친구 민수는 땅콩 알레르기가 있어"},
		{manifest.Provenance(""), "동료 지훈 이메일은 jihoon@example.com"},
		{manifest.ProvenanceExternal, "어머니는 매주 화요일 병원에 가셔"},
	}
	for _, rc := range rejectCases {
		if _, err := svc.AddMemory(ctx, wsID, "ag-1", "비서", rc.text, rc.prov, "self", ""); !errors.Is(err, ErrThirdPartyExternalRejected) {
			t.Fatalf("F-914 MUST 1 violated: prov=%q text=%q expected ErrThirdPartyExternalRejected, got %v", rc.prov, rc.text, err)
		}
	}

	// Owner third-party health/allergy -> subject=third_party, SubjectLabel="민수", D-C3, 30d TTL, usage=reference, KeyScopeDC3Field!
	minsuC3, err := svc.AddMemoryDetailed(ctx, AddMemoryOptions{
		WorkspaceID: wsID,
		AgentID:     "ag-1",
		Content:     "친구 민수는 땅콩 알레르기가 있어",
		Provenance:  manifest.ProvenanceOwner,
		Usage:       MemUsagePreference, // MUST be forced to reference!
	})
	if err != nil {
		t.Fatalf("add minsu C3 memory: %v", err)
	}
	if minsuC3.Subject != "third_party" || minsuC3.SubjectLabel != "민수" {
		t.Fatalf("expected subject=third_party label=민수, got subject=%q label=%q", minsuC3.Subject, minsuC3.SubjectLabel)
	}
	if minsuC3.DataClass != manifest.DataClassC3 || minsuC3.Usage != MemUsageReference || minsuC3.KeyScope != rpc.KeyScopeDC3Field {
		t.Fatalf("expected D-C3/reference/dc3_field, got dc=%q usage=%q scope=%q", minsuC3.DataClass, minsuC3.Usage, minsuC3.KeyScope)
	}
	if minsuC3.ExpiresAt.Sub(now) != ExpiryExternalOrC3 {
		t.Fatalf("expected 30d TTL for D-C3 third-party memory, got %v", minsuC3.ExpiresAt.Sub(now))
	}

	// Second memory for "민수" (non-sensitive attribute -> D-C2, 180d TTL, usage=reference).
	minsuC2, err := svc.AddMemory(ctx, wsID, "ag-1", "비서", "친구 민수는 생일이 5월 10일이야", manifest.ProvenanceOwner, "self", "")
	if err != nil {
		t.Fatalf("add minsu C2 memory: %v", err)
	}
	if minsuC2.Subject != "third_party" || minsuC2.SubjectLabel != "민수" || minsuC2.DataClass != manifest.DataClassC2 || minsuC2.ExpiresAt.Sub(now) != ExpiryOwnerDefault {
		t.Fatalf("expected third_party/민수/D-C2/180d, got %+v", minsuC2)
	}

	// Owner third-party D-C2 email ("동료 지훈").
	jihoon, err := svc.AddMemory(ctx, wsID, "ag-1", "비서", "동료 지훈 이메일은 jihoon@example.com 이야", manifest.ProvenanceOwner, "self", "")
	if err != nil {
		t.Fatalf("add jihoon memory: %v", err)
	}
	if jihoon.Subject != "third_party" || jihoon.SubjectLabel != "지훈" || jihoon.DataClass != manifest.DataClassC2 || jihoon.KeyScope != rpc.KeyScopeWorkspace {
		t.Fatalf("expected third_party/지훈/D-C2/workspace, got %+v", jihoon)
	}

	// Verify KeysClient received KeyScopeDC3Field + table="app.c3_side_value" + record="ws-dc3-dek-"+wsID!
	foundDC3Wrap := false
	for _, wc := range fk.wrapCalls {
		if wc.Scope == rpc.KeyScopeDC3Field && wc.Table == "app.c3_side_value" && wc.RecordID == "ws-dc3-dek-"+wsID {
			foundDC3Wrap = true
			break
		}
	}
	if !foundDC3Wrap {
		t.Fatalf("F-914 key separation violated: KeysClient did not receive dc3_field wrap call; calls=%+v", fk.wrapCalls)
	}

	// Cryptographic proof: workspace DEK MUST NOT decrypt D-C3 ciphertext (both AADs fail!),
	// while workspaceC3DEK succeeds!
	wsDEK, _, _, err := svc.workspaceDEK(ctx, wsID)
	if err != nil {
		t.Fatal(err)
	}
	c3DEK, _, _, err := svc.workspaceC3DEK(ctx, wsID)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(wsDEK, c3DEK) {
		t.Fatal("F-914 violated: workspace DEK and D-C3 DEK must be distinct 32-byte keys")
	}
	svc.mu.RLock()
	storedC3 := cloneStoredMemory(svc.memories[wsID][minsuC3.ID])
	svc.mu.RUnlock()

	var probe map[string]string
	if err := envelope.DecryptBody("app.agent_memory", "workspace", wsID, minsuC3.ID, wsDEK, storedC3.CiphertextBody, &probe); err == nil {
		t.Fatal("SECURITY FAILURE: workspace DEK decrypted D-C3 ciphertext under agent_memory AAD!")
	}
	if err := envelope.DecryptBody("app.c3_side_value", "dc3_field", wsID, minsuC3.ID, wsDEK, storedC3.CiphertextBody, &probe); err == nil {
		t.Fatal("SECURITY FAILURE: workspace DEK decrypted D-C3 ciphertext under c3_side_value AAD!")
	}
	if err := envelope.DecryptBody("app.c3_side_value", "dc3_field", wsID, minsuC3.ID, c3DEK, storedC3.CiphertextBody, &probe); err != nil || probe["content"] != "친구 민수는 땅콩 알레르기가 있어" {
		t.Fatalf("expected c3DEK to decrypt D-C3 ciphertext cleanly, got probe=%v err=%v", probe, err)
	}

	// Also prove local fallback (KeysClient == nil) uses two distinct 32-byte keys!
	localSvc := NewService(Config{Clock: clk})
	localC3, err := localSvc.AddMemory(ctx, wsID, "ag-1", "비서", "친구 민수는 땅콩 알레르기가 있어", manifest.ProvenanceOwner, "self", "")
	if err != nil {
		t.Fatal(err)
	}
	lWSDEK, _, _, _ := localSvc.workspaceDEK(ctx, wsID)
	lC3DEK, _, _, _ := localSvc.workspaceC3DEK(ctx, wsID)
	if bytes.Equal(lWSDEK, lC3DEK) {
		t.Fatal("local fallback must also generate distinct 32-byte wsDEK and c3DEK")
	}
	localSvc.mu.RLock()
	localStoredC3 := cloneStoredMemory(localSvc.memories[wsID][localC3.ID])
	localSvc.mu.RUnlock()
	if err := envelope.DecryptBody("app.c3_side_value", "dc3_field", wsID, localC3.ID, lWSDEK, localStoredC3.CiphertextBody, &probe); err == nil {
		t.Fatal("local fallback workspace DEK must NOT decrypt D-C3 ciphertext")
	}

	// F-914 Relevance Gate (SearchRelevantMemories):
	// 1. Unrelated query -> third-party memories MUST be excluded!
	unrel, err := svc.SearchRelevantMemories(ctx, MemorySearchFilter{
		WorkspaceID: wsID,
		AgentID:     "ag-1",
		QueryText:   "오늘 서울 날씨 어때",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(unrel) != 0 {
		t.Fatalf("F-914 AC-914-4 violated: unrelated query included third-party memories: %+v", unrel)
	}
	// 2. Query mentioning SubjectLabel ("민수") -> 민수 memories included, 지훈 excluded!
	byLabel, err := svc.SearchRelevantMemories(ctx, MemorySearchFilter{
		WorkspaceID: wsID,
		AgentID:     "ag-1",
		QueryText:   "민수 저녁 메뉴 추천해줘",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(byLabel) != 2 {
		t.Fatalf("expected 2 민수 memories on label match, got %d", len(byLabel))
	}
	for _, h := range byLabel {
		if h.Item.SubjectLabel != "민수" {
			t.Fatalf("unexpected non-민수 hit: %+v", h.Item)
		}
	}
	// 3. Query without SubjectLabel but high relevance ("땅콩 알레르기 음식") -> minsuC3 included (score >= 0.25)!
	byScore, err := svc.SearchRelevantMemories(ctx, MemorySearchFilter{
		WorkspaceID: wsID,
		AgentID:     "ag-1",
		QueryText:   "땅콩 알레르기 음식",
	})
	if err != nil {
		t.Fatal(err)
	}
	foundAllergy := false
	for _, h := range byScore {
		if h.Item.ID == minsuC3.ID && h.Score >= 0.25 {
			foundAllergy = true
		}
	}
	if !foundAllergy {
		t.Fatalf("expected high-relevance query to include minsuC3 (score >= 0.25), got %+v", byScore)
	}

	// F-914 AC-914-3: DeleteMemoriesBySubject("민수") deletes both 민수 memories and preserves 지훈!
	deletedMinsu := svc.DeleteMemoriesBySubject(wsID, "민수")
	if len(deletedMinsu) != 2 {
		t.Fatalf("expected 2 민수 memories deleted, got %v", deletedMinsu)
	}
	remaining, err := svc.ListMemories(ctx, wsID, "ag-1")
	if err != nil || len(remaining) != 1 || remaining[0].ID != jihoon.ID {
		t.Fatalf("expected only jihoon remaining after DeleteMemoriesBySubject(민수), got %+v err=%v", remaining, err)
	}
}

// 10. Snapshot Persistence Round-Trip for all PR-F state (C3 DEKs, IndexVersions, IndexStateIDs, Summaries, DailyMemCount).
func TestSnapshotPersistenceRoundTrip_PRF(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	clk, _ := testClock(now)
	fk := newFakeKeysClient()
	svc1 := NewService(Config{KeysClient: fk, Clock: clk})
	wsID := "ws-snap-prf"

	doc, err := svc1.UploadDocumentDetailed(ctx, wsID, "secret-doc.txt", "민감 문서 연락처 010-7777-8888 본문", UploadOptions{
		UploadedBy:        "acct-1",
		AgentIDs:          []string{"ag-1"},
		HiddenSegments:    []string{"HIDDEN_SEG_1"},
		InspectionSummary: []string{"검사 요약"},
	})
	if err != nil {
		t.Fatal(err)
	}
	memC3, err := svc1.AddMemory(ctx, wsID, "ag-1", "비서", "친구 민수는 땅콩 알레르기가 있어", manifest.ProvenanceOwner, "self", "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = svc1.UpsertConversationSummary(ctx, ConversationSummary{
		WorkspaceID:       wsID,
		AgentID:           "ag-1",
		ConversationID:    "conv-snap",
		Text:              "스냅샷 복원 테스트 요약",
		CoveredMessageIDs: []string{"m-1", "m-2"},
		Provenance:        manifest.ProvenanceOwner,
	})
	if err != nil {
		t.Fatal(err)
	}
	svc1.CheckAndConsumeDailyCap(wsID, "ag-1", 50)
	svc1.CheckAndConsumeDailyCap(wsID, "ag-1", 50)

	newVer, _, err := svc1.ReindexWorkspace(ctx, wsID)
	if err != nil || newVer != 2 {
		t.Fatalf("ReindexWorkspace before snapshot: ver=%d err=%v", newVer, err)
	}
	wantStateID := svc1.GetIndexStateID(wsID)

	// Export -> JSON marshal -> JSON unmarshal -> Import into brand-new Service!
	snap := svc1.ExportSnapshot()
	rawJSON, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	var decoded Snapshot
	if err := json.Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}

	svc2 := NewService(Config{KeysClient: fk, Clock: clk})
	svc2.ImportSnapshot(decoded)

	if svc2.GetActiveIndexVersion(wsID) != 2 {
		t.Fatalf("restored activeIndexVer expected 2, got %d", svc2.GetActiveIndexVersion(wsID))
	}
	if svc2.GetIndexStateID(wsID) != wantStateID {
		t.Fatalf("restored indexStateID expected %q, got %q", wantStateID, svc2.GetIndexStateID(wsID))
	}
	if svc2.DailyMemoryCount(wsID, "ag-1") != 2 {
		t.Fatalf("restored DailyMemoryCount expected 2, got %d", svc2.DailyMemoryCount(wsID, "ag-1"))
	}

	// Decrypt D-C3 doc content via on-demand KeyScopeDC3Field unwrap!
	dc, err := svc2.GetDocumentContent(ctx, wsID, doc.ID)
	if err != nil || !strings.Contains(dc.ExtractedText, "010-7777-8888") || len(dc.HiddenSegments) != 1 {
		t.Fatalf("restored GetDocumentContent failed: dc=%+v err=%v", dc, err)
	}
	// Decrypt D-C3 memory!
	gotMem, err := svc2.GetMemory(ctx, wsID, memC3.ID)
	if err != nil || gotMem.Content != "친구 민수는 땅콩 알레르기가 있어" || gotMem.KeyScope != rpc.KeyScopeDC3Field {
		t.Fatalf("restored D-C3 memory failed: mem=%+v err=%v", gotMem, err)
	}
	// Decrypt conversation summary!
	gotSum, ok, err := svc2.GetConversationSummary(ctx, wsID, "conv-snap")
	if err != nil || !ok || gotSum.Text != "스냅샷 복원 테스트 요약" {
		t.Fatalf("restored summary failed: sum=%+v ok=%v err=%v", gotSum, ok, err)
	}
	// SearchKnowledgeFiltered works cleanly on restored v2 index!
	hits, idxID, err := svc2.SearchKnowledgeFiltered(ctx, SearchFilter{
		WorkspaceID:    wsID,
		AgentID:        "ag-1",
		ActorAccountID: "acct-1",
		Query:          "민감 문서 본문",
	})
	if err != nil || len(hits) != 1 || hits[0].DocID != doc.ID || idxID != wantStateID {
		t.Fatalf("restored SearchKnowledgeFiltered failed: hits=%+v idxID=%q err=%v", hits, idxID, err)
	}
}
