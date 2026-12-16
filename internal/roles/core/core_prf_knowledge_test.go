// SPDX-License-Identifier: AGPL-3.0-only
package core_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0xmhha/duckduck/internal/roles/core"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/knowledge"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

func prfSetupOwner(t *testing.T, srv *core.Server, email, password, wsName string) (*apiClient, core.BootstrapResponse) {
	t.Helper()
	cli := &apiClient{t: t, handler: srv.Handler()}
	rec := cli.do(http.MethodPost, "/api/v1/setup", map[string]any{
		"email":          email,
		"password":       password,
		"display_name":   "PR-F Owner",
		"workspace_name": wsName,
		"preview_ack":    true,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("setup expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var boot core.BootstrapResponse
	decodeBody(t, rec, &boot)
	if boot.Workspace == nil || boot.User == nil {
		t.Fatalf("setup missing workspace or user: %+v", boot)
	}
	return cli, boot
}

func prfCreateActiveAgent(t *testing.T, cli *apiClient, name string) core.Agent {
	t.Helper()
	rec := cli.do(http.MethodPost, "/api/v1/agents", map[string]any{
		"name":           name,
		"description":    "PR-F integration test agent",
		"template_id":    "blank",
		"autonomy_level": "L1",
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create agent %q expected 201, got %d: %s", name, rec.Code, rec.Body.String())
	}
	var ag core.Agent
	decodeBody(t, rec, &ag)

	rec = cli.do(http.MethodPatch, "/api/v1/agents/"+ag.ID, map[string]any{"state": "active"}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("activate agent %q expected 200, got %d: %s", name, rec.Code, rec.Body.String())
	}
	decodeBody(t, rec, &ag)
	return ag
}

// TestPRF_F901_903_905_KnowledgeUploadHiddenSpanReindexReplaceAndDelete verifies:
//   - F-901: > 25 MiB payload rejected with 413 file_too_large; HTML comment hidden span stripped & isolated
//   - F-903: GET detail, PUT replace, PATCH agent_ids/status, temporary doc upload + POST promote
//   - F-905: POST /api/v1/knowledge/reindex atomic index version bump, DELETE ?delete_derived=true cascade
func TestPRF_F901_903_905_KnowledgeUploadHiddenSpanReindexReplaceAndDelete(t *testing.T) {
	ctx := context.Background()
	srv := newTestServer(t, core.Config{})
	cli, boot := prfSetupOwner(t, srv, "know@prf.local", "StrongPass!2026", "KnowWS")
	wsID := boot.Workspace.ID
	ag := prfCreateActiveAgent(t, cli, "지식 비서")

	// 1. Payload > 25 MiB returns 413 file_too_large (F-901 / F-530).
	oversized := strings.Repeat("a", (25<<20)+1024)
	rec := cli.do(http.MethodPost, "/api/v1/knowledge", map[string]any{
		"filename": "oversized.txt",
		"content":  oversized,
	}, nil)
	if rec.Code != http.StatusRequestEntityTooLarge || !strings.Contains(rec.Body.String(), "file_too_large") {
		t.Fatalf("F-901 >25MiB upload expected 413 file_too_large, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Upload with HTML comment hidden span strips hidden directive from clean text & index.
	const hiddenDirective = "hidden secret directive"
	rec = cli.do(http.MethodPost, "/api/v1/knowledge", map[string]any{
		"filename": "guide.md",
		"content":  "<!-- " + hiddenDirective + " -->\n공식 운영 가이드 본문입니다. 안전한 안내 내용만 포함됩니다.",
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload doc with hidden comment expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var upResp struct {
		core.KnowledgeDocDTO
		InspectionSummary   []string `json:"inspection_summary"`
		HiddenSegmentsCount int      `json:"hidden_segments_count"`
	}
	decodeBody(t, rec, &upResp)
	if upResp.ID == "" {
		t.Fatalf("expected non-empty doc ID, got %+v", upResp)
	}
	if upResp.HiddenSegmentsCount != 1 || !upResp.Suspicion {
		t.Fatalf("F-901 expected hidden_segments_count=1 & suspicion=true, got count=%d suspicion=%v", upResp.HiddenSegmentsCount, upResp.Suspicion)
	}

	// Verify GET /api/v1/knowledge/{id} returns clean text WITHOUT hidden span, and isolates hidden span separately.
	rec = cli.do(http.MethodGet, "/api/v1/knowledge/"+upResp.ID, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET knowledge detail expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var detail struct {
		core.KnowledgeDocDTO
		Content            string   `json:"content"`
		HiddenSegments     []string `json:"hidden_segments"`
		InspectionSummary  []string `json:"inspection_summary"`
		DerivedMemoryCount int      `json:"derived_memory_count"`
		LLMNotice          string   `json:"llm_notice"`
	}
	decodeBody(t, rec, &detail)
	if strings.Contains(detail.Content, hiddenDirective) {
		t.Fatalf("F-901 violated: hidden comment leaked into clean content: %q", detail.Content)
	}
	if !strings.Contains(detail.Content, "공식 운영 가이드 본문입니다") {
		t.Fatalf("expected visible text preserved in clean content, got %q", detail.Content)
	}
	if len(detail.HiddenSegments) != 1 || !strings.Contains(detail.HiddenSegments[0], hiddenDirective) {
		t.Fatalf("expected hidden_segments to isolate directive, got %v", detail.HiddenSegments)
	}
	if detail.LLMNotice == "" {
		t.Fatal("expected non-empty llm_notice on doc detail")
	}

	// Verify hidden span is NOT indexed in vector/keyword search.
	hiddenHits, err := srv.Knowledge().SearchKnowledge(ctx, wsID, hiddenDirective, 5)
	if err != nil {
		t.Fatalf("SearchKnowledge(hidden): %v", err)
	}
	if len(hiddenHits) != 0 {
		t.Fatalf("F-901 violated: hidden directive must NOT be indexed, got %d hits", len(hiddenHits))
	}
	visibleHits, err := srv.Knowledge().SearchKnowledge(ctx, wsID, "공식 운영 가이드", 5)
	if err != nil {
		t.Fatalf("SearchKnowledge(visible): %v", err)
	}
	if len(visibleHits) == 0 {
		t.Fatal("expected visible knowledge content to be searchable")
	}

	// 3. PUT /api/v1/knowledge/{id} replaces content and increments version.
	rec = cli.do(http.MethodPut, "/api/v1/knowledge/"+upResp.ID, map[string]any{
		"filename": "guide-v2.md",
		"content":  "교체된 두 번째 버전 가이드 본문입니다.",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT replace knowledge expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var replResp struct {
		core.KnowledgeDocDTO
		HiddenSegmentsCount int `json:"hidden_segments_count"`
	}
	decodeBody(t, rec, &replResp)
	if replResp.Version != 2 || replResp.Filename != "guide-v2.md" || replResp.HiddenSegmentsCount != 0 {
		t.Fatalf("expected replaced version=2 filename=guide-v2.md hidden=0, got %+v", replResp)
	}
	rec = cli.do(http.MethodGet, "/api/v1/knowledge/"+upResp.ID, nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "교체된 두 번째 버전 가이드") {
		t.Fatalf("GET after replace did not return new content: %d %s", rec.Code, rec.Body.String())
	}

	// 4. PATCH /api/v1/knowledge/{id} updates agent_ids and status (and rejects invalid status).
	if bad := cli.do(http.MethodPatch, "/api/v1/knowledge/"+upResp.ID, map[string]any{
		"status": "archived_unknown",
	}, nil); bad.Code != http.StatusBadRequest {
		t.Fatalf("invalid doc status expected 400, got %d: %s", bad.Code, bad.Body.String())
	}
	rec = cli.do(http.MethodPatch, "/api/v1/knowledge/"+upResp.ID, map[string]any{
		"agent_ids": []string{ag.ID},
		"status":    "held",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH knowledge meta expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var patched core.KnowledgeDocDTO
	decodeBody(t, rec, &patched)
	if patched.Status != "held" || len(patched.AgentIDs) != 1 || patched.AgentIDs[0] != ag.ID {
		t.Fatalf("PATCH knowledge meta mismatch: %+v", patched)
	}
	// Restore status to active so reindex indexes it cleanly.
	rec = cli.do(http.MethodPatch, "/api/v1/knowledge/"+upResp.ID, map[string]any{"status": "active"}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH restore active expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. POST /api/v1/knowledge/reindex atomically bumps index version.
	verBefore := srv.Knowledge().GetActiveIndexVersion(wsID)
	rec = cli.do(http.MethodPost, "/api/v1/knowledge/reindex", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST reindex expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var reidx1 struct {
		Reindexed     bool   `json:"reindexed"`
		IndexVersion  int    `json:"index_version"`
		IndexedChunks int    `json:"indexed_chunks"`
		IndexStateID  string `json:"index_state_id"`
	}
	decodeBody(t, rec, &reidx1)
	if !reidx1.Reindexed || reidx1.IndexVersion <= verBefore || reidx1.IndexedChunks < 1 || reidx1.IndexStateID == "" {
		t.Fatalf("F-905 reindex #1 mismatch (before=%d): %+v", verBefore, reidx1)
	}
	rec = cli.do(http.MethodPost, "/api/v1/knowledge/reindex", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST reindex #2 expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var reidx2 struct {
		IndexVersion int `json:"index_version"`
	}
	decodeBody(t, rec, &reidx2)
	if reidx2.IndexVersion <= reidx1.IndexVersion {
		t.Fatalf("F-905 expected monotonic index_version bump (%d -> %d)", reidx1.IndexVersion, reidx2.IndexVersion)
	}

	// 6. Temporary doc upload (temporary: true) + POST /api/v1/knowledge/{id}/promote promotes to permanent.
	rec = cli.do(http.MethodPost, "/api/v1/knowledge", map[string]any{
		"filename":        "chat-temp.txt",
		"content":         "대화 중 첨부한 임시 메모 본문입니다.",
		"temporary":       true,
		"conversation_id": "conv-promote-1",
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("temp upload expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var tempDoc core.KnowledgeDocDTO
	decodeBody(t, rec, &tempDoc)
	if !tempDoc.Temporary || tempDoc.ExpiresAt == "" {
		t.Fatalf("expected temporary=true with expires_at, got %+v", tempDoc)
	}
	rec = cli.do(http.MethodPost, "/api/v1/knowledge/"+tempDoc.ID+"/promote", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("promote temp doc expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var promoted core.KnowledgeDocDTO
	decodeBody(t, rec, &promoted)
	if promoted.Temporary || promoted.ExpiresAt != "" {
		t.Fatalf("F-903 expected promoted doc temporary=false & empty expires_at, got %+v", promoted)
	}

	// 7. DELETE /api/v1/knowledge/{id}?delete_derived=true cascades derived memories only.
	derivedMem, err := srv.Knowledge().AddMemoryDetailed(ctx, knowledge.AddMemoryOptions{
		WorkspaceID:  wsID,
		AgentID:      ag.ID,
		AgentName:    ag.Name,
		Content:      "가이드 문서에서 파생된 핵심 요약 기억",
		Provenance:   manifest.ProvenanceOwner,
		OriginDocIDs: []string{upResp.ID},
	})
	if err != nil {
		t.Fatalf("AddMemoryDetailed(derived): %v", err)
	}
	unrelatedMem, err := srv.Knowledge().AddMemoryDetailed(ctx, knowledge.AddMemoryOptions{
		WorkspaceID: wsID,
		AgentID:     ag.ID,
		AgentName:   ag.Name,
		Content:     "문서와 무관한 독립 기억",
		Provenance:  manifest.ProvenanceOwner,
	})
	if err != nil {
		t.Fatalf("AddMemoryDetailed(unrelated): %v", err)
	}

	rec = cli.do(http.MethodDelete, "/api/v1/knowledge/"+upResp.ID+"?delete_derived=true", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE knowledge cascade expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var delResp struct {
		Deleted                bool     `json:"deleted"`
		DocID                  string   `json:"doc_id"`
		DeletedDerivedMemories int      `json:"deleted_derived_memories"`
		DeletedDerivedIDs      []string `json:"deleted_derived_ids"`
		RetainedNotice         string   `json:"retained_notice"`
	}
	decodeBody(t, rec, &delResp)
	if !delResp.Deleted || delResp.DeletedDerivedMemories != 1 || len(delResp.DeletedDerivedIDs) != 1 || delResp.DeletedDerivedIDs[0] != derivedMem.ID {
		t.Fatalf("F-905 expected 1 cascaded derived memory (%s), got %+v", derivedMem.ID, delResp)
	}
	if delResp.RetainedNotice == "" {
		t.Fatal("expected retained_notice on knowledge delete")
	}

	// Confirm doc is gone (404), derived memory is deleted, and unrelated memory survives.
	if r := cli.do(http.MethodGet, "/api/v1/knowledge/"+upResp.ID, nil, nil); r.Code != http.StatusNotFound {
		t.Fatalf("deleted doc GET expected 404, got %d", r.Code)
	}
	if _, err := srv.Knowledge().GetMemory(ctx, wsID, derivedMem.ID); err == nil {
		t.Fatal("derived memory should be deleted after cascade")
	}
	if _, err := srv.Knowledge().GetMemory(ctx, wsID, unrelatedMem.ID); err != nil {
		t.Fatalf("unrelated memory should remain intact, got err: %v", err)
	}
}

// TestPRF_F906_909_MemoryTeamDefaultCapConfirmExtendHoldPromoteAndBulkDelete verifies:
//   - F-906: Team workspace agent defaults memory_auto_write=false; non-admin member gets 403 toggling it, admin/owner succeeds
//   - F-907: POST /api/v1/memories creates owner memory; D-C4 secret & OD-48 OTP rejected
//   - F-908/F-909: /confirm (supersedes external -> new owner), /extend, /hold, /promote-to-brain (non-live), PATCH, DELETE
//   - F-909 / F-805: DELETE /api/v1/agents/{id}/memories requires confirm_text + bound memory_bulk_delete reauth_token
func TestPRF_F906_909_MemoryTeamDefaultCapConfirmExtendHoldPromoteAndBulkDelete(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	var clkMu sync.Mutex
	clk := func() time.Time { clkMu.Lock(); defer clkMu.Unlock(); return now }
	advance := func(d time.Duration) { clkMu.Lock(); now = now.Add(d); clkMu.Unlock() }

	srv := newTestServer(t, core.Config{Clock: clk})
	ownerCli, _ := prfSetupOwner(t, srv, "owner@memteam.local", "OwnerPass!2026", "OwnerPersonal")

	// Invite and register a non-admin team member.
	rec := ownerCli.do(http.MethodPost, "/api/v1/admin/invites", map[string]any{"invited_email": "member@memteam.local"}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create invite expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var invResp struct {
		InviteToken string `json:"invite_token"`
	}
	decodeBody(t, rec, &invResp)

	memberCli := &apiClient{t: t, handler: srv.Handler()}
	rec = memberCli.do(http.MethodPost, "/api/v1/auth/signup", map[string]any{
		"invite_token": invResp.InviteToken,
		"email":        "member@memteam.local",
		"password":     "MemberPass!2026",
		"display_name": "Team Member",
		"preview_ack":  true,
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("member signup expected 201, got %d: %s", rec.Code, rec.Body.String())
	}

	// Create team workspace and add member with role "member" (PermAgentEdit yes, PermMemberAdmin no).
	rec = ownerCli.do(http.MethodPost, "/api/v1/workspaces", map[string]any{
		"name": "TeamMemoryWS",
		"kind": "team",
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create team workspace expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var teamWS core.Workspace
	decodeBody(t, rec, &teamWS)

	rec = ownerCli.do(http.MethodPost, "/api/v1/workspaces/"+teamWS.ID+"/members", map[string]any{
		"email": "member@memteam.local",
		"role":  "member",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("add team member expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	ownerCli.wsID = teamWS.ID
	memberCli.wsID = teamWS.ID

	// 1. Team workspace agent defaults memory_auto_write to false (F-906 / OD-70).
	ag := prfCreateActiveAgent(t, ownerCli, "팀 기억 에이전트")
	if ag.EffectiveMemoryAutoWrite("team") {
		t.Fatalf("F-906 violated: team workspace agent must default EffectiveMemoryAutoWrite to false")
	}

	// Auto-remember cue in chat MUST NOT auto-write memory while team default is false.
	rec = ownerCli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/chat", map[string]any{
		"message": "나는 금요일 오전에 보고서를 좋아해 기억해 줘",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("team default chat expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if mems, err := srv.Knowledge().ListMemories(ctx, teamWS.ID, ag.ID); err != nil || len(mems) != 0 {
		t.Fatalf("F-906 violated: team default auto-write=false wrote %d memories (err=%v)", len(mems), err)
	}

	// Non-admin member attempting to toggle memory_auto_write gets 403!
	rec = memberCli.do(http.MethodPatch, "/api/v1/agents/"+ag.ID, map[string]any{
		"memory_auto_write": true,
	}, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("F-906 non-admin toggle memory_auto_write expected 403, got %d: %s", rec.Code, rec.Body.String())
	}

	// Admin/Owner toggling memory_auto_write succeeds (200).
	rec = ownerCli.do(http.MethodPatch, "/api/v1/agents/"+ag.ID, map[string]any{
		"memory_auto_write": true,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("owner toggle memory_auto_write expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var updatedAg core.Agent
	decodeBody(t, rec, &updatedAg)
	if updatedAg.MemoryAutoWrite == nil || !*updatedAg.MemoryAutoWrite || !updatedAg.EffectiveMemoryAutoWrite("team") {
		t.Fatalf("expected memory_auto_write=true after owner PATCH, got %+v", updatedAg.MemoryAutoWrite)
	}

	// 2. POST /api/v1/memories creates owner memory; D-C4 secret & OD-48 OTP are rejected!
	rec = ownerCli.do(http.MethodPost, "/api/v1/memories", map[string]any{
		"agent_id": ag.ID,
		"content":  "주간 보고서는 핵심 3줄 불릿으로 정리해 주세요",
		"usage":    "preference",
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/v1/memories expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var ownerMem core.MemoryItemDTO
	decodeBody(t, rec, &ownerMem)
	if ownerMem.ID == "" || ownerMem.Provenance != string(manifest.ProvenanceOwner) {
		t.Fatalf("expected owner memory DTO, got %+v", ownerMem)
	}

	// Split D-C4 secret string to comply with secret-scanning hygiene.
	fakeSecret := "sk-" + "live_test_1234567890abcdef1234567890"
	if bad := ownerCli.do(http.MethodPost, "/api/v1/memories", map[string]any{
		"agent_id": ag.ID,
		"content":  "배포용 API 키는 " + fakeSecret + " 입니다",
	}, nil); bad.Code != http.StatusBadRequest || !strings.Contains(bad.Body.String(), "forbidden_content") {
		t.Fatalf("D-C4 secret memory expected 400 forbidden_content, got %d: %s", bad.Code, bad.Body.String())
	}
	if bad := ownerCli.do(http.MethodPost, "/api/v1/memories", map[string]any{
		"agent_id": ag.ID,
		"content":  "일회용 인증번호는 482910 입니다",
	}, nil); bad.Code != http.StatusBadRequest || !strings.Contains(bad.Body.String(), "forbidden_content") {
		t.Fatalf("OD-48 OTP memory expected 400 forbidden_content, got %d: %s", bad.Code, bad.Body.String())
	}

	// 3. Seed an external memory and test /confirm (creates new owner memory & supersedes original).
	extMem, err := srv.Knowledge().AddMemoryDetailed(ctx, knowledge.AddMemoryOptions{
		WorkspaceID: teamWS.ID,
		AgentID:     ag.ID,
		AgentName:   ag.Name,
		Content:     "외부 문서에서 추출된 마감 일정은 매주 목요일 오후 5시예요",
		Provenance:  manifest.ProvenanceExternal,
	})
	if err != nil {
		t.Fatalf("AddMemoryDetailed(external): %v", err)
	}
	rec = ownerCli.do(http.MethodPost, "/api/v1/memories/"+extMem.ID+"/confirm", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /memories/{id}/confirm expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var confirmResp struct {
		core.MemoryItemDTO
		SupersededID string `json:"superseded_id"`
	}
	decodeBody(t, rec, &confirmResp)
	if confirmResp.ID == extMem.ID || confirmResp.SupersededID != extMem.ID || !confirmResp.ConfirmedByOwner || confirmResp.Provenance != string(manifest.ProvenanceOwner) {
		t.Fatalf("F-908/F-909 confirm mismatch: %+v", confirmResp)
	}

	// 4. Test /extend (pin + extended ExpiresAt).
	advance(48 * time.Hour)
	// Re-login after clock jump (access token TTL is 15m).
	if r := ownerCli.do(http.MethodPost, "/api/v1/auth/login", map[string]any{
		"email": "owner@memteam.local", "password": "OwnerPass!2026",
	}, nil); r.Code != http.StatusOK {
		t.Fatalf("re-login expected 200, got %d: %s", r.Code, r.Body.String())
	}
	rec = ownerCli.do(http.MethodPost, "/api/v1/memories/"+ownerMem.ID+"/extend", map[string]any{"pin": true}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /memories/{id}/extend expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var extd core.MemoryItemDTO
	decodeBody(t, rec, &extd)
	if !extd.Pinned || extd.ExpiresAt == ownerMem.ExpiresAt {
		t.Fatalf("F-909 extend expected pinned=true and refreshed expires_at (old=%s new=%s)", ownerMem.ExpiresAt, extd.ExpiresAt)
	}

	// 5. Test /hold (hold=true -> status=held, hold=false -> status=active).
	rec = ownerCli.do(http.MethodPost, "/api/v1/memories/"+ownerMem.ID+"/hold", map[string]any{"hold": true}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /memories/{id}/hold=true expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var held core.MemoryItemDTO
	decodeBody(t, rec, &held)
	if held.Status != knowledge.MemStatusHeld {
		t.Fatalf("expected status=held, got %q", held.Status)
	}
	rec = ownerCli.do(http.MethodPost, "/api/v1/memories/"+ownerMem.ID+"/hold", map[string]any{"hold": false}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /memories/{id}/hold=false expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	decodeBody(t, rec, &held)
	if held.Status != knowledge.MemStatusActive {
		t.Fatalf("expected status=active after unhold, got %q", held.Status)
	}

	// 6. Test /promote-to-brain (creates non-live working copy; NEVER mutates live Brain!).
	liveBrainVerBefore := ag.LiveBrainVersion
	rec = ownerCli.do(http.MethodPost, "/api/v1/memories/"+ownerMem.ID+"/promote-to-brain", map[string]any{
		"agent_id":       ag.ID,
		"target_section": "skills",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /memories/{id}/promote-to-brain expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var promResp struct {
		Promoted    bool           `json:"promoted"`
		LiveMutated bool           `json:"live_mutated"`
		MemoryID    string         `json:"memory_id"`
		WorkingCopy map[string]any `json:"working_copy"`
	}
	decodeBody(t, rec, &promResp)
	if !promResp.Promoted || promResp.LiveMutated || promResp.WorkingCopy == nil {
		t.Fatalf("F-909 promote-to-brain expected promoted=true live_mutated=false working_copy!=nil, got %+v", promResp)
	}
	rec = ownerCli.do(http.MethodGet, "/api/v1/agents/"+ag.ID, nil, nil)
	var agAfterPromote core.Agent
	decodeBody(t, rec, &agAfterPromote)
	if agAfterPromote.LiveBrainVersion != liveBrainVerBefore {
		t.Fatalf("promote-to-brain MUST NOT mutate live brain version (%d -> %d)", liveBrainVerBefore, agAfterPromote.LiveBrainVersion)
	}

	// 7. Test PATCH /api/v1/memories/{id} and DELETE /api/v1/memories/{id}.
	rec = ownerCli.do(http.MethodPatch, "/api/v1/memories/"+ownerMem.ID, map[string]any{
		"content": "주간 보고서는 핵심 2줄 요약으로 작성해 주세요",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH /memories/{id} expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var patchedMem core.MemoryItemDTO
	decodeBody(t, rec, &patchedMem)
	if !strings.Contains(patchedMem.Content, "핵심 2줄 요약") {
		t.Fatalf("PATCH memory content not updated: %+v", patchedMem)
	}

	rec = ownerCli.do(http.MethodDelete, "/api/v1/memories/"+ownerMem.ID, nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"deleted":true`) {
		t.Fatalf("DELETE /memories/{id} expected 200 deleted=true, got %d: %s", rec.Code, rec.Body.String())
	}

	// 8. Test DELETE /api/v1/agents/{id}/memories requires confirm_text + bound reauth_token (memory_bulk_delete).
	// Add one more memory so bulk delete deletes >= 2 (confirmed + newly added).
	rec = ownerCli.do(http.MethodPost, "/api/v1/memories", map[string]any{
		"agent_id": ag.ID,
		"content":  "벌크 삭제 대상 추가 기억",
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("add extra memory expected 201, got %d: %s", rec.Code, rec.Body.String())
	}

	// Missing confirm_text -> 400 confirm_text_required.
	if bad := ownerCli.do(http.MethodDelete, "/api/v1/agents/"+ag.ID+"/memories", map[string]any{
		"confirm_text": "",
	}, nil); bad.Code != http.StatusBadRequest || !strings.Contains(bad.Body.String(), "confirm_text_required") {
		t.Fatalf("bulk delete without confirm_text expected 400 confirm_text_required, got %d: %s", bad.Code, bad.Body.String())
	}
	// Missing reauth_token -> 403 reauth_required.
	if bad := ownerCli.do(http.MethodDelete, "/api/v1/agents/"+ag.ID+"/memories", map[string]any{
		"confirm_text": "전체 삭제 확인",
	}, nil); bad.Code != http.StatusForbidden || !strings.Contains(bad.Body.String(), "reauth_required") {
		t.Fatalf("bulk delete without reauth_token expected 403 reauth_required, got %d: %s", bad.Code, bad.Body.String())
	}

	// With confirm_text + bound memory_bulk_delete reauth token -> 200 deleted_count + retained_notice!
	reauthTok := issueBoundReauth(t, ownerCli, "OwnerPass!2026", "", clk(), "memory_bulk_delete", ag.ID)
	rec = ownerCli.do(http.MethodDelete, "/api/v1/agents/"+ag.ID+"/memories", map[string]any{
		"confirm_text": "전체 삭제 확인",
		"reauth_token": reauthTok,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("bulk delete with confirm_text + reauth expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var bulkResp struct {
		DeletedCount   int      `json:"deleted_count"`
		DeletedIDs     []string `json:"deleted_ids"`
		RetainedNotice string   `json:"retained_notice"`
	}
	decodeBody(t, rec, &bulkResp)
	if bulkResp.DeletedCount < 2 || bulkResp.RetainedNotice == "" {
		t.Fatalf("expected deleted_count >= 2 & retained_notice, got %+v", bulkResp)
	}
	if rem, err := srv.Knowledge().ListMemories(ctx, teamWS.ID, ag.ID); err != nil || len(rem) != 0 {
		t.Fatalf("expected 0 remaining agent memories after bulk delete, got %d (err=%v)", len(rem), err)
	}

	// 9. F-907 daily auto-memory write cap enforcement (ErrDailyMemoryCapExceeded).
	for i := 1; i <= 2; i++ {
		if _, capErr := srv.Knowledge().AddMemoryDetailed(ctx, knowledge.AddMemoryOptions{
			WorkspaceID:     teamWS.ID,
			AgentID:         ag.ID,
			AgentName:       ag.Name,
			Content:         "일일 한도 테스트 기억 " + string(rune('A'+i)),
			Provenance:      manifest.ProvenanceOwner,
			EnforceDailyCap: true,
			MaxDailyCap:     2,
		}); capErr != nil {
			t.Fatalf("daily cap write #%d unexpected error: %v", i, capErr)
		}
	}
	if _, capErr := srv.Knowledge().AddMemoryDetailed(ctx, knowledge.AddMemoryOptions{
		WorkspaceID:     teamWS.ID,
		AgentID:         ag.ID,
		AgentName:       ag.Name,
		Content:         "일일 한도 초과 기억",
		Provenance:      manifest.ProvenanceOwner,
		EnforceDailyCap: true,
		MaxDailyCap:     2,
	}); !errors.Is(capErr, knowledge.ErrDailyMemoryCapExceeded) {
		t.Fatalf("F-907 expected ErrDailyMemoryCapExceeded on 3rd capped write, got %v", capErr)
	}
}

// TestPRF_F912_ConnectionDisconnectPreviewAndMemoryRetention verifies:
//   - GET /api/v1/connections/{id}/disconnect-preview returns affected agents and linked doc/memory/summary counts
//   - DELETE /api/v1/connections/{id}?delete_memories=false retains memories marked connection_disconnected=true
//     while deleting synced docs and connection-linked conversation summaries
func TestPRF_F912_ConnectionDisconnectPreviewAndMemoryRetention(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 16, 11, 0, 0, 0, time.UTC)
	var clkMu sync.Mutex
	clk := func() time.Time { clkMu.Lock(); defer clkMu.Unlock(); return now }
	advance := func(d time.Duration) { clkMu.Lock(); now = now.Add(d); clkMu.Unlock() }

	srv := newTestServer(t, core.Config{Clock: clk})
	cli, boot := prfSetupOwner(t, srv, "conn@prf.local", "StrongPass!2026", "ConnWS")
	wsID := boot.Workspace.ID

	// Enable MFA and add external connection (F-813 preconditions).
	mfaSec := enableMFAForClient(t, cli, clk())
	// Advance past the 30s TOTP replay window before issuing bound reauth.
	advance(35 * time.Second)
	addTok := issueBoundReauth(t, cli, "StrongPass!2026", mfaSec, clk(), "connection_add", "")
	connSecret := "tok-" + "notion_api_9988776655443322"
	rec := cli.do(http.MethodPost, "/api/v1/connections", map[string]any{
		"service_name": "Notion",
		"host":         "api.notion.com",
		"auth_method":  "api_key",
		"secret_value": connSecret,
		"preview_ack":  true,
		"reauth_token": addTok,
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("add connection expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var conn core.Connection
	decodeBody(t, rec, &conn)

	// Create agent bound to conn.ID via block config.
	rec = cli.do(http.MethodPost, "/api/v1/agents", map[string]any{
		"name":           "노션 정리 비서",
		"template_id":    "blank",
		"autonomy_level": "L1",
		"blocks": []core.RuntimeBlock{
			{ID: "blk-trig", PluginID: "duckduck.platform/schedule-trigger", Name: "예약 시각", Kind: "trigger", Slot: "trigger", Priority: 1, Enabled: true},
			{ID: "blk-model", PluginID: "duckduck.platform/default-model", Name: "기본 모델", Kind: "model", Slot: "think", Priority: 1, Enabled: true},
			{ID: "blk-tool-notion", PluginID: "duckduck.platform/safe-web-read", Name: "노션 읽기", Kind: "tool", Slot: "act", Priority: 1, Enabled: true, Config: map[string]any{"connection_id": conn.ID}},
			{ID: "blk-ch", PluginID: "duckduck.platform/app-chat-channel", Name: "앱 알림", Kind: "channel", Slot: "respond", Priority: 1, Enabled: true},
		},
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create bound agent expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var ag core.Agent
	decodeBody(t, rec, &ag)

	// Seed a synced document, a connection-linked memory, and a connection-linked conversation summary.
	rec = cli.do(http.MethodPost, "/api/v1/knowledge", map[string]any{
		"filename":      "notion-page.md",
		"content":       "노션에서 동기화된 프로젝트 회의록입니다.",
		"connection_id": conn.ID,
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload synced doc expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var syncedDoc core.KnowledgeDocDTO
	decodeBody(t, rec, &syncedDoc)

	connMem, err := srv.Knowledge().AddMemoryDetailed(ctx, knowledge.AddMemoryOptions{
		WorkspaceID:         wsID,
		AgentID:             ag.ID,
		AgentName:           ag.Name,
		Content:             "노션 위키 기준 배포 일정은 매주 수요일이에요",
		Provenance:          manifest.ProvenanceExternal,
		SourceConnectionID:  conn.ID,
		SourceConnectionIDs: []string{conn.ID},
	})
	if err != nil {
		t.Fatalf("AddMemoryDetailed(conn): %v", err)
	}

	if _, err := srv.Knowledge().UpsertConversationSummary(ctx, knowledge.ConversationSummary{
		WorkspaceID:         wsID,
		AgentID:             ag.ID,
		ConversationID:      "conv-notion-1",
		Text:                "노션 회의록 기반 이전 대화 요약",
		CoveredMessageIDs:   []string{"msg-1", "msg-2"},
		Provenance:          manifest.ProvenanceExternal,
		DataClass:           manifest.DataClassC2,
		SourceConnectionIDs: []string{conn.ID},
	}); err != nil {
		t.Fatalf("UpsertConversationSummary: %v", err)
	}

	// 1. GET /api/v1/connections/{id}/disconnect-preview returns affected agents & linked counts.
	rec = cli.do(http.MethodGet, "/api/v1/connections/"+conn.ID+"/disconnect-preview", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("disconnect-preview expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var preview struct {
		ConnectionID     string `json:"connection_id"`
		ServiceName      string `json:"service_name"`
		SyncedDocs       int    `json:"synced_docs"`
		DerivedMemories  int    `json:"derived_memories"`
		DerivedSummaries int    `json:"derived_summaries"`
		AffectedAgents   []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"affected_agents"`
	}
	decodeBody(t, rec, &preview)
	if preview.ConnectionID != conn.ID || preview.SyncedDocs != 1 || preview.DerivedMemories != 1 || preview.DerivedSummaries != 1 {
		t.Fatalf("F-912 disconnect-preview counts mismatch: %+v", preview)
	}
	if len(preview.AffectedAgents) != 1 || preview.AffectedAgents[0].ID != ag.ID || preview.AffectedAgents[0].Name != ag.Name {
		t.Fatalf("F-912 disconnect-preview affected_agents mismatch: %+v", preview.AffectedAgents)
	}

	// 2. DELETE /api/v1/connections/{id}?delete_memories=false keeps memories marked disconnected & deletes summaries.
	rec = cli.do(http.MethodDelete, "/api/v1/connections/"+conn.ID+"?delete_memories=false", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE connection expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var delResp struct {
		Deleted                    bool   `json:"deleted"`
		Status                     string `json:"status"`
		DeletedDocs                int    `json:"deleted_docs"`
		DeletedMemories            int    `json:"deleted_memories"`
		DeletedSummaries           int    `json:"deleted_summaries"`
		MarkedDisconnectedMemories int    `json:"marked_disconnected_memories"`
	}
	decodeBody(t, rec, &delResp)
	if !delResp.Deleted || delResp.Status != "disconnected" || delResp.DeletedDocs != 1 || delResp.DeletedMemories != 0 || delResp.DeletedSummaries != 1 || delResp.MarkedDisconnectedMemories != 1 {
		t.Fatalf("F-912 disconnect with delete_memories=false mismatch: %+v", delResp)
	}

	// Verify memory is retained and marked connection_disconnected=true via HTTP list filter.
	rec = cli.do(http.MethodGet, "/api/v1/memories?connection_disconnected=true", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list disconnected memories expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var memList struct {
		Memories []core.MemoryItemDTO `json:"memories"`
	}
	decodeBody(t, rec, &memList)
	if len(memList.Memories) != 1 || memList.Memories[0].ID != connMem.ID || !memList.Memories[0].ConnectionDisconnected {
		t.Fatalf("F-912 expected retained memory %s with connection_disconnected=true, got %+v", connMem.ID, memList.Memories)
	}

	// Verify connection-linked summary & synced doc were deleted.
	if _, ok, err := srv.Knowledge().GetConversationSummary(ctx, wsID, "conv-notion-1"); err != nil || ok {
		t.Fatalf("F-912 expected connection-linked summary deleted, got ok=%v err=%v", ok, err)
	}
	if r := cli.do(http.MethodGet, "/api/v1/knowledge/"+syncedDoc.ID, nil, nil); r.Code != http.StatusNotFound {
		t.Fatalf("expected synced doc deleted (404), got %d", r.Code)
	}
}

// TestPRF_F913_TwoStepForgetCardConfirmAndCancel verifies:
//   - "내 커피 취향 잊어줘" returns forget_card with candidate items and ZERO immediate deletions
//   - Confirming a subset deletes ONLY selected items, returns top-level deleted_count + retained_notice
//   - Double-confirming returns 409 card_already_decided
//   - Cancel flow (cancel: true) deletes 0 items
func TestPRF_F913_TwoStepForgetCardConfirmAndCancel(t *testing.T) {
	ctx := context.Background()
	srv := newTestServer(t, core.Config{})
	cli, boot := prfSetupOwner(t, srv, "forget@prf.local", "StrongPass!2026", "ForgetWS")
	wsID := boot.Workspace.ID
	ag := prfCreateActiveAgent(t, cli, "커피 비서")

	// Add 2 coffee-matching memories + 1 unrelated memory via HTTP API.
	addMem := func(content string) core.MemoryItemDTO {
		rec := cli.do(http.MethodPost, "/api/v1/memories", map[string]any{
			"agent_id": ag.ID,
			"content":  content,
		}, nil)
		if rec.Code != http.StatusCreated {
			t.Fatalf("add memory expected 201, got %d: %s", rec.Code, rec.Body.String())
		}
		var m core.MemoryItemDTO
		decodeBody(t, rec, &m)
		return m
	}
	coffeeMem1 := addMem("아침에 따뜻한 커피 아메리카노를 즐겨 마셔요")
	coffeeMem2 := addMem("오후 커피 취향은 디카페인 오트 라떼예요")
	otherMem := addMem("주말에는 가까운 산으로 등산을 가요")

	// 1. Send "내 커피 취향 잊어줘" -> returns forget_card and performs ZERO immediate deletions!
	rec := cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/chat", map[string]any{
		"message": "내 커피 취향 잊어줘",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("forget chat expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var chatResp struct {
		ForgetCard *core.ForgetCard `json:"forget_card"`
	}
	decodeBody(t, rec, &chatResp)
	if chatResp.ForgetCard == nil || chatResp.ForgetCard.ID == "" {
		t.Fatalf("F-913 expected non-nil forget_card, got body=%s", rec.Body.String())
	}
	if len(chatResp.ForgetCard.Memories) != 2 {
		t.Fatalf("F-913 expected 2 matching coffee memory candidates, got %d: %+v", len(chatResp.ForgetCard.Memories), chatResp.ForgetCard.Memories)
	}
	// Verify ZERO immediate deletions occurred!
	memsNow, err := srv.Knowledge().ListMemories(ctx, wsID, ag.ID)
	if err != nil || len(memsNow) != 3 {
		t.Fatalf("F-913 violated: expected 0 immediate deletions (3 remaining), got %d (err=%v)", len(memsNow), err)
	}

	// 2. Confirm subset (only coffeeMem1) -> deletes ONLY coffeeMem1, returns top-level deleted_count + retained_notice!
	rec = cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/forget/"+chatResp.ForgetCard.ID+"/confirm", map[string]any{
		"selected_ids": []string{coffeeMem1.ID},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("forget confirm expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var receipt core.ForgetReceiptDTO
	decodeBody(t, rec, &receipt)
	if receipt.DeletedCount != 1 || receipt.DeletedMemories != 1 || receipt.RetainedNotice == "" {
		t.Fatalf("F-913 confirm receipt mismatch: %+v", receipt)
	}

	// Verify ONLY coffeeMem1 was deleted; coffeeMem2 and otherMem remain intact!
	if _, err := srv.Knowledge().GetMemory(ctx, wsID, coffeeMem1.ID); err == nil {
		t.Fatal("selected memory coffeeMem1 should have been deleted")
	}
	if _, err := srv.Knowledge().GetMemory(ctx, wsID, coffeeMem2.ID); err != nil {
		t.Fatalf("unselected coffeeMem2 must NOT be deleted: %v", err)
	}
	if _, err := srv.Knowledge().GetMemory(ctx, wsID, otherMem.ID); err != nil {
		t.Fatalf("unrelated otherMem must NOT be deleted: %v", err)
	}

	// 3. Double-confirming the same card returns 409 card_already_decided!
	rec = cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/forget/"+chatResp.ForgetCard.ID+"/confirm", map[string]any{
		"selected_ids": []string{coffeeMem2.ID},
	}, nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "card_already_decided") {
		t.Fatalf("double confirm expected 409 card_already_decided, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. Cancel flow creates a new card and deletes 0 items when cancel=true.
	rec = cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/chat", map[string]any{
		"message": "내 커피 취향 잊어줘",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("second forget chat expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var chatResp2 struct {
		ForgetCard *core.ForgetCard `json:"forget_card"`
	}
	decodeBody(t, rec, &chatResp2)
	if chatResp2.ForgetCard == nil || len(chatResp2.ForgetCard.Memories) != 1 || chatResp2.ForgetCard.Memories[0].ID != coffeeMem2.ID {
		t.Fatalf("expected second forget card with remaining coffeeMem2, got %+v", chatResp2.ForgetCard)
	}

	rec = cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/forget/"+chatResp2.ForgetCard.ID+"/confirm", map[string]any{
		"cancel": true,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("forget cancel expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var cancelResp struct {
		Cancelled    bool `json:"cancelled"`
		DeletedCount int  `json:"deleted_count"`
	}
	decodeBody(t, rec, &cancelResp)
	if !cancelResp.Cancelled || cancelResp.DeletedCount != 0 {
		t.Fatalf("expected cancelled=true deleted_count=0, got %+v", cancelResp)
	}
	if _, err := srv.Knowledge().GetMemory(ctx, wsID, coffeeMem2.ID); err != nil {
		t.Fatalf("coffeeMem2 must survive after cancel=true: %v", err)
	}
}

// TestPRF_F914_ThirdPartyMemoryRejectExternalAndDeleteBySubject verifies:
//   - Non-owner (external/model) third-party memories are rejected (ErrThirdPartyExternalRejected)
//   - Owner can add third-party memory (subject="third_party", subject_label="김철수")
//   - GET /api/v1/memories?subject=third_party&subject_label=김철수 filters accurately
//   - DELETE /api/v1/memories/by-subject?subject_label=김철수 deletes only matching subject memories
func TestPRF_F914_ThirdPartyMemoryRejectExternalAndDeleteBySubject(t *testing.T) {
	ctx := context.Background()
	srv := newTestServer(t, core.Config{})
	cli, boot := prfSetupOwner(t, srv, "thirdparty@prf.local", "StrongPass!2026", "ThirdPartyWS")
	wsID := boot.Workspace.ID
	ag := prfCreateActiveAgent(t, cli, "연락처 비서")

	// 1. External / model provenance third-party memories MUST be rejected (F-914 MUST 1).
	for _, prov := range []manifest.Provenance{manifest.ProvenanceExternal, manifest.ProvenanceModel} {
		_, err := srv.Knowledge().AddMemoryDetailed(ctx, knowledge.AddMemoryOptions{
			WorkspaceID:  wsID,
			AgentID:      ag.ID,
			AgentName:    ag.Name,
			Content:      "동료 김철수는 땅콩 알레르기가 있어요",
			Provenance:   prov,
			Subject:      "third_party",
			SubjectLabel: "김철수",
		})
		if !errors.Is(err, knowledge.ErrThirdPartyExternalRejected) {
			t.Fatalf("F-914 expected ErrThirdPartyExternalRejected for provenance=%s, got %v", prov, err)
		}
	}

	// 2. Owner can add third-party memories via POST /api/v1/memories.
	addThirdParty := func(label, content string) core.MemoryItemDTO {
		rec := cli.do(http.MethodPost, "/api/v1/memories", map[string]any{
			"agent_id":      ag.ID,
			"content":       content,
			"subject":       "third_party",
			"subject_label": label,
		}, nil)
		if rec.Code != http.StatusCreated {
			t.Fatalf("add third-party memory (%s) expected 201, got %d: %s", label, rec.Code, rec.Body.String())
		}
		var m core.MemoryItemDTO
		decodeBody(t, rec, &m)
		return m
	}

	kim1 := addThirdParty("김철수", "김철수는 땅콩 알레르기가 있어요")
	kim2 := addThirdParty("김철수", "김철수 생일은 5월 12일이에요")
	lee := addThirdParty("이영희", "이영희는 채식 식단을 선호해요")

	if kim1.Subject != "third_party" || kim1.SubjectLabel != "김철수" || kim1.DataClass != string(manifest.DataClassC3) || kim1.Usage != knowledge.MemUsageReference {
		t.Fatalf("F-914 third-party memory attributes mismatch: %+v", kim1)
	}

	// Add a self memory to verify by-subject delete never touches self memories.
	rec := cli.do(http.MethodPost, "/api/v1/memories", map[string]any{
		"agent_id": ag.ID,
		"content":  "나는 아침 회의를 10시에 잡는 것을 선호해요",
		"subject":  "self",
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("add self memory expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var selfMem core.MemoryItemDTO
	decodeBody(t, rec, &selfMem)

	// 3. GET /api/v1/memories?subject=third_party&subject_label=김철수 returns only 김철수's memories.
	qLabel := url.QueryEscape("김철수")
	rec = cli.do(http.MethodGet, "/api/v1/memories?subject=third_party&subject_label="+qLabel, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET third-party memories expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Memories []core.MemoryItemDTO `json:"memories"`
	}
	decodeBody(t, rec, &listResp)
	if len(listResp.Memories) != 2 {
		t.Fatalf("expected 2 memories for 김철수, got %d: %+v", len(listResp.Memories), listResp.Memories)
	}
	gotIDs := map[string]bool{}
	for _, m := range listResp.Memories {
		gotIDs[m.ID] = true
		if m.Subject != "third_party" || m.SubjectLabel != "김철수" {
			t.Fatalf("unexpected memory returned in subject filter: %+v", m)
		}
	}
	if !gotIDs[kim1.ID] || !gotIDs[kim2.ID] {
		t.Fatalf("expected both kim1 and kim2 in filtered list, got %v", gotIDs)
	}

	// 4. DELETE /api/v1/memories/by-subject?subject_label=김철수 deletes matching third-party memories cleanly.
	rec = cli.do(http.MethodDelete, "/api/v1/memories/by-subject?subject_label="+qLabel, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE by-subject expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var delResp struct {
		DeletedCount   int      `json:"deleted_count"`
		DeletedIDs     []string `json:"deleted_ids"`
		RetainedNotice string   `json:"retained_notice"`
	}
	decodeBody(t, rec, &delResp)
	if delResp.DeletedCount != 2 || delResp.RetainedNotice == "" {
		t.Fatalf("F-914 by-subject delete expected deleted_count=2 & retained_notice, got %+v", delResp)
	}

	// Confirm 김철수 memories are gone while 이영희 and self memories remain intact.
	rec = cli.do(http.MethodGet, "/api/v1/memories?subject=third_party&subject_label="+qLabel, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET after by-subject delete expected 200, got %d", rec.Code)
	}
	listResp.Memories = nil
	decodeBody(t, rec, &listResp)
	if len(listResp.Memories) != 0 {
		t.Fatalf("expected 0 remaining memories for 김철수, got %d", len(listResp.Memories))
	}
	if _, err := srv.Knowledge().GetMemory(ctx, wsID, lee.ID); err != nil {
		t.Fatalf("other third-party subject (이영희) should remain intact: %v", err)
	}
	if _, err := srv.Knowledge().GetMemory(ctx, wsID, selfMem.ID); err != nil {
		t.Fatalf("self memory should remain intact: %v", err)
	}
}
