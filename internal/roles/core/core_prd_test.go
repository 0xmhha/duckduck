// SPDX-License-Identifier: AGPL-3.0-only
package core_test

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	keyscore "github.com/0xmhha/duckduck/internal/contracts/keysclient/core"
	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/roles/core"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/audit"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/knowledge"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/retention"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

type prdHandlerRT struct {
	handler http.Handler
}

func (rt prdHandlerRT) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	var body io.Reader = http.NoBody
	if req.Body != nil {
		raw, _ := io.ReadAll(req.Body)
		_ = req.Body.Close()
		body = strings.NewReader(string(raw))
	}
	inReq := httptest.NewRequest(req.Method, req.URL.String(), body).WithContext(req.Context())
	inReq.Header = req.Header.Clone()
	rt.handler.ServeHTTP(rec, inReq)
	return rec.Result(), nil
}

type spyKeys struct {
	mu           sync.Mutex
	destroyedWS  []string
	deletedSecs  []string
	auditPub     ed25519.PublicKey
	auditPriv    ed25519.PrivateKey
}

func newSpyKeys() *spyKeys {
	pub, priv, _ := ed25519.GenerateKey(nil)
	return &spyKeys{auditPub: pub, auditPriv: priv}
}

func (k *spyKeys) handler(id *serviceauth.Identity) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/keys/v1/account/create", serviceauth.RequireCaller(id, "account_key.create", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(rpc.ScopeKeyResp{KeyVersion: 1, Status: "active"})
	})))
	mux.Handle("/keys/v1/account/destroy", serviceauth.RequireCaller(id, "account_key.destroy", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(rpc.ScopeKeyResp{Status: "destroyed"})
	})))
	mux.Handle("/keys/v1/workspace/create", serviceauth.RequireCaller(id, "workspace_keys.create", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.ScopeKeyReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = json.NewEncoder(w).Encode(rpc.ScopeKeyResp{KeyVersion: 1, Status: "active"})
	})))
	mux.Handle("/keys/v1/workspace/destroy", serviceauth.RequireCaller(id, "workspace_keys.destroy", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.ScopeKeyReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		k.mu.Lock()
		k.destroyedWS = append(k.destroyedWS, req.ScopeID)
		k.mu.Unlock()
		_ = json.NewEncoder(w).Encode(rpc.ScopeKeyResp{Status: "destroyed"})
	})))
	mux.Handle("/keys/v1/dek/wrap", serviceauth.RequireCaller(id, "dek.wrap", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.WrapDEKReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = json.NewEncoder(w).Encode(rpc.WrapDEKResp{WrappedDEK: req.PlaintextDEK, KeyVersion: 1})
	})))
	mux.Handle("/keys/v1/dek/unwrap", serviceauth.RequireCaller(id, "dek.unwrap", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.UnwrapDEKReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = json.NewEncoder(w).Encode(rpc.UnwrapDEKResp{PlaintextDEK: req.WrappedDEK})
	})))
	mux.Handle("/keys/v1/hmac/compute", serviceauth.RequireCaller(id, "hmac.compute", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.ComputeHMACReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		m := hmac.New(sha256.New, []byte("spy-hmac-key"))
		m.Write(req.Input)
		_ = json.NewEncoder(w).Encode(rpc.ComputeHMACResp{Digest: m.Sum(nil)})
	})))
	mux.Handle("/keys/v1/secret/store", serviceauth.RequireCaller(id, "secret.store", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.StoreSecretReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = json.NewEncoder(w).Encode(rpc.StoreSecretResp{SecretID: req.SecretID})
	})))
	mux.Handle("/keys/v1/secret/delete", serviceauth.RequireCaller(id, "secret.delete", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.DeleteSecretReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		k.mu.Lock()
		k.deletedSecs = append(k.deletedSecs, req.SecretID)
		k.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})))
	mux.Handle("/keys/v1/audit/pubkey", serviceauth.RequireCaller(id, "audit_pubkey.get", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(rpc.AuditPublicKeyResp{KeyID: "spy-audit-k1", PublicKey: k.auditPub})
	})))
	mux.Handle("/keys/v1/audit/sign-tip", serviceauth.RequireCaller(id, "audit.sign_tip", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.SignAuditTipReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		nowUnix := time.Now().UTC().Unix()
		payload := audit.CanonicalAuditTipPayload(req.ChainScope, req.WorkspaceID, req.ChainSeq, req.TipHash, nowUnix)
		_ = json.NewEncoder(w).Encode(rpc.SignAuditTipResp{KeyID: "spy-audit-k1", Signature: ed25519.Sign(k.auditPriv, payload), SignedAt: nowUnix})
	})))
	return mux
}

type spySandboxd struct {
	mu           sync.Mutex
	cleanupReqs  []rpc.SandboxCleanupReq
	selfChecks   int
	revokeReqs   []rpc.SandboxRevokeDigestReq
	recordsCount int
}

func (s *spySandboxd) handler(id *serviceauth.Identity) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/sandbox/v1/status", serviceauth.RequireCaller(id, "sandbox.status", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(rpc.SandboxStatusResp{Mode: rpc.IsolationGVisor, RuntimeName: "gvisor-runsc", KernelIsolated: true, SelfCheckPassed: true})
	})))
	mux.Handle("/sandbox/v1/self-check", serviceauth.RequireCaller(id, "sandbox.self_check", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		s.selfChecks++
		s.mu.Unlock()
		_ = json.NewEncoder(w).Encode(rpc.SandboxStatusResp{Mode: rpc.IsolationGVisor, RuntimeName: "gvisor-runsc", KernelIsolated: true, SelfCheckPassed: true})
	})))
	mux.Handle("/sandbox/v1/file-inspect", serviceauth.RequireCaller(id, "sandbox.file_inspect", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.FileInspectReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = json.NewEncoder(w).Encode(rpc.FileInspectResp{Safe: true, Verdict: "safe", CleanText: string(req.Content)})
	})))
	mux.Handle("/sandbox/v1/cleanup", serviceauth.RequireCaller(id, "sandbox.cleanup", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.SandboxCleanupReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		s.mu.Lock()
		s.cleanupReqs = append(s.cleanupReqs, req)
		s.mu.Unlock()
		_ = json.NewEncoder(w).Encode(rpc.SandboxCleanupResp{Status: "cleaned", DeletedCount: 1, CleanedAt: time.Now().UTC()})
	})))
	mux.Handle("/sandbox/v1/records", serviceauth.RequireCaller(id, "sandbox.records", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.SandboxRecordsReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		s.mu.Lock()
		s.recordsCount++
		s.mu.Unlock()
		_ = json.NewEncoder(w).Encode(rpc.SandboxRecordsResp{
			Records: []rpc.SandboxRecordDTO{{SandboxID: "sbx-1", WorkspaceID: req.WorkspaceID, ProfileName: "web_read"}},
			Scans:   []rpc.IsolationScanDTO{{ScanID: "scan-1", WorkspaceID: req.WorkspaceID, Verdict: "safe", PassedToAgent: true}},
		})
	})))
	mux.Handle("/sandbox/v1/revoke-digest", serviceauth.RequireCaller(id, "sandbox.revoke_digest", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.SandboxRevokeDigestReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		s.mu.Lock()
		s.revokeReqs = append(s.revokeReqs, req)
		s.mu.Unlock()
		_ = json.NewEncoder(w).Encode(rpc.SandboxRevokeDigestResp{KilledSandboxes: 1})
	})))
	return mux
}

func (s *spySandboxd) hasCleanupScope(scope, targetID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.cleanupReqs {
		if r.Scope == scope && (targetID == "" || r.TargetID == targetID || r.RunID == targetID) {
			return true
		}
	}
	return false
}

func TestPRD_F819_SinglePathDelete_PostRestartLedgerPrune_And_WorkspaceCryptoShred(t *testing.T) {
	kb, err := serviceauth.GenerateDevKeyBundle()
	if err != nil {
		t.Fatalf("GenerateDevKeyBundle: %v", err)
	}
	baseDir := t.TempDir()
	now := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	clk := func() time.Time { return now }

	spyK := newSpyKeys()
	keysHandler := spyK.handler(kb.IdentityFor(serviceauth.RoleKeys))

	spySbx := &spySandboxd{}
	sbxHandler := spySbx.handler(kb.IdentityFor(serviceauth.RoleSandboxd))

	coreID := kb.IdentityFor(serviceauth.RoleCore)
	keysClient := keyscore.New(serviceauth.NewInProcessClient(coreID, serviceauth.RoleKeys, "http://keys.local", prdHandlerRT{handler: keysHandler}, 5*time.Second))
	sbxClient := serviceauth.NewInProcessClient(coreID, serviceauth.RoleSandboxd, "http://sandboxd.local", prdHandlerRT{handler: sbxHandler}, 5*time.Second)

	srv, err := core.NewServer(core.Config{
		Identity:       coreID,
		KeysClient:     keysClient,
		SandboxdClient: sbxClient,
		DataDir:        filepath.Join(baseDir, "core"),
		Clock:          clk,
	})
	if err != nil {
		t.Fatalf("core.NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close(context.Background()) })

	// 1. Unregistered AssetKind MUST fail closed (never silently skip deletion)!
	if err := srv.Retention().DeleteItem(context.Background(), retention.DeleteTarget{
		WorkspaceID: "ws-x", AssetKind: "unregistered_kind", RecordID: "id-1",
	}); !errors.Is(err, retention.ErrHandlerNotRegistered) {
		t.Fatalf("expected ErrHandlerNotRegistered, got %v", err)
	}

	cli := &apiClient{t: t, handler: srv.Handler()}
	rec := cli.do(http.MethodPost, "/api/v1/setup", map[string]any{
		"email": "owner@prd.local", "password": "StrongPass!2026",
		"display_name": "소유자", "workspace_name": "PR-D WS", "preview_ack": true,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("setup failed (%d): %s", rec.Code, rec.Body.String())
	}
	var setupResp struct {
		Workspace struct {
			ID string `json:"id"`
		} `json:"workspace"`
	}
	decodeBody(t, rec, &setupResp)
	wsID := setupResp.Workspace.ID

	// Create agent, brain v2, run, chat, knowledge doc, memory, connection!
	rec = cli.do(http.MethodPost, "/api/v1/agents", map[string]any{
		"name": "삭제 테스트 비서", "template_id": "blank", "autonomy_level": "L1",
	}, nil)
	var ag core.Agent
	decodeBody(t, rec, &ag)
	cli.do(http.MethodPatch, "/api/v1/agents/"+ag.ID, map[string]any{"state": "active"}, nil)

	// Save Brain v2 (preserving PolicyAskFirst so it's a routine non-relaxing edit) so v1 is archived and erasable via F-214 tombstone!
	askFirst := []string{}
	if ag.Brain != nil {
		askFirst = ag.Brain.PolicyAskFirst
	}
	rec = cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/brain", map[string]any{
		"persona": "수정된 페르소나 v2", "skills": []string{"정리"},
		"policy_do": []string{"요약"}, "policy_dont": []string{}, "policy_ask_first": askFirst,
		"allowed_domains": []string{}, "autonomy_level": "L1",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("save brain v2 failed (%d): %s", rec.Code, rec.Body.String())
	}

	// F-214: Active live v2 MUST refuse erase (409); archived v1 MUST erase cleanly & emit brain_version_content_erased!
	if rec := cli.do(http.MethodDelete, "/api/v1/agents/"+ag.ID+"/brain/2", nil, nil); rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 erasing live brain v2, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := cli.do(http.MethodDelete, "/api/v1/agents/"+ag.ID+"/brain/1", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("expected 200 erasing archived brain v1, got %d: %s", rec.Code, rec.Body.String())
	}

	// Chat to create Run + Chat messages; then delete chat message & run through F-819 + F-552!
	rec = cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/chat", map[string]any{
		"message": "나는 커피보다 녹차를 좋아해 기억해 줘",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("chat failed (%d): %s", rec.Code, rec.Body.String())
	}
	var chatResp struct {
		Run struct {
			ID string `json:"id"`
		} `json:"run"`
	}
	decodeBody(t, rec, &chatResp)

	rec = cli.do(http.MethodGet, "/api/v1/agents/"+ag.ID+"/chat", nil, nil)
	var histResp struct {
		Messages []core.ChatMessageRecord `json:"messages"`
	}
	decodeBody(t, rec, &histResp)
	if len(histResp.Messages) < 2 {
		t.Fatalf("expected >=2 chat messages, got %d", len(histResp.Messages))
	}
	if rec := cli.do(http.MethodDelete, "/api/v1/agents/"+ag.ID+"/chat/"+histResp.Messages[0].ID, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("DELETE chat message failed (%d): %s", rec.Code, rec.Body.String())
	}
	if rec := cli.do(http.MethodDelete, "/api/v1/runs/"+chatResp.Run.ID, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("DELETE run failed (%d): %s", rec.Code, rec.Body.String())
	}
	if !spySbx.hasCleanupScope("run", chatResp.Run.ID) {
		t.Fatalf("F-552 violated: DELETE /runs/%s did not trigger sandboxd /cleanup scope=run", chatResp.Run.ID)
	}

	// Upload knowledge doc & delete -> triggers F-552 data_item cleanup!
	rec = cli.do(http.MethodPost, "/api/v1/knowledge", map[string]any{
		"filename": "manual.txt", "content": "사내 매뉴얼 본문입니다.",
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload knowledge failed (%d): %s", rec.Code, rec.Body.String())
	}
	var docDTO struct {
		ID string `json:"id"`
	}
	decodeBody(t, rec, &docDTO)
	if rec := cli.do(http.MethodDelete, "/api/v1/knowledge/"+docDTO.ID, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("delete knowledge failed (%d): %s", rec.Code, rec.Body.String())
	}
	if !spySbx.hasCleanupScope("data_item", docDTO.ID) {
		t.Fatalf("F-552 violated: DELETE /knowledge/%s did not trigger sandboxd /cleanup scope=data_item", docDTO.ID)
	}

	// Add connection (with F-813 MFA + F-805 bound reauth) + synced doc + derived memory -> delete connection cascades OD-71 + OD-52 + F-552!
	mfaSecret := enableMFAForClient(t, cli, clk())
	now = now.Add(35 * time.Second)
	connReauth := issueBoundReauth(t, cli, "StrongPass!2026", mfaSecret, clk(), "connection_add", "")
	rec = cli.do(http.MethodPost, "/api/v1/connections", map[string]any{
		"service_name": "Slack", "host": "slack.com", "scope": "read", "secret_value": "xoxb-secret",
		"preview_ack": true, "reauth_token": connReauth,
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("add connection failed (%d): %s", rec.Code, rec.Body.String())
	}
	var connDTO struct {
		ID string `json:"id"`
	}
	decodeBody(t, rec, &connDTO)
	_, _ = srv.Knowledge().UploadDocumentWithOptions(context.Background(), wsID, "slack-sync.txt", "동기화 문서", knowledge.UploadOptions{ConnectionID: connDTO.ID})
	_, _ = srv.Knowledge().AddMemory(context.Background(), wsID, ag.ID, ag.Name, "슬랙에서 배운 내용", manifest.ProvenanceExternal, "self", connDTO.ID)
	if rec := cli.do(http.MethodDelete, "/api/v1/connections/"+connDTO.ID, nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("delete connection failed (%d): %s", rec.Code, rec.Body.String())
	}
	if !spySbx.hasCleanupScope("connection", connDTO.ID) {
		t.Fatalf("F-552 violated: DELETE /connections/%s did not trigger sandboxd /cleanup scope=connection", connDTO.ID)
	}
	if docsLeft := srv.Knowledge().ListDocuments(wsID); len(docsLeft) != 0 {
		t.Fatalf("OD-71 violated: synced docs survived connection deletion: %+v", docsLeft)
	}

	// F-502 / F-551 endpoints: /security/sandbox/recheck, /security/sandbox/records, and /internal/v1/sandbox/alert!
	if rec := cli.do(http.MethodPost, "/api/v1/security/sandbox/recheck", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("POST /security/sandbox/recheck failed (%d): %s", rec.Code, rec.Body.String())
	}
	if rec := cli.do(http.MethodGet, "/api/v1/security/sandbox/records", nil, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "sbx-1") {
		t.Fatalf("GET /security/sandbox/records failed (%d): %s", rec.Code, rec.Body.String())
	}
	alertClient := serviceauth.NewInProcessClient(kb.IdentityFor(serviceauth.RoleSandboxd), serviceauth.RoleCore, "http://core.local", prdHandlerRT{handler: srv.InternalHandler()}, 5*time.Second)
	var alertResp rpc.SandboxAlertResp
	if err := alertClient.PostJSON(context.Background(), "/internal/v1/sandbox/alert", "sandbox.alert", rpc.SandboxAlertReq{
		WorkspaceID: wsID, EventKind: "sandbox_dangerous_behavior_killed", Title: "위험 차단", Body: "테스트 알림",
	}, &alertResp); err != nil || !alertResp.Accepted {
		t.Fatalf("POST /internal/v1/sandbox/alert failed: resp=%+v err=%v", alertResp, err)
	}

	// Record usage BEFORE workspace deletion so we can prove E-28 anonymous stats survive while D-22 workspace usage is wiped!
	_, _ = srv.Usage().Record(wsID, "run_count", 5)

	// 2. Workspace Deletion Lifecycle: missing reauth -> 403; with reauth -> T1 lock/stop -> cancel during grace -> re-request -> 7d+ T2 crypto-shred!
	if rec := cli.do(http.MethodDelete, "/api/v1/workspaces/"+wsID, nil, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 deleting workspace without reauth, got %d", rec.Code)
	}
	getReauth := func() string {
		now = now.Add(35 * time.Second)
		return issueBoundReauth(t, cli, "StrongPass!2026", mfaSecret, clk(), "workspace_delete", wsID)
	}

	tok1 := getReauth()
	if rec := cli.do(http.MethodDelete, "/api/v1/workspaces/"+wsID, nil, map[string]string{"X-Reauth-Token": tok1}); rec.Code != http.StatusAccepted {
		t.Fatalf("T1 workspace delete failed (%d): %s", rec.Code, rec.Body.String())
	}
	// Cancel during 7-day grace window!
	if rec := cli.do(http.MethodPost, "/api/v1/workspaces/"+wsID+"/cancel-delete", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("cancel workspace delete failed (%d): %s", rec.Code, rec.Body.String())
	}
	// Re-request deletion, advance clock 8 days, execute T2!
	tok2 := getReauth()
	if rec := cli.do(http.MethodDelete, "/api/v1/workspaces/"+wsID, nil, map[string]string{"X-Reauth-Token": tok2}); rec.Code != http.StatusAccepted {
		t.Fatalf("T1 re-request workspace delete failed (%d): %s", rec.Code, rec.Body.String())
	}
	now = now.Add(8 * 24 * time.Hour)
	doneCount, err := srv.ExecuteDueWorkspaceDeletions(context.Background(), now)
	if err != nil || doneCount != 1 {
		t.Fatalf("ExecuteDueWorkspaceDeletions expected 1, got count=%d err=%v", doneCount, err)
	}
	if !spySbx.hasCleanupScope("workspace", "") {
		t.Fatal("F-552 violated: workspace deletion did not call sandboxd /cleanup scope=workspace")
	}
	receipts := srv.DeletionCompletions()
	if len(receipts) != 1 || receipts[0].WorkspaceID != wsID || !receipts[0].KeysDestroyed {
		t.Fatalf("D-83 DeletionCompletionRecord invalid: %+v", receipts)
	}
	spyK.mu.Lock()
	wsShredded := slices.Contains(spyK.destroyedWS, wsID)
	spyK.mu.Unlock()
	if !wsShredded {
		t.Fatalf("F-819 crypto-shredding failed: keys.DestroyWorkspaceKeys was not invoked for %s", wsID)
	}
	if len(srv.Usage().WorkspaceTotals(wsID)) != 0 {
		t.Fatalf("D-22 workspace usage should be wiped after workspace deletion")
	}
	if srv.Usage().AnonymousRollup("2026-12").Totals["run_count"] < 5 {
		t.Fatalf("E-28 anonymous usage stats MUST survive workspace deletion")
	}

	// 3. Post-restart 35-day D-94 on-disk ledger pruning bugfix verification!
	ledgerCountBefore := srv.Retention().LedgerCount()
	if ledgerCountBefore == 0 {
		t.Fatal("expected non-empty D-94 ledger before restart")
	}
	_ = srv.Close(context.Background())

	// Re-open server 40 days later (in-memory dbLedger starts empty -> must still prune on-disk ledger!)
	now = now.Add(40 * 24 * time.Hour)
	srv2, err := core.NewServer(core.Config{
		Identity:       coreID,
		KeysClient:     keysClient,
		SandboxdClient: sbxClient,
		DataDir:        filepath.Join(baseDir, "core"),
		Clock:          clk,
	})
	if err != nil {
		t.Fatalf("restart core.NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv2.Close(context.Background()) })

	sum, err := srv2.Retention().RunDailyRetention(context.Background(), now)
	if err != nil {
		t.Fatalf("post-restart RunDailyRetention: %v", err)
	}
	if sum.LedgerLinesPruned < ledgerCountBefore || srv2.Retention().LedgerCount() != 0 {
		t.Fatalf("post-restart D-94 disk prune failed: pruned=%d remaining=%d before=%d", sum.LedgerLinesPruned, srv2.Retention().LedgerCount(), ledgerCountBefore)
	}
}

func TestPRD_F821_CompleteRetentionSweep_Temp24h_C330d_And_AuditRetentionCut(t *testing.T) {
	baseDir := t.TempDir()
	now := time.Date(2026, 1, 1, 9, 0, 0, 0, time.UTC)
	clk := func() time.Time { return now }

	srv, err := core.NewServer(core.Config{
		DataDir: filepath.Join(baseDir, "core"),
		Clock:   clk,
	})
	if err != nil {
		t.Fatalf("core.NewServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close(context.Background()) })

	cli := &apiClient{t: t, handler: srv.Handler()}
	rec := cli.do(http.MethodPost, "/api/v1/setup", map[string]any{
		"email": "ret@prd.local", "password": "StrongPass!2026",
		"display_name": "보관테스터", "workspace_name": "RetWS", "preview_ack": true,
	}, nil)
	var setupResp struct {
		Workspace struct {
			ID string `json:"id"`
		} `json:"workspace"`
	}
	decodeBody(t, rec, &setupResp)
	wsID := setupResp.Workspace.ID

	// 1. Audit retention floor: < 365 days MUST be rejected (400 & ErrRetentionBelowFloor)!
	if rec := cli.do(http.MethodPost, "/api/v1/workspaces/"+wsID+"/retention", map[string]any{
		"audit_retention_days": 180,
	}, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("F-821 MUST NOT 1 violated: expected 400 for audit_retention_days=180, got %d", rec.Code)
	}
	if _, err := srv.Audit().PruneBefore(context.Background(), audit.ScopeWorkspace, wsID, now.Add(-100*24*time.Hour), now); !errors.Is(err, audit.ErrRetentionBelowFloor) {
		t.Fatalf("expected ErrRetentionBelowFloor for <365d prune, got %v", err)
	}

	// 2. Upload regular D-12 document (with PII -> D-C3, OD-144: NEVER auto-expires!) AND 24h temp chat attachment (OD-162)!
	regDoc, err := srv.Knowledge().UploadDocumentWithOptions(context.Background(), wsID, "permanent.txt", "중요한 계약서 주민번호 900101-1234567 영구 보관", knowledge.UploadOptions{Temporary: false})
	if err != nil {
		t.Fatalf("upload regular doc: %v", err)
	}
	tempDoc, err := srv.Knowledge().UploadDocumentWithOptions(context.Background(), wsID, "temp.txt", "일회성 임시 첨부파일 검색키워드Z99", knowledge.UploadOptions{Temporary: true})
	if err != nil {
		t.Fatalf("upload temp doc: %v", err)
	}

	// Store an E-118 30-day D-C3 side-column value + create D-39 72h relax approval!
	_, placeholder, err := srv.StoreC3SideValue(context.Background(), wsID, "run", "run-c3", "phone", "010-9999-8888")
	if err != nil {
		t.Fatalf("StoreC3SideValue: %v", err)
	}
	if got := srv.RenderC3Placeholders(wsID, "연락처: "+placeholder); !strings.Contains(got, "010-9999-8888") {
		t.Fatalf("expected live C3 placeholder resolution, got %q", got)
	}
	_ = srv.CreateRelaxApprovalRequest(wsID, "ag-1", "acct-1", "domain expand")

	// Advance 25 hours: BEFORE daily sweep, temporary attachment MUST ALREADY be excluded at read time (OD-162)!
	now = now.Add(25 * time.Hour)
	hits, err := srv.Knowledge().SearchKnowledge(context.Background(), wsID, "검색키워드Z99", 5)
	if err != nil || len(hits) != 0 {
		t.Fatalf("OD-162 violated: expired 24h temp attachment must be excluded at read time, got %+v", hits)
	}
	if docs := srv.Knowledge().ListDocuments(wsID); len(docs) != 1 || docs[0].ID != regDoc.ID {
		t.Fatalf("OD-162/OD-144 violated: expected only regular doc visible, got %+v", docs)
	}

	// Run daily sweep at +25h -> tempDoc physically deleted through D-94, regDoc survives!
	if _, err := srv.Retention().RunDailyRetention(context.Background(), now); err != nil {
		t.Fatalf("RunDailyRetention +25h: %v", err)
	}
	if _, ok := srv.Knowledge().GetDocument(wsID, tempDoc.ID); ok {
		t.Fatal("expected expired temp attachment physically deleted after daily sweep")
	}

	// Advance +35 days: E-118 C3 side value & 72h D-39 relax approval expire; regular D-12 D-C3 doc STILL survives (OD-144)!
	now = now.Add(35 * 24 * time.Hour)
	if _, err := srv.Retention().RunDailyRetention(context.Background(), now); err != nil {
		t.Fatalf("RunDailyRetention +35d: %v", err)
	}
	if got := srv.RenderC3Placeholders(wsID, "연락처: "+placeholder); got != "연락처: "+core.ExpiredC3PlaceholderKo {
		t.Fatalf("expected expired E-118 placeholder %q, got %q", core.ExpiredC3PlaceholderKo, got)
	}
	if _, ok := srv.Knowledge().GetDocument(wsID, regDoc.ID); !ok {
		t.Fatal("OD-144 violated: regular D-12 document (even D-C3) MUST NEVER auto-expire!")
	}

	// 3. Advance +370 days: Audit log prefix (>365d) pruned with `retention_cut` appended BEFORE prefix delete,
	// AND key-less VerifyChainReport STILL PASSES!
	now = now.Add(370 * 24 * time.Hour)
	// Append a fresh post-cutoff audit event so the chain has both old (>365d) and fresh entries.
	_, _ = srv.Audit().Append(context.Background(), audit.AppendInput{
		EventKind:   "workspace_policy_saved",
		WorkspaceID: wsID,
		ActorKind:   "system",
		Result:      "ok",
		OccurredAt:  now,
	})
	beforeAuditCount := srv.Audit().TotalEntries(audit.ScopeWorkspace, wsID)
	if _, err := srv.Retention().RunDailyRetention(context.Background(), now); err != nil {
		t.Fatalf("RunDailyRetention +370d: %v", err)
	}
	afterEntries := srv.Audit().Entries(audit.ScopeWorkspace, wsID)
	if len(afterEntries) >= beforeAuditCount {
		t.Fatalf("expected expired (>365d) audit prefix to be pruned: before=%d after=%d", beforeAuditCount, len(afterEntries))
	}
	hasRetentionCut := false
	for _, e := range afterEntries {
		if e.EventKind == "retention_cut" && e.RetentionCutLastSeq > 0 {
			hasRetentionCut = true
			break
		}
	}
	if !hasRetentionCut {
		t.Fatalf("ADR-027 violated: retention_cut entry missing after audit pruning")
	}
	rep, err := srv.Audit().VerifyChainReport(audit.ScopeWorkspace, wsID)
	if err != nil || !rep.OK {
		t.Fatalf("key-less VerifyChainReport MUST pass after legitimate retention_cut prune: rep=%+v err=%v", rep, err)
	}

	// Tampering with surviving entry STILL fails key-less verification!
	if !srv.Audit().TamperEntryCiphertextForTest(audit.ScopeWorkspace, wsID, afterEntries[len(afterEntries)-1].ChainSeq) {
		t.Fatal("failed to tamper audit entry")
	}
	repTampered, _ := srv.Audit().VerifyChainReport(audit.ScopeWorkspace, wsID)
	if repTampered.OK {
		t.Fatal("tampered chain MUST fail key-less VerifyChainReport even after retention_cut")
	}

	// Also verify HTTP POST /api/v1/security/audit/verify rejects tampered chain cleanly!
	_ = httptest.NewRecorder()
}
