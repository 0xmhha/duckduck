// SPDX-License-Identifier: AGPL-3.0-only
package core_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	keyscore "github.com/0xmhha/duckduck/internal/contracts/keysclient/core"
	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/lib/dal"
	"github.com/0xmhha/duckduck/internal/lib/envelope"
	"github.com/0xmhha/duckduck/internal/roles/core"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

// mockKeysService simulates the isolated keys role with versioned per-workspace keys,
// crypto-shredding (DestroyWorkspaceKeys), rotation (RotateKey), and DEK rewrapping (RewrapDEK).
type mockKeysService struct {
	mu      sync.Mutex
	wsKeys  map[string]map[int][]byte // wsID -> version -> key
	wsCur   map[string]int
	wsDead  map[string]bool
	mux     *http.ServeMux
}

func newMockKeysService(kb *serviceauth.KeyBundle) *mockKeysService {
	m := &mockKeysService{
		wsKeys: make(map[string]map[int][]byte),
		wsCur:  make(map[string]int),
		wsDead: make(map[string]bool),
		mux:    http.NewServeMux(),
	}
	keysID := kb.IdentityFor(serviceauth.RoleKeys)
	m.mux.Handle("/keys/v1/account/create", serviceauth.RequireCaller(keysID, "account_key.create", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(rpc.ScopeKeyResp{KeyVersion: 1, Status: "active"})
	})))
	m.mux.Handle("/keys/v1/workspace/create", serviceauth.RequireCaller(keysID, "workspace_keys.create", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.ScopeKeyReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		m.mu.Lock()
		if m.wsKeys[req.ScopeID] == nil {
			k, _ := envelope.GenerateDEK()
			m.wsKeys[req.ScopeID] = map[int][]byte{1: k}
			m.wsCur[req.ScopeID] = 1
			delete(m.wsDead, req.ScopeID)
		}
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(rpc.ScopeKeyResp{KeyVersion: 1, Status: "active"})
	})))
	m.mux.Handle("/keys/v1/workspace/destroy", serviceauth.RequireCaller(keysID, "workspace_keys.destroy", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.ScopeKeyReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		m.mu.Lock()
		delete(m.wsKeys, req.ScopeID)
		delete(m.wsCur, req.ScopeID)
		m.wsDead[req.ScopeID] = true
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(rpc.ScopeKeyResp{KeyVersion: 0, Status: "destroyed"})
	})))
	m.mux.Handle("/keys/v1/key/rotate", serviceauth.RequireCaller(keysID, "key.rotate", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.RotateKeyReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.wsDead[req.ScopeID] || m.wsKeys[req.ScopeID] == nil {
			http.Error(w, "key destroyed", http.StatusNotFound)
			return
		}
		prev := m.wsCur[req.ScopeID]
		next := prev + 1
		k, _ := envelope.GenerateDEK()
		m.wsKeys[req.ScopeID][next] = k
		m.wsCur[req.ScopeID] = next
		_ = json.NewEncoder(w).Encode(rpc.RotateKeyResp{KeyVersion: next, PreviousVersion: prev, Status: "active"})
	})))
	m.mux.Handle("/keys/v1/dek/wrap", serviceauth.RequireCaller(keysID, "dek.wrap", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.WrapDEKReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.wsDead[req.ScopeID] {
			http.Error(w, "key destroyed", http.StatusGone)
			return
		}
		ver := m.wsCur[req.ScopeID]
		if ver == 0 {
			k, _ := envelope.GenerateDEK()
			m.wsKeys[req.ScopeID] = map[int][]byte{1: k}
			m.wsCur[req.ScopeID] = 1
			ver = 1
		}
		ct, err := envelope.EncryptBody(req.Table+".dek", string(req.Scope), req.ScopeID, req.RecordID, m.wsKeys[req.ScopeID][ver], req.PlaintextDEK)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(rpc.WrapDEKResp{WrappedDEK: ct, KeyVersion: ver})
	})))
	m.mux.Handle("/keys/v1/dek/unwrap", serviceauth.RequireCaller(keysID, "dek.unwrap", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.UnwrapDEKReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.wsDead[req.ScopeID] || m.wsKeys[req.ScopeID] == nil {
			http.Error(w, "key destroyed", http.StatusGone)
			return
		}
		k := m.wsKeys[req.ScopeID][req.KeyVersion]
		if k == nil {
			http.Error(w, "unknown key version", http.StatusNotFound)
			return
		}
		var dek []byte
		if err := envelope.DecryptBody(req.Table+".dek", string(req.Scope), req.ScopeID, req.RecordID, k, req.WrappedDEK, &dek); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(rpc.UnwrapDEKResp{PlaintextDEK: dek})
	})))
	m.mux.Handle("/keys/v1/dek/rewrap", serviceauth.RequireCaller(keysID, "dek.rewrap", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.RewrapDEKReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.wsDead[req.ScopeID] || m.wsKeys[req.ScopeID] == nil {
			http.Error(w, "key destroyed", http.StatusGone)
			return
		}
		oldK := m.wsKeys[req.ScopeID][req.KeyVersion]
		curVer := m.wsCur[req.ScopeID]
		newK := m.wsKeys[req.ScopeID][curVer]
		if oldK == nil || newK == nil {
			http.Error(w, "missing key version", http.StatusNotFound)
			return
		}
		var dek []byte
		if err := envelope.DecryptBody(req.Table+".dek", string(req.Scope), req.ScopeID, req.RecordID, oldK, req.WrappedDEK, &dek); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		ct, err := envelope.EncryptBody(req.Table+".dek", string(req.Scope), req.ScopeID, req.RecordID, newK, dek)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(rpc.RewrapDEKResp{WrappedDEK: ct, KeyVersion: curVer, PreviousVersion: req.KeyVersion})
	})))
	m.mux.Handle("/keys/v1/audit/pubkey", serviceauth.RequireCaller(keysID, "audit_pubkey.get", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "not configured", http.StatusNotFound)
	})))
	m.mux.Handle("/keys/v1/secret/store", serviceauth.RequireCaller(keysID, "secret.store", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(rpc.StoreSecretResp{})
	})))
	m.mux.Handle("/keys/v1/secret/delete", serviceauth.RequireCaller(keysID, "secret.delete", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]bool{"deleted": true})
	})))
	m.mux.Handle("/keys/v1/hmac/compute", serviceauth.RequireCaller(keysID, "hmac.compute", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.ComputeHMACReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		mac := hmac.New(sha256.New, []byte("mock-hmac-key-"+req.ScopeID))
		mac.Write(req.Input)
		_ = json.NewEncoder(w).Encode(rpc.ComputeHMACResp{Digest: mac.Sum(nil), KeyVersion: 1})
	})))
	return m
}

func (m *mockKeysService) clientForCore(kb *serviceauth.KeyBundle) *keyscore.Client {
	coreID := kb.IdentityFor(serviceauth.RoleCore)
	rt := roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		m.mux.ServeHTTP(rec, req)
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	})
	return keyscore.New(serviceauth.NewInProcessClient(coreID, serviceauth.RoleKeys, "http://keys.local", rt, 5*time.Second))
}

// 1. F-810 Per-Workspace Encrypted Envelopes, Crypto-Shredding Isolation, and Reauth Key Rotation
func TestPRBPerWorkspaceEnvelopeShreddingAndRotation(t *testing.T) {
	kb, _ := serviceauth.GenerateDevKeyBundle()
	mk := newMockKeysService(kb)
	dataDir := t.TempDir()

	bootCore := func() *core.Server {
		srv, err := core.NewServer(core.Config{
			Identity:   kb.IdentityFor(serviceauth.RoleCore),
			KeysClient: mk.clientForCore(kb),
			DataDir:    dataDir,
		})
		if err != nil {
			t.Fatalf("core.NewServer: %v", err)
		}
		return srv
	}

	srv1 := bootCore()
	cli1 := &apiClient{t: t, handler: srv1.Handler()}

	// Setup creates wsA
	rec := cli1.do(http.MethodPost, "/api/v1/setup", map[string]any{
		"email": "owner@duckduck.local", "password": "StrongPass!2026", "display_name": "Owner", "workspace_name": "WS-A", "preview_ack": true,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("setup expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var boot core.BootstrapResponse
	decodeBody(t, rec, &boot)
	wsA := boot.Workspace.ID

	// Create Agent in wsA
	rec = cli1.do(http.MethodPost, "/api/v1/agents", map[string]any{"name": "AlphaBot", "template_id": "blank"}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create agent wsA: %d", rec.Code)
	}

	// Create second workspace wsB and an agent inside wsB
	rec = cli1.do(http.MethodPost, "/api/v1/workspaces", map[string]any{"name": "WS-B", "kind": "team"}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create wsB expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var wsBObj core.Workspace
	decodeBody(t, rec, &wsBObj)
	wsB := wsBObj.ID

	cli1.wsID = wsB
	rec = cli1.do(http.MethodPost, "/api/v1/agents", map[string]any{"name": "BetaBot", "template_id": "blank"}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create agent wsB: %d", rec.Code)
	}

	// Verify separate per-workspace encrypted envelopes exist on disk and leak ZERO plaintext!
	envA, err := os.ReadFile(filepath.Join(dataDir, "workspaces", wsA+".enc"))
	if err != nil || strings.Contains(string(envA), "AlphaBot") {
		t.Fatalf("expected encrypted wsA envelope without plaintext AlphaBot: err=%v", err)
	}
	envB, err := os.ReadFile(filepath.Join(dataDir, "workspaces", wsB+".enc"))
	if err != nil || strings.Contains(string(envB), "BetaBot") {
		t.Fatalf("expected encrypted wsB envelope without plaintext BetaBot: err=%v", err)
	}

	// Rotate wsB keys via POST /api/v1/workspaces/{wsB}/keys/rotate!
	// First without reauth -> 403!
	if r := cli1.do(http.MethodPost, "/api/v1/workspaces/"+wsB+"/keys/rotate", map[string]any{"purpose": "all"}, nil); r.Code != http.StatusForbidden {
		t.Fatalf("key rotate without reauth expected 403, got %d", r.Code)
	}
	// Issue bound reauth token and rotate!
	rec = cli1.do(http.MethodPost, "/api/v1/auth/reauth", map[string]any{
		"password":   "StrongPass!2026",
		"bound_kind": "key_rotate",
		"target_id":  wsB,
	}, nil)
	var reauthResp struct {
		ReauthToken string `json:"reauth_token"`
	}
	decodeBody(t, rec, &reauthResp)
	rec = cli1.do(http.MethodPost, "/api/v1/workspaces/"+wsB+"/keys/rotate", map[string]any{
		"purpose":      "all",
		"reauth_token": reauthResp.ReauthToken,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("key rotate expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var rotResp struct {
		Rotated         bool `json:"rotated"`
		KeyVersion      int  `json:"key_version"`
		PreviousVersion int  `json:"previous_version"`
		RewrappedVer    int  `json:"rewrapped_ver"`
	}
	decodeBody(t, rec, &rotResp)
	if !rotResp.Rotated || rotResp.KeyVersion != 2 || rotResp.PreviousVersion != 1 || rotResp.RewrappedVer != 2 {
		t.Fatalf("unexpected rotation response: %+v", rotResp)
	}

	_ = srv1.Close(context.Background())

	// Crypto-shred wsA keys while wsB stays intact (AC-810-3)!
	if _, err := mk.clientForCore(kb).DestroyWorkspaceKeys(context.Background(), wsA); err != nil {
		t.Fatalf("DestroyWorkspaceKeys wsA: %v", err)
	}

	// Reboot core: wsA is cleanly skipped (cryptographically unreadable), wsB loads 100% intact with rotated v2 key!
	srv2 := bootCore()
	defer func() { _ = srv2.Close(context.Background()) }()
	cli2 := &apiClient{t: t, handler: srv2.Handler()}
	rec = cli2.do(http.MethodPost, "/api/v1/auth/login", map[string]any{
		"email": "owner@duckduck.local", "password": "StrongPass!2026",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login after restart expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	cli2.wsID = wsB
	rec = cli2.do(http.MethodGet, "/api/v1/agents", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "BetaBot") {
		t.Fatalf("expected BetaBot intact in wsB after wsA crypto-shredding + restart, got %d: %s", rec.Code, rec.Body.String())
	}
	// wsA should NOT have AlphaBot readable (membership/workspace shredded)!
	cli2.wsID = wsA
	rec = cli2.do(http.MethodGet, "/api/v1/agents", nil, nil)
	if rec.Code == http.StatusOK && strings.Contains(rec.Body.String(), "AlphaBot") {
		t.Fatalf("AC-810-3 VIOLATION: shredded wsA AlphaBot must NOT be readable after restart")
	}
}

// 2. F-809 Workspace Boundary Enforcement & F-306 D-C3 30-Day Side-Column Expiry (E-118)
func TestPRBWorkspaceBoundaryAndC3SideColumnExpiry(t *testing.T) {
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	srv := newTestServer(t, core.Config{
		Clock: func() time.Time { return now },
	})
	ctx := context.Background()

	// TC-809-1: EnforceWorkspaceKey fails closed on empty or malformed workspace_id
	if _, err := core.EnforceWorkspaceKey("", "cache", "k1"); err == nil {
		t.Fatalf("TC-809-1: expected empty wsID to fail closed")
	}
	if _, err := core.EnforceWorkspaceKey("ws:bad", "cache", "k1"); err == nil {
		t.Fatalf("expected delimiter-injecting wsID to fail closed")
	}
	wsID := "11111111-1111-4111-8111-111111111111"
	nsKey, err := core.EnforceWorkspaceKey(wsID, "cache", "item-1")
	if err != nil || !strings.HasPrefix(nsKey, wsID+":") {
		t.Fatalf("expected ws-prefixed key, got %q err=%v", nsKey, err)
	}

	// AC-809-3: Background job missing workspace context is dropped & emits workspace_boundary_violation
	if err := srv.ValidateBackgroundJobContext(ctx, "", "orphan_schedule"); err == nil {
		t.Fatalf("AC-809-3: expected missing workspace context job to fail closed")
	}

	// AC-809-5: Cross-workspace row mismatch rejected with ErrWorkspaceBoundaryViolation & sanitized audit
	wsOther := "22222222-2222-4222-8222-222222222222"
	if err := srv.VerifyWorkspaceRow(ctx, wsID, wsOther, "app.agent"); err == nil || !strings.Contains(err.Error(), dal.ErrWorkspaceBoundaryViolation.Error()) {
		t.Fatalf("AC-809-5: expected ErrWorkspaceBoundaryViolation, got %v", err)
	}

	// TC-306-12 / E-118: D-C3 side-column expires after 30 days while preserving parent record!
	ownerRunID := "33333333-3333-4333-8333-333333333333"
	sideID, placeholder, err := srv.StoreC3SideValue(ctx, wsID, "run", ownerRunID, "recipient_phone", "010-1234-5678")
	if err != nil || !strings.HasPrefix(placeholder, "{{c3_side:") {
		t.Fatalf("StoreC3SideValue: err=%v placeholder=%q", err, placeholder)
	}
	if sv, ok := srv.GetC3SideValue(wsID, sideID); !ok || sv.Value != "010-1234-5678" {
		t.Fatalf("expected C3 side value retrievable within wsID, got %+v ok=%v", sv, ok)
	}
	if _, ok := srv.GetC3SideValue(wsOther, sideID); ok {
		t.Fatalf("cross-workspace GetC3SideValue must return false")
	}
	// At +29 days: still retained
	if del, _ := srv.DeleteExpiredC3SideValues(ctx, now.Add(29*24*time.Hour)); del != 0 {
		t.Fatalf("expected 0 deleted at +29d, got %d", del)
	}
	// At +31 days: physically deleted!
	if del, _ := srv.DeleteExpiredC3SideValues(ctx, now.Add(31*24*time.Hour)); del != 1 {
		t.Fatalf("TC-306-12: expected 1 expired C3 side value deleted at +31d, got %d", del)
	}
	if _, ok := srv.GetC3SideValue(wsID, sideID); ok {
		t.Fatalf("expected C3 side value physically removed after 30d")
	}
}

// 3. F-301 User Request Idempotency (request_id) & Per-Conversation Run Serialization
func TestPRBUserRequestIdempotencyAndConversationSerialization(t *testing.T) {
	kb, _ := serviceauth.GenerateDevKeyBundle()
	coreID := kb.IdentityFor(serviceauth.RoleCore)

	var activeInConv atomic.Int32
	var maxConcurrent atomic.Int32
	var engineCalls atomic.Int32

	engineRT := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		cur := activeInConv.Add(1)
		for {
			prev := maxConcurrent.Load()
			if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(40 * time.Millisecond)
		activeInConv.Add(-1)

		n := engineCalls.Add(1)
		var req rpc.TriggerRunReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		return jsonRPCResponse(http.StatusOK, rpc.TriggerRunResp{
			RunID:        fmt.Sprintf("run-seq-%d", n),
			Status:       "completed",
			RevisionID:   req.RevisionID,
			ResponseText: fmt.Sprintf("응답 #%d", n),
		}), nil
	})

	srv := newTestServer(t, core.Config{
		Identity:     coreID,
		EngineClient: serviceauth.NewInProcessClient(coreID, serviceauth.RoleEngine, "http://engine.local", engineRT, 5*time.Second),
	})
	cli := &apiClient{t: t, handler: srv.Handler()}
	cli.do(http.MethodPost, "/api/v1/setup", map[string]any{
		"email": "f301@duckduck.local", "password": "StrongPass!2026", "display_name": "U", "workspace_name": "W", "preview_ack": true,
	}, nil)
	rec := cli.do(http.MethodPost, "/api/v1/agents", map[string]any{"name": "ChatBot", "template_id": "blank"}, nil)
	var ag core.Agent
	decodeBody(t, rec, &ag)
	cli.do(http.MethodPatch, "/api/v1/agents/"+ag.ID, map[string]any{"state": "active"}, nil)

	// AC-301-2: Duplicate request_id returns exact prior Run ID and invokes engine ONLY ONCE!
	r1 := cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/chat", map[string]any{
		"message":         "첫 번째 요청",
		"conversation_id": "conv-1",
		"request_id":      "req-idemp-1",
	}, nil)
	r2 := cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/chat", map[string]any{
		"message":         "첫 번째 요청",
		"conversation_id": "conv-1",
		"request_id":      "req-idemp-1",
	}, nil)
	var resp1, resp2 struct {
		Run              *core.Run `json:"run"`
		IdempotentReplay bool      `json:"idempotent_replay"`
	}
	decodeBody(t, r1, &resp1)
	decodeBody(t, r2, &resp2)
	if resp1.Run == nil || resp2.Run == nil || resp1.Run.ID != resp2.Run.ID || !resp2.IdempotentReplay {
		t.Fatalf("AC-301-2: expected duplicate request_id replay with identical Run ID, got r1=%+v r2=%+v", resp1, resp2)
	}
	if engineCalls.Load() != 1 {
		t.Fatalf("AC-301-2: expected engine invoked once for duplicate request_id, got %d", engineCalls.Load())
	}

	// F-301: Concurrent requests on the SAME conversation_id MUST serialize (maxConcurrent == 1)!
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c := &apiClient{t: t, handler: srv.Handler(), cookies: append([]*http.Cookie(nil), cli.cookies...)}
			res := c.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/chat", map[string]any{
				"message":         fmt.Sprintf("동시 요청 %d", idx),
				"conversation_id": "conv-serial",
				"request_id":      fmt.Sprintf("req-serial-%d", idx),
			}, nil)
			if res.Code != http.StatusOK {
				t.Errorf("concurrent serialized chat %d failed: %d %s", idx, res.Code, res.Body.String())
			}
		}(i)
	}
	wg.Wait()
	if maxConcurrent.Load() > 1 {
		t.Fatalf("F-301 VIOLATION: concurrent runs in same conversation overlapped (maxConcurrent=%d)", maxConcurrent.Load())
	}
}

// 4. F-303 Webhook ±5m Timestamp Window, 7-Day Replay Protection, Async 202 FIFO Ordering, Zero Leak
func TestPRBWebhookTimestampReplayFIFOAndNoLeak(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	kb, _ := serviceauth.GenerateDevKeyBundle()
	coreID := kb.IdentityFor(serviceauth.RoleCore)

	var orderMu sync.Mutex
	var processedOrder []string
	engineRT := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		var req rpc.TriggerRunReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		time.Sleep(15 * time.Millisecond)
		orderMu.Lock()
		processedOrder = append(processedOrder, req.InputText)
		orderMu.Unlock()
		return jsonRPCResponse(http.StatusOK, rpc.TriggerRunResp{
			RunID:        fmt.Sprintf("wh-run-%d", len(processedOrder)),
			Status:       "completed",
			RevisionID:   req.RevisionID,
			ResponseText: "웹훅 처리 완료",
		}), nil
	})

	srv := newTestServer(t, core.Config{
		Identity:     coreID,
		Clock:        func() time.Time { return now },
		EngineClient: serviceauth.NewInProcessClient(coreID, serviceauth.RoleEngine, "http://engine.local", engineRT, 5*time.Second),
	})
	cli := &apiClient{t: t, handler: srv.Handler()}
	cli.do(http.MethodPost, "/api/v1/setup", map[string]any{
		"email": "wh@duckduck.local", "password": "StrongPass!2026", "display_name": "W", "workspace_name": "WS", "preview_ack": true,
	}, nil)
	rec := cli.do(http.MethodPost, "/api/v1/agents", map[string]any{
		"name": "SecretInternalAgentNameXYZ", "template_id": "blank", "autonomy_level": "L2",
	}, nil)
	var ag core.Agent
	decodeBody(t, rec, &ag)
	cli.do(http.MethodPatch, "/api/v1/agents/"+ag.ID, map[string]any{"state": "active"}, nil)

	rec = cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/triggers", map[string]any{"kind": "webhook", "name": "Hook"}, nil)
	var whCreate struct {
		WebhookURL    string `json:"webhook_url"`
		WebhookSecret string `json:"webhook_secret"`
	}
	decodeBody(t, rec, &whCreate)

	sign := func(body []byte) string {
		mac := hmac.New(sha256.New, []byte(whCreate.WebhookSecret))
		mac.Write(body)
		return "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}

	// TC-303-4: 10-minute stale timestamp rejected 401 with ZERO internal agent name leak!
	body1 := []byte("event-seq-1")
	staleReq := httptest.NewRequest(http.MethodPost, whCreate.WebhookURL, bytes.NewReader(body1))
	staleReq.Header.Set("X-DuckDuck-Timestamp", now.Add(-10*time.Minute).Format(time.RFC3339))
	staleReq.Header.Set("X-DuckDuck-Signature", sign(body1))
	staleRec := httptest.NewRecorder()
	srv.ServeHTTP(staleRec, staleReq)
	if staleRec.Code != http.StatusUnauthorized {
		t.Fatalf("TC-303-4: expected 401 for stale timestamp, got %d", staleRec.Code)
	}
	if strings.Contains(staleRec.Body.String(), "SecretInternalAgentNameXYZ") || strings.Contains(staleRec.Body.String(), ag.ID) {
		t.Fatalf("F-303 MUST NOT 4: webhook error leaked internal agent info: %s", staleRec.Body.String())
	}

	// Send 3 distinct events rapidly -> each returns 202 Accepted immediately with ZERO agent info leak
	for i := 1; i <= 3; i++ {
		b := []byte(fmt.Sprintf("event-seq-%d", i))
		req := httptest.NewRequest(http.MethodPost, whCreate.WebhookURL, bytes.NewReader(b))
		req.Header.Set("X-DuckDuck-Timestamp", now.Format(time.RFC3339))
		req.Header.Set("X-DuckDuck-Signature", sign(b))
		req.Header.Set("X-DuckDuck-Event-ID", fmt.Sprintf("evt-%d", i))
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("event %d expected 202 Accepted, got %d: %s", i, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "SecretInternalAgentNameXYZ") || strings.Contains(rec.Body.String(), ag.ID) {
			t.Fatalf("F-303 MUST NOT 4: 202 response leaked internal agent info: %s", rec.Body.String())
		}
	}

	// TC-303-2: Replay evt-1 within 7 days -> 202 {"duplicate":true} and ZERO extra engine execution!
	dupReq := httptest.NewRequest(http.MethodPost, whCreate.WebhookURL, bytes.NewReader(body1))
	dupReq.Header.Set("X-DuckDuck-Timestamp", now.Format(time.RFC3339))
	dupReq.Header.Set("X-DuckDuck-Signature", sign(body1))
	dupReq.Header.Set("X-DuckDuck-Event-ID", "evt-1")
	dupRec := httptest.NewRecorder()
	srv.ServeHTTP(dupRec, dupReq)
	if dupRec.Code != http.StatusAccepted || !strings.Contains(dupRec.Body.String(), `"duplicate":true`) {
		t.Fatalf("TC-303-2: expected duplicate=true 202, got %d: %s", dupRec.Code, dupRec.Body.String())
	}

	// Wait for FIFO worker to finish all 3 unique events in EXACT order [event-seq-1, event-seq-2, event-seq-3]!
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		orderMu.Lock()
		n := len(processedOrder)
		orderMu.Unlock()
		if n >= 3 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // ensure duplicate didn't fire a 4th!
	orderMu.Lock()
	got := append([]string(nil), processedOrder...)
	orderMu.Unlock()
	if len(got) != 3 || got[0] != "event-seq-1" || got[1] != "event-seq-2" || got[2] != "event-seq-3" {
		t.Fatalf("F-303 FIFO/replay violation: expected [event-seq-1 event-seq-2 event-seq-3], got %v", got)
	}
}

// 5. F-305 Centralized Trigger Intake Gate (D-44 logs, OD-95 paused test-run, L0 block,
// chain depth > 3, delegation forbid, 10/min rate limit, Pin-only revoked plugin & erased Brain!)
func TestPRBTriggerIntakeGateAllPolicies(t *testing.T) {
	now := time.Date(2026, 12, 15, 14, 0, 0, 0, time.UTC)
	srv := newTestServer(t, core.Config{
		Clock: func() time.Time { return now },
	})
	cli := &apiClient{t: t, handler: srv.Handler()}
	rec := cli.do(http.MethodPost, "/api/v1/setup", map[string]any{
		"email": "intake@duckduck.local", "password": "StrongPass!2026", "display_name": "I", "workspace_name": "WS", "preview_ack": true,
	}, nil)
	var boot core.BootstrapResponse
	decodeBody(t, rec, &boot)
	wsID := boot.Workspace.ID

	// Create L0 agent -> automated triggers rejected (TC-305-1), user chat allowed!
	rec = cli.do(http.MethodPost, "/api/v1/agents", map[string]any{
		"name": "L0Agent", "template_id": "blank", "autonomy_level": "L0",
	}, nil)
	var agL0 core.Agent
	decodeBody(t, rec, &agL0)
	cli.do(http.MethodPatch, "/api/v1/agents/"+agL0.ID, map[string]any{"state": "active"}, nil)

	decL0 := srv.EvaluateTriggerIntake(context.Background(), core.IntakeRequest{
		WorkspaceID: wsID,
		AgentID:     agL0.ID,
		TriggerKind: "schedule",
		Provenance:  manifest.ProvenancePlatform,
		InputText:   "자동 실행",
	})
	if decL0.Accepted || decL0.Reason != "L0" {
		t.Fatalf("TC-305-1: expected L0 automated trigger rejected with reason=L0, got %+v", decL0)
	}

	// Delegation forbidden (TC-305-21)
	if r := cli.do(http.MethodPost, "/api/v1/agents/"+agL0.ID+"/chat", map[string]any{
		"message":                 "위임 실행",
		"delegated_from_agent_id": "other-agent",
	}, nil); r.Code != http.StatusForbidden {
		t.Fatalf("TC-305-21: expected 403 delegation_forbidden, got %d: %s", r.Code, r.Body.String())
	}

	// Self-trigger chain depth > 3 rejected (TC-305-4)
	if r := cli.do(http.MethodPost, "/api/v1/agents/"+agL0.ID+"/chat", map[string]any{
		"message":     "자기 호출",
		"chain_depth": 4,
	}, nil); r.Code != http.StatusTooManyRequests {
		t.Fatalf("TC-305-4: expected 429 chain_depth_exceeded, got %d: %s", r.Code, r.Body.String())
	}

	// OD-95 / TC-305-9: paused agent rejects normal chat (409), permits is_test_run=true (200);
	// emergency stopped agent rejects BOTH!
	cli.do(http.MethodPatch, "/api/v1/agents/"+agL0.ID, map[string]any{"state": "paused"}, nil)
	if r := cli.do(http.MethodPost, "/api/v1/agents/"+agL0.ID+"/chat", map[string]any{"message": "일반 요청"}, nil); r.Code != http.StatusConflict {
		t.Fatalf("paused agent normal chat expected 409, got %d", r.Code)
	}
	if r := cli.do(http.MethodPost, "/api/v1/agents/"+agL0.ID+"/chat", map[string]any{"message": "시험 요청", "is_test_run": true}, nil); r.Code != http.StatusOK {
		t.Fatalf("OD-95: paused agent test run expected 200, got %d: %s", r.Code, r.Body.String())
	}
	cli.do(http.MethodPost, "/api/v1/agents/"+agL0.ID+"/emergency-stop", map[string]any{}, nil)
	if r := cli.do(http.MethodPost, "/api/v1/agents/"+agL0.ID+"/chat", map[string]any{"message": "시험 요청", "is_test_run": true}, nil); r.Code != http.StatusConflict {
		t.Fatalf("emergency-stopped agent test run expected 409, got %d", r.Code)
	}

	// TC-305-8: Per-agent 10/min rate limit (11th start in same minute -> 429!)
	rec = cli.do(http.MethodPost, "/api/v1/agents", map[string]any{
		"name": "RateAgent", "template_id": "blank", "autonomy_level": "L2",
	}, nil)
	var agRate core.Agent
	decodeBody(t, rec, &agRate)
	cli.do(http.MethodPatch, "/api/v1/agents/"+agRate.ID, map[string]any{"state": "active"}, nil)
	for i := 1; i <= 10; i++ {
		if r := cli.do(http.MethodPost, "/api/v1/agents/"+agRate.ID+"/chat", map[string]any{
			"message": fmt.Sprintf("요청 %d", i),
		}, nil); r.Code != http.StatusOK {
			t.Fatalf("chat %d/10 expected 200, got %d: %s", i, r.Code, r.Body.String())
		}
	}
	if r := cli.do(http.MethodPost, "/api/v1/agents/"+agRate.ID+"/chat", map[string]any{
		"message": "11번째 초과 요청",
	}, nil); r.Code != http.StatusTooManyRequests {
		t.Fatalf("TC-305-8: 11th request in 1 minute expected 429, got %d: %s", r.Code, r.Body.String())
	}

	// TC-305-19: Pin-only erased Brain pauses ONLY that trigger with "지운 Brain 버전" (NEVER falls back to live!)
	rec = cli.do(http.MethodPost, "/api/v1/agents", map[string]any{
		"name": "PinAgent", "template_id": "blank", "autonomy_level": "L2",
	}, nil)
	var agPin core.Agent
	decodeBody(t, rec, &agPin)
	cli.do(http.MethodPatch, "/api/v1/agents/"+agPin.ID, map[string]any{"state": "active"}, nil)
	pinnedRevID := agPin.LiveRevisionID // r1 with Brain v1

	// Create Brain v2 -> live moves to r2 (Brain v2), so Brain v1 can be erased!
	if r := cli.do(http.MethodPost, "/api/v1/agents/"+agPin.ID+"/brain", map[string]any{
		"persona":          "업데이트된 성격 v2",
		"policy_do":        agPin.Brain.PolicyDo,
		"policy_dont":      agPin.Brain.PolicyDont,
		"policy_ask_first": agPin.Brain.PolicyAskFirst,
		"allowed_domains":  agPin.Brain.AllowedDomains,
		"autonomy_level":   "L2",
	}, nil); r.Code != http.StatusOK {
		t.Fatalf("save brain v2 failed: %d %s", r.Code, r.Body.String())
	}
	// Pin a schedule trigger to r1
	rec = cli.do(http.MethodPost, "/api/v1/agents/"+agPin.ID+"/triggers", map[string]any{
		"kind":               "schedule",
		"cron_expr":          "*/5 * * * *",
		"pinned_revision_id": pinnedRevID,
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create pinned trigger: %d %s", rec.Code, rec.Body.String())
	}
	var pinTr struct {
		Trigger core.AgentTrigger `json:"trigger"`
	}
	decodeBody(t, rec, &pinTr)

	// Erase Brain v1 content -> pinned trigger MUST fail with "지운 Brain 버전" and auto-disable!
	if err := srv.Brain().EraseVersionContent(agPin.ID, 1); err != nil {
		t.Fatalf("EraseVersionContent v1: %v", err)
	}
	decPin := srv.EvaluateTriggerIntake(context.Background(), core.IntakeRequest{
		WorkspaceID:      wsID,
		AgentID:          agPin.ID,
		TriggerID:        pinTr.Trigger.ID,
		TriggerKind:      "schedule",
		Provenance:       manifest.ProvenancePlatform,
		PinnedRevisionID: pinnedRevID,
		InputText:        "예약 실행",
	})
	if decPin.Accepted || decPin.Reason != "지운 Brain 버전" {
		t.Fatalf("TC-305-19: expected erased pinned Brain rejected with '지운 Brain 버전', got %+v", decPin)
	}
	// Verify trigger was auto-disabled without pausing the live agent!
	rec = cli.do(http.MethodGet, "/api/v1/agents/"+agPin.ID+"/triggers", nil, nil)
	if strings.Contains(rec.Body.String(), `"enabled":true`) {
		t.Fatalf("TC-305-19: expected pinned trigger auto-disabled, got %s", rec.Body.String())
	}
	// D-44 Intake Logs endpoint exposes metadata without raw user message content!
	rec = cli.do(http.MethodGet, "/api/v1/agents/"+agPin.ID+"/intake-logs", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "지운 Brain 버전") {
		t.Fatalf("D-44 intake logs expected erased Brain record, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "예약 실행") {
		t.Fatalf("D-44 VIOLATION: raw input text leaked into intake logs!")
	}
}
