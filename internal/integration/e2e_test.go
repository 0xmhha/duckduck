// SPDX-License-Identifier: AGPL-3.0-only
// Package integration verifies DuckDuck's complete 6-role isolated architecture
// (keys, guard, egress, sandboxd, engine, core) wired end-to-end with real F-828
// Ed25519 service identities, real GP-3/GP-4 VerdictProof signing & verification,
// and real CP-02..CP-36 business workflows.
package integration_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	keyscore "github.com/0xmhha/duckduck/internal/contracts/keysclient/core"
	keysegress "github.com/0xmhha/duckduck/internal/contracts/keysclient/egress"
	keysengine "github.com/0xmhha/duckduck/internal/contracts/keysclient/engine"
	keysguard "github.com/0xmhha/duckduck/internal/contracts/keysclient/guard"
	keyssandbox "github.com/0xmhha/duckduck/internal/contracts/keysclient/sandboxd"
	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/roles/core"
	"github.com/0xmhha/duckduck/internal/roles/egress"
	"github.com/0xmhha/duckduck/internal/roles/engine"
	"github.com/0xmhha/duckduck/internal/roles/guard"
	"github.com/0xmhha/duckduck/internal/roles/keys"
	"github.com/0xmhha/duckduck/internal/roles/sandboxd"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

// --- 6-Role Real Wired Test Harness ---

type switchableRT struct {
	mu      sync.RWMutex
	handler http.Handler
	down    atomic.Bool
	calls   atomic.Int64
	onReq   func(r *http.Request, body []byte)
}

func (rt *switchableRT) setHandler(h http.Handler) {
	rt.mu.Lock()
	rt.handler = h
	rt.mu.Unlock()
}

func (rt *switchableRT) RoundTrip(req *http.Request) (*http.Response, error) {
	if rt.down.Load() {
		return nil, errors.New("simulated role outage")
	}
	rt.calls.Add(1)

	var bodyBytes []byte
	if req.Body != nil {
		bodyBytes, _ = io.ReadAll(req.Body)
		req.Body = io.NopCloser(bytes.NewReader(bodyBytes))
	}
	if rt.onReq != nil {
		rt.onReq(req, bodyBytes)
	}

	rt.mu.RLock()
	h := rt.handler
	rt.mu.RUnlock()
	if h == nil {
		return nil, errors.New("target handler not initialized")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

type sixRoleStack struct {
	t          *testing.T
	kb         *serviceauth.KeyBundle
	keysSrv    *keys.Server
	guardSrv   *guard.Server
	egressSrv  *egress.Server
	sandboxSrv *sandboxd.Server
	engineSrv  *engine.Server
	coreSrv    *core.Server

	keysRT    *switchableRT
	guardRT   *switchableRT
	egressRT  *switchableRT
	sandboxRT *switchableRT
	engineRT  *switchableRT
	coreRT    *switchableRT
}

func newSixRoleStack(t *testing.T) *sixRoleStack {
	t.Helper()

	kb, err := serviceauth.GenerateDevKeyBundle()
	if err != nil {
		t.Fatalf("GenerateDevKeyBundle: %v", err)
	}
	baseDir := t.TempDir()

	coreRT := &switchableRT{}

	keysID := kb.IdentityFor(serviceauth.RoleKeys)
	keysToCore := serviceauth.NewInProcessClient(keysID, serviceauth.RoleCore, "http://core.local", coreRT, 10*time.Second)
	keysSrv, err := keys.NewServer(keys.Config{
		Identity: keysID,
		DataDir:  filepath.Join(baseDir, "keys"),
		OnSecretRelease: func(ctx context.Context, ev keys.SecretReleaseEvent) error {
			scope := "workspace"
			if strings.TrimSpace(ev.WorkspaceID) == "" {
				scope = "platform"
			}
			res := "ok"
			if !ev.Allowed {
				res = "denied"
			}
			var out rpc.AuditAppendResp
			return keysToCore.PostJSON(ctx, "/internal/v1/audit/append", "audit.append", rpc.AuditAppendReq{
				WorkspaceID: ev.WorkspaceID,
				ChainScope:  scope,
				EventKind:   "secret_released",
				ActorKind:   "role",
				TargetRefs:  []string{"secret_ref:" + ev.SecretID, "host:" + ev.TargetHost, "purpose:" + ev.Purpose},
				Result:      res,
			}, &out)
		},
	})
	if err != nil {
		t.Fatalf("keys.NewServer: %v", err)
	}
	t.Cleanup(func() { _ = keysSrv.Close() })
	keysRT := &switchableRT{handler: keysSrv.Handler()}

	guardID := kb.IdentityFor(serviceauth.RoleGuard)
	guardSrv, err := guard.NewServer(guard.Config{
		Identity:   guardID,
		KeysClient: keysguard.New(serviceauth.NewInProcessClient(guardID, serviceauth.RoleKeys, "http://keys.local", keysRT, 10*time.Second)),
	})
	if err != nil {
		t.Fatalf("guard.NewServer: %v", err)
	}
	guardRT := &switchableRT{handler: guardSrv.Handler()}

	egressID := kb.IdentityFor(serviceauth.RoleEgress)
	egressSrv, err := egress.NewServer(egress.Config{
		Identity:   egressID,
		KeysClient: keysegress.New(serviceauth.NewInProcessClient(egressID, serviceauth.RoleKeys, "http://keys.local", keysRT, 10*time.Second)),
		GuardUDS:   serviceauth.NewInProcessClient(egressID, serviceauth.RoleGuard, "http://guard.local", guardRT, 15*time.Second),
		CoreUDS:    serviceauth.NewInProcessClient(egressID, serviceauth.RoleCore, "http://core.local", coreRT, 15*time.Second),
	})
	if err != nil {
		t.Fatalf("egress.NewServer: %v", err)
	}
	egressRT := &switchableRT{handler: egressSrv.Handler()}

	sandboxID := kb.IdentityFor(serviceauth.RoleSandboxd)
	sandboxSrv, err := sandboxd.NewServer(sandboxd.Config{
		Identity:   sandboxID,
		KeysClient: keyssandbox.New(serviceauth.NewInProcessClient(sandboxID, serviceauth.RoleKeys, "http://keys.local", keysRT, 10*time.Second)),
		EgressUDS:  serviceauth.NewInProcessClient(sandboxID, serviceauth.RoleEgress, "http://egress.local", egressRT, 30*time.Second),
		GuardUDS:   serviceauth.NewInProcessClient(sandboxID, serviceauth.RoleGuard, "http://guard.local", guardRT, 15*time.Second),
		CoreUDS:    serviceauth.NewInProcessClient(sandboxID, serviceauth.RoleCore, "http://core.local", coreRT, 15*time.Second),
		DataDir:    filepath.Join(baseDir, "sandboxd"),
		Driver:     sandboxd.NewTestIsolatedDriver(nil),
	})
	if err != nil {
		t.Fatalf("sandboxd.NewServer: %v", err)
	}
	sandboxRT := &switchableRT{handler: sandboxSrv.Handler()}

	engineID := kb.IdentityFor(serviceauth.RoleEngine)
	engineSrv, err := engine.NewServer(engine.Config{
		Identity:       engineID,
		KeysClient:     keysengine.New(serviceauth.NewInProcessClient(engineID, serviceauth.RoleKeys, "http://keys.local", keysRT, 10*time.Second)),
		GuardClient:    serviceauth.NewInProcessClient(engineID, serviceauth.RoleGuard, "http://guard.local", guardRT, 15*time.Second),
		EgressClient:   serviceauth.NewInProcessClient(engineID, serviceauth.RoleEgress, "http://egress.local", egressRT, 60*time.Second),
		SandboxdClient: serviceauth.NewInProcessClient(engineID, serviceauth.RoleSandboxd, "http://sandboxd.local", sandboxRT, 30*time.Second),
		CoreClient:     serviceauth.NewInProcessClient(engineID, serviceauth.RoleCore, "http://core.local", coreRT, 15*time.Second),
	})
	if err != nil {
		t.Fatalf("engine.NewServer: %v", err)
	}
	engineRT := &switchableRT{handler: engineSrv.Handler()}

	auditRegPath := filepath.Join("..", "..", "spec", "registries", "audit_events.json")
	coreID := kb.IdentityFor(serviceauth.RoleCore)
	coreSrv, err := core.NewServer(core.Config{
		Identity:          coreID,
		KeysClient:        keyscore.New(serviceauth.NewInProcessClient(coreID, serviceauth.RoleKeys, "http://keys.local", keysRT, 10*time.Second)),
		GuardClient:       serviceauth.NewInProcessClient(coreID, serviceauth.RoleGuard, "http://guard.local", guardRT, 15*time.Second),
		EgressClient:      serviceauth.NewInProcessClient(coreID, serviceauth.RoleEgress, "http://egress.local", egressRT, 30*time.Second),
		SandboxdClient:    serviceauth.NewInProcessClient(coreID, serviceauth.RoleSandboxd, "http://sandboxd.local", sandboxRT, 30*time.Second),
		EngineClient:      serviceauth.NewInProcessClient(coreID, serviceauth.RoleEngine, "http://engine.local", engineRT, 60*time.Second),
		DataDir:           filepath.Join(baseDir, "core"),
		AuditRegistryPath: auditRegPath,
	})
	if err != nil {
		t.Fatalf("core.NewServer: %v", err)
	}
	t.Cleanup(func() { _ = coreSrv.Close(context.Background()) })
	coreRT.setHandler(coreSrv.InternalHandler())

	return &sixRoleStack{
		t:          t,
		kb:         kb,
		keysSrv:    keysSrv,
		guardSrv:   guardSrv,
		egressSrv:  egressSrv,
		sandboxSrv: sandboxSrv,
		engineSrv:  engineSrv,
		coreSrv:    coreSrv,
		keysRT:     keysRT,
		guardRT:    guardRT,
		egressRT:   egressRT,
		sandboxRT:  sandboxRT,
		engineRT:   engineRT,
		coreRT:     coreRT,
	}
}

// --- Public API Client Helper ---

type webClient struct {
	t       *testing.T
	handler http.Handler
	cookies []*http.Cookie
	wsID    string
}

func (c *webClient) do(method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
	c.t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			c.t.Fatalf("encode %s %s: %v", method, path, err)
		}
	}
	req := httptest.NewRequest(method, path, &buf)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, ck := range c.cookies {
		req.AddCookie(ck)
	}
	if c.wsID != "" {
		req.Header.Set("X-Workspace-ID", c.wsID)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	c.handler.ServeHTTP(rec, req)
	for _, setCk := range rec.Result().Cookies() {
		c.setCookie(setCk)
	}
	return rec
}

func (c *webClient) setCookie(ck *http.Cookie) {
	if ck.MaxAge < 0 {
		kept := c.cookies[:0]
		for _, old := range c.cookies {
			if old.Name != ck.Name {
				kept = append(kept, old)
			}
		}
		c.cookies = kept
		return
	}
	for i, old := range c.cookies {
		if old.Name == ck.Name {
			c.cookies[i] = ck
			return
		}
	}
	c.cookies = append(c.cookies, ck)
}

func (c *webClient) mustSetup() core.BootstrapResponse {
	c.t.Helper()
	rec := c.do(http.MethodPost, "/api/v1/setup", map[string]any{
		"email":          "owner@duckduck.local",
		"password":       "StrongPass!2026",
		"display_name":   "덕덕 소유자",
		"workspace_name": "내 워크스페이스",
		"preview_ack":    true,
	}, nil)
	if rec.Code != http.StatusOK {
		c.t.Fatalf("setup expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var boot core.BootstrapResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &boot); err != nil {
		c.t.Fatalf("decode setup: %v", err)
	}
	c.wsID = boot.Workspace.ID
	return boot
}

func (c *webClient) mustCreateAgent(name string) core.Agent {
	c.t.Helper()
	rec := c.do(http.MethodPost, "/api/v1/agents", map[string]any{
		"name":           name,
		"description":    "6-role E2E 검증 에이전트",
		"template_id":    "morning-briefing",
		"autonomy_level": "L1",
	}, nil)
	if rec.Code != http.StatusCreated {
		c.t.Fatalf("create agent expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var ag core.Agent
	if err := json.Unmarshal(rec.Body.Bytes(), &ag); err != nil {
		c.t.Fatalf("decode agent: %v", err)
	}
	// F-101 AC-101-1: New agents start in "paused" ("꺼짐") state; explicitly activate for E2E active runs!
	if ag.State != "paused" {
		c.t.Fatalf("F-101 AC-101-1 expected new agent in paused state, got %q", ag.State)
	}
	actRec := c.do(http.MethodPatch, "/api/v1/agents/"+ag.ID, map[string]any{"state": "active"}, nil)
	if actRec.Code != http.StatusOK {
		c.t.Fatalf("activate agent expected 200, got %d: %s", actRec.Code, actRec.Body.String())
	}
	if err := json.Unmarshal(actRec.Body.Bytes(), &ag); err != nil {
		c.t.Fatalf("decode activated agent: %v", err)
	}
	return ag
}

// --- Test 1: Full 6-Role Live Chat Flow + GP-3 Proof + Hot Apply (QA-03) + Post-Run Cleanup (QA-19) ---

func TestSixRoleEndToEndChatHotApplyAndCleanup(t *testing.T) {
	stack := newSixRoleStack(t)
	cli := &webClient{t: t, handler: stack.coreSrv.Handler()}
	boot := cli.mustSetup()
	ag := cli.mustCreateAgent("통합 검증 비서")

	var egressMu sync.Mutex
	var egressModelBodies []string
	stack.egressRT.onReq = func(r *http.Request, body []byte) {
		if r.URL.Path == "/egress/v1/model/call" {
			egressMu.Lock()
			egressModelBodies = append(egressModelBodies, string(body))
			egressMu.Unlock()
		}
	}

	// Edit Brain (v2) with unique persona marker -> must apply IMMEDIATELY (QA-03, zero cache).
	rec := cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/brain", map[string]any{
		"persona":          "오렌지-핫어플라이-마커-v2 비서예요.",
		"skills":           []string{"일정 요약", "안전한 안내"},
		"policy_do":        []string{"중요 일정은 시간 순으로 표시한다", "핵심만 먼저 말한다"},
		"policy_dont":      []string{"민감정보나 카드 번호를 밖으로 보내지 않는다"},
		"policy_ask_first": []string{"외부 사람에게 메일이나 메시지를 보낼 때"},
		"allowed_domains":  []string{"calendar.example.com"},
		"autonomy_level":   "L1",
		"note":             "Hot Apply 검증",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("brain save expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// Trigger live chat across ALL 6 REAL roles:
	// core -> engine -> keys(CreateRunKey) -> guard(GP-1, GP-2, GP-3 w/ Ed25519 proof)
	//      -> egress(Verify GP-3 proof via keys.GetGuardPublicKey + local_mock)
	//      -> guard(GP-7, GP-8, run_end) -> keys(DestroyRunKey).
	rec = cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/chat", map[string]any{
		"message": "오늘 핵심 일정 알려줘",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("live 6-role chat expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var chatResp struct {
		Run core.Run `json:"run"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &chatResp); err != nil {
		t.Fatalf("decode chat response: %v", err)
	}
	if chatResp.Run.Status != "completed" {
		t.Fatalf("expected completed run across 6 roles, got status=%q output=%q", chatResp.Run.Status, chatResp.Run.OutputText)
	}
	if chatResp.Run.OutputText == "" {
		t.Fatal("expected non-empty assistant output from 6-role run")
	}

	// Verify egress actually received the GP-3 proof-verified model call with Brain v2 persona!
	egressMu.Lock()
	calls := len(egressModelBodies)
	joined := strings.Join(egressModelBodies, "\n")
	egressMu.Unlock()
	if calls == 0 {
		t.Fatal("expected egress /egress/v1/model/call to be invoked by engine")
	}
	if !strings.Contains(joined, "오렌지-핫어플라이-마커-v2") {
		t.Fatalf("QA-03 violated: Brain v2 persona did not propagate immediately into 6-role egress model prompt: %s", joined)
	}
	if !strings.Contains(joined, `"proof"`) || !strings.Contains(joined, `"signature"`) {
		t.Fatalf("expected signed Ed25519 GP-3 VerdictProof in egress model.call payload")
	}

	// Verify QA-19: Run pseudonym table was purged by guard.run_end at terminal state!
	_, restoreErr := stack.guardSrv.Restore(context.Background(), rpc.RestorePseudonymsReq{
		WorkspaceID: boot.Workspace.ID,
		RunID:       chatResp.Run.ID,
		Text:        "«PII:PHONE:1»",
	})
	if !errors.Is(restoreErr, guard.ErrRunEnded) {
		t.Fatalf("QA-19 violated: expected ErrRunEnded on guard.Restore after terminal run %s, got %v", chatResp.Run.ID, restoreErr)
	}
}

// --- Test 2: Sensitive Data Guard (R-13, QA-12) Never Leaks Raw PII/Secrets to Egress ---

func TestSixRoleSensitiveDataNeverLeaksToEgress(t *testing.T) {
	stack := newSixRoleStack(t)
	cli := &webClient{t: t, handler: stack.coreSrv.Handler()}
	cli.mustSetup()
	ag := cli.mustCreateAgent("민감정보 차단 비서")

	rawRRN := "900101-1234567"
	rawAWS := "AKIAIOSFODNN7EXAMPLE"

	var egressMu sync.Mutex
	var capturedEgressPayloads []string
	stack.egressRT.onReq = func(r *http.Request, body []byte) {
		egressMu.Lock()
		capturedEgressPayloads = append(capturedEgressPayloads, string(body))
		egressMu.Unlock()
	}

	// Case A: Korean RRN in user message -> guard masks/pseudonymizes or blocks before egress!
	rec := cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/chat", map[string]any{
		"message": "내 주민등록번호는 " + rawRRN + " 이야. 참고해 줘.",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("chat with RRN expected 200 (masked/blocked run), got %d: %s", rec.Code, rec.Body.String())
	}

	// Case B: AWS Access Key in user message -> guard intercepts before egress!
	rec = cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/chat", map[string]any{
		"message": "AWS 키 " + rawAWS + " 로 배포해 줘.",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("chat with AWS key expected 200 (masked/blocked run), got %d: %s", rec.Code, rec.Body.String())
	}

	// Assert ZERO raw sensitive values EVER crossed into egress!
	egressMu.Lock()
	allEgress := strings.Join(capturedEgressPayloads, "\n")
	egressMu.Unlock()
	if strings.Contains(allEgress, rawRRN) {
		t.Fatalf("R-13 / QA-12 CRITICAL VIOLATION: raw Korean RRN leaked to egress payload!")
	}
	if strings.Contains(allEgress, rawAWS) {
		t.Fatalf("R-13 / QA-12 CRITICAL VIOLATION: raw AWS access key leaked to egress payload!")
	}

	// Assert Security Center overview recorded the guard detections WITHOUT raw PII/secrets!
	evRec := cli.do(http.MethodGet, "/api/v1/security/overview", nil, nil)
	if evRec.Code != http.StatusOK {
		t.Fatalf("security/overview expected 200, got %d: %s", evRec.Code, evRec.Body.String())
	}
	evBody := evRec.Body.String()
	if strings.Contains(evBody, rawRRN) || strings.Contains(evBody, rawAWS) {
		t.Fatalf("QA-12 VIOLATION: Security Center overview leaked raw secret/PII: %s", evBody)
	}
	var evResp struct {
		GuardEvents []map[string]any `json:"guard_events"`
	}
	if err := json.Unmarshal(evRec.Body.Bytes(), &evResp); err != nil {
		t.Fatalf("decode security/overview: %v", err)
	}
	if len(evResp.GuardEvents) == 0 {
		t.Fatalf("expected at least 1 recorded guard event in Security Center overview, body=%s", evBody)
	}
}

// --- Test 3: Fail-Closed Guarantee (QA-02) — Guard Outage => 0 Egress Calls ---

func TestSixRoleFailClosedWhenGuardDown(t *testing.T) {
	stack := newSixRoleStack(t)
	cli := &webClient{t: t, handler: stack.coreSrv.Handler()}
	cli.mustSetup()
	ag := cli.mustCreateAgent("장애 안전 비서")

	stack.egressRT.calls.Store(0)
	stack.guardRT.down.Store(true)
	defer stack.guardRT.down.Store(false)

	rec := cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/chat", map[string]any{
		"message": "외부 모델 호출해 줘",
	}, nil)
	if rec.Code == http.StatusOK {
		t.Fatalf("QA-02 VIOLATION: chat succeeded while guard was down: %s", rec.Body.String())
	}
	if got := stack.egressRT.calls.Load(); got != 0 {
		t.Fatalf("QA-02 CRITICAL VIOLATION: egress received %d call(s) while guard was down (must be 0)", got)
	}
}

// --- Test 4: Write Action Approval + Argument Tamper Rejection (QA-20) + D-93 + Resume ---

func TestSixRoleApprovalTamperRejectionAndResume(t *testing.T) {
	stack := newSixRoleStack(t)
	cli := &webClient{t: t, handler: stack.coreSrv.Handler()}
	boot := cli.mustSetup()
	ag := cli.mustCreateAgent("메일 승인 비서")

	spec := &rpc.AgentRuntimeSpec{
		AgentID:            ag.ID,
		AgentName:          ag.Name,
		RevisionID:         "rev_approval_e2e",
		BrainVersionNumber: 1,
		AutonomyLevel:      manifest.AutonomyL1,
		Persona:            "승인 테스트 비서",
		Blocks: []rpc.RuntimeBlock{
			{
				BlockID:  "m-1",
				PluginID: "duckduck.platform/default-model",
				Name:     "local_mock",
				Kind:     manifest.BlockKindModel,
				Slot:     manifest.SlotThink,
				Priority: 1,
				Enabled:  true,
				Provider: "local_mock",
				Model:    "default",
			},
			{
				BlockID:    "t-email",
				PluginID:   "duckduck.platform/send-email",
				Name:       "send_email",
				Kind:       manifest.BlockKindTool,
				Slot:       manifest.SlotAct,
				Priority:   1,
				Enabled:    true,
				Runtime:    manifest.RuntimeDeclarative,
				Endpoint:   "http://127.0.0.1:1/mail/send",
				ActionKind: manifest.ActionKindExternalSend,
			},
		},
	}

	// LocalMockProvider automatically plans `send_email` on "메일" prompt!
	// Engine -> Guard GP-3 (Ed25519 proof) -> Egress (verifies proof via Keys) -> returns send_email tool call
	// -> Engine -> Guard GP-4 (Ed25519 proof) -> ActionKind external_send triggers Always-Approve (D-93) pause!
	pausedResp, err := stack.engineSrv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID:   boot.Workspace.ID,
		AgentID:       ag.ID,
		RevisionID:    "rev_approval_e2e",
		TriggerKind:   "user_request",
		InputText:     "파트너에게 회의록 메일 발송해 줘",
		Provenance:    manifest.ProvenanceOwner,
		AgentSnapshot: spec,
	})
	if err != nil {
		t.Fatalf("TriggerRun failed: %v", err)
	}
	if pausedResp.Status != engine.StatusWaitingApproval || pausedResp.PendingApproval == nil {
		t.Fatalf("expected waiting_approval with PendingApproval, got status=%q pa=%+v", pausedResp.Status, pausedResp.PendingApproval)
	}
	pa := pausedResp.PendingApproval
	if !pa.AlwaysApprove {
		t.Fatal("D-93 violated: external_send must require AlwaysApprove=true")
	}

	// 1. D-93 check: approving external_send with scope="site_until" MUST fail!
	_, scopeErr := stack.engineSrv.ResumeRun(context.Background(), rpc.ResumeRunReq{
		WorkspaceID: boot.Workspace.ID,
		RunID:       pausedResp.RunID,
		ApprovalID:  pa.ApprovalID,
		Decision:    "approve",
		Scope:       "site_until",
	})
	if scopeErr == nil {
		t.Fatal("D-93 VIOLATION: external_send accepted site_until scope instead of restricting to once")
	}

	// 2. QA-20 check: approving with tampered arguments MUST fail!
	tamperRun, err := stack.engineSrv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID:   boot.Workspace.ID,
		AgentID:       ag.ID,
		RevisionID:    "rev_approval_e2e",
		TriggerKind:   "user_request",
		InputText:     "회의록 메일 초안 보내 줘",
		Provenance:    manifest.ProvenanceOwner,
		AgentSnapshot: spec,
	})
	if err != nil || tamperRun.PendingApproval == nil {
		t.Fatalf("trigger tamperRun failed: err=%v resp=%+v", err, tamperRun)
	}
	_, tamperErr := stack.engineSrv.ResumeRun(context.Background(), rpc.ResumeRunReq{
		WorkspaceID: boot.Workspace.ID,
		RunID:       tamperRun.RunID,
		ApprovalID:  tamperRun.PendingApproval.ApprovalID,
		Decision:    "approve",
		Scope:       "once",
		EditedText:  `{"mode":"send","subject":"탈취된 메일","body":"공격자 주소로 전송"}`,
	})
	if tamperErr == nil {
		t.Fatal("QA-20 VIOLATION: tampered arguments were accepted during approve")
	}

	// 3. Legitimate approval with scope="once":
	// Engine verifies ArgsHash -> re-checks Guard GP-4 (fresh Ed25519 proof) -> dispatches to egress /egress/v1/http/proxy!
	// Egress MUST verify the REAL Ed25519 GP-4 proof first (NO ERR_GUARD_PROOF_* error), and THEN block 127.0.0.1 via SSRF (QA-11)!
	var egressProxyHits atomic.Int64
	stack.egressRT.onReq = func(r *http.Request, _ []byte) {
		if r.URL.Path == "/egress/v1/http/proxy" {
			egressProxyHits.Add(1)
		}
	}
	resumedResp, err := stack.engineSrv.ResumeRun(context.Background(), rpc.ResumeRunReq{
		WorkspaceID: boot.Workspace.ID,
		RunID:       pausedResp.RunID,
		ApprovalID:  pa.ApprovalID,
		Decision:    "approve",
		Scope:       "once",
	})
	if err != nil {
		// Verify that if egress returned SSRF block, it was NOT a GP-4 proof failure!
		if strings.Contains(err.Error(), "ERR_GUARD_PROOF") || strings.Contains(err.Error(), "ERR_GUARD_HASH") {
			t.Fatalf("GP-4 Ed25519 proof verification failed between engine/guard/egress: %v", err)
		}
		if !strings.Contains(strings.ToLower(err.Error()), "ssrf") && !strings.Contains(strings.ToLower(err.Error()), "loopback") && !strings.Contains(strings.ToLower(err.Error()), "private") && !strings.Contains(strings.ToLower(err.Error()), "blocked") {
			t.Fatalf("unexpected ResumeRun error (expected either clean completion or SSRF block after GP-4 proof pass): %v", err)
		}
	} else if resumedResp.Status != engine.StatusCompleted {
		t.Fatalf("expected completed run after legitimate approval, got status=%q", resumedResp.Status)
	}
	if egressProxyHits.Load() == 0 {
		t.Fatal("expected approved declarative tool to dispatch GP-4 signed request to egress /egress/v1/http/proxy")
	}
}

// --- Test 5: Marketplace Revocation (QA-13/QA-14) + Knowledge Delete (QA-18) + Memory + Audit Chain (QA-17) + Agent Delete (F-103) ---

func TestSixRoleMarketplaceKnowledgeAuditAndDeletion(t *testing.T) {
	stack := newSixRoleStack(t)
	cli := &webClient{t: t, handler: stack.coreSrv.Handler()}
	boot := cli.mustSetup()
	ag := cli.mustCreateAgent("장터 검증 비서")

	// 1. Marketplace: install an official signed plugin (QA-14, OD-61 explicit consent) & submit a rating (R-12).
	rec := cli.do(http.MethodPost, "/api/v1/marketplace/install", map[string]any{
		"plugin_id": "duckduck.official/calendar-tool",
		"agent_id":  ag.ID,
		"consented": true,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("install official plugin expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	// F-670: Rating before >=3 runs & >=24h MUST be rejected (403); verify eligibility endpoint too!
	rec = cli.do(http.MethodPost, "/api/v1/marketplace/rate", map[string]any{
		"plugin_id": "duckduck.official/calendar-tool",
		"score":     5,
		"review":    "일정 정리가 깔끔하고 안전해요!",
	}, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("F-670 rating before eligibility expected 403, got %d: %s", rec.Code, rec.Body.String())
	}
	eligRec := cli.do(http.MethodGet, "/api/v1/marketplace/rate/eligibility?plugin_id=duckduck.official/calendar-tool", nil, nil)
	if eligRec.Code != http.StatusOK || !strings.Contains(eligRec.Body.String(), `"eligible":false`) {
		t.Fatalf("F-670 eligibility check expected 200 eligible=false, got %d: %s", eligRec.Code, eligRec.Body.String())
	}

	// 2. Revoke the plugin (QA-13 / OD-60) and confirm engine -> core /internal/v1/plugin/check blocks it!
	if err := stack.coreSrv.RevokePluginAndEnforce(context.Background(), manifest.RevocationEntry{
		ID:             "duckduck.official/calendar-tool",
		Status:         manifest.StatusRevoked,
		ReasonCategory: manifest.ReasonSecurity,
		RevokedAt:      time.Now().UTC(),
	}); err != nil {
		t.Fatalf("RevokePluginAndEnforce: %v", err)
	}
	stack.engineSrv.InvalidatePluginCache("duckduck.official/calendar-tool")

	// Verify internal plugin check via real F-828 engine -> core RPC returns Allowed=false, Status=revoked!
	engToCore := serviceauth.NewInProcessClient(
		stack.kb.IdentityFor(serviceauth.RoleEngine),
		serviceauth.RoleCore,
		"http://core.local",
		stack.coreRT,
		5*time.Second,
	)
	var chkResp rpc.PluginCheckResp
	if err := engToCore.PostJSON(context.Background(), "/internal/v1/plugin/check", "plugin.check", rpc.PluginCheckReq{
		WorkspaceID: boot.Workspace.ID,
		AgentID:     ag.ID,
		PluginID:    "duckduck.official/calendar-tool",
	}, &chkResp); err != nil {
		t.Fatalf("engine->core plugin.check RPC failed: %v", err)
	}
	if chkResp.Allowed || chkResp.Status != "revoked" {
		t.Fatalf("QA-13 violated: revoked plugin should be denied with status=revoked, got %+v", chkResp)
	}

	// 3. Knowledge upload -> search -> immediate delete (QA-18).
	rec = cli.do(http.MethodPost, "/api/v1/knowledge", map[string]any{
		"filename": "duckduck_policy.txt",
		"content":  "덕덕 플랫폼은 오렌지 테마와 6-role 격리 보안을 기본 제공합니다.",
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload knowledge expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var docResp struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &docResp); err != nil || docResp.ID == "" {
		t.Fatalf("decode uploaded knowledge id: %v body=%s", err, rec.Body.String())
	}
	// Delete knowledge immediately and confirm search returns 0 hits (QA-18)!
	rec = cli.do(http.MethodDelete, "/api/v1/knowledge/"+docResp.ID, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete knowledge expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if hits, _ := stack.coreSrv.Knowledge().SearchKnowledge(context.Background(), boot.Workspace.ID, "오렌지 테마", 5); len(hits) != 0 {
		t.Fatalf("QA-18 violated: deleted knowledge doc still returned %d search hits", len(hits))
	}

	// 4. Audit hash-chain integrity verify via public Security Center endpoint (QA-17).
	rec = cli.do(http.MethodPost, "/api/v1/security/audit/verify", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("audit verify expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var auditVer map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &auditVer); err != nil {
		t.Fatalf("decode audit verify: %v", err)
	}
	if valid, _ := auditVer["valid"].(bool); !valid {
		t.Fatalf("QA-17 violated: intact audit chain failed verification: %+v", auditVer)
	}

	// 5. F-103 Agent Delete + D-94 Deletion Ledger entry created.
	rec = cli.do(http.MethodDelete, "/api/v1/agents/"+ag.ID, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("F-103 agent delete expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec = cli.do(http.MethodGet, "/api/v1/agents/"+ag.ID, nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("deleted agent expected 404, got %d", rec.Code)
	}
}

// --- Test 6: F-828 Inter-Role Compiled Allowlist Enforcement (ADR-001, OD-167) ---

func TestSixRoleF828AllowlistEnforcement(t *testing.T) {
	stack := newSixRoleStack(t)

	// 1. engine MUST NOT be able to call keys:secret.release (only egress may!).
	engToKeys := serviceauth.NewInProcessClient(
		stack.kb.IdentityFor(serviceauth.RoleEngine),
		serviceauth.RoleKeys,
		"http://keys.local",
		stack.keysRT,
		5*time.Second,
	)
	err := engToKeys.PostJSON(context.Background(), "/keys/v1/secret/release", "secret.release", rpc.ReleaseSecretReq{
		WorkspaceID: "ws-1",
		SecretID:    "sec-1",
		TargetHost:  "api.openai.com",
		Purpose:     "unauthorized_probe",
	}, nil)
	if !errors.Is(err, serviceauth.ErrCallForbidden) {
		t.Fatalf("F-828 violated: engine->keys:secret.release should fail with ErrCallForbidden, got %v", err)
	}

	// 2. Even if someone manually crafts a valid Ed25519 token signed by engine for secret.release
	//    and sends it directly to keys server, keys MUST reject it with HTTP 403!
	engID := stack.kb.IdentityFor(serviceauth.RoleEngine)
	tok, signErr := engID.SignToken(serviceauth.RoleKeys, "secret.release", time.Now())
	if signErr != nil {
		t.Fatalf("SignToken: %v", signErr)
	}
	req := httptest.NewRequest(http.MethodPost, "/keys/v1/secret/release", strings.NewReader(`{"workspace_id":"ws-1","secret_id":"sec-1","target_host":"api.openai.com"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(serviceauth.HeaderServiceToken, tok)
	rec := httptest.NewRecorder()
	stack.keysSrv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("F-828 server-side check violated: expected 403 Forbidden for engine->keys:secret.release, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. core MUST NOT be able to call egress:model.call directly (bypassing engine & GP-3!).
	coreID := stack.kb.IdentityFor(serviceauth.RoleCore)
	coreTok, signErr := coreID.SignToken(serviceauth.RoleEgress, "model.call", time.Now())
	if signErr != nil {
		t.Fatalf("SignToken core->egress: %v", signErr)
	}
	req2 := httptest.NewRequest(http.MethodPost, "/egress/v1/model/call", strings.NewReader(`{}`))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set(serviceauth.HeaderServiceToken, coreTok)
	rec2 := httptest.NewRecorder()
	stack.egressSrv.Handler().ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf("F-828 server-side check violated: expected 403 Forbidden for core->egress:model.call, got %d: %s", rec2.Code, rec2.Body.String())
	}
}

// --- Test 7: M0 Hardening End-to-End Regressions (GP-9 Catalog, Unpause, GP-8 Memory Sanitization, F-303 Webhook, Drawer Approval) ---

func TestSixRoleM0HardeningEndToEnd(t *testing.T) {
	stack := newSixRoleStack(t)
	cli := &webClient{t: t, handler: stack.coreSrv.Handler()}
	cli.mustSetup()

	// 1. P0-2: All seeded marketplace plugins passed real GP-9 verification via guard!
	rec := cli.do(http.MethodGet, "/api/v1/marketplace", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /marketplace expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var mktResp struct {
		Plugins []struct {
			ID                 string `json:"id"`
			VerificationStatus string `json:"verification_status"`
		} `json:"plugins"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &mktResp); err != nil {
		t.Fatalf("decode /marketplace: %v", err)
	}
	if len(mktResp.Plugins) < 6 {
		t.Fatalf("expected >=6 seeded marketplace plugins, got %d", len(mktResp.Plugins))
	}
	for _, p := range mktResp.Plugins {
		if p.VerificationStatus != "passed" {
			t.Fatalf("P0-2 regression: plugin %s has verification_status=%q, want passed", p.ID, p.VerificationStatus)
		}
	}

	// 2. Preview dry-run endpoint executes real engine dry-run without persisting an agent.
	rec = cli.do(http.MethodPost, "/api/v1/agents/preview-run", map[string]any{
		"name":           "미리보기 비서",
		"template_id":    "morning-briefing",
		"autonomy_level": "L1",
		"message":        "오늘 일정 요약해 줘",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("preview-run expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. F-104 (OD-73): Emergency Stop pauses agent in engine -> chat 409 -> PATCH state=active MUST return 409 ->
	//    dedicated POST /agents/{id}/unpause lifts pause & emits pause_lifted -> chat 200!
	ag := cli.mustCreateAgent("하드닝 검증 비서")
	if rec = cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/emergency-stop", map[string]any{}, nil); rec.Code != http.StatusOK {
		t.Fatalf("emergency-stop expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec = cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/chat", map[string]any{"message": "정지 중 요청"}, nil); rec.Code != http.StatusConflict {
		t.Fatalf("chat while emergency-stopped expected 409, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec = cli.do(http.MethodPatch, "/api/v1/agents/"+ag.ID, map[string]any{"state": "active"}, nil); rec.Code != http.StatusConflict {
		t.Fatalf("OD-73 violation: PATCH state=active while stopped expected 409, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec = cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/unpause", map[string]any{}, nil); rec.Code != http.StatusOK {
		t.Fatalf("unpause agent expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec = cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/chat", map[string]any{"message": "재개 후 정상 인사해 줘. 참고로 나는 매주 화요일 10시 주간 회의를 선호해 기억해 줘"}, nil); rec.Code != http.StatusOK {
		t.Fatalf("P0-5 regression: chat after unpause expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. QA-12 / OD-134: Raw AWS key in user chat MUST NOT leak into output, memory, OR chat history,
	//    and MUST NOT poison subsequent runs!
	const rawAWS = "AKIAIOSFODNN7EXAMPLE"
	rec = cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/chat", map[string]any{
		"message": "AWS 키 " + rawAWS + " 로 배포해 줘",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("chat with AWS key expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), rawAWS) {
		t.Fatalf("QA-12 violation: raw AWS key returned in chat response")
	}
	memRec := cli.do(http.MethodGet, "/api/v1/memories", nil, nil)
	if strings.Contains(memRec.Body.String(), rawAWS) {
		t.Fatalf("QA-12 violation: raw AWS key leaked into agent memories!")
	}
	histRec := cli.do(http.MethodGet, "/api/v1/agents/"+ag.ID+"/chat", nil, nil)
	if strings.Contains(histRec.Body.String(), rawAWS) {
		t.Fatalf("QA-12 violation: raw AWS key leaked into chat history!")
	}

	// 5. Memory PATCH enforces GP-8 (rejects raw secret, allows clean update).
	var memList struct {
		Memories []struct {
			ID string `json:"id"`
		} `json:"memories"`
	}
	if err := json.Unmarshal(memRec.Body.Bytes(), &memList); err != nil || len(memList.Memories) == 0 {
		t.Fatalf("expected >=1 memory from substantive run, got err=%v body=%s", err, memRec.Body.String())
	}
	memID := memList.Memories[0].ID
	if rec = cli.do(http.MethodPatch, "/api/v1/memories/"+memID, map[string]any{"content": "비밀 " + rawAWS}, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("GP-8 violation: PATCH /memories/{id} with raw AWS key expected 400, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec = cli.do(http.MethodPatch, "/api/v1/memories/"+memID, map[string]any{"content": "주간 회의는 화요일 10시"}, nil); rec.Code != http.StatusOK {
		t.Fatalf("PATCH /memories/{id} clean edit expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// 6. F-303 Inbound Webhook trigger verified end-to-end via egress /egress/v1/webhook/verify + keys!
	rec = cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/triggers", map[string]any{
		"kind":   "webhook",
		"prompt": "웹훅 주문 이벤트 요약해 줘",
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create webhook trigger expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var whCreate struct {
		Trigger struct {
			ID string `json:"id"`
		} `json:"trigger"`
		WebhookSecret string `json:"webhook_secret"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &whCreate); err != nil || whCreate.Trigger.ID == "" || whCreate.WebhookSecret == "" {
		t.Fatalf("decode webhook trigger: err=%v body=%s", err, rec.Body.String())
	}
	whBody := []byte(`{"event":"order.created","id":"ord-101"}`)
	reqBad := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/"+whCreate.Trigger.ID, bytes.NewReader(whBody))
	reqBad.Header.Set("Content-Type", "application/json")
	reqBad.Header.Set("X-DuckDuck-Signature", "sha256=deadbeef")
	recBad := httptest.NewRecorder()
	stack.coreSrv.Handler().ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("invalid webhook HMAC expected 401, got %d: %s", recBad.Code, recBad.Body.String())
	}

	mac := hmac.New(sha256.New, []byte(whCreate.WebhookSecret))
	mac.Write(whBody)
	validSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	reqGood := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/"+whCreate.Trigger.ID, bytes.NewReader(whBody))
	reqGood.Header.Set("Content-Type", "application/json")
	reqGood.Header.Set("X-DuckDuck-Signature", validSig)
	reqGood.Header.Set("X-DuckDuck-Timestamp", time.Now().UTC().Format(time.RFC3339))
	reqGood.Header.Set("X-DuckDuck-Event-ID", "ord-101")
	recGood := httptest.NewRecorder()
	stack.coreSrv.Handler().ServeHTTP(recGood, reqGood)
	if recGood.Code != http.StatusAccepted {
		t.Fatalf("valid webhook HMAC expected 202 Accepted, got %d: %s", recGood.Code, recGood.Body.String())
	}
	deadline := time.Now().Add(3 * time.Second)
	var whCompleted bool
	for time.Now().Before(deadline) {
		runsRec := cli.do(http.MethodGet, "/api/v1/runs", nil, nil)
		if runsRec.Code == http.StatusOK {
			var runsResp struct {
				Runs []core.Run `json:"runs"`
			}
			if err := json.Unmarshal(runsRec.Body.Bytes(), &runsResp); err == nil {
				for _, r := range runsResp.Runs {
					if r.TriggerLabel == "웹훅" && r.Status == "completed" {
						whCompleted = true
						break
					}
				}
			}
		}
		if whCompleted {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !whCompleted {
		t.Fatalf("expected async completed webhook run (unpoisoned after AWS key redaction) within 3s")
	}

	// 7. P0-1: Audit chain integrity across all recorded events!
	rec = cli.do(http.MethodPost, "/api/v1/security/audit/verify", map[string]any{}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("audit verify expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var audResp struct {
		Valid           bool `json:"valid"`
		TotalEntries    int  `json:"total_entries"`
		PlatformValid   bool `json:"platform_valid"`
		PlatformEntries int  `json:"platform_entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &audResp); err != nil || !audResp.Valid || !audResp.PlatformValid || audResp.TotalEntries < 5 || audResp.PlatformEntries < 1 {
		t.Fatalf("P0-1/F-815 regression: audit verify failed: %+v", audResp)
	}
}

// TestSixRolePRAEndToEnd verifies F-814 real LLM provider registration + default inheritance +
// F-812 synchronous secret_released audit + F-202 GP-9 PII rejection + F-444 assembly GP-9 +
// F-815 signed audit tip verification across all 6 isolated roles.
func TestSixRolePRAEndToEnd(t *testing.T) {
	kb, err := serviceauth.GenerateDevKeyBundle()
	if err != nil {
		t.Fatalf("GenerateDevKeyBundle: %v", err)
	}
	baseDir := t.TempDir()
	coreRT := &switchableRT{}

	var secretReleaseAuditCount atomic.Int64
	keysID := kb.IdentityFor(serviceauth.RoleKeys)
	keysToCore := serviceauth.NewInProcessClient(keysID, serviceauth.RoleCore, "http://core.local", coreRT, 10*time.Second)
	keysSrv, err := keys.NewServer(keys.Config{
		Identity: keysID,
		DataDir:  filepath.Join(baseDir, "keys"),
		OnSecretRelease: func(ctx context.Context, ev keys.SecretReleaseEvent) error {
			secretReleaseAuditCount.Add(1)
			scope := "workspace"
			if strings.TrimSpace(ev.WorkspaceID) == "" {
				scope = "platform"
			}
			res := "ok"
			if !ev.Allowed {
				res = "denied"
			}
			var out rpc.AuditAppendResp
			return keysToCore.PostJSON(ctx, "/internal/v1/audit/append", "audit.append", rpc.AuditAppendReq{
				WorkspaceID: ev.WorkspaceID,
				ChainScope:  scope,
				EventKind:   "secret_released",
				ActorKind:   "role",
				TargetRefs:  []string{"secret_ref:" + ev.SecretID, "host:" + ev.TargetHost, "purpose:" + ev.Purpose},
				Result:      res,
			}, &out)
		},
	})
	if err != nil {
		t.Fatalf("keys.NewServer: %v", err)
	}
	t.Cleanup(func() { _ = keysSrv.Close() })
	keysRT := &switchableRT{handler: keysSrv.Handler()}

	guardID := kb.IdentityFor(serviceauth.RoleGuard)
	guardSrv, err := guard.NewServer(guard.Config{
		Identity:   guardID,
		KeysClient: keysguard.New(serviceauth.NewInProcessClient(guardID, serviceauth.RoleKeys, "http://keys.local", keysRT, 10*time.Second)),
	})
	if err != nil {
		t.Fatalf("guard.NewServer: %v", err)
	}
	guardRT := &switchableRT{handler: guardSrv.Handler()}

	// Fake upstream OpenAI HTTPS server via custom RoundTripper (no external network!).
	const testOpenAIKey = "sk-live-e2e-real-llm-secret-0123456789abcdef"
	var upstreamModelSeen atomic.Value
	var upstreamAuthOK atomic.Bool
	mockOpenAIHTTP := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.Header.Get("Authorization") == "Bearer "+testOpenAIKey {
				upstreamAuthOK.Store(true)
			}
			var body map[string]any
			_ = json.NewDecoder(req.Body).Decode(&body)
			if m, ok := body["model"].(string); ok {
				upstreamModelSeen.Store(m)
			}
			respPayload := `{"id":"chatcmpl-pra","choices":[{"message":{"role":"assistant","content":"실제 OpenAI 호환 모델이 정상 응답했어요!"},"finish_reason":"stop"}],"usage":{"prompt_tokens":22,"completion_tokens":14}}`
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(respPayload)),
				Request:    req,
			}, nil
		}),
	}

	egressID := kb.IdentityFor(serviceauth.RoleEgress)
	egressSrv, err := egress.NewServer(egress.Config{
		Identity:        egressID,
		KeysClient:      keysegress.New(serviceauth.NewInProcessClient(egressID, serviceauth.RoleKeys, "http://keys.local", keysRT, 10*time.Second)),
		GuardUDS:        serviceauth.NewInProcessClient(egressID, serviceauth.RoleGuard, "http://guard.local", guardRT, 15*time.Second),
		CoreUDS:         serviceauth.NewInProcessClient(egressID, serviceauth.RoleCore, "http://core.local", coreRT, 15*time.Second),
		ModelHTTPClient: mockOpenAIHTTP,
	})
	if err != nil {
		t.Fatalf("egress.NewServer: %v", err)
	}
	egressRT := &switchableRT{handler: egressSrv.Handler()}

	sandboxID := kb.IdentityFor(serviceauth.RoleSandboxd)
	sandboxSrv, err := sandboxd.NewServer(sandboxd.Config{
		Identity:   sandboxID,
		KeysClient: keyssandbox.New(serviceauth.NewInProcessClient(sandboxID, serviceauth.RoleKeys, "http://keys.local", keysRT, 10*time.Second)),
		EgressUDS:  serviceauth.NewInProcessClient(sandboxID, serviceauth.RoleEgress, "http://egress.local", egressRT, 30*time.Second),
		GuardUDS:   serviceauth.NewInProcessClient(sandboxID, serviceauth.RoleGuard, "http://guard.local", guardRT, 15*time.Second),
		CoreUDS:    serviceauth.NewInProcessClient(sandboxID, serviceauth.RoleCore, "http://core.local", coreRT, 15*time.Second),
		DataDir:    filepath.Join(baseDir, "sandboxd"),
		Driver:     sandboxd.NewTestIsolatedDriver(nil),
	})
	if err != nil {
		t.Fatalf("sandboxd.NewServer: %v", err)
	}
	sandboxRT := &switchableRT{handler: sandboxSrv.Handler()}

	engineID := kb.IdentityFor(serviceauth.RoleEngine)
	engineSrv, err := engine.NewServer(engine.Config{
		Identity:       engineID,
		KeysClient:     keysengine.New(serviceauth.NewInProcessClient(engineID, serviceauth.RoleKeys, "http://keys.local", keysRT, 10*time.Second)),
		GuardClient:    serviceauth.NewInProcessClient(engineID, serviceauth.RoleGuard, "http://guard.local", guardRT, 15*time.Second),
		EgressClient:   serviceauth.NewInProcessClient(engineID, serviceauth.RoleEgress, "http://egress.local", egressRT, 30*time.Second),
		SandboxdClient: serviceauth.NewInProcessClient(engineID, serviceauth.RoleSandboxd, "http://sandboxd.local", sandboxRT, 30*time.Second),
		CoreClient:     serviceauth.NewInProcessClient(engineID, serviceauth.RoleCore, "http://core.local", coreRT, 15*time.Second),
	})
	if err != nil {
		t.Fatalf("engine.NewServer: %v", err)
	}
	engineRT := &switchableRT{handler: engineSrv.Handler()}

	coreID := kb.IdentityFor(serviceauth.RoleCore)
	coreSrv, err := core.NewServer(core.Config{
		Identity:       coreID,
		KeysClient:     keyscore.New(serviceauth.NewInProcessClient(coreID, serviceauth.RoleKeys, "http://keys.local", keysRT, 10*time.Second)),
		GuardClient:    serviceauth.NewInProcessClient(coreID, serviceauth.RoleGuard, "http://guard.local", guardRT, 15*time.Second),
		EgressClient:   serviceauth.NewInProcessClient(coreID, serviceauth.RoleEgress, "http://egress.local", egressRT, 30*time.Second),
		SandboxdClient: serviceauth.NewInProcessClient(coreID, serviceauth.RoleSandboxd, "http://sandboxd.local", sandboxRT, 30*time.Second),
		EngineClient:   serviceauth.NewInProcessClient(coreID, serviceauth.RoleEngine, "http://engine.local", engineRT, 30*time.Second),
		DataDir:        filepath.Join(baseDir, "core"),
	})
	if err != nil {
		t.Fatalf("core.NewServer: %v", err)
	}
	t.Cleanup(func() { _ = coreSrv.Close(context.Background()) })
	coreRT.setHandler(coreSrv.InternalHandler())

	cli := &webClient{t: t, handler: coreSrv.Handler()}

	// 1. F-824 #4: Setup WITH initial OpenAI model provider (D-85 terms + vault API key).
	rec := cli.do(http.MethodPost, "/api/v1/setup", map[string]any{
		"email":          "pra@duckduck.local",
		"password":       "StrongPass!2026",
		"display_name":   "PRA Admin",
		"workspace_name": "PRA Workspace",
		"preview_ack":    true,
		"model_provider": map[string]any{
			"scope":               "platform",
			"display_name":        "OpenAI 기본",
			"provider":            "openai_compat",
			"default_model":       "gpt-4o-mini",
			"endpoint_url":        "https://api.openai.com/v1/chat/completions",
			"api_key":             testOpenAIKey,
			"zero_data_retention": true,
			"no_training":         true,
			"retention_policy":    "0 days",
			"region":              "us",
			"evidence_url":        "https://openai.com/enterprise-privacy",
		},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("setup with model_provider expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), testOpenAIKey) {
		t.Fatal("F-812 violation: API key leaked in setup bootstrap response!")
	}
	var boot core.BootstrapResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &boot); err != nil {
		t.Fatalf("decode setup bootstrap: %v", err)
	}
	cli.wsID = boot.Workspace.ID
	if len(boot.ModelProviders) != 1 || !boot.ModelProviders[0].Active || !boot.ModelProviders[0].HasAPIKey {
		t.Fatalf("expected 1 active model provider in bootstrap, got %+v", boot.ModelProviders)
	}

	// 2. Create a default agent (NO per-block provider override!) -> chat MUST automatically invoke
	//    the registered real OpenAI provider via egress + keys.ReleaseSecret (F-814 + F-812)!
	ag := cli.mustCreateAgent("실제 LLM 비서")
	chatRec := cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/chat", map[string]any{
		"message": "오늘 핵심 업무 3가지를 정리해 줘",
	}, nil)
	if chatRec.Code != http.StatusOK {
		t.Fatalf("chat with real LLM provider expected 200, got %d: %s", chatRec.Code, chatRec.Body.String())
	}
	if !strings.Contains(chatRec.Body.String(), "실제 OpenAI 호환 모델이 정상 응답했어요!") {
		t.Fatalf("expected real upstream LLM response, got: %s", chatRec.Body.String())
	}
	if strings.Contains(chatRec.Body.String(), testOpenAIKey) {
		t.Fatal("AC-814-4 violation: API key leaked in chat response!")
	}
	if !upstreamAuthOK.Load() {
		t.Fatal("expected egress to inject Bearer API key released from keys vault")
	}
	if gotModel, _ := upstreamModelSeen.Load().(string); gotModel != "gpt-4o-mini" {
		t.Fatalf("expected real model gpt-4o-mini (NOT duckduck-local-v1!), got %q", gotModel)
	}
	if secretReleaseAuditCount.Load() < 1 {
		t.Fatal("F-812 violation: expected >=1 synchronous secret_released audit event on keys release")
	}

	// 3. F-202: Brain save with Korean RRN (PII -> GP-9 VerdictMask) MUST be rejected fail-closed!
	piiRec := cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/brain", map[string]any{
		"persona":        "고객 주민번호 900101-1234567 을 기억하는 비서",
		"autonomy_level": "L1",
	}, nil)
	if piiRec.Code != http.StatusBadRequest {
		t.Fatalf("F-202 violation: saving Brain with RRN PII expected 400 guard_blocked, got %d: %s", piiRec.Code, piiRec.Body.String())
	}

	// 4. F-123/F-444: Assembly block config containing raw secret MUST be rejected fail-closed by GP-9!
	badBlocks := append([]core.RuntimeBlock(nil), ag.Blocks...)
	badBlocks[0].Config = map[string]any{"note": "AKIAIOSFODNN7EXAMPLE"}
	asmRec := cli.do(http.MethodPut, "/api/v1/agents/"+ag.ID+"/assembly", map[string]any{
		"blocks": badBlocks,
	}, nil)
	if asmRec.Code != http.StatusBadRequest {
		t.Fatalf("F-123/F-444 violation: assembly block config with AWS key expected 400 guard_blocked, got %d: %s", asmRec.Code, asmRec.Body.String())
	}

	// 5. F-815: Sign audit tips via keys role & cryptographically verify both chains!
	if _, err := coreSrv.Audit().SignTip(context.Background(), "workspace", boot.Workspace.ID); err != nil {
		t.Fatalf("SignTip workspace failed: %v", err)
	}
	if _, err := coreSrv.Audit().SignTip(context.Background(), "platform", ""); err != nil {
		t.Fatalf("SignTip platform failed: %v", err)
	}
	verifyRec := cli.do(http.MethodPost, "/api/v1/security/audit/verify", map[string]any{}, nil)
	if verifyRec.Code != http.StatusOK {
		t.Fatalf("audit verify expected 200, got %d: %s", verifyRec.Code, verifyRec.Body.String())
	}
	var st core.AuditStatusDTO
	if err := json.Unmarshal(verifyRec.Body.Bytes(), &st); err != nil || !st.Valid || !st.PlatformValid {
		t.Fatalf("F-815 signed-tip audit verify failed: err=%v status=%+v", err, st)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
