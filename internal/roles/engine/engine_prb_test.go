// SPDX-License-Identifier: AGPL-3.0-only
package engine_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	keysengine "github.com/0xmhha/duckduck/internal/contracts/keysclient/engine"
	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/lib/envelope"
	"github.com/0xmhha/duckduck/internal/roles/engine"
	"github.com/0xmhha/duckduck/internal/roles/engine/internal/approval"
	"github.com/0xmhha/duckduck/internal/roles/engine/internal/pluginhost"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

// 1. F-306 Exhaustive State Machine Matrices (TC-306-1, TC-306-11, TC-306-8)
func TestPRBStateMachineMatrixAndOverallStatus(t *testing.T) {
	// TC-306-1: 1 creation edge ("" -> queued) + 20 state-to-state edges across 10x10 pairs = 21 legal Run transitions!
	if len(engine.AllRunStates) != 10 {
		t.Fatalf("expected 10 canonical Run states, got %d", len(engine.AllRunStates))
	}
	if !engine.CanTransitionRun("", engine.StatusQueued) {
		t.Fatalf("creation edge \"\" -> queued must be legal")
	}
	legalRuns := 1 // "" -> queued
	for _, from := range engine.AllRunStates {
		for _, to := range engine.AllRunStates {
			if engine.CanTransitionRun(from, to) {
				legalRuns++
			}
		}
	}
	if legalRuns != 21 {
		t.Fatalf("TC-306-1: expected exact 21 legal Run transitions (1 creation + 20 state-to-state), got %d", legalRuns)
	}
	// Spot-check forbidden transitions
	if engine.CanTransitionRun(engine.StatusCompleted, engine.StatusRunning) {
		t.Fatalf("terminal completed -> running must be forbidden")
	}
	if engine.CanTransitionRun(engine.StatusQueued, engine.StatusWaitingApproval) {
		t.Fatalf("queued -> waiting_approval directly must be forbidden")
	}
	if !engine.CanTransitionRun(engine.StatusRunning, engine.StatusWaitingTakeover) {
		t.Fatalf("running -> waiting_takeover must be legal")
	}

	// TC-306-11: 8x8 = 64 Step transition pairs, exact 13 legal edges (0 outgoing from site-blocked)!
	if len(engine.AllStepStates) != 8 {
		t.Fatalf("expected 8 canonical Step states, got %d", len(engine.AllStepStates))
	}
	legalSteps := 0
	for _, from := range engine.AllStepStates {
		for _, to := range engine.AllStepStates {
			if engine.CanTransitionStep(from, to, false) {
				legalSteps++
			}
		}
	}
	if legalSteps != 13 {
		t.Fatalf("TC-306-11: expected exact 13 legal Step transitions across 64 pairs, got %d", legalSteps)
	}
	// OD-126: site-blocked step has 0 outgoing edges
	for _, to := range engine.AllStepStates {
		if engine.CanTransitionStep(engine.StepBlocked, to, true) {
			t.Fatalf("OD-126: site-blocked step must have 0 outgoing transitions, got blocked -> %s", to)
		}
	}

	// TC-306-8 / OD-123: Overall Run status priority:
	// waiting_approval/waiting_takeover > unknown_outcome > failed > blocked > running > pending > succeeded
	if got := engine.ComputeOverallRunStatus(engine.StatusRunning, []rpc.StepRecord{
		{Status: engine.StepSucceeded},
		{Status: engine.StepBlocked},
		{Status: engine.StepWaitingApproval},
	}); got != engine.StepWaitingApproval {
		t.Fatalf("expected waiting_approval to win priority over blocked/succeeded, got %s", got)
	}
	if got := engine.ComputeOverallRunStatus(engine.StatusRunning, []rpc.StepRecord{
		{Status: engine.StepBlocked},
		{Status: engine.StepFailed},
		{Status: engine.StepRunning, UnknownOutcome: true},
	}); got != "unknown_outcome" {
		t.Fatalf("expected unknown_outcome over failed/blocked, got %s", got)
	}
	if got := engine.ComputeOverallRunStatus(engine.StatusRunning, []rpc.StepRecord{
		{Status: engine.StepSucceeded},
		{Status: engine.StepFailed},
		{Status: engine.StepBlocked},
	}); got != engine.StepFailed {
		t.Fatalf("expected failed over blocked/succeeded, got %s", got)
	}
}

// durableHarness builds an isolated engine server with persistent DataDir, workspace DEK wrap/unwrap keys,
// controllable clock, controllable model/audit/checkpoint hooks, and clean restart helper!
type durableHarness struct {
	t       *testing.T
	kb      *serviceauth.KeyBundle
	dataDir string
	wsKeys  map[string][]byte
	wsMu    sync.Mutex

	guardPub  ed25519.PublicKey
	guardPriv ed25519.PrivateKey

	clkMu sync.Mutex
	now   time.Time

	modelMu       sync.Mutex
	modelCallHook func(ctx context.Context, req rpc.ModelCallReq) (*rpc.ModelCallResp, int)
	httpCalls     atomic.Int64
	auditFail     atomic.Bool
	runUpdates    []rpc.RunUpdateNotifyReq

	srv        *engine.Server
	coreCaller *serviceauth.UDSClient
	keysMux    *http.ServeMux
	guardMux   *http.ServeMux
	egressMux  *http.ServeMux
	sandboxMux *http.ServeMux
	coreMux    *http.ServeMux
}

func newDurableHarness(t *testing.T, extraCfg func(*engine.Config)) *durableHarness {
	t.Helper()
	kb, err := serviceauth.GenerateDevKeyBundle()
	if err != nil {
		t.Fatalf("GenerateDevKeyBundle: %v", err)
	}
	gPub, gPriv, _ := ed25519.GenerateKey(nil)
	h := &durableHarness{
		t:         t,
		kb:        kb,
		dataDir:   t.TempDir(),
		wsKeys:    make(map[string][]byte),
		guardPub:  gPub,
		guardPriv: gPriv,
		now:       time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC),
	}

	keysID := kb.IdentityFor(serviceauth.RoleKeys)
	h.keysMux = http.NewServeMux()
	h.keysMux.Handle("/keys/v1/run/create", serviceauth.RequireCaller(keysID, "run_key.create", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(rpc.ScopeKeyResp{KeyVersion: 1, Status: "active"})
	})))
	h.keysMux.Handle("/keys/v1/run/destroy", serviceauth.RequireCaller(keysID, "run_key.destroy", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(rpc.ScopeKeyResp{KeyVersion: 1, Status: "destroyed"})
	})))
	h.keysMux.Handle("/keys/v1/guard/pubkey", serviceauth.RequireCaller(keysID, "guard_pubkey.get", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(rpc.GuardPublicKeyResp{
			KeyID:     "guard-key-v1",
			PublicKey: h.guardPub,
			ExpiresAt: h.getNow().Add(24 * time.Hour).Unix(),
		})
	})))
	h.keysMux.Handle("/keys/v1/dek/wrap", serviceauth.RequireCaller(keysID, "dek.wrap", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.WrapDEKReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		h.wsMu.Lock()
		k, ok := h.wsKeys[req.ScopeID]
		if !ok {
			k, _ = envelope.GenerateDEK()
			h.wsKeys[req.ScopeID] = k
		}
		h.wsMu.Unlock()
		wrapped, err := envelope.EncryptBody(req.Table+".dek", string(req.Scope), req.ScopeID, req.RecordID, k, req.PlaintextDEK)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(rpc.WrapDEKResp{WrappedDEK: wrapped, KeyVersion: 1})
	})))
	h.keysMux.Handle("/keys/v1/dek/unwrap", serviceauth.RequireCaller(keysID, "dek.unwrap", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.UnwrapDEKReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		h.wsMu.Lock()
		k, ok := h.wsKeys[req.ScopeID]
		h.wsMu.Unlock()
		if !ok {
			http.Error(w, "workspace key not found", http.StatusNotFound)
			return
		}
		var dek []byte
		if err := envelope.DecryptBody(req.Table+".dek", string(req.Scope), req.ScopeID, req.RecordID, k, req.WrappedDEK, &dek); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(rpc.UnwrapDEKResp{PlaintextDEK: dek})
	})))

	guardID := kb.IdentityFor(serviceauth.RoleGuard)
	h.guardMux = http.NewServeMux()
	h.guardMux.Handle("/guard/v1/check", serviceauth.RequireCaller(guardID, "guard.check", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.GuardCheckReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		var proof *rpc.VerdictProof
		if req.GP == rpc.GP3 || req.GP == rpc.GP4 {
			now := h.getNow().Unix()
			p := &rpc.VerdictProof{
				KeyID:       "guard-key-v1",
				GP:          req.GP,
				WorkspaceID: req.WorkspaceID,
				RunID:       req.RunID,
				StepID:      req.StepID,
				RequestHash: pluginhost.HashContent(req.Content),
				Verdict:     rpc.VerdictAllow,
				IssuedAt:    now,
				ExpiresAt:   now + 60,
			}
			p.Signature = ed25519.Sign(h.guardPriv, []byte(pluginhost.CanonicalProofPayload(p)))
			proof = p
		}
		_ = json.NewEncoder(w).Encode(rpc.GuardCheckResp{
			Verdict:       rpc.VerdictAllow,
			SanitizedText: req.Content,
			DataClass:     manifest.DataClassC0,
			Provenance:    req.Provenance,
			Proof:         proof,
		})
	})))
	h.guardMux.Handle("/guard/v1/restore", serviceauth.RequireCaller(guardID, "guard.restore", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.RestorePseudonymsReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = json.NewEncoder(w).Encode(rpc.RestorePseudonymsResp{Text: req.Text})
	})))
	h.guardMux.Handle("/guard/v1/run-end", serviceauth.RequireCaller(guardID, "guard.run_end", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	egressID := kb.IdentityFor(serviceauth.RoleEgress)
	h.egressMux = http.NewServeMux()
	h.egressMux.Handle("/egress/v1/model/call", serviceauth.RequireCaller(egressID, "model.call", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.ModelCallReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		h.modelMu.Lock()
		hook := h.modelCallHook
		h.modelMu.Unlock()
		if hook != nil {
			resp, st := hook(r.Context(), req)
			if st != 0 && st != http.StatusOK {
				http.Error(w, "model error", st)
				return
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		_ = json.NewEncoder(w).Encode(rpc.ModelCallResp{
			ProviderUsed: req.Provider,
			ModelUsed:    req.Model,
			Content:      "작업 완료 응답",
			PromptTokens: 20,
			OutputTokens: 10,
		})
	})))
	h.egressMux.Handle("/egress/v1/http/proxy", serviceauth.RequireCaller(egressID, "http.proxy", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		h.httpCalls.Add(1)
		_ = json.NewEncoder(w).Encode(rpc.EgressHTTPResp{StatusCode: 200, Body: `{"sent":true}`})
	})))

	sandboxID := kb.IdentityFor(serviceauth.RoleSandboxd)
	h.sandboxMux = http.NewServeMux()
	h.sandboxMux.Handle("/sandbox/v1/cleanup", serviceauth.RequireCaller(sandboxID, "sandbox.cleanup", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	coreID := kb.IdentityFor(serviceauth.RoleCore)
	h.coreMux = http.NewServeMux()
	h.coreMux.Handle("/internal/v1/plugin/check", serviceauth.RequireCaller(coreID, "plugin.check", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(rpc.PluginCheckResp{Allowed: true, Status: "active"})
	})))
	h.coreMux.Handle("/internal/v1/audit/append", serviceauth.RequireCaller(coreID, "audit.append", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if h.auditFail.Load() {
			http.Error(w, "audit down", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(rpc.AuditAppendResp{EventID: "ev-1", ChainSeq: 1})
	})))
	h.coreMux.Handle("/internal/v1/run/update", serviceauth.RequireCaller(coreID, "run.update", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.RunUpdateNotifyReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		h.modelMu.Lock()
		h.runUpdates = append(h.runUpdates, req)
		h.modelMu.Unlock()
		_ = json.NewEncoder(w).Encode(rpc.RunUpdateNotifyResp{Accepted: true})
	})))

	h.startEngine(extraCfg)
	t.Cleanup(func() {
		if h.srv != nil {
			h.srv.Close()
		}
	})
	return h
}

func (h *durableHarness) getNow() time.Time {
	h.clkMu.Lock()
	defer h.clkMu.Unlock()
	return h.now
}

func (h *durableHarness) advance(d time.Duration) {
	h.clkMu.Lock()
	h.now = h.now.Add(d)
	h.clkMu.Unlock()
}

func (h *durableHarness) startEngine(extraCfg func(*engine.Config)) {
	h.t.Helper()
	if h.srv != nil {
		h.srv.Close()
	}
	engID := h.kb.IdentityFor(serviceauth.RoleEngine)
	cfg := engine.Config{
		Identity:       engID,
		KeysClient:     keysengine.New(serviceauth.NewInProcessClient(engID, serviceauth.RoleKeys, "http://keys.local", handlerRoundTripper{handler: h.keysMux}, 5*time.Second)),
		GuardClient:    serviceauth.NewInProcessClient(engID, serviceauth.RoleGuard, "http://guard.local", handlerRoundTripper{handler: h.guardMux}, 5*time.Second),
		EgressClient:   serviceauth.NewInProcessClient(engID, serviceauth.RoleEgress, "http://egress.local", handlerRoundTripper{handler: h.egressMux}, 5*time.Second),
		SandboxdClient: serviceauth.NewInProcessClient(engID, serviceauth.RoleSandboxd, "http://sandboxd.local", handlerRoundTripper{handler: h.sandboxMux}, 5*time.Second),
		CoreClient:     serviceauth.NewInProcessClient(engID, serviceauth.RoleCore, "http://core.local", handlerRoundTripper{handler: h.coreMux}, 5*time.Second),
		DataDir:        h.dataDir,
		Now:            h.getNow,
	}
	if extraCfg != nil {
		extraCfg(&cfg)
	}
	srv, err := engine.NewServer(cfg)
	if err != nil {
		h.t.Fatalf("engine.NewServer: %v", err)
	}
	h.srv = srv
	h.coreCaller = serviceauth.NewInProcessClient(
		h.kb.IdentityFor(serviceauth.RoleCore),
		serviceauth.RoleEngine,
		"http://engine.local",
		handlerRoundTripper{handler: srv.Handler()},
		10*time.Second,
	)
}

func makeWriteToolSpec(wsCap, aut manifest.AutonomyLevel, dont, askFirst, allowedDomains []string) *rpc.AgentRuntimeSpec {
	return &rpc.AgentRuntimeSpec{
		AgentID:            "22222222-2222-4222-8222-222222222222",
		AgentName:          "DurableBot",
		RevisionID:         "33333333-3333-4333-8333-333333333333",
		RevisionNumber:     1,
		BrainVersionID:     "44444444-4444-4444-8444-444444444444",
		BrainVersionNumber: 1,
		AutonomyLevel:      aut,
		WorkspaceCap:       wsCap,
		Persona:            "신중한 비서",
		PolicyDont:         dont,
		PolicyAskFirst:     askFirst,
		AllowedDomains:     allowedDomains,
		Blocks: []rpc.RuntimeBlock{
			{
				BlockID:  "m1",
				Kind:     manifest.BlockKindModel,
				Slot:     manifest.SlotThink,
				Name:     "LLM",
				Enabled:  true,
				Provider: "local_mock",
				Model:    "mock-v1",
			},
			{
				BlockID:        "t1",
				Kind:           manifest.BlockKindTool,
				Slot:           manifest.SlotAct,
				Name:           "send_report",
				Enabled:        true,
				Runtime:        manifest.RuntimeDeclarative,
				RiskTier:       manifest.RiskTierReversibleWrite,
				MaxAutonomy:    manifest.AutonomyL2,
				ActionKind:     manifest.ActionKindNone,
				Endpoint:       "https://api.partner.example/reports",
				AllowedDomains: []string{"api.partner.example"},
			},
		},
	}
}

// 2. F-306 / F-307 Fail-Closed Checkpoint & Audit Persistence (TC-306-3, TC-306-4)
func TestPRBCheckpointFailClosedAndAuditFailClosed(t *testing.T) {
	wsID := "11111111-1111-4111-8111-111111111111"
	spec := makeWriteToolSpec(manifest.AutonomyL2, manifest.AutonomyL2, nil, nil, []string{"api.partner.example"})

	// TC-306-3: Checkpoint persist failure blocks transition cleanly!
	h1 := newDurableHarness(t, func(cfg *engine.Config) {
		cfg.FailCheckpointForTest = func() error { return errors.New("simulated disk full") }
	})
	resp, err := h1.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID:   wsID,
		AgentID:       spec.AgentID,
		RevisionID:    spec.RevisionID,
		TriggerKind:   "user_request",
		InputText:     "테스트",
		Provenance:    manifest.ProvenanceOwner,
		AgentSnapshot: spec,
	})
	if err == nil && (resp == nil || resp.Status != engine.StatusFailed) {
		t.Fatalf("TC-306-3: expected checkpoint persist failure to fail closed, got resp=%+v err=%v", resp, err)
	}
	if h1.httpCalls.Load() != 0 {
		t.Fatalf("TC-306-3: write action must NOT execute when checkpoint fails")
	}

	// TC-306-4: Audit failure with RequireAuditOnTransition=true blocks transition!
	h2 := newDurableHarness(t, func(cfg *engine.Config) {
		cfg.RequireAuditOnTransition = true
	})
	h2.auditFail.Store(true)
	resp2, err2 := h2.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID:   wsID,
		AgentID:       spec.AgentID,
		RevisionID:    spec.RevisionID,
		TriggerKind:   "user_request",
		InputText:     "테스트",
		Provenance:    manifest.ProvenanceOwner,
		AgentSnapshot: spec,
	})
	if err2 == nil && (resp2 == nil || resp2.Status != engine.StatusFailed) {
		t.Fatalf("TC-306-4: expected audit failure to block transition when RequireAuditOnTransition=true, got resp=%+v err=%v", resp2, err2)
	}
}

// 3. F-307 & F-312: HTTP Disconnect Independence, Restart Recovery Mid-Approval,
// Offline Expiry, Corrupt Checkpoint Rejection, Immediate Terminal Delete, and Durable Grants!
func TestPRBDurableRunDisconnectRestartExpiryTamperAndGrants(t *testing.T) {
	wsID := "11111111-1111-4111-8111-111111111111"
	spec := makeWriteToolSpec(manifest.AutonomyL2, manifest.AutonomyL1, nil, nil, []string{"api.partner.example"})

	h := newDurableHarness(t, nil)

	// (A) HTTP Disconnect Independence (F-307 MUST 1):
	// Model call pauses slightly; caller cancels HTTP ctx immediately; Run MUST still complete in background!
	startedCh := make(chan struct{}, 1)
	releaseCh := make(chan struct{})
	h.modelCallHook = func(_ context.Context, _ rpc.ModelCallReq) (*rpc.ModelCallResp, int) {
		select {
		case startedCh <- struct{}{}:
		default:
		}
		<-releaseCh
		return &rpc.ModelCallResp{Content: "클라이언트 끊김 뒤 완료"}, http.StatusOK
	}
	reqCtx, cancelReq := context.WithCancel(context.Background())
	runIDDisc := "55555555-5555-4555-8555-555555555551"
	errCh := make(chan error, 1)
	go func() {
		_, err := h.srv.TriggerRun(reqCtx, rpc.TriggerRunReq{
			RunID:         runIDDisc,
			WorkspaceID:   wsID,
			AgentID:       spec.AgentID,
			RevisionID:    spec.RevisionID,
			TriggerKind:   "user_request",
			InputText:     "백그라운드 작업",
			Provenance:    manifest.ProvenanceOwner,
			AgentSnapshot: spec,
		})
		errCh <- err
	}()
	<-startedCh
	cancelReq() // Simulate browser/HTTP client disconnect!
	<-errCh
	close(releaseCh)

	deadline := time.Now().Add(2 * time.Second)
	completed := false
	for time.Now().Before(deadline) {
		if st, err := h.srv.GetRunStatus(context.Background(), engine.RunStatusReq{WorkspaceID: wsID, RunID: runIDDisc}); err == nil && st.Status == engine.StatusCompleted {
			completed = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !completed {
		t.Fatalf("F-307: Run must survive HTTP disconnect and complete independently")
	}

	// (B) Full Engine Restart Mid-waiting_approval + Checkpoint Deletion + Durable site_until Grant (F-307, F-312):
	var callNum atomic.Int32
	h.modelCallHook = func(_ context.Context, _ rpc.ModelCallReq) (*rpc.ModelCallResp, int) {
		if callNum.Add(1)%2 == 1 {
			return &rpc.ModelCallResp{
				ToolCalls: []rpc.PlannedToolCall{
					{CallID: "tc-1", ToolName: "send_report", Destination: "api.partner.example", Arguments: map[string]any{"body": "주간 보고서"}},
				},
			}, http.StatusOK
		}
		return &rpc.ModelCallResp{Content: "보고서 전송을 완료했어요."}, http.StatusOK
	}

	trigResp, err := h.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID:   wsID,
		AgentID:       spec.AgentID,
		RevisionID:    spec.RevisionID,
		TriggerKind:   "user_request",
		InputText:     "파트너에 보고서 보내줘",
		Provenance:    manifest.ProvenanceOwner,
		AgentSnapshot: spec,
	})
	if err != nil || trigResp.Status != engine.StatusWaitingApproval || trigResp.PendingApproval == nil {
		t.Fatalf("expected waiting_approval, got resp=%+v err=%v", trigResp, err)
	}
	cpFile := filepath.Join(h.dataDir, "checkpoints", trigResp.RunID+".enc")
	rawCP, err := os.ReadFile(cpFile)
	if err != nil {
		t.Fatalf("expected encrypted D-45 checkpoint file at %s: %v", cpFile, err)
	}
	if strings.Contains(string(rawCP), "주간 보고서") {
		t.Fatalf("checkpoint file must be encrypted (plaintext leaked!)")
	}

	// RESTART ENGINE completely (new engine.Server reading ONLY from DataDir + keys)!
	h.startEngine(nil)

	// Resume on the BRAND NEW engine instance with scope="site_until"!
	resResp, err := h.srv.ResumeRun(context.Background(), rpc.ResumeRunReq{
		WorkspaceID:      wsID,
		RunID:            trigResp.RunID,
		ApprovalID:       trigResp.PendingApproval.ApprovalID,
		Decision:         "approve",
		Scope:            "site_until",
		SiteGrantTTLSecs: int64(24 * time.Hour / time.Second),
	})
	if err != nil || resResp.Status != engine.StatusCompleted {
		t.Fatalf("expected resumed Run to complete after restart, got resp=%+v err=%v", resResp, err)
	}
	// OD-109 / AC-307-5: Checkpoint file MUST be deleted immediately on terminal state!
	if _, err := os.Stat(cpFile); !os.IsNotExist(err) {
		t.Fatalf("OD-109: expected checkpoint file deleted on terminal status, stat err=%v", err)
	}

	// F-312: Restart engine AGAIN -> site_until grant MUST survive restart and auto-allow same host/action!
	h.startEngine(nil)
	callNum.Store(0)
	autoResp, err := h.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID:   wsID,
		AgentID:       spec.AgentID,
		RevisionID:    spec.RevisionID,
		TriggerKind:   "user_request",
		InputText:     "파트너에 두 번째 보고서 보내줘",
		Provenance:    manifest.ProvenanceOwner,
		AgentSnapshot: spec,
	})
	if err != nil || autoResp.Status != engine.StatusCompleted {
		t.Fatalf("F-312: expected persisted site_until grant to auto-approve after restart, got resp=%+v err=%v", autoResp, err)
	}

	// F-313 MUST NOT 7 & OD-43: Test Run simulates writes with 0 external side effects and persists 0 grants!
	specTest := makeWriteToolSpec(manifest.AutonomyL2, manifest.AutonomyL1, nil, nil, []string{"api.partner.example"})
	specTest.AgentID = "66666666-6666-4666-8666-666666666666"
	httpBeforeTest := h.httpCalls.Load()
	callNum.Store(0)
	testResp, err := h.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID:   wsID,
		AgentID:       specTest.AgentID,
		RevisionID:    specTest.RevisionID,
		TriggerKind:   "user_request",
		InputText:     "시험 보고서",
		Provenance:    manifest.ProvenanceOwner,
		IsTestRun:     true,
		AgentSnapshot: specTest,
	})
	if err != nil || testResp.Status != engine.StatusCompleted {
		t.Fatalf("OD-43: expected test run simulated completion, got resp=%+v err=%v", testResp, err)
	}
	if h.httpCalls.Load() != httpBeforeTest {
		t.Fatalf("OD-43: test run must execute 0 external HTTP calls, before=%d after=%d", httpBeforeTest, h.httpCalls.Load())
	}
	// A subsequent real run on specTest MUST still require approval (zero persisted grants from test run)!
	callNum.Store(0)
	realAfterTest, err := h.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID:   wsID,
		AgentID:       specTest.AgentID,
		RevisionID:    specTest.RevisionID,
		TriggerKind:   "user_request",
		InputText:     "실제 보고서",
		Provenance:    manifest.ProvenanceOwner,
		IsTestRun:     false,
		AgentSnapshot: specTest,
	})
	if err != nil || realAfterTest.Status != engine.StatusWaitingApproval {
		t.Fatalf("F-313 MUST NOT 7: test run must NOT persist grants, expected waiting_approval, got %+v err=%v", realAfterTest, err)
	}

	// (C) Offline Wait-Deadline Expiry on Startup Recovery (AC-307-2, TC-307-3):
	// Advance clock by 2 hours while engine is offline -> recovery marks waiting_approval Run as expired!
	h.advance(2 * time.Hour)
	h.startEngine(nil)
	expStatus, err := h.srv.GetRunStatus(context.Background(), engine.RunStatusReq{WorkspaceID: wsID, RunID: realAfterTest.RunID})
	if err != nil || expStatus.Status != engine.StatusExpired {
		t.Fatalf("AC-307-2 / TC-307-3: expected expired status after offline deadline, got st=%+v err=%v", expStatus, err)
	}

	// (D) Tampered Checkpoint Integrity Failure on Recovery (AC-307-4, TC-307-6):
	callNum.Store(0)
	tamperPause, err := h.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID:   wsID,
		AgentID:       specTest.AgentID,
		RevisionID:    specTest.RevisionID,
		TriggerKind:   "user_request",
		InputText:     "변조 테스트",
		Provenance:    manifest.ProvenanceOwner,
		AgentSnapshot: specTest,
	})
	if err != nil || tamperPause.Status != engine.StatusWaitingApproval {
		t.Fatalf("expected waiting_approval for tamper test, got %+v err=%v", tamperPause, err)
	}
	tamperPath := filepath.Join(h.dataDir, "checkpoints", tamperPause.RunID+".enc")
	rawTamper, _ := os.ReadFile(tamperPath)
	var envMap map[string]any
	_ = json.Unmarshal(rawTamper, &envMap)
	envMap["integrity_hash"] = strings.Repeat("f", 64) // tamper hash!
	corrupted, _ := json.Marshal(envMap)
	_ = os.WriteFile(tamperPath, corrupted, 0o600)

	h.startEngine(nil)
	tamperSt, err := h.srv.GetRunStatus(context.Background(), engine.RunStatusReq{WorkspaceID: wsID, RunID: tamperPause.RunID})
	if err != nil || tamperSt.Status != engine.StatusFailed {
		t.Fatalf("TC-307-6: expected tampered checkpoint to fail closed as failed, got st=%+v err=%v", tamperSt, err)
	}
}

// 4. F-313 / OD-129 / OD-139 Wakeup Policy Comparison, 7-Day TTL Cap, and closed_used Handling
func TestPRBWakeupPolicyCompareAndApprovalResumeHardening(t *testing.T) {
	// Direct unit verification of CompareWakeupPolicies + MergeIncomparablePolicies (OD-129, OD-139)
	pinned := approval.PolicyRuleSet{
		AutonomyLevel:  manifest.AutonomyL2,
		WorkspaceCap:   manifest.AutonomyL2,
		PolicyDont:     []string{"delete_all"},
		PolicyAskFirst: []string{"send_email"},
		AllowedDomains: []string{"a.example", "b.example"},
	}
	// Stricter current: lowered autonomy + added PolicyDont
	stricterCur := approval.PolicyRuleSet{
		AutonomyLevel:  manifest.AutonomyL1,
		WorkspaceCap:   manifest.AutonomyL2,
		PolicyDont:     []string{"delete_all", "send_report"},
		PolicyAskFirst: []string{"send_email"},
		AllowedDomains: []string{"a.example"},
	}
	if v, _ := approval.CompareWakeupPolicies(pinned, stricterCur); v != approval.WakeupStricterCurrent {
		t.Fatalf("expected WakeupStricterCurrent, got %s", v)
	}
	// Relaxed current -> pinned is stricter
	relaxedCur := approval.PolicyRuleSet{
		AutonomyLevel:  manifest.AutonomyL3,
		WorkspaceCap:   manifest.AutonomyL3,
		PolicyDont:     []string{},
		PolicyAskFirst: []string{},
		AllowedDomains: []string{"a.example", "b.example", "c.example"},
	}
	if v, _ := approval.CompareWakeupPolicies(pinned, relaxedCur); v != approval.WakeupStricterPinned {
		t.Fatalf("expected WakeupStricterPinned, got %s", v)
	}
	// Mixed/Incomparable: removed one domain (tighter) AND raised autonomy (looser)
	mixedCur := approval.PolicyRuleSet{
		AutonomyLevel:  manifest.AutonomyL3,
		WorkspaceCap:   manifest.AutonomyL3,
		PolicyDont:     []string{"delete_all", "new_forbid"},
		PolicyAskFirst: []string{}, // removed ask_first (looser)
		AllowedDomains: []string{"a.example", "c.example"},
	}
	verdict, diffs := approval.CompareWakeupPolicies(pinned, mixedCur)
	if verdict != approval.WakeupIncomparable || len(diffs) == 0 {
		t.Fatalf("expected WakeupIncomparable with diffs, got %s (%+v)", verdict, diffs)
	}
	merged := approval.MergeIncomparablePolicies(pinned, mixedCur)
	if merged.AutonomyLevel != manifest.AutonomyL0 {
		t.Fatalf("OD-139: merged incomparable policy must drop to L0, got %s", merged.AutonomyLevel)
	}
	if len(merged.AllowedDomains) != 1 || merged.AllowedDomains[0] != "a.example" {
		t.Fatalf("OD-139: merged allowed domains must be intersection [a.example], got %v", merged.AllowedDomains)
	}

	// End-to-end Engine Resume tests:
	wsID := "11111111-1111-4111-8111-111111111111"
	h := newDurableHarness(t, nil)
	var callNum atomic.Int32
	h.modelCallHook = func(_ context.Context, _ rpc.ModelCallReq) (*rpc.ModelCallResp, int) {
		if callNum.Add(1)%2 == 1 {
			return &rpc.ModelCallResp{
				ToolCalls: []rpc.PlannedToolCall{
					{CallID: "tc-1", ToolName: "send_report", Destination: "api.partner.example", Arguments: map[string]any{"body": "메시지"}},
				},
			}, http.StatusOK
		}
		return &rpc.ModelCallResp{Content: "완료"}, http.StatusOK
	}

	// (A) AC-313-8: > 7-day site_until TTL MUST be rejected!
	spec := makeWriteToolSpec(manifest.AutonomyL2, manifest.AutonomyL1, nil, nil, []string{"api.partner.example"})
	pause1, err := h.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID:   wsID,
		AgentID:       spec.AgentID,
		RevisionID:    spec.RevisionID,
		TriggerKind:   "user_request",
		InputText:     "TTL 테스트",
		Provenance:    manifest.ProvenanceOwner,
		AgentSnapshot: spec,
	})
	if err != nil || pause1.Status != engine.StatusWaitingApproval {
		t.Fatalf("expected waiting_approval, got %+v err=%v", pause1, err)
	}
	if _, err := h.srv.ResumeRun(context.Background(), rpc.ResumeRunReq{
		WorkspaceID:      wsID,
		RunID:            pause1.RunID,
		ApprovalID:       pause1.PendingApproval.ApprovalID,
		Decision:         "approve",
		Scope:            "site_until",
		SiteGrantTTLSecs: int64(8 * 24 * time.Hour / time.Second), // 8 days > 7d cap!
	}); err == nil {
		t.Fatalf("AC-313-8: expected >7d site_until TTL to be rejected")
	}

	// (B) AC-313-11: Tightened live policy forbids action -> stops with "Policy가 바뀜"!
	tightResp, err := h.srv.ResumeRun(context.Background(), rpc.ResumeRunReq{
		WorkspaceID: wsID,
		RunID:       pause1.RunID,
		ApprovalID:  pause1.PendingApproval.ApprovalID,
		Decision:    "approve",
		Scope:       "once",
		LivePolicy: &rpc.PolicySnapshot{
			AutonomyLevel:  manifest.AutonomyL0,
			WorkspaceCap:   manifest.AutonomyL2,
			PolicyDont:     []string{"send_report"},
			AllowedDomains: []string{"api.partner.example"},
		},
	})
	if err != nil || tightResp.Status != engine.StatusStopped || tightResp.TerminationReason != "Policy가 바뀜" {
		t.Fatalf("AC-313-11: expected stopped with TerminationReason='Policy가 바뀜', got resp=%+v err=%v", tightResp, err)
	}

	// (C) AC-307-9 / AC-313-12 / TC-307-11: Incomparable live policy -> prior becomes closed_used,
	// fresh policy_changed_approval once card issued; approving it completes under merged stricter policy!
	callNum.Store(0)
	spec2 := makeWriteToolSpec(manifest.AutonomyL2, manifest.AutonomyL1, []string{"delete_all"}, []string{"send_report"}, []string{"api.partner.example", "other.example"})
	pause2, err := h.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID:   wsID,
		AgentID:       spec2.AgentID,
		RevisionID:    spec2.RevisionID,
		TriggerKind:   "user_request",
		InputText:     "비교 불가 테스트",
		Provenance:    manifest.ProvenanceOwner,
		AgentSnapshot: spec2,
	})
	if err != nil || pause2.Status != engine.StatusWaitingApproval {
		t.Fatalf("expected waiting_approval, got %+v err=%v", pause2, err)
	}
	incompResp, err := h.srv.ResumeRun(context.Background(), rpc.ResumeRunReq{
		WorkspaceID: wsID,
		RunID:       pause2.RunID,
		ApprovalID:  pause2.PendingApproval.ApprovalID,
		Decision:    "approve",
		Scope:       "once",
		LivePolicy: &rpc.PolicySnapshot{
			AutonomyLevel:  manifest.AutonomyL3, // looser!
			WorkspaceCap:   manifest.AutonomyL3,
			PolicyDont:     []string{"delete_all", "new_block"}, // tighter!
			PolicyAskFirst: []string{},                          // looser!
			AllowedDomains: []string{"api.partner.example"},     // tighter!
		},
	})
	if err != nil {
		t.Fatalf("ResumeRun incomparable: %v", err)
	}
	if incompResp.Status != engine.StatusWaitingApproval ||
		incompResp.PriorApprovalStatus != "closed_used" ||
		incompResp.PendingApproval == nil ||
		incompResp.PendingApproval.Kind != "policy_changed_approval" {
		t.Fatalf("AC-307-9 / AC-313-12: expected closed_used + policy_changed_approval card, got %+v", incompResp)
	}
	// Approving the fresh policy_changed_approval card completes cleanly!
	finalResp, err := h.srv.ResumeRun(context.Background(), rpc.ResumeRunReq{
		WorkspaceID: wsID,
		RunID:       pause2.RunID,
		ApprovalID:  incompResp.PendingApproval.ApprovalID,
		Decision:    "approve",
		Scope:       "once",
	})
	if err != nil || finalResp.Status != engine.StatusCompleted {
		t.Fatalf("TC-307-11: expected final completion after approving policy_changed_approval, got %+v err=%v", finalResp, err)
	}
}
