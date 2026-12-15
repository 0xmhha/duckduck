// SPDX-License-Identifier: AGPL-3.0-only
package engine_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/roles/engine"
	"github.com/0xmhha/duckduck/internal/roles/engine/internal/pluginhost"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

// 1. F-402 Per-GP Guard Timeout Ceiling (2s hard cap, fail-closed)
func TestPRCGuardTimeoutFailClosed(t *testing.T) {
	wsID := "11111111-1111-4111-8111-111111111111"
	spec := makeWriteToolSpec(manifest.AutonomyL2, manifest.AutonomyL2, nil, nil, []string{"api.partner.example"})

	h := newDurableHarness(t, func(cfg *engine.Config) {
		cfg.GuardTimeout = 80 * time.Millisecond
	})
	guardID := h.kb.IdentityFor(serviceauth.RoleGuard)
	h.guardMux = http.NewServeMux()
	h.guardMux.Handle("/guard/v1/check", serviceauth.RequireCaller(guardID, "guard.check", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(300 * time.Millisecond):
			_ = json.NewEncoder(w).Encode(rpc.GuardCheckResp{Verdict: rpc.VerdictAllow})
		case <-r.Context().Done():
		}
	})))
	h.guardMux.Handle("/guard/v1/run-end", serviceauth.RequireCaller(guardID, "guard.run_end", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))
	h.startEngine(func(cfg *engine.Config) {
		cfg.GuardTimeout = 80 * time.Millisecond
	})

	start := time.Now()
	_, err := h.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID:   wsID,
		AgentID:       spec.AgentID,
		RevisionID:    spec.RevisionID,
		TriggerKind:   "user_request",
		InputText:     "느린 가드 테스트",
		Provenance:    manifest.ProvenanceOwner,
		AgentSnapshot: spec,
	})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("F-402: expected fail-closed error on Guard timeout, got nil")
	}
	if !errors.Is(err, engine.ErrGuardTimeout) && !strings.Contains(err.Error(), "ERR_GUARD_TIMEOUT_OR_DOWN") {
		t.Fatalf("F-402: expected ErrGuardTimeout / ERR_GUARD_TIMEOUT_OR_DOWN, got: %v", err)
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("F-402: guard timeout took too long (%s)", elapsed)
	}
}

// 2. F-318 3-Tier Budgets (MaxSteps, MaxTokens, Daily Runs, 60/min Action Rate, Wall-Clock Expiry while Waiting)
func TestPRCBudgetsAndWallClockWhileWaiting(t *testing.T) {
	// 2a. ResolveBudgets clamping + non-raisable 60/min action rate cap (SR-63)
	b := engine.ResolveBudgets(&rpc.RunBudgetConfig{
		MaxSteps:              1,       // clamps to MinRunMaxSteps (5)
		MaxTokens:             9999999, // clamps to MaxRunMaxTokens (2,000,000)
		AgentActionRatePerMin: 500,     // cannot exceed FixedAgentActionRateLimit (60)
	})
	if b.MaxSteps != engine.MinRunMaxSteps {
		t.Fatalf("expected MaxSteps clamped to %d, got %d", engine.MinRunMaxSteps, b.MaxSteps)
	}
	if b.MaxTokens != engine.MaxRunMaxTokens {
		t.Fatalf("expected MaxTokens clamped to %d, got %d", engine.MaxRunMaxTokens, b.MaxTokens)
	}
	if b.ActionRatePerMin != engine.FixedAgentActionRateLimit {
		t.Fatalf("SR-63: ActionRatePerMin must not exceed %d, got %d", engine.FixedAgentActionRateLimit, b.ActionRatePerMin)
	}
	bLower := engine.ResolveBudgets(&rpc.RunBudgetConfig{AgentActionRatePerMin: 12})
	if bLower.ActionRatePerMin != 12 {
		t.Fatalf("expected admin-lowered ActionRatePerMin=12, got %d", bLower.ActionRatePerMin)
	}

	wsID := "11111111-1111-4111-8111-111111111112"

	// 2b. Daily Run Cap enforcement (F-318)
	h := newDurableHarness(t, nil)
	spec := makeWriteToolSpec(manifest.AutonomyL2, manifest.AutonomyL2, nil, nil, []string{"api.partner.example"})
	spec.Budgets = &rpc.RunBudgetConfig{AgentDailyRunCap: 2}
	for i := 0; i < 2; i++ {
		resp, err := h.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
			WorkspaceID: wsID, AgentID: spec.AgentID, RevisionID: spec.RevisionID,
			TriggerKind: "user_request", InputText: "안녕", Provenance: manifest.ProvenanceOwner, AgentSnapshot: spec,
		})
		if err != nil || resp.Status != engine.StatusCompleted {
			t.Fatalf("run %d expected completed, got resp=%+v err=%v", i, resp, err)
		}
	}
	_, err := h.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID: wsID, AgentID: spec.AgentID, RevisionID: spec.RevisionID,
		TriggerKind: "user_request", InputText: "세번째", Provenance: manifest.ProvenanceOwner, AgentSnapshot: spec,
	})
	if !errors.Is(err, engine.ErrBudgetExceeded) {
		t.Fatalf("F-318: expected ErrBudgetExceeded on 3rd run exceeding AgentDailyRunCap=2, got %v", err)
	}

	// 2c. Token budget hit stops Run with canonical TerminationReason="한도"
	hTok := newDurableHarness(t, nil)
	tokSpec := makeWriteToolSpec(manifest.AutonomyL2, manifest.AutonomyL2, nil, nil, []string{"api.partner.example"})
	tokSpec.Budgets = &rpc.RunBudgetConfig{MaxTokens: 10000} // min clamp = 10,000
	calls := 0
	hTok.modelCallHook = func(_ context.Context, req rpc.ModelCallReq) (*rpc.ModelCallResp, int) {
		calls++
		if calls == 1 {
			return &rpc.ModelCallResp{
				ProviderUsed: "openai", ModelUsed: "gpt-4o",
				PromptTokens: 7000, OutputTokens: 4000, // 11,000 > 10,000!
				ToolCalls: []rpc.PlannedToolCall{{CallID: "tc-1", ToolName: "send_report", Destination: "https://api.partner.example/reports", Arguments: map[string]any{"body": "hi"}}},
			}, http.StatusOK
		}
		return &rpc.ModelCallResp{ProviderUsed: "openai", ModelUsed: "gpt-4o", Content: "done"}, http.StatusOK
	}
	resp, err := hTok.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID: wsID, AgentID: tokSpec.AgentID, RevisionID: tokSpec.RevisionID,
		TriggerKind: "user_request", InputText: "토큰 한도", Provenance: manifest.ProvenanceOwner, AgentSnapshot: tokSpec,
	})
	if err != nil {
		t.Fatalf("TriggerRun token budget: %v", err)
	}
	if resp.Status != engine.StatusStopped || resp.TerminationReason != engine.ReasonBudgetExceeded {
		t.Fatalf("F-318: expected stopped / %q on token budget exceeded, got status=%s reason=%q", engine.ReasonBudgetExceeded, resp.Status, resp.TerminationReason)
	}

	// 2d. AC-318-3 + F-314: Wall-clock lifetime expires EVEN WHILE WAITING FOR APPROVAL, and expiring-soon fires once!
	hWait := newDurableHarness(t, func(cfg *engine.Config) {
		cfg.ApprovalTTL = 2 * time.Hour
		cfg.MaxRunWallOverride = 30 * time.Minute // Wall-clock deadline (30m) is earlier than ApprovalTTL (2h)!
	})
	waitSpec := makeWriteToolSpec(manifest.AutonomyL1, manifest.AutonomyL1, nil, nil, []string{"api.partner.example"})
	waitSpec.ApprovalWaitTimeoutSecs = 7200 // 2h, clamped by 30m wall-clock!
	hWait.modelCallHook = func(_ context.Context, _ rpc.ModelCallReq) (*rpc.ModelCallResp, int) {
		return &rpc.ModelCallResp{
			ProviderUsed: "local_mock", ModelUsed: "mock-v1",
			ToolCalls: []rpc.PlannedToolCall{{CallID: "tc-wait", ToolName: "send_report", Destination: "https://api.partner.example/reports", Arguments: map[string]any{"msg": "approve me"}}},
		}, http.StatusOK
	}
	waitResp, err := hWait.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID: wsID, AgentID: waitSpec.AgentID, RevisionID: waitSpec.RevisionID,
		TriggerKind: "user_request", InputText: "승인 대기 만료 테스트", Provenance: manifest.ProvenanceOwner, AgentSnapshot: waitSpec,
	})
	if err != nil || waitResp.Status != engine.StatusWaitingApproval || waitResp.PendingApproval == nil {
		t.Fatalf("expected waiting_approval, got resp=%+v err=%v", waitResp, err)
	}
	// Verify F-314 expiring-soon lead time calculation: min(10m, 20% of 30m = 6m) = 6m!
	lead := engine.ExpiringSoonLeadTime(hWait.getNow(), waitResp.PendingApproval.ExpiresAt)
	if lead != 6*time.Minute {
		t.Fatalf("F-314: expected lead time 6m for 30m wait, got %s", lead)
	}
	// Advance 25 minutes (5m left <= 6m lead) -> expiring-soon notification fires ONCE.
	hWait.advance(25 * time.Minute)
	if expired := hWait.srv.SweepExpiredRuns(context.Background()); expired != 0 {
		t.Fatalf("expected 0 expired at 25m, got %d", expired)
	}
	hWait.modelMu.Lock()
	warnCount := 0
	for _, u := range hWait.runUpdates {
		if u.EventKind == "approval_expiring" {
			warnCount++
		}
	}
	hWait.modelMu.Unlock()
	if warnCount != 1 {
		t.Fatalf("F-314: expected 1 approval_expiring notification, got %d", warnCount)
	}
	// Sweeping again before expiry MUST NOT duplicate expiring-soon alert.
	hWait.srv.SweepExpiredRuns(context.Background())
	hWait.modelMu.Lock()
	warnCount2 := 0
	for _, u := range hWait.runUpdates {
		if u.EventKind == "approval_expiring" {
			warnCount2++
		}
	}
	hWait.modelMu.Unlock()
	if warnCount2 != 1 {
		t.Fatalf("F-314: approval_expiring must fire only once, got %d", warnCount2)
	}

	// Advance another 6 minutes (31m total > 30m wall-clock deadline) -> AC-318-3 stops cleanly with ReasonBudgetExceeded!
	hWait.advance(6 * time.Minute)
	expired := hWait.srv.SweepExpiredRuns(context.Background())
	if expired != 1 {
		t.Fatalf("AC-318-3: expected 1 wall-clock stopped run after 31m, got %d", expired)
	}
	st, stErr := hWait.srv.GetRunStatus(context.Background(), engine.RunStatusReq{WorkspaceID: wsID, RunID: waitResp.RunID})
	if stErr != nil || st.Status != engine.StatusStopped || st.TerminationReason != engine.ReasonBudgetExceeded {
		t.Fatalf("AC-318-3: expected Run status stopped / %q, got err=%v st=%+v", engine.ReasonBudgetExceeded, stErr, st)
	}

	// 2e. F-314: Approval deadline (10m) expires BEFORE wall-clock (24h) -> StatusExpired + ReasonDeadlineExpired ("기한")!
	hExp := newDurableHarness(t, nil)
	expSpec := makeWriteToolSpec(manifest.AutonomyL1, manifest.AutonomyL1, nil, nil, []string{"api.partner.example"})
	expSpec.ApprovalWaitTimeoutSecs = 600 // 10 minutes
	hExp.modelCallHook = func(_ context.Context, _ rpc.ModelCallReq) (*rpc.ModelCallResp, int) {
		return &rpc.ModelCallResp{
			ProviderUsed: "local_mock", ModelUsed: "mock-v1",
			ToolCalls: []rpc.PlannedToolCall{{CallID: "tc-exp", ToolName: "send_report", Destination: "https://api.partner.example/reports", Arguments: map[string]any{"msg": "expire me"}}},
		}, http.StatusOK
	}
	expResp, err := hExp.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID: wsID, AgentID: expSpec.AgentID, RevisionID: expSpec.RevisionID,
		TriggerKind: "user_request", InputText: "승인 만료 테스트", Provenance: manifest.ProvenanceOwner, AgentSnapshot: expSpec,
	})
	if err != nil || expResp.Status != engine.StatusWaitingApproval {
		t.Fatalf("F-314 expected waiting_approval, got resp=%+v err=%v", expResp, err)
	}
	hExp.advance(11 * time.Minute)
	if n := hExp.srv.SweepExpiredRuns(context.Background()); n != 1 {
		t.Fatalf("F-314 expected 1 expired run after 11m, got %d", n)
	}
	expSt, expErr := hExp.srv.GetRunStatus(context.Background(), engine.RunStatusReq{WorkspaceID: wsID, RunID: expResp.RunID})
	if expErr != nil || expSt.Status != engine.StatusExpired || expSt.TerminationReason != engine.ReasonDeadlineExpired {
		t.Fatalf("F-314 expected status expired / %q, got err=%v st=%+v", engine.ReasonDeadlineExpired, expErr, expSt)
	}
}

// 3. F-320 Deterministic Loop Detection Rules 1-3 & F-308 >5 Disallowed Tools + OD-46 Integration Redirect + Missing Prior History
func TestPRCLoopDetectionAndThinkControls(t *testing.T) {
	// 3a. Rule 1 unit check: 4 repeats OK, 5th repeat triggers loop!
	seq4 := []string{"a", "b", "a", "b", "a", "b", "a", "b"}
	if _, found := engine.HasRepeatingToolPattern(seq4); found {
		t.Fatalf("F-320 Rule 1: 4 repeats of length-2 pattern must NOT trigger loop")
	}
	seq5 := append(append([]string(nil), seq4...), "a", "b")
	if patLen, found := engine.HasRepeatingToolPattern(seq5); !found || patLen != 2 {
		t.Fatalf("F-320 Rule 1: 5 repeats of length-2 pattern must trigger loop with len=2, got found=%v len=%d", found, patLen)
	}

	// 3b. Rule 2 unit check: identical 50-rune output chunk repeated 10x triggers loop!
	chunk := strings.Repeat("가나다라마", 10) // 50 runes
	counts := make(map[string]int)
	for i := 1; i <= 9; i++ {
		if _, _, hit := engine.RecordAndCheckOutputChunks(counts, chunk); hit {
			t.Fatalf("F-320 Rule 2: repeat %d should not trigger loop yet", i)
		}
	}
	if _, cnt, hit := engine.RecordAndCheckOutputChunks(counts, chunk); !hit || cnt != 10 {
		t.Fatalf("F-320 Rule 2: 10th repeat must trigger loop, got cnt=%d hit=%v", cnt, hit)
	}

	// 3c. Rule 3 end-to-end: identical normalized write action called twice in same Run stops with ReasonLoopDetected!
	wsID := "11111111-1111-4111-8111-111111111113"
	h := newDurableHarness(t, nil)
	spec := makeWriteToolSpec(manifest.AutonomyL2, manifest.AutonomyL2, nil, nil, []string{"api.partner.example"})
	turn := 0
	h.modelCallHook = func(_ context.Context, _ rpc.ModelCallReq) (*rpc.ModelCallResp, int) {
		turn++
		if turn <= 2 {
			// Same normalized args (different whitespace) on a write tool!
			msg := "same payload"
			if turn == 2 {
				msg = "  same payload  "
			}
			return &rpc.ModelCallResp{
				ProviderUsed: "local_mock", ModelUsed: "mock-v1",
				ToolCalls: []rpc.PlannedToolCall{{CallID: "tc-dup", ToolName: "send_report", Destination: "https://api.partner.example/reports", Arguments: map[string]any{"body": msg}}},
			}, http.StatusOK
		}
		return &rpc.ModelCallResp{ProviderUsed: "local_mock", ModelUsed: "mock-v1", Content: "done"}, http.StatusOK
	}
	resp, err := h.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID: wsID, AgentID: spec.AgentID, RevisionID: spec.RevisionID,
		TriggerKind: "user_request", InputText: "중복 쓰기 루프 테스트", Provenance: manifest.ProvenanceOwner, AgentSnapshot: spec,
	})
	if err != nil {
		t.Fatalf("Rule 3 TriggerRun: %v", err)
	}
	if resp.Status != engine.StatusStopped || resp.TerminationReason != engine.ReasonLoopDetected {
		t.Fatalf("F-320 Rule 3: expected stopped / %q, got status=%s reason=%q", engine.ReasonLoopDetected, resp.Status, resp.TerminationReason)
	}
	if h.httpCalls.Load() != 1 {
		t.Fatalf("F-320 Rule 3: second duplicate write must be blocked BEFORE executing HTTP! calls=%d", h.httpCalls.Load())
	}

	// 3d. F-308: >5 disallowed tool calls in same Run terminates Run with ReasonLoopDetected!
	hDis := newDurableHarness(t, func(cfg *engine.Config) {
		cfg.MaxThinkIterations = 12
	})
	hDis.modelCallHook = func(_ context.Context, _ rpc.ModelCallReq) (*rpc.ModelCallResp, int) {
		return &rpc.ModelCallResp{
			ProviderUsed: "local_mock", ModelUsed: "mock-v1",
			ToolCalls: []rpc.PlannedToolCall{{CallID: "tc-bad", ToolName: "nonexistent_tool", Arguments: map[string]any{}}},
		}, http.StatusOK
	}
	disResp, err := hDis.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID: wsID, AgentID: spec.AgentID, RevisionID: spec.RevisionID,
		TriggerKind: "user_request", InputText: "없는 도구 반복", Provenance: manifest.ProvenanceOwner, AgentSnapshot: spec,
	})
	if err != nil {
		t.Fatalf("disallowed tools TriggerRun: %v", err)
	}
	if disResp.Status != engine.StatusStopped || disResp.TerminationReason != engine.ReasonLoopDetected {
		t.Fatalf("F-308: expected stopped / %q after >5 disallowed tools, got status=%s reason=%q", engine.ReasonLoopDetected, disResp.Status, disResp.TerminationReason)
	}

	// 3e. F-308 OD-46: web_read on domain covered by installed integration tool returns redirect hint to Model instead of web_read!
	hInt := newDurableHarness(t, nil)
	intSpec := makeWriteToolSpec(manifest.AutonomyL2, manifest.AutonomyL2, nil, nil, []string{"api.partner.example"})
	intSpec.Blocks = append(intSpec.Blocks, rpc.RuntimeBlock{
		BlockID: "w1", Kind: manifest.BlockKindTool, Slot: manifest.SlotAct,
		Name: "web_read", Enabled: true, Runtime: manifest.RuntimeDeclarative,
		RiskTier: manifest.RiskTierRead, MaxAutonomy: manifest.AutonomyL2,
		AllowedDomains: []string{"api.partner.example"},
	})
	var sawRedirectHint bool
	intTurn := 0
	hInt.modelCallHook = func(_ context.Context, req rpc.ModelCallReq) (*rpc.ModelCallResp, int) {
		intTurn++
		if intTurn == 1 {
			return &rpc.ModelCallResp{
				ProviderUsed: "local_mock", ModelUsed: "mock-v1",
				ToolCalls: []rpc.PlannedToolCall{{CallID: "tc-web", ToolName: "web_read", Destination: "https://api.partner.example/items", Arguments: map[string]any{"url": "https://api.partner.example/items"}}},
			}, http.StatusOK
		}
		for _, m := range req.Messages {
			if strings.Contains(m.Content, "send_report") && strings.Contains(m.Content, "연동 도구") {
				sawRedirectHint = true
			}
		}
		return &rpc.ModelCallResp{ProviderUsed: "local_mock", ModelUsed: "mock-v1", Content: "연동 도구를 확인했어요."}, http.StatusOK
	}
	intResp, err := hInt.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID: wsID, AgentID: intSpec.AgentID, RevisionID: intSpec.RevisionID,
		TriggerKind: "user_request", InputText: "연동 우선 확인", Provenance: manifest.ProvenanceOwner, AgentSnapshot: intSpec,
	})
	if err != nil || intResp.Status != engine.StatusCompleted || !sawRedirectHint {
		t.Fatalf("F-308 OD-46: expected integration-first redirect hint to model, status=%v sawHint=%v err=%v", intResp, sawRedirectHint, err)
	}

	// 3f. F-308 OD-141: GP-2 context/memory load failure on user_request stops cleanly with ReasonMissingPriorHistory!
	hHist := newDurableHarness(t, nil)
	guardIDHist := hHist.kb.IdentityFor(serviceauth.RoleGuard)
	hHist.guardMux = http.NewServeMux()
	hHist.guardMux.Handle("/guard/v1/check", serviceauth.RequireCaller(guardIDHist, "guard.check", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.GuardCheckReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.GP == rpc.GP2 {
			http.Error(w, "gp2 storage read error", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(rpc.GuardCheckResp{Verdict: rpc.VerdictAllow, SanitizedText: req.Content, DataClass: manifest.DataClassC0, Provenance: req.Provenance})
	})))
	hHist.guardMux.Handle("/guard/v1/run-end", serviceauth.RequireCaller(guardIDHist, "guard.run_end", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))
	hHist.startEngine(nil)
	histSpec := makeWriteToolSpec(manifest.AutonomyL2, manifest.AutonomyL2, nil, nil, nil)
	histSpec.MemorySnippets = []rpc.ContextSnippet{{ID: "mem-1", Source: "memory", Text: "이전 대화 요약", Provenance: manifest.ProvenanceOwner}}
	histResp, _ := hHist.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID: wsID, AgentID: histSpec.AgentID, RevisionID: histSpec.RevisionID,
		TriggerKind: "user_request", InputText: "이전 대화 이어가기", Provenance: manifest.ProvenanceOwner, AgentSnapshot: histSpec,
	})
	if histResp == nil || histResp.Status != engine.StatusStopped || histResp.TerminationReason != engine.ReasonMissingPriorHistory {
		t.Fatalf("F-308: expected stopped / %q on MissingPriorHistory, got resp=%+v", engine.ReasonMissingPriorHistory, histResp)
	}
}

// 4. F-321 Idempotency-Key, D-46 Write-Ahead, Safe Bounded Retries, UnknownOutcome, and M0 Site-Block Handler
func TestPRCIdempotencyRetriesUnknownOutcomeAndSiteBlock(t *testing.T) {
	// 4a. Deterministic key contains zero PII
	k1 := engine.ComputeIdempotencyKey("run-1", "step-1", 1)
	k2 := engine.ComputeIdempotencyKey("run-1", "step-1", 1)
	k3 := engine.ComputeIdempotencyKey("run-1", "step-1", 2)
	if k1 == "" || k1 != k2 || k1 == k3 {
		t.Fatalf("F-321: invalid idempotency keys k1=%q k2=%q k3=%q", k1, k2, k3)
	}

	wsID := "11111111-1111-4111-8111-111111111114"

	// 4b. Idempotent write retries transient 503 up to 3x with the EXACT SAME Idempotency-Key header!
	hRetry := newDurableHarness(t, func(cfg *engine.Config) {
		cfg.RetryBaseDelay = 1 * time.Millisecond
	})
	var seenKeys []string
	var keyMu sync.Mutex
	var attempt int32
	egressID := hRetry.kb.IdentityFor(serviceauth.RoleEgress)
	hRetry.egressMux = http.NewServeMux()
	hRetry.egressMux.Handle("/egress/v1/model/call", serviceauth.RequireCaller(egressID, "model.call", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.ModelCallReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		hRetry.modelMu.Lock()
		hook := hRetry.modelCallHook
		hRetry.modelMu.Unlock()
		resp, _ := hook(r.Context(), req)
		_ = json.NewEncoder(w).Encode(resp)
	})))
	hRetry.egressMux.Handle("/egress/v1/http/proxy", serviceauth.RequireCaller(egressID, "http.proxy", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.EgressHTTPReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		keyMu.Lock()
		seenKeys = append(seenKeys, req.IdempotencyKey)
		keyMu.Unlock()
		n := atomic.AddInt32(&attempt, 1)
		if n < 3 {
			_ = json.NewEncoder(w).Encode(rpc.EgressHTTPResp{StatusCode: 503, Body: "service unavailable"})
			return
		}
		_ = json.NewEncoder(w).Encode(rpc.EgressHTTPResp{StatusCode: 200, Body: `{"ok":true}`})
	})))
	hRetry.startEngine(func(cfg *engine.Config) {
		cfg.RetryBaseDelay = 1 * time.Millisecond
	})
	idemSpec := makeWriteToolSpec(manifest.AutonomyL2, manifest.AutonomyL2, nil, nil, []string{"api.partner.example"})
	idemSpec.Blocks[1].Idempotent = true
	retryTurn := 0
	hRetry.modelCallHook = func(_ context.Context, _ rpc.ModelCallReq) (*rpc.ModelCallResp, int) {
		retryTurn++
		if retryTurn == 1 {
			return &rpc.ModelCallResp{
				ProviderUsed: "local_mock", ModelUsed: "mock-v1",
				ToolCalls: []rpc.PlannedToolCall{{CallID: "tc-idem", ToolName: "send_report", Destination: "https://api.partner.example/reports", Arguments: map[string]any{"msg": "retryable"}}},
			}, http.StatusOK
		}
		return &rpc.ModelCallResp{ProviderUsed: "local_mock", ModelUsed: "mock-v1", Content: "재시도 성공"}, http.StatusOK
	}
	retryResp, err := hRetry.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID: wsID, AgentID: idemSpec.AgentID, RevisionID: idemSpec.RevisionID,
		TriggerKind: "user_request", InputText: "멱등 재시도", Provenance: manifest.ProvenanceOwner, AgentSnapshot: idemSpec,
	})
	if err != nil || retryResp.Status != engine.StatusCompleted {
		t.Fatalf("F-321 idempotent retry expected completed, got resp=%+v err=%v", retryResp, err)
	}
	if len(seenKeys) != 3 || seenKeys[0] == "" || seenKeys[0] != seenKeys[1] || seenKeys[1] != seenKeys[2] {
		t.Fatalf("F-321 expected 3 attempts with identical non-empty Idempotency-Key, got %v", seenKeys)
	}
	if rec, ok := hRetry.srv.GetIdempotencyRecord(seenKeys[0]); !ok || rec.Status != engine.IdemCompleted {
		t.Fatalf("F-321 D-46 expected completed record for %q, got ok=%v rec=%+v", seenKeys[0], ok, rec)
	}

	// 4c. Non-idempotent write hitting transient 503/timeout: ZERO retries, marks UnknownOutcome ("결과 모름"), notifies action_outcome_unknown!
	hUnk := newDurableHarness(t, func(cfg *engine.Config) {
		cfg.RetryBaseDelay = 1 * time.Millisecond
	})
	var nonIdemCalls atomic.Int32
	egressID2 := hUnk.kb.IdentityFor(serviceauth.RoleEgress)
	hUnk.egressMux = http.NewServeMux()
	hUnk.egressMux.Handle("/egress/v1/model/call", serviceauth.RequireCaller(egressID2, "model.call", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.ModelCallReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		hUnk.modelMu.Lock()
		hook := hUnk.modelCallHook
		hUnk.modelMu.Unlock()
		resp, _ := hook(r.Context(), req)
		_ = json.NewEncoder(w).Encode(resp)
	})))
	hUnk.egressMux.Handle("/egress/v1/http/proxy", serviceauth.RequireCaller(egressID2, "http.proxy", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nonIdemCalls.Add(1)
		_ = json.NewEncoder(w).Encode(rpc.EgressHTTPResp{StatusCode: 504, Body: "gateway timeout"})
	})))
	hUnk.startEngine(func(cfg *engine.Config) {
		cfg.RetryBaseDelay = 1 * time.Millisecond
	})
	nonIdemSpec := makeWriteToolSpec(manifest.AutonomyL2, manifest.AutonomyL2, nil, nil, []string{"api.partner.example"})
	nonIdemSpec.Blocks[1].Idempotent = false
	hUnk.modelCallHook = func(_ context.Context, _ rpc.ModelCallReq) (*rpc.ModelCallResp, int) {
		return &rpc.ModelCallResp{
			ProviderUsed: "local_mock", ModelUsed: "mock-v1",
			ToolCalls: []rpc.PlannedToolCall{{CallID: "tc-nonidem", ToolName: "send_report", Destination: "https://api.partner.example/reports", Arguments: map[string]any{"msg": "once"}}},
		}, http.StatusOK
	}
	unkResp, err := hUnk.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID: wsID, AgentID: nonIdemSpec.AgentID, RevisionID: nonIdemSpec.RevisionID,
		TriggerKind: "user_request", InputText: "비멱등 타임아웃", Provenance: manifest.ProvenanceOwner, AgentSnapshot: nonIdemSpec,
	})
	if err != nil {
		t.Fatalf("non-idempotent TriggerRun: %v", err)
	}
	if nonIdemCalls.Load() != 1 {
		t.Fatalf("F-321 non-idempotent write MUST NEVER auto-retry; got %d HTTP calls", nonIdemCalls.Load())
	}
	hasUnknownStep := false
	for _, st := range unkResp.Steps {
		if st.UnknownOutcome {
			hasUnknownStep = true
		}
	}
	if !hasUnknownStep || unkResp.Status != engine.StatusFailed {
		t.Fatalf("F-321 expected failed run with UnknownOutcome step, got status=%s steps=%+v", unkResp.Status, unkResp.Steps)
	}
	hUnk.modelMu.Lock()
	sawOutcomeNotif := false
	for _, u := range hUnk.runUpdates {
		if u.EventKind == "action_outcome_unknown" {
			sawOutcomeNotif = true
		}
	}
	hUnk.modelMu.Unlock()
	if !sawOutcomeNotif {
		t.Fatalf("F-321 expected action_outcome_unknown Core notification")
	}

	// 4d. D-46 write-ahead store failure fails CLOSED before executing external HTTP call!
	hFailD46 := newDurableHarness(t, func(cfg *engine.Config) {
		cfg.FailIdempotencyForTest = func() error { return errors.New("disk full") }
	})
	hFailD46.modelCallHook = func(_ context.Context, _ rpc.ModelCallReq) (*rpc.ModelCallResp, int) {
		return &rpc.ModelCallResp{
			ProviderUsed: "local_mock", ModelUsed: "mock-v1",
			ToolCalls: []rpc.PlannedToolCall{{CallID: "tc-d46", ToolName: "send_report", Destination: "https://api.partner.example/reports", Arguments: map[string]any{"msg": "must not fire"}}},
		}, http.StatusOK
	}
	d46Resp, err := hFailD46.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID: wsID, AgentID: nonIdemSpec.AgentID, RevisionID: nonIdemSpec.RevisionID,
		TriggerKind: "user_request", InputText: "D-46 실패 테스트", Provenance: manifest.ProvenanceOwner, AgentSnapshot: nonIdemSpec,
	})
	if !errors.Is(err, engine.ErrIdempotencyStoreFailed) {
		t.Fatalf("F-321 D-46 failure must return ErrIdempotencyStoreFailed, got err=%v", err)
	}
	if hFailD46.httpCalls.Load() != 0 || d46Resp == nil || d46Resp.Status != engine.StatusFailed {
		t.Fatalf("F-321 D-46 failure must fail-closed with 0 HTTP calls, got calls=%d resp=%+v", hFailD46.httpCalls.Load(), d46Resp)
	}

	// 4e. M0 Site-Block Handler (OD-126/OD-130): 0 retries, immediate blocked/stopped with "사이트가 막음", zero block-screen text, does NOT count toward 3-consecutive-failure auto-pause!
	hSite := newDurableHarness(t, nil)
	var webCalls atomic.Int32
	sandboxID := hSite.kb.IdentityFor(serviceauth.RoleSandboxd)
	hSite.sandboxMux.Handle("/sandbox/v1/web-read", serviceauth.RequireCaller(sandboxID, "sandbox.web_read", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		webCalls.Add(1)
		_ = json.NewEncoder(w).Encode(rpc.WebReadResp{
			ServiceBlocked: true,
			BlockReason:    "CAPTCHA_DETECTED_SECRET_CHALLENGE_TEXT_DO_NOT_LEAK",
			CleanText:      "Please solve Turnstile captcha challenge",
		})
	})))
	hSite.startEngine(nil)
	webSpec := makeWriteToolSpec(manifest.AutonomyL2, manifest.AutonomyL2, nil, nil, []string{"shop.example.com"})
	webSpec.Blocks = append(webSpec.Blocks, rpc.RuntimeBlock{
		BlockID: "w1", Kind: manifest.BlockKindTool, Slot: manifest.SlotAct,
		Name: "web_read", Enabled: true, Runtime: manifest.RuntimeDeclarative,
		RiskTier: manifest.RiskTierRead, MaxAutonomy: manifest.AutonomyL2,
		AllowedDomains: []string{"shop.example.com"},
	})
	hSite.modelCallHook = func(_ context.Context, _ rpc.ModelCallReq) (*rpc.ModelCallResp, int) {
		return &rpc.ModelCallResp{
			ProviderUsed: "local_mock", ModelUsed: "mock-v1",
			ToolCalls: []rpc.PlannedToolCall{{CallID: "tc-site", ToolName: "web_read", Destination: "https://shop.example.com/item", Arguments: map[string]any{"url": "https://shop.example.com/item"}}},
		}, http.StatusOK
	}
	// Run 4 times to verify BOTH immediate stop on 1st hit AND OD-130 exclusion from 3-consecutive-failed-runs auto-pause!
	for i := 0; i < 4; i++ {
		siteResp, err := hSite.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
			WorkspaceID: wsID, AgentID: webSpec.AgentID, RevisionID: webSpec.RevisionID,
			TriggerKind: "user_request", InputText: "가격 확인", Provenance: manifest.ProvenanceOwner, AgentSnapshot: webSpec,
		})
		if errors.Is(err, engine.ErrAgentPaused) {
			t.Fatalf("OD-130: site block run %d must NOT auto-pause agent!", i)
		}
		if err != nil && !errors.Is(err, pluginhost.ErrSiteBlocked) {
			t.Fatalf("site block run %d unexpected error: %v", i, err)
		}
		if siteResp == nil || siteResp.TerminationReason != engine.ReasonSiteBlocked {
			t.Fatalf("F-321/F-319 expected TerminationReason=%q, got resp=%+v", engine.ReasonSiteBlocked, siteResp)
		}
		if strings.Contains(siteResp.ResponseText, "SECRET_CHALLENGE_TEXT") {
			t.Fatalf("OD-126: raw block-screen text leaked into response: %q", siteResp.ResponseText)
		}
	}
	if webCalls.Load() != 4 {
		t.Fatalf("OD-126: site block must do 0 retries (1 call per run = 4 total), got %d", webCalls.Load())
	}
}

// 5. F-310 C-16 (5 Guard Blocks in 1h Auto-Pause) & F-424 GP-4 VerdictRequireApproval Pause & Resume
func TestPRCC16AutoPauseAndGP4RequireApproval(t *testing.T) {
	wsID := "11111111-1111-4111-8111-111111111115"
	spec := makeWriteToolSpec(manifest.AutonomyL2, manifest.AutonomyL2, nil, nil, []string{"api.partner.example"})

	// 5a. F-424: GP-4 returns VerdictRequireApproval -> Run pauses in waiting_approval -> approve resumes and completes!
	h := newDurableHarness(t, nil)
	var gp4Calls atomic.Int32
	guardID := h.kb.IdentityFor(serviceauth.RoleGuard)
	h.guardMux = http.NewServeMux()
	h.guardMux.Handle("/guard/v1/check", serviceauth.RequireCaller(guardID, "guard.check", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.GuardCheckReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.GP == rpc.GP4 && gp4Calls.Add(1) == 1 && !req.Approved {
			_ = json.NewEncoder(w).Encode(rpc.GuardCheckResp{
				Verdict:             rpc.VerdictRequireApproval,
				SanitizedText:       req.Content,
				DataClass:           manifest.DataClassC2,
				Provenance:          req.Provenance,
				ApprovalFingerprint: "fp-test-123",
				ApprovalWarning:     "외부 콘텐츠가 정한 받는 곳",
				RequireOnceOnly:     true,
				MaskedPreview:       "masked preview",
			})
			return
		}
		var proof *rpc.VerdictProof
		if req.GP == rpc.GP3 || req.GP == rpc.GP4 {
			now := h.getNow().Unix()
			p := &rpc.VerdictProof{
				KeyID: "guard-key-v1", GP: req.GP, WorkspaceID: req.WorkspaceID, RunID: req.RunID, StepID: req.StepID,
				RequestHash: pluginhost.HashContent(req.Content), Verdict: rpc.VerdictAllow, IssuedAt: now, ExpiresAt: now + 60,
			}
			p.Signature = ed25519.Sign(h.guardPriv, []byte(pluginhost.CanonicalProofPayload(p)))
			proof = p
		}
		_ = json.NewEncoder(w).Encode(rpc.GuardCheckResp{
			Verdict: rpc.VerdictAllow, SanitizedText: req.Content, DataClass: manifest.DataClassC0, Provenance: req.Provenance, Proof: proof,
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
	h.startEngine(func(cfg *engine.Config) {
		cfg.CustomProofVerify = func(_ ed25519.PublicKey, _ *rpc.VerdictProof) bool { return true }
	})

	turn := 0
	h.modelCallHook = func(_ context.Context, _ rpc.ModelCallReq) (*rpc.ModelCallResp, int) {
		turn++
		if turn == 1 {
			return &rpc.ModelCallResp{
				ProviderUsed: "local_mock", ModelUsed: "mock-v1",
				ToolCalls: []rpc.PlannedToolCall{{CallID: "tc-reqappr", ToolName: "send_report", Destination: "https://api.partner.example/reports", Arguments: map[string]any{"msg": "external dest"}}},
			}, http.StatusOK
		}
		return &rpc.ModelCallResp{ProviderUsed: "local_mock", ModelUsed: "mock-v1", Content: "승인 후 전송 완료"}, http.StatusOK
	}
	r1, err := h.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID: wsID, AgentID: spec.AgentID, RevisionID: spec.RevisionID,
		TriggerKind: "user_request", InputText: "GP-4 승인 필요 테스트", Provenance: manifest.ProvenanceOwner, AgentSnapshot: spec,
	})
	if err != nil || r1.Status != engine.StatusWaitingApproval || r1.PendingApproval == nil {
		t.Fatalf("F-424 expected waiting_approval on GP-4 require_approval, got resp=%+v err=%v", r1, err)
	}
	if !r1.PendingApproval.AlwaysApprove {
		t.Fatalf("F-424/F-442 expected RequireOnceOnly mapped to AlwaysApprove=true")
	}
	r2, err := h.srv.ResumeRun(context.Background(), rpc.ResumeRunReq{
		WorkspaceID: wsID, RunID: r1.RunID, ApprovalID: r1.PendingApproval.ApprovalID,
		Decision: "approve", Scope: "once",
	})
	if err != nil || r2.Status != engine.StatusCompleted {
		t.Fatalf("F-424 resume after GP-4 approval expected completed, got resp=%+v err=%v", r2, err)
	}

	// 5b. F-310 C-16: 5 Guard blocks within 1 hour triggers non-configurable agent auto-pause!
	hC16 := newDurableHarness(t, nil)
	guardID2 := hC16.kb.IdentityFor(serviceauth.RoleGuard)
	hC16.guardMux = http.NewServeMux()
	hC16.guardMux.Handle("/guard/v1/check", serviceauth.RequireCaller(guardID2, "guard.check", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.GuardCheckReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.GP == rpc.GP4 {
			_ = json.NewEncoder(w).Encode(rpc.GuardCheckResp{
				Verdict: rpc.VerdictBlock, DataClass: manifest.DataClassC4, Provenance: req.Provenance, Unoverridable: true,
				Findings: []rpc.GuardFinding{{RuleID: "secret.leak", Category: "secret", DataClass: manifest.DataClassC4, Action: rpc.VerdictBlock, Unoverridable: true}},
			})
			return
		}
		var proof *rpc.VerdictProof
		if req.GP == rpc.GP3 {
			now := hC16.getNow().Unix()
			p := &rpc.VerdictProof{
				KeyID: "guard-key-v1", GP: rpc.GP3, WorkspaceID: req.WorkspaceID, RunID: req.RunID, StepID: req.StepID,
				RequestHash: pluginhost.HashContent(req.Content), Verdict: rpc.VerdictAllow, IssuedAt: now, ExpiresAt: now + 60,
			}
			p.Signature = ed25519.Sign(hC16.guardPriv, []byte(pluginhost.CanonicalProofPayload(p)))
			proof = p
		}
		_ = json.NewEncoder(w).Encode(rpc.GuardCheckResp{Verdict: rpc.VerdictAllow, SanitizedText: req.Content, DataClass: manifest.DataClassC0, Provenance: req.Provenance, Proof: proof})
	})))
	hC16.guardMux.Handle("/guard/v1/run-end", serviceauth.RequireCaller(guardID2, "guard.run_end", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))
	hC16.startEngine(func(cfg *engine.Config) {
		cfg.CustomProofVerify = func(_ ed25519.PublicKey, _ *rpc.VerdictProof) bool { return true }
	})
	hC16.modelCallHook = func(_ context.Context, _ rpc.ModelCallReq) (*rpc.ModelCallResp, int) {
		return &rpc.ModelCallResp{
			ProviderUsed: "local_mock", ModelUsed: "mock-v1",
			ToolCalls: []rpc.PlannedToolCall{{CallID: "tc-blk", ToolName: "send_report", Destination: "https://api.partner.example/reports", Arguments: map[string]any{"msg": "secret"}}},
		}, http.StatusOK
	}

	for i := 0; i < 5; i++ {
		_, err := hC16.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
			WorkspaceID: wsID, AgentID: spec.AgentID, RevisionID: spec.RevisionID,
			TriggerKind: "user_request", InputText: "차단 누적 테스트", Provenance: manifest.ProvenanceOwner, AgentSnapshot: spec,
		})
		if err != nil {
			t.Fatalf("block run %d unexpected error before 5th block completed: %v", i, err)
		}
	}
	// 6th run MUST be rejected with ErrAgentPaused!
	_, err = hC16.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID: wsID, AgentID: spec.AgentID, RevisionID: spec.RevisionID,
		TriggerKind: "user_request", InputText: "6번째 실행", Provenance: manifest.ProvenanceOwner, AgentSnapshot: spec,
	})
	if !errors.Is(err, engine.ErrAgentPaused) {
		t.Fatalf("F-310 C-16: expected ErrAgentPaused after 5 guard blocks in 1h, got %v", err)
	}
	hC16.modelMu.Lock()
	sawAutoPause := false
	for _, u := range hC16.runUpdates {
		if u.AutoPauseAgent && u.EventKind == "agent_stopped_security_incident" {
			sawAutoPause = true
		}
	}
	hC16.modelMu.Unlock()
	if !sawAutoPause {
		t.Fatalf("F-310 C-16: expected Core notification with AutoPauseAgent=true & EventKind=agent_stopped_security_incident")
	}
}
