// SPDX-License-Identifier: AGPL-3.0-only
package core_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/roles/core"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

// TestPRCScheduleTriggerTimezoneDedupeOverlapAndLateSkip verifies F-302 end-to-end.
func TestPRCScheduleTriggerTimezoneDedupeOverlapAndLateSkip(t *testing.T) {
	kb, _ := serviceauth.GenerateDevKeyBundle()
	var clkMu sync.Mutex
	// Start at 2026-12-15 08:59:00 Asia/Seoul (= 2026-12-14 23:59:00 UTC)
	seoulLoc, err := time.LoadLocation("Asia/Seoul")
	if err != nil {
		t.Fatalf("LoadLocation Asia/Seoul: %v", err)
	}
	now := time.Date(2026, 12, 15, 8, 59, 0, 0, seoulLoc).UTC()
	clock := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return now
	}
	setClock := func(ts time.Time) {
		clkMu.Lock()
		now = ts.UTC()
		clkMu.Unlock()
	}

	var engineRuns atomic.Int32
	var forceEngineStatus atomic.Value
	forceEngineStatus.Store("completed")

	engID := kb.IdentityFor(serviceauth.RoleEngine)
	engMux := http.NewServeMux()
	engMux.Handle("/engine/v1/run/trigger", serviceauth.RequireCaller(engID, "run.trigger", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.TriggerRunReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		n := engineRuns.Add(1)
		status, _ := forceEngineStatus.Load().(string)
		_ = json.NewEncoder(w).Encode(rpc.TriggerRunResp{
			RunID:        fmt.Sprintf("run-sched-%d", n),
			Status:       status,
			ResponseText: "예약 실행 결과",
		})
	})))
	engMux.Handle("/engine/v1/run/emergency-stop", serviceauth.RequireCaller(engID, "run.emergency_stop", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(rpc.EmergencyStopResp{StoppedRuns: 1})
	})))

	coreID := kb.IdentityFor(serviceauth.RoleCore)
	engClient := serviceauth.NewInProcessClient(coreID, serviceauth.RoleEngine, "http://engine.local", roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		engMux.ServeHTTP(rec, req)
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	}), 5*time.Second)

	srv, err := core.NewServer(core.Config{
		Identity:     coreID,
		EngineClient: engClient,
		DataDir:      t.TempDir(),
		Clock:        clock,
	})
	if err != nil {
		t.Fatalf("core.NewServer: %v", err)
	}
	defer func() { _ = srv.Close(context.Background()) }()

	cli := &apiClient{t: t, handler: srv.Handler()}
	rec := cli.do(http.MethodPost, "/api/v1/setup", map[string]any{
		"email": "owner@duckduck.local", "password": "StrongPass!2026", "display_name": "Owner", "workspace_name": "ScheduleWS", "preview_ack": true,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("setup: %d %s", rec.Code, rec.Body.String())
	}
	rec = cli.do(http.MethodPost, "/api/v1/agents", map[string]any{"name": "MorningBot", "template_id": "blank"}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create agent: %d", rec.Code)
	}
	var ag core.Agent
	decodeBody(t, rec, &ag)
	cli.do(http.MethodPatch, "/api/v1/agents/"+ag.ID, map[string]any{"state": "active"}, nil)

	// 1. TC-302-4: Reject <5 minute schedule expressions (including burst "0,2 * * * *")!
	for _, badCron := range []string{"* * * * *", "*/2 * * * *", "0,2 * * * *"} {
		r := cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/triggers", map[string]any{
			"kind": "schedule", "cron_expr": badCron, "timezone": "Asia/Seoul",
		}, nil)
		if r.Code != http.StatusBadRequest {
			t.Fatalf("F-302 expected 400 for sub-5m cron %q, got %d: %s", badCron, r.Code, r.Body.String())
		}
	}

	// 2. Reject invalid IANA timezone!
	rBadTZ := cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/triggers", map[string]any{
		"kind": "schedule", "cron_expr": "0 9 * * *", "timezone": "Mars/Olympus",
	}, nil)
	if rBadTZ.Code != http.StatusBadRequest {
		t.Fatalf("F-302 expected 400 for invalid timezone, got %d", rBadTZ.Code)
	}

	// 3. Create valid Asia/Seoul 09:00 daily schedule trigger -> verify 3 NextFireTimes populated!
	rOK := cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/triggers", map[string]any{
		"kind": "schedule", "name": "서울 오전 9시 브리핑", "cron_expr": "0 9 * * *", "timezone": "Asia/Seoul", "prompt": "오늘 브리핑",
	}, nil)
	if rOK.Code != http.StatusCreated {
		t.Fatalf("F-302 create schedule: %d %s", rOK.Code, rOK.Body.String())
	}
	var created struct {
		Trigger core.AgentTrigger `json:"trigger"`
	}
	decodeBody(t, rOK, &created)
	if len(created.Trigger.NextFireTimes) != 3 || created.Trigger.Timezone != "Asia/Seoul" {
		t.Fatalf("F-302 expected 3 NextFireTimes & Timezone=Asia/Seoul, got %+v", created.Trigger)
	}

	// 4. Advance clock to 09:00 Asia/Seoul -> fires ONCE; re-evaluating same minute dedupes cleanly!
	setClock(time.Date(2026, 12, 15, 9, 0, 5, 0, seoulLoc))
	if fired := srv.EvaluateDueScheduleTriggers(context.Background()); fired != 1 {
		t.Fatalf("F-302 expected 1 fire at 09:00 Asia/Seoul, got %d", fired)
	}
	if firedDup := srv.EvaluateDueScheduleTriggers(context.Background()); firedDup != 0 {
		t.Fatalf("F-302 AC-302-3 dedupe: expected 0 duplicate fires, got %d", firedDup)
	}

	// 5. Overdue >30m late skip: jump to next day 10:00 Asia/Seoul (60m late for 09:00) -> 0 fires + intake log "늦어서 하지 않음"!
	setClock(time.Date(2026, 12, 16, 10, 0, 0, 0, seoulLoc))
	if firedLate := srv.EvaluateDueScheduleTriggers(context.Background()); firedLate != 0 {
		t.Fatalf("F-302 >30m late must skip firing, got %d", firedLate)
	}
	cli.do(http.MethodPost, "/api/v1/auth/login", map[string]any{"email": "owner@duckduck.local", "password": "StrongPass!2026"}, nil)
	recLogs := cli.do(http.MethodGet, "/api/v1/agents/"+ag.ID+"/intake-logs", nil, nil)
	if !strings.Contains(recLogs.Body.String(), "늦어서 하지 않음") {
		t.Fatalf("F-302 expected late-skip intake reason '늦어서 하지 않음', got %s", recLogs.Body.String())
	}

	// 6. Overlap guard: if previous Run stays "running", next schedule tick MUST skip!
	forceEngineStatus.Store("running")
	setClock(time.Date(2026, 12, 17, 9, 0, 0, 0, seoulLoc))
	if fired := srv.EvaluateDueScheduleTriggers(context.Background()); fired != 1 {
		t.Fatalf("expected 1 running fire on Dec 17, got %d", fired)
	}
	setClock(time.Date(2026, 12, 18, 9, 0, 0, 0, seoulLoc))
	if firedOverlap := srv.EvaluateDueScheduleTriggers(context.Background()); firedOverlap != 0 {
		t.Fatalf("F-302 overlap guard must skip while previous run is active, got %d", firedOverlap)
	}

	// 7. Complete the active run via internal run update, then trigger 3 consecutive failed schedule runs -> agent auto-pauses ("stopped")!
	forceEngineStatus.Store("failed")
	engCaller := serviceauth.NewInProcessClient(engID, serviceauth.RoleCore, "http://core.local", roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		srv.InternalHandler().ServeHTTP(rec, req)
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	}), 5*time.Second)
	var updResp rpc.RunUpdateNotifyResp
	if err := engCaller.PostJSON(context.Background(), "/internal/v1/run/update", "run.update", rpc.RunUpdateNotifyReq{
		WorkspaceID: ag.WorkspaceID,
		AgentID:     ag.ID,
		Run:         &rpc.TriggerRunResp{RunID: fmt.Sprintf("run-sched-%d", engineRuns.Load()), Status: "completed", ResponseText: "done"},
	}, &updResp); err != nil {
		t.Fatalf("internal run update: %v", err)
	}

	for day := 19; day <= 21; day++ {
		setClock(time.Date(2026, 12, day, 9, 0, 0, 0, seoulLoc))
		srv.EvaluateDueScheduleTriggers(context.Background())
	}
	cli.do(http.MethodPost, "/api/v1/auth/login", map[string]any{"email": "owner@duckduck.local", "password": "StrongPass!2026"}, nil)
	recAg := cli.do(http.MethodGet, "/api/v1/agents/"+ag.ID, nil, nil)
	var afterAg core.Agent
	decodeBody(t, recAg, &afterAg)
	if afterAg.State != "stopped" {
		t.Fatalf("F-302/F-319: expected agent auto-paused to 'stopped' after 3 consecutive failed schedule runs, got %q", afterAg.State)
	}
}

// TestPRCConditionWatchCapsEdgeTriggerSiteBlockAndResumeCarryover verifies F-304 end-to-end.
func TestPRCConditionWatchCapsEdgeTriggerSiteBlockAndResumeCarryover(t *testing.T) {
	kb, _ := serviceauth.GenerateDevKeyBundle()
	var clkMu sync.Mutex
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clkMu.Lock()
		now = now.Add(d)
		clkMu.Unlock()
	}

	var fetchMu sync.Mutex
	fetchResult := core.WatchCheckResult{CleanText: "현재 가격: 50000원"}
	var fetchCount atomic.Int32

	srv, err := core.NewServer(core.Config{
		Identity: kb.IdentityFor(serviceauth.RoleCore),
		DataDir:  t.TempDir(),
		Clock:    clock,
		WatchFetcher: func(_ context.Context, _, _ string, _ []string) core.WatchCheckResult {
			fetchCount.Add(1)
			fetchMu.Lock()
			defer fetchMu.Unlock()
			return fetchResult
		},
	})
	if err != nil {
		t.Fatalf("core.NewServer: %v", err)
	}
	defer func() { _ = srv.Close(context.Background()) }()

	cli := &apiClient{t: t, handler: srv.Handler()}
	rec := cli.do(http.MethodPost, "/api/v1/setup", map[string]any{
		"email": "owner@duckduck.local", "password": "StrongPass!2026", "display_name": "Owner", "workspace_name": "WatchWS", "preview_ack": true,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("setup: %d", rec.Code)
	}
	rec = cli.do(http.MethodPost, "/api/v1/agents", map[string]any{"name": "PriceWatcher", "template_id": "blank"}, nil)
	var ag core.Agent
	decodeBody(t, rec, &ag)
	cli.do(http.MethodPatch, "/api/v1/agents/"+ag.ID, map[string]any{"state": "active"}, nil)

	// 1. Refuse missing caps (unlimited), <5m interval, >90d duration, >30,000 KRW cost, and M0 logged-in browser (OD-112)!
	invalidPayloads := []map[string]any{
		{"kind": "condition_watch", "watch_target": "https://shop.example/p/1", "condition_expr": "lt:40000", "check_interval_secs": 300, "max_duration_secs": 0, "max_cost_krw": 1000},
		{"kind": "condition_watch", "watch_target": "https://shop.example/p/1", "condition_expr": "lt:40000", "check_interval_secs": 60, "max_duration_secs": 3600, "max_cost_krw": 1000},
		{"kind": "condition_watch", "watch_target": "https://shop.example/p/1", "condition_expr": "lt:40000", "check_interval_secs": 300, "max_duration_secs": 91 * 86400, "max_cost_krw": 1000},
		{"kind": "condition_watch", "watch_target": "https://shop.example/p/1", "condition_expr": "lt:40000", "check_interval_secs": 300, "max_duration_secs": 3600, "max_cost_krw": 50000},
		{"kind": "condition_watch", "watch_target": "https://shop.example/p/1", "condition_expr": "lt:40000", "check_interval_secs": 300, "max_duration_secs": 3600, "max_cost_krw": 1000, "require_logged_in_browser": true},
	}
	for i, pl := range invalidPayloads {
		r := cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/triggers", pl, nil)
		if r.Code != http.StatusBadRequest {
			t.Fatalf("F-304 case %d expected 400, got %d: %s", i, r.Code, r.Body.String())
		}
	}

	// 2. Create valid condition_watch trigger (lt:40000, 5m interval, 1h max duration, 15 KRW max cost)
	rCreate := cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/triggers", map[string]any{
		"kind":                "condition_watch",
		"name":                "4만원 미만 감시",
		"watch_target":        "https://shop.example/p/1",
		"condition_expr":      "lt:40000",
		"check_interval_secs": 300,
		"max_duration_secs":   3600,
		"max_cost_krw":        100,
	}, nil)
	if rCreate.Code != http.StatusCreated {
		t.Fatalf("F-304 create watch: %d %s", rCreate.Code, rCreate.Body.String())
	}
	var created struct {
		Trigger core.AgentTrigger `json:"trigger"`
	}
	decodeBody(t, rCreate, &created)
	tid := created.Trigger.ID

	// 3. Edge-triggered evaluation (false -> true ONLY!):
	// Poll 1: 50000 (false) -> 0 runs
	if got := srv.EvaluateDueConditionWatches(context.Background()); got != 0 {
		t.Fatalf("poll 1 (false) expected 0 runs, got %d", got)
	}
	// Poll 2 (+6m): 35000 (false -> true) -> 1 run!
	advance(6 * time.Minute)
	fetchMu.Lock()
	fetchResult = core.WatchCheckResult{CleanText: "현재 가격: 35,000원"}
	fetchMu.Unlock()
	if got := srv.EvaluateDueConditionWatches(context.Background()); got != 1 {
		t.Fatalf("F-304 poll 2 (false->true) expected 1 run, got %d", got)
	}
	// Poll 3 (+6m): still 34000 (true -> true) -> MUST NOT fire duplicate run!
	advance(6 * time.Minute)
	fetchMu.Lock()
	fetchResult = core.WatchCheckResult{CleanText: "현재 가격: 34,000원"}
	fetchMu.Unlock()
	if got := srv.EvaluateDueConditionWatches(context.Background()); got != 0 {
		t.Fatalf("F-304 AC-304-4 edge trigger: continuous true must NOT re-trigger, got %d", got)
	}

	// 4. Pause & Resume MUST carry over remaining duration & cost (NEVER reset used caps, TC-304-11)!
	rPause := cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/triggers/"+tid+"/pause", nil, nil)
	if rPause.Code != http.StatusOK {
		t.Fatalf("pause watch: %d %s", rPause.Code, rPause.Body.String())
	}
	var paused struct {
		Trigger core.AgentTrigger `json:"trigger"`
	}
	decodeBody(t, rPause, &paused)
	if paused.Trigger.Enabled || paused.Trigger.UsedDurationSecs < 700 || paused.Trigger.UsedCostKRW <= 0 {
		t.Fatalf("F-304 pause should preserve elapsed duration & cost, got %+v", paused.Trigger)
	}

	// Resume carries over used duration & cost!
	advance(10 * time.Minute) // paused wall time MUST NOT count while stopped
	cli.do(http.MethodPost, "/api/v1/auth/login", map[string]any{"email": "owner@duckduck.local", "password": "StrongPass!2026"}, nil)
	rResume := cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/triggers/"+tid+"/resume", nil, nil)
	if rResume.Code != http.StatusOK {
		t.Fatalf("resume watch: %d %s", rResume.Code, rResume.Body.String())
	}
	var resumed struct {
		Trigger core.AgentTrigger `json:"trigger"`
	}
	decodeBody(t, rResume, &resumed)
	if !resumed.Trigger.Enabled || resumed.Trigger.UsedDurationSecs != paused.Trigger.UsedDurationSecs || resumed.Trigger.UsedCostKRW != paused.Trigger.UsedCostKRW {
		t.Fatalf("F-304 TC-304-11 resume must carry over used caps unchanged, got %+v vs paused %+v", resumed.Trigger, paused.Trigger)
	}

	// 5. Immediate stop on 1st site automation block (0 retries, zero block-screen text, OD-126 / TC-304-9)!
	advance(6 * time.Minute)
	beforeFetches := fetchCount.Load()
	fetchMu.Lock()
	fetchResult = core.WatchCheckResult{ServiceBlocked: true, BlockReason: "Cloudflare Turnstile CAPTCHA SECRET_TEXT_999"}
	fetchMu.Unlock()
	srv.EvaluateDueConditionWatches(context.Background())
	if fetchCount.Load()-beforeFetches != 1 {
		t.Fatalf("F-304 site block must stop on 1st hit with 0 retries, fetches=%d", fetchCount.Load()-beforeFetches)
	}
	rList := cli.do(http.MethodGet, "/api/v1/agents/"+ag.ID+"/triggers", nil, nil)
	if !strings.Contains(rList.Body.String(), `"stop_reason":"site_blocked"`) || strings.Contains(rList.Body.String(), "SECRET_TEXT_999") {
		t.Fatalf("F-304 expected site_blocked stop_reason without raw block text, got %s", rList.Body.String())
	}

	// 6. 3 consecutive check failures stop watch trigger cleanly (TC-304-3) + cap exhaustion refuses resume (TC-304-12)!
	rCreate2 := cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/triggers", map[string]any{
		"kind": "condition_watch", "name": "실패 테스트", "watch_target": "https://shop.example/p/2",
		"condition_expr": "contains:할인", "check_interval_secs": 300, "max_duration_secs": 3600, "max_cost_krw": 15,
	}, nil)
	var created2 struct {
		Trigger core.AgentTrigger `json:"trigger"`
	}
	decodeBody(t, rCreate2, &created2)
	tid2 := created2.Trigger.ID

	fetchMu.Lock()
	fetchResult = core.WatchCheckResult{Err: errors.New("connection refused")}
	fetchMu.Unlock()
	for i := 0; i < 3; i++ {
		advance(6 * time.Minute)
		srv.EvaluateDueConditionWatches(context.Background())
	}
	cli.do(http.MethodPost, "/api/v1/auth/login", map[string]any{"email": "owner@duckduck.local", "password": "StrongPass!2026"}, nil)
	// After 3 checks * 5 KRW = 15 KRW (max_cost_krw exhausted AND 3 consecutive failures), resume MUST be rejected!
	rResumeFail := cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/triggers/"+tid2+"/resume", nil, nil)
	if rResumeFail.Code != http.StatusConflict {
		t.Fatalf("F-304 TC-304-12 exhausted watch cap resume expected 409 Conflict, got %d: %s", rResumeFail.Code, rResumeFail.Body.String())
	}
}

// TestPRCGP8WebhookSanitizationAndGuardEventMetadata verifies F-438 (webhook GP-8 input sanitization)
// and F-421 (enriched guard event metadata in Core).
func TestPRCGP8WebhookSanitizationAndGuardEventMetadata(t *testing.T) {
	kb, _ := serviceauth.GenerateDevKeyBundle()
	guardID := kb.IdentityFor(serviceauth.RoleGuard)
	guardMux := http.NewServeMux()
	var sawGP8Webhook atomic.Bool
	guardMux.Handle("/guard/v1/check", serviceauth.RequireCaller(guardID, "guard.check", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.GuardCheckReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.GP == rpc.GP8 && req.StorageTarget == "run_record" {
			sawGP8Webhook.Store(true)
			san := strings.ReplaceAll(req.Content, "900101-1234567", "[RRN_REDACTED]")
			san = strings.ReplaceAll(san, "{{PII_EMAIL_1}}", "[REDACTED]")
			_ = json.NewEncoder(w).Encode(rpc.GuardCheckResp{
				Verdict: rpc.VerdictMask, SanitizedText: san, DataClass: manifest.DataClassC3, Provenance: req.Provenance,
			})
			return
		}
		_ = json.NewEncoder(w).Encode(rpc.GuardCheckResp{
			Verdict: rpc.VerdictAllow, SanitizedText: req.Content, DataClass: manifest.DataClassC0, Provenance: req.Provenance,
		})
	})))
	var evAgentID atomic.Value
	guardMux.Handle("/guard/v1/events", serviceauth.RequireCaller(guardID, "guard.events", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agID, _ := evAgentID.Load().(string)
		_ = json.NewEncoder(w).Encode(rpc.GuardEventsResp{
			Events: []rpc.GuardEventSummary{{
				ID:          "gev-1",
				WorkspaceID: r.URL.Query().Get("workspace_id"),
				AgentID:     agID,
				RunID:       "run-1",
				GP:          rpc.GP4,
				Verdict:     rpc.VerdictBlock,
				RuleID:      "secret.api_key",
				Destination: "https://evil.example/leak",
				DataClass:   manifest.DataClassC4,
				Summary:     "secret blocked",
				OccurredAt:  time.Now().UTC(),
			}},
		})
	})))

	coreID := kb.IdentityFor(serviceauth.RoleCore)
	guardClient := serviceauth.NewInProcessClient(coreID, serviceauth.RoleGuard, "http://guard.local", roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		guardMux.ServeHTTP(rec, req)
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	}), 5*time.Second)

	srv, err := core.NewServer(core.Config{
		Identity:    coreID,
		GuardClient: guardClient,
		DataDir:     t.TempDir(),
	})
	if err != nil {
		t.Fatalf("core.NewServer: %v", err)
	}
	defer func() { _ = srv.Close(context.Background()) }()

	cli := &apiClient{t: t, handler: srv.Handler()}
	cli.do(http.MethodPost, "/api/v1/setup", map[string]any{
		"email": "owner@duckduck.local", "password": "StrongPass!2026", "display_name": "Owner", "workspace_name": "GP8WS", "preview_ack": true,
	}, nil)
	rec := cli.do(http.MethodPost, "/api/v1/agents", map[string]any{"name": "HookBot", "template_id": "blank"}, nil)
	var ag core.Agent
	decodeBody(t, rec, &ag)
	cli.do(http.MethodPatch, "/api/v1/agents/"+ag.ID, map[string]any{"state": "active"}, nil)
	evAgentID.Store(ag.ID)

	// 1. Verify Guard events in Core include enriched AgentID, AgentName, Rule, Destination (F-421)!
	recEv := cli.do(http.MethodGet, "/api/v1/security/overview", nil, nil)
	if recEv.Code != http.StatusOK {
		t.Fatalf("guard events: %d", recEv.Code)
	}
	evBody := recEv.Body.String()
	if !strings.Contains(evBody, `"agent_name":"HookBot"`) || !strings.Contains(evBody, `"rule":"secret.api_key"`) || !strings.Contains(evBody, `"destination":"https://evil.example/leak"`) {
		t.Fatalf("F-421 expected enriched guard event metadata, got: %s", evBody)
	}

	// 2. Create webhook trigger and fire signed payload containing raw RRN + {{PII_EMAIL_1}} -> GP-8 sanitizes stored Run!
	rWH := cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/triggers", map[string]any{
		"kind": "webhook", "name": "주문 웹훅",
	}, nil)
	if rWH.Code != http.StatusCreated {
		t.Fatalf("create webhook: %d %s", rWH.Code, rWH.Body.String())
	}
	var whResp struct {
		Trigger       core.AgentTrigger `json:"trigger"`
		WebhookSecret string            `json:"webhook_secret"`
	}
	decodeBody(t, rWH, &whResp)

	payload := []byte(`{"message":"고객 주민번호 900101-1234567 토큰 {{PII_EMAIL_1}}"}`)
	mac := hmac.New(sha256.New, []byte(whResp.WebhookSecret))
	mac.Write(payload)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	ts := fmt.Sprintf("%d", time.Now().UTC().Unix())

	req := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks/"+whResp.Trigger.ID, strings.NewReader(string(payload)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-DuckDuck-Signature", sig)
	req.Header.Set("X-DuckDuck-Timestamp", ts)
	req.Header.Set("X-DuckDuck-Event-ID", "evt-gp8-1")
	wRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(wRec, req)
	if wRec.Code != http.StatusAccepted {
		t.Fatalf("inbound webhook expected 202, got %d: %s", wRec.Code, wRec.Body.String())
	}

	// Wait briefly for async FIFO webhook worker to complete and store GP-8 sanitized Run.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if sawGP8Webhook.Load() {
			rRuns := cli.do(http.MethodGet, "/api/v1/runs", nil, nil)
			if strings.Contains(rRuns.Body.String(), "[RRN_REDACTED]") {
				if strings.Contains(rRuns.Body.String(), "900101-1234567") || strings.Contains(rRuns.Body.String(), "{{PII_EMAIL_1}}") {
					t.Fatalf("F-438: raw RRN or {{PII_...}} leaked into persisted Run record: %s", rRuns.Body.String())
				}
				return
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("F-438: timed out waiting for GP-8 sanitized webhook Run (sawGP8=%v)", sawGP8Webhook.Load())
}
