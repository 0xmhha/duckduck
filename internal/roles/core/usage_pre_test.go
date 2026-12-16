// SPDX-License-Identifier: AGPL-3.0-only
package core

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type usageFakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newUsageClock(t time.Time) *usageFakeClock {
	return &usageFakeClock{now: t.UTC()}
}

func (c *usageFakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *usageFakeClock) Set(t time.Time) {
	c.mu.Lock()
	c.now = t.UTC()
	c.mu.Unlock()
}

func (c *usageFakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func TestUsageAll19MetricsAndUnknownReject(t *testing.T) {
	clk := newUsageClock(time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC))
	um := NewUsageMeter(clk.Now)

	codes := AllMetricCodes()
	if len(codes) != 19 {
		t.Fatalf("expected closed 19-metric allowlist, got %d: %v", len(codes), codes)
	}
	if !sort.StringsAreSorted(codes) {
		t.Fatalf("AllMetricCodes must be sorted: %v", codes)
	}

	for _, code := range codes {
		if _, err := um.Record("ws-all", code, 2); err != nil {
			t.Fatalf("Record allowlisted metric %q failed: %v", code, err)
		}
	}
	totals := um.WorkspaceTotals("ws-all")
	for _, code := range codes {
		if totals[code] != 2 {
			t.Fatalf("metric %q expected total 2, got %d", code, totals[code])
		}
	}

	for _, bad := range []string{"", "prompt_text", "user_message", "custom_metric_1"} {
		if _, err := um.Record("ws-all", bad, 1); !errors.Is(err, ErrUnknownUsageMetric) {
			t.Fatalf("expected ErrUnknownUsageMetric for %q, got %v", bad, err)
		}
		if _, _, err := um.RecordEvent(UsageEvent{WorkspaceID: "ws-all", Metric: bad, Delta: 1}); !errors.Is(err, ErrUnknownUsageMetric) {
			t.Fatalf("RecordEvent expected ErrUnknownUsageMetric for %q, got %v", bad, err)
		}
	}
}

func TestUsageEventDeduplicationAndConcurrency(t *testing.T) {
	clk := newUsageClock(time.Date(2026, 6, 15, 9, 0, 0, 0, time.UTC))
	um := NewUsageMeter(clk.Now)

	ev := UsageEvent{
		EventID:     "evt-unique-001",
		WorkspaceID: "ws-dedupe",
		AgentID:     "ag-1",
		Metric:      "run_count",
		Delta:       1,
		OccurredAt:  clk.Now(),
	}

	var accepted, deduped atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, dup, err := um.RecordEvent(ev)
			if err != nil {
				t.Errorf("RecordEvent err: %v", err)
				return
			}
			if dup {
				deduped.Add(1)
			} else {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()

	if accepted.Load() != 1 || deduped.Load() != 7 {
		t.Fatalf("expected 1 accepted & 7 deduped, got accepted=%d deduped=%d", accepted.Load(), deduped.Load())
	}
	if got := um.WorkspaceTotals("ws-dedupe")["run_count"]; got != 1 {
		t.Fatalf("expected run_count=1 after concurrent dedupe, got %d", got)
	}

	// Deduplication survives ExportSnapshot -> JSON -> ImportSnapshot.
	raw, err := json.Marshal(um.ExportSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	var snap UsageSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}
	um2 := NewUsageMeter(clk.Now)
	um2.ImportSnapshot(snap)

	_, dup, err := um2.RecordEvent(ev)
	if err != nil || !dup {
		t.Fatalf("expected deduplicated=true after snapshot reload, got dup=%v err=%v", dup, err)
	}
	if got := um2.WorkspaceTotals("ws-dedupe")["run_count"]; got != 1 {
		t.Fatalf("expected run_count=1 after reload dedupe, got %d", got)
	}
}

func TestUsageDailyMonthlyBoundaryAndTestRunQuota(t *testing.T) {
	// Clock is already in July 2026, while a late-arriving event occurred on June 30, 2026 23:59:55Z.
	clk := newUsageClock(time.Date(2026, 7, 1, 0, 0, 10, 0, time.UTC))
	um := NewUsageMeter(clk.Now)

	if err := um.SetWorkspaceLimits("ws-bound", UsageLimits{
		MonthlyRunCap: 5,
		DailyRunCap:   3,
	}, false); err != nil {
		t.Fatal(err)
	}

	// Late June event lands strictly in 2026-06-30 / 2026-06 (TC-822-1).
	juneTime := time.Date(2026, 6, 30, 23, 59, 55, 0, time.UTC)
	if _, dup, err := um.RecordEvent(UsageEvent{
		EventID:     "ev-june-1",
		WorkspaceID: "ws-bound",
		AgentID:     "ag-a",
		Metric:      "run_count",
		Delta:       2,
		OccurredAt:  juneTime,
	}); err != nil || dup {
		t.Fatalf("june event failed: dup=%v err=%v", dup, err)
	}

	if got := um.WorkspaceDailyTotals("ws-bound", "2026-06-30")["run_count"]; got != 2 {
		t.Fatalf("expected 2026-06-30 run_count=2, got %d", got)
	}
	if got := um.WorkspaceMonthlyTotals("ws-bound", "2026-06")["run_count"]; got != 2 {
		t.Fatalf("expected 2026-06 run_count=2, got %d", got)
	}
	if got := um.WorkspaceMonthlyTotals("ws-bound", "2026-07")["run_count"]; got != 0 {
		t.Fatalf("expected 2026-07 run_count=0, got %d", got)
	}

	// Test runs in July count inside the SAME workspace quota (TC-822-8) and also populate TestTotals!
	for i := 0; i < 3; i++ {
		v, dup, err := um.RecordEvent(UsageEvent{
			WorkspaceID: "ws-bound",
			AgentID:     "ag-b",
			Metric:      "run_count",
			Delta:       1,
			IsTestRun:   true,
			OccurredAt:  clk.Now(),
		})
		if err != nil || dup {
			t.Fatalf("july test run #%d failed: dup=%v err=%v", i+1, dup, err)
		}
		if i == 2 && v.Allowed {
			t.Fatalf("expected DailyRunCap=3 hit after 3 test runs, got verdict=%+v", v)
		}
	}

	summary := um.WorkspaceSummary("ws-bound", 2)
	if summary.DailyTotals["run_count"] != 3 || summary.DailyTestTotals["run_count"] != 3 {
		t.Fatalf("expected daily=3 dailyTest=3, got daily=%v test=%v", summary.DailyTotals, summary.DailyTestTotals)
	}
	if summary.MonthlyTotals["run_count"] != 3 || summary.MonthlyTestTotals["run_count"] != 3 {
		t.Fatalf("expected monthly=3 monthlyTest=3, got monthly=%v test=%v", summary.MonthlyTotals, summary.MonthlyTestTotals)
	}
	if summary.AllTimeTotals["run_count"] != 5 || summary.TestTotals["run_count"] != 3 {
		t.Fatalf("expected allTime=5 test=3, got allTime=%v test=%v", summary.AllTimeTotals, summary.TestTotals)
	}
	if summary.AgentTotals["ag-a"]["run_count"] != 2 || summary.AgentTotals["ag-b"]["run_count"] != 3 {
		t.Fatalf("unexpected per-agent totals: %+v", summary.AgentTotals)
	}
	if summary.RemainingDailyRuns != 0 || summary.RemainingMonthlyRuns != 2 || summary.Allowed {
		t.Fatalf("unexpected remaining/allowed: %+v", summary)
	}

	// Advance to next day (2026-07-02): daily cap resets while monthly remains 3/5 (allowed!).
	clk.Set(time.Date(2026, 7, 2, 1, 0, 0, 0, time.UTC))
	if q := um.CheckQuota("ws-bound"); !q.Allowed || q.PercentUsed != 60 {
		t.Fatalf("next day expected allowed=true pct=60, got %+v", q)
	}
}

func TestUsageLimitsTightenOnlyDefaultPropagationAndAgentCap(t *testing.T) {
	clk := newUsageClock(time.Date(2026, 6, 20, 10, 0, 0, 0, time.UTC))
	um := NewUsageMeter(clk.Now)

	def := um.DefaultLimits()
	if def.MonthlyRunCap <= 0 || def.DailyRunCap <= 0 || def.MaxAgents <= 0 {
		t.Fatalf("expected positive platform defaults, got %+v", def)
	}

	// Workspace admin (isInstAdmin=false) CANNOT exceed platform defaults (AC-822-3).
	if err := um.SetWorkspaceLimits("ws-1", UsageLimits{
		MonthlyRunCap: def.MonthlyRunCap + 1,
	}, false); !errors.Is(err, ErrLimitExceedsDefault) {
		t.Fatalf("expected ErrLimitExceedsDefault for MonthlyRunCap, got %v", err)
	}
	if err := um.SetWorkspaceLimits("ws-1", UsageLimits{
		MaxAgents: def.MaxAgents + 1,
	}, false); !errors.Is(err, ErrLimitExceedsDefault) {
		t.Fatalf("expected ErrLimitExceedsDefault for MaxAgents, got %v", err)
	}
	if err := um.SetWorkspaceLimits("ws-1", UsageLimits{
		DailyRunCap: -5,
	}, true); !errors.Is(err, ErrInvalidUsageLimit) {
		t.Fatalf("expected ErrInvalidUsageLimit for negative value, got %v", err)
	}

	// Workspace admin CAN tighten below defaults.
	if err := um.SetWorkspaceLimits("ws-tight", UsageLimits{
		MonthlyRunCap: 200,
		MaxAgents:     3,
	}, false); err != nil {
		t.Fatalf("tightening workspace limit failed: %v", err)
	}

	// Installation admin CAN grant custom override above default.
	if err := um.SetWorkspaceLimits("ws-vip", UsageLimits{
		MonthlyRunCap: def.MonthlyRunCap * 2,
		MaxAgents:     50,
	}, true); err != nil {
		t.Fatalf("inst-admin workspace override failed: %v", err)
	}

	// Platform default change propagates immediately to workspaces without stricter overrides (AC-822-6).
	if err := um.SetDefaultLimits(UsageLimits{
		MonthlyRunCap:     5000,
		DailyRunCap:       500,
		MonthlyTokenCap:   10_000_000,
		MonthlyCostKRWCap: 500_000,
		MaxAgents:         10,
		ExternalReqPerMin: 30,
	}); err != nil {
		t.Fatal(err)
	}
	effDefaultWS := um.EffectiveLimits("ws-default")
	if effDefaultWS.MonthlyRunCap != 5000 || effDefaultWS.MaxAgents != 10 {
		t.Fatalf("platform default did not propagate to ws-default: %+v", effDefaultWS)
	}
	// Stricter workspace override stays stricter; inherited fields (DailyRunCap) update to new default!
	effTight := um.EffectiveLimits("ws-tight")
	if effTight.MonthlyRunCap != 200 || effTight.MaxAgents != 3 || effTight.DailyRunCap != 500 {
		t.Fatalf("unexpected effective limits for ws-tight: %+v", effTight)
	}
	// Inst-admin override keeps its granted higher limit.
	effVIP := um.EffectiveLimits("ws-vip")
	if effVIP.MaxAgents != 50 {
		t.Fatalf("expected ws-vip MaxAgents=50, got %+v", effVIP)
	}

	// CheckAgentCap enforces MaxAgents (AC-822-7).
	if err := um.CheckAgentCap("ws-tight", 2); err != nil {
		t.Fatalf("2 < 3 agents should be allowed, got %v", err)
	}
	if err := um.CheckAgentCap("ws-tight", 3); !errors.Is(err, ErrAgentCapReached) {
		t.Fatalf("3 >= 3 agents expected ErrAgentCapReached, got %v", err)
	}
}

func TestUsageFailClosedUnavailableAndE28ZeroID(t *testing.T) {
	clk := newUsageClock(time.Date(2026, 6, 25, 14, 0, 0, 0, time.UTC))
	um := NewUsageMeter(clk.Now)

	// Record events across two workspaces with distinct identifiers.
	_, _, _ = um.RecordEvent(UsageEvent{
		EventID:     "e-ws-secret-1",
		WorkspaceID: "ws-secret-alpha-999",
		AgentID:     "ag-secret-beta-888",
		PluginID:    "plug-secret-gamma-777",
		Metric:      "run_count",
		Delta:       4,
	})
	_, _, _ = um.RecordEvent(UsageEvent{
		EventID:     "e-ws-other-2",
		WorkspaceID: "ws-other-555",
		AgentID:     "ag-other-444",
		Metric:      "tool_call_count",
		Delta:       7,
	})

	// Fail-closed availability check (F-822 MUST 5, TC-822-2/7).
	um.SetUnavailable(true)
	if !um.IsUnavailable() {
		t.Fatal("expected IsUnavailable=true")
	}
	if v, err := um.CheckQuotaErr("ws-secret-alpha-999"); !errors.Is(err, ErrQuotaCheckUnavailable) || v.Allowed {
		t.Fatalf("CheckQuotaErr must fail closed: v=%+v err=%v", v, err)
	}
	if v := um.CheckQuota("ws-secret-alpha-999"); v.Allowed {
		t.Fatalf("CheckQuota must fail closed: %+v", v)
	}
	if err := um.CheckAgentCap("ws-secret-alpha-999", 0); !errors.Is(err, ErrQuotaCheckUnavailable) {
		t.Fatalf("CheckAgentCap must fail closed: %v", err)
	}
	um.SetUnavailable(false)
	if v, err := um.CheckQuotaErr("ws-secret-alpha-999"); err != nil || !v.Allowed {
		t.Fatalf("CheckQuotaErr expected allowed after recovery, got v=%+v err=%v", v, err)
	}

	// WorkspaceSummary must strictly isolate ws-secret-alpha-999 from ws-other-555.
	sumRaw, _ := json.Marshal(um.WorkspaceSummary("ws-secret-alpha-999", 1))
	if strings.Contains(string(sumRaw), "ws-other-555") || strings.Contains(string(sumRaw), "ag-other-444") {
		t.Fatalf("WorkspaceSummary leaked another workspace's data: %s", string(sumRaw))
	}

	// DeleteWorkspace removes identifiable data while strictly preserving identifier-free E-28 rollups!
	um.DeleteWorkspace("ws-secret-alpha-999")
	if len(um.WorkspaceTotals("ws-secret-alpha-999")) != 0 {
		t.Fatal("expected deleted workspace totals to be empty")
	}
	anon := um.AnonymousRollup("2026-06")
	if anon.Totals["run_count"] != 4 || anon.Totals["tool_call_count"] != 7 {
		t.Fatalf("E-28 anonymous rollup lost counts after DeleteWorkspace: %+v", anon)
	}
	anonJSON, _ := json.Marshal(anon)
	for _, forbiddenID := range []string{
		"ws-secret-alpha-999", "ag-secret-beta-888", "plug-secret-gamma-777",
		"ws-other-555", "ag-other-444", "e-ws-secret-1",
	} {
		if strings.Contains(string(anonJSON), forbiddenID) {
			t.Fatalf("E-28 AnonymousRollup MUST contain zero IDs, found %q in %s", forbiddenID, string(anonJSON))
		}
	}
}

func TestUsageF670PluginRunTrackingAnd24hEligibility(t *testing.T) {
	clk := newUsageClock(time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC))
	um := NewUsageMeter(clk.Now)

	wsID, acctID, plugID := "ws-p1", "acct-p1", "duckduck.official/calendar-tool"
	if _, ok := um.GetPluginUsage(wsID, acctID, plugID); ok {
		t.Fatal("expected no plugin usage before first run")
	}

	// Run 1 at T+0h
	um.RecordPluginRun(wsID, acctID, plugID, "1.0.0")
	// Run 2 at T+1h
	clk.Advance(1 * time.Hour)
	um.RecordPluginRun(wsID, acctID, plugID, "1.0.0")
	// Run 3 at T+2h (3 runs reached, but < 24h elapsed -> NOT yet eligible!)
	clk.Advance(1 * time.Hour)
	um.RecordPluginRun(wsID, acctID, plugID, "1.1.0")

	rec, ok := um.GetPluginUsage(wsID, acctID, plugID)
	if !ok {
		t.Fatal("expected plugin usage record")
	}
	if rec.RunCount != 3 || rec.LastVersion != "1.1.0" {
		t.Fatalf("unexpected plugin usage record: %+v", rec)
	}
	if !rec.FirstUsedAt.Equal(time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("FirstUsedAt mutated unexpectedly: %v", rec.FirstUsedAt)
	}
	if rec.EligibleForRating(clk.Now()) {
		t.Fatal("expected EligibleForRating=false before 24h elapsed")
	}

	// Advance past 24h from FirstUsedAt -> eligible!
	clk.Advance(22 * time.Hour)
	if !rec.EligibleForRating(clk.Now()) {
		t.Fatal("expected EligibleForRating=true after 3 runs and >=24h")
	}

	// Persist across ExportSnapshot -> ImportSnapshot.
	raw, err := json.Marshal(um.ExportSnapshot())
	if err != nil {
		t.Fatal(err)
	}
	var snap UsageSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}
	um2 := NewUsageMeter(clk.Now)
	um2.ImportSnapshot(snap)

	reloaded, ok := um2.GetPluginUsage(wsID, acctID, plugID)
	if !ok || reloaded.RunCount != 3 || reloaded.LastVersion != "1.1.0" || !reloaded.FirstUsedAt.Equal(rec.FirstUsedAt) {
		t.Fatalf("plugin usage did not survive snapshot reload: %+v ok=%v", reloaded, ok)
	}

	// DeleteWorkspace removes plugin usage records cleanly (F-819).
	um2.DeleteWorkspace(wsID)
	if _, ok := um2.GetPluginUsage(wsID, acctID, plugID); ok {
		t.Fatal("expected plugin usage deleted on DeleteWorkspace")
	}
}

func TestUsageLegacyCompatAndTokenCostCaps(t *testing.T) {
	clk := newUsageClock(time.Date(2026, 6, 12, 10, 0, 0, 0, time.UTC))
	um := NewUsageMeter(clk.Now)

	// Legacy snapshot import (only WSTotals & WSRunCaps populated) migrates cleanly.
	um.ImportSnapshot(UsageSnapshot{
		WSTotals:  map[string]map[string]int64{"ws-legacy": {"run_count": 8}},
		WSRunCaps: map[string]int64{"ws-legacy": 10},
	})
	q := um.CheckQuota("ws-legacy")
	if !q.Allowed || q.PercentUsed != 80 {
		t.Fatalf("legacy snapshot migration expected allowed=true pct=80, got %+v", q)
	}
	v, err := um.Record("ws-legacy", "run_count", 2)
	if err != nil || v.Allowed || v.ThresholdHit != "100_pct" {
		t.Fatalf("expected 100_pct hit after reaching legacy cap 10, got v=%+v err=%v", v, err)
	}

	// Token & Cost caps also trigger 80%/100% quota verdicts.
	if err := um.SetWorkspaceLimits("ws-cost", UsageLimits{
		MonthlyRunCap:     1000,
		DailyRunCap:       500,
		MonthlyTokenCap:   1000,
		MonthlyCostKRWCap: 100,
	}, false); err != nil {
		t.Fatal(err)
	}
	vTok, err := um.Record("ws-cost", "model_token_count", 800)
	if err != nil || !vTok.Allowed || vTok.ThresholdHit != "80_pct" {
		t.Fatalf("expected 80_pct on token cap, got v=%+v err=%v", vTok, err)
	}
	vCost, err := um.Record("ws-cost", "model_cost", 100)
	if err != nil || vCost.Allowed || vCost.ThresholdHit != "100_pct" {
		t.Fatalf("expected 100_pct block on cost cap, got v=%+v err=%v", vCost, err)
	}
}
