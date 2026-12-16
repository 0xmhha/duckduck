// SPDX-License-Identifier: AGPL-3.0-only
package core

import (
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

const (
	defaultMonthlyRunCap     int64 = 10000
	defaultDailyRunCap       int64 = 2000
	defaultMonthlyTokenCap   int64 = 50_000_000
	defaultMonthlyCostKRWCap int64 = 1_000_000
	defaultMaxAgents         int   = 20
	defaultExternalReqPerMin int   = 60

	maxSeenUsageEvents = 50000
	seenEventMaxAge    = 35 * 24 * time.Hour
)

var (
	ErrUnknownUsageMetric    = errors.New("usage: metric code not in closed 19-metric allowlist (F-822)")
	ErrWorkspaceQuotaHit     = errors.New("usage: workspace usage quota limit reached (100%)")
	ErrLimitExceedsDefault   = errors.New("usage: workspace limit cannot exceed platform installation default (F-822)")
	ErrAgentCapReached       = errors.New("usage: workspace agent count limit reached (F-822)")
	ErrQuotaCheckUnavailable = errors.New("usage: quota limit store unavailable; failing closed (F-822)")
	ErrInvalidUsageLimit     = errors.New("usage: usage limit values must be non-negative")
)

// closedUsageMetrics is the closed 19-metric allowlist from M-03 §6 (TC-822-9).
var closedUsageMetrics = map[string]struct{}{
	"run_count":                       {},
	"model_token_count":               {},
	"model_cost":                      {},
	"sandbox_seconds":                 {},
	"external_request_count":          {},
	"install_count":                   {},
	"active_workspace_count":          {},
	"tool_call_count":                 {},
	"tool_call_failure_count":         {},
	"tool_call_duration_p50_ms":       {},
	"egress_request_count":            {},
	"egress_blocked_count":            {},
	"remote_server_no_response_count": {},
	"search_count":                    {},
	"guard_verdict_count":             {},
	"guard_block_count":               {},
	"guard_release_count":             {},
	"false_positive_report_count":     {},
	"guard_failure_count":             {},
}

// AllMetricCodes returns the exact sorted closed 19-metric allowlist (F-822).
func AllMetricCodes() []string {
	out := make([]string, 0, len(closedUsageMetrics))
	for k := range closedUsageMetrics {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// UsageEvent represents a numeric usage event with idempotency key and period timestamp (F-822).
// Strictly numeric/code fields ONLY — never contains prompts, tool arguments, URLs, or outputs.
type UsageEvent struct {
	EventID       string    `json:"event_id,omitempty"`
	WorkspaceID   string    `json:"workspace_id"`
	AgentID       string    `json:"agent_id,omitempty"`
	PluginID      string    `json:"plugin_id,omitempty"`
	PluginVersion string    `json:"plugin_version,omitempty"`
	Metric        string    `json:"metric"`
	Delta         int64     `json:"delta"`
	IsTestRun     bool      `json:"is_test_run,omitempty"`
	OccurredAt    time.Time `json:"occurred_at,omitempty"`
}

// UsageLimits defines numeric caps at platform installation default or workspace level (F-822).
// A zero field on a workspace override inherits the platform installation default.
type UsageLimits struct {
	MonthlyRunCap     int64 `json:"monthly_run_cap"`
	DailyRunCap       int64 `json:"daily_run_cap"`
	MonthlyTokenCap   int64 `json:"monthly_token_cap"`
	MonthlyCostKRWCap int64 `json:"monthly_cost_krw_cap"`
	MaxAgents         int   `json:"max_agents"`
	ExternalReqPerMin int   `json:"external_req_per_min"`
}

// WSLimitEntry persists a workspace's custom limit overrides and whether an installation admin authorized them.
type WSLimitEntry struct {
	Limits          UsageLimits `json:"limits"`
	IsAdminOverride bool        `json:"is_admin_override,omitempty"`
}

// PluginUsageRecord tracks numeric-only plugin execution counts & timestamps for F-670 rating eligibility.
// Contains ZERO content, prompts, arguments, or outputs.
type PluginUsageRecord struct {
	RunCount    int       `json:"run_count"`
	FirstUsedAt time.Time `json:"first_used_at"`
	LastUsedAt  time.Time `json:"last_used_at"`
	LastVersion string    `json:"last_version,omitempty"`
}

// EligibleForRating reports whether the user meets F-670 rating eligibility (>=3 runs and >=24h since first use).
func (r PluginUsageRecord) EligibleForRating(now time.Time) bool {
	if r.RunCount < 3 || r.FirstUsedAt.IsZero() {
		return false
	}
	return now.UTC().Sub(r.FirstUsedAt.UTC()) >= 24*time.Hour
}

// QuotaVerdict reports whether a workspace is allowed to accept new Runs (OD-147).
type QuotaVerdict struct {
	Allowed      bool   `json:"allowed"`
	PercentUsed  int    `json:"percent_used"`
	ThresholdHit string `json:"threshold_hit,omitempty"` // "" | "80_pct" | "100_pct"
}

// AnonymousUsageStat represents E-28 anonymized installation-wide usage (zero workspace/account IDs).
type AnonymousUsageStat struct {
	PeriodBucket string           `json:"period_bucket"`
	Totals       map[string]int64 `json:"totals"`
}

// UsageSummaryDTO is the single-workspace numeric usage summary (F-822).
// Strictly scoped to one workspace; never contains content, args, URLs, or other workspaces.
type UsageSummaryDTO struct {
	WorkspaceID          string                      `json:"workspace_id"`
	DailyBucket          string                      `json:"daily_bucket"`
	MonthlyBucket        string                      `json:"monthly_bucket"`
	DailyTotals          map[string]int64            `json:"daily_totals"`
	MonthlyTotals        map[string]int64            `json:"monthly_totals"`
	AllTimeTotals        map[string]int64            `json:"all_time_totals"`
	TestTotals           map[string]int64            `json:"test_totals"`
	MonthlyTestTotals    map[string]int64            `json:"monthly_test_totals"`
	DailyTestTotals      map[string]int64            `json:"daily_test_totals"`
	AgentTotals          map[string]map[string]int64 `json:"agent_totals"`
	MonthlyAgentTotals   map[string]map[string]int64 `json:"monthly_agent_totals"`
	EffectiveLimits      UsageLimits                 `json:"effective_limits"`
	PlatformDefaults     UsageLimits                 `json:"platform_defaults"`
	CustomLimits         *UsageLimits                `json:"custom_limits,omitempty"`
	PercentUsed          int                         `json:"percent_used"`
	Allowed              bool                        `json:"allowed"`
	RemainingMonthlyRuns int64                       `json:"remaining_monthly_runs"`
	RemainingDailyRuns   int64                       `json:"remaining_daily_runs"`
	CurrentAgents        int                         `json:"current_agents"`
	MaxAgents            int                         `json:"max_agents"`
}

// UsageMeter implements CP-12 workspace usage metering, event deduplication, daily/monthly buckets,
// 3-tier platform/workspace limits, 80%/100% quota checks, fail-closed availability, E-27 -> E-28
// anonymous rollup, and F-670 numeric plugin run usage tracking.
type UsageMeter struct {
	clock func() time.Time

	mu             sync.RWMutex
	defaultLimits  UsageLimits
	unavailable    bool
	wsTotals       map[string]map[string]int64                       // wsID -> metric -> total
	wsDaily        map[string]map[string]map[string]int64            // wsID -> YYYY-MM-DD -> metric -> total
	wsMonthly      map[string]map[string]map[string]int64            // wsID -> YYYY-MM -> metric -> total
	wsTestTotals   map[string]map[string]int64                       // wsID -> metric -> test total
	wsTestDaily    map[string]map[string]map[string]int64            // wsID -> YYYY-MM-DD -> metric -> test total
	wsTestMonthly  map[string]map[string]map[string]int64            // wsID -> YYYY-MM -> metric -> test total
	wsAgentTotals  map[string]map[string]map[string]int64            // wsID -> agentID -> metric -> total
	wsAgentMonthly map[string]map[string]map[string]map[string]int64 // wsID -> YYYY-MM -> agentID -> metric -> total
	wsRunCaps      map[string]int64                                  // legacy wsID -> custom run cap
	wsLimits       map[string]WSLimitEntry                           // wsID -> custom limits entry
	warned80       map[string]bool
	warned100      map[string]bool
	anonRollups    map[string]map[string]int64 // periodBucket (YYYY-MM) -> metric -> total
	seenEvents     map[string]time.Time        // eventID -> seenAt (bounded dedupe set)
	seenOrder      []string                    // FIFO eviction order for seenEvents
	pluginUsage    map[string]map[string]map[string]PluginUsageRecord
}

func defaultPlatformLimits() UsageLimits {
	return UsageLimits{
		MonthlyRunCap:     defaultMonthlyRunCap,
		DailyRunCap:       defaultDailyRunCap,
		MonthlyTokenCap:   defaultMonthlyTokenCap,
		MonthlyCostKRWCap: defaultMonthlyCostKRWCap,
		MaxAgents:         defaultMaxAgents,
		ExternalReqPerMin: defaultExternalReqPerMin,
	}
}

// NewUsageMeter constructs a CP-12 UsageMeter.
func NewUsageMeter(clock func() time.Time) *UsageMeter {
	if clock == nil {
		clock = time.Now
	}
	return &UsageMeter{
		clock:          clock,
		defaultLimits:  defaultPlatformLimits(),
		wsTotals:       make(map[string]map[string]int64),
		wsDaily:        make(map[string]map[string]map[string]int64),
		wsMonthly:      make(map[string]map[string]map[string]int64),
		wsTestTotals:   make(map[string]map[string]int64),
		wsTestDaily:    make(map[string]map[string]map[string]int64),
		wsTestMonthly:  make(map[string]map[string]map[string]int64),
		wsAgentTotals:  make(map[string]map[string]map[string]int64),
		wsAgentMonthly: make(map[string]map[string]map[string]map[string]int64),
		wsRunCaps:      make(map[string]int64),
		wsLimits:       make(map[string]WSLimitEntry),
		warned80:       make(map[string]bool),
		warned100:      make(map[string]bool),
		anonRollups:    make(map[string]map[string]int64),
		seenEvents:     make(map[string]time.Time),
		pluginUsage:    make(map[string]map[string]map[string]PluginUsageRecord),
	}
}

// SetUnavailable toggles fail-closed mode when the limit/quota store cannot be read (F-822 MUST 5, TC-822-2/7).
func (u *UsageMeter) SetUnavailable(unavailable bool) {
	u.mu.Lock()
	u.unavailable = unavailable
	u.mu.Unlock()
}

// IsUnavailable reports whether the UsageMeter is currently in fail-closed unavailable mode.
func (u *UsageMeter) IsUnavailable() bool {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return u.unavailable
}

// DefaultLimits returns the platform installation default usage limits (F-822).
func (u *UsageMeter) DefaultLimits() UsageLimits {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return u.defaultLimits
}

// SetDefaultLimits updates platform installation default limits (installation admin only).
// Applies immediately to all workspaces without stricter overrides (AC-822-6).
func (u *UsageMeter) SetDefaultLimits(lim UsageLimits) error {
	if err := validateLimitsNonNegative(lim); err != nil {
		return err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.defaultLimits = lim
	return nil
}

// SetWorkspaceLimits sets custom usage limits for wsID (F-822 동작 3).
// When isInstAdmin is false (workspace admin), any positive field exceeding the platform
// installation default is rejected with ErrLimitExceedsDefault (AC-822-3).
func (u *UsageMeter) SetWorkspaceLimits(wsID string, lim UsageLimits, isInstAdmin bool) error {
	if err := validateLimitsNonNegative(lim); err != nil {
		return err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if !isInstAdmin {
		def := u.defaultLimits
		if exceedsDefault64(lim.MonthlyRunCap, def.MonthlyRunCap) ||
			exceedsDefault64(lim.DailyRunCap, def.DailyRunCap) ||
			exceedsDefault64(lim.MonthlyTokenCap, def.MonthlyTokenCap) ||
			exceedsDefault64(lim.MonthlyCostKRWCap, def.MonthlyCostKRWCap) ||
			exceedsDefaultInt(lim.MaxAgents, def.MaxAgents) ||
			exceedsDefaultInt(lim.ExternalReqPerMin, def.ExternalReqPerMin) {
			return ErrLimitExceedsDefault
		}
	}
	u.wsLimits[wsID] = WSLimitEntry{
		Limits:          lim,
		IsAdminOverride: isInstAdmin,
	}
	if lim.MonthlyRunCap > 0 {
		u.wsRunCaps[wsID] = lim.MonthlyRunCap
	} else {
		delete(u.wsRunCaps, wsID)
	}
	u.warned80[wsID] = false
	u.warned100[wsID] = false
	return nil
}

// EffectiveLimits returns the resolved limits for wsID combining platform defaults and workspace overrides.
func (u *UsageMeter) EffectiveLimits(wsID string) UsageLimits {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return u.effectiveLimitsLocked(wsID)
}

func (u *UsageMeter) effectiveLimitsLocked(wsID string) UsageLimits {
	eff := u.defaultLimits
	entry, ok := u.wsLimits[wsID]
	if !ok {
		if legacyCap, hasLegacy := u.wsRunCaps[wsID]; hasLegacy && legacyCap > 0 {
			eff.MonthlyRunCap = legacyCap
		}
		return eff
	}
	eff.MonthlyRunCap = resolveCap64(eff.MonthlyRunCap, entry.Limits.MonthlyRunCap, entry.IsAdminOverride)
	eff.DailyRunCap = resolveCap64(eff.DailyRunCap, entry.Limits.DailyRunCap, entry.IsAdminOverride)
	eff.MonthlyTokenCap = resolveCap64(eff.MonthlyTokenCap, entry.Limits.MonthlyTokenCap, entry.IsAdminOverride)
	eff.MonthlyCostKRWCap = resolveCap64(eff.MonthlyCostKRWCap, entry.Limits.MonthlyCostKRWCap, entry.IsAdminOverride)
	eff.MaxAgents = resolveCapInt(eff.MaxAgents, entry.Limits.MaxAgents, entry.IsAdminOverride)
	eff.ExternalReqPerMin = resolveCapInt(eff.ExternalReqPerMin, entry.Limits.ExternalReqPerMin, entry.IsAdminOverride)
	return eff
}

// SetWorkspaceRunCap sets a custom monthly run limit for wsID (used by admin caps and quota tests).
func (u *UsageMeter) SetWorkspaceRunCap(wsID string, cap int64) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.wsRunCaps[wsID] = cap
	entry := u.wsLimits[wsID]
	entry.Limits.MonthlyRunCap = cap
	entry.IsAdminOverride = true
	u.wsLimits[wsID] = entry
	u.warned80[wsID] = false
	u.warned100[wsID] = false
}

// Record increments an allowlisted metric for wsID and evaluates 80%/100% thresholds.
func (u *UsageMeter) Record(wsID, metric string, delta int64) (QuotaVerdict, error) {
	v, _, err := u.RecordEvent(UsageEvent{
		WorkspaceID: wsID,
		Metric:      metric,
		Delta:       delta,
	})
	return v, err
}

// RecordEvent records a structured numeric usage event with EventID deduplication (F-822 MUST 2, AC-822-2),
// exact OccurredAt daily/monthly period attribution (TC-822-1), per-agent totals, and test-run breakdown
// counted inside the same workspace quota (TC-822-8).
// Returns (verdict, deduplicated, err).
func (u *UsageMeter) RecordEvent(ev UsageEvent) (QuotaVerdict, bool, error) {
	if _, ok := closedUsageMetrics[ev.Metric]; !ok {
		return QuotaVerdict{}, false, fmt.Errorf("%w: %q", ErrUnknownUsageMetric, ev.Metric)
	}
	delta := ev.Delta
	if delta < 0 {
		delta = 0
	}

	now := u.clock().UTC()
	ts := ev.OccurredAt.UTC()
	if ev.OccurredAt.IsZero() {
		ts = now
	}
	dayBucket := ts.Format("2006-01-02")
	monthBucket := ts.Format("2006-01")

	u.mu.Lock()
	defer u.mu.Unlock()

	if ev.EventID != "" {
		if _, dup := u.seenEvents[ev.EventID]; dup {
			return u.checkQuotaAtLocked(ev.WorkspaceID, now), true, nil
		}
		u.recordSeenEventLocked(ev.EventID, now)
	}

	// Cumulative workspace totals (backward compatible with WorkspaceTotals).
	if u.wsTotals[ev.WorkspaceID] == nil {
		u.wsTotals[ev.WorkspaceID] = make(map[string]int64)
	}
	u.wsTotals[ev.WorkspaceID][ev.Metric] += delta

	// Daily & monthly period buckets attributed to ev.OccurredAt (TC-822-1).
	addNestedPeriodMetric(u.wsDaily, ev.WorkspaceID, dayBucket, ev.Metric, delta)
	addNestedPeriodMetric(u.wsMonthly, ev.WorkspaceID, monthBucket, ev.Metric, delta)

	// Test-run breakdown (also counted inside the workspace quota above, TC-822-8).
	if ev.IsTestRun {
		if u.wsTestTotals[ev.WorkspaceID] == nil {
			u.wsTestTotals[ev.WorkspaceID] = make(map[string]int64)
		}
		u.wsTestTotals[ev.WorkspaceID][ev.Metric] += delta
		addNestedPeriodMetric(u.wsTestDaily, ev.WorkspaceID, dayBucket, ev.Metric, delta)
		addNestedPeriodMetric(u.wsTestMonthly, ev.WorkspaceID, monthBucket, ev.Metric, delta)
	}

	// Per-agent numeric totals.
	if ev.AgentID != "" {
		addNestedPeriodMetric(u.wsAgentTotals, ev.WorkspaceID, ev.AgentID, ev.Metric, delta)
		if u.wsAgentMonthly[ev.WorkspaceID] == nil {
			u.wsAgentMonthly[ev.WorkspaceID] = make(map[string]map[string]map[string]int64)
		}
		if u.wsAgentMonthly[ev.WorkspaceID][monthBucket] == nil {
			u.wsAgentMonthly[ev.WorkspaceID][monthBucket] = make(map[string]map[string]int64)
		}
		if u.wsAgentMonthly[ev.WorkspaceID][monthBucket][ev.AgentID] == nil {
			u.wsAgentMonthly[ev.WorkspaceID][monthBucket][ev.AgentID] = make(map[string]int64)
		}
		u.wsAgentMonthly[ev.WorkspaceID][monthBucket][ev.AgentID][ev.Metric] += delta
	}

	// E-28 identifier-free anonymized installation rollup.
	if u.anonRollups[monthBucket] == nil {
		u.anonRollups[monthBucket] = make(map[string]int64)
	}
	u.anonRollups[monthBucket][ev.Metric] += delta

	return u.evaluateQuotaLocked(ev.WorkspaceID, now), false, nil
}

// CheckQuota evaluates whether wsID is below its 100% limit (fails closed when unavailable).
func (u *UsageMeter) CheckQuota(wsID string) QuotaVerdict {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if u.unavailable {
		return QuotaVerdict{Allowed: false}
	}
	return u.checkQuotaAtLocked(wsID, u.clock().UTC())
}

// CheckQuotaErr evaluates whether wsID is below its 100% limit, returning ErrQuotaCheckUnavailable
// when the limit store cannot be read (F-822 MUST 5, TC-822-2/7).
func (u *UsageMeter) CheckQuotaErr(wsID string) (QuotaVerdict, error) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if u.unavailable {
		return QuotaVerdict{Allowed: false}, ErrQuotaCheckUnavailable
	}
	return u.checkQuotaAtLocked(wsID, u.clock().UTC()), nil
}

// CheckAgentCap checks whether creating another agent would exceed effective MaxAgents (AC-822-7).
// Fails closed with ErrQuotaCheckUnavailable when unavailable.
func (u *UsageMeter) CheckAgentCap(wsID string, currentAgents int) error {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if u.unavailable {
		return ErrQuotaCheckUnavailable
	}
	eff := u.effectiveLimitsLocked(wsID)
	if eff.MaxAgents > 0 && currentAgents >= eff.MaxAgents {
		return ErrAgentCapReached
	}
	return nil
}

func (u *UsageMeter) checkQuotaAtLocked(wsID string, now time.Time) QuotaVerdict {
	if u.unavailable {
		return QuotaVerdict{Allowed: false}
	}
	eff := u.effectiveLimitsLocked(wsID)
	dayBucket := now.UTC().Format("2006-01-02")
	monthBucket := now.UTC().Format("2006-01")

	monthlyRuns := nestedMetric(u.wsMonthly, wsID, monthBucket, "run_count")
	dailyRuns := nestedMetric(u.wsDaily, wsID, dayBucket, "run_count")
	monthlyTokens := nestedMetric(u.wsMonthly, wsID, monthBucket, "model_token_count")
	monthlyCost := nestedMetric(u.wsMonthly, wsID, monthBucket, "model_cost")

	allowed := true
	maxPct := 0
	checkDim := func(used, capVal int64) {
		if capVal <= 0 {
			return
		}
		pct := int((used * 100) / capVal)
		if pct > maxPct {
			maxPct = pct
		}
		if used >= capVal {
			allowed = false
		}
	}
	checkDim(monthlyRuns, eff.MonthlyRunCap)
	checkDim(dailyRuns, eff.DailyRunCap)
	checkDim(monthlyTokens, eff.MonthlyTokenCap)
	checkDim(monthlyCost, eff.MonthlyCostKRWCap)

	return QuotaVerdict{
		Allowed:     allowed,
		PercentUsed: maxPct,
	}
}

func (u *UsageMeter) evaluateQuotaLocked(wsID string, now time.Time) QuotaVerdict {
	v := u.checkQuotaAtLocked(wsID, now)
	if u.unavailable {
		return v
	}
	if v.PercentUsed < 80 {
		u.warned80[wsID] = false
		u.warned100[wsID] = false
		return v
	}
	if v.PercentUsed >= 100 && !u.warned100[wsID] {
		u.warned100[wsID] = true
		v.ThresholdHit = "100_pct"
	} else if v.PercentUsed >= 80 && !u.warned80[wsID] {
		u.warned80[wsID] = true
		v.ThresholdHit = "80_pct"
	}
	return v
}

// --- F-670 Numeric Plugin Run Usage Tracking (Zero Content) ---

// RecordPluginRun records a single numeric plugin execution for (wsID, accountID, pluginID) (F-670).
func (u *UsageMeter) RecordPluginRun(wsID, accountID, pluginID, version string) {
	if wsID == "" || accountID == "" || pluginID == "" {
		return
	}
	now := u.clock().UTC()
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.pluginUsage[wsID] == nil {
		u.pluginUsage[wsID] = make(map[string]map[string]PluginUsageRecord)
	}
	if u.pluginUsage[wsID][accountID] == nil {
		u.pluginUsage[wsID][accountID] = make(map[string]PluginUsageRecord)
	}
	rec, exists := u.pluginUsage[wsID][accountID][pluginID]
	if !exists || rec.FirstUsedAt.IsZero() {
		rec.FirstUsedAt = now
	}
	rec.RunCount++
	rec.LastUsedAt = now
	if version != "" {
		rec.LastVersion = version
	}
	u.pluginUsage[wsID][accountID][pluginID] = rec
}

// GetPluginUsage returns the numeric plugin usage record for (wsID, accountID, pluginID) (F-670).
func (u *UsageMeter) GetPluginUsage(wsID, accountID, pluginID string) (PluginUsageRecord, bool) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	accts, ok := u.pluginUsage[wsID]
	if !ok {
		return PluginUsageRecord{}, false
	}
	plugs, ok := accts[accountID]
	if !ok {
		return PluginUsageRecord{}, false
	}
	rec, ok := plugs[pluginID]
	return rec, ok
}

// --- Query & Summary Helpers ---

// WorkspaceTotals returns a snapshot of all-time metrics for wsID.
func (u *UsageMeter) WorkspaceTotals(wsID string) map[string]int64 {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return cloneMetricMap(u.wsTotals[wsID])
}

// WorkspaceDailyTotals returns a snapshot of metrics for wsID on dayBucket ("YYYY-MM-DD").
func (u *UsageMeter) WorkspaceDailyTotals(wsID, dayBucket string) map[string]int64 {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if dayBucket == "" {
		dayBucket = u.clock().UTC().Format("2006-01-02")
	}
	if byDay, ok := u.wsDaily[wsID]; ok {
		return cloneMetricMap(byDay[dayBucket])
	}
	return map[string]int64{}
}

// WorkspaceMonthlyTotals returns a snapshot of metrics for wsID in monthBucket ("YYYY-MM").
func (u *UsageMeter) WorkspaceMonthlyTotals(wsID, monthBucket string) map[string]int64 {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if monthBucket == "" {
		monthBucket = u.clock().UTC().Format("2006-01")
	}
	if byMonth, ok := u.wsMonthly[wsID]; ok {
		return cloneMetricMap(byMonth[monthBucket])
	}
	return map[string]int64{}
}

// WorkspaceSummary returns a single-workspace numeric usage summary (F-822).
// Never includes content, tool arguments, URLs, or other workspaces' data.
func (u *UsageMeter) WorkspaceSummary(wsID string, currentAgents int) UsageSummaryDTO {
	now := u.clock().UTC()
	dayBucket := now.Format("2006-01-02")
	monthBucket := now.Format("2006-01")

	u.mu.RLock()
	defer u.mu.RUnlock()

	eff := u.effectiveLimitsLocked(wsID)
	def := u.defaultLimits
	verdict := u.checkQuotaAtLocked(wsID, now)

	var custom *UsageLimits
	if entry, ok := u.wsLimits[wsID]; ok {
		cp := entry.Limits
		custom = &cp
	}

	dailyTotals := cloneMetricMap(lookupPeriodMap(u.wsDaily, wsID, dayBucket))
	monthlyTotals := cloneMetricMap(lookupPeriodMap(u.wsMonthly, wsID, monthBucket))
	allTimeTotals := cloneMetricMap(u.wsTotals[wsID])
	testTotals := cloneMetricMap(u.wsTestTotals[wsID])
	monthlyTestTotals := cloneMetricMap(lookupPeriodMap(u.wsTestMonthly, wsID, monthBucket))
	dailyTestTotals := cloneMetricMap(lookupPeriodMap(u.wsTestDaily, wsID, dayBucket))

	agentTotals := make(map[string]map[string]int64, len(u.wsAgentTotals[wsID]))
	for agID, metrics := range u.wsAgentTotals[wsID] {
		agentTotals[agID] = cloneMetricMap(metrics)
	}
	monthlyAgentTotals := make(map[string]map[string]int64)
	if byMonth, ok := u.wsAgentMonthly[wsID]; ok {
		for agID, metrics := range byMonth[monthBucket] {
			monthlyAgentTotals[agID] = cloneMetricMap(metrics)
		}
	}

	var remMonthly, remDaily int64
	if eff.MonthlyRunCap > 0 {
		remMonthly = eff.MonthlyRunCap - monthlyTotals["run_count"]
		if remMonthly < 0 {
			remMonthly = 0
		}
	}
	if eff.DailyRunCap > 0 {
		remDaily = eff.DailyRunCap - dailyTotals["run_count"]
		if remDaily < 0 {
			remDaily = 0
		}
	}

	return UsageSummaryDTO{
		WorkspaceID:          wsID,
		DailyBucket:          dayBucket,
		MonthlyBucket:        monthBucket,
		DailyTotals:          dailyTotals,
		MonthlyTotals:        monthlyTotals,
		AllTimeTotals:        allTimeTotals,
		TestTotals:           testTotals,
		MonthlyTestTotals:    monthlyTestTotals,
		DailyTestTotals:      dailyTestTotals,
		AgentTotals:          agentTotals,
		MonthlyAgentTotals:   monthlyAgentTotals,
		EffectiveLimits:      eff,
		PlatformDefaults:     def,
		CustomLimits:         custom,
		PercentUsed:          verdict.PercentUsed,
		Allowed:              verdict.Allowed,
		RemainingMonthlyRuns: remMonthly,
		RemainingDailyRuns:   remDaily,
		CurrentAgents:        currentAgents,
		MaxAgents:            eff.MaxAgents,
	}
}

// AnonymousRollup returns the identifier-free E-28 installation rollup for periodBucket ("YYYY-MM").
func (u *UsageMeter) AnonymousRollup(periodBucket string) AnonymousUsageStat {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if periodBucket == "" {
		periodBucket = u.clock().UTC().Format("2006-01")
	}
	return AnonymousUsageStat{
		PeriodBucket: periodBucket,
		Totals:       cloneMetricMap(u.anonRollups[periodBucket]),
	}
}

// DeleteWorkspace removes all identifiable workspace usage totals, period buckets, per-agent totals,
// plugin run stats, and caps (D-22 / E-27) while strictly preserving identifier-free installation
// rollups (E-28, F-819 / F-821).
func (u *UsageMeter) DeleteWorkspace(wsID string) {
	if wsID == "" {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.wsTotals, wsID)
	delete(u.wsDaily, wsID)
	delete(u.wsMonthly, wsID)
	delete(u.wsTestTotals, wsID)
	delete(u.wsTestDaily, wsID)
	delete(u.wsTestMonthly, wsID)
	delete(u.wsAgentTotals, wsID)
	delete(u.wsAgentMonthly, wsID)
	delete(u.wsRunCaps, wsID)
	delete(u.wsLimits, wsID)
	delete(u.warned80, wsID)
	delete(u.warned100, wsID)
	delete(u.pluginUsage, wsID)
}

// --- Persistence Snapshot ---

// UsageSnapshot holds serializable workspace usage counters, period buckets, limits, threshold flags,
// deduplication keys, plugin run stats, and anonymized E-28 rollups.
type UsageSnapshot struct {
	WSTotals       map[string]map[string]int64                       `json:"ws_totals,omitempty"`
	WSDaily        map[string]map[string]map[string]int64            `json:"ws_daily,omitempty"`
	WSMonthly      map[string]map[string]map[string]int64            `json:"ws_monthly,omitempty"`
	WSTestTotals   map[string]map[string]int64                       `json:"ws_test_totals,omitempty"`
	WSTestDaily    map[string]map[string]map[string]int64            `json:"ws_test_daily,omitempty"`
	WSTestMonthly  map[string]map[string]map[string]int64            `json:"ws_test_monthly,omitempty"`
	WSAgentTotals  map[string]map[string]map[string]int64            `json:"ws_agent_totals,omitempty"`
	WSAgentMonthly map[string]map[string]map[string]map[string]int64 `json:"ws_agent_monthly,omitempty"`
	WSRunCaps      map[string]int64                                  `json:"ws_run_caps,omitempty"`
	DefaultLimits  *UsageLimits                                      `json:"default_limits,omitempty"`
	WSLimits       map[string]WSLimitEntry                           `json:"ws_limits,omitempty"`
	Warned80       map[string]bool                                   `json:"warned_80,omitempty"`
	Warned100      map[string]bool                                   `json:"warned_100,omitempty"`
	AnonRollups    map[string]map[string]int64                       `json:"anon_rollups,omitempty"`
	SeenEvents     map[string]time.Time                              `json:"seen_events,omitempty"`
	PluginUsage    map[string]map[string]map[string]PluginUsageRecord `json:"plugin_usage,omitempty"`
}

// ExportSnapshot returns a deep copy of all usage totals, buckets, limits, dedupe keys, plugin stats, and rollups.
func (u *UsageMeter) ExportSnapshot() UsageSnapshot {
	u.mu.RLock()
	defer u.mu.RUnlock()

	defCopy := u.defaultLimits
	snap := UsageSnapshot{
		WSTotals:       clone2DMetrics(u.wsTotals),
		WSDaily:        clone3DMetrics(u.wsDaily),
		WSMonthly:      clone3DMetrics(u.wsMonthly),
		WSTestTotals:   clone2DMetrics(u.wsTestTotals),
		WSTestDaily:    clone3DMetrics(u.wsTestDaily),
		WSTestMonthly:  clone3DMetrics(u.wsTestMonthly),
		WSAgentTotals:  clone3DMetrics(u.wsAgentTotals),
		WSAgentMonthly: clone4DMetrics(u.wsAgentMonthly),
		WSRunCaps:      make(map[string]int64, len(u.wsRunCaps)),
		DefaultLimits:  &defCopy,
		WSLimits:       make(map[string]WSLimitEntry, len(u.wsLimits)),
		Warned80:       make(map[string]bool, len(u.warned80)),
		Warned100:      make(map[string]bool, len(u.warned100)),
		AnonRollups:    clone2DMetrics(u.anonRollups),
		SeenEvents:     make(map[string]time.Time, len(u.seenEvents)),
		PluginUsage:    clonePluginUsage(u.pluginUsage),
	}
	for wsID, capVal := range u.wsRunCaps {
		snap.WSRunCaps[wsID] = capVal
	}
	for wsID, entry := range u.wsLimits {
		snap.WSLimits[wsID] = entry
	}
	for wsID, w := range u.warned80 {
		snap.Warned80[wsID] = w
	}
	for wsID, w := range u.warned100 {
		snap.Warned100[wsID] = w
	}
	for evID, seenAt := range u.seenEvents {
		snap.SeenEvents[evID] = seenAt
	}
	return snap
}

// ImportSnapshot restores persisted workspace usage totals, buckets, limits, dedupe keys, plugin stats, and rollups.
func (u *UsageMeter) ImportSnapshot(snap UsageSnapshot) {
	u.mu.Lock()
	defer u.mu.Unlock()

	if snap.DefaultLimits != nil {
		u.defaultLimits = *snap.DefaultLimits
	}
	if snap.WSTotals != nil {
		u.wsTotals = clone2DMetrics(snap.WSTotals)
	}
	if snap.WSDaily != nil {
		u.wsDaily = clone3DMetrics(snap.WSDaily)
	}
	if snap.WSMonthly != nil {
		u.wsMonthly = clone3DMetrics(snap.WSMonthly)
	} else if snap.WSTotals != nil {
		// Backward compatibility for legacy snapshots that persisted only WSTotals without WSMonthly.
		curMonth := u.clock().UTC().Format("2006-01")
		u.wsMonthly = make(map[string]map[string]map[string]int64, len(snap.WSTotals))
		for wsID, metrics := range snap.WSTotals {
			u.wsMonthly[wsID] = map[string]map[string]int64{
				curMonth: cloneMetricMap(metrics),
			}
		}
	}
	if snap.WSTestTotals != nil {
		u.wsTestTotals = clone2DMetrics(snap.WSTestTotals)
	}
	if snap.WSTestDaily != nil {
		u.wsTestDaily = clone3DMetrics(snap.WSTestDaily)
	}
	if snap.WSTestMonthly != nil {
		u.wsTestMonthly = clone3DMetrics(snap.WSTestMonthly)
	}
	if snap.WSAgentTotals != nil {
		u.wsAgentTotals = clone3DMetrics(snap.WSAgentTotals)
	}
	if snap.WSAgentMonthly != nil {
		u.wsAgentMonthly = clone4DMetrics(snap.WSAgentMonthly)
	}
	if snap.WSRunCaps != nil {
		u.wsRunCaps = make(map[string]int64, len(snap.WSRunCaps))
		for wsID, capVal := range snap.WSRunCaps {
			u.wsRunCaps[wsID] = capVal
		}
	}
	if snap.WSLimits != nil {
		u.wsLimits = make(map[string]WSLimitEntry, len(snap.WSLimits))
		for wsID, entry := range snap.WSLimits {
			u.wsLimits[wsID] = entry
		}
	} else if snap.WSRunCaps != nil {
		// Migrate legacy WSRunCaps into wsLimits.
		u.wsLimits = make(map[string]WSLimitEntry, len(snap.WSRunCaps))
		for wsID, capVal := range snap.WSRunCaps {
			u.wsLimits[wsID] = WSLimitEntry{
				Limits:          UsageLimits{MonthlyRunCap: capVal},
				IsAdminOverride: true,
			}
		}
	}
	if snap.Warned80 != nil {
		u.warned80 = make(map[string]bool, len(snap.Warned80))
		for wsID, w := range snap.Warned80 {
			u.warned80[wsID] = w
		}
	}
	if snap.Warned100 != nil {
		u.warned100 = make(map[string]bool, len(snap.Warned100))
		for wsID, w := range snap.Warned100 {
			u.warned100[wsID] = w
		}
	}
	if snap.AnonRollups != nil {
		u.anonRollups = clone2DMetrics(snap.AnonRollups)
	}
	if snap.SeenEvents != nil {
		u.seenEvents = make(map[string]time.Time, len(snap.SeenEvents))
		type evPair struct {
			id string
			ts time.Time
		}
		pairs := make([]evPair, 0, len(snap.SeenEvents))
		for id, ts := range snap.SeenEvents {
			u.seenEvents[id] = ts
			pairs = append(pairs, evPair{id: id, ts: ts})
		}
		sort.Slice(pairs, func(i, j int) bool {
			if !pairs[i].ts.Equal(pairs[j].ts) {
				return pairs[i].ts.Before(pairs[j].ts)
			}
			return pairs[i].id < pairs[j].id
		})
		u.seenOrder = make([]string, len(pairs))
		for i, p := range pairs {
			u.seenOrder[i] = p.id
		}
	}
	if snap.PluginUsage != nil {
		u.pluginUsage = clonePluginUsage(snap.PluginUsage)
	}
}

// --- Internal Helpers ---

func (u *UsageMeter) recordSeenEventLocked(eventID string, now time.Time) {
	u.seenEvents[eventID] = now
	u.seenOrder = append(u.seenOrder, eventID)
	if len(u.seenOrder) <= maxSeenUsageEvents {
		return
	}
	// Evict entries older than seenEventMaxAge first, then FIFO oldest until within bound.
	cutoff := now.Add(-seenEventMaxAge)
	kept := u.seenOrder[:0]
	for _, id := range u.seenOrder {
		ts, ok := u.seenEvents[id]
		if !ok {
			continue
		}
		if ts.Before(cutoff) {
			delete(u.seenEvents, id)
			continue
		}
		kept = append(kept, id)
	}
	for len(kept) > maxSeenUsageEvents {
		evictID := kept[0]
		kept = kept[1:]
		delete(u.seenEvents, evictID)
	}
	u.seenOrder = append([]string(nil), kept...)
}

func validateLimitsNonNegative(lim UsageLimits) error {
	if lim.MonthlyRunCap < 0 || lim.DailyRunCap < 0 || lim.MonthlyTokenCap < 0 ||
		lim.MonthlyCostKRWCap < 0 || lim.MaxAgents < 0 || lim.ExternalReqPerMin < 0 {
		return ErrInvalidUsageLimit
	}
	return nil
}

func exceedsDefault64(override, def int64) bool {
	return override > 0 && def > 0 && override > def
}

func exceedsDefaultInt(override, def int) bool {
	return override > 0 && def > 0 && override > def
}

func resolveCap64(def, override int64, isAdminOverride bool) int64 {
	if override <= 0 {
		return def
	}
	if isAdminOverride || def <= 0 || override < def {
		return override
	}
	return def
}

func resolveCapInt(def, override int, isAdminOverride bool) int {
	if override <= 0 {
		return def
	}
	if isAdminOverride || def <= 0 || override < def {
		return override
	}
	return def
}

func addNestedPeriodMetric(m map[string]map[string]map[string]int64, k1, k2, metric string, delta int64) {
	if m[k1] == nil {
		m[k1] = make(map[string]map[string]int64)
	}
	if m[k1][k2] == nil {
		m[k1][k2] = make(map[string]int64)
	}
	m[k1][k2][metric] += delta
}

func nestedMetric(m map[string]map[string]map[string]int64, k1, k2, metric string) int64 {
	if byK2, ok := m[k1]; ok {
		if metrics, ok := byK2[k2]; ok {
			return metrics[metric]
		}
	}
	return 0
}

func lookupPeriodMap(m map[string]map[string]map[string]int64, k1, k2 string) map[string]int64 {
	if byK2, ok := m[k1]; ok {
		return byK2[k2]
	}
	return nil
}

func cloneMetricMap(in map[string]int64) map[string]int64 {
	out := make(map[string]int64, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func clone2DMetrics(in map[string]map[string]int64) map[string]map[string]int64 {
	out := make(map[string]map[string]int64, len(in))
	for k, v := range in {
		out[k] = cloneMetricMap(v)
	}
	return out
}

func clone3DMetrics(in map[string]map[string]map[string]int64) map[string]map[string]map[string]int64 {
	out := make(map[string]map[string]map[string]int64, len(in))
	for k, v := range in {
		out[k] = clone2DMetrics(v)
	}
	return out
}

func clone4DMetrics(in map[string]map[string]map[string]map[string]int64) map[string]map[string]map[string]map[string]int64 {
	out := make(map[string]map[string]map[string]map[string]int64, len(in))
	for k, v := range in {
		out[k] = clone3DMetrics(v)
	}
	return out
}

func clonePluginUsage(in map[string]map[string]map[string]PluginUsageRecord) map[string]map[string]map[string]PluginUsageRecord {
	out := make(map[string]map[string]map[string]PluginUsageRecord, len(in))
	for wsID, accts := range in {
		acctsCopy := make(map[string]map[string]PluginUsageRecord, len(accts))
		for acctID, plugs := range accts {
			plugsCopy := make(map[string]PluginUsageRecord, len(plugs))
			for plugID, rec := range plugs {
				plugsCopy[plugID] = rec
			}
			acctsCopy[acctID] = plugsCopy
		}
		out[wsID] = acctsCopy
	}
	return out
}
