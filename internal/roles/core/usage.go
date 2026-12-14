// SPDX-License-Identifier: AGPL-3.0-only
package core

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	ErrUnknownUsageMetric = errors.New("usage: metric code not in closed 19-metric allowlist (F-822)")
	ErrWorkspaceQuotaHit  = errors.New("usage: workspace usage quota limit reached (100%)")
)

// closedUsageMetrics is the closed 19-metric allowlist from M-03 §6 (TC-822-9).
var closedUsageMetrics = map[string]struct{}{
	"run_count":                        {},
	"model_token_count":                {},
	"model_cost":                       {},
	"sandbox_seconds":                  {},
	"external_request_count":           {},
	"install_count":                    {},
	"active_workspace_count":           {},
	"tool_call_count":                  {},
	"tool_call_failure_count":          {},
	"tool_call_duration_p50_ms":        {},
	"egress_request_count":             {},
	"egress_blocked_count":             {},
	"remote_server_no_response_count":  {},
	"search_count":                     {},
	"guard_verdict_count":              {},
	"guard_block_count":                {},
	"guard_release_count":              {},
	"false_positive_report_count":      {},
	"guard_failure_count":              {},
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

// UsageMeter implements CP-12 workspace usage metering, 80%/100% quota checks, and E-27 -> E-28 rollup.
type UsageMeter struct {
	clock          func() time.Time
	defaultRunCap  int64

	mu             sync.RWMutex
	wsTotals       map[string]map[string]int64 // wsID -> metric -> total
	wsRunCaps      map[string]int64            // wsID -> custom run cap
	warned80       map[string]bool
	warned100      map[string]bool
	anonRollups    map[string]map[string]int64 // periodBucket -> metric -> total
}

// NewUsageMeter constructs a CP-12 UsageMeter.
func NewUsageMeter(clock func() time.Time) *UsageMeter {
	if clock == nil {
		clock = time.Now
	}
	return &UsageMeter{
		clock:         clock,
		defaultRunCap: 10000,
		wsTotals:      make(map[string]map[string]int64),
		wsRunCaps:     make(map[string]int64),
		warned80:      make(map[string]bool),
		warned100:     make(map[string]bool),
		anonRollups:   make(map[string]map[string]int64),
	}
}

// SetWorkspaceRunCap sets a custom run limit for wsID (used by admin caps and quota tests).
func (u *UsageMeter) SetWorkspaceRunCap(wsID string, cap int64) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.wsRunCaps[wsID] = cap
	u.warned80[wsID] = false
	u.warned100[wsID] = false
}

// Record increments an allowlisted metric for wsID and evaluates 80%/100% thresholds.
func (u *UsageMeter) Record(wsID, metric string, delta int64) (QuotaVerdict, error) {
	if _, ok := closedUsageMetrics[metric]; !ok {
		return QuotaVerdict{}, fmt.Errorf("%w: %q", ErrUnknownUsageMetric, metric)
	}
	if delta < 0 {
		delta = 0
	}

	u.mu.Lock()
	defer u.mu.Unlock()

	if u.wsTotals[wsID] == nil {
		u.wsTotals[wsID] = make(map[string]int64)
	}
	u.wsTotals[wsID][metric] += delta

	bucket := u.clock().UTC().Format("2006-01")
	if u.anonRollups[bucket] == nil {
		u.anonRollups[bucket] = make(map[string]int64)
	}
	u.anonRollups[bucket][metric] += delta

	return u.evaluateQuotaLocked(wsID), nil
}

// CheckQuota evaluates whether wsID is below its 100% limit.
func (u *UsageMeter) CheckQuota(wsID string) QuotaVerdict {
	u.mu.RLock()
	defer u.mu.RUnlock()
	capVal := u.defaultRunCap
	if c, ok := u.wsRunCaps[wsID]; ok && c > 0 {
		capVal = c
	}
	used := u.wsTotals[wsID]["run_count"]
	pct := int((used * 100) / max(1, capVal))
	return QuotaVerdict{
		Allowed:     used < capVal,
		PercentUsed: pct,
	}
}

func (u *UsageMeter) evaluateQuotaLocked(wsID string) QuotaVerdict {
	capVal := u.defaultRunCap
	if c, ok := u.wsRunCaps[wsID]; ok && c > 0 {
		capVal = c
	}
	used := u.wsTotals[wsID]["run_count"]
	pct := int((used * 100) / max(1, capVal))

	v := QuotaVerdict{
		Allowed:     used < capVal,
		PercentUsed: pct,
	}
	if pct >= 100 && !u.warned100[wsID] {
		u.warned100[wsID] = true
		v.ThresholdHit = "100_pct"
	} else if pct >= 80 && !u.warned80[wsID] {
		u.warned80[wsID] = true
		v.ThresholdHit = "80_pct"
	}
	return v
}

// WorkspaceTotals returns a snapshot of metrics for wsID.
func (u *UsageMeter) WorkspaceTotals(wsID string) map[string]int64 {
	u.mu.RLock()
	defer u.mu.RUnlock()
	out := make(map[string]int64, len(u.wsTotals[wsID]))
	for k, v := range u.wsTotals[wsID] {
		out[k] = v
	}
	return out
}

// AnonymousRollup returns the identifier-free E-28 installation rollup for periodBucket ("YYYY-MM").
func (u *UsageMeter) AnonymousRollup(periodBucket string) AnonymousUsageStat {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if periodBucket == "" {
		periodBucket = u.clock().UTC().Format("2006-01")
	}
	totals := make(map[string]int64, len(u.anonRollups[periodBucket]))
	for k, v := range u.anonRollups[periodBucket] {
		totals[k] = v
	}
	return AnonymousUsageStat{
		PeriodBucket: periodBucket,
		Totals:       totals,
	}
}
