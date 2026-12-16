// SPDX-License-Identifier: AGPL-3.0-only
// Package engine safety controls for PR-C:
//   - F-402: Per-GP Guard timeout ceiling (2s hard cap, fail-closed)
//   - F-318: 3-tier Budget enforcement (Steps, Active Time, Wall-Clock 24h, Tokens, Cost, Daily Runs/Cost, 60/min Action rate)
//   - F-319: Canonical 16 termination reason codes, 3-consecutive Tool failures, 3-consecutive Failed Runs auto-pause
//   - F-320: Deterministic Loop Detection (Rules 1-3 + >5 disallowed tools; hash-only persistence in D-45)
//   - F-321: Platform Idempotency-Key, D-46 write-ahead store, safe bounded retries, UnknownOutcome, M0 site-block handler
//   - F-310: C-16 repeated guard block counter (5 blocks / 1 hour auto-pause, non-configurable)
//   - F-314: Background expiry & expiring-soon sweep loop (min(10m, 20% of wait))
package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/lib/canonicaljson"
	"github.com/0xmhha/duckduck/internal/lib/envelope"
	"github.com/0xmhha/duckduck/internal/lib/obs"
	"github.com/0xmhha/duckduck/internal/roles/engine/internal/pluginhost"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

// Canonical F-319 / F-730 §5-2 Termination Reason Codes.
const (
	ReasonCompleted           = "완료"
	ReasonAskBack             = "되물음"
	ReasonBudgetExceeded      = "한도"
	ReasonApprovalRateCap     = "승인 상한"
	ReasonLoopDetected        = "반복"
	ReasonConsecutiveFailures = "연속 실패"
	ReasonFault               = "장애"
	ReasonUserCancelled       = "사용자 취소"
	ReasonRejected            = "거절"
	ReasonEmergencyStop       = "즉시 멈춤"
	ReasonPlatformStopped     = "플랫폼 멈춤"
	ReasonSiteBlocked         = "사이트가 막음"
	ReasonPolicyChanged       = "Policy가 바뀜"
	ReasonMissingPriorHistory = "앞 대화를 불러오지 못함"
	ReasonDeadlineExpired     = "기한"
	ReasonUnknown             = "알 수 없음"
)

// Canonical F-318 / F-310 / F-314 / F-320 / F-321 / F-402 constants.
const (
	// DefaultGuardTimeout is the canonical hard per-GP Guard timeout ceiling (2,000 ms, M-06 §2.7, F-402).
	DefaultGuardTimeout = 2 * time.Second
	// DefaultExpirySweepInterval controls background expiry & expiring-soon polling (F-314).
	DefaultExpirySweepInterval = 5 * time.Second

	DefaultRunMaxSteps        = 50
	MinRunMaxSteps            = 5
	MaxRunMaxSteps            = 500
	DefaultRunMaxActiveSec    = 10 * 60
	MinRunMaxActiveSec        = 60
	MaxRunMaxActiveSec        = 2 * 3600
	DefaultRunMaxWallClockSec = 24 * 3600
	MinRunMaxWallClockSec     = 10 * 60
	MaxRunMaxWallClockSec     = 7 * 24 * 3600
	DefaultRunMaxTokens       = 200_000
	MinRunMaxTokens           = 10_000
	MaxRunMaxTokens           = 2_000_000
	DefaultRunMaxCostKRW      = 1000.0
	MinRunMaxCostKRW          = 100.0
	MaxRunMaxCostKRW          = 50_000.0
	DefaultAgentDailyRuns     = 200
	MinAgentDailyRuns         = 1
	MaxAgentDailyRuns         = 2000
	DefaultAgentDailyCostKRW  = 10_000.0
	MinAgentDailyCostKRW      = 1000.0
	MaxAgentDailyCostKRW      = 500_000.0
	FixedAgentActionRateLimit = 60 // Non-configurable ceiling per minute (SR-63)

	// C-16: 5 guard blocks within 1 hour triggers non-configurable agent auto-pause (F-310).
	GuardBlockPauseWindow    = 1 * time.Hour
	GuardBlockPauseThreshold = 5
	GuardBlockSuggestCount   = 3

	// F-319: 3 consecutive tool failures or 3 consecutive failed Runs trigger stop / auto-pause.
	MaxConsecutiveToolFailures = 3
	MaxConsecutiveFailedRuns   = 3

	// F-320: Deterministic loop detection thresholds.
	LoopToolMaxPatternLen = 5
	LoopToolRepeatCount   = 5
	LoopOutputChunkRunes  = 50
	LoopOutputRepeatCount = 10
	MaxDisallowedTools    = 5

	// F-321: Retry cap for reads and idempotent writes.
	DefaultMaxToolRetries = 3

	// F-314: Approval wait bounds (5m..24h, default 1h).
	MinApprovalWaitTTL     = 5 * time.Minute
	MaxApprovalWaitTTL     = 24 * time.Hour
	DefaultApprovalWaitTTL = 1 * time.Hour
)

// D-46 Idempotency progress states (F-321).
const (
	IdemBeforeStart    = "before_start"    // 시작 전
	IdemStarted        = "started"         // 시작함
	IdemCompleted      = "completed"       // 끝남
	IdemUnknownOutcome = "unknown_outcome" // 결과 불명
)

var (
	ErrBudgetExceeded          = errors.New("engine: run or agent budget limit exceeded (F-318)")
	ErrLoopDetected            = errors.New("engine: repetitive execution loop detected (F-320)")
	ErrIdempotencyStoreFailed  = errors.New("engine: D-46 idempotency record store failed (fail-closed, F-321)")
	ErrIdempotencyArgsMismatch = errors.New("engine: idempotency key reused with different arguments (F-321)")
	ErrUnknownOutcome          = errors.New("engine: action outcome unknown; refusing automatic retry (F-321)")
	ErrGuardTimeout            = errors.New("ERR_GUARD_TIMEOUT_OR_DOWN: guard check exceeded per-GP timeout ceiling (F-402)")
)

// ResolvedBudgets holds validated, clamped F-318 limits for a Run.
type ResolvedBudgets struct {
	MaxSteps          int
	MaxActive         time.Duration
	MaxWallClock      time.Duration
	MaxTokens         int
	MaxCostKRW        float64
	AgentDailyRuns    int
	AgentDailyCostKRW float64
	ActionRatePerMin  int
}

// ResolveBudgets resolves F-318 limits from spec.Budgets with canonical defaults and clamps.
func ResolveBudgets(cfg *rpc.RunBudgetConfig) ResolvedBudgets {
	b := ResolvedBudgets{
		MaxSteps:          DefaultRunMaxSteps,
		MaxActive:         time.Duration(DefaultRunMaxActiveSec) * time.Second,
		MaxWallClock:      time.Duration(DefaultRunMaxWallClockSec) * time.Second,
		MaxTokens:         DefaultRunMaxTokens,
		MaxCostKRW:        DefaultRunMaxCostKRW,
		AgentDailyRuns:    DefaultAgentDailyRuns,
		AgentDailyCostKRW: DefaultAgentDailyCostKRW,
		ActionRatePerMin:  FixedAgentActionRateLimit,
	}
	if cfg == nil {
		return b
	}
	if cfg.MaxSteps > 0 {
		b.MaxSteps = clampInt(cfg.MaxSteps, MinRunMaxSteps, MaxRunMaxSteps)
	}
	if cfg.MaxActiveSeconds > 0 {
		b.MaxActive = time.Duration(clampInt(cfg.MaxActiveSeconds, MinRunMaxActiveSec, MaxRunMaxActiveSec)) * time.Second
	}
	if cfg.MaxWallClockSeconds > 0 {
		b.MaxWallClock = time.Duration(clampInt(cfg.MaxWallClockSeconds, MinRunMaxWallClockSec, MaxRunMaxWallClockSec)) * time.Second
	}
	if cfg.MaxTokens > 0 {
		b.MaxTokens = clampInt(cfg.MaxTokens, MinRunMaxTokens, MaxRunMaxTokens)
	}
	if cfg.MaxCostKRW > 0 {
		b.MaxCostKRW = clampFloat(cfg.MaxCostKRW, MinRunMaxCostKRW, MaxRunMaxCostKRW)
	}
	if cfg.AgentDailyRunCap > 0 {
		b.AgentDailyRuns = clampInt(cfg.AgentDailyRunCap, MinAgentDailyRuns, MaxAgentDailyRuns)
	}
	if cfg.AgentDailyCostKRW > 0 {
		b.AgentDailyCostKRW = clampFloat(cfg.AgentDailyCostKRW, MinAgentDailyCostKRW, MaxAgentDailyCostKRW)
	}
	if cfg.AgentActionRatePerMin > 0 && cfg.AgentActionRatePerMin < FixedAgentActionRateLimit {
		// SR-63: Admin may ONLY lower the 60/min action rate cap, never raise it.
		b.ActionRatePerMin = cfg.AgentActionRatePerMin
	}
	return b
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func clampFloat(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// estimateTokensCostKRW conservatively estimates KRW cost from token counts.
// Per F-318, missing provider pricing uses the highest-tier model upper bound (~0.025 KRW/input token, ~0.075 KRW/output token).
func estimateTokensCostKRW(provider string, promptTokens, outputTokens int) float64 {
	if strings.EqualFold(strings.TrimSpace(provider), "local_mock") {
		// Small non-zero accounting so cost budgets are still observable in local dev/tests.
		return float64(promptTokens+outputTokens) * 0.001
	}
	return float64(promptTokens)*0.025 + float64(outputTokens)*0.075
}

// --- F-402 Per-GP Guard Timeout Ceiling ---

func (s *Server) guardTimeoutFor(gp rpc.GuardPoint) time.Duration {
	if s.guardTimeout > 0 {
		return s.guardTimeout
	}
	switch gp {
	case rpc.GP1, rpc.GP2, rpc.GP3, rpc.GP4, rpc.GP5, rpc.GP6, rpc.GP7, rpc.GP8, rpc.GP9:
		return DefaultGuardTimeout
	default:
		return DefaultGuardTimeout
	}
}

// --- F-318 Budget Checks & Counters ---

func dailyCounterKey(wsID, agentID string, now time.Time) string {
	return wsID + "|" + agentID + "|" + now.UTC().Format("2006-01-02")
}

func (s *Server) checkAndIncrementAgentDailyRun(wsID, agentID string, budgets ResolvedBudgets, now time.Time) (int, bool) {
	key := dailyCounterKey(wsID, agentID, now)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.agentDailyRuns == nil {
		s.agentDailyRuns = make(map[string]int)
	}
	cur := s.agentDailyRuns[key]
	if cur >= budgets.AgentDailyRuns {
		return cur, false
	}
	s.agentDailyRuns[key] = cur + 1
	return cur + 1, true
}

func (s *Server) addAgentDailyCost(wsID, agentID string, delta float64, now time.Time) float64 {
	if delta <= 0 {
		return 0
	}
	key := dailyCounterKey(wsID, agentID, now)
	s.mu.Lock()
	if s.agentDailyCost == nil {
		s.agentDailyCost = make(map[string]float64)
	}
	s.agentDailyCost[key] += delta
	total := s.agentDailyCost[key]
	s.mu.Unlock()
	_ = s.persistEngineMeta()
	return total
}

func (s *Server) getAgentDailyCost(wsID, agentID string, now time.Time) float64 {
	key := dailyCounterKey(wsID, agentID, now)
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.agentDailyCost[key]
}

// allowAgentActionRate enforces the fixed 60 actions/min per-agent rate ceiling (F-318, SR-63).
func (s *Server) allowAgentActionRate(wsID, agentID string, limit int, now time.Time) bool {
	if limit <= 0 || limit > FixedAgentActionRateLimit {
		limit = FixedAgentActionRateLimit
	}
	key := pauseKey(wsID, agentID)
	cutoff := now.Add(-time.Minute)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.agentActionHits == nil {
		s.agentActionHits = make(map[string][]time.Time)
	}
	hits := s.agentActionHits[key]
	kept := hits[:0]
	for _, ts := range hits {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= limit {
		s.agentActionHits[key] = kept
		return false
	}
	s.agentActionHits[key] = append(kept, now)
	return true
}

// checkRunBudgets checks all F-318 Run & Agent limits. Returns ("", true) if within budget,
// or (detail, false) when any limit is reached.
func (s *Server) checkRunBudgets(st *runState) (string, bool) {
	now := s.nowFn().UTC()
	st.mu.Lock()
	budgets := ResolveBudgets(effectivePolicyLocked(st).Budgets)
	if s.maxRunActiveOverride > 0 {
		budgets.MaxActive = s.maxRunActiveOverride
	}
	if s.maxRunWallOverride > 0 {
		budgets.MaxWallClock = s.maxRunWallOverride
	}
	activeElapsed := st.activeDuration
	if !st.activeResumedAt.IsZero() {
		activeElapsed += now.Sub(st.activeResumedAt)
	}
	wallDeadline := st.wallClockDeadline
	if wallDeadline.IsZero() {
		wallDeadline = st.startedAt.Add(budgets.MaxWallClock)
	}
	stepsCount := len(st.steps)
	totalTokens := st.promptTokens + st.outputTokens
	runCost := st.estimatedCostKRW
	wsID := st.workspaceID
	agentID := st.agentID
	st.mu.Unlock()

	if !now.Before(wallDeadline) {
		return fmt.Sprintf("wall_clock_lifetime (%s)", budgets.MaxWallClock), false
	}
	if activeElapsed >= budgets.MaxActive {
		return fmt.Sprintf("active_time (%s >= %s)", activeElapsed.Round(time.Second), budgets.MaxActive), false
	}
	if stepsCount >= budgets.MaxSteps {
		return fmt.Sprintf("step_count (%d/%d)", stepsCount, budgets.MaxSteps), false
	}
	if totalTokens >= budgets.MaxTokens {
		return fmt.Sprintf("model_tokens (%d/%d)", totalTokens, budgets.MaxTokens), false
	}
	if runCost >= budgets.MaxCostKRW {
		return fmt.Sprintf("run_cost_krw (%.2f/%.2f)", runCost, budgets.MaxCostKRW), false
	}
	if dailyCost := s.getAgentDailyCost(wsID, agentID, now); dailyCost >= budgets.AgentDailyCostKRW {
		return fmt.Sprintf("agent_daily_cost_krw (%.2f/%.2f)", dailyCost, budgets.AgentDailyCostKRW), false
	}
	return "", true
}

func (s *Server) pauseActiveTimerLocked(st *runState, now time.Time) {
	if !st.activeResumedAt.IsZero() {
		if delta := now.Sub(st.activeResumedAt); delta > 0 {
			st.activeDuration += delta
		}
		st.activeResumedAt = time.Time{}
	}
}

func (s *Server) resumeActiveTimerLocked(st *runState, now time.Time) {
	if st.activeResumedAt.IsZero() {
		st.activeResumedAt = now
	}
}

func (s *Server) stopRunForBudget(ctx context.Context, st *runState, detail string) *rpc.TriggerRunResp {
	now := s.nowFn().UTC()
	st.mu.Lock()
	s.pauseActiveTimerLocked(st, now)
	st.terminationReason = ReasonBudgetExceeded
	st.responseText = fmt.Sprintf("정한 한도(%s)에 닿아 실행을 멈췄어요.", detail)
	if st.pendingApproval != nil && (st.pendingApproval.Status == "pending" || st.pendingApproval.Status == "open") {
		st.pendingApproval.Status = "cancelled"
	}
	st.appendStepLocked("think", StepSkipped, "budget limit reached (F-318): "+detail, "", false, now, now)
	_ = s.transitionRunLocked(ctx, st, StatusStopped, ReasonBudgetExceeded, "limit")
	st.mu.Unlock()

	s.notifyCoreRunEvent(st, "limit_reached_stopped", "정한 한도에 닿아 멈췄어요",
		fmt.Sprintf("실행 한도(%s)에 도달해 작업을 멈췄어요.", detail), false, "")
	return s.snapshot(st)
}

// --- F-320 Deterministic Loop Detection (Hash-only, persisted in D-45) ---

// NormalizedToolCallHash computes a deterministic SHA-256 hash of (toolName, normalizedArgs)
// trimming whitespace and lowercasing string values so trivial formatting variations are caught (AC-320-4).
func NormalizedToolCallHash(toolName string, args map[string]any) string {
	normArgs := normalizeAnyForLoopHash(args)
	h, _, err := canonicaljson.HashV1(struct {
		Tool string `json:"tool"`
		Args any    `json:"args"`
	}{
		Tool: strings.ToLower(strings.TrimSpace(toolName)),
		Args: normArgs,
	})
	if err != nil {
		sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(toolName))))
		return hex.EncodeToString(sum[:])
	}
	return h
}

func normalizeAnyForLoopHash(v any) any {
	switch x := v.(type) {
	case string:
		return strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(x)), " "))
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			lk := strings.ToLower(strings.TrimSpace(k))
			// Strip common volatile timestamp/nonce fields from loop equivalence hash.
			if lk == "timestamp" || lk == "nonce" || lk == "request_id" || lk == "idempotency_key" {
				continue
			}
			out[lk] = normalizeAnyForLoopHash(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = normalizeAnyForLoopHash(item)
		}
		return out
	default:
		return v
	}
}

// HasRepeatingToolPattern checks F-320 Rule 1:
// any contiguous repeating pattern of length 1..5 repeated 5 consecutive times at the tail of seq.
func HasRepeatingToolPattern(seq []string) (patternLen int, found bool) {
	n := len(seq)
	for patLen := 1; patLen <= LoopToolMaxPatternLen; patLen++ {
		needed := patLen * LoopToolRepeatCount
		if n < needed {
			continue
		}
		base := n - needed
		match := true
		for rep := 1; rep < LoopToolRepeatCount && match; rep++ {
			for k := 0; k < patLen; k++ {
				if seq[base+k] != seq[base+rep*patLen+k] {
					match = false
					break
				}
			}
		}
		if match {
			return patLen, true
		}
	}
	return 0, false
}

// RecordAndCheckOutputChunks implements F-320 Rule 2:
// hashes 50-rune chunks of Model output (storing ONLY hashes + counts) and returns true
// if any chunk reaches 10 occurrences (TC-320-2).
func RecordAndCheckOutputChunks(counts map[string]int, text string) (string, int, bool) {
	trimmed := strings.TrimSpace(text)
	runes := []rune(trimmed)
	if len(runes) < LoopOutputChunkRunes {
		return "", 0, false
	}
	// Stride by chunk size (and check overlapping repeated substrings inside single long output too).
	step := LoopOutputChunkRunes
	for i := 0; i+LoopOutputChunkRunes <= len(runes); i += step {
		chunk := string(runes[i : i+LoopOutputChunkRunes])
		sum := sha256.Sum256([]byte(chunk))
		h := hex.EncodeToString(sum[:16])
		counts[h]++
		if counts[h] >= LoopOutputRepeatCount {
			return h, counts[h], true
		}
	}
	return "", 0, false
}

func (s *Server) stopRunForLoop(ctx context.Context, st *runState, detail string) *rpc.TriggerRunResp {
	now := s.nowFn().UTC()
	st.mu.Lock()
	s.pauseActiveTimerLocked(st, now)
	st.terminationReason = ReasonLoopDetected
	st.responseText = "같은 작업이나 출력이 반복되어 안전을 위해 실행을 멈췄어요."
	st.appendStepLocked("think", StepSkipped, "loop detected (F-320): "+detail, "", false, now, now)
	_ = s.transitionRunLocked(ctx, st, StatusStopped, ReasonLoopDetected, "limit")
	st.mu.Unlock()

	s.notifyCoreRunEvent(st, "run_failed", "반복 동작이 감지되어 멈췄어요",
		"에이전트가 같은 동작을 반복해 실행을 멈췄어요 ("+detail+").", false, "")
	return s.snapshot(st)
}

// --- F-321 Platform Idempotency-Key & D-46 Write-Ahead Store ---

// IdempotencyRecord is the persisted D-46 record (contains ZERO raw PII/args, only hashes & refs).
type IdempotencyRecord struct {
	Key           string    `json:"key"`
	WorkspaceID   string    `json:"workspace_id"`
	RunID         string    `json:"run_id"`
	StepID        string    `json:"step_id"`
	ArgsHash      string    `json:"args_hash"`
	Status        string    `json:"status"` // before_start | started | completed | unknown_outcome
	ResultSummary string    `json:"result_summary,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// ComputeIdempotencyKey deterministically generates a platform Idempotency-Key
// strictly from (runID, stepID, actionSeq) with ZERO PII (F-321, TC-321-1, TC-321-5).
func ComputeIdempotencyKey(runID, stepID string, actionSeq int) string {
	h := sha256.New()
	h.Write([]byte("dd-idem-v1\x00"))
	h.Write([]byte(runID))
	h.Write([]byte{0})
	h.Write([]byte(stepID))
	h.Write([]byte{0})
	h.Write([]byte(strconv.Itoa(actionSeq)))
	return "ddk-idem-" + hex.EncodeToString(h.Sum(nil)[:16])
}

func (s *Server) idempotencyStorePath() string {
	if s.dataDir == "" {
		return ""
	}
	return filepath.Join(s.dataDir, "idempotency.enc")
}

func (s *Server) loadIdempotencyRecords() error {
	path := s.idempotencyStorePath()
	if path == "" || len(s.localDEK) == 0 {
		return nil
	}
	ct, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var records map[string]*IdempotencyRecord
	if err := envelope.DecryptBody("engine.idempotency", "installation", "", "d46-v1", s.localDEK, ct, &records); err != nil {
		return fmt.Errorf("engine: decrypt idempotency.enc: %w", err)
	}
	s.mu.Lock()
	for k, rec := range records {
		s.idempotency[k] = rec
	}
	s.mu.Unlock()
	return nil
}

func (s *Server) persistIdempotencyRecords() error {
	if s.failIdempotencyForTest != nil {
		if err := s.failIdempotencyForTest(); err != nil {
			return fmt.Errorf("%w: %v", ErrIdempotencyStoreFailed, err)
		}
	}
	path := s.idempotencyStorePath()
	if path == "" || len(s.localDEK) == 0 {
		return nil
	}
	s.mu.RLock()
	copyMap := make(map[string]*IdempotencyRecord, len(s.idempotency))
	for k, v := range s.idempotency {
		cp := *v
		copyMap[k] = &cp
	}
	s.mu.RUnlock()

	ct, err := envelope.EncryptBody("engine.idempotency", "installation", "", "d46-v1", s.localDEK, copyMap)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrIdempotencyStoreFailed, err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("%w: %v", ErrIdempotencyStoreFailed, err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, ct, 0o600); err != nil {
		return fmt.Errorf("%w: %v", ErrIdempotencyStoreFailed, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("%w: %v", ErrIdempotencyStoreFailed, err)
	}
	return nil
}

// GetIdempotencyRecord inspects a D-46 idempotency record by key (for testing & audit verification).
func (s *Server) GetIdempotencyRecord(key string) (*IdempotencyRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.idempotency[key]
	if !ok || rec == nil {
		return nil, false
	}
	cp := *rec
	return &cp, true
}

// beginWriteIdempotency enforces F-321 write-ahead D-46 recording, argument-mismatch rejection,
// duplicate completion short-circuit, and non-idempotent crash-recovery unknown_outcome escalation.
func (s *Server) beginWriteIdempotency(wsID, runID, stepID, key, argsHash string, idempotentTool bool) (existing *IdempotencyRecord, err error) {
	now := s.nowFn().UTC()
	s.mu.Lock()
	if s.idempotency == nil {
		s.idempotency = make(map[string]*IdempotencyRecord)
	}
	cur, ok := s.idempotency[key]
	if ok && cur != nil {
		if cur.ArgsHash != argsHash {
			s.mu.Unlock()
			return nil, fmt.Errorf("%w: key=%s", ErrIdempotencyArgsMismatch, key)
		}
		switch cur.Status {
		case IdemCompleted:
			cp := *cur
			s.mu.Unlock()
			return &cp, nil
		case IdemUnknownOutcome:
			s.mu.Unlock()
			return nil, fmt.Errorf("%w: key=%s", ErrUnknownOutcome, key)
		case IdemStarted:
			if !idempotentTool {
				cur.Status = IdemUnknownOutcome
				cur.UpdatedAt = now
				s.mu.Unlock()
				_ = s.persistIdempotencyRecords()
				return nil, fmt.Errorf("%w: non-idempotent write interrupted while started (key=%s)", ErrUnknownOutcome, key)
			}
			// Idempotent tool previously started -> safe to retry with same key.
			cur.UpdatedAt = now
			s.mu.Unlock()
			if pErr := s.persistIdempotencyRecords(); pErr != nil {
				return nil, pErr
			}
			return nil, nil
		}
	}
	// Write-ahead: record "before_start" then transition to "started" BEFORE outbound dispatch (TC-321-4).
	rec := &IdempotencyRecord{
		Key:         key,
		WorkspaceID: wsID,
		RunID:       runID,
		StepID:      stepID,
		ArgsHash:    argsHash,
		Status:      IdemBeforeStart,
		UpdatedAt:   now,
	}
	s.idempotency[key] = rec
	s.mu.Unlock()

	if pErr := s.persistIdempotencyRecords(); pErr != nil {
		s.mu.Lock()
		delete(s.idempotency, key)
		s.mu.Unlock()
		return nil, pErr
	}

	s.mu.Lock()
	rec.Status = IdemStarted
	rec.UpdatedAt = s.nowFn().UTC()
	s.mu.Unlock()

	if pErr := s.persistIdempotencyRecords(); pErr != nil {
		return nil, pErr
	}
	return nil, nil
}

func (s *Server) finishWriteIdempotency(key, status, resultSummary string) {
	if key == "" {
		return
	}
	s.mu.Lock()
	if rec := s.idempotency[key]; rec != nil {
		rec.Status = status
		rec.ResultSummary = truncatePreview(resultSummary, 512)
		rec.UpdatedAt = s.nowFn().UTC()
	}
	s.mu.Unlock()
	_ = s.persistIdempotencyRecords()
}

func isRetryableToolError(err error) bool {
	if err == nil {
		return false
	}
	if isFailClosedToolError(err) ||
		errors.Is(err, pluginhost.ErrPluginBlocked) ||
		errors.Is(err, pluginhost.ErrSiteBlocked) ||
		errors.Is(err, pluginhost.ErrAdapterNotEnabled) ||
		errors.Is(err, ErrIdempotencyArgsMismatch) ||
		errors.Is(err, ErrIdempotencyStoreFailed) ||
		errors.Is(err, ErrUnknownOutcome) {
		return false
	}
	if errors.Is(err, pluginhost.ErrTransientUpstream) {
		return true
	}
	lower := strings.ToLower(err.Error())
	// F-502 / OD-65: ERR_ISOLATION_UNAVAILABLE (503) is a deterministic fail-closed policy refusal, NEVER a retryable transient outage.
	if strings.Contains(lower, "err_isolation_unavailable") {
		return false
	}
	return strings.Contains(lower, "timeout") ||
		strings.Contains(lower, "deadline") ||
		strings.Contains(lower, "connection reset") ||
		strings.Contains(lower, "eof") ||
		strings.Contains(lower, "broken pipe") ||
		strings.Contains(lower, "temporary") ||
		strings.Contains(lower, "502") ||
		strings.Contains(lower, "503") ||
		strings.Contains(lower, "504")
}

// --- F-310 C-16 Repeated Guard-Block Auto-Pause (5 Blocks / 1 Hour) ---

func (s *Server) recordAgentGuardBlock(ctx context.Context, wsID, agentID, runID, ruleID string) (count int, autoPaused bool) {
	if wsID == "" || agentID == "" {
		return 0, false
	}
	// F-322 / F-150: Test runs MUST NEVER increment C-16 guard-block counters,
	// trigger auto-pause, or emit emergency_stop audit/notifications.
	if runID != "" {
		s.mu.RLock()
		st := s.runs[runID]
		s.mu.RUnlock()
		if st != nil {
			st.mu.Lock()
			isTest := st.isTestRun
			st.mu.Unlock()
			if isTest {
				return 0, false
			}
		}
	}
	now := s.nowFn().UTC()
	cutoff := now.Add(-GuardBlockPauseWindow)
	key := pauseKey(wsID, agentID)

	s.mu.Lock()
	if s.agentBlockHits == nil {
		s.agentBlockHits = make(map[string][]time.Time)
	}
	hits := s.agentBlockHits[key]
	kept := hits[:0]
	for _, ts := range hits {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	s.agentBlockHits[key] = kept
	count = len(kept)
	alreadyPaused := s.pausedAgents[key] != ""
	if count >= GuardBlockPauseThreshold && !alreadyPaused {
		s.pausedAgents[key] = "guard_blocked_limit_c16"
		autoPaused = true
	}
	s.mu.Unlock()

	_ = s.persistEngineMeta()

	if s.logger != nil {
		s.logger.Warn("engine.guard_block_recorded",
			"event", "guard_blocked",
			"agent_id", agentID,
			"run_id", runID,
			"status", strconv.Itoa(count),
		)
	}

	if autoPaused {
		// C-16: 5 blocks within 1 hour -> auto-pause agent & emit urgent security incident notification + audit!
		s.appendAuditBestEffort(ctx, rpc.AuditAppendReq{
			WorkspaceID: wsID,
			ChainScope:  "scoped",
			EventKind:   "emergency_stop",
			ActorKind:   "role",
			TargetRefs:  []string{"agent:" + agentID, "reason:guard_blocked_5_in_1h"},
			RunID:       runID,
			Result:      "ok",
		})
		s.notifyCoreAgentEvent(wsID, agentID, runID, "agent_stopped_security_incident",
			"안전을 위해 에이전트를 멈췄어요",
			"1시간 안에 보안 가드 차단이 5회 발생해 에이전트를 자동으로 일시 정지했어요 (C-16).",
			true, "guard_blocked_5_in_1h")
	} else if count >= GuardBlockSuggestCount {
		s.notifyCoreAgentEvent(wsID, agentID, runID, "security_block",
			"가드가 막은 일이 있어요",
			fmt.Sprintf("반복 차단(%d회)이 감지되었어요. Brain '하지 말 것' 규칙에 %s 관련 제한 추가를 검토해 보세요.", count, ruleID),
			false, "")
	}
	return count, autoPaused
}

// --- F-319 3-Consecutive-Failed-Runs Auto-Pause ---

func (s *Server) recordRunTerminalOutcome(ctx context.Context, st *runState) {
	st.mu.Lock()
	wsID := st.workspaceID
	agentID := st.agentID
	runID := st.runID
	trigKey := st.triggerID
	if trigKey == "" {
		trigKey = st.triggerKind
	}
	status := st.status
	reason := st.terminationReason
	isTest := st.isTestRun
	st.mu.Unlock()

	if isTest || wsID == "" || agentID == "" {
		return
	}
	key := wsID + "|" + agentID + "|" + trigKey
	pKey := pauseKey(wsID, agentID)

	autoPaused := false
	s.mu.Lock()
	if s.consecutiveFailedRuns == nil {
		s.consecutiveFailedRuns = make(map[string]int)
	}
	switch status {
	case StatusCompleted:
		s.consecutiveFailedRuns[key] = 0
	case StatusFailed:
		// OD-130: Only StatusFailed counts; StatusStopped ("사이트가 막음") NEVER counts here!
		if reason != ReasonSiteBlocked {
			s.consecutiveFailedRuns[key]++
			if s.consecutiveFailedRuns[key] >= MaxConsecutiveFailedRuns && s.pausedAgents[pKey] == "" {
				s.pausedAgents[pKey] = "3_consecutive_failed_runs"
				autoPaused = true
			}
		}
	}
	s.mu.Unlock()
	_ = s.persistEngineMeta()

	if autoPaused {
		s.appendAuditBestEffort(ctx, rpc.AuditAppendReq{
			WorkspaceID: wsID,
			ChainScope:  "scoped",
			EventKind:   "emergency_stop",
			ActorKind:   "role",
			TargetRefs:  []string{"agent:" + agentID, "reason:3_consecutive_failed_runs"},
			RunID:       runID,
			Result:      "ok",
		})
		s.notifyCoreRunEvent(st, "agent_stopped_security_incident",
			"연속 실패로 에이전트를 일시 정지했어요",
			"같은 트리거에서 실행이 3회 연속 실패해 에이전트를 일시 정지했어요 (F-319).",
			true, "3_consecutive_failed_runs")
	}
}

// --- F-314 Approval Deadline Computation & Background Expiry Sweep ---

// computeApprovalDeadline computes the earliest of:
//  1. now + agentApprovalWait (default s.approvalTTL, clamped 5m..24h when configured via F-104)
//  2. now + triggerShorterWait (may ONLY shorten, never extend)
//  3. st.wallClockDeadline (Run lifetime ceiling from F-318)
func (s *Server) computeApprovalDeadline(now time.Time, st *runState) time.Time {
	wait := s.approvalTTL
	if wait <= 0 {
		wait = DefaultApprovalWaitTTL
	}
	if st.spec != nil && st.spec.ApprovalWaitTimeoutSecs > 0 {
		d := time.Duration(st.spec.ApprovalWaitTimeoutSecs) * time.Second
		if d < MinApprovalWaitTTL {
			d = MinApprovalWaitTTL
		}
		if d > MaxApprovalWaitTTL {
			d = MaxApprovalWaitTTL
		}
		wait = d
	}
	if st.spec != nil && st.spec.TriggerWaitTimeoutSecs > 0 {
		td := time.Duration(st.spec.TriggerWaitTimeoutSecs) * time.Second
		if td < wait {
			wait = td
		}
	}
	deadline := now.Add(wait)
	if !st.wallClockDeadline.IsZero() && st.wallClockDeadline.Before(deadline) {
		deadline = st.wallClockDeadline
	}
	return deadline
}

func (s *Server) computeBlockChoiceDeadline(now time.Time, st *runState) time.Time {
	wait := s.blockChoiceTTL
	if wait <= 0 {
		wait = DefaultBlockChoiceTTL
	}
	deadline := now.Add(wait)
	if !st.wallClockDeadline.IsZero() && st.wallClockDeadline.Before(deadline) {
		deadline = st.wallClockDeadline
	}
	return deadline
}

// ExpiringSoonLeadTime computes the F-314 expiring-soon lead window: min(10m, 20% of wait duration).
func ExpiringSoonLeadTime(createdAt, expiresAt time.Time) time.Duration {
	total := expiresAt.Sub(createdAt)
	if total <= 0 {
		return 0
	}
	twentyPct := total / 5
	if twentyPct > 10*time.Minute {
		return 10 * time.Minute
	}
	return twentyPct
}

func (s *Server) startExpirySweepLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = DefaultExpirySweepInterval
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.SweepExpiredRuns(ctx)
			}
		}
	}()
}

// SweepExpiredRuns scans all non-terminal waiting runs, emits expiring-soon warnings
// at min(10m, 20% of wait) once, enforces Run 24h wall-clock lifetime even while waiting
// (AC-318-3), and expires overdue approvals/block choices with audit, cleanup, and Core sync (F-314).
// Exported for deterministic unit tests.
func (s *Server) SweepExpiredRuns(ctx context.Context) int {
	now := s.nowFn().UTC()
	s.mu.RLock()
	candidates := make([]*runState, 0, len(s.runs))
	for _, st := range s.runs {
		candidates = append(candidates, st)
	}
	s.mu.RUnlock()

	expiredCount := 0
	for _, st := range candidates {
		var (
			didExpire       bool
			didWallStop     bool
			didExpiringSoon bool
			pendingID       string
			wsID            string
			agentID         string
			runID           string
		)

		st.mu.Lock()
		isWaiting := st.status == StatusWaitingApproval || st.status == StatusBlocked || st.status == StatusWaitingTakeover
		if !isWaiting {
			st.mu.Unlock()
			continue
		}
		wsID = st.workspaceID
		agentID = st.agentID
		runID = st.runID

		// Check 1 (F-318 AC-318-3): Run wall-clock lifetime expires even while waiting!
		if !st.wallClockDeadline.IsZero() && !now.Before(st.wallClockDeadline) {
			if st.pendingApproval != nil && (st.pendingApproval.Status == "pending" || st.pendingApproval.Status == "open") {
				st.pendingApproval.Status = "cancelled"
			}
			st.terminationReason = ReasonBudgetExceeded
			st.responseText = "실행 전체 수명 한도(24시간)가 지나 대기 중이던 작업을 멈췄어요."
			st.appendStepLocked("action_guard", StepSkipped, "run wall-clock lifetime expired while waiting (F-318/AC-318-3)", "", false, now, now)
			_ = s.transitionRunLocked(ctx, st, StatusStopped, ReasonBudgetExceeded, "limit")
			st.finishedAt = now
			didWallStop = true
			st.mu.Unlock()
		} else if st.pendingApproval != nil && !st.pendingApproval.ExpiresAt.IsZero() {
			pending := st.pendingApproval
			pendingID = pending.ApprovalID
			// Check 2 (F-314): Approval / Block-choice deadline reached!
			if !now.Before(pending.ExpiresAt) {
				pending.Status = "expired"
				st.priorApprovalStatus = "expired"
				st.terminationReason = ReasonDeadlineExpired
				st.responseText = "답이 없어 대기 중이던 작업을 하지 않았어요."
				st.appendStepLocked("action_guard", StepSkipped, "pending approval/block-choice expired (F-314)", "", false, now, now)
				_ = s.transitionRunLocked(ctx, st, StatusExpired, ReasonDeadlineExpired, "limit")
				st.finishedAt = now
				didExpire = true
				st.mu.Unlock()
			} else if !st.expiringSoonSent {
				// Check 3 (F-314): Expiring-soon warning once at min(10m, 20% of wait duration).
				lead := ExpiringSoonLeadTime(pending.CreatedAt, pending.ExpiresAt)
				if lead > 0 && !now.Before(pending.ExpiresAt.Add(-lead)) {
					st.expiringSoonSent = true
					_ = s.persistCheckpointLocked(ctx, st)
					didExpiringSoon = true
				}
				st.mu.Unlock()
			} else {
				st.mu.Unlock()
			}
		} else {
			st.mu.Unlock()
		}

		if didWallStop {
			expiredCount++
			s.cleanupTerminalRun(st)
			s.notifyCoreRunEvent(st, "limit_reached_stopped", "정한 한도에 닿아 멈췄어요",
				"실행 수명 한도에 도달해 대기 중이던 작업을 멈췄어요.", false, "")
			continue
		}
		if didExpire {
			expiredCount++
			s.appendAuditBestEffort(ctx, rpc.AuditAppendReq{
				WorkspaceID: wsID,
				ChainScope:  "workspace",
				EventKind:   "approval_expired",
				ActorKind:   "role",
				TargetRefs:  []string{"agent:" + agentID, "run:" + runID, "approval:" + pendingID},
				RunID:       runID,
				Result:      "ok",
			})
			s.cleanupTerminalRun(st)
			s.notifyCoreRunEvent(st, "approval_expired_not_done", "답이 없어 하지 않았어요",
				"승인 또는 선택 기한이 지나 작업을 실행하지 않았어요.", false, "")
			continue
		}
		if didExpiringSoon {
			s.notifyCoreRunEvent(st, "approval_expiring", "승인 기한이 얼마 남지 않았어요",
				"곧 승인 대기 기한이 만료돼요. 승인함에서 확인해 주세요.", false, "")
		}
	}
	return expiredCount
}

// --- Core Event / Auto-Pause Notification Helpers ---

func (s *Server) notifyCoreRunEvent(st *runState, eventKind, title, body string, autoPause bool, pauseReason string) {
	if s.core == nil || st == nil {
		return
	}
	// F-322 / F-150: Test runs emit ZERO Core notifications and NEVER auto-pause agents.
	st.mu.Lock()
	isTest := st.isTestRun
	st.mu.Unlock()
	if isTest {
		return
	}
	snap := s.snapshot(st)
	notifyCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = s.core.PostJSON(notifyCtx, "/internal/v1/run/update", "run.update", rpc.RunUpdateNotifyReq{
		WorkspaceID:       st.workspaceID,
		AgentID:           st.agentID,
		IsTestRun:         snap.IsTestRun,
		Run:               snap,
		EventKind:         eventKind,
		NotificationTitle: title,
		NotificationBody:  body,
		AutoPauseAgent:    autoPause,
		AutoPauseReason:   pauseReason,
	}, nil)
	if s.logger != nil && eventKind != "" {
		s.logger.Info("engine.run_event",
			"event", eventKind,
			"agent_id", st.agentID,
			"run_id", st.runID,
			"status", snap.Status,
			"reason_code", snap.TerminationReason,
		)
	}
}

func (s *Server) notifyCoreAgentEvent(wsID, agentID, runID, eventKind, title, body string, autoPause bool, pauseReason string) {
	if s.core == nil {
		return
	}
	s.mu.RLock()
	st := s.runs[runID]
	s.mu.RUnlock()
	var snap *rpc.TriggerRunResp
	if st != nil {
		st.mu.Lock()
		isTest := st.isTestRun
		st.mu.Unlock()
		if isTest {
			// F-322 / F-150: Test runs emit ZERO Core notifications and NEVER auto-pause agents.
			return
		}
		snap = s.snapshot(st)
	} else {
		snap = &rpc.TriggerRunResp{RunID: runID, Status: StatusStopped}
	}
	notifyCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = s.core.PostJSON(notifyCtx, "/internal/v1/run/update", "run.update", rpc.RunUpdateNotifyReq{
		WorkspaceID:       wsID,
		AgentID:           agentID,
		IsTestRun:         snap.IsTestRun,
		Run:               snap,
		EventKind:         eventKind,
		NotificationTitle: title,
		NotificationBody:  body,
		AutoPauseAgent:    autoPause,
		AutoPauseReason:   pauseReason,
	}, nil)
	if s.logger != nil {
		s.logger.Warn("engine.agent_event",
			"event", eventKind,
			"agent_id", agentID,
			"run_id", runID,
			"reason_code", pauseReason,
		)
	}
}

// --- OD-46 Deterministic Integration-First Domain Check (F-308) ---

// findIntegrationToolForURL returns enabled non-web_read integration tools in blocks
// whose ServiceDomains (or AllowedDomains if ServiceDomains is empty) explicitly cover
// targetURL's host (F-603 / OD-46).
func findIntegrationToolForURL(blocks []rpc.RuntimeBlock, targetURL string) []string {
	host := extractHostURL(targetURL)
	if host == "" {
		return nil
	}
	var names []string
	for _, b := range blocks {
		if !b.Enabled || b.Kind != manifest.BlockKindTool || pluginhost.IsWebReadTool(b.Name, b) {
			continue
		}
		domains := b.ServiceDomains
		if len(domains) == 0 {
			domains = b.AllowedDomains
		}
		for _, dom := range domains {
			normDom := extractHostURL(dom)
			if normDom == "" || strings.Contains(normDom, "*") {
				continue
			}
			if strings.EqualFold(normDom, host) {
				n := b.Name
				if n == "" {
					n = b.BlockID
				}
				if !slices.Contains(names, n) {
					names = append(names, n)
				}
				break
			}
		}
	}
	return names
}

func extractHostURL(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		s = s[:idx]
	}
	if idx := strings.IndexByte(s, ':'); idx >= 0 {
		s = s[:idx]
	}
	return strings.ToLower(strings.TrimSpace(s))
}

func formatSiteBlockReason(err error) string {
	if err == nil {
		return "접근 거부"
	}
	lower := strings.ToLower(err.Error())
	switch {
	case strings.Contains(lower, "captcha") || strings.Contains(lower, "recaptcha") || strings.Contains(lower, "turnstile") || strings.Contains(lower, "자동 입력"):
		return "자동 입력 방지 문자"
	case strings.Contains(lower, "403") || strings.Contains(lower, "forbidden") || strings.Contains(lower, "denied") || strings.Contains(lower, "거부"):
		return "접근 거부"
	default:
		return "차단 화면"
	}
}

func safeErrorLogCode(err error) string {
	return obs.SafeError(err)
}
