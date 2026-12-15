// SPDX-License-Identifier: AGPL-3.0-only
// Package core F-302 Schedule Trigger (IANA timezone, >=5m interval, (trigger_id, scheduled_at)
// deduplication, overlap guard, overdue >30m skip logging, assembly sync, 3-consecutive-failure
// auto-pause) and F-304 Condition-Watch Trigger (3 mandatory hard caps, edge-triggered false->true
// evaluation, read-only sandboxd+GP-6 polling, immediate site-block stop, cap carryover resume).
package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/lib/queue"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/audit"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

// Canonical F-302 & F-304 limits (OD-26, C-04, consistency-report.md §6).
const (
	ScheduleMinInterval = 5 * time.Minute

	WatchMinIntervalSecs       = 5 * 60           // 5 minutes
	WatchDefaultIntervalSecs   = 15 * 60          // 15 minutes
	WatchMinDurationSecs       = 1 * 3600         // 1 hour
	WatchDefaultDurationSecs   = 30 * 24 * 3600   // 30 days
	WatchMaxDurationSecs       = 90 * 24 * 3600   // 90 days
	WatchDefaultMaxCostKRW     = 3000.0           // 3,000 KRW
	WatchMaxCostKRW            = 30000.0          // 30,000 KRW
	WatchPerCheckCostKRW       = 5.0              // Conservative per-check accounting
	WatchMaxConsecutiveFails   = 3
	ScheduleMaxConsecutiveFail = 3
)

// WatchCheckResult is the outcome of a single read-only condition-watch poll (F-304).
type WatchCheckResult struct {
	CleanText      string
	ServiceBlocked bool
	BlockReason    string
	Err            error
}

// WatchFetcherFunc fetches read-only external text for an F-304 Condition-Watch Trigger.
type WatchFetcherFunc func(ctx context.Context, workspaceID, targetURL string, allowlist []string) WatchCheckResult

// ResolveTriggerLocation resolves an IANA timezone name (defaulting to UTC when empty).
func ResolveTriggerLocation(tz string) (*time.Location, error) {
	name := strings.TrimSpace(tz)
	if name == "" {
		return time.UTC, nil
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return nil, fmt.Errorf("올바른 시간대(IANA Timezone)가 아니에요: %q", tz)
	}
	return loc, nil
}

// ValidateScheduleInterval enforces F-302 minimum recurrence interval of 5 minutes (TC-302-4).
func ValidateScheduleInterval(sched *queue.CronSchedule, loc *time.Location) error {
	if sched == nil {
		return errors.New("empty cron schedule")
	}
	if loc == nil {
		loc = time.UTC
	}
	cur := time.Date(2026, 1, 1, 0, 0, 0, 0, loc)
	prev := sched.NextFireTime(cur)
	if prev.IsZero() {
		return errors.New("예약 표현식에서 다음 실행 시각을 계산할 수 없어요")
	}
	// Check up to 12 consecutive fire pairs so burst expressions like "0,2 * * * *" are caught too.
	for i := 0; i < 12; i++ {
		next := sched.NextFireTime(prev)
		if next.IsZero() {
			break
		}
		if next.Sub(prev) < ScheduleMinInterval {
			return fmt.Errorf("예약 반복 주기는 최소 5분 이상이어야 해요 (현재 간격: %s)", next.Sub(prev))
		}
		prev = next
	}
	return nil
}

// ComputeNextFireTimes calculates up to count upcoming fire timestamps in RFC3339 (F-727).
func ComputeNextFireTimes(cronExpr, tz string, from time.Time, count int) []string {
	if count <= 0 {
		return nil
	}
	sched, err := queue.ParseCron(cronExpr)
	if err != nil {
		return nil
	}
	loc, err := ResolveTriggerLocation(tz)
	if err != nil {
		loc = time.UTC
	}
	cur := from.In(loc)
	out := make([]string, 0, count)
	for i := 0; i < count; i++ {
		next := sched.NextFireTime(cur)
		if next.IsZero() {
			break
		}
		out = append(out, next.Format(time.RFC3339))
		cur = next
	}
	return out
}

// ValidateConditionWatchCaps enforces the 3 mandatory F-304 hard caps (OD-26, C-04, AC-304-3, TC-304-5, TC-304-10).
func ValidateConditionWatchCaps(checkIntervalSecs, maxDurationSecs int, maxCostKRW float64, requireLoggedInBrowser bool) error {
	if requireLoggedInBrowser {
		return errors.New("M0에서는 로그인된 브라우저 조건 감시를 지원하지 않아요 (OD-112). 공개 웹 읽기 또는 연동 도구를 사용해 주세요.")
	}
	if checkIntervalSecs <= 0 || maxDurationSecs <= 0 || maxCostKRW <= 0 {
		return errors.New("조건 감시는 감시 기간, 확인 주기, 감시 비용 상한 3가지를 모두 지정해야 시작할 수 있어요 (무제한 불가).")
	}
	if checkIntervalSecs < WatchMinIntervalSecs {
		return fmt.Errorf("조건 감시 확인 주기는 최소 5분(%d초) 이상이어야 해요.", WatchMinIntervalSecs)
	}
	if maxDurationSecs < WatchMinDurationSecs || maxDurationSecs > WatchMaxDurationSecs {
		return fmt.Errorf("조건 감시 기간은 1시간~90일 범위여야 해요.")
	}
	if maxCostKRW > WatchMaxCostKRW {
		return fmt.Errorf("조건 감시 비용 상한은 최대 %.0f원 이하여야 해요.", WatchMaxCostKRW)
	}
	return nil
}

// EvaluateWatchCondition deterministically evaluates an F-304 condition expression against
// sanitized external text WITHOUT invoking any LLM, returning (met, shortContentHash).
func EvaluateWatchCondition(expr, cleanText, prevHash string) (bool, string) {
	sum := sha256.Sum256([]byte(cleanText))
	newHash := hex.EncodeToString(sum[:8])

	e := strings.TrimSpace(expr)
	lower := strings.ToLower(e)
	switch {
	case lower == "changed":
		return prevHash != "" && newHash != prevHash, newHash
	case strings.HasPrefix(lower, "contains:"):
		needle := strings.TrimSpace(e[len("contains:"):])
		return needle != "" && strings.Contains(strings.ToLower(cleanText), strings.ToLower(needle)), newHash
	case strings.HasPrefix(lower, "not_contains:"):
		needle := strings.TrimSpace(e[len("not_contains:"):])
		return needle != "" && !strings.Contains(strings.ToLower(cleanText), strings.ToLower(needle)), newHash
	case strings.HasPrefix(lower, "eq:"):
		want := strings.TrimSpace(e[len("eq:"):])
		return strings.EqualFold(strings.TrimSpace(cleanText), want), newHash
	case strings.HasPrefix(lower, "lt:"), strings.HasPrefix(lower, "lte:"), strings.HasPrefix(lower, "gt:"), strings.HasPrefix(lower, "gte:"):
		op, rawThresh, _ := strings.Cut(lower, ":")
		thresh, err := strconv.ParseFloat(strings.TrimSpace(rawThresh), 64)
		if err != nil {
			return false, newHash
		}
		val, ok := extractFirstNumber(cleanText)
		if !ok {
			return false, newHash
		}
		switch op {
		case "lt":
			return val < thresh, newHash
		case "lte":
			return val <= thresh, newHash
		case "gt":
			return val > thresh, newHash
		case "gte":
			return val >= thresh, newHash
		}
	}
	// Fallback substring match for plain non-empty condition strings.
	if e != "" {
		return strings.Contains(strings.ToLower(cleanText), lower), newHash
	}
	return false, newHash
}

func extractFirstNumber(text string) (float64, bool) {
	var cur strings.Builder
	hasDigit := false
	flush := func() (float64, bool) {
		if !hasDigit {
			cur.Reset()
			return 0, false
		}
		s := strings.ReplaceAll(cur.String(), ",", "")
		cur.Reset()
		hasDigit = false
		v, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return 0, false
		}
		return v, true
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		if (c >= '0' && c <= '9') || c == ',' || c == '.' || (c == '-' && cur.Len() == 0) {
			if c >= '0' && c <= '9' {
				hasDigit = true
			}
			cur.WriteByte(c)
		} else if hasDigit {
			if v, ok := flush(); ok {
				return v, true
			}
		} else {
			cur.Reset()
		}
	}
	return flush()
}

// syncAssemblyScheduleTriggersLocked synchronizes enabled schedule trigger blocks from an
// agent's Assembly (`Config["cron_expr"]`) with `s.triggers` (F-123 / F-302 single source of truth).
// Caller MUST hold s.mu.
func (s *Server) syncAssemblyScheduleTriggersLocked(wsID, agentID string, blocks []RuntimeBlock, now time.Time) {
	seenBlockIDs := make(map[string]bool)
	nowStr := now.UTC().Format(time.RFC3339)

	for _, blk := range blocks {
		if blk.Kind != string(manifest.BlockKindTrigger) || len(blk.Config) == 0 {
			continue
		}
		rawCron, _ := blk.Config["cron_expr"].(string)
		cronExpr := strings.TrimSpace(rawCron)
		if cronExpr == "" {
			continue
		}
		tz, _ := blk.Config["timezone"].(string)
		loc, err := ResolveTriggerLocation(tz)
		if err != nil {
			continue
		}
		sched, err := queue.ParseCron(cronExpr)
		if err != nil || ValidateScheduleInterval(sched, loc) != nil {
			continue
		}
		prompt, _ := blk.Config["prompt"].(string)
		seenBlockIDs[blk.ID] = true

		var existing *AgentTrigger
		for _, tr := range s.triggers {
			if tr != nil && tr.WorkspaceID == wsID && tr.AgentID == agentID && tr.SourceBlockID == blk.ID {
				existing = tr
				break
			}
		}
		if existing != nil {
			existing.CronExpr = cronExpr
			existing.Timezone = strings.TrimSpace(tz)
			existing.Prompt = strings.TrimSpace(prompt)
			existing.Enabled = blk.Enabled
			existing.Name = blk.Name
			existing.NextFireTimes = ComputeNextFireTimes(cronExpr, existing.Timezone, now, 3)
		} else {
			tid := newCoreID("trg")
			s.triggers[tid] = &AgentTrigger{
				ID:            tid,
				WorkspaceID:   wsID,
				AgentID:       agentID,
				Kind:          "schedule",
				Name:          blk.Name,
				CronExpr:      cronExpr,
				Timezone:      strings.TrimSpace(tz),
				SourceBlockID: blk.ID,
				Prompt:        strings.TrimSpace(prompt),
				Enabled:       blk.Enabled,
				NextFireTimes: ComputeNextFireTimes(cronExpr, tz, now, 3),
				CreatedAt:     nowStr,
			}
		}
	}

	// Disable/remove orphaned block-synced schedule triggers removed from assembly.
	for tid, tr := range s.triggers {
		if tr != nil && tr.WorkspaceID == wsID && tr.AgentID == agentID && tr.SourceBlockID != "" && !seenBlockIDs[tr.SourceBlockID] {
			delete(s.triggers, tid)
		}
	}
}

// EvaluateDueScheduleTriggers evaluates all enabled F-302 schedule triggers in their configured
// IANA timezone, enforcing (trigger_id, scheduled_at) dedupe, overlap prevention, >30m late skip
// intake recording ("늦어서 하지 않음"), and 3-consecutive-failure auto-pause. Exported for tests.
func (s *Server) EvaluateDueScheduleTriggers(ctx context.Context) int {
	nowUTC := s.clock().UTC()
	type dueItem struct {
		trigger     *AgentTrigger
		agent       *Agent
		scheduledAt time.Time
	}
	var due []dueItem
	var skippedRecords []IntakeRecord
	updatedState := false

	s.mu.Lock()
	if s.firedScheduleKeys == nil {
		s.firedScheduleKeys = make(map[string]time.Time)
	}
	if s.inFlightTriggers == nil {
		s.inFlightTriggers = make(map[string]string)
	}
	for _, tr := range s.triggers {
		if tr == nil || tr.Kind != "schedule" || !tr.Enabled || strings.TrimSpace(tr.CronExpr) == "" {
			continue
		}
		ag := s.agents[tr.AgentID]
		if ag == nil || ag.WorkspaceID != tr.WorkspaceID || ag.State != "active" {
			continue
		}
		loc, tzErr := ResolveTriggerLocation(tr.Timezone)
		if tzErr != nil {
			loc = time.UTC
		}
		sched, err := queue.ParseCron(tr.CronExpr)
		if err != nil {
			continue
		}
		nowLocal := nowUTC.In(loc)
		lastChecked := nowLocal.Add(-time.Minute)
		if tr.LastFiredAt != "" {
			if parsed, err := time.Parse(time.RFC3339, tr.LastFiredAt); err == nil {
				lastChecked = parsed.In(loc)
			}
		} else if tr.CreatedAt != "" {
			if parsed, err := time.Parse(time.RFC3339, tr.CreatedAt); err == nil {
				lastChecked = parsed.In(loc)
			}
		}

		fireAt, shouldFire, skipped := sched.ResolveDueFire(lastChecked, nowLocal, queue.DefaultOverdueSkipWindow)
		tr.NextFireTimes = ComputeNextFireTimes(tr.CronExpr, tr.Timezone, nowUTC, 3)

		if shouldFire {
			dedupeKey := tr.ID + ":" + fireAt.UTC().Format(time.RFC3339)
			// F-302 MUST: At most 1 Run per (trigger_id, scheduled_at) (AC-302-3, QA-22).
			if _, dup := s.firedScheduleKeys[dedupeKey]; dup {
				continue
			}
			// F-302 MUST: Overlap guard — skip if previous Run for this trigger is still active.
			if prevRunID, active := s.inFlightTriggers[tr.ID]; active && prevRunID != "" {
				tr.LastFiredAt = fireAt.UTC().Format(time.RFC3339)
				s.firedScheduleKeys[dedupeKey] = nowUTC
				updatedState = true
				skippedRecords = append(skippedRecords, IntakeRecord{
					ID:          newCoreID("intk"),
					WorkspaceID: tr.WorkspaceID,
					AgentID:     tr.AgentID,
					TriggerKind: "schedule",
					IntakeKey:   dedupeKey,
					Provenance:  manifest.ProvenanceOwner,
					Accepted:    false,
					Reason:      "previous_run_still_active",
					OccurredAt:  nowUTC,
				})
				continue
			}
			tr.LastFiredAt = fireAt.UTC().Format(time.RFC3339)
			s.firedScheduleKeys[dedupeKey] = nowUTC
			s.inFlightTriggers[tr.ID] = "pending:" + dedupeKey
			due = append(due, dueItem{
				trigger:     cloneTrigger(tr),
				agent:       cloneAgent(ag),
				scheduledAt: fireAt.UTC(),
			})
		} else if skipped > 0 {
			tr.LastFiredAt = nowUTC.Format(time.RFC3339)
			updatedState = true
			skippedRecords = append(skippedRecords, IntakeRecord{
				ID:          newCoreID("intk"),
				WorkspaceID: tr.WorkspaceID,
				AgentID:     tr.AgentID,
				TriggerKind: "schedule",
				IntakeKey:   tr.ID + ":late:" + nowUTC.Format(time.RFC3339),
				Provenance:  manifest.ProvenanceOwner,
				Accepted:    false,
				Reason:      "늦어서 하지 않음",
				OccurredAt:  nowUTC,
			})
		}
	}
	if len(due) > 0 || updatedState {
		_ = s.saveSnapshotLocked()
	}
	s.mu.Unlock()

	for _, rec := range skippedRecords {
		s.appendIntakeRecord(rec)
	}

	fired := 0
	for _, item := range due {
		if ctx.Err() != nil {
			s.clearTriggerInFlight(item.trigger.ID)
			break
		}
		if err := s.ValidateBackgroundJobContext(ctx, item.trigger.WorkspaceID, "schedule_trigger"); err != nil {
			s.clearTriggerInFlight(item.trigger.ID)
			continue
		}
		prompt := strings.TrimSpace(item.trigger.Prompt)
		if prompt == "" {
			prompt = "예약된 작업을 실행해 주세요."
		}
		runObj, err := s.executeTriggeredRun(ctx, item.trigger, item.agent, "schedule", manifest.ProvenanceOwner, prompt)
		if err != nil {
			s.clearTriggerInFlight(item.trigger.ID)
			// Only count actual engine execution failures (not L0/paused/quota intake rejections) toward consecutive failures.
			if !strings.Contains(err.Error(), "trigger intake rejected") {
				s.recordScheduleTriggerOutcome(ctx, item.trigger.ID, item.trigger.WorkspaceID, item.agent.ID, item.agent.Name, "failed", "")
			}
			continue
		}
		fired++
		if runObj != nil {
			if runObj.Status == "completed" || runObj.Status == "failed" || runObj.Status == "stopped" || runObj.Status == "expired" {
				s.clearTriggerInFlight(item.trigger.ID)
			} else {
				s.mu.Lock()
				s.inFlightTriggers[item.trigger.ID] = runObj.ID
				s.mu.Unlock()
			}
			s.recordScheduleTriggerOutcome(ctx, item.trigger.ID, item.trigger.WorkspaceID, item.agent.ID, item.agent.Name, runObj.Status, "")
		} else {
			s.clearTriggerInFlight(item.trigger.ID)
		}
	}
	return fired
}

func (s *Server) clearTriggerInFlight(triggerID string) {
	s.mu.Lock()
	delete(s.inFlightTriggers, triggerID)
	s.mu.Unlock()
}

func (s *Server) recordScheduleTriggerOutcome(ctx context.Context, triggerID, wsID, agentID, agentName, status, terminationReason string) {
	shouldPause := false
	s.mu.Lock()
	tr := s.triggers[triggerID]
	if tr != nil {
		switch status {
		case "completed":
			tr.ConsecutiveFailures = 0
		case "failed":
			if terminationReason != "사이트가 막음" {
				tr.ConsecutiveFailures++
				if tr.ConsecutiveFailures >= ScheduleMaxConsecutiveFail {
					shouldPause = true
					if ag := s.agents[agentID]; ag != nil && ag.WorkspaceID == wsID {
						ag.State = "stopped"
						ag.UpdatedAt = s.clock().UTC().Format(time.RFC3339)
					}
				}
			}
		}
		_ = s.saveSnapshotLocked()
	}
	s.mu.Unlock()

	if shouldPause {
		if s.engineClient != nil {
			_, _ = s.callEngineEmergencyStop(ctx, rpc.EmergencyStopReq{
				WorkspaceID: wsID,
				AgentID:     agentID,
				Reason:      "schedule_3_consecutive_failures",
			})
		}
		s.notifyRouter.Route(NotifyInput{
			WorkspaceID: wsID,
			AgentID:     agentID,
			AgentName:   agentName,
			EventKind:   "agent_stopped_security_incident",
			Title:       fmt.Sprintf("\"%s\" 예약 실행 3회 연속 실패로 일시 정지했어요", agentName),
			Body:        "예약 실행이 3회 연속 실패해 에이전트를 자동으로 일시 정지했어요 (F-302/F-319).",
			TargetRef:   triggerID,
		})
	}
}

// --- F-304 Condition-Watch Polling Loop & Pause/Resume Handlers ---

func (s *Server) startConditionWatchLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 15 * time.Second
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.EvaluateDueConditionWatches(ctx)
			}
		}
	}()
}

// EvaluateDueConditionWatches polls all due enabled F-304 Condition-Watch Triggers without invoking
// any Model, enforcing the 3 hard caps, edge-triggering (false->true only), immediate site-block
// stop (0 retries), and 3-consecutive-failure stop. Exported for deterministic unit tests.
func (s *Server) EvaluateDueConditionWatches(ctx context.Context) int {
	now := s.clock().UTC()
	type watchCandidate struct {
		trigger   *AgentTrigger
		agent     *Agent
		allowlist []string
	}
	var candidates []watchCandidate

	s.mu.Lock()
	for _, tr := range s.triggers {
		if tr == nil || tr.Kind != "condition_watch" || !tr.Enabled {
			continue
		}
		ag := s.agents[tr.AgentID]
		if ag == nil || ag.WorkspaceID != tr.WorkspaceID || ag.State != "active" {
			continue
		}
		// Skip if previous watch-spawned Run is still non-terminal (F-304 overlap guard).
		if prevRunID, active := s.inFlightTriggers[tr.ID]; active && prevRunID != "" {
			continue
		}
		// Check if due by check_interval_secs.
		if tr.LastCheckedAt != "" {
			if last, err := time.Parse(time.RFC3339, tr.LastCheckedAt); err == nil {
				interval := time.Duration(tr.CheckIntervalSecs) * time.Second
				if interval < time.Duration(WatchMinIntervalSecs)*time.Second {
					interval = time.Duration(WatchMinIntervalSecs) * time.Second
				}
				if now.Sub(last) < interval {
					continue
				}
			}
		}
		allowlist := []string(nil)
		if liveBrain, ok := s.brainStore.GetLive(ag.ID); ok && liveBrain != nil {
			allowlist = append([]string(nil), liveBrain.AllowedDomains...)
		}
		candidates = append(candidates, watchCandidate{
			trigger:   cloneTrigger(tr),
			agent:     cloneAgent(ag),
			allowlist: allowlist,
		})
	}
	s.mu.Unlock()

	triggered := 0
	for _, cand := range candidates {
		if ctx.Err() != nil {
			break
		}
		if err := s.ValidateBackgroundJobContext(ctx, cand.trigger.WorkspaceID, "condition_watch"); err != nil {
			continue
		}
		// Skip if effective autonomy is L0 (F-304 MUST).
		if s.effectiveAgentAutonomy(cand.trigger.WorkspaceID, cand.agent) == manifest.AutonomyL0 {
			continue
		}

		// 1. Check Watch Duration & Cost Caps BEFORE polling (OD-26, AC-304-3).
		capHit, capReason := s.checkAndUpdateWatchCaps(cand.trigger.ID, now, 0)
		if capHit {
			s.stopWatchTrigger(cand.trigger.ID, cand.trigger.WorkspaceID, cand.agent.ID, cand.agent.Name,
				"cap_reached", "limit_reached_stopped", "정한 한도에 닿아 감시를 멈췄어요", capReason)
			continue
		}

		// 1b. Inspect outbound watch target through GP-5 before read-only poll (F-304 line 422).
		if s.guardClient != nil {
			gp5Resp, gErr := s.callGuardCheck(ctx, rpc.GuardCheckReq{
				GP:             rpc.GP5,
				WorkspaceID:    cand.trigger.WorkspaceID,
				AgentID:        cand.agent.ID,
				Provenance:     manifest.ProvenancePlatform,
				DataClass:      manifest.DataClassC0,
				Destination:    cand.trigger.WatchTarget,
				AllowedDomains: cand.allowlist,
				Content:        cand.trigger.WatchTarget,
			})
			if gErr != nil || gp5Resp == nil || gp5Resp.Verdict == rpc.VerdictBlock {
				s.recordWatchCheckFailure(cand.trigger.ID, cand.trigger.WorkspaceID, cand.agent.ID, cand.agent.Name, now)
				continue
			}
		}

		// 2. Execute read-only poll WITHOUT Model (sandboxd web_read or injected WatchFetcher).
		pollRes := s.pollWatchTarget(ctx, cand.trigger.WorkspaceID, cand.trigger.WatchTarget, cand.allowlist)

		// Charge per-check cost to BOTH watch cost cap AND agent usage (F-304 MUST).
		_, _ = s.usageMeter.Record(cand.trigger.WorkspaceID, "watch_check_count", 1)
		costHit, costReason := s.checkAndUpdateWatchCaps(cand.trigger.ID, now, WatchPerCheckCostKRW)

		// 3. Site automation block / CAPTCHA / access denied -> STOP IMMEDIATELY on 1st hit, 0 retries (OD-126, TC-304-9)!
		if pollRes.ServiceBlocked {
			blockMethod := sanitizeSiteBlockMethod(pollRes.BlockReason)
			safeHost := extractWatchHost(cand.trigger.WatchTarget)
			body := fmt.Sprintf("이 사이트가 자동 접근을 막았다. 직접 확인해 달라 (%s · %s)", safeHost, blockMethod)
			s.stopWatchTrigger(cand.trigger.ID, cand.trigger.WorkspaceID, cand.agent.ID, cand.agent.Name,
				"site_blocked", "site_blocked_run_ended", "사이트가 자동 접근을 막았어요", body)
			continue
		}

		// 4. Check failure (network/sandbox/GP-6 error): single failure logs only; 3 consecutive -> stop & notify once (TC-304-3).
		if pollRes.Err != nil {
			s.recordWatchCheckFailure(cand.trigger.ID, cand.trigger.WorkspaceID, cand.agent.ID, cand.agent.Name, now)
			if costHit {
				s.stopWatchTrigger(cand.trigger.ID, cand.trigger.WorkspaceID, cand.agent.ID, cand.agent.Name,
					"cap_reached", "limit_reached_stopped", "정한 한도에 닿아 감시를 멈췄어요", costReason)
			}
			continue
		}

		// 5. Inspect watched text through GP-6 Guard (fail-closed -> counts as check failure, SR-26).
		cleanText := pollRes.CleanText
		if s.guardClient != nil {
			gp6Resp, gErr := s.callGuardCheck(ctx, rpc.GuardCheckReq{
				GP:          rpc.GP6,
				WorkspaceID: cand.trigger.WorkspaceID,
				AgentID:     cand.agent.ID,
				Provenance:  manifest.ProvenanceExternal,
				DataClass:   manifest.DataClassC0,
				Content:     cleanText,
			})
			if gErr != nil || gp6Resp == nil || gp6Resp.Verdict == rpc.VerdictBlock {
				s.recordWatchCheckFailure(cand.trigger.ID, cand.trigger.WorkspaceID, cand.agent.ID, cand.agent.Name, now)
				continue
			}
			if gp6Resp.SanitizedText != "" {
				cleanText = gp6Resp.SanitizedText
			}
		}

		// 6. Deterministic edge-triggered evaluation (false -> true ONLY, AC-304-4, TC-304-2).
		met, newHash := EvaluateWatchCondition(cand.trigger.ConditionExpr, cleanText, cand.trigger.LastValueHash)
		var shouldWake bool
		var stopOnceMet bool

		s.mu.Lock()
		if cur := s.triggers[cand.trigger.ID]; cur != nil {
			prevMet := cur.LastConditionMet
			cur.LastCheckedAt = now.Format(time.RFC3339)
			cur.NextCheckAt = now.Add(time.Duration(cur.CheckIntervalSecs) * time.Second).Format(time.RFC3339)
			cur.LastValueHash = newHash
			cur.ConsecutiveFailures = 0
			cur.LastConditionMet = met
			shouldWake = !prevMet && met
			stopOnceMet = cur.StopOnceMet
			if shouldWake && stopOnceMet {
				cur.Enabled = false
				cur.StopReason = "condition_met"
			}
			_ = s.saveSnapshotLocked()
		}
		s.mu.Unlock()

		if shouldWake {
			s.notifyRouter.Route(NotifyInput{
				WorkspaceID: cand.trigger.WorkspaceID,
				AgentID:     cand.agent.ID,
				AgentName:   cand.agent.Name,
				EventKind:   "watch_condition_met",
				Title:       fmt.Sprintf("%s · 지켜보던 조건이 맞았어요", cand.agent.Name),
				Body:        fmt.Sprintf("감시 대상(%s)이 설정한 조건을 충족해 작업을 시작해요.", extractWatchHost(cand.trigger.WatchTarget)),
				TargetRef:   cand.trigger.ID,
			})
			prompt := strings.TrimSpace(cand.trigger.Prompt)
			if prompt == "" {
				prompt = fmt.Sprintf("조건 감시(%s) 조건이 충족되었습니다. 결과를 확인하고 안내해 주세요.", cand.trigger.Name)
			}
			if _, err := s.executeTriggeredRun(ctx, cand.trigger, cand.agent, "condition_watch", manifest.ProvenanceExternal, prompt); err == nil {
				triggered++
			}
		}

		if costHit && !(shouldWake && stopOnceMet) {
			s.stopWatchTrigger(cand.trigger.ID, cand.trigger.WorkspaceID, cand.agent.ID, cand.agent.Name,
				"cap_reached", "limit_reached_stopped", "정한 한도에 닿아 감시를 멈췄어요", costReason)
		}
	}
	return triggered
}

func (s *Server) pollWatchTarget(ctx context.Context, wsID, targetURL string, allowlist []string) WatchCheckResult {
	if s.watchFetcher != nil {
		return s.watchFetcher(ctx, wsID, targetURL, allowlist)
	}
	if s.sandboxdClient == nil {
		return WatchCheckResult{Err: errors.New("sandboxd client unavailable for condition watch")}
	}
	watchRunID := "watch-" + fmt.Sprintf("%d", s.clock().UTC().UnixNano())
	watchStepID := "poll-1"
	var proof *rpc.VerdictProof
	if s.guardClient != nil {
		gp4Resp, gErr := s.callGuardCheck(ctx, rpc.GuardCheckReq{
			GP:             rpc.GP4,
			WorkspaceID:    wsID,
			RunID:          watchRunID,
			StepID:         watchStepID,
			Provenance:     manifest.ProvenancePlatform,
			DataClass:      manifest.DataClassC0,
			Destination:    extractWatchHost(targetURL),
			ToolName:       "web_read",
			ActionKind:     manifest.ActionKindNone,
			AllowedDomains: allowlist,
			Content:        targetURL,
		})
		if gErr != nil {
			return WatchCheckResult{Err: fmt.Errorf("condition watch GP-4 check failed: %w", gErr)}
		}
		if gp4Resp == nil || gp4Resp.Verdict == rpc.VerdictBlock || gp4Resp.Proof == nil {
			return WatchCheckResult{Err: errors.New("condition watch blocked by GP-4 guard")}
		}
		proof = gp4Resp.Proof
	}
	var resp rpc.WebReadResp
	err := s.sandboxdClient.PostJSON(ctx, "/sandbox/v1/web-read", "sandbox.web_read", rpc.WebReadReq{
		WorkspaceID: wsID,
		RunID:       watchRunID,
		StepID:      watchStepID,
		URL:         targetURL,
		Allowlist:   allowlist,
		ProfileName: "web_read",
		Proof:       proof,
	}, &resp)
	if err != nil {
		return WatchCheckResult{Err: err}
	}
	return WatchCheckResult{
		CleanText:      resp.CleanText,
		ServiceBlocked: resp.ServiceBlocked,
		BlockReason:    resp.BlockReason,
	}
}

func (s *Server) checkAndUpdateWatchCaps(triggerID string, now time.Time, addCost float64) (bool, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tr := s.triggers[triggerID]
	if tr == nil {
		return false, ""
	}
	if addCost > 0 {
		tr.UsedCostKRW += addCost
	}
	var activeElapsed int64
	if tr.WatchStartedAt != "" {
		if started, err := time.Parse(time.RFC3339, tr.WatchStartedAt); err == nil && now.After(started) {
			activeElapsed = int64(now.Sub(started).Seconds())
		}
	}
	totalUsedDur := tr.UsedDurationSecs + activeElapsed
	if tr.MaxDurationSecs > 0 && totalUsedDur >= int64(tr.MaxDurationSecs) {
		tr.UsedDurationSecs = int64(tr.MaxDurationSecs)
		return true, "감시 기간 상한에 도달해 조건 감시를 종료했어요."
	}
	if tr.WatchExpiresAt != "" {
		if exp, err := time.Parse(time.RFC3339, tr.WatchExpiresAt); err == nil && !now.Before(exp) {
			tr.UsedDurationSecs = int64(tr.MaxDurationSecs)
			return true, "감시 기간 상한에 도달해 조건 감시를 종료했어요."
		}
	}
	if tr.MaxCostKRW > 0 && tr.UsedCostKRW >= tr.MaxCostKRW {
		return true, fmt.Sprintf("감시 비용 상한(%.0f원)에 도달해 조건 감시를 종료했어요.", tr.MaxCostKRW)
	}
	return false, ""
}

func (s *Server) stopWatchTrigger(triggerID, wsID, agentID, agentName, stopReason, eventKind, title, body string) {
	s.mu.Lock()
	if tr := s.triggers[triggerID]; tr != nil {
		now := s.clock().UTC()
		if tr.WatchStartedAt != "" {
			if started, err := time.Parse(time.RFC3339, tr.WatchStartedAt); err == nil && now.After(started) {
				tr.UsedDurationSecs += int64(now.Sub(started).Seconds())
			}
			tr.WatchStartedAt = ""
		}
		tr.Enabled = false
		tr.StopReason = stopReason
		_ = s.saveSnapshotLocked()
	}
	s.mu.Unlock()

	s.notifyRouter.Route(NotifyInput{
		WorkspaceID: wsID,
		AgentID:     agentID,
		AgentName:   agentName,
		EventKind:   eventKind,
		Title:       title,
		Body:        body,
		TargetRef:   triggerID,
	})
}

func (s *Server) recordWatchCheckFailure(triggerID, wsID, agentID, agentName string, now time.Time) {
	shouldStop := false
	s.mu.Lock()
	if tr := s.triggers[triggerID]; tr != nil {
		tr.LastCheckedAt = now.Format(time.RFC3339)
		tr.NextCheckAt = now.Add(time.Duration(tr.CheckIntervalSecs) * time.Second).Format(time.RFC3339)
		tr.ConsecutiveFailures++
		if tr.ConsecutiveFailures >= WatchMaxConsecutiveFails {
			shouldStop = true
		}
		_ = s.saveSnapshotLocked()
	}
	s.mu.Unlock()

	if shouldStop {
		s.stopWatchTrigger(triggerID, wsID, agentID, agentName,
			"consecutive_failures", "run_failed", "조건 감시가 연속 실패로 멈췄어요",
			"조건 감시 확인이 3회 연속 실패해 감시를 자동으로 멈췄어요 (F-304).")
	}
}

// handlePauseTrigger pauses a schedule or condition_watch trigger ("감시 멈추기", F-304/F-727).
func (s *Server) handlePauseTrigger(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID, tid string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	if _, ok := s.getWorkspaceAgent(ra.wsID, agentID); !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	now := s.clock().UTC()
	s.mu.Lock()
	tr, ok := s.triggers[tid]
	if !ok || tr == nil || tr.WorkspaceID != ra.wsID || tr.AgentID != agentID {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "트리거를 찾을 수 없어요.")
		return
	}
	if tr.Kind == "condition_watch" && tr.WatchStartedAt != "" {
		if started, err := time.Parse(time.RFC3339, tr.WatchStartedAt); err == nil && now.After(started) {
			tr.UsedDurationSecs += int64(now.Sub(started).Seconds())
		}
		tr.WatchStartedAt = ""
	}
	tr.Enabled = false
	tr.StopReason = "사용자가 멈춤"
	out := cloneTrigger(tr)
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "agent_settings_changed",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + agentID, "trigger:" + tid, "action:pause"},
		Result:         "ok",
	})
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{"trigger": out})
}

// handleResumeTrigger resumes a stopped condition_watch or schedule trigger ("감시 다시 켜기", F-304/F-727).
// Strictly carries over remaining duration & remaining cost (NEVER resets used caps, TC-304-11/12).
func (s *Server) handleResumeTrigger(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID, tid string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	ag, ok := s.getWorkspaceAgent(ra.wsID, agentID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	if ag.State != "active" {
		writeError(w, http.StatusConflict, "agent_not_active", "에이전트가 켜져 있어야 감시를 다시 켤 수 있어요.")
		return
	}
	if s.effectiveAgentAutonomy(ra.wsID, ag) == manifest.AutonomyL0 {
		writeError(w, http.StatusConflict, "autonomy_l0", "자율 수준이 L0이라 자동 감시를 다시 켤 수 없어요.")
		return
	}

	now := s.clock().UTC()
	s.mu.Lock()
	tr, exists := s.triggers[tid]
	if !exists || tr == nil || tr.WorkspaceID != ra.wsID || tr.AgentID != agentID {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "트리거를 찾을 수 없어요.")
		return
	}
	if tr.Kind == "condition_watch" {
		remDuration := int64(tr.MaxDurationSecs) - tr.UsedDurationSecs
		remCost := tr.MaxCostKRW - tr.UsedCostKRW
		if remDuration <= 0 {
			s.mu.Unlock()
			writeError(w, http.StatusConflict, "watch_cap_exhausted", "남은 감시 기간이 없어 다시 켤 수 없어요 (TC-304-12).")
			return
		}
		if remCost <= 0 {
			s.mu.Unlock()
			writeError(w, http.StatusConflict, "watch_cap_exhausted", "남은 감시 비용 한도가 없어 다시 켤 수 없어요 (TC-304-12).")
			return
		}
		tr.WatchStartedAt = now.Format(time.RFC3339)
		tr.WatchExpiresAt = now.Add(time.Duration(remDuration) * time.Second).Format(time.RFC3339)
	}
	tr.Enabled = true
	tr.StopReason = ""
	tr.ConsecutiveFailures = 0
	out := cloneTrigger(tr)
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "agent_settings_changed",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + agentID, "trigger:" + tid, "action:resume"},
		Result:         "ok",
	})
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{"trigger": out})
}

func sanitizeSiteBlockMethod(raw string) string {
	lower := strings.ToLower(raw)
	switch {
	case strings.Contains(lower, "captcha") || strings.Contains(lower, "turnstile") || strings.Contains(lower, "자동 입력"):
		return "자동 입력 방지 문자"
	case strings.Contains(lower, "403") || strings.Contains(lower, "forbidden") || strings.Contains(lower, "denied") || strings.Contains(lower, "거부"):
		return "접근 거부"
	default:
		return "차단 화면"
	}
}

func extractWatchHost(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.Index(s, "://"); idx >= 0 {
		s = s[idx+3:]
	}
	if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		s = s[:idx]
	}
	if s == "" {
		return "(감시 대상)"
	}
	return s
}
