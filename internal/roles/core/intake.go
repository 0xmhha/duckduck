// SPDX-License-Identifier: AGPL-3.0-only
// Package core centralized Trigger Intake Gate (F-305), User Request Trigger
// idempotency & conversation serialization (F-301), Async 202 Webhook Trigger with
// 5-minute timestamp window & 7-day replay protection (F-303), internal detached
// engine Run update receiver (F-307), and workspace key rotation handler (F-810).
package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/audit"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/auth"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/brain"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

const (
	// DefaultAgentMaxRunsPerMinute enforces F-305 MUST 6 (default 10 run starts/min per agent).
	DefaultAgentMaxRunsPerMinute = 10
	// DefaultMaxTriggerChainDepth enforces F-305 MUST 4 (SR-29 self-trigger loop cap = 3).
	DefaultMaxTriggerChainDepth = 3
	// WebhookTimestampWindow enforces F-303 MUST 2 (±5 minutes).
	WebhookTimestampWindow = 5 * time.Minute
	// WebhookReplayTTL enforces F-303 MUST 3 (7-day event ID deduplication).
	WebhookReplayTTL = 7 * 24 * time.Hour
	// WebhookQueueCapacity bounds per-trigger FIFO async dispatch queues (F-303).
	WebhookQueueCapacity = 64
	// MaxIntakeRecordsRetained bounds in-memory D-44 records per installation.
	MaxIntakeRecordsRetained = 2000
)

// webhookJob is enqueued onto a per-trigger FIFO channel for async F-303 execution.
type webhookJob struct {
	trigger    *AgentTrigger
	eventID    string
	inputText  string
	receivedAt time.Time
}

// IntakeRequest captures all inputs evaluated by the centralized F-305 Trigger Intake Gate.
type IntakeRequest struct {
	WorkspaceID          string
	AgentID              string
	TriggerID            string
	TriggerKind          string // user_request | schedule | webhook | condition_watch
	IntakeKey            string // request_id, schedule key, or webhook event_id
	Provenance           manifest.Provenance
	IsTestRun            bool
	ChainDepth           int
	PinnedRevisionID     string
	RequestedRevisionID  string
	DelegatedFromAgentID string
	InputText            string
	ActorAccountID       string
	ConversationID       string
}

// IntakeDecision is the deterministic result of F-305 Trigger Intake Gate evaluation.
type IntakeDecision struct {
	Accepted      bool
	Reason        string
	HTTPStatus    int
	ErrorCode     string
	RevisionID    string
	Pinned        bool
	Spec          *rpc.AgentRuntimeSpec
	ExistingRunID string
	Record        IntakeRecord
}

// EvaluateTriggerIntake enforces all 10 steps of F-305 and ALWAYS records a D-44 IntakeRecord
// (never containing raw message or webhook body content).
func (s *Server) EvaluateTriggerIntake(ctx context.Context, req IntakeRequest) IntakeDecision {
	now := s.clock().UTC()
	trigKind := strings.TrimSpace(req.TriggerKind)
	if trigKind == "" {
		trigKind = "user_request"
	}
	prov := req.Provenance
	if trigKind == "webhook" || trigKind == "condition_watch" {
		prov = manifest.ProvenanceExternal
	} else if !prov.Valid() {
		prov = manifest.ProvenanceExternal
	}

	reject := func(status int, errCode, reason string, pinned bool, revID string) IntakeDecision {
		rec := s.appendIntakeRecord(IntakeRecord{
			ID:          newCoreID("intk"),
			WorkspaceID: req.WorkspaceID,
			AgentID:     req.AgentID,
			TriggerKind: trigKind,
			IntakeKey:   req.IntakeKey,
			Provenance:  prov,
			RevisionID:  revID,
			Pinned:      pinned,
			Accepted:    false,
			Reason:      reason,
			OccurredAt:  now,
		})
		return IntakeDecision{
			Accepted:   false,
			Reason:     reason,
			HTTPStatus: status,
			ErrorCode:  errCode,
			RevisionID: revID,
			Pinned:     pinned,
			Record:     rec,
		}
	}

	// Step 0: Reject cross-agent delegation (OD-07, SR-15, TC-305-7, TC-305-21).
	if strings.TrimSpace(req.DelegatedFromAgentID) != "" {
		return reject(http.StatusForbidden, "delegation_forbidden", "cross_agent_delegation_forbidden", false, "")
	}

	// Step 1: Workspace & agent existence check (F-305 #1).
	ag, ok := s.getWorkspaceAgent(req.WorkspaceID, req.AgentID)
	if !ok {
		return reject(http.StatusNotFound, "not_found", "agent_not_found", false, "")
	}

	// Step 2 & 3: Agent pause / lifecycle state check (OD-73, OD-95, TC-305-9).
	// - stopped (emergency paused) / deleting / draft: rejects BOTH normal and test runs.
	// - paused ("꺼짐"): rejects normal runs, permits is_test_run=true!
	switch ag.State {
	case "stopped":
		return reject(http.StatusConflict, "agent_paused", "agent_emergency_paused", false, "")
	case "deleting":
		return reject(http.StatusConflict, "agent_deleting", "agent_deleting", false, "")
	case "draft":
		return reject(http.StatusConflict, "agent_draft", "agent_draft", false, "")
	case "paused":
		if !req.IsTestRun {
			return reject(http.StatusConflict, "agent_paused", "agent_disabled", false, "")
		}
	case "active":
		// Allowed for both normal and test runs.
	default:
		return reject(http.StatusConflict, "agent_paused", "agent_invalid_state", false, "")
	}

	// Step 4: Effective autonomy L0 check for automated triggers (OD-07, AC-305-1, TC-305-1).
	if trigKind != "user_request" && !req.IsTestRun {
		effAut := s.effectiveAgentAutonomy(req.WorkspaceID, ag)
		if effAut == manifest.AutonomyL0 {
			return reject(http.StatusConflict, "autonomy_l0", "L0", false, "")
		}
	}

	// Step 5: Idempotency / duplicate intake key check (F-301 AC-301-2, F-305 #5).
	if trigKind == "user_request" && strings.TrimSpace(req.IntakeKey) != "" {
		s.mu.RLock()
		existingRunID := ""
		if m := s.requestIDToRun[req.WorkspaceID]; m != nil {
			existingRunID = m[req.AgentID+":"+strings.TrimSpace(req.IntakeKey)]
		}
		s.mu.RUnlock()
		if existingRunID != "" {
			rec := s.appendIntakeRecord(IntakeRecord{
				ID:          newCoreID("intk"),
				WorkspaceID: req.WorkspaceID,
				AgentID:     req.AgentID,
				TriggerKind: trigKind,
				IntakeKey:   req.IntakeKey,
				Provenance:  prov,
				Accepted:    true,
				Reason:      "idempotent_replay",
				RunID:       existingRunID,
				OccurredAt:  now,
			})
			return IntakeDecision{
				Accepted:      true,
				Reason:        "idempotent_replay",
				ExistingRunID: existingRunID,
				Record:        rec,
			}
		}
	}

	// Step 6: Self-trigger chain depth check (SR-29, AC-305-4, TC-305-4).
	if req.ChainDepth > DefaultMaxTriggerChainDepth {
		s.notifyRouter.Route(NotifyInput{
			WorkspaceID: req.WorkspaceID,
			AgentID:     ag.ID,
			AgentName:   ag.Name,
			EventKind:   "agent_stopped_security_incident",
			Title:       fmt.Sprintf("\"%s\" 자기 호출 사슬 한도 초과", ag.Name),
			Body:        fmt.Sprintf("자기 쓰기가 유발한 연속 실행 깊이(%d)가 상한(%d)을 넘어 차단했어요.", req.ChainDepth, DefaultMaxTriggerChainDepth),
			TargetRef:   ag.ID,
		})
		return reject(http.StatusTooManyRequests, "chain_depth_exceeded", "self_trigger_chain_depth_exceeded", false, "")
	}

	// Step 7: Per-agent run start rate limit (default 10/min, F-305 MUST 6, TC-305-8).
	if !s.allowAgentStartRate(req.WorkspaceID, req.AgentID, now) {
		return reject(http.StatusTooManyRequests, "rate_limit_exceeded", "agent_run_rate_limit_exceeded", false, "")
	}

	// Step 8: Workspace usage quota check — strictly fail-closed on quota store error (F-305 #8, F-822 MUST 5).
	q, qErr := s.usageMeter.CheckQuotaErr(req.WorkspaceID)
	if qErr != nil {
		s.notifyRouter.Route(NotifyInput{
			WorkspaceID: req.WorkspaceID,
			AgentID:     ag.ID,
			AgentName:   ag.Name,
			EventKind:   "limit_reached_stopped",
			Title:       "사용량 한도 저장소를 확인할 수 없어 새 실행을 멈췄어요",
			Body:        "안전 우선 정책에 따라 사용량·한도 상태를 확인할 수 없을 때는 새 실행을 접수하지 않아요.",
			TargetRef:   "quota-unavailable",
		})
		return reject(http.StatusServiceUnavailable, "quota_unavailable", "quota_store_unavailable", false, "")
	}
	if !q.Allowed {
		return reject(http.StatusTooManyRequests, "quota_exceeded", "workspace_quota_exceeded", false, "")
	}

	// Step 9: Fresh uncached Revision selection (Trigger Pin -> TestRun ref -> live),
	// ContentHash verification, Brain integrity/erasure check, and Plugin revocation check (OD-14, OD-129, SR-05).
	pinned := false
	targetRevID := ag.LiveRevisionID
	if req.IsTestRun && strings.TrimSpace(req.RequestedRevisionID) != "" {
		targetRevID = strings.TrimSpace(req.RequestedRevisionID)
	} else if strings.TrimSpace(req.PinnedRevisionID) != "" {
		targetRevID = strings.TrimSpace(req.PinnedRevisionID)
		pinned = true
	}

	// F-217 MUST NOT: Ephemeral Brain TestSnapshot IDs (D-35) can NEVER enter production Trigger Intake!
	if targetRevID != "" {
		if snap, sErr := s.brainStore.GetTestSnapshot(targetRevID); sErr == nil && snap != nil {
			return reject(http.StatusBadRequest, "test_snapshot_forbidden", "저장 전 Brain 시험 스냅샷은 운영 실행에 사용할 수 없어요.", pinned, targetRevID)
		}
	}

	var targetRev *AgentRevision
	for i := range ag.Revisions {
		if ag.Revisions[i].ID == targetRevID {
			cp := ag.Revisions[i]
			targetRev = &cp
			break
		}
	}

	// Verify revision ContentHash if stored (SR-05 + F-141 full revision hash).
	if targetRev != nil && targetRev.ContentHash != "" {
		if verifyRevisionIntegrity(*targetRev) != "valid" {
			if pinned && req.TriggerID != "" {
				s.pauseSingleTrigger(req.TriggerID)
				s.notifyRouter.Route(NotifyInput{
					WorkspaceID: req.WorkspaceID,
					AgentID:     ag.ID,
					AgentName:   ag.Name,
					EventKind:   "pinned_assembly_unavailable",
					Title:       fmt.Sprintf("\"%s\" Pin 트리거 일시 정지", ag.Name),
					Body:        "Pin된 리비전의 무결성 검증에 실패해 해당 트리거를 쉬게 했어요.",
					TargetRef:   req.TriggerID,
				})
			}
			_, _ = s.auditSvc.Append(ctx, audit.AppendInput{
				EventKind:   "brain_integrity_failed",
				WorkspaceID: req.WorkspaceID,
				ActorKind:   "system",
				TargetRefs:  []string{"agent:" + ag.ID, "revision:" + targetRev.ID},
				Result:      "denied",
			})
			return reject(http.StatusConflict, "revision_integrity_failed", "revision_content_hash_mismatch", pinned, targetRev.ID)
		}
	}

	// Check Brain version integrity & erasure (OD-129, AC-305-3, AC-305-10, TC-305-19, TC-305-20).
	var bVer *brain.Version
	if targetRev != nil && targetRev.BrainVersionID != "" {
		if v, found := s.brainStore.GetVersion(ag.ID, targetRev.BrainVersionID); found {
			bVer = v
		}
	}
	if bVer == nil {
		if v, found := s.brainStore.GetLive(ag.ID); found {
			bVer = v
		}
	}
	if bVer != nil {
		if err := bVer.VerifyIntegrity(); err != nil {
			if errors.Is(err, brain.ErrVersionErased) {
				if pinned && req.TriggerID != "" {
					// AC-305-10 / F-142: NEVER fall back to live; pause pinned trigger and notify pinned_assembly_unavailable!
					s.pauseSingleTrigger(req.TriggerID)
					s.notifyRouter.Route(NotifyInput{
						WorkspaceID: req.WorkspaceID,
						AgentID:     ag.ID,
						AgentName:   ag.Name,
						EventKind:   "pinned_assembly_unavailable",
						Title:       fmt.Sprintf("\"%s\" Pin 트리거 일시 정지", ag.Name),
						Body:        "Pin된 리비전의 Brain 버전 내용이 지워져 해당 트리거를 쉬게 했어요.",
						TargetRef:   req.TriggerID,
					})
				} else if !req.IsTestRun {
					// TC-305-20: live pointing to erased Brain version indicates storage anomaly -> security audit!
					_, _ = s.auditSvc.Append(ctx, audit.AppendInput{
						EventKind:   "brain_integrity_failed",
						WorkspaceID: req.WorkspaceID,
						ActorKind:   "system",
						TargetRefs:  []string{"agent:" + ag.ID, "brain:" + bVer.ID},
						Result:      "denied",
					})
				}
				return reject(http.StatusConflict, "brain_version_erased", "지운 Brain 버전", pinned, targetRevID)
			}
			_, _ = s.auditSvc.Append(ctx, audit.AppendInput{
				EventKind:   "brain_integrity_failed",
				WorkspaceID: req.WorkspaceID,
				ActorKind:   "system",
				TargetRefs:  []string{"agent:" + ag.ID, "brain:" + bVer.ID},
				Result:      "denied",
			})
			return reject(http.StatusConflict, "brain_integrity_failed", "brain_hash_mismatch", pinned, targetRevID)
		}
	}

	// Check Plugin revocation on target revision (OD-14, TC-305-6, TC-305-11).
	blocksToCheck := ag.Blocks
	if targetRev != nil {
		blocksToCheck = targetRev.Blocks
	}
	for _, blk := range blocksToCheck {
		if !blk.Enabled || blk.PluginID == "" || strings.HasPrefix(blk.PluginID, "duckduck.platform/") {
			continue
		}
		chk := s.marketSvc.CheckPluginExecution(rpc.PluginCheckReq{
			WorkspaceID:  req.WorkspaceID,
			AgentID:      ag.ID,
			PluginID:     blk.PluginID,
			PluginDigest: blk.PluginDigest,
		})
		if !chk.Allowed && (chk.Status == "revoked" || chk.Status == "suspended") {
			if pinned && req.TriggerID != "" {
				// TC-305-11: Pin-only revoked plugin pauses ONLY that trigger, never falls back to live!
				s.pauseSingleTrigger(req.TriggerID)
				s.notifyRouter.Route(NotifyInput{
					WorkspaceID: req.WorkspaceID,
					AgentID:     ag.ID,
					AgentName:   ag.Name,
					EventKind:   "agent_stopped_plugin_revoked",
					Body:        fmt.Sprintf("Pin된 리비전의 플러그인(%s)이 회수되어 해당 트리거를 쉬게 했어요.", blk.PluginID),
					TargetRef:   req.TriggerID,
				})
				return reject(http.StatusConflict, "plugin_revoked", "pinned_revision_plugin_revoked", true, targetRevID)
			}
			// TC-305-6 / OD-14: live revision has revoked plugin -> auto-pause agent!
			s.mu.Lock()
			if cur := s.agents[ag.ID]; cur != nil && cur.WorkspaceID == req.WorkspaceID {
				cur.State = "stopped"
				cur.UpdatedAt = now.Format(time.RFC3339)
				_ = s.saveSnapshotLocked()
			}
			s.mu.Unlock()
			s.notifyRouter.Route(NotifyInput{
				WorkspaceID: req.WorkspaceID,
				AgentID:     ag.ID,
				AgentName:   ag.Name,
				EventKind:   "agent_stopped_plugin_revoked",
				Body:        fmt.Sprintf("회수된 플러그인(%s)이 포함되어 에이전트를 일시 정지했어요.", blk.PluginID),
				TargetRef:   blk.PluginID,
			})
			return reject(http.StatusConflict, "plugin_revoked", "live_revision_plugin_revoked", false, targetRevID)
		}
	}

	// Build full immutable AgentRuntimeSpec (also verifies Brain integrity via F-204).
	spec, err := s.buildRuntimeSpecWithContext(ctx, req.WorkspaceID, ag, targetRevID, req.InputText, req.ActorAccountID, req.ConversationID)
	if err != nil {
		return reject(http.StatusConflict, "brain_integrity_failed", "조립하지 못함", pinned, targetRevID)
	}

	rec := s.appendIntakeRecord(IntakeRecord{
		ID:          newCoreID("intk"),
		WorkspaceID: req.WorkspaceID,
		AgentID:     ag.ID,
		TriggerKind: trigKind,
		IntakeKey:   req.IntakeKey,
		Provenance:  prov,
		RevisionID:  spec.RevisionID,
		Pinned:      pinned,
		Accepted:    true,
		Reason:      "accepted",
		OccurredAt:  now,
	})
	return IntakeDecision{
		Accepted:   true,
		Reason:     "accepted",
		RevisionID: spec.RevisionID,
		Pinned:     pinned,
		Spec:       spec,
		Record:     rec,
	}
}

func (s *Server) effectiveAgentAutonomy(wsID string, ag *Agent) manifest.AutonomyLevel {
	lvl := ag.AutonomyLevel
	if bVer, ok := s.brainStore.GetLive(ag.ID); ok && bVer != nil && bVer.AutonomyLevel.Valid() {
		lvl = bVer.AutonomyLevel
	}
	if !lvl.Valid() {
		return manifest.AutonomyL0
	}
	wsCap := manifest.AutonomyL3
	s.mu.RLock()
	if ws := s.workspaces[wsID]; ws != nil && ws.AutonomyCap.Valid() {
		wsCap = ws.AutonomyCap
	}
	s.mu.RUnlock()
	if autonomyRankCore(wsCap) < autonomyRankCore(lvl) {
		return wsCap
	}
	return lvl
}

func autonomyRankCore(l manifest.AutonomyLevel) int {
	switch l {
	case manifest.AutonomyL0:
		return 0
	case manifest.AutonomyL1:
		return 1
	case manifest.AutonomyL2:
		return 2
	case manifest.AutonomyL3:
		return 3
	default:
		return 0
	}
}

func (s *Server) allowAgentStartRate(wsID, agentID string, now time.Time) bool {
	key := wsID + ":" + agentID
	cutoff := now.Add(-time.Minute)
	s.mu.Lock()
	defer s.mu.Unlock()
	hits := s.agentRateHits[key]
	kept := hits[:0]
	for _, ts := range hits {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= DefaultAgentMaxRunsPerMinute {
		s.agentRateHits[key] = kept
		return false
	}
	s.agentRateHits[key] = append(kept, now)
	return true
}

func (s *Server) pauseSingleTrigger(triggerID string) {
	s.mu.Lock()
	if tr := s.triggers[triggerID]; tr != nil {
		tr.Enabled = false
		_ = s.saveSnapshotLocked()
	}
	s.mu.Unlock()
}

func (s *Server) appendIntakeRecord(rec IntakeRecord) IntakeRecord {
	s.mu.Lock()
	s.intakeRecords = append(s.intakeRecords, rec)
	if len(s.intakeRecords) > MaxIntakeRecordsRetained {
		s.intakeRecords = s.intakeRecords[len(s.intakeRecords)-MaxIntakeRecordsRetained:]
	}
	s.mu.Unlock()
	return rec
}

func (s *Server) bindIntakeRunID(intakeID, runID string) {
	if intakeID == "" || runID == "" {
		return
	}
	s.mu.Lock()
	for i := len(s.intakeRecords) - 1; i >= 0; i-- {
		if s.intakeRecords[i].ID == intakeID {
			s.intakeRecords[i].RunID = runID
			break
		}
	}
	s.mu.Unlock()
}

func (s *Server) recordRequestIDMapping(wsID, agentID, requestID, runID string) {
	reqKey := strings.TrimSpace(requestID)
	if wsID == "" || agentID == "" || reqKey == "" || runID == "" {
		return
	}
	s.mu.Lock()
	if s.requestIDToRun[wsID] == nil {
		s.requestIDToRun[wsID] = make(map[string]string)
	}
	s.requestIDToRun[wsID][agentID+":"+reqKey] = runID
	s.mu.Unlock()
}

// acquireConversationLock returns the per-conversation mutex enforcing F-301 Run serialization.
func (s *Server) acquireConversationLock(wsID, agentID, conversationID string) *sync.Mutex {
	conv := strings.TrimSpace(conversationID)
	if conv == "" {
		conv = "default"
	}
	key := wsID + ":" + agentID + ":" + conv
	s.convMu.Lock()
	defer s.convMu.Unlock()
	mu, ok := s.convLocks[key]
	if !ok {
		mu = &sync.Mutex{}
		s.convLocks[key] = mu
	}
	return mu
}

// --- F-303 Webhook Timestamp, Replay Protection & FIFO Async Dispatch ---

// validateWebhookTimestamp parses X-DuckDuck-Timestamp (Unix seconds or RFC3339) and
// enforces the ±5 minute window (F-303 MUST 2, TC-303-4).
func validateWebhookTimestamp(raw string, now time.Time) error {
	val := strings.TrimSpace(raw)
	if val == "" {
		return errors.New("missing X-DuckDuck-Timestamp header")
	}
	var ts time.Time
	if secs, err := strconv.ParseInt(val, 10, 64); err == nil {
		ts = time.Unix(secs, 0).UTC()
	} else if parsed, err := time.Parse(time.RFC3339, val); err == nil {
		ts = parsed.UTC()
	} else {
		return errors.New("invalid X-DuckDuck-Timestamp format")
	}
	diff := now.Sub(ts)
	if diff < 0 {
		diff = -diff
	}
	if diff > WebhookTimestampWindow {
		return fmt.Errorf("timestamp outside allowed ±5m window (skew=%v)", diff)
	}
	return nil
}

// checkAndRecordWebhookEvent enforces 7-day event ID deduplication (F-303 MUST 3, TC-303-2).
// Returns (isDuplicate, resolvedEventID).
func (s *Server) checkAndRecordWebhookEvent(wsID, triggerID, rawEventID, tsHeader, sig string, body []byte, now time.Time) (bool, string) {
	eventID := strings.TrimSpace(rawEventID)
	if eventID == "" {
		h := sha256.New()
		h.Write([]byte(triggerID))
		h.Write([]byte{0})
		h.Write([]byte(tsHeader))
		h.Write([]byte{0})
		h.Write([]byte(sig))
		h.Write([]byte{0})
		h.Write(body)
		eventID = "evt-" + hex.EncodeToString(h.Sum(nil)[:12])
	}
	key := triggerID + ":" + eventID

	s.mu.Lock()
	defer s.mu.Unlock()
	wsMap := s.processedWebhooks[wsID]
	if wsMap == nil {
		wsMap = make(map[string]time.Time)
		s.processedWebhooks[wsID] = wsMap
	}
	if exp, exists := wsMap[key]; exists && now.Before(exp) {
		return true, eventID
	}
	wsMap[key] = now.Add(WebhookReplayTTL)
	_ = s.saveSnapshotLocked()
	return false, eventID
}

// enqueueWebhookJob dispatches a verified webhook event onto a per-trigger FIFO worker queue (F-303 MUST 5).
// Returns false if the queue is full so the caller can return 429 Retry-After without breaking ordering.
func (s *Server) enqueueWebhookJob(job webhookJob) bool {
	s.whQueueMu.Lock()
	ch, ok := s.whQueues[job.trigger.ID]
	if !ok {
		ch = make(chan webhookJob, WebhookQueueCapacity)
		s.whQueues[job.trigger.ID] = ch
		workerCtx := s.bgCtx
		if workerCtx == nil {
			workerCtx = context.Background()
		}
		go s.runWebhookWorker(workerCtx, ch)
	}
	s.whQueueMu.Unlock()

	select {
	case ch <- job:
		return true
	default:
		return false
	}
}

func (s *Server) runWebhookWorker(ctx context.Context, ch <-chan webhookJob) {
	for {
		select {
		case <-ctx.Done():
			return
		case job := <-ch:
			if err := s.ValidateBackgroundJobContext(ctx, job.trigger.WorkspaceID, "webhook_trigger"); err != nil {
				continue
			}
			s.processWebhookJob(ctx, job)
		}
	}
}

func (s *Server) processWebhookJob(ctx context.Context, job webhookJob) {
	decision := s.EvaluateTriggerIntake(ctx, IntakeRequest{
		WorkspaceID:      job.trigger.WorkspaceID,
		AgentID:          job.trigger.AgentID,
		TriggerID:        job.trigger.ID,
		TriggerKind:      "webhook",
		IntakeKey:        job.eventID,
		Provenance:       manifest.ProvenanceExternal,
		IsTestRun:        false,
		PinnedRevisionID: job.trigger.PinnedRevisionID,
		InputText:        job.inputText,
	})
	if !decision.Accepted || decision.Spec == nil {
		return
	}
	ag, ok := s.getWorkspaceAgent(job.trigger.WorkspaceID, job.trigger.AgentID)
	if !ok {
		return
	}
	runObj, err := s.executeTriggeredRunWithSpec(ctx, job.trigger, ag, decision.Spec, "webhook", manifest.ProvenanceExternal, job.inputText)
	if err == nil && runObj != nil {
		s.bindIntakeRunID(decision.Record.ID, runObj.ID)
	}
}

// --- Live Policy Snapshot Helper for F-307 / F-313 Wakeup Comparison (OD-129) ---

func (s *Server) buildLivePolicySnapshot(wsID, agentID string) *rpc.PolicySnapshot {
	ag, ok := s.getWorkspaceAgent(wsID, agentID)
	if !ok {
		return &rpc.PolicySnapshot{ReadFailed: true}
	}
	bVer, ok := s.brainStore.GetLive(agentID)
	if !ok || bVer == nil {
		return &rpc.PolicySnapshot{ReadFailed: true}
	}
	if err := bVer.VerifyIntegrity(); err != nil {
		return &rpc.PolicySnapshot{ReadFailed: true}
	}
	wsCap := manifest.AutonomyL2
	s.mu.RLock()
	if ws := s.workspaces[wsID]; ws != nil && ws.AutonomyCap.Valid() {
		wsCap = ws.AutonomyCap
	}
	s.mu.RUnlock()
	aut := bVer.AutonomyLevel
	if !aut.Valid() {
		aut = ag.AutonomyLevel
	}
	var budCopy *rpc.RunBudgetConfig
	if bVer.Budgets != nil {
		b := *bVer.Budgets
		budCopy = &b
	}
	return &rpc.PolicySnapshot{
		BrainVersionID:   bVer.ID,
		BrainContentHash: bVer.SHA256,
		AutonomyLevel:    aut,
		WorkspaceCap:     wsCap,
		PolicyDo:         append([]string(nil), bVer.PolicyDo...),
		PolicyDont:       append([]string(nil), bVer.PolicyDont...),
		PolicyAskFirst:   append([]string(nil), bVer.PolicyAskFirst...),
		AllowedDomains:   append([]string(nil), bVer.AllowedDomains...),
		Budgets:          budCopy,
	}
}

// --- HTTP Handlers: Intake Logs, Internal Run Update, Workspace Key Rotation ---

func (s *Server) handleListIntakeLogs(w http.ResponseWriter, _ *http.Request, ra reqAuth, agentID string) {
	s.mu.RLock()
	out := make([]IntakeRecord, 0)
	for _, rec := range s.intakeRecords {
		if rec.WorkspaceID != ra.wsID {
			continue
		}
		if agentID != "" && rec.AgentID != agentID {
			continue
		}
		out = append(out, rec)
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].OccurredAt.After(out[j].OccurredAt) })
	writeJSON(w, http.StatusOK, map[string]any{"intake_logs": out})
}

func (s *Server) handleInternalRunUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST만 허용해요.")
		return
	}
	var req rpc.RunUpdateNotifyReq
	if err := decodeJSON(r, &req); err != nil || req.Run == nil || req.WorkspaceID == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "유효한 실행 갱신 요청이 아니에요.")
		return
	}
	now := s.clock().UTC()
	nowStr := now.Format(time.RFC3339)

	var newAppr *Approval
	var agentName string
	var matchedTriggerID string
	var isTestRun bool
	var runCopy *Run
	var agCopy *Agent
	s.mu.Lock()
	existing := s.runs[req.Run.RunID]
	isTestRun = req.IsTestRun || req.Run.IsTestRun || (existing != nil && existing.IsTestRun)

	ag := s.agents[req.AgentID]
	if ag != nil && ag.WorkspaceID == req.WorkspaceID {
		agentName = ag.Name
		agCopy = cloneAgent(ag)
		// F-322: Test runs NEVER mutate agent operational status or auto-pause!
		if !isTestRun {
			ag.LastRunStatus = req.Run.Status
			ag.LastRunAt = nowStr
			if req.AutoPauseAgent {
				ag.State = "stopped"
				ag.UpdatedAt = nowStr
			}
		}
	}
	if existing == nil {
		existing = &Run{
			ID:          req.Run.RunID,
			WorkspaceID: req.WorkspaceID,
			AgentID:     req.AgentID,
			AgentName:   agentName,
			RevisionID:  req.Run.RevisionID,
			IsTestRun:   isTestRun,
			StartedAt:   nowStr,
		}
		s.runs[req.Run.RunID] = existing
	}
	existing.IsTestRun = isTestRun
	existing.Status = req.Run.Status
	existing.OverallStatus = req.Run.OverallStatus
	existing.TerminationReason = req.Run.TerminationReason
	existing.ExternalReadMark = req.Run.ExternalReadMark
	existing.OutputText = req.Run.ResponseText
	existing.Steps = mapRPCSteps(req.Run.Steps)
	existing.DurationMs = req.Run.LatencyMs
	existing.PromptTokens = req.Run.PromptTokens
	existing.OutputTokens = req.Run.OutputTokens
	existing.GuardBlocks = req.Run.GuardBlocks
	existing.SimulatedActions = append([]rpc.SimulatedAction(nil), req.Run.SimulatedActions...)
	existing.WouldRequireApprovals = append([]rpc.WouldApproveRecord(nil), req.Run.WouldRequireApprovals...)
	existing.FilteredInstructions = append([]rpc.FilteredInstruction(nil), req.Run.FilteredInstructions...)
	existing.ContextUsedItemIDs = append([]string(nil), req.Run.ContextUsedItemIDs...)
	existing.ContextIndexStateID = req.Run.ContextIndexStateID
	isTerminal := req.Run.Status == "completed" || req.Run.Status == "failed" || req.Run.Status == "stopped" || req.Run.Status == "expired"
	if isTerminal {
		existing.FinishedAt = nowStr
		for tid, rid := range s.inFlightTriggers {
			if rid == req.Run.RunID {
				matchedTriggerID = tid
				delete(s.inFlightTriggers, tid)
			}
		}
		// Sync any still-pending approvals on this Run when the Run reaches a terminal status (F-314).
		for _, ap := range s.approvals {
			if ap != nil && ap.WorkspaceID == req.WorkspaceID && ap.RunID == req.Run.RunID && ap.Status == "pending" {
				if req.Run.Status == "expired" {
					ap.Status = "expired"
				} else {
					ap.Status = "cancelled"
				}
				ap.DecidedAt = nowStr
			}
		}
	}
	// F-322: Test runs NEVER create real pending approval cards!
	if !isTestRun && req.Run.PendingApproval != nil {
		if existingAppr, dup := s.approvals[req.Run.PendingApproval.ApprovalID]; !dup {
			newAppr = approvalFromPendingRPC(req.WorkspaceID, req.Run.RunID, req.AgentID, agentName, req.Run.PendingApproval, now)
			s.approvals[newAppr.ID] = newAppr
		} else if existingAppr != nil && req.Run.PendingApproval.Status != "" && req.Run.PendingApproval.Status != "pending" {
			existingAppr.Status = req.Run.PendingApproval.Status
			existingAppr.DecidedAt = nowStr
		}
		if req.Run.PendingApproval.Status == "" || req.Run.PendingApproval.Status == "pending" {
			existing.PendingApprovalID = req.Run.PendingApproval.ApprovalID
		} else {
			existing.PendingApprovalID = ""
		}
	} else {
		existing.PendingApprovalID = ""
	}
	runCopy = cloneRun(existing)
	if strings.TrimSpace(existing.OutputText) != "" && ag != nil && ag.WorkspaceID == req.WorkspaceID {
		chatKey := req.WorkspaceID + ":" + req.AgentID
		hist := s.chatHistory[chatKey]
		dup := false
		if n := len(hist); n > 0 {
			last := hist[n-1]
			if last.Role == "assistant" && last.RunID == existing.ID && last.Content == existing.OutputText {
				dup = true
			}
		}
		if !dup {
			hist = append(hist, ChatMessageRecord{
				ID:         newCoreID("msg"),
				Role:       "assistant",
				Content:    existing.OutputText,
				Provenance: manifest.ProvenanceModel,
				Timestamp:  nowStr,
				RunID:      existing.ID,
				IsTestRun:  existing.IsTestRun,
			})
			if len(hist) > 200 {
				hist = hist[len(hist)-200:]
			}
			s.chatHistory[chatKey] = hist
		}
	}
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	s.notifyRouter.PublishSSE("run_updated", req.WorkspaceID, "", map[string]any{
		"run_id":   req.Run.RunID,
		"agent_id": req.AgentID,
		"status":   req.Run.Status,
	})
	if !isTestRun && newAppr != nil {
		s.notifyRouter.Route(NotifyInput{
			WorkspaceID:     req.WorkspaceID,
			AgentID:         req.AgentID,
			AgentName:       agentName,
			EventKind:       "approval_request",
			Title:           fmt.Sprintf("%s · 승인 요청", agentName),
			Body:            fmt.Sprintf("%s 실행 전 확인이 필요해요.", newAppr.ActionName),
			TargetRef:       newAppr.ID,
			ApprovalID:      newAppr.ID,
			RunID:           req.Run.RunID,
			SSEEventType:    "approval_created",
			RespondChannels: s.agentRespondChannels(req.WorkspaceID, req.AgentID),
		})
	}
	if !isTestRun && req.EventKind != "" {
		title := strings.TrimSpace(req.NotificationTitle)
		body := strings.TrimSpace(req.NotificationBody)
		if title == "" {
			title = fmt.Sprintf("%s · 실행 알림", agentName)
		}
		s.notifyRouter.Route(NotifyInput{
			WorkspaceID:     req.WorkspaceID,
			AgentID:         req.AgentID,
			AgentName:       agentName,
			EventKind:       req.EventKind,
			Title:           title,
			Body:            body,
			TargetRef:       req.Run.RunID,
			RunID:           req.Run.RunID,
			RespondChannels: s.agentRespondChannels(req.WorkspaceID, req.AgentID),
		})
	}
	if !isTestRun && req.AutoPauseAgent {
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:   "agent_emergency_stopped",
			WorkspaceID: req.WorkspaceID,
			ActorKind:   "system",
			TargetRefs:  []string{"agent:" + req.AgentID, "reason:" + req.AutoPauseReason},
			RunID:       req.Run.RunID,
			Result:      "ok",
		})
	}
	if matchedTriggerID != "" && isTerminal {
		s.recordScheduleTriggerOutcome(r.Context(), matchedTriggerID, req.WorkspaceID, req.AgentID, agentName, req.Run.Status, req.Run.TerminationReason)
	}
	// F-906/F-907: Commit structured memory candidates on completed non-test detached Runs.
	if !isTestRun && req.Run.Status == "completed" && agCopy != nil && runCopy != nil {
		if saved := s.commitRunMemoryCandidates(r.Context(), req.WorkspaceID, agCopy, runCopy, req.Run, ""); saved > 0 {
			s.mu.Lock()
			if cur := s.runs[req.Run.RunID]; cur != nil {
				cur.SavedMemoryCount = runCopy.SavedMemoryCount
				cur.SavedMemoryNotice = runCopy.SavedMemoryNotice
			}
			_ = s.saveSnapshotLocked()
			s.mu.Unlock()
		}
	}
	// F-670: Track numeric-only completed plugin runs for rating eligibility (non-test runs only).
	if req.Run.Status == "completed" && !isTestRun && len(req.Run.UsedPluginIDs) > 0 {
		ownerAcct := ""
		s.mu.RLock()
		if ws := s.workspaces[req.WorkspaceID]; ws != nil {
			ownerAcct = ws.OwnerID
		}
		s.mu.RUnlock()
		if ownerAcct != "" {
			for _, pid := range req.Run.UsedPluginIDs {
				s.usageMeter.RecordPluginRun(req.WorkspaceID, ownerAcct, pid, "")
			}
		}
	}
	writeJSON(w, http.StatusOK, rpc.RunUpdateNotifyResp{Accepted: true})
}

func (s *Server) handleRotateWorkspaceKeys(w http.ResponseWriter, r *http.Request, ra reqAuth, wsID string) {
	_, role, ok := s.resolveMembership(ra.principal.AccountID, wsID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "대상을 찾을 수 없어요.")
		return
	}
	if role != RoleOwner {
		writeError(w, http.StatusForbidden, "forbidden", "워크스페이스 소유자만 암호화 키를 교체할 수 있어요.")
		return
	}
	var req struct {
		Purpose     string `json:"purpose"`
		ReauthToken string `json:"reauth_token"`
	}
	_ = decodeJSON(r, &req)

	tok := extractReauthToken(r, req.ReauthToken)
	if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
		Kind:     "key_rotate",
		TargetID: wsID,
	}); err != nil {
		writeError(w, http.StatusForbidden, "reauth_required", "암호화 키 교체에는 본인 재확인이 필요해요.")
		return
	}
	if s.keysClient == nil {
		writeError(w, http.StatusServiceUnavailable, "keys_unavailable", "키 관리 서비스를 사용할 수 없어요.")
		return
	}
	purpose := strings.TrimSpace(req.Purpose)
	if purpose == "" {
		purpose = "all"
	}
	rotResp, err := s.keysClient.RotateKey(r.Context(), rpc.RotateKeyReq{
		Scope:   rpc.KeyScopeWorkspace,
		ScopeID: wsID,
		Purpose: purpose,
	})
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "key_rotate_failed", "워크스페이스 키 교체에 실패했어요.")
		return
	}
	rewrappedVer, rewrapErr := s.RewrapWorkspaceEnvelope(r.Context(), wsID)
	if rewrapErr != nil {
		writeError(w, http.StatusInternalServerError, "dek_rewrap_failed", "데이터 키 재래핑에 실패했어요. 기존 키로 계속 읽을 수 있어요.")
		return
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "key_rotated",
		WorkspaceID:    wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"workspace:" + wsID, fmt.Sprintf("key_version:%d", rotResp.KeyVersion)},
		Result:         "ok",
	})
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{
		"rotated":          true,
		"workspace_id":     wsID,
		"key_version":      rotResp.KeyVersion,
		"previous_version": rotResp.PreviousVersion,
		"rewrapped_ver":    rewrappedVer,
	})
}
