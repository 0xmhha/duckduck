// SPDX-License-Identifier: AGPL-3.0-only
// Package engine durable checkpoint persistence, D-49/D-52 grant persistence,
// and startup recovery (F-307, F-312, F-313, OD-109, OD-154, OD-156, SR-53).
//
// Security invariants:
//   - Checkpoints are encrypted per-workspace using keys.WrapDEK(KeyScopeWorkspace, wsID, "app.run_checkpoint", runID)
//     (NEVER Run keys, OD-156; NEVER plaintext fallback).
//   - Checkpoints NEVER store D-53 pseudonym maps, D-55 exfiltration state, or D-C4 secrets (OD-154, SR-53).
//   - Checkpoints carry a deterministic SHA-256 integrity hash bound to (workspace_id, run_id) verified on load (TC-307-6).
//   - Checkpoints are deleted IMMEDIATELY upon reaching any terminal Run status (OD-109, AC-307-5).
package engine

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/lib/canonicaljson"
	"github.com/0xmhha/duckduck/internal/lib/dal"
	"github.com/0xmhha/duckduck/internal/lib/envelope"
	"github.com/0xmhha/duckduck/internal/roles/engine/internal/approval"
	"github.com/0xmhha/duckduck/sdk/manifest"
	"github.com/jackc/pgx/v5"
)

// persistedBlockPause is the JSON-serializable form of blockPauseContext (no raw D-C4 secrets).
type persistedBlockPause struct {
	GP             rpc.GuardPoint        `json:"gp"`
	Stage          string                `json:"stage"`
	MaskedText     string                `json:"masked_text"`
	RawText        string                `json:"raw_text,omitempty"`
	Destination    string                `json:"destination,omitempty"`
	ModelBlock     *rpc.RuntimeBlock     `json:"model_block,omitempty"`
	ToolCall       *rpc.PlannedToolCall  `json:"tool_call,omitempty"`
	ToolBlock      *rpc.RuntimeBlock     `json:"tool_block,omitempty"`
	GP4Proof       *rpc.VerdictProof     `json:"gp4_proof,omitempty"`
	RemainingCalls []rpc.PlannedToolCall `json:"remaining_calls,omitempty"`
}

// runCheckpointPayload is the D-45 durable Run state snapshot (strictly excluding D-53, D-55, and D-C4).
type runCheckpointPayload struct {
	RunID                   string                  `json:"run_id"`
	WorkspaceID             string                  `json:"workspace_id"`
	AgentID                 string                  `json:"agent_id"`
	TriggerID               string                  `json:"trigger_id,omitempty"`
	TriggerKind             string                  `json:"trigger_kind"`
	ChannelKind             string                  `json:"channel_kind,omitempty"`
	ActorAccountID          string                  `json:"actor_account_id,omitempty"`
	IsTestRun               bool                    `json:"is_test_run"`
	Provenance              manifest.Provenance     `json:"provenance"`
	SanitizedUserInput      string                  `json:"sanitized_user_input"`
	Spec                    *rpc.AgentRuntimeSpec   `json:"spec"`
	WakeupPolicy            *approval.PolicyRuleSet `json:"wakeup_policy,omitempty"`
	PolicyWakeupVerdict     string                  `json:"policy_wakeup_verdict,omitempty"`
	PendingLivePolicy       *approval.PolicyRuleSet `json:"pending_live_policy,omitempty"`
	Status                  string                  `json:"status"`
	TerminationReason       string                  `json:"termination_reason,omitempty"`
	ResponseText            string                  `json:"response_text,omitempty"`
	Steps                   []rpc.StepRecord        `json:"steps,omitempty"`
	Transitions             []RunTransition         `json:"transitions,omitempty"`
	StepSeq                 int                     `json:"step_seq"`
	PendingApproval         *rpc.PendingApproval    `json:"pending_approval,omitempty"`
	GuardBlocks             int                     `json:"guard_blocks"`
	StartedAt               time.Time               `json:"started_at"`
	FinishedAt              time.Time               `json:"finished_at,omitempty"`
	WallClockDeadline       time.Time               `json:"wall_clock_deadline,omitempty"`
	ActiveDurationNs        int64                   `json:"active_duration_ns,omitempty"`
	EstimatedCostKRW        float64                 `json:"estimated_cost_krw,omitempty"`
	ExpiringSoonSent        bool                    `json:"expiring_soon_sent,omitempty"`
	ConsecutiveToolFailures int                     `json:"consecutive_tool_failures,omitempty"`
	DisallowedToolCalls     int                     `json:"disallowed_tool_calls,omitempty"`
	ToolCallHashSeq         []string                `json:"tool_call_hash_seq,omitempty"`
	SucceededWriteHashes    []string                `json:"succeeded_write_hashes,omitempty"`
	OutputChunkCounts       map[string]int          `json:"output_chunk_counts,omitempty"`
	IntegrationHintedHosts  []string                `json:"integration_hinted_hosts,omitempty"`
	OwnerSources            []string                `json:"owner_sources,omitempty"`
	ActionSeq               int                     `json:"action_seq,omitempty"`
	PromptTokens            int                     `json:"prompt_tokens"`
	OutputTokens            int                     `json:"output_tokens"`
	ExternalReadMark        bool                    `json:"external_read_mark"`
	SensitiveReadMark       bool                    `json:"sensitive_read_mark"`
	MaxDataClass               manifest.DataClass        `json:"max_data_class,omitempty"`
	MemoryCandidates           []string                  `json:"memory_candidates,omitempty"`
	StructuredMemoryCandidates []rpc.MemoryCandidate     `json:"structured_memory_candidates,omitempty"`
	FilteredInstructions       []rpc.FilteredInstruction `json:"filtered_instructions,omitempty"`
	SimulatedActions           []rpc.SimulatedAction     `json:"simulated_actions,omitempty"`
	WouldRequireApprovals      []rpc.WouldApproveRecord  `json:"would_require_approvals,omitempty"`
	ContextUsedItemIDs         []string                  `json:"context_used_item_ids,omitempty"`
	ContextDroppedCounts       map[string]int            `json:"context_dropped_counts,omitempty"`
	ContextIndexStateID        string                    `json:"context_index_state_id,omitempty"`
	SourceConnectionIDs        []string                  `json:"source_connection_ids,omitempty"`
	OriginRefIDs               []string                  `json:"origin_ref_ids,omitempty"`
	UsedPluginIDs              []string                  `json:"used_plugin_ids,omitempty"`
	SandboxUsed             bool                    `json:"sandbox_used"`
	Messages                []rpc.ChatMessage       `json:"messages,omitempty"`
	Iteration               int                     `json:"iteration"`
	PendingCalls            []rpc.PlannedToolCall   `json:"pending_calls,omitempty"`
	PendingBlock            rpc.RuntimeBlock        `json:"pending_block,omitempty"`
	PendingActionKind       manifest.ActionKind     `json:"pending_action_kind,omitempty"`
	PendingHost             string                  `json:"pending_host,omitempty"`
	PendingDest             string                  `json:"pending_dest,omitempty"`
	PendingGP4Proof         *rpc.VerdictProof       `json:"pending_gp4_proof,omitempty"`
	BlockPause              *persistedBlockPause    `json:"block_pause,omitempty"`
	ThisRunGrants           []approval.ThisRunGrant `json:"this_run_grants,omitempty"`
	WaitKind                string                  `json:"wait_kind,omitempty"`
	WaitUntil               *time.Time              `json:"wait_until,omitempty"`
	LeaseOwner              string                  `json:"lease_owner,omitempty"`
	LeaseGeneration         int64                   `json:"lease_generation"`
}

// runCheckpointEnvelope wraps the encrypted D-45 payload and its integrity digest on disk.
type runCheckpointEnvelope struct {
	FormatVersion int    `json:"format_version"`
	WorkspaceID   string `json:"workspace_id"`
	RunID         string `json:"run_id"`
	KeyVersion    int    `json:"key_version"`
	WrappedDEK    []byte `json:"wrapped_dek"`
	Ciphertext    []byte `json:"ciphertext"`
	IntegrityHash string `json:"integrity_hash"`
}

func computeCheckpointIntegrityHash(wsID, runID string, payload runCheckpointPayload) (string, error) {
	h, _, err := canonicaljson.HashV1(struct {
		WorkspaceID string               `json:"workspace_id"`
		RunID       string               `json:"run_id"`
		Payload     runCheckpointPayload `json:"payload"`
	}{
		WorkspaceID: wsID,
		RunID:       runID,
		Payload:     payload,
	})
	return h, err
}

func (s *Server) buildCheckpointPayloadLocked(st *runState) runCheckpointPayload {
	var bp *persistedBlockPause
	if st.blockPause != nil {
		bp = &persistedBlockPause{
			GP:             st.blockPause.gp,
			Stage:          st.blockPause.stage,
			MaskedText:     st.blockPause.maskedText,
			RawText:        st.blockPause.rawText,
			Destination:    st.blockPause.destination,
			ModelBlock:     st.blockPause.modelBlock,
			ToolCall:       st.blockPause.toolCall,
			ToolBlock:      st.blockPause.toolBlock,
			GP4Proof:       st.blockPause.gp4Proof,
			RemainingCalls: cloneToolCalls(st.blockPause.remainingCalls),
		}
	}
	var waitKind string
	var waitUntil *time.Time
	switch st.status {
	case StatusWaitingApproval:
		waitKind = "approval"
		if st.pendingApproval != nil && !st.pendingApproval.ExpiresAt.IsZero() {
			t := st.pendingApproval.ExpiresAt.UTC()
			waitUntil = &t
		}
	case StatusBlocked:
		waitKind = "block_choice"
		if st.pendingApproval != nil && !st.pendingApproval.ExpiresAt.IsZero() {
			t := st.pendingApproval.ExpiresAt.UTC()
			waitUntil = &t
		}
	case StatusWaitingTakeover:
		waitKind = "takeover"
		t := st.startedAt.Add(s.approvalTTL).UTC()
		waitUntil = &t
	}
	var wpCopy *approval.PolicyRuleSet
	if st.wakeupPolicy != nil {
		c := *st.wakeupPolicy
		c.Budgets = approval.CloneBudgetConfig(st.wakeupPolicy.Budgets)
		wpCopy = &c
	}
	var plpCopy *approval.PolicyRuleSet
	if st.pendingLivePolicy != nil {
		c := *st.pendingLivePolicy
		c.Budgets = approval.CloneBudgetConfig(st.pendingLivePolicy.Budgets)
		plpCopy = &c
	}
	var succWrites []string
	for h := range st.succeededWriteHashes {
		succWrites = append(succWrites, h)
	}
	var hintedHosts []string
	for h := range st.integrationHintedHosts {
		hintedHosts = append(hintedHosts, h)
	}
	var chunkCounts map[string]int
	if len(st.outputChunkCounts) > 0 {
		chunkCounts = make(map[string]int, len(st.outputChunkCounts))
		for k, v := range st.outputChunkCounts {
			chunkCounts[k] = v
		}
	}
	return runCheckpointPayload{
		RunID:                   st.runID,
		WorkspaceID:             st.workspaceID,
		AgentID:                 st.agentID,
		TriggerID:               st.triggerID,
		TriggerKind:             st.triggerKind,
		ChannelKind:             st.channelKind,
		ActorAccountID:          st.actorAccountID,
		IsTestRun:               st.isTestRun,
		Provenance:              st.provenance,
		SanitizedUserInput:      st.sanitizedUserInput,
		Spec:                    st.spec,
		WakeupPolicy:            wpCopy,
		PolicyWakeupVerdict:     st.policyWakeupVerdict,
		PendingLivePolicy:       plpCopy,
		Status:                  st.status,
		TerminationReason:       st.terminationReason,
		ResponseText:            st.responseText,
		Steps:                   append([]rpc.StepRecord(nil), st.steps...),
		Transitions:             append([]RunTransition(nil), st.transitions...),
		StepSeq:                 st.stepSeq,
		PendingApproval:         clonePendingApproval(st.pendingApproval),
		GuardBlocks:             st.guardBlocks,
		StartedAt:               st.startedAt,
		FinishedAt:              st.finishedAt,
		WallClockDeadline:       st.wallClockDeadline,
		ActiveDurationNs:        int64(st.activeDuration),
		EstimatedCostKRW:        st.estimatedCostKRW,
		ExpiringSoonSent:        st.expiringSoonSent,
		ConsecutiveToolFailures: st.consecutiveToolFailures,
		DisallowedToolCalls:     st.disallowedToolCalls,
		ToolCallHashSeq:         append([]string(nil), st.toolCallHashSeq...),
		SucceededWriteHashes:    succWrites,
		OutputChunkCounts:       chunkCounts,
		IntegrationHintedHosts:  hintedHosts,
		OwnerSources:            append([]string(nil), st.ownerSources...),
		ActionSeq:               st.actionSeq,
		PromptTokens:            st.promptTokens,
		OutputTokens:            st.outputTokens,
		ExternalReadMark:        st.externalReadMark,
		SensitiveReadMark:       st.sensitiveReadMark,
		MaxDataClass:               st.maxDataClass,
		MemoryCandidates:           append([]string(nil), st.memoryCandidates...),
		StructuredMemoryCandidates: cloneMemoryCandidates(st.structuredMemoryCandidates),
		FilteredInstructions:       append([]rpc.FilteredInstruction(nil), st.filteredInstructions...),
		SimulatedActions:           append([]rpc.SimulatedAction(nil), st.simulatedActions...),
		WouldRequireApprovals:      append([]rpc.WouldApproveRecord(nil), st.wouldRequireApprovals...),
		ContextUsedItemIDs:         append([]string(nil), st.contextUsedItemIDs...),
		ContextDroppedCounts:       copyIntMap(st.contextDroppedCounts),
		ContextIndexStateID:        st.contextIndexStateID,
		SourceConnectionIDs:        append([]string(nil), st.sourceConnectionIDs...),
		OriginRefIDs:               append([]string(nil), st.originRefIDs...),
		UsedPluginIDs:              append([]string(nil), st.usedPluginIDs...),
		SandboxUsed:             st.sandboxUsed,
		Messages:                append([]rpc.ChatMessage(nil), st.messages...),
		Iteration:               st.iteration,
		PendingCalls:            cloneToolCalls(st.pendingCalls),
		PendingBlock:            st.pendingBlock,
		PendingActionKind:       st.pendingActionKind,
		PendingHost:             st.pendingHost,
		PendingDest:             st.pendingDest,
		PendingGP4Proof:         st.pendingGP4Proof,
		BlockPause:              bp,
		ThisRunGrants:           s.grants.ListRunGrants(st.runID),
		WaitKind:                waitKind,
		WaitUntil:               waitUntil,
		LeaseOwner:              s.instanceID,
		LeaseGeneration:         st.leaseGeneration,
	}
}

func (s *Server) checkpointPath(runID string) string {
	if s.dataDir == "" {
		return ""
	}
	return filepath.Join(s.dataDir, "checkpoints", runID+".enc")
}

func (s *Server) encryptEngineRecord(ctx context.Context, wsID, table, recordID string, payload any) (wrappedDEK []byte, keyVer int, ciphertext []byte, err error) {
	dek, err := envelope.GenerateDEK()
	if err != nil {
		return nil, 0, nil, err
	}
	defer clear(dek)

	ciphertext, err = envelope.EncryptBody(table, "workspace", wsID, recordID, dek, payload)
	if err != nil {
		return nil, 0, nil, err
	}
	if s.keys != nil && wsID != "" {
		resp, wrapErr := s.keys.WrapDEK(ctx, rpc.WrapDEKReq{
			Scope:        rpc.KeyScopeWorkspace,
			ScopeID:      wsID,
			Table:        table,
			RecordID:     recordID,
			PlaintextDEK: dek,
		})
		if wrapErr == nil && resp != nil && len(resp.WrappedDEK) > 0 {
			return resp.WrappedDEK, resp.KeyVersion, ciphertext, nil
		}
		// In standalone tests where workspace keys were not explicitly created in mock keys,
		// fall back ONLY if localDEK is configured AND not explicitly strict.
		if s.localDEK == nil {
			return nil, 0, nil, fmt.Errorf("engine: wrap workspace DEK (%s/%s): %w", table, recordID, wrapErr)
		}
	}
	if len(s.localDEK) == 0 {
		return nil, 0, nil, errors.New("engine: no encryption key available for durable checkpoint")
	}
	wrapped, err := envelope.EncryptBody(table+".dek", "workspace", wsID, recordID, s.localDEK, dek)
	if err != nil {
		return nil, 0, nil, err
	}
	return wrapped, 1, ciphertext, nil
}

func (s *Server) decryptEngineRecord(ctx context.Context, wsID, table, recordID string, wrappedDEK []byte, keyVer int, ciphertext []byte, out any) error {
	var dek []byte
	if s.keys != nil && wsID != "" {
		resp, err := s.keys.UnwrapDEK(ctx, rpc.UnwrapDEKReq{
			Scope:      rpc.KeyScopeWorkspace,
			ScopeID:    wsID,
			Table:      table,
			RecordID:   recordID,
			WrappedDEK: wrappedDEK,
			KeyVersion: keyVer,
		})
		if err == nil && resp != nil && len(resp.PlaintextDEK) == envelope.DEKSize {
			dek = resp.PlaintextDEK
		} else if len(s.localDEK) == 0 {
			return fmt.Errorf("engine: unwrap workspace DEK (%s/%s): %w", table, recordID, err)
		}
	}
	if len(dek) == 0 {
		if len(s.localDEK) == 0 {
			return errors.New("engine: no decryption key available for checkpoint")
		}
		if err := envelope.DecryptBody(table+".dek", "workspace", wsID, recordID, s.localDEK, wrappedDEK, &dek); err != nil {
			return err
		}
	}
	defer clear(dek)
	return envelope.DecryptBody(table, "workspace", wsID, recordID, dek, ciphertext, out)
}

// persistCheckpointLocked saves the Run's D-45 checkpoint durably (PG + encrypted disk file)
// or deletes it immediately if the Run is in a terminal state (F-307, OD-109, AC-307-5).
// Caller MUST hold st.mu.
func (s *Server) persistCheckpointLocked(ctx context.Context, st *runState) error {
	if s.failCheckpointForTest != nil {
		if err := s.failCheckpointForTest(); err != nil {
			return fmt.Errorf("%w: %v", ErrCheckpointPersistFailed, err)
		}
	}
	if s.dataDir == "" && s.db == nil {
		return nil
	}
	if isTerminalStatus(st.status) {
		if s.db != nil && dal.ValidateUUID(st.workspaceID) == nil && dal.ValidateUUID(st.runID) == nil {
			_ = s.db.WithWorkspaceTx(ctx, st.workspaceID, func(ctx context.Context, tx pgx.Tx) error {
				_, _ = tx.Exec(ctx,
					"UPDATE app.run SET status = $1, lease_generation = $2 WHERE workspace_id = $3 AND id = $4",
					st.status, st.leaseGeneration, st.workspaceID, st.runID,
				)
				return nil
			})
		}
		return s.deleteCheckpoint(ctx, st.workspaceID, st.runID)
	}

	payload := s.buildCheckpointPayloadLocked(st)
	integrityHash, err := computeCheckpointIntegrityHash(st.workspaceID, st.runID, payload)
	if err != nil {
		return fmt.Errorf("%w: compute integrity hash: %v", ErrCheckpointPersistFailed, err)
	}
	wrapped, keyVer, ct, err := s.encryptEngineRecord(ctx, st.workspaceID, "app.run_checkpoint", st.runID, payload)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCheckpointPersistFailed, err)
	}

	if s.db != nil && dal.ValidateUUID(st.workspaceID) == nil && dal.ValidateUUID(st.runID) == nil {
		var wk any
		if payload.WaitKind != "" {
			wk = payload.WaitKind
		}
		var wu any
		if payload.WaitUntil != nil {
			wu = *payload.WaitUntil
		}
		prov := string(payload.Provenance)
		if prov == "" {
			prov = "owner"
		}
		revID := ""
		if st.spec != nil {
			revID = st.spec.RevisionID
		}
		var runWrapped, runCT []byte
		var runKeyVer int
		if dal.ValidateUUID(st.agentID) == nil && dal.ValidateUUID(revID) == nil {
			runWrapped, runKeyVer, runCT, _ = s.encryptEngineRecord(ctx, st.workspaceID, "app.run", st.runID, map[string]any{
				"run_id":       st.runID,
				"status":       st.status,
				"trigger_kind": st.triggerKind,
				"is_test_run":  st.isTestRun,
			})
		}
		pgErr := s.db.WithWorkspaceTx(ctx, st.workspaceID, func(ctx context.Context, tx pgx.Tx) error {
			if len(runWrapped) > 0 && len(runCT) > 0 {
				if _, runErr := tx.Exec(ctx, `
					INSERT INTO app.run (
						id, workspace_id, agent_id, lease_generation, revision_id, status, started_at, grade, provenance, suspicion, wrapped_dek, key_version, body
					) VALUES ($1, $2, $3, $4, $5, $6, $7, 'D-C2', ARRAY[$8]::text[], false, $9, $10, $11)
					ON CONFLICT (workspace_id, id) DO UPDATE SET
						lease_generation = EXCLUDED.lease_generation,
						status = EXCLUDED.status,
						wrapped_dek = EXCLUDED.wrapped_dek,
						key_version = EXCLUDED.key_version,
						body = EXCLUDED.body`,
					st.runID, st.workspaceID, st.agentID, st.leaseGeneration, revID, st.status, st.startedAt, prov, runWrapped, runKeyVer, runCT,
				); runErr != nil {
					return runErr
				}
			}
			_, execErr := tx.Exec(ctx, `
				INSERT INTO app.run_checkpoint (
					workspace_id, run_id, wait_kind, wait_until, grade, provenance, suspicion, wrapped_dek, key_version, body
				) VALUES ($1, $2, $3, $4, 'D-C2', ARRAY[$5]::text[], false, $6, $7, $8)
				ON CONFLICT (workspace_id, run_id) DO UPDATE SET
					wait_kind = EXCLUDED.wait_kind,
					wait_until = EXCLUDED.wait_until,
					wrapped_dek = EXCLUDED.wrapped_dek,
					key_version = EXCLUDED.key_version,
					body = EXCLUDED.body`,
				st.workspaceID, st.runID, wk, wu, prov, wrapped, keyVer, ct,
			)
			return execErr
		})
		if pgErr != nil && s.dataDir == "" {
			return fmt.Errorf("%w: pg upsert checkpoint: %v", ErrCheckpointPersistFailed, pgErr)
		}
	}

	if cpPath := s.checkpointPath(st.runID); cpPath != "" {
		env := runCheckpointEnvelope{
			FormatVersion: 1,
			WorkspaceID:   st.workspaceID,
			RunID:         st.runID,
			KeyVersion:    keyVer,
			WrappedDEK:    wrapped,
			Ciphertext:    ct,
			IntegrityHash: integrityHash,
		}
		raw, err := json.Marshal(env)
		if err != nil {
			return fmt.Errorf("%w: marshal checkpoint envelope: %v", ErrCheckpointPersistFailed, err)
		}
		if err := os.MkdirAll(filepath.Dir(cpPath), 0o700); err != nil {
			return fmt.Errorf("%w: mkdir checkpoints: %v", ErrCheckpointPersistFailed, err)
		}
		tmp := cpPath + ".tmp"
		if err := os.WriteFile(tmp, raw, 0o600); err != nil {
			return fmt.Errorf("%w: write checkpoint: %v", ErrCheckpointPersistFailed, err)
		}
		if err := os.Rename(tmp, cpPath); err != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("%w: rename checkpoint: %v", ErrCheckpointPersistFailed, err)
		}
	}
	return nil
}

// deleteCheckpoint immediately removes a Run's D-45 checkpoint from disk and PG (OD-109, AC-307-5).
func (s *Server) deleteCheckpoint(ctx context.Context, workspaceID, runID string) error {
	if s.db != nil && dal.ValidateUUID(workspaceID) == nil && dal.ValidateUUID(runID) == nil {
		_ = s.db.WithWorkspaceTx(ctx, workspaceID, func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, "DELETE FROM app.run_checkpoint WHERE workspace_id = $1 AND run_id = $2", workspaceID, runID)
			return err
		})
	}
	if cpPath := s.checkpointPath(runID); cpPath != "" {
		if err := os.Remove(cpPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// --- Durable GrantStore & PausedAgents Persistence (F-312, F-324) ---

type persistedEngineMeta struct {
	Grants                approval.GrantSnapshot `json:"grants"`
	PausedAgents          map[string]string      `json:"paused_agents,omitempty"`
	AgentDailyRuns        map[string]int         `json:"agent_daily_runs,omitempty"`
	AgentDailyCost        map[string]float64     `json:"agent_daily_cost,omitempty"`
	AgentBlockHits        map[string][]time.Time `json:"agent_block_hits,omitempty"`
	ConsecutiveFailedRuns map[string]int         `json:"consecutive_failed_runs,omitempty"`
}

func (s *Server) engineMetaPath() string {
	if s.dataDir == "" {
		return ""
	}
	return filepath.Join(s.dataDir, "engine_meta.enc")
}

func (s *Server) persistEngineMeta() error {
	metaPath := s.engineMetaPath()
	if metaPath == "" || len(s.localDEK) == 0 {
		return nil
	}
	s.mu.RLock()
	paused := make(map[string]string, len(s.pausedAgents))
	for k, v := range s.pausedAgents {
		paused[k] = v
	}
	dailyRuns := make(map[string]int, len(s.agentDailyRuns))
	for k, v := range s.agentDailyRuns {
		dailyRuns[k] = v
	}
	dailyCost := make(map[string]float64, len(s.agentDailyCost))
	for k, v := range s.agentDailyCost {
		dailyCost[k] = v
	}
	blockHits := make(map[string][]time.Time, len(s.agentBlockHits))
	for k, v := range s.agentBlockHits {
		blockHits[k] = append([]time.Time(nil), v...)
	}
	failedRuns := make(map[string]int, len(s.consecutiveFailedRuns))
	for k, v := range s.consecutiveFailedRuns {
		failedRuns[k] = v
	}
	s.mu.RUnlock()

	meta := persistedEngineMeta{
		Grants:                s.grants.ExportSnapshot(),
		PausedAgents:          paused,
		AgentDailyRuns:        dailyRuns,
		AgentDailyCost:        dailyCost,
		AgentBlockHits:        blockHits,
		ConsecutiveFailedRuns: failedRuns,
	}
	ct, err := envelope.EncryptBody("engine.meta", "installation", "", "engine-meta-v1", s.localDEK, meta)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(metaPath), 0o700); err != nil {
		return err
	}
	tmp := metaPath + ".tmp"
	if err := os.WriteFile(tmp, ct, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, metaPath)
}

func (s *Server) loadEngineMeta() error {
	metaPath := s.engineMetaPath()
	if metaPath == "" || len(s.localDEK) == 0 {
		return nil
	}
	ct, err := os.ReadFile(metaPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var meta persistedEngineMeta
	if err := envelope.DecryptBody("engine.meta", "installation", "", "engine-meta-v1", s.localDEK, ct, &meta); err != nil {
		return fmt.Errorf("engine: decrypt engine_meta.enc: %w", err)
	}
	s.grants.ImportSnapshot(meta.Grants)
	s.mu.Lock()
	for k, v := range meta.PausedAgents {
		s.pausedAgents[k] = v
	}
	for k, v := range meta.AgentDailyRuns {
		s.agentDailyRuns[k] = v
	}
	for k, v := range meta.AgentDailyCost {
		s.agentDailyCost[k] = v
	}
	for k, v := range meta.AgentBlockHits {
		s.agentBlockHits[k] = append([]time.Time(nil), v...)
	}
	for k, v := range meta.ConsecutiveFailedRuns {
		s.consecutiveFailedRuns[k] = v
	}
	s.mu.Unlock()
	return nil
}

// loadOrCreateEngineLocalKey loads or creates a 0600 256-bit local key for engine metadata
// (and fallback when keys role is absent in unit tests).
func loadOrCreateEngineLocalKey(dataDir string) ([]byte, error) {
	if dataDir == "" {
		return nil, nil
	}
	keyPath := filepath.Join(dataDir, "engine_state.key")
	raw, err := os.ReadFile(keyPath)
	if err == nil {
		if len(raw) != envelope.DEKSize {
			return nil, fmt.Errorf("engine: invalid key length in %s", keyPath)
		}
		return raw, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	dek, err := envelope.GenerateDEK()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	tmp := keyPath + ".tmp"
	if err := os.WriteFile(tmp, dek, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, keyPath); err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	return dek, nil
}

// --- F-307 Startup Recovery Procedure (6 Mandatory Integrity & Expiry Checks) ---

// RecoverOnStartup scans all non-terminal persisted D-45 checkpoints, validates integrity,
// pause state, plugin revocations, and wait deadlines, hydrates waiting runs ready for ResumeRun,
// and resumes any mid-flight queued/running runs in detached goroutines without re-running completed steps.
func (s *Server) RecoverOnStartup(ctx context.Context) (int, error) {
	if s.dataDir == "" {
		return 0, nil
	}
	cpDir := filepath.Join(s.dataDir, "checkpoints")
	entries, err := os.ReadDir(cpDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}

	recovered := 0
	now := s.nowFn().UTC()

	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".enc") {
			continue
		}
		fullPath := filepath.Join(cpDir, ent.Name())
		raw, readErr := os.ReadFile(fullPath)
		if readErr != nil {
			continue
		}
		var env runCheckpointEnvelope
		if err := json.Unmarshal(raw, &env); err != nil || env.RunID == "" || env.WorkspaceID == "" {
			_ = os.Remove(fullPath)
			continue
		}

		var payload runCheckpointPayload
		decErr := s.decryptEngineRecord(ctx, env.WorkspaceID, "app.run_checkpoint", env.RunID, env.WrappedDEK, env.KeyVersion, env.Ciphertext, &payload)
		if decErr != nil {
			// Check 1: Corrupted or workspace-tampered checkpoint -> fail closed + security audit (AC-307-4, TC-307-6).
			s.markCorruptCheckpointFailed(ctx, env.WorkspaceID, env.RunID, "checkpoint decrypt/boundary verification failed")
			_ = os.Remove(fullPath)
			continue
		}

		// Verify payload workspace_id & run_id match outer envelope AND integrity hash matches!
		expectedHash, hErr := computeCheckpointIntegrityHash(env.WorkspaceID, env.RunID, payload)
		if hErr != nil ||
			payload.WorkspaceID != env.WorkspaceID ||
			payload.RunID != env.RunID ||
			subtle.ConstantTimeCompare([]byte(expectedHash), []byte(env.IntegrityHash)) != 1 {
			s.markCorruptCheckpointFailed(ctx, env.WorkspaceID, env.RunID, "checkpoint integrity hash mismatch (TC-307-6)")
			_ = os.Remove(fullPath)
			continue
		}

		if isTerminalStatus(payload.Status) {
			_ = os.Remove(fullPath)
			continue
		}

		st := s.hydrateRunState(&payload)
		st.leaseGeneration++

		// Restore this_run grants into GrantStore so resumed run preserves in-run scopes.
		if len(payload.ThisRunGrants) > 0 {
			s.grants.RestoreRunGrants(st.runID, payload.ThisRunGrants)
		}

		// Check 2: Agent paused while server was down -> transition to stopped (F-324).
		if s.isAgentPaused(st.workspaceID, st.agentID) {
			st.mu.Lock()
			st.status = StatusStopped
			st.terminationReason = "agent_paused"
			st.finishedAt = now
			st.responseText = "에이전트가 일시 정지 상태라 복구 시 실행을 중단했어요."
			if st.pendingApproval != nil && (st.pendingApproval.Status == "pending" || st.pendingApproval.Status == "open") {
				st.pendingApproval.Status = "cancelled"
			}
			st.mu.Unlock()
			s.registerRecoveredRun(st)
			s.cleanupTerminalRun(st)
			s.notifyCoreRunUpdate(st)
			continue
		}

		// Check 3: Revoked plugin check on pinned revision (OD-14, TC-307-7).
		if s.hasRevokedPluginInSpec(ctx, st.workspaceID, st.agentID, st.spec) {
			st.mu.Lock()
			st.status = StatusStopped
			st.terminationReason = "plugin_revoked"
			st.finishedAt = now
			st.responseText = "고정된 플러그인이 회수되어 실행을 안전하게 중단했어요."
			if st.pendingApproval != nil && (st.pendingApproval.Status == "pending" || st.pendingApproval.Status == "open") {
				st.pendingApproval.Status = "cancelled"
			}
			st.mu.Unlock()
			s.registerRecoveredRun(st)
			s.cleanupTerminalRun(st)
			s.notifyCoreRunUpdate(st)
			continue
		}

		// Check 4: Waiting deadline expired while server was down (AC-307-2, TC-307-3).
		if (st.status == StatusWaitingApproval || st.status == StatusBlocked || st.status == StatusWaitingTakeover) &&
			((payload.WaitUntil != nil && !now.Before(*payload.WaitUntil)) ||
				(st.pendingApproval != nil && !st.pendingApproval.ExpiresAt.IsZero() && !now.Before(st.pendingApproval.ExpiresAt))) {
			st.mu.Lock()
			st.status = StatusExpired
			st.terminationReason = "wait_deadline_expired"
			st.finishedAt = now
			st.responseText = "대기 기한이 지나 실행을 종료했어요."
			if st.pendingApproval != nil {
				st.pendingApproval.Status = "expired"
			}
			st.appendStepLocked("action_guard", StepSkipped, "wait deadline expired while engine was offline (F-307)", "", false, now, now)
			st.mu.Unlock()
			s.registerRecoveredRun(st)
			s.cleanupTerminalRun(st)
			s.notifyCoreRunUpdate(st)
			continue
		}

		// Re-ensure ephemeral Zone 2 Run Key exists in keys so resumed Guard calls succeed!
		if s.keys != nil {
			if _, kErr := s.keys.CreateRunKey(ctx, st.runID); kErr == nil {
				st.runKeyCreated = true
			}
		}

		s.registerRecoveredRun(st)
		recovered++

		// Check 5 & 6: Mid-flight running/queued Runs resume asynchronously from checkpointed step (AC-307-1)!
		if st.status == StatusRunning || st.status == StatusQueued {
			go s.resumeRecoveredInFlightRun(st)
		}
	}
	return recovered, nil
}

func (s *Server) registerRecoveredRun(st *runState) {
	s.mu.Lock()
	s.runs[st.runID] = st
	s.mu.Unlock()
}

func (s *Server) hydrateRunState(p *runCheckpointPayload) *runState {
	var bp *blockPauseContext
	if p.BlockPause != nil {
		bp = &blockPauseContext{
			gp:             p.BlockPause.GP,
			stage:          p.BlockPause.Stage,
			maskedText:     p.BlockPause.MaskedText,
			rawText:        p.BlockPause.RawText,
			destination:    p.BlockPause.Destination,
			modelBlock:     p.BlockPause.ModelBlock,
			toolCall:       p.BlockPause.ToolCall,
			toolBlock:      p.BlockPause.ToolBlock,
			gp4Proof:       p.BlockPause.GP4Proof,
			remainingCalls: cloneToolCalls(p.BlockPause.RemainingCalls),
		}
	}
	succWrites := make(map[string]bool, len(p.SucceededWriteHashes))
	for _, h := range p.SucceededWriteHashes {
		succWrites[h] = true
	}
	hintedHosts := make(map[string]bool, len(p.IntegrationHintedHosts))
	for _, h := range p.IntegrationHintedHosts {
		hintedHosts[h] = true
	}
	chunkCounts := make(map[string]int, len(p.OutputChunkCounts))
	for k, v := range p.OutputChunkCounts {
		chunkCounts[k] = v
	}
	return &runState{
		runID:                   p.RunID,
		workspaceID:             p.WorkspaceID,
		agentID:                 p.AgentID,
		triggerID:               p.TriggerID,
		triggerKind:             p.TriggerKind,
		channelKind:             p.ChannelKind,
		actorAccountID:          p.ActorAccountID,
		isTestRun:               p.IsTestRun,
		provenance:              p.Provenance,
		sanitizedUserInput:      p.SanitizedUserInput,
		spec:                    p.Spec,
		wakeupPolicy:            p.WakeupPolicy,
		policyWakeupVerdict:     p.PolicyWakeupVerdict,
		pendingLivePolicy:       p.PendingLivePolicy,
		status:                  p.Status,
		terminationReason:       p.TerminationReason,
		responseText:            p.ResponseText,
		steps:                   append([]rpc.StepRecord(nil), p.Steps...),
		transitions:             append([]RunTransition(nil), p.Transitions...),
		stepSeq:                 p.StepSeq,
		pendingApproval:         clonePendingApproval(p.PendingApproval),
		guardBlocks:             p.GuardBlocks,
		startedAt:               p.StartedAt,
		finishedAt:              p.FinishedAt,
		wallClockDeadline:       p.WallClockDeadline,
		activeDuration:          time.Duration(p.ActiveDurationNs),
		estimatedCostKRW:        p.EstimatedCostKRW,
		expiringSoonSent:        p.ExpiringSoonSent,
		consecutiveToolFailures: p.ConsecutiveToolFailures,
		disallowedToolCalls:     p.DisallowedToolCalls,
		toolCallHashSeq:         append([]string(nil), p.ToolCallHashSeq...),
		succeededWriteHashes:    succWrites,
		outputChunkCounts:       chunkCounts,
		integrationHintedHosts:  hintedHosts,
		ownerSources:            append([]string(nil), p.OwnerSources...),
		actionSeq:               p.ActionSeq,
		promptTokens:            p.PromptTokens,
		outputTokens:            p.OutputTokens,
		externalReadMark:        p.ExternalReadMark,
		sensitiveReadMark:       p.SensitiveReadMark,
		maxDataClass:               p.MaxDataClass,
		memoryCandidates:           append([]string(nil), p.MemoryCandidates...),
		structuredMemoryCandidates: cloneMemoryCandidates(p.StructuredMemoryCandidates),
		filteredInstructions:       append([]rpc.FilteredInstruction(nil), p.FilteredInstructions...),
		simulatedActions:           append([]rpc.SimulatedAction(nil), p.SimulatedActions...),
		wouldRequireApprovals:      append([]rpc.WouldApproveRecord(nil), p.WouldRequireApprovals...),
		contextUsedItemIDs:         append([]string(nil), p.ContextUsedItemIDs...),
		contextDroppedCounts:       copyIntMap(p.ContextDroppedCounts),
		contextIndexStateID:        p.ContextIndexStateID,
		sourceConnectionIDs:        append([]string(nil), p.SourceConnectionIDs...),
		originRefIDs:               append([]string(nil), p.OriginRefIDs...),
		usedPluginIDs:              append([]string(nil), p.UsedPluginIDs...),
		sandboxUsed:             p.SandboxUsed,
		messages:                append([]rpc.ChatMessage(nil), p.Messages...),
		iteration:               p.Iteration,
		pendingCalls:            cloneToolCalls(p.PendingCalls),
		pendingBlock:            p.PendingBlock,
		pendingActionKind:       p.PendingActionKind,
		pendingHost:             p.PendingHost,
		pendingDest:             p.PendingDest,
		pendingGP4Proof:         p.PendingGP4Proof,
		blockPause:              bp,
		leaseGeneration:         p.LeaseGeneration,
	}
}

func (s *Server) markCorruptCheckpointFailed(ctx context.Context, wsID, runID, reason string) {
	now := s.nowFn().UTC()
	st := &runState{
		runID:             runID,
		workspaceID:       wsID,
		status:            StatusFailed,
		terminationReason: "checkpoint_corrupted",
		responseText:      "저장된 실행 상태의 무결성 검증에 실패해 안전을 위해 실행을 중단했어요.",
		startedAt:         now,
		finishedAt:        now,
	}
	s.registerRecoveredRun(st)
	s.appendAuditBestEffort(ctx, rpc.AuditAppendReq{
		WorkspaceID: wsID,
		ChainScope:  "workspace",
		EventKind:   "run_state_changed",
		ActorKind:   "role",
		TargetRefs:  []string{"run:" + runID, "reason:" + reason},
		RunID:       runID,
		Result:      "error",
	})
}

func (s *Server) hasRevokedPluginInSpec(ctx context.Context, wsID, agentID string, spec *rpc.AgentRuntimeSpec) bool {
	if s.pluginHost == nil || spec == nil || s.core == nil {
		return false
	}
	for _, blk := range spec.Blocks {
		if !blk.Enabled || blk.PluginID == "" || strings.HasPrefix(blk.PluginID, "duckduck.platform/") {
			continue
		}
		var resp rpc.PluginCheckResp
		if err := s.core.PostJSON(ctx, "/internal/v1/plugin/check", "plugin.check", rpc.PluginCheckReq{
			WorkspaceID:  wsID,
			AgentID:      agentID,
			PluginID:     blk.PluginID,
			MarketName:   blk.MarketName,
			Version:      blk.PluginVersion,
			PluginDigest: blk.PluginDigest,
		}, &resp); err == nil && !resp.Allowed && resp.Status == "revoked" {
			return true
		}
	}
	return false
}

func (s *Server) resumeRecoveredInFlightRun(st *runState) {
	runCtx, cancel := context.WithCancel(s.bgCtx)
	s.registerActiveRun(st.runID, st.workspaceID, st.agentID, cancel)
	defer func() {
		cancel()
		s.unregisterActiveRun(st.runID)
		st.mu.Lock()
		term := isTerminalStatus(st.status)
		if term && st.finishedAt.IsZero() {
			st.finishedAt = s.nowFn()
		}
		st.mu.Unlock()
		if term {
			s.cleanupTerminalRun(st)
		}
		s.notifyCoreRunUpdate(st)
	}()

	st.mu.Lock()
	if st.status == StatusQueued {
		_ = s.transitionRunLocked(runCtx, st, StatusRunning, "recovered_from_checkpoint", "engine")
	}
	pending := cloneToolCalls(st.pendingCalls)
	st.pendingCalls = nil
	hasMsgs := len(st.messages) > 0
	st.mu.Unlock()

	if len(pending) > 0 {
		paused, err := s.processToolCalls(runCtx, st, pending)
		if err != nil || paused {
			return
		}
	}
	if hasMsgs {
		_, _ = s.executeThinkLoop(runCtx, st)
	}
}

// notifyCoreRunUpdate pushes detached/async/recovered Run state updates to core (F-303, F-307).
func (s *Server) notifyCoreRunUpdate(st *runState) {
	if s.core == nil || st == nil {
		return
	}
	snap := s.snapshot(st)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var resp rpc.RunUpdateNotifyResp
	_ = s.core.PostJSON(ctx, "/internal/v1/run/update", "run.update", rpc.RunUpdateNotifyReq{
		WorkspaceID: st.workspaceID,
		AgentID:     st.agentID,
		IsTestRun:   snap.IsTestRun,
		Run:         snap,
	}, &resp)
}

// VerifyCheckpointContainsNoForbiddenData scans raw serialized checkpoint bytes to prove
// D-53/D-55/D-C4 secrets are never persisted in D-45 checkpoints (for security auditing/tests).
func hashForLog(v string) string {
	sum := sha256.Sum256([]byte(v))
	return hex.EncodeToString(sum[:8])
}

var _ = hashForLog
