// SPDX-License-Identifier: AGPL-3.0-only
// Package core retention_wiring implements F-819 CP-13 single-path deletion handlers & workspace
// deletion lifecycle (T1 lock/secret wipe -> 7-day grace -> T2 crypto-shredding + D-83 completion record),
// F-821 complete daily retention sweep (24h temp attachments, 30d E-118 D-C3 side column, 30d/180d memory,
// 72h D-39 relax approval, 7d webhooks, 90d compare/approval/intake/D-21 sandbox, 1y chat/run/notif, >=1y audit
// with retention_cut), F-214 brain version tombstone erasure, F-552 sandbox cleanup cascades, and F-502/F-551
// sandbox control & alert endpoints.
package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/lib/dal"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/audit"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/auth"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/brain"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/knowledge"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/marketplace"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/retention"
	"github.com/jackc/pgx/v5"
)

const (
	// WorkspaceDeletionGracePeriod is the F-819 7-day owner-cancellable workspace deletion grace window.
	WorkspaceDeletionGracePeriod = 7 * 24 * time.Hour
	// ExpiredC3PlaceholderKo is rendered when an E-118 30-day D-C3 side-column value has expired (F-821).
	ExpiredC3PlaceholderKo = "[만료로 삭제된 민감정보]"
	// DeletedTempAttachmentNoticeKo replaces references to expired 24h temporary chat attachments (OD-162).
	DeletedTempAttachmentNoticeKo = "지워진 임시 자료"
)

var reC3SidePlaceholder = regexp.MustCompile(`\{\{c3_side:([a-zA-Z0-9_-]+)\}\}`)

// --- Peer Sandbox / Egress Control RPC Helpers ---

func (s *Server) callSandboxCleanup(ctx context.Context, req rpc.SandboxCleanupReq) (*rpc.SandboxCleanupResp, error) {
	if s.sandboxdClient == nil {
		return nil, nil
	}
	var resp rpc.SandboxCleanupResp
	if err := s.sandboxdClient.PostJSON(ctx, "/sandbox/v1/cleanup", "sandbox.cleanup", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (s *Server) callSandboxSelfCheck(ctx context.Context) (*rpc.SandboxStatusResp, error) {
	if s.sandboxdClient == nil {
		return nil, errors.New("core: sandboxd client not configured")
	}
	var resp rpc.SandboxStatusResp
	if err := s.sandboxdClient.PostJSON(ctx, "/sandbox/v1/self-check", "sandbox.self_check", map[string]any{}, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (s *Server) callSandboxRecords(ctx context.Context, wsID string, limit int) (*rpc.SandboxRecordsResp, error) {
	if s.sandboxdClient == nil {
		return nil, errors.New("core: sandboxd client not configured")
	}
	var resp rpc.SandboxRecordsResp
	if err := s.sandboxdClient.PostJSON(ctx, "/sandbox/v1/records", "sandbox.records", rpc.SandboxRecordsReq{
		WorkspaceID: wsID,
		Limit:       limit,
	}, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (s *Server) callSandboxRevokeDigest(ctx context.Context, pluginID, imageDigest, reason string) (*rpc.SandboxRevokeDigestResp, error) {
	if s.sandboxdClient == nil {
		return nil, nil
	}
	var resp rpc.SandboxRevokeDigestResp
	if err := s.sandboxdClient.PostJSON(ctx, "/sandbox/v1/revoke-digest", "sandbox.revoke_digest", rpc.SandboxRevokeDigestReq{
		PluginID:    pluginID,
		ImageDigest: imageDigest,
		Reason:      reason,
	}, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (s *Server) callEgressRevokeSurrogates(ctx context.Context, req rpc.RevokeSurrogateReq) (*rpc.RevokeSurrogateResp, error) {
	if s.egressClient == nil {
		return nil, nil
	}
	var resp rpc.RevokeSurrogateResp
	if err := s.egressClient.PostJSON(ctx, "/egress/v1/surrogate/revoke", "surrogate.revoke", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// RenderC3Placeholders resolves live {{c3_side:<id>}} markers within wsID or renders
// "[만료로 삭제된 민감정보]" once the 30-day E-118 side-column value has been physically deleted (F-821).
func (s *Server) RenderC3Placeholders(wsID, text string) string {
	if !strings.Contains(text, "{{c3_side:") {
		return text
	}
	return reC3SidePlaceholder.ReplaceAllStringFunc(text, func(match string) string {
		sub := reC3SidePlaceholder.FindStringSubmatch(match)
		if len(sub) != 2 {
			return ExpiredC3PlaceholderKo
		}
		if sv, ok := s.GetC3SideValue(wsID, sub[1]); ok && sv.Value != "" {
			return sv.Value
		}
		return ExpiredC3PlaceholderKo
	})
}

// DeletionCompletions returns immutable D-83 workspace deletion completion records (zero PII).
func (s *Server) DeletionCompletions() []DeletionCompletionRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]DeletionCompletionRecord, len(s.deletionCompletions))
	copy(out, s.deletionCompletions)
	return out
}

// CreateRelaxApprovalRequest records a D-39 owner relax-approval request with a 72-hour expiry (F-821).
func (s *Server) CreateRelaxApprovalRequest(wsID, agentID, requestedBy, reason string) *RelaxApprovalRequest {
	now := s.clock().UTC()
	req := &RelaxApprovalRequest{
		ID:          newCoreID("relax"),
		WorkspaceID: wsID,
		AgentID:     agentID,
		RequestedBy: requestedBy,
		Reason:      reason,
		Status:      "pending",
		CreatedAt:   now,
		ExpiresAt:   now.Add(72 * time.Hour),
	}
	s.mu.Lock()
	if s.relaxApprovals == nil {
		s.relaxApprovals = make(map[string]*RelaxApprovalRequest)
	}
	s.relaxApprovals[req.ID] = req
	s.mu.Unlock()
	cp := *req
	return &cp
}

// --- Complete CP-13 Deletion Handler Registration (F-819 + F-552) ---

func (s *Server) registerRetentionHandlers() {
	s.retentionSvc.RegisterHandler("agent", func(ctx context.Context, target retention.DeleteTarget) error {
		var removedSecretIDs []string
		var removedRunIDs []string
		s.mu.Lock()
		delete(s.agents, target.RecordID)
		delete(s.chatHistory, target.WorkspaceID+":"+target.RecordID)
		for id, r := range s.runs {
			if r.WorkspaceID == target.WorkspaceID && r.AgentID == target.RecordID {
				removedRunIDs = append(removedRunIDs, id)
				delete(s.runs, id)
			}
		}
		for id, a := range s.approvals {
			if a.WorkspaceID == target.WorkspaceID && a.AgentID == target.RecordID {
				delete(s.approvals, id)
			}
		}
		for id, cb := range s.compareBatches {
			if cb != nil && cb.WorkspaceID == target.WorkspaceID && cb.AgentID == target.RecordID {
				delete(s.compareBatches, id)
			}
		}
		for k, wc := range s.workingCopies {
			if wc != nil && wc.WorkspaceID == target.WorkspaceID && wc.AgentID == target.RecordID {
				delete(s.workingCopies, k)
			}
		}
		for id, fc := range s.forgetCards {
			if fc != nil && fc.WorkspaceID == target.WorkspaceID && fc.AgentID == target.RecordID {
				delete(s.forgetCards, id)
			}
		}
		for id, ra := range s.relaxApprovals {
			if ra != nil && ra.WorkspaceID == target.WorkspaceID && ra.AgentID == target.RecordID {
				delete(s.relaxApprovals, id)
			}
		}
		keptIntake := s.intakeRecords[:0]
		for _, rec := range s.intakeRecords {
			if rec.WorkspaceID == target.WorkspaceID && rec.AgentID == target.RecordID {
				continue
			}
			keptIntake = append(keptIntake, rec)
		}
		s.intakeRecords = keptIntake
		if reqMap := s.requestIDToRun[target.WorkspaceID]; reqMap != nil {
			prefix := target.RecordID + ":"
			for k := range reqMap {
				if strings.HasPrefix(k, prefix) {
					delete(reqMap, k)
				}
			}
		}
		for id, tr := range s.triggers {
			if tr.WorkspaceID == target.WorkspaceID && tr.AgentID == target.RecordID {
				if tr.SecretID != "" {
					removedSecretIDs = append(removedSecretIDs, tr.SecretID)
				}
				delete(s.triggers, id)
				delete(s.triggerSecrets, id)
			}
		}
		s.mu.Unlock()
		if s.keysClient != nil {
			for _, secID := range removedSecretIDs {
				_ = s.keysClient.DeleteSecret(ctx, rpc.DeleteSecretReq{
					WorkspaceID: target.WorkspaceID,
					SecretID:    secID,
				})
			}
		}
		for _, rid := range removedRunIDs {
			s.notifyRouter.DeleteByRun(target.WorkspaceID, rid)
			_, _ = s.callSandboxCleanup(ctx, rpc.SandboxCleanupReq{
				WorkspaceID: target.WorkspaceID,
				RunID:       rid,
				Scope:       "run",
			})
		}
		// F-103: Agent-level sandboxd D-21 cascade cleanup (preserving other agents & public plugin_check).
		_, _ = s.callSandboxCleanup(ctx, rpc.SandboxCleanupReq{
			WorkspaceID: target.WorkspaceID,
			TargetID:    target.RecordID,
			Scope:       "agent",
		})
		s.brainStore.DeleteWorkingCopiesForAgent(target.RecordID)
		s.brainStore.DeleteTestDataForAgent(target.RecordID)
		s.brainStore.DeleteAgent(target.RecordID)
		s.knowledgeSvc.UnbindAgentFromDocuments(target.WorkspaceID, target.RecordID)
		s.knowledgeSvc.DeleteByAgent(target.WorkspaceID, target.RecordID)
		s.marketSvc.DeleteAgentConsents(target.WorkspaceID, target.RecordID)
		s.marketSvc.DeleteAgentSecretBindings(target.WorkspaceID, target.RecordID)
		_, _ = s.callEnginePurgeAgent(ctx, target.WorkspaceID, target.RecordID)
		_, _ = s.callEnginePurgePluginStorage(ctx, rpc.PluginStoragePurgeReq{
			Scope:       "agent",
			WorkspaceID: target.WorkspaceID,
			AgentID:     target.RecordID,
		})
		return nil
	})

	s.retentionSvc.RegisterHandler("working_copy", func(_ context.Context, target retention.DeleteTarget) error {
		s.mu.Lock()
		for k, wc := range s.workingCopies {
			if wc != nil && wc.WorkspaceID == target.WorkspaceID && (wc.ID == target.RecordID || k == target.RecordID) {
				delete(s.workingCopies, k)
			}
		}
		s.mu.Unlock()
		return nil
	})

	s.retentionSvc.RegisterHandler("brain_working_copy", func(_ context.Context, target retention.DeleteTarget) error {
		s.brainStore.DeleteWorkingCopyByID(target.RecordID)
		return nil
	})

	s.retentionSvc.RegisterHandler("brain_test_snapshot", func(_ context.Context, _ retention.DeleteTarget) error {
		s.brainStore.DeleteExpiredTestSnapshots(s.clock().UTC())
		return nil
	})

	s.retentionSvc.RegisterHandler("brain_test_result", func(_ context.Context, _ retention.DeleteTarget) error {
		s.brainStore.DeleteExpiredTestResults(s.clock().UTC())
		return nil
	})

	s.retentionSvc.RegisterHandler("forget_card", func(_ context.Context, target retention.DeleteTarget) error {
		s.mu.Lock()
		delete(s.forgetCards, target.RecordID)
		s.mu.Unlock()
		return nil
	})

	deleteDocHandler := func(ctx context.Context, target retention.DeleteTarget) error {
		err := s.knowledgeSvc.DeleteDocument(ctx, target.WorkspaceID, target.RecordID)
		if err != nil && !errors.Is(err, knowledge.ErrDocNotFound) {
			return err
		}
		// F-552 (OD-127/OD-131): Immediately purge D-21 scan & artifact records for this document!
		_, _ = s.callSandboxCleanup(ctx, rpc.SandboxCleanupReq{
			WorkspaceID: target.WorkspaceID,
			Scope:       "data_item",
			TargetID:    target.RecordID,
		})
		return nil
	}
	s.retentionSvc.RegisterHandler("knowledge", deleteDocHandler)
	s.retentionSvc.RegisterHandler("temp_attachment", deleteDocHandler)

	s.retentionSvc.RegisterHandler("memory", func(_ context.Context, target retention.DeleteTarget) error {
		err := s.knowledgeSvc.DeleteMemory(target.WorkspaceID, target.RecordID)
		if errors.Is(err, knowledge.ErrMemoryNotFound) {
			return nil
		}
		return err
	})

	s.retentionSvc.RegisterHandler("run", func(ctx context.Context, target retention.DeleteTarget) error {
		s.mu.Lock()
		delete(s.runs, target.RecordID)
		s.mu.Unlock()
		s.notifyRouter.DeleteByRun(target.WorkspaceID, target.RecordID)
		// F-552: Purge Run's D-21 records/artifacts (published plugin_check preserved inside sandboxd).
		_, _ = s.callSandboxCleanup(ctx, rpc.SandboxCleanupReq{
			WorkspaceID: target.WorkspaceID,
			RunID:       target.RecordID,
			Scope:       "run",
		})
		return nil
	})

	s.retentionSvc.RegisterHandler("chat_message", func(_ context.Context, target retention.DeleteTarget) error {
		prefix := target.WorkspaceID + ":"
		s.mu.Lock()
		defer s.mu.Unlock()
		for key, msgs := range s.chatHistory {
			if !strings.HasPrefix(key, prefix) {
				continue
			}
			kept := msgs[:0]
			changed := false
			for _, m := range msgs {
				if m.ID == target.RecordID {
					changed = true
					continue
				}
				kept = append(kept, m)
			}
			if changed {
				s.chatHistory[key] = kept
			}
		}
		return nil
	})

	s.retentionSvc.RegisterHandler("connection", func(ctx context.Context, target retention.DeleteTarget) error {
		var secretID string
		s.mu.Lock()
		if c := s.connections[target.RecordID]; c != nil {
			secretID = c.SecretID
		}
		delete(s.connections, target.RecordID)
		s.mu.Unlock()

		// F-513 / F-813: Immediately destroy secret & revoke egress surrogates bound to this connection.
		if secretID != "" {
			if s.keysClient != nil {
				_ = s.keysClient.DeleteSecret(ctx, rpc.DeleteSecretReq{
					WorkspaceID: target.WorkspaceID,
					SecretID:    secretID,
				})
			}
			_, _ = s.callEgressRevokeSurrogates(ctx, rpc.RevokeSurrogateReq{
				WorkspaceID: target.WorkspaceID,
				SecretID:    secretID,
				Reason:      "connection_deleted",
			})
		}
		// OD-71: ALWAYS delete synced knowledge documents sourced from this connection!
		syncedDocs := s.knowledgeSvc.DeleteDocumentsByConnection(ctx, target.WorkspaceID, target.RecordID)
		for _, docID := range syncedDocs {
			_, _ = s.callSandboxCleanup(ctx, rpc.SandboxCleanupReq{
				WorkspaceID: target.WorkspaceID,
				Scope:       "data_item",
				TargetID:    docID,
			})
		}
		// F-552: Clean up connection-linked sandbox artifacts.
		_, _ = s.callSandboxCleanup(ctx, rpc.SandboxCleanupReq{
			WorkspaceID: target.WorkspaceID,
			Scope:       "connection",
			TargetID:    target.RecordID,
		})
		return nil
	})

	s.retentionSvc.RegisterHandler("plugin_install", func(ctx context.Context, target retention.DeleteTarget) error {
		err := s.marketSvc.UninstallPlugin(target.WorkspaceID, target.RecordID)
		if errors.Is(err, marketplace.ErrPluginNotInstalled) {
			return nil
		}
		return err
	})

	s.retentionSvc.RegisterHandler("trigger", func(ctx context.Context, target retention.DeleteTarget) error {
		var secretID string
		s.mu.Lock()
		if tr := s.triggers[target.RecordID]; tr != nil {
			secretID = tr.SecretID
		}
		delete(s.triggers, target.RecordID)
		delete(s.triggerSecrets, target.RecordID)
		s.mu.Unlock()
		if s.keysClient != nil && secretID != "" {
			_ = s.keysClient.DeleteSecret(ctx, rpc.DeleteSecretReq{
				WorkspaceID: target.WorkspaceID,
				SecretID:    secretID,
			})
		}
		return nil
	})

	s.retentionSvc.RegisterHandler("model_provider", func(ctx context.Context, target retention.DeleteTarget) error {
		var secretID, wsID string
		s.mu.Lock()
		if mp := s.modelProviders[target.RecordID]; mp != nil {
			secretID = mp.SecretID
			wsID = mp.WorkspaceID
		}
		delete(s.modelProviders, target.RecordID)
		s.mu.Unlock()
		if s.keysClient != nil && secretID != "" {
			_ = s.keysClient.DeleteSecret(ctx, rpc.DeleteSecretReq{
				WorkspaceID: wsID,
				SecretID:    secretID,
			})
		}
		return nil
	})

	s.retentionSvc.RegisterHandler("c3_side_value", func(ctx context.Context, target retention.DeleteTarget) error {
		s.mu.Lock()
		delete(s.c3SideValues, target.RecordID)
		s.mu.Unlock()
		if s.db != nil && dal.ValidateUUID(target.WorkspaceID) == nil {
			_ = s.db.WithWorkspaceTx(ctx, target.WorkspaceID, func(ctx context.Context, tx pgx.Tx) error {
				_, err := tx.Exec(ctx, "DELETE FROM app.c3_side_value WHERE workspace_id = $1 AND id = $2", target.WorkspaceID, target.RecordID)
				return err
			})
		}
		return nil
	})

	s.retentionSvc.RegisterHandler("compare_batch", func(_ context.Context, target retention.DeleteTarget) error {
		s.mu.Lock()
		delete(s.compareBatches, target.RecordID)
		s.mu.Unlock()
		return nil
	})

	s.retentionSvc.RegisterHandler("approval", func(_ context.Context, target retention.DeleteTarget) error {
		s.mu.Lock()
		delete(s.approvals, target.RecordID)
		s.mu.Unlock()
		return nil
	})

	s.retentionSvc.RegisterHandler("intake_record", func(_ context.Context, target retention.DeleteTarget) error {
		s.mu.Lock()
		kept := s.intakeRecords[:0]
		for _, rec := range s.intakeRecords {
			if rec.ID != target.RecordID {
				kept = append(kept, rec)
			}
		}
		s.intakeRecords = kept
		s.mu.Unlock()
		return nil
	})

	s.retentionSvc.RegisterHandler("processed_webhook", func(_ context.Context, target retention.DeleteTarget) error {
		s.mu.Lock()
		if evs := s.processedWebhooks[target.WorkspaceID]; evs != nil {
			delete(evs, target.RecordID)
			if len(evs) == 0 {
				delete(s.processedWebhooks, target.WorkspaceID)
			}
		}
		s.mu.Unlock()
		return nil
	})

	s.retentionSvc.RegisterHandler("brain_version", func(_ context.Context, target retention.DeleteTarget) error {
		agentID, verStr, ok := strings.Cut(target.RecordID, ":")
		if !ok {
			return nil
		}
		verNum, err := strconv.Atoi(verStr)
		if err != nil {
			return nil
		}
		err = s.brainStore.EraseVersionContent(agentID, verNum)
		if errors.Is(err, brain.ErrVersionNotFound) || errors.Is(err, brain.ErrVersionErased) {
			return nil
		}
		return err
	})

	s.retentionSvc.RegisterHandler("workspace", func(ctx context.Context, target retention.DeleteTarget) error {
		wsID := target.WorkspaceID
		var secretIDs []string
		var agentIDs []string

		s.mu.Lock()
		for id, ag := range s.agents {
			if ag != nil && ag.WorkspaceID == wsID {
				agentIDs = append(agentIDs, id)
				delete(s.agents, id)
			}
		}
		for id, r := range s.runs {
			if r != nil && r.WorkspaceID == wsID {
				delete(s.runs, id)
			}
		}
		for id, a := range s.approvals {
			if a != nil && a.WorkspaceID == wsID {
				delete(s.approvals, id)
			}
		}
		for id, c := range s.connections {
			if c != nil && c.WorkspaceID == wsID {
				if c.SecretID != "" {
					secretIDs = append(secretIDs, c.SecretID)
				}
				delete(s.connections, id)
			}
		}
		for id, mp := range s.modelProviders {
			if mp != nil && mp.WorkspaceID == wsID {
				if mp.SecretID != "" {
					secretIDs = append(secretIDs, mp.SecretID)
				}
				delete(s.modelProviders, id)
			}
		}
		for id, tr := range s.triggers {
			if tr != nil && tr.WorkspaceID == wsID {
				if tr.SecretID != "" {
					secretIDs = append(secretIDs, tr.SecretID)
				}
				delete(s.triggers, id)
				delete(s.triggerSecrets, id)
			}
		}
		prefix := wsID + ":"
		for k := range s.chatHistory {
			if strings.HasPrefix(k, prefix) {
				delete(s.chatHistory, k)
			}
		}
		for id, cb := range s.compareBatches {
			if cb != nil && cb.WorkspaceID == wsID {
				delete(s.compareBatches, id)
			}
		}
		for id, wc := range s.workingCopies {
			if wc != nil && wc.WorkspaceID == wsID {
				delete(s.workingCopies, id)
			}
		}
		for id, tpl := range s.workspaceTemplates {
			if tpl != nil && tpl.WorkspaceID == wsID {
				delete(s.workspaceTemplates, id)
			}
		}
		for id, fc := range s.forgetCards {
			if fc != nil && fc.WorkspaceID == wsID {
				delete(s.forgetCards, id)
			}
		}
		for id, ra := range s.relaxApprovals {
			if ra != nil && ra.WorkspaceID == wsID {
				delete(s.relaxApprovals, id)
			}
		}
		for id, sv := range s.c3SideValues {
			if sv.WorkspaceID == wsID {
				delete(s.c3SideValues, id)
			}
		}
		keptIntake := s.intakeRecords[:0]
		for _, rec := range s.intakeRecords {
			if rec.WorkspaceID != wsID {
				keptIntake = append(keptIntake, rec)
			}
		}
		s.intakeRecords = keptIntake
		delete(s.processedWebhooks, wsID)
		delete(s.requestIDToRun, wsID)
		delete(s.localGuardEvs, wsID)

		keptMem := s.memberships[:0]
		for _, m := range s.memberships {
			if m.WorkspaceID != wsID {
				keptMem = append(keptMem, m)
			}
		}
		s.memberships = keptMem
		delete(s.workspaces, wsID)
		wsPath := s.workspaceEnvelopePath(wsID)
		s.mu.Unlock()

		for _, agID := range agentIDs {
			s.brainStore.DeleteWorkingCopiesForAgent(agID)
			s.brainStore.DeleteTestDataForAgent(agID)
			s.brainStore.DeleteAgent(agID)
			s.marketSvc.DeleteAgentConsents(wsID, agID)
		}
		s.marketSvc.DeleteWorkspaceInstallsAndConsents(wsID)
		s.marketSvc.DeleteWorkspaceSecretBindings(wsID)
		_, _ = s.callEnginePurgePluginStorage(ctx, rpc.PluginStoragePurgeReq{
			Scope:       "workspace",
			WorkspaceID: wsID,
		})
		s.knowledgeSvc.DeleteWorkspace(ctx, wsID)
		s.notifyRouter.DeleteWorkspace(wsID)
		// F-819 / F-821: Wipe identifiable workspace usage while preserving anonymous E-28 rollups!
		s.usageMeter.DeleteWorkspace(wsID)
		if s.keysClient != nil {
			for _, secID := range secretIDs {
				_ = s.keysClient.DeleteSecret(ctx, rpc.DeleteSecretReq{
					WorkspaceID: wsID,
					SecretID:    secID,
				})
			}
		}
		_, _ = s.callEgressRevokeSurrogates(ctx, rpc.RevokeSurrogateReq{
			WorkspaceID: wsID,
			Reason:      "workspace_deleted",
		})
		_, _ = s.callSandboxCleanup(ctx, rpc.SandboxCleanupReq{
			WorkspaceID: wsID,
			Scope:       "workspace",
		})
		if wsPath != "" {
			_ = os.Remove(wsPath)
		}
		return nil
	})

	// Register complete F-821 daily retention sweep hook!
	s.retentionSvc.RegisterExpiryHook(s.runF821ExpirySweep)
}

// --- Complete F-821 Per-Workspace Daily Retention Sweep ---

func (s *Server) runF821ExpirySweep(ctx context.Context, now time.Time) (int, error) {
	if now.IsZero() {
		now = s.clock().UTC()
	}
	totalDeleted := 0
	var errs []error

	// 0. Execute any workspace deletions whose 7-day grace window has ended (F-819).
	wsDone, wsErr := s.ExecuteDueWorkspaceDeletions(ctx, now)
	totalDeleted += wsDone
	if wsErr != nil {
		errs = append(errs, wsErr)
	}

	// 1. 24h Temporary Chat Attachments (OD-162): route through DeleteItem -> D-94 + sandboxd cleanup
	// and scrub chat references to "지워진 임시 자료". Regular D-12 docs NEVER auto-expire (OD-144)!
	expiredTempDocs := s.knowledgeSvc.ListExpiredTempAttachments(now)
	for _, ref := range expiredTempDocs {
		if err := s.retentionSvc.DeleteItem(ctx, retention.DeleteTarget{
			WorkspaceID: ref.WorkspaceID,
			AssetKind:   "temp_attachment",
			Table:       "app.knowledge_document",
			RecordID:    ref.DocID,
		}); err != nil {
			errs = append(errs, err)
			continue
		}
		s.scrubTempAttachmentInChat(ref.WorkspaceID, ref.DocID)
		totalDeleted++
	}

	// 2. 30-day E-118 D-C3 side-column values (OD-109 / OD-162): route each expired side value through D-94,
	// preserving parent Run/Chat records intact so RenderC3Placeholders shows "[만료로 삭제된 민감정보]".
	type c3Target struct{ wsID, id string }
	var expiredC3 []c3Target
	s.mu.RLock()
	for id, sv := range s.c3SideValues {
		if !sv.DeleteAfter.IsZero() && !now.Before(sv.DeleteAfter) {
			expiredC3 = append(expiredC3, c3Target{wsID: sv.WorkspaceID, id: id})
		}
	}
	s.mu.RUnlock()
	for _, item := range expiredC3 {
		if err := s.retentionSvc.DeleteItem(ctx, retention.DeleteTarget{
			WorkspaceID: item.wsID,
			AssetKind:   "c3_side_value",
			Table:       "app.c3_side_value",
			RecordID:    item.id,
		}); err != nil {
			errs = append(errs, err)
			continue
		}
		totalDeleted++
	}

	// 3. 30d/180d Agent Memories (D-11 / OD-67): route each expired memory through DeleteItem -> D-94!
	for _, ref := range s.knowledgeSvc.ListExpiredMemories(now) {
		if err := s.retentionSvc.DeleteItem(ctx, retention.DeleteTarget{
			WorkspaceID: ref.WorkspaceID,
			AssetKind:   "memory",
			Table:       "app.agent_memory",
			RecordID:    ref.MemoryID,
		}); err != nil {
			errs = append(errs, err)
			continue
		}
		totalDeleted++
	}

	// Collect expired targets under read/write lock without holding s.mu across DeleteItem/RPC calls!
	type wsItem struct{ wsID, id string }
	var expiredCompare []wsItem
	var expiredApprovalDeletes []wsItem
	var expiredIntake []wsItem
	var expiredWebhooks []wsItem
	var expiredChatMsgs []wsItem
	var expiredRuns []wsItem
	var expiredRelax []RelaxApprovalRequest
	wsRetentionPolicies := make(map[string]WorkspaceRetentionPolicy)
	var activeWorkspaceIDs []string

	cutoff90d := now.Add(-90 * 24 * time.Hour)

	s.mu.Lock()
	for wsID, ws := range s.workspaces {
		if ws == nil {
			continue
		}
		activeWorkspaceIDs = append(activeWorkspaceIDs, wsID)
		pol := WorkspaceRetentionPolicy{AuditRetentionDays: 365, ChatRetentionDays: 365, RunRetentionDays: 365}
		if ws.RetentionOverrides != nil {
			if ws.RetentionOverrides.AuditRetentionDays >= 365 {
				pol.AuditRetentionDays = ws.RetentionOverrides.AuditRetentionDays
			}
			if ws.RetentionOverrides.ChatRetentionDays > 0 {
				pol.ChatRetentionDays = ws.RetentionOverrides.ChatRetentionDays
			}
			if ws.RetentionOverrides.RunRetentionDays > 0 {
				pol.RunRetentionDays = ws.RetentionOverrides.RunRetentionDays
			}
		}
		wsRetentionPolicies[wsID] = pol
	}

	// 4. 72h D-39 Relax Approval requests (clear frozen payloads on expiry!)
	for _, ra := range s.relaxApprovals {
		if ra != nil && ra.Status == "pending" && !ra.ExpiresAt.IsZero() && !now.Before(ra.ExpiresAt) {
			ra.Status = "expired"
			ra.FrozenBrain = nil
			ra.FrozenBlocks = nil
			expiredRelax = append(expiredRelax, *ra)
			totalDeleted++
		}
	}

	// 4b. F-101/F-103/F-140/F-913: Draft agents (23d warn / 30d purge), Deleting agents (30d cascade),
	// Assembly working copies (23d warn / 30d purge), and 24h ForgetCards.
	type warnNotice struct {
		wsID      string
		accountID string
		agentID   string
		agentName string
		title     string
		body      string
		targetRef string
	}
	type dueAgentDelete struct {
		wsID          string
		agentID       string
		stopConfirmed bool
	}
	var expiryWarnings []warnNotice
	var expiredDraftAgents []wsItem
	var dueDeletingAgents []dueAgentDelete
	var expiredWorkingCopies []wsItem
	var expiredForgetCards []wsItem

	warnThreshold23d := now.Add(-23 * 24 * time.Hour)
	purgeCutoff30d := now.Add(-30 * 24 * time.Hour)

	for id, ag := range s.agents {
		if ag == nil {
			continue
		}
		if ag.State == "draft" {
			tsStr := ag.UpdatedAt
			if tsStr == "" {
				tsStr = ag.CreatedAt
			}
			if ts, err := time.Parse(time.RFC3339, tsStr); err == nil {
				if ts.Before(purgeCutoff30d) {
					expiredDraftAgents = append(expiredDraftAgents, wsItem{wsID: ag.WorkspaceID, id: id})
				} else if ts.Before(warnThreshold23d) && ag.DraftExpiryWarnedAt == nil {
					t := now
					ag.DraftExpiryWarnedAt = &t
					expiryWarnings = append(expiryWarnings, warnNotice{
						wsID:      ag.WorkspaceID,
						accountID: ag.OwnerID,
						agentID:   ag.ID,
						agentName: ag.Name,
						title:     fmt.Sprintf("\"%s\" 초안이 곧 자동 정리돼요", ag.Name),
						body:      "30일 동안 저장하지 않은 에이전트 초안은 7일 뒤 자동으로 지워져요. 계속 만들려면 열어 저장해 주세요.",
						targetRef: "draft:" + ag.ID,
					})
				}
			}
		} else if ag.State == "deleting" && ag.DeleteAfter != nil && !now.Before(*ag.DeleteAfter) {
			dueDeletingAgents = append(dueDeletingAgents, dueAgentDelete{
				wsID:          ag.WorkspaceID,
				agentID:       id,
				stopConfirmed: ag.DeleteStopConfirmed,
			})
		}
	}
	for k, wc := range s.workingCopies {
		if wc == nil {
			continue
		}
		if !wc.DeleteAfter.IsZero() && !now.Before(wc.DeleteAfter) {
			expiredWorkingCopies = append(expiredWorkingCopies, wsItem{wsID: wc.WorkspaceID, id: wc.ID})
			delete(s.workingCopies, k)
		} else if !wc.LastTouchedAt.IsZero() && wc.LastTouchedAt.Before(warnThreshold23d) && wc.ExpiryWarnedAt == nil {
			t := now
			wc.ExpiryWarnedAt = &t
			agName := ""
			if ag := s.agents[wc.AgentID]; ag != nil {
				agName = ag.Name
			}
			expiryWarnings = append(expiryWarnings, warnNotice{
				wsID:      wc.WorkspaceID,
				accountID: wc.EditorAccountID,
				agentID:   wc.AgentID,
				agentName: agName,
				title:     "조립 작업 사본이 7일 뒤 자동 정리돼요",
				body:      "30일 동안 손대지 않은 조립 작업 사본은 곧 지워져요. 적용하거나 다시 저장하면 기한이 늘어나요.",
				targetRef: "working_copy:" + wc.ID,
			})
		}
	}
	for id, fc := range s.forgetCards {
		if fc != nil && !fc.ExpiresAt.IsZero() && !now.Before(fc.ExpiresAt) {
			expiredForgetCards = append(expiredForgetCards, wsItem{wsID: fc.WorkspaceID, id: id})
		}
	}

	// 5. 90d Compare Batches (D-30)
	for id, cb := range s.compareBatches {
		if cb != nil && !cb.CreatedAt.IsZero() && cb.CreatedAt.Before(cutoff90d) {
			expiredCompare = append(expiredCompare, wsItem{wsID: cb.WorkspaceID, id: id})
		}
	}

	// 6. Approvals (expire overdue pending + delete terminal approvals >90d, D-18)
	for id, appr := range s.approvals {
		if appr == nil {
			continue
		}
		if appr.Status == "pending" && appr.ExpiresAt != "" {
			if exp, err := time.Parse(time.RFC3339, appr.ExpiresAt); err == nil && !now.Before(exp) {
				appr.Status = "expired"
				appr.DecidedAt = now.UTC().Format(time.RFC3339)
				totalDeleted++
			}
		}
		if appr.Status != "pending" {
			tsStr := appr.DecidedAt
			if tsStr == "" {
				tsStr = appr.CreatedAt
			}
			if ts, err := time.Parse(time.RFC3339, tsStr); err == nil && ts.Before(cutoff90d) {
				expiredApprovalDeletes = append(expiredApprovalDeletes, wsItem{wsID: appr.WorkspaceID, id: id})
			}
		}
	}

	// 7. 90d Intake Records (D-44)
	for _, rec := range s.intakeRecords {
		if !rec.OccurredAt.IsZero() && rec.OccurredAt.Before(cutoff90d) && rec.ID != "" {
			expiredIntake = append(expiredIntake, wsItem{wsID: rec.WorkspaceID, id: rec.ID})
		}
	}

	// 8. 7d Processed Webhooks (D-43)
	for wsID, evs := range s.processedWebhooks {
		for k, exp := range evs {
			if !now.Before(exp) {
				expiredWebhooks = append(expiredWebhooks, wsItem{wsID: wsID, id: k})
			}
		}
	}

	// 9. 1y Chat Messages (D-07)
	for key, msgs := range s.chatHistory {
		wsID, _, ok := strings.Cut(key, ":")
		if !ok || wsID == "" {
			continue
		}
		chatDays := 365
		if p, ok := wsRetentionPolicies[wsID]; ok && p.ChatRetentionDays > 0 {
			chatDays = p.ChatRetentionDays
		}
		chatCutoff := now.Add(-time.Duration(chatDays) * 24 * time.Hour)
		for _, m := range msgs {
			if ts, err := time.Parse(time.RFC3339, m.Timestamp); err == nil && ts.Before(chatCutoff) && m.ID != "" {
				expiredChatMsgs = append(expiredChatMsgs, wsItem{wsID: wsID, id: m.ID})
			}
		}
	}

	// 10. 1y Runs (D-08 + coupled D-17 notifications)
	for id, r := range s.runs {
		if r == nil {
			continue
		}
		runDays := 365
		if p, ok := wsRetentionPolicies[r.WorkspaceID]; ok && p.RunRetentionDays > 0 {
			runDays = p.RunRetentionDays
		}
		runCutoff := now.Add(-time.Duration(runDays) * 24 * time.Hour)
		tsStr := r.FinishedAt
		if tsStr == "" {
			tsStr = r.StartedAt
		}
		if ts, err := time.Parse(time.RFC3339, tsStr); err == nil && ts.Before(runCutoff) {
			expiredRuns = append(expiredRuns, wsItem{wsID: r.WorkspaceID, id: id})
		}
	}
	s.mu.Unlock()

	for _, ra := range expiredRelax {
		_, _ = s.auditSvc.Append(ctx, audit.AppendInput{
			EventKind:   "owner_approval_expired",
			WorkspaceID: ra.WorkspaceID,
			ActorKind:   "system",
			TargetRefs:  []string{"relax_approval:" + ra.ID},
			Result:      "ok",
			OccurredAt:  now,
		})
	}
	for _, it := range expiredCompare {
		if err := s.retentionSvc.DeleteItem(ctx, retention.DeleteTarget{WorkspaceID: it.wsID, AssetKind: "compare_batch", Table: "app.compare_batch", RecordID: it.id}); err != nil {
			errs = append(errs, err)
		} else {
			totalDeleted++
		}
	}
	for _, it := range expiredApprovalDeletes {
		if err := s.retentionSvc.DeleteItem(ctx, retention.DeleteTarget{WorkspaceID: it.wsID, AssetKind: "approval", Table: "app.approval", RecordID: it.id}); err != nil {
			errs = append(errs, err)
		} else {
			totalDeleted++
		}
	}
	for _, it := range expiredIntake {
		if err := s.retentionSvc.DeleteItem(ctx, retention.DeleteTarget{WorkspaceID: it.wsID, AssetKind: "intake_record", Table: "app.intake_record", RecordID: it.id}); err != nil {
			errs = append(errs, err)
		} else {
			totalDeleted++
		}
	}
	for _, it := range expiredWebhooks {
		if err := s.retentionSvc.DeleteItem(ctx, retention.DeleteTarget{WorkspaceID: it.wsID, AssetKind: "processed_webhook", Table: "app.processed_webhook", RecordID: it.id}); err != nil {
			errs = append(errs, err)
		} else {
			totalDeleted++
		}
	}
	for _, it := range expiredChatMsgs {
		if err := s.retentionSvc.DeleteItem(ctx, retention.DeleteTarget{WorkspaceID: it.wsID, AssetKind: "chat_message", Table: "app.chat_message", RecordID: it.id}); err != nil {
			errs = append(errs, err)
		} else {
			totalDeleted++
		}
	}
	for _, it := range expiredRuns {
		if err := s.retentionSvc.DeleteItem(ctx, retention.DeleteTarget{WorkspaceID: it.wsID, AssetKind: "run", Table: "app.run", RecordID: it.id}); err != nil {
			errs = append(errs, err)
		} else {
			totalDeleted++
		}
	}

	// 11. 1y Notifications (D-17) & 90d/1y Sandbox D-21 Artifacts (F-552) per workspace
	notifCutoff := now.Add(-365 * 24 * time.Hour)
	for _, wsID := range activeWorkspaceIDs {
		totalDeleted += s.notifyRouter.PruneOlderThan(wsID, notifCutoff)
		if resp, err := s.callSandboxCleanup(ctx, rpc.SandboxCleanupReq{
			WorkspaceID:   wsID,
			Scope:         "expired",
			ExpiredBefore: &now,
		}); err == nil && resp != nil {
			totalDeleted += resp.DeletedCount
		}
	}

	// 12. >= 1-year Audit Log Pruning with retention_cut BEFORE prefix delete (ADR-027 / F-815 #7 / F-821)!
	auditWS := make(map[string]struct{})
	for _, wsID := range activeWorkspaceIDs {
		auditWS[wsID] = struct{}{}
	}
	for _, wsID := range s.auditSvc.ListWorkspaceIDs() {
		auditWS[wsID] = struct{}{}
	}
	for wsID := range auditWS {
		auditDays := 365
		if p, ok := wsRetentionPolicies[wsID]; ok && p.AuditRetentionDays >= 365 {
			auditDays = p.AuditRetentionDays
		}
		cutoff := now.Add(-time.Duration(auditDays) * 24 * time.Hour)
		n, err := s.auditSvc.PruneBefore(ctx, audit.ScopeWorkspace, wsID, cutoff, now)
		if err != nil {
			errs = append(errs, err)
		} else {
			totalDeleted += n
		}
	}
	if nPlat, err := s.auditSvc.PruneBefore(ctx, audit.ScopePlatform, "", now.Add(-365*24*time.Hour), now); err != nil {
		errs = append(errs, err)
	} else {
		totalDeleted += nPlat
	}

	// 13. F-821 Auth, Setup, Brain D-34/D-35/D-37, Draft/Deleting Agents, Working Copies, Summaries & ForgetCards.
	for _, wn := range expiryWarnings {
		s.notifyRouter.Route(NotifyInput{
			WorkspaceID: wn.wsID,
			AccountID:   wn.accountID,
			AgentID:     wn.agentID,
			AgentName:   wn.agentName,
			EventKind:   "draft_expiring_soon",
			Title:       wn.title,
			Body:        wn.body,
			TargetRef:   wn.targetRef,
		})
	}
	for _, it := range expiredDraftAgents {
		if err := s.retentionSvc.DeleteItem(ctx, retention.DeleteTarget{WorkspaceID: it.wsID, AssetKind: "agent", Table: "app.agent", RecordID: it.id}); err != nil {
			errs = append(errs, err)
		} else {
			totalDeleted++
		}
	}
	for _, dueAg := range dueDeletingAgents {
		if !dueAg.stopConfirmed && s.engineClient != nil {
			if _, err := s.callEngineEmergencyStop(ctx, rpc.EmergencyStopReq{
				WorkspaceID: dueAg.wsID,
				AgentID:     dueAg.agentID,
				Reason:      "agent_delete_grace_elapsed",
			}); err != nil {
				// Fail-closed: keep in deleting state until stop succeeds!
				errs = append(errs, err)
				continue
			}
		}
		if err := s.retentionSvc.DeleteItem(ctx, retention.DeleteTarget{WorkspaceID: dueAg.wsID, AssetKind: "agent", Table: "app.agent", RecordID: dueAg.agentID}); err != nil {
			errs = append(errs, err)
		} else {
			_, _ = s.auditSvc.Append(ctx, audit.AppendInput{
				EventKind:   "agent_deleted",
				WorkspaceID: dueAg.wsID,
				ActorKind:   "system",
				TargetRefs:  []string{"agent:" + dueAg.agentID, "mode:grace_elapsed"},
				Result:      "ok",
				OccurredAt:  now,
			})
			totalDeleted++
		}
	}
	for _, it := range expiredWorkingCopies {
		if err := s.retentionSvc.DeleteItem(ctx, retention.DeleteTarget{WorkspaceID: it.wsID, AssetKind: "working_copy", Table: "app.assembly_working_copy", RecordID: it.id}); err != nil {
			errs = append(errs, err)
		} else {
			totalDeleted++
		}
	}
	for _, bwc := range s.brainStore.ListWarnableWorkingCopies(now) {
		if s.brainStore.MarkWorkingCopyWarned(bwc.ID, now) {
			s.notifyRouter.Route(NotifyInput{
				WorkspaceID: bwc.WorkspaceID,
				AccountID:   bwc.EditorAccountID,
				AgentID:     bwc.AgentID,
				EventKind:   "draft_expiring_soon",
				Title:       "뇌 작업 사본이 7일 뒤 자동 정리돼요",
				Body:        "30일 동안 저장하지 않은 뇌 작업 사본은 곧 자동 정리돼요.",
				TargetRef:   "brain_working_copy:" + bwc.ID,
			})
		}
	}
	for _, bwc := range s.brainStore.ListExpiredWorkingCopies(now) {
		if err := s.retentionSvc.DeleteItem(ctx, retention.DeleteTarget{WorkspaceID: bwc.WorkspaceID, AssetKind: "brain_working_copy", Table: "app.brain_working_copy", RecordID: bwc.ID}); err != nil {
			errs = append(errs, err)
		} else {
			totalDeleted++
		}
	}
	totalDeleted += s.brainStore.DeleteExpiredTestSnapshots(now)
	totalDeleted += s.brainStore.DeleteExpiredTestResults(now)
	for _, it := range expiredForgetCards {
		if err := s.retentionSvc.DeleteItem(ctx, retention.DeleteTarget{WorkspaceID: it.wsID, AssetKind: "forget_card", Table: "app.forget_card", RecordID: it.id}); err != nil {
			errs = append(errs, err)
		} else {
			totalDeleted++
		}
	}
	totalDeleted += len(s.knowledgeSvc.PruneExpiredSummaries(now))

	totalDeleted += s.authSvc.PruneExpiredInvites(now)
	totalDeleted += s.authSvc.PruneEndedSessions(now)
	totalDeleted += s.authSvc.PruneExpiredReauthTokens(now)
	totalDeleted += s.pruneExpiredSetupCode(now)

	return totalDeleted, errors.Join(errs...)
}

func (s *Server) scrubTempAttachmentInChat(wsID, docID string) {
	if wsID == "" || docID == "" {
		return
	}
	prefix := wsID + ":"
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, msgs := range s.chatHistory {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		for i := range msgs {
			if strings.Contains(msgs[i].Content, docID) {
				msgs[i].Content = strings.ReplaceAll(msgs[i].Content, docID, DeletedTempAttachmentNoticeKo)
			}
			for j := range msgs[i].Attachments {
				if msgs[i].Attachments[j].DocID == docID {
					msgs[i].Attachments[j].Expired = true
					msgs[i].Attachments[j].Filename = ""
				}
			}
		}
		s.chatHistory[k] = msgs
	}
}

// --- F-819 Workspace Deletion Lifecycle (T1 Lock/Secret Wipe -> 7-Day Grace -> T2 Crypto-Shred) ---

func (s *Server) handleDeleteWorkspace(w http.ResponseWriter, r *http.Request, ra reqAuth, wsID string) {
	if wsID != ra.wsID {
		writeError(w, http.StatusNotFound, "not_found", "워크스페이스를 찾을 수 없어요.")
		return
	}
	if !s.checkPermission(w, r, ra, PermWorkspaceDelete) {
		return
	}
	reauthTok := extractReauthToken(r, "")
	if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, reauthTok, &auth.BoundChange{
		Kind:     "workspace_delete",
		TargetID: wsID,
	}); err != nil {
		writeError(w, http.StatusForbidden, "reauth_required", "워크스페이스 삭제에는 소유자 본인 재확인이 필요해요.")
		return
	}

	now := s.clock().UTC()
	graceEnds := now.Add(WorkspaceDeletionGracePeriod)
	var secretIDs []string
	var activeAgentIDs []string

	s.mu.Lock()
	ws := s.workspaces[wsID]
	if ws == nil {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "워크스페이스를 찾을 수 없어요.")
		return
	}
	if ws.Status == "deleting" {
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"status":        "deleting",
			"workspace_id":  wsID,
			"grace_ends_at": ws.DeletionGraceEndsAt,
		})
		return
	}

	// T1 Immediate: Lock workspace, stop all agents/triggers, collect secrets for immediate destruction!
	ws.Status = "deleting"
	ws.DeletionScheduledAt = &now
	ws.DeletionGraceEndsAt = &graceEnds
	ws.DeletionRequestedBy = ra.principal.AccountID

	for id, ag := range s.agents {
		if ag != nil && ag.WorkspaceID == wsID {
			ag.State = "stopped"
			activeAgentIDs = append(activeAgentIDs, id)
		}
	}
	for _, tr := range s.triggers {
		if tr != nil && tr.WorkspaceID == wsID {
			tr.Enabled = false
			if tr.SecretID != "" {
				secretIDs = append(secretIDs, tr.SecretID)
				tr.SecretID = ""
			}
		}
	}
	for _, c := range s.connections {
		if c != nil && c.WorkspaceID == wsID && c.SecretID != "" {
			secretIDs = append(secretIDs, c.SecretID)
			c.SecretID = ""
		}
	}
	for _, mp := range s.modelProviders {
		if mp != nil && mp.WorkspaceID == wsID && mp.SecretID != "" {
			secretIDs = append(secretIDs, mp.SecretID)
			mp.SecretID = ""
			mp.HasAPIKey = false
			mp.Active = false
		}
	}
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	// T1 External actions: Stop active engine runs, destroy secrets, revoke surrogates, kill sandboxes!
	for _, agID := range activeAgentIDs {
		if s.engineClient != nil {
			_, _ = s.callEngineEmergencyStop(r.Context(), rpc.EmergencyStopReq{
				WorkspaceID: wsID,
				AgentID:     agID,
				Reason:      "workspace_deletion_requested",
			})
		}
	}
	if s.keysClient != nil {
		for _, secID := range secretIDs {
			_ = s.keysClient.DeleteSecret(r.Context(), rpc.DeleteSecretReq{
				WorkspaceID: wsID,
				SecretID:    secID,
			})
		}
	}
	_, _ = s.callEgressRevokeSurrogates(r.Context(), rpc.RevokeSurrogateReq{
		WorkspaceID: wsID,
		Reason:      "workspace_deletion_requested",
	})
	_, _ = s.callSandboxCleanup(r.Context(), rpc.SandboxCleanupReq{
		WorkspaceID: wsID,
		Scope:       "workspace",
	})

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "deletion_requested",
		WorkspaceID:    wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"workspace:" + wsID},
		Result:         "ok",
	})
	s.persistState()
	writeJSON(w, http.StatusAccepted, map[string]any{
		"status":         "deleting",
		"workspace_id":   wsID,
		"scheduled_at":   now.Format(time.RFC3339),
		"grace_ends_at":  graceEnds.Format(time.RFC3339),
		"secrets_wiped":  len(secretIDs),
		"agents_stopped": len(activeAgentIDs),
	})
}

func (s *Server) handleCancelWorkspaceDeletion(w http.ResponseWriter, r *http.Request, ra reqAuth, wsID string) {
	if wsID != ra.wsID {
		writeError(w, http.StatusNotFound, "not_found", "워크스페이스를 찾을 수 없어요.")
		return
	}
	if !s.checkPermission(w, r, ra, PermWorkspaceDelete) {
		return
	}
	now := s.clock().UTC()
	s.mu.Lock()
	ws := s.workspaces[wsID]
	if ws == nil {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "워크스페이스를 찾을 수 없어요.")
		return
	}
	if ws.Status != "deleting" || (ws.DeletionGraceEndsAt != nil && !now.Before(*ws.DeletionGraceEndsAt)) {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "cannot_cancel", "취소 가능한 삭제 유예 기간이 아니에요.")
		return
	}
	ws.Status = "active"
	ws.DeletionScheduledAt = nil
	ws.DeletionGraceEndsAt = nil
	ws.DeletionRequestedBy = ""
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "deletion_cancelled",
		WorkspaceID:    wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"workspace:" + wsID},
		Result:         "ok",
	})
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{"status": "active", "workspace_id": wsID, "cancelled": true})
}

// ExecuteDueWorkspaceDeletions executes T2 irreversible physical erasure + crypto-shredding
// for any workspace whose 7-day grace period has elapsed, writing an immutable D-83 receipt (F-819).
func (s *Server) ExecuteDueWorkspaceDeletions(ctx context.Context, now time.Time) (int, error) {
	if now.IsZero() {
		now = s.clock().UTC()
	}
	type dueWS struct {
		id          string
		requestedAt time.Time
		requestedBy string
	}
	var due []dueWS
	s.mu.RLock()
	for id, ws := range s.workspaces {
		if ws != nil && ws.Status == "deleting" && ws.DeletionGraceEndsAt != nil && !now.Before(*ws.DeletionGraceEndsAt) {
			reqAt := now
			if ws.DeletionScheduledAt != nil {
				reqAt = *ws.DeletionScheduledAt
			}
			due = append(due, dueWS{id: id, requestedAt: reqAt, requestedBy: ws.DeletionRequestedBy})
		}
	}
	s.mu.RUnlock()

	completed := 0
	var errs []error
	for _, w := range due {
		_, _ = s.auditSvc.Append(ctx, audit.AppendInput{
			EventKind:   "deletion_started",
			WorkspaceID: w.id,
			ActorKind:   "system",
			TargetRefs:  []string{"workspace:" + w.id},
			Result:      "ok",
			OccurredAt:  now,
		})

		if err := s.retentionSvc.DeleteItem(ctx, retention.DeleteTarget{
			WorkspaceID: w.id,
			AssetKind:   "workspace",
			Table:       "app.workspace",
			RecordID:    w.id,
		}); err != nil {
			errs = append(errs, err)
			continue
		}

		// T2 Crypto-Shredding: Destroy workspace KEK/DEK wrapping key in isolated keys role & purge pseudonyms!
		keysDestroyed := false
		if s.keysClient != nil {
			if _, err := s.keysClient.DestroyWorkspaceKeys(ctx, w.id); err == nil {
				keysDestroyed = true
			} else {
				errs = append(errs, fmt.Errorf("destroy workspace keys %s: %w", w.id, err))
			}
		} else {
			keysDestroyed = true
		}
		s.auditSvc.PurgeWorkspacePseudonyms(w.id)

		if keysDestroyed {
			_, _ = s.auditSvc.Append(ctx, audit.AppendInput{
				EventKind:       "key_destroyed",
				ChainScope:      audit.ScopePlatform,
				WorkspaceID:     w.id,
				IncludePlatform: true,
				ActorKind:       "system",
				TargetRefs:      []string{"workspace_key:" + w.id},
				Result:          "ok",
				OccurredAt:      now,
			})
		}
		res, _ := s.auditSvc.Append(ctx, audit.AppendInput{
			EventKind:   "deletion_completed",
			WorkspaceID: w.id,
			ActorKind:   "system",
			TargetRefs:  []string{"workspace:" + w.id},
			Result:      "ok",
			OccurredAt:  now,
		})
		auditID := ""
		if len(res) > 0 {
			auditID = res[0].EventID
		}
		reqHash := ""
		if w.requestedBy != "" {
			sum := sha256.Sum256([]byte(w.id + "|" + w.requestedBy))
			reqHash = hex.EncodeToString(sum[:16])
		}

		s.mu.Lock()
		s.deletionCompletions = append(s.deletionCompletions, DeletionCompletionRecord{
			WorkspaceID:        w.id,
			RequestedByHash:    reqHash,
			RequestedAt:        w.requestedAt,
			CompletedAt:        now.UTC(),
			AssetsDeletedCount: 1,
			KeysDestroyed:      keysDestroyed,
			AuditEventID:       auditID,
		})
		_ = s.saveSnapshotLocked()
		s.mu.Unlock()
		completed++
	}
	return completed, errors.Join(errs...)
}

func (s *Server) handleUpdateWorkspaceRetention(w http.ResponseWriter, r *http.Request, ra reqAuth, wsID string) {
	if wsID != ra.wsID {
		writeError(w, http.StatusNotFound, "not_found", "워크스페이스를 찾을 수 없어요.")
		return
	}
	if !s.checkPermission(w, r, ra, PermWorkspaceDelete) {
		return
	}
	var req WorkspaceRetentionPolicy
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	// F-821 MUST NOT 1: Audit log retention MUST NEVER be set below 365 days!
	if req.AuditRetentionDays != 0 && req.AuditRetentionDays < 365 {
		writeError(w, http.StatusBadRequest, "audit_retention_below_floor", "감사 로그 보관 기간은 최소 365일 이상이어야 해요.")
		return
	}
	if req.AuditRetentionDays == 0 {
		req.AuditRetentionDays = 365
	}
	if req.ChatRetentionDays <= 0 {
		req.ChatRetentionDays = 365
	}
	if req.RunRetentionDays <= 0 {
		req.RunRetentionDays = 365
	}

	s.mu.Lock()
	ws := s.workspaces[wsID]
	if ws == nil {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "워크스페이스를 찾을 수 없어요.")
		return
	}
	cp := req
	ws.RetentionOverrides = &cp
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{"workspace_id": wsID, "retention_overrides": cp})
}

// --- F-819 Individual Delete Endpoints (Runs, Chat Messages) & F-214 Brain Tombstone ---

func (s *Server) handleDeleteRun(w http.ResponseWriter, r *http.Request, ra reqAuth, runID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	s.mu.RLock()
	run, ok := s.runs[runID]
	if !ok || run == nil || run.WorkspaceID != ra.wsID {
		s.mu.RUnlock()
		writeError(w, http.StatusNotFound, "not_found", "실행 기록을 찾을 수 없어요.")
		return
	}
	s.mu.RUnlock()

	if err := s.retentionSvc.DeleteItem(r.Context(), retention.DeleteTarget{
		WorkspaceID: ra.wsID,
		AssetKind:   "run",
		Table:       "app.run",
		RecordID:    runID,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "delete_failed", err.Error())
		return
	}
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "run_id": runID})
}

func (s *Server) handleDeleteChatMessage(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID, msgID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	key := ra.wsID + ":" + agentID
	found := false
	s.mu.RLock()
	for _, m := range s.chatHistory[key] {
		if m.ID == msgID {
			found = true
			break
		}
	}
	s.mu.RUnlock()
	if !found {
		writeError(w, http.StatusNotFound, "not_found", "대화 메시지를 찾을 수 없어요.")
		return
	}
	if err := s.retentionSvc.DeleteItem(r.Context(), retention.DeleteTarget{
		WorkspaceID: ra.wsID,
		AssetKind:   "chat_message",
		Table:       "app.chat_message",
		RecordID:    msgID,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "delete_failed", err.Error())
		return
	}
	s.knowledgeSvc.InvalidateSummariesForMessages(ra.wsID, []string{msgID})
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":         true,
		"message_id":      msgID,
		"retained_notice": knowledge.RetainedAuditNoticeKo,
	})
}

func (s *Server) handleEraseBrainVersion(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID, verStr string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	verNum, err := strconv.Atoi(strings.TrimSpace(verStr))
	if err != nil || verNum <= 0 {
		writeError(w, http.StatusBadRequest, "invalid_version", "올바른 브레인 버전 번호가 필요해요.")
		return
	}
	s.mu.RLock()
	ag := s.agents[agentID]
	ok := ag != nil && ag.WorkspaceID == ra.wsID
	s.mu.RUnlock()
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}

	if err := s.brainStore.EraseVersionContent(agentID, verNum); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, brain.ErrVersionNotFound) {
			status = http.StatusNotFound
		} else if errors.Is(err, brain.ErrCannotEraseActive) {
			status = http.StatusConflict
		}
		writeError(w, status, "brain_erase_failed", err.Error())
		return
	}
	if err := s.retentionSvc.RecordLedgerOnly(r.Context(), retention.DeleteTarget{
		WorkspaceID: ra.wsID,
		AssetKind:   "brain_version",
		Table:       "app.brain_version",
		RecordID:    fmt.Sprintf("%s:%d", agentID, verNum),
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "ledger_failed", err.Error())
		return
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "brain_version_content_erased",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + agentID, fmt.Sprintf("brain_version:%d", verNum)},
		Result:         "ok",
	})
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{"erased": true, "agent_id": agentID, "version_number": verNum})
}

// --- F-502 / F-551 Sandbox Control, D-21 Records & Internal Urgent Alert Handlers ---

func (s *Server) handleSandboxRecheck(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !ra.principal.IsInstAdmin {
		s.recordAccessDenied(r.Context(), ra.wsID, ra.principal.AccountID, "sandbox:recheck")
		writeError(w, http.StatusForbidden, "admin_required", "설치본 관리자만 격리 환경 재검사를 실행할 수 있어요.")
		return
	}
	st, err := s.callSandboxSelfCheck(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "sandbox_unavailable", err.Error())
		return
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "isolation_check_run",
		ChainScope:     audit.ScopePlatform,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"mode:" + string(st.Mode)},
		Result:         "ok",
	})
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleSandboxRecords(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermAuditRead) {
		return
	}
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 200 {
			limit = n
		}
	}
	resp, err := s.callSandboxRecords(r.Context(), ra.wsID, limit)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "sandbox_unavailable", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleInternalSandboxAlert(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}
	var req rpc.SandboxAlertReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	targets := []string{req.WorkspaceID}
	if strings.TrimSpace(req.WorkspaceID) == "" {
		targets = nil
		s.mu.RLock()
		for wsID := range s.workspaces {
			targets = append(targets, wsID)
		}
		s.mu.RUnlock()
	}
	for _, wsID := range targets {
		if wsID == "" {
			continue
		}
		s.notifyRouter.Route(NotifyInput{
			WorkspaceID: wsID,
			AgentID:     req.AgentID,
			RunID:       req.RunID,
			EventKind:   req.EventKind,
			Title:       req.Title,
			Body:        req.Body,
			TargetRef:   req.TargetRef,
		})
	}
	writeJSON(w, http.StatusOK, rpc.SandboxAlertResp{Accepted: true})
}
