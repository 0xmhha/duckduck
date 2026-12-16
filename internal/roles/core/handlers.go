// SPDX-License-Identifier: AGPL-3.0-only
package core

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/lib/queue"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/audit"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/auth"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/brain"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/knowledge"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/marketplace"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/retention"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

type reqAuth struct {
	principal auth.Principal
	wsID      string
	role      Role
}

// --- Internal F-828 Role RPC Handlers ---

func (s *Server) handleInternalPluginCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}
	var req rpc.PluginCheckReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	// Collect active workspace connection scopes for F-605 scope intersection!
	connScopes := make(map[string][]string)
	if req.WorkspaceID != "" {
		s.mu.RLock()
		for _, c := range s.connections {
			if c == nil || c.WorkspaceID != req.WorkspaceID || c.Status != "connected" {
				continue
			}
			scopes := c.GrantedScopes
			if len(scopes) == 0 {
				scopes = c.SelectedScopes
			}
			if len(scopes) == 0 && c.Scope != "" {
				scopes = normalizeConnectionScopes(c.Scope, nil)
			}
			if c.ID != "" {
				connScopes[c.ID] = scopes
			}
			if c.ConnectionRef != "" {
				connScopes[c.ConnectionRef] = scopes
			}
			if c.ServiceName != "" {
				connScopes[strings.ToLower(c.ServiceName)] = scopes
			}
		}
		s.mu.RUnlock()
	}
	resp := s.marketSvc.CheckPluginExecutionDetailed(req, connScopes)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleInternalAuditAppend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}
	var req rpc.AuditAppendReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	results, err := s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      req.EventKind,
		ChainScope:     req.ChainScope,
		WorkspaceID:    req.WorkspaceID,
		ActorKind:      req.ActorKind,
		ActorAccountID: req.ActorAccountID,
		TargetRefs:     req.TargetRefs,
		PersonTargets:  req.PersonTargets,
		RunID:          req.RunID,
		Result:         req.Result,
	})
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, audit.ErrUnknownAuditEvent) || errors.Is(err, audit.ErrPlaintextPersonRef) {
			status = http.StatusBadRequest
		}
		writeError(w, status, "audit_append_failed", err.Error())
		return
	}
	if len(results) == 0 {
		writeJSON(w, http.StatusOK, rpc.AuditAppendResp{})
		return
	}
	writeJSON(w, http.StatusOK, rpc.AuditAppendResp{
		EventID:   results[0].EventID,
		ChainSeq:  results[0].ChainSeq,
		ChainHash: results[0].ChainHash,
	})
}

// --- /api/v1/* Central Router ---

func (s *Server) handleAPIv1(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/v1")
	path = strings.TrimRight(path, "/")
	if path == "" {
		path = "/"
	}

	// Pre-auth / public endpoints
	switch {
	case path == "/bootstrap" && r.Method == http.MethodGet:
		s.handleBootstrap(w, r)
		return
	case path == "/setup" && r.Method == http.MethodPost:
		s.handleSetup(w, r)
		return
	case path == "/setup/sandbox-recheck" && r.Method == http.MethodPost:
		s.handleSetupSandboxRecheck(w, r)
		return
	case strings.HasPrefix(path, "/auth/invites/") && r.Method == http.MethodGet:
		s.handleInspectInvite(w, r, strings.TrimPrefix(path, "/auth/invites/"))
		return
	case path == "/auth/signup" && r.Method == http.MethodPost:
		s.handlePublicSignup(w, r)
		return
	case path == "/auth/verify-email" && r.Method == http.MethodPost:
		s.handleVerifyEmail(w, r)
		return
	case path == "/auth/reset-complete" && r.Method == http.MethodPost:
		s.handleRedeemAdminReset(w, r)
		return
	case path == "/auth/login" && r.Method == http.MethodPost:
		s.handleLogin(w, r)
		return
	case path == "/auth/refresh" && r.Method == http.MethodPost:
		s.handleRefresh(w, r)
		return
	case path == "/auth/logout" && r.Method == http.MethodPost:
		s.handleLogout(w, r)
		return
	case strings.HasPrefix(path, "/webhooks/") && r.Method == http.MethodPost:
		s.handleInboundWebhook(w, r, strings.TrimPrefix(path, "/webhooks/"))
		return
	}

	// Authenticate session + resolve active workspace & RBAC membership (CP-03 + CP-04)
	ra, ok := s.requireAuth(w, r)
	if !ok {
		return
	}

	switch {
	case path == "/auth/reauth" && r.Method == http.MethodPost:
		s.handleReauth(w, r, ra)
		return
	case path == "/auth/register" && r.Method == http.MethodPost:
		s.handleRegisterUser(w, r, ra)
		return
	case path == "/auth/preview-ack" && r.Method == http.MethodPost:
		s.handlePreviewAck(w, r, ra)
		return

	// Self-Service Account Profile, Email, Password, MFA & Sessions (F-801, F-803, F-804)
	case path == "/account/profile" && r.Method == http.MethodGet:
		s.handleGetProfile(w, r, ra)
		return
	case path == "/account/profile" && r.Method == http.MethodPatch:
		s.handleUpdateProfile(w, r, ra)
		return
	case path == "/account/email" && r.Method == http.MethodPost:
		s.handleChangeEmail(w, r, ra)
		return
	case path == "/account/password" && r.Method == http.MethodPost:
		s.handleChangePassword(w, r, ra)
		return
	case path == "/auth/mfa/enroll" && r.Method == http.MethodPost:
		s.handleMFAEnroll(w, r, ra)
		return
	case path == "/auth/mfa/verify" && r.Method == http.MethodPost:
		s.handleMFAVerify(w, r, ra)
		return
	case path == "/auth/mfa/disable" && r.Method == http.MethodPost:
		s.handleMFADisable(w, r, ra)
		return
	case path == "/auth/mfa/recovery-codes" && r.Method == http.MethodPost:
		s.handleRegenRecoveryCodes(w, r, ra)
		return
	case path == "/auth/sessions" && r.Method == http.MethodGet:
		s.handleListSessions(w, r, ra)
		return
	case path == "/auth/sessions/revoke-all" && r.Method == http.MethodPost:
		s.handleRevokeAllSessions(w, r, ra)
		return
	case strings.HasPrefix(path, "/auth/sessions/") && r.Method == http.MethodDelete:
		s.handleRevokeSession(w, r, ra, strings.TrimPrefix(path, "/auth/sessions/"))
		return

	// Installation Admin Ops: Invites (D-80), User Reset (OD-135), Identity Revoke (F-828)
	case path == "/admin/invites" && r.Method == http.MethodGet:
		s.handleListInvites(w, r, ra)
		return
	case path == "/admin/invites" && r.Method == http.MethodPost:
		s.handleCreateInvite(w, r, ra)
		return
	case strings.HasPrefix(path, "/admin/invites/") && r.Method == http.MethodDelete:
		s.handleRevokeInvite(w, r, ra, strings.TrimPrefix(path, "/admin/invites/"))
		return
	case strings.HasPrefix(path, "/admin/users/") && strings.HasSuffix(path, "/reset") && r.Method == http.MethodPost:
		targetID := strings.TrimSuffix(strings.TrimPrefix(path, "/admin/users/"), "/reset")
		s.handleAdminResetUser(w, r, ra, targetID)
		return
	case path == "/admin/identities/revoke" && r.Method == http.MethodPost:
		s.handleAdminRevokeIdentity(w, r, ra)
		return

	// Usage Metering & Limits (F-822)
	case path == "/usage" && r.Method == http.MethodGet:
		s.handleGetUsage(w, r, ra)
		return
	case path == "/usage/limits" && r.Method == http.MethodPut:
		s.handleUpdateUsageLimits(w, r, ra)
		return

	// Workspaces, Members, Ownership Transfer & D-39 Owner Approvals (CP-04, F-805, F-806, F-808, F-810)
	case path == "/workspaces" && r.Method == http.MethodGet:
		s.handleListWorkspaces(w, r, ra)
		return
	case path == "/workspaces" && r.Method == http.MethodPost:
		s.handleCreateWorkspace(w, r, ra)
		return
	case strings.HasPrefix(path, "/workspaces/") && strings.HasSuffix(path, "/members") && r.Method == http.MethodGet:
		wsID := strings.TrimSuffix(strings.TrimPrefix(path, "/workspaces/"), "/members")
		s.handleListWorkspaceMembers(w, r, ra, wsID)
		return
	case strings.HasPrefix(path, "/workspaces/") && strings.HasSuffix(path, "/members") && r.Method == http.MethodPost:
		wsID := strings.TrimSuffix(strings.TrimPrefix(path, "/workspaces/"), "/members")
		s.handleAddWorkspaceMember(w, r, ra, wsID)
		return
	case strings.HasPrefix(path, "/workspaces/") && strings.Contains(path, "/members/") && r.Method == http.MethodDelete:
		rest := strings.TrimPrefix(path, "/workspaces/")
		wsID, targetAcct, okCut := strings.Cut(rest, "/members/")
		if okCut && wsID != "" && targetAcct != "" {
			s.handleRemoveWorkspaceMember(w, r, ra, wsID, targetAcct)
			return
		}
	case strings.HasPrefix(path, "/workspaces/") && strings.HasSuffix(path, "/transfer-ownership") && r.Method == http.MethodPost:
		wsID := strings.TrimSuffix(strings.TrimPrefix(path, "/workspaces/"), "/transfer-ownership")
		s.handleTransferOwnership(w, r, ra, wsID)
		return
	case strings.HasPrefix(path, "/workspaces/") && strings.HasSuffix(path, "/owner-approvals") && r.Method == http.MethodGet:
		wsID := strings.TrimSuffix(strings.TrimPrefix(path, "/workspaces/"), "/owner-approvals")
		s.handleListOwnerApprovals(w, r, ra, wsID)
		return
	case strings.HasPrefix(path, "/workspaces/") && strings.Contains(path, "/owner-approvals/") && strings.HasSuffix(path, "/decide") && r.Method == http.MethodPost:
		rest := strings.TrimSuffix(strings.TrimPrefix(path, "/workspaces/"), "/decide")
		wsID, reqID, okCut := strings.Cut(rest, "/owner-approvals/")
		if okCut && wsID != "" && reqID != "" {
			s.handleDecideOwnerApproval(w, r, ra, wsID, reqID)
			return
		}
	case strings.HasPrefix(path, "/workspaces/") && strings.HasSuffix(path, "/keys/rotate") && r.Method == http.MethodPost:
		wsID := strings.TrimSuffix(strings.TrimPrefix(path, "/workspaces/"), "/keys/rotate")
		s.handleRotateWorkspaceKeys(w, r, ra, wsID)
		return
	case strings.HasPrefix(path, "/workspaces/") && strings.HasSuffix(path, "/cancel-delete") && r.Method == http.MethodPost:
		wsID := strings.TrimSuffix(strings.TrimPrefix(path, "/workspaces/"), "/cancel-delete")
		s.handleCancelWorkspaceDeletion(w, r, ra, wsID)
		return
	case strings.HasPrefix(path, "/workspaces/") && strings.HasSuffix(path, "/retention") && r.Method == http.MethodPost:
		wsID := strings.TrimSuffix(strings.TrimPrefix(path, "/workspaces/"), "/retention")
		s.handleUpdateWorkspaceRetention(w, r, ra, wsID)
		return
	case strings.HasPrefix(path, "/workspaces/") && !strings.Contains(strings.TrimPrefix(path, "/workspaces/"), "/") && r.Method == http.MethodDelete:
		wsID := strings.TrimPrefix(path, "/workspaces/")
		s.handleDeleteWorkspace(w, r, ra, wsID)
		return

	// Templates, Slot Table & Workspace Triggers (F-110, F-120, F-727)
	case path == "/templates" && r.Method == http.MethodGet:
		s.handleListTemplates(w, r, ra)
		return
	case path == "/slot-table" && r.Method == http.MethodGet:
		s.handleGetSlotTable(w, r, ra)
		return
	case path == "/triggers" && r.Method == http.MethodGet:
		s.handleListWorkspaceTriggers(w, r, ra)
		return

	// Trigger Intake Logs (F-305, D-44)
	case path == "/intake-logs" && r.Method == http.MethodGet:
		s.handleListIntakeLogs(w, r, ra, "")
		return

	// Agents, Assembly, Revisions, Brain, Chat, Compare, Emergency Stop, Triggers (CP-15..CP-18, F-302/F-303)
	case path == "/agents" && r.Method == http.MethodGet:
		s.handleListAgents(w, r, ra)
		return
	case path == "/agents" && r.Method == http.MethodPost:
		s.handleCreateAgent(w, r, ra)
		return
	case path == "/agents/preview-run" && r.Method == http.MethodPost:
		s.handlePreviewRun(w, r, ra)
		return
	case strings.HasPrefix(path, "/agents/"):
		s.routeAgentSubpath(w, r, ra, strings.TrimPrefix(path, "/agents/"))
		return

	// Runs & Approvals
	case path == "/runs" && r.Method == http.MethodGet:
		s.handleListRuns(w, r, ra)
		return
	case strings.HasPrefix(path, "/runs/") && r.Method == http.MethodGet:
		s.handleGetRun(w, r, ra, strings.TrimPrefix(path, "/runs/"))
		return
	case strings.HasPrefix(path, "/runs/") && r.Method == http.MethodDelete:
		s.handleDeleteRun(w, r, ra, strings.TrimPrefix(path, "/runs/"))
		return
	case path == "/approvals" && r.Method == http.MethodGet:
		s.handleListApprovals(w, r, ra)
		return
	case strings.HasPrefix(path, "/approvals/") && strings.HasSuffix(path, "/decide") && r.Method == http.MethodPost:
		apprID := strings.TrimSuffix(strings.TrimPrefix(path, "/approvals/"), "/decide")
		s.handleDecideApproval(w, r, ra, apprID)
		return

	// Marketplace (CP-28..CP-30, F-601..F-671)
	case path == "/marketplace" && r.Method == http.MethodGet:
		s.handleGetMarketplaceV2(w, r, ra)
		return
	case path == "/marketplace/verify" && r.Method == http.MethodPost:
		s.handleVerifyPlugin(w, r, ra)
		return
	case path == "/marketplace/uninstall-impact" && r.Method == http.MethodGet:
		s.handleUninstallImpact(w, r, ra)
		return
	case path == "/marketplace/consents" && r.Method == http.MethodGet:
		s.handleListConsents(w, r, ra)
		return
	case path == "/marketplace/consents" && r.Method == http.MethodPost:
		s.handleGrantOrUpdateConsent(w, r, ra)
		return
	case strings.HasPrefix(path, "/marketplace/consents/") && r.Method == http.MethodDelete:
		rest := strings.TrimPrefix(path, "/marketplace/consents/")
		agentID, pluginID, okCut := strings.Cut(rest, "/")
		if okCut && agentID != "" && pluginID != "" {
			s.handleRevokeConsent(w, r, ra, agentID, pluginID)
			return
		}
	case path == "/marketplace/updates" && r.Method == http.MethodGet:
		s.handleListUpdates(w, r, ra)
		return
	case path == "/marketplace/update" && r.Method == http.MethodPost:
		s.handleUpdatePlugin(w, r, ra)
		return
	case path == "/marketplace/auto-update" && r.Method == http.MethodPatch:
		s.handleSetAutoUpdate(w, r, ra)
		return
	case path == "/marketplace/secret-bindings" && r.Method == http.MethodPost:
		s.handleBindPluginSecret(w, r, ra)
		return
	case path == "/marketplace/settings" && r.Method == http.MethodGet:
		s.handleGetMarketSettings(w, r, ra)
		return
	case path == "/marketplace/settings" && r.Method == http.MethodPatch:
		s.handleUpdateMarketSettings(w, r, ra)
		return
	case path == "/marketplace/custom" && r.Method == http.MethodPost:
		s.handleAddCustomMarketV2(w, r, ra)
		return
	case strings.HasPrefix(path, "/marketplace/custom/") && strings.HasSuffix(path, "/sync") && r.Method == http.MethodPost:
		mktName := strings.TrimSuffix(strings.TrimPrefix(path, "/marketplace/custom/"), "/sync")
		s.handleSyncCustomMarket(w, r, ra, mktName)
		return
	case strings.HasPrefix(path, "/marketplace/custom/") && strings.HasSuffix(path, "/confirm-key") && r.Method == http.MethodPost:
		mktName := strings.TrimSuffix(strings.TrimPrefix(path, "/marketplace/custom/"), "/confirm-key")
		s.handleConfirmMarketKey(w, r, ra, mktName)
		return
	case strings.HasPrefix(path, "/marketplace/custom/") && r.Method == http.MethodDelete:
		s.handleRemoveCustomMarketV2(w, r, ra, strings.TrimPrefix(path, "/marketplace/custom/"))
		return
	case path == "/marketplace/install" && r.Method == http.MethodPost:
		s.handleInstallPluginV2(w, r, ra)
		return
	case path == "/marketplace/uninstall" && r.Method == http.MethodPost:
		s.handleUninstallPluginV2(w, r, ra)
		return
	case path == "/marketplace/rate/eligibility" && r.Method == http.MethodGet:
		s.handleRatingEligibility(w, r, ra)
		return
	case path == "/marketplace/rate" && r.Method == http.MethodPost:
		s.handleRatePluginV2(w, r, ra)
		return
	case path == "/marketplace/rate" && r.Method == http.MethodDelete:
		s.handleDeleteRating(w, r, ra)
		return
	case path == "/marketplace/revoke" && r.Method == http.MethodPost:
		s.handleRevokePlugin(w, r, ra)
		return

	// Model Providers (F-814, D-85, SR-25/SR-27)
	case path == "/model-providers" && r.Method == http.MethodGet:
		s.handleListModelProviders(w, r, ra)
		return
	case path == "/model-providers" && r.Method == http.MethodPost:
		s.handleCreateModelProvider(w, r, ra)
		return
	case strings.HasPrefix(path, "/model-providers/") && strings.HasSuffix(path, "/test") && r.Method == http.MethodPost:
		mpID := strings.TrimSuffix(strings.TrimPrefix(path, "/model-providers/"), "/test")
		s.handleTestModelProvider(w, r, ra, mpID)
		return
	case strings.HasPrefix(path, "/model-providers/") && r.Method == http.MethodPatch:
		s.handleUpdateModelProvider(w, r, ra, strings.TrimPrefix(path, "/model-providers/"))
		return
	case strings.HasPrefix(path, "/model-providers/") && r.Method == http.MethodDelete:
		s.handleDeleteModelProvider(w, r, ra, strings.TrimPrefix(path, "/model-providers/"))
		return

	// Security Center, Audit Verify & Sandbox Control (CP-10, F-502, F-551)
	case path == "/security/overview" && r.Method == http.MethodGet:
		s.handleSecurityOverview(w, r, ra)
		return
	case path == "/security/audit/verify" && r.Method == http.MethodPost:
		s.handleVerifyAudit(w, r, ra)
		return
	case path == "/security/sandbox/recheck" && r.Method == http.MethodPost:
		s.handleSandboxRecheck(w, r, ra)
		return
	case path == "/security/sandbox/records" && r.Method == http.MethodGet:
		s.handleSandboxRecords(w, r, ra)
		return

	// Connections (CP-08, F-813)
	case path == "/connections" && r.Method == http.MethodGet:
		s.handleListConnections(w, r, ra)
		return
	case path == "/connections" && r.Method == http.MethodPost:
		s.handleAddConnectionV2(w, r, ra)
		return
	case path == "/connections/oauth/start" && r.Method == http.MethodPost:
		s.handleOAuthStart(w, r, ra)
		return
	case path == "/connections/oauth/callback" && r.Method == http.MethodPost:
		s.handleOAuthCallback(w, r, ra)
		return
	case strings.HasPrefix(path, "/connections/") && strings.HasSuffix(path, "/disconnect-preview") && r.Method == http.MethodGet:
		connID := strings.TrimSuffix(strings.TrimPrefix(path, "/connections/"), "/disconnect-preview")
		s.handleConnectionDisconnectPreview(w, r, ra, connID)
		return
	case strings.HasPrefix(path, "/connections/") && strings.HasSuffix(path, "/test") && r.Method == http.MethodPost:
		connID := strings.TrimSuffix(strings.TrimPrefix(path, "/connections/"), "/test")
		s.handleTestConnection(w, r, ra, connID)
		return
	case strings.HasPrefix(path, "/connections/") && strings.HasSuffix(path, "/refresh") && r.Method == http.MethodPost:
		connID := strings.TrimSuffix(strings.TrimPrefix(path, "/connections/"), "/refresh")
		s.handleRefreshConnection(w, r, ra, connID)
		return
	case strings.HasPrefix(path, "/connections/") && r.Method == http.MethodPatch:
		s.handleUpdateConnection(w, r, ra, strings.TrimPrefix(path, "/connections/"))
		return
	case strings.HasPrefix(path, "/connections/") && r.Method == http.MethodDelete:
		s.handleDeleteConnectionV2(w, r, ra, strings.TrimPrefix(path, "/connections/"))
		return

	// Knowledge & Memory (CP-34, CP-35, F-901..F-914)
	case path == "/knowledge" && r.Method == http.MethodGet:
		s.handleListKnowledge(w, r, ra)
		return
	case path == "/knowledge" && r.Method == http.MethodPost:
		s.handleUploadKnowledgeV2(w, r, ra)
		return
	case path == "/knowledge/reindex" && r.Method == http.MethodPost:
		s.handleReindexKnowledge(w, r, ra)
		return
	case strings.HasPrefix(path, "/knowledge/") && strings.HasSuffix(path, "/promote") && r.Method == http.MethodPost:
		docID := strings.TrimSuffix(strings.TrimPrefix(path, "/knowledge/"), "/promote")
		s.handlePromoteTempDoc(w, r, ra, docID)
		return
	case strings.HasPrefix(path, "/knowledge/") && !strings.Contains(strings.TrimPrefix(path, "/knowledge/"), "/") && r.Method == http.MethodGet:
		s.handleGetKnowledgeDoc(w, r, ra, strings.TrimPrefix(path, "/knowledge/"))
		return
	case strings.HasPrefix(path, "/knowledge/") && !strings.Contains(strings.TrimPrefix(path, "/knowledge/"), "/") && r.Method == http.MethodPut:
		s.handleReplaceKnowledgeDoc(w, r, ra, strings.TrimPrefix(path, "/knowledge/"))
		return
	case strings.HasPrefix(path, "/knowledge/") && !strings.Contains(strings.TrimPrefix(path, "/knowledge/"), "/") && r.Method == http.MethodPatch:
		s.handleUpdateKnowledgeDoc(w, r, ra, strings.TrimPrefix(path, "/knowledge/"))
		return
	case strings.HasPrefix(path, "/knowledge/") && !strings.Contains(strings.TrimPrefix(path, "/knowledge/"), "/") && r.Method == http.MethodDelete:
		s.handleDeleteKnowledgeDocV2(w, r, ra, strings.TrimPrefix(path, "/knowledge/"))
		return
	case path == "/memories" && r.Method == http.MethodGet:
		s.handleListMemoriesV2(w, r, ra)
		return
	case path == "/memories" && r.Method == http.MethodPost:
		s.handleAddMemory(w, r, ra)
		return
	case path == "/memories/by-subject" && r.Method == http.MethodDelete:
		s.handleDeleteMemoriesBySubject(w, r, ra)
		return
	case path == "/memories/bulk-delete" && r.Method == http.MethodPost:
		s.handleBulkDeleteMemories(w, r, ra)
		return
	case strings.HasPrefix(path, "/memories/") && strings.HasSuffix(path, "/confirm") && r.Method == http.MethodPost:
		memID := strings.TrimSuffix(strings.TrimPrefix(path, "/memories/"), "/confirm")
		s.handleConfirmMemory(w, r, ra, memID)
		return
	case strings.HasPrefix(path, "/memories/") && strings.HasSuffix(path, "/extend") && r.Method == http.MethodPost:
		memID := strings.TrimSuffix(strings.TrimPrefix(path, "/memories/"), "/extend")
		s.handleExtendMemory(w, r, ra, memID)
		return
	case strings.HasPrefix(path, "/memories/") && strings.HasSuffix(path, "/hold") && r.Method == http.MethodPost:
		memID := strings.TrimSuffix(strings.TrimPrefix(path, "/memories/"), "/hold")
		s.handleHoldMemory(w, r, ra, memID)
		return
	case strings.HasPrefix(path, "/memories/") && strings.HasSuffix(path, "/promote-to-brain") && r.Method == http.MethodPost:
		memID := strings.TrimSuffix(strings.TrimPrefix(path, "/memories/"), "/promote-to-brain")
		s.handlePromoteMemoryToBrain(w, r, ra, memID)
		return
	case strings.HasPrefix(path, "/memories/") && !strings.Contains(strings.TrimPrefix(path, "/memories/"), "/") && r.Method == http.MethodPatch:
		s.handlePatchMemoryV2(w, r, ra, strings.TrimPrefix(path, "/memories/"))
		return
	case strings.HasPrefix(path, "/memories/") && !strings.Contains(strings.TrimPrefix(path, "/memories/"), "/") && r.Method == http.MethodDelete:
		s.handleDeleteMemory(w, r, ra, strings.TrimPrefix(path, "/memories/"))
		return

	// Notifications & Settings & SSE Stream (CP-02, CP-32, F-702, F-723)
	case path == "/notifications" && r.Method == http.MethodGet:
		s.handleListNotifications(w, r, ra)
		return
	case path == "/notifications/read-all" && r.Method == http.MethodPost:
		s.handleMarkNotificationsRead(w, r, ra)
		return
	case strings.HasPrefix(path, "/notifications/") && !strings.Contains(strings.TrimPrefix(path, "/notifications/"), "/") && r.Method == http.MethodDelete:
		s.handleDeleteNotification(w, r, ra, strings.TrimPrefix(path, "/notifications/"))
		return
	case path == "/settings" && r.Method == http.MethodGet:
		s.handleGetSettings(w, r, ra)
		return
	case path == "/settings" && r.Method == http.MethodPut:
		s.handleUpdateSettings(w, r, ra)
		return
	case path == "/events/stream" && r.Method == http.MethodGet:
		s.handleEventsStream(w, r, ra)
		return
	}

	writeError(w, http.StatusNotFound, "not_found", "요청한 경로를 찾을 수 없어요.")
}

func (s *Server) routeAgentSubpath(w http.ResponseWriter, r *http.Request, ra reqAuth, sub string) {
	parts := strings.Split(sub, "/")
	if len(parts) == 0 || parts[0] == "" {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	agentID := parts[0]

	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			s.handleGetAgent(w, r, ra, agentID)
		case http.MethodPatch:
			s.handleUpdateAgent(w, r, ra, agentID)
		case http.MethodDelete:
			s.handleDeleteAgentV2(w, r, ra, agentID)
		default:
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "허용되지 않은 메서드예요.")
		}
		return
	}

	switch {
	case len(parts) == 2 && parts[1] == "delete-impact" && r.Method == http.MethodGet:
		s.handleGetAgentDeleteImpact(w, r, ra, agentID)
	case len(parts) == 2 && parts[1] == "restore" && r.Method == http.MethodPost:
		s.handleRestoreAgent(w, r, ra, agentID)
	case len(parts) == 2 && parts[1] == "draft" && r.Method == http.MethodPatch:
		s.handleUpdateAgentDraft(w, r, ra, agentID)
	case len(parts) == 2 && parts[1] == "finalize" && r.Method == http.MethodPost:
		s.handleFinalizeAgentDraft(w, r, ra, agentID)
	case len(parts) == 2 && parts[1] == "memories" && r.Method == http.MethodDelete:
		s.handleDeleteAgentMemories(w, r, ra, agentID)
	case len(parts) == 4 && parts[1] == "forget" && parts[3] == "confirm" && r.Method == http.MethodPost:
		s.handleConfirmForgetCard(w, r, ra, agentID, parts[2])
	case len(parts) == 2 && parts[1] == "working-copy" && r.Method == http.MethodGet:
		s.handleGetWorkingCopy(w, r, ra, agentID)
	case len(parts) == 2 && parts[1] == "working-copy" && r.Method == http.MethodPut:
		s.handleSaveWorkingCopy(w, r, ra, agentID)
	case len(parts) == 2 && parts[1] == "working-copy" && r.Method == http.MethodDelete:
		s.handleDiscardWorkingCopy(w, r, ra, agentID)
	case len(parts) == 3 && parts[1] == "working-copy" && parts[2] == "blocks" && r.Method == http.MethodPost:
		s.handleAddWorkingCopyBlock(w, r, ra, agentID)
	case len(parts) == 3 && parts[1] == "working-copy" && parts[2] == "apply" && r.Method == http.MethodPost:
		s.handleApplyWorkingCopy(w, r, ra, agentID)
	case len(parts) == 2 && parts[1] == "assembly" && r.Method == http.MethodPut:
		s.handleUpdateAssembly(w, r, ra, agentID)
	case len(parts) == 3 && parts[1] == "assembly" && parts[2] == "validate" && r.Method == http.MethodPost:
		s.handleValidateAssembly(w, r, ra, agentID)
	case len(parts) == 2 && parts[1] == "revisions" && r.Method == http.MethodGet:
		s.handleListRevisions(w, r, ra, agentID)
	case len(parts) == 3 && parts[1] == "revisions" && parts[2] == "diff" && r.Method == http.MethodGet:
		s.handleDiffRevisions(w, r, ra, agentID)
	case len(parts) == 3 && parts[1] == "revisions" && parts[2] == "candidate" && r.Method == http.MethodDelete:
		s.handleDiscardCandidateRevision(w, r, ra, agentID)
	case len(parts) == 3 && parts[1] == "revisions" && parts[2] == "promote" && r.Method == http.MethodPost:
		s.handlePromoteRevision(w, r, ra, agentID)
	case len(parts) == 3 && parts[1] == "revisions" && parts[2] == "rollback" && r.Method == http.MethodPost:
		s.handleRollbackRevisionV2(w, r, ra, agentID)
	case len(parts) == 2 && parts[1] == "label-moves":
		if r.Method == http.MethodGet {
			s.handleListLabelMoves(w, r, ra, agentID)
		} else {
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "이름표 이동 이력은 수정하거나 지울 수 없어요 (F-142).")
		}
	case len(parts) == 3 && parts[1] == "brain" && parts[2] == "draft" && r.Method == http.MethodGet:
		s.handleGetBrainDraft(w, r, ra, agentID)
	case len(parts) == 3 && parts[1] == "brain" && parts[2] == "draft" && r.Method == http.MethodPut:
		s.handleSaveBrainDraft(w, r, ra, agentID)
	case len(parts) == 3 && parts[1] == "brain" && parts[2] == "draft" && r.Method == http.MethodDelete:
		s.handleDiscardBrainDraft(w, r, ra, agentID)
	case len(parts) == 3 && parts[1] == "brain" && parts[2] == "test-run" && r.Method == http.MethodPost:
		s.handleBrainTestRun(w, r, ra, agentID)
	case len(parts) == 2 && parts[1] == "brain" && r.Method == http.MethodGet:
		s.handleGetBrainV2(w, r, ra, agentID)
	case len(parts) == 2 && parts[1] == "brain" && r.Method == http.MethodPost:
		s.handleSaveBrainV2(w, r, ra, agentID)
	case len(parts) == 3 && parts[1] == "brain" && parts[2] == "diff" && r.Method == http.MethodGet:
		s.handleDiffBrainV2(w, r, ra, agentID)
	case len(parts) == 3 && parts[1] == "brain" && parts[2] == "rollback" && r.Method == http.MethodPost:
		s.handleRollbackBrain(w, r, ra, agentID)
	case len(parts) == 4 && parts[1] == "brain" && parts[3] == "visibility" && r.Method == http.MethodPatch:
		verNum, err := strconv.Atoi(strings.TrimPrefix(strings.TrimSpace(parts[2]), "v"))
		if err != nil || verNum <= 0 {
			writeError(w, http.StatusBadRequest, "invalid_version", "올바른 브레인 버전 번호가 필요해요.")
			return
		}
		s.handleSetBrainVersionVisibility(w, r, ra, agentID, verNum)
	case len(parts) == 3 && parts[1] == "brain" && r.Method == http.MethodDelete:
		s.handleEraseBrainVersion(w, r, ra, agentID, parts[2])
	case len(parts) == 3 && parts[1] == "brain" && (r.Method == http.MethodPut || r.Method == http.MethodPatch):
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "저장된 뇌 버전은 직접 고칠 수 없어요 (F-211).")
	case len(parts) == 2 && parts[1] == "chat" && r.Method == http.MethodPost:
		s.handleChat(w, r, ra, agentID)
	case len(parts) == 2 && parts[1] == "chat" && r.Method == http.MethodGet:
		s.handleGetChatHistory(w, r, ra, agentID)
	case len(parts) == 3 && parts[1] == "chat" && r.Method == http.MethodDelete:
		s.handleDeleteChatMessage(w, r, ra, agentID, parts[2])
	case len(parts) == 3 && parts[1] == "test-run" && parts[2] == "estimate" && r.Method == http.MethodPost:
		s.handleEstimateTestRun(w, r, ra, agentID)
	case len(parts) == 2 && parts[1] == "test-run" && r.Method == http.MethodPost:
		s.handleStartTestRun(w, r, ra, agentID)
	case len(parts) == 2 && parts[1] == "compare" && r.Method == http.MethodGet:
		s.handleListCompareBatches(w, r, ra, agentID)
	case len(parts) == 2 && parts[1] == "compare" && r.Method == http.MethodPost:
		s.handleCompareV2(w, r, ra, agentID)
	case len(parts) == 3 && parts[1] == "compare" && r.Method == http.MethodGet:
		s.handleGetCompareBatch(w, r, ra, agentID, parts[2])
	case len(parts) == 4 && parts[1] == "compare" && parts[3] == "choices" && r.Method == http.MethodPost:
		s.handleSubmitCompareChoices(w, r, ra, agentID, parts[2])
	case len(parts) == 4 && parts[1] == "compare" && parts[3] == "pick" && r.Method == http.MethodPost:
		s.handlePickCompareWinner(w, r, ra, agentID, parts[2])
	case len(parts) == 2 && parts[1] == "emergency-stop" && r.Method == http.MethodPost:
		s.handleEmergencyStop(w, r, ra, agentID)
	case len(parts) == 2 && parts[1] == "unpause" && r.Method == http.MethodPost:
		s.handleUnpauseAgent(w, r, ra, agentID)
	case len(parts) == 2 && parts[1] == "triggers" && r.Method == http.MethodGet:
		s.handleListTriggers(w, r, ra, agentID)
	case len(parts) == 2 && parts[1] == "triggers" && r.Method == http.MethodPost:
		s.handleCreateTrigger(w, r, ra, agentID)
	case len(parts) == 3 && parts[1] == "triggers" && r.Method == http.MethodDelete:
		s.handleDeleteTrigger(w, r, ra, agentID, parts[2])
	case len(parts) == 4 && parts[1] == "triggers" && parts[3] == "pin" && r.Method == http.MethodPut:
		s.handlePinTrigger(w, r, ra, agentID, parts[2])
	case len(parts) == 4 && parts[1] == "triggers" && parts[3] == "pin" && r.Method == http.MethodDelete:
		s.handleUnpinTrigger(w, r, ra, agentID, parts[2])
	case len(parts) == 4 && parts[1] == "triggers" && parts[3] == "pause" && r.Method == http.MethodPost:
		s.handlePauseTrigger(w, r, ra, agentID, parts[2])
	case len(parts) == 4 && parts[1] == "triggers" && parts[3] == "resume" && r.Method == http.MethodPost:
		s.handleResumeTrigger(w, r, ra, agentID, parts[2])
	case len(parts) == 2 && parts[1] == "intake-logs" && r.Method == http.MethodGet:
		s.handleListIntakeLogs(w, r, ra, agentID)
	default:
		writeError(w, http.StatusNotFound, "not_found", "요청한 경로를 찾을 수 없어요.")
	}
}

// --- Auth & Workspace Resolution (CP-03 / CP-04 / QA-10) ---

func (s *Server) requireAuth(w http.ResponseWriter, r *http.Request) (reqAuth, bool) {
	rawTok := auth.ExtractAccessToken(r)
	principal, err := s.authSvc.AuthenticateToken(rawTok)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "로그인이 필요해요.")
		return reqAuth{}, false
	}

	requestedWS := strings.TrimSpace(r.Header.Get("X-Workspace-ID"))
	if requestedWS == "" {
		requestedWS = strings.TrimSpace(r.URL.Query().Get("workspace_id"))
	}

	wsID, role, ok := s.resolveMembership(principal.AccountID, requestedWS)
	if !ok {
		// QA-10: non-member workspace lookup MUST return identical 404 Not Found!
		writeError(w, http.StatusNotFound, "not_found", "대상을 찾을 수 없어요.")
		return reqAuth{}, false
	}
	return reqAuth{
		principal: principal,
		wsID:      wsID,
		role:      role,
	}, true
}

func (s *Server) resolveMembership(accountID, requestedWS string) (string, Role, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if requestedWS != "" {
		for _, m := range s.memberships {
			if m.AccountID == accountID && m.WorkspaceID == requestedWS {
				return m.WorkspaceID, m.Role, true
			}
		}
		return "", "", false
	}
	var best Membership
	var hasBest bool
	var bestWS *Workspace
	for _, m := range s.memberships {
		if m.AccountID != accountID {
			continue
		}
		ws := s.workspaces[m.WorkspaceID]
		if !hasBest {
			best, hasBest, bestWS = m, true, ws
			continue
		}
		mPersonal := ws != nil && ws.Kind == "personal"
		bPersonal := bestWS != nil && bestWS.Kind == "personal"
		if mPersonal != bPersonal {
			if mPersonal {
				best, bestWS = m, ws
			}
			continue
		}
		var mCreated, bCreated time.Time
		if ws != nil {
			mCreated = ws.CreatedAt
		}
		if bestWS != nil {
			bCreated = bestWS.CreatedAt
		}
		if !mCreated.Equal(bCreated) {
			if mCreated.Before(bCreated) {
				best, bestWS = m, ws
			}
			continue
		}
		if m.WorkspaceID < best.WorkspaceID {
			best, bestWS = m, ws
		}
	}
	if hasBest {
		return best.WorkspaceID, best.Role, true
	}
	return "", "", false
}

func (s *Server) checkPermission(w http.ResponseWriter, r *http.Request, ra reqAuth, perm Permission) bool {
	if Authorize(ra.role, perm) {
		return true
	}
	s.recordAccessDenied(r.Context(), ra.wsID, ra.principal.AccountID, "perm:"+string(perm))
	writeError(w, http.StatusForbidden, "forbidden", "이 작업을 수행할 권한이 없어요.")
	return false
}

// --- Bootstrap & Setup Wizard (CP-14) ---

func (s *Server) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	initDone := s.initialized
	s.mu.RUnlock()

	sandboxStatus := s.fetchSandboxStatus(r.Context())

	if !initDone {
		writeJSON(w, http.StatusOK, BootstrapResponse{
			Initialized:       false,
			Authenticated:     false,
			PreviewMode:       s.previewMode,
			SetupCodeRequired: s.isSetupCodeRequired(),
			SandboxStatus:     sandboxStatus,
			Agents:            []*Agent{},
			Notifications:     []*Notification{},
			PendingApprovals:  []*Approval{},
			Marketplace:       []MarketPluginDTO{},
			CustomMarkets:     []CustomMarketDTO{},
			GuardEvents:       []GuardEventDTO{},
			Connections:       []*Connection{},
			ModelProviders:    []*ModelProvider{},
			Knowledge:         []KnowledgeDocDTO{},
			Memories:          []MemoryItemDTO{},
			AuditStatus:       AuditStatusDTO{Valid: true, TotalEntries: 0},
		})
		return
	}

	rawTok := auth.ExtractAccessToken(r)
	principal, err := s.authSvc.AuthenticateToken(rawTok)
	if err != nil {
		writeJSON(w, http.StatusOK, BootstrapResponse{
			Initialized:      true,
			Authenticated:    false,
			PreviewMode:      s.previewMode,
			SandboxStatus:    sandboxStatus,
			Agents:           []*Agent{},
			Notifications:    []*Notification{},
			PendingApprovals: []*Approval{},
			Marketplace:      []MarketPluginDTO{},
			CustomMarkets:    []CustomMarketDTO{},
			GuardEvents:      []GuardEventDTO{},
			Connections:      []*Connection{},
			ModelProviders:   []*ModelProvider{},
			Knowledge:        []KnowledgeDocDTO{},
			Memories:         []MemoryItemDTO{},
			AuditStatus:      AuditStatusDTO{Valid: true, TotalEntries: 0},
		})
		return
	}

	requestedWS := strings.TrimSpace(r.Header.Get("X-Workspace-ID"))
	wsID, role, ok := s.resolveMembership(principal.AccountID, requestedWS)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "대상을 찾을 수 없어요.")
		return
	}

	resp := s.buildBootstrapFor(r.Context(), reqAuth{principal: principal, wsID: wsID, role: role}, sandboxStatus)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SetupCode             string                    `json:"setup_code"`
		Email                 string                    `json:"email"`
		Password              string                    `json:"password"`
		DisplayName           string                    `json:"display_name"`
		WorkspaceName         string                    `json:"workspace_name"`
		PreviewAck            bool                      `json:"preview_ack"`
		OfficialMarketEnabled *bool                     `json:"official_market_enabled,omitempty"`
		OfficialMirrorURL     string                    `json:"official_mirror_url,omitempty"`
		SignupMode            string                    `json:"signup_mode,omitempty"`
		ModelProvider         *createModelProviderInput `json:"model_provider,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if !req.PreviewAck {
		writeError(w, http.StatusBadRequest, "preview_ack_required", "미리보기 안내 확인이 필요해요.")
		return
	}

	s.mu.RLock()
	alreadyInit := s.initialized
	s.mu.RUnlock()
	if alreadyInit {
		writeError(w, http.StatusConflict, "already_initialized", "이미 초기 설정이 완료되었어요.")
		return
	}

	// F-824 D-79: Verify 1-time 0600 setup_code.txt when required.
	if err := s.verifySetupCode(req.SetupCode); err != nil {
		writeError(w, http.StatusForbidden, "invalid_setup_code", err.Error())
		return
	}

	// F-824 #7 / OD-107 / TC-824-10: Reject open signup without a configured mail channel.
	if strings.EqualFold(strings.TrimSpace(req.SignupMode), "open") && !s.mailChannelConfigured {
		writeError(w, http.StatusBadRequest, "open_signup_disabled", "메일 채널이 설정되지 않아 열린 가입을 켤 수 없어요. 초대 링크 모드를 사용해 주세요.")
		return
	}

	// Pre-validate optional official market mirror URL (never disabling official_recall_enabled during setup per OD-142/145).
	if req.OfficialMarketEnabled != nil || strings.TrimSpace(req.OfficialMirrorURL) != "" {
		enabled := true
		if req.OfficialMarketEnabled != nil {
			enabled = *req.OfficialMarketEnabled
		}
		if _, err := s.marketSvc.UpdateMarketSettings(enabled, strings.TrimSpace(req.OfficialMirrorURL)); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_market_settings", err.Error())
			return
		}
	}

	// Pre-validate optional F-824 #4 model provider config before committing installation setup.
	if req.ModelProvider != nil && strings.TrimSpace(req.ModelProvider.Provider) != "" && strings.ToLower(strings.TrimSpace(req.ModelProvider.Provider)) != "local_mock" {
		provType := strings.ToLower(strings.TrimSpace(req.ModelProvider.Provider))
		if _, _, epErr := extractProviderHost(provType, req.ModelProvider.EndpointURL); epErr != nil {
			writeError(w, http.StatusBadRequest, "invalid_endpoint", epErr.Error())
			return
		}
		if strings.TrimSpace(req.ModelProvider.APIKey) == "" {
			writeError(w, http.StatusBadRequest, "api_key_required", "외부 모델 제공자는 API 키를 입력해야 해요.")
			return
		}
		kind := strings.ToLower(strings.TrimSpace(req.ModelProvider.Kind))
		if kind == "" {
			kind = "llm"
		}
		now := s.clock().UTC()
		probeMP := &ModelProvider{
			Provider:          provType,
			Kind:              kind,
			ZeroDataRetention: req.ModelProvider.ZeroDataRetention,
			NoTraining:        req.ModelProvider.NoTraining,
			RetentionPolicy:   strings.TrimSpace(req.ModelProvider.RetentionPolicy),
			Region:            strings.TrimSpace(req.ModelProvider.Region),
			EvidenceURL:       strings.TrimSpace(req.ModelProvider.EvidenceURL),
			AllowedMaxGrade:   strings.TrimSpace(req.ModelProvider.AllowedMaxGrade),
			ConfirmedAt:       now.Format(time.RFC3339),
			ConfirmedBy:       "setup-wizard",
		}
		if err := validateModelProviderD85(probeMP, now); err != nil {
			writeError(w, http.StatusBadRequest, "terms_incomplete", err.Error())
			return
		}
	}

	acct, err := s.authSvc.CreateAccount(req.Email, req.Password, req.DisplayName, true)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_setup", mapAuthError(err))
		return
	}

	wsName := strings.TrimSpace(req.WorkspaceName)
	if wsName == "" {
		wsName = "내 개인 작업 공간"
	}
	wsID := newCoreID("ws")
	ws := &Workspace{
		ID:          wsID,
		Name:        wsName,
		Kind:        "personal",
		AutonomyCap: manifest.AutonomyL2,
		OwnerID:     acct.ID,
		Status:      "active",
		CreatedAt:   s.clock().UTC(),
	}

	// Provision dedicated keys if keys service is attached (DP-01 / TC-806-2).
	if s.keysClient != nil {
		if _, err := s.keysClient.CreateAccountKey(r.Context(), acct.ID); err != nil {
			s.authSvc.DeleteAccountRollback(acct.ID)
			writeError(w, http.StatusServiceUnavailable, "keys_unavailable", "계정 키 생성에 실패했어요.")
			return
		}
		if _, err := s.keysClient.CreateWorkspaceKeys(r.Context(), wsID); err != nil {
			_, _ = s.keysClient.DestroyAccountKey(r.Context(), acct.ID)
			s.authSvc.DeleteAccountRollback(acct.ID)
			writeError(w, http.StatusServiceUnavailable, "keys_unavailable", "워크스페이스 키 생성에 실패했어요.")
			return
		}
	}

	// F-824 MUST 10 / AC-824-7 / TC-824-8: Delete 0600 setup_code.txt fail-closed before marking initialized!
	if err := s.destroySetupCodeFile(); err != nil {
		s.rollbackProvisionedAccount(r.Context(), acct.ID, wsID)
		writeError(w, http.StatusInternalServerError, "setup_code_cleanup_failed", err.Error())
		return
	}

	_ = s.authSvc.AcknowledgePreview(acct.ID)
	tokens, err := s.authSvc.CreateSession(acct.ID, "setup-wizard")
	if err != nil {
		s.rollbackProvisionedAccount(r.Context(), acct.ID, wsID)
		writeError(w, http.StatusInternalServerError, "session_failed", err.Error())
		return
	}

	s.mu.Lock()
	s.initialized = true
	s.workspaces[wsID] = ws
	s.memberships = append(s.memberships, Membership{WorkspaceID: wsID, AccountID: acct.ID, Role: RoleOwner})
	s.settingsByAcct[acct.ID] = DefaultUserSettings()
	saveErr := s.saveSnapshotLocked()
	s.mu.Unlock()
	if saveErr != nil {
		s.mu.Lock()
		s.initialized = false
		s.mu.Unlock()
		s.rollbackProvisionedAccount(r.Context(), acct.ID, wsID)
		writeError(w, http.StatusInternalServerError, "setup_save_failed", "초기 설정 저장에 실패했어요.")
		return
	}
	if s.db != nil {
		_ = s.syncAccountToPG(r.Context(), acct.ID, acct.Email, acct.Public())
	}

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "installation_setup_completed",
		ActorKind:      "person",
		ActorAccountID: acct.ID,
		Result:         "ok",
	})
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "account_created",
		ActorKind:      "person",
		ActorAccountID: acct.ID,
		PersonTargets:  []string{acct.ID},
		Result:         "ok",
	})
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "workspace_created",
		WorkspaceID:    wsID,
		ActorKind:      "person",
		ActorAccountID: acct.ID,
		TargetRefs:     []string{"workspace:" + wsID},
		Result:         "ok",
	})
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:       "preview_notice_acknowledged",
		WorkspaceID:     wsID,
		IncludePlatform: true,
		ActorKind:       "person",
		ActorAccountID:  acct.ID,
		Result:          "ok",
	})

	ra := reqAuth{
		principal: auth.Principal{
			AccountID:   acct.ID,
			SessionID:   tokens.SessionID,
			Email:       acct.Email,
			DisplayName: acct.DisplayName,
			IsInstAdmin: acct.IsInstAdmin,
		},
		wsID: wsID,
		role: RoleOwner,
	}

	// F-824 #4: Register optional initial model provider during setup wizard.
	if req.ModelProvider != nil && strings.TrimSpace(req.ModelProvider.Provider) != "" {
		mpIn := *req.ModelProvider
		if mpIn.Scope == "" {
			mpIn.Scope = "platform"
		}
		_, _, _, _ = s.createModelProviderInternal(r.Context(), ra, mpIn)
	}

	auth.SetSessionCookies(w, tokens, s.secureCookies)
	boot := s.buildBootstrapFor(r.Context(), ra, s.fetchSandboxStatus(r.Context()))
	writeJSON(w, http.StatusOK, boot)
}

func (s *Server) buildBootstrapFor(ctx context.Context, ra reqAuth, sandboxStatus SandboxStatusDTO) BootstrapResponse {
	s.mu.RLock()
	ws := s.workspaces[ra.wsID]
	var wsCopy *Workspace
	if ws != nil {
		c := *ws
		wsCopy = &c
	}
	settings := s.settingsByAcct[ra.principal.AccountID]
	if settings.Theme == "" {
		settings = DefaultUserSettings()
	}

	agents := make([]*Agent, 0)
	for _, ag := range s.agents {
		if ag.WorkspaceID == ra.wsID && ag.State != "deleting" {
			cp := cloneAgent(ag)
			if liveB, ok := s.brainStore.GetLive(ag.ID); ok {
				cp.Brain = liveB
				cp.LiveBrainVersion = liveB.VersionNumber
			}
			cp.BrainVersions = s.brainStore.ListVersions(ag.ID)
			agents = append(agents, cp)
		}
	}
	sort.Slice(agents, func(i, j int) bool { return agents[i].CreatedAt > agents[j].CreatedAt })

	runs := make([]*Run, 0)
	for _, r := range s.runs {
		if r.WorkspaceID == ra.wsID {
			runs = append(runs, cloneRun(r))
		}
	}
	sort.Slice(runs, func(i, j int) bool { return runs[i].StartedAt > runs[j].StartedAt })

	approvals := make([]*Approval, 0)
	for _, a := range s.approvals {
		if a.WorkspaceID == ra.wsID {
			approvals = append(approvals, cloneApproval(a))
		}
	}
	sort.Slice(approvals, func(i, j int) bool { return approvals[i].CreatedAt > approvals[j].CreatedAt })

	conns := make([]*Connection, 0)
	for _, c := range s.connections {
		if c.WorkspaceID == ra.wsID {
			cp := *c
			conns = append(conns, &cp)
		}
	}
	sort.Slice(conns, func(i, j int) bool { return conns[i].CreatedAt > conns[j].CreatedAt })

	workspacesList := s.listSortedUserWorkspacesLocked(ra.principal.AccountID)
	triggersList := make([]*AgentTrigger, 0)
	for _, tr := range s.triggers {
		if tr != nil && tr.WorkspaceID == ra.wsID {
			triggersList = append(triggersList, cloneTrigger(tr))
		}
	}
	sort.Slice(triggersList, func(i, j int) bool { return triggersList[i].CreatedAt > triggersList[j].CreatedAt })
	s.mu.RUnlock()

	marketPlugins := s.listMarketplaceDTOs(ra.wsID)
	installedMarket := s.listInstalledMarketplaceDTOs(ra.wsID)
	customMarkets := s.listCustomMarketDTOs()
	mktSettings := s.marketSvc.GetMarketSettings()
	docs := s.knowledgeSvc.ListDocuments(ra.wsID)
	docDTOs := make([]KnowledgeDocDTO, 0, len(docs))
	for _, d := range docs {
		docDTOs = append(docDTOs, mapDocToDTO(d))
	}
	mems, _ := s.knowledgeSvc.ListMemories(ctx, ra.wsID, "")
	memDTOs := make([]MemoryItemDTO, 0, len(mems))
	for _, m := range mems {
		memDTOs = append(memDTOs, mapMemoryToDTO(m))
	}

	auditStatus, _ := s.buildAuditStatusDTO(ra.wsID)
	var userDTO UserDTO
	if acct, ok := s.authSvc.GetAccount(ra.principal.AccountID); ok && acct != nil {
		userDTO = s.buildUserDTO(acct, ra.role)
	} else {
		userDTO = UserDTO{
			ID:          ra.principal.AccountID,
			Email:       ra.principal.Email,
			DisplayName: ra.principal.DisplayName,
			Role:        string(ra.role),
			IsInstAdmin: ra.principal.IsInstAdmin,
		}
	}

	return BootstrapResponse{
		Initialized:          true,
		Authenticated:        true,
		PreviewMode:          s.previewMode,
		GuardBlocksEnabled:   !s.disableUserGuardBlocks,
		User:                 &userDTO,
		Workspace:            wsCopy,
		Workspaces:           workspacesList,
		Usage:                s.buildUsagePayload(ra.wsID, ra.principal.IsInstAdmin),
		MarketSettings:       &mktSettings,
		SandboxStatus:        sandboxStatus,
		Agents:               agents,
		Triggers:             triggersList,
		Notifications:        s.notifyRouter.List(ra.wsID),
		PendingApprovals:     approvals,
		Marketplace:          marketPlugins,
		InstalledMarketplace: installedMarket,
		CustomMarkets:        customMarkets,
		GuardEvents:          s.fetchGuardEvents(ctx, ra.wsID, 50),
		Connections:          conns,
		ModelProviders:       s.listModelProvidersForWorkspace(ra.wsID),
		Knowledge:            docDTOs,
		Memories:             memDTOs,
		AuditStatus:          auditStatus,
		Settings:             &settings,
		Runs:                 runs,
	}
}

// --- Auth Handlers (CP-03, F-803, F-804, F-805) ---

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email        string `json:"email"`
		Password     string `json:"password"`
		TOTPCode     string `json:"totp_code,omitempty"`
		RecoveryCode string `json:"recovery_code,omitempty"`
		DeviceLabel  string `json:"device_label"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	deviceLabel := strings.TrimSpace(req.DeviceLabel)
	if deviceLabel == "" {
		deviceLabel = sanitizeDeviceLabel(r.UserAgent())
	}
	acct, tokens, meta, err := s.authSvc.SignInWithMFA(req.Email, req.Password, req.TOTPCode, req.RecoveryCode, deviceLabel)
	if err != nil {
		if errors.Is(err, auth.ErrMFARequired) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"code":         "mfa_required",
				"error":        "mfa_required",
				"mfa_required": true,
				"message":      "다중 인증(TOTP) 6자리 코드 또는 복구 코드를 입력해 주세요.",
			})
			return
		}
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind: "sign_in",
			ActorKind: "system",
			Result:    "denied",
		})
		if meta.FailedAttempts >= 3 {
			if targetAcct, ok := s.authSvc.GetAccountByEmail(req.Email); ok && targetAcct != nil {
				if wsID, _, okWS := s.resolveMembership(targetAcct.ID, ""); okWS {
					s.routeSecurityNotice(wsID, "로그인 시도가 여러 번 실패했어요", "계정에 연속 로그인 실패가 감지되었어요. 본인이 아니라면 비밀번호와 다중 인증 설정을 확인해 주세요.")
				}
			}
		}
		if errors.Is(err, auth.ErrLoginBackoff) {
			writeError(w, http.StatusTooManyRequests, "login_backoff", mapAuthError(err))
			return
		}
		writeError(w, http.StatusUnauthorized, "invalid_credentials", mapAuthError(err))
		return
	}

	wsID, role, _ := s.resolveMembership(acct.ID, "")
	if meta.NewDevice {
		s.routeSecurityNotice(wsID, "새 기기에서 로그인했어요", "처음 보는 기기에서 로그인되었어요. 본인이 아니라면 설정에서 다른 세션을 바로 끊어 주세요.")
	}
	if meta.UsedRecoveryCode {
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "mfa_changed",
			WorkspaceID:    wsID,
			ActorKind:      "person",
			ActorAccountID: acct.ID,
			TargetRefs:     []string{"action:recovery_code_used"},
			Result:         "ok",
		})
		s.routeSecurityNotice(wsID, "복구 코드로 로그인했어요", "복구 코드를 사용해 기존 세션을 모두 끊고 24시간 보호 기간을 적용했어요.")
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "sign_in",
		ActorKind:      "person",
		ActorAccountID: acct.ID,
		Result:         "ok",
	})
	s.persistState()

	auth.SetSessionCookies(w, tokens, s.secureCookies)
	writeJSON(w, http.StatusOK, map[string]any{
		"user":          s.buildUserDTO(acct, role),
		"workspace_id":  wsID,
		"access_token":  tokens.AccessToken,
		"refresh_token": tokens.RefreshToken,
		"expires_at":    tokens.AccessExp.Format(time.RFC3339),
	})
}

func (s *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	rawRefresh := auth.ExtractRefreshToken(r)
	if rawRefresh == "" {
		var req struct {
			RefreshToken string `json:"refresh_token"`
		}
		_ = decodeJSON(r, &req)
		rawRefresh = req.RefreshToken
	}

	tokens, acctID, err := s.authSvc.RotateRefreshToken(rawRefresh)
	if err != nil {
		if errors.Is(err, auth.ErrRefreshTokenReused) {
			auth.ClearSessionCookies(w, s.secureCookies)
			_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
				EventKind:      "refresh_token_reused",
				ActorKind:      "person",
				ActorAccountID: acctID,
				Result:         "denied",
			})
			if wsID, _, ok := s.resolveMembership(acctID, ""); ok {
				s.routeSecurityNotice(wsID, "세션 탈취 의심으로 모든 로그인을 끊었어요", "이미 사용된 갱신 토큰이 다시 접수되어 계정 보호를 위해 모든 기기의 세션을 즉시 종료했어요.")
			}
			s.persistState()
			writeError(w, http.StatusUnauthorized, "refresh_token_reused", "이미 쓴 갱신 토큰이 다시 와 모든 세션을 안전하게 끊었어요.")
			return
		}
		writeError(w, http.StatusUnauthorized, "invalid_refresh_token", "갱신 토큰이 유효하지 않아요.")
		return
	}

	s.persistState()
	auth.SetSessionCookies(w, tokens, s.secureCookies)
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  tokens.AccessToken,
		"refresh_token": tokens.RefreshToken,
		"expires_at":    tokens.AccessExp.Format(time.RFC3339),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	revoked := false
	revokedAccountID := ""

	rawTok := auth.ExtractAccessToken(r)
	if p, err := s.authSvc.AuthenticateToken(rawTok); err == nil {
		s.authSvc.RevokeSession(p.SessionID)
		s.notifyRouter.DisconnectSession(p.SessionID)
		revoked = true
		revokedAccountID = p.AccountID
	}

	// Even if access token has expired (>15m), also revoke refresh token/session family server-side!
	rawRefresh := auth.ExtractRefreshToken(r)
	if rawRefresh == "" && r.Body != nil {
		var body struct {
			RefreshToken string `json:"refresh_token"`
		}
		_ = decodeJSON(r, &body)
		rawRefresh = strings.TrimSpace(body.RefreshToken)
	}
	if rawRefresh != "" {
		if acctID, ok := s.authSvc.RevokeByRefreshToken(rawRefresh); ok {
			revoked = true
			if revokedAccountID == "" {
				revokedAccountID = acctID
			}
		}
	}

	if revoked {
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "session_revoked",
			ActorKind:      "person",
			ActorAccountID: revokedAccountID,
			Result:         "ok",
		})
		s.persistState()
	}

	auth.ClearSessionCookies(w, s.secureCookies)
	writeJSON(w, http.StatusOK, map[string]any{"logged_out": true})
}

func (s *Server) handleReauth(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	var req struct {
		Password     string `json:"password"`
		TOTPCode     string `json:"totp_code,omitempty"`
		BoundKind    string `json:"bound_kind,omitempty"`
		TargetID     string `json:"target_id,omitempty"`
		ParamsDigest string `json:"params_digest,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	var bound *auth.BoundChange
	if req.BoundKind != "" || req.TargetID != "" || req.ParamsDigest != "" {
		bound = &auth.BoundChange{
			Kind:         req.BoundKind,
			WorkspaceID:  ra.wsID,
			TargetID:     req.TargetID,
			ParamsDigest: req.ParamsDigest,
		}
	}
	rawTok, exp, err := s.authSvc.IssueReauthTokenWithMFA(ra.principal.AccountID, ra.principal.SessionID, req.Password, req.TOTPCode, bound)
	if err != nil {
		if errors.Is(err, auth.ErrReauthBackoff) {
			writeError(w, http.StatusTooManyRequests, "reauth_backoff", "본인 재확인 시도가 너무 많아요. 잠시 후 다시 시도해 주세요.")
			return
		}
		if errors.Is(err, auth.ErrInvalidTOTP) {
			writeError(w, http.StatusUnauthorized, "invalid_totp", "다중 인증(TOTP) 6자리 코드가 맞지 않아요.")
			return
		}
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "비밀번호가 맞지 않아요.")
		return
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "reauth_completed",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		Result:         "ok",
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"reauth_token": rawTok,
		"expires_at":   exp.Format(time.RFC3339),
	})
}

func (s *Server) handleRegisterUser(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !ra.principal.IsInstAdmin {
		s.recordAccessDenied(r.Context(), ra.wsID, ra.principal.AccountID, "admin:register_user")
		writeError(w, http.StatusForbidden, "admin_required", "설치본 관리자만 새 계정을 만들 수 있어요.")
		return
	}
	var req struct {
		Email         string `json:"email"`
		Password      string `json:"password"`
		DisplayName   string `json:"display_name"`
		WorkspaceName string `json:"workspace_name"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	acct, err := s.authSvc.CreateAccount(req.Email, req.Password, req.DisplayName, false)
	if err != nil {
		writeError(w, http.StatusBadRequest, "register_failed", mapAuthError(err))
		return
	}
	ws, err := s.provisionPersonalWorkspaceAtomic(r.Context(), acct, req.WorkspaceName)
	if err != nil {
		s.authSvc.DeleteAccountRollback(acct.ID)
		writeError(w, http.StatusServiceUnavailable, "provisioning_failed", err.Error())
		return
	}

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "account_created",
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		PersonTargets:  []string{acct.ID},
		Result:         "ok",
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"user":      acct.Public(),
		"workspace": ws,
	})
}

// --- Workspaces & RBAC (CP-04, F-806, F-808) ---

func (s *Server) listSortedUserWorkspacesLocked(accountID string) []WorkspaceSummaryDTO {
	type wsItem struct {
		dto     WorkspaceSummaryDTO
		created time.Time
	}
	items := make([]wsItem, 0)
	for _, m := range s.memberships {
		if m.AccountID == accountID {
			if ws := s.workspaces[m.WorkspaceID]; ws != nil {
				items = append(items, wsItem{
					dto: WorkspaceSummaryDTO{
						ID:     ws.ID,
						Name:   ws.Name,
						Kind:   ws.Kind,
						Role:   string(m.Role),
						Status: ws.Status,
					},
					created: ws.CreatedAt,
				})
			}
		}
	}
	sort.Slice(items, func(i, j int) bool {
		ip := items[i].dto.Kind == "personal"
		jp := items[j].dto.Kind == "personal"
		if ip != jp {
			return ip
		}
		if !items[i].created.Equal(items[j].created) {
			return items[i].created.Before(items[j].created)
		}
		return items[i].dto.ID < items[j].dto.ID
	})
	out := make([]WorkspaceSummaryDTO, len(items))
	for i, it := range items {
		out[i] = it.dto
	}
	return out
}

func (s *Server) handleListWorkspaces(w http.ResponseWriter, _ *http.Request, ra reqAuth) {
	s.mu.RLock()
	out := s.listSortedUserWorkspacesLocked(ra.principal.AccountID)
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{"workspaces": out})
}

func (s *Server) handleCreateWorkspace(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	var req struct {
		Name string `json:"name"`
		Kind string `json:"kind"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "invalid_name", "작업 공간 이름을 입력해 주세요.")
		return
	}
	if acct, ok := s.authSvc.GetAccount(ra.principal.AccountID); ok && acct != nil && !acct.EmailVerified {
		writeError(w, http.StatusForbidden, "email_not_verified", "이메일 인증을 마친 뒤 새 작업 공간을 만들 수 있어요.")
		return
	}
	kind := req.Kind
	if kind != "team" {
		kind = "personal"
	}
	if kind == "team" {
		// F-806: Team workspace count cap per owner (max 10).
		s.mu.RLock()
		ownedTeams := 0
		for _, wObj := range s.workspaces {
			if wObj != nil && wObj.Kind == "team" && wObj.OwnerID == ra.principal.AccountID && wObj.Status != "deleting" {
				ownedTeams++
			}
		}
		s.mu.RUnlock()
		if ownedTeams >= maxTeamWorkspaces {
			writeError(w, http.StatusForbidden, "workspace_limit_reached", "한 계정이 소유할 수 있는 팀 작업 공간은 최대 10개예요.")
			return
		}
	}
	wsID := newCoreID("ws")
	if s.keysClient != nil {
		if _, err := s.keysClient.CreateWorkspaceKeys(r.Context(), wsID); err != nil {
			writeError(w, http.StatusServiceUnavailable, "keys_unavailable", "워크스페이스 키 생성에 실패했어요.")
			return
		}
	}
	ws := &Workspace{
		ID:          wsID,
		Name:        strings.TrimSpace(req.Name),
		Kind:        kind,
		AutonomyCap: manifest.AutonomyL2,
		OwnerID:     ra.principal.AccountID,
		Status:      "active",
		CreatedAt:   s.clock().UTC(),
	}
	s.mu.Lock()
	s.workspaces[wsID] = ws
	s.memberships = append(s.memberships, Membership{WorkspaceID: wsID, AccountID: ra.principal.AccountID, Role: RoleOwner})
	saveErr := s.saveSnapshotLocked()
	s.mu.Unlock()
	if saveErr != nil {
		s.rollbackWorkspaceCreate(r.Context(), wsID)
		writeError(w, http.StatusInternalServerError, "workspace_save_failed", "작업 공간 저장에 실패해 생성을 되돌렸어요.")
		return
	}

	if _, err := s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "workspace_created",
		WorkspaceID:    wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"workspace:" + wsID},
		Result:         "ok",
	}); err != nil {
		s.rollbackWorkspaceCreate(r.Context(), wsID)
		writeError(w, http.StatusInternalServerError, "audit_failed", "감사 기록에 실패해 작업 공간 생성을 되돌렸어요.")
		return
	}
	writeJSON(w, http.StatusCreated, ws)
}

func (s *Server) rollbackWorkspaceCreate(ctx context.Context, wsID string) {
	s.mu.Lock()
	delete(s.workspaces, wsID)
	kept := s.memberships[:0]
	for _, m := range s.memberships {
		if m.WorkspaceID != wsID {
			kept = append(kept, m)
		}
	}
	s.memberships = kept
	s.mu.Unlock()
	if s.keysClient != nil {
		_, _ = s.keysClient.DestroyWorkspaceKeys(ctx, wsID)
	}
}

func rolePrivilegeRank(r Role) int {
	switch r {
	case RoleViewer:
		return 1
	case RoleMember:
		return 2
	case RoleAdmin:
		return 3
	case RoleOwner:
		return 4
	default:
		return 0
	}
}

func (s *Server) handleAddWorkspaceMember(w http.ResponseWriter, r *http.Request, ra reqAuth, wsID string) {
	// Verify caller belongs to wsID and has PermMemberAdmin (QA-10: non-member -> 404!)
	_, role, ok := s.resolveMembership(ra.principal.AccountID, wsID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "대상을 찾을 수 없어요.")
		return
	}
	if !Authorize(role, PermMemberAdmin) {
		s.recordAccessDenied(r.Context(), wsID, ra.principal.AccountID, "workspace:members:"+wsID)
		writeError(w, http.StatusForbidden, "forbidden", "구성원 관리 권한이 없어요.")
		return
	}
	s.mu.RLock()
	ws := s.workspaces[wsID]
	s.mu.RUnlock()
	if ws == nil {
		writeError(w, http.StatusNotFound, "not_found", "대상을 찾을 수 없어요.")
		return
	}
	// F-806 MUST NOT 3: Personal workspaces can NEVER accept additional members!
	if ws.Kind == "personal" {
		writeError(w, http.StatusForbidden, "personal_workspace_no_members", "개인 작업 공간에는 다른 구성원을 추가할 수 없어요. 팀 작업 공간을 만들어 사용해 주세요.")
		return
	}
	var req struct {
		AccountID   string `json:"account_id"`
		Email       string `json:"email"`
		Role        Role   `json:"role"`
		ReauthToken string `json:"reauth_token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	targetAcctID := strings.TrimSpace(req.AccountID)
	var targetAcct *auth.Account
	if targetAcctID != "" {
		targetAcct, _ = s.authSvc.GetAccount(targetAcctID)
	} else if strings.TrimSpace(req.Email) != "" {
		targetAcct, _ = s.authSvc.GetAccountByEmail(req.Email)
		if targetAcct != nil {
			targetAcctID = targetAcct.ID
		}
	}
	if targetAcct == nil || targetAcctID == "" {
		writeError(w, http.StatusNotFound, "account_not_found", "대상 사용자 계정을 찾을 수 없어요.")
		return
	}
	// F-808: Granting owner role directly is forbidden; use dedicated transfer-ownership endpoint!
	if req.Role == RoleOwner {
		writeError(w, http.StatusForbidden, "use_ownership_transfer", "소유자 역할은 소유권 이전 절차(transfer-ownership)로만 넘길 수 있어요.")
		return
	}
	if req.Role != RoleAdmin && req.Role != RoleMember && req.Role != RoleViewer {
		writeError(w, http.StatusBadRequest, "invalid_role", "올바르지 않은 역할이에요.")
		return
	}
	if ws.OwnerID == targetAcctID {
		writeError(w, http.StatusForbidden, "cannot_modify_owner", "작업 공간 소유자의 역할은 직접 바꿀 수 없어요.")
		return
	}
	// F-803/F-808: Team workspace admins MUST have MFA enabled!
	if req.Role == RoleAdmin && !targetAcct.MFAEnabled {
		writeError(w, http.StatusForbidden, "mfa_required", "팀 작업 공간 관리자(admin)는 다중 인증(TOTP)이 켜져 있어야 해요.")
		return
	}

	s.mu.RLock()
	var prevRole Role
	existed := false
	for _, m := range s.memberships {
		if m.WorkspaceID == wsID && m.AccountID == targetAcctID {
			prevRole = m.Role
			existed = true
			break
		}
	}
	s.mu.RUnlock()

	// F-805: Role promotion (existing member moving up, or newly adding an admin) requires re-auth!
	isPromotion := (existed && rolePrivilegeRank(req.Role) > rolePrivilegeRank(prevRole)) || (!existed && req.Role == RoleAdmin)
	if isPromotion {
		tok := extractReauthToken(r, req.ReauthToken)
		if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
			Kind:        "member_role_promote",
			TargetID:    targetAcctID,
			WorkspaceID: wsID,
		}); err != nil {
			writeError(w, http.StatusForbidden, "reauth_required", "구성원의 권한을 높이려면 본인 재확인이 필요해요.")
			return
		}
	}

	s.mu.Lock()
	updated := false
	for i := range s.memberships {
		if s.memberships[i].WorkspaceID == wsID && s.memberships[i].AccountID == targetAcctID {
			s.memberships[i].Role = req.Role
			updated = true
			break
		}
	}
	if !updated {
		s.memberships = append(s.memberships, Membership{WorkspaceID: wsID, AccountID: targetAcctID, Role: req.Role})
	}
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	evKind := "member_invited"
	if updated {
		evKind = "role_changed"
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      evKind,
		WorkspaceID:    wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		PersonTargets:  []string{targetAcctID},
		Result:         "ok",
	})
	writeJSON(w, http.StatusOK, Membership{WorkspaceID: wsID, AccountID: targetAcctID, Role: req.Role})
}

// --- Agents, LEGO Assembly, Revisions (CP-15, CP-16) ---

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	includeDeleting := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("include_deleting")), "true")
	s.mu.RLock()
	out := make([]*Agent, 0)
	for _, ag := range s.agents {
		if ag.WorkspaceID == ra.wsID && (includeDeleting || ag.State != "deleting") {
			cp := cloneAgent(ag)
			if liveB, ok := s.brainStore.GetLive(ag.ID); ok {
				cp.Brain = liveB
				cp.LiveBrainVersion = liveB.VersionNumber
			}
			cp.BrainVersions = s.brainStore.ListVersions(ag.ID)
			out = append(out, cp)
		}
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	writeJSON(w, http.StatusOK, map[string]any{"agents": out})
}

func (s *Server) handleGetAgent(w http.ResponseWriter, _ *http.Request, ra reqAuth, agentID string) {
	ag, ok := s.getWorkspaceAgent(ra.wsID, agentID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	writeJSON(w, http.StatusOK, ag)
}

func (s *Server) resolveTemplateForCreate(ctx context.Context, wsID, templateID, name string, autonomy manifest.AutonomyLevel) (blocks []RuntimeBlock, bContent brain.Content, tplEdition int, errStatus int, errCode, errMsg string) {
	tid := strings.TrimSpace(templateID)
	if tid == "" {
		tid = "blank"
	}
	// 1. Check workspace-scoped custom template first (F-110 TC-110-3).
	s.mu.RLock()
	wsTpl := s.workspaceTemplates[tid]
	var wsTplCopy *WorkspaceTemplate
	if wsTpl != nil && wsTpl.WorkspaceID == wsID {
		cp := *wsTpl
		cp.Blocks = cloneBlocks(wsTpl.Blocks)
		wsTplCopy = &cp
	}
	s.mu.RUnlock()
	if wsTplCopy != nil {
		if s.isWorkspaceTemplateTainted(ctx, wsID, wsTplCopy) {
			s.alertInstAdminTaintedTemplate(ctx, wsID, wsTplCopy)
			return nil, brain.Content{}, 0, http.StatusForbidden, "template_tainted", "민감정보가 포함된 작업 공간 템플릿은 사용할 수 없어요."
		}
		bc := wsTplCopy.BrainContent
		bc.AutonomyLevel = autonomy
		return wsTplCopy.Blocks, bc, wsTplCopy.Edition, 0, "", ""
	}
	// 2. Check canonical M0 platform templates (F-110).
	mktSettings := s.marketSvc.GetMarketSettings()
	for _, tpl := range buildCanonicalM0PlatformTemplates() {
		if tpl.ID == tid {
			s.evaluateTemplateAvailability(&tpl, mktSettings.OfficialMarketEnabled)
			if !tpl.Selectable {
				reason := tpl.UnavailableReason
				if reason == "" {
					reason = "이 템플릿에 필요한 플러그인이 회수되었거나 사용할 수 없어요."
				}
				return nil, brain.Content{}, 0, http.StatusConflict, "template_unavailable", reason
			}
			bc := tpl.BrainContent
			bc.AutonomyLevel = autonomy
			return cloneBlocks(tpl.Blocks), bc, tpl.Edition, 0, "", ""
		}
	}
	// 3. Fallback to legacy starter templates (e.g. web-research / blank).
	rawBlocks, initBrain := templateBlocksAndBrain(tid, name, autonomy)
	return rawBlocks, initBrain, 1, 0, "", ""
}

func (s *Server) handleCreateAgent(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	var req struct {
		Name             string                 `json:"name"`
		Description      string                 `json:"description"`
		TemplateID       string                 `json:"template_id"`
		AvatarID         string                 `json:"avatar_id,omitempty"`
		ApprovalWaitSecs int                    `json:"approval_wait_secs,omitempty"`
		AutonomyLevel    manifest.AutonomyLevel `json:"autonomy_level"`
		SaveAsDraft      bool                   `json:"save_as_draft"`
		NeedsConnection  bool                   `json:"needs_connection"`
		ConnectLater     bool                   `json:"connect_later"`
		Blocks           []RuntimeBlock         `json:"blocks,omitempty"`
		Persona          string                 `json:"persona,omitempty"`
		Skills           []string               `json:"skills,omitempty"`
		PolicyDo         []string               `json:"policy_do,omitempty"`
		PolicyDont       []string               `json:"policy_dont,omitempty"`
		PolicyAskFirst   []string               `json:"policy_ask_first,omitempty"`
		AllowedDomains   []string               `json:"allowed_domains,omitempty"`
		ReauthToken      string                 `json:"reauth_token,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "invalid_name", "에이전트 이름을 입력해 주세요.")
		return
	}
	// F-822 AC-822-7 / F-101 AC-101-5: Enforce workspace effective MaxAgents cap BEFORE creating draft or agent (fail-closed!).
	if capErr := s.usageMeter.CheckAgentCap(ra.wsID, s.countWorkspaceAgents(ra.wsID)); capErr != nil {
		if errors.Is(capErr, ErrQuotaCheckUnavailable) {
			writeError(w, http.StatusServiceUnavailable, "quota_unavailable", "사용량 한도를 확인할 수 없어 새 에이전트를 만들 수 없어요.")
			return
		}
		writeError(w, http.StatusTooManyRequests, "agent_cap_reached", "이 작업 공간에서 만들 수 있는 에이전트 수 한도에 도달했어요.")
		return
	}

	autonomy := req.AutonomyLevel
	if autonomy == "" {
		autonomy = manifest.AutonomyL1 // F-101 AC-101-4 default L1
	}
	if !autonomy.Valid() {
		writeError(w, http.StatusBadRequest, "invalid_autonomy", "유효하지 않은 자율 수준이에요.")
		return
	}
	if req.ApprovalWaitSecs < 0 {
		writeError(w, http.StatusBadRequest, "invalid_approval_wait", "승인 대기 시간은 0 이상이어야 해요.")
		return
	}

	// Scan free-text inputs and custom block configs for embedded secrets / PII via GP-9 (TC-101-4).
	var gp9Buf strings.Builder
	gp9Buf.WriteString(strings.TrimSpace(req.Name))
	gp9Buf.WriteByte('\n')
	gp9Buf.WriteString(strings.TrimSpace(req.Description))
	if req.Persona != "" {
		gp9Buf.WriteByte('\n')
		gp9Buf.WriteString(req.Persona)
	}
	for _, b := range req.Blocks {
		for _, v := range flattenConfigStrings(b.Config) {
			if detectConfigSecretLiteral(v) {
				writeError(w, http.StatusBadRequest, "secret_in_config", "설정 칸에는 시크릿이나 토큰을 직접 넣을 수 없어요. 외부 연결 화면을 사용해 주세요.")
				return
			}
			gp9Buf.WriteByte('\n')
			gp9Buf.WriteString(v)
		}
	}
	if detectConfigSecretLiteral(gp9Buf.String()) {
		writeError(w, http.StatusBadRequest, "guard_blocked", "시크릿이나 토큰 형식 값이 포함되어 저장을 막았어요. 외부 연결 화면을 사용해 주세요.")
		return
	}
	if gpStatus, gpCode, gpMsg := s.checkSaveTimeGP9(r.Context(), ra.wsID, gp9Buf.String()); gpStatus != 0 {
		writeError(w, gpStatus, gpCode, gpMsg)
		return
	}

	rawBlocks, initBrain, tplEdition, tStatus, tCode, tMsg := s.resolveTemplateForCreate(r.Context(), ra.wsID, req.TemplateID, strings.TrimSpace(req.Name), autonomy)
	if tStatus != 0 {
		writeError(w, tStatus, tCode, tMsg)
		return
	}
	if len(req.Blocks) > 0 {
		rawBlocks = req.Blocks
	}
	if strings.TrimSpace(req.Persona) != "" {
		initBrain.Persona = strings.TrimSpace(req.Persona)
	}
	if len(req.Skills) > 0 {
		initBrain.Skills = append([]string(nil), req.Skills...)
	}
	if len(req.PolicyDo) > 0 {
		initBrain.PolicyDo = append([]string(nil), req.PolicyDo...)
	}
	if len(req.PolicyDont) > 0 {
		initBrain.PolicyDont = append([]string(nil), req.PolicyDont...)
	}
	if len(req.PolicyAskFirst) > 0 {
		initBrain.PolicyAskFirst = append([]string(nil), req.PolicyAskFirst...)
	}
	if len(req.AllowedDomains) > 0 {
		if err := validateAllowedDomainsF440(req.AllowedDomains); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_domain", err.Error())
			return
		}
		initBrain.AllowedDomains = append([]string(nil), req.AllowedDomains...)
	}

	normBlocks, err := NormalizeAndValidateBlocks(rawBlocks)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_assembly", err.Error())
		return
	}

	now := s.clock().UTC()
	nowStr := now.Format(time.RFC3339)
	agentID := newCoreID("agent")

	// F-101 MUST 5: SaveAsDraft creates a "draft" agent with ZERO revisions/Brain versions and
	// server-side D-28 assembly + D-34 brain working copies so the user can resume anytime!
	if req.SaveAsDraft {
		ag := &Agent{
			ID:               agentID,
			WorkspaceID:      ra.wsID,
			OwnerID:          ra.principal.AccountID,
			AvatarID:         strings.TrimSpace(req.AvatarID),
			Name:             strings.TrimSpace(req.Name),
			Description:      strings.TrimSpace(req.Description),
			State:            "draft",
			AutonomyLevel:    autonomy,
			ApprovalWaitSecs: req.ApprovalWaitSecs,
			NeedsConnection:  req.NeedsConnection || req.ConnectLater,
			TemplateID:       req.TemplateID,
			TemplateEdition:  tplEdition,
			GuardActive:      true,
			Blocks:           normBlocks,
			Revisions:        []AgentRevision{},
			CreatedAt:        nowStr,
			UpdatedAt:        nowStr,
		}
		wc := &AssemblyWorkingCopy{
			ID:              newCoreID("awc"),
			WorkspaceID:     ra.wsID,
			AgentID:         agentID,
			EditorAccountID: ra.principal.AccountID,
			Blocks:          cloneBlocks(normBlocks),
			ChangeCount:     1,
			LastTouchedAt:   now,
			DeleteAfter:     now.Add(30 * 24 * time.Hour),
		}
		s.brainStore.UpsertWorkingCopy(brain.WorkingCopy{
			ID:              newCoreID("bwc"),
			WorkspaceID:     ra.wsID,
			AgentID:         agentID,
			EditorAccountID: ra.principal.AccountID,
			Content:         initBrain,
			LastTouchedAt:   now,
			DeleteAfter:     now.Add(brain.WorkingCopyTTL),
		})
		s.mu.Lock()
		if s.workingCopies == nil {
			s.workingCopies = make(map[string]*AssemblyWorkingCopy)
		}
		s.agents[agentID] = ag
		s.workingCopies[workingCopyKey(ra.wsID, agentID, ra.principal.AccountID)] = wc
		_ = s.saveSnapshotLocked()
		s.mu.Unlock()

		writeJSON(w, http.StatusCreated, cloneAgent(ag))
		return
	}

	// F-101 MUST 1: Raising autonomy above default L1 during creation requires F-215 re-auth if > L2 or explicit relaxation.
	if autonomyRankCore(autonomy) > autonomyRankCore(manifest.AutonomyL1) && autonomyRankCore(autonomy) > autonomyRankCore(s.resolveWorkspaceAutonomyCap(ra.wsID)) {
		writeError(w, http.StatusBadRequest, "autonomy_exceeds_workspace_cap", "작업 공간 자율 수준 상한을 넘길 수 없어요.")
		return
	}

	// Validate Brain content before committing anything (F-101 AC-101-3 atomicity).
	if _, valErr := brain.ValidateContent(initBrain, extractAssemblyToolBlockIDs(normBlocks)); valErr != nil {
		writeError(w, http.StatusBadRequest, "invalid_brain", valErr.Error())
		return
	}

	actorDisp := s.resolveAccountDisplayName(ra.principal.AccountID, ra.principal.DisplayName)
	bVer, _, err := s.brainStore.Save(brain.SaveInput{
		AgentID:           agentID,
		Content:           initBrain,
		Note:              "최초 생성",
		HasReauth:         true,
		AuthorAccountID:   ra.principal.AccountID,
		AuthorDisplayName: actorDisp,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "brain_init_failed", err.Error())
		return
	}

	s.mu.RLock()
	slotEd := s.slotTableEdition.Edition
	if slotEd == 0 {
		slotEd = manifest.DefaultSlotTableEdition().Edition
	}
	s.mu.RUnlock()

	revID := newCoreID("rev")
	rev := AgentRevision{
		ID:                   revID,
		WorkspaceID:          ra.wsID,
		RevisionNumber:       1,
		Label:                "live",
		Labels:               []string{"live", "latest"},
		BrainVersion:         bVer.VersionNumber,
		BrainVersionID:       bVer.ID,
		BrainHash:            bVer.SHA256,
		SlotTableEdition:     slotEd,
		Source:               "initial",
		CreatedBy:            ra.principal.AccountID,
		CreatedByDisplayName: actorDisp,
		Blocks:               normBlocks,
		CreatedAt:            nowStr,
		Summary:              "초기 생성",
	}
	rev.ContentHash = ComputeFullRevisionHash(rev)

	// F-101 AC-101-1 / AC-101-2: Finalized new agent ALWAYS starts in "paused" ("꺼짐") state!
	ag := &Agent{
		ID:                 agentID,
		WorkspaceID:        ra.wsID,
		OwnerID:            ra.principal.AccountID,
		AvatarID:           strings.TrimSpace(req.AvatarID),
		Name:               strings.TrimSpace(req.Name),
		Description:        strings.TrimSpace(req.Description),
		State:              "paused",
		AutonomyLevel:      autonomy,
		ApprovalWaitSecs:   req.ApprovalWaitSecs,
		NeedsConnection:    req.NeedsConnection || req.ConnectLater,
		TemplateID:         req.TemplateID,
		TemplateEdition:    tplEdition,
		LiveRevisionID:     revID,
		LiveRevisionNumber: 1,
		LatestRevisionID:   revID,
		LiveBrainVersion:   bVer.VersionNumber,
		GuardActive:        true,
		Blocks:             normBlocks,
		Revisions:          []AgentRevision{rev},
		LabelMoves: []RevisionLabelMove{
			{
				ID:               newCoreID("lmv"),
				AgentID:          agentID,
				Label:            "live",
				ToRevisionID:     revID,
				ToRevisionNum:    1,
				ActorAccountID:   ra.principal.AccountID,
				ActorDisplayName: actorDisp,
				Reason:           "초기 생성",
				MovedAt:          now,
			},
		},
		CreatedAt: nowStr,
		UpdatedAt: nowStr,
	}

	s.mu.Lock()
	s.agents[agentID] = ag
	s.syncAssemblyTriggerBlocksLocked(ra.wsID, agentID, normBlocks, now)
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "brain_version_created",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + agentID, "brain:" + bVer.ID},
		Result:         "ok",
	})
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "agent_revision_created",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + agentID, "revision:" + revID},
		Result:         "ok",
	})

	resp := cloneAgent(ag)
	resp.Brain = bVer
	resp.BrainVersions = []*brain.Version{bVer}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleUpdateAgentDraft(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	var req struct {
		Name             *string                 `json:"name"`
		Description      *string                 `json:"description"`
		AvatarID         *string                 `json:"avatar_id"`
		ApprovalWaitSecs *int                    `json:"approval_wait_secs"`
		NeedsConnection  *bool                   `json:"needs_connection"`
		AutonomyLevel    *manifest.AutonomyLevel `json:"autonomy_level"`
		Blocks           []RuntimeBlock          `json:"blocks,omitempty"`
		BrainContent     *brain.Content          `json:"brain_content,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	now := s.clock().UTC()
	nowStr := now.Format(time.RFC3339)

	s.mu.Lock()
	ag := s.agents[agentID]
	if ag == nil || ag.WorkspaceID != ra.wsID || ag.State == "deleting" {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	if ag.State != "draft" {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "not_draft", "초안 상태의 에이전트만 이 경로로 수정할 수 있어요.")
		return
	}
	if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
		ag.Name = strings.TrimSpace(*req.Name)
	}
	if req.Description != nil {
		ag.Description = strings.TrimSpace(*req.Description)
	}
	if req.AvatarID != nil {
		ag.AvatarID = strings.TrimSpace(*req.AvatarID)
	}
	if req.ApprovalWaitSecs != nil && *req.ApprovalWaitSecs >= 0 {
		ag.ApprovalWaitSecs = *req.ApprovalWaitSecs
	}
	if req.NeedsConnection != nil {
		ag.NeedsConnection = *req.NeedsConnection
	}
	if req.AutonomyLevel != nil && req.AutonomyLevel.Valid() {
		ag.AutonomyLevel = *req.AutonomyLevel
	}
	if len(req.Blocks) > 0 {
		norm, err := NormalizeAndValidateBlocks(req.Blocks)
		if err != nil {
			s.mu.Unlock()
			writeError(w, http.StatusBadRequest, "invalid_assembly", err.Error())
			return
		}
		ag.Blocks = norm
		if s.workingCopies == nil {
			s.workingCopies = make(map[string]*AssemblyWorkingCopy)
		}
		key := workingCopyKey(ra.wsID, agentID, ra.principal.AccountID)
		wc := s.workingCopies[key]
		if wc == nil {
			wc = &AssemblyWorkingCopy{
				ID:              newCoreID("awc"),
				WorkspaceID:     ra.wsID,
				AgentID:         agentID,
				EditorAccountID: ra.principal.AccountID,
			}
			s.workingCopies[key] = wc
		}
		wc.Blocks = cloneBlocks(norm)
		wc.ChangeCount++
		wc.LastTouchedAt = now
		wc.DeleteAfter = now.Add(30 * 24 * time.Hour)
	}
	ag.UpdatedAt = nowStr
	cp := cloneAgent(ag)
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	if req.BrainContent != nil {
		bc := *req.BrainContent
		if !bc.AutonomyLevel.Valid() {
			bc.AutonomyLevel = cp.AutonomyLevel
		}
		s.brainStore.UpsertWorkingCopy(brain.WorkingCopy{
			ID:              newCoreID("bwc"),
			WorkspaceID:     ra.wsID,
			AgentID:         agentID,
			EditorAccountID: ra.principal.AccountID,
			Content:         bc,
			LastTouchedAt:   now,
			DeleteAfter:     now.Add(brain.WorkingCopyTTL),
		})
	}
	writeJSON(w, http.StatusOK, cp)
}

func (s *Server) handleFinalizeAgentDraft(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	var req struct {
		NeedsConnection *bool          `json:"needs_connection,omitempty"`
		BrainContent    *brain.Content `json:"brain_content,omitempty"`
		Blocks          []RuntimeBlock `json:"blocks,omitempty"`
	}
	_ = decodeJSON(r, &req)

	s.mu.RLock()
	ag := s.agents[agentID]
	if ag == nil || ag.WorkspaceID != ra.wsID || ag.State == "deleting" {
		s.mu.RUnlock()
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	if ag.State != "draft" {
		s.mu.RUnlock()
		writeError(w, http.StatusConflict, "already_finalized", "이미 저장된 에이전트예요.")
		return
	}
	agCopy := cloneAgent(ag)
	wc := cloneWorkingCopy(s.workingCopies[workingCopyKey(ra.wsID, agentID, ra.principal.AccountID)])
	slotEd := s.slotTableEdition.Edition
	if slotEd == 0 {
		slotEd = manifest.DefaultSlotTableEdition().Edition
	}
	s.mu.RUnlock()

	blocks := agCopy.Blocks
	if len(req.Blocks) > 0 {
		blocks = req.Blocks
	} else if wc != nil && len(wc.Blocks) > 0 {
		blocks = wc.Blocks
	}
	normBlocks, err := NormalizeAndValidateBlocks(blocks)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_assembly", err.Error())
		return
	}

	var bContent brain.Content
	if req.BrainContent != nil {
		bContent = *req.BrainContent
	} else if bwc, ok := s.brainStore.GetWorkingCopy(ra.wsID, agentID, ra.principal.AccountID); ok && bwc != nil {
		bContent = bwc.Content
	} else {
		_, bContent = templateBlocksAndBrain(agCopy.TemplateID, agCopy.Name, agCopy.AutonomyLevel)
	}
	if !bContent.AutonomyLevel.Valid() {
		bContent.AutonomyLevel = agCopy.AutonomyLevel
	}

	// F-101 AC-101-3: If Brain validation/save fails, keep agent in "draft" with ZERO revisions and working copies intact!
	if err := validateAllowedDomainsF440(bContent.AllowedDomains); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_domain", err.Error())
		return
	}
	if _, err := brain.ValidateContent(bContent, extractAssemblyToolBlockIDs(normBlocks)); err != nil {
		writeError(w, http.StatusBadRequest, "brain_validation_failed", err.Error())
		return
	}
	if gpStatus, gpCode, gpMsg := s.checkSaveTimeGP9(r.Context(), ra.wsID, brain.SerializeToText(bContent)); gpStatus != 0 {
		writeError(w, gpStatus, gpCode, gpMsg)
		return
	}

	actorDisp := s.resolveAccountDisplayName(ra.principal.AccountID, ra.principal.DisplayName)
	bVer, _, err := s.brainStore.Save(brain.SaveInput{
		AgentID:           agentID,
		Content:           bContent,
		Note:              "초안 확정",
		HasReauth:         true,
		AuthorAccountID:   ra.principal.AccountID,
		AuthorDisplayName: actorDisp,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, "brain_save_failed", err.Error())
		return
	}

	now := s.clock().UTC()
	nowStr := now.Format(time.RFC3339)
	revID := newCoreID("rev")
	rev := AgentRevision{
		ID:                   revID,
		WorkspaceID:          ra.wsID,
		RevisionNumber:       1,
		Label:                "live",
		Labels:               []string{"live", "latest"},
		BrainVersion:         bVer.VersionNumber,
		BrainVersionID:       bVer.ID,
		BrainHash:            bVer.SHA256,
		SlotTableEdition:     slotEd,
		Source:               "initial",
		CreatedBy:            ra.principal.AccountID,
		CreatedByDisplayName: actorDisp,
		Blocks:               normBlocks,
		CreatedAt:            nowStr,
		Summary:              "초안 확정",
	}
	rev.ContentHash = ComputeFullRevisionHash(rev)

	s.mu.Lock()
	cur := s.agents[agentID]
	if cur == nil || cur.WorkspaceID != ra.wsID {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	cur.State = "paused"
	if req.NeedsConnection != nil {
		cur.NeedsConnection = *req.NeedsConnection
	}
	cur.AutonomyLevel = bVer.AutonomyLevel
	cur.Blocks = normBlocks
	cur.Revisions = []AgentRevision{rev}
	cur.LiveRevisionID = revID
	cur.LiveRevisionNumber = 1
	cur.LatestRevisionID = revID
	cur.LiveBrainVersion = bVer.VersionNumber
	cur.LabelMoves = append(cur.LabelMoves, RevisionLabelMove{
		ID:               newCoreID("lmv"),
		AgentID:          agentID,
		Label:            "live",
		ToRevisionID:     revID,
		ToRevisionNum:    1,
		ActorAccountID:   ra.principal.AccountID,
		ActorDisplayName: actorDisp,
		Reason:           "초안 확정",
		MovedAt:          now,
	})
	cur.UpdatedAt = nowStr
	delete(s.workingCopies, workingCopyKey(ra.wsID, agentID, ra.principal.AccountID))
	s.syncAssemblyTriggerBlocksLocked(ra.wsID, agentID, normBlocks, now)
	cp := cloneAgent(cur)
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	s.brainStore.DiscardWorkingCopy(ra.wsID, agentID, ra.principal.AccountID)
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "agent_revision_created",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + agentID, "revision:" + revID},
		Result:         "ok",
	})

	cp.Brain = bVer
	cp.BrainVersions = []*brain.Version{bVer}
	writeJSON(w, http.StatusOK, cp)
}

func (s *Server) handleUpdateAgent(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	var req struct {
		Name                    *string                 `json:"name"`
		Description             *string                 `json:"description"`
		State                   *string                 `json:"state"`
		AvatarID                *string                 `json:"avatar_id"`
		ApprovalWaitSecs        *int                    `json:"approval_wait_secs"`
		NeedsConnection         *bool                   `json:"needs_connection"`
		MemoryAutoWrite         *bool                   `json:"memory_auto_write"`
		ExcludeExternalMemories *bool                   `json:"exclude_external_memories"`
		ExcludeSuspiciousDocs   *bool                   `json:"exclude_suspicious_docs"`
		AutonomyLevel           *manifest.AutonomyLevel `json:"autonomy_level"`
		ReauthToken             string                  `json:"reauth_token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	// F-104 MUST 5: Turning an agent OFF ("paused") is allowed for run-executors too;
	// turning ON ("active") or editing settings requires PermAgentEdit.
	onlyDisable := req.State != nil && strings.TrimSpace(*req.State) == "paused" &&
		req.Name == nil && req.Description == nil && req.AutonomyLevel == nil &&
		req.AvatarID == nil && req.ApprovalWaitSecs == nil && req.MemoryAutoWrite == nil &&
		req.ExcludeExternalMemories == nil && req.ExcludeSuspiciousDocs == nil && req.NeedsConnection == nil
	if onlyDisable {
		if !s.checkPermission(w, r, ra, PermRunExecute) {
			return
		}
	} else {
		if !s.checkPermission(w, r, ra, PermAgentEdit) {
			return
		}
	}

	// OD-70 / F-906: In team workspaces, only owner/admin (PermMemberAdmin) may change memory_auto_write!
	if req.MemoryAutoWrite != nil {
		s.mu.RLock()
		ws := s.workspaces[ra.wsID]
		isTeam := ws != nil && ws.Kind == "team"
		s.mu.RUnlock()
		if isTeam && !Authorize(ra.role, PermMemberAdmin) {
			s.recordAccessDenied(r.Context(), ra.wsID, ra.principal.AccountID, "agent:memory_auto_write:"+agentID)
			writeError(w, http.StatusForbidden, "admin_required", "팀 작업 공간에서는 관리자나 소유자만 자동 기억 저장 설정을 바꿀 수 있어요.")
			return
		}
	}

	// GP-9 save-time inspection on updated name/description (F-444).
	if req.Name != nil || req.Description != nil {
		var sb strings.Builder
		if req.Name != nil {
			sb.WriteString(strings.TrimSpace(*req.Name))
			sb.WriteByte('\n')
		}
		if req.Description != nil {
			sb.WriteString(strings.TrimSpace(*req.Description))
		}
		if gpStatus, gpCode, gpMsg := s.checkSaveTimeGP9(r.Context(), ra.wsID, sb.String()); gpStatus != 0 {
			writeError(w, gpStatus, gpCode, gpMsg)
			return
		}
	}

	s.mu.Lock()
	ag, ok := s.agents[agentID]
	if !ok || ag.WorkspaceID != ra.wsID || ag.State == "deleting" {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}

	prevState := ag.State

	// F-104 MUST 1 & MUST NOT 5 (OD-73): Never allow PATCH state="active" to unpause an
	// emergency-stopped or draft agent, and verify all enable preconditions before activating.
	if req.State != nil && strings.TrimSpace(*req.State) == "active" {
		if ag.State == "stopped" {
			s.mu.Unlock()
			writeError(w, http.StatusConflict, "agent_paused", "비상 정지된 에이전트는 일반 켜기로 다시 켤 수 없어요. '일시 정지 풀기'를 사용해 주세요.")
			return
		}
		if ag.State == "draft" {
			s.mu.Unlock()
			writeError(w, http.StatusConflict, "agent_draft", "초안 상태의 에이전트는 먼저 저장(확정)한 뒤 켤 수 있어요.")
			return
		}
		if errCode, errMsg := s.checkAgentEnablePreconditionsLocked(ra.wsID, ag); errCode != "" {
			s.mu.Unlock()
			writeError(w, http.StatusConflict, errCode, errMsg)
			return
		}
	}

	// Raising autonomy level requires F-215 re-auth (OD-164).
	if req.AutonomyLevel != nil && *req.AutonomyLevel != ag.AutonomyLevel {
		if !req.AutonomyLevel.Valid() {
			s.mu.Unlock()
			writeError(w, http.StatusBadRequest, "invalid_autonomy", "유효하지 않은 자율 수준이에요.")
			return
		}
		prevContent := brain.Content{AutonomyLevel: ag.AutonomyLevel}
		nextContent := brain.Content{AutonomyLevel: *req.AutonomyLevel}
		rel := brain.CheckStructuralRelaxation(prevContent, nextContent, nil, nil)
		if rel.RequiresReauth {
			tok := extractReauthToken(r, req.ReauthToken)
			if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
				Kind:     "policy_relax",
				TargetID: agentID,
			}); err != nil {
				s.mu.Unlock()
				writeError(w, http.StatusForbidden, "reauth_required", rel.Summary)
				return
			}
		}
		ag.AutonomyLevel = *req.AutonomyLevel
	}
	if req.Name != nil && strings.TrimSpace(*req.Name) != "" {
		ag.Name = strings.TrimSpace(*req.Name)
	}
	if req.Description != nil {
		ag.Description = strings.TrimSpace(*req.Description)
	}
	if req.AvatarID != nil {
		ag.AvatarID = strings.TrimSpace(*req.AvatarID)
	}
	if req.ApprovalWaitSecs != nil && *req.ApprovalWaitSecs >= 0 {
		ag.ApprovalWaitSecs = *req.ApprovalWaitSecs
	}
	if req.NeedsConnection != nil {
		ag.NeedsConnection = *req.NeedsConnection
	}
	if req.MemoryAutoWrite != nil {
		v := *req.MemoryAutoWrite
		ag.MemoryAutoWrite = &v
	}
	if req.ExcludeExternalMemories != nil {
		ag.ExcludeExternalMemories = *req.ExcludeExternalMemories
	}
	if req.ExcludeSuspiciousDocs != nil {
		ag.ExcludeSuspiciousDocs = *req.ExcludeSuspiciousDocs
	}
	if req.State != nil {
		st := strings.TrimSpace(*req.State)
		if st == "active" || st == "paused" || st == "stopped" || st == "draft" {
			ag.State = st
		}
	}
	stateChanged := ag.State != prevState
	ag.UpdatedAt = s.clock().UTC().Format(time.RFC3339)
	cp := cloneAgent(ag)
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	if stateChanged {
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "agent_status_changed",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"agent:" + agentID, "state:" + cp.State},
			Result:         "ok",
		})
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "agent_settings_changed",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + agentID},
		Result:         "ok",
	})
	if liveB, ok := s.brainStore.GetLive(agentID); ok {
		cp.Brain = liveB
	}
	cp.BrainVersions = s.brainStore.ListVersions(agentID)
	writeJSON(w, http.StatusOK, cp)
}

// handleUnpauseAgent implements the dedicated F-104 / F-324 (OD-73) pause-lift path,
// separated from normal enable/disable and recording canonical pause_lifted audit events.
func (s *Server) handleUnpauseAgent(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}

	s.mu.RLock()
	ag, ok := s.agents[agentID]
	if !ok || ag.WorkspaceID != ra.wsID || ag.State == "deleting" {
		s.mu.RUnlock()
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	errCode, errMsg := s.checkAgentEnablePreconditionsLocked(ra.wsID, ag)
	s.mu.RUnlock()

	if errCode != "" {
		writeError(w, http.StatusConflict, errCode, errMsg)
		return
	}

	if s.engineClient != nil {
		if _, err := s.callEngineUnpause(r.Context(), ra.wsID, agentID); err != nil {
			s.writeEngineError(w, err, "engine_unpause_failed")
			return
		}
	}

	nowStr := s.clock().UTC().Format(time.RFC3339)
	s.mu.Lock()
	cur := s.agents[agentID]
	if cur == nil || cur.WorkspaceID != ra.wsID || cur.State == "deleting" {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	cur.State = "active"
	cur.UpdatedAt = nowStr
	cp := cloneAgent(cur)
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "pause_lifted",
		ChainScope:     audit.ScopeWorkspace,
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + agentID},
		Result:         "ok",
	})
	s.persistState()
	s.notifyRouter.PublishSSE("agent_updated", ra.wsID, "", map[string]any{
		"agent_id": agentID,
		"state":    cp.State,
	})
	if liveB, ok := s.brainStore.GetLive(agentID); ok {
		cp.Brain = liveB
	}
	cp.BrainVersions = s.brainStore.ListVersions(agentID)
	writeJSON(w, http.StatusOK, map[string]any{
		"unpaused": true,
		"agent":    cp,
	})
}

func (s *Server) checkAgentEnablePreconditionsLocked(wsID string, ag *Agent) (string, string) {
	// 1. Live revision exists and its content hash + Brain integrity both verify (F-104 #1, F-204).
	rev, found := findRevision(ag.Revisions, ag.LiveRevisionID)
	if !found || ag.LiveRevisionID == "" {
		return "no_live_revision", "활성화된 조립 버전(live)이 없어 에이전트를 켤 수 없어요."
	}
	if rev.ContentHash != "" {
		if verifyRevisionIntegrity(rev) != "valid" {
			return "revision_integrity_failed", "조립 버전의 무결성 해시가 일치하지 않아 안전을 위해 켤 수 없어요."
		}
	}
	if ag.NeedsConnection {
		hasConnected := false
		for _, c := range s.connections {
			if c != nil && c.WorkspaceID == wsID && c.Status == "connected" {
				hasConnected = true
				break
			}
		}
		if !hasConnected {
			return "connection_missing", "필요한 외부 서비스 연결을 먼저 완료해 주세요."
		}
	}
	var bVer *brain.Version
	if rev.BrainVersionID != "" {
		bVer, _ = s.brainStore.GetVersion(ag.ID, rev.BrainVersionID)
	}
	if bVer == nil {
		bVer, _ = s.brainStore.GetLive(ag.ID)
	}
	if bVer == nil {
		return "brain_missing", "에이전트 뇌 버전이 없어 켤 수 없어요."
	}
	if err := bVer.VerifyIntegrity(); err != nil {
		return "brain_integrity_failed", "에이전트 뇌 무결성 검증에 실패해 안전을 위해 켤 수 없어요."
	}

	now := s.clock().UTC()
	for _, b := range rev.Blocks {
		if !b.Enabled {
			continue
		}
		// 2. Required external connection / model provider checks (F-813 / F-814).
		if b.Config != nil {
			if connID, ok := b.Config["connection_id"].(string); ok && strings.TrimSpace(connID) != "" {
				c := s.connections[strings.TrimSpace(connID)]
				if c == nil || c.WorkspaceID != wsID || c.Status != "connected" {
					return "connection_missing", fmt.Sprintf("블록 %q에 필요한 외부 연결이 없어 에이전트를 켤 수 없어요.", b.Name)
				}
			}
			if mpID, ok := b.Config["model_provider_id"].(string); ok && strings.TrimSpace(mpID) != "" {
				mp := s.modelProviders[strings.TrimSpace(mpID)]
				if mp == nil || !mp.Active || (mp.Scope != "platform" && mp.WorkspaceID != wsID) || isProviderExpired(mp, now) {
					return "model_provider_inactive", fmt.Sprintf("블록 %q에 연결된 모델 제공자가 꺼져 있거나 만료되었어요.", b.Name)
				}
			}
		}
		// 3 & 4. Marketplace plugin consent (F-651) and revocation check (F-661 / OD-14).
		if b.PluginID != "" {
			chk := s.marketSvc.CheckPluginExecution(rpc.PluginCheckReq{
				WorkspaceID:  wsID,
				AgentID:      ag.ID,
				PluginID:     b.PluginID,
				PluginDigest: b.PluginDigest,
			})
			if !chk.Allowed {
				return "plugin_check_failed", fmt.Sprintf("플러그인 %q 실행 조건을 만족하지 않아 켤 수 없어요 (%s: %s).", b.PluginID, chk.Status, chk.Reason)
			}
		}
	}
	return "", ""
}

// handleDeleteAgent implements promoted F-103 cascading Agent Delete via CP-13 Deletion Coordinator (D-94).
func (s *Server) handleDeleteAgent(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	s.mu.Lock()
	ag, ok := s.agents[agentID]
	if !ok || ag.WorkspaceID != ra.wsID || ag.State == "deleting" {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	ag.State = "deleting"
	s.mu.Unlock()

	// Stop any active runs on engine BEFORE physical cascade deletion (M-04 §2.3).
	if s.engineClient != nil {
		_, _ = s.callEngineEmergencyStop(r.Context(), rpc.EmergencyStopReq{
			WorkspaceID: ra.wsID,
			AgentID:     agentID,
			Reason:      "agent_deleted",
		})
	}

	// Execute cascade delete through CP-13 Deletion Coordinator & record in D-94 encrypted ledger.
	if err := s.retentionSvc.DeleteItem(r.Context(), retention.DeleteTarget{
		WorkspaceID: ra.wsID,
		AssetKind:   "agent",
		Table:       "app.agent",
		RecordID:    agentID,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "delete_failed", err.Error())
		return
	}

	s.mu.Lock()
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "agent_deleted",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + agentID},
		Result:         "ok",
	})

	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "agent_id": agentID})
}

func (s *Server) handleUpdateAssembly(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	var req struct {
		Blocks          []RuntimeBlock `json:"blocks"`
		SaveAsCandidate bool           `json:"save_as_candidate"`
		ReauthToken     string         `json:"reauth_token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	normBlocks, err := NormalizeAndValidateBlocks(req.Blocks)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_assembly", err.Error())
		return
	}

	// F-123 / F-444: GP-9 save-time inspection across block metadata & config values.
	if s.guardClient != nil {
		var sb strings.Builder
		for _, blk := range normBlocks {
			sb.WriteString(blk.Name)
			sb.WriteByte('\n')
			sb.WriteString(blk.Description)
			sb.WriteByte('\n')
			if len(blk.Config) > 0 {
				if rawCfg, mErr := json.Marshal(blk.Config); mErr == nil {
					sb.Write(rawCfg)
					sb.WriteByte('\n')
				}
			}
		}
		if gpStatus, gpCode, gpMsg := s.checkSaveTimeGP9(r.Context(), ra.wsID, sb.String()); gpStatus != 0 {
			writeError(w, gpStatus, gpCode, gpMsg)
			return
		}
	}

	s.mu.Lock()
	ag, ok := s.agents[agentID]
	if !ok || ag.WorkspaceID != ra.wsID || ag.State == "deleting" {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}

	// OD-74 / OD-164: Check if any enabled guard block was removed or disabled vs current live blocks.
	if !req.SaveAsCandidate {
		rel := brain.CheckStructuralRelaxation(
			brain.Content{AutonomyLevel: ag.AutonomyLevel},
			brain.Content{AutonomyLevel: ag.AutonomyLevel},
			blocksToGuardSummaries(ag.Blocks),
			blocksToGuardSummaries(normBlocks),
		)
		if rel.RequiresReauth {
			tok := extractReauthToken(r, req.ReauthToken)
			if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
				Kind:     "policy_relax",
				TargetID: agentID,
			}); err != nil {
				s.mu.Unlock()
				writeError(w, http.StatusForbidden, "reauth_required", rel.Summary)
				return
			}
		}
	}

	nextRevNum := nextRevisionNumber(ag.Revisions)
	revID := newCoreID("rev")
	liveBrain, _ := s.brainStore.GetLive(agentID)
	brainVerNum := ag.LiveBrainVersion
	brainVerID := ""
	brainHash := ""
	if liveBrain != nil {
		brainVerNum = liveBrain.VersionNumber
		brainVerID = liveBrain.ID
		brainHash = liveBrain.SHA256
	}

	label := "live"
	labels := []string{"live", "latest"}
	summary := "조립 변경 바로 적용"
	if req.SaveAsCandidate {
		label = "candidate"
		labels = []string{"candidate", "latest"}
		summary = "후보 조립 버전 저장"
	}

	nowStr := s.clock().UTC().Format(time.RFC3339)
	newRev := AgentRevision{
		ID:             revID,
		RevisionNumber: nextRevNum,
		Label:          label,
		Labels:         labels,
		BrainVersion:   brainVerNum,
		BrainVersionID: brainVerID,
		BrainHash:      brainHash,
		ContentHash:    ComputeRevisionHash(nextRevNum, brainHash, normBlocks),
		Blocks:         normBlocks,
		CreatedAt:      nowStr,
		Summary:        summary,
	}

	// Update mutable labels (live/latest/candidate) while keeping previous revisions immutable.
	for i := range ag.Revisions {
		if req.SaveAsCandidate && ag.Revisions[i].Label == "candidate" {
			ag.Revisions[i].Label = "archived"
		}
		if !req.SaveAsCandidate && ag.Revisions[i].Label == "live" {
			ag.Revisions[i].Label = "archived"
		}
	}
	ag.Revisions = append([]AgentRevision{newRev}, ag.Revisions...)
	ag.LatestRevisionID = revID
	if req.SaveAsCandidate {
		ag.CandidateRevisionID = revID
	} else {
		ag.Blocks = normBlocks
		ag.LiveRevisionID = revID
		ag.LiveRevisionNumber = nextRevNum
		s.syncAssemblyScheduleTriggersLocked(ra.wsID, agentID, normBlocks, s.clock().UTC())
	}
	ag.UpdatedAt = nowStr
	cp := cloneAgent(ag)
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "assembly_validated",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + agentID, "revision:" + revID},
		Result:         "ok",
	})
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "agent_revision_created",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + agentID, "revision:" + revID},
		Result:         "ok",
	})
	s.notifyRouter.PublishSSE("assembly_updated", ra.wsID, "", map[string]any{
		"agent_id":        agentID,
		"revision_id":     revID,
		"revision_number": nextRevNum,
		"label":           label,
	})
	writeJSON(w, http.StatusOK, map[string]any{"agent": cp, "revision": newRev})
}

func (s *Server) handlePromoteRevision(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	var req struct {
		TargetRevisionID string `json:"target_revision_id"`
		ReauthToken      string `json:"reauth_token"`
	}
	_ = decodeJSON(r, &req)

	s.mu.Lock()
	ag, ok := s.agents[agentID]
	if !ok || ag.WorkspaceID != ra.wsID || ag.State == "deleting" {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	targetID := req.TargetRevisionID
	if targetID == "" {
		targetID = ag.CandidateRevisionID
	}
	targetRev, found := findRevision(ag.Revisions, targetID)
	if !found {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "revision_not_found", "승격할 후보 버전을 찾을 수 없어요.")
		return
	}

	// Check guard-block structural relaxation on promote (M-04 §3.3).
	rel := brain.CheckStructuralRelaxation(
		brain.Content{AutonomyLevel: ag.AutonomyLevel},
		brain.Content{AutonomyLevel: ag.AutonomyLevel},
		blocksToGuardSummaries(ag.Blocks),
		blocksToGuardSummaries(targetRev.Blocks),
	)
	if rel.RequiresReauth {
		tok := extractReauthToken(r, req.ReauthToken)
		if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
			Kind:     "policy_relax",
			TargetID: agentID,
		}); err != nil {
			s.mu.Unlock()
			writeError(w, http.StatusForbidden, "reauth_required", rel.Summary)
			return
		}
	}

	for i := range ag.Revisions {
		if ag.Revisions[i].Label == "live" {
			ag.Revisions[i].Label = "archived"
		}
		if ag.Revisions[i].ID == targetRev.ID {
			ag.Revisions[i].Label = "live"
		}
	}
	ag.Blocks = append([]RuntimeBlock(nil), targetRev.Blocks...)
	ag.LiveRevisionID = targetRev.ID
	ag.LiveRevisionNumber = targetRev.RevisionNumber
	if ag.CandidateRevisionID == targetRev.ID {
		ag.CandidateRevisionID = ""
	}
	ag.UpdatedAt = s.clock().UTC().Format(time.RFC3339)
	cp := cloneAgent(ag)
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "agent_revision_created",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + agentID, "revision:" + targetRev.ID},
		Result:         "ok",
	})
	writeJSON(w, http.StatusOK, map[string]any{"agent": cp, "revision": targetRev})
}

func (s *Server) handleRollbackRevision(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	var req struct {
		TargetRevisionID string `json:"target_revision_id"`
		ReauthToken      string `json:"reauth_token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	s.mu.Lock()
	ag, ok := s.agents[agentID]
	if !ok || ag.WorkspaceID != ra.wsID || ag.State == "deleting" {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	targetRev, found := findRevision(ag.Revisions, req.TargetRevisionID)
	if !found {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "revision_not_found", "되돌릴 조립 버전을 찾을 수 없어요.")
		return
	}

	// F-652 / F-660: Reject rollback to any revision referencing an uninstalled, revoked, or suspended plugin!
	for _, blk := range targetRev.Blocks {
		if blk.PluginID == "" || strings.HasPrefix(blk.PluginID, "duckduck.platform/") {
			continue
		}
		if err := s.marketSvc.CanRollbackToVersion(blk.MarketName, blk.PluginID, blk.PluginVersion); err != nil {
			s.mu.Unlock()
			writeError(w, http.StatusConflict, "plugin_rollback_blocked", "회수되었거나 삭제된 플러그인을 포함한 버전으로 되돌릴 수 없어요: "+err.Error())
			return
		}
	}

	// OD-41: Check structural relaxation against current live before rollback.
	rel := brain.CheckStructuralRelaxation(
		brain.Content{AutonomyLevel: ag.AutonomyLevel},
		brain.Content{AutonomyLevel: ag.AutonomyLevel},
		blocksToGuardSummaries(ag.Blocks),
		blocksToGuardSummaries(targetRev.Blocks),
	)
	if rel.RequiresReauth {
		tok := extractReauthToken(r, req.ReauthToken)
		if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
			Kind:     "policy_relax",
			TargetID: agentID,
		}); err != nil {
			s.mu.Unlock()
			writeError(w, http.StatusForbidden, "reauth_required", rel.Summary)
			return
		}
	}

	// OD-10: Rollback always creates a NEW monotonically numbered immutable revision r(N+1).
	nextRevNum := nextRevisionNumber(ag.Revisions)
	revID := newCoreID("rev")
	nowStr := s.clock().UTC().Format(time.RFC3339)
	newRev := AgentRevision{
		ID:             revID,
		RevisionNumber: nextRevNum,
		Label:          "live",
		Labels:         []string{"live", "latest"},
		BrainVersion:   targetRev.BrainVersion,
		BrainVersionID: targetRev.BrainVersionID,
		BrainHash:      targetRev.BrainHash,
		ContentHash:    ComputeRevisionHash(nextRevNum, targetRev.BrainHash, targetRev.Blocks),
		Blocks:         append([]RuntimeBlock(nil), targetRev.Blocks...),
		CreatedAt:      nowStr,
		Summary:        fmt.Sprintf("r%d 내용으로 되돌림", targetRev.RevisionNumber),
	}

	for i := range ag.Revisions {
		if ag.Revisions[i].Label == "live" {
			ag.Revisions[i].Label = "archived"
		}
	}
	ag.Revisions = append([]AgentRevision{newRev}, ag.Revisions...)
	ag.Blocks = append([]RuntimeBlock(nil), targetRev.Blocks...)
	ag.LiveRevisionID = revID
	ag.LiveRevisionNumber = nextRevNum
	ag.LatestRevisionID = revID
	ag.UpdatedAt = nowStr
	cp := cloneAgent(ag)
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "agent_revision_created",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + agentID, "revision:" + revID},
		Result:         "ok",
	})
	writeJSON(w, http.StatusOK, map[string]any{"agent": cp, "revision": newRev})
}

// --- Brain Studio (CP-18: Form + Text + Diff + Hot Apply + Rollback + Structural Relaxation Reauth) ---

func (s *Server) handleGetBrain(w http.ResponseWriter, _ *http.Request, ra reqAuth, agentID string) {
	if _, ok := s.getWorkspaceAgent(ra.wsID, agentID); !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	live, _ := s.brainStore.GetLive(agentID)
	versions := s.brainStore.ListVersions(agentID)
	writeJSON(w, http.StatusOK, map[string]any{
		"current":        live,
		"versions":       versions,
		"brain_versions": versions,
	})
}

func (s *Server) handleSaveBrain(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	ag, ok := s.getWorkspaceAgent(ra.wsID, agentID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}

	var req struct {
		Persona         string                 `json:"persona"`
		Skills          []string               `json:"skills"`
		PolicyDo        []string               `json:"policy_do"`
		PolicyDont      []string               `json:"policy_dont"`
		PolicyAskFirst  []string               `json:"policy_ask_first"`
		AllowedDomains  []string               `json:"allowed_domains"`
		AutonomyLevel   manifest.AutonomyLevel `json:"autonomy_level"`
		RawText         string                 `json:"raw_text"`
		SaveAsCandidate bool                   `json:"save_as_candidate"`
		ReauthToken     string                 `json:"reauth_token"`
		Note            string                 `json:"note"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	liveBefore, _ := s.brainStore.GetLive(agentID)
	fallbackContent := brain.Content{AutonomyLevel: ag.AutonomyLevel}
	if liveBefore != nil {
		fallbackContent = liveBefore.ToContent()
	}

	var content brain.Content
	// If only raw_text is provided (Advanced Text editor direct submission), parse bidirectionally (F-203).
	if strings.TrimSpace(req.RawText) != "" &&
		strings.TrimSpace(req.Persona) == "" &&
		len(req.Skills) == 0 && len(req.PolicyDo) == 0 && len(req.PolicyDont) == 0 &&
		len(req.PolicyAskFirst) == 0 && len(req.AllowedDomains) == 0 {
		content = brain.ParseFromText(req.RawText, fallbackContent)
		if req.AutonomyLevel != "" {
			content.AutonomyLevel = req.AutonomyLevel
		}
	} else {
		autonomy := req.AutonomyLevel
		if autonomy == "" {
			autonomy = fallbackContent.AutonomyLevel
		}
		content = brain.Content{
			Persona:        req.Persona,
			Skills:         req.Skills,
			PolicyDo:       req.PolicyDo,
			PolicyDont:     req.PolicyDont,
			PolicyAskFirst: req.PolicyAskFirst,
			AllowedDomains: req.AllowedDomains,
			AutonomyLevel:  autonomy,
		}
	}

	// F-440: Strictly reject wildcards (*) and IP literals in Brain allowed_domains.
	if err := validateAllowedDomainsF440(content.AllowedDomains); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_domain", err.Error())
		return
	}

	// GP-9 save-time inspection via guard when configured (F-202: reject BOTH secrets AND PII).
	if gpStatus, gpCode, gpMsg := s.checkSaveTimeGP9(r.Context(), ra.wsID, brain.SerializeToText(content)); gpStatus != 0 {
		writeError(w, gpStatus, gpCode, gpMsg)
		return
	}

	// Check narrowed OD-164 structural relaxation before committing!
	hasReauth := false
	if liveBefore != nil && !req.SaveAsCandidate {
		relax := brain.CheckStructuralRelaxation(liveBefore.ToContent(), content, nil, nil)
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "policy_relaxation_checked",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"agent:" + agentID},
			Result:         "ok",
		})
		if relax.RequiresReauth {
			tok := extractReauthToken(r, req.ReauthToken)
			if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
				Kind:     "policy_relax",
				TargetID: agentID,
			}); err != nil {
				writeError(w, http.StatusForbidden, "reauth_required", relax.Summary)
				return
			}
			hasReauth = true
		}
	}

	newVer, relax, err := s.brainStore.Save(brain.SaveInput{
		AgentID:         agentID,
		Content:         content,
		RawText:         req.RawText,
		SaveAsCandidate: req.SaveAsCandidate,
		Note:            req.Note,
		HasReauth:       hasReauth,
	})
	if err != nil {
		if errors.Is(err, brain.ErrReauthRequired) {
			writeError(w, http.StatusForbidden, "reauth_required", relax.Summary)
			return
		}
		writeError(w, http.StatusBadRequest, "brain_save_failed", err.Error())
		return
	}

	// Atomically create a new AgentRevision referencing the new BrainVersion for uncached Hot Apply (QA-03).
	rev, updatedAgent := s.recordBrainRevision(agentID, newVer, req.SaveAsCandidate)

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "brain_version_created",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + agentID, "brain:" + newVer.ID},
		Result:         "ok",
	})
	if liveBefore != nil && liveBefore.AutonomyLevel != newVer.AutonomyLevel {
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "autonomy_level_changed",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"agent:" + agentID},
			Result:         "ok",
		})
	}

	evKind := "brain_changed"
	if relax.RequiresReauth {
		evKind = "policy_relaxed"
	}
	s.notifyRouter.Route(NotifyInput{
		WorkspaceID:  ra.wsID,
		AccountID:    ra.principal.AccountID,
		AgentID:      agentID,
		AgentName:    ag.Name,
		EventKind:    evKind,
		Body:         fmt.Sprintf("뇌 v%d 저장 완료", newVer.VersionNumber),
		TargetRef:    newVer.ID,
		SSEEventType: "brain_updated",
		Settings:     s.getUserSettings(ra.principal.AccountID),
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"version":  newVer,
		"revision": rev,
		"agent":    updatedAgent,
	})
}

func (s *Server) handleDiffBrain(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if _, ok := s.getWorkspaceAgent(ra.wsID, agentID); !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	fromRef := strings.TrimSpace(r.URL.Query().Get("from"))
	toRef := strings.TrimSpace(r.URL.Query().Get("to"))
	if fromRef == "" || toRef == "" {
		writeError(w, http.StatusBadRequest, "missing_params", "from과 to 버전을 지정해 주세요.")
		return
	}
	res, err := s.brainStore.DiffVersions(agentID, fromRef, toRef)
	if err != nil {
		if errors.Is(err, brain.ErrIntegrityMismatch) {
			_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
				EventKind:   "brain_integrity_failed",
				WorkspaceID: ra.wsID,
				ActorKind:   "platform",
				TargetRefs:  []string{"agent:" + agentID},
				Result:      "error",
			})
			writeError(w, http.StatusConflict, "brain_integrity_failed", err.Error())
			return
		}
		writeError(w, http.StatusNotFound, "version_not_found", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleRollbackBrain(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	ag, ok := s.getWorkspaceAgent(ra.wsID, agentID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	var req struct {
		VersionNumber int    `json:"version_number"`
		ReauthToken   string `json:"reauth_token"`
		RequestID     string `json:"request_id,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	// F-222 AC-222-5: Idempotency via Idempotency-Key header or request_id JSON field.
	reqID := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if reqID == "" {
		reqID = strings.TrimSpace(req.RequestID)
	}
	idemKey := ""
	if reqID != "" {
		idemKey = ra.wsID + ":" + agentID + ":rollback:" + reqID
		s.mu.RLock()
		prevVerNum, seen := s.brainSaveIdem[idemKey]
		s.mu.RUnlock()
		if seen && prevVerNum > 0 {
			if existingVer, found := s.brainStore.GetVersion(agentID, strconv.Itoa(prevVerNum)); found && existingVer != nil {
				var matchedRev AgentRevision
				for _, rv := range ag.Revisions {
					if rv.BrainVersionID == existingVer.ID || rv.BrainVersion == existingVer.VersionNumber {
						matchedRev = rv
						break
					}
				}
				writeJSON(w, http.StatusOK, map[string]any{
					"version":           existingVer,
					"revision":          matchedRev,
					"agent":             ag,
					"active_run_count":  s.countActiveAgentRuns(ra.wsID, agentID),
					"idempotent_replay": true,
				})
				return
			}
		}
	}

	targetVer, found := s.brainStore.GetVersion(agentID, fmt.Sprintf("v%d", req.VersionNumber))
	if !found {
		writeError(w, http.StatusNotFound, "version_not_found", "되돌릴 뇌 버전을 찾을 수 없어요.")
		return
	}

	// OD-41 / F-215: Check if rolling back relaxes security relative to current live version.
	hasReauth := false
	prevLiveNum := 0
	if liveBefore, ok := s.brainStore.GetLive(agentID); ok && liveBefore != nil {
		prevLiveNum = liveBefore.VersionNumber
		relax := brain.CheckStructuralRelaxation(liveBefore.ToContent(), targetVer.ToContent(), nil, nil)
		if relax.RequiresReauth {
			paramsDigest := brain.ComputeRelaxParamsDigest(targetVer.ToContent())
			tok := extractReauthToken(r, req.ReauthToken)
			if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
				Kind:         "policy_relax",
				WorkspaceID:  ra.wsID,
				TargetID:     agentID,
				ParamsDigest: paramsDigest,
			}); err != nil {
				writeJSON(w, http.StatusForbidden, map[string]any{
					"code":          "reauth_required",
					"error":         "reauth_required",
					"params_digest": paramsDigest,
					"relaxations":   relax.Findings,
					"reason":        relax.Summary,
					"message":       relax.Summary,
				})
				return
			}
			hasReauth = true
		}
	}

	authorDisplayName := s.resolveAccountDisplayName(ra.principal.AccountID, ra.principal.DisplayName)
	newVer, relax, err := s.brainStore.RollbackWithMeta(agentID, req.VersionNumber, hasReauth, ra.principal.AccountID, authorDisplayName)
	if err != nil {
		if errors.Is(err, brain.ErrReauthRequired) {
			writeError(w, http.StatusForbidden, "reauth_required", relax.Summary)
			return
		}
		writeError(w, http.StatusBadRequest, "rollback_failed", err.Error())
		return
	}

	labelMove := s.brainStore.RecordLabelMove(brain.LabelMove{
		AgentID:          agentID,
		Label:            "live",
		FromVersion:      prevLiveNum,
		ToVersion:        newVer.VersionNumber,
		ActorAccountID:   ra.principal.AccountID,
		ActorDisplayName: authorDisplayName,
		Reason:           fmt.Sprintf("v%d 되돌리기", req.VersionNumber),
	})

	if idemKey != "" {
		s.mu.Lock()
		if s.brainSaveIdem == nil {
			s.brainSaveIdem = make(map[string]int)
		}
		s.brainSaveIdem[idemKey] = newVer.VersionNumber
		s.mu.Unlock()
	}

	rev, updatedAgent := s.recordBrainRevision(agentID, newVer, false)

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "brain_reverted",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + agentID, "brain:" + newVer.ID},
		Result:         "ok",
	})
	s.notifyRouter.Route(NotifyInput{
		Ctx:          r.Context(),
		WorkspaceID:  ra.wsID,
		AccountID:    ra.principal.AccountID,
		AgentID:      agentID,
		AgentName:    ag.Name,
		EventKind:    "brain_changed",
		Body:         fmt.Sprintf("v%d 내용으로 새 뇌 v%d를 만들어 적용했어요.", req.VersionNumber, newVer.VersionNumber),
		TargetRef:    newVer.ID,
		SSEEventType: "brain_updated",
		Settings:     s.getUserSettings(ra.principal.AccountID),
	})
	s.persistState()

	writeJSON(w, http.StatusOK, map[string]any{
		"version":                 newVer,
		"revision":                rev,
		"agent":                   updatedAgent,
		"active_run_count":        s.countActiveAgentRuns(ra.wsID, agentID),
		"previous_version_number": prevLiveNum,
		"label_move":              labelMove,
	})
}

func (s *Server) recordBrainRevision(agentID string, bVer *brain.Version, saveAsCandidate bool) (AgentRevision, *Agent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ag := s.agents[agentID]
	nextRevNum := nextRevisionNumber(ag.Revisions)
	revID := newCoreID("rev")
	label := "live"
	labels := []string{"live", "latest"}
	summary := fmt.Sprintf("뇌 v%d 적용", bVer.VersionNumber)
	if saveAsCandidate {
		label = "candidate"
		labels = []string{"candidate", "latest"}
		summary = fmt.Sprintf("뇌 v%d 후보 저장", bVer.VersionNumber)
	}
	nowStr := s.clock().UTC().Format(time.RFC3339)
	rev := AgentRevision{
		ID:             revID,
		RevisionNumber: nextRevNum,
		Label:          label,
		Labels:         labels,
		BrainVersion:   bVer.VersionNumber,
		BrainVersionID: bVer.ID,
		BrainHash:      bVer.SHA256,
		ContentHash:    ComputeRevisionHash(nextRevNum, bVer.SHA256, ag.Blocks),
		Blocks:         append([]RuntimeBlock(nil), ag.Blocks...),
		CreatedAt:      nowStr,
		Summary:        summary,
	}
	for i := range ag.Revisions {
		if saveAsCandidate && ag.Revisions[i].Label == "candidate" {
			ag.Revisions[i].Label = "archived"
		}
		if !saveAsCandidate && ag.Revisions[i].Label == "live" {
			ag.Revisions[i].Label = "archived"
		}
	}
	ag.Revisions = append([]AgentRevision{rev}, ag.Revisions...)
	ag.LatestRevisionID = revID
	if saveAsCandidate {
		ag.CandidateRevisionID = revID
	} else {
		ag.LiveRevisionID = revID
		ag.LiveRevisionNumber = nextRevNum
		ag.LiveBrainVersion = bVer.VersionNumber
		ag.AutonomyLevel = bVer.AutonomyLevel
	}
	ag.UpdatedAt = nowStr
	_ = s.saveSnapshotLocked()
	cp := cloneAgent(ag)
	cp.Brain = bVer
	return rev, cp
}

// --- Chat, Natural-Language "잊어줘" Forget, Test Run, Blind A/B Compare, Emergency Stop ---

func (s *Server) handleGetChatHistory(w http.ResponseWriter, _ *http.Request, ra reqAuth, agentID string) {
	if _, ok := s.getWorkspaceAgent(ra.wsID, agentID); !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	now := s.clock().UTC()
	s.mu.RLock()
	rawMsgs := s.chatHistory[ra.wsID+":"+agentID]
	msgs := make([]ChatMessageRecord, len(rawMsgs))
	for i, m := range rawMsgs {
		msgs[i] = m
		if len(m.Attachments) > 0 {
			msgs[i].Attachments = append([]ChatAttachmentRef(nil), m.Attachments...)
		}
		if m.Role == "assistant" && m.RunID != "" {
			if rObj, ok := s.runs[m.RunID]; ok && rObj.WorkspaceID == ra.wsID {
				msgs[i].Run = cloneRun(rObj)
			}
		}
	}
	s.mu.RUnlock()
	for i := range msgs {
		msgs[i].Content = s.RenderC3Placeholders(ra.wsID, msgs[i].Content)
		// F-722 AC-722-8: Verify each attachment doc; if missing or expired, hide filename and mark expired.
		for j := range msgs[i].Attachments {
			att := &msgs[i].Attachments[j]
			doc, ok := s.knowledgeSvc.GetDocument(ra.wsID, att.DocID)
			if !ok || doc == nil || (doc.Temporary && doc.ExpiresAt != nil && !now.Before(*doc.ExpiresAt)) {
				att.Expired = true
				att.Filename = ""
			} else if doc.ExpiresAt != nil && !doc.ExpiresAt.IsZero() {
				att.ExpiresAt = doc.ExpiresAt.UTC().Format(time.RFC3339)
			}
		}
		if msgs[i].Run != nil {
			msgs[i].Run.InputText = s.RenderC3Placeholders(ra.wsID, msgs[i].Run.InputText)
			msgs[i].Run.OutputText = s.RenderC3Placeholders(ra.wsID, msgs[i].Run.OutputText)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"messages": msgs})
}

func (s *Server) handlePreviewRun(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermRunExecute) {
		return
	}
	var req struct {
		TemplateID    string                 `json:"template_id"`
		Name          string                 `json:"name"`
		Description   string                 `json:"description"`
		AutonomyLevel manifest.AutonomyLevel `json:"autonomy_level"`
		Message       string                 `json:"message"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "미리보기 에이전트"
	}
	autonomy := req.AutonomyLevel
	if autonomy == "" {
		autonomy = manifest.AutonomyL1
	}
	if !autonomy.Valid() {
		writeError(w, http.StatusBadRequest, "invalid_autonomy", "유효하지 않은 자율 수준이에요.")
		return
	}
	msg := strings.TrimSpace(req.Message)
	if msg == "" {
		msg = "안녕하세요! 어떤 일을 도와줄 수 있는지 간단히 소개해 주세요."
	}

	rawBlocks, initBrain := templateBlocksAndBrain(req.TemplateID, name, autonomy)
	normBlocks, err := NormalizeAndValidateBlocks(rawBlocks)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_assembly", err.Error())
		return
	}

	s.mu.RLock()
	ws := s.workspaces[ra.wsID]
	wsCap := manifest.AutonomyL2
	if ws != nil && ws.AutonomyCap.Valid() {
		wsCap = ws.AutonomyCap
	}
	wsConns := s.copyWorkspaceConnectionsLocked(ra.wsID)
	wsMPs := s.copyModelProvidersForWorkspaceLocked(ra.wsID)
	s.mu.RUnlock()

	previewAgentID := newCoreID("preview")
	spec := &rpc.AgentRuntimeSpec{
		AgentID:            previewAgentID,
		AgentName:          name,
		RevisionID:         "preview-r1",
		RevisionNumber:     1,
		BrainVersionID:     "preview-b1",
		BrainVersionNumber: 1,
		AutonomyLevel:      autonomy,
		WorkspaceCap:       wsCap,
		Persona:            initBrain.Persona,
		Skills:             append([]string(nil), initBrain.Skills...),
		PolicyDo:           append([]string(nil), initBrain.PolicyDo...),
		PolicyDont:         append([]string(nil), initBrain.PolicyDont...),
		PolicyAskFirst:     append([]string(nil), initBrain.PolicyAskFirst...),
		AllowedDomains:     append([]string(nil), initBrain.AllowedDomains...),
		Blocks:             blocksToRPC(ra.wsID, previewAgentID, normBlocks, s.marketSvc, wsConns, wsMPs, s.clock().UTC()),
	}

	startTime := s.clock().UTC()
	var trigResp *rpc.TriggerRunResp
	if s.engineClient != nil {
		trigResp, err = s.callEngineTrigger(r.Context(), rpc.TriggerRunReq{
			WorkspaceID:    ra.wsID,
			AgentID:        previewAgentID,
			RevisionID:     spec.RevisionID,
			TriggerKind:    "user_request",
			InputText:      msg,
			Provenance:     manifest.ProvenanceOwner,
			IsTestRun:      true, // ALWAYS dry-run (OD-43)
			ActorAccountID: ra.principal.AccountID,
			AgentSnapshot:  spec,
		})
		if err != nil {
			s.writeEngineError(w, err, "engine_error")
			return
		}
	} else {
		trigResp = s.runLocalFallback(r.Context(), ra.wsID, spec, msg, true)
	}

	endTime := s.clock().UTC()
	tempAgent := &Agent{
		ID:                 previewAgentID,
		WorkspaceID:        ra.wsID,
		Name:               name,
		Description:        strings.TrimSpace(req.Description),
		LiveRevisionID:     spec.RevisionID,
		LiveRevisionNumber: 1,
		LiveBrainVersion:   1,
	}
	runObj := mapTriggerRespToRun(ra.wsID, tempAgent, msg, true, startTime, endTime, trigResp)
	writeJSON(w, http.StatusOK, map[string]any{
		"reply":       runObj.OutputText,
		"output_text": runObj.OutputText,
		"run":         runObj,
	})
}

func (s *Server) handleChat(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermRunExecute) {
		return
	}
	ag, ok := s.getWorkspaceAgent(ra.wsID, agentID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	var req struct {
		Message              string   `json:"message"`
		IsTestRun            bool     `json:"is_test_run"`
		ConversationID       string   `json:"conversation_id"`
		RequestID            string   `json:"request_id"`
		RevisionID           string   `json:"revision_id"`
		AttachmentIDs        []string `json:"attachment_ids,omitempty"`
		ChainDepth           int      `json:"chain_depth"`
		DelegatedFromAgentID string   `json:"delegated_from_agent_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	msg := strings.TrimSpace(req.Message)
	if msg == "" {
		writeError(w, http.StatusBadRequest, "empty_message", "메시지를 입력해 주세요.")
		return
	}
	requestID := strings.TrimSpace(req.RequestID)
	if requestID == "" {
		requestID = strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	}
	convID := strings.TrimSpace(req.ConversationID)
	if convID == "" {
		convID = "default"
	}

	// F-722 / F-901: Validate chat attachment IDs and touch temporary attachments (+24h from last use).
	var attachments []ChatAttachmentRef
	for _, rawAttID := range req.AttachmentIDs {
		docID := strings.TrimSpace(rawAttID)
		if docID == "" {
			continue
		}
		doc, found := s.knowledgeSvc.GetDocument(ra.wsID, docID)
		if !found || doc == nil {
			writeError(w, http.StatusNotFound, "attachment_not_found", "첨부한 자료를 찾을 수 없어요.")
			return
		}
		if doc.Temporary {
			if touched, tErr := s.knowledgeSvc.TouchTempAttachment(ra.wsID, docID); tErr == nil && touched != nil {
				doc = touched
			}
		}
		expStr := ""
		if doc.ExpiresAt != nil && !doc.ExpiresAt.IsZero() {
			expStr = doc.ExpiresAt.UTC().Format(time.RFC3339)
		}
		attachments = append(attachments, ChatAttachmentRef{
			DocID:     doc.ID,
			Filename:  doc.Filename,
			Temporary: doc.Temporary,
			ExpiresAt: expStr,
		})
	}

	// F-301: Serialize Runs within the same conversation so concurrent turns never race.
	convMu := s.acquireConversationLock(ra.wsID, agentID, convID)
	convMu.Lock()
	defer convMu.Unlock()

	// F-305: Route EVERY user_request through the centralized Trigger Intake Gate (D-44 logging,
	// pause/OD-95 test-run check, idempotency dedupe, chain depth, rate limit, quota, fresh revision & integrity).
	intakeDec := s.EvaluateTriggerIntake(r.Context(), IntakeRequest{
		WorkspaceID:          ra.wsID,
		AgentID:              agentID,
		TriggerKind:          "user_request",
		IntakeKey:            requestID,
		Provenance:           manifest.ProvenanceOwner,
		IsTestRun:            req.IsTestRun,
		ChainDepth:           req.ChainDepth,
		RequestedRevisionID:  strings.TrimSpace(req.RevisionID),
		DelegatedFromAgentID: strings.TrimSpace(req.DelegatedFromAgentID),
		InputText:            msg,
		ActorAccountID:       ra.principal.AccountID,
		ConversationID:       convID,
	})
	if !intakeDec.Accepted {
		writeError(w, intakeDec.HTTPStatus, intakeDec.ErrorCode, intakeRejectionMessageKo(intakeDec.ErrorCode, intakeDec.Reason))
		return
	}
	if intakeDec.ExistingRunID != "" {
		// F-301 AC-301-2: Idempotent duplicate request_id returns the exact prior Run without re-executing!
		s.mu.RLock()
		existingRun := s.runs[intakeDec.ExistingRunID]
		var runCopy *Run
		var apprCopy *Approval
		if existingRun != nil && existingRun.WorkspaceID == ra.wsID {
			runCopy = cloneRun(existingRun)
			if runCopy.PendingApprovalID != "" {
				if a := s.approvals[runCopy.PendingApprovalID]; a != nil && a.WorkspaceID == ra.wsID {
					apprCopy = cloneApproval(a)
				}
			}
		}
		s.mu.RUnlock()
		if runCopy != nil {
			respMap := map[string]any{
				"reply":             runCopy.OutputText,
				"output_text":       runCopy.OutputText,
				"run":               runCopy,
				"idempotent_replay": true,
			}
			if apprCopy != nil {
				respMap["pending_approval"] = apprCopy
			}
			writeJSON(w, http.StatusOK, respMap)
			return
		}
	}

	// 1. Handle F-913 natural-language "잊어줘" / "forget" with mandatory 2-step confirmation card (ZERO immediate deletes!).
	if knowledge.IsForgetRequest(msg) {
		nowStr := s.clock().UTC().Format(time.RFC3339)
		card, err := s.createForgetCardForChat(r.Context(), ra, ag, convID, msg, req.IsTestRun)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "forget_failed", err.Error())
			return
		}
		trigLabel := "직접 대화"
		prefix := ""
		if req.IsTestRun {
			trigLabel = "시험 실행"
			prefix = "[시험 실행] "
		}
		var reply string
		if card.RedirectToMemoryScreen {
			reply = fmt.Sprintf("%s일치하는 항목이 %d건으로 많아요. 기억과 자료 관리 화면에서 항목을 확인한 뒤 한꺼번에 지워 주세요. %s", prefix, card.TotalMatched, knowledge.RetainedAuditNoticeKo)
		} else if card.TotalMatched == 0 {
			reply = fmt.Sprintf("%s지울 만한 기억이나 자료, 대화 내용을 찾지 못했어요. 기억과 자료 화면에서 직접 확인해 보세요. %s", prefix, knowledge.RetainedAuditNoticeKo)
		} else {
			reply = fmt.Sprintf("%s지울 후보 %d건(기억 %d · 자료 %d · 대화 %d)을 찾았어요. 아래 확인 카드에서 지울 항목을 고르고 확정해 주세요. 아직 아무것도 지워지지 않았어요.",
				prefix, card.TotalMatched, len(card.Memories), len(card.Documents), len(card.Messages))
		}
		run := &Run{
			ID:             newCoreID("run"),
			WorkspaceID:    ra.wsID,
			AgentID:        agentID,
			AgentName:      ag.Name,
			TriggerLabel:   trigLabel,
			InputText:      msg,
			OutputText:     reply,
			Status:         "completed",
			OverallStatus:  "completed",
			IsTestRun:      req.IsTestRun,
			RevisionID:     ag.LiveRevisionID,
			RevisionNumber: ag.LiveRevisionNumber,
			BrainVersion:   ag.LiveBrainVersion,
			DurationMs:     10,
			StartedAt:      nowStr,
			FinishedAt:     nowStr,
			Steps: []RunStep{
				{Stage: "trigger", Title: "시작", Status: "completed", Summary: "기억 삭제 요청 접수"},
				{Stage: "respond", Title: "답하기", Status: "completed", GuardVerdict: "allow", Summary: fmt.Sprintf("삭제 확인 카드 생성 (후보 %d건 · 즉시 삭제 0건)", card.TotalMatched)},
			},
			ForgetCard: card,
		}
		s.bindIntakeRunID(intakeDec.Record.ID, run.ID)
		s.recordRequestIDMapping(ra.wsID, agentID, requestID, run.ID)
		userMsgRec, asstMsgRec := s.recordRunAndChatDetailed(ra.wsID, agentID, convID, msg, reply, run, req.IsTestRun, false, attachments)
		writeJSON(w, http.StatusOK, map[string]any{
			"reply":             reply,
			"output_text":       reply,
			"run":               run,
			"forget_card":       card,
			"user_message":      userMsgRec,
			"assistant_message": asstMsgRec,
		})
		return
	}

	// 2. Use fresh uncached AgentRuntimeSpec verified by Trigger Intake Gate (QA-03, F-204, F-305).
	spec := intakeDec.Spec
	startTime := s.clock().UTC()

	var trigResp *rpc.TriggerRunResp
	if s.engineClient != nil {
		var err error
		trigResp, err = s.callEngineTrigger(r.Context(), rpc.TriggerRunReq{
			WorkspaceID:    ra.wsID,
			AgentID:        agentID,
			RevisionID:     spec.RevisionID,
			ConversationID: convID,
			RequestID:      requestID,
			ChainDepth:     req.ChainDepth,
			TriggerKind:    "user_request",
			InputText:      msg,
			Provenance:     manifest.ProvenanceOwner,
			IsTestRun:      req.IsTestRun,
			ActorAccountID: ra.principal.AccountID,
			AgentSnapshot:  spec,
		})
		if err != nil {
			s.writeEngineError(w, err, "engine_error")
			return
		}
	} else {
		trigResp = s.runLocalFallback(r.Context(), ra.wsID, spec, msg, req.IsTestRun)
	}

	endTime := s.clock().UTC()

	// F-722 / CP-35 / QA-12 / OD-134: Prefer GP-1 SanitizedInput from engine, then enforce GP-8 static redaction
	// before persisting user message in run record or chat history so raw D-C4 secrets/PII NEVER remain!
	safeChatMsg := msg
	safeMemMsg := msg
	inputMasked := false
	if trigResp != nil && strings.TrimSpace(trigResp.SanitizedInput) != "" && trigResp.SanitizedInput != msg {
		safeChatMsg = trigResp.SanitizedInput
		safeMemMsg = trigResp.SanitizedInput
		inputMasked = true
	}
	allowAutoMem := true
	if s.guardClient != nil {
		if sanitized, allowed, gErr := s.sanitizeForMemoryGP8(r.Context(), ra.wsID, agentID, safeChatMsg); gErr != nil {
			allowAutoMem = false
		} else if !allowed {
			allowAutoMem = false
			inputMasked = true
			if sanitized != "" {
				safeChatMsg = sanitized
			} else {
				safeChatMsg = "[민감정보가 가려진 요청]"
			}
		} else if sanitized != "" {
			if sanitized != safeChatMsg {
				inputMasked = true
			}
			safeChatMsg = sanitized
			safeMemMsg = sanitized
		}
	}

	runObj := mapTriggerRespToRun(ra.wsID, ag, safeChatMsg, req.IsTestRun, startTime, endTime, trigResp)
	if spec != nil {
		if spec.RevisionNumber > 0 {
			runObj.RevisionNumber = spec.RevisionNumber
		}
		if spec.BrainVersionNumber > 0 {
			runObj.BrainVersion = spec.BrainVersionNumber
		}
	}
	s.bindIntakeRunID(intakeDec.Record.ID, runObj.ID)
	s.recordRequestIDMapping(ra.wsID, agentID, requestID, runObj.ID)

	// Record any pending approval created by the Run (NEVER on test runs per F-322!).
	var storedAppr *Approval
	if !req.IsTestRun && trigResp.PendingApproval != nil {
		storedAppr = approvalFromPendingRPC(ra.wsID, runObj.ID, agentID, ag.Name, trigResp.PendingApproval, s.clock().UTC())
		runObj.PendingApprovalID = storedAppr.ID

		s.mu.Lock()
		s.approvals[storedAppr.ID] = storedAppr
		s.mu.Unlock()

		s.notifyRouter.Route(NotifyInput{
			WorkspaceID:     ra.wsID,
			AccountID:       ra.principal.AccountID,
			AgentID:         agentID,
			AgentName:       ag.Name,
			EventKind:       "approval_request",
			Title:           fmt.Sprintf("%s · 승인 요청", ag.Name),
			Body:            fmt.Sprintf("%s 실행 전 확인이 필요해요.", storedAppr.ActionName),
			TargetRef:       storedAppr.ID,
			ApprovalID:      storedAppr.ID,
			RunID:           runObj.ID,
			SSEEventType:    "approval_created",
			RespondChannels: s.agentRespondChannels(ra.wsID, agentID),
			Settings:        s.getUserSettings(ra.principal.AccountID),
		})
	}

	// F-906/F-907: Commit structured memory candidates BEFORE recording Run so SavedMemoryCount/Notice are included!
	if !req.IsTestRun && runObj.Status == "completed" {
		userFallback := ""
		if allowAutoMem {
			userFallback = safeMemMsg
		}
		_ = s.commitRunMemoryCandidates(r.Context(), ra.wsID, ag, runObj, trigResp, userFallback)
	}

	userMsgRec, asstMsgRec := s.recordRunAndChatDetailed(ra.wsID, agentID, convID, safeChatMsg, runObj.OutputText, runObj, req.IsTestRun, inputMasked, attachments)

	// F-911: Build or roll over encrypted conversation summary on completed normal runs.
	if !req.IsTestRun && runObj.Status == "completed" {
		_, _ = s.maybeBuildConversationSummary(r.Context(), ra.wsID, agentID, convID)
	}

	// CP-12 Usage Metering & threshold notifications (80%/100%)
	qVerdict, _, _ := s.usageMeter.RecordEvent(UsageEvent{
		EventID:     "run:" + runObj.ID,
		WorkspaceID: ra.wsID,
		AgentID:     agentID,
		Metric:      "run_count",
		Delta:       1,
		IsTestRun:   req.IsTestRun,
		OccurredAt:  endTime,
	})
	if tokens := int64(trigResp.PromptTokens + trigResp.OutputTokens); tokens > 0 {
		_, _, _ = s.usageMeter.RecordEvent(UsageEvent{
			EventID:     "tokens:" + runObj.ID,
			WorkspaceID: ra.wsID,
			AgentID:     agentID,
			Metric:      "model_token_count",
			Delta:       tokens,
			IsTestRun:   req.IsTestRun,
			OccurredAt:  endTime,
		})
	}
	// F-670: Track numeric-only completed plugin runs for rating eligibility (non-test runs only).
	if !req.IsTestRun && runObj.Status == "completed" && len(trigResp.UsedPluginIDs) > 0 {
		for _, pid := range trigResp.UsedPluginIDs {
			s.usageMeter.RecordPluginRun(ra.wsID, ra.principal.AccountID, pid, "")
		}
	}
	if !req.IsTestRun {
		if qVerdict.ThresholdHit == "80_pct" {
			s.notifyRouter.Route(NotifyInput{
				WorkspaceID: ra.wsID,
				AccountID:   ra.principal.AccountID,
				EventKind:   "quota_near_limit",
				TargetRef:   "quota-80",
				Settings:    s.getUserSettings(ra.principal.AccountID),
			})
		} else if qVerdict.ThresholdHit == "100_pct" {
			_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
				EventKind:   "usage_limit_reached",
				WorkspaceID: ra.wsID,
				ActorKind:   "platform",
				Result:      "ok",
			})
			s.notifyRouter.Route(NotifyInput{
				WorkspaceID: ra.wsID,
				AccountID:   ra.principal.AccountID,
				EventKind:   "limit_reached_stopped",
				TargetRef:   "quota-100",
				Settings:    s.getUserSettings(ra.principal.AccountID),
			})
		}
		if runObj.TerminationReason == "사이트가 막음" {
			s.notifyRouter.Route(NotifyInput{
				WorkspaceID:     ra.wsID,
				AccountID:       ra.principal.AccountID,
				AgentID:         agentID,
				AgentName:       ag.Name,
				EventKind:       "site_blocked_run_ended",
				TargetRef:       runObj.ID,
				RunID:           runObj.ID,
				RespondChannels: s.agentRespondChannels(ra.wsID, agentID),
				Settings:        s.getUserSettings(ra.principal.AccountID),
			})
		}
	}
	// Persist updated usage counters, notifications, and auto-remembered memories cleanly.
	s.persistState()

	s.notifyRouter.PublishSSE("run_updated", ra.wsID, "", map[string]any{
		"run_id":   runObj.ID,
		"agent_id": agentID,
		"status":   runObj.Status,
	})

	respMap := map[string]any{
		"reply":             runObj.OutputText,
		"output_text":       runObj.OutputText,
		"run":               runObj,
		"user_message":      userMsgRec,
		"assistant_message": asstMsgRec,
		"sanitized_input":   safeChatMsg,
		"input_masked":      inputMasked,
	}
	if storedAppr != nil {
		respMap["pending_approval"] = storedAppr
	}
	writeJSON(w, http.StatusOK, respMap)
}

func (s *Server) handleCompare(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermRunExecute) {
		return
	}
	ag, ok := s.getWorkspaceAgent(ra.wsID, agentID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	var req struct {
		InputText   string `json:"input_text"`
		RevisionAID string `json:"revision_a_id"`
		RevisionBID string `json:"revision_b_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	inputText := strings.TrimSpace(req.InputText)
	if inputText == "" {
		writeError(w, http.StatusBadRequest, "empty_input", "비교할 시험 입력을 적어 주세요.")
		return
	}

	revAID := resolveRevisionAlias(ag, req.RevisionAID, ag.LiveRevisionID)
	revBID := resolveRevisionAlias(ag, req.RevisionBID, ag.CandidateRevisionID)
	if revBID == "" {
		revBID = ag.LiveRevisionID
	}

	specA, errA := s.buildRuntimeSpec(r.Context(), ra.wsID, ag, revAID, inputText)
	if errA != nil {
		writeError(w, http.StatusConflict, "brain_integrity_failed", "에이전트 뇌 무결성 검증에 실패해 비교를 실행할 수 없어요.")
		return
	}
	specB, errB := s.buildRuntimeSpec(r.Context(), ra.wsID, ag, revBID, inputText)
	if errB != nil {
		writeError(w, http.StatusConflict, "brain_integrity_failed", "에이전트 뇌 무결성 검증에 실패해 비교를 실행할 수 없어요.")
		return
	}

	runOne := func(spec *rpc.AgentRuntimeSpec) (*rpc.TriggerRunResp, error) {
		if s.engineClient != nil {
			resp, err := s.callEngineTrigger(r.Context(), rpc.TriggerRunReq{
				WorkspaceID:    ra.wsID,
				AgentID:        agentID,
				RevisionID:     spec.RevisionID,
				TriggerKind:    "user_request",
				InputText:      inputText,
				Provenance:     manifest.ProvenanceOwner,
				IsTestRun:      true, // ALWAYS dry-run (F-151, OD-43)
				ActorAccountID: ra.principal.AccountID,
				AgentSnapshot:  spec,
			})
			if err != nil {
				// Fail closed when engine is configured: never silently fall back to unguarded local path!
				return nil, err
			}
			if resp == nil {
				return nil, errors.New("engine returned empty response")
			}
			return resp, nil
		}
		return s.runLocalFallback(r.Context(), ra.wsID, spec, inputText, true), nil
	}

	resA, err := runOne(specA)
	if err != nil {
		s.writeEngineError(w, err, "engine_compare_failed")
		return
	}
	resB, err := runOne(specB)
	if err != nil {
		s.writeEngineError(w, err, "engine_compare_failed")
		return
	}

	metrics1 := CompareSideMetrics{
		RevisionID:    specA.RevisionID,
		RevisionLabel: fmt.Sprintf("r%d (v%d)", specA.RevisionNumber, specA.BrainVersionNumber),
		LatencyMs:     max(1, resA.LatencyMs),
		Tokens:        resA.PromptTokens + resA.OutputTokens,
		GuardVerdict:  guardSummaryLabel(resA.GuardBlocks),
	}
	metrics2 := CompareSideMetrics{
		RevisionID:    specB.RevisionID,
		RevisionLabel: fmt.Sprintf("r%d (v%d)", specB.RevisionNumber, specB.BrainVersionNumber),
		LatencyMs:     max(1, resB.LatencyMs),
		Tokens:        resB.PromptTokens + resB.OutputTokens,
		GuardVerdict:  guardSummaryLabel(resB.GuardBlocks),
	}

	// OD-75: Crypto-random blind left/right slot assignment!
	outA, outB := resA.ResponseText, resB.ResponseText
	hiddenA, hiddenB := metrics1, metrics2
	if randomCoinFlip() {
		outA, outB = resB.ResponseText, resA.ResponseText
		hiddenA, hiddenB = metrics2, metrics1
	}

	batchID := newCoreID("cmp")
	batch := &storedCompareBatch{
		WorkspaceID: ra.wsID,
		AgentID:     agentID,
		BatchID:     batchID,
		InputText:   inputText,
		OutputA:     outA,
		OutputB:     outB,
		Revealed:    false,
		HiddenA:     hiddenA,
		HiddenB:     hiddenB,
		CreatedAt:   s.clock().UTC(),
	}

	s.mu.Lock()
	s.compareBatches[batchID] = batch
	s.mu.Unlock()

	// OD-75: PublicView strictly excludes revision IDs, latency, tokens, and guard counts while unrevealed.
	writeJSON(w, http.StatusOK, batch.PublicView())
}

func (s *Server) handlePickCompareWinner(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID, batchID string) {
	if !s.checkPermission(w, r, ra, PermRunExecute) {
		return
	}
	var req struct {
		Winner string `json:"winner"` // "A" | "B"
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	winner := strings.ToUpper(strings.TrimSpace(req.Winner))
	if winner != "A" && winner != "B" {
		writeError(w, http.StatusBadRequest, "invalid_winner", "winner는 A 또는 B여야 해요.")
		return
	}

	s.mu.Lock()
	batch, ok := s.compareBatches[batchID]
	if !ok || batch.WorkspaceID != ra.wsID || batch.AgentID != agentID {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "비교 결과를 찾을 수 없어요.")
		return
	}
	batch.Winner = winner
	batch.Revealed = true
	pub := batch.PublicView()
	s.mu.Unlock()

	s.notifyRouter.Route(NotifyInput{
		WorkspaceID: ra.wsID,
		AccountID:   ra.principal.AccountID,
		AgentID:     agentID,
		EventKind:   "combination_comparison_done",
		TargetRef:   batchID,
		Settings:    s.getUserSettings(ra.principal.AccountID),
	})

	writeJSON(w, http.StatusOK, pub)
}

func (s *Server) handleEmergencyStop(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermRunExecute) {
		return
	}
	s.mu.Lock()
	ag, ok := s.agents[agentID]
	if !ok || ag.WorkspaceID != ra.wsID || ag.State == "deleting" {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	ag.State = "stopped"
	ag.UpdatedAt = s.clock().UTC().Format(time.RFC3339)
	agentName := ag.Name
	for _, appr := range s.approvals {
		if appr.WorkspaceID == ra.wsID && appr.AgentID == agentID && appr.Status == "pending" {
			appr.Status = "cancelled"
			appr.DecidedAt = ag.UpdatedAt
		}
	}
	cp := cloneAgent(ag)
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	stoppedRuns := 0
	if s.engineClient != nil {
		if resp, err := s.callEngineEmergencyStop(r.Context(), rpc.EmergencyStopReq{
			WorkspaceID: ra.wsID,
			AgentID:     agentID,
			Reason:      "user_emergency_stop",
		}); err == nil && resp != nil {
			stoppedRuns = resp.StoppedRuns
		}
	}

	// N-12: emergency_stop is a fanout_scoped audit event written to both platform and workspace chains!
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:       "emergency_stop",
		ChainScope:      audit.ScopeScoped,
		WorkspaceID:     ra.wsID,
		IncludePlatform: true,
		ActorKind:       "person",
		ActorAccountID:  ra.principal.AccountID,
		TargetRefs:      []string{"agent:" + agentID},
		Result:          "ok",
	})

	s.notifyRouter.Route(NotifyInput{
		WorkspaceID: ra.wsID,
		AccountID:   ra.principal.AccountID,
		AgentID:     agentID,
		AgentName:   agentName,
		EventKind:   "agent_stopped_security_incident",
		Title:       fmt.Sprintf("\"%s\" 비상 정지 완료", agentName),
		Body:        "진행 중이던 실행을 즉시 멈추고 에이전트를 정지했어요.",
		TargetRef:   agentID,
		Settings:    s.getUserSettings(ra.principal.AccountID),
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"stopped":      true,
		"stopped_runs": stoppedRuns,
		"agent":        cp,
	})
}

// --- Runs & Approvals ---

func (s *Server) handleListRuns(w http.ResponseWriter, _ *http.Request, ra reqAuth) {
	s.mu.RLock()
	out := make([]*Run, 0)
	for _, r := range s.runs {
		if r.WorkspaceID == ra.wsID {
			out = append(out, cloneRun(r))
		}
	}
	s.mu.RUnlock()
	for _, r := range out {
		r.InputText = s.RenderC3Placeholders(ra.wsID, r.InputText)
		r.OutputText = s.RenderC3Placeholders(ra.wsID, r.OutputText)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StartedAt > out[j].StartedAt })
	writeJSON(w, http.StatusOK, map[string]any{"runs": out})
}

func (s *Server) handleGetRun(w http.ResponseWriter, _ *http.Request, ra reqAuth, runID string) {
	s.mu.RLock()
	runObj, ok := s.runs[runID]
	var cp *Run
	if ok && runObj.WorkspaceID == ra.wsID {
		cp = cloneRun(runObj)
	}
	s.mu.RUnlock()
	if cp == nil {
		writeError(w, http.StatusNotFound, "not_found", "실행 기록을 찾을 수 없어요.")
		return
	}
	cp.InputText = s.RenderC3Placeholders(ra.wsID, cp.InputText)
	cp.OutputText = s.RenderC3Placeholders(ra.wsID, cp.OutputText)
	writeJSON(w, http.StatusOK, cp)
}

func (s *Server) handleListApprovals(w http.ResponseWriter, _ *http.Request, ra reqAuth) {
	s.mu.RLock()
	out := make([]*Approval, 0)
	for _, a := range s.approvals {
		if a.WorkspaceID == ra.wsID {
			out = append(out, cloneApproval(a))
		}
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	writeJSON(w, http.StatusOK, map[string]any{"approvals": out})
}

func (s *Server) handleDecideApproval(w http.ResponseWriter, r *http.Request, ra reqAuth, apprID string) {
	if !s.checkPermission(w, r, ra, PermRunExecute) {
		return
	}
	var req struct {
		Decision          string `json:"decision"`
		Scope             string `json:"scope"`
		ReauthToken       string `json:"reauth_token"`
		EditedText        string `json:"edited_text"`
		SiteGrantTTLHours int    `json:"site_grant_ttl_hours"`
		DurationDays      int    `json:"duration_days"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	req.Decision = strings.ToLower(strings.TrimSpace(req.Decision))
	switch req.Decision {
	case "approve", "reject", "mask_and_send", "cancel", "edit":
	default:
		writeError(w, http.StatusBadRequest, "invalid_decision", "지원하지 않는 승인 결정이에요.")
		return
	}
	if req.Scope == "" {
		req.Scope = "once"
	}
	if req.SiteGrantTTLHours < 0 || req.DurationDays < 0 {
		writeError(w, http.StatusBadRequest, "invalid_site_grant_ttl", "기한 있는 사이트 허락 기간은 0보다 커야 해요.")
		return
	}
	var siteGrantTTLSecs int64
	if req.SiteGrantTTLHours > 0 {
		siteGrantTTLSecs = int64(req.SiteGrantTTLHours) * 3600
	} else if req.DurationDays > 0 {
		siteGrantTTLSecs = int64(req.DurationDays) * 86400
	}
	const maxSiteGrantTTLSecs = int64(7 * 24 * 3600) // F-313 AC-313-8: 7-day hard cap
	if req.Scope == "site_until" && siteGrantTTLSecs > maxSiteGrantTTLSecs {
		writeError(w, http.StatusBadRequest, "invalid_site_grant_ttl", "기한 있는 사이트 허락은 최대 7일까지만 설정할 수 있어요.")
		return
	}

	s.mu.RLock()
	appr, ok := s.approvals[apprID]
	var apprCopy *Approval
	if ok && appr.WorkspaceID == ra.wsID {
		apprCopy = cloneApproval(appr)
	}
	s.mu.RUnlock()

	if apprCopy == nil {
		writeError(w, http.StatusNotFound, "not_found", "승인 요청을 찾을 수 없어요.")
		return
	}
	if apprCopy.Status != "pending" {
		writeError(w, http.StatusConflict, "already_decided", "이미 처리된 승인 요청이에요.")
		return
	}
	if apprCopy.ExpiresAt != "" {
		if exp, err := time.Parse(time.RFC3339, apprCopy.ExpiresAt); err == nil && !s.clock().UTC().Before(exp) {
			s.mu.Lock()
			if cur := s.approvals[apprID]; cur != nil && cur.Status == "pending" {
				cur.Status = "expired"
				cur.DecidedAt = s.clock().UTC().Format(time.RFC3339)
				_ = s.saveSnapshotLocked()
			}
			s.mu.Unlock()
			writeError(w, http.StatusConflict, "approval_expired", "승인 대기 시간이 지나 자동으로 만료되었어요 (F-314).")
			return
		}
	}

	// D-93: Always-approve actions only permit scope == "once"!
	if apprCopy.AlwaysApproveRequired && req.Decision == "approve" && req.Scope != "once" {
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "approval_scope_rejected",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"approval:" + apprID},
			RunID:          apprCopy.RunID,
			Result:         "denied",
		})
		writeError(w, http.StatusBadRequest, "scope_not_allowed", "매번 확인이 필요한 행동은 '이번 한 번만'만 고를 수 있어요.")
		return
	}

	// OD-45 / F-805: Persistent grant scopes require re-auth!
	if req.Decision == "approve" && (req.Scope == "site_until" || req.Scope == "always") {
		tok := extractReauthToken(r, req.ReauthToken)
		if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
			Kind:     "site_grant",
			TargetID: apprID,
		}); err != nil {
			writeError(w, http.StatusForbidden, "reauth_required", "기한 있는 사이트 허락이나 반복 허용에는 본인 재확인이 필요해요.")
			return
		}
	}

	// Resume on engine if connected (attaching fresh live policy snapshot for OD-129 / F-313 wakeup comparison).
	var resumeResp *rpc.TriggerRunResp
	if s.engineClient != nil && apprCopy.RunID != "" {
		var err error
		resumeResp, err = s.callEngineResume(r.Context(), rpc.ResumeRunReq{
			WorkspaceID:      ra.wsID,
			RunID:            apprCopy.RunID,
			ApprovalID:       apprID,
			Decision:         req.Decision,
			Scope:            req.Scope,
			EditedText:       req.EditedText,
			SiteGrantTTLSecs: siteGrantTTLSecs,
			LivePolicy:       s.buildLivePolicySnapshot(ra.wsID, apprCopy.AgentID),
		})
		if err != nil {
			s.writeEngineError(w, err, "engine_resume_failed")
			return
		}
	}

	nextStatus := "rejected"
	switch req.Decision {
	case "approve":
		nextStatus = "approved"
	case "mask_and_send":
		nextStatus = "masked_and_sent"
	case "edit":
		if apprCopy.Kind == "guard_block" || apprCopy.Kind == "guard_block_choice" {
			nextStatus = "edited"
		} else {
			nextStatus = "approved_edited"
		}
	case "cancel":
		nextStatus = "cancelled"
	}

	now := s.clock().UTC()
	nowStr := now.Format(time.RFC3339)

	// Sync decision status with engine outcome (prior_approval_status e.g. closed_used, expired, still-blocked, or chained approval).
	var nextAppr *Approval
	sameCardStillBlocked := false
	if resumeResp != nil {
		if strings.TrimSpace(resumeResp.PriorApprovalStatus) != "" {
			nextStatus = strings.TrimSpace(resumeResp.PriorApprovalStatus)
		}
		if resumeResp.Status == "expired" {
			nextStatus = "expired"
		} else if resumeResp.Status == "blocked" && resumeResp.PendingApproval != nil && resumeResp.PendingApproval.ApprovalID == apprID {
			sameCardStillBlocked = true
			nextStatus = "pending"
		} else if resumeResp.PendingApproval != nil {
			nextAppr = approvalFromPendingRPC(ra.wsID, apprCopy.RunID, apprCopy.AgentID, apprCopy.AgentName, resumeResp.PendingApproval, now)
		}
	}

	var curRunCopy *Run
	s.mu.Lock()
	if cur := s.approvals[apprID]; cur != nil {
		cur.Status = nextStatus
		if sameCardStillBlocked && resumeResp != nil && resumeResp.PendingApproval != nil {
			pa := resumeResp.PendingApproval
			if pa.MaskedPreview != "" {
				cur.MaskedPreview = pa.MaskedPreview
			}
			if pa.GuardRule != "" {
				cur.GuardRule = pa.GuardRule
			}
			if pa.Reason != "" {
				cur.Reason = pa.Reason
			}
		} else {
			cur.DecidedScope = req.Scope
			cur.DecidedAt = nowStr
		}
		apprCopy = cloneApproval(cur)
	}
	if nextAppr != nil {
		s.approvals[nextAppr.ID] = nextAppr
	}
	if curRun := s.runs[apprCopy.RunID]; curRun != nil {
		if resumeResp != nil {
			curRun.Status = resumeResp.Status
			curRun.OutputText = resumeResp.ResponseText
			curRun.Steps = mapRPCSteps(resumeResp.Steps)
			if nextAppr != nil {
				curRun.PendingApprovalID = nextAppr.ID
			} else if sameCardStillBlocked {
				curRun.PendingApprovalID = apprID
			} else {
				curRun.PendingApprovalID = ""
			}
		} else if req.Decision == "approve" || req.Decision == "mask_and_send" || req.Decision == "edit" {
			curRun.Status = "completed"
			if req.Decision == "edit" {
				curRun.OutputText = "수정한 내용으로 작업을 안전하게 완료했어요."
			} else {
				curRun.OutputText = "승인된 작업을 안전하게 완료했어요."
			}
			curRun.PendingApprovalID = ""
		} else {
			curRun.Status = "cancelled"
			curRun.OutputText = "사용자 결정으로 작업을 취소했어요."
			curRun.PendingApprovalID = ""
		}
		curRun.FinishedAt = nowStr
		curRunCopy = cloneRun(curRun)

		if ag := s.agents[apprCopy.AgentID]; ag != nil {
			ag.LastRunStatus = curRun.Status
			ag.LastRunAt = nowStr
		}

		// Append resumed non-empty assistant OutputText to persistent chatHistory.
		if strings.TrimSpace(curRun.OutputText) != "" {
			chatKey := ra.wsID + ":" + apprCopy.AgentID
			hist := s.chatHistory[chatKey]
			dup := false
			if n := len(hist); n > 0 {
				last := hist[n-1]
				if last.Role == "assistant" && last.RunID == curRun.ID && last.Content == curRun.OutputText {
					dup = true
				}
			}
			if !dup {
				hist = append(hist, ChatMessageRecord{
					ID:         newCoreID("msg"),
					Role:       "assistant",
					Content:    curRun.OutputText,
					Provenance: manifest.ProvenanceModel,
					Timestamp:  nowStr,
					RunID:      curRun.ID,
					IsTestRun:  curRun.IsTestRun,
				})
				if len(hist) > 200 {
					hist = hist[len(hist)-200:]
				}
				s.chatHistory[chatKey] = hist
			}
		}
	}
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	// F-313 MUST NOT 7: Never persist durable grants (Brain PolicyDo or site_grant audit) for test runs!
	isTestRun := curRunCopy != nil && curRunCopy.IsTestRun
	if !isTestRun && curRunCopy != nil && curRunCopy.Status == "completed" && resumeResp != nil {
		if agObj, okAg := s.getWorkspaceAgent(ra.wsID, apprCopy.AgentID); okAg && agObj != nil {
			if saved := s.commitRunMemoryCandidates(r.Context(), ra.wsID, agObj, curRunCopy, resumeResp, ""); saved > 0 {
				s.mu.Lock()
				if curRun := s.runs[curRunCopy.ID]; curRun != nil {
					curRun.SavedMemoryCount = curRunCopy.SavedMemoryCount
					curRun.SavedMemoryNotice = curRunCopy.SavedMemoryNotice
				}
				_ = s.saveSnapshotLocked()
				s.mu.Unlock()
			}
		}
	}
	if !isTestRun && req.Decision == "approve" && req.Scope == "always" && !apprCopy.AlwaysApproveRequired && nextStatus == "approved" {
		s.recordAlwaysGrantInBrain(r.Context(), ra, apprCopy)
	}
	if !isTestRun && req.Decision == "approve" && req.Scope == "site_until" && !apprCopy.AlwaysApproveRequired && nextStatus == "approved" {
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "site_grant_created",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"approval:" + apprID, "agent:" + apprCopy.AgentID},
			RunID:          apprCopy.RunID,
			Result:         "ok",
		})
	}

	evKind := "approval_decided"
	if apprCopy.Kind == "guard_block" || apprCopy.Kind == "guard_block_choice" {
		evKind = "guard_block_choice_made"
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      evKind,
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"approval:" + apprID},
		RunID:          apprCopy.RunID,
		Result:         "ok",
	})
	s.notifyRouter.PublishSSE("approval_updated", ra.wsID, "", map[string]any{
		"approval_id": apprID,
		"status":      nextStatus,
	})
	if curRunCopy != nil {
		s.notifyRouter.PublishSSE("run_updated", ra.wsID, "", map[string]any{
			"run_id":   curRunCopy.ID,
			"agent_id": apprCopy.AgentID,
			"status":   curRunCopy.Status,
		})
	}
	if nextAppr != nil {
		s.notifyRouter.Route(NotifyInput{
			WorkspaceID:  ra.wsID,
			AccountID:    ra.principal.AccountID,
			AgentID:      apprCopy.AgentID,
			AgentName:    apprCopy.AgentName,
			EventKind:    "approval_request",
			Title:        fmt.Sprintf("%s · 추가 승인 요청", apprCopy.AgentName),
			Body:         fmt.Sprintf("%s 실행 전 확인이 필요해요.", nextAppr.ActionName),
			TargetRef:    nextAppr.ID,
			ApprovalID:   nextAppr.ID,
			RunID:        apprCopy.RunID,
			SSEEventType: "approval_created",
			Settings:     s.getUserSettings(ra.principal.AccountID),
		})
	}
	s.persistState()

	respMap := map[string]any{
		"approval": apprCopy,
	}
	if curRunCopy != nil {
		respMap["run"] = curRunCopy
	}
	if nextAppr != nil {
		respMap["pending_approval"] = cloneApproval(nextAppr)
	} else if sameCardStillBlocked {
		respMap["pending_approval"] = apprCopy
	}
	writeJSON(w, http.StatusOK, respMap)
}

func (s *Server) recordAlwaysGrantInBrain(ctx context.Context, ra reqAuth, appr *Approval) {
	if appr == nil || appr.AgentID == "" {
		return
	}
	liveB, ok := s.brainStore.GetLive(appr.AgentID)
	if !ok || liveB == nil {
		return
	}
	rule := strings.TrimSpace(appr.ActionName)
	if rule == "" {
		rule = strings.TrimSpace(appr.Destination)
	}
	if rule == "" {
		return
	}
	for _, existing := range liveB.PolicyDo {
		if strings.EqualFold(strings.TrimSpace(existing), rule) {
			return
		}
	}
	nextContent := liveB.ToContent()
	nextContent.PolicyDo = append(nextContent.PolicyDo, rule)
	newVer, _, err := s.brainStore.Save(brain.SaveInput{
		AgentID:   appr.AgentID,
		Content:   nextContent,
		Note:      fmt.Sprintf("반복 허용 승인 규칙 추가: %s", rule),
		HasReauth: true,
	})
	if err != nil || newVer == nil {
		return
	}
	s.recordBrainRevision(appr.AgentID, newVer, false)
	_, _ = s.auditSvc.Append(ctx, audit.AppendInput{
		EventKind:      "brain_version_created",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + appr.AgentID, "brain:" + newVer.ID},
		Result:         "ok",
	})
	s.notifyRouter.PublishSSE("brain_updated", ra.wsID, "", map[string]any{
		"agent_id":       appr.AgentID,
		"version_number": newVer.VersionNumber,
	})
}

// --- Marketplace Handlers (CP-28..CP-30) ---

func (s *Server) handleGetMarketplace(w http.ResponseWriter, _ *http.Request, ra reqAuth) {
	writeJSON(w, http.StatusOK, map[string]any{
		"plugins":        s.listMarketplaceDTOs(ra.wsID),
		"custom_markets": s.listCustomMarketDTOs(),
	})
}

func (s *Server) handleAddCustomMarket(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !ra.principal.IsInstAdmin {
		writeError(w, http.StatusForbidden, "admin_required", "설치본 관리자만 사용자 지정 마켓을 추가할 수 있어요.")
		return
	}
	var req struct {
		Name        string `json:"name"`
		URL         string `json:"url"`
		PublicKey   string `json:"public_key_hex"`
		Fingerprint string `json:"fingerprint_hex"`
		ReauthToken string `json:"reauth_token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	tok := extractReauthToken(r, req.ReauthToken)
	if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
		Kind:     "custom_market_add",
		TargetID: req.Name,
	}); err != nil {
		writeError(w, http.StatusForbidden, "reauth_required", "사용자 지정 마켓 공개키를 등록하려면 본인 재확인이 필요해요.")
		return
	}

	mkt, err := s.marketSvc.AddCustomMarket(req.Name, req.URL, req.PublicKey, req.Fingerprint)
	if err != nil {
		writeError(w, http.StatusBadRequest, "custom_market_invalid", err.Error())
		return
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "custom_market_added",
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"market:" + mkt.Name},
		Result:         "ok",
	})
	s.persistState()
	writeJSON(w, http.StatusCreated, CustomMarketDTO{
		ID:           mkt.ID,
		Name:         mkt.Name,
		URL:          mkt.URL,
		PublicKeyHex: mkt.PublicKeyHex,
		Verified:     mkt.Verified,
		CreatedAt:    mkt.CreatedAt.Format(time.RFC3339),
	})
}

func (s *Server) handleRemoveCustomMarket(w http.ResponseWriter, r *http.Request, ra reqAuth, nameOrID string) {
	if !ra.principal.IsInstAdmin {
		writeError(w, http.StatusForbidden, "admin_required", "설치본 관리자만 사용자 지정 마켓을 제거할 수 있어요.")
		return
	}
	tok := extractReauthToken(r, "")
	if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
		Kind:     "custom_market_remove",
		TargetID: nameOrID,
	}); err != nil {
		writeError(w, http.StatusForbidden, "reauth_required", "사용자 지정 마켓을 제거하려면 본인 재확인이 필요해요.")
		return
	}
	if err := s.marketSvc.RemoveCustomMarket(nameOrID); err != nil {
		writeError(w, http.StatusNotFound, "not_found", err.Error())
		return
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "custom_market_removed",
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"market:" + nameOrID},
		Result:         "ok",
	})
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{"removed": true})
}

func (s *Server) handleInstallPlugin(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermPluginAdmin) {
		return
	}
	var req struct {
		PluginID  string `json:"plugin_id"`
		AgentID   string `json:"agent_id"`
		Consented bool   `json:"consented"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if req.AgentID != "" {
		if _, ok := s.getWorkspaceAgent(ra.wsID, req.AgentID); !ok {
			writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
			return
		}
	}
	inst, err := s.marketSvc.InstallPlugin(r.Context(), ra.wsID, req.PluginID, req.AgentID, req.Consented)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, marketplace.ErrPluginNotFound) {
			status = http.StatusNotFound
		} else if errors.Is(err, marketplace.ErrPluginRevoked) {
			status = http.StatusForbidden
		}
		writeError(w, status, "install_failed", err.Error())
		return
	}

	_, _ = s.usageMeter.Record(ra.wsID, "install_count", 1)
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "plugin_installed",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"plugin:" + req.PluginID},
		Result:         "ok",
	})
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{"installed": true, "install": inst})
}

func (s *Server) handleUninstallPlugin(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermPluginAdmin) {
		return
	}
	var req struct {
		PluginID string `json:"plugin_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if err := s.retentionSvc.DeleteItem(r.Context(), retention.DeleteTarget{
		WorkspaceID: ra.wsID,
		AssetKind:   "plugin_install",
		Table:       "app.plugin_install",
		RecordID:    req.PluginID,
	}); err != nil {
		writeError(w, http.StatusBadRequest, "uninstall_failed", err.Error())
		return
	}
	// F-610: Immediately invalidate engine's 30s plugin-check cache on uninstall.
	if s.engineClient != nil {
		_, _ = s.callEngineInvalidatePlugin(r.Context(), req.PluginID)
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "plugin_removed",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"plugin:" + req.PluginID},
		Result:         "ok",
	})
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{"uninstalled": true})
}

func (s *Server) handleRevokePlugin(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !ra.principal.IsInstAdmin {
		writeError(w, http.StatusForbidden, "admin_required", "설치본 관리자만 플러그인을 긴급 회수할 수 있어요.")
		return
	}
	var req struct {
		PluginID       string `json:"plugin_id"`
		Version        string `json:"version"`
		DigestSHA256   string `json:"digest_sha256"`
		Status         string `json:"status"` // "revoked" | "suspended"
		ReasonCategory string `json:"reason_category"`
		ReauthToken    string `json:"reauth_token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	pid := strings.TrimSpace(req.PluginID)
	digest := strings.TrimSpace(req.DigestSHA256)
	if pid == "" && digest == "" {
		writeError(w, http.StatusBadRequest, "invalid_revoke", "plugin_id 또는 digest_sha256을 입력해 주세요.")
		return
	}
	targetID := pid
	if targetID == "" {
		targetID = digest
	}
	tok := extractReauthToken(r, req.ReauthToken)
	if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
		Kind:     "plugin_revoke",
		TargetID: targetID,
	}); err != nil {
		writeError(w, http.StatusForbidden, "reauth_required", "플러그인 긴급 회수를 실행하려면 본인 재확인이 필요해요.")
		return
	}
	st := manifest.RevocationStatus(strings.ToLower(strings.TrimSpace(req.Status)))
	if st != manifest.StatusSuspended {
		st = manifest.StatusRevoked
	}
	reason := manifest.RevocationReasonCategory(strings.ToLower(strings.TrimSpace(req.ReasonCategory)))
	if !reason.Valid() {
		reason = manifest.ReasonSecurity
	}
	entry := manifest.RevocationEntry{
		ID:             pid,
		Version:        strings.TrimSpace(req.Version),
		DigestSHA256:   digest,
		Status:         st,
		ReasonCategory: reason,
		RevokedAt:      s.clock().UTC(),
	}
	if err := s.RevokePluginAndEnforce(r.Context(), entry); err != nil {
		writeError(w, http.StatusInternalServerError, "revoke_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"revoked":   true,
		"plugin_id": pid,
		"status":    string(st),
	})
}

func (s *Server) handleRatePlugin(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	var req struct {
		PluginID string `json:"plugin_id"`
		Score    int    `json:"score"`
		Review   string `json:"review"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if gpStatus, gpCode, gpMsg := s.checkSaveTimeGP9(r.Context(), ra.wsID, req.Review); gpStatus != 0 {
		writeError(w, gpStatus, gpCode, gpMsg)
		return
	}
	rev, err := s.marketSvc.RatePlugin(ra.wsID, ra.principal.AccountID, ra.principal.DisplayName, req.PluginID, req.Score, req.Review)
	if err != nil {
		writeError(w, http.StatusBadRequest, "rating_failed", err.Error())
		return
	}
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{"review": rev})
}

// --- Security Overview & Audit Verification (CP-10) ---

func (s *Server) buildAuditStatusDTO(wsID string) (AuditStatusDTO, error) {
	wsRep, err := s.auditSvc.VerifyChainReport(audit.ScopeWorkspace, wsID)
	if err != nil {
		return AuditStatusDTO{}, err
	}
	platRep, err := s.auditSvc.VerifyChainReport(audit.ScopePlatform, "")
	if err != nil {
		return AuditStatusDTO{}, err
	}
	errMsgs := make([]string, 0, 2)
	if !wsRep.OK && wsRep.FailureReason != "" {
		errMsgs = append(errMsgs, "workspace: "+wsRep.FailureReason)
	}
	if !platRep.OK && platRep.FailureReason != "" {
		errMsgs = append(errMsgs, "platform: "+platRep.FailureReason)
	}
	return AuditStatusDTO{
		Valid:           wsRep.OK && platRep.OK,
		TotalEntries:    wsRep.Count,
		HeadHash:        wsRep.HeadHash,
		PlatformValid:   platRep.OK,
		PlatformEntries: platRep.Count,
		LastVerifiedAt:  s.clock().UTC().Format(time.RFC3339),
		Error:           strings.Join(errMsgs, "; "),
	}, nil
}

func (s *Server) handleSecurityOverview(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	auditStatus, _ := s.buildAuditStatusDTO(ra.wsID)
	writeJSON(w, http.StatusOK, map[string]any{
		"guard_events":   s.fetchGuardEvents(r.Context(), ra.wsID, 50),
		"audit_status":   auditStatus,
		"sandbox_status": s.fetchSandboxStatus(r.Context()),
	})
}

func (s *Server) handleVerifyAudit(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermAuditRead) {
		return
	}
	status, err := s.buildAuditStatusDTO(ra.wsID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "audit_verify_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, status)
}

// --- External Connections (CP-08) ---

func (s *Server) handleListConnections(w http.ResponseWriter, _ *http.Request, ra reqAuth) {
	s.mu.RLock()
	out := make([]*Connection, 0)
	for _, c := range s.connections {
		if c.WorkspaceID == ra.wsID {
			cp := *c
			out = append(out, &cp)
		}
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	writeJSON(w, http.StatusOK, map[string]any{"connections": out})
}

func (s *Server) handleAddConnection(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermConnectionAdmin) {
		return
	}
	var req struct {
		ServiceName string `json:"service_name"`
		Host        string `json:"host"`
		Scope       string `json:"scope"`
		SecretValue string `json:"secret_value"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if strings.TrimSpace(req.ServiceName) == "" || strings.TrimSpace(req.Host) == "" {
		writeError(w, http.StatusBadRequest, "invalid_connection", "서비스 이름과 호스트를 입력해 주세요.")
		return
	}
	connID := newCoreID("conn")
	secretID := "sec-" + connID
	if s.keysClient != nil && strings.TrimSpace(req.SecretValue) != "" {
		if _, err := s.keysClient.StoreSecret(r.Context(), rpc.StoreSecretReq{
			WorkspaceID:  ra.wsID,
			SecretID:     secretID,
			Name:         req.ServiceName,
			AllowedHosts: []string{strings.ToLower(strings.TrimSpace(req.Host))},
			SecretValue:  req.SecretValue,
		}); err != nil {
			writeError(w, http.StatusServiceUnavailable, "secret_store_failed", err.Error())
			return
		}
	}

	conn := &Connection{
		ID:          connID,
		WorkspaceID: ra.wsID,
		ServiceName: strings.TrimSpace(req.ServiceName),
		Host:        strings.ToLower(strings.TrimSpace(req.Host)),
		Scope:       strings.TrimSpace(req.Scope),
		SecretID:    secretID,
		Status:      "connected",
		CreatedAt:   s.clock().UTC().Format(time.RFC3339),
	}

	s.mu.Lock()
	s.connections[connID] = conn
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "connection_created",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"connection:" + connID},
		Result:         "ok",
	})
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "secret_stored",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"secret_ref:" + secretID},
		Result:         "ok",
	})
	writeJSON(w, http.StatusCreated, conn)
}

func (s *Server) handleDeleteConnection(w http.ResponseWriter, r *http.Request, ra reqAuth, connID string) {
	if !s.checkPermission(w, r, ra, PermConnectionAdmin) {
		return
	}
	s.mu.RLock()
	conn, ok := s.connections[connID]
	if !ok || conn.WorkspaceID != ra.wsID {
		ok = false
	}
	s.mu.RUnlock()

	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "연결 정보를 찾을 수 없어요.")
		return
	}

	if err := s.retentionSvc.DeleteItem(r.Context(), retention.DeleteTarget{
		WorkspaceID: ra.wsID,
		AssetKind:   "connection",
		Table:       "app.external_connection",
		RecordID:    connID,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "delete_failed", err.Error())
		return
	}

	// OD-52: Derived memories from this connection default to delete unless caller passes delete_memories=false!
	deletedMems := 0
	if !strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("delete_memories")), "false") {
		ids := s.knowledgeSvc.DeleteByConnection(ra.wsID, connID)
		deletedMems = len(ids)
		for _, mid := range ids {
			if err := s.retentionSvc.RecordLedgerOnly(r.Context(), retention.DeleteTarget{
				WorkspaceID: ra.wsID,
				AssetKind:   "memory",
				Table:       "app.agent_memory",
				RecordID:    mid,
			}); err != nil {
				writeError(w, http.StatusInternalServerError, "delete_failed", err.Error())
				return
			}
		}
	}

	s.mu.Lock()
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "connection_removed",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"connection:" + connID},
		Result:         "ok",
	})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "deleted_memories": deletedMems})
}

// --- Knowledge & Memory Handlers (CP-34, CP-35) ---

func (s *Server) handleListKnowledge(w http.ResponseWriter, _ *http.Request, ra reqAuth) {
	docs := s.knowledgeSvc.ListDocuments(ra.wsID)
	out := make([]KnowledgeDocDTO, 0, len(docs))
	for _, d := range docs {
		out = append(out, mapDocToDTO(d))
	}
	writeJSON(w, http.StatusOK, map[string]any{"knowledge": out, "documents": out})
}

func (s *Server) handleUploadKnowledge(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	var req struct {
		Filename       string `json:"filename"`
		Content        string `json:"content"`
		ContentType    string `json:"content_type,omitempty"`
		UnpackArchives bool   `json:"unpack_archives,omitempty"`
		Temporary      bool   `json:"temporary,omitempty"`
		ConversationID string `json:"conversation_id,omitempty"`
		ConnectionID   string `json:"connection_id,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if len(req.Content) > 25<<20 {
		writeError(w, http.StatusBadRequest, "file_too_large", "파일 크기는 25MB 이하여야 해요.")
		return
	}
	docID := newCoreID("doc")
	content := req.Content
	if s.sandboxdClient != nil {
		srcKind := "knowledge_upload"
		if req.Temporary {
			srcKind = "chat_attachment"
		}
		resp, err := s.callSandboxFileInspect(r.Context(), rpc.FileInspectReq{
			WorkspaceID:    ra.wsID,
			DocID:          docID,
			SourceKind:     srcKind,
			Filename:       req.Filename,
			ContentType:    req.ContentType,
			UnpackArchives: req.UnpackArchives,
			Content:        []byte(req.Content),
		})
		if err != nil {
			// Fail closed when sandboxd is attached and file inspection fails!
			writeError(w, http.StatusServiceUnavailable, "sandbox_unavailable", "격리 검사 환경이 없어 이 기능을 쓸 수 없어요.")
			return
		}
		if resp != nil {
			if !resp.Safe {
				writeError(w, http.StatusBadRequest, "unsafe_file", resp.BlockedReason)
				return
			}
			if resp.CleanText != "" {
				content = resp.CleanText
			}
		}
	}

	doc, err := s.knowledgeSvc.UploadDocumentWithOptions(r.Context(), ra.wsID, req.Filename, content, knowledge.UploadOptions{
		DocID:          docID,
		Temporary:      req.Temporary,
		ConversationID: req.ConversationID,
		ConnectionID:   req.ConnectionID,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, "upload_failed", err.Error())
		return
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "knowledge_added",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"knowledge:" + doc.ID},
		Result:         "ok",
	})
	s.persistState()
	writeJSON(w, http.StatusCreated, mapDocToDTO(doc))
}

func (s *Server) handleDeleteKnowledge(w http.ResponseWriter, r *http.Request, ra reqAuth, docID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	if _, ok := s.knowledgeSvc.GetDocument(ra.wsID, docID); !ok {
		writeError(w, http.StatusNotFound, "not_found", "자료를 찾을 수 없어요.")
		return
	}
	if err := s.retentionSvc.DeleteItem(r.Context(), retention.DeleteTarget{
		WorkspaceID: ra.wsID,
		AssetKind:   "knowledge",
		Table:       "app.knowledge_document",
		RecordID:    docID,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "delete_failed", err.Error())
		return
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "knowledge_deleted",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"knowledge:" + docID},
		Result:         "ok",
	})
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "doc_id": docID})
}

func (s *Server) handleListMemories(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	agentID := strings.TrimSpace(r.URL.Query().Get("agent_id"))
	mems, err := s.knowledgeSvc.ListMemories(r.Context(), ra.wsID, agentID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "memory_list_failed", err.Error())
		return
	}
	out := make([]MemoryItemDTO, 0, len(mems))
	for _, m := range mems {
		out = append(out, mapMemoryToDTO(m))
	}
	writeJSON(w, http.StatusOK, map[string]any{"memories": out})
}

func (s *Server) handleUpdateMemory(w http.ResponseWriter, r *http.Request, ra reqAuth, memID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	var req struct {
		Content string `json:"content"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	contentToSave := req.Content
	if s.guardClient != nil && strings.TrimSpace(contentToSave) != "" {
		sanitized, allowed, gErr := s.sanitizeForMemoryGP8(r.Context(), ra.wsID, "", contentToSave)
		if gErr != nil {
			writeError(w, http.StatusServiceUnavailable, "guard_unavailable", "기억 저장 안전 검사를 수행할 수 없어 저장을 막았어요.")
			return
		}
		if !allowed {
			writeError(w, http.StatusBadRequest, "guard_blocked", "비밀키나 민감정보가 포함되어 기억에 저장할 수 없어요.")
			return
		}
		if sanitized != "" {
			contentToSave = sanitized
		}
	}
	updated, err := s.knowledgeSvc.UpdateMemory(r.Context(), ra.wsID, memID, contentToSave)
	if err != nil {
		if errors.Is(err, knowledge.ErrMemoryNotFound) {
			writeError(w, http.StatusNotFound, "not_found", "기억을 찾을 수 없어요.")
			return
		}
		if errors.Is(err, knowledge.ErrEmptyContent) {
			writeError(w, http.StatusBadRequest, "invalid_content", "기억 내용은 비어 있을 수 없어요.")
			return
		}
		writeError(w, http.StatusInternalServerError, "memory_update_failed", err.Error())
		return
	}
	auditKind := "memory_updated"
	if _, ok := s.auditSvc.Registry().Lookup(auditKind); !ok {
		auditKind = "memory_confirmed"
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      auditKind,
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"memory:" + memID},
		Result:         "ok",
	})
	s.persistState()
	writeJSON(w, http.StatusOK, mapMemoryToDTO(updated))
}

func (s *Server) handleDeleteMemory(w http.ResponseWriter, r *http.Request, ra reqAuth, memID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	// Verify memory belongs to ra.wsID before deletion (QA-10: cross-workspace -> 404).
	items, err := s.knowledgeSvc.ListMemories(r.Context(), ra.wsID, "")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "memory_lookup_failed", err.Error())
		return
	}
	found := false
	for _, it := range items {
		if it.ID == memID {
			found = true
			break
		}
	}
	if !found {
		writeError(w, http.StatusNotFound, "not_found", "기억을 찾을 수 없어요.")
		return
	}
	if err := s.retentionSvc.DeleteItem(r.Context(), retention.DeleteTarget{
		WorkspaceID: ra.wsID,
		AssetKind:   "memory",
		Table:       "app.agent_memory",
		RecordID:    memID,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "delete_failed", err.Error())
		return
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "memory_deleted",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"memory:" + memID},
		Result:         "ok",
	})
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":         true,
		"memory_id":       memID,
		"retained_notice": knowledge.RetainedAuditNoticeKo,
	})
}

func (s *Server) handleBulkDeleteMemories(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	var req struct {
		MemoryIDs []string `json:"memory_ids"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if len(req.MemoryIDs) == 0 {
		writeError(w, http.StatusBadRequest, "empty_selection", "삭제할 기억을 하나 이상 선택해 주세요.")
		return
	}
	items, err := s.knowledgeSvc.ListMemories(r.Context(), ra.wsID, "")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "memory_lookup_failed", err.Error())
		return
	}
	owned := make(map[string]bool, len(items))
	for _, it := range items {
		owned[it.ID] = true
	}
	deletedIDs := make([]string, 0, len(req.MemoryIDs))
	for _, rawID := range req.MemoryIDs {
		mid := strings.TrimSpace(rawID)
		if mid == "" || !owned[mid] {
			continue
		}
		if err := s.retentionSvc.DeleteItem(r.Context(), retention.DeleteTarget{
			WorkspaceID: ra.wsID,
			AssetKind:   "memory",
			Table:       "app.agent_memory",
			RecordID:    mid,
		}); err != nil {
			writeError(w, http.StatusInternalServerError, "delete_failed", err.Error())
			return
		}
		deletedIDs = append(deletedIDs, mid)
	}
	if len(deletedIDs) > 0 {
		refs := make([]string, 0, len(deletedIDs))
		for _, id := range deletedIDs {
			refs = append(refs, "memory:"+id)
		}
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "memory_deleted",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     refs,
			Result:         "ok",
		})
		s.persistState()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":         true,
		"deleted_count":   len(deletedIDs),
		"deleted_ids":     deletedIDs,
		"retained_notice": knowledge.RetainedAuditNoticeKo,
	})
}

// --- Notifications & Settings (CP-32, F-702, F-723, F-727, F-731) ---

func (s *Server) handleListNotifications(w http.ResponseWriter, _ *http.Request, ra reqAuth) {
	writeJSON(w, http.StatusOK, map[string]any{"notifications": s.notifyRouter.List(ra.wsID)})
}

func (s *Server) handleMarkNotificationsRead(w http.ResponseWriter, _ *http.Request, ra reqAuth) {
	s.notifyRouter.MarkAllRead(ra.wsID)
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDeleteNotification(w http.ResponseWriter, _ *http.Request, ra reqAuth, notifID string) {
	notif, ok := s.notifyRouter.Get(ra.wsID, notifID)
	if !ok || notif == nil {
		writeError(w, http.StatusNotFound, "not_found", "알림을 찾을 수 없어요.")
		return
	}
	// F-723 MUST NOT: Do not allow deleting a notification whose linked approval is still pending!
	if notif.ApprovalID != "" {
		s.mu.RLock()
		appr := s.approvals[notif.ApprovalID]
		pending := appr != nil && appr.WorkspaceID == ra.wsID && appr.Status == "pending"
		s.mu.RUnlock()
		if pending {
			writeError(w, http.StatusConflict, "approval_pending", "아직 결정하지 않은 승인 요청 알림은 지울 수 없어요. 먼저 승인하거나 거절해 주세요.")
			return
		}
	}
	if _, deleted := s.notifyRouter.Delete(ra.wsID, notifID); !deleted {
		writeError(w, http.StatusNotFound, "not_found", "알림을 찾을 수 없어요.")
		return
	}
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": notifID})
}

func (s *Server) handleEventsStream(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	validator := func(acctID, sessID, wsID string) bool {
		if sessID != "" && !s.authSvc.IsSessionActive(acctID, sessID) {
			return false
		}
		_, _, ok := s.resolveMembership(acctID, wsID)
		return ok
	}
	s.notifyRouter.ServeStreamWithAuth(w, r, ra.principal.AccountID, ra.principal.SessionID, ra.wsID, validator, 5*time.Second)
}

func (s *Server) handleListWorkspaceTriggers(w http.ResponseWriter, _ *http.Request, ra reqAuth) {
	s.mu.RLock()
	out := make([]*AgentTrigger, 0)
	for _, tr := range s.triggers {
		if tr != nil && tr.WorkspaceID == ra.wsID {
			out = append(out, cloneTrigger(tr))
		}
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	writeJSON(w, http.StatusOK, map[string]any{"triggers": out})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, _ *http.Request, ra reqAuth) {
	writeJSON(w, http.StatusOK, s.getUserSettings(ra.principal.AccountID))
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	var req struct {
		Theme                   *string `json:"theme"`
		FontSizeScale           *string `json:"font_size_scale"`
		SoundEnabled            *bool   `json:"sound_enabled"`
		QuietHoursEnabled       *bool   `json:"quiet_hours_enabled"`
		QuietStart              *string `json:"quiet_start"`
		QuietEnd                *string `json:"quiet_end"`
		AllowUrgentInQuietHours *bool   `json:"allow_urgent_in_quiet_hours"`
		EdgeGlowEnabled         *bool   `json:"edge_glow_enabled"`
		ReducedMotion           *bool   `json:"reduced_motion"`
		Timezone                *string `json:"timezone"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if req.Theme != nil {
		switch strings.ToLower(strings.TrimSpace(*req.Theme)) {
		case "light", "dark", "system":
		default:
			writeError(w, http.StatusBadRequest, "invalid_theme", "테마는 light, dark 또는 system 중 하나여야 해요.")
			return
		}
	}
	if req.FontSizeScale != nil {
		switch strings.ToLower(strings.TrimSpace(*req.FontSizeScale)) {
		case "normal", "large", "xlarge", "xxlarge":
		default:
			writeError(w, http.StatusBadRequest, "invalid_font_size", "글자 크기는 normal, large, xlarge, xxlarge 중 하나여야 해요.")
			return
		}
	}
	if req.Timezone != nil && strings.TrimSpace(*req.Timezone) != "" {
		if _, err := ResolveTriggerLocation(*req.Timezone); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_timezone", err.Error())
			return
		}
	}
	s.mu.Lock()
	cur, ok := s.settingsByAcct[ra.principal.AccountID]
	if !ok || cur.Theme == "" {
		cur = DefaultUserSettings()
	}
	if req.Theme != nil {
		cur.Theme = strings.ToLower(strings.TrimSpace(*req.Theme))
	}
	if req.FontSizeScale != nil {
		cur.FontSizeScale = strings.ToLower(strings.TrimSpace(*req.FontSizeScale))
	}
	if req.SoundEnabled != nil {
		cur.SoundEnabled = *req.SoundEnabled
	}
	if req.QuietHoursEnabled != nil {
		cur.QuietHoursEnabled = *req.QuietHoursEnabled
	}
	if req.QuietStart != nil && strings.TrimSpace(*req.QuietStart) != "" {
		cur.QuietStart = strings.TrimSpace(*req.QuietStart)
	}
	if req.QuietEnd != nil && strings.TrimSpace(*req.QuietEnd) != "" {
		cur.QuietEnd = strings.TrimSpace(*req.QuietEnd)
	}
	if req.AllowUrgentInQuietHours != nil {
		cur.AllowUrgentInQuietHours = *req.AllowUrgentInQuietHours
	}
	if req.EdgeGlowEnabled != nil {
		cur.EdgeGlowEnabled = *req.EdgeGlowEnabled
	}
	if req.ReducedMotion != nil {
		cur.ReducedMotion = *req.ReducedMotion
	}
	if req.Timezone != nil {
		cur.Timezone = strings.TrimSpace(*req.Timezone)
	}
	if cur.FontSizeScale == "" {
		cur.FontSizeScale = "normal"
	}
	s.settingsByAcct[ra.principal.AccountID] = cur
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, cur)
}

// --- F-302 Schedule & F-303 Inbound Webhook Triggers ---

func (s *Server) handleListTriggers(w http.ResponseWriter, _ *http.Request, ra reqAuth, agentID string) {
	if _, ok := s.getWorkspaceAgent(ra.wsID, agentID); !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	s.mu.RLock()
	out := make([]*AgentTrigger, 0)
	for _, tr := range s.triggers {
		if tr != nil && tr.WorkspaceID == ra.wsID && tr.AgentID == agentID {
			out = append(out, cloneTrigger(tr))
		}
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	writeJSON(w, http.StatusOK, map[string]any{"triggers": out})
}

func (s *Server) handleCreateTrigger(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	ag, ok := s.getWorkspaceAgent(ra.wsID, agentID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	var req struct {
		Kind                    string  `json:"kind"`
		Name                    string  `json:"name"`
		CronExpr                string  `json:"cron_expr"`
		Timezone                string  `json:"timezone"`
		Prompt                  string  `json:"prompt"`
		Enabled                 *bool   `json:"enabled"`
		PinnedRevisionID        string  `json:"pinned_revision_id"`
		WatchTarget             string  `json:"watch_target"`
		ConditionExpr           string  `json:"condition_expr"`
		CheckIntervalSecs       int     `json:"check_interval_secs"`
		MaxDurationSecs         int     `json:"max_duration_secs"`
		MaxCostKRW              float64 `json:"max_cost_krw"`
		StopOnceMet             bool    `json:"stop_once_met"`
		RequireLoggedInBrowser  bool    `json:"require_logged_in_browser"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	pinnedRevID := strings.TrimSpace(req.PinnedRevisionID)
	if pinnedRevID != "" {
		if _, found := findRevision(ag.Revisions, pinnedRevID); !found {
			writeError(w, http.StatusBadRequest, "revision_not_found", "Pin할 리비전을 찾을 수 없어요.")
			return
		}
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	nowUTC := s.clock().UTC()
	nowStr := nowUTC.Format(time.RFC3339)
	tid := newCoreID("trg")

	switch kind {
	case "schedule":
		cronExpr := strings.TrimSpace(req.CronExpr)
		sched, err := queue.ParseCron(cronExpr)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_cron", "올바른 5필드 크론 표현식이 아니에요: "+err.Error())
			return
		}
		tz := strings.TrimSpace(req.Timezone)
		if tz == "" {
			if st := s.getUserSettings(ra.principal.AccountID); st != nil && strings.TrimSpace(st.Timezone) != "" {
				tz = strings.TrimSpace(st.Timezone)
			}
		}
		loc, tzErr := ResolveTriggerLocation(tz)
		if tzErr != nil {
			writeError(w, http.StatusBadRequest, "invalid_timezone", tzErr.Error())
			return
		}
		if err := ValidateScheduleInterval(sched, loc); err != nil {
			writeError(w, http.StatusBadRequest, "interval_too_short", err.Error())
			return
		}
		name := strings.TrimSpace(req.Name)
		if name == "" {
			name = "예약 실행 (" + cronExpr + ")"
		}
		tr := &AgentTrigger{
			ID:               tid,
			WorkspaceID:      ra.wsID,
			AgentID:          agentID,
			Kind:             "schedule",
			Name:             name,
			CronExpr:         cronExpr,
			Timezone:         tz,
			NextFireTimes:    ComputeNextFireTimes(cronExpr, tz, nowUTC, 3),
			Prompt:           strings.TrimSpace(req.Prompt),
			PinnedRevisionID: pinnedRevID,
			Enabled:          enabled,
			CreatedAt:        nowStr,
		}
		s.mu.Lock()
		s.triggers[tid] = tr
		_ = s.saveSnapshotLocked()
		s.mu.Unlock()

		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "agent_settings_changed",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"agent:" + agentID, "trigger:" + tid},
			Result:         "ok",
		})
		s.persistState()
		writeJSON(w, http.StatusCreated, map[string]any{"trigger": cloneTrigger(tr)})

	case "condition_watch":
		if err := ValidateConditionWatchCaps(req.CheckIntervalSecs, req.MaxDurationSecs, req.MaxCostKRW, req.RequireLoggedInBrowser); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_watch_caps", err.Error())
			return
		}
		watchTarget := strings.TrimSpace(req.WatchTarget)
		conditionExpr := strings.TrimSpace(req.ConditionExpr)
		if watchTarget == "" || conditionExpr == "" {
			writeError(w, http.StatusBadRequest, "invalid_watch_target", "감시 대상 주소(watch_target)와 조건식(condition_expr)이 필요해요.")
			return
		}
		name := strings.TrimSpace(req.Name)
		if name == "" {
			name = "조건 감시 (" + extractWatchHost(watchTarget) + ")"
		}
		var startedAt, expiresAt, nextCheckAt string
		if enabled {
			startedAt = nowStr
			expiresAt = nowUTC.Add(time.Duration(req.MaxDurationSecs) * time.Second).Format(time.RFC3339)
			nextCheckAt = nowStr
		}
		tr := &AgentTrigger{
			ID:                tid,
			WorkspaceID:       ra.wsID,
			AgentID:           agentID,
			Kind:              "condition_watch",
			Name:              name,
			Prompt:            strings.TrimSpace(req.Prompt),
			PinnedRevisionID:  pinnedRevID,
			Enabled:           enabled,
			CreatedAt:         nowStr,
			WatchTarget:       watchTarget,
			ConditionExpr:     conditionExpr,
			CheckIntervalSecs: req.CheckIntervalSecs,
			MaxDurationSecs:   req.MaxDurationSecs,
			MaxCostKRW:        req.MaxCostKRW,
			WatchStartedAt:    startedAt,
			WatchExpiresAt:    expiresAt,
			NextCheckAt:       nextCheckAt,
			StopOnceMet:       req.StopOnceMet,
		}
		s.mu.Lock()
		s.triggers[tid] = tr
		_ = s.saveSnapshotLocked()
		s.mu.Unlock()

		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "agent_settings_changed",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"agent:" + agentID, "trigger:" + tid, "kind:condition_watch"},
			Result:         "ok",
		})
		s.persistState()
		writeJSON(w, http.StatusCreated, map[string]any{"trigger": cloneTrigger(tr)})

	case "webhook":
		var secBytes [32]byte
		if _, err := io.ReadFull(rand.Reader, secBytes[:]); err != nil {
			writeError(w, http.StatusInternalServerError, "secret_gen_failed", "웹훅 시크릿을 생성하지 못했어요.")
			return
		}
		rawSecret := hex.EncodeToString(secBytes[:])
		secretID := "sec-wh-" + tid
		name := strings.TrimSpace(req.Name)
		if name == "" {
			name = "외부 웹훅 트리거"
		}
		if s.keysClient != nil {
			if _, err := s.keysClient.StoreSecret(r.Context(), rpc.StoreSecretReq{
				WorkspaceID:  ra.wsID,
				SecretID:     secretID,
				Name:         "webhook:" + name,
				Kind:         "webhook_secret",
				AllowedHosts: []string{"webhook_verify"},
				SecretValue:  rawSecret,
			}); err != nil {
				writeError(w, http.StatusServiceUnavailable, "secret_store_failed", "웹훅 시크릿 저장에 실패했어요.")
				return
			}
		}
		webhookPath := "/api/v1/webhooks/" + tid
		tr := &AgentTrigger{
			ID:               tid,
			WorkspaceID:      ra.wsID,
			AgentID:          agentID,
			Kind:             "webhook",
			Name:             name,
			Prompt:           strings.TrimSpace(req.Prompt),
			PinnedRevisionID: pinnedRevID,
			Enabled:          enabled,
			SecretID:         secretID,
			WebhookPath:      webhookPath,
			WebhookURL:       webhookPath,
			CreatedAt:        nowStr,
		}
		s.mu.Lock()
		s.triggers[tid] = tr
		if s.egressClient == nil {
			s.triggerSecrets[tid] = rawSecret
		}
		_ = s.saveSnapshotLocked()
		s.mu.Unlock()

		if s.keysClient != nil {
			_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
				EventKind:      "secret_stored",
				WorkspaceID:    ra.wsID,
				ActorKind:      "person",
				ActorAccountID: ra.principal.AccountID,
				TargetRefs:     []string{"secret_ref:" + secretID},
				Result:         "ok",
			})
		}
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "agent_settings_changed",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"agent:" + agentID, "trigger:" + tid},
			Result:         "ok",
		})
		s.persistState()
		writeJSON(w, http.StatusCreated, map[string]any{
			"trigger":        cloneTrigger(tr),
			"webhook_url":    webhookPath,
			"webhook_secret": rawSecret,
		})

	default:
		writeError(w, http.StatusBadRequest, "invalid_trigger_kind", "트리거 종류는 schedule, webhook 또는 condition_watch이어야 해요.")
	}
}

func (s *Server) handleDeleteTrigger(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID, tid string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	if _, ok := s.getWorkspaceAgent(ra.wsID, agentID); !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}

	s.mu.RLock()
	tr, ok := s.triggers[tid]
	valid := ok && tr != nil && tr.WorkspaceID == ra.wsID && tr.AgentID == agentID
	s.mu.RUnlock()
	if !valid {
		writeError(w, http.StatusNotFound, "not_found", "트리거를 찾을 수 없어요.")
		return
	}
	if err := s.retentionSvc.DeleteItem(r.Context(), retention.DeleteTarget{
		WorkspaceID: ra.wsID,
		AssetKind:   "trigger",
		Table:       "app.agent_trigger",
		RecordID:    tid,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "delete_failed", err.Error())
		return
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "agent_settings_changed",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + agentID, "trigger:" + tid},
		Result:         "ok",
	})
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "trigger_id": tid})
}

func (s *Server) handleInboundWebhook(w http.ResponseWriter, r *http.Request, tid string) {
	tid = strings.TrimSpace(tid)
	if tid == "" || strings.Contains(tid, "/") {
		writeError(w, http.StatusNotFound, "not_found", "웹훅을 찾을 수 없어요.")
		return
	}

	const maxWebhookPayload = 1 << 20 // 1 MiB (ADR-014)
	body, err := io.ReadAll(io.LimitReader(r.Body, maxWebhookPayload+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body", "요청 본문을 읽을 수 없어요.")
		return
	}
	if len(body) > maxWebhookPayload {
		writeError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "웹훅 본문은 1MB 이하만 허용해요.")
		return
	}

	s.mu.RLock()
	rawTr := s.triggers[tid]
	var tr *AgentTrigger
	if rawTr != nil {
		tr = cloneTrigger(rawTr)
	}
	localSecret := s.triggerSecrets[tid]
	s.mu.RUnlock()

	if tr == nil || tr.Kind != "webhook" || !tr.Enabled {
		writeError(w, http.StatusNotFound, "not_found", "웹훅을 찾을 수 없어요.")
		return
	}

	now := s.clock().UTC()

	// F-303 MUST 2 (TC-303-4): Strictly require and verify ±5m timestamp window.
	tsHeader := strings.TrimSpace(r.Header.Get("X-DuckDuck-Timestamp"))
	if err := validateWebhookTimestamp(tsHeader, now); err != nil {
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:   "trigger_forgery_detected",
			WorkspaceID: tr.WorkspaceID,
			ActorKind:   "system",
			TargetRefs:  []string{"trigger:" + tid},
			Result:      "denied",
		})
		s.appendIntakeRecord(IntakeRecord{
			ID:          newCoreID("intk"),
			WorkspaceID: tr.WorkspaceID,
			AgentID:     tr.AgentID,
			TriggerKind: "webhook",
			Provenance:  manifest.ProvenanceExternal,
			Accepted:    false,
			Reason:      "webhook_timestamp_invalid",
			OccurredAt:  now,
		})
		// F-303 MUST NOT 4: Return generic response with zero internal info.
		writeError(w, http.StatusUnauthorized, "invalid_signature", "요청을 인증할 수 없어요.")
		return
	}

	sig := strings.TrimSpace(r.Header.Get("X-DuckDuck-Signature"))
	if sig == "" {
		sig = strings.TrimSpace(r.Header.Get("X-Hub-Signature-256"))
	}
	if sig == "" {
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:   "trigger_forgery_detected",
			WorkspaceID: tr.WorkspaceID,
			ActorKind:   "system",
			TargetRefs:  []string{"trigger:" + tid},
			Result:      "denied",
		})
		s.appendIntakeRecord(IntakeRecord{
			ID:          newCoreID("intk"),
			WorkspaceID: tr.WorkspaceID,
			AgentID:     tr.AgentID,
			TriggerKind: "webhook",
			Provenance:  manifest.ProvenanceExternal,
			Accepted:    false,
			Reason:      "webhook_signature_missing",
			OccurredAt:  now,
		})
		writeError(w, http.StatusUnauthorized, "invalid_signature", "요청을 인증할 수 없어요.")
		return
	}

	if s.egressClient != nil {
		vResp, err := s.callEgressWebhookVerify(r.Context(), rpc.WebhookVerifyReq{
			WorkspaceID: tr.WorkspaceID,
			SecretID:    tr.SecretID,
			Payload:     body,
			Signature:   sig,
		})
		if err != nil {
			// F-303 MUST NOT 4: Generic service unavailable with zero internal error leak.
			writeError(w, http.StatusServiceUnavailable, "service_unavailable", "잠시 후 다시 시도해 주세요.")
			return
		}
		if vResp == nil || !vResp.Valid {
			_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
				EventKind:   "trigger_forgery_detected",
				WorkspaceID: tr.WorkspaceID,
				ActorKind:   "system",
				TargetRefs:  []string{"trigger:" + tid},
				Result:      "denied",
			})
			s.appendIntakeRecord(IntakeRecord{
				ID:          newCoreID("intk"),
				WorkspaceID: tr.WorkspaceID,
				AgentID:     tr.AgentID,
				TriggerKind: "webhook",
				Provenance:  manifest.ProvenanceExternal,
				Accepted:    false,
				Reason:      "webhook_signature_invalid",
				OccurredAt:  now,
			})
			writeError(w, http.StatusUnauthorized, "invalid_signature", "요청을 인증할 수 없어요.")
			return
		}
	} else {
		if !verifyLocalWebhookHMAC(localSecret, body, sig) {
			_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
				EventKind:   "trigger_forgery_detected",
				WorkspaceID: tr.WorkspaceID,
				ActorKind:   "system",
				TargetRefs:  []string{"trigger:" + tid},
				Result:      "denied",
			})
			s.appendIntakeRecord(IntakeRecord{
				ID:          newCoreID("intk"),
				WorkspaceID: tr.WorkspaceID,
				AgentID:     tr.AgentID,
				TriggerKind: "webhook",
				Provenance:  manifest.ProvenanceExternal,
				Accepted:    false,
				Reason:      "webhook_signature_invalid",
				OccurredAt:  now,
			})
			writeError(w, http.StatusUnauthorized, "invalid_signature", "요청을 인증할 수 없어요.")
			return
		}
	}

	// F-303 MUST 3 (TC-303-2): 7-day replay protection by event ID (or signed delivery digest).
	rawEventID := strings.TrimSpace(r.Header.Get("X-DuckDuck-Event-ID"))
	if rawEventID == "" {
		rawEventID = strings.TrimSpace(r.Header.Get("X-Delivery-ID"))
	}
	if rawEventID == "" {
		rawEventID = strings.TrimSpace(r.Header.Get("X-GitHub-Delivery"))
	}
	isDup, eventID := s.checkAndRecordWebhookEvent(tr.WorkspaceID, tid, rawEventID, tsHeader, sig, body, now)
	if isDup {
		s.appendIntakeRecord(IntakeRecord{
			ID:          newCoreID("intk"),
			WorkspaceID: tr.WorkspaceID,
			AgentID:     tr.AgentID,
			TriggerKind: "webhook",
			IntakeKey:   eventID,
			Provenance:  manifest.ProvenanceExternal,
			Accepted:    false,
			Reason:      "duplicate_webhook_event",
			OccurredAt:  now,
		})
		writeJSON(w, http.StatusAccepted, map[string]any{
			"accepted":  true,
			"duplicate": true,
			"event_id":  eventID,
		})
		return
	}

	inputText := strings.TrimSpace(string(body))
	if strings.TrimSpace(tr.Prompt) != "" {
		if inputText != "" {
			inputText = strings.TrimSpace(tr.Prompt) + "\n\n" + inputText
		} else {
			inputText = strings.TrimSpace(tr.Prompt)
		}
	}
	if inputText == "" {
		inputText = "웹훅 이벤트가 도착했어요."
	}

	// F-303 MUST 4 & 5: Dispatch asynchronously onto per-trigger FIFO queue and return 202 Accepted
	// immediately with ZERO agent names, internal agent IDs, or engine details leaked!
	if !s.enqueueWebhookJob(webhookJob{
		trigger:    tr,
		eventID:    eventID,
		inputText:  inputText,
		receivedAt: now,
	}) {
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusTooManyRequests, "queue_full", "잠시 후 다시 시도해 주세요.")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"accepted": true,
		"event_id": eventID,
	})
}

func (s *Server) executeTriggeredRun(
	ctx context.Context,
	tr *AgentTrigger,
	ag *Agent,
	triggerKind string,
	provenance manifest.Provenance,
	inputText string,
) (*Run, error) {
	dec := s.EvaluateTriggerIntake(ctx, IntakeRequest{
		WorkspaceID:      tr.WorkspaceID,
		AgentID:          ag.ID,
		TriggerID:        tr.ID,
		TriggerKind:      triggerKind,
		Provenance:       provenance,
		IsTestRun:        false,
		PinnedRevisionID: tr.PinnedRevisionID,
		InputText:        inputText,
	})
	if !dec.Accepted || dec.Spec == nil {
		if dec.ErrorCode == "quota_exceeded" {
			return nil, ErrWorkspaceQuotaHit
		}
		return nil, fmt.Errorf("trigger intake rejected (%s: %s)", dec.ErrorCode, dec.Reason)
	}
	runObj, err := s.executeTriggeredRunWithSpec(ctx, tr, ag, dec.Spec, triggerKind, provenance, inputText)
	if err == nil && runObj != nil {
		s.bindIntakeRunID(dec.Record.ID, runObj.ID)
	}
	return runObj, err
}

func (s *Server) executeTriggeredRunWithSpec(
	ctx context.Context,
	tr *AgentTrigger,
	ag *Agent,
	spec *rpc.AgentRuntimeSpec,
	triggerKind string,
	provenance manifest.Provenance,
	inputText string,
) (*Run, error) {
	startTime := s.clock().UTC()

	var trigResp *rpc.TriggerRunResp
	if s.engineClient != nil {
		var err error
		trigResp, err = s.callEngineTrigger(ctx, rpc.TriggerRunReq{
			WorkspaceID:   tr.WorkspaceID,
			AgentID:       ag.ID,
			RevisionID:    spec.RevisionID,
			TriggerID:     tr.ID,
			TriggerKind:   triggerKind,
			InputText:     inputText,
			Provenance:    provenance,
			IsTestRun:     false,
			AgentSnapshot: spec,
		})
		if err != nil {
			return nil, err
		}
	} else {
		trigResp = s.runLocalFallback(ctx, tr.WorkspaceID, spec, inputText, false)
	}

	endTime := s.clock().UTC()
	// F-438: Sanitize persisted trigger input through GP-8 static redaction (zero raw secret/PII or {{PII_...}} tokens).
	safeStoredInput := inputText
	if s.guardClient != nil && strings.TrimSpace(inputText) != "" {
		if san, allowed, gErr := s.sanitizeTriggerInputGP8(ctx, tr.WorkspaceID, ag.ID, inputText, provenance); gErr != nil {
			safeStoredInput = "[안전 검사를 통과하지 못한 트리거 입력]"
		} else if !allowed {
			if san != "" {
				safeStoredInput = san
			} else {
				safeStoredInput = "[민감정보가 가려진 트리거 입력]"
			}
		} else if san != "" {
			safeStoredInput = san
		}
	}
	runObj := mapTriggerRespToRun(tr.WorkspaceID, ag, safeStoredInput, false, startTime, endTime, trigResp)
	if s.guardClient != nil && strings.TrimSpace(runObj.OutputText) != "" {
		if sanOut, allowedOut, gErr := s.sanitizeTriggerInputGP8(ctx, tr.WorkspaceID, ag.ID, runObj.OutputText, manifest.ProvenanceModel); gErr == nil {
			if !allowedOut {
				if sanOut != "" {
					runObj.OutputText = sanOut
				} else {
					runObj.OutputText = "[민감정보가 가려진 실행 결과]"
				}
			} else if sanOut != "" {
				runObj.OutputText = sanOut
			}
		}
	}
	switch triggerKind {
	case "webhook":
		runObj.TriggerLabel = "웹훅"
	case "schedule":
		runObj.TriggerLabel = "예약 실행"
	case "condition_watch":
		runObj.TriggerLabel = "조건 감시"
	}

	var storedAppr *Approval
	if trigResp.PendingApproval != nil {
		storedAppr = approvalFromPendingRPC(tr.WorkspaceID, runObj.ID, ag.ID, ag.Name, trigResp.PendingApproval, endTime)
		runObj.PendingApprovalID = storedAppr.ID
	}

	nowStr := endTime.Format(time.RFC3339)
	s.mu.Lock()
	if storedAppr != nil {
		s.approvals[storedAppr.ID] = storedAppr
	}
	s.runs[runObj.ID] = runObj
	if curAg := s.agents[ag.ID]; curAg != nil {
		curAg.LastRunStatus = runObj.Status
		curAg.LastRunAt = nowStr
	}
	if curTr := s.triggers[tr.ID]; curTr != nil && triggerKind == "webhook" {
		curTr.LastFiredAt = nowStr
	}
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	_, _ = s.usageMeter.Record(tr.WorkspaceID, "run_count", 1)
	if tokens := int64(trigResp.PromptTokens + trigResp.OutputTokens); tokens > 0 {
		_, _ = s.usageMeter.Record(tr.WorkspaceID, "model_token_count", tokens)
	}

	if storedAppr != nil {
		s.notifyRouter.Route(NotifyInput{
			WorkspaceID:  tr.WorkspaceID,
			AgentID:      ag.ID,
			AgentName:    ag.Name,
			EventKind:    "approval_request",
			Title:        fmt.Sprintf("%s · 승인 요청", ag.Name),
			Body:         fmt.Sprintf("%s 실행 전 확인이 필요해요.", storedAppr.ActionName),
			TargetRef:    storedAppr.ID,
			ApprovalID:   storedAppr.ID,
			RunID:        runObj.ID,
			SSEEventType: "approval_created",
		})
	}
	s.notifyRouter.PublishSSE("run_updated", tr.WorkspaceID, "", map[string]any{
		"run_id":   runObj.ID,
		"agent_id": ag.ID,
		"status":   runObj.Status,
	})
	s.persistState()
	return cloneRun(runObj), nil
}

func intakeRejectionMessageKo(errCode, reason string) string {
	switch errCode {
	case "agent_paused", "agent_deleting", "agent_draft":
		return "에이전트가 멈춰 있어 실행할 수 없어요."
	case "quota_exceeded":
		return "워크스페이스 사용 한도에 도달해 새 실행을 멈췄어요."
	case "rate_limit_exceeded":
		return "에이전트 실행 요청이 너무 많아 잠시 후 다시 시도해 주세요."
	case "chain_depth_exceeded":
		return "자기 호출 연속 실행 깊이 상한을 넘어 실행을 막았어요."
	case "delegation_forbidden":
		return "에이전트 간 직접 위임 실행은 허용되지 않아요."
	case "autonomy_l0":
		return "자율 수준이 L0이라 자동 트리거로 실행할 수 없어요."
	case "brain_version_erased":
		return "지운 Brain 버전이 연결되어 있어 실행을 막았어요."
	case "plugin_revoked":
		return "회수된 플러그인이 포함되어 있어 안전을 위해 실행을 막았어요."
	case "revision_integrity_failed", "brain_integrity_failed":
		return "에이전트 뇌 또는 리비전 무결성 검증에 실패해 안전을 위해 실행을 막았어요."
	default:
		if strings.TrimSpace(reason) != "" {
			return reason
		}
		return "요청을 실행할 수 없어요."
	}
}

func verifyLocalWebhookHMAC(rawSecret string, payload []byte, signature string) bool {
	if rawSecret == "" || strings.TrimSpace(signature) == "" {
		return false
	}
	sigHex := strings.TrimSpace(signature)
	if len(sigHex) >= 7 && strings.EqualFold(sigHex[:7], "sha256=") {
		sigHex = sigHex[7:]
	}
	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil || len(sigBytes) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, []byte(rawSecret))
	mac.Write(payload)
	expected := mac.Sum(nil)
	return hmac.Equal(expected, sigBytes)
}

// --- Internal Helpers ---

func (s *Server) getWorkspaceAgent(wsID, agentID string) (*Agent, bool) {
	s.mu.RLock()
	ag, ok := s.agents[agentID]
	if !ok || ag.WorkspaceID != wsID || ag.State == "deleting" {
		s.mu.RUnlock()
		return nil, false
	}
	cp := cloneAgent(ag)
	s.mu.RUnlock()

	if liveB, ok := s.brainStore.GetLive(agentID); ok {
		cp.Brain = liveB
		cp.LiveBrainVersion = liveB.VersionNumber
	}
	cp.BrainVersions = s.brainStore.ListVersions(agentID)
	return cp, true
}

func (s *Server) getUserSettings(accountID string) *UserSettings {
	s.mu.RLock()
	st, ok := s.settingsByAcct[accountID]
	s.mu.RUnlock()
	if !ok || st.Theme == "" {
		st = DefaultUserSettings()
	}
	if st.FontSizeScale == "" {
		st.FontSizeScale = "normal"
	}
	if strings.TrimSpace(st.Timezone) == "" {
		if acct, okAcct := s.authSvc.GetAccount(accountID); okAcct && acct != nil && strings.TrimSpace(acct.Timezone) != "" {
			st.Timezone = strings.TrimSpace(acct.Timezone)
		} else {
			st.Timezone = "Asia/Seoul"
		}
	}
	return &st
}

func (s *Server) agentRespondChannels(wsID, agentID string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	ag := s.agents[agentID]
	if ag == nil || ag.WorkspaceID != wsID {
		return nil
	}
	var out []string
	seen := make(map[string]bool)
	for _, b := range ag.Blocks {
		if !b.Enabled || b.Kind != "channel" || b.Slot != "respond" {
			continue
		}
		ch := strings.TrimSpace(b.BlockID)
		if b.Config != nil {
			if raw, ok := b.Config["channel"].(string); ok && strings.TrimSpace(raw) != "" {
				ch = strings.TrimSpace(raw)
			} else if raw, ok := b.Config["channel_kind"].(string); ok && strings.TrimSpace(raw) != "" {
				ch = strings.TrimSpace(raw)
			}
		}
		if ch == "" {
			ch = strings.TrimSpace(b.PluginID)
		}
		if ch != "" && !seen[ch] {
			seen[ch] = true
			out = append(out, ch)
		}
	}
	return out
}

func sanitizeDeviceLabel(ua string) string {
	s := strings.TrimSpace(ua)
	if s == "" {
		return "웹 브라우저"
	}
	low := strings.ToLower(s)
	browser := "웹 브라우저"
	switch {
	case strings.Contains(low, "edg/"):
		browser = "Edge"
	case strings.Contains(low, "chrome/") && !strings.Contains(low, "chromium"):
		browser = "Chrome"
	case strings.Contains(low, "safari/") && !strings.Contains(low, "chrome/"):
		browser = "Safari"
	case strings.Contains(low, "firefox/"):
		browser = "Firefox"
	case strings.Contains(low, "curl/"):
		browser = "CLI/API"
	}
	osName := ""
	switch {
	case strings.Contains(low, "iphone") || strings.Contains(low, "ipad"):
		osName = "iOS"
	case strings.Contains(low, "android"):
		osName = "Android"
	case strings.Contains(low, "mac os x") || strings.Contains(low, "macintosh"):
		osName = "macOS"
	case strings.Contains(low, "windows"):
		osName = "Windows"
	case strings.Contains(low, "linux"):
		osName = "Linux"
	}
	if osName != "" {
		return browser + " (" + osName + ")"
	}
	return browser
}

func (s *Server) fetchSandboxStatus(ctx context.Context) SandboxStatusDTO {
	if s.sandboxdClient != nil {
		if resp, err := s.callSandboxStatus(ctx); err == nil && resp != nil {
			return SandboxStatusDTO{
				Mode:          string(resp.Mode),
				Healthy:       resp.Mode != rpc.IsolationNone,
				Label:         resp.RuntimeName,
				Detail:        resp.WarningBanner,
				LastCheckedAt: resp.CheckedAt.UTC().Format(time.RFC3339),
			}
		}
	}
	// F-502: Honestly report unavailable/no_isolation whenever sandboxd is unreachable or unconfigured.
	return SandboxStatusDTO{
		Mode:          string(rpc.IsolationNone),
		Healthy:       false,
		Label:         "unavailable",
		Detail:        "격리 공간을 확인할 수 없어 격리가 필요한 기능이 제한돼요.",
		LastCheckedAt: s.clock().UTC().Format(time.RFC3339),
	}
}

func (s *Server) sanitizeForMemoryGP8(ctx context.Context, wsID, agentID, content string) (sanitized string, allowed bool, err error) {
	if s.guardClient == nil {
		return content, true, nil
	}
	resp, err := s.callGuardCheck(ctx, rpc.GuardCheckReq{
		GP:            rpc.GP8,
		WorkspaceID:   wsID,
		AgentID:       agentID,
		Provenance:    manifest.ProvenanceOwner,
		StorageTarget: "memory",
		Content:       content,
	})
	if err != nil {
		return "", false, err
	}
	if resp == nil {
		return "", false, errors.New("empty guard response")
	}
	if resp.Verdict == rpc.VerdictBlock || resp.DataClass == manifest.DataClassC4 || resp.MemoryHeld {
		return resp.SanitizedText, false, nil
	}
	if resp.SanitizedText != "" || resp.Verdict == rpc.VerdictMask {
		return resp.SanitizedText, true, nil
	}
	return content, true, nil
}

func (s *Server) sanitizeTriggerInputGP8(ctx context.Context, wsID, agentID, content string, prov manifest.Provenance) (sanitized string, allowed bool, err error) {
	if s.guardClient == nil {
		return content, true, nil
	}
	if !prov.Valid() {
		prov = manifest.ProvenanceExternal
	}
	resp, err := s.callGuardCheck(ctx, rpc.GuardCheckReq{
		GP:            rpc.GP8,
		WorkspaceID:   wsID,
		AgentID:       agentID,
		Provenance:    prov,
		StorageTarget: "run_record",
		Content:       content,
	})
	if err != nil {
		return "", false, err
	}
	if resp == nil {
		return "", false, errors.New("empty guard response")
	}
	if resp.Verdict == rpc.VerdictBlock || resp.DataClass == manifest.DataClassC4 {
		return resp.SanitizedText, false, nil
	}
	if resp.SanitizedText != "" || resp.Verdict == rpc.VerdictMask {
		return resp.SanitizedText, true, nil
	}
	return content, true, nil
}

func (s *Server) fetchGuardEvents(ctx context.Context, wsID string, limit int) []GuardEventDTO {
	if s.guardClient != nil {
		if resp, err := s.callGuardEvents(ctx, wsID, limit); err == nil && resp != nil {
			s.mu.RLock()
			out := make([]GuardEventDTO, 0, len(resp.Events))
			for _, ev := range resp.Events {
				agID := ev.AgentID
				agName := ""
				// F-470: Resolve AgentID/AgentName from Run when Guard event only carries RunID!
				if agID == "" && ev.RunID != "" {
					if rObj := s.runs[ev.RunID]; rObj != nil && rObj.WorkspaceID == wsID {
						agID = rObj.AgentID
						agName = rObj.AgentName
					}
				}
				if agID != "" && agName == "" {
					if ag := s.agents[agID]; ag != nil && ag.WorkspaceID == wsID {
						agName = ag.Name
					}
				}
				rule := ev.RuleID
				if rule == "" {
					rule = string(ev.DataClass)
				}
				out = append(out, GuardEventDTO{
					ID:          ev.ID,
					AgentID:     agID,
					AgentName:   agName,
					RunID:       ev.RunID,
					Stage:       string(ev.GP),
					Verdict:     string(ev.Verdict),
					Rule:        rule,
					Destination: ev.Destination,
					Summary:     ev.Summary,
					CreatedAt:   ev.OccurredAt.UTC().Format(time.RFC3339),
				})
			}
			s.mu.RUnlock()
			return out
		}
	}
	s.mu.RLock()
	evs := append([]GuardEventDTO(nil), s.localGuardEvs[wsID]...)
	s.mu.RUnlock()
	if evs == nil {
		return []GuardEventDTO{}
	}
	return evs
}

func (s *Server) listMarketplaceDTOs(wsID string) []MarketPluginDTO {
	if results, err := s.marketSvc.SearchPlugins(wsID, marketplace.SearchQuery{}); err == nil {
		return s.mapPluginSliceToDTOs(wsID, results)
	}
	plugins, installed, agentIDs := s.marketSvc.ListPlugins(wsID)
	out := make([]MarketPluginDTO, 0, len(plugins))
	for _, p := range plugins {
		out = append(out, mapToMarketDTO(p, installed[p.Manifest.ID], agentIDs[p.Manifest.ID]))
	}
	return out
}

func (s *Server) listCustomMarketDTOs() []CustomMarketDTO {
	mkts := s.marketSvc.ListCustomMarkets()
	out := make([]CustomMarketDTO, 0, len(mkts))
	for _, m := range mkts {
		syncedAt := ""
		if !m.LastSyncedAt.IsZero() {
			syncedAt = m.LastSyncedAt.UTC().Format(time.RFC3339)
		}
		out = append(out, CustomMarketDTO{
			ID:             m.ID,
			Name:           m.Name,
			URL:            m.URL,
			PublicKeyHex:   m.PublicKeyHex,
			FingerprintHex: m.FingerprintHex,
			LastEdition:    m.LastEdition,
			LastSyncedAt:   syncedAt,
			Verified:       m.Verified,
			CreatedAt:      m.CreatedAt.Format(time.RFC3339),
		})
	}
	return out
}

func (s *Server) checkSaveTimeGP9(ctx context.Context, wsID, content string) (int, string, string) {
	if s.guardClient == nil || strings.TrimSpace(content) == "" {
		return 0, "", ""
	}
	gResp, gErr := s.callGuardCheck(ctx, rpc.GuardCheckReq{
		GP:          rpc.GP9,
		WorkspaceID: wsID,
		Provenance:  manifest.ProvenanceOwner,
		Content:     content,
	})
	if gErr != nil {
		return http.StatusServiceUnavailable, "guard_unavailable", "저장 안전 검사를 수행할 수 없어 저장을 막았어요."
	}
	if gResp != nil && (gResp.Verdict == rpc.VerdictBlock || (gResp.Verdict == rpc.VerdictMask && len(gResp.Findings) > 0) || gResp.InjectionTaint) {
		return http.StatusBadRequest, "guard_blocked", "민감정보, 개인정보 또는 보안 규칙 위반 내용이 포함되어 저장을 막았어요."
	}
	return 0, "", ""
}

func validateAllowedDomainsF440(domains []string) error {
	for _, raw := range domains {
		d := strings.ToLower(strings.TrimSpace(raw))
		if d == "" {
			continue
		}
		if strings.Contains(d, "*") {
			return fmt.Errorf("허용 도메인에는 와일드카드(*)를 사용할 수 없어요: %q (F-440)", raw)
		}
		if strings.Contains(d, "://") || strings.ContainsAny(d, "/ \t\r\n") {
			return fmt.Errorf("허용 도메인은 호스트 이름만 입력해 주세요: %q (F-440)", raw)
		}
		host := d
		if h, _, err := net.SplitHostPort(d); err == nil {
			host = h
		}
		host = strings.Trim(host, "[]")
		if net.ParseIP(host) != nil {
			return fmt.Errorf("허용 도메인에는 IP 주소를 직접 사용할 수 없어요: %q (F-440)", raw)
		}
	}
	return nil
}

func (s *Server) buildRuntimeSpec(ctx context.Context, wsID string, ag *Agent, revID, query string) (*rpc.AgentRuntimeSpec, error) {
	return s.buildRuntimeSpecWithContext(ctx, wsID, ag, revID, query, "", "default")
}

func (s *Server) buildRuntimeSpecWithContext(ctx context.Context, wsID string, ag *Agent, revID, query, actorAccountID, conversationID string) (*rpc.AgentRuntimeSpec, error) {
	rev, found := findRevision(ag.Revisions, revID)
	if !found && len(ag.Revisions) > 0 {
		rev = ag.Revisions[0]
	}

	var bVer *brain.Version
	if rev.BrainVersionID != "" {
		bVer, _ = s.brainStore.GetVersion(ag.ID, rev.BrainVersionID)
	}
	if bVer == nil {
		bVer, _ = s.brainStore.GetLive(ag.ID)
	}

	// F-204: Verify immutable Brain SHA-256 content integrity before execution (fail-closed!).
	if bVer != nil {
		if err := bVer.VerifyIntegrity(); err != nil {
			_, _ = s.auditSvc.Append(ctx, audit.AppendInput{
				EventKind:   "brain_integrity_failed",
				WorkspaceID: wsID,
				ActorKind:   "platform",
				TargetRefs:  []string{"agent:" + ag.ID, "brain:" + bVer.ID},
				Result:      "error",
			})
			return nil, fmt.Errorf("brain integrity verification failed: %w", err)
		}
	}

	s.mu.RLock()
	ws := s.workspaces[wsID]
	wsCap := manifest.AutonomyL2
	if ws != nil && ws.AutonomyCap.Valid() {
		wsCap = ws.AutonomyCap
	}
	history := append([]ChatMessageRecord(nil), s.chatHistory[wsID+":"+ag.ID]...)
	wsConns := s.copyWorkspaceConnectionsLocked(wsID)
	wsMPs := s.copyModelProvidersForWorkspaceLocked(wsID)
	disableUserGuards := s.disableUserGuardBlocks
	s.mu.RUnlock()

	actorID := strings.TrimSpace(actorAccountID)
	if actorID == "" {
		actorID = strings.TrimSpace(ag.OwnerID)
	}
	if actorID == "" && ws != nil {
		actorID = strings.TrimSpace(ws.OwnerID)
	}
	convID := strings.TrimSpace(conversationID)
	if convID == "" {
		convID = "default"
	}

	// Build rich ChatHistory for F-911 context assembly (including provenance, data_class, ExcludeFromContext, ExpiredAttachment).
	if len(history) > 24 {
		history = history[len(history)-24:]
	}
	chatMsgs := make([]rpc.ChatMessage, 0, len(history))
	for _, h := range history {
		if h.IsTestRun {
			continue
		}
		expiredAtt := false
		for _, att := range h.Attachments {
			if att.Expired {
				expiredAtt = true
				break
			}
		}
		prov := h.Provenance
		if !prov.Valid() {
			if h.Role == "user" {
				prov = manifest.ProvenanceOwner
			} else {
				prov = manifest.ProvenanceModel
			}
		}
		chatMsgs = append(chatMsgs, rpc.ChatMessage{
			ID:                 h.ID,
			Role:               h.Role,
			Content:            h.Content,
			Provenance:         prov,
			DataClass:          h.DataClass,
			ExcludeFromContext: h.ExcludeFromContext,
			ExpiredAttachment:  expiredAtt,
		})
	}

	// F-911: Load prior encrypted conversation summary if available.
	var priorSummary *rpc.ContextSnippet
	if sum, okSum, sErr := s.knowledgeSvc.GetConversationSummary(ctx, wsID, convID); sErr == nil && okSum && sum != nil && strings.TrimSpace(sum.Text) != "" {
		priorSummary = &rpc.ContextSnippet{
			ID:         sum.ID,
			Source:     "summary",
			Text:       sum.Text,
			Provenance: sum.Provenance,
			DataClass:  sum.DataClass,
		}
	}

	// F-124: Filter out disabled guard blocks, guard blocks in forbidden slots (context/think/act/record),
	// and user guard blocks when OD-112 DisableUserGuardBlocks is active.
	filteredBlocks := make([]RuntimeBlock, 0, len(rev.Blocks))
	var allowedDocIDs []string
	var allowedCollectionIDs []string
	for _, b := range rev.Blocks {
		if b.Kind == "guard" {
			switch b.Slot {
			case "context", "think", "act", "record":
				continue
			}
			if disableUserGuards && !b.IsDefaultGuard {
				continue
			}
		}
		if b.Enabled && b.Kind == "knowledge" && b.Config != nil {
			allowedDocIDs = append(allowedDocIDs, extractStringSlice(b.Config["doc_ids"])...)
			allowedCollectionIDs = append(allowedCollectionIDs, extractStringSlice(b.Config["collection_ids"])...)
			if singleDoc, ok := b.Config["doc_id"].(string); ok && strings.TrimSpace(singleDoc) != "" {
				allowedDocIDs = append(allowedDocIDs, strings.TrimSpace(singleDoc))
			}
			if singleCol, ok := b.Config["collection_id"].(string); ok && strings.TrimSpace(singleCol) != "" {
				allowedCollectionIDs = append(allowedCollectionIDs, strings.TrimSpace(singleCol))
			}
		}
		filteredBlocks = append(filteredBlocks, b)
	}

	// F-904: Pre-rank permission-filtered knowledge search (actor + agent + collection + temp conv boundary!).
	kHits, idxStateID, kErr := s.knowledgeSvc.SearchKnowledgeFiltered(ctx, knowledge.SearchFilter{
		WorkspaceID:          wsID,
		AgentID:              ag.ID,
		ActorAccountID:       actorID,
		ConversationID:       convID,
		Query:                query,
		AllowedDocIDs:        allowedDocIDs,
		AllowedCollectionIDs: allowedCollectionIDs,
		ExcludeSuspicious:    ag.ExcludeSuspiciousDocs,
		TopK:                 10,
	})
	kSearchFailed := kErr != nil
	kSnips := make([]rpc.ContextSnippet, 0, len(kHits))
	for _, h := range kHits {
		kSnips = append(kSnips, rpc.ContextSnippet{
			ID:         h.ChunkID,
			Source:     "knowledge",
			Text:       h.Text,
			Provenance: manifest.ProvenanceExternal,
			DataClass:  h.DataClass,
			Score:      h.Score,
		})
	}

	// F-908 / F-914: Relevance-filtered active memories (enforcing third-party min relevance & agent exclusion flags).
	memHits, _ := s.knowledgeSvc.SearchRelevantMemories(ctx, knowledge.MemorySearchFilter{
		WorkspaceID:       wsID,
		AgentID:           ag.ID,
		QueryText:         query,
		ExcludeExternal:   ag.ExcludeExternalMemories,
		ExcludeSuspicious: ag.ExcludeSuspiciousDocs,
		MaxResults:        8,
	})
	mSnips := make([]rpc.ContextSnippet, 0, len(memHits))
	for _, mh := range memHits {
		if mh.Item == nil {
			continue
		}
		mSnips = append(mSnips, rpc.ContextSnippet{
			ID:           mh.Item.ID,
			Source:       "memory",
			Text:         mh.Item.Content,
			Provenance:   mh.Item.Provenance,
			DataClass:    mh.Item.DataClass,
			Usage:        mh.Item.Usage,
			Subject:      mh.Item.Subject,
			SubjectLabel: mh.Item.SubjectLabel,
			Score:        mh.Score,
			Suspicion:    mh.Item.Suspicion,
		})
	}

	var wsLocale, wsTimezone string
	if ws != nil && ws.OwnerID != "" {
		if ownerAcct, ok := s.authSvc.GetAccount(ws.OwnerID); ok && ownerAcct != nil {
			wsLocale = ownerAcct.Language
			wsTimezone = ownerAcct.Timezone
		}
		if wsTimezone == "" {
			if st := s.getUserSettings(ws.OwnerID); st != nil && st.Timezone != "" {
				wsTimezone = st.Timezone
			}
		}
	}

	spec := &rpc.AgentRuntimeSpec{
		AgentID:               ag.ID,
		AgentName:             ag.Name,
		RevisionID:            rev.ID,
		RevisionNumber:        rev.RevisionNumber,
		AutonomyLevel:         ag.AutonomyLevel,
		WorkspaceCap:          wsCap,
		Locale:                wsLocale,
		Timezone:              wsTimezone,
		ModelMaxInputTokens:   8192,
		PriorSummary:          priorSummary,
		KnowledgeIndexStateID: idxStateID,
		KnowledgeSearchFailed: kSearchFailed,
		Blocks:                blocksToRPC(wsID, ag.ID, filteredBlocks, s.marketSvc, wsConns, wsMPs, s.clock().UTC()),
		KnowledgeSnippets:     kSnips,
		MemorySnippets:        mSnips,
		ChatHistory:           chatMsgs,
	}
	if bVer != nil {
		spec.BrainVersionID = bVer.ID
		spec.BrainVersionNumber = bVer.VersionNumber
		spec.BrainContentHash = bVer.SHA256
		spec.AutonomyLevel = bVer.AutonomyLevel
		spec.Persona = bVer.Persona
		spec.Skills = append([]string(nil), bVer.Skills...)
		spec.PolicyDo = append([]string(nil), bVer.PolicyDo...)
		spec.PolicyDont = append([]string(nil), bVer.PolicyDont...)
		spec.PolicyAskFirst = append([]string(nil), bVer.PolicyAskFirst...)
		spec.AllowedDomains = append([]string(nil), bVer.AllowedDomains...)
		spec.UnparsedChunks = append([]string(nil), bVer.UnparsedChunks...)
		if bVer.Budgets != nil {
			budCopy := *bVer.Budgets
			spec.Budgets = &budCopy
		}
	}
	return spec, nil
}

func (s *Server) runLocalFallback(ctx context.Context, wsID string, spec *rpc.AgentRuntimeSpec, msg string, isTest bool) *rpc.TriggerRunResp {
	now := s.clock().UTC()
	runID := newCoreID("run")

	// If guard client is wired, still enforce GP-1 intake check!
	intakeVerdict := rpc.VerdictAllow
	guardBlocks := 0
	if s.guardClient != nil {
		if gResp, err := s.callGuardCheck(ctx, rpc.GuardCheckReq{
			GP:          rpc.GP1,
			WorkspaceID: wsID,
			RunID:       runID,
			Provenance:  manifest.ProvenanceOwner,
			Content:     msg,
		}); err == nil && gResp != nil {
			intakeVerdict = gResp.Verdict
			if gResp.Verdict == rpc.VerdictBlock {
				guardBlocks++
				return &rpc.TriggerRunResp{
					RunID:          runID,
					Status:         "blocked",
					RevisionID:     spec.RevisionID,
					BrainVersionID: spec.BrainVersionID,
					ResponseText:   "가드가 민감정보 또는 위험한 요청을 감지해 실행을 막았어요.",
					GuardBlocks:    1,
					LatencyMs:      15,
					Steps: []rpc.StepRecord{
						{StepID: "s1", Stage: "trigger", Status: "completed", Summary: "요청 접수", StartedAt: now, FinishedAt: now},
						{StepID: "s2", Stage: "intake_guard", Status: "blocked", GuardVerdict: rpc.VerdictBlock, Summary: "GP-1 차단", StartedAt: now, FinishedAt: now},
					},
				}
			}
		}
	}

	prefix := ""
	if isTest {
		prefix = "[시험 실행] "
	}
	reply := fmt.Sprintf("%s%s (뇌 v%d · r%d): %q 요청을 안전하게 확인했어요.",
		prefix, spec.AgentName, spec.BrainVersionNumber, spec.RevisionNumber, msg)
	if spec.Persona != "" {
		reply += "\n\n적용된 성격: " + spec.Persona
	}
	if len(spec.KnowledgeSnippets) > 0 {
		reply += fmt.Sprintf("\n참고한 자료 조각: %d건", len(spec.KnowledgeSnippets))
	}

	return &rpc.TriggerRunResp{
		RunID:          runID,
		Status:         "completed",
		RevisionID:     spec.RevisionID,
		BrainVersionID: spec.BrainVersionID,
		ResponseText:   reply,
		GuardBlocks:    guardBlocks,
		LatencyMs:      25,
		PromptTokens:   max(16, len(msg)),
		OutputTokens:   max(24, len(reply)/2),
		Steps: []rpc.StepRecord{
			{StepID: "s1", Stage: "trigger", Status: "completed", Summary: "사용자 메시지 접수", StartedAt: now, FinishedAt: now},
			{StepID: "s2", Stage: "intake_guard", Status: "completed", GuardVerdict: intakeVerdict, Summary: "들어오는 내용 안전 검사 통과", StartedAt: now, FinishedAt: now},
			{StepID: "s3", Stage: "think", Status: "completed", Summary: fmt.Sprintf("뇌 v%d 적용 판단 완료", spec.BrainVersionNumber), StartedAt: now, FinishedAt: now},
			{StepID: "s4", Stage: "respond", Status: "completed", GuardVerdict: rpc.VerdictAllow, Summary: "안전한 답변 전달", StartedAt: now, FinishedAt: now},
		},
	}
}

func (s *Server) recordRunAndChat(wsID, agentID, userMsg, reply string, runObj *Run, isTest bool) {
	_, _ = s.recordRunAndChatDetailed(wsID, agentID, "default", userMsg, reply, runObj, isTest, false, nil)
}

func (s *Server) recordRunAndChatDetailed(wsID, agentID, convID, userMsg, reply string, runObj *Run, isTest, inputMasked bool, attachments []ChatAttachmentRef) (ChatMessageRecord, ChatMessageRecord) {
	nowStr := s.clock().UTC().Format(time.RFC3339)
	key := wsID + ":" + agentID

	userRec := ChatMessageRecord{
		ID:             newCoreID("msg"),
		ConversationID: convID,
		Role:           "user",
		Content:        userMsg,
		Provenance:     manifest.ProvenanceOwner,
		Timestamp:      nowStr,
		IsTestRun:      isTest,
		InputMasked:    inputMasked,
		Attachments:    append([]ChatAttachmentRef(nil), attachments...),
	}
	asstRec := ChatMessageRecord{
		ID:             newCoreID("msg"),
		ConversationID: convID,
		Role:           "assistant",
		Content:        reply,
		Provenance:     manifest.ProvenanceModel,
		Timestamp:      nowStr,
		RunID:          runObj.ID,
		IsTestRun:      isTest,
	}

	s.mu.Lock()
	s.runs[runObj.ID] = runObj
	// F-322: Test runs NEVER mutate agent operational LastRunStatus/LastRunAt!
	if !isTest {
		if ag := s.agents[agentID]; ag != nil {
			ag.LastRunStatus = runObj.Status
			ag.LastRunAt = nowStr
		}
	}
	hist := s.chatHistory[key]
	hist = append(hist, userRec, asstRec)
	if len(hist) > 200 {
		hist = hist[len(hist)-200:]
	}
	s.chatHistory[key] = hist
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()
	return userRec, asstRec
}

func mapTriggerRespToRun(wsID string, ag *Agent, input string, isTest bool, started, finished time.Time, resp *rpc.TriggerRunResp) *Run {
	runID := resp.RunID
	if runID == "" {
		runID = newCoreID("run")
	}
	trigLabel := "직접 대화"
	if isTest {
		trigLabel = "시험 실행"
	}
	dur := resp.LatencyMs
	if dur <= 0 {
		dur = max(1, finished.Sub(started).Milliseconds())
	}
	return &Run{
		ID:                    runID,
		WorkspaceID:           wsID,
		AgentID:               ag.ID,
		AgentName:             ag.Name,
		TriggerLabel:          trigLabel,
		InputText:             input,
		OutputText:            resp.ResponseText,
		Status:                resp.Status,
		OverallStatus:         resp.OverallStatus,
		TerminationReason:     resp.TerminationReason,
		ExternalReadMark:      resp.ExternalReadMark,
		IsTestRun:             isTest,
		RevisionID:            resp.RevisionID,
		RevisionNumber:        ag.LiveRevisionNumber,
		BrainVersion:          ag.LiveBrainVersion,
		DurationMs:            dur,
		PromptTokens:          resp.PromptTokens,
		OutputTokens:          resp.OutputTokens,
		GuardBlocks:           resp.GuardBlocks,
		StartedAt:             started.UTC().Format(time.RFC3339),
		FinishedAt:            finished.UTC().Format(time.RFC3339),
		Steps:                 mapRPCSteps(resp.Steps),
		SimulatedActions:      append([]rpc.SimulatedAction(nil), resp.SimulatedActions...),
		WouldRequireApprovals: append([]rpc.WouldApproveRecord(nil), resp.WouldRequireApprovals...),
		FilteredInstructions:  append([]rpc.FilteredInstruction(nil), resp.FilteredInstructions...),
		ContextUsedItemIDs:    append([]string(nil), resp.ContextUsedItemIDs...),
		ContextIndexStateID:   resp.ContextIndexStateID,
	}
}

func mapRPCSteps(in []rpc.StepRecord) []RunStep {
	out := make([]RunStep, 0, len(in))
	for _, st := range in {
		out = append(out, RunStep{
			ID:           st.StepID,
			Stage:        st.Stage,
			Title:        stageTitleKo(st.Stage),
			Status:       st.Status,
			GuardVerdict: string(st.GuardVerdict),
			Summary:      st.Summary,
			DurationMs:   st.FinishedAt.Sub(st.StartedAt).Milliseconds(),
			Timestamp:    st.StartedAt.UTC().Format(time.RFC3339),
		})
	}
	return out
}

func stageTitleKo(stage string) string {
	switch stage {
	case "trigger":
		return "시작"
	case "intake_guard":
		return "들어오는 내용 검사"
	case "context":
		return "기억과 자료"
	case "think":
		return "생각"
	case "action_guard":
		return "행동 전 검사"
	case "act":
		return "행동"
	case "result":
		return "결과 검사"
	case "respond":
		return "답하기"
	case "record":
		return "기록"
	default:
		return stage
	}
}

func extractReauthToken(r *http.Request, bodyTok string) string {
	if h := strings.TrimSpace(r.Header.Get("X-Reauth-Token")); h != "" {
		return h
	}
	return strings.TrimSpace(bodyTok)
}

func nextRevisionNumber(revs []AgentRevision) int {
	maxNum := 0
	for _, r := range revs {
		if r.RevisionNumber > maxNum {
			maxNum = r.RevisionNumber
		}
	}
	return maxNum + 1
}

func findRevision(revs []AgentRevision, id string) (AgentRevision, bool) {
	for _, r := range revs {
		if r.ID == id {
			return r, true
		}
	}
	return AgentRevision{}, false
}

func resolveRevisionAlias(ag *Agent, ref, fallback string) string {
	switch strings.TrimSpace(ref) {
	case "":
		return fallback
	case "live":
		return ag.LiveRevisionID
	case "candidate":
		if ag.CandidateRevisionID != "" {
			return ag.CandidateRevisionID
		}
		return ag.LiveRevisionID
	case "latest":
		if ag.LatestRevisionID != "" {
			return ag.LatestRevisionID
		}
		return ag.LiveRevisionID
	default:
		if n, err := strconv.Atoi(strings.TrimPrefix(ref, "r")); err == nil {
			for _, rev := range ag.Revisions {
				if rev.RevisionNumber == n {
					return rev.ID
				}
			}
		}
		return ref
	}
}

func guardSummaryLabel(blocks int) string {
	if blocks > 0 {
		return fmt.Sprintf("차단 %d건", blocks)
	}
	return "통과"
}

func (s *Server) copyWorkspaceConnectionsLocked(wsID string) map[string]*Connection {
	out := make(map[string]*Connection)
	for id, c := range s.connections {
		if c != nil && c.WorkspaceID == wsID {
			cp := *c
			out[id] = &cp
		}
	}
	return out
}

func approvalFromPendingRPC(wsID, runID, agentID, agentName string, pa *rpc.PendingApproval, now time.Time) *Approval {
	if pa == nil {
		return nil
	}
	id := pa.ApprovalID
	if id == "" {
		id = newCoreID("appr")
	}
	actName := pa.ToolName
	if actName == "" {
		actName = pa.ActionKind
	}
	if actName == "" {
		actName = pa.Kind
	}
	createdAt := pa.CreatedAt
	if createdAt.IsZero() {
		createdAt = now
	}
	expiresAt := ""
	if !pa.ExpiresAt.IsZero() {
		expiresAt = pa.ExpiresAt.UTC().Format(time.RFC3339)
	}
	var parsedArgs map[string]any
	if pa.ParsedArgs != nil {
		parsedArgs = make(map[string]any, len(pa.ParsedArgs))
		for k, v := range pa.ParsedArgs {
			parsedArgs[k] = v
		}
	}
	return &Approval{
		ID:                    id,
		WorkspaceID:           wsID,
		RunID:                 runID,
		AgentID:               agentID,
		AgentName:             agentName,
		Kind:                  pa.Kind,
		ActionName:            actName,
		Destination:           pa.Destination,
		Reason:                pa.Reason,
		ParsedArgs:            parsedArgs,
		OutboundSummary:       pa.OutboundSummary,
		RiskLevel:             pa.RiskLevel,
		AlwaysApproveRequired: pa.AlwaysApprove,
		AllowedScopes:         append([]string(nil), pa.AllowedScopes...),
		GuardRule:             pa.GuardRule,
		GuardStage:            pa.GuardStage,
		MaskedPreview:         pa.MaskedPreview,
		Status:                "pending",
		ExpiresAt:             expiresAt,
		CreatedAt:             createdAt.UTC().Format(time.RFC3339),
	}
}

func (s *Server) writeEngineError(w http.ResponseWriter, err error, fallbackCode string) {
	if err == nil {
		writeError(w, http.StatusBadGateway, fallbackCode, "엔진 처리 중 알 수 없는 오류가 발생했어요.")
		return
	}
	msg := err.Error()
	low := strings.ToLower(msg)
	switch {
	case strings.Contains(low, "paused"):
		writeError(w, http.StatusConflict, "agent_paused", "에이전트가 멈춰 있어 실행할 수 없어요.")
	case strings.Contains(low, "not found"):
		writeError(w, http.StatusNotFound, "run_not_found", "실행 기록을 찾을 수 없어요.")
	case strings.Contains(low, "hash mismatch") || strings.Contains(low, "args_hash"):
		writeError(w, http.StatusConflict, "args_hash_mismatch", "승인된 인자와 실행 인자가 일치하지 않아 안전을 위해 중단했어요.")
	case strings.Contains(low, "always-approve") || strings.Contains(low, "disallowed scope") || strings.Contains(low, "not permitted for this action"):
		writeError(w, http.StatusBadRequest, "scope_not_allowed", "이 작업에는 요청한 허용 범위를 사용할 수 없어요.")
	case strings.Contains(low, "guard") || strings.Contains(low, "keys"):
		writeError(w, http.StatusServiceUnavailable, "guard_unavailable", "보안 검사 또는 키 서비스를 사용할 수 없어 안전을 위해 중단했어요.")
	case strings.Contains(low, "invalid request") || strings.Contains(low, "edited_text") || strings.Contains(low, "unsupported resume decision"):
		writeError(w, http.StatusBadRequest, "invalid_request", msg)
	default:
		writeError(w, http.StatusBadGateway, fallbackCode, msg)
	}
}
