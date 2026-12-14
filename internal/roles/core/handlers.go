// SPDX-License-Identifier: AGPL-3.0-only
package core

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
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
	resp := s.marketSvc.CheckPluginExecution(req)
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
	case path == "/auth/login" && r.Method == http.MethodPost:
		s.handleLogin(w, r)
		return
	case path == "/auth/refresh" && r.Method == http.MethodPost:
		s.handleRefresh(w, r)
		return
	case path == "/auth/logout" && r.Method == http.MethodPost:
		s.handleLogout(w, r)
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

	// Workspaces & Members (CP-04)
	case path == "/workspaces" && r.Method == http.MethodGet:
		s.handleListWorkspaces(w, r, ra)
		return
	case path == "/workspaces" && r.Method == http.MethodPost:
		s.handleCreateWorkspace(w, r, ra)
		return
	case strings.HasPrefix(path, "/workspaces/") && strings.HasSuffix(path, "/members") && r.Method == http.MethodPost:
		wsID := strings.TrimSuffix(strings.TrimPrefix(path, "/workspaces/"), "/members")
		s.handleAddWorkspaceMember(w, r, ra, wsID)
		return

	// Agents, Assembly, Revisions, Brain, Chat, Compare, Emergency Stop (CP-15..CP-18)
	case path == "/agents" && r.Method == http.MethodGet:
		s.handleListAgents(w, r, ra)
		return
	case path == "/agents" && r.Method == http.MethodPost:
		s.handleCreateAgent(w, r, ra)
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
	case path == "/approvals" && r.Method == http.MethodGet:
		s.handleListApprovals(w, r, ra)
		return
	case strings.HasPrefix(path, "/approvals/") && strings.HasSuffix(path, "/decide") && r.Method == http.MethodPost:
		apprID := strings.TrimSuffix(strings.TrimPrefix(path, "/approvals/"), "/decide")
		s.handleDecideApproval(w, r, ra, apprID)
		return

	// Marketplace (CP-28..CP-30)
	case path == "/marketplace" && r.Method == http.MethodGet:
		s.handleGetMarketplace(w, r, ra)
		return
	case path == "/marketplace/custom" && r.Method == http.MethodPost:
		s.handleAddCustomMarket(w, r, ra)
		return
	case strings.HasPrefix(path, "/marketplace/custom/") && r.Method == http.MethodDelete:
		s.handleRemoveCustomMarket(w, r, ra, strings.TrimPrefix(path, "/marketplace/custom/"))
		return
	case path == "/marketplace/install" && r.Method == http.MethodPost:
		s.handleInstallPlugin(w, r, ra)
		return
	case path == "/marketplace/uninstall" && r.Method == http.MethodPost:
		s.handleUninstallPlugin(w, r, ra)
		return
	case path == "/marketplace/rate" && r.Method == http.MethodPost:
		s.handleRatePlugin(w, r, ra)
		return

	// Security Center & Audit Verify (CP-10)
	case path == "/security/overview" && r.Method == http.MethodGet:
		s.handleSecurityOverview(w, r, ra)
		return
	case path == "/security/audit/verify" && r.Method == http.MethodPost:
		s.handleVerifyAudit(w, r, ra)
		return

	// Connections (CP-08)
	case path == "/connections" && r.Method == http.MethodGet:
		s.handleListConnections(w, r, ra)
		return
	case path == "/connections" && r.Method == http.MethodPost:
		s.handleAddConnection(w, r, ra)
		return
	case strings.HasPrefix(path, "/connections/") && r.Method == http.MethodDelete:
		s.handleDeleteConnection(w, r, ra, strings.TrimPrefix(path, "/connections/"))
		return

	// Knowledge & Memory (CP-34, CP-35)
	case path == "/knowledge" && r.Method == http.MethodGet:
		s.handleListKnowledge(w, r, ra)
		return
	case path == "/knowledge" && r.Method == http.MethodPost:
		s.handleUploadKnowledge(w, r, ra)
		return
	case strings.HasPrefix(path, "/knowledge/") && r.Method == http.MethodDelete:
		s.handleDeleteKnowledge(w, r, ra, strings.TrimPrefix(path, "/knowledge/"))
		return
	case path == "/memories" && r.Method == http.MethodGet:
		s.handleListMemories(w, r, ra)
		return
	case strings.HasPrefix(path, "/memories/") && r.Method == http.MethodDelete:
		s.handleDeleteMemory(w, r, ra, strings.TrimPrefix(path, "/memories/"))
		return

	// Notifications & Settings & SSE Stream (CP-02, CP-32)
	case path == "/notifications" && r.Method == http.MethodGet:
		s.handleListNotifications(w, r, ra)
		return
	case path == "/notifications/read-all" && r.Method == http.MethodPost:
		s.handleMarkNotificationsRead(w, r, ra)
		return
	case path == "/settings" && r.Method == http.MethodGet:
		s.handleGetSettings(w, r, ra)
		return
	case path == "/settings" && r.Method == http.MethodPut:
		s.handleUpdateSettings(w, r, ra)
		return
	case path == "/events/stream" && r.Method == http.MethodGet:
		s.notifyRouter.ServeStream(w, r, ra.principal.AccountID, ra.wsID)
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
			s.handleDeleteAgent(w, r, ra, agentID)
		default:
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "허용되지 않은 메서드예요.")
		}
		return
	}

	switch {
	case len(parts) == 2 && parts[1] == "assembly" && r.Method == http.MethodPut:
		s.handleUpdateAssembly(w, r, ra, agentID)
	case len(parts) == 3 && parts[1] == "revisions" && parts[2] == "promote" && r.Method == http.MethodPost:
		s.handlePromoteRevision(w, r, ra, agentID)
	case len(parts) == 3 && parts[1] == "revisions" && parts[2] == "rollback" && r.Method == http.MethodPost:
		s.handleRollbackRevision(w, r, ra, agentID)
	case len(parts) == 2 && parts[1] == "brain" && r.Method == http.MethodGet:
		s.handleGetBrain(w, r, ra, agentID)
	case len(parts) == 2 && parts[1] == "brain" && r.Method == http.MethodPost:
		s.handleSaveBrain(w, r, ra, agentID)
	case len(parts) == 3 && parts[1] == "brain" && parts[2] == "diff" && r.Method == http.MethodGet:
		s.handleDiffBrain(w, r, ra, agentID)
	case len(parts) == 3 && parts[1] == "brain" && parts[2] == "rollback" && r.Method == http.MethodPost:
		s.handleRollbackBrain(w, r, ra, agentID)
	case len(parts) == 2 && parts[1] == "chat" && r.Method == http.MethodPost:
		s.handleChat(w, r, ra, agentID)
	case len(parts) == 2 && parts[1] == "chat" && r.Method == http.MethodGet:
		s.handleGetChatHistory(w, r, ra, agentID)
	case len(parts) == 2 && parts[1] == "compare" && r.Method == http.MethodPost:
		s.handleCompare(w, r, ra, agentID)
	case len(parts) == 4 && parts[1] == "compare" && parts[3] == "pick" && r.Method == http.MethodPost:
		s.handlePickCompareWinner(w, r, ra, agentID, parts[2])
	case len(parts) == 2 && parts[1] == "emergency-stop" && r.Method == http.MethodPost:
		s.handleEmergencyStop(w, r, ra, agentID)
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
	for _, m := range s.memberships {
		if m.AccountID == accountID {
			return m.WorkspaceID, m.Role, true
		}
	}
	return "", "", false
}

func (s *Server) checkPermission(w http.ResponseWriter, r *http.Request, ra reqAuth, perm Permission) bool {
	if Authorize(ra.role, perm) {
		return true
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "access_denied",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"perm:" + string(perm)},
		Result:         "denied",
	})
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
			Initialized:      false,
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
			Knowledge:        []KnowledgeDocDTO{},
			Memories:         []MemoryItemDTO{},
			AuditStatus:      AuditStatusDTO{Valid: true, TotalEntries: 0},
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
		Email         string `json:"email"`
		Password      string `json:"password"`
		DisplayName   string `json:"display_name"`
		WorkspaceName string `json:"workspace_name"`
		PreviewAck    bool   `json:"preview_ack"`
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

	acct, err := s.authSvc.CreateAccount(req.Email, req.Password, req.DisplayName, true)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_setup", err.Error())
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
			writeError(w, http.StatusServiceUnavailable, "keys_unavailable", "계정 키 생성에 실패했어요.")
			return
		}
		if _, err := s.keysClient.CreateWorkspaceKeys(r.Context(), wsID); err != nil {
			writeError(w, http.StatusServiceUnavailable, "keys_unavailable", "워크스페이스 키 생성에 실패했어요.")
			return
		}
	}

	tokens, err := s.authSvc.CreateSession(acct.ID, "setup-wizard")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "session_failed", err.Error())
		return
	}

	s.mu.Lock()
	s.initialized = true
	s.workspaces[wsID] = ws
	s.memberships = append(s.memberships, Membership{WorkspaceID: wsID, AccountID: acct.ID, Role: RoleOwner})
	s.settingsByAcct[acct.ID] = DefaultUserSettings()
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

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

	auth.SetSessionCookies(w, tokens, s.secureCookies)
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
	s.mu.RUnlock()

	marketPlugins := s.listMarketplaceDTOs(ra.wsID)
	customMarkets := s.listCustomMarketDTOs()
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

	rep, _ := s.auditSvc.VerifyChainReport(audit.ScopeWorkspace, ra.wsID)
	auditStatus := AuditStatusDTO{
		Valid:          rep.OK,
		TotalEntries:   rep.Count,
		HeadHash:       rep.HeadHash,
		LastVerifiedAt: s.clock().UTC().Format(time.RFC3339),
		Error:          rep.FailureReason,
	}

	return BootstrapResponse{
		Initialized:   true,
		Authenticated: true,
		PreviewMode:   s.previewMode,
		User: &UserDTO{
			ID:          ra.principal.AccountID,
			Email:       ra.principal.Email,
			DisplayName: ra.principal.DisplayName,
			Role:        string(ra.role),
		},
		Workspace:        wsCopy,
		SandboxStatus:    sandboxStatus,
		Agents:           agents,
		Notifications:    s.notifyRouter.List(ra.wsID),
		PendingApprovals: approvals,
		Marketplace:      marketPlugins,
		CustomMarkets:    customMarkets,
		GuardEvents:      s.fetchGuardEvents(ctx, ra.wsID, 50),
		Connections:      conns,
		Knowledge:        docDTOs,
		Memories:         memDTOs,
		AuditStatus:      auditStatus,
		Settings:         &settings,
		Runs:             runs,
	}
}

// --- Auth Handlers (CP-03) ---

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Email       string `json:"email"`
		Password    string `json:"password"`
		DeviceLabel string `json:"device_label"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	acct, tokens, err := s.authSvc.SignIn(req.Email, req.Password, req.DeviceLabel)
	if err != nil {
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind: "sign_in",
			ActorKind: "system",
			Result:    "denied",
		})
		writeError(w, http.StatusUnauthorized, "invalid_credentials", "이메일 또는 비밀번호가 맞지 않아요.")
		return
	}

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "sign_in",
		ActorKind:      "person",
		ActorAccountID: acct.ID,
		Result:         "ok",
	})

	wsID, role, _ := s.resolveMembership(acct.ID, "")
	auth.SetSessionCookies(w, tokens, s.secureCookies)
	writeJSON(w, http.StatusOK, map[string]any{
		"user": UserDTO{
			ID:          acct.ID,
			Email:       acct.Email,
			DisplayName: acct.DisplayName,
			Role:        string(role),
		},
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
			writeError(w, http.StatusUnauthorized, "refresh_token_reused", "이미 쓴 갱신 토큰이 다시 와 모든 세션을 안전하게 끊었어요.")
			return
		}
		writeError(w, http.StatusUnauthorized, "invalid_refresh_token", "갱신 토큰이 유효하지 않아요.")
		return
	}

	auth.SetSessionCookies(w, tokens, s.secureCookies)
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  tokens.AccessToken,
		"refresh_token": tokens.RefreshToken,
		"expires_at":    tokens.AccessExp.Format(time.RFC3339),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	rawTok := auth.ExtractAccessToken(r)
	if p, err := s.authSvc.AuthenticateToken(rawTok); err == nil {
		s.authSvc.RevokeSession(p.SessionID)
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "session_revoked",
			ActorKind:      "person",
			ActorAccountID: p.AccountID,
			Result:         "ok",
		})
	}
	auth.ClearSessionCookies(w, s.secureCookies)
	writeJSON(w, http.StatusOK, map[string]any{"logged_out": true})
}

func (s *Server) handleReauth(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	var req struct {
		Password     string `json:"password"`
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
			TargetID:     req.TargetID,
			ParamsDigest: req.ParamsDigest,
		}
	}
	rawTok, exp, err := s.authSvc.IssueReauthToken(ra.principal.AccountID, ra.principal.SessionID, req.Password, bound)
	if err != nil {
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
		writeError(w, http.StatusBadRequest, "register_failed", err.Error())
		return
	}
	wsID := newCoreID("ws")
	wsName := strings.TrimSpace(req.WorkspaceName)
	if wsName == "" {
		wsName = acct.DisplayName + "의 작업 공간"
	}
	ws := &Workspace{
		ID:          wsID,
		Name:        wsName,
		Kind:        "personal",
		AutonomyCap: manifest.AutonomyL2,
		OwnerID:     acct.ID,
		Status:      "active",
		CreatedAt:   s.clock().UTC(),
	}
	if s.keysClient != nil {
		_, _ = s.keysClient.CreateAccountKey(r.Context(), acct.ID)
		_, _ = s.keysClient.CreateWorkspaceKeys(r.Context(), wsID)
	}
	s.mu.Lock()
	s.workspaces[wsID] = ws
	s.memberships = append(s.memberships, Membership{WorkspaceID: wsID, AccountID: acct.ID, Role: RoleOwner})
	s.settingsByAcct[acct.ID] = DefaultUserSettings()
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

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

// --- Workspaces & RBAC (CP-04) ---

func (s *Server) handleListWorkspaces(w http.ResponseWriter, _ *http.Request, ra reqAuth) {
	s.mu.RLock()
	out := make([]map[string]any, 0)
	for _, m := range s.memberships {
		if m.AccountID == ra.principal.AccountID {
			if ws := s.workspaces[m.WorkspaceID]; ws != nil {
				out = append(out, map[string]any{
					"id":   ws.ID,
					"name": ws.Name,
					"kind": ws.Kind,
					"role": m.Role,
				})
			}
		}
	}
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
	kind := req.Kind
	if kind != "team" {
		kind = "personal"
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
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "workspace_created",
		WorkspaceID:    wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"workspace:" + wsID},
		Result:         "ok",
	})
	writeJSON(w, http.StatusCreated, ws)
}

func (s *Server) handleAddWorkspaceMember(w http.ResponseWriter, r *http.Request, ra reqAuth, wsID string) {
	// Verify caller belongs to wsID and has PermMemberAdmin (QA-10: non-member -> 404!)
	_, role, ok := s.resolveMembership(ra.principal.AccountID, wsID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "대상을 찾을 수 없어요.")
		return
	}
	if !Authorize(role, PermMemberAdmin) {
		writeError(w, http.StatusForbidden, "forbidden", "구성원 관리 권한이 없어요.")
		return
	}
	var req struct {
		AccountID string `json:"account_id"`
		Role      Role   `json:"role"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if req.Role == RoleOwner && role != RoleOwner {
		writeError(w, http.StatusForbidden, "forbidden", "관리자는 소유자 역할을 부여할 수 없어요.")
		return
	}
	if req.Role != RoleOwner && req.Role != RoleAdmin && req.Role != RoleMember && req.Role != RoleViewer {
		writeError(w, http.StatusBadRequest, "invalid_role", "올바르지 않은 역할이에요.")
		return
	}
	s.mu.Lock()
	updated := false
	for i := range s.memberships {
		if s.memberships[i].WorkspaceID == wsID && s.memberships[i].AccountID == req.AccountID {
			s.memberships[i].Role = req.Role
			updated = true
			break
		}
	}
	if !updated {
		s.memberships = append(s.memberships, Membership{WorkspaceID: wsID, AccountID: req.AccountID, Role: req.Role})
	}
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "role_changed",
		WorkspaceID:    wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		PersonTargets:  []string{req.AccountID},
		Result:         "ok",
	})
	writeJSON(w, http.StatusOK, Membership{WorkspaceID: wsID, AccountID: req.AccountID, Role: req.Role})
}

// --- Agents, LEGO Assembly, Revisions (CP-15, CP-16) ---

func (s *Server) handleListAgents(w http.ResponseWriter, _ *http.Request, ra reqAuth) {
	s.mu.RLock()
	out := make([]*Agent, 0)
	for _, ag := range s.agents {
		if ag.WorkspaceID == ra.wsID && ag.State != "deleting" {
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

func (s *Server) handleCreateAgent(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	var req struct {
		Name          string                 `json:"name"`
		Description   string                 `json:"description"`
		TemplateID    string                 `json:"template_id"`
		AutonomyLevel manifest.AutonomyLevel `json:"autonomy_level"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "invalid_name", "에이전트 이름을 입력해 주세요.")
		return
	}
	autonomy := req.AutonomyLevel
	if autonomy == "" {
		autonomy = manifest.AutonomyL1
	}
	if !autonomy.Valid() {
		writeError(w, http.StatusBadRequest, "invalid_autonomy", "유효하지 않은 자율 수준이에요.")
		return
	}

	agentID := newCoreID("agent")
	rawBlocks, initBrain := templateBlocksAndBrain(req.TemplateID, strings.TrimSpace(req.Name), autonomy)
	normBlocks, err := NormalizeAndValidateBlocks(rawBlocks)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_assembly", err.Error())
		return
	}

	bVer, _, err := s.brainStore.Save(brain.SaveInput{
		AgentID: agentID,
		Content: initBrain,
		Note:    "최초 생성",
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "brain_init_failed", err.Error())
		return
	}

	nowStr := s.clock().UTC().Format(time.RFC3339)
	revID := fmt.Sprintf("rev-%s-1", agentID)
	rev := AgentRevision{
		ID:             revID,
		RevisionNumber: 1,
		Label:          "live",
		Labels:         []string{"live", "latest"},
		BrainVersion:   bVer.VersionNumber,
		BrainVersionID: bVer.ID,
		BrainHash:      bVer.SHA256,
		ContentHash:    ComputeRevisionHash(1, bVer.SHA256, normBlocks),
		Blocks:         normBlocks,
		CreatedAt:      nowStr,
		Summary:        "초기 생성",
	}

	ag := &Agent{
		ID:                 agentID,
		WorkspaceID:        ra.wsID,
		Name:               strings.TrimSpace(req.Name),
		Description:        strings.TrimSpace(req.Description),
		State:              "active",
		AutonomyLevel:      autonomy,
		TemplateID:         req.TemplateID,
		LiveRevisionID:     revID,
		LiveRevisionNumber: 1,
		LatestRevisionID:   revID,
		LiveBrainVersion:   bVer.VersionNumber,
		GuardActive:        true,
		Blocks:             normBlocks,
		Revisions:          []AgentRevision{rev},
		CreatedAt:          nowStr,
		UpdatedAt:          nowStr,
	}

	s.mu.Lock()
	s.agents[agentID] = ag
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

func (s *Server) handleUpdateAgent(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	var req struct {
		Name          *string                 `json:"name"`
		Description   *string                 `json:"description"`
		State         *string                 `json:"state"`
		AutonomyLevel *manifest.AutonomyLevel `json:"autonomy_level"`
		ReauthToken   string                  `json:"reauth_token"`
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
	if req.State != nil {
		st := strings.TrimSpace(*req.State)
		if st == "active" || st == "paused" || st == "stopped" || st == "draft" {
			ag.State = st
		}
	}
	ag.UpdatedAt = s.clock().UTC().Format(time.RFC3339)
	cp := cloneAgent(ag)
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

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
	revID := fmt.Sprintf("rev-%s-%d", agentID, nextRevNum)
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
	revID := fmt.Sprintf("rev-%s-%d", agentID, nextRevNum)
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

	// GP-9 save-time inspection via guard when configured (F-202).
	if s.guardClient != nil {
		serialized := brain.SerializeToText(content)
		gResp, gErr := s.callGuardCheck(r.Context(), rpc.GuardCheckReq{
			GP:          rpc.GP9,
			WorkspaceID: ra.wsID,
			Provenance:  manifest.ProvenanceOwner,
			Content:     serialized,
		})
		if gErr != nil {
			writeError(w, http.StatusServiceUnavailable, "guard_unavailable", "저장 안전 검사를 수행할 수 없어 저장을 막았어요.")
			return
		}
		if gResp != nil && gResp.Verdict == rpc.VerdictBlock {
			writeError(w, http.StatusBadRequest, "guard_blocked", "민감정보나 보안 규칙 위반 내용이 포함되어 저장을 막았어요.")
			return
		}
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
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	targetVer, found := s.brainStore.GetVersion(agentID, fmt.Sprintf("v%d", req.VersionNumber))
	if !found {
		writeError(w, http.StatusNotFound, "version_not_found", "되돌릴 뇌 버전을 찾을 수 없어요.")
		return
	}

	// OD-41: Check if rolling back relaxes security relative to current live version.
	hasReauth := false
	if liveBefore, ok := s.brainStore.GetLive(agentID); ok {
		relax := brain.CheckStructuralRelaxation(liveBefore.ToContent(), targetVer.ToContent(), nil, nil)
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

	newVer, relax, err := s.brainStore.Rollback(agentID, req.VersionNumber, hasReauth)
	if err != nil {
		if errors.Is(err, brain.ErrReauthRequired) {
			writeError(w, http.StatusForbidden, "reauth_required", relax.Summary)
			return
		}
		writeError(w, http.StatusBadRequest, "rollback_failed", err.Error())
		return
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

	writeJSON(w, http.StatusOK, map[string]any{
		"version":  newVer,
		"revision": rev,
		"agent":    updatedAgent,
	})
}

func (s *Server) recordBrainRevision(agentID string, bVer *brain.Version, saveAsCandidate bool) (AgentRevision, *Agent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ag := s.agents[agentID]
	nextRevNum := nextRevisionNumber(ag.Revisions)
	revID := fmt.Sprintf("rev-%s-%d", agentID, nextRevNum)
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
	s.mu.RLock()
	msgs := append([]ChatMessageRecord(nil), s.chatHistory[ra.wsID+":"+agentID]...)
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{"messages": msgs})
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
	if ag.State == "paused" || ag.State == "stopped" || ag.State == "deleting" {
		writeError(w, http.StatusConflict, "agent_paused", "에이전트가 멈춰 있어 실행할 수 없어요.")
		return
	}

	var req struct {
		Message        string `json:"message"`
		IsTestRun      bool   `json:"is_test_run"`
		ConversationID string `json:"conversation_id"`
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

	// 1. Handle F-913 natural-language "잊어줘" / "forget" memory deletion!
	if knowledge.IsForgetRequest(msg) {
		receipt, err := s.knowledgeSvc.Forget(r.Context(), ra.wsID, agentID, msg)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "forget_failed", err.Error())
			return
		}
		for _, delID := range receipt.DeletedIDs {
			_ = s.retentionSvc.RecordLedgerOnly(r.Context(), retention.DeleteTarget{
				WorkspaceID: ra.wsID,
				AssetKind:   "memory",
				Table:       "app.agent_memory",
				RecordID:    delID,
			})
		}
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "memory_deleted",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"agent:" + agentID},
			Result:         "ok",
		})
		nowStr := s.clock().UTC().Format(time.RFC3339)
		reply := fmt.Sprintf("요청하신 기억 %d건을 즉시 잊었어요. %s", receipt.DeletedCount, receipt.RetainedNotice)
		run := &Run{
			ID:             newCoreID("run"),
			WorkspaceID:    ra.wsID,
			AgentID:        agentID,
			AgentName:      ag.Name,
			TriggerLabel:   "직접 대화",
			InputText:      msg,
			OutputText:     reply,
			Status:         "completed",
			RevisionID:     ag.LiveRevisionID,
			RevisionNumber: ag.LiveRevisionNumber,
			BrainVersion:   ag.LiveBrainVersion,
			DurationMs:     12,
			StartedAt:      nowStr,
			FinishedAt:     nowStr,
			Steps: []RunStep{
				{Stage: "trigger", Title: "시작", Status: "completed", Summary: "기억 삭제 요청 접수"},
				{Stage: "respond", Title: "답하기", Status: "completed", GuardVerdict: "allow", Summary: fmt.Sprintf("기억 %d건 즉시 삭제 완료", receipt.DeletedCount)},
			},
			ForgetReceipt: &ForgetReceiptDTO{
				DeletedCount:   receipt.DeletedCount,
				RetainedNotice: receipt.RetainedNotice,
			},
		}
		s.recordRunAndChat(ra.wsID, agentID, msg, reply, run, false)
		writeJSON(w, http.StatusOK, map[string]any{
			"reply":          reply,
			"output_text":    reply,
			"run":            run,
			"forget_receipt": run.ForgetReceipt,
		})
		return
	}

	// 2. Enforce CP-12 workspace usage quota before launching a Run (OD-147).
	if q := s.usageMeter.CheckQuota(ra.wsID); !q.Allowed {
		writeError(w, http.StatusTooManyRequests, "quota_exceeded", "워크스페이스 사용 한도에 도달해 새 실행을 멈췄어요.")
		return
	}

	// 3. Build uncached live AgentRuntimeSpec snapshot (QA-03)!
	spec := s.buildRuntimeSpec(r.Context(), ra.wsID, ag, ag.LiveRevisionID, msg)
	startTime := s.clock().UTC()

	var trigResp *rpc.TriggerRunResp
	if s.engineClient != nil {
		var err error
		trigResp, err = s.callEngineTrigger(r.Context(), rpc.TriggerRunReq{
			WorkspaceID:    ra.wsID,
			AgentID:        agentID,
			RevisionID:     spec.RevisionID,
			ConversationID: req.ConversationID,
			TriggerKind:    "user_request",
			InputText:      msg,
			Provenance:     manifest.ProvenanceOwner,
			IsTestRun:      req.IsTestRun,
			ActorAccountID: ra.principal.AccountID,
			AgentSnapshot:  spec,
		})
		if err != nil {
			writeError(w, http.StatusBadGateway, "engine_error", err.Error())
			return
		}
	} else {
		trigResp = s.runLocalFallback(r.Context(), ra.wsID, spec, msg, req.IsTestRun)
	}

	endTime := s.clock().UTC()
	runObj := mapTriggerRespToRun(ra.wsID, ag, msg, req.IsTestRun, startTime, endTime, trigResp)

	// Record any pending approval created by the Run.
	var storedAppr *Approval
	if trigResp.PendingApproval != nil {
		pa := trigResp.PendingApproval
		storedAppr = &Approval{
			ID:                    pa.ApprovalID,
			WorkspaceID:           ra.wsID,
			RunID:                 runObj.ID,
			AgentID:               agentID,
			AgentName:             ag.Name,
			Kind:                  pa.Kind,
			ActionName:            pa.ToolName,
			Destination:           pa.Destination,
			Reason:                pa.Reason,
			ParsedArgs:            pa.ParsedArgs,
			AlwaysApproveRequired: pa.AlwaysApprove,
			Status:                "pending",
			ExpiresAt:             pa.ExpiresAt.UTC().Format(time.RFC3339),
			CreatedAt:             pa.CreatedAt.UTC().Format(time.RFC3339),
		}
		if storedAppr.ID == "" {
			storedAppr.ID = newCoreID("appr")
		}
		runObj.PendingApprovalID = storedAppr.ID

		s.mu.Lock()
		s.approvals[storedAppr.ID] = storedAppr
		s.mu.Unlock()

		s.notifyRouter.Route(NotifyInput{
			WorkspaceID:  ra.wsID,
			AccountID:    ra.principal.AccountID,
			AgentID:      agentID,
			AgentName:    ag.Name,
			EventKind:    "approval_request",
			Title:        fmt.Sprintf("%s · 승인 요청", ag.Name),
			Body:         fmt.Sprintf("%s 실행 전 확인이 필요해요.", storedAppr.ActionName),
			TargetRef:    storedAppr.ID,
			ApprovalID:   storedAppr.ID,
			RunID:        runObj.ID,
			SSEEventType: "approval_created",
			Settings:     s.getUserSettings(ra.principal.AccountID),
		})
	}

	s.recordRunAndChat(ra.wsID, agentID, msg, runObj.OutputText, runObj, req.IsTestRun)

	// CP-12 Usage Metering & threshold notifications (80%/100%)
	qVerdict, _ := s.usageMeter.Record(ra.wsID, "run_count", 1)
	if tokens := int64(trigResp.PromptTokens + trigResp.OutputTokens); tokens > 0 {
		_, _ = s.usageMeter.Record(ra.wsID, "model_token_count", tokens)
	}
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

	// CP-35 Auto-remember on completed normal runs (NEVER on test runs, OD-43/OD-134).
	if !req.IsTestRun && runObj.Status == "completed" {
		_, _ = s.knowledgeSvc.AutoRememberFromRun(r.Context(), ra.wsID, agentID, ag.Name, msg, false)
		for _, cand := range trigResp.MemoryCandidates {
			_, _ = s.knowledgeSvc.AddMemory(r.Context(), ra.wsID, agentID, ag.Name, cand, manifest.ProvenanceModel, "self", "")
		}
	}

	s.notifyRouter.PublishSSE("run_updated", ra.wsID, "", map[string]any{
		"run_id":   runObj.ID,
		"agent_id": agentID,
		"status":   runObj.Status,
	})

	respMap := map[string]any{
		"reply":       runObj.OutputText,
		"output_text": runObj.OutputText,
		"run":         runObj,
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

	specA := s.buildRuntimeSpec(r.Context(), ra.wsID, ag, revAID, inputText)
	specB := s.buildRuntimeSpec(r.Context(), ra.wsID, ag, revBID, inputText)

	runOne := func(spec *rpc.AgentRuntimeSpec) *rpc.TriggerRunResp {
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
			if err == nil && resp != nil {
				return resp
			}
		}
		return s.runLocalFallback(r.Context(), ra.wsID, spec, inputText, true)
	}

	resA := runOne(specA)
	resB := runOne(specB)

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
		Decision    string `json:"decision"`
		Scope       string `json:"scope"`
		ReauthToken string `json:"reauth_token"`
		EditedText  string `json:"edited_text"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if req.Scope == "" {
		req.Scope = "once"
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

	// Resume on engine if connected
	var resumeResp *rpc.TriggerRunResp
	if s.engineClient != nil && apprCopy.RunID != "" {
		var err error
		resumeResp, err = s.callEngineResume(r.Context(), rpc.ResumeRunReq{
			WorkspaceID: ra.wsID,
			RunID:       apprCopy.RunID,
			ApprovalID:  apprID,
			Decision:    req.Decision,
			Scope:       req.Scope,
			EditedText:  req.EditedText,
		})
		if err != nil {
			writeError(w, http.StatusBadGateway, "engine_resume_failed", err.Error())
			return
		}
	}

	nextStatus := "rejected"
	switch req.Decision {
	case "approve":
		nextStatus = "approved"
	case "mask_and_send":
		nextStatus = "masked_and_sent"
	case "cancel":
		nextStatus = "cancelled"
	}
	nowStr := s.clock().UTC().Format(time.RFC3339)

	s.mu.Lock()
	if cur := s.approvals[apprID]; cur != nil {
		cur.Status = nextStatus
		cur.DecidedScope = req.Scope
		cur.DecidedAt = nowStr
		apprCopy = cloneApproval(cur)
	}
	if curRun := s.runs[apprCopy.RunID]; curRun != nil {
		if resumeResp != nil {
			curRun.Status = resumeResp.Status
			curRun.OutputText = resumeResp.ResponseText
			curRun.Steps = mapRPCSteps(resumeResp.Steps)
		} else if req.Decision == "approve" || req.Decision == "mask_and_send" {
			curRun.Status = "completed"
			curRun.OutputText = "승인된 작업을 안전하게 완료했어요."
		} else {
			curRun.Status = "cancelled"
			curRun.OutputText = "사용자 결정으로 작업을 취소했어요."
		}
		curRun.FinishedAt = nowStr
	}
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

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
	writeJSON(w, http.StatusOK, map[string]any{"approval": apprCopy})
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
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "plugin_removed",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"plugin:" + req.PluginID},
		Result:         "ok",
	})
	writeJSON(w, http.StatusOK, map[string]any{"uninstalled": true})
}

func (s *Server) handleRatePlugin(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	var req struct {
		PluginID string `json:"plugin_id"`
		Score    int    `json:"score"`
		Review   string `json:"review"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	rev, err := s.marketSvc.RatePlugin(ra.wsID, ra.principal.AccountID, ra.principal.DisplayName, req.PluginID, req.Score, req.Review)
	if err != nil {
		writeError(w, http.StatusBadRequest, "rating_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"review": rev})
}

// --- Security Overview & Audit Verification (CP-10) ---

func (s *Server) handleSecurityOverview(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	rep, _ := s.auditSvc.VerifyChainReport(audit.ScopeWorkspace, ra.wsID)
	writeJSON(w, http.StatusOK, map[string]any{
		"guard_events": s.fetchGuardEvents(r.Context(), ra.wsID, 50),
		"audit_status": AuditStatusDTO{
			Valid:          rep.OK,
			TotalEntries:   rep.Count,
			HeadHash:       rep.HeadHash,
			LastVerifiedAt: s.clock().UTC().Format(time.RFC3339),
			Error:          rep.FailureReason,
		},
		"sandbox_status": s.fetchSandboxStatus(r.Context()),
	})
}

func (s *Server) handleVerifyAudit(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermAuditRead) {
		return
	}
	rep, err := s.auditSvc.VerifyChainReport(audit.ScopeWorkspace, ra.wsID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "audit_verify_failed", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, AuditStatusDTO{
		Valid:          rep.OK,
		TotalEntries:   rep.Count,
		HeadHash:       rep.HeadHash,
		LastVerifiedAt: s.clock().UTC().Format(time.RFC3339),
		Error:          rep.FailureReason,
	})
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
	var secretID string
	if ok && conn.WorkspaceID == ra.wsID {
		secretID = conn.SecretID
	} else {
		ok = false
	}
	s.mu.RUnlock()

	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "연결 정보를 찾을 수 없어요.")
		return
	}

	if s.keysClient != nil && secretID != "" {
		_ = s.keysClient.DeleteSecret(r.Context(), rpc.DeleteSecretReq{
			WorkspaceID: ra.wsID,
			SecretID:    secretID,
		})
	}
	_ = s.retentionSvc.DeleteItem(r.Context(), retention.DeleteTarget{
		WorkspaceID: ra.wsID,
		AssetKind:   "connection",
		Table:       "app.external_connection",
		RecordID:    connID,
	})

	deletedMems := 0
	if strings.EqualFold(r.URL.Query().Get("delete_memories"), "true") {
		ids := s.knowledgeSvc.DeleteByConnection(ra.wsID, connID)
		deletedMems = len(ids)
		for _, mid := range ids {
			_ = s.retentionSvc.RecordLedgerOnly(r.Context(), retention.DeleteTarget{
				WorkspaceID: ra.wsID,
				AssetKind:   "memory",
				Table:       "app.agent_memory",
				RecordID:    mid,
			})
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
		Filename string `json:"filename"`
		Content  string `json:"content"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	content := req.Content
	if s.sandboxdClient != nil {
		if resp, err := s.callSandboxFileInspect(r.Context(), rpc.FileInspectReq{
			WorkspaceID: ra.wsID,
			Filename:    req.Filename,
			Content:     []byte(req.Content),
		}); err == nil && resp != nil {
			if !resp.Safe {
				writeError(w, http.StatusBadRequest, "unsafe_file", resp.BlockedReason)
				return
			}
			if resp.CleanText != "" {
				content = resp.CleanText
			}
		}
	}

	doc, err := s.knowledgeSvc.UploadDocument(r.Context(), ra.wsID, req.Filename, content)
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

func (s *Server) handleDeleteMemory(w http.ResponseWriter, r *http.Request, ra reqAuth, memID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	// Verify memory belongs to ra.wsID before deletion (QA-10: cross-workspace -> 404).
	if err := s.knowledgeSvc.DeleteMemory(ra.wsID, memID); err != nil {
		writeError(w, http.StatusNotFound, "not_found", "기억을 찾을 수 없어요.")
		return
	}
	_ = s.retentionSvc.RecordLedgerOnly(r.Context(), retention.DeleteTarget{
		WorkspaceID: ra.wsID,
		AssetKind:   "memory",
		Table:       "app.agent_memory",
		RecordID:    memID,
	})
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "memory_deleted",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"memory:" + memID},
		Result:         "ok",
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":         true,
		"memory_id":       memID,
		"retained_notice": knowledge.RetainedAuditNoticeKo,
	})
}

// --- Notifications & Settings (CP-32) ---

func (s *Server) handleListNotifications(w http.ResponseWriter, _ *http.Request, ra reqAuth) {
	writeJSON(w, http.StatusOK, map[string]any{"notifications": s.notifyRouter.List(ra.wsID)})
}

func (s *Server) handleMarkNotificationsRead(w http.ResponseWriter, _ *http.Request, ra reqAuth) {
	s.notifyRouter.MarkAllRead(ra.wsID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, _ *http.Request, ra reqAuth) {
	writeJSON(w, http.StatusOK, s.getUserSettings(ra.principal.AccountID))
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	var req UserSettings
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if req.Theme != "dark" {
		req.Theme = "light"
	}
	if req.QuietStart == "" {
		req.QuietStart = "22:00"
	}
	if req.QuietEnd == "" {
		req.QuietEnd = "07:00"
	}
	s.mu.Lock()
	s.settingsByAcct[ra.principal.AccountID] = req
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, req)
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
		d := DefaultUserSettings()
		return &d
	}
	return &st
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
	return SandboxStatusDTO{
		Mode:          string(rpc.IsolationDockerDevRunc),
		Healthy:       true,
		Label:         "local-dev-preview",
		Detail:        "개발자 미리보기 제한 격리 모드로 동작 중이에요.",
		LastCheckedAt: s.clock().UTC().Format(time.RFC3339),
	}
}

func (s *Server) fetchGuardEvents(ctx context.Context, wsID string, limit int) []GuardEventDTO {
	if s.guardClient != nil {
		if resp, err := s.callGuardEvents(ctx, wsID, limit); err == nil && resp != nil {
			out := make([]GuardEventDTO, 0, len(resp.Events))
			for _, ev := range resp.Events {
				out = append(out, GuardEventDTO{
					ID:        ev.ID,
					RunID:     ev.RunID,
					Stage:     string(ev.GP),
					Verdict:   string(ev.Verdict),
					Rule:      string(ev.DataClass),
					Summary:   ev.Summary,
					CreatedAt: ev.OccurredAt.UTC().Format(time.RFC3339),
				})
			}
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
		out = append(out, CustomMarketDTO{
			ID:           m.ID,
			Name:         m.Name,
			URL:          m.URL,
			PublicKeyHex: m.PublicKeyHex,
			Verified:     m.Verified,
			CreatedAt:    m.CreatedAt.Format(time.RFC3339),
		})
	}
	return out
}

func (s *Server) buildRuntimeSpec(ctx context.Context, wsID string, ag *Agent, revID, query string) *rpc.AgentRuntimeSpec {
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

	s.mu.RLock()
	ws := s.workspaces[wsID]
	wsCap := manifest.AutonomyL2
	if ws != nil && ws.AutonomyCap.Valid() {
		wsCap = ws.AutonomyCap
	}
	history := append([]ChatMessageRecord(nil), s.chatHistory[wsID+":"+ag.ID]...)
	s.mu.RUnlock()

	if len(history) > 12 {
		history = history[len(history)-12:]
	}
	chatMsgs := make([]rpc.ChatMessage, 0, len(history))
	for _, h := range history {
		chatMsgs = append(chatMsgs, rpc.ChatMessage{Role: h.Role, Content: h.Content})
	}

	// Retrieve top workspace knowledge snippets (always external provenance, OD-68).
	kHits, _ := s.knowledgeSvc.SearchKnowledge(ctx, wsID, query, 4)
	kSnips := make([]rpc.ContextSnippet, 0, len(kHits))
	for _, h := range kHits {
		kSnips = append(kSnips, rpc.ContextSnippet{
			ID:         h.ChunkID,
			Source:     "knowledge",
			Text:       h.Text,
			Provenance: manifest.ProvenanceExternal,
			DataClass:  h.DataClass,
		})
	}

	// Retrieve unexpired agent memories.
	mems, _ := s.knowledgeSvc.ListMemories(ctx, wsID, ag.ID)
	mSnips := make([]rpc.ContextSnippet, 0, min(len(mems), 6))
	for i := 0; i < len(mems) && i < 6; i++ {
		mSnips = append(mSnips, rpc.ContextSnippet{
			ID:         mems[i].ID,
			Source:     "memory",
			Text:       mems[i].Content,
			Provenance: mems[i].Provenance,
			DataClass:  mems[i].DataClass,
		})
	}

	spec := &rpc.AgentRuntimeSpec{
		AgentID:           ag.ID,
		AgentName:         ag.Name,
		RevisionID:        rev.ID,
		RevisionNumber:    rev.RevisionNumber,
		AutonomyLevel:     ag.AutonomyLevel,
		WorkspaceCap:      wsCap,
		Blocks:            blocksToRPC(rev.Blocks, s.marketSvc),
		KnowledgeSnippets: kSnips,
		MemorySnippets:    mSnips,
		ChatHistory:       chatMsgs,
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
	}
	return spec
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
	nowStr := s.clock().UTC().Format(time.RFC3339)
	key := wsID + ":" + agentID

	s.mu.Lock()
	s.runs[runObj.ID] = runObj
	if ag := s.agents[agentID]; ag != nil {
		ag.LastRunStatus = runObj.Status
		ag.LastRunAt = nowStr
	}
	hist := s.chatHistory[key]
	hist = append(hist,
		ChatMessageRecord{
			ID:         newCoreID("msg"),
			Role:       "user",
			Content:    userMsg,
			Provenance: manifest.ProvenanceOwner,
			Timestamp:  nowStr,
			IsTestRun:  isTest,
		},
		ChatMessageRecord{
			ID:         newCoreID("msg"),
			Role:       "assistant",
			Content:    reply,
			Provenance: manifest.ProvenanceModel,
			Timestamp:  nowStr,
			RunID:      runObj.ID,
			IsTestRun:  isTest,
		},
	)
	if len(hist) > 200 {
		hist = hist[len(hist)-200:]
	}
	s.chatHistory[key] = hist
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()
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
		ID:             runID,
		WorkspaceID:    wsID,
		AgentID:        ag.ID,
		AgentName:      ag.Name,
		TriggerLabel:   trigLabel,
		InputText:      input,
		OutputText:     resp.ResponseText,
		Status:         resp.Status,
		IsTestRun:      isTest,
		RevisionID:     resp.RevisionID,
		RevisionNumber: ag.LiveRevisionNumber,
		BrainVersion:   ag.LiveBrainVersion,
		DurationMs:     dur,
		StartedAt:      started.UTC().Format(time.RFC3339),
		FinishedAt:     finished.UTC().Format(time.RFC3339),
		Steps:          mapRPCSteps(resp.Steps),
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
