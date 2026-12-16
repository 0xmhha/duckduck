// SPDX-License-Identifier: AGPL-3.0-only
// Package core connections_ops implements hardened F-813 external service connections
// (actor+owner MFA gate, EmailVerified & 24h recovery-cooldown gate, first-connection OD-121
// preview ack, F-805 re-auth on add/expand/resume, non-empty secret validation, browser_session
// M0 refusal, narrowest-scope default, egress connectivity test, OAuth delegated_auth start/callback/
// refresh/revoke via egress, disconnecting retry state, and full disconnect report) plus PR-E peer
// RPC helpers for egress market fetch, sandboxd plugin_check, and engine D-71 plugin storage purge.
package core

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/audit"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/auth"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/retention"
)

type pendingOAuthState struct {
	State          string
	WorkspaceID    string
	AccountID      string
	SessionID      string
	ServiceName    string
	Host           string
	SelectedScopes []string
	RedirectURI    string
	TokenURL       string
	RevokeURL      string
	TestURL        string
	ClientID       string
	CodeVerifier   string
	ExpiresAt      time.Time
	Used           bool
}

// --- PR-E Peer RPC Helpers ---

func (s *Server) callEgressMarketFetch(ctx context.Context, rawURL string) (int, []byte, error) {
	if s.egressClient == nil {
		return 0, nil, errors.New("core: egress client not configured")
	}
	var resp rpc.MarketFetchResp
	if err := s.egressClient.PostJSON(ctx, "/egress/v1/market/fetch", "market.fetch", rpc.MarketFetchReq{
		URL: rawURL,
	}, &resp); err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, resp.Body, nil
}

func (s *Server) callEgressConnectionTest(ctx context.Context, req rpc.ConnectionTestReq) (*rpc.ConnectionTestResp, error) {
	if s.egressClient == nil {
		return nil, errors.New("core: egress client not configured")
	}
	var resp rpc.ConnectionTestResp
	if err := s.egressClient.PostJSON(ctx, "/egress/v1/connection/test", "connection.test", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (s *Server) callEgressOAuthExchange(ctx context.Context, req rpc.OAuthExchangeReq) (*rpc.OAuthTokenResp, error) {
	if s.egressClient == nil {
		return nil, errors.New("core: egress client not configured")
	}
	var resp rpc.OAuthTokenResp
	if err := s.egressClient.PostJSON(ctx, "/egress/v1/oauth/exchange", "oauth.exchange", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (s *Server) callEgressOAuthRefresh(ctx context.Context, req rpc.OAuthRefreshReq) (*rpc.OAuthTokenResp, error) {
	if s.egressClient == nil {
		return nil, errors.New("core: egress client not configured")
	}
	var resp rpc.OAuthTokenResp
	if err := s.egressClient.PostJSON(ctx, "/egress/v1/oauth/refresh", "oauth.refresh", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (s *Server) callEgressOAuthRevoke(ctx context.Context, req rpc.OAuthRevokeReq) (*rpc.OAuthRevokeResp, error) {
	if s.egressClient == nil {
		return nil, errors.New("core: egress client not configured")
	}
	var resp rpc.OAuthRevokeResp
	if err := s.egressClient.PostJSON(ctx, "/egress/v1/oauth/revoke", "oauth.revoke", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (s *Server) callSandboxPluginCheck(ctx context.Context, req rpc.SandboxPluginCheckReq) (*rpc.SandboxPluginCheckResp, error) {
	if s.sandboxdClient == nil {
		return nil, errors.New("core: sandboxd client not configured")
	}
	var resp rpc.SandboxPluginCheckResp
	if err := s.sandboxdClient.PostJSON(ctx, "/sandbox/v1/plugin-check", "sandbox.plugin_check", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (s *Server) callEnginePurgePluginStorage(ctx context.Context, req rpc.PluginStoragePurgeReq) (*rpc.PluginStoragePurgeResp, error) {
	if s.engineClient == nil {
		return nil, nil
	}
	var resp rpc.PluginStoragePurgeResp
	if err := s.engineClient.PostJSON(ctx, "/engine/v1/plugin/storage/purge", "plugin.storage_purge", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// --- F-813 Shared Connection Preconditions (MFA + EmailVerified + Cooldown + PreviewAck) ---

func (s *Server) verifyConnectionPreconditions(w http.ResponseWriter, r *http.Request, ra reqAuth, previewAck bool) bool {
	actor, ok := s.authSvc.GetAccount(ra.principal.AccountID)
	if !ok || actor == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "계정을 확인할 수 없어요.")
		return false
	}
	if !actor.EmailVerified {
		writeError(w, http.StatusForbidden, "email_not_verified", "이메일 인증을 마친 뒤 외부 서비스를 연결할 수 있어요.")
		return false
	}
	// F-803 MUST 7 / AC-803-5: block new external connections during 24h recovery-code cooldown!
	if inCooldown, _ := s.authSvc.IsInRecoveryCooldown(actor.ID); inCooldown {
		writeError(w, http.StatusForbidden, "recovery_cooldown_active", "복구 코드 로그인 후 24시간 동안은 새 외부 연결을 만들 수 없어요.")
		return false
	}
	// F-803 MUST 2 / F-813 MUST 1 (OD-42 / OD-81): BOTH acting user AND workspace owner MUST have MFA enabled!
	if !actor.MFAEnabled {
		writeError(w, http.StatusForbidden, "mfa_required", "외부 서비스를 연결하려면 먼저 설정에서 다중 인증(TOTP)을 켜야 해요.")
		return false
	}
	s.mu.RLock()
	ws := s.workspaces[ra.wsID]
	existingCount := 0
	for _, c := range s.connections {
		if c != nil && c.WorkspaceID == ra.wsID {
			existingCount++
		}
	}
	s.mu.RUnlock()
	if ws != nil && ws.OwnerID != "" && ws.OwnerID != actor.ID {
		owner, ok := s.authSvc.GetAccount(ws.OwnerID)
		if !ok || owner == nil || !owner.MFAEnabled {
			writeError(w, http.StatusForbidden, "owner_mfa_required", "작업 공간 소유자의 다중 인증(TOTP)이 켜져 있어야 외부 서비스를 연결할 수 있어요.")
			return false
		}
	}
	// F-813 MUST 12 / AC-813-9: First connection in workspace requires developer preview ack!
	if s.previewMode && existingCount == 0 && !previewAck && actor.PreviewAckAt == nil {
		writeError(w, http.StatusBadRequest, "preview_ack_required", "첫 외부 연결 전 개발자 미리보기 안내 확인이 필요해요.")
		return false
	}
	return true
}

func normalizeConnectionScopes(scope string, scopes []string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, sc := range scopes {
		s := strings.TrimSpace(sc)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if len(out) == 0 && strings.TrimSpace(scope) != "" {
		for _, part := range strings.Split(scope, ",") {
			s := strings.TrimSpace(part)
			if s != "" && !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	if len(out) == 0 {
		// F-813 MUST 2: default to narrowest read-only scope!
		out = []string{"read_only"}
	}
	return out
}

func isScopeExpanded(oldScopes, newScopes []string) bool {
	oldSet := make(map[string]bool, len(oldScopes))
	for _, s := range oldScopes {
		oldSet[strings.ToLower(strings.TrimSpace(s))] = true
	}
	rank := func(s string) int {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "read_only", "read", "읽기만":
			return 1
		case "write", "draft", "쓰기":
			return 2
		case "act_on_behalf", "admin", "full", "대신 실행":
			return 3
		default:
			return 2
		}
	}
	maxOld := 0
	for s := range oldSet {
		if r := rank(s); r > maxOld {
			maxOld = r
		}
	}
	for _, ns := range newScopes {
		low := strings.ToLower(strings.TrimSpace(ns))
		if !oldSet[low] {
			return true
		}
		if rank(low) > maxOld {
			return true
		}
	}
	return false
}

// handleAddConnectionV2 enforces ALL F-813 MUST / MUST NOT rules (MFA, re-auth, non-empty secret,
// browser_session refusal, narrowest-scope default, optional egress connectivity test -> unverified).
func (s *Server) handleAddConnectionV2(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermConnectionAdmin) {
		return
	}
	var req struct {
		ServiceName    string   `json:"service_name"`
		Host           string   `json:"host"`
		AuthMethod     string   `json:"auth_method"` // api_key | delegated_auth
		Scope          string   `json:"scope"`
		SelectedScopes []string `json:"selected_scopes"`
		SecretValue    string   `json:"secret_value"`
		TestURL        string   `json:"test_url,omitempty"`
		PluginID       string   `json:"plugin_id,omitempty"`
		ConnectionRef  string   `json:"connection_ref,omitempty"`
		ExpiresAt      int64    `json:"expires_at,omitempty"`
		PreviewAck     bool     `json:"preview_ack"`
		ReauthToken    string   `json:"reauth_token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	method := strings.ToLower(strings.TrimSpace(req.AuthMethod))
	if method == "" {
		method = "api_key"
	}
	// F-813 / OD-112 / AC-813-11: Reject browser_session in M0!
	if method == "browser_session" {
		writeError(w, http.StatusBadRequest, "unsupported_auth_method", "이 설치본에서 쓸 수 없는 방식이에요. API 키 또는 위임 인증(OAuth)을 사용해 주세요.")
		return
	}
	if method != "api_key" && method != "delegated_auth" {
		writeError(w, http.StatusBadRequest, "invalid_auth_method", "연결 방식은 api_key 또는 delegated_auth만 지원해요.")
		return
	}
	if strings.TrimSpace(req.ServiceName) == "" || strings.TrimSpace(req.Host) == "" {
		writeError(w, http.StatusBadRequest, "invalid_connection", "서비스 이름과 호스트를 입력해 주세요.")
		return
	}
	// F-813: NEVER create a connected entry with an empty secret!
	if strings.TrimSpace(req.SecretValue) == "" {
		writeError(w, http.StatusBadRequest, "secret_required", "시크릿 값(API 키 또는 토큰)을 입력해 주세요.")
		return
	}
	if !s.verifyConnectionPreconditions(w, r, ra, req.PreviewAck) {
		return
	}
	// F-805 / F-813 MUST 3: Step-up re-authentication REQUIRED!
	tok := extractReauthToken(r, req.ReauthToken)
	if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
		Kind:        "connection_add",
		WorkspaceID: ra.wsID,
	}); err != nil {
		writeError(w, http.StatusForbidden, "reauth_required", "외부 서비스를 연결하려면 본인 재확인이 필요해요.")
		return
	}

	scopes := normalizeConnectionScopes(req.Scope, req.SelectedScopes)
	host := strings.ToLower(strings.TrimSpace(req.Host))
	connID := newCoreID("conn")
	secretID := "sec-" + connID
	secretKind := "api_key"
	if method == "delegated_auth" {
		secretKind = "oauth_token"
	}
	if s.keysClient != nil {
		if _, err := s.keysClient.StoreSecret(r.Context(), rpc.StoreSecretReq{
			WorkspaceID:  ra.wsID,
			SecretID:     secretID,
			Name:         req.ServiceName,
			Kind:         secretKind,
			IssuerDomain: host,
			ExpiresAt:    req.ExpiresAt,
			AllowedHosts: []string{host},
			SecretValue:  req.SecretValue,
		}); err != nil {
			writeError(w, http.StatusServiceUnavailable, "secret_store_failed", err.Error())
			return
		}
	}

	now := s.clock().UTC()
	status := "connected"
	lastTested := ""
	lastTestErr := ""
	if strings.TrimSpace(req.TestURL) != "" && s.egressClient != nil {
		testResp, testErr := s.callEgressConnectionTest(r.Context(), rpc.ConnectionTestReq{
			WorkspaceID:  ra.wsID,
			SecretID:     secretID,
			Method:       http.MethodGet,
			URL:          strings.TrimSpace(req.TestURL),
			AllowedHosts: []string{host},
		})
		lastTested = now.Format(time.RFC3339)
		if testErr != nil || testResp == nil || !testResp.OK {
			// F-813 실패와 예외: connectivity test failed -> status "unverified" (do not bind to agents!)
			status = "unverified"
			if testErr != nil {
				lastTestErr = testErr.Error()
			} else if testResp != nil {
				lastTestErr = testResp.ErrorSummary
			}
		}
	}

	conn := &Connection{
		ID:             connID,
		WorkspaceID:    ra.wsID,
		ServiceName:    strings.TrimSpace(req.ServiceName),
		Host:           host,
		AuthMethod:     method,
		Scope:          strings.Join(scopes, ","),
		SelectedScopes: scopes,
		GrantedScopes:  scopes,
		SecretID:       secretID,
		CreatedBy:      ra.principal.AccountID,
		PluginID:       strings.TrimSpace(req.PluginID),
		ConnectionRef:  strings.TrimSpace(req.ConnectionRef),
		TestURL:        strings.TrimSpace(req.TestURL),
		Status:         status,
		LastTestedAt:   lastTested,
		LastTestError:  lastTestErr,
		CreatedAt:      now.Format(time.RFC3339),
		UpdatedAt:      now.Format(time.RFC3339),
	}
	if req.ExpiresAt > 0 {
		conn.TokenExpiresAt = time.Unix(req.ExpiresAt, 0).UTC().Format(time.RFC3339)
	}

	s.mu.Lock()
	s.connections[connID] = conn
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	if req.PreviewAck {
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "preview_notice_acknowledged",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"connection:" + connID},
			Result:         "ok",
		})
	}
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

func (s *Server) handleTestConnection(w http.ResponseWriter, r *http.Request, ra reqAuth, connID string) {
	if !s.checkPermission(w, r, ra, PermConnectionAdmin) {
		return
	}
	var req struct {
		TestURL string `json:"test_url,omitempty"`
	}
	_ = decodeJSON(r, &req)

	s.mu.RLock()
	conn, ok := s.connections[connID]
	var cp Connection
	if ok && conn != nil && conn.WorkspaceID == ra.wsID {
		cp = *conn
	} else {
		ok = false
	}
	s.mu.RUnlock()
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "연결 정보를 찾을 수 없어요.")
		return
	}
	if cp.Status == "paused" || cp.Status == "disconnecting" || cp.Status == "disconnected" {
		writeError(w, http.StatusConflict, "connection_not_active", "멈춰 있거나 끊는 중인 연결은 시험할 수 없어요.")
		return
	}
	testURL := strings.TrimSpace(req.TestURL)
	if testURL == "" {
		testURL = cp.TestURL
	}
	if testURL == "" {
		testURL = "https://" + cp.Host + "/"
	}

	resp, err := s.callEgressConnectionTest(r.Context(), rpc.ConnectionTestReq{
		WorkspaceID:  ra.wsID,
		SecretID:     cp.SecretID,
		Method:       http.MethodGet,
		URL:          testURL,
		AllowedHosts: []string{cp.Host},
	})
	nowStr := s.clock().UTC().Format(time.RFC3339)
	newStatus := "connected"
	errSummary := ""
	okFlag := false
	statusCode := 0
	tlsVerified := false
	var latencyMs int64
	if err != nil {
		errSummary = err.Error()
		if strings.Contains(strings.ToLower(errSummary), "expired") {
			newStatus = "reconnect_required"
		} else {
			newStatus = "unverified"
		}
	} else if resp != nil {
		okFlag = resp.OK
		statusCode = resp.StatusCode
		tlsVerified = resp.TLSVerified
		latencyMs = resp.LatencyMs
		errSummary = resp.ErrorSummary
		if !resp.OK {
			if resp.StatusCode == 401 || resp.StatusCode == 403 {
				newStatus = "reconnect_required"
			} else {
				newStatus = "unverified"
			}
		}
	}

	s.mu.Lock()
	if cur := s.connections[connID]; cur != nil && cur.WorkspaceID == ra.wsID {
		cur.Status = newStatus
		cur.LastTestedAt = nowStr
		cur.LastTestError = errSummary
		cur.UpdatedAt = nowStr
		if testURL != "" {
			cur.TestURL = testURL
		}
		_ = s.saveSnapshotLocked()
	}
	s.mu.Unlock()

	if newStatus == "reconnect_required" {
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "connection_expired",
			WorkspaceID:    ra.wsID,
			ActorKind:      "system",
			TargetRefs:     []string{"connection:" + connID},
			Result:         "error",
		})
		s.notifyRouter.Route(NotifyInput{
			WorkspaceID: ra.wsID,
			AccountID:   ra.principal.AccountID,
			EventKind:   "reconnect_required",
			Title:       "외부 서비스 다시 연결이 필요해요",
			Body:        fmt.Sprintf("%s 연결 인증이 만료되었거나 거부되었어요. 보안 센터에서 다시 연결해 주세요.", cp.ServiceName),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                okFlag,
		"status_code":       statusCode,
		"tls_verified":      tlsVerified,
		"latency_ms":        latencyMs,
		"error_summary":     errSummary,
		"connection_status": newStatus,
	})
}

func (s *Server) handleUpdateConnection(w http.ResponseWriter, r *http.Request, ra reqAuth, connID string) {
	if !s.checkPermission(w, r, ra, PermConnectionAdmin) {
		return
	}
	var req struct {
		SelectedScopes []string `json:"selected_scopes"`
		Resume         bool     `json:"resume"`
		ReauthToken    string   `json:"reauth_token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	s.mu.RLock()
	conn := s.connections[connID]
	var cp Connection
	if conn != nil && conn.WorkspaceID == ra.wsID {
		cp = *conn
	} else {
		conn = nil
	}
	s.mu.RUnlock()
	if conn == nil {
		writeError(w, http.StatusNotFound, "not_found", "연결 정보를 찾을 수 없어요.")
		return
	}

	// Resume from MFA-disabled paused state (F-803 MUST 8 / F-813 MUST 11: MFA + F-805 re-auth).
	if req.Resume {
		if !s.verifyConnectionPreconditions(w, r, ra, true) {
			return
		}
		tok := extractReauthToken(r, req.ReauthToken)
		if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
			Kind:        "connection_resume",
			TargetID:    connID,
			WorkspaceID: ra.wsID,
		}); err != nil {
			writeError(w, http.StatusForbidden, "reauth_required", "멈춘 연결을 다시 켜려면 본인 재확인이 필요해요.")
			return
		}
		if s.keysClient != nil && cp.SecretID != "" {
			if _, err := s.keysClient.SetSecretStatus(r.Context(), rpc.SetSecretStatusReq{
				WorkspaceID: ra.wsID,
				SecretID:    cp.SecretID,
				Status:      "active",
			}); err != nil {
				writeError(w, http.StatusServiceUnavailable, "secret_resume_failed", err.Error())
				return
			}
		}
		s.mu.Lock()
		if cur := s.connections[connID]; cur != nil {
			cur.Status = "connected"
			cur.UpdatedAt = s.clock().UTC().Format(time.RFC3339)
			cp = *cur
		}
		_ = s.saveSnapshotLocked()
		s.mu.Unlock()
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "connection_scope_changed",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"connection:" + connID, "action:resumed"},
			Result:         "ok",
		})
		writeJSON(w, http.StatusOK, &cp)
		return
	}

	if len(req.SelectedScopes) == 0 {
		writeError(w, http.StatusBadRequest, "invalid_scopes", "변경할 연결 범위를 지정해 주세요.")
		return
	}
	newScopes := normalizeConnectionScopes("", req.SelectedScopes)
	expanded := isScopeExpanded(cp.SelectedScopes, newScopes)
	if expanded {
		// F-805 / F-813 MUST 3 / AC-813-3: Widening scope REQUIRES F-805 re-auth!
		tok := extractReauthToken(r, req.ReauthToken)
		if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
			Kind:        "connection_scope_expand",
			TargetID:    connID,
			WorkspaceID: ra.wsID,
		}); err != nil {
			writeError(w, http.StatusForbidden, "reauth_required", "연결 범위를 넓히려면 본인 재확인이 필요해요.")
			return
		}
	}
	// Narrowing takes effect immediately WITHOUT re-auth (F-805 MUST NOT 5, AC-813-3)!
	s.mu.Lock()
	if cur := s.connections[connID]; cur != nil {
		cur.SelectedScopes = newScopes
		cur.GrantedScopes = newScopes
		cur.Scope = strings.Join(newScopes, ",")
		cur.UpdatedAt = s.clock().UTC().Format(time.RFC3339)
		cp = *cur
	}
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	if !expanded {
		// Invalidate engine plugin cache so narrowed scope takes effect on next tool call immediately!
		if s.engineClient != nil {
			_, _ = s.callEngineInvalidatePlugin(r.Context(), cp.PluginID)
		}
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "connection_scope_changed",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"connection:" + connID, "scopes:" + cp.Scope},
		Result:         "ok",
	})
	writeJSON(w, http.StatusOK, &cp)
}

// --- F-813 OAuth 2.0 delegated_auth Start / Callback / Refresh via Egress ---

func (s *Server) handleOAuthStart(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !s.checkPermission(w, r, ra, PermConnectionAdmin) {
		return
	}
	var req struct {
		ServiceName    string   `json:"service_name"`
		Host           string   `json:"host"`
		AuthorizeURL   string   `json:"authorize_url"`
		TokenURL       string   `json:"token_url"`
		RevokeURL      string   `json:"revoke_url,omitempty"`
		TestURL        string   `json:"test_url,omitempty"`
		ClientID       string   `json:"client_id"`
		RedirectURI    string   `json:"redirect_uri"`
		SelectedScopes []string `json:"selected_scopes"`
		CodeVerifier   string   `json:"code_verifier,omitempty"`
		PreviewAck     bool     `json:"preview_ack"`
		ReauthToken    string   `json:"reauth_token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if strings.TrimSpace(req.ServiceName) == "" || strings.TrimSpace(req.Host) == "" || strings.TrimSpace(req.TokenURL) == "" {
		writeError(w, http.StatusBadRequest, "invalid_oauth_config", "서비스 이름, 호스트, 토큰 주소를 입력해 주세요.")
		return
	}
	if !s.verifyConnectionPreconditions(w, r, ra, req.PreviewAck) {
		return
	}
	tok := extractReauthToken(r, req.ReauthToken)
	if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
		Kind:        "connection_add",
		WorkspaceID: ra.wsID,
	}); err != nil {
		writeError(w, http.StatusForbidden, "reauth_required", "위임 인증 연결을 시작하려면 본인 재확인이 필요해요.")
		return
	}
	var stateBuf [24]byte
	_, _ = io.ReadFull(rand.Reader, stateBuf[:])
	state := base64.RawURLEncoding.EncodeToString(stateBuf[:])
	scopes := normalizeConnectionScopes("", req.SelectedScopes)
	redir := strings.TrimSpace(req.RedirectURI)
	if redir == "" {
		redir = "https://localhost/api/v1/connections/oauth/callback"
	}
	st := &pendingOAuthState{
		State:          state,
		WorkspaceID:    ra.wsID,
		AccountID:      ra.principal.AccountID,
		SessionID:      ra.principal.SessionID,
		ServiceName:    strings.TrimSpace(req.ServiceName),
		Host:           strings.ToLower(strings.TrimSpace(req.Host)),
		SelectedScopes: scopes,
		RedirectURI:    redir,
		TokenURL:       strings.TrimSpace(req.TokenURL),
		RevokeURL:      strings.TrimSpace(req.RevokeURL),
		TestURL:        strings.TrimSpace(req.TestURL),
		ClientID:       strings.TrimSpace(req.ClientID),
		CodeVerifier:   strings.TrimSpace(req.CodeVerifier),
		ExpiresAt:      s.clock().UTC().Add(10 * time.Minute),
	}
	s.mu.Lock()
	if s.oauthStates == nil {
		s.oauthStates = make(map[string]*pendingOAuthState)
	}
	s.oauthStates[state] = st
	s.mu.Unlock()

	authBase := strings.TrimSpace(req.AuthorizeURL)
	if authBase == "" {
		authBase = "https://" + st.Host + "/oauth/authorize"
	}
	u, err := url.Parse(authBase)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_authorize_url", err.Error())
		return
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", st.ClientID)
	q.Set("redirect_uri", st.RedirectURI)
	q.Set("scope", strings.Join(scopes, " "))
	q.Set("state", state)
	u.RawQuery = q.Encode()

	writeJSON(w, http.StatusOK, map[string]any{
		"authorize_url": u.String(),
		"state":         state,
		"redirect_uri":  st.RedirectURI,
		"scopes":        scopes,
		"expires_at":    st.ExpiresAt.Format(time.RFC3339),
	})
}

func (s *Server) handleOAuthCallback(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	var req struct {
		State       string `json:"state"`
		Code        string `json:"code"`
		RedirectURI string `json:"redirect_uri"`
		Error       string `json:"error,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if req.Error != "" {
		// Discard state on cancel/error (F-813 MUST 4).
		s.mu.Lock()
		delete(s.oauthStates, req.State)
		s.mu.Unlock()
		writeError(w, http.StatusBadRequest, "oauth_cancelled", "외부 서비스 인증이 취소되었어요.")
		return
	}

	s.mu.Lock()
	var matched *pendingOAuthState
	for k, st := range s.oauthStates {
		if subtle.ConstantTimeCompare([]byte(k), []byte(req.State)) == 1 {
			matched = st
			break
		}
	}
	if matched == nil || matched.Used || !s.clock().UTC().Before(matched.ExpiresAt) ||
		matched.AccountID != ra.principal.AccountID || matched.SessionID != ra.principal.SessionID || matched.WorkspaceID != ra.wsID {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "invalid_oauth_state", "인증 상태(state)가 유효하지 않거나 만료되었어요.")
		return
	}
	if req.RedirectURI != "" && req.RedirectURI != matched.RedirectURI {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "redirect_uri_mismatch", "redirect_uri가 일치하지 않아요.")
		return
	}
	matched.Used = true
	delete(s.oauthStates, matched.State)
	s.mu.Unlock()

	if strings.TrimSpace(req.Code) == "" {
		writeError(w, http.StatusBadRequest, "missing_code", "인증 코드가 비어 있어요.")
		return
	}

	tokResp, err := s.callEgressOAuthExchange(r.Context(), rpc.OAuthExchangeReq{
		TokenURL:     matched.TokenURL,
		Code:         req.Code,
		RedirectURI:  matched.RedirectURI,
		ClientID:     matched.ClientID,
		CodeVerifier: matched.CodeVerifier,
	})
	if err != nil || tokResp == nil || strings.TrimSpace(tokResp.AccessToken) == "" {
		writeError(w, http.StatusBadGateway, "oauth_exchange_failed", "토큰 교환에 실패했어요.")
		return
	}

	now := s.clock().UTC()
	var expUnix int64
	if tokResp.ExpiresIn > 0 {
		expUnix = now.Add(time.Duration(tokResp.ExpiresIn) * time.Second).Unix()
	}
	connID := newCoreID("conn")
	accessSecID := "sec-" + connID
	refreshSecID := ""
	if strings.TrimSpace(tokResp.RefreshToken) != "" {
		refreshSecID = "sec-" + connID + "-refresh"
	}
	if s.keysClient != nil {
		if _, err := s.keysClient.StoreSecret(r.Context(), rpc.StoreSecretReq{
			WorkspaceID:  ra.wsID,
			SecretID:     accessSecID,
			Name:         matched.ServiceName + " (access)",
			Kind:         "oauth_token",
			IssuerDomain: matched.Host,
			ExpiresAt:    expUnix,
			AllowedHosts: []string{matched.Host},
			SecretValue:  tokResp.AccessToken,
		}); err != nil {
			writeError(w, http.StatusServiceUnavailable, "secret_store_failed", err.Error())
			return
		}
		if refreshSecID != "" {
			if _, err := s.keysClient.StoreSecret(r.Context(), rpc.StoreSecretReq{
				WorkspaceID:  ra.wsID,
				SecretID:     refreshSecID,
				Name:         matched.ServiceName + " (refresh)",
				Kind:         "oauth_token",
				IssuerDomain: matched.Host,
				AllowedHosts: []string{matched.Host},
				SecretValue:  tokResp.RefreshToken,
			}); err != nil {
				_ = s.keysClient.DeleteSecret(r.Context(), rpc.DeleteSecretReq{WorkspaceID: ra.wsID, SecretID: accessSecID})
				writeError(w, http.StatusServiceUnavailable, "secret_store_failed", err.Error())
				return
			}
		}
	}

	conn := &Connection{
		ID:              connID,
		WorkspaceID:     ra.wsID,
		ServiceName:     matched.ServiceName,
		Host:            matched.Host,
		AuthMethod:      "delegated_auth",
		Scope:           strings.Join(matched.SelectedScopes, ","),
		SelectedScopes:  matched.SelectedScopes,
		GrantedScopes:   matched.SelectedScopes,
		SecretID:        accessSecID,
		RefreshSecretID: refreshSecID,
		TokenURL:        matched.TokenURL,
		RevokeURL:       matched.RevokeURL,
		TestURL:         matched.TestURL,
		ClientID:        matched.ClientID,
		CreatedBy:       ra.principal.AccountID,
		Status:          "connected",
		CreatedAt:       now.Format(time.RFC3339),
		UpdatedAt:       now.Format(time.RFC3339),
	}
	if expUnix > 0 {
		conn.TokenExpiresAt = time.Unix(expUnix, 0).UTC().Format(time.RFC3339)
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
		TargetRefs:     []string{"connection:" + connID, "method:delegated_auth"},
		Result:         "ok",
	})
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "secret_stored",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"secret_ref:" + accessSecID},
		Result:         "ok",
	})
	writeJSON(w, http.StatusCreated, conn)
}

func (s *Server) handleRefreshConnection(w http.ResponseWriter, r *http.Request, ra reqAuth, connID string) {
	if !s.checkPermission(w, r, ra, PermConnectionAdmin) {
		return
	}
	s.mu.RLock()
	conn := s.connections[connID]
	var cp Connection
	if conn != nil && conn.WorkspaceID == ra.wsID {
		cp = *conn
	} else {
		conn = nil
	}
	s.mu.RUnlock()
	if conn == nil {
		writeError(w, http.StatusNotFound, "not_found", "연결 정보를 찾을 수 없어요.")
		return
	}
	if cp.AuthMethod != "delegated_auth" || cp.RefreshSecretID == "" || cp.TokenURL == "" {
		writeError(w, http.StatusBadRequest, "refresh_not_supported", "위임 인증 갱신 토큰이 없는 연결이에요.")
		return
	}
	tokResp, err := s.callEgressOAuthRefresh(r.Context(), rpc.OAuthRefreshReq{
		WorkspaceID:     ra.wsID,
		TokenURL:        cp.TokenURL,
		RefreshSecretID: cp.RefreshSecretID,
		ClientID:        cp.ClientID,
		AllowedHosts:    []string{cp.Host},
	})
	if err != nil || tokResp == nil || strings.TrimSpace(tokResp.AccessToken) == "" {
		s.mu.Lock()
		if cur := s.connections[connID]; cur != nil {
			cur.Status = "reconnect_required"
			cur.UpdatedAt = s.clock().UTC().Format(time.RFC3339)
		}
		_ = s.saveSnapshotLocked()
		s.mu.Unlock()
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "connection_expired",
			WorkspaceID:    ra.wsID,
			ActorKind:      "system",
			TargetRefs:     []string{"connection:" + connID},
			Result:         "error",
		})
		s.notifyRouter.Route(NotifyInput{
			WorkspaceID: ra.wsID,
			AccountID:   ra.principal.AccountID,
			EventKind:   "reconnect_required",
			Title:       "외부 연결 토큰 갱신에 실패했어요",
			Body:        fmt.Sprintf("%s 연결이 만료되어 다시 연결이 필요해요.", cp.ServiceName),
		})
		writeError(w, http.StatusBadGateway, "reconnect_required", "토큰 갱신에 실패했어요. 다시 연결해 주세요.")
		return
	}

	now := s.clock().UTC()
	var expUnix int64
	if tokResp.ExpiresIn > 0 {
		expUnix = now.Add(time.Duration(tokResp.ExpiresIn) * time.Second).Unix()
	}
	if s.keysClient != nil {
		if _, err := s.keysClient.StoreSecret(r.Context(), rpc.StoreSecretReq{
			WorkspaceID:  ra.wsID,
			SecretID:     cp.SecretID,
			Name:         cp.ServiceName + " (access)",
			Kind:         "oauth_token",
			IssuerDomain: cp.Host,
			ExpiresAt:    expUnix,
			AllowedHosts: []string{cp.Host},
			SecretValue:  tokResp.AccessToken,
		}); err != nil {
			writeError(w, http.StatusServiceUnavailable, "secret_rotate_failed", err.Error())
			return
		}
	}
	s.mu.Lock()
	if cur := s.connections[connID]; cur != nil {
		cur.Status = "connected"
		if expUnix > 0 {
			cur.TokenExpiresAt = time.Unix(expUnix, 0).UTC().Format(time.RFC3339)
		}
		cur.UpdatedAt = now.Format(time.RFC3339)
		cp = *cur
	}
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, &cp)
}

// handleDeleteConnectionV2 disconnects without re-auth (F-805 MUST NOT 5), sets disconnecting +
// vault revoking first, attempts upstream OAuth revoke (staying disconnecting on failure per TC-813-3),
// deletes synced docs (OD-71) & optional memories (OD-52), destroys vault secrets, and returns a full report.
func (s *Server) handleDeleteConnectionV2(w http.ResponseWriter, r *http.Request, ra reqAuth, connID string) {
	if !s.checkPermission(w, r, ra, PermConnectionAdmin) {
		return
	}
	s.mu.RLock()
	conn := s.connections[connID]
	var cp Connection
	if conn != nil && conn.WorkspaceID == ra.wsID {
		cp = *conn
	} else {
		conn = nil
	}
	s.mu.RUnlock()
	if conn == nil {
		writeError(w, http.StatusNotFound, "not_found", "연결 정보를 찾을 수 없어요.")
		return
	}

	// Step 1: Mark disconnecting + vault status "revoking" + revoke surrogates IMMEDIATELY (TC-812-7 / TC-813-3).
	s.mu.Lock()
	if cur := s.connections[connID]; cur != nil {
		cur.Status = "disconnecting"
		cur.UpdatedAt = s.clock().UTC().Format(time.RFC3339)
	}
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	if s.keysClient != nil && cp.SecretID != "" {
		_, _ = s.keysClient.SetSecretStatus(r.Context(), rpc.SetSecretStatusReq{
			WorkspaceID: ra.wsID,
			SecretID:    cp.SecretID,
			Status:      "revoking",
		})
	}
	if cp.SecretID != "" {
		_, _ = s.callEgressRevokeSurrogates(r.Context(), rpc.RevokeSurrogateReq{
			WorkspaceID: ra.wsID,
			SecretID:    cp.SecretID,
			Reason:      "connection_disconnecting",
		})
	}
	// Disconnect plugin secret bindings tied to this connection (F-615).
	s.marketSvc.BeginDisconnectSecretBindings(ra.wsID, "", connID)

	// Step 2: Upstream OAuth revocation via egress (TC-813-3: if upstream revoke fails, stay disconnecting & block secret release!).
	if cp.AuthMethod == "delegated_auth" && cp.RevokeURL != "" && s.egressClient != nil {
		revResp, revErr := s.callEgressOAuthRevoke(r.Context(), rpc.OAuthRevokeReq{
			WorkspaceID:  ra.wsID,
			RevokeURL:    cp.RevokeURL,
			SecretID:     cp.SecretID,
			ClientID:     cp.ClientID,
			AllowedHosts: []string{cp.Host},
		})
		if revErr != nil || revResp == nil || !revResp.Revoked {
			writeJSON(w, http.StatusAccepted, map[string]any{
				"deleted": false,
				"status":  "disconnecting",
				"message": "외부 서비스 철회 응답을 받지 못해 '끊는 중' 상태로 전환했어요. 자격증명 방출은 즉시 차단되었으며 다시 시도해 마무리할 수 있어요.",
			})
			return
		}
	}

	// Step 3: Delete synced docs (OD-71) and count them before CP-13 removal.
	syncedDocs := s.knowledgeSvc.DeleteDocumentsByConnection(r.Context(), ra.wsID, connID)
	for _, docID := range syncedDocs {
		_, _ = s.callSandboxCleanup(r.Context(), rpc.SandboxCleanupReq{
			WorkspaceID: ra.wsID,
			Scope:       "data_item",
			TargetID:    docID,
		})
	}

	// Step 4: Destroy refresh secret if present, then run CP-13 single-path deletion for connection + access secret.
	if s.keysClient != nil && cp.RefreshSecretID != "" {
		_ = s.keysClient.DeleteSecret(r.Context(), rpc.DeleteSecretReq{
			WorkspaceID: ra.wsID,
			SecretID:    cp.RefreshSecretID,
		})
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
	s.marketSvc.CompleteDisconnectSecretBindings(ra.wsID, "", connID)

	// Step 5 (F-912 / OD-52 / OD-71): Delete conversation summaries linked to this connection;
	// derived memories default to delete unless delete_memories=false (in which case mark disconnected!).
	deletedSummaries := s.knowledgeSvc.DeleteSummariesForConnection(ra.wsID, connID)
	deletedMems := 0
	markedDisconnectedMems := 0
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
	} else {
		markedDisconnectedMems = s.knowledgeSvc.MarkConnectionMemoriesDisconnected(ra.wsID, connID)
	}

	s.persistState()
	if cp.SecretID != "" {
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "secret_destroyed",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"secret_ref:" + cp.SecretID},
			Result:         "ok",
		})
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "connection_removed",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"connection:" + connID},
		Result:         "ok",
	})

	manualNotice := ""
	if cp.AuthMethod != "delegated_auth" {
		manualNotice = fmt.Sprintf("%s 서비스 콘솔에서도 발급한 API 키를 직접 폐기해 주세요.", cp.ServiceName)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":                      true,
		"status":                       "disconnected",
		"deleted_docs":                 len(syncedDocs),
		"deleted_memories":             deletedMems,
		"deleted_summaries":            len(deletedSummaries),
		"marked_disconnected_memories": markedDisconnectedMems,
		"retained_notice":              "이전 대화 기록과 실행(Run) 이력은 보존 기한 정책에 따라 별도로 남아요.",
		"manual_revoke_notice":         manualNotice,
	})
}

func (s *Server) disconnectConnectionInternal(ctx context.Context, wsID, connID string) error {
	return s.retentionSvc.DeleteItem(ctx, retention.DeleteTarget{
		WorkspaceID: wsID,
		AssetKind:   "connection",
		Table:       "app.external_connection",
		RecordID:    connID,
	})
}
