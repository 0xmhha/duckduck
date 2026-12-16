// SPDX-License-Identifier: AGPL-3.0-only
// Package core platform_ops implements PR-E platform capabilities:
//   - F-824: D-79 1-time 0600 setup code file (1h TTL, hash-only compare, fail-closed file removal),
//     startup safety flag validation, and pre-init sandbox recheck.
//   - F-801: 72h 1-time invite links (D-80), open-signup mail-channel gate, email verification,
//     profile/email/password management, 5/hr rate limiting.
//   - F-803: MFA TOTP enrollment/verification/disable (fail-closed connection pause), recovery codes,
//     preview acknowledgement, and admin account reset (OD-135, self-reset forbidden over network).
//   - F-804: Active session listing, single-session revoke, revoke-all sessions.
//   - F-805: D-39 team owner relax-approval listing and decision endpoints.
//   - F-808: Workspace member list/remove/ownership transfer & 20/min access_denied burst alerting.
//   - F-822: Workspace usage summary, 3-tier limit management, and /internal/v1/usage/record ingestion.
//   - F-828: Installation-admin service identity revocation broadcast across all peer roles.
package core

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/audit"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/auth"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

const (
	setupCodeTTL       = time.Hour
	inviteRateMaxPerHr = 5
	accessDenyBurstCap = 20
	maxTeamWorkspaces  = 10
)

// --- F-824 D-79 1-Time Setup Code Lifecycle ---

func (s *Server) initSetupCodeIfNeeded(dataDir string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.initialized || !s.requireSetupCode {
		return nil
	}
	if dataDir == "" {
		return errors.New("core: DataDir is required when RequireSetupCode is enabled")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return fmt.Errorf("core: create data dir for setup code: %w", err)
	}
	var rawBytes [18]byte
	if _, err := io.ReadFull(rand.Reader, rawBytes[:]); err != nil {
		return fmt.Errorf("core: generate setup code: %w", err)
	}
	rawCode := "dd-setup-" + base64.RawURLEncoding.EncodeToString(rawBytes[:])
	sum := sha256.Sum256([]byte(rawCode))
	codePath := filepath.Join(dataDir, "setup_code.txt")
	if err := os.WriteFile(codePath, []byte(rawCode+"\n"), 0o600); err != nil {
		return fmt.Errorf("core: write 0600 setup_code.txt: %w", err)
	}
	s.setupCodePath = codePath
	s.setupCodeHash = hex.EncodeToString(sum[:])
	s.setupCodeExpiresAt = s.clock().UTC().Add(setupCodeTTL)
	// F-824 MUST NOT 1: NEVER log raw setup code — log path only!
	if s.logger != nil {
		s.logger.Info("one-time setup code generated", "event", "setup_code_created", "path", codePath)
	}
	return nil
}

// SetupCodePath returns the 0600 file path of the active D-79 setup code (empty once initialized).
func (s *Server) SetupCodePath() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.initialized {
		return ""
	}
	return s.setupCodePath
}

func (s *Server) isSetupCodeRequired() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return !s.initialized && s.requireSetupCode && s.setupCodeHash != ""
}

func (s *Server) verifySetupCode(candidate string) error {
	s.mu.RLock()
	required := s.requireSetupCode
	expectedHash := s.setupCodeHash
	exp := s.setupCodeExpiresAt
	s.mu.RUnlock()

	if !required {
		return nil
	}
	if expectedHash == "" || !s.clock().UTC().Before(exp) {
		return errors.New("초기 설정 코드가 만료되었어요. 서버를 다시 시작해 새 코드를 발급받아 주세요.")
	}
	trimmed := strings.TrimSpace(candidate)
	if trimmed == "" {
		return errors.New("초기 설정 코드(setup_code)를 입력해 주세요.")
	}
	got := sha256.Sum256([]byte(trimmed))
	gotHex := hex.EncodeToString(got[:])
	if subtle.ConstantTimeCompare([]byte(gotHex), []byte(expectedHash)) != 1 {
		return errors.New("초기 설정 코드가 올바르지 않아요.")
	}
	return nil
}

// destroySetupCodeFile deletes the 0600 setup code file fail-closed (F-824 MUST 10, AC-824-7, TC-824-8).
func (s *Server) destroySetupCodeFile() error {
	s.mu.Lock()
	codePath := s.setupCodePath
	s.mu.Unlock()
	if codePath != "" {
		if err := os.Remove(codePath); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("설정 코드 파일을 지우지 못해 초기 설정을 마칠 수 없어요: %w", err)
		}
	}
	s.mu.Lock()
	s.setupCodeHash = ""
	s.setupCodePath = ""
	s.setupCodeExpiresAt = time.Time{}
	s.mu.Unlock()
	return nil
}

func (s *Server) pruneExpiredSetupCode(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.setupCodeHash == "" || now.Before(s.setupCodeExpiresAt) {
		return 0
	}
	if s.setupCodePath != "" {
		_ = os.Remove(s.setupCodePath)
	}
	s.setupCodeHash = ""
	s.setupCodePath = ""
	s.setupCodeExpiresAt = time.Time{}
	return 1
}

// handleSetupSandboxRecheck allows re-running sandbox isolation check during pre-init Setup Wizard (F-824 #4/8).
func (s *Server) handleSetupSandboxRecheck(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	initDone := s.initialized
	s.mu.RUnlock()
	if initDone {
		writeError(w, http.StatusConflict, "already_initialized", "이미 초기 설정이 완료되었어요.")
		return
	}
	if s.sandboxdClient != nil {
		if resp, err := s.callSandboxSelfCheck(r.Context()); err == nil && resp != nil {
			writeJSON(w, http.StatusOK, SandboxStatusDTO{
				Mode:          string(resp.Mode),
				Healthy:       resp.Mode != rpc.IsolationNone,
				Label:         resp.RuntimeName,
				Detail:        resp.WarningBanner,
				LastCheckedAt: resp.CheckedAt.UTC().Format(time.RFC3339),
			})
			return
		}
	}
	writeJSON(w, http.StatusOK, s.fetchSandboxStatus(r.Context()))
}

// --- F-801 Invite Links, Open Signup Gate, Email Verification, Profile & Password ---

func (s *Server) allowInviteOrSignupRate(key string) bool {
	if key == "" {
		key = "anonymous"
	}
	now := s.clock().UTC()
	cutoff := now.Add(-time.Hour)
	s.inviteRateMu.Lock()
	defer s.inviteRateMu.Unlock()
	if s.inviteRateHits == nil {
		s.inviteRateHits = make(map[string][]time.Time)
	}
	hits := s.inviteRateHits[key]
	kept := hits[:0]
	for _, ts := range hits {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= inviteRateMaxPerHr {
		s.inviteRateHits[key] = kept
		return false
	}
	s.inviteRateHits[key] = append(kept, now)
	return true
}

func (s *Server) handleCreateInvite(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !ra.principal.IsInstAdmin {
		s.recordAccessDenied(r.Context(), ra.wsID, ra.principal.AccountID, "admin:invites")
		writeError(w, http.StatusForbidden, "admin_required", "설치본 관리자만 가입 초대 링크를 만들 수 있어요.")
		return
	}
	var req struct {
		InvitedEmail string `json:"invited_email"`
	}
	_ = decodeJSON(r, &req)
	inv, rawToken, err := s.authSvc.CreateInvite(ra.principal.AccountID, req.InvitedEmail)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "invite_create_failed", err.Error())
		return
	}
	s.persistState()
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "signup_invite_created",
		ChainScope:     audit.ScopePlatform,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"invite:" + inv.ID},
		Result:         "ok",
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":            inv.ID,
		"invite_token":  rawToken,
		"invite_url":    "/?invite=" + rawToken,
		"invited_email": inv.InvitedEmail,
		"expires_at":    inv.ExpiresAt.Format(time.RFC3339),
	})
}

func (s *Server) handleListInvites(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !ra.principal.IsInstAdmin {
		s.recordAccessDenied(r.Context(), ra.wsID, ra.principal.AccountID, "admin:invites")
		writeError(w, http.StatusForbidden, "admin_required", "설치본 관리자만 초대 목록을 볼 수 있어요.")
		return
	}
	invs := s.authSvc.ListInvites()
	out := make([]map[string]any, 0, len(invs))
	for _, inv := range invs {
		item := map[string]any{
			"id":            inv.ID,
			"invited_email": inv.InvitedEmail,
			"expires_at":    inv.ExpiresAt.Format(time.RFC3339),
			"created_at":    inv.CreatedAt.Format(time.RFC3339),
		}
		if inv.ConsumedAt != nil {
			item["consumed_at"] = inv.ConsumedAt.Format(time.RFC3339)
		}
		out = append(out, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"invites": out})
}

func (s *Server) handleRevokeInvite(w http.ResponseWriter, r *http.Request, ra reqAuth, inviteID string) {
	if !ra.principal.IsInstAdmin {
		s.recordAccessDenied(r.Context(), ra.wsID, ra.principal.AccountID, "admin:invites")
		writeError(w, http.StatusForbidden, "admin_required", "설치본 관리자만 초대 링크를 취소할 수 있어요.")
		return
	}
	if !s.authSvc.RevokeInvite(inviteID) {
		writeError(w, http.StatusNotFound, "not_found", "초대 링크를 찾을 수 없어요.")
		return
	}
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true})
}

func (s *Server) handleInspectInvite(w http.ResponseWriter, r *http.Request, rawToken string) {
	if !s.allowInviteOrSignupRate("inv:" + rawToken) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "초대 확인 요청이 너무 많아요. 잠시 후 다시 시도해 주세요.")
		return
	}
	inv, err := s.authSvc.InspectInvite(rawToken)
	if err != nil {
		if errors.Is(err, auth.ErrInviteExpired) {
			writeJSON(w, http.StatusGone, map[string]any{
				"valid":   false,
				"expired": true,
				"message": "초대 링크 기한이 지났어요. 관리자에게 새 링크를 받아 주세요.",
			})
			return
		}
		writeJSON(w, http.StatusNotFound, map[string]any{
			"valid":   false,
			"message": "초대 링크가 유효하지 않거나 이미 사용되었어요. 관리자에게 새 링크를 받아 주세요.",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"valid":            true,
		"invited_email":    inv.InvitedEmail,
		"expires_at":       inv.ExpiresAt.Format(time.RFC3339),
		"preview_required": s.previewMode,
	})
}

func (s *Server) handlePublicSignup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		InviteToken   string `json:"invite_token"`
		Email         string `json:"email"`
		Password      string `json:"password"`
		DisplayName   string `json:"display_name"`
		WorkspaceName string `json:"workspace_name"`
		PreviewAck    bool   `json:"preview_ack"`
		// Forbidden fields checked explicitly (F-801 MUST NOT 1-2):
		DateOfBirth string `json:"date_of_birth,omitempty"`
		NationalID  string `json:"national_id,omitempty"`
		RRN         string `json:"rrn,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if req.DateOfBirth != "" || req.NationalID != "" || req.RRN != "" {
		writeError(w, http.StatusBadRequest, "forbidden_pii_field", "생년월일이나 고유식별번호는 수집하지 않아요.")
		return
	}
	if !req.PreviewAck {
		writeError(w, http.StatusBadRequest, "preview_ack_required", "개발자 미리보기 안내 확인이 필요해요.")
		return
	}
	rateKey := strings.ToLower(strings.TrimSpace(req.Email))
	if req.InviteToken != "" {
		rateKey = "inv:" + req.InviteToken
	}
	if !s.allowInviteOrSignupRate(rateKey) {
		writeError(w, http.StatusTooManyRequests, "rate_limited", "가입 요청이 너무 많아요. 한 시간 뒤 다시 시도해 주세요.")
		return
	}

	inviteTok := strings.TrimSpace(req.InviteToken)
	if inviteTok == "" {
		// Open signup is strictly blocked when mail channel is not configured (F-801 MUST 1/9, OD-107, TC-824-10).
		if !s.mailChannelConfigured {
			writeError(w, http.StatusForbidden, "open_signup_disabled", "메일 채널이 없어 열린 가입을 쓸 수 없어요. 관리자에게 초대 링크를 받아 주세요.")
			return
		}
		acct, verifyTok, recoveryCodes, err := s.authSvc.CreatePendingVerificationAccount(req.Email, req.Password, req.DisplayName)
		if errors.Is(err, auth.ErrEmailExists) {
			// F-801 MUST 4 / TC-801-4: non-enumerating response on duplicate email during open signup!
			writeJSON(w, http.StatusAccepted, map[string]any{
				"verification_pending": true,
				"message":              "입력하신 이메일 주소로 확인 안내를 보냈어요.",
			})
			return
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, "signup_failed", mapAuthError(err))
			return
		}
		ws, err := s.provisionPersonalWorkspaceAtomic(r.Context(), acct, req.WorkspaceName)
		if err != nil {
			s.authSvc.DeleteAccountRollback(acct.ID)
			writeError(w, http.StatusServiceUnavailable, "provisioning_failed", err.Error())
			return
		}
		_ = s.authSvc.AcknowledgePreview(acct.ID)
		s.persistState()
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "account_created",
			ChainScope:     audit.ScopePlatform,
			ActorKind:      "person",
			ActorAccountID: acct.ID,
			Result:         "ok",
		})
		writeJSON(w, http.StatusAccepted, map[string]any{
			"verification_pending": true,
			"workspace_id":         ws.ID,
			"recovery_codes":       recoveryCodes,
			"verification_token":   verifyTok, // dev/test convenience when no SMTP relay is attached
			"message":              "입력하신 이메일 주소로 확인 안내를 보냈어요.",
		})
		return
	}

	// Invite-link signup (D-80, 72h, single-use, email_verified=true immediately).
	acct, recoveryCodes, err := s.authSvc.ConsumeInviteAndCreateAccount(inviteTok, req.Email, req.Password, req.DisplayName)
	if err != nil {
		if errors.Is(err, auth.ErrInviteExpired) || errors.Is(err, auth.ErrInviteInvalid) {
			writeError(w, http.StatusBadRequest, "invite_invalid", "초대 링크가 만료되었거나 이미 쓰였어요. 관리자에게 새 링크를 받아 주세요.")
			return
		}
		writeError(w, http.StatusBadRequest, "signup_failed", mapAuthError(err))
		return
	}

	ws, err := s.provisionPersonalWorkspaceAtomic(r.Context(), acct, req.WorkspaceName)
	if err != nil {
		// F-801 MUST 5 / TC-801-2: atomic rollback!
		s.authSvc.DeleteAccountRollback(acct.ID)
		writeError(w, http.StatusServiceUnavailable, "provisioning_failed", err.Error())
		return
	}
	_ = s.authSvc.AcknowledgePreview(acct.ID)

	tokens, err := s.authSvc.CreateSession(acct.ID, "invite-signup")
	if err != nil {
		s.rollbackProvisionedAccount(r.Context(), acct.ID, ws.ID)
		writeError(w, http.StatusInternalServerError, "session_failed", err.Error())
		return
	}
	s.persistState()

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "signup_invite_used",
		ChainScope:     audit.ScopePlatform,
		ActorKind:      "person",
		ActorAccountID: acct.ID,
		Result:         "ok",
	})
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "account_created",
		ChainScope:     audit.ScopePlatform,
		ActorKind:      "person",
		ActorAccountID: acct.ID,
		Result:         "ok",
	})
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "preview_notice_acknowledged",
		WorkspaceID:    ws.ID,
		ActorKind:      "person",
		ActorAccountID: acct.ID,
		Result:         "ok",
	})

	auth.SetSessionCookies(w, tokens, s.secureCookies)
	writeJSON(w, http.StatusCreated, map[string]any{
		"user":           s.buildUserDTO(acct, RoleOwner),
		"workspace":      ws,
		"access_token":   tokens.AccessToken,
		"refresh_token":  tokens.RefreshToken,
		"expires_at":     tokens.AccessExp.Format(time.RFC3339),
		"recovery_codes": recoveryCodes,
	})
}

func (s *Server) provisionPersonalWorkspaceAtomic(ctx context.Context, acct *auth.Account, wsName string) (*Workspace, error) {
	wsID := newCoreID("ws")
	name := strings.TrimSpace(wsName)
	if name == "" {
		name = acct.DisplayName + "의 작업 공간"
	}
	if s.keysClient != nil {
		if _, err := s.keysClient.CreateAccountKey(ctx, acct.ID); err != nil {
			return nil, errors.New("계정 키 생성에 실패했어요.")
		}
		if _, err := s.keysClient.CreateWorkspaceKeys(ctx, wsID); err != nil {
			_, _ = s.keysClient.DestroyAccountKey(ctx, acct.ID)
			return nil, errors.New("워크스페이스 키 생성에 실패했어요.")
		}
	}
	ws := &Workspace{
		ID:          wsID,
		Name:        name,
		Kind:        "personal",
		AutonomyCap: manifest.AutonomyL2,
		OwnerID:     acct.ID,
		Status:      "active",
		CreatedAt:   s.clock().UTC(),
	}
	s.mu.Lock()
	s.workspaces[wsID] = ws
	s.memberships = append(s.memberships, Membership{WorkspaceID: wsID, AccountID: acct.ID, Role: RoleOwner})
	s.settingsByAcct[acct.ID] = DefaultUserSettings()
	saveErr := s.saveSnapshotLocked()
	s.mu.Unlock()
	if saveErr != nil {
		s.rollbackProvisionedAccount(ctx, acct.ID, wsID)
		return nil, errors.New("계정 저장에 실패했어요.")
	}
	if _, err := s.auditSvc.Append(ctx, audit.AppendInput{
		EventKind:      "workspace_created",
		WorkspaceID:    wsID,
		ActorKind:      "person",
		ActorAccountID: acct.ID,
		TargetRefs:     []string{"workspace:" + wsID},
		Result:         "ok",
	}); err != nil {
		s.rollbackProvisionedAccount(ctx, acct.ID, wsID)
		return nil, errors.New("감사 기록에 실패해 작업 공간 생성을 되돌렸어요.")
	}
	if s.db != nil {
		_ = s.syncAccountToPG(ctx, acct.ID, acct.Email, acct.Public())
	}
	return ws, nil
}

func (s *Server) rollbackProvisionedAccount(ctx context.Context, acctID, wsID string) {
	s.mu.Lock()
	delete(s.workspaces, wsID)
	delete(s.settingsByAcct, acctID)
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
		_, _ = s.keysClient.DestroyAccountKey(ctx, acctID)
	}
	s.authSvc.DeleteAccountRollback(acctID)
}

func (s *Server) handleVerifyEmail(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	acctID, err := s.authSvc.VerifyEmailToken(req.Token)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_token", "이메일 확인 토큰이 유효하지 않거나 만료되었어요.")
		return
	}
	s.persistState()
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "profile_changed",
		ChainScope:     audit.ScopePlatform,
		ActorKind:      "person",
		ActorAccountID: acctID,
		TargetRefs:     []string{"email_verified:true"},
		Result:         "ok",
	})
	writeJSON(w, http.StatusOK, map[string]any{"verified": true})
}

func (s *Server) handleGetProfile(w http.ResponseWriter, _ *http.Request, ra reqAuth) {
	prof, ok := s.authSvc.GetOwnProfile(ra.principal.AccountID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "계정을 찾을 수 없어요.")
		return
	}
	writeJSON(w, http.StatusOK, prof)
}

func (s *Server) handleUpdateProfile(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	var req struct {
		DisplayName string `json:"display_name"`
		Phone       string `json:"phone"`
		Language    string `json:"language"`
		Timezone    string `json:"timezone"`
		DateOfBirth string `json:"date_of_birth,omitempty"`
		NationalID  string `json:"national_id,omitempty"`
		RRN         string `json:"rrn,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if req.DateOfBirth != "" || req.NationalID != "" || req.RRN != "" {
		writeError(w, http.StatusBadRequest, "forbidden_pii_field", "생년월일이나 고유식별번호는 저장할 수 없어요.")
		return
	}
	acct, err := s.authSvc.UpdateProfile(ra.principal.AccountID, req.DisplayName, req.Phone, req.Language, req.Timezone)
	if err != nil {
		writeError(w, http.StatusBadRequest, "profile_update_failed", err.Error())
		return
	}
	// F-711: Sync profile timezone to user notification/quiet-hours settings immediately.
	if tz := strings.TrimSpace(req.Timezone); tz != "" {
		s.mu.Lock()
		st, ok := s.settingsByAcct[ra.principal.AccountID]
		if !ok || st.Theme == "" {
			st = DefaultUserSettings()
		}
		st.Timezone = tz
		s.settingsByAcct[ra.principal.AccountID] = st
		s.mu.Unlock()
	}
	s.persistState()
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "profile_changed",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		Result:         "ok",
	})
	writeJSON(w, http.StatusOK, acct.OwnProfile())
}

func (s *Server) handleChangeEmail(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	var req struct {
		NewEmail    string `json:"new_email"`
		ReauthToken string `json:"reauth_token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	tok := extractReauthToken(r, req.ReauthToken)
	if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
		Kind:        "email_change",
		WorkspaceID: ra.wsID,
	}); err != nil {
		writeError(w, http.StatusForbidden, "reauth_required", "이메일을 변경하려면 본인 재확인이 필요해요.")
		return
	}
	acct, err := s.authSvc.ChangeEmail(ra.principal.AccountID, req.NewEmail)
	if err != nil {
		writeError(w, http.StatusBadRequest, "email_change_failed", mapAuthError(err))
		return
	}
	s.persistState()
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "email_changed",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		Result:         "ok",
	})
	s.routeSecurityNotice(ra.wsID, "이메일 주소가 변경되었어요", "계정 이메일 주소가 변경되었어요. 본인이 요청하지 않았다면 즉시 모든 세션을 끊고 비밀번호를 변경해 주세요.")
	writeJSON(w, http.StatusOK, map[string]any{"email": acct.Email, "updated": true})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	if err := s.authSvc.VerifyAndChangePassword(ra.principal.AccountID, req.CurrentPassword, req.NewPassword); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, auth.ErrInvalidCredentials) {
			status = http.StatusUnauthorized
		}
		writeError(w, status, "password_change_failed", mapAuthError(err))
		return
	}
	s.notifyRouter.DisconnectAccount(ra.principal.AccountID)
	s.persistState()
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "session_revoked",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"reason:password_changed"},
		Result:         "ok",
	})
	auth.ClearSessionCookies(w, s.secureCookies)
	writeJSON(w, http.StatusOK, map[string]any{"changed": true, "sessions_revoked": true})
}

func (s *Server) handlePreviewAck(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	var req struct {
		Accepted bool `json:"accepted"`
	}
	if err := decodeJSON(r, &req); err != nil || !req.Accepted {
		writeError(w, http.StatusBadRequest, "preview_ack_required", "개발자 미리보기 안내를 확인해 주세요.")
		return
	}
	if err := s.authSvc.AcknowledgePreview(ra.principal.AccountID); err != nil {
		writeError(w, http.StatusInternalServerError, "ack_failed", err.Error())
		return
	}
	s.persistState()
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "preview_notice_acknowledged",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		Result:         "ok",
	})
	writeJSON(w, http.StatusOK, map[string]any{"acknowledged": true})
}

// --- F-803 MFA Enrollment, Verification, Disable (Fail-Closed Connection Pause), Recovery & Admin Reset ---

func (s *Server) handleMFAEnroll(w http.ResponseWriter, _ *http.Request, ra reqAuth) {
	secret, uri, err := s.authSvc.BeginTOTPEnroll(ra.principal.AccountID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "mfa_enroll_failed", err.Error())
		return
	}
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{
		"secret":      secret,
		"otpauth_uri": uri,
	})
}

func (s *Server) handleMFAVerify(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	var req struct {
		TOTPCode string `json:"totp_code"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	codes, err := s.authSvc.ConfirmTOTPEnroll(ra.principal.AccountID, req.TOTPCode)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_totp", "인증 코드가 맞지 않아요. 인증 앱의 6자리 숫자를 다시 확인해 주세요.")
		return
	}
	s.persistState()
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "mfa_changed",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"action:enabled"},
		Result:         "ok",
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"mfa_enabled":    true,
		"recovery_codes": codes,
	})
}

func (s *Server) handleMFADisable(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	var req struct {
		ReauthToken string `json:"reauth_token"`
	}
	_ = decodeJSON(r, &req)
	tok := extractReauthToken(r, req.ReauthToken)
	if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
		Kind:        "mfa_change",
		WorkspaceID: ra.wsID,
	}); err != nil {
		writeError(w, http.StatusForbidden, "reauth_required", "다중 인증을 끄려면 본인 재확인이 필요해요.")
		return
	}

	var pausedCount int
	err := s.authSvc.DisableMFA(ra.principal.AccountID, ra.principal.SessionID, func() error {
		n, pErr := s.pauseConnectionsForAccount(r.Context(), ra.principal.AccountID)
		pausedCount = n
		return pErr
	})
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "mfa_disable_failed", "외부 연결을 안전하게 멈추지 못해 다중 인증 해제를 중단했어요: "+err.Error())
		return
	}
	s.persistState()
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "mfa_changed",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"action:disabled"},
		Result:         "ok",
	})
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "session_revoked",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"reason:mfa_disabled"},
		Result:         "ok",
	})
	if pausedCount > 0 {
		s.notifyRouter.Route(NotifyInput{
			WorkspaceID: ra.wsID,
			AccountID:   ra.principal.AccountID,
			EventKind:   "connection_stopped_mfa_disabled",
			Title:       "다중 인증 해제로 외부 연결이 멈췄어요",
			Body:        fmt.Sprintf("다중 인증이 꺼져 외부 서비스 연결 %d건을 자동으로 멈췄어요. 다시 쓰려면 다중 인증을 켠 뒤 본인 재확인을 거쳐 재개해 주세요.", pausedCount),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mfa_enabled":        false,
		"paused_connections": pausedCount,
	})
}

func (s *Server) handleRegenRecoveryCodes(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	var req struct {
		ReauthToken string `json:"reauth_token"`
	}
	_ = decodeJSON(r, &req)
	tok := extractReauthToken(r, req.ReauthToken)
	if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
		Kind:        "mfa_change",
		WorkspaceID: ra.wsID,
	}); err != nil {
		writeError(w, http.StatusForbidden, "reauth_required", "복구 코드를 다시 만들려면 본인 재확인이 필요해요.")
		return
	}
	codes, err := s.authSvc.RegenerateRecoveryCodes(ra.principal.AccountID, ra.principal.SessionID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "recovery_regen_failed", err.Error())
		return
	}
	s.persistState()
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "mfa_changed",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"action:recovery_codes_regenerated"},
		Result:         "ok",
	})
	writeJSON(w, http.StatusOK, map[string]any{"recovery_codes": codes})
}

// pauseConnectionsForAccount pauses all connections in workspaces owned by accountID plus any
// connections created by accountID, marking secrets paused in keys vault fail-closed (F-803 MUST 8, TC-803-7).
func (s *Server) pauseConnectionsForAccount(ctx context.Context, accountID string) (int, error) {
	s.mu.RLock()
	ownedWS := make(map[string]bool)
	for wsID, ws := range s.workspaces {
		if ws != nil && ws.OwnerID == accountID {
			ownedWS[wsID] = true
		}
	}
	type targetConn struct {
		id       string
		wsID     string
		secretID string
		prevStat string
	}
	var targets []targetConn
	for id, c := range s.connections {
		if c == nil || c.Status == "paused" || c.Status == "disconnected" || c.Status == "disconnecting" {
			continue
		}
		if ownedWS[c.WorkspaceID] || c.CreatedBy == accountID {
			targets = append(targets, targetConn{id: id, wsID: c.WorkspaceID, secretID: c.SecretID, prevStat: c.Status})
		}
	}
	s.mu.RUnlock()

	// Step 1: Mark vault secrets paused BEFORE mutating MFA (fail-closed rollback on failure, TC-803-7).
	var pausedInVault []targetConn
	if s.keysClient != nil {
		for _, tc := range targets {
			if tc.secretID == "" {
				continue
			}
			if _, err := s.keysClient.SetSecretStatus(ctx, rpc.SetSecretStatusReq{
				WorkspaceID: tc.wsID,
				SecretID:    tc.secretID,
				Status:      "paused",
			}); err != nil {
				for _, done := range pausedInVault {
					_, _ = s.keysClient.SetSecretStatus(ctx, rpc.SetSecretStatusReq{
						WorkspaceID: done.wsID,
						SecretID:    done.secretID,
						Status:      "active",
					})
				}
				return 0, err
			}
			pausedInVault = append(pausedInVault, tc)
		}
	}

	// Step 2: Update connection statuses and revoke active egress surrogates.
	nowStr := s.clock().UTC().Format(time.RFC3339)
	s.mu.Lock()
	for _, tc := range targets {
		if c := s.connections[tc.id]; c != nil {
			c.Status = "paused"
			c.UpdatedAt = nowStr
		}
	}
	s.mu.Unlock()

	for _, tc := range targets {
		if tc.secretID != "" {
			_, _ = s.callEgressRevokeSurrogates(ctx, rpc.RevokeSurrogateReq{
				WorkspaceID: tc.wsID,
				SecretID:    tc.secretID,
				Reason:      "mfa_disabled",
			})
		}
		_, _ = s.auditSvc.Append(ctx, audit.AppendInput{
			EventKind:      "connection_paused",
			WorkspaceID:    tc.wsID,
			ActorKind:      "person",
			ActorAccountID: accountID,
			TargetRefs:     []string{"connection:" + tc.id},
			Result:         "ok",
		})
	}
	return len(targets), nil
}

// handleAdminResetUser implements F-803 OD-135 admin account reset for OTHER users ONLY.
// Installation admin self-reset is strictly rejected over network (host-only CLI per F-824 #9 / TC-824-12).
func (s *Server) handleAdminResetUser(w http.ResponseWriter, r *http.Request, ra reqAuth, targetAccountID string) {
	if !ra.principal.IsInstAdmin {
		s.recordAccessDenied(r.Context(), ra.wsID, ra.principal.AccountID, "admin:reset:"+targetAccountID)
		writeError(w, http.StatusForbidden, "admin_required", "설치본 관리자만 사용자 계정 재설정을 발행할 수 있어요.")
		return
	}
	if targetAccountID == ra.principal.AccountID {
		writeError(w, http.StatusForbidden, "self_reset_host_only", "설치본 관리자 본인 계정의 재설정은 네트워크로 할 수 없어요. 설치 호스트에서 duckduck admin-reset 명령을 실행해 주세요.")
		return
	}
	var req struct {
		ReauthToken string `json:"reauth_token"`
	}
	_ = decodeJSON(r, &req)
	tok := extractReauthToken(r, req.ReauthToken)
	if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
		Kind:        "admin_account_reset",
		TargetID:    targetAccountID,
		WorkspaceID: ra.wsID,
	}); err != nil {
		writeError(w, http.StatusForbidden, "reauth_required", "계정 재설정을 발행하려면 본인 재확인이 필요해요.")
		return
	}
	rawTok, exp, err := s.authSvc.IssueAdminResetToken(targetAccountID, ra.principal.AccountID, func() error {
		_, pErr := s.pauseConnectionsForAccount(r.Context(), targetAccountID)
		return pErr
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, "reset_failed", err.Error())
		return
	}
	s.notifyRouter.DisconnectAccount(targetAccountID)
	s.persistState()
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "admin_account_reset",
		ChainScope:     audit.ScopePlatform,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		PersonTargets:  []string{targetAccountID},
		Result:         "ok",
	})
	// Emit urgent account_reset_by_admin notification to target user's workspaces (OD-143, TC-803-17).
	s.mu.RLock()
	var targetWS []string
	for _, m := range s.memberships {
		if m.AccountID == targetAccountID {
			targetWS = append(targetWS, m.WorkspaceID)
		}
	}
	s.mu.RUnlock()
	for _, wsID := range targetWS {
		s.notifyRouter.Route(NotifyInput{
			WorkspaceID: wsID,
			AccountID:   targetAccountID,
			EventKind:   "account_reset_by_admin",
			Title:       "관리자가 계정 재설정을 시작했어요",
			Body:        "모든 세션이 끊기고 기존 다중 인증과 외부 연결이 일시 정지되었어요. 재설정 링크로 비밀번호와 다중 인증을 다시 등록해 주세요.",
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"reset_token": rawTok,
		"reset_url":   "/?reset=" + rawTok,
		"expires_at":  exp.Format(time.RFC3339),
	})
}

func (s *Server) handleRedeemAdminReset(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ResetToken  string `json:"reset_token"`
		NewPassword string `json:"new_password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	acct, err := s.authSvc.RedeemAdminResetToken(req.ResetToken, req.NewPassword)
	if err != nil {
		writeError(w, http.StatusBadRequest, "reset_invalid", mapAuthError(err))
		return
	}
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{
		"reset_completed": true,
		"email":           acct.Email,
		"must_setup_mfa":  acct.MustSetupMFA,
	})
}

// HostOnlyAdminReset issues a 1-time 24h reset token strictly for local CLI `duckduck admin-reset` (F-824 #9 / OD-135).
func (s *Server) HostOnlyAdminReset(ctx context.Context, adminEmail string) (string, time.Time, error) {
	acct, ok := s.authSvc.GetAccountByEmail(adminEmail)
	if !ok || acct == nil {
		return "", time.Time{}, errors.New("account not found")
	}
	rawTok, exp, err := s.authSvc.IssueAdminResetToken(acct.ID, "host-cli", func() error {
		_, pErr := s.pauseConnectionsForAccount(ctx, acct.ID)
		return pErr
	})
	if err != nil {
		return "", time.Time{}, err
	}
	s.persistState()
	_, _ = s.auditSvc.Append(ctx, audit.AppendInput{
		EventKind:      "admin_account_reset",
		ChainScope:     audit.ScopePlatform,
		ActorKind:      "system",
		PersonTargets:  []string{acct.ID},
		TargetRefs:     []string{"origin:host_cli"},
		Result:         "ok",
	})
	return rawTok, exp, nil
}

// --- F-804 Session Management Endpoints ---

func (s *Server) handleListSessions(w http.ResponseWriter, _ *http.Request, ra reqAuth) {
	sessions := s.authSvc.ListActiveSessions(ra.principal.AccountID, ra.principal.SessionID)
	if sessions == nil {
		sessions = []auth.PublicSession{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": sessions})
}

func (s *Server) handleRevokeSession(w http.ResponseWriter, r *http.Request, ra reqAuth, sessionID string) {
	if !s.authSvc.RevokeSessionForAccount(ra.principal.AccountID, sessionID) {
		writeError(w, http.StatusNotFound, "not_found", "세션을 찾을 수 없어요.")
		return
	}
	s.notifyRouter.DisconnectSession(sessionID)
	s.persistState()
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "session_revoked",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"session:" + sessionID},
		Result:         "ok",
	})
	isCurrent := sessionID == ra.principal.SessionID
	if isCurrent {
		auth.ClearSessionCookies(w, s.secureCookies)
	}
	writeJSON(w, http.StatusOK, map[string]any{"revoked": true, "is_current": isCurrent})
}

func (s *Server) handleRevokeAllSessions(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	s.authSvc.RevokeAllSessions(ra.principal.AccountID)
	s.notifyRouter.DisconnectAccount(ra.principal.AccountID)
	s.persistState()
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "session_revoked",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"scope:all_sessions"},
		Result:         "ok",
	})
	auth.ClearSessionCookies(w, s.secureCookies)
	writeJSON(w, http.StatusOK, map[string]any{"revoked_all": true})
}

// --- F-808 Workspace Members, Ownership Transfer & 20/min Access Denied Burst Detector ---

func (s *Server) recordAccessDenied(ctx context.Context, wsID, accountID, targetRef string) {
	_, _ = s.auditSvc.Append(ctx, audit.AppendInput{
		EventKind:      "access_denied",
		WorkspaceID:    wsID,
		ActorKind:      "person",
		ActorAccountID: accountID,
		TargetRefs:     []string{targetRef},
		Result:         "denied",
	})
	now := s.clock().UTC()
	cutoff := now.Add(-time.Minute)
	s.denyBurstMu.Lock()
	if s.denyBurstHits == nil {
		s.denyBurstHits = make(map[string][]time.Time)
	}
	hits := s.denyBurstHits[accountID]
	kept := hits[:0]
	for _, ts := range hits {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	s.denyBurstHits[accountID] = kept
	count := len(kept)
	s.denyBurstMu.Unlock()

	if count == accessDenyBurstCap && wsID != "" {
		s.routeSecurityNotice(wsID, "권한 거부 요청이 짧은 시간에 몰렸어요", "1분 안에 20회 이상의 권한 거부 요청이 감지되어 보안 기록에 남겼어요.")
	}
}

func (s *Server) routeSecurityNotice(wsID, title, body string) {
	if wsID == "" {
		return
	}
	s.notifyRouter.Route(NotifyInput{
		WorkspaceID: wsID,
		EventKind:   "account_security_notice",
		Title:       title,
		Body:        body,
	})
}

func (s *Server) handleListWorkspaceMembers(w http.ResponseWriter, _ *http.Request, ra reqAuth, wsID string) {
	_, _, ok := s.resolveMembership(ra.principal.AccountID, wsID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "대상을 찾을 수 없어요.")
		return
	}
	s.mu.RLock()
	var mems []Membership
	for _, m := range s.memberships {
		if m.WorkspaceID == wsID {
			mems = append(mems, m)
		}
	}
	s.mu.RUnlock()

	// F-801 MUST NOT 4 / AC-801-4: return ONLY account_id, display_name, email, role (NEVER phone/language/timezone!).
	out := make([]map[string]any, 0, len(mems))
	for _, m := range mems {
		disp := ""
		mail := ""
		if acct, ok := s.authSvc.GetAccount(m.AccountID); ok && acct != nil {
			disp = acct.DisplayName
			mail = acct.Email
		}
		out = append(out, map[string]any{
			"account_id":   m.AccountID,
			"display_name": disp,
			"email":        mail,
			"role":         string(m.Role),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"members": out})
}

func (s *Server) handleRemoveWorkspaceMember(w http.ResponseWriter, r *http.Request, ra reqAuth, wsID, targetAcctID string) {
	_, role, ok := s.resolveMembership(ra.principal.AccountID, wsID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "대상을 찾을 수 없어요.")
		return
	}
	if !Authorize(role, PermMemberAdmin) {
		s.recordAccessDenied(r.Context(), wsID, ra.principal.AccountID, "member:remove:"+targetAcctID)
		writeError(w, http.StatusForbidden, "forbidden", "구성원 관리 권한이 없어요.")
		return
	}
	s.mu.RLock()
	ws := s.workspaces[wsID]
	s.mu.RUnlock()
	if ws == nil || ws.Kind == "personal" {
		writeError(w, http.StatusForbidden, "personal_workspace_no_members", "개인 작업 공간에서는 구성원을 변경할 수 없어요.")
		return
	}
	if ws.OwnerID == targetAcctID {
		writeError(w, http.StatusForbidden, "cannot_remove_owner", "작업 공간 소유자는 제거할 수 없어요. 먼저 소유권을 이전해 주세요.")
		return
	}
	s.mu.Lock()
	found := false
	kept := s.memberships[:0]
	for _, m := range s.memberships {
		if m.WorkspaceID == wsID && m.AccountID == targetAcctID {
			found = true
			continue
		}
		kept = append(kept, m)
	}
	s.memberships = kept
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()
	if !found {
		writeError(w, http.StatusNotFound, "not_found", "구성원을 찾을 수 없어요.")
		return
	}
	// F-702: Immediately disconnect active SSE streams for removed member in this workspace.
	s.notifyRouter.DisconnectWorkspaceMember(wsID, targetAcctID)
	// Disconnect connections owned by the removed member in wsID (F-808/F-813).
	s.mu.RLock()
	var connIDs []string
	for id, c := range s.connections {
		if c != nil && c.WorkspaceID == wsID && c.CreatedBy == targetAcctID {
			connIDs = append(connIDs, id)
		}
	}
	s.mu.RUnlock()
	for _, cid := range connIDs {
		_ = s.disconnectConnectionInternal(r.Context(), wsID, cid)
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "member_removed",
		WorkspaceID:    wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		PersonTargets:  []string{targetAcctID},
		Result:         "ok",
	})
	writeJSON(w, http.StatusOK, map[string]any{"removed": true})
}

func (s *Server) handleTransferOwnership(w http.ResponseWriter, r *http.Request, ra reqAuth, wsID string) {
	_, role, ok := s.resolveMembership(ra.principal.AccountID, wsID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "대상을 찾을 수 없어요.")
		return
	}
	if role != RoleOwner {
		s.recordAccessDenied(r.Context(), wsID, ra.principal.AccountID, "workspace:transfer_owner")
		writeError(w, http.StatusForbidden, "owner_required", "작업 공간 소유자만 소유권을 넘길 수 있어요.")
		return
	}
	var req struct {
		TargetAccountID string `json:"target_account_id"`
		ReauthToken     string `json:"reauth_token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	tok := extractReauthToken(r, req.ReauthToken)
	if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
		Kind:        "ownership_transfer",
		TargetID:    wsID,
		WorkspaceID: wsID,
	}); err != nil {
		writeError(w, http.StatusForbidden, "reauth_required", "소유권을 이전하려면 본인 재확인이 필요해요.")
		return
	}
	targetAcct, exists := s.authSvc.GetAccount(req.TargetAccountID)
	if !exists || targetAcct == nil {
		writeError(w, http.StatusNotFound, "not_found", "대상 계정을 찾을 수 없어요.")
		return
	}
	if !targetAcct.MFAEnabled {
		writeError(w, http.StatusForbidden, "mfa_required", "새 소유자는 다중 인증(TOTP)이 켜져 있어야 해요.")
		return
	}
	s.mu.Lock()
	ws := s.workspaces[wsID]
	if ws == nil || ws.Kind == "personal" {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "personal_workspace", "개인 작업 공간의 소유권은 이전할 수 없어요.")
		return
	}
	targetIsMember := false
	for _, m := range s.memberships {
		if m.WorkspaceID == wsID && m.AccountID == req.TargetAccountID {
			targetIsMember = true
			break
		}
	}
	if !targetIsMember {
		s.mu.Unlock()
		writeError(w, http.StatusBadRequest, "not_member", "대상 사용자가 이 작업 공간 구성원이 아니에요.")
		return
	}
	ws.OwnerID = req.TargetAccountID
	for i := range s.memberships {
		if s.memberships[i].WorkspaceID != wsID {
			continue
		}
		if s.memberships[i].AccountID == ra.principal.AccountID {
			s.memberships[i].Role = RoleAdmin
		} else if s.memberships[i].AccountID == req.TargetAccountID {
			s.memberships[i].Role = RoleOwner
		}
	}
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "ownership_transferred",
		WorkspaceID:    wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		PersonTargets:  []string{req.TargetAccountID},
		Result:         "ok",
	})
	writeJSON(w, http.StatusOK, map[string]any{"transferred": true, "new_owner_id": req.TargetAccountID})
}

// --- F-805 D-39 Team Owner Relax-Approval Endpoints ---

func (s *Server) handleListOwnerApprovals(w http.ResponseWriter, _ *http.Request, ra reqAuth, wsID string) {
	_, _, ok := s.resolveMembership(ra.principal.AccountID, wsID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "대상을 찾을 수 없어요.")
		return
	}
	s.mu.RLock()
	out := make([]*RelaxApprovalRequest, 0)
	for _, req := range s.relaxApprovals {
		if req != nil && req.WorkspaceID == wsID {
			cp := *req
			out = append(out, &cp)
		}
	}
	s.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{"owner_approvals": out})
}

func (s *Server) handleDecideOwnerApproval(w http.ResponseWriter, r *http.Request, ra reqAuth, wsID, reqID string) {
	_, role, ok := s.resolveMembership(ra.principal.AccountID, wsID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "대상을 찾을 수 없어요.")
		return
	}
	if role != RoleOwner {
		s.recordAccessDenied(r.Context(), wsID, ra.principal.AccountID, "owner_approval:"+reqID)
		writeError(w, http.StatusForbidden, "owner_required", "작업 공간 소유자만 완화 승인을 결정할 수 있어요.")
		return
	}
	var body struct {
		Decision    string `json:"decision"` // approve | reject
		ReauthToken string `json:"reauth_token"`
		AckDrift    bool   `json:"ack_drift"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	s.mu.Lock()
	item := s.relaxApprovals[reqID]
	if item == nil || item.WorkspaceID != wsID {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "완화 승인 요청을 찾을 수 없어요.")
		return
	}
	if item.RequestedBy == ra.principal.AccountID && body.Decision == "approve" {
		s.mu.Unlock()
		writeError(w, http.StatusForbidden, "self_approval_forbidden", "요청자가 본인 완화 요청을 직접 승인할 수 없어요.")
		return
	}
	if item.Status != "pending" || !s.clock().UTC().Before(item.ExpiresAt) {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "already_decided_or_expired", "이미 처리되었거나 만료된 요청이에요.")
		return
	}
	s.mu.Unlock()

	if body.Decision == "approve" {
		tok := extractReauthToken(r, body.ReauthToken)
		if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
			Kind:        "owner_approval_decide",
			TargetID:    reqID,
			WorkspaceID: wsID,
		}); err != nil {
			writeError(w, http.StatusForbidden, "reauth_required", "완화 요청을 승인하려면 소유자 본인 재확인이 필요해요.")
			return
		}
		// F-215 / F-140: Apply frozen Brain/Assembly relaxation change (with drift detection & ack_drift gate).
		if item.FrozenBrain != nil || len(item.FrozenBlocks) > 0 {
			appliedPayload, status, errCode, err := s.applyApprovedRelaxRequest(r.Context(), ra, item, body.AckDrift)
			if err != nil {
				if appliedPayload != nil {
					writeJSON(w, status, appliedPayload)
					return
				}
				writeError(w, status, errCode, err.Error())
				return
			}
			s.mu.RLock()
			cp := *item
			s.mu.RUnlock()
			_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
				EventKind:      "owner_approval_decided",
				WorkspaceID:    wsID,
				ActorKind:      "person",
				ActorAccountID: ra.principal.AccountID,
				TargetRefs:     []string{"relax_approval:" + reqID, "decision:" + cp.Status},
				Result:         "ok",
			})
			if appliedPayload == nil {
				appliedPayload = map[string]any{}
			}
			appliedPayload["id"] = cp.ID
			appliedPayload["status"] = cp.Status
			appliedPayload["owner_approval"] = cp
			writeJSON(w, http.StatusOK, appliedPayload)
			return
		}
	}

	s.mu.Lock()
	if body.Decision == "approve" {
		item.Status = "approved"
	} else {
		item.Status = "rejected"
		item.FrozenBrain = nil
		item.FrozenBlocks = nil
	}
	_ = s.saveSnapshotLocked()
	cp := *item
	s.mu.Unlock()

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "owner_approval_decided",
		WorkspaceID:    wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"relax_approval:" + reqID, "decision:" + cp.Status},
		Result:         "ok",
	})
	writeJSON(w, http.StatusOK, cp)
}

// --- F-822 Usage Metering & Workspace Limits Endpoints ---

func (s *Server) countWorkspaceAgents(wsID string) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	for _, ag := range s.agents {
		if ag != nil && ag.WorkspaceID == wsID && ag.State != "deleting" {
			n++
		}
	}
	return n
}

func (s *Server) buildUsagePayload(wsID string, isInstAdmin bool) map[string]any {
	sum := s.usageMeter.WorkspaceSummary(wsID, s.countWorkspaceAgents(wsID))
	out := map[string]any{
		"workspace_id":           sum.WorkspaceID,
		"period_day":             sum.DailyBucket,
		"period_month":           sum.MonthlyBucket,
		"daily_bucket":           sum.DailyBucket,
		"monthly_bucket":         sum.MonthlyBucket,
		"daily_totals":           sum.DailyTotals,
		"monthly_totals":         sum.MonthlyTotals,
		"all_time_totals":        sum.AllTimeTotals,
		"test_totals":            sum.TestTotals,
		"agent_totals":           sum.MonthlyAgentTotals,
		"limits":                 sum.EffectiveLimits,
		"effective_limits":       sum.EffectiveLimits,
		"default_limits":         sum.PlatformDefaults,
		"platform_defaults":      sum.PlatformDefaults,
		"custom_limits":          sum.CustomLimits,
		"agent_count":            sum.CurrentAgents,
		"current_agents":         sum.CurrentAgents,
		"max_agents":             sum.MaxAgents,
		"percent_used":           sum.PercentUsed,
		"allowed":                sum.Allowed,
		"remaining_runs":         sum.RemainingMonthlyRuns,
		"remaining_monthly_runs": sum.RemainingMonthlyRuns,
		"remaining_daily_runs":   sum.RemainingDailyRuns,
		"metric_allowlist":       AllMetricCodes(),
	}
	if isInstAdmin {
		out["anonymous_rollup"] = s.usageMeter.AnonymousRollup(sum.MonthlyBucket)
	}
	return out
}

func (s *Server) handleGetUsage(w http.ResponseWriter, _ *http.Request, ra reqAuth) {
	writeJSON(w, http.StatusOK, s.buildUsagePayload(ra.wsID, ra.principal.IsInstAdmin))
}

func (s *Server) handleUpdateUsageLimits(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	var req struct {
		Scope  string      `json:"scope"` // workspace | default
		Limits UsageLimits `json:"limits"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	scope := strings.ToLower(strings.TrimSpace(req.Scope))
	if scope == "" {
		scope = "workspace"
	}
	if scope == "default" {
		if !ra.principal.IsInstAdmin {
			s.recordAccessDenied(r.Context(), ra.wsID, ra.principal.AccountID, "usage:default_limits")
			writeError(w, http.StatusForbidden, "admin_required", "설치본 관리자만 플랫폼 기본 한도를 바꿀 수 있어요.")
			return
		}
		if err := s.usageMeter.SetDefaultLimits(req.Limits); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_limits", err.Error())
			return
		}
		s.persistState()
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "admin_limit_changed",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"usage_limits:platform_default"},
			Result:         "ok",
		})
		writeJSON(w, http.StatusOK, s.buildUsagePayload(ra.wsID, true))
		return
	}

	if !s.checkPermission(w, r, ra, PermMemberAdmin) {
		return
	}
	if err := s.usageMeter.SetWorkspaceLimits(ra.wsID, req.Limits, ra.principal.IsInstAdmin); err != nil {
		status := http.StatusBadRequest
		code := "invalid_limits"
		msg := err.Error()
		if errors.Is(err, ErrLimitExceedsDefault) {
			status = http.StatusForbidden
			code = "limit_exceeds_default"
			msg = "플랫폼 기본 한도보다 높게 설정할 수 없어요. 한도를 올리려면 설치본 관리자에게 요청해 주세요."
		}
		writeError(w, status, code, msg)
		return
	}
	s.persistState()
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "admin_limit_changed",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"usage_limits:workspace:" + ra.wsID},
		Result:         "ok",
	})
	writeJSON(w, http.StatusOK, s.buildUsagePayload(ra.wsID, ra.principal.IsInstAdmin))
}

func (s *Server) handleInternalUsageRecord(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
		return
	}
	var req rpc.UsageRecordReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	verdict, dedup, err := s.usageMeter.RecordEvent(UsageEvent{
		EventID:       req.EventID,
		WorkspaceID:   req.WorkspaceID,
		AgentID:       req.AgentID,
		PluginID:      req.PluginID,
		PluginVersion: req.PluginVersion,
		Metric:        req.Metric,
		Delta:         req.Delta,
		IsTestRun:     req.IsTestRun,
		OccurredAt:    s.clock().UTC(),
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, "usage_record_failed", err.Error())
		return
	}
	if !dedup && req.WorkspaceID != "" {
		s.handleQuotaThresholdNotification(req.WorkspaceID, verdict.ThresholdHit)
	}
	writeJSON(w, http.StatusOK, rpc.UsageRecordResp{
		Recorded:     !dedup,
		Deduplicated: dedup,
		ThresholdHit: verdict.ThresholdHit,
	})
}

func (s *Server) handleQuotaThresholdNotification(wsID, threshold string) {
	switch threshold {
	case "80_pct":
		s.notifyRouter.Route(NotifyInput{
			WorkspaceID: wsID,
			EventKind:   "quota_near_limit",
			Title:       "작업 공간 사용량이 한도의 80%에 닿았어요",
			Body:        "이번 기간 Run 사용량이 한도의 80%에 도달했어요. 설정에서 사용량과 한도를 확인해 주세요.",
		})
	case "100_pct":
		s.notifyRouter.Route(NotifyInput{
			WorkspaceID: wsID,
			EventKind:   "limit_reached_stopped",
			Title:       "작업 공간 한도에 닿아 새 Run을 받지 않아요",
			Body:        "사용량 한도(100%)에 도달해 새 Run 접수가 중단되었어요.",
		})
	}
}

// --- F-828 Service Identity Revocation Broadcast ---

func (s *Server) handleAdminRevokeIdentity(w http.ResponseWriter, r *http.Request, ra reqAuth) {
	if !ra.principal.IsInstAdmin {
		s.recordAccessDenied(r.Context(), ra.wsID, ra.principal.AccountID, "admin:identity_revoke")
		writeError(w, http.StatusForbidden, "admin_required", "설치본 관리자만 서비스 신원을 취소할 수 있어요.")
		return
	}
	var req struct {
		Role        string `json:"role"`
		Reason      string `json:"reason"`
		ReauthToken string `json:"reauth_token"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	role := serviceauth.Role(strings.ToLower(strings.TrimSpace(req.Role)))
	switch role {
	case serviceauth.RoleEngine, serviceauth.RoleGuard, serviceauth.RoleEgress, serviceauth.RoleSandboxd, serviceauth.RoleKeys:
	default:
		writeError(w, http.StatusBadRequest, "invalid_role", "취소할 수 있는 역할(engine|guard|egress|sandboxd|keys)을 지정해 주세요.")
		return
	}
	tok := extractReauthToken(r, req.ReauthToken)
	if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
		Kind:        "identity_revoke",
		TargetID:    string(role),
		WorkspaceID: ra.wsID,
	}); err != nil {
		writeError(w, http.StatusForbidden, "reauth_required", "서비스 신원을 취소하려면 본인 재확인이 필요해요.")
		return
	}

	// Revoke locally on core and broadcast to all reachable peer roles!
	if s.id != nil {
		s.id.RevokeRole(role)
	}
	revReq := rpc.IdentityRevokeReq{Role: string(role), Reason: req.Reason}
	notified := []string{"core"}
	if s.keysClient != nil {
		if _, err := s.keysClient.RevokeIdentity(r.Context(), revReq); err == nil {
			notified = append(notified, "keys")
		}
	}
	if s.guardClient != nil {
		var resp rpc.IdentityRevokeResp
		if err := s.guardClient.PostJSON(r.Context(), "/guard/v1/identity/revoke", "identity.revoke", revReq, &resp); err == nil {
			notified = append(notified, "guard")
		}
	}
	if s.egressClient != nil {
		var resp rpc.IdentityRevokeResp
		if err := s.egressClient.PostJSON(r.Context(), "/egress/v1/identity/revoke", "identity.revoke", revReq, &resp); err == nil {
			notified = append(notified, "egress")
		}
	}
	if s.sandboxdClient != nil {
		var resp rpc.IdentityRevokeResp
		if err := s.sandboxdClient.PostJSON(r.Context(), "/sandbox/v1/identity/revoke", "identity.revoke", revReq, &resp); err == nil {
			notified = append(notified, "sandboxd")
		}
	}
	if s.engineClient != nil {
		var resp rpc.IdentityRevokeResp
		if err := s.engineClient.PostJSON(r.Context(), "/engine/v1/identity/revoke", "identity.revoke", revReq, &resp); err == nil {
			notified = append(notified, "engine")
		}
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "service_identity_revoked",
		ChainScope:     audit.ScopePlatform,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"role:" + string(role)},
		Result:         "ok",
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"revoked":  true,
		"role":     string(role),
		"notified": notified,
	})
}

func (s *Server) buildUserDTO(acct *auth.Account, role Role) UserDTO {
	if acct == nil {
		return UserDTO{Role: string(role)}
	}
	dto := UserDTO{
		ID:                 acct.ID,
		Email:              acct.Email,
		DisplayName:        acct.DisplayName,
		Role:               string(role),
		IsInstAdmin:        acct.IsInstAdmin,
		MFAEnabled:         acct.MFAEnabled,
		EmailVerified:      acct.EmailVerified,
		PreviewAckRequired: s.previewMode && acct.PreviewAckAt == nil,
		Phone:              acct.Phone,
		Language:           acct.Language,
		Timezone:           acct.Timezone,
	}
	if acct.RecoveryCooldownUntil != nil && s.clock().UTC().Before(*acct.RecoveryCooldownUntil) {
		dto.RecoveryCooldownUntil = acct.RecoveryCooldownUntil.UTC().Format(time.RFC3339)
	}
	return dto
}

func mapAuthError(err error) string {
	switch {
	case errors.Is(err, auth.ErrCommonPassword):
		return "너무 흔하거나 유출된 비밀번호예요. 다른 비밀번호를 사용해 주세요."
	case errors.Is(err, auth.ErrWeakPassword):
		return "비밀번호는 8자 이상이어야 해요."
	case errors.Is(err, auth.ErrEmailExists):
		return "이미 등록된 이메일이에요."
	case errors.Is(err, auth.ErrInvalidCredentials):
		return "이메일 또는 비밀번호가 맞지 않아요."
	case errors.Is(err, auth.ErrLoginBackoff):
		return "로그인 시도가 너무 많아요. 잠시 후 다시 시도해 주세요."
	case errors.Is(err, auth.ErrMFARequired):
		return "다중 인증(TOTP) 6자리 코드 또는 복구 코드를 입력해 주세요."
	case errors.Is(err, auth.ErrInvalidTOTP):
		return "다중 인증 코드가 맞지 않아요."
	case errors.Is(err, auth.ErrInvalidRecoveryCode):
		return "복구 코드가 유효하지 않거나 이미 사용되었어요."
	case errors.Is(err, auth.ErrResetTokenInvalid):
		return "계정 재설정 링크가 유효하지 않거나 만료되었어요."
	default:
		return err.Error()
	}
}
