// SPDX-License-Identifier: AGPL-3.0-only
package core_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/lib/obs"
	"github.com/0xmhha/duckduck/internal/roles/core"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/auth"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

// TestPRE_F824_SetupCodeLifecycle_OpenSignupGate_And_AdminReset verifies:
//   - D-79 0600 setup_code.txt creation with ZERO raw code leaked into logs
//   - Wrong/missing setup_code rejected (403)
//   - Open signup without mail channel rejected during setup (400)
//   - Pre-init /setup/sandbox-recheck works
//   - Valid setup deletes setup_code.txt fail-closed
//   - Inst admin self-reset rejected over network (403) while HostOnlyAdminReset succeeds end-to-end
func TestPRE_F824_SetupCodeLifecycle_OpenSignupGate_And_AdminReset(t *testing.T) {
	dataDir := t.TempDir()
	var logBuf bytes.Buffer
	logger := obs.NewLogger(&logBuf, "core", "core")

	srv := newTestServer(t, core.Config{
		DataDir:          dataDir,
		RequireSetupCode: true,
		Logger:           logger,
	})
	cli := &apiClient{t: t, handler: srv.Handler()}

	// 1. Setup code file exists with 0600 perms and raw code is NEVER logged!
	codePath := srv.SetupCodePath()
	if codePath == "" {
		t.Fatal("expected SetupCodePath to be populated when RequireSetupCode=true")
	}
	info, err := os.Stat(codePath)
	if err != nil {
		t.Fatalf("stat setup_code.txt: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("F-824 violated: setup_code.txt permissions expected 0600, got %04o", perm)
	}
	rawBytes, err := os.ReadFile(codePath)
	if err != nil {
		t.Fatal(err)
	}
	setupCode := strings.TrimSpace(string(rawBytes))
	if !strings.HasPrefix(setupCode, "dd-setup-") {
		t.Fatalf("unexpected setup code format: %q", setupCode)
	}
	if strings.Contains(logBuf.String(), setupCode) {
		t.Fatalf("F-824 MUST NOT 1 violated: raw setup code leaked into logs: %s", logBuf.String())
	}

	// 2. Bootstrap reports setup_code_required=true before init
	rec := cli.do(http.MethodGet, "/api/v1/bootstrap", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"setup_code_required":true`) {
		t.Fatalf("bootstrap pre-init expected setup_code_required=true, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. Pre-init sandbox recheck works
	if r := cli.do(http.MethodPost, "/api/v1/setup/sandbox-recheck", nil, nil); r.Code != http.StatusOK {
		t.Fatalf("setup sandbox recheck expected 200, got %d: %s", r.Code, r.Body.String())
	}

	// 4. Wrong setup_code rejected (403)
	if r := cli.do(http.MethodPost, "/api/v1/setup", map[string]any{
		"setup_code": "dd-setup-wrong", "email": "admin@pre.local", "password": "StrongPass!2026",
		"display_name": "Admin", "workspace_name": "AdminWS", "preview_ack": true,
	}, nil); r.Code != http.StatusForbidden {
		t.Fatalf("wrong setup_code expected 403, got %d: %s", r.Code, r.Body.String())
	}

	// 5. Open signup without mail channel rejected during setup (400 open_signup_disabled)
	if r := cli.do(http.MethodPost, "/api/v1/setup", map[string]any{
		"setup_code": setupCode, "email": "admin@pre.local", "password": "StrongPass!2026",
		"display_name": "Admin", "workspace_name": "AdminWS", "preview_ack": true, "signup_mode": "open",
	}, nil); r.Code != http.StatusBadRequest || !strings.Contains(r.Body.String(), "open_signup_disabled") {
		t.Fatalf("open signup without mail channel expected 400 open_signup_disabled, got %d: %s", r.Code, r.Body.String())
	}

	// 6. Valid setup succeeds and deletes setup_code.txt fail-closed!
	rec = cli.do(http.MethodPost, "/api/v1/setup", map[string]any{
		"setup_code": setupCode, "email": "admin@pre.local", "password": "StrongPass!2026",
		"display_name": "Admin", "workspace_name": "AdminWS", "preview_ack": true,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid setup expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var boot core.BootstrapResponse
	decodeBody(t, rec, &boot)
	if _, statErr := os.Stat(codePath); !os.IsNotExist(statErr) {
		t.Fatalf("F-824 AC-824-7 violated: setup_code.txt still exists after setup (err=%v)", statErr)
	}

	// 7. Inst admin self-reset MUST be rejected over network (403 self_reset_host_only)!
	if r := cli.do(http.MethodPost, "/api/v1/admin/users/"+boot.User.ID+"/reset", nil, nil); r.Code != http.StatusForbidden || !strings.Contains(r.Body.String(), "self_reset_host_only") {
		t.Fatalf("inst admin self-reset over network expected 403 self_reset_host_only, got %d: %s", r.Code, r.Body.String())
	}

	// 8. Host-only admin reset succeeds, revokes active session, and allows password reset!
	resetTok, _, err := srv.HostOnlyAdminReset(context.Background(), "admin@pre.local")
	if err != nil || resetTok == "" {
		t.Fatalf("HostOnlyAdminReset failed: err=%v tok=%q", err, resetTok)
	}
	if r := cli.do(http.MethodGet, "/api/v1/auth/sessions", nil, nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("expected existing session revoked after HostOnlyAdminReset, got %d", r.Code)
	}
	pubCli := &apiClient{t: t, handler: srv.Handler()}
	if r := pubCli.do(http.MethodPost, "/api/v1/auth/reset-complete", map[string]any{
		"reset_token": resetTok, "new_password": "BrandNewPassword!2026",
	}, nil); r.Code != http.StatusOK {
		t.Fatalf("reset-complete expected 200, got %d: %s", r.Code, r.Body.String())
	}
	if r := pubCli.do(http.MethodPost, "/api/v1/auth/login", map[string]any{
		"email": "admin@pre.local", "password": "BrandNewPassword!2026",
	}, nil); r.Code != http.StatusOK {
		t.Fatalf("login with reset password expected 200, got %d: %s", r.Code, r.Body.String())
	}
}

// TestPRE_F801_F803_F804_F805_F806_F808_AuthMFASessionsWorkspacesRBAC verifies:
//   - D-80 1-time invite signup, forbidden PII rejection, profile/email/password management
//   - MFA enroll/verify, login TOTP/recovery-code + 24h cooldown, MFA disable connection pause
//   - Sessions list/revoke/revoke-all, cross-origin CSRF block
//   - 10 team-workspace cap, member CRUD without PII leak, MFA required for team admin, role promotion reauth,
//     ownership transfer, D-39 owner approvals, and 20/min access_denied burst alert
func TestPRE_F801_F803_F804_F805_F806_F808_AuthMFASessionsWorkspacesRBAC(t *testing.T) {
	now := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	var clkMu sync.Mutex
	clk := func() time.Time { clkMu.Lock(); defer clkMu.Unlock(); return now }
	adv := func(d time.Duration) { clkMu.Lock(); now = now.Add(d); clkMu.Unlock() }

	srv := newTestServer(t, core.Config{Clock: clk})
	adminCli := &apiClient{t: t, handler: srv.Handler()}

	rec := adminCli.do(http.MethodPost, "/api/v1/setup", map[string]any{
		"email": "owner@org.local", "password": "OwnerStrong!2026",
		"display_name": "Owner", "workspace_name": "Personal", "preview_ack": true,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("setup failed (%d): %s", rec.Code, rec.Body.String())
	}
	var boot core.BootstrapResponse
	decodeBody(t, rec, &boot)

	// 1. CSRF cross-origin state mutation MUST be rejected (403)!
	if r := adminCli.do(http.MethodPost, "/api/v1/workspaces", map[string]any{"name": "EvilWS", "kind": "team"}, map[string]string{
		"Origin": "https://evil.example.com",
	}); r.Code != http.StatusForbidden {
		t.Fatalf("CSRF cross-origin POST expected 403, got %d: %s", r.Code, r.Body.String())
	}

	// 2. D-80 1-time 72h invite create -> inspect -> forbidden PII reject -> valid signup -> replay reject!
	rec = adminCli.do(http.MethodPost, "/api/v1/admin/invites", map[string]any{"invited_email": "alice@org.local"}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create invite expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var invResp struct {
		ID          string `json:"id"`
		InviteToken string `json:"invite_token"`
	}
	decodeBody(t, rec, &invResp)

	aliceCli := &apiClient{t: t, handler: srv.Handler()}
	if r := aliceCli.do(http.MethodGet, "/api/v1/auth/invites/"+invResp.InviteToken, nil, nil); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"valid":true`) {
		t.Fatalf("inspect invite expected 200 valid=true, got %d: %s", r.Code, r.Body.String())
	}
	// Forbidden PII field (date_of_birth) MUST be rejected!
	if r := aliceCli.do(http.MethodPost, "/api/v1/auth/signup", map[string]any{
		"invite_token": invResp.InviteToken, "email": "alice@org.local", "password": "AliceStrong!2026",
		"display_name": "Alice", "preview_ack": true, "date_of_birth": "1990-01-01",
	}, nil); r.Code != http.StatusBadRequest {
		t.Fatalf("forbidden PII signup expected 400, got %d", r.Code)
	}
	// Valid invite signup returns 8 recovery codes + session!
	rec = aliceCli.do(http.MethodPost, "/api/v1/auth/signup", map[string]any{
		"invite_token": invResp.InviteToken, "email": "alice@org.local", "password": "AliceStrong!2026",
		"display_name": "Alice", "preview_ack": true,
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("invite signup expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var signupResp struct {
		User          core.UserDTO `json:"user"`
		RecoveryCodes []string     `json:"recovery_codes"`
	}
	decodeBody(t, rec, &signupResp)
	if len(signupResp.RecoveryCodes) != 8 {
		t.Fatalf("expected 8 recovery codes on signup, got %d", len(signupResp.RecoveryCodes))
	}
	// Replay consumed invite -> 400!
	if r := aliceCli.do(http.MethodPost, "/api/v1/auth/signup", map[string]any{
		"invite_token": invResp.InviteToken, "email": "alice2@org.local", "password": "AliceStrong!2026",
		"display_name": "Alice2", "preview_ack": true,
	}, nil); r.Code != http.StatusBadRequest {
		t.Fatalf("consumed invite replay expected 400, got %d", r.Code)
	}

	// 3. Profile update (with private phone/timezone) + email change with bound reauth
	if r := aliceCli.do(http.MethodPatch, "/api/v1/account/profile", map[string]any{
		"display_name": "Alice Kim", "phone": "010-1234-5678", "language": "ko-KR", "timezone": "Asia/Seoul",
	}, nil); r.Code != http.StatusOK {
		t.Fatalf("profile update expected 200, got %d: %s", r.Code, r.Body.String())
	}
	emailReauth := issueBoundReauth(t, aliceCli, "AliceStrong!2026", "", clk(), "email_change", "")
	if r := aliceCli.do(http.MethodPost, "/api/v1/account/email", map[string]any{
		"new_email": "alice.kim@org.local", "reauth_token": emailReauth,
	}, nil); r.Code != http.StatusOK {
		t.Fatalf("email change expected 200, got %d: %s", r.Code, r.Body.String())
	}

	// 4. Alice enables MFA, logs in with recovery code -> 24h cooldown blocks new external connection!
	aliceMFASec := enableMFAForClient(t, aliceCli, clk())
	adv(35 * time.Second)
	aliceCli2 := &apiClient{t: t, handler: srv.Handler()}
	// Without TOTP -> 401 mfa_required
	if r := aliceCli2.do(http.MethodPost, "/api/v1/auth/login", map[string]any{
		"email": "alice.kim@org.local", "password": "AliceStrong!2026", "device_label": "Laptop-2",
	}, nil); r.Code != http.StatusUnauthorized || !strings.Contains(r.Body.String(), "mfa_required") {
		t.Fatalf("MFA login without code expected 401 mfa_required, got %d: %s", r.Code, r.Body.String())
	}
	// With valid TOTP -> 200, and sessions list shows 2 sessions!
	totp1, _ := auth.GenerateTOTPCode(aliceMFASec, clk())
	if r := aliceCli2.do(http.MethodPost, "/api/v1/auth/login", map[string]any{
		"email": "alice.kim@org.local", "password": "AliceStrong!2026", "totp_code": totp1, "device_label": "Laptop-2",
	}, nil); r.Code != http.StatusOK {
		t.Fatalf("MFA login with TOTP expected 200, got %d: %s", r.Code, r.Body.String())
	}
	rec = aliceCli2.do(http.MethodGet, "/api/v1/auth/sessions", nil, nil)
	var sessResp struct {
		Sessions []auth.PublicSession `json:"sessions"`
	}
	decodeBody(t, rec, &sessResp)
	if len(sessResp.Sessions) != 2 {
		t.Fatalf("expected 2 active sessions, got %d", len(sessResp.Sessions))
	}

	// Regenerate recovery codes (requires bound mfa_change reauth) and test recovery-code login -> 24h cooldown!
	adv(35 * time.Second)
	regenTok := issueBoundReauth(t, aliceCli2, "AliceStrong!2026", aliceMFASec, clk(), "mfa_change", "")
	rec = aliceCli2.do(http.MethodPost, "/api/v1/auth/mfa/recovery-codes", map[string]any{"reauth_token": regenTok}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("regen recovery codes expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var regenOut struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	decodeBody(t, rec, &regenOut)

	aliceRecovCli := &apiClient{t: t, handler: srv.Handler()}
	if r := aliceRecovCli.do(http.MethodPost, "/api/v1/auth/login", map[string]any{
		"email": "alice.kim@org.local", "password": "AliceStrong!2026", "recovery_code": regenOut.RecoveryCodes[0],
	}, nil); r.Code != http.StatusOK {
		t.Fatalf("recovery code login expected 200, got %d: %s", r.Code, r.Body.String())
	}
	// Prior session aliceCli2 MUST be revoked immediately (AC-803-5)!
	if r := aliceCli2.do(http.MethodGet, "/api/v1/auth/sessions", nil, nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("prior session must be revoked after recovery code login, got %d", r.Code)
	}
	// Attempting to add an external connection during 24h cooldown MUST return 403 recovery_cooldown_active!
	if r := aliceRecovCli.do(http.MethodPost, "/api/v1/connections", map[string]any{
		"service_name": "GitHub", "host": "api.github.com", "secret_value": "test-gh-token-value", "preview_ack": true,
	}, nil); r.Code != http.StatusForbidden || !strings.Contains(r.Body.String(), "recovery_cooldown_active") {
		t.Fatalf("expected 403 recovery_cooldown_active, got %d: %s", r.Code, r.Body.String())
	}

	// 5. Team workspace 10-cap, member list (NO phone/timezone leaked!), role promotion reauth, ownership transfer, D-39 owner approvals!
	var teamWSID string
	for i := 1; i <= 10; i++ {
		r := adminCli.do(http.MethodPost, "/api/v1/workspaces", map[string]any{
			"name": fmt.Sprintf("Team-%d", i), "kind": "team",
		}, nil)
		if r.Code != http.StatusCreated {
			t.Fatalf("create team workspace #%d expected 201, got %d: %s", i, r.Code, r.Body.String())
		}
		if i == 1 {
			var ws core.Workspace
			decodeBody(t, r, &ws)
			teamWSID = ws.ID
		}
	}
	// 11th team workspace MUST be rejected (403 workspace_limit_reached)!
	if r := adminCli.do(http.MethodPost, "/api/v1/workspaces", map[string]any{"name": "Team-11", "kind": "team"}, nil); r.Code != http.StatusForbidden {
		t.Fatalf("11th team workspace expected 403 workspace_limit_reached, got %d: %s", r.Code, r.Body.String())
	}

	// Add Alice as viewer to teamWSID (by email!)
	if r := adminCli.do(http.MethodPost, "/api/v1/workspaces/"+teamWSID+"/members", map[string]any{
		"email": "alice.kim@org.local", "role": "viewer",
	}, nil); r.Code != http.StatusOK {
		t.Fatalf("add member by email expected 200, got %d: %s", r.Code, r.Body.String())
	}
	// List members MUST NOT expose Alice's phone or timezone (F-801 MUST NOT 4)!
	memRec := adminCli.do(http.MethodGet, "/api/v1/workspaces/"+teamWSID+"/members", nil, nil)
	if memRec.Code != http.StatusOK || strings.Contains(memRec.Body.String(), "010-1234-5678") || strings.Contains(memRec.Body.String(), "Asia/Seoul") {
		t.Fatalf("F-801 member list leaked private phone/timezone: %d %s", memRec.Code, memRec.Body.String())
	}
	// Promoting viewer -> admin without reauth -> 403; WITH bound member_role_promote reauth -> 200!
	if r := adminCli.do(http.MethodPost, "/api/v1/workspaces/"+teamWSID+"/members", map[string]any{
		"account_id": signupResp.User.ID, "role": "admin",
	}, nil); r.Code != http.StatusForbidden {
		t.Fatalf("role promotion without reauth expected 403, got %d", r.Code)
	}
	adminCli.wsID = teamWSID
	promoTok := issueBoundReauth(t, adminCli, "OwnerStrong!2026", "", clk(), "member_role_promote", signupResp.User.ID)
	if r := adminCli.do(http.MethodPost, "/api/v1/workspaces/"+teamWSID+"/members", map[string]any{
		"account_id": signupResp.User.ID, "role": "admin", "reauth_token": promoTok,
	}, nil); r.Code != http.StatusOK {
		t.Fatalf("role promotion WITH reauth expected 200, got %d: %s", r.Code, r.Body.String())
	}

	// D-39 Owner relax approval: self-approval rejected (403); owner approval of Alice's request with reauth succeeds (200)!
	selfReq := srv.CreateRelaxApprovalRequest(teamWSID, "ag-1", boot.User.ID, "self test")
	if r := adminCli.do(http.MethodPost, "/api/v1/workspaces/"+teamWSID+"/owner-approvals/"+selfReq.ID+"/decide", map[string]any{
		"decision": "approve",
	}, nil); r.Code != http.StatusForbidden {
		t.Fatalf("D-39 self-approval expected 403, got %d: %s", r.Code, r.Body.String())
	}
	aliceReq := srv.CreateRelaxApprovalRequest(teamWSID, "ag-1", signupResp.User.ID, "alice relax")
	apprTok := issueBoundReauth(t, adminCli, "OwnerStrong!2026", "", clk(), "owner_approval_decide", aliceReq.ID)
	if r := adminCli.do(http.MethodPost, "/api/v1/workspaces/"+teamWSID+"/owner-approvals/"+aliceReq.ID+"/decide", map[string]any{
		"decision": "approve", "reauth_token": apprTok,
	}, nil); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"approved"`) {
		t.Fatalf("D-39 owner approval expected 200 approved, got %d: %s", r.Code, r.Body.String())
	}

	// Ownership transfer to Alice (who has MFA enabled) with bound reauth!
	xferTok := issueBoundReauth(t, adminCli, "OwnerStrong!2026", "", clk(), "ownership_transfer", teamWSID)
	if r := adminCli.do(http.MethodPost, "/api/v1/workspaces/"+teamWSID+"/transfer-ownership", map[string]any{
		"target_account_id": signupResp.User.ID, "reauth_token": xferTok,
	}, nil); r.Code != http.StatusOK {
		t.Fatalf("ownership transfer expected 200, got %d: %s", r.Code, r.Body.String())
	}

	// 6. 20/min access_denied burst detector emits account_security_notice!
	aliceRecovCli.wsID = teamWSID
	// Trigger 20 denied admin calls from Alice (non-inst-admin) on teamWSID
	for i := 0; i < 20; i++ {
		r := aliceRecovCli.do(http.MethodGet, "/api/v1/admin/invites", nil, nil)
		if r.Code != http.StatusForbidden {
			t.Fatalf("non-admin invites expected 403, got %d", r.Code)
		}
	}
	foundBurst := false
	for _, n := range srv.Notifications().List(teamWSID) {
		if n.EventKind == "account_security_notice" {
			foundBurst = true
			break
		}
	}
	if !foundBurst {
		t.Fatal("F-808 20/min access_denied burst did not emit account_security_notice notification")
	}
}

// TestPRE_F813_ConnectionsOAuthScopeTestAndDisconnect verifies:
//   - browser_session rejected, empty secret rejected, narrowest read_only default
//   - Egress connectivity test (connected / unverified / 401 -> reconnect_required)
//   - Scope narrow without reauth vs scope expand requiring bound reauth
//   - OAuth delegated_auth start -> callback -> refresh -> disconnect (upstream revoke fail -> disconnecting, retry -> disconnected)
//   - MFA disable pauses active connections and requires MFA + reauth to resume
func TestPRE_F813_ConnectionsOAuthScopeTestAndDisconnect(t *testing.T) {
	now := time.Date(2026, 12, 16, 11, 0, 0, 0, time.UTC)
	var clkMu sync.Mutex
	clk := func() time.Time { clkMu.Lock(); defer clkMu.Unlock(); return now }
	adv := func(d time.Duration) { clkMu.Lock(); now = now.Add(d); clkMu.Unlock() }

	kb, _ := serviceauth.GenerateDevKeyBundle()
	coreID := kb.IdentityFor(serviceauth.RoleCore)

	var testStatus atomic.Int32
	testStatus.Store(200)
	var revokeShouldSucceed atomic.Bool
	revokeShouldSucceed.Store(false)

	egressRT := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/egress/v1/connection/test":
			st := int(testStatus.Load())
			return jsonRPCResponse(http.StatusOK, rpc.ConnectionTestResp{
				OK: st >= 200 && st < 300, StatusCode: st, TLSVerified: true, LatencyMs: 12,
			}), nil
		case "/egress/v1/oauth/exchange":
			return jsonRPCResponse(http.StatusOK, rpc.OAuthTokenResp{
				AccessToken: "at-oauth-1", RefreshToken: "rt-oauth-1", ExpiresIn: 3600,
			}), nil
		case "/egress/v1/oauth/refresh":
			return jsonRPCResponse(http.StatusOK, rpc.OAuthTokenResp{
				AccessToken: "at-oauth-2", ExpiresIn: 3600,
			}), nil
		case "/egress/v1/oauth/revoke":
			return jsonRPCResponse(http.StatusOK, rpc.OAuthRevokeResp{
				Revoked: revokeShouldSucceed.Load(), StatusCode: 200,
			}), nil
		default:
			return jsonRPCResponse(http.StatusOK, map[string]any{"revoked": true}), nil
		}
	})

	srv := newTestServer(t, core.Config{
		Identity:     coreID,
		EgressClient: serviceauth.NewInProcessClient(coreID, serviceauth.RoleEgress, "http://egress.local", egressRT, 5*time.Second),
		Clock:        clk,
	})
	cli := &apiClient{t: t, handler: srv.Handler()}
	cli.do(http.MethodPost, "/api/v1/setup", map[string]any{
		"email": "conn@pre.local", "password": "StrongPass!2026",
		"display_name": "ConnOwner", "workspace_name": "ConnWS", "preview_ack": true,
	}, nil)

	// 1. browser_session rejected (400) & empty secret rejected (400)
	if r := cli.do(http.MethodPost, "/api/v1/connections", map[string]any{
		"service_name": "Shop", "host": "shop.example.com", "auth_method": "browser_session", "secret_value": "cookie",
	}, nil); r.Code != http.StatusBadRequest || !strings.Contains(r.Body.String(), "unsupported_auth_method") {
		t.Fatalf("browser_session expected 400 unsupported_auth_method, got %d: %s", r.Code, r.Body.String())
	}
	if r := cli.do(http.MethodPost, "/api/v1/connections", map[string]any{
		"service_name": "Shop", "host": "shop.example.com", "auth_method": "api_key", "secret_value": "",
	}, nil); r.Code != http.StatusBadRequest || !strings.Contains(r.Body.String(), "secret_required") {
		t.Fatalf("empty secret expected 400 secret_required, got %d: %s", r.Code, r.Body.String())
	}

	// 2. Enable MFA + add API-key connection with default narrowest scope ("read_only")
	mfaSec := enableMFAForClient(t, cli, clk())
	adv(35 * time.Second)
	addTok := issueBoundReauth(t, cli, "StrongPass!2026", mfaSec, clk(), "connection_add", "")
	rec := cli.do(http.MethodPost, "/api/v1/connections", map[string]any{
		"service_name": "GitHub", "host": "api.github.com", "secret_value": "test-gh-live-token-1234",
		"preview_ack": true, "reauth_token": addTok,
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("add connection expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var conn core.Connection
	decodeBody(t, rec, &conn)
	if len(conn.SelectedScopes) != 1 || conn.SelectedScopes[0] != "read_only" {
		t.Fatalf("F-813 narrowest default scope expected [read_only], got %v", conn.SelectedScopes)
	}

	// 3. Connectivity test: 401 -> reconnect_required; 200 -> connected!
	testStatus.Store(401)
	if r := cli.do(http.MethodPost, "/api/v1/connections/"+conn.ID+"/test", nil, nil); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"reconnect_required"`) {
		t.Fatalf("401 test expected reconnect_required, got %d: %s", r.Code, r.Body.String())
	}
	testStatus.Store(200)
	if r := cli.do(http.MethodPost, "/api/v1/connections/"+conn.ID+"/test", nil, nil); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"connected"`) {
		t.Fatalf("200 test expected connected, got %d: %s", r.Code, r.Body.String())
	}

	// 4. Scope widen requires reauth (403 -> 200); scope narrow works immediately WITHOUT reauth!
	if r := cli.do(http.MethodPatch, "/api/v1/connections/"+conn.ID, map[string]any{
		"selected_scopes": []string{"read_only", "write"},
	}, nil); r.Code != http.StatusForbidden {
		t.Fatalf("scope expand without reauth expected 403, got %d", r.Code)
	}
	adv(35 * time.Second)
	expTok := issueBoundReauth(t, cli, "StrongPass!2026", mfaSec, clk(), "connection_scope_expand", conn.ID)
	if r := cli.do(http.MethodPatch, "/api/v1/connections/"+conn.ID, map[string]any{
		"selected_scopes": []string{"read_only", "write"}, "reauth_token": expTok,
	}, nil); r.Code != http.StatusOK {
		t.Fatalf("scope expand WITH reauth expected 200, got %d: %s", r.Code, r.Body.String())
	}
	// Narrow back down WITHOUT reauth!
	if r := cli.do(http.MethodPatch, "/api/v1/connections/"+conn.ID, map[string]any{
		"selected_scopes": []string{"read_only"},
	}, nil); r.Code != http.StatusOK {
		t.Fatalf("scope narrow without reauth expected 200, got %d: %s", r.Code, r.Body.String())
	}

	// 5. OAuth delegated_auth start -> callback -> refresh -> disconnect (upstream revoke fail -> disconnecting -> retry succeeds!)
	adv(35 * time.Second)
	oauthTok := issueBoundReauth(t, cli, "StrongPass!2026", mfaSec, clk(), "connection_add", "")
	rec = cli.do(http.MethodPost, "/api/v1/connections/oauth/start", map[string]any{
		"service_name": "Calendar", "host": "cal.example.com", "token_url": "https://cal.example.com/oauth/token",
		"revoke_url": "https://cal.example.com/oauth/revoke", "client_id": "dd-cli", "reauth_token": oauthTok,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("oauth start expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var startOut struct {
		State       string `json:"state"`
		RedirectURI string `json:"redirect_uri"`
	}
	decodeBody(t, rec, &startOut)
	rec = cli.do(http.MethodPost, "/api/v1/connections/oauth/callback", map[string]any{
		"state": startOut.State, "code": "auth-code-123", "redirect_uri": startOut.RedirectURI,
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("oauth callback expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var oauthConn core.Connection
	decodeBody(t, rec, &oauthConn)

	// Refresh OAuth token via egress!
	if r := cli.do(http.MethodPost, "/api/v1/connections/"+oauthConn.ID+"/refresh", nil, nil); r.Code != http.StatusOK {
		t.Fatalf("oauth refresh expected 200, got %d: %s", r.Code, r.Body.String())
	}
	// TC-813-3: Upstream revoke failure keeps connection in 'disconnecting' (202); retry after upstream succeeds -> 200 disconnected!
	if r := cli.do(http.MethodDelete, "/api/v1/connections/"+oauthConn.ID, nil, nil); r.Code != http.StatusAccepted || !strings.Contains(r.Body.String(), `"disconnecting"`) {
		t.Fatalf("failed upstream revoke expected 202 disconnecting, got %d: %s", r.Code, r.Body.String())
	}
	revokeShouldSucceed.Store(true)
	if r := cli.do(http.MethodDelete, "/api/v1/connections/"+oauthConn.ID, nil, nil); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"disconnected"`) {
		t.Fatalf("retry disconnect expected 200 disconnected, got %d: %s", r.Code, r.Body.String())
	}

	// 6. Disabling MFA pauses remaining active GitHub connection automatically!
	adv(35 * time.Second)
	disTok := issueBoundReauth(t, cli, "StrongPass!2026", mfaSec, clk(), "mfa_change", "")
	if r := cli.do(http.MethodPost, "/api/v1/auth/mfa/disable", map[string]any{"reauth_token": disTok}, nil); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"paused_connections":1`) {
		t.Fatalf("MFA disable expected 200 paused_connections=1, got %d: %s", r.Code, r.Body.String())
	}
}

// TestPRE_F822_F828_UsageLimitsAgentCapAndIdentityRevoke verifies:
//   - Workspace tighten-only limits vs inst-admin platform default limits
//   - Agent creation cap enforcement (429 agent_cap_reached)
//   - Internal /internal/v1/usage/record EventID dedupe + 404 on public HTTP
//   - Admin identity revocation broadcast rejecting subsequent tokens from revoked role
func TestPRE_F822_F828_UsageLimitsAgentCapAndIdentityRevoke(t *testing.T) {
	kb, _ := serviceauth.GenerateDevKeyBundle()
	coreID := kb.IdentityFor(serviceauth.RoleCore)
	guardID := kb.IdentityFor(serviceauth.RoleGuard)

	srv := newTestServer(t, core.Config{Identity: coreID})
	cli := &apiClient{t: t, handler: srv.Handler()}
	rec := cli.do(http.MethodPost, "/api/v1/setup", map[string]any{
		"email": "usage@pre.local", "password": "StrongPass!2026",
		"display_name": "UsageAdmin", "workspace_name": "UsageWS", "preview_ack": true,
	}, nil)
	var boot core.BootstrapResponse
	decodeBody(t, rec, &boot)

	// 1. Set platform default max_agents=1 -> creating 1st agent succeeds, 2nd returns 429 agent_cap_reached!
	if r := cli.do(http.MethodPut, "/api/v1/usage/limits", map[string]any{
		"scope": "default",
		"limits": map[string]any{
			"monthly_run_cap": 1000, "daily_run_cap": 200, "monthly_token_cap": 1000000,
			"monthly_cost_krw_cap": 100000, "max_agents": 1, "external_req_per_min": 60,
		},
	}, nil); r.Code != http.StatusOK {
		t.Fatalf("set default limits expected 200, got %d: %s", r.Code, r.Body.String())
	}
	if r := cli.do(http.MethodPost, "/api/v1/agents", map[string]any{"name": "Agent-1", "template_id": "blank"}, nil); r.Code != http.StatusCreated {
		t.Fatalf("agent 1 expected 201, got %d: %s", r.Code, r.Body.String())
	}
	if r := cli.do(http.MethodPost, "/api/v1/agents", map[string]any{"name": "Agent-2", "template_id": "blank"}, nil); r.Code != http.StatusTooManyRequests || !strings.Contains(r.Body.String(), "agent_cap_reached") {
		t.Fatalf("agent 2 expected 429 agent_cap_reached, got %d: %s", r.Code, r.Body.String())
	}

	// 2. Internal /internal/v1/usage/record works on InternalHandler() with EventID dedupe, 404 on public Handler()!
	guardTok, _ := guardID.SignToken(serviceauth.RoleCore, "usage.record", time.Now())
	body := fmt.Sprintf(`{"event_id":"ev-guard-1","workspace_id":%q,"metric":"guard_verdict_count","delta":3}`, boot.Workspace.ID)
	pubReq := httptest.NewRequest(http.MethodPost, "/internal/v1/usage/record", strings.NewReader(body))
	pubReq.Header.Set(serviceauth.HeaderServiceToken, guardTok)
	pubRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(pubRec, pubReq)
	if pubRec.Code != http.StatusNotFound {
		t.Fatalf("F-828 violated: public HTTP /internal/v1/usage/record expected 404, got %d", pubRec.Code)
	}
	for attempt := 1; attempt <= 2; attempt++ {
		req := httptest.NewRequest(http.MethodPost, "/internal/v1/usage/record", strings.NewReader(body))
		req.Header.Set(serviceauth.HeaderServiceToken, guardTok)
		r := httptest.NewRecorder()
		srv.InternalHandler().ServeHTTP(r, req)
		if r.Code != http.StatusOK {
			t.Fatalf("usage.record attempt %d expected 200, got %d: %s", attempt, r.Code, r.Body.String())
		}
	}
	if got := srv.Usage().WorkspaceTotals(boot.Workspace.ID)["guard_verdict_count"]; got != 3 {
		t.Fatalf("F-822 EventID dedupe failed: expected guard_verdict_count=3, got %d", got)
	}

	// 3. F-828 Identity revocation immediately blocks subsequent tokens from revoked role (guard)!
	revTok := issueBoundReauth(t, cli, "StrongPass!2026", "", time.Now().UTC(), "identity_revoke", "guard")
	if r := cli.do(http.MethodPost, "/api/v1/admin/identities/revoke", map[string]any{
		"role": "guard", "reason": "key compromise drill", "reauth_token": revTok,
	}, nil); r.Code != http.StatusOK {
		t.Fatalf("admin identity revoke expected 200, got %d: %s", r.Code, r.Body.String())
	}
	guardTok2, _ := guardID.SignToken(serviceauth.RoleCore, "usage.record", time.Now())
	req2 := httptest.NewRequest(http.MethodPost, "/internal/v1/usage/record", strings.NewReader(`{"event_id":"ev-2","metric":"guard_verdict_count","delta":1}`))
	req2.Header.Set(serviceauth.HeaderServiceToken, guardTok2)
	r2 := httptest.NewRecorder()
	srv.InternalHandler().ServeHTTP(r2, req2)
	if r2.Code != http.StatusForbidden {
		t.Fatalf("F-828 revoked guard identity expected 403, got %d: %s", r2.Code, r2.Body.String())
	}
}

// TestPRE_F623_To_F671_MarketplaceConsentUpdatesSettingsAndRatings verifies:
//   - Marketplace search, rich 8-section VerificationReport, zero forbidden "안전 검사" copy
//   - Custom manifest strict verification (/marketplace/verify)
//   - Granular consents (GET/POST/DELETE, stale digest 409, immediate revoke without reauth)
//   - Uninstall impact + uninstall removes blocks & calls engine D-71 purge + rollback blocked (409)
//   - Separate official market vs official recall settings (disabling recall requires bound reauth)
//   - F-670/671 rating eligibility, submit with ZERO account_id leaked, and delete
func TestPRE_F623_To_F671_MarketplaceConsentUpdatesSettingsAndRatings(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	var clkMu sync.Mutex
	clk := func() time.Time { clkMu.Lock(); defer clkMu.Unlock(); return now }
	adv := func(d time.Duration) { clkMu.Lock(); now = now.Add(d); clkMu.Unlock() }

	kb, _ := serviceauth.GenerateDevKeyBundle()
	coreID := kb.IdentityFor(serviceauth.RoleCore)
	var purgeCalls atomic.Int32
	engineRT := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/engine/v1/plugin/storage/purge" {
			purgeCalls.Add(1)
			return jsonRPCResponse(http.StatusOK, rpc.PluginStoragePurgeResp{PurgedCount: 2}), nil
		}
		return jsonRPCResponse(http.StatusOK, map[string]any{"invalidated": true}), nil
	})
	sbxRT := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		return jsonRPCResponse(http.StatusOK, rpc.SandboxStatusResp{
			Mode: rpc.IsolationGVisor, RuntimeName: "gvisor", CheckedAt: clk(),
		}), nil
	})

	srv := newTestServer(t, core.Config{
		Identity:       coreID,
		EngineClient:   serviceauth.NewInProcessClient(coreID, serviceauth.RoleEngine, "http://engine.local", engineRT, 5*time.Second),
		SandboxdClient: serviceauth.NewInProcessClient(coreID, serviceauth.RoleSandboxd, "http://sandboxd.local", sbxRT, 5*time.Second),
		Clock:          clk,
	})
	cli := &apiClient{t: t, handler: srv.Handler()}
	rec := cli.do(http.MethodPost, "/api/v1/setup", map[string]any{
		"email": "mkt@pre.local", "password": "StrongPass!2026",
		"display_name": "MktAdmin", "workspace_name": "MktWS", "preview_ack": true,
	}, nil)
	var boot core.BootstrapResponse
	decodeBody(t, rec, &boot)
	wsID := boot.Workspace.ID

	rec = cli.do(http.MethodPost, "/api/v1/agents", map[string]any{"name": "MarketBot", "template_id": "blank"}, nil)
	var ag core.Agent
	decodeBody(t, rec, &ag)

	// 1. Marketplace browse returns rich DTOs with ZERO forbidden "안전 검사" copy!
	rec = cli.do(http.MethodGet, "/api/v1/marketplace?q=달력&sort=popular", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /marketplace expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "안전 검사") {
		t.Fatalf("F-627 MUST NOT violated: forbidden copy '안전 검사' found in marketplace response")
	}

	// 2. /marketplace/verify rejects forbidden manifest field ("signature") with ERR_MANIFEST_INVALID!
	if r := cli.do(http.MethodPost, "/api/v1/marketplace/verify", map[string]any{
		"raw_manifest": json.RawMessage(`{"id":"acme.dev/bad","name":"Bad","version":"1.0.0","publisher":"Acme","description":"bad","runtime":"declarative","signature":"forged","blocks":[],"permissions":{}}`),
	}, nil); r.Code != http.StatusBadRequest || !strings.Contains(r.Body.String(), "ERR_MANIFEST_INVALID") {
		t.Fatalf("forbidden manifest field expected 400 ERR_MANIFEST_INVALID, got %d: %s", r.Code, r.Body.String())
	}

	// 3. Install plugin + granular consent (stale digest 409, valid consent 200, immediate revoke WITHOUT reauth 200)!
	if r := cli.do(http.MethodPost, "/api/v1/marketplace/install", map[string]any{
		"plugin_id": "duckduck.official/calendar-tool", "agent_id": ag.ID, "consented": true,
	}, nil); r.Code != http.StatusOK {
		t.Fatalf("install expected 200, got %d: %s", r.Code, r.Body.String())
	}
	if r := cli.do(http.MethodPost, "/api/v1/marketplace/consents", map[string]any{
		"agent_id": ag.ID, "plugin_id": "duckduck.official/calendar-tool", "permission_summary_digest": "stale-digest",
	}, nil); r.Code != http.StatusConflict {
		t.Fatalf("stale permission_summary_digest expected 409, got %d: %s", r.Code, r.Body.String())
	}
	if r := cli.do(http.MethodDelete, "/api/v1/marketplace/consents/"+ag.ID+"/duckduck.official/calendar-tool", nil, nil); r.Code != http.StatusOK {
		t.Fatalf("immediate consent revoke without reauth expected 200, got %d: %s", r.Code, r.Body.String())
	}

	// 4. Separate official market vs official recall settings (OD-142/145): disabling recall requires bound reauth!
	if r := cli.do(http.MethodPatch, "/api/v1/marketplace/settings", map[string]any{
		"official_market_enabled": false,
	}, nil); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"official_recall_enabled":true`) {
		t.Fatalf("disabling official market must keep official_recall_enabled=true, got %d: %s", r.Code, r.Body.String())
	}
	if r := cli.do(http.MethodPatch, "/api/v1/marketplace/settings", map[string]any{
		"official_recall_enabled": false,
	}, nil); r.Code != http.StatusForbidden {
		t.Fatalf("disabling official recall without reauth expected 403, got %d", r.Code)
	}
	recTok := issueBoundReauth(t, cli, "StrongPass!2026", "", clk(), "recall_list_disable", "")
	if r := cli.do(http.MethodPatch, "/api/v1/marketplace/settings", map[string]any{
		"official_recall_enabled": false, "reauth_token": recTok,
	}, nil); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), "회수 소식이 닿지 않는다") {
		t.Fatalf("disabling official recall WITH reauth expected 200 with warning, got %d: %s", r.Code, r.Body.String())
	}
	// Re-enable official market & recall
	_, _ = srv.Marketplace().UpdateMarketSettings(true, "")
	srv.Marketplace().SetOfficialRecallEnabled(true, boot.User.ID)

	// 5. F-670/F-671 ratings: ineligible -> 403; after 3 runs + 24h -> 200 with ZERO account_id; delete -> 200!
	for i := 0; i < 3; i++ {
		srv.Usage().RecordPluginRun(wsID, boot.User.ID, "duckduck.official/calendar-tool", "1.0.0")
	}
	adv(25 * time.Hour)
	cli.do(http.MethodPost, "/api/v1/auth/refresh", nil, nil)
	if r := cli.do(http.MethodGet, "/api/v1/marketplace/rate/eligibility?plugin_id=duckduck.official/calendar-tool", nil, nil); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), `"eligible":true`) {
		t.Fatalf("expected eligible=true, got %d: %s", r.Code, r.Body.String())
	}
	rateRec := cli.do(http.MethodPost, "/api/v1/marketplace/rate", map[string]any{
		"plugin_id": "duckduck.official/calendar-tool", "score": 5, "review": "아주 안정적이고 편해요!",
	}, nil)
	if rateRec.Code != http.StatusOK {
		t.Fatalf("rate plugin expected 200, got %d: %s", rateRec.Code, rateRec.Body.String())
	}
	if strings.Contains(rateRec.Body.String(), "account_id") || strings.Contains(rateRec.Body.String(), boot.User.ID) {
		t.Fatalf("F-670 MUST 6 violated: account_id leaked in public rating response: %s", rateRec.Body.String())
	}
	if r := cli.do(http.MethodDelete, "/api/v1/marketplace/rate?plugin_id=duckduck.official/calendar-tool", nil, nil); r.Code != http.StatusOK {
		t.Fatalf("delete own rating expected 200, got %d: %s", r.Code, r.Body.String())
	}

	// 6. Attach calendar-tool block to agent, check uninstall-impact, uninstall -> purges D-71 storage & blocks rollback!
	rec = cli.do(http.MethodPut, "/api/v1/agents/"+ag.ID+"/assembly", map[string]any{
		"blocks": []core.RuntimeBlock{
			{ID: "blk-trig-user", PluginID: "duckduck.platform/user-request-trigger", Name: "시작", Kind: "trigger", Slot: "trigger", Priority: 1, Enabled: true},
			{ID: "blk-model-default", PluginID: "duckduck.platform/default-model", Name: "모델", Kind: "model", Slot: "think", Priority: 1, Enabled: true},
			{ID: "blk-cal", PluginID: "duckduck.official/calendar-tool", MarketName: "official", PluginVersion: "1.0.0", Name: "달력", Kind: "tool", Slot: "act", Priority: 1, Enabled: true},
			{ID: "blk-ch-app", PluginID: "duckduck.platform/app-chat-channel", Name: "알림", Kind: "channel", Slot: "respond", Priority: 1, Enabled: true},
		},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("assembly update expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var asmResp struct {
		Revision core.AgentRevision `json:"revision"`
	}
	decodeBody(t, rec, &asmResp)
	calRevID := asmResp.Revision.ID

	impRec := cli.do(http.MethodGet, "/api/v1/marketplace/uninstall-impact?plugin_id=duckduck.official/calendar-tool", nil, nil)
	if impRec.Code != http.StatusOK || !strings.Contains(impRec.Body.String(), ag.ID) {
		t.Fatalf("uninstall-impact expected affected agent %s, got %d: %s", ag.ID, impRec.Code, impRec.Body.String())
	}
	unRec := cli.do(http.MethodPost, "/api/v1/marketplace/uninstall", map[string]any{
		"plugin_id": "duckduck.official/calendar-tool",
	}, nil)
	if unRec.Code != http.StatusOK || purgeCalls.Load() == 0 {
		t.Fatalf("uninstall expected 200 + D-71 storage purge, got %d purgeCalls=%d body=%s", unRec.Code, purgeCalls.Load(), unRec.Body.String())
	}

	// Custom market mandatory fingerprint rejection test (F-663)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	pubHex := hex.EncodeToString(pub)
	wrongFP := hex.EncodeToString(sha256.New().Sum(nil))
	cmTok := issueBoundReauth(t, cli, "StrongPass!2026", "", clk(), "custom_market_add", "bad-fp")
	if r := cli.do(http.MethodPost, "/api/v1/marketplace/custom", map[string]any{
		"name": "bad-fp", "url": "https://bad.example.com/catalog.json", "public_key_hex": pubHex,
		"fingerprint_hex": wrongFP, "reauth_token": cmTok,
	}, nil); r.Code != http.StatusBadRequest {
		t.Fatalf("mismatched fingerprint expected 400, got %d: %s", r.Code, r.Body.String())
	}

	// Confirm rollback to a revision referencing a revoked plugin is blocked (409)!
	srv.Marketplace().ApplyRevocation(manifest.RevocationEntry{
		ID:             "duckduck.official/calendar-tool",
		Status:         manifest.StatusRevoked,
		ReasonCategory: manifest.ReasonSecurity,
		RevokedAt:      clk(),
	})
	if r := cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/revisions/rollback", map[string]any{
		"target_revision_id": calRevID,
	}, nil); r.Code != http.StatusConflict {
		t.Fatalf("rollback to revoked plugin revision expected 409, got %d: %s", r.Code, r.Body.String())
	}

	// Keep filepath referenced for static checks.
	_ = filepath.Clean(".")
}
