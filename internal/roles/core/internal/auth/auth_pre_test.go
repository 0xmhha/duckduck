// SPDX-License-Identifier: AGPL-3.0-only
package auth_test

import (
	"encoding/base32"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0xmhha/duckduck/internal/roles/core/internal/auth"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(t time.Time) *fakeClock {
	return &fakeClock{now: t.UTC()}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func TestTOTPRFC6238SkewAndReplay(t *testing.T) {
	// RFC 6238 Appendix B SHA-1 test seed: ASCII "12345678901234567890" (20 bytes)
	rfcSecret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	vectors := []struct {
		unix int64
		want string // 6-digit truncation of RFC 6238 8-digit SHA-1 vectors
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
	}
	for _, tc := range vectors {
		got, err := auth.GenerateTOTPCode(rfcSecret, time.Unix(tc.unix, 0).UTC())
		if err != nil {
			t.Fatalf("GenerateTOTPCode(%d): %v", tc.unix, err)
		}
		if got != tc.want {
			t.Fatalf("RFC 6238 SHA-1 T=%d: want %s, got %s", tc.unix, tc.want, got)
		}
	}

	// GenerateTOTPSecret produces unpadded uppercase 32-char Base32 (160-bit).
	sec1, err := auth.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret: %v", err)
	}
	sec2, err := auth.GenerateTOTPSecret()
	if err != nil {
		t.Fatalf("GenerateTOTPSecret #2: %v", err)
	}
	if len(sec1) != 32 || strings.Contains(sec1, "=") || sec1 != strings.ToUpper(sec1) {
		t.Fatalf("unexpected secret format: %q", sec1)
	}
	if sec1 == sec2 {
		t.Fatal("two random TOTP secrets must not match")
	}

	// FormatOTPAuthURI format check
	uri := auth.FormatOTPAuthURI("DuckDuck", "alice@example.com", sec1)
	wantURI := "otpauth://totp/DuckDuck:alice@example.com?secret=" + sec1 + "&issuer=DuckDuck&algorithm=SHA1&digits=6&period=30"
	if uri != wantURI {
		t.Fatalf("otpauth URI mismatch:\n got: %s\nwant: %s", uri, wantURI)
	}

	// Clock skew ±30s (t-1, t, t+1) accepted; ±60s (t-2, t+2) rejected.
	base := time.Date(2026, 6, 15, 12, 0, 15, 0, time.UTC)
	codeMinus2, _ := auth.GenerateTOTPCode(sec1, base.Add(-60*time.Second))
	codeMinus1, _ := auth.GenerateTOTPCode(sec1, base.Add(-30*time.Second))
	codeNow, _ := auth.GenerateTOTPCode(sec1, base)
	codePlus1, _ := auth.GenerateTOTPCode(sec1, base.Add(30*time.Second))
	codePlus2, _ := auth.GenerateTOTPCode(sec1, base.Add(60*time.Second))

	if _, ok := auth.VerifyTOTPCode(sec1, codeMinus2, base, 0); ok {
		t.Fatal("expected t-2 code to be rejected")
	}
	if _, ok := auth.VerifyTOTPCode(sec1, codePlus2, base, 0); ok {
		t.Fatal("expected t+2 code to be rejected")
	}
	if _, ok := auth.VerifyTOTPCode(sec1, "12345", base, 0); ok {
		t.Fatal("expected short code to be rejected")
	}
	if _, ok := auth.VerifyTOTPCode(sec1, "abcdef", base, 0); ok {
		t.Fatal("expected non-digit code to be rejected")
	}

	stepPrev, ok := auth.VerifyTOTPCode(sec1, codeMinus1, base, 0)
	if !ok {
		t.Fatal("expected t-1 code to be accepted")
	}
	// Replay of same step rejected.
	if _, ok := auth.VerifyTOTPCode(sec1, codeMinus1, base, stepPrev); ok {
		t.Fatal("expected replay of step t-1 to be rejected")
	}
	// Next step t accepted.
	stepNow, ok := auth.VerifyTOTPCode(sec1, codeNow, base, stepPrev)
	if !ok || stepNow != stepPrev+1 {
		t.Fatalf("expected step t accepted (prev=%d got=%d ok=%v)", stepPrev, stepNow, ok)
	}
	// Rollback to t-1 after t used MUST be rejected.
	if _, ok := auth.VerifyTOTPCode(sec1, codeMinus1, base, stepNow); ok {
		t.Fatal("expected rollback to t-1 after t was used to be rejected")
	}
	// Future skew t+1 accepted.
	stepNext, ok := auth.VerifyTOTPCode(sec1, codePlus1, base, stepNow)
	if !ok || stepNext != stepNow+1 {
		t.Fatalf("expected step t+1 accepted (now=%d got=%d ok=%v)", stepNow, stepNext, ok)
	}
}

func TestCommonAndWeakPasswordRejection(t *testing.T) {
	if _, err := auth.HashPassword("short7!"); !errors.Is(err, auth.ErrWeakPassword) {
		t.Fatalf("expected ErrWeakPassword, got %v", err)
	}
	for _, bad := range []string{
		"password", "PASSWORD", "Password123", "12345678", "123456789",
		"qwerty123", "admin123", "welcome1", "letmein1", "iloveyou",
		"00000000", "11111111", "abcdefgh", "DuckDuck",
	} {
		if _, err := auth.HashPassword(bad); !errors.Is(err, auth.ErrCommonPassword) {
			t.Fatalf("expected ErrCommonPassword for %q, got %v", bad, err)
		}
	}
	hash, err := auth.HashPassword("UniqueStrongPass!2026")
	if err != nil {
		t.Fatalf("HashPassword strong password failed: %v", err)
	}
	if !auth.VerifyPassword("UniqueStrongPass!2026", hash) {
		t.Fatal("VerifyPassword failed for freshly hashed strong password")
	}
}

func TestInviteLifecycleExpiryConcurrencyAndRollback(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC))
	svc, err := auth.NewService(auth.Config{Clock: clk.Now})
	if err != nil {
		t.Fatal(err)
	}

	inv, rawTok, err := svc.CreateInvite("admin-1", "invitee@duckduck.local")
	if err != nil {
		t.Fatalf("CreateInvite: %v", err)
	}
	if inv.TokenHash == "" || inv.TokenHash == rawTok {
		t.Fatal("invite must store SHA-256 hash only, never raw token")
	}
	if !inv.ExpiresAt.Equal(clk.Now().Add(72 * time.Hour)) {
		t.Fatalf("expected 72h TTL, got %v", inv.ExpiresAt.Sub(clk.Now()))
	}

	// ListInvites returns metadata only (never raw token or token hash).
	listed := svc.ListInvites()
	if len(listed) != 1 {
		t.Fatalf("expected 1 invite, got %d", len(listed))
	}
	listJSON, _ := json.Marshal(listed)
	if strings.Contains(string(listJSON), rawTok) || strings.Contains(string(listJSON), inv.TokenHash) {
		t.Fatalf("ListInvites leaked token material: %s", string(listJSON))
	}

	// InspectInvite succeeds while valid.
	inspected, err := svc.InspectInvite(rawTok)
	if err != nil || inspected.InvitedEmail != "invitee@duckduck.local" {
		t.Fatalf("InspectInvite failed: %+v err=%v", inspected, err)
	}

	// Email mismatch on locked invite rejected without consuming.
	if _, _, err := svc.ConsumeInviteAndCreateAccount(rawTok, "wrong@duckduck.local", "ValidStrong!99", "Wrong"); !errors.Is(err, auth.ErrInviteInvalid) {
		t.Fatalf("expected ErrInviteInvalid for mismatched email, got %v", err)
	}

	// Common password rejected without consuming invite.
	if _, _, err := svc.ConsumeInviteAndCreateAccount(rawTok, "invitee@duckduck.local", "password123", "Invitee"); !errors.Is(err, auth.ErrCommonPassword) {
		t.Fatalf("expected ErrCommonPassword, got %v", err)
	}

	// Concurrent redemption race: only 1 of 6 goroutines may succeed.
	var winners atomic.Int32
	var wg sync.WaitGroup
	var createdAcct *auth.Account
	var mu sync.Mutex
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			acct, codes, cerr := svc.ConsumeInviteAndCreateAccount(rawTok, "invitee@duckduck.local", "ValidStrong!99", "Invitee")
			if cerr == nil {
				winners.Add(1)
				mu.Lock()
				createdAcct = acct
				mu.Unlock()
				if len(codes) != 8 {
					t.Errorf("expected 8 recovery codes, got %d", len(codes))
				}
				for _, c := range codes {
					if len(c) != 9 || c[4] != '-' {
						t.Errorf("unexpected recovery code format: %q", c)
					}
					for _, h := range acct.RecoveryCodeHashes {
						if h == c {
							t.Errorf("recovery code stored in plaintext: %q", c)
						}
					}
				}
			}
		}()
	}
	wg.Wait()
	if winners.Load() != 1 || createdAcct == nil {
		t.Fatalf("expected exactly 1 invite winner, got %d", winners.Load())
	}
	if !createdAcct.EmailVerified {
		t.Fatal("invite-created account must have EmailVerified=true")
	}

	// Second inspect/use after consumption rejected.
	if _, err := svc.InspectInvite(rawTok); !errors.Is(err, auth.ErrInviteInvalid) {
		t.Fatalf("expected ErrInviteInvalid after consume, got %v", err)
	}

	// Atomic rollback removes account AND un-consumes invite so signup can retry cleanly (F-801 MUST 5).
	svc.DeleteAccountRollback(createdAcct.ID)
	if _, ok := svc.GetAccount(createdAcct.ID); ok {
		t.Fatal("account still present after DeleteAccountRollback")
	}
	if _, _, err := svc.ConsumeInviteAndCreateAccount(rawTok, "invitee@duckduck.local", "ValidStrong!99", "InviteeRetry"); err != nil {
		t.Fatalf("expected invite to be redeemable after rollback, got %v", err)
	}

	// RevokeInvite and 72h expiry + PruneExpiredInvites.
	invRevoke, tokRevoke, _ := svc.CreateInvite("admin-1", "")
	if !svc.RevokeInvite(invRevoke.ID) {
		t.Fatal("RevokeInvite expected true")
	}
	if svc.RevokeInvite(invRevoke.ID) {
		t.Fatal("second RevokeInvite expected false")
	}
	if _, err := svc.InspectInvite(tokRevoke); !errors.Is(err, auth.ErrInviteInvalid) {
		t.Fatalf("revoked invite expected ErrInviteInvalid, got %v", err)
	}

	_, tokExpire, _ := svc.CreateInvite("admin-1", "exp@duckduck.local")
	clk.Advance(72*time.Hour + time.Second)
	if _, err := svc.InspectInvite(tokExpire); !errors.Is(err, auth.ErrInviteExpired) {
		t.Fatalf("expired invite expected ErrInviteExpired, got %v", err)
	}
	if _, _, err := svc.ConsumeInviteAndCreateAccount(tokExpire, "exp@duckduck.local", "ValidStrong!99", "Exp"); !errors.Is(err, auth.ErrInviteExpired) {
		t.Fatalf("consume expired invite expected ErrInviteExpired, got %v", err)
	}
	if pruned := svc.PruneExpiredInvites(clk.Now()); pruned < 2 {
		t.Fatalf("expected at least 2 expired invites pruned, got %d", pruned)
	}
}

func TestOpenSignupEmailVerificationAndProfile(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 6, 2, 9, 0, 0, 0, time.UTC))
	svc, err := auth.NewService(auth.Config{Clock: clk.Now})
	if err != nil {
		t.Fatal(err)
	}

	acct, verifyTok, codes, err := svc.CreatePendingVerificationAccount("open@duckduck.local", "OpenPass!2026", "Open User")
	if err != nil {
		t.Fatalf("CreatePendingVerificationAccount: %v", err)
	}
	if acct.EmailVerified || len(codes) != 8 {
		t.Fatalf("expected EmailVerified=false and 8 recovery codes, got verified=%v codes=%d", acct.EmailVerified, len(codes))
	}

	// SignIn blocked until email verified.
	if _, _, err := svc.SignIn("open@duckduck.local", "OpenPass!2026", "Desktop"); !errors.Is(err, auth.ErrEmailNotVerified) {
		t.Fatalf("expected ErrEmailNotVerified, got %v", err)
	}

	// Verify email token succeeds once.
	verifiedID, err := svc.VerifyEmailToken(verifyTok)
	if err != nil || verifiedID != acct.ID {
		t.Fatalf("VerifyEmailToken failed: id=%q err=%v", verifiedID, err)
	}
	// Replay fails.
	if _, err := svc.VerifyEmailToken(verifyTok); err == nil {
		t.Fatal("expected second VerifyEmailToken call to fail")
	}

	// SignIn now succeeds.
	_, tokens, err := svc.SignIn("open@duckduck.local", "OpenPass!2026", "Desktop")
	if err != nil {
		t.Fatalf("SignIn after verify failed: %v", err)
	}

	// Profile update + PublicAccount vs OwnProfile phone privacy + PreviewAck.
	updated, err := svc.UpdateProfile(acct.ID, "Renamed User", "+82-10-1234-5678", "ko", "Asia/Seoul")
	if err != nil {
		t.Fatalf("UpdateProfile: %v", err)
	}
	pub := updated.Public()
	if !pub.PreviewAckRequired {
		t.Fatal("expected PreviewAckRequired=true before AcknowledgePreview")
	}
	pubJSON, _ := json.Marshal(pub)
	if strings.Contains(string(pubJSON), "1234-5678") {
		t.Fatalf("PublicAccount must NEVER expose Phone: %s", string(pubJSON))
	}
	own, ok := svc.GetOwnProfile(acct.ID)
	if !ok || own.Phone != "+82-10-1234-5678" || own.Language != "ko" || own.Timezone != "Asia/Seoul" {
		t.Fatalf("OwnProfile mismatch: %+v", own)
	}

	if err := svc.AcknowledgePreview(acct.ID); err != nil {
		t.Fatalf("AcknowledgePreview: %v", err)
	}
	own, _ = svc.GetOwnProfile(acct.ID)
	if own.PreviewAckRequired || own.PreviewAckAt == nil {
		t.Fatalf("expected PreviewAckAt set after AcknowledgePreview, got %+v", own)
	}

	// ChangeEmail updates index and auth cache.
	if _, err := svc.ChangeEmail(acct.ID, "newopen@duckduck.local"); err != nil {
		t.Fatalf("ChangeEmail: %v", err)
	}
	if _, ok := svc.GetAccountByEmail("open@duckduck.local"); ok {
		t.Fatal("old email should no longer resolve")
	}
	if found, ok := svc.GetAccountByEmail("NEWOPEN@duckduck.local"); !ok || found.ID != acct.ID {
		t.Fatalf("new email lookup failed: %+v ok=%v", found, ok)
	}
	p, err := svc.AuthenticateToken(tokens.AccessToken)
	if err != nil || p.Email != "newopen@duckduck.local" || p.DisplayName != "Renamed User" {
		t.Fatalf("AuthenticateToken did not reflect updated email/name: %+v err=%v", p, err)
	}

	// VerifyAndChangePassword verifies current password, rejects common password, and revokes sessions.
	if err := svc.VerifyAndChangePassword(acct.ID, "WrongPass!999", "AnotherPass!2026"); !errors.Is(err, auth.ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}
	if err := svc.VerifyAndChangePassword(acct.ID, "OpenPass!2026", "password123"); !errors.Is(err, auth.ErrCommonPassword) {
		t.Fatalf("expected ErrCommonPassword, got %v", err)
	}
	if err := svc.VerifyAndChangePassword(acct.ID, "OpenPass!2026", "BrandNewPass!2026"); err != nil {
		t.Fatalf("VerifyAndChangePassword failed: %v", err)
	}
	if _, err := svc.AuthenticateToken(tokens.AccessToken); !errors.Is(err, auth.ErrSessionInvalid) {
		t.Fatalf("session must be revoked after password change, got %v", err)
	}
}

func TestMFALoginRecoveryCooldownDisableRollbackAndAdminReset(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 6, 3, 12, 0, 0, 0, time.UTC))
	svc, err := auth.NewService(auth.Config{Clock: clk.Now})
	if err != nil {
		t.Fatal(err)
	}

	acct, err := svc.CreateAccount("mfa@duckduck.local", "MFAStrong!2026", "MFA User", false)
	if err != nil {
		t.Fatal(err)
	}

	// Begin + Confirm TOTP enrollment.
	secret, uri, err := svc.BeginTOTPEnroll(acct.ID)
	if err != nil {
		t.Fatalf("BeginTOTPEnroll: %v", err)
	}
	if !strings.HasPrefix(uri, "otpauth://totp/DuckDuck:mfa@duckduck.local?secret="+secret) {
		t.Fatalf("unexpected otpauth URI: %s", uri)
	}
	enrollCode, err := auth.GenerateTOTPCode(secret, clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	recoveryCodes, err := svc.ConfirmTOTPEnroll(acct.ID, enrollCode)
	if err != nil || len(recoveryCodes) != 8 {
		t.Fatalf("ConfirmTOTPEnroll failed: len=%d err=%v", len(recoveryCodes), err)
	}

	// Legacy SignIn without MFA code returns ErrMFARequired.
	if _, _, err := svc.SignIn("mfa@duckduck.local", "MFAStrong!2026", "MacBook"); !errors.Is(err, auth.ErrMFARequired) {
		t.Fatalf("expected ErrMFARequired, got %v", err)
	}

	// Immediate replay of enrollment TOTP code in same 30s window is rejected.
	if _, _, _, err := svc.SignInWithMFA("mfa@duckduck.local", "MFAStrong!2026", enrollCode, "", "MacBook"); !errors.Is(err, auth.ErrInvalidTOTP) {
		t.Fatalf("expected replay ErrInvalidTOTP, got %v", err)
	}

	// Advance 30s -> valid TOTP login succeeds and detects new device (AC-803-7).
	clk.Advance(30 * time.Second)
	code1, _ := auth.GenerateTOTPCode(secret, clk.Now())
	_, tok1, meta1, err := svc.SignInWithMFA("mfa@duckduck.local", "MFAStrong!2026", code1, "", "MacBook Pro")
	if err != nil {
		t.Fatalf("SignInWithMFA valid TOTP failed: %v", err)
	}
	if !meta1.NewDevice || meta1.UsedRecoveryCode {
		t.Fatalf("expected NewDevice=true UsedRecoveryCode=false, got %+v", meta1)
	}

	// Advance 30s -> same device -> NewDevice=false; new device -> NewDevice=true.
	clk.Advance(30 * time.Second)
	code2, _ := auth.GenerateTOTPCode(secret, clk.Now())
	_, tok2, meta2, err := svc.SignInWithMFA("mfa@duckduck.local", "MFAStrong!2026", code2, "", "MacBook Pro")
	if err != nil || meta2.NewDevice {
		t.Fatalf("expected NewDevice=false for known device, got meta=%+v err=%v", meta2, err)
	}

	// Recovery code login: consumes code, revokes ALL prior sessions (tok1 & tok2), sets 24h cooldown (AC-803-5).
	_, tokRec, metaRec, err := svc.SignInWithMFA("mfa@duckduck.local", "MFAStrong!2026", "", recoveryCodes[0], "Recovery Laptop")
	if err != nil {
		t.Fatalf("SignInWithMFA recovery code failed: %v", err)
	}
	if !metaRec.UsedRecoveryCode || !metaRec.NewDevice {
		t.Fatalf("expected UsedRecoveryCode=true NewDevice=true, got %+v", metaRec)
	}
	if _, err := svc.AuthenticateToken(tok1.AccessToken); !errors.Is(err, auth.ErrSessionInvalid) {
		t.Fatalf("prior session tok1 must be revoked on recovery login, got %v", err)
	}
	if _, err := svc.AuthenticateToken(tok2.AccessToken); !errors.Is(err, auth.ErrSessionInvalid) {
		t.Fatalf("prior session tok2 must be revoked on recovery login, got %v", err)
	}
	if _, err := svc.AuthenticateToken(tokRec.AccessToken); err != nil {
		t.Fatalf("new recovery session must be valid: %v", err)
	}
	if inCD, until := svc.IsInRecoveryCooldown(acct.ID); !inCD || until == nil {
		t.Fatalf("expected 24h recovery cooldown active, got inCD=%v until=%v", inCD, until)
	}
	// Reusing the same recovery code MUST fail.
	if _, _, _, err := svc.SignInWithMFA("mfa@duckduck.local", "MFAStrong!2026", "", recoveryCodes[0], "Recovery Laptop"); !errors.Is(err, auth.ErrInvalidRecoveryCode) {
		t.Fatalf("reused recovery code expected ErrInvalidRecoveryCode, got %v", err)
	}

	// RegenerateRecoveryCodes keeps current session and revokes other sessions (F-803 MUST 3).
	clk.Advance(30 * time.Second)
	code3, _ := auth.GenerateTOTPCode(secret, clk.Now())
	_, tokOther, _, err := svc.SignInWithMFA("mfa@duckduck.local", "MFAStrong!2026", code3, "", "Other Browser")
	if err != nil {
		t.Fatal(err)
	}
	newCodes, err := svc.RegenerateRecoveryCodes(acct.ID, tokRec.SessionID)
	if err != nil || len(newCodes) != 8 {
		t.Fatalf("RegenerateRecoveryCodes failed: len=%d err=%v", len(newCodes), err)
	}
	if _, err := svc.AuthenticateToken(tokRec.AccessToken); err != nil {
		t.Fatalf("current session must remain active after RegenerateRecoveryCodes: %v", err)
	}
	if _, err := svc.AuthenticateToken(tokOther.AccessToken); !errors.Is(err, auth.ErrSessionInvalid) {
		t.Fatalf("other session must be revoked after RegenerateRecoveryCodes, got %v", err)
	}
	// Old unused recovery code[1] is invalidated after regeneration.
	if _, _, _, err := svc.SignInWithMFA("mfa@duckduck.local", "MFAStrong!2026", "", recoveryCodes[1], "MacBook Pro"); !errors.Is(err, auth.ErrInvalidRecoveryCode) {
		t.Fatalf("old recovery code must fail after regenerate, got %v", err)
	}

	// DisableMFA fail-closed rollback when pauseConnections returns error (TC-803-7).
	clk.Advance(30 * time.Second)
	code4, _ := auth.GenerateTOTPCode(secret, clk.Now())
	_, tokOther2, _, err := svc.SignInWithMFA("mfa@duckduck.local", "MFAStrong!2026", code4, "", "Second Tab")
	if err != nil {
		t.Fatal(err)
	}
	pauseErr := errors.New("connection pause failed")
	if err := svc.DisableMFA(acct.ID, tokRec.SessionID, func() error { return pauseErr }); !errors.Is(err, pauseErr) {
		t.Fatalf("expected pauseErr, got %v", err)
	}
	afterFail, _ := svc.GetAccount(acct.ID)
	if !afterFail.MFAEnabled || afterFail.TOTPSecret == "" {
		t.Fatal("DisableMFA must NOT clear MFA when pauseConnections fails (fail-closed rollback)")
	}
	if _, err := svc.AuthenticateToken(tokOther2.AccessToken); err != nil {
		t.Fatal("other session must NOT be revoked when DisableMFA rolls back")
	}

	// DisableMFA succeeds when pauseConnections succeeds and revokes other sessions.
	if err := svc.DisableMFA(acct.ID, tokRec.SessionID, func() error { return nil }); err != nil {
		t.Fatalf("DisableMFA failed: %v", err)
	}
	afterDisable, _ := svc.GetAccount(acct.ID)
	if afterDisable.MFAEnabled || afterDisable.TOTPSecret != "" {
		t.Fatal("MFA should be disabled after successful DisableMFA")
	}
	if _, err := svc.AuthenticateToken(tokOther2.AccessToken); !errors.Is(err, auth.ErrSessionInvalid) {
		t.Fatalf("other session must be revoked after DisableMFA, got %v", err)
	}
	if _, err := svc.AuthenticateToken(tokRec.AccessToken); err != nil {
		t.Fatalf("current session must remain active after DisableMFA: %v", err)
	}

	// Re-enroll MFA, then test IssueAdminResetToken fail-closed rollback + RedeemAdminResetToken (OD-135, TC-803-11).
	sec2, _, _ := svc.BeginTOTPEnroll(acct.ID)
	cEnroll2, _ := auth.GenerateTOTPCode(sec2, clk.Now())
	if _, err := svc.ConfirmTOTPEnroll(acct.ID, cEnroll2); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.IssueAdminResetToken(acct.ID, "inst-admin", func() error { return pauseErr }); !errors.Is(err, pauseErr) {
		t.Fatalf("expected fail-closed pauseErr on admin reset, got %v", err)
	}
	stillMFA, _ := svc.GetAccount(acct.ID)
	if !stillMFA.MFAEnabled {
		t.Fatal("MFA must remain enabled when IssueAdminResetToken fails closed")
	}
	if _, err := svc.AuthenticateToken(tokRec.AccessToken); err != nil {
		t.Fatal("session must remain valid when IssueAdminResetToken fails closed")
	}

	resetTok, resetExp, err := svc.IssueAdminResetToken(acct.ID, "inst-admin", func() error { return nil })
	if err != nil || resetTok == "" || !resetExp.Equal(clk.Now().Add(24*time.Hour)) {
		t.Fatalf("IssueAdminResetToken failed: tok=%q exp=%v err=%v", resetTok, resetExp, err)
	}
	if _, err := svc.AuthenticateToken(tokRec.AccessToken); !errors.Is(err, auth.ErrSessionInvalid) {
		t.Fatal("all target sessions must be revoked by IssueAdminResetToken")
	}
	wiped, _ := svc.GetAccount(acct.ID)
	if wiped.MFAEnabled || wiped.TOTPSecret != "" || len(wiped.RecoveryCodeHashes) != 0 {
		t.Fatalf("expected MFA and recovery codes wiped by admin reset, got %+v", wiped)
	}

	// Redeem with common password rejected without consuming reset token.
	if _, err := svc.RedeemAdminResetToken(resetTok, "12345678"); !errors.Is(err, auth.ErrCommonPassword) {
		t.Fatalf("expected ErrCommonPassword on redeem, got %v", err)
	}
	redeemed, err := svc.RedeemAdminResetToken(resetTok, "RecoveredPass!2026")
	if err != nil || !redeemed.MustSetupMFA {
		t.Fatalf("RedeemAdminResetToken failed: acct=%+v err=%v", redeemed, err)
	}
	// One-time token cannot be reused.
	if _, err := svc.RedeemAdminResetToken(resetTok, "AnotherPass!2026"); !errors.Is(err, auth.ErrResetTokenInvalid) {
		t.Fatalf("expected ErrResetTokenInvalid on reuse, got %v", err)
	}
	if _, _, err := svc.SignIn("mfa@duckduck.local", "RecoveredPass!2026", "Clean Device"); err != nil {
		t.Fatalf("sign-in with reset password failed: %v", err)
	}

	// Expiry check for admin reset token (>24h).
	expTok, _, err := svc.IssueAdminResetToken(acct.ID, "inst-admin", nil)
	if err != nil {
		t.Fatal(err)
	}
	clk.Advance(24*time.Hour + time.Second)
	if _, err := svc.RedeemAdminResetToken(expTok, "LatePass!2026"); !errors.Is(err, auth.ErrResetTokenInvalid) {
		t.Fatalf("expected ErrResetTokenInvalid after 24h, got %v", err)
	}
}

func TestProgressiveLoginBackoffNeverPermanentlyLocks(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 6, 4, 8, 0, 0, 0, time.UTC))
	svc, err := auth.NewService(auth.Config{Clock: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.CreateAccount("lock@duckduck.local", "NeverLock!2026", "Lock Test", false); err != nil {
		t.Fatal(err)
	}

	// Failures 1 & 2: no backoff yet.
	for i := 1; i <= 2; i++ {
		_, _, meta, err := svc.SignInWithMFA("lock@duckduck.local", "WrongPass!1", "", "", "")
		if !errors.Is(err, auth.ErrInvalidCredentials) || meta.FailedAttempts != i {
			t.Fatalf("attempt %d: want ErrInvalidCredentials count=%d, got err=%v count=%d", i, i, err, meta.FailedAttempts)
		}
	}

	// Failures 3..8 -> progressive backoff: 2s, 4s, 8s, 16s, 30s, 30s (capped, NEVER permanent).
	expectedDelays := []time.Duration{
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		16 * time.Second,
		30 * time.Second,
		30 * time.Second,
	}
	for idx, wantDelay := range expectedDelays {
		_, _, _, err := svc.SignInWithMFA("lock@duckduck.local", "WrongPass!1", "", "", "")
		if !errors.Is(err, auth.ErrInvalidCredentials) {
			t.Fatalf("failure #%d expected ErrInvalidCredentials, got %v", idx+3, err)
		}
		// Immediately rejected with ErrLoginBackoff before delay elapses.
		clk.Advance(wantDelay - 500*time.Millisecond)
		if _, _, _, err := svc.SignInWithMFA("lock@duckduck.local", "NeverLock!2026", "", "", ""); !errors.Is(err, auth.ErrLoginBackoff) {
			t.Fatalf("step %d before %v expected ErrLoginBackoff, got %v", idx+3, wantDelay, err)
		}
		clk.Advance(500 * time.Millisecond)
	}

	// After 30s cap elapses, correct password MUST succeed (never permanently locked, TC-803-4).
	acct, _, _, err := svc.SignInWithMFA("lock@duckduck.local", "NeverLock!2026", "", "", "Laptop")
	if err != nil {
		t.Fatalf("expected valid login to succeed after backoff window, got %v", err)
	}
	if acct.FailedLoginCount != 0 || acct.BackoffUntil != nil || acct.Status != "active" {
		t.Fatalf("expected backoff state cleared on success, got count=%d until=%v status=%s", acct.FailedLoginCount, acct.BackoffUntil, acct.Status)
	}

	// Unknown email also enforces progressive backoff without leaking existence.
	for i := 0; i < 3; i++ {
		_, _, _, err := svc.SignInWithMFA("nobody@duckduck.local", "WrongPass!1", "", "", "")
		if !errors.Is(err, auth.ErrInvalidCredentials) {
			t.Fatalf("unknown email attempt %d expected ErrInvalidCredentials, got %v", i+1, err)
		}
	}
	if _, _, _, err := svc.SignInWithMFA("nobody@duckduck.local", "WrongPass!1", "", "", ""); !errors.Is(err, auth.ErrLoginBackoff) {
		t.Fatalf("unknown email after 3 failures expected ErrLoginBackoff, got %v", err)
	}
}

func TestSessionManagementLastUsedDeviceLabelAndPruning(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 6, 5, 10, 0, 0, 0, time.UTC))
	svc, err := auth.NewService(auth.Config{Clock: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	a1, _ := svc.CreateAccount("s1@duckduck.local", "SessPass!2026", "S1", false)
	_, _ = svc.CreateAccount("s2@duckduck.local", "SessPass!2026", "S2", false)

	_, t1, err := svc.SignIn("s1@duckduck.local", "SessPass!2026", "Work MacBook")
	if err != nil {
		t.Fatal(err)
	}
	clk.Advance(10 * time.Second)
	_, t2, err := svc.SignIn("s1@duckduck.local", "SessPass!2026", "Home iPad")
	if err != nil {
		t.Fatal(err)
	}
	_, tOtherAcct, err := svc.SignIn("s2@duckduck.local", "SessPass!2026", "Other Device")
	if err != nil {
		t.Fatal(err)
	}

	// AuthenticateToken updates LastUsedAt even within the 30s auth cache TTL.
	clk.Advance(5 * time.Second)
	if _, err := svc.AuthenticateToken(t1.AccessToken); err != nil {
		t.Fatal(err)
	}
	clk.Advance(5 * time.Second)
	if _, err := svc.AuthenticateToken(t1.AccessToken); err != nil {
		t.Fatal(err)
	}
	wantLastUsed := clk.Now()

	// RotateRefreshToken preserves DeviceLabel.
	rotated, _, err := svc.RotateRefreshToken(t2.RefreshToken)
	if err != nil {
		t.Fatalf("RotateRefreshToken: %v", err)
	}

	list := svc.ListActiveSessions(a1.ID, t1.SessionID)
	if len(list) != 2 {
		t.Fatalf("expected 2 active sessions, got %d", len(list))
	}
	listJSON, _ := json.Marshal(list)
	if strings.Contains(string(listJSON), "hash") || strings.Contains(string(listJSON), t1.AccessToken) {
		t.Fatalf("ListActiveSessions leaked sensitive data: %s", string(listJSON))
	}
	if !list[0].IsCurrent || list[0].ID != t1.SessionID || !list[0].LastUsedAt.Equal(wantLastUsed) {
		t.Fatalf("current session LastUsedAt mismatch: got %+v want %v", list[0], wantLastUsed)
	}
	if list[1].ID != rotated.SessionID || list[1].DeviceLabel != "Home iPad" || list[1].IsCurrent {
		t.Fatalf("rotated session did not preserve DeviceLabel: %+v", list[1])
	}

	// Ownership check: a1 cannot revoke a2's session.
	if svc.RevokeSessionForAccount(a1.ID, tOtherAcct.SessionID) {
		t.Fatal("RevokeSessionForAccount must enforce account ownership")
	}
	if _, err := svc.AuthenticateToken(tOtherAcct.AccessToken); err != nil {
		t.Fatal("a2 session must remain active")
	}

	// RevokeOtherSessions revokes rotated session while keeping t1 active.
	if revoked := svc.RevokeOtherSessions(a1.ID, t1.SessionID); revoked != 1 {
		t.Fatalf("expected 1 other session revoked, got %d", revoked)
	}
	if _, err := svc.AuthenticateToken(rotated.AccessToken); !errors.Is(err, auth.ErrSessionInvalid) {
		t.Fatal("rotated session should be revoked")
	}
	if _, err := svc.AuthenticateToken(t1.AccessToken); err != nil {
		t.Fatal("kept session t1 should remain active")
	}
	// Own session revocation via RevokeSessionForAccount.
	if !svc.RevokeSessionForAccount(a1.ID, t1.SessionID) {
		t.Fatal("expected RevokeSessionForAccount to succeed for own session")
	}

	// PruneEndedSessions cleans revoked/expired sessions.
	if pruned := svc.PruneEndedSessions(clk.Now()); pruned < 2 {
		t.Fatalf("expected >= 2 ended sessions pruned, got %d", pruned)
	}
}

func TestStepUpReauthStrictBindingTOTPAndBackoff(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 6, 6, 15, 0, 0, 0, time.UTC))
	svc, err := auth.NewService(auth.Config{Clock: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	acct, err := svc.CreateAccount("reauth@duckduck.local", "ReauthPass!2026", "Reauth", true)
	if err != nil {
		t.Fatal(err)
	}
	_, sess, err := svc.SignIn("reauth@duckduck.local", "ReauthPass!2026", "Admin Mac")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Critical F-805 unbound-token bypass fix: unbound token rejected when caller expects a BoundChange.Kind.
	unboundTok, _, err := svc.IssueReauthToken(acct.ID, sess.SessionID, "ReauthPass!2026", nil)
	if err != nil {
		t.Fatalf("IssueReauthToken unbound: %v", err)
	}
	err = svc.ConsumeReauthToken(acct.ID, sess.SessionID, unboundTok, &auth.BoundChange{
		Kind:        "custom_market_add",
		WorkspaceID: "ws-1",
		TargetID:    "market-a",
	})
	if !errors.Is(err, auth.ErrReauthBoundMismatch) || !errors.Is(err, auth.ErrReauthTokenInvalid) {
		t.Fatalf("expected ErrReauthBoundMismatch wrapping ErrReauthTokenInvalid, got %v", err)
	}

	// 2. Strict Kind / WorkspaceID / TargetID / ParamsDigest matching + single-use consumption.
	boundTok, _, err := svc.IssueReauthToken(acct.ID, sess.SessionID, "ReauthPass!2026", &auth.BoundChange{
		Kind:         "policy_relax",
		WorkspaceID:  "ws-1",
		TargetID:     "ag-1",
		ParamsDigest: "sha256:abc",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Wrong WorkspaceID rejected.
	if err := svc.ConsumeReauthToken(acct.ID, sess.SessionID, boundTok, &auth.BoundChange{
		Kind: "policy_relax", WorkspaceID: "ws-2", TargetID: "ag-1", ParamsDigest: "sha256:abc",
	}); !errors.Is(err, auth.ErrReauthBoundMismatch) {
		t.Fatalf("wrong workspace expected ErrReauthBoundMismatch, got %v", err)
	}
	// Wrong Kind rejected.
	if err := svc.ConsumeReauthToken(acct.ID, sess.SessionID, boundTok, &auth.BoundChange{
		Kind: "workspace_delete", WorkspaceID: "ws-1", TargetID: "ag-1", ParamsDigest: "sha256:abc",
	}); !errors.Is(err, auth.ErrReauthBoundMismatch) {
		t.Fatalf("wrong kind expected ErrReauthBoundMismatch, got %v", err)
	}
	// Exact match succeeds once.
	if err := svc.ConsumeReauthToken(acct.ID, sess.SessionID, boundTok, &auth.BoundChange{
		Kind: "policy_relax", WorkspaceID: "ws-1", TargetID: "ag-1", ParamsDigest: "sha256:abc",
	}); err != nil {
		t.Fatalf("exact match failed: %v", err)
	}
	// Replay fails.
	if err := svc.ConsumeReauthToken(acct.ID, sess.SessionID, boundTok, &auth.BoundChange{
		Kind: "policy_relax", WorkspaceID: "ws-1", TargetID: "ag-1", ParamsDigest: "sha256:abc",
	}); !errors.Is(err, auth.ErrReauthTokenInvalid) {
		t.Fatalf("replay expected ErrReauthTokenInvalid, got %v", err)
	}

	// 3. MFA-enabled account MUST supply valid TOTP for step-up reauth.
	secret, _, _ := svc.BeginTOTPEnroll(acct.ID)
	enrollCode, _ := auth.GenerateTOTPCode(secret, clk.Now())
	if _, err := svc.ConfirmTOTPEnroll(acct.ID, enrollCode); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.IssueReauthToken(acct.ID, sess.SessionID, "ReauthPass!2026", &auth.BoundChange{Kind: "connection_add"}); !errors.Is(err, auth.ErrInvalidTOTP) {
		t.Fatalf("MFA account reauth without TOTP expected ErrInvalidTOTP, got %v", err)
	}
	clk.Advance(30 * time.Second)
	totpNow, _ := auth.GenerateTOTPCode(secret, clk.Now())
	mfaReauthTok, _, err := svc.IssueReauthTokenWithMFA(acct.ID, sess.SessionID, "ReauthPass!2026", totpNow, &auth.BoundChange{
		Kind:        "connection_add",
		WorkspaceID: "ws-1",
	})
	if err != nil {
		t.Fatalf("IssueReauthTokenWithMFA with valid TOTP failed: %v", err)
	}
	if err := svc.ConsumeReauthToken(acct.ID, sess.SessionID, mfaReauthTok, &auth.BoundChange{
		Kind:        "connection_add",
		WorkspaceID: "ws-1",
	}); err != nil {
		t.Fatalf("ConsumeReauthToken failed: %v", err)
	}

	// 4. Reauth progressive backoff after 3 wrong passwords.
	for i := 0; i < 3; i++ {
		if _, _, err := svc.IssueReauthTokenWithMFA(acct.ID, sess.SessionID, "WrongPass!1", "", nil); !errors.Is(err, auth.ErrInvalidCredentials) {
			t.Fatalf("reauth wrong pw #%d expected ErrInvalidCredentials, got %v", i+1, err)
		}
	}
	if _, _, err := svc.IssueReauthTokenWithMFA(acct.ID, sess.SessionID, "ReauthPass!2026", "", nil); !errors.Is(err, auth.ErrReauthBackoff) {
		t.Fatalf("expected ErrReauthBackoff after 3 failures, got %v", err)
	}

	// 5. PruneExpiredReauthTokens cleans used and expired tokens.
	clk.Advance(10 * time.Minute)
	if pruned := svc.PruneExpiredReauthTokens(clk.Now()); pruned < 2 {
		t.Fatalf("expected >= 2 pruned reauth tokens, got %d", pruned)
	}
}

func TestSnapshotRoundTripAllNewAuthEntities(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 6, 7, 10, 0, 0, 0, time.UTC))
	svc1, err := auth.NewService(auth.Config{Clock: clk.Now})
	if err != nil {
		t.Fatal(err)
	}

	_, invRaw, err := svc1.CreateInvite("admin", "bob@duckduck.local")
	if err != nil {
		t.Fatal(err)
	}
	pendingAcct, verifyRaw, recCodes, err := svc1.CreatePendingVerificationAccount("carol@duckduck.local", "CarolPass!2026", "Carol")
	if err != nil {
		t.Fatal(err)
	}
	adminAcct, err := svc1.CreateAccount("admin@duckduck.local", "AdminPass!2026", "Admin", true)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = svc1.UpdateProfile(adminAcct.ID, "Admin", "+1-555-0100", "en", "UTC")
	_ = svc1.AcknowledgePreview(adminAcct.ID)
	resetRaw, _, err := svc1.IssueAdminResetToken(pendingAcct.ID, adminAcct.ID, nil)
	if err != nil {
		t.Fatal(err)
	}

	snap := svc1.ExportSnapshot()
	rawJSON, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	// Ensure zero raw tokens or recovery codes appear in persisted snapshot.
	for _, secretStr := range append([]string{invRaw, verifyRaw, resetRaw}, recCodes...) {
		if strings.Contains(string(rawJSON), secretStr) {
			t.Fatalf("snapshot JSON leaked raw secret %q", secretStr)
		}
	}

	var decoded auth.Snapshot
	if err := json.Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatal(err)
	}
	svc2, err := auth.NewService(auth.Config{Clock: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	svc2.ImportSnapshot(decoded)

	if _, err := svc2.InspectInvite(invRaw); err != nil {
		t.Fatalf("invite did not survive snapshot reload: %v", err)
	}
	if _, err := svc2.VerifyEmailToken(verifyRaw); err != nil {
		t.Fatalf("email verify token did not survive snapshot reload: %v", err)
	}
	if _, err := svc2.RedeemAdminResetToken(resetRaw, "ResetOk!2026"); err != nil {
		t.Fatalf("admin reset token did not survive snapshot reload: %v", err)
	}
	own, ok := svc2.GetOwnProfile(adminAcct.ID)
	if !ok || own.Phone != "+1-555-0100" || own.PreviewAckRequired {
		t.Fatalf("admin profile did not survive snapshot reload: %+v", own)
	}
}

func TestIsSessionActiveF702(t *testing.T) {
	clk := newFakeClock(time.Date(2026, 6, 8, 9, 0, 0, 0, time.UTC))
	svc, err := auth.NewService(auth.Config{
		AccessTTL: 15 * time.Minute,
		Clock:     clk.Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	acct1, err := svc.CreateAccount("f702-a@duckduck.local", "F702Pass!2026", "Alice", false)
	if err != nil {
		t.Fatal(err)
	}
	acct2, err := svc.CreateAccount("f702-b@duckduck.local", "F702Pass!2026", "Bob", false)
	if err != nil {
		t.Fatal(err)
	}

	_, sess1, err := svc.SignIn("f702-a@duckduck.local", "F702Pass!2026", "Laptop")
	if err != nil {
		t.Fatal(err)
	}
	_, sess2, err := svc.SignIn("f702-a@duckduck.local", "F702Pass!2026", "Phone")
	if err != nil {
		t.Fatal(err)
	}

	// Active session belonging to acct1 -> true.
	if !svc.IsSessionActive(acct1.ID, sess1.SessionID) {
		t.Fatal("expected active session to return true")
	}
	// Empty / unknown / mismatched accountID -> false.
	if svc.IsSessionActive("", sess1.SessionID) {
		t.Fatal("expected empty accountID to return false")
	}
	if svc.IsSessionActive(acct1.ID, "") {
		t.Fatal("expected empty sessionID to return false")
	}
	if svc.IsSessionActive(acct1.ID, "nonexistent-session") {
		t.Fatal("expected unknown sessionID to return false")
	}
	if svc.IsSessionActive(acct2.ID, sess1.SessionID) {
		t.Fatal("expected cross-account session check to return false")
	}

	// Revoking sess1 immediately flips IsSessionActive to false while sess2 remains active.
	svc.RevokeSession(sess1.SessionID)
	if svc.IsSessionActive(acct1.ID, sess1.SessionID) {
		t.Fatal("expected revoked session to return false")
	}
	if !svc.IsSessionActive(acct1.ID, sess2.SessionID) {
		t.Fatal("expected unrevoked sibling session to remain active")
	}

	// Advancing clock to exact ExpiresAt flips IsSessionActive to false.
	clk.Advance(15 * time.Minute)
	if svc.IsSessionActive(acct1.ID, sess2.SessionID) {
		t.Fatal("expected expired session at exact ExpiresAt to return false")
	}
}
