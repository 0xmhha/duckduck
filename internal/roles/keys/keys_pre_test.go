// SPDX-License-Identifier: AGPL-3.0-only
package keys_test

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	keyscore "github.com/0xmhha/duckduck/internal/contracts/keysclient/core"
	keysegress "github.com/0xmhha/duckduck/internal/contracts/keysclient/egress"
	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/roles/keys"
	"github.com/0xmhha/duckduck/internal/roles/keys/internal/vault"
)

func TestPRE_F812_VaultExpiryKindStatusAndRotation(t *testing.T) {
	ctx := context.Background()

	var clkMu sync.Mutex
	curTime := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clkMu.Lock()
		defer clkMu.Unlock()
		return curTime
	}
	advanceTime := func(d time.Duration) {
		clkMu.Lock()
		curTime = curTime.Add(d)
		clkMu.Unlock()
	}

	var auditMu sync.Mutex
	var auditEvents []keys.SecretReleaseEvent
	onAudit := func(_ context.Context, ev keys.SecretReleaseEvent) error {
		auditMu.Lock()
		auditEvents = append(auditEvents, ev)
		auditMu.Unlock()
		return nil
	}
	lastAudit := func() keys.SecretReleaseEvent {
		auditMu.Lock()
		defer auditMu.Unlock()
		if len(auditEvents) == 0 {
			return keys.SecretReleaseEvent{}
		}
		return auditEvents[len(auditEvents)-1]
	}

	env := startTestEnv(t, func(cfg *keys.Config) {
		cfg.Now = nowFn
		cfg.OnSecretRelease = onAudit
	})
	coreKC := keyscore.New(env.core)
	egressKC := keysegress.New(env.egress)

	wsID := "ws-pre-812"
	if _, err := coreKC.CreateWorkspaceKeys(ctx, wsID); err != nil {
		t.Fatalf("CreateWorkspaceKeys: %v", err)
	}

	// 1. Reject already-expired ExpiresAt on StoreSecret (400).
	if _, err := coreKC.StoreSecret(ctx, rpc.StoreSecretReq{
		WorkspaceID:  wsID,
		SecretID:     "sec-past",
		Name:         "past-token",
		Kind:         "oauth_token",
		ExpiresAt:    nowFn().Unix(),
		AllowedHosts: []string{"api.example.com"},
		SecretValue:  "tok-past",
	}); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("expected 400 rejecting past/current expires_at, got err=%v", err)
	}

	// 2. Store OAuth secret with future ExpiresAt and IssuerDomain.
	exp1 := nowFn().Add(10 * time.Minute).Unix()
	storeResp, err := coreKC.StoreSecret(ctx, rpc.StoreSecretReq{
		WorkspaceID:  wsID,
		SecretID:     "sec-oauth-1",
		Name:         "github-oauth",
		Kind:         "oauth_token",
		IssuerDomain: "github.com",
		ExpiresAt:    exp1,
		AllowedHosts: []string{"api.github.com"},
		SecretValue:  "gho_initial_token_v1",
	})
	if err != nil {
		t.Fatalf("StoreSecret oauth_token: %v", err)
	}
	if storeResp.ExpiresAt != exp1 {
		t.Fatalf("expected StoreSecretResp.ExpiresAt=%d, got %d", exp1, storeResp.ExpiresAt)
	}

	// Valid release before expiry succeeds and returns Kind + ExpiresAt.
	relResp, err := egressKC.ReleaseSecret(ctx, rpc.ReleaseSecretReq{
		WorkspaceID: wsID,
		SecretID:    "sec-oauth-1",
		TargetHost:  "api.github.com",
		Purpose:     vault.PurposeEgressProxy,
	})
	if err != nil {
		t.Fatalf("ReleaseSecret active oauth_token: %v", err)
	}
	if relResp.SecretValue != "gho_initial_token_v1" || relResp.Kind != "oauth_token" || relResp.ExpiresAt != exp1 {
		t.Fatalf("unexpected ReleaseSecretResp: %+v", relResp)
	}
	if ev := lastAudit(); !ev.Allowed {
		t.Fatalf("expected allowed audit event, got %+v", ev)
	}

	// 3. Kind <-> Purpose mismatch rejection (oauth_token MUST NOT release for model_caller or webhook_verify).
	for _, badPurpose := range []string{vault.PurposeModelCaller, vault.PurposeWebhookVerify} {
		if _, err := egressKC.ReleaseSecret(ctx, rpc.ReleaseSecretReq{
			WorkspaceID: wsID,
			SecretID:    "sec-oauth-1",
			TargetHost:  "api.github.com",
			Purpose:     badPurpose,
		}); err == nil || !strings.Contains(err.Error(), "403") {
			t.Fatalf("expected 403 for oauth_token with purpose %q, got err=%v", badPurpose, err)
		}
		if ev := lastAudit(); ev.Allowed || ev.Reason != "kind_purpose_mismatch" {
			t.Fatalf("expected denied audit reason=kind_purpose_mismatch for %q, got %+v", badPurpose, ev)
		}
	}

	// Verify provider_key <-> model_caller and webhook_secret <-> webhook_verify isolation.
	if _, err := coreKC.StoreSecret(ctx, rpc.StoreSecretReq{
		WorkspaceID:  wsID,
		SecretID:     "sec-prov-1",
		Name:         "openai-key",
		Kind:         "provider_key",
		AllowedHosts: []string{"api.openai.com"},
		SecretValue:  "sk-prov-123",
	}); err != nil {
		t.Fatalf("StoreSecret provider_key: %v", err)
	}
	if _, err := egressKC.ReleaseSecret(ctx, rpc.ReleaseSecretReq{
		WorkspaceID: wsID,
		SecretID:    "sec-prov-1",
		TargetHost:  "api.openai.com",
		Purpose:     vault.PurposeEgressProxy,
	}); err == nil {
		t.Fatal("expected provider_key release with egress_proxy to fail")
	}
	if ev := lastAudit(); ev.Allowed || ev.Reason != "kind_purpose_mismatch" {
		t.Fatalf("expected kind_purpose_mismatch audit, got %+v", ev)
	}
	if rel, err := egressKC.ReleaseSecret(ctx, rpc.ReleaseSecretReq{
		WorkspaceID: wsID,
		SecretID:    "sec-prov-1",
		TargetHost:  "api.openai.com",
		Purpose:     vault.PurposeModelCaller,
	}); err != nil || rel.SecretValue != "sk-prov-123" || rel.Kind != "provider_key" {
		t.Fatalf("expected provider_key release with model_caller to succeed, got rel=%+v err=%v", rel, err)
	}

	if _, err := coreKC.StoreSecret(ctx, rpc.StoreSecretReq{
		WorkspaceID:  wsID,
		SecretID:     "sec-wh-1",
		Name:         "stripe-wh",
		Kind:         "webhook_secret",
		AllowedHosts: []string{"webhook_verify"},
		SecretValue:  "whsec_xyz",
	}); err != nil {
		t.Fatalf("StoreSecret webhook_secret: %v", err)
	}
	if _, err := egressKC.ReleaseSecret(ctx, rpc.ReleaseSecretReq{
		WorkspaceID: wsID,
		SecretID:    "sec-wh-1",
		TargetHost:  "webhook_verify",
		Purpose:     vault.PurposeEgressProxy,
	}); err == nil {
		t.Fatal("expected webhook_secret release with egress_proxy to fail")
	}
	if rel, err := egressKC.ReleaseSecret(ctx, rpc.ReleaseSecretReq{
		WorkspaceID: wsID,
		SecretID:    "sec-wh-1",
		TargetHost:  "webhook_verify",
		Purpose:     vault.PurposeWebhookVerify,
	}); err != nil || rel.SecretValue != "whsec_xyz" {
		t.Fatalf("expected webhook_secret release with webhook_verify to succeed, got rel=%+v err=%v", rel, err)
	}

	// Verify api_key, plugin_secret, publisher_test are accepted for egress_proxy.
	for _, k := range []string{"api_key", "plugin_secret", "publisher_test"} {
		sid := "sec-" + k
		if _, err := coreKC.StoreSecret(ctx, rpc.StoreSecretReq{
			WorkspaceID:  wsID,
			SecretID:     sid,
			Name:         sid,
			Kind:         k,
			AllowedHosts: []string{"api.service.example"},
			SecretValue:  "val-" + k,
		}); err != nil {
			t.Fatalf("StoreSecret %s: %v", k, err)
		}
		if _, err := egressKC.ReleaseSecret(ctx, rpc.ReleaseSecretReq{
			WorkspaceID: wsID,
			SecretID:    sid,
			TargetHost:  "api.service.example",
			Purpose:     vault.PurposeEgressProxy,
		}); err != nil {
			t.Fatalf("ReleaseSecret %s for egress_proxy failed: %v", k, err)
		}
	}

	// 4. SetSecretStatus transitions: paused & revoking block release; active restores; LastUsedAt tracked.
	metaPaused, err := coreKC.SetSecretStatus(ctx, rpc.SetSecretStatusReq{
		WorkspaceID: wsID,
		SecretID:    "sec-oauth-1",
		Status:      vault.StatusPaused,
	})
	if err != nil {
		t.Fatalf("SetSecretStatus paused: %v", err)
	}
	if metaPaused.Status != vault.StatusPaused || metaPaused.LastUsedAt == 0 || metaPaused.Kind != "oauth_token" {
		t.Fatalf("unexpected paused meta: %+v", metaPaused)
	}
	if _, err := egressKC.ReleaseSecret(ctx, rpc.ReleaseSecretReq{
		WorkspaceID: wsID,
		SecretID:    "sec-oauth-1",
		TargetHost:  "api.github.com",
		Purpose:     vault.PurposeEgressProxy,
	}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected paused secret release to fail with 403, got err=%v", err)
	}
	if ev := lastAudit(); ev.Allowed {
		t.Fatalf("expected denied audit on paused release, got %+v", ev)
	}

	// Transition paused -> revoking also blocks release.
	metaRevoking, err := coreKC.SetSecretStatus(ctx, rpc.SetSecretStatusReq{
		WorkspaceID: wsID,
		SecretID:    "sec-oauth-1",
		Status:      vault.StatusRevoking,
	})
	if err != nil || metaRevoking.Status != vault.StatusRevoking {
		t.Fatalf("SetSecretStatus revoking failed: meta=%+v err=%v", metaRevoking, err)
	}
	if _, err := egressKC.ReleaseSecret(ctx, rpc.ReleaseSecretReq{
		WorkspaceID: wsID,
		SecretID:    "sec-oauth-1",
		TargetHost:  "api.github.com",
		Purpose:     vault.PurposeEgressProxy,
	}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected revoking secret release to fail with 403, got err=%v", err)
	}

	// Verify persistence of status across keys server restart!
	env.restartServer(func(cfg *keys.Config) {
		cfg.Now = nowFn
		cfg.OnSecretRelease = onAudit
	})
	coreKC = keyscore.New(env.core)
	egressKC = keysegress.New(env.egress)

	if _, err := egressKC.ReleaseSecret(ctx, rpc.ReleaseSecretReq{
		WorkspaceID: wsID,
		SecretID:    "sec-oauth-1",
		TargetHost:  "api.github.com",
		Purpose:     vault.PurposeEgressProxy,
	}); err == nil {
		t.Fatal("expected revoking status to persist across restart and block release")
	}

	// Restore to active -> release succeeds again!
	metaActive, err := coreKC.SetSecretStatus(ctx, rpc.SetSecretStatusReq{
		WorkspaceID: wsID,
		SecretID:    "sec-oauth-1",
		Status:      vault.StatusActive,
	})
	if err != nil || metaActive.Status != vault.StatusActive {
		t.Fatalf("SetSecretStatus active failed: meta=%+v err=%v", metaActive, err)
	}
	if rel, err := egressKC.ReleaseSecret(ctx, rpc.ReleaseSecretReq{
		WorkspaceID: wsID,
		SecretID:    "sec-oauth-1",
		TargetHost:  "api.github.com",
		Purpose:     vault.PurposeEgressProxy,
	}); err != nil || rel.SecretValue != "gho_initial_token_v1" {
		t.Fatalf("expected restored active secret to release, got rel=%+v err=%v", rel, err)
	}

	// Non-core caller attempting secret.status is rejected with 403.
	if status, _ := env.sendForgedSignedRequest(serviceauth.RoleEgress, "/keys/v1/secret/status", "secret.status", rpc.SetSecretStatusReq{
		WorkspaceID: wsID,
		SecretID:    "sec-oauth-1",
		Status:      vault.StatusPaused,
	}); status != http.StatusForbidden {
		t.Fatalf("expected 403 for egress calling secret.status, got %d", status)
	}

	// Invalid status value rejected with 400.
	if _, err := coreKC.SetSecretStatus(ctx, rpc.SetSecretStatusReq{
		WorkspaceID: wsID,
		SecretID:    "sec-oauth-1",
		Status:      vault.StatusDeleted,
	}); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("expected 400 for invalid SetSecretStatus value, got %v", err)
	}

	// 5. Advance clock past ExpiresAt -> ReleaseSecret fails closed with ErrSecretExpired + denied audit reason="expired"!
	advanceTime(11 * time.Minute)
	if _, err := egressKC.ReleaseSecret(ctx, rpc.ReleaseSecretReq{
		WorkspaceID: wsID,
		SecretID:    "sec-oauth-1",
		TargetHost:  "api.github.com",
		Purpose:     vault.PurposeEgressProxy,
	}); err == nil || !strings.Contains(err.Error(), "403") || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected 403 expired error after TTL elapsed, got %v", err)
	}
	if ev := lastAudit(); ev.Allowed || ev.Reason != "expired" {
		t.Fatalf("expected denied audit reason=expired, got %+v", ev)
	}

	// 6. In-place rotation of expired (or paused) secret refreshes ciphertext, fingerprint, ExpiresAt, and resets Status=active!
	if _, err := coreKC.SetSecretStatus(ctx, rpc.SetSecretStatusReq{
		WorkspaceID: wsID,
		SecretID:    "sec-oauth-1",
		Status:      vault.StatusPaused,
	}); err != nil {
		t.Fatalf("pause expired secret before rotation: %v", err)
	}
	exp2 := nowFn().Add(1 * time.Hour).Unix()
	rotResp, err := coreKC.StoreSecret(ctx, rpc.StoreSecretReq{
		WorkspaceID:  wsID,
		SecretID:     "sec-oauth-1",
		Name:         "github-oauth",
		Kind:         "oauth_token",
		ExpiresAt:    exp2,
		AllowedHosts: []string{"api.github.com"},
		SecretValue:  "gho_rotated_token_v2",
	})
	if err != nil {
		t.Fatalf("in-place rotation StoreSecret: %v", err)
	}
	if rotResp.Fingerprint == storeResp.Fingerprint || rotResp.ExpiresAt != exp2 {
		t.Fatalf("expected refreshed fingerprint and expires_at=%d, got %+v", exp2, rotResp)
	}
	rel2, err := egressKC.ReleaseSecret(ctx, rpc.ReleaseSecretReq{
		WorkspaceID: wsID,
		SecretID:    "sec-oauth-1",
		TargetHost:  "api.github.com",
		Purpose:     vault.PurposeEgressProxy,
	})
	if err != nil || rel2.SecretValue != "gho_rotated_token_v2" || rel2.ExpiresAt != exp2 {
		t.Fatalf("expected rotated secret to release v2 value, got rel=%+v err=%v", rel2, err)
	}

	// 7. Deleted secret CANNOT be reactivated via SetSecretStatus or overwritten via StoreSecret.
	if err := coreKC.DeleteSecret(ctx, rpc.DeleteSecretReq{
		WorkspaceID: wsID,
		SecretID:    "sec-oauth-1",
	}); err != nil {
		t.Fatalf("DeleteSecret: %v", err)
	}
	if _, err := coreKC.SetSecretStatus(ctx, rpc.SetSecretStatusReq{
		WorkspaceID: wsID,
		SecretID:    "sec-oauth-1",
		Status:      vault.StatusActive,
	}); err == nil || !strings.Contains(err.Error(), "410") {
		t.Fatalf("expected 410 trying to reactivate deleted secret, got %v", err)
	}
	if _, err := coreKC.StoreSecret(ctx, rpc.StoreSecretReq{
		WorkspaceID:  wsID,
		SecretID:     "sec-oauth-1",
		Name:         "github-oauth",
		AllowedHosts: []string{"api.github.com"},
		SecretValue:  "gho_resurrect_attempt",
	}); err == nil || !strings.Contains(err.Error(), "410") {
		t.Fatalf("expected 410 trying to overwrite deleted secret, got %v", err)
	}
}

func TestPRE_F828_KeysIdentityRevoke(t *testing.T) {
	ctx := context.Background()
	env := startTestEnv(t, nil)
	coreKC := keyscore.New(env.core)
	egressKC := keysegress.New(env.egress)

	// Confirm egress can call keys before revocation.
	if _, err := egressKC.GetGuardPublicKey(ctx); err != nil {
		t.Fatalf("egress GetGuardPublicKey before revoke: %v", err)
	}

	// Refuses revoking core or empty role with 400.
	for _, badRole := range []string{"", "core", "  CORE  "} {
		if _, err := coreKC.RevokeIdentity(ctx, rpc.IdentityRevokeReq{
			Role:   badRole,
			Reason: "test",
		}); err == nil || !strings.Contains(err.Error(), "400") {
			t.Fatalf("expected 400 revoking role %q, got %v", badRole, err)
		}
	}

	// Non-core caller cannot revoke identities (403).
	if status, _ := env.sendForgedSignedRequest(serviceauth.RoleEgress, "/keys/v1/identity/revoke", "identity.revoke", rpc.IdentityRevokeReq{
		Role: "engine",
	}); status != http.StatusForbidden {
		t.Fatalf("expected 403 for egress calling identity.revoke, got %d", status)
	}

	// Core revokes egress role identity -> immediate revocation response.
	revResp, err := coreKC.RevokeIdentity(ctx, rpc.IdentityRevokeReq{
		Role:   string(serviceauth.RoleEgress),
		Reason: "compromised_egress_process",
	})
	if err != nil {
		t.Fatalf("RevokeIdentity(egress): %v", err)
	}
	if !revResp.Revoked || revResp.Role != "egress" || revResp.RevokedAt.IsZero() {
		t.Fatalf("unexpected IdentityRevokeResp: %+v", revResp)
	}

	// Revoked egress caller is IMMEDIATELY blocked with 403 ErrRoleRevoked!
	if _, err := egressKC.GetGuardPublicKey(ctx); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected revoked egress caller to be blocked with 403, got %v", err)
	}
	if _, err := egressKC.ReleaseSecret(ctx, rpc.ReleaseSecretReq{
		WorkspaceID: "ws-1",
		SecretID:    "sec-1",
		TargetHost:  "api.example.com",
		Purpose:     vault.PurposeEgressProxy,
	}); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected revoked egress secret release to be blocked with 403, got %v", err)
	}

	// Other unrevoked roles (core, engine) continue operating normally.
	if _, err := coreKC.CreateWorkspaceKeys(ctx, "ws-after-revoke"); err != nil {
		t.Fatalf("core should remain unaffected after revoking egress: %v", err)
	}
}
