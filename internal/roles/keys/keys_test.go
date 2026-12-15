// SPDX-License-Identifier: AGPL-3.0-only
package keys_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/roles/keys"
	"github.com/0xmhha/duckduck/internal/roles/keys/internal/keystore"
	"github.com/0xmhha/duckduck/internal/roles/keys/internal/vault"
)

type handlerRoundTripper struct {
	handler http.Handler
}

func (rt handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.handler.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

type testEnv struct {
	t       testing.TB
	kb      *serviceauth.KeyBundle
	dataDir string
	server  *keys.Server
	rt      http.RoundTripper

	core     *serviceauth.UDSClient
	engine   *serviceauth.UDSClient
	guard    *serviceauth.UDSClient
	egress   *serviceauth.UDSClient
	sandboxd *serviceauth.UDSClient
}

func startTestEnv(t testing.TB, mutateCfg func(*keys.Config)) *testEnv {
	t.Helper()
	kb, err := serviceauth.GenerateDevKeyBundle()
	if err != nil {
		t.Fatalf("GenerateDevKeyBundle: %v", err)
	}
	dataDir := t.TempDir()

	env := &testEnv{
		t:       t,
		kb:      kb,
		dataDir: dataDir,
	}
	env.startServer(mutateCfg)
	t.Cleanup(func() {
		if env.server != nil {
			_ = env.server.Close()
		}
	})
	return env
}

func (e *testEnv) startServer(mutateCfg func(*keys.Config)) {
	e.t.Helper()
	cfg := keys.Config{
		Identity: e.kb.IdentityFor(serviceauth.RoleKeys),
		DataDir:  e.dataDir,
	}
	if mutateCfg != nil {
		mutateCfg(&cfg)
	}
	srv, err := keys.NewServer(cfg)
	if err != nil {
		e.t.Fatalf("NewServer: %v", err)
	}
	e.server = srv
	e.rt = handlerRoundTripper{handler: srv.Handler()}
	e.core = serviceauth.NewInProcessClient(e.kb.IdentityFor(serviceauth.RoleCore), serviceauth.RoleKeys, "http://keys.local", e.rt, 10*time.Second)
	e.engine = serviceauth.NewInProcessClient(e.kb.IdentityFor(serviceauth.RoleEngine), serviceauth.RoleKeys, "http://keys.local", e.rt, 10*time.Second)
	e.guard = serviceauth.NewInProcessClient(e.kb.IdentityFor(serviceauth.RoleGuard), serviceauth.RoleKeys, "http://keys.local", e.rt, 10*time.Second)
	e.egress = serviceauth.NewInProcessClient(e.kb.IdentityFor(serviceauth.RoleEgress), serviceauth.RoleKeys, "http://keys.local", e.rt, 10*time.Second)
	e.sandboxd = serviceauth.NewInProcessClient(e.kb.IdentityFor(serviceauth.RoleSandboxd), serviceauth.RoleKeys, "http://keys.local", e.rt, 10*time.Second)
}

func (e *testEnv) restartServer(mutateCfg func(*keys.Config)) {
	e.t.Helper()
	if e.server != nil {
		if err := e.server.Close(); err != nil {
			e.t.Fatalf("Close server before restart: %v", err)
		}
		e.server = nil
	}
	e.startServer(mutateCfg)
}

// sendForgedSignedRequest bypasses UDSClient's client-side IsCallAllowed check to test
// server-side F-828 middleware + handler + keystore/vault enforcement against a compromised peer.
func (e *testEnv) sendForgedSignedRequest(caller serviceauth.Role, path, action string, reqBody any) (int, string) {
	e.t.Helper()
	id := e.kb.IdentityFor(caller)
	tok, err := id.SignToken(serviceauth.RoleKeys, action, time.Now())
	if err != nil {
		e.t.Fatalf("SignToken(%s, %s): %v", caller, action, err)
	}
	raw, err := json.Marshal(reqBody)
	if err != nil {
		e.t.Fatalf("Marshal: %v", err)
	}
	client := &http.Client{
		Transport: e.rt,
		Timeout:   5 * time.Second,
	}
	req, err := http.NewRequest(http.MethodPost, "http://keys.local"+path, bytes.NewReader(raw))
	if err != nil {
		e.t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(serviceauth.HeaderServiceToken, tok)

	resp, err := client.Do(req)
	if err != nil {
		e.t.Fatalf("raw Do(%s %s): %v", caller, path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, strings.TrimSpace(string(body))
}

func mustRandDEK(t testing.TB) []byte {
	t.Helper()
	dek := make([]byte, 32)
	if _, err := rand.Read(dek); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return dek
}

// TestRunKeyIsolationAndDestruction verifies QA-19 & OD-156:
// - engine creates & destroys Zone 2 RAM-only Run keys
// - ONLY guard can wrap/unwrap KeyScopeRun DEKs
// - engine (and core/egress/sandboxd) CANNOT wrap or unwrap KeyScopeRun DEKs
// - after DestroyRunKey, even guard CANNOT decrypt previously wrapped DEKs
func TestRunKeyIsolationAndDestruction(t *testing.T) {
	env := startTestEnv(t, nil)
	ctx := context.Background()
	runID := "run-qa19-001"
	origDEK := mustRandDEK(t)

	// 1. Engine creates Run key (returns metadata only, never key bytes).
	var createResp rpc.ScopeKeyResp
	if err := env.engine.PostJSON(ctx, "/keys/v1/run/create", "run_key.create", rpc.ScopeKeyReq{ScopeID: runID}, &createResp); err != nil {
		t.Fatalf("engine CreateRunKey failed: %v", err)
	}
	if createResp.Status != "active" || createResp.KeyVersion != 1 {
		t.Fatalf("unexpected CreateRunKey resp: %+v", createResp)
	}

	// Non-engine roles cannot create Run keys even with forged signed requests.
	for _, r := range []serviceauth.Role{serviceauth.RoleCore, serviceauth.RoleGuard, serviceauth.RoleEgress, serviceauth.RoleSandboxd} {
		status, body := env.sendForgedSignedRequest(r, "/keys/v1/run/create", "run_key.create", rpc.ScopeKeyReq{ScopeID: "run-forged"})
		if status != http.StatusForbidden {
			t.Fatalf("role %s CreateRunKey: want 403, got %d (%s)", r, status, body)
		}
	}

	// 2. Guard CAN wrap and unwrap KeyScopeRun DEK on guard-owned Run tables.
	wrapReq := rpc.WrapDEKReq{
		Scope:        rpc.KeyScopeRun,
		ScopeID:      runID,
		Table:        "guard.pseudonym_mapping",
		RecordID:     "rec-001",
		PlaintextDEK: origDEK,
	}
	var wrapResp rpc.WrapDEKResp
	if err := env.guard.PostJSON(ctx, "/keys/v1/dek/wrap", "dek.wrap", wrapReq, &wrapResp); err != nil {
		t.Fatalf("guard WrapDEK(KeyScopeRun) failed: %v", err)
	}
	if len(wrapResp.WrappedDEK) == 0 || bytes.Equal(wrapResp.WrappedDEK, origDEK) {
		t.Fatalf("wrapped DEK must be encrypted and non-empty")
	}

	unwrapReq := rpc.UnwrapDEKReq{
		Scope:      rpc.KeyScopeRun,
		ScopeID:    runID,
		Table:      "guard.pseudonym_mapping",
		RecordID:   "rec-001",
		WrappedDEK: wrapResp.WrappedDEK,
		KeyVersion: wrapResp.KeyVersion,
	}
	var unwrapResp rpc.UnwrapDEKResp
	if err := env.guard.PostJSON(ctx, "/keys/v1/dek/unwrap", "dek.unwrap", unwrapReq, &unwrapResp); err != nil {
		t.Fatalf("guard UnwrapDEK(KeyScopeRun) failed: %v", err)
	}
	if !bytes.Equal(unwrapResp.PlaintextDEK, origDEK) {
		t.Fatalf("unwrapped DEK mismatch")
	}

	// 3. Engine MUST NOT be able to wrap or unwrap KeyScopeRun DEKs (OD-156, QA-19).
	if err := env.engine.PostJSON(ctx, "/keys/v1/dek/unwrap", "dek.unwrap", unwrapReq, &rpc.UnwrapDEKResp{}); err == nil {
		t.Fatalf("SECURITY FAILURE: engine unwrapped KeyScopeRun DEK!")
	}
	status, body := env.sendForgedSignedRequest(serviceauth.RoleEngine, "/keys/v1/dek/unwrap", "dek.unwrap", unwrapReq)
	if status != http.StatusForbidden {
		t.Fatalf("engine UnwrapDEK(KeyScopeRun) on guard table: want 403, got %d (%s)", status, body)
	}
	// Even if engine specifies an engine-owned table with KeyScopeRun, MUST still be 403!
	engineRunWrap := wrapReq
	engineRunWrap.Table = "app.run"
	status, body = env.sendForgedSignedRequest(serviceauth.RoleEngine, "/keys/v1/dek/wrap", "dek.wrap", engineRunWrap)
	if status != http.StatusForbidden {
		t.Fatalf("engine WrapDEK(KeyScopeRun) on app.run: want 403, got %d (%s)", status, body)
	}
	engineRunUnwrap := unwrapReq
	engineRunUnwrap.Table = "app.run"
	status, body = env.sendForgedSignedRequest(serviceauth.RoleEngine, "/keys/v1/dek/unwrap", "dek.unwrap", engineRunUnwrap)
	if status != http.StatusForbidden {
		t.Fatalf("engine UnwrapDEK(KeyScopeRun) on app.run: want 403, got %d (%s)", status, body)
	}

	// core, egress, sandboxd also MUST NOT unwrap KeyScopeRun DEKs.
	for _, r := range []serviceauth.Role{serviceauth.RoleCore, serviceauth.RoleEgress, serviceauth.RoleSandboxd} {
		status, body = env.sendForgedSignedRequest(r, "/keys/v1/dek/unwrap", "dek.unwrap", unwrapReq)
		if status != http.StatusForbidden {
			t.Fatalf("role %s UnwrapDEK(KeyScopeRun): want 403, got %d (%s)", r, status, body)
		}
	}

	// 4. Engine destroys Run key -> even guard CANNOT decrypt afterwards (QA-19).
	var destroyResp rpc.ScopeKeyResp
	if err := env.engine.PostJSON(ctx, "/keys/v1/run/destroy", "run_key.destroy", rpc.ScopeKeyReq{ScopeID: runID}, &destroyResp); err != nil {
		t.Fatalf("engine DestroyRunKey failed: %v", err)
	}
	if destroyResp.Status != "destroyed" {
		t.Fatalf("expected status destroyed, got %+v", destroyResp)
	}

	status, body = env.sendForgedSignedRequest(serviceauth.RoleGuard, "/keys/v1/dek/unwrap", "dek.unwrap", unwrapReq)
	if status != http.StatusGone {
		t.Fatalf("guard UnwrapDEK after DestroyRunKey: want 410 Gone, got %d (%s)", status, body)
	}

	// Destroyed Run ID cannot be recreated.
	status, body = env.sendForgedSignedRequest(serviceauth.RoleEngine, "/keys/v1/run/create", "run_key.create", rpc.ScopeKeyReq{ScopeID: runID})
	if status != http.StatusGone {
		t.Fatalf("recreating destroyed Run key: want 410 Gone, got %d (%s)", status, body)
	}
}

// TestTableOwnerACLAndAADBinding verifies compiled TableOwnerACL (OD-169, #33) and deterministic AAD (DP-02).
func TestTableOwnerACLAndAADBinding(t *testing.T) {
	env := startTestEnv(t, nil)
	ctx := context.Background()
	wsID := "ws-acl-001"
	acctID := "acct-acl-001"

	if err := env.core.PostJSON(ctx, "/keys/v1/workspace/create", "workspace_keys.create", rpc.ScopeKeyReq{ScopeID: wsID}, &rpc.ScopeKeyResp{}); err != nil {
		t.Fatalf("CreateWorkspaceKeys: %v", err)
	}
	if err := env.core.PostJSON(ctx, "/keys/v1/account/create", "account_key.create", rpc.ScopeKeyReq{ScopeID: acctID}, &rpc.ScopeKeyResp{}); err != nil {
		t.Fatalf("CreateAccountKey: %v", err)
	}

	// Valid owner role wrap + unwrap across all 5 runtime peer roles and multiple scopes.
	validCases := []struct {
		name    string
		client  *serviceauth.UDSClient
		scope   rpc.KeyScope
		scopeID string
		table   string
	}{
		{"core_workspace_message", env.core, rpc.KeyScopeWorkspace, wsID, "app.message"},
		{"core_account", env.core, rpc.KeyScopeAccount, acctID, "acct.account"},
		{"core_install", env.core, rpc.KeyScopeInstall, "install", "inst.installation_config"},
		{"core_market", env.core, rpc.KeyScopeMarket, "official", "market.plugin_package"},
		{"core_audit", env.core, rpc.KeyScopeAudit, "platform", "audit.audit_event"},
		{"core_dc3_side", env.core, rpc.KeyScopeDC3Field, wsID, "app.c3_side_value"},
		{"engine_run", env.engine, rpc.KeyScopeWorkspace, wsID, "app.run"},
		{"engine_dc3_side", env.engine, rpc.KeyScopeDC3Field, wsID, "app.c3_side_value"},
		{"guard_rule", env.guard, rpc.KeyScopeWorkspace, wsID, "guard.workspace_guard_rule"},
		{"egress_proxy_map", env.egress, rpc.KeyScopeWorkspace, wsID, "app.proxy_value_map"},
		{"sandboxd_record", env.sandboxd, rpc.KeyScopeWorkspace, wsID, "sandbox.sandbox_record"},
	}

	var coreWrapped rpc.WrapDEKResp
	coreDEK := mustRandDEK(t)

	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			dek := mustRandDEK(t)
			if tc.name == "core_workspace_message" {
				dek = coreDEK
			}
			var wResp rpc.WrapDEKResp
			if err := tc.client.PostJSON(ctx, "/keys/v1/dek/wrap", "dek.wrap", rpc.WrapDEKReq{
				Scope:        tc.scope,
				ScopeID:      tc.scopeID,
				Table:        tc.table,
				RecordID:     "rec-1",
				PlaintextDEK: dek,
			}, &wResp); err != nil {
				t.Fatalf("WrapDEK failed: %v", err)
			}
			if tc.name == "core_workspace_message" {
				coreWrapped = wResp
			}
			var uResp rpc.UnwrapDEKResp
			if err := tc.client.PostJSON(ctx, "/keys/v1/dek/unwrap", "dek.unwrap", rpc.UnwrapDEKReq{
				Scope:      tc.scope,
				ScopeID:    tc.scopeID,
				Table:      tc.table,
				RecordID:   "rec-1",
				WrappedDEK: wResp.WrappedDEK,
				KeyVersion: wResp.KeyVersion,
			}, &uResp); err != nil {
				t.Fatalf("UnwrapDEK failed: %v", err)
			}
			if !bytes.Equal(uResp.PlaintextDEK, dek) {
				t.Fatalf("unwrapped DEK mismatch")
			}
		})
	}

	// Cross-owner ACL violations MUST fail closed with 403 Forbidden.
	deniedCases := []struct {
		name    string
		caller  serviceauth.Role
		scope   rpc.KeyScope
		scopeID string
		table   string
	}{
		{"engine_on_core_message", serviceauth.RoleEngine, rpc.KeyScopeWorkspace, wsID, "app.message"},
		{"sandboxd_on_engine_run", serviceauth.RoleSandboxd, rpc.KeyScopeWorkspace, wsID, "app.run"},
		{"core_on_engine_run", serviceauth.RoleCore, rpc.KeyScopeWorkspace, wsID, "app.run"},
		{"egress_on_core_message", serviceauth.RoleEgress, rpc.KeyScopeWorkspace, wsID, "app.message"},
		{"core_on_keys_secret", serviceauth.RoleCore, rpc.KeyScopeWorkspace, wsID, "secret.credential"},
		{"engine_on_account", serviceauth.RoleEngine, rpc.KeyScopeAccount, acctID, "acct.account"},
		{"core_on_unknown_table", serviceauth.RoleCore, rpc.KeyScopeWorkspace, wsID, "app.unknown_table"},
		{"core_non_dek_scope_lookup", serviceauth.RoleCore, rpc.KeyScopeLookup, wsID, "app.message"},
	}
	for _, tc := range deniedCases {
		t.Run("denied_"+tc.name, func(t *testing.T) {
			status, body := env.sendForgedSignedRequest(tc.caller, "/keys/v1/dek/wrap", "dek.wrap", rpc.WrapDEKReq{
				Scope:        tc.scope,
				ScopeID:      tc.scopeID,
				Table:        tc.table,
				RecordID:     "rec-x",
				PlaintextDEK: mustRandDEK(t),
			})
			if status != http.StatusForbidden {
				t.Fatalf("want 403 Forbidden, got %d (%s)", status, body)
			}
		})
	}

	// AAD tampering tests (DP-02): changing RecordID, Table, ScopeID, or ciphertext fails closed.
	t.Run("aad_tamper_record_id", func(t *testing.T) {
		status, _ := env.sendForgedSignedRequest(serviceauth.RoleCore, "/keys/v1/dek/unwrap", "dek.unwrap", rpc.UnwrapDEKReq{
			Scope:      rpc.KeyScopeWorkspace,
			ScopeID:    wsID,
			Table:      "app.message",
			RecordID:   "rec-tampered",
			WrappedDEK: coreWrapped.WrappedDEK,
			KeyVersion: coreWrapped.KeyVersion,
		})
		if status != http.StatusBadRequest {
			t.Fatalf("AAD RecordID tamper: want 400, got %d", status)
		}
	})
	t.Run("aad_tamper_table_same_owner", func(t *testing.T) {
		status, _ := env.sendForgedSignedRequest(serviceauth.RoleCore, "/keys/v1/dek/unwrap", "dek.unwrap", rpc.UnwrapDEKReq{
			Scope:      rpc.KeyScopeWorkspace,
			ScopeID:    wsID,
			Table:      "app.document",
			RecordID:   "rec-1",
			WrappedDEK: coreWrapped.WrappedDEK,
			KeyVersion: coreWrapped.KeyVersion,
		})
		if status != http.StatusBadRequest {
			t.Fatalf("AAD Table tamper: want 400, got %d", status)
		}
	})
	t.Run("aad_tamper_ciphertext_bitflip", func(t *testing.T) {
		tampered := append([]byte(nil), coreWrapped.WrappedDEK...)
		tampered[len(tampered)-1] ^= 0x01
		status, _ := env.sendForgedSignedRequest(serviceauth.RoleCore, "/keys/v1/dek/unwrap", "dek.unwrap", rpc.UnwrapDEKReq{
			Scope:      rpc.KeyScopeWorkspace,
			ScopeID:    wsID,
			Table:      "app.message",
			RecordID:   "rec-1",
			WrappedDEK: tampered,
			KeyVersion: coreWrapped.KeyVersion,
		})
		if status != http.StatusBadRequest {
			t.Fatalf("ciphertext bitflip: want 400, got %d", status)
		}
	})

	// BatchUnwrapDEK must enforce ACL atomically across EVERY item (one unauthorized item fails all).
	t.Run("batch_unwrap_acl_fail_closed", func(t *testing.T) {
		status, body := env.sendForgedSignedRequest(serviceauth.RoleCore, "/keys/v1/dek/batch-unwrap", "dek.batch_unwrap", rpc.BatchUnwrapDEKReq{
			Items: []rpc.UnwrapDEKReq{
				{
					Scope:      rpc.KeyScopeWorkspace,
					ScopeID:    wsID,
					Table:      "app.message",
					RecordID:   "rec-1",
					WrappedDEK: coreWrapped.WrappedDEK,
					KeyVersion: coreWrapped.KeyVersion,
				},
				{
					Scope:      rpc.KeyScopeWorkspace,
					ScopeID:    wsID,
					Table:      "app.run", // owned by engine, NOT core!
					RecordID:   "rec-2",
					WrappedDEK: coreWrapped.WrappedDEK,
					KeyVersion: coreWrapped.KeyVersion,
				},
			},
		})
		if status != http.StatusForbidden {
			t.Fatalf("mixed-owner BatchUnwrapDEK: want 403, got %d (%s)", status, body)
		}
	})
}

// TestSecretVaultFourReleaseConditions verifies CP-07 & DP-09 (QA-12, OD-05, ADR-030, ADR-034):
// 1. Caller MUST be egress (core, engine, guard, sandboxd DENIED even on forged signed requests)
// 2. Purpose MUST be "egress_proxy" | "model_caller" | "webhook_verify"
// 3. Secret MUST exist, belong to WorkspaceID, and be active (not deleted)
// 4. TargetHost MUST case-insensitively exact-match AllowedHosts
func TestSecretVaultFourReleaseConditions(t *testing.T) {
	var auditMu sync.Mutex
	var auditEvents []vault.ReleaseAuditEvent
	var failNextAudit bool

	env := startTestEnv(t, func(cfg *keys.Config) {
		cfg.OnSecretRelease = func(_ context.Context, ev vault.ReleaseAuditEvent) error {
			auditMu.Lock()
			defer auditMu.Unlock()
			auditEvents = append(auditEvents, ev)
			if failNextAudit && ev.Allowed {
				return errors.New("audit pipeline unavailable")
			}
			return nil
		}
	})
	ctx := context.Background()
	ws1 := "ws-vault-001"
	ws2 := "ws-vault-002"
	secretPlaintext := "sk-live-super-secret-value-9f8e7d6c5b4a"

	for _, ws := range []string{ws1, ws2} {
		if err := env.core.PostJSON(ctx, "/keys/v1/workspace/create", "workspace_keys.create", rpc.ScopeKeyReq{ScopeID: ws}, &rpc.ScopeKeyResp{}); err != nil {
			t.Fatalf("CreateWorkspaceKeys(%s): %v", ws, err)
		}
	}

	// Reject wildcard allowed_hosts on store.
	status, _ := env.sendForgedSignedRequest(serviceauth.RoleCore, "/keys/v1/secret/store", "secret.store", rpc.StoreSecretReq{
		WorkspaceID:  ws1,
		SecretID:     "sec-wild",
		Name:         "wildcard-bad",
		AllowedHosts: []string{"*.openai.com"},
		SecretValue:  secretPlaintext,
	})
	if status != http.StatusBadRequest {
		t.Fatalf("wildcard allowed_hosts: want 400, got %d", status)
	}

	// Store valid workspace secret via core.
	var storeResp rpc.StoreSecretResp
	if err := env.core.PostJSON(ctx, "/keys/v1/secret/store", "secret.store", rpc.StoreSecretReq{
		WorkspaceID:  ws1,
		SecretID:     "sec-openai-1",
		Name:         "openai-api-key",
		AllowedHosts: []string{"api.openai.com", "hooks.slack.com:443"},
		SecretValue:  secretPlaintext,
	}, &storeResp); err != nil {
		t.Fatalf("StoreSecret failed: %v", err)
	}
	expectedFP := sha256.Sum256([]byte(secretPlaintext))
	if storeResp.Fingerprint != hex.EncodeToString(expectedFP[:]) {
		t.Fatalf("fingerprint mismatch: got %s, want %s", storeResp.Fingerprint, hex.EncodeToString(expectedFP[:]))
	}
	if storeResp.KeyVersion != 1 {
		t.Fatalf("want key_version=1, got %d", storeResp.KeyVersion)
	}

	// Plaintext secret MUST NOT appear anywhere on disk in DataDir (ADR-030).
	err := filepath.Walk(env.dataDir, func(path string, info os.FileInfo, walkErr error) error {
		if walkErr != nil || info.IsDir() {
			return walkErr
		}
		raw, rErr := os.ReadFile(path)
		if rErr != nil {
			return rErr
		}
		if bytes.Contains(raw, []byte(secretPlaintext)) {
			t.Fatalf("SECURITY FAILURE: plaintext secret found on disk in %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk dataDir: %v", err)
	}

	validReleaseReq := rpc.ReleaseSecretReq{
		WorkspaceID: ws1,
		SecretID:    "sec-openai-1",
		TargetHost:  "api.openai.com",
		Purpose:     "model_caller",
	}

	// Condition 1: core and engine (and guard/sandboxd) CANNOT call ReleaseSecret.
	if err := env.core.PostJSON(ctx, "/keys/v1/secret/release", "secret.release", validReleaseReq, &rpc.ReleaseSecretResp{}); !errors.Is(err, serviceauth.ErrCallForbidden) {
		t.Fatalf("core UDSClient ReleaseSecret: want ErrCallForbidden, got %v", err)
	}
	if err := env.engine.PostJSON(ctx, "/keys/v1/secret/release", "secret.release", validReleaseReq, &rpc.ReleaseSecretResp{}); !errors.Is(err, serviceauth.ErrCallForbidden) {
		t.Fatalf("engine UDSClient ReleaseSecret: want ErrCallForbidden, got %v", err)
	}
	for _, r := range []serviceauth.Role{serviceauth.RoleCore, serviceauth.RoleEngine, serviceauth.RoleGuard, serviceauth.RoleSandboxd} {
		status, body := env.sendForgedSignedRequest(r, "/keys/v1/secret/release", "secret.release", validReleaseReq)
		if status != http.StatusForbidden {
			t.Fatalf("forged %s ReleaseSecret: want 403, got %d (%s)", r, status, body)
		}
	}

	// Unauthenticated request gets 401.
	rawClient := &http.Client{Transport: env.rt}
	unauthResp, err := rawClient.Post("http://keys.local/keys/v1/secret/release", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("unauth post: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated ReleaseSecret: want 401, got %d", unauthResp.StatusCode)
	}

	// Condition 2: All 3 valid purposes succeed for egress; invalid purposes DENIED.
	for _, purpose := range []string{"egress_proxy", "model_caller", "webhook_verify"} {
		var relResp rpc.ReleaseSecretResp
		req := validReleaseReq
		req.Purpose = purpose
		if err := env.egress.PostJSON(ctx, "/keys/v1/secret/release", "secret.release", req, &relResp); err != nil {
			t.Fatalf("egress ReleaseSecret(purpose=%s) failed: %v", purpose, err)
		}
		if relResp.SecretValue != secretPlaintext {
			t.Fatalf("released secret mismatch")
		}
	}
	for _, badPurpose := range []string{"", "export", "debug_dump", "EGRESS_PROXY"} {
		req := validReleaseReq
		req.Purpose = badPurpose
		status, body := env.sendForgedSignedRequest(serviceauth.RoleEgress, "/keys/v1/secret/release", "secret.release", req)
		if status != http.StatusForbidden {
			t.Fatalf("egress ReleaseSecret(purpose=%q): want 403, got %d (%s)", badPurpose, status, body)
		}
	}

	// Condition 4: Case-insensitive exact host match succeeds; mismatched/spoofed hosts DENIED (OD-05, QA-12).
	for _, okHost := range []string{"API.OPENAI.COM", "Api.OpenAI.Com", "HOOKS.SLACK.COM:443"} {
		var relResp rpc.ReleaseSecretResp
		req := validReleaseReq
		req.TargetHost = okHost
		if err := env.egress.PostJSON(ctx, "/keys/v1/secret/release", "secret.release", req, &relResp); err != nil {
			t.Fatalf("egress ReleaseSecret(host=%s) failed: %v", okHost, err)
		}
		if relResp.SecretValue != secretPlaintext {
			t.Fatalf("released secret mismatch for host %s", okHost)
		}
	}
	badHosts := []string{
		"",
		"evil.com",
		"evil.api.openai.com",
		"api.openai.com.evil.com",
		"api.openai.com:8443",
		"api.openai.com@evil.com",
		"https://api.openai.com",
		"api.openai.com/v1",
		"*",
		"hooks.slack.com",
	}
	for _, h := range badHosts {
		req := validReleaseReq
		req.TargetHost = h
		status, body := env.sendForgedSignedRequest(serviceauth.RoleEgress, "/keys/v1/secret/release", "secret.release", req)
		if status != http.StatusForbidden {
			t.Fatalf("SECURITY FAILURE: egress ReleaseSecret(badHost=%q) want 403, got %d (%s)", h, status, body)
		}
	}

	// Condition 3a: Wrong WorkspaceID or unknown SecretID DENIED.
	wrongWS := validReleaseReq
	wrongWS.WorkspaceID = ws2
	status, _ = env.sendForgedSignedRequest(serviceauth.RoleEgress, "/keys/v1/secret/release", "secret.release", wrongWS)
	if status != http.StatusForbidden {
		t.Fatalf("wrong WorkspaceID ReleaseSecret: want 403, got %d", status)
	}
	unknownSec := validReleaseReq
	unknownSec.SecretID = "sec-does-not-exist"
	status, _ = env.sendForgedSignedRequest(serviceauth.RoleEgress, "/keys/v1/secret/release", "secret.release", unknownSec)
	if status != http.StatusForbidden {
		t.Fatalf("unknown SecretID ReleaseSecret: want 403, got %d", status)
	}

	// ADR-034 fail-closed audit test: when audit hook errors, plaintext MUST NOT be released.
	auditMu.Lock()
	failNextAudit = true
	auditMu.Unlock()
	status, body := env.sendForgedSignedRequest(serviceauth.RoleEgress, "/keys/v1/secret/release", "secret.release", validReleaseReq)
	if status != http.StatusForbidden || strings.Contains(body, secretPlaintext) {
		t.Fatalf("audit failure must fail closed with 403 and zero plaintext leak: status=%d body=%s", status, body)
	}
	auditMu.Lock()
	failNextAudit = false
	auditMu.Unlock()

	// Condition 3b: After DeleteSecret, ReleaseSecret is DENIED.
	if err := env.core.PostJSON(ctx, "/keys/v1/secret/delete", "secret.delete", rpc.DeleteSecretReq{
		WorkspaceID: ws1,
		SecretID:    "sec-openai-1",
	}, nil); err != nil {
		t.Fatalf("DeleteSecret failed: %v", err)
	}
	status, body = env.sendForgedSignedRequest(serviceauth.RoleEgress, "/keys/v1/secret/release", "secret.release", validReleaseReq)
	if status != http.StatusForbidden || strings.Contains(body, secretPlaintext) {
		t.Fatalf("ReleaseSecret after DeleteSecret: want 403, got %d (%s)", status, body)
	}

	// Platform provider secret (IsPlatformProvider: true, empty WorkspaceID).
	var platStore rpc.StoreSecretResp
	if err := env.core.PostJSON(ctx, "/keys/v1/secret/store", "secret.store", rpc.StoreSecretReq{
		SecretID:           "sec-plat-anthropic",
		Name:               "platform-anthropic",
		AllowedHosts:       []string{"api.anthropic.com"},
		SecretValue:        "sk-ant-platform-001",
		IsPlatformProvider: true,
	}, &platStore); err != nil {
		t.Fatalf("StoreSecret(platform) failed: %v", err)
	}
	var platRel rpc.ReleaseSecretResp
	if err := env.egress.PostJSON(ctx, "/keys/v1/secret/release", "secret.release", rpc.ReleaseSecretReq{
		WorkspaceID: "",
		SecretID:    "sec-plat-anthropic",
		TargetHost:  "API.ANTHROPIC.COM",
		Purpose:     "model_caller",
	}, &platRel); err != nil {
		t.Fatalf("ReleaseSecret(platform) failed: %v", err)
	}
	if platRel.SecretValue != "sk-ant-platform-001" {
		t.Fatalf("platform secret mismatch")
	}

	auditMu.Lock()
	count := len(auditEvents)
	auditMu.Unlock()
	if count == 0 {
		t.Fatalf("expected audit events to be recorded")
	}
}

// TestCryptoShreddingWorkspaceAndAccount verifies ADR-032 crypto-shredding:
// DestroyWorkspaceKeys permanently destroys workspace DEKs, DC3 DEKs, HMAC keys, AND vault secrets.
// DestroyAccountKey permanently destroys account DEKs.
func TestCryptoShreddingWorkspaceAndAccount(t *testing.T) {
	env := startTestEnv(t, nil)
	ctx := context.Background()
	wsID := "ws-shred-001"
	acctID := "acct-shred-001"

	if err := env.core.PostJSON(ctx, "/keys/v1/workspace/create", "workspace_keys.create", rpc.ScopeKeyReq{ScopeID: wsID}, &rpc.ScopeKeyResp{}); err != nil {
		t.Fatalf("CreateWorkspaceKeys: %v", err)
	}
	if err := env.core.PostJSON(ctx, "/keys/v1/account/create", "account_key.create", rpc.ScopeKeyReq{ScopeID: acctID}, &rpc.ScopeKeyResp{}); err != nil {
		t.Fatalf("CreateAccountKey: %v", err)
	}

	// Wrap workspace DEK, dc3_field DEK, account DEK, and store a workspace secret.
	var wsWrap, dc3Wrap, acctWrap rpc.WrapDEKResp
	if err := env.core.PostJSON(ctx, "/keys/v1/dek/wrap", "dek.wrap", rpc.WrapDEKReq{
		Scope: rpc.KeyScopeWorkspace, ScopeID: wsID, Table: "app.message", RecordID: "m1", PlaintextDEK: mustRandDEK(t),
	}, &wsWrap); err != nil {
		t.Fatalf("wrap workspace DEK: %v", err)
	}
	if err := env.core.PostJSON(ctx, "/keys/v1/dek/wrap", "dek.wrap", rpc.WrapDEKReq{
		Scope: rpc.KeyScopeDC3Field, ScopeID: wsID, Table: "app.c3_side_value", RecordID: "c1", PlaintextDEK: mustRandDEK(t),
	}, &dc3Wrap); err != nil {
		t.Fatalf("wrap dc3 DEK: %v", err)
	}
	if err := env.core.PostJSON(ctx, "/keys/v1/dek/wrap", "dek.wrap", rpc.WrapDEKReq{
		Scope: rpc.KeyScopeAccount, ScopeID: acctID, Table: "acct.account", RecordID: "a1", PlaintextDEK: mustRandDEK(t),
	}, &acctWrap); err != nil {
		t.Fatalf("wrap account DEK: %v", err)
	}
	if err := env.core.PostJSON(ctx, "/keys/v1/secret/store", "secret.store", rpc.StoreSecretReq{
		WorkspaceID:  wsID,
		SecretID:     "sec-ws-shred",
		Name:         "ws-token",
		AllowedHosts: []string{"api.example.com"},
		SecretValue:  "shred-me-please",
	}, &rpc.StoreSecretResp{}); err != nil {
		t.Fatalf("StoreSecret: %v", err)
	}

	// Shred workspace keys.
	var destroyWS rpc.ScopeKeyResp
	if err := env.core.PostJSON(ctx, "/keys/v1/workspace/destroy", "workspace_keys.destroy", rpc.ScopeKeyReq{ScopeID: wsID}, &destroyWS); err != nil {
		t.Fatalf("DestroyWorkspaceKeys: %v", err)
	}
	if destroyWS.Status != "destroyed" {
		t.Fatalf("unexpected destroyWS: %+v", destroyWS)
	}

	// Workspace DEK unwrap fails closed (410 Gone).
	status, _ := env.sendForgedSignedRequest(serviceauth.RoleCore, "/keys/v1/dek/unwrap", "dek.unwrap", rpc.UnwrapDEKReq{
		Scope: rpc.KeyScopeWorkspace, ScopeID: wsID, Table: "app.message", RecordID: "m1", WrappedDEK: wsWrap.WrappedDEK, KeyVersion: wsWrap.KeyVersion,
	})
	if status != http.StatusGone {
		t.Fatalf("unwrap shredded workspace DEK: want 410 Gone, got %d", status)
	}

	// DC3 field DEK unwrap fails closed (410 Gone).
	status, _ = env.sendForgedSignedRequest(serviceauth.RoleCore, "/keys/v1/dek/unwrap", "dek.unwrap", rpc.UnwrapDEKReq{
		Scope: rpc.KeyScopeDC3Field, ScopeID: wsID, Table: "app.c3_side_value", RecordID: "c1", WrappedDEK: dc3Wrap.WrappedDEK, KeyVersion: dc3Wrap.KeyVersion,
	})
	if status != http.StatusGone {
		t.Fatalf("unwrap shredded dc3 DEK: want 410 Gone, got %d", status)
	}

	// Workspace HMAC fails closed (410 Gone).
	status, _ = env.sendForgedSignedRequest(serviceauth.RoleCore, "/keys/v1/hmac/compute", "hmac.compute", rpc.ComputeHMACReq{
		Scope: rpc.KeyScopeLookup, ScopeID: wsID, Purpose: "email", Input: []byte("alice@example.com"),
	})
	if status != http.StatusGone {
		t.Fatalf("HMAC on shredded workspace: want 410 Gone, got %d", status)
	}

	// Vault secret encrypted under workspace data key is ALSO crypto-shredded!
	status, body := env.sendForgedSignedRequest(serviceauth.RoleEgress, "/keys/v1/secret/release", "secret.release", rpc.ReleaseSecretReq{
		WorkspaceID: wsID, SecretID: "sec-ws-shred", TargetHost: "api.example.com", Purpose: "egress_proxy",
	})
	if status != http.StatusForbidden || strings.Contains(body, "shred-me-please") {
		t.Fatalf("release secret of shredded workspace: want 403 and no plaintext, got %d (%s)", status, body)
	}

	// Shred account key -> subsequent unwrap fails closed (410 Gone).
	var destroyAcct rpc.ScopeKeyResp
	if err := env.core.PostJSON(ctx, "/keys/v1/account/destroy", "account_key.destroy", rpc.ScopeKeyReq{ScopeID: acctID}, &destroyAcct); err != nil {
		t.Fatalf("DestroyAccountKey: %v", err)
	}
	if destroyAcct.Status != "destroyed" {
		t.Fatalf("unexpected destroyAcct: %+v", destroyAcct)
	}
	status, _ = env.sendForgedSignedRequest(serviceauth.RoleCore, "/keys/v1/dek/unwrap", "dek.unwrap", rpc.UnwrapDEKReq{
		Scope: rpc.KeyScopeAccount, ScopeID: acctID, Table: "acct.account", RecordID: "a1", WrappedDEK: acctWrap.WrappedDEK, KeyVersion: acctWrap.KeyVersion,
	})
	if status != http.StatusGone {
		t.Fatalf("unwrap shredded account DEK: want 410 Gone, got %d", status)
	}
}

// TestPersistenceAcrossRestartAndZone2Volatility verifies OD-169 & ADR-031:
// - Zone 1 (workspace, account, install, audit tip key) + Vault persist encrypted across restart
// - Zone 2 (RAM-only Run keys) do NOT survive restart
// - File permissions are enforced (0600 root/store/vault, 0644 audit tips)
// - PG data dir overlap is rejected fail-closed
func TestPersistenceAcrossRestartAndZone2Volatility(t *testing.T) {
	env := startTestEnv(t, nil)
	ctx := context.Background()

	wsID := "ws-persist-001"
	acctID := "acct-persist-001"
	runID := "run-volatile-001"
	wsDEK := mustRandDEK(t)
	acctDEK := mustRandDEK(t)
	runDEK := mustRandDEK(t)

	if err := env.core.PostJSON(ctx, "/keys/v1/workspace/create", "workspace_keys.create", rpc.ScopeKeyReq{ScopeID: wsID}, &rpc.ScopeKeyResp{}); err != nil {
		t.Fatalf("CreateWorkspaceKeys: %v", err)
	}
	if err := env.core.PostJSON(ctx, "/keys/v1/account/create", "account_key.create", rpc.ScopeKeyReq{ScopeID: acctID}, &rpc.ScopeKeyResp{}); err != nil {
		t.Fatalf("CreateAccountKey: %v", err)
	}
	if err := env.engine.PostJSON(ctx, "/keys/v1/run/create", "run_key.create", rpc.ScopeKeyReq{ScopeID: runID}, &rpc.ScopeKeyResp{}); err != nil {
		t.Fatalf("CreateRunKey: %v", err)
	}

	var wsWrap, acctWrap, runWrap rpc.WrapDEKResp
	if err := env.core.PostJSON(ctx, "/keys/v1/dek/wrap", "dek.wrap", rpc.WrapDEKReq{
		Scope: rpc.KeyScopeWorkspace, ScopeID: wsID, Table: "app.workspace", RecordID: "w1", PlaintextDEK: wsDEK,
	}, &wsWrap); err != nil {
		t.Fatalf("wrap ws DEK: %v", err)
	}
	if err := env.core.PostJSON(ctx, "/keys/v1/dek/wrap", "dek.wrap", rpc.WrapDEKReq{
		Scope: rpc.KeyScopeAccount, ScopeID: acctID, Table: "acct.account", RecordID: "a1", PlaintextDEK: acctDEK,
	}, &acctWrap); err != nil {
		t.Fatalf("wrap acct DEK: %v", err)
	}
	if err := env.guard.PostJSON(ctx, "/keys/v1/dek/wrap", "dek.wrap", rpc.WrapDEKReq{
		Scope: rpc.KeyScopeRun, ScopeID: runID, Table: "guard.pseudonym_mapping", RecordID: "r1", PlaintextDEK: runDEK,
	}, &runWrap); err != nil {
		t.Fatalf("wrap run DEK: %v", err)
	}

	if err := env.core.PostJSON(ctx, "/keys/v1/secret/store", "secret.store", rpc.StoreSecretReq{
		WorkspaceID:  wsID,
		SecretID:     "sec-persist-1",
		Name:         "github-pat",
		AllowedHosts: []string{"api.github.com"},
		SecretValue:  "ghp_persisted_token_12345",
	}, &rpc.StoreSecretResp{}); err != nil {
		t.Fatalf("StoreSecret: %v", err)
	}

	var tipResp rpc.SignAuditTipResp
	if err := env.core.PostJSON(ctx, "/keys/v1/audit/sign-tip", "audit.sign_tip", rpc.SignAuditTipReq{
		ChainScope: "platform", ChainSeq: 1, TipHash: "sha256:abc123",
	}, &tipResp); err != nil {
		t.Fatalf("SignAuditTip: %v", err)
	}
	origAuditKeyID, origAuditPub, err := env.server.AuditTipPublicKey()
	if err != nil {
		t.Fatalf("AuditTipPublicKey: %v", err)
	}

	// Verify file permissions on disk before restart.
	rootPath := filepath.Join(env.dataDir, "root", "master_root.key")
	storePath := filepath.Join(env.dataDir, "store", "keystore.enc")
	vaultPath := filepath.Join(env.dataDir, "vault", "vault.enc")
	tipPath := filepath.Join(env.dataDir, "audit_tips", "platform_platform.tips.jsonl")

	for _, p := range []string{rootPath, storePath, vaultPath} {
		info, statErr := os.Stat(p)
		if statErr != nil {
			t.Fatalf("stat %s: %v", p, statErr)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("file %s mode = %04o, want 0600", p, info.Mode().Perm())
		}
	}
	tipInfo, err := os.Stat(tipPath)
	if err != nil {
		t.Fatalf("stat tip file: %v", err)
	}
	if tipInfo.Mode().Perm() != 0o644 {
		t.Fatalf("audit tip file mode = %04o, want 0644", tipInfo.Mode().Perm())
	}

	// Verify keystore.enc is encrypted and contains ZERO references to Zone 2 Run keys.
	storeBytes, err := os.ReadFile(storePath)
	if err != nil {
		t.Fatalf("read keystore.enc: %v", err)
	}
	if bytes.Contains(storeBytes, []byte(wsID)) || bytes.Contains(storeBytes, []byte(runID)) {
		t.Fatalf("keystore.enc must be encrypted and never leak plaintext IDs or Run keys")
	}

	// Restart keys server cleanly on the same DataDir.
	env.restartServer(nil)

	// Zone 1 workspace & account DEKs MUST still unwrap!
	var wsUnwrap, acctUnwrap rpc.UnwrapDEKResp
	if err := env.core.PostJSON(ctx, "/keys/v1/dek/unwrap", "dek.unwrap", rpc.UnwrapDEKReq{
		Scope: rpc.KeyScopeWorkspace, ScopeID: wsID, Table: "app.workspace", RecordID: "w1", WrappedDEK: wsWrap.WrappedDEK, KeyVersion: wsWrap.KeyVersion,
	}, &wsUnwrap); err != nil {
		t.Fatalf("unwrap ws DEK after restart: %v", err)
	}
	if !bytes.Equal(wsUnwrap.PlaintextDEK, wsDEK) {
		t.Fatalf("ws DEK mismatch after restart")
	}

	if err := env.core.PostJSON(ctx, "/keys/v1/dek/unwrap", "dek.unwrap", rpc.UnwrapDEKReq{
		Scope: rpc.KeyScopeAccount, ScopeID: acctID, Table: "acct.account", RecordID: "a1", WrappedDEK: acctWrap.WrappedDEK, KeyVersion: acctWrap.KeyVersion,
	}, &acctUnwrap); err != nil {
		t.Fatalf("unwrap acct DEK after restart: %v", err)
	}
	if !bytes.Equal(acctUnwrap.PlaintextDEK, acctDEK) {
		t.Fatalf("acct DEK mismatch after restart")
	}

	// Persisted secret MUST still release to egress!
	var relResp rpc.ReleaseSecretResp
	if err := env.egress.PostJSON(ctx, "/keys/v1/secret/release", "secret.release", rpc.ReleaseSecretReq{
		WorkspaceID: wsID, SecretID: "sec-persist-1", TargetHost: "api.github.com", Purpose: "egress_proxy",
	}, &relResp); err != nil {
		t.Fatalf("ReleaseSecret after restart: %v", err)
	}
	if relResp.SecretValue != "ghp_persisted_token_12345" {
		t.Fatalf("secret value mismatch after restart")
	}

	// Audit tip Ed25519 key MUST persist across restart.
	newAuditKeyID, newAuditPub, err := env.server.AuditTipPublicKey()
	if err != nil {
		t.Fatalf("AuditTipPublicKey after restart: %v", err)
	}
	if newAuditKeyID != origAuditKeyID || !bytes.Equal(newAuditPub, origAuditPub) {
		t.Fatalf("audit tip signing key did not persist across restart")
	}

	// Zone 2 Run key MUST NOT survive restart (DP-04, QA-19)!
	status, body := env.sendForgedSignedRequest(serviceauth.RoleGuard, "/keys/v1/dek/unwrap", "dek.unwrap", rpc.UnwrapDEKReq{
		Scope: rpc.KeyScopeRun, ScopeID: runID, Table: "guard.pseudonym_mapping", RecordID: "r1", WrappedDEK: runWrap.WrappedDEK, KeyVersion: runWrap.KeyVersion,
	})
	if status != http.StatusNotFound {
		t.Fatalf("Zone 2 Run key MUST NOT survive restart: want 404 Not Found, got %d (%s)", status, body)
	}

	// Startup guard: keys inside PGDataDir MUST fail closed!
	pgDir := t.TempDir()
	_, err = keys.NewServer(keys.Config{
		Identity:  env.kb.IdentityFor(serviceauth.RoleKeys),
		DataDir:   filepath.Join(pgDir, "keys_inside_pg"),
		PGDataDir: pgDir,
	})
	if !errors.Is(err, keystore.ErrInsecurePath) {
		t.Fatalf("keys inside PGDataDir: want ErrInsecurePath, got %v", err)
	}

	// Startup guard: world-readable keystore.enc (0644) MUST fail closed!
	badPermDir := t.TempDir()
	tmpSrv, err := keys.NewServer(keys.Config{
		Identity: env.kb.IdentityFor(serviceauth.RoleKeys),
		DataDir:  badPermDir,
	})
	if err != nil {
		t.Fatalf("init badPermDir server: %v", err)
	}
	_ = tmpSrv.Close()
	if err := os.Chmod(filepath.Join(badPermDir, "store", "keystore.enc"), 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	_, err = keys.NewServer(keys.Config{
		Identity: env.kb.IdentityFor(serviceauth.RoleKeys),
		DataDir:  badPermDir,
	})
	if !errors.Is(err, keystore.ErrInsecureKeyFilePerms) {
		t.Fatalf("0644 keystore.enc: want ErrInsecureKeyFilePerms, got %v", err)
	}
}

// TestZone3GuardKeysAndAuditTips verifies Zone 3 Guard proof Ed25519 key distribution,
// rotation, and append-only signed audit tip file verification.
func TestZone3GuardKeysAndAuditTips(t *testing.T) {
	env := startTestEnv(t, nil)
	ctx := context.Background()

	// Guard fetches signing keypair.
	var signKey rpc.GuardSigningKeyResp
	if err := env.guard.PostJSON(ctx, "/keys/v1/guard/signkey", "guard_signkey.get", struct{}{}, &signKey); err != nil {
		t.Fatalf("guard GetGuardSigningKey: %v", err)
	}
	if len(signKey.PrivateKey) != ed25519.PrivateKeySize || len(signKey.PublicKey) != ed25519.PublicKeySize || signKey.KeyID == "" {
		t.Fatalf("invalid GuardSigningKeyResp: key_id=%q priv=%d pub=%d", signKey.KeyID, len(signKey.PrivateKey), len(signKey.PublicKey))
	}

	// Non-guard roles CANNOT fetch guard signing key.
	for _, r := range []serviceauth.Role{serviceauth.RoleCore, serviceauth.RoleEngine, serviceauth.RoleEgress, serviceauth.RoleSandboxd} {
		status, body := env.sendForgedSignedRequest(r, "/keys/v1/guard/signkey", "guard_signkey.get", struct{}{})
		if status != http.StatusForbidden {
			t.Fatalf("role %s GetGuardSigningKey: want 403, got %d (%s)", r, status, body)
		}
	}

	// engine, egress, sandboxd, guard CAN fetch Guard public key and verify guard signatures.
	verdictMsg := []byte("verdict-proof-payload-gp3")
	verdictSig := ed25519.Sign(ed25519.PrivateKey(signKey.PrivateKey), verdictMsg)
	for _, client := range []*serviceauth.UDSClient{env.engine, env.egress, env.sandboxd, env.guard} {
		var pubResp rpc.GuardPublicKeyResp
		if err := client.PostJSON(ctx, "/keys/v1/guard/pubkey", "guard_pubkey.get", struct{}{}, &pubResp); err != nil {
			t.Fatalf("GetGuardPublicKey failed: %v", err)
		}
		if pubResp.KeyID != signKey.KeyID || !bytes.Equal(pubResp.PublicKey, signKey.PublicKey) {
			t.Fatalf("GuardPublicKey mismatch: got %q, want %q", pubResp.KeyID, signKey.KeyID)
		}
		if !ed25519.Verify(ed25519.PublicKey(pubResp.PublicKey), verdictMsg, verdictSig) {
			t.Fatalf("Ed25519 verdict verification failed")
		}
	}
	// core CANNOT fetch Guard public key.
	status, _ := env.sendForgedSignedRequest(serviceauth.RoleCore, "/keys/v1/guard/pubkey", "guard_pubkey.get", struct{}{})
	if status != http.StatusForbidden {
		t.Fatalf("core GetGuardPublicKey: want 403, got %d", status)
	}

	// Rotate Guard keypair -> new KeyID and distinct keypair.
	rotResp, err := env.server.RotateGuardSigningKey()
	if err != nil {
		t.Fatalf("RotateGuardSigningKey: %v", err)
	}
	if rotResp.KeyID == signKey.KeyID || bytes.Equal(rotResp.PublicKey, signKey.PublicKey) {
		t.Fatalf("rotation must produce fresh keypair")
	}

	// Append-only Audit Tip signing (core only).
	status, _ = env.sendForgedSignedRequest(serviceauth.RoleEngine, "/keys/v1/audit/sign-tip", "audit.sign_tip", rpc.SignAuditTipReq{
		ChainScope: "workspace", WorkspaceID: "ws-1", ChainSeq: 1, TipHash: "hash1",
	})
	if status != http.StatusForbidden {
		t.Fatalf("engine SignAuditTip: want 403, got %d", status)
	}

	for seq := int64(1); seq <= 3; seq++ {
		var resp rpc.SignAuditTipResp
		if err := env.core.PostJSON(ctx, "/keys/v1/audit/sign-tip", "audit.sign_tip", rpc.SignAuditTipReq{
			ChainScope:  "workspace",
			WorkspaceID: "ws-audit-1",
			ChainSeq:    seq,
			TipHash:     fmt.Sprintf("sha256:tip-%d", seq),
		}, &resp); err != nil {
			t.Fatalf("SignAuditTip seq=%d: %v", seq, err)
		}
		if len(resp.Signature) != ed25519.SignatureSize {
			t.Fatalf("invalid signature size: %d", len(resp.Signature))
		}
	}

	// Read and verify all 3 appended lines in the 0644 audit tip file.
	tipFile := filepath.Join(env.server.AuditTipDir(), "workspace_ws-audit-1.tips.jsonl")
	info, err := os.Stat(tipFile)
	if err != nil {
		t.Fatalf("stat tipFile: %v", err)
	}
	if info.Mode().Perm() != 0o644 {
		t.Fatalf("tip file mode = %04o, want 0644", info.Mode().Perm())
	}
	_, auditPub, err := env.server.AuditTipPublicKey()
	if err != nil {
		t.Fatalf("AuditTipPublicKey: %v", err)
	}
	f, err := os.Open(tipFile)
	if err != nil {
		t.Fatalf("open tipFile: %v", err)
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	lines := 0
	for scanner.Scan() {
		lines++
		var rec keystore.AuditTipRecord
		if err := json.Unmarshal(scanner.Bytes(), &rec); err != nil {
			t.Fatalf("unmarshal tip line %d: %v", lines, err)
		}
		if rec.ChainSeq != int64(lines) {
			t.Fatalf("line %d seq=%d", lines, rec.ChainSeq)
		}
		if !keystore.VerifyAuditTipSignature(auditPub, rec) {
			t.Fatalf("line %d Ed25519 signature verification failed", lines)
		}
	}
	if lines != 3 {
		t.Fatalf("expected 3 append-only audit tip lines, got %d", lines)
	}
}

// TestBatchUnwrap1000AndBatchHMAC verifies OD-167 batched RPCs (1,000-item BatchUnwrapDEK,
// BatchHMAC, HMAC ACL enforcement, and /healthz).
func TestBatchUnwrap1000AndBatchHMAC(t *testing.T) {
	env := startTestEnv(t, nil)
	ctx := context.Background()
	ws1 := "ws-batch-001"
	ws2 := "ws-batch-002"

	for _, ws := range []string{ws1, ws2} {
		if err := env.core.PostJSON(ctx, "/keys/v1/workspace/create", "workspace_keys.create", rpc.ScopeKeyReq{ScopeID: ws}, &rpc.ScopeKeyResp{}); err != nil {
			t.Fatalf("CreateWorkspaceKeys(%s): %v", ws, err)
		}
	}

	// Verify /healthz endpoint.
	rawClient := &http.Client{Transport: env.rt}
	hzResp, err := rawClient.Get("http://keys.local/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	_ = hzResp.Body.Close()
	if hzResp.StatusCode != http.StatusOK {
		t.Fatalf("/healthz want 200, got %d", hzResp.StatusCode)
	}

	// Wrap 1,000 DEKs and unwrap all 1,000 in a single BatchUnwrapDEK call over UDS.
	const n = 1000
	origDEKs := make([][]byte, n)
	batchItems := make([]rpc.UnwrapDEKReq, n)
	for i := 0; i < n; i++ {
		dek := mustRandDEK(t)
		origDEKs[i] = dek
		recID := fmt.Sprintf("msg-%04d", i)
		var wResp rpc.WrapDEKResp
		if err := env.core.PostJSON(ctx, "/keys/v1/dek/wrap", "dek.wrap", rpc.WrapDEKReq{
			Scope:        rpc.KeyScopeWorkspace,
			ScopeID:      ws1,
			Table:        "app.message",
			RecordID:     recID,
			PlaintextDEK: dek,
		}, &wResp); err != nil {
			t.Fatalf("WrapDEK[%d]: %v", i, err)
		}
		batchItems[i] = rpc.UnwrapDEKReq{
			Scope:      rpc.KeyScopeWorkspace,
			ScopeID:    ws1,
			Table:      "app.message",
			RecordID:   recID,
			WrappedDEK: wResp.WrappedDEK,
			KeyVersion: wResp.KeyVersion,
		}
	}

	start := time.Now()
	var batchResp rpc.BatchUnwrapDEKResp
	if err := env.core.PostJSON(ctx, "/keys/v1/dek/batch-unwrap", "dek.batch_unwrap", rpc.BatchUnwrapDEKReq{Items: batchItems}, &batchResp); err != nil {
		t.Fatalf("BatchUnwrapDEK(1000): %v", err)
	}
	elapsed := time.Since(start)
	t.Logf("SP-01 HTTP-RPC BatchUnwrapDEK(1000 items) latency: %v", elapsed)

	if len(batchResp.Items) != n {
		t.Fatalf("got %d unwrapped items, want %d", len(batchResp.Items), n)
	}
	for i := 0; i < n; i++ {
		if !bytes.Equal(batchResp.Items[i].PlaintextDEK, origDEKs[i]) {
			t.Fatalf("item[%d] DEK mismatch", i)
		}
	}

	// BatchHMAC (engine lookup + guard fingerprint + core pseudonym/install lookup).
	var engBatch rpc.BatchHMACResp
	if err := env.engine.PostJSON(ctx, "/keys/v1/hmac/batch", "hmac.batch", rpc.BatchHMACReq{
		Items: []rpc.ComputeHMACReq{
			{Scope: rpc.KeyScopeLookup, ScopeID: ws1, Purpose: "idempotency", Input: []byte("args-1")},
			{Scope: rpc.KeyScopeLookup, ScopeID: ws1, Purpose: "recipient", Input: []byte("bob@example.com")},
			{Scope: rpc.KeyScopeLookup, ScopeID: ws1, Purpose: "site_grant", Input: []byte("api.github.com")},
		},
	}, &engBatch); err != nil {
		t.Fatalf("engine BatchHMAC: %v", err)
	}
	if len(engBatch.Items) != 3 {
		t.Fatalf("want 3 HMAC digests, got %d", len(engBatch.Items))
	}

	// Same input in different workspace produces different HMAC digest (tenant isolation).
	var ws2HMAC rpc.ComputeHMACResp
	if err := env.engine.PostJSON(ctx, "/keys/v1/hmac/compute", "hmac.compute", rpc.ComputeHMACReq{
		Scope: rpc.KeyScopeLookup, ScopeID: ws2, Purpose: "recipient", Input: []byte("bob@example.com"),
	}, &ws2HMAC); err != nil {
		t.Fatalf("ws2 ComputeHMAC: %v", err)
	}
	if bytes.Equal(engBatch.Items[1].Digest, ws2HMAC.Digest) {
		t.Fatalf("different workspaces must not share lookup HMAC key")
	}

	// HMAC role ACL checks:
	// - guard CAN compute fingerprint HMAC; engine and core CANNOT
	// - core CAN compute pseudonym HMAC; engine and guard CANNOT
	var fpResp rpc.ComputeHMACResp
	if err := env.guard.PostJSON(ctx, "/keys/v1/hmac/compute", "hmac.compute", rpc.ComputeHMACReq{
		Scope: rpc.KeyScopeFingerprint, ScopeID: ws1, Purpose: "secret_fp", Input: []byte("candidate"),
	}, &fpResp); err != nil {
		t.Fatalf("guard ComputeHMAC(fingerprint): %v", err)
	}
	for _, r := range []serviceauth.Role{serviceauth.RoleCore, serviceauth.RoleEngine} {
		status, _ := env.sendForgedSignedRequest(r, "/keys/v1/hmac/compute", "hmac.compute", rpc.ComputeHMACReq{
			Scope: rpc.KeyScopeFingerprint, ScopeID: ws1, Purpose: "secret_fp", Input: []byte("candidate"),
		})
		if status != http.StatusForbidden {
			t.Fatalf("role %s fingerprint HMAC: want 403, got %d", r, status)
		}
	}
	var pseudoResp rpc.ComputeHMACResp
	if err := env.core.PostJSON(ctx, "/keys/v1/hmac/compute", "hmac.compute", rpc.ComputeHMACReq{
		Scope: rpc.KeyScopePseudonym, ScopeID: ws1, Purpose: "person_ref", Input: []byte("acct-123"),
	}, &pseudoResp); err != nil {
		t.Fatalf("core ComputeHMAC(pseudonym): %v", err)
	}
	for _, r := range []serviceauth.Role{serviceauth.RoleEngine, serviceauth.RoleGuard} {
		status, _ := env.sendForgedSignedRequest(r, "/keys/v1/hmac/compute", "hmac.compute", rpc.ComputeHMACReq{
			Scope: rpc.KeyScopePseudonym, ScopeID: ws1, Purpose: "person_ref", Input: []byte("acct-123"),
		})
		if status != http.StatusForbidden {
			t.Fatalf("role %s pseudonym HMAC: want 403, got %d", r, status)
		}
	}
}

// TestWrapCountAutoRotation verifies ADR-031's per-version wrap count automatic rotation
// and multi-version backward-compatible unwrapping.
func TestWrapCountAutoRotation(t *testing.T) {
	env := startTestEnv(t, func(cfg *keys.Config) {
		cfg.MaxWrapsPerVersion = 3
	})
	ctx := context.Background()
	wsID := "ws-rotate-001"

	if err := env.core.PostJSON(ctx, "/keys/v1/workspace/create", "workspace_keys.create", rpc.ScopeKeyReq{ScopeID: wsID}, &rpc.ScopeKeyResp{}); err != nil {
		t.Fatalf("CreateWorkspaceKeys: %v", err)
	}

	type wrappedItem struct {
		recID   string
		dek     []byte
		wrapped []byte
		ver     int
	}
	var items []wrappedItem
	for i := 0; i < 5; i++ {
		dek := mustRandDEK(t)
		recID := fmt.Sprintf("rot-%d", i)
		var resp rpc.WrapDEKResp
		if err := env.core.PostJSON(ctx, "/keys/v1/dek/wrap", "dek.wrap", rpc.WrapDEKReq{
			Scope: rpc.KeyScopeWorkspace, ScopeID: wsID, Table: "app.message", RecordID: recID, PlaintextDEK: dek,
		}, &resp); err != nil {
			t.Fatalf("wrap %d: %v", i, err)
		}
		items = append(items, wrappedItem{recID: recID, dek: dek, wrapped: resp.WrappedDEK, ver: resp.KeyVersion})
	}

	expectedVersions := []int{1, 1, 1, 2, 2}
	for i, want := range expectedVersions {
		if items[i].ver != want {
			t.Fatalf("wrap[%d] version = %d, want %d", i, items[i].ver, want)
		}
		var uResp rpc.UnwrapDEKResp
		if err := env.core.PostJSON(ctx, "/keys/v1/dek/unwrap", "dek.unwrap", rpc.UnwrapDEKReq{
			Scope: rpc.KeyScopeWorkspace, ScopeID: wsID, Table: "app.message", RecordID: items[i].recID, WrappedDEK: items[i].wrapped, KeyVersion: items[i].ver,
		}, &uResp); err != nil {
			t.Fatalf("unwrap[%d] (v%d): %v", i, items[i].ver, err)
		}
		if !bytes.Equal(uResp.PlaintextDEK, items[i].dek) {
			t.Fatalf("unwrap[%d] DEK mismatch", i)
		}
	}
}

// TestConcurrentAccessUnderRace hammers all 3 zones and the vault concurrently over UDS under -race.
func TestConcurrentAccessUnderRace(t *testing.T) {
	env := startTestEnv(t, nil)
	ctx := context.Background()
	wsID := "ws-race-001"

	if err := env.core.PostJSON(ctx, "/keys/v1/workspace/create", "workspace_keys.create", rpc.ScopeKeyReq{ScopeID: wsID}, &rpc.ScopeKeyResp{}); err != nil {
		t.Fatalf("CreateWorkspaceKeys: %v", err)
	}
	if err := env.core.PostJSON(ctx, "/keys/v1/secret/store", "secret.store", rpc.StoreSecretReq{
		WorkspaceID:  wsID,
		SecretID:     "sec-race-1",
		Name:         "race-secret",
		AllowedHosts: []string{"api.race.test"},
		SecretValue:  "race-secret-val",
	}, &rpc.StoreSecretResp{}); err != nil {
		t.Fatalf("StoreSecret: %v", err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 64)

	for g := 0; g < 8; g++ {
		g := g
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				dek := make([]byte, 32)
				_, _ = rand.Read(dek)
				recID := fmt.Sprintf("g%d-i%d", g, i)

				var wResp rpc.WrapDEKResp
				if err := env.core.PostJSON(ctx, "/keys/v1/dek/wrap", "dek.wrap", rpc.WrapDEKReq{
					Scope: rpc.KeyScopeWorkspace, ScopeID: wsID, Table: "app.message", RecordID: recID, PlaintextDEK: dek,
				}, &wResp); err != nil {
					errCh <- fmt.Errorf("wrap: %w", err)
					return
				}
				var uResp rpc.UnwrapDEKResp
				if err := env.core.PostJSON(ctx, "/keys/v1/dek/unwrap", "dek.unwrap", rpc.UnwrapDEKReq{
					Scope: rpc.KeyScopeWorkspace, ScopeID: wsID, Table: "app.message", RecordID: recID, WrappedDEK: wResp.WrappedDEK, KeyVersion: wResp.KeyVersion,
				}, &uResp); err != nil {
					errCh <- fmt.Errorf("unwrap: %w", err)
					return
				}
				if !bytes.Equal(uResp.PlaintextDEK, dek) {
					errCh <- errors.New("concurrent unwrap DEK mismatch")
					return
				}

				runID := fmt.Sprintf("run-g%d-i%d", g, i)
				if err := env.engine.PostJSON(ctx, "/keys/v1/run/create", "run_key.create", rpc.ScopeKeyReq{ScopeID: runID}, &rpc.ScopeKeyResp{}); err != nil {
					errCh <- fmt.Errorf("create run: %w", err)
					return
				}
				var rw rpc.WrapDEKResp
				if err := env.guard.PostJSON(ctx, "/keys/v1/dek/wrap", "dek.wrap", rpc.WrapDEKReq{
					Scope: rpc.KeyScopeRun, ScopeID: runID, Table: "guard.pseudonym_mapping", RecordID: recID, PlaintextDEK: dek,
				}, &rw); err != nil {
					errCh <- fmt.Errorf("guard wrap run: %w", err)
					return
				}
				if err := env.engine.PostJSON(ctx, "/keys/v1/run/destroy", "run_key.destroy", rpc.ScopeKeyReq{ScopeID: runID}, &rpc.ScopeKeyResp{}); err != nil {
					errCh <- fmt.Errorf("destroy run: %w", err)
					return
				}

				var rel rpc.ReleaseSecretResp
				if err := env.egress.PostJSON(ctx, "/keys/v1/secret/release", "secret.release", rpc.ReleaseSecretReq{
					WorkspaceID: wsID, SecretID: "sec-race-1", TargetHost: "api.race.test", Purpose: "egress_proxy",
				}, &rel); err != nil {
					errCh <- fmt.Errorf("release secret: %w", err)
					return
				}

				if err := env.engine.PostJSON(ctx, "/keys/v1/guard/pubkey", "guard_pubkey.get", struct{}{}, &rpc.GuardPublicKeyResp{}); err != nil {
					errCh <- fmt.Errorf("guard pubkey: %w", err)
					return
				}
				if err := env.core.PostJSON(ctx, "/keys/v1/audit/sign-tip", "audit.sign_tip", rpc.SignAuditTipReq{
					ChainScope: "workspace", WorkspaceID: wsID, ChainSeq: int64(g*100 + i), TipHash: "hash",
				}, &rpc.SignAuditTipResp{}); err != nil {
					errCh <- fmt.Errorf("sign tip: %w", err)
					return
				}
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatal(err)
	}
}

// TestUDSListenerAndPermissions verifies StartUDS creates a 0600 socket, shuts down cleanly,
// and serves full UDS RPC calls when permitted by the host OS sandbox.
func TestUDSListenerAndPermissions(t *testing.T) {
	kb, err := serviceauth.GenerateDevKeyBundle()
	if err != nil {
		t.Fatalf("GenerateDevKeyBundle: %v", err)
	}
	sockDir, err := os.MkdirTemp("", "ddk-uds-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "keys.sock")

	srv, err := keys.NewServer(keys.Config{
		Identity: kb.IdentityFor(serviceauth.RoleKeys),
		DataDir:  t.TempDir(),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if err := srv.StartUDS(sockPath); err != nil {
		_ = srv.Close()
		t.Fatalf("StartUDS: %v", err)
	}
	defer srv.Close()

	info, err := os.Stat(sockPath)
	if err != nil {
		t.Fatalf("stat socket: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("UDS socket mode = %04o, want 0600", info.Mode().Perm())
	}

	coreClient := serviceauth.NewUDSClient(kb.IdentityFor(serviceauth.RoleCore), serviceauth.RoleKeys, sockPath, 5*time.Second)
	var resp rpc.ScopeKeyResp
	err = coreClient.PostJSON(context.Background(), "/keys/v1/workspace/create", "workspace_keys.create", rpc.ScopeKeyReq{ScopeID: "ws-uds"}, &resp)
	if err != nil {
		if errors.Is(err, syscall.EPERM) || strings.Contains(err.Error(), "operation not permitted") {
			t.Logf("UDS dial skipped under restricted sandbox (socket 0600 verified): %v", err)
			return
		}
		t.Fatalf("UDS CreateWorkspaceKeys failed: %v", err)
	}
	if resp.Status != "active" {
		t.Fatalf("unexpected UDS response: %+v", resp)
	}
}

// TestDefenseInDepthDirectCalls verifies keystore & vault enforce ACLs directly even without HTTP middleware.
func TestDefenseInDepthDirectCalls(t *testing.T) {
	dir := t.TempDir()
	st, err := keystore.Open(keystore.Config{
		RootKeyPath: filepath.Join(dir, "root.key"),
		StorePath:   filepath.Join(dir, "keystore.enc"),
		AuditTipDir: filepath.Join(dir, "tips"),
	})
	if err != nil {
		t.Fatalf("keystore.Open: %v", err)
	}
	defer st.Close()

	vt, err := vault.Open(vault.Config{
		VaultPath: filepath.Join(dir, "vault.enc"),
		KeyStore:  st,
	})
	if err != nil {
		t.Fatalf("vault.Open: %v", err)
	}
	defer vt.Close()

	if _, err := st.CreateWorkspaceKeys(serviceauth.RoleCore, "ws-direct"); err != nil {
		t.Fatalf("CreateWorkspaceKeys: %v", err)
	}
	if _, err := st.CreateRunKey(serviceauth.RoleEngine, "run-direct"); err != nil {
		t.Fatalf("CreateRunKey: %v", err)
	}

	dek := mustRandDEK(t)
	wrapped, err := st.WrapDEK(serviceauth.RoleGuard, rpc.WrapDEKReq{
		Scope: rpc.KeyScopeRun, ScopeID: "run-direct", Table: "guard.pseudonym_mapping", RecordID: "r1", PlaintextDEK: dek,
	})
	if err != nil {
		t.Fatalf("guard WrapDEK: %v", err)
	}
	if _, err := st.UnwrapDEK(serviceauth.RoleEngine, rpc.UnwrapDEKReq{
		Scope: rpc.KeyScopeRun, ScopeID: "run-direct", Table: "guard.pseudonym_mapping", RecordID: "r1", WrappedDEK: wrapped.WrappedDEK, KeyVersion: wrapped.KeyVersion,
	}); !errors.Is(err, keystore.ErrRunKeyForbidden) {
		t.Fatalf("direct engine UnwrapDEK(Run): want ErrRunKeyForbidden, got %v", err)
	}

	if _, err := vt.StoreSecret(serviceauth.RoleCore, rpc.StoreSecretReq{
		WorkspaceID: "ws-direct", SecretID: "s1", Name: "k1", AllowedHosts: []string{"api.test.local"}, SecretValue: "top-secret",
	}); err != nil {
		t.Fatalf("StoreSecret: %v", err)
	}
	for _, caller := range []serviceauth.Role{serviceauth.RoleCore, serviceauth.RoleEngine, serviceauth.RoleGuard, serviceauth.RoleSandboxd} {
		if _, err := vt.ReleaseSecret(context.Background(), caller, rpc.ReleaseSecretReq{
			WorkspaceID: "ws-direct", SecretID: "s1", TargetHost: "api.test.local", Purpose: "egress_proxy",
		}); !errors.Is(err, vault.ErrSecretReleaseDenied) {
			t.Fatalf("direct %s ReleaseSecret: want ErrSecretReleaseDenied, got %v", caller, err)
		}
	}
}

// TestPlatformAuditInstallScopeAndPseudonymHMAC verifies P0-1 (ADR-031 / OD-168):
// - core can wrap/unwrap audit.audit_event DEKs under KeyScopeInstall (for platform-scoped audit chain entries)
// - non-core roles are still denied audit.audit_event under KeyScopeInstall
// - core can compute KeyScopePseudonym HMAC for scopeID "platform", "install", and "" using InstallPseudonym
// - non-core roles are still denied KeyScopePseudonym HMAC for "platform"
func TestPlatformAuditInstallScopeAndPseudonymHMAC(t *testing.T) {
	env := startTestEnv(t, nil)
	ctx := context.Background()

	// 1. Core wraps and unwraps audit.audit_event DEK under KeyScopeInstall (with "", "install", "platform").
	for _, scopeID := range []string{"", "install", "platform"} {
		dek := mustRandDEK(t)
		recID := "audit-evt-" + scopeID
		if scopeID == "" {
			recID = "audit-evt-empty"
		}
		var wResp rpc.WrapDEKResp
		if err := env.core.PostJSON(ctx, "/keys/v1/dek/wrap", "dek.wrap", rpc.WrapDEKReq{
			Scope:        rpc.KeyScopeInstall,
			ScopeID:      scopeID,
			Table:        "audit.audit_event",
			RecordID:     recID,
			PlaintextDEK: dek,
		}, &wResp); err != nil {
			t.Fatalf("core WrapDEK(KeyScopeInstall, scopeID=%q, audit.audit_event) failed: %v", scopeID, err)
		}
		if len(wResp.WrappedDEK) == 0 || bytes.Equal(wResp.WrappedDEK, dek) {
			t.Fatalf("wrapped DEK for scopeID=%q must be encrypted", scopeID)
		}

		var uResp rpc.UnwrapDEKResp
		if err := env.core.PostJSON(ctx, "/keys/v1/dek/unwrap", "dek.unwrap", rpc.UnwrapDEKReq{
			Scope:      rpc.KeyScopeInstall,
			ScopeID:    scopeID,
			Table:      "audit.audit_event",
			RecordID:   recID,
			WrappedDEK: wResp.WrappedDEK,
			KeyVersion: wResp.KeyVersion,
		}, &uResp); err != nil {
			t.Fatalf("core UnwrapDEK(KeyScopeInstall, scopeID=%q, audit.audit_event) failed: %v", scopeID, err)
		}
		if !bytes.Equal(uResp.PlaintextDEK, dek) {
			t.Fatalf("unwrapped DEK mismatch for scopeID=%q", scopeID)
		}
	}

	// Non-core roles MUST still be denied audit.audit_event under KeyScopeInstall.
	for _, role := range []serviceauth.Role{serviceauth.RoleEngine, serviceauth.RoleGuard, serviceauth.RoleEgress, serviceauth.RoleSandboxd} {
		status, body := env.sendForgedSignedRequest(role, "/keys/v1/dek/wrap", "dek.wrap", rpc.WrapDEKReq{
			Scope:        rpc.KeyScopeInstall,
			ScopeID:      "",
			Table:        "audit.audit_event",
			RecordID:     "audit-forged",
			PlaintextDEK: mustRandDEK(t),
		})
		if status != http.StatusForbidden {
			t.Fatalf("role %s WrapDEK(KeyScopeInstall, audit.audit_event): want 403, got %d (%s)", role, status, body)
		}
	}

	// 2. Core computes KeyScopePseudonym HMAC for "platform", "install", and "" -> all resolve to InstallPseudonym.
	var platResp, instResp, emptyResp rpc.ComputeHMACResp
	input := []byte("acct-platform-audit-subject-001")
	purpose := "audit.person_pseudonym"

	if err := env.core.PostJSON(ctx, "/keys/v1/hmac/compute", "hmac.compute", rpc.ComputeHMACReq{
		Scope:   rpc.KeyScopePseudonym,
		ScopeID: "platform",
		Purpose: purpose,
		Input:   input,
	}, &platResp); err != nil {
		t.Fatalf("core ComputeHMAC(KeyScopePseudonym, scopeID=platform) failed: %v", err)
	}
	if err := env.core.PostJSON(ctx, "/keys/v1/hmac/compute", "hmac.compute", rpc.ComputeHMACReq{
		Scope:   rpc.KeyScopePseudonym,
		ScopeID: "install",
		Purpose: purpose,
		Input:   input,
	}, &instResp); err != nil {
		t.Fatalf("core ComputeHMAC(KeyScopePseudonym, scopeID=install) failed: %v", err)
	}
	if err := env.core.PostJSON(ctx, "/keys/v1/hmac/compute", "hmac.compute", rpc.ComputeHMACReq{
		Scope:   rpc.KeyScopePseudonym,
		ScopeID: "",
		Purpose: purpose,
		Input:   input,
	}, &emptyResp); err != nil {
		t.Fatalf("core ComputeHMAC(KeyScopePseudonym, scopeID='') failed: %v", err)
	}

	if len(platResp.Digest) != 32 {
		t.Fatalf("expected 32-byte HMAC digest, got %d", len(platResp.Digest))
	}
	if !bytes.Equal(platResp.Digest, instResp.Digest) || !bytes.Equal(platResp.Digest, emptyResp.Digest) {
		t.Fatalf("expected platform, install, and empty pseudonym scopes to share InstallPseudonym key")
	}

	// Non-core roles MUST still be denied KeyScopePseudonym for "platform".
	for _, role := range []serviceauth.Role{serviceauth.RoleEngine, serviceauth.RoleGuard, serviceauth.RoleEgress, serviceauth.RoleSandboxd} {
		status, body := env.sendForgedSignedRequest(role, "/keys/v1/hmac/compute", "hmac.compute", rpc.ComputeHMACReq{
			Scope:   rpc.KeyScopePseudonym,
			ScopeID: "platform",
			Purpose: purpose,
			Input:   input,
		})
		if status != http.StatusForbidden {
			t.Fatalf("role %s ComputeHMAC(KeyScopePseudonym, platform): want 403, got %d (%s)", role, status, body)
		}
	}
}

// --- Spike SP-01 / SP-04 / SP-09 Latency Benchmarks ---

func BenchmarkBatchUnwrapDEK_1000_HTTP(b *testing.B) {
	env := startTestEnv(b, nil)
	ctx := context.Background()
	wsID := "ws-bench-1000"

	if err := env.core.PostJSON(ctx, "/keys/v1/workspace/create", "workspace_keys.create", rpc.ScopeKeyReq{ScopeID: wsID}, &rpc.ScopeKeyResp{}); err != nil {
		b.Fatalf("CreateWorkspaceKeys: %v", err)
	}

	const batchN = 1000
	items := make([]rpc.UnwrapDEKReq, batchN)
	for i := 0; i < batchN; i++ {
		dek := mustRandDEK(b)
		recID := fmt.Sprintf("rec-%04d", i)
		var wResp rpc.WrapDEKResp
		if err := env.core.PostJSON(ctx, "/keys/v1/dek/wrap", "dek.wrap", rpc.WrapDEKReq{
			Scope: rpc.KeyScopeWorkspace, ScopeID: wsID, Table: "app.message", RecordID: recID, PlaintextDEK: dek,
		}, &wResp); err != nil {
			b.Fatalf("WrapDEK[%d]: %v", i, err)
		}
		items[i] = rpc.UnwrapDEKReq{
			Scope:      rpc.KeyScopeWorkspace,
			ScopeID:    wsID,
			Table:      "app.message",
			RecordID:   recID,
			WrappedDEK: wResp.WrappedDEK,
			KeyVersion: wResp.KeyVersion,
		}
	}
	req := rpc.BatchUnwrapDEKReq{Items: items}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var resp rpc.BatchUnwrapDEKResp
		if err := env.core.PostJSON(ctx, "/keys/v1/dek/batch-unwrap", "dek.batch_unwrap", req, &resp); err != nil {
			b.Fatalf("BatchUnwrapDEK: %v", err)
		}
		if len(resp.Items) != batchN {
			b.Fatalf("got %d items, want %d", len(resp.Items), batchN)
		}
	}
}

func BenchmarkBatchUnwrapDEK_1000_InProcess(b *testing.B) {
	dir := b.TempDir()
	st, err := keystore.Open(keystore.Config{
		RootKeyPath: filepath.Join(dir, "root.key"),
		StorePath:   filepath.Join(dir, "keystore.enc"),
		AuditTipDir: filepath.Join(dir, "tips"),
	})
	if err != nil {
		b.Fatalf("keystore.Open: %v", err)
	}
	defer st.Close()

	wsID := "ws-bench-inproc"
	if _, err := st.CreateWorkspaceKeys(serviceauth.RoleCore, wsID); err != nil {
		b.Fatalf("CreateWorkspaceKeys: %v", err)
	}

	const batchN = 1000
	items := make([]rpc.UnwrapDEKReq, batchN)
	for i := 0; i < batchN; i++ {
		dek := mustRandDEK(b)
		recID := fmt.Sprintf("rec-%04d", i)
		wResp, err := st.WrapDEK(serviceauth.RoleCore, rpc.WrapDEKReq{
			Scope: rpc.KeyScopeWorkspace, ScopeID: wsID, Table: "app.message", RecordID: recID, PlaintextDEK: dek,
		})
		if err != nil {
			b.Fatalf("WrapDEK[%d]: %v", i, err)
		}
		items[i] = rpc.UnwrapDEKReq{
			Scope:      rpc.KeyScopeWorkspace,
			ScopeID:    wsID,
			Table:      "app.message",
			RecordID:   recID,
			WrappedDEK: wResp.WrappedDEK,
			KeyVersion: wResp.KeyVersion,
		}
	}
	req := rpc.BatchUnwrapDEKReq{Items: items}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, err := st.BatchUnwrapDEK(serviceauth.RoleCore, req)
		if err != nil {
			b.Fatalf("BatchUnwrapDEK: %v", err)
		}
		if len(resp.Items) != batchN {
			b.Fatalf("got %d items, want %d", len(resp.Items), batchN)
		}
	}
}

func BenchmarkBatchHMAC_3_HTTP(b *testing.B) {
	env := startTestEnv(b, nil)
	ctx := context.Background()
	wsID := "ws-bench-hmac3"

	if err := env.core.PostJSON(ctx, "/keys/v1/workspace/create", "workspace_keys.create", rpc.ScopeKeyReq{ScopeID: wsID}, &rpc.ScopeKeyResp{}); err != nil {
		b.Fatalf("CreateWorkspaceKeys: %v", err)
	}

	// Mirrors M-02 SP-01 Action batch: E-59 idempotency + E-63 recipient + E-66 site_grant.
	req := rpc.BatchHMACReq{
		Items: []rpc.ComputeHMACReq{
			{Scope: rpc.KeyScopeLookup, ScopeID: wsID, Purpose: "idempotency", Input: []byte(`{"tool":"send_email","to":"alice@example.com"}`)},
			{Scope: rpc.KeyScopeLookup, ScopeID: wsID, Purpose: "approved_recipient", Input: []byte("alice@example.com")},
			{Scope: rpc.KeyScopeLookup, ScopeID: wsID, Purpose: "site_grant", Input: []byte("api.gmail.com")},
		},
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var resp rpc.BatchHMACResp
		if err := env.engine.PostJSON(ctx, "/keys/v1/hmac/batch", "hmac.batch", req, &resp); err != nil {
			b.Fatalf("BatchHMAC: %v", err)
		}
		if len(resp.Items) != 3 {
			b.Fatalf("got %d items, want 3", len(resp.Items))
		}
	}
}

func BenchmarkBatchHMAC_128_HTTP(b *testing.B) {
	env := startTestEnv(b, nil)
	ctx := context.Background()
	wsID := "ws-bench-hmac128"

	if err := env.core.PostJSON(ctx, "/keys/v1/workspace/create", "workspace_keys.create", rpc.ScopeKeyReq{ScopeID: wsID}, &rpc.ScopeKeyResp{}); err != nil {
		b.Fatalf("CreateWorkspaceKeys: %v", err)
	}

	items := make([]rpc.ComputeHMACReq, 128)
	for i := range items {
		items[i] = rpc.ComputeHMACReq{
			Scope:   rpc.KeyScopeLookup,
			ScopeID: wsID,
			Purpose: "lookup",
			Input:   []byte(fmt.Sprintf("user-%03d@example.com", i)),
		}
	}
	req := rpc.BatchHMACReq{Items: items}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var resp rpc.BatchHMACResp
		if err := env.engine.PostJSON(ctx, "/keys/v1/hmac/batch", "hmac.batch", req, &resp); err != nil {
			b.Fatalf("BatchHMAC: %v", err)
		}
		if len(resp.Items) != 128 {
			b.Fatalf("got %d items, want 128", len(resp.Items))
		}
	}
}

func BenchmarkWrapAndUnwrapDEK_HTTP(b *testing.B) {
	env := startTestEnv(b, nil)
	ctx := context.Background()
	wsID := "ws-bench-single"
	if err := env.core.PostJSON(ctx, "/keys/v1/workspace/create", "workspace_keys.create", rpc.ScopeKeyReq{ScopeID: wsID}, &rpc.ScopeKeyResp{}); err != nil {
		b.Fatalf("CreateWorkspaceKeys: %v", err)
	}
	dek := mustRandDEK(b)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		var wResp rpc.WrapDEKResp
		if err := env.core.PostJSON(ctx, "/keys/v1/dek/wrap", "dek.wrap", rpc.WrapDEKReq{
			Scope: rpc.KeyScopeWorkspace, ScopeID: wsID, Table: "app.message", RecordID: "rec-single", PlaintextDEK: dek,
		}, &wResp); err != nil {
			b.Fatalf("WrapDEK: %v", err)
		}
		var uResp rpc.UnwrapDEKResp
		if err := env.core.PostJSON(ctx, "/keys/v1/dek/unwrap", "dek.unwrap", rpc.UnwrapDEKReq{
			Scope: rpc.KeyScopeWorkspace, ScopeID: wsID, Table: "app.message", RecordID: "rec-single", WrappedDEK: wResp.WrappedDEK, KeyVersion: wResp.KeyVersion,
		}, &uResp); err != nil {
			b.Fatalf("UnwrapDEK: %v", err)
		}
	}
}

func TestGetAuditPublicKeyAndPlatformModelSecretRelease(t *testing.T) {
	env := startTestEnv(t, nil)
	ctx := context.Background()

	// 1. F-815: core fetches audit tip Ed25519 public key; non-core roles are rejected (F-828).
	var pubResp rpc.AuditPublicKeyResp
	if err := env.core.PostJSON(ctx, "/keys/v1/audit/pubkey", "audit_pubkey.get", map[string]any{}, &pubResp); err != nil {
		t.Fatalf("core GetAuditPublicKey failed: %v", err)
	}
	if pubResp.KeyID == "" || len(pubResp.PublicKey) != ed25519.PublicKeySize {
		t.Fatalf("unexpected audit pubkey response: %+v", pubResp)
	}
	var deniedResp rpc.AuditPublicKeyResp
	if err := env.engine.PostJSON(ctx, "/keys/v1/audit/pubkey", "audit_pubkey.get", map[string]any{}, &deniedResp); err == nil {
		t.Fatal("expected engine GetAuditPublicKey to be denied by F-828")
	}

	// 2. F-814/F-812: Platform model provider secret (WorkspaceID="") can be released to egress
	//    for a workspace's model_caller request, while workspace-scoped secrets remain isolated.
	if err := env.core.PostJSON(ctx, "/keys/v1/workspace/create", "workspace_keys.create", rpc.ScopeKeyReq{ScopeID: "ws-a"}, &rpc.ScopeKeyResp{}); err != nil {
		t.Fatalf("create ws-a keys: %v", err)
	}
	if err := env.core.PostJSON(ctx, "/keys/v1/workspace/create", "workspace_keys.create", rpc.ScopeKeyReq{ScopeID: "ws-b"}, &rpc.ScopeKeyResp{}); err != nil {
		t.Fatalf("create ws-b keys: %v", err)
	}
	var storePlat rpc.StoreSecretResp
	if err := env.core.PostJSON(ctx, "/keys/v1/secret/store", "secret.store", rpc.StoreSecretReq{
		SecretID:           "sec-plat-openai",
		Name:               "platform openai",
		IsPlatformProvider: true,
		AllowedHosts:       []string{"api.openai.com"},
		SecretValue:        "sk-plat-secret-value-12345",
	}, &storePlat); err != nil {
		t.Fatalf("store platform provider secret: %v", err)
	}
	var relPlat rpc.ReleaseSecretResp
	if err := env.egress.PostJSON(ctx, "/keys/v1/secret/release", "secret.release", rpc.ReleaseSecretReq{
		WorkspaceID: "ws-a",
		SecretID:    "sec-plat-openai",
		TargetHost:  "api.openai.com",
		Purpose:     "model_caller",
	}, &relPlat); err != nil {
		t.Fatalf("release platform secret for ws-a model_caller failed: %v", err)
	}
	if relPlat.SecretValue != "sk-plat-secret-value-12345" {
		t.Fatalf("unexpected platform secret value: %q", relPlat.SecretValue)
	}

	// Non-model_caller purpose must NOT fall back to platform secrets.
	if err := env.egress.PostJSON(ctx, "/keys/v1/secret/release", "secret.release", rpc.ReleaseSecretReq{
		WorkspaceID: "ws-a",
		SecretID:    "sec-plat-openai",
		TargetHost:  "api.openai.com",
		Purpose:     "egress_proxy",
	}, &relPlat); err == nil {
		t.Fatal("expected egress_proxy release of platform provider secret with workspace_id to be denied")
	}

	// Workspace-scoped secret in ws-a MUST NEVER release to ws-b even for model_caller!
	if err := env.core.PostJSON(ctx, "/keys/v1/secret/store", "secret.store", rpc.StoreSecretReq{
		WorkspaceID:  "ws-a",
		SecretID:     "sec-wsa-only",
		Name:         "ws-a openai",
		AllowedHosts: []string{"api.openai.com"},
		SecretValue:  "sk-wsa-only-secret-99999",
	}, &rpc.StoreSecretResp{}); err != nil {
		t.Fatalf("store ws-a secret: %v", err)
	}
	if err := env.egress.PostJSON(ctx, "/keys/v1/secret/release", "secret.release", rpc.ReleaseSecretReq{
		WorkspaceID: "ws-b",
		SecretID:    "sec-wsa-only",
		TargetHost:  "api.openai.com",
		Purpose:     "model_caller",
	}, &rpc.ReleaseSecretResp{}); err == nil {
		t.Fatal("cross-workspace secret release MUST be denied!")
	}
}
