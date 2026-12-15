// SPDX-License-Identifier: AGPL-3.0-only
package keys_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	keyscore "github.com/0xmhha/duckduck/internal/contracts/keysclient/core"
	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/roles/keys/internal/keystore"
)

func TestPRBKeyRotateRewrapMasterRootAndBackupRetention(t *testing.T) {
	ctx := context.Background()
	env := startTestEnv(t, nil)
	coreKC := keyscore.New(env.core)

	wsA := "11111111-1111-4111-8111-111111111111"
	wsB := "22222222-2222-4222-8222-222222222222"

	if _, err := coreKC.CreateWorkspaceKeys(ctx, wsA); err != nil {
		t.Fatalf("CreateWorkspaceKeys wsA: %v", err)
	}
	if _, err := coreKC.CreateWorkspaceKeys(ctx, wsB); err != nil {
		t.Fatalf("CreateWorkspaceKeys wsB: %v", err)
	}

	// Wrap a 32-byte DEK under wsA v1.
	origDEK := make([]byte, 32)
	if _, err := rand.Read(origDEK); err != nil {
		t.Fatalf("rand: %v", err)
	}
	wrapV1, err := coreKC.WrapDEK(ctx, rpc.WrapDEKReq{
		Scope:        rpc.KeyScopeWorkspace,
		ScopeID:      wsA,
		Table:        "app.agent",
		RecordID:     "rec-1",
		PlaintextDEK: origDEK,
	})
	if err != nil {
		t.Fatalf("WrapDEK v1: %v", err)
	}
	if wrapV1.KeyVersion != 1 {
		t.Fatalf("expected key version 1, got %d", wrapV1.KeyVersion)
	}

	// Rotate wsA keys to v2 (F-810 AC-810-4).
	rotResp, err := coreKC.RotateKey(ctx, rpc.RotateKeyReq{
		Scope:   rpc.KeyScopeWorkspace,
		ScopeID: wsA,
		Purpose: "all",
	})
	if err != nil {
		t.Fatalf("RotateKey wsA: %v", err)
	}
	if rotResp.PreviousVersion != 1 || rotResp.KeyVersion != 2 {
		t.Fatalf("expected rotation 1 -> 2, got %+v", rotResp)
	}

	// Old v1 ciphertext MUST remain readable after rotation (TC-810-4).
	unwrappedV1, err := coreKC.UnwrapDEK(ctx, rpc.UnwrapDEKReq{
		Scope:      rpc.KeyScopeWorkspace,
		ScopeID:    wsA,
		Table:      "app.agent",
		RecordID:   "rec-1",
		WrappedDEK: wrapV1.WrappedDEK,
		KeyVersion: 1,
	})
	if err != nil || !bytes.Equal(unwrappedV1.PlaintextDEK, origDEK) {
		t.Fatalf("old v1 DEK failed unwrap after rotation: err=%v", err)
	}

	// Rewrap v1 DEK -> v2 inside keys without exposing plaintext DEK.
	rewrapResp, err := coreKC.RewrapDEK(ctx, rpc.RewrapDEKReq{
		Scope:      rpc.KeyScopeWorkspace,
		ScopeID:    wsA,
		Table:      "app.agent",
		RecordID:   "rec-1",
		WrappedDEK: wrapV1.WrappedDEK,
		KeyVersion: 1,
	})
	if err != nil {
		t.Fatalf("RewrapDEK: %v", err)
	}
	if rewrapResp.KeyVersion != 2 || bytes.Equal(rewrapResp.WrappedDEK, wrapV1.WrappedDEK) {
		t.Fatalf("expected rewrapped v2 ciphertext distinct from v1, got %+v", rewrapResp)
	}

	// Rewrapped v2 DEK unwraps cleanly to the exact original DEK.
	unwrappedV2, err := coreKC.UnwrapDEK(ctx, rpc.UnwrapDEKReq{
		Scope:      rpc.KeyScopeWorkspace,
		ScopeID:    wsA,
		Table:      "app.agent",
		RecordID:   "rec-1",
		WrappedDEK: rewrapResp.WrappedDEK,
		KeyVersion: 2,
	})
	if err != nil || !bytes.Equal(unwrappedV2.PlaintextDEK, origDEK) {
		t.Fatalf("rewrapped v2 DEK unwrap failed: err=%v", err)
	}

	// Cross-workspace unwrap MUST fail AAD/key verification!
	if _, err := coreKC.UnwrapDEK(ctx, rpc.UnwrapDEKReq{
		Scope:      rpc.KeyScopeWorkspace,
		ScopeID:    wsB,
		Table:      "app.agent",
		RecordID:   "rec-1",
		WrappedDEK: rewrapResp.WrappedDEK,
		KeyVersion: 1,
	}); err == nil {
		t.Fatalf("expected cross-workspace DEK unwrap to fail")
	}

	// Master root key atomic rotation (AC-810-7): rotate master_root, restart keys server,
	// and verify wsA v2 DEK still unwraps identically!
	rootRot, err := coreKC.RotateKey(ctx, rpc.RotateKeyReq{
		Scope:   rpc.KeyScopeInstall,
		Purpose: "master_root",
	})
	if err != nil {
		t.Fatalf("RotateKey master_root: %v", err)
	}
	if rootRot.KeyVersion <= rootRot.PreviousVersion {
		t.Fatalf("expected master_root version bump, got %+v", rootRot)
	}

	// Restart keys server from the same dataDir to prove atomic re-encryption persisted!
	_ = env.server.Close()
	env.startServer(nil)
	coreKC = keyscore.New(env.core)

	afterRestart, err := coreKC.UnwrapDEK(ctx, rpc.UnwrapDEKReq{
		Scope:      rpc.KeyScopeWorkspace,
		ScopeID:    wsA,
		Table:      "app.agent",
		RecordID:   "rec-1",
		WrappedDEK: rewrapResp.WrappedDEK,
		KeyVersion: 2,
	})
	if err != nil || !bytes.Equal(afterRestart.PlaintextDEK, origDEK) {
		t.Fatalf("DEK unwrap failed after master_root rotation + restart: err=%v", err)
	}

	// Destroy wsA keys -> wsA permanently unreadable, wsB unaffected (AC-810-3).
	dekB := make([]byte, 32)
	_, _ = rand.Read(dekB)
	wrapB, err := coreKC.WrapDEK(ctx, rpc.WrapDEKReq{
		Scope:        rpc.KeyScopeWorkspace,
		ScopeID:      wsB,
		Table:        "app.agent",
		RecordID:     "rec-b",
		PlaintextDEK: dekB,
	})
	if err != nil {
		t.Fatalf("WrapDEK wsB: %v", err)
	}
	if _, err := coreKC.DestroyWorkspaceKeys(ctx, wsA); err != nil {
		t.Fatalf("DestroyWorkspaceKeys wsA: %v", err)
	}
	if _, err := coreKC.UnwrapDEK(ctx, rpc.UnwrapDEKReq{
		Scope:      rpc.KeyScopeWorkspace,
		ScopeID:    wsA,
		Table:      "app.agent",
		RecordID:   "rec-1",
		WrappedDEK: rewrapResp.WrappedDEK,
		KeyVersion: 2,
	}); err == nil {
		t.Fatalf("expected crypto-shredded wsA DEK unwrap to fail")
	}
	unwrappedB, err := coreKC.UnwrapDEK(ctx, rpc.UnwrapDEKReq{
		Scope:      rpc.KeyScopeWorkspace,
		ScopeID:    wsB,
		Table:      "app.agent",
		RecordID:   "rec-b",
		WrappedDEK: wrapB.WrappedDEK,
		KeyVersion: wrapB.KeyVersion,
	})
	if err != nil || !bytes.Equal(unwrappedB.PlaintextDEK, dekB) {
		t.Fatalf("wsB DEK must remain unaffected when wsA is destroyed: err=%v", err)
	}

	// OD-127 / AC-810-9: Key backup retention validation (keyBackupDays <= dataBackupDays).
	if err := keystore.ValidateKeyBackupRetention(30, 30); err != nil {
		t.Fatalf("30d key backup <= 30d data backup should be accepted: %v", err)
	}
	if err := keystore.ValidateKeyBackupRetention(31, 30); err == nil {
		t.Fatalf("31d key backup > 30d data backup MUST be rejected (OD-127 / AC-810-9)")
	}
}

func TestPRBKeyRotateRollbackOnPersistError(t *testing.T) {
	dir := t.TempDir()
	st, err := keystore.Open(keystore.Config{
		RootKeyPath: filepath.Join(dir, "root.key"),
		StorePath:   filepath.Join(dir, "keystore.enc"),
	})
	if err != nil {
		t.Fatalf("keystore.Open: %v", err)
	}
	wsID := "33333333-3333-4333-8333-333333333333"
	if _, err := st.CreateWorkspaceKeys(serviceauth.RoleCore, wsID); err != nil {
		t.Fatalf("CreateWorkspaceKeys: %v", err)
	}

	// Make keystore dir read-only so persistLocked fails on atomic write/rename (TC-810-5).
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("chmod 0500: %v", err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }()

	if _, err := st.RotateKey(serviceauth.RoleCore, rpc.RotateKeyReq{
		Scope:   rpc.KeyScopeWorkspace,
		ScopeID: wsID,
		Purpose: "all",
	}); err == nil {
		if os.Geteuid() == 0 {
			t.Skip("running as root bypasses chmod 0500 write denial")
		}
		t.Fatalf("expected RotateKey to fail when directory is read-only")
	}

	// Restore dir perms and verify version stayed rolled back at v1!
	_ = os.Chmod(dir, 0o700)
	dek := make([]byte, 32)
	_, _ = rand.Read(dek)
	wrapResp, err := st.WrapDEK(serviceauth.RoleCore, rpc.WrapDEKReq{
		Scope:        rpc.KeyScopeWorkspace,
		ScopeID:      wsID,
		Table:        "app.agent",
		RecordID:     "r1",
		PlaintextDEK: dek,
	})
	if err != nil {
		t.Fatalf("WrapDEK after failed rotation: %v", err)
	}
	if wrapResp.KeyVersion != 1 {
		t.Fatalf("expected rolled-back key version 1 after persist failure, got %d (dir=%s)", wrapResp.KeyVersion, filepath.Base(dir))
	}
}
