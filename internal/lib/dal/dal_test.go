// SPDX-License-Identifier: AGPL-3.0-only

package dal

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type recordedExec struct {
	sql  string
	args []any
}

type fakeTx struct {
	pgx.Tx
	execs      []recordedExec
	committed  bool
	rolledBack bool
	execErr    error
	commitErr  error
}

func (f *fakeTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	f.execs = append(f.execs, recordedExec{sql: sql, args: append([]any(nil), args...)})
	if f.execErr != nil {
		return pgconn.CommandTag{}, f.execErr
	}
	return pgconn.NewCommandTag("SELECT 1"), nil
}

func (f *fakeTx) Commit(_ context.Context) error {
	f.committed = true
	return f.commitErr
}

func (f *fakeTx) Rollback(_ context.Context) error {
	f.rolledBack = true
	return nil
}

type fakeBeginner struct {
	beginCount int
	lastOpts   pgx.TxOptions
	tx         *fakeTx
}

func (b *fakeBeginner) BeginTx(_ context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
	b.beginCount++
	b.lastOpts = opts
	b.tx = &fakeTx{}
	return b.tx, nil
}

func newTestDB() (*DB, *fakeBeginner) {
	fb := &fakeBeginner{}
	return &DB{beginner: fb}, fb
}

const (
	wsUUID1   = "11111111-1111-4111-8111-111111111111"
	wsUUID2   = "22222222-2222-4222-8222-222222222222"
	acctUUID1 = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	zeroUUID  = "00000000-0000-0000-0000-000000000000"
)

func TestFailClosedContextValidationNeverBeginsTx(t *testing.T) {
	ctx := context.Background()
	noop := func(context.Context, pgx.Tx) error { return nil }
	db, fb := newTestDB()

	// Nil DB / nil pool / nil callback.
	var nilDB *DB
	if err := nilDB.WithInstallationTx(ctx, noop); !errors.Is(err, ErrNilDB) {
		t.Fatalf("nil DB expected ErrNilDB, got %v", err)
	}
	if err := New(nil).WithInstallationTx(ctx, noop); !errors.Is(err, ErrNilDB) {
		t.Fatalf("New(nil) expected ErrNilDB, got %v", err)
	}
	if err := db.WithInstallationTx(ctx, nil); !errors.Is(err, ErrNilCallback) {
		t.Fatalf("nil callback expected ErrNilCallback, got %v", err)
	}

	// WorkspaceTx fail-closed checks.
	for _, bad := range []string{"", "   ", zeroUUID, "not-a-uuid", "11111111-1111-4111-8111-11111111111z"} {
		if err := db.WithWorkspaceTx(ctx, bad, noop); !errors.Is(err, ErrMissingContext) {
			t.Errorf("WithWorkspaceTx(%q) expected ErrMissingContext, got %v", bad, err)
		}
	}

	// WorkspaceActorTx fail-closed checks.
	if err := db.WithWorkspaceActorTx(ctx, wsUUID1, "", noop); !errors.Is(err, ErrMissingContext) {
		t.Errorf("WithWorkspaceActorTx empty actor expected ErrMissingContext, got %v", err)
	}
	if err := db.WithWorkspaceActorTx(ctx, "", acctUUID1, noop); !errors.Is(err, ErrMissingContext) {
		t.Errorf("WithWorkspaceActorTx empty workspace expected ErrMissingContext, got %v", err)
	}

	// AccountTx fail-closed checks.
	for _, bad := range []string{"", " ", zeroUUID, "acct-1"} {
		if err := db.WithAccountTx(ctx, bad, noop); !errors.Is(err, ErrMissingContext) {
			t.Errorf("WithAccountTx(%q) expected ErrMissingContext, got %v", bad, err)
		}
	}

	// MembersTx fail-closed checks.
	if err := db.WithMembersTx(ctx, "", []string{wsUUID1}, noop); !errors.Is(err, ErrMissingContext) {
		t.Errorf("WithMembersTx empty accountID expected ErrMissingContext, got %v", err)
	}
	if err := db.WithMembersTx(ctx, acctUUID1, []string{wsUUID1, ""}, noop); !errors.Is(err, ErrMissingContext) {
		t.Errorf("WithMembersTx empty workspace element expected ErrMissingContext, got %v", err)
	}
	if err := db.WithMembersTx(ctx, acctUUID1, []string{wsUUID1, zeroUUID}, noop); !errors.Is(err, ErrMissingContext) {
		t.Errorf("WithMembersTx zero workspace element expected ErrMissingContext, got %v", err)
	}

	// LookupTx fail-closed checks.
	h32 := bytes.Repeat([]byte{0xab}, 32)
	if err := db.WithLookupTx(ctx, "", [][]byte{h32}, noop); !errors.Is(err, ErrInvalidLookupKind) {
		t.Errorf("WithLookupTx empty kind expected ErrInvalidLookupKind, got %v", err)
	}
	if err := db.WithLookupTx(ctx, "unknown_kind", [][]byte{h32}, noop); !errors.Is(err, ErrInvalidLookupKind) {
		t.Errorf("WithLookupTx unknown kind expected ErrInvalidLookupKind, got %v", err)
	}
	if err := db.WithLookupTx(ctx, LookupLoginEmail, nil, noop); !errors.Is(err, ErrInvalidLookupHash) {
		t.Errorf("WithLookupTx empty hashes expected ErrInvalidLookupHash, got %v", err)
	}
	if err := db.WithLookupTx(ctx, LookupLoginEmail, [][]byte{h32, h32, h32}, noop); !errors.Is(err, ErrInvalidLookupHash) {
		t.Errorf("WithLookupTx >2 hashes expected ErrInvalidLookupHash, got %v", err)
	}
	if err := db.WithLookupTx(ctx, LookupLoginEmail, [][]byte{[]byte("short")}, noop); !errors.Is(err, ErrInvalidLookupHash) {
		t.Errorf("WithLookupTx non-32-byte hash expected ErrInvalidLookupHash, got %v", err)
	}

	// RetentionTx zero cutoff.
	if err := db.WithRetentionTx(ctx, wsUUID1, time.Time{}, noop); !errors.Is(err, ErrMissingContext) {
		t.Errorf("WithRetentionTx zero cutoff expected ErrMissingContext, got %v", err)
	}

	if fb.beginCount != 0 {
		t.Fatalf("fail-closed validation must NEVER call BeginTx, got beginCount=%d", fb.beginCount)
	}
}

func TestAllSixRLSContextsSetTransactionLocalConfig(t *testing.T) {
	ctx := context.Background()
	db, fb := newTestDB()

	// 1. WithWorkspaceTx
	if err := db.WithWorkspaceTx(ctx, wsUUID1, func(_ context.Context, _ pgx.Tx) error { return nil }); err != nil {
		t.Fatalf("WithWorkspaceTx failed: %v", err)
	}
	if !fb.tx.committed || len(fb.tx.execs) != 1 {
		t.Fatalf("expected 1 setup exec and commit, got execs=%d committed=%v", len(fb.tx.execs), fb.tx.committed)
	}
	if !strings.Contains(fb.tx.execs[0].sql, "set_config('ddk.ctx', 'workspace', true)") ||
		!strings.Contains(fb.tx.execs[0].sql, "set_config('ddk.workspace_id', $1, true)") ||
		fb.tx.execs[0].args[0] != wsUUID1 {
		t.Fatalf("unexpected WithWorkspaceTx setup: %+v", fb.tx.execs[0])
	}

	// 2. WithAccountTx
	if err := db.WithAccountTx(ctx, acctUUID1, func(_ context.Context, _ pgx.Tx) error { return nil }); err != nil {
		t.Fatalf("WithAccountTx failed: %v", err)
	}
	if !strings.Contains(fb.tx.execs[0].sql, "set_config('ddk.ctx', 'account', true)") ||
		fb.tx.execs[0].args[0] != acctUUID1 {
		t.Fatalf("unexpected WithAccountTx setup: %+v", fb.tx.execs[0])
	}

	// 3. WithLookupTx (key rotation: 2 hashes hex-encoded and comma-joined)
	h1 := bytes.Repeat([]byte{0x01}, 32)
	h2 := bytes.Repeat([]byte{0xfe}, 32)
	if err := db.WithLookupTx(ctx, LookupSessionAccess, [][]byte{h1, h2}, func(ctx context.Context, tx pgx.Tx) error {
		return ElevateLookupToAccount(ctx, tx, acctUUID1)
	}); err != nil {
		t.Fatalf("WithLookupTx failed: %v", err)
	}
	wantHashes := hex.EncodeToString(h1) + "," + hex.EncodeToString(h2)
	if fb.tx.execs[0].args[0] != LookupSessionAccess || fb.tx.execs[0].args[1] != wantHashes {
		t.Fatalf("unexpected WithLookupTx args: %+v", fb.tx.execs[0].args)
	}
	if len(fb.tx.execs) != 2 || !strings.Contains(fb.tx.execs[1].sql, "set_config('ddk.ctx', 'account', true)") {
		t.Fatalf("ElevateLookupToAccount failed to elevate tx: %+v", fb.tx.execs)
	}

	// 4. WithInstallationTx
	if err := db.WithInstallationTx(ctx, func(_ context.Context, _ pgx.Tx) error { return nil }); err != nil {
		t.Fatalf("WithInstallationTx failed: %v", err)
	}
	if !strings.Contains(fb.tx.execs[0].sql, "set_config('ddk.ctx', 'installation', true)") {
		t.Fatalf("unexpected WithInstallationTx setup: %+v", fb.tx.execs[0])
	}

	// 5. WithMembersTx
	if err := db.WithMembersTx(ctx, acctUUID1, []string{wsUUID1, wsUUID2}, func(_ context.Context, _ pgx.Tx) error { return nil }); err != nil {
		t.Fatalf("WithMembersTx failed: %v", err)
	}
	if fb.tx.execs[0].args[0] != acctUUID1 || fb.tx.execs[0].args[1] != wsUUID1+","+wsUUID2 {
		t.Fatalf("unexpected WithMembersTx args: %+v", fb.tx.execs[0].args)
	}

	// 6. WithUsageAggTx (must be ReadOnly)
	if err := db.WithUsageAggTx(ctx, func(_ context.Context, _ pgx.Tx) error { return nil }); err != nil {
		t.Fatalf("WithUsageAggTx failed: %v", err)
	}
	if fb.lastOpts.AccessMode != pgx.ReadOnly {
		t.Fatalf("WithUsageAggTx must open a ReadOnly transaction")
	}
	if !strings.Contains(fb.tx.execs[0].sql, "set_config('ddk.ctx', 'usage_agg', true)") {
		t.Fatalf("unexpected WithUsageAggTx setup: %+v", fb.tx.execs[0])
	}
}

func TestRollbackOnCallbackErrorAndBoundaryAssert(t *testing.T) {
	ctx := context.Background()
	db, fb := newTestDB()

	sentinel := errors.New("boom")
	err := db.WithWorkspaceTx(ctx, wsUUID1, func(_ context.Context, _ pgx.Tx) error {
		return sentinel
	})
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected sentinel error, got %v", err)
	}
	if fb.tx.committed || !fb.tx.rolledBack {
		t.Fatalf("expected rollback on callback error, got committed=%v rolledBack=%v", fb.tx.committed, fb.tx.rolledBack)
	}

	if err := AssertWorkspaceRow(wsUUID1, wsUUID1); err != nil {
		t.Fatalf("matching workspace row must pass: %v", err)
	}
	if err := AssertWorkspaceRow(wsUUID1, wsUUID2); !errors.Is(err, ErrWorkspaceBoundaryViolation) {
		t.Fatalf("mismatched workspace row must return ErrWorkspaceBoundaryViolation, got %v", err)
	}
}

func TestCheckCredFilePermissions(t *testing.T) {
	dir := t.TempDir()

	goodFile := filepath.Join(dir, "core.cred")
	if err := os.WriteFile(goodFile, []byte("password=secret\n"), 0o600); err != nil {
		t.Fatalf("write good cred file: %v", err)
	}
	if err := CheckCredFilePermissions(goodFile); err != nil {
		t.Fatalf("0600 cred file must pass: %v", err)
	}

	badFile := filepath.Join(dir, "world.cred")
	if err := os.WriteFile(badFile, []byte("password=secret\n"), 0o644); err != nil {
		t.Fatalf("write bad cred file: %v", err)
	}
	if err := CheckCredFilePermissions(badFile); !errors.Is(err, ErrInsecureCredFilePermissions) {
		t.Fatalf("0644 cred file must fail with ErrInsecureCredFilePermissions, got %v", err)
	}

	// Symlink to insecure target must also fail.
	sym := filepath.Join(dir, "link.cred")
	if err := os.Symlink(badFile, sym); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	if err := CheckCredFilePermissions(sym); !errors.Is(err, ErrInsecureCredFilePermissions) {
		t.Fatalf("symlink to 0644 file must fail with ErrInsecureCredFilePermissions, got %v", err)
	}

	// Empty 0600 file must fail.
	emptyFile := filepath.Join(dir, "empty.cred")
	if err := os.WriteFile(emptyFile, nil, 0o600); err != nil {
		t.Fatalf("write empty cred file: %v", err)
	}
	if err := CheckCredFilePermissions(emptyFile); !errors.Is(err, ErrInsecureCredFilePermissions) {
		t.Fatalf("empty cred file must fail with ErrInsecureCredFilePermissions, got %v", err)
	}
}
