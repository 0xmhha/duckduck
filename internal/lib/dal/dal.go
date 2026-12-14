// SPDX-License-Identifier: AGPL-3.0-only

// Package dal implements DuckDuck's fail-closed PostgreSQL data access layer (CP-05, ADR-026).
// It is the sole package permitted to set transaction-local `ddk.*` RLS session parameters.
package dal

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ContextKind identifies one of the 6 transaction-scoped RLS context modes in migrations/main/001_m0_core.sql.
type ContextKind string

const (
	CtxWorkspace    ContextKind = "workspace"
	CtxAccount      ContextKind = "account"
	CtxLookup       ContextKind = "lookup"
	CtxInstallation ContextKind = "installation"
	CtxMembers      ContextKind = "members"
	CtxUsageAgg     ContextKind = "usage_agg"
)

// Allowed pre-auth lookup kinds matching ctx.lookup(p_kind) in 001_m0_core.sql.
const (
	LookupSessionAccess      = "session_access"
	LookupSessionRefresh     = "session_refresh"
	LookupLoginEmail         = "login_email"
	LookupExternalLogin      = "external_login"
	LookupResetLink          = "reset_link"
	LookupMessengerAddress   = "messenger_address"
	LookupMessengerLinkCode  = "messenger_link_code"
	LookupWorkspaceInvite    = "workspace_invite"
	LookupInstallationInvite = "installation_invite"
)

var validLookupKinds = map[string]struct{}{
	LookupSessionAccess:      {},
	LookupSessionRefresh:     {},
	LookupLoginEmail:         {},
	LookupExternalLogin:      {},
	LookupResetLink:          {},
	LookupMessengerAddress:   {},
	LookupMessengerLinkCode:  {},
	LookupWorkspaceInvite:    {},
	LookupInstallationInvite: {},
}

// IsValidLookupKind reports whether kind is one of the 9 permitted pre-auth lookup kinds.
func IsValidLookupKind(kind string) bool {
	_, ok := validLookupKinds[kind]
	return ok
}

var (
	// ErrNilDB indicates a nil *DB handle or uninitialized connection pool.
	ErrNilDB = errors.New("dal: nil database handle")
	// ErrNilCallback indicates a nil transaction callback function.
	ErrNilCallback = errors.New("dal: nil transaction callback")
	// ErrMissingContext indicates a required RLS tenant/account/lookup context parameter is missing or invalid.
	ErrMissingContext = errors.New("dal: missing or invalid RLS context parameter")
	// ErrInvalidLookupKind indicates an unrecognized pre-auth lookup kind.
	ErrInvalidLookupKind = errors.New("dal: invalid lookup kind")
	// ErrInvalidLookupHash indicates an empty, oversized (>2), or non-32-byte lookup hash list.
	ErrInvalidLookupHash = errors.New("dal: invalid lookup hashes")
	// ErrWorkspaceBoundaryViolation indicates a returned row's workspace_id did not match the active context (DP-23).
	ErrWorkspaceBoundaryViolation = errors.New("dal: workspace boundary violation")
	// ErrInsecureCredFilePermissions indicates a DB credential file has group/other permissions (> 0600) or is empty.
	ErrInsecureCredFilePermissions = errors.New("dal: insecure credential file permissions")
)

// txBeginner abstracts *pgxpool.Pool.BeginTx for unit testing without exposing raw pools.
type txBeginner interface {
	BeginTx(ctx context.Context, txOptions pgx.TxOptions) (pgx.Tx, error)
}

// DB wraps a *pgxpool.Pool and enforces transaction-local `ddk.*` RLS contexts on every transaction.
type DB struct {
	pool     *pgxpool.Pool
	beginner txBeginner
}

// New constructs a fail-closed DB wrapper around pool.
func New(pool *pgxpool.Pool) *DB {
	if pool == nil {
		return &DB{}
	}
	return &DB{
		pool:     pool,
		beginner: pool,
	}
}

// Close closes the underlying connection pool if present.
func (db *DB) Close() {
	if db != nil && db.pool != nil {
		db.pool.Close()
	}
}

// WithWorkspaceTx opens a transaction pinned to ddk.ctx='workspace' and ddk.workspace_id=workspaceID.
// Fails closed if workspaceID is empty, malformed, or the zero UUID.
func (db *DB) WithWorkspaceTx(ctx context.Context, workspaceID string, fn func(ctx context.Context, tx pgx.Tx) error) error {
	if err := validateRequiredUUID("workspace_id", workspaceID); err != nil {
		return err
	}
	return db.runTx(ctx, fn, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			"SELECT set_config('ddk.ctx', 'workspace', true), set_config('ddk.workspace_id', $1, true)",
			workspaceID,
		)
		return err
	})
}

// WithWorkspaceActorTx opens a transaction pinned to ddk.ctx='workspace', ddk.workspace_id, and ddk.account_id.
// Fails closed if either workspaceID or accountID is empty, malformed, or the zero UUID.
func (db *DB) WithWorkspaceActorTx(ctx context.Context, workspaceID, accountID string, fn func(ctx context.Context, tx pgx.Tx) error) error {
	if err := validateRequiredUUID("workspace_id", workspaceID); err != nil {
		return err
	}
	if err := validateRequiredUUID("account_id", accountID); err != nil {
		return err
	}
	return db.runTx(ctx, fn, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			"SELECT set_config('ddk.ctx', 'workspace', true), set_config('ddk.workspace_id', $1, true), set_config('ddk.account_id', $2, true)",
			workspaceID, accountID,
		)
		return err
	})
}

// WithAccountTx opens a transaction pinned to ddk.ctx='account' and ddk.account_id=accountID.
// Fails closed if accountID is empty, malformed, or the zero UUID.
func (db *DB) WithAccountTx(ctx context.Context, accountID string, fn func(ctx context.Context, tx pgx.Tx) error) error {
	if err := validateRequiredUUID("account_id", accountID); err != nil {
		return err
	}
	return db.runTx(ctx, fn, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			"SELECT set_config('ddk.ctx', 'account', true), set_config('ddk.account_id', $1, true)",
			accountID,
		)
		return err
	})
}

// WithLookupTx opens a transaction pinned to ddk.ctx='lookup', ddk.lookup_kind, and ddk.lookup_hash
// (1 or 2 hex-encoded 32-byte hashes joined by ',', matching ctx.lookup() in 001_m0_core.sql).
func (db *DB) WithLookupTx(ctx context.Context, kind string, hashes [][]byte, fn func(ctx context.Context, tx pgx.Tx) error) error {
	if !IsValidLookupKind(kind) {
		return fmt.Errorf("%w: %q", ErrInvalidLookupKind, kind)
	}
	if len(hashes) == 0 || len(hashes) > 2 {
		return fmt.Errorf("%w: expected 1 or 2 hashes, got %d", ErrInvalidLookupHash, len(hashes))
	}
	encoded := make([]string, len(hashes))
	for i, h := range hashes {
		if len(h) != 32 {
			return fmt.Errorf("%w: hash[%d] length %d != 32", ErrInvalidLookupHash, i, len(h))
		}
		encoded[i] = hex.EncodeToString(h)
	}
	joinedHashes := strings.Join(encoded, ",")

	return db.runTx(ctx, fn, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			"SELECT set_config('ddk.ctx', 'lookup', true), set_config('ddk.lookup_kind', $1, true), set_config('ddk.lookup_hash', $2, true)",
			kind, joinedHashes,
		)
		return err
	})
}

// WithInstallationTx opens a transaction pinned to ddk.ctx='installation'.
func (db *DB) WithInstallationTx(ctx context.Context, fn func(ctx context.Context, tx pgx.Tx) error) error {
	return db.runTx(ctx, fn, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "SELECT set_config('ddk.ctx', 'installation', true)")
		return err
	})
}

// WithMembersTx opens a transaction pinned to ddk.ctx='members', ddk.account_id, and
// ddk.member_workspaces (comma-separated UUIDs matching ctx.member_workspaces()).
// Fails closed if accountID is empty/invalid or any entry in workspaceIDs is empty/invalid.
func (db *DB) WithMembersTx(ctx context.Context, accountID string, workspaceIDs []string, fn func(ctx context.Context, tx pgx.Tx) error) error {
	if err := validateRequiredUUID("account_id", accountID); err != nil {
		return err
	}
	for i, wsID := range workspaceIDs {
		if err := validateRequiredUUID(fmt.Sprintf("workspace_ids[%d]", i), wsID); err != nil {
			return err
		}
	}
	joinedWS := strings.Join(workspaceIDs, ",")

	return db.runTx(ctx, fn, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			"SELECT set_config('ddk.ctx', 'members', true), set_config('ddk.account_id', $1, true), set_config('ddk.member_workspaces', $2, true)",
			accountID, joinedWS,
		)
		return err
	})
}

// WithUsageAggTx opens a read-only transaction pinned to ddk.ctx='usage_agg' for
// anonymized workspace_usage_stat aggregation without BYPASSRLS (M-01 #21).
func (db *DB) WithUsageAggTx(ctx context.Context, fn func(ctx context.Context, tx pgx.Tx) error) error {
	return db.runTxOpts(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly}, fn, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "SELECT set_config('ddk.ctx', 'usage_agg', true)")
		return err
	})
}

// WithRetentionTx opens a transaction pinned to either workspace or installation context
// together with ddk.retention_cutoff for retention cleanup jobs.
func (db *DB) WithRetentionTx(ctx context.Context, workspaceID string, cutoff time.Time, fn func(ctx context.Context, tx pgx.Tx) error) error {
	if cutoff.IsZero() {
		return fmt.Errorf("%w: retention_cutoff must not be zero", ErrMissingContext)
	}
	cutoffStr := cutoff.UTC().Format(time.RFC3339Nano)
	if workspaceID != "" {
		if err := validateRequiredUUID("workspace_id", workspaceID); err != nil {
			return err
		}
		return db.runTx(ctx, fn, func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx,
				"SELECT set_config('ddk.ctx', 'workspace', true), set_config('ddk.workspace_id', $1, true), set_config('ddk.retention_cutoff', $2, true)",
				workspaceID, cutoffStr,
			)
			return err
		})
	}
	return db.runTx(ctx, fn, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx,
			"SELECT set_config('ddk.ctx', 'installation', true), set_config('ddk.retention_cutoff', $1, true)",
			cutoffStr,
		)
		return err
	})
}

// ElevateLookupToAccount promotes an active lookup transaction in-place to account context
// after verifying the matched account ID.
func ElevateLookupToAccount(ctx context.Context, tx pgx.Tx, accountID string) error {
	if tx == nil {
		return ErrNilDB
	}
	if err := validateRequiredUUID("account_id", accountID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx,
		"SELECT set_config('ddk.ctx', 'account', true), set_config('ddk.account_id', $1, true)",
		accountID,
	)
	return err
}

// AssertWorkspaceRow performs defense-in-depth verification (DP-23) that a fetched row's
// workspace_id matches the expected transaction context workspace_id.
func AssertWorkspaceRow(expectedWorkspaceID, rowWorkspaceID string) error {
	if err := validateRequiredUUID("expected_workspace_id", expectedWorkspaceID); err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(expectedWorkspaceID), strings.TrimSpace(rowWorkspaceID)) {
		return fmt.Errorf("%w: expected %s, got %s", ErrWorkspaceBoundaryViolation, expectedWorkspaceID, rowWorkspaceID)
	}
	return nil
}

// ValidateUUID verifies that id is a valid non-zero canonical RFC 4122 UUID string
// (8-4-4-4-12 lowercase/uppercase hex).
func ValidateUUID(id string) error {
	if len(id) != 36 {
		return fmt.Errorf("%w: invalid UUID length %d", ErrMissingContext, len(id))
	}
	allZero := true
	for i := 0; i < 36; i++ {
		c := id[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return fmt.Errorf("%w: invalid UUID format", ErrMissingContext)
			}
			continue
		}
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return fmt.Errorf("%w: non-hex character in UUID", ErrMissingContext)
		}
		if c != '0' {
			allZero = false
		}
	}
	if allZero {
		return fmt.Errorf("%w: zero UUID is forbidden", ErrMissingContext)
	}
	return nil
}

// CheckCredFilePermissions verifies that a PostgreSQL credential file (and its symlink target)
// exists, is non-empty, and has no group/other permission bits (mode & 0077 == 0, M-01 #17).
func CheckCredFilePermissions(path string) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("%w: empty credential file path", ErrInsecureCredFilePermissions)
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("%w: resolve path: %v", ErrInsecureCredFilePermissions, err)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return fmt.Errorf("%w: stat: %v", ErrInsecureCredFilePermissions, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: not a regular file", ErrInsecureCredFilePermissions)
	}
	if (info.Mode().Perm() & 0o077) != 0 {
		return fmt.Errorf("%w: mode %04o grants group/other access (must be <= 0600)", ErrInsecureCredFilePermissions, info.Mode().Perm())
	}
	if info.Size() == 0 {
		return fmt.Errorf("%w: credential file is empty", ErrInsecureCredFilePermissions)
	}
	return nil
}

func validateRequiredUUID(field, id string) error {
	if strings.TrimSpace(id) == "" {
		return fmt.Errorf("%w: %s must not be empty", ErrMissingContext, field)
	}
	if err := ValidateUUID(id); err != nil {
		return fmt.Errorf("%s: %w", field, err)
	}
	return nil
}

func (db *DB) runTx(ctx context.Context, fn func(ctx context.Context, tx pgx.Tx) error, setup func(ctx context.Context, tx pgx.Tx) error) error {
	return db.runTxOpts(ctx, pgx.TxOptions{}, fn, setup)
}

func (db *DB) runTxOpts(ctx context.Context, opts pgx.TxOptions, fn func(ctx context.Context, tx pgx.Tx) error, setup func(ctx context.Context, tx pgx.Tx) error) (retErr error) {
	if db == nil || db.beginner == nil {
		return ErrNilDB
	}
	if fn == nil {
		return ErrNilCallback
	}
	tx, err := db.beginner.BeginTx(ctx, opts)
	if err != nil {
		return fmt.Errorf("dal: begin tx: %w", err)
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback(context.Background())
			panic(p)
		}
		if retErr != nil {
			_ = tx.Rollback(context.Background())
		}
	}()

	if err := setup(ctx, tx); err != nil {
		return fmt.Errorf("dal: apply RLS context: %w", err)
	}
	if err := fn(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("dal: commit tx: %w", err)
	}
	return nil
}
