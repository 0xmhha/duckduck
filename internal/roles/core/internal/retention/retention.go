// SPDX-License-Identifier: AGPL-3.0-only
// Package retention implements DuckDuck's CP-13 Deletion Coordinator, Daily
// Retention Cleanup, D-94 Append-Only Encrypted Local Deletion Ledger (0600,
// outside PG data dir, fsynced), and Restore Replay Gate (ADR-033, OD-162,
// OD-169, TC-819-11).
package retention

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	keyscore "github.com/0xmhha/duckduck/internal/contracts/keysclient/core"
	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/lib/envelope"
)

const (
	LedgerFileName   = "deletion_ledger.enc.jsonl"
	LedgerMarkerName = ".ledger_initialized"
	LedgerRetention  = 35 * 24 * time.Hour // OD-162: matches 35-day backup retention ceiling
)

var (
	ErrLedgerInsidePGDataDir  = errors.New("retention: D-94 deletion ledger directory must be outside PostgreSQL data directory (ADR-033)")
	ErrLedgerMissingOrCorrupt = errors.New("retention: D-94 deletion ledger missing or corrupted; fail-closed refuse to serve (TC-819-11)")
	ErrInvalidDeleteTarget    = errors.New("retention: workspace_id, asset_kind, and record_id are required")
	ErrHandlerNotRegistered   = errors.New("retention: no delete handler registered for asset kind")
)

// KeysClient captures the keysclient/core subset used for D-94 installation DEK wrapping.
type KeysClient interface {
	WrapDEK(ctx context.Context, req rpc.WrapDEKReq) (*rpc.WrapDEKResp, error)
	UnwrapDEK(ctx context.Context, req rpc.UnwrapDEKReq) (*rpc.UnwrapDEKResp, error)
}

var _ KeysClient = (*keyscore.Client)(nil)

// DeleteTarget identifies a single primary/derived record being physically erased.
type DeleteTarget struct {
	WorkspaceID string `json:"workspace_id"`
	AssetKind   string `json:"asset_kind"` // e.g., "agent", "knowledge", "memory", "run", "connection", "plugin_install"
	Table       string `json:"table"`
	RecordID    string `json:"record_id"`
}

// DeleteHandler executes idempotent physical deletion for an AssetKind.
// Returning nil when the record is already absent is required for restore replay idempotency.
type DeleteHandler func(ctx context.Context, target DeleteTarget) error

// ExpiryHook runs during daily retention sweeps and returns the count of pruned records.
type ExpiryHook func(ctx context.Context, now time.Time) (int, error)

// ledgerPlainPayload is encrypted inside ledgerLine.CiphertextB64 via envelope.EncryptBody (D-94).
type ledgerPlainPayload struct {
	AssetKind string `json:"asset_kind"`
	Table     string `json:"table"`
	RecordID  string `json:"record_id"`
}

// ledgerLine is one append-only JSONL record stored on disk at mode 0600.
// Only workspace_id and deleted_at appear in plaintext; record details are AES-256-GCM encrypted.
type ledgerLine struct {
	ID            string    `json:"id"`
	WorkspaceID   string    `json:"workspace_id"`
	DeletedAt     time.Time `json:"deleted_at"`
	WrappedDEK    string    `json:"wrapped_dek,omitempty"` // base64 when wrapped via keys service
	KeyVersion    int       `json:"key_version"`
	CiphertextB64 string    `json:"ciphertext_b64"`
}

// RetentionSummary reports counts processed during a daily retention pass.
type RetentionSummary struct {
	ExpiredItemsDeleted int       `json:"expired_items_deleted"`
	LedgerLinesPruned   int       `json:"ledger_lines_pruned"`
	ExecutedAt          time.Time `json:"executed_at"`
}

// Config configures the CP-13 Retention Coordinator.
type Config struct {
	LedgerDir  string // directory outside PGDataDir for deletion_ledger.enc.jsonl
	PGDataDir  string // optional PG data dir path to enforce separation
	KeysClient KeysClient
	LocalDEK   []byte // 32-byte installation DEK fallback when KeysClient is nil
	Clock      func() time.Time
}

// Coordinator implements CP-13 single-path deletion coordination, D-94 encrypted
// append-only deletion ledger, restore replay gate, and daily retention cleanup.
type Coordinator struct {
	ledgerDir  string
	ledgerPath string
	markerPath string
	keys       KeysClient
	localDEK   []byte
	clock      func() time.Time

	mu          sync.RWMutex
	handlers    map[string]DeleteHandler
	expiryHooks []ExpiryHook
	dbLedger    []ledgerLine // mirror of DB inst.deletion_ledger (E-115) for union replay
}

// NewCoordinator constructs a CP-13 Coordinator, validating PG data dir separation (ADR-033).
func NewCoordinator(cfg Config) (*Coordinator, error) {
	if cfg.LedgerDir != "" && cfg.PGDataDir != "" {
		if err := ensureOutsideDir(cfg.LedgerDir, cfg.PGDataDir); err != nil {
			return nil, err
		}
	}

	clk := cfg.Clock
	if clk == nil {
		clk = time.Now
	}

	localDEK := make([]byte, envelope.DEKSize)
	if len(cfg.LocalDEK) >= envelope.DEKSize {
		copy(localDEK, cfg.LocalDEK[:envelope.DEKSize])
	} else {
		if _, err := io.ReadFull(rand.Reader, localDEK); err != nil {
			return nil, fmt.Errorf("retention: generate fallback ledger DEK: %w", err)
		}
	}

	c := &Coordinator{
		ledgerDir: cfg.LedgerDir,
		keys:      cfg.KeysClient,
		localDEK:  localDEK,
		clock:     clk,
		handlers:  make(map[string]DeleteHandler),
	}

	if cfg.LedgerDir != "" {
		if err := os.MkdirAll(cfg.LedgerDir, 0o700); err != nil {
			return nil, fmt.Errorf("retention: create ledger dir: %w", err)
		}
		c.ledgerPath = filepath.Join(cfg.LedgerDir, LedgerFileName)
		c.markerPath = filepath.Join(cfg.LedgerDir, LedgerMarkerName)
	}
	return c, nil
}

// LedgerPath returns the full path to deletion_ledger.enc.jsonl (empty if memory-only).
func (c *Coordinator) LedgerPath() string {
	return c.ledgerPath
}

// LocalDEK returns a copy of the installation ledger DEK (used by tests simulating restart/restore).
func (c *Coordinator) LocalDEK() []byte {
	out := make([]byte, len(c.localDEK))
	copy(out, c.localDEK)
	return out
}

// RegisterHandler registers an idempotent physical deletion handler for assetKind.
func (c *Coordinator) RegisterHandler(assetKind string, h DeleteHandler) {
	if assetKind == "" || h == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.handlers[assetKind] = h
}

// RegisterExpiryHook registers a daily retention cleanup callback.
func (c *Coordinator) RegisterExpiryHook(h ExpiryHook) {
	if h == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expiryHooks = append(c.expiryHooks, h)
}

// DeleteItem deletes target through its registered domain handler (with bounded retry up to 5x)
// and atomically records an encrypted D-94 ledger entry in both the DB mirror and the 0600 fsynced local file.
// Refuses unregistered asset kinds fail-closed so no domain delete can silently skip physical erasure (F-819).
func (c *Coordinator) DeleteItem(ctx context.Context, target DeleteTarget) error {
	if strings.TrimSpace(target.WorkspaceID) == "" || strings.TrimSpace(target.AssetKind) == "" || strings.TrimSpace(target.RecordID) == "" {
		return ErrInvalidDeleteTarget
	}
	if strings.TrimSpace(target.Table) == "" {
		target.Table = "app." + target.AssetKind
	}

	c.mu.RLock()
	h := c.handlers[target.AssetKind]
	c.mu.RUnlock()

	if h == nil {
		return fmt.Errorf("%w: %q", ErrHandlerNotRegistered, target.AssetKind)
	}

	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := h(ctx, target); err != nil {
			lastErr = err
			continue
		}
		lastErr = nil
		break
	}
	if lastErr != nil {
		return fmt.Errorf("retention: delete handler %s/%s failed after retries: %w", target.AssetKind, target.RecordID, lastErr)
	}

	return c.RecordLedgerOnly(ctx, target)
}

// RecordLedgerOnly appends an encrypted D-94 deletion ledger line and fsyncs it to disk.
// Used when a caller already performed domain deletion atomically and needs durable D-94 recording.
func (c *Coordinator) RecordLedgerOnly(ctx context.Context, target DeleteTarget) error {
	if strings.TrimSpace(target.WorkspaceID) == "" || strings.TrimSpace(target.AssetKind) == "" || strings.TrimSpace(target.RecordID) == "" {
		return ErrInvalidDeleteTarget
	}
	if strings.TrimSpace(target.Table) == "" {
		target.Table = "app." + target.AssetKind
	}

	entryID := newID("del")
	now := c.clock().UTC()

	dek, wrappedB64, keyVer, err := c.mintEntryDEK(ctx, entryID)
	if err != nil {
		return fmt.Errorf("retention: mint ledger DEK: %w", err)
	}
	ct, err := envelope.EncryptBody("inst.deletion_ledger", "installation", "", entryID, dek, ledgerPlainPayload{
		AssetKind: target.AssetKind,
		Table:     target.Table,
		RecordID:  target.RecordID,
	})
	if c.keys != nil {
		envelope.Zeroize(dek)
	}
	if err != nil {
		return fmt.Errorf("retention: encrypt ledger entry: %w", err)
	}

	line := ledgerLine{
		ID:            entryID,
		WorkspaceID:   target.WorkspaceID,
		DeletedAt:     now,
		WrappedDEK:    wrappedB64,
		KeyVersion:    keyVer,
		CiphertextB64: base64.StdEncoding.EncodeToString(ct),
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ledgerPath != "" {
		if err := c.appendLineToFileLocked(line); err != nil {
			return fmt.Errorf("retention: fsync D-94 ledger file: %w", err)
		}
	}
	c.dbLedger = append(c.dbLedger, line)
	return nil
}

// ReplayLedgerBeforeServe MUST be executed before opening HTTP listeners on startup/restore (TC-819-11).
// It fails closed if the external D-94 ledger file is missing after initialization or corrupted,
// then decrypts and idempotently replays every deletion recorded at or after backupTimestamp
// (or all entries when backupTimestamp is nil).
func (c *Coordinator) ReplayLedgerBeforeServe(ctx context.Context, backupTimestamp *time.Time) (int, error) {
	c.mu.RLock()
	dbCopy := append([]ledgerLine(nil), c.dbLedger...)
	handlersCopy := make(map[string]DeleteHandler, len(c.handlers))
	for k, v := range c.handlers {
		handlersCopy[k] = v
	}
	c.mu.RUnlock()

	var fileLines []ledgerLine
	if c.ledgerPath != "" {
		markerExists := fileExists(c.markerPath)
		ledgerExists := fileExists(c.ledgerPath)
		if markerExists && !ledgerExists {
			return 0, fmt.Errorf("%w: %s was deleted after initialization", ErrLedgerMissingOrCorrupt, c.ledgerPath)
		}
		if ledgerExists {
			parsed, err := readLedgerFile(c.ledgerPath)
			if err != nil {
				return 0, fmt.Errorf("%w: %v", ErrLedgerMissingOrCorrupt, err)
			}
			fileLines = parsed
		}
	}

	// Build union of DB ledger and external append-only file, deduplicated by entry ID.
	seen := make(map[string]struct{}, len(fileLines)+len(dbCopy))
	union := make([]ledgerLine, 0, len(fileLines)+len(dbCopy))
	for _, l := range fileLines {
		if _, dup := seen[l.ID]; !dup {
			seen[l.ID] = struct{}{}
			union = append(union, l)
		}
	}
	for _, l := range dbCopy {
		if _, dup := seen[l.ID]; !dup {
			seen[l.ID] = struct{}{}
			union = append(union, l)
		}
	}

	// Hydrate in-memory DB mirror with union so post-restart ledger state stays accurate.
	c.mu.Lock()
	c.dbLedger = append([]ledgerLine(nil), union...)
	c.mu.Unlock()

	replayed := 0
	for _, line := range union {
		if backupTimestamp != nil && line.DeletedAt.Before(*backupTimestamp) {
			continue
		}
		payload, err := c.decryptLine(ctx, line)
		if err != nil {
			return replayed, fmt.Errorf("%w: entry %s decrypt failed: %v", ErrLedgerMissingOrCorrupt, line.ID, err)
		}
		target := DeleteTarget{
			WorkspaceID: line.WorkspaceID,
			AssetKind:   payload.AssetKind,
			Table:       payload.Table,
			RecordID:    payload.RecordID,
		}
		if h, ok := handlersCopy[target.AssetKind]; ok && h != nil {
			if err := h(ctx, target); err != nil {
				return replayed, fmt.Errorf("retention: replay delete %s/%s: %w", target.AssetKind, target.RecordID, err)
			}
		}
		replayed++
	}
	return replayed, nil
}

// RunDailyRetention executes all registered expiry hooks (with bounded retries & error aggregation
// so one failing hook never blocks remaining categories) and prunes D-94 ledger entries older than
// 35 days from BOTH memory and disk (OD-162: pruning D-94 does NOT re-append to D-94).
func (c *Coordinator) RunDailyRetention(ctx context.Context, now time.Time) (RetentionSummary, error) {
	if now.IsZero() {
		now = c.clock().UTC()
	}
	summary := RetentionSummary{ExecutedAt: now.UTC()}

	c.mu.RLock()
	hooks := append([]ExpiryHook(nil), c.expiryHooks...)
	c.mu.RUnlock()

	var errs []error
	for _, h := range hooks {
		var n int
		var hookErr error
		for attempt := 0; attempt < 3; attempt++ {
			if ctx.Err() != nil {
				hookErr = ctx.Err()
				break
			}
			n, hookErr = h(ctx, now)
			if hookErr == nil {
				break
			}
		}
		if hookErr != nil {
			errs = append(errs, hookErr)
			continue
		}
		summary.ExpiredItemsDeleted += n
	}

	cutoff := now.Add(-LedgerRetention)
	c.mu.Lock()
	defer c.mu.Unlock()

	kept := c.dbLedger[:0]
	prunedMem := 0
	for _, l := range c.dbLedger {
		if l.DeletedAt.Before(cutoff) {
			prunedMem++
			continue
		}
		kept = append(kept, l)
	}
	c.dbLedger = kept

	prunedFile := 0
	if c.ledgerPath != "" && fileExists(c.ledgerPath) {
		nFile, err := c.rewritePrunedLedgerLocked(cutoff)
		if err != nil {
			errs = append(errs, err)
		} else {
			prunedFile = nFile
		}
	}
	summary.LedgerLinesPruned = max(prunedMem, prunedFile)
	return summary, errors.Join(errs...)
}

// LedgerCount returns total records currently in the D-94 ledger.
func (c *Coordinator) LedgerCount() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.ledgerPath != "" && fileExists(c.ledgerPath) {
		if lines, err := readLedgerFile(c.ledgerPath); err == nil {
			return len(lines)
		}
	}
	return len(c.dbLedger)
}

func (c *Coordinator) appendLineToFileLocked(line ledgerLine) error {
	raw, err := json.Marshal(line)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')

	f, err := os.OpenFile(c.ledgerPath, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	// Ensure initialization marker exists so missing ledger file is caught fail-closed (TC-819-11).
	if !fileExists(c.markerPath) {
		if err := os.WriteFile(c.markerPath, []byte("initialized\n"), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func (c *Coordinator) rewritePrunedLedgerLocked(cutoff time.Time) (int, error) {
	lines, err := readLedgerFile(c.ledgerPath)
	if err != nil {
		return 0, err
	}
	pruned := 0
	for _, l := range lines {
		if l.DeletedAt.Before(cutoff) {
			pruned++
		}
	}
	if pruned == 0 {
		return 0, nil
	}
	tmpPath := c.ledgerPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	for _, l := range lines {
		if l.DeletedAt.Before(cutoff) {
			continue
		}
		raw, err := json.Marshal(l)
		if err != nil {
			_ = f.Close()
			_ = os.Remove(tmpPath)
			return 0, err
		}
		if _, err := f.Write(append(raw, '\n')); err != nil {
			_ = f.Close()
			_ = os.Remove(tmpPath)
			return 0, err
		}
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return 0, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return 0, err
	}
	if err := os.Rename(tmpPath, c.ledgerPath); err != nil {
		return 0, err
	}
	return pruned, nil
}

func (c *Coordinator) mintEntryDEK(ctx context.Context, entryID string) (dek []byte, wrappedB64 string, keyVer int, err error) {
	if c.keys != nil {
		dek, err = envelope.GenerateDEK()
		if err != nil {
			return nil, "", 0, err
		}
		resp, err := c.keys.WrapDEK(ctx, rpc.WrapDEKReq{
			Scope:        rpc.KeyScopeInstall,
			ScopeID:      "",
			Table:        "inst.deletion_ledger",
			RecordID:     entryID,
			PlaintextDEK: dek,
		})
		if err != nil {
			envelope.Zeroize(dek)
			return nil, "", 0, err
		}
		return dek, base64.StdEncoding.EncodeToString(resp.WrappedDEK), resp.KeyVersion, nil
	}
	return c.localDEK, "", 1, nil
}

func (c *Coordinator) decryptLine(ctx context.Context, line ledgerLine) (ledgerPlainPayload, error) {
	ct, err := base64.StdEncoding.DecodeString(line.CiphertextB64)
	if err != nil {
		return ledgerPlainPayload{}, fmt.Errorf("decode ciphertext: %w", err)
	}
	var dek []byte
	if line.WrappedDEK != "" && c.keys != nil {
		wrapped, err := base64.StdEncoding.DecodeString(line.WrappedDEK)
		if err != nil {
			return ledgerPlainPayload{}, fmt.Errorf("decode wrapped DEK: %w", err)
		}
		resp, err := c.keys.UnwrapDEK(ctx, rpc.UnwrapDEKReq{
			Scope:      rpc.KeyScopeInstall,
			ScopeID:    "",
			Table:      "inst.deletion_ledger",
			RecordID:   line.ID,
			WrappedDEK: wrapped,
			KeyVersion: line.KeyVersion,
		})
		if err != nil {
			return ledgerPlainPayload{}, fmt.Errorf("unwrap ledger DEK: %w", err)
		}
		dek = resp.PlaintextDEK
		defer envelope.Zeroize(dek)
	} else {
		dek = c.localDEK
	}

	var payload ledgerPlainPayload
	if err := envelope.DecryptBody("inst.deletion_ledger", "installation", "", line.ID, dek, ct, &payload); err != nil {
		return ledgerPlainPayload{}, err
	}
	return payload, nil
}

func readLedgerFile(path string) ([]ledgerLine, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []ledgerLine
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		var l ledgerLine
		if err := json.Unmarshal([]byte(text), &l); err != nil {
			return nil, fmt.Errorf("corrupt JSON at line %d: %w", lineNo, err)
		}
		if l.ID == "" || l.CiphertextB64 == "" {
			return nil, fmt.Errorf("incomplete ledger line %d", lineNo)
		}
		out = append(out, l)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func ensureOutsideDir(candidate, forbiddenParent string) error {
	absCand, err := filepath.Abs(candidate)
	if err != nil {
		return err
	}
	absParent, err := filepath.Abs(forbiddenParent)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(absParent, absCand)
	if err == nil && (rel == "." || !strings.HasPrefix(rel, "..")) {
		return fmt.Errorf("%w: %s is inside %s", ErrLedgerInsidePGDataDir, absCand, absParent)
	}
	return nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func newID(prefix string) string {
	var b [8]byte
	_, _ = io.ReadFull(rand.Reader, b[:])
	return prefix + "-" + hex.EncodeToString(b[:])
}
