// SPDX-License-Identifier: AGPL-3.0-only

// Package pseudonym implements DuckDuck's Run-scoped D-53 encrypted pseudonym
// map and D-55 cumulative exfiltration tracker (M-06, ADR-015, SR-18, QA-19).
// Sensitive entries are AES-256-GCM encrypted under a per-Run DEK (wrapped via
// keysclient/guard using KeyScopeRun when configured, or an ephemeral per-Run
// DEK in standalone tests) and zeroed immediately on PurgeRun.
package pseudonym

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
)

const (
	// MaxPseudonymsPerRun enforces the D-53 per-Run ceiling (M-06 section 2.4).
	MaxPseudonymsPerRun = 1000
	// MaxSensitiveBytesPerRun is the D-55 cumulative outbound sensitive byte cap (64 KiB, SR-18).
	MaxSensitiveBytesPerRun = 64 * 1024
	// MaxUniqueSensitiveItemsPerRun is the D-55 cumulative outbound unique sensitive item cap (20, SR-18).
	MaxUniqueSensitiveItemsPerRun = 20
	// MaxTailWindowBytes retains up to 4 KiB of recent outbound text per Run for split-chunk detection.
	MaxTailWindowBytes = 4 * 1024
)

var (
	// ErrRunEnded is returned whenever an ended Run is accessed again (ADR-015 decision 6, QA-19).
	ErrRunEnded = errors.New("ERR_RUN_ALREADY_ENDED: run has ended and guard state was purged")
	// ErrPseudonymLimitExceeded is returned when a Run exceeds MaxPseudonymsPerRun (fail-closed).
	ErrPseudonymLimitExceeded = errors.New("ERR_PSEUDONYM_VAULT_FAILED: per-run pseudonym limit exceeded")
	// ErrKeyOperationFailed indicates a DEK wrap/unwrap or cipher failure (fail-closed).
	ErrKeyOperationFailed = errors.New("ERR_PSEUDONYM_VAULT_FAILED: run key encryption operation failed")
)

// RunKeyClient matches internal/contracts/keysclient/guard.Client for Run-scoped DEK wrapping.
type RunKeyClient interface {
	WrapDEK(ctx context.Context, req rpc.WrapDEKReq) (*rpc.WrapDEKResp, error)
	UnwrapDEK(ctx context.Context, req rpc.UnwrapDEKReq) (*rpc.UnwrapDEKResp, error)
}

// PersistedRunBlob stores strictly encrypted D-53 & D-55 payloads plus the keys-wrapped Run DEK.
// Plaintext DEKs and plaintext PII MUST NEVER appear in PersistedRunBlob (OD-154, OD-156, TC-307-8).
type PersistedRunBlob struct {
	WorkspaceID   string `json:"workspace_id"`
	RunID         string `json:"run_id"`
	WrappedDEK    []byte `json:"wrapped_dek"`
	KeyVersion    int    `json:"key_version"`
	PseudonymBody []byte `json:"pseudonym_body,omitempty"`
	AccumBody     []byte `json:"accum_body,omitempty"`
	Tainted       bool   `json:"tainted,omitempty"`
}

// BackingStore persists encrypted Run-scoped D-53/D-55 state in Guard's isolated storage
// (dedicated Guard PostgreSQL DB 001_guard.sql or encrypted local Guard dir, F-405).
type BackingStore interface {
	SaveRunState(ctx context.Context, blob PersistedRunBlob) error
	LoadRunState(ctx context.Context, workspaceID, runID string) (*PersistedRunBlob, error)
	DeleteRunState(ctx context.Context, workspaceID, runID string) error
}

var rePseudonymToken = regexp.MustCompile(`\{\{PII_[A-Z]+_[0-9]+\}\}`)

type runKey struct {
	workspaceID string
	runID       string
}

type encryptedEntry struct {
	category   string
	ciphertext []byte // nonce (12) || AES-256-GCM ciphertext
}

type runState struct {
	dek        []byte // 32-byte per-Run AES-256-GCM DEK (zeroed on PurgeRun)
	wrappedDEK []byte // Wrapped by keysclient/guard (KeyScopeRun) when keyClient != nil
	keyVersion int

	// D-53 pseudonym mapping (zero plaintext stored in map keys or values).
	nextSeq     map[string]int            // category -> monotonic 1-based counter
	hmacToToken map[string]string         // hex(HMAC-SHA256(dek, cat\x00raw)) -> "{{PII_RRN_1}}"
	tokenToEnc  map[string]encryptedEntry // "{{PII_RRN_1}}" -> AES-256-GCM(raw)

	// D-55 cumulative outbound exfiltration state.
	totalSensitiveBytes int
	uniqueSensitive     map[string]struct{} // hex(HMAC-SHA256(dek, cat\x00value))
	tailCiphertext      []byte              // AES-256-GCM encrypted recent outbound tail (<= 4 KiB)

	// F-414 Run-level taint mark & F-442 external read destination tracking.
	injectionTainted  bool
	externalRead      bool
	externalDestHMACs map[string]struct{} // hex(HMAC-SHA256(dek, "EXTDEST"\x00normDest))
}

// ExfilCheckResult summarizes the D-55 cumulative exfiltration state after recording an outbound check.
type ExfilCheckResult struct {
	TotalSensitiveBytes int
	UniqueSensitive     int
	BytesExceeded       bool
	UniqueExceeded      bool
}

// Store holds encrypted per-Run D-53 pseudonym maps, D-55 exfiltration counters,
// and the permanent ended-Run tombstone registry.
type Store struct {
	mu        sync.Mutex
	keyClient RunKeyClient
	backing   BackingStore
	runs      map[runKey]*runState
	endedRuns map[runKey]struct{}
}

// NewStore creates a new Run-scoped D-53/D-55 store. When keyClient is nil,
// standalone ephemeral AES-256-GCM per-Run keys are generated locally.
func NewStore(keyClient RunKeyClient) *Store {
	return NewStoreWithBacking(keyClient, nil)
}

// NewStoreWithBacking creates a Run-scoped D-53/D-55 store backed by an isolated
// Guard persistence store (Guard PG DB or Guard data directory, F-405 / TC-307-8).
func NewStoreWithBacking(keyClient RunKeyClient, backing BackingStore) *Store {
	return &Store{
		keyClient: keyClient,
		backing:   backing,
		runs:      make(map[runKey]*runState),
		endedRuns: make(map[runKey]struct{}),
	}
}

// IsRunEnded reports whether (workspaceID, runID) has been purged/closed.
func (s *Store) IsRunEnded(workspaceID, runID string) bool {
	if runID == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ended := s.endedRuns[runKey{workspaceID: workspaceID, runID: runID}]
	return ended
}

// MarkTainted records F-414 prompt-injection taint on an active Run.
func (s *Store) MarkTainted(ctx context.Context, workspaceID, runID string) error {
	if runID == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.getOrCreateLocked(ctx, workspaceID, runID)
	if err != nil {
		return err
	}
	st.injectionTainted = true
	if err := s.persistLocked(ctx, workspaceID, runID, st); err != nil {
		return err
	}
	return nil
}

// IsTainted reports whether the active Run has an F-414 prompt-injection taint mark.
func (s *Store) IsTainted(workspaceID, runID string) bool {
	if runID == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.runs[runKey{workspaceID: workspaceID, runID: runID}]
	return ok && st.injectionTainted
}

// RecordExternalRead marks the Run as having read external content and indexes
// normalized external destination candidates (emails, hosts, phones) via keyed HMAC
// so F-442 can match destinations without storing plaintext addresses.
func (s *Store) RecordExternalRead(ctx context.Context, workspaceID, runID string, normalizedDests []string) error {
	if runID == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.getOrCreateLocked(ctx, workspaceID, runID)
	if err != nil {
		return err
	}
	st.externalRead = true
	if st.externalDestHMACs == nil {
		st.externalDestHMACs = make(map[string]struct{})
	}
	for _, d := range normalizedDests {
		d = strings.TrimSpace(strings.ToLower(d))
		if d == "" {
			continue
		}
		if len(st.externalDestHMACs) >= 2000 {
			break
		}
		h := computeHMACKey(st.dek, "EXTDEST", d)
		st.externalDestHMACs[h] = struct{}{}
	}
	return s.persistLocked(ctx, workspaceID, runID, st)
}

// HasExternalRead reports whether the Run has recorded any external-provenance read (F-442).
func (s *Store) HasExternalRead(workspaceID, runID string) bool {
	if runID == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.runs[runKey{workspaceID: workspaceID, runID: runID}]
	return ok && st.externalRead
}

// HasExternalDestination reports whether normalizedDest appeared in external content read by this Run (F-442).
func (s *Store) HasExternalDestination(workspaceID, runID, normalizedDest string) bool {
	if runID == "" || strings.TrimSpace(normalizedDest) == "" {
		return false
	}
	d := strings.TrimSpace(strings.ToLower(normalizedDest))
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.runs[runKey{workspaceID: workspaceID, runID: runID}]
	if !ok || len(st.externalDestHMACs) == 0 {
		return false
	}
	h := computeHMACKey(st.dek, "EXTDEST", d)
	_, found := st.externalDestHMACs[h]
	return found
}

// Pseudonymize returns a deterministic Run-scoped placeholder (e.g. {{PII_RRN_1}})
// for (category, rawValue) and stores rawValue encrypted under the Run's AES-256-GCM DEK.
func (s *Store) Pseudonymize(ctx context.Context, workspaceID, runID, category, rawValue string) (string, error) {
	if runID == "" {
		return "", errors.New("pseudonym: run_id is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	st, err := s.getOrCreateLocked(ctx, workspaceID, runID)
	if err != nil {
		return "", err
	}

	tag := categoryTag(category)
	lookupKey := computeHMACKey(st.dek, tag, rawValue)
	if existing, ok := st.hmacToToken[lookupKey]; ok {
		return existing, nil
	}
	if len(st.tokenToEnc) >= MaxPseudonymsPerRun {
		return "", ErrPseudonymLimitExceeded
	}

	seq := st.nextSeq[tag] + 1
	st.nextSeq[tag] = seq
	placeholder := "{{PII_" + tag + "_" + strconv.Itoa(seq) + "}}"

	aad := buildAAD(workspaceID, "guard.pseudonym_mapping", runID, placeholder)
	ct, err := encryptGCM(st.dek, []byte(rawValue), aad)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrKeyOperationFailed, err)
	}

	st.hmacToToken[lookupKey] = placeholder
	st.tokenToEnc[placeholder] = encryptedEntry{
		category:   tag,
		ciphertext: ct,
	}
	if err := s.persistLocked(ctx, workspaceID, runID, st); err != nil {
		return "", err
	}
	return placeholder, nil
}

// Restore replaces valid D-53 placeholders belonging to (workspaceID, runID) with
// their decrypted originals. Unrecognized or cross-Run placeholders are never restored.
// Returns ErrRunEnded if the Run has already ended (QA-19).
func (s *Store) Restore(ctx context.Context, workspaceID, runID, text string) (string, error) {
	return s.RestoreWithOptions(ctx, workspaceID, runID, text, false)
}

// RestoreWithOptions restores valid D-53 placeholders for (workspaceID, runID).
// When maskCardLast4 is true (F-420 Col 3 / F-423 owner in-app display), card numbers
// are restored ONLY as last-4 masked format ("****-****-****-1234").
func (s *Store) RestoreWithOptions(ctx context.Context, workspaceID, runID, text string, maskCardLast4 bool) (string, error) {
	if runID == "" {
		return text, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	k := runKey{workspaceID: workspaceID, runID: runID}
	if _, ended := s.endedRuns[k]; ended {
		return "", ErrRunEnded
	}
	st, ok := s.runs[k]
	if !ok && s.backing != nil {
		loaded, loadErr := s.loadFromBackingLocked(ctx, workspaceID, runID)
		if loadErr != nil {
			// Fail closed whenever placeholders cannot be restored (OD-156 / QA-19 / TC-307-8).
			if strings.Contains(text, "{{PII_") {
				return "", loadErr
			}
			return text, nil
		}
		if loaded != nil {
			st = loaded
			ok = true
		}
	}
	if !ok || len(st.tokenToEnc) == 0 || !strings.Contains(text, "{{PII_") {
		return text, nil
	}

	// When backed by keysclient/guard, verify and unwrap the Run DEK via keys
	// so destroyed Run keys fail closed immediately (OD-156, ADR-015).
	dek := st.dek
	if s.keyClient != nil && len(st.wrappedDEK) > 0 {
		resp, err := s.keyClient.UnwrapDEK(ctx, rpc.UnwrapDEKReq{
			Scope:      rpc.KeyScopeRun,
			ScopeID:    runKeyScopeID(workspaceID, runID),
			Table:      "guard.pseudonym_mapping",
			RecordID:   runID,
			WrappedDEK: st.wrappedDEK,
			KeyVersion: st.keyVersion,
		})
		if err != nil || resp == nil || len(resp.PlaintextDEK) != 32 {
			return "", fmt.Errorf("%w: unwrap run DEK failed", ErrKeyOperationFailed)
		}
		dek = resp.PlaintextDEK
		defer clear(dek)
	}

	var restoreErr error
	out := rePseudonymToken.ReplaceAllStringFunc(text, func(tok string) string {
		if restoreErr != nil {
			return tok
		}
		enc, exists := st.tokenToEnc[tok]
		if !exists {
			// Unknown or forged token: never restore.
			return tok
		}
		aad := buildAAD(workspaceID, "guard.pseudonym_mapping", runID, tok)
		plain, err := decryptGCM(dek, enc.ciphertext, aad)
		if err != nil {
			restoreErr = fmt.Errorf("%w: %v", ErrKeyOperationFailed, err)
			return tok
		}
		res := string(plain)
		clear(plain)
		if maskCardLast4 && enc.category == "CARD" {
			return formatCardLast4(res)
		}
		return res
	})
	if restoreErr != nil {
		return "", restoreErr
	}
	return out, nil
}

// StripPlaceholders replaces all D-53 {{PII_...}} tokens with static non-reversible
// redaction tags (used for external channels F-423/F-437 and GP-8 records F-438).
func StripPlaceholders(text string) string {
	if !strings.Contains(text, "{{PII_") {
		return text
	}
	return rePseudonymToken.ReplaceAllStringFunc(text, func(tok string) string {
		switch {
		case strings.HasPrefix(tok, "{{PII_RRN_"):
			return "[RRN_REDACTED]"
		case strings.HasPrefix(tok, "{{PII_CARD_"):
			return "[CARD_REDACTED]"
		case strings.HasPrefix(tok, "{{PII_BANK_"):
			return "[BANK_REDACTED]"
		case strings.HasPrefix(tok, "{{PII_PASSPORT_"):
			return "[PASSPORT_REDACTED]"
		case strings.HasPrefix(tok, "{{PII_PHONE_"):
			return "[PHONE_REDACTED]"
		case strings.HasPrefix(tok, "{{PII_EMAIL_"):
			return "[EMAIL_REDACTED]"
		default:
			return "[PII_REDACTED]"
		}
	})
}

func formatCardLast4(raw string) string {
	var digits []byte
	for i := 0; i < len(raw); i++ {
		if raw[i] >= '0' && raw[i] <= '9' {
			digits = append(digits, raw[i])
		}
	}
	if len(digits) < 4 {
		return "[CARD_REDACTED]"
	}
	return "****-****-****-" + string(digits[len(digits)-4:])
}

// GetOutboundTail returns the decrypted recent outbound tail (up to MaxTailWindowBytes)
// for split-chunk exfiltration checks (D-55, TC-441-1).
func (s *Store) GetOutboundTail(ctx context.Context, workspaceID, runID string) (string, error) {
	if runID == "" {
		return "", nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	k := runKey{workspaceID: workspaceID, runID: runID}
	if _, ended := s.endedRuns[k]; ended {
		return "", ErrRunEnded
	}
	st, ok := s.runs[k]
	if !ok && s.backing != nil {
		loaded, loadErr := s.loadFromBackingLocked(ctx, workspaceID, runID)
		if loadErr != nil {
			// If keys also rebooted (OD-109 RAM-only Run key wiped), the orphaned pre-reboot
			// blob is unreadable by design. Remove the orphan; subsequent RecordOutbound/WrapDEK
			// STILL fails closed if the Run key was destroyed or keys is unavailable!
			if errors.Is(loadErr, ErrKeyOperationFailed) {
				_ = s.backing.DeleteRunState(ctx, workspaceID, runID)
				return "", nil
			}
			return "", loadErr
		}
		if loaded != nil {
			st = loaded
			ok = true
		}
	}
	if !ok || len(st.tailCiphertext) == 0 {
		return "", nil
	}
	aad := buildAAD(workspaceID, "guard.run_accumulation", runID, "tail")
	plain, err := decryptGCM(st.dek, st.tailCiphertext, aad)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrKeyOperationFailed, err)
	}
	res := string(plain)
	clear(plain)
	return res, nil
}

// SensitiveItem identifies a sensitive token observed on an outbound check for D-55 accounting.
type SensitiveItem struct {
	Category string
	Value    string
}

// RecordOutbound updates D-55 cumulative outbound sensitive bytes, unique sensitive item
// count, and the encrypted recent-chunk tail window for (workspaceID, runID).
func (s *Store) RecordOutbound(ctx context.Context, workspaceID, runID string, sensitiveBytes int, items []SensitiveItem, chunkText string) (*ExfilCheckResult, error) {
	if runID == "" {
		return &ExfilCheckResult{}, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	st, err := s.getOrCreateLocked(ctx, workspaceID, runID)
	if err != nil {
		return nil, err
	}

	if sensitiveBytes > 0 {
		st.totalSensitiveBytes += sensitiveBytes
	}
	for _, item := range items {
		if item.Value == "" {
			continue
		}
		h := computeHMACKey(st.dek, categoryTag(item.Category), item.Value)
		st.uniqueSensitive[h] = struct{}{}
	}

	// Update encrypted recent outbound tail window (<= MaxTailWindowBytes).
	if chunkText != "" {
		var prev string
		if len(st.tailCiphertext) > 0 {
			aad := buildAAD(workspaceID, "guard.run_accumulation", runID, "tail")
			if plain, err := decryptGCM(st.dek, st.tailCiphertext, aad); err == nil {
				prev = string(plain)
				clear(plain)
			}
		}
		combined := prev + chunkText
		if len(combined) > MaxTailWindowBytes {
			combined = combined[len(combined)-MaxTailWindowBytes:]
		}
		aad := buildAAD(workspaceID, "guard.run_accumulation", runID, "tail")
		ct, err := encryptGCM(st.dek, []byte(combined), aad)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrKeyOperationFailed, err)
		}
		clear(st.tailCiphertext)
		st.tailCiphertext = ct
	}

	if err := s.persistLocked(ctx, workspaceID, runID, st); err != nil {
		return nil, err
	}
	res := &ExfilCheckResult{
		TotalSensitiveBytes: st.totalSensitiveBytes,
		UniqueSensitive:     len(st.uniqueSensitive),
		BytesExceeded:       st.totalSensitiveBytes > MaxSensitiveBytesPerRun,
		UniqueExceeded:      len(st.uniqueSensitive) > MaxUniqueSensitiveItemsPerRun,
	}
	return res, nil
}

// PurgeRun immediately zeroes and deletes all D-53 pseudonym mappings and D-55
// accumulation state for (workspaceID, runID), and permanently marks the Run ended
// so any subsequent check or restore fails closed (ADR-015 decision 6, QA-19).
func (s *Store) PurgeRun(workspaceID, runID string) {
	if runID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	k := runKey{workspaceID: workspaceID, runID: runID}
	s.endedRuns[k] = struct{}{}
	if s.backing != nil {
		_ = s.backing.DeleteRunState(context.Background(), workspaceID, runID)
	}

	st, ok := s.runs[k]
	if !ok {
		return
	}
	clear(st.dek)
	clear(st.wrappedDEK)
	clear(st.tailCiphertext)
	for tok, entry := range st.tokenToEnc {
		clear(entry.ciphertext)
		delete(st.tokenToEnc, tok)
	}
	clear(st.hmacToToken)
	clear(st.nextSeq)
	clear(st.uniqueSensitive)
	clear(st.externalDestHMACs)
	delete(s.runs, k)
}

// FindPlaceholders extracts all D-53 placeholder tokens present in text.
func FindPlaceholders(text string) []string {
	if !strings.Contains(text, "{{PII_") {
		return nil
	}
	return rePseudonymToken.FindAllString(text, -1)
}

func (s *Store) getOrCreateLocked(ctx context.Context, workspaceID, runID string) (*runState, error) {
	k := runKey{workspaceID: workspaceID, runID: runID}
	if _, ended := s.endedRuns[k]; ended {
		return nil, ErrRunEnded
	}
	if st, ok := s.runs[k]; ok {
		return st, nil
	}
	if s.backing != nil {
		loaded, loadErr := s.loadFromBackingLocked(ctx, workspaceID, runID)
		if loadErr != nil {
			// If keys also rebooted (OD-109 RAM-only Run key wiped) and engine provisioned a fresh
			// Run key during F-307 startup recovery, the orphaned pre-reboot blob is crypto-shredded
			// by design. Delete the unreadable orphan and fall through to WrapDEK (which STILL fails
			// closed if the Run key is destroyed or keys is unavailable!).
			if errors.Is(loadErr, ErrKeyOperationFailed) {
				_ = s.backing.DeleteRunState(ctx, workspaceID, runID)
			} else {
				return nil, loadErr
			}
		} else if loaded != nil {
			return loaded, nil
		}
	}

	dek := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return nil, fmt.Errorf("%w: generate run DEK: %v", ErrKeyOperationFailed, err)
	}

	var wrapped []byte
	var keyVer int
	if s.keyClient != nil {
		resp, err := s.keyClient.WrapDEK(ctx, rpc.WrapDEKReq{
			Scope:        rpc.KeyScopeRun,
			ScopeID:      runKeyScopeID(workspaceID, runID),
			Table:        "guard.pseudonym_mapping",
			RecordID:     runID,
			PlaintextDEK: dek,
		})
		if err != nil || resp == nil || len(resp.WrappedDEK) == 0 {
			clear(dek)
			return nil, fmt.Errorf("%w: wrap run DEK: %v", ErrKeyOperationFailed, err)
		}
		wrapped = resp.WrappedDEK
		keyVer = resp.KeyVersion
	}

	st := &runState{
		dek:               dek,
		wrappedDEK:        wrapped,
		keyVersion:        keyVer,
		nextSeq:           make(map[string]int),
		hmacToToken:       make(map[string]string),
		tokenToEnc:        make(map[string]encryptedEntry),
		uniqueSensitive:   make(map[string]struct{}),
		externalDestHMACs: make(map[string]struct{}),
	}
	s.runs[k] = st
	return st, nil
}

func categoryTag(category string) string {
	switch strings.ToLower(category) {
	case "rrn":
		return "RRN"
	case "card":
		return "CARD"
	case "phone":
		return "PHONE"
	case "email":
		return "EMAIL"
	case "bank_account", "bank":
		return "BANK"
	case "passport":
		return "PASSPORT"
	default:
		return "PII"
	}
}

func runKeyScopeID(workspaceID, runID string) string {
	return runID
}

func buildAAD(workspaceID, table, runID, itemID string) []byte {
	return []byte(workspaceID + "|" + table + "|" + runID + "|" + itemID)
}

func computeHMACKey(dek []byte, tag, value string) string {
	mac := hmac.New(sha256.New, dek)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(tag)))
	mac.Write(lenBuf[:])
	mac.Write([]byte(tag))
	mac.Write([]byte{0})
	mac.Write([]byte(value))
	return hex.EncodeToString(mac.Sum(nil))
}

func encryptGCM(dek, plaintext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, aad), nil
}

func decryptGCM(dek, sealed, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(sealed) < ns {
		return nil, errors.New("ciphertext too short")
	}
	return gcm.Open(nil, sealed[:ns], sealed[ns:], aad)
}

type persistedPseudonymBody struct {
	NextSeq     map[string]int                      `json:"next_seq"`
	HMACToToken map[string]string                   `json:"hmac_to_token"`
	TokenToEnc  map[string]persistedEncryptedEntry  `json:"token_to_enc"`
}

type persistedEncryptedEntry struct {
	Category   string `json:"category"`
	Ciphertext []byte `json:"ciphertext"`
}

type persistedAccumBody struct {
	TotalSensitiveBytes int      `json:"total_sensitive_bytes"`
	UniqueSensitive     []string `json:"unique_sensitive"`
	TailCiphertext      []byte   `json:"tail_ciphertext,omitempty"`
	InjectionTainted    bool     `json:"injection_tainted"`
	ExternalRead        bool     `json:"external_read,omitempty"`
	ExternalDestHMACs   []string `json:"external_dest_hmacs,omitempty"`
}

func (s *Store) persistLocked(ctx context.Context, workspaceID, runID string, st *runState) error {
	if s.backing == nil || s.keyClient == nil || len(st.wrappedDEK) == 0 {
		// Only persist when wrappedDEK is protected by keys Zone 2 Run key (never persist raw DEKs!).
		return nil
	}
	pMap := make(map[string]persistedEncryptedEntry, len(st.tokenToEnc))
	for tok, e := range st.tokenToEnc {
		pMap[tok] = persistedEncryptedEntry{
			Category:   e.category,
			Ciphertext: append([]byte(nil), e.ciphertext...),
		}
	}
	pPlain, err := json.Marshal(persistedPseudonymBody{
		NextSeq:     st.nextSeq,
		HMACToToken: st.hmacToToken,
		TokenToEnc:  pMap,
	})
	if err != nil {
		return fmt.Errorf("%w: marshal pseudonym state: %v", ErrKeyOperationFailed, err)
	}
	defer clear(pPlain)
	pBody, err := encryptGCM(st.dek, pPlain, buildAAD(workspaceID, "guard.pseudonym_mapping", runID, "state"))
	if err != nil {
		return fmt.Errorf("%w: encrypt pseudonym state: %v", ErrKeyOperationFailed, err)
	}

	uniq := make([]string, 0, len(st.uniqueSensitive))
	for k := range st.uniqueSensitive {
		uniq = append(uniq, k)
	}
	extDests := make([]string, 0, len(st.externalDestHMACs))
	for k := range st.externalDestHMACs {
		extDests = append(extDests, k)
	}
	aPlain, err := json.Marshal(persistedAccumBody{
		TotalSensitiveBytes: st.totalSensitiveBytes,
		UniqueSensitive:     uniq,
		TailCiphertext:      st.tailCiphertext,
		InjectionTainted:    st.injectionTainted,
		ExternalRead:        st.externalRead,
		ExternalDestHMACs:   extDests,
	})
	if err != nil {
		return fmt.Errorf("%w: marshal accum state: %v", ErrKeyOperationFailed, err)
	}
	defer clear(aPlain)
	aBody, err := encryptGCM(st.dek, aPlain, buildAAD(workspaceID, "guard.run_accumulation", runID, "state"))
	if err != nil {
		return fmt.Errorf("%w: encrypt accum state: %v", ErrKeyOperationFailed, err)
	}

	return s.backing.SaveRunState(ctx, PersistedRunBlob{
		WorkspaceID:   workspaceID,
		RunID:         runID,
		WrappedDEK:    append([]byte(nil), st.wrappedDEK...),
		KeyVersion:    st.keyVersion,
		PseudonymBody: pBody,
		AccumBody:     aBody,
		Tainted:       st.injectionTainted,
	})
}

func (s *Store) loadFromBackingLocked(ctx context.Context, workspaceID, runID string) (*runState, error) {
	if s.backing == nil || s.keyClient == nil {
		return nil, nil
	}
	blob, err := s.backing.LoadRunState(ctx, workspaceID, runID)
	if err != nil {
		return nil, fmt.Errorf("%w: load guard backing state: %v", ErrKeyOperationFailed, err)
	}
	if blob == nil || len(blob.WrappedDEK) == 0 {
		return nil, nil
	}
	if blob.WorkspaceID != workspaceID || blob.RunID != runID {
		return nil, fmt.Errorf("%w: workspace/run boundary mismatch on guard backing state", ErrKeyOperationFailed)
	}
	unwrapResp, err := s.keyClient.UnwrapDEK(ctx, rpc.UnwrapDEKReq{
		Scope:      rpc.KeyScopeRun,
		ScopeID:    runKeyScopeID(workspaceID, runID),
		Table:      "guard.pseudonym_mapping",
		RecordID:   runID,
		WrappedDEK: blob.WrappedDEK,
		KeyVersion: blob.KeyVersion,
	})
	if err != nil || unwrapResp == nil || len(unwrapResp.PlaintextDEK) != 32 {
		return nil, fmt.Errorf("%w: unwrap persisted run DEK failed: %v", ErrKeyOperationFailed, err)
	}
	dek := unwrapResp.PlaintextDEK
	st := &runState{
		dek:               dek,
		wrappedDEK:        append([]byte(nil), blob.WrappedDEK...),
		keyVersion:        blob.KeyVersion,
		nextSeq:           make(map[string]int),
		hmacToToken:       make(map[string]string),
		tokenToEnc:        make(map[string]encryptedEntry),
		uniqueSensitive:   make(map[string]struct{}),
		externalDestHMACs: make(map[string]struct{}),
		injectionTainted:  blob.Tainted,
	}
	if len(blob.PseudonymBody) > 0 {
		pPlain, decErr := decryptGCM(dek, blob.PseudonymBody, buildAAD(workspaceID, "guard.pseudonym_mapping", runID, "state"))
		if decErr != nil {
			clear(dek)
			return nil, fmt.Errorf("%w: decrypt pseudonym state: %v", ErrKeyOperationFailed, decErr)
		}
		var pb persistedPseudonymBody
		uErr := json.Unmarshal(pPlain, &pb)
		clear(pPlain)
		if uErr != nil {
			clear(dek)
			return nil, fmt.Errorf("%w: decode pseudonym state: %v", ErrKeyOperationFailed, uErr)
		}
		if pb.NextSeq != nil {
			st.nextSeq = pb.NextSeq
		}
		if pb.HMACToToken != nil {
			st.hmacToToken = pb.HMACToToken
		}
		for tok, e := range pb.TokenToEnc {
			st.tokenToEnc[tok] = encryptedEntry{category: e.Category, ciphertext: e.Ciphertext}
		}
	}
	if len(blob.AccumBody) > 0 {
		aPlain, decErr := decryptGCM(dek, blob.AccumBody, buildAAD(workspaceID, "guard.run_accumulation", runID, "state"))
		if decErr != nil {
			clear(dek)
			return nil, fmt.Errorf("%w: decrypt accum state: %v", ErrKeyOperationFailed, decErr)
		}
		var ab persistedAccumBody
		uErr := json.Unmarshal(aPlain, &ab)
		clear(aPlain)
		if uErr != nil {
			clear(dek)
			return nil, fmt.Errorf("%w: decode accum state: %v", ErrKeyOperationFailed, uErr)
		}
		st.totalSensitiveBytes = ab.TotalSensitiveBytes
		st.tailCiphertext = ab.TailCiphertext
		st.injectionTainted = ab.InjectionTainted || blob.Tainted
		st.externalRead = ab.ExternalRead
		for _, item := range ab.UniqueSensitive {
			st.uniqueSensitive[item] = struct{}{}
		}
		for _, item := range ab.ExternalDestHMACs {
			st.externalDestHMACs[item] = struct{}{}
		}
	}
	s.runs[runKey{workspaceID: workspaceID, runID: runID}] = st
	return st, nil
}
