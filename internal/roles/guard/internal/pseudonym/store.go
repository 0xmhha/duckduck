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

	// F-414 Run-level taint mark.
	injectionTainted bool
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
	runs      map[runKey]*runState
	endedRuns map[runKey]struct{}
}

// NewStore creates a new Run-scoped D-53/D-55 store. When keyClient is nil,
// standalone ephemeral AES-256-GCM per-Run keys are generated locally.
func NewStore(keyClient RunKeyClient) *Store {
	return &Store{
		keyClient: keyClient,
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
	return placeholder, nil
}

// Restore replaces valid D-53 placeholders belonging to (workspaceID, runID) with
// their decrypted originals. Unrecognized or cross-Run placeholders are never restored.
// Returns ErrRunEnded if the Run has already ended (QA-19).
func (s *Store) Restore(ctx context.Context, workspaceID, runID, text string) (string, error) {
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
		return res
	})
	if restoreErr != nil {
		return "", restoreErr
	}
	return out, nil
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
		dek:             dek,
		wrappedDEK:      wrapped,
		keyVersion:      keyVer,
		nextSeq:         make(map[string]int),
		hmacToToken:     make(map[string]string),
		tokenToEnc:      make(map[string]encryptedEntry),
		uniqueSensitive: make(map[string]struct{}),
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
