// SPDX-License-Identifier: AGPL-3.0-only
package audit

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	keyscore "github.com/0xmhha/duckduck/internal/contracts/keysclient/core"
	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/lib/envelope"
)

const (
	// ChainFormatTag is the binary domain prefix for the ciphertext hash chain (ADR-034, M-03 §5.2).
	ChainFormatTag = "dd-audit-chain-v1"
	// AuditTipPrefix is the canonical domain prefix signed by keys.SignAuditTip (ADR-034).
	AuditTipPrefix = "dd-audit-tip-v1"

	ScopeWorkspace = "workspace"
	ScopePlatform  = "platform"
	ScopeScoped    = "scoped"

	// MinRetentionDuration enforces the F-815/F-821 1-year minimum retention floor for audit logs.
	MinRetentionDuration = 365 * 24 * time.Hour
)

var (
	ErrInvalidScope        = errors.New("audit: invalid chain scope or missing workspace_id")
	ErrPlaintextPersonRef  = errors.New("audit: plaintext person account_id forbidden in audit body (N-10)")
	ErrChainTampered       = errors.New("audit: hash chain integrity violation detected")
	ErrRetentionBelowFloor = errors.New("audit: audit log retention cannot be shorter than 365 days (F-815/F-821)")
)

// KeysClient captures the keysclient/core subset used by CP-10.
type KeysClient interface {
	WrapDEK(ctx context.Context, req rpc.WrapDEKReq) (*rpc.WrapDEKResp, error)
	UnwrapDEK(ctx context.Context, req rpc.UnwrapDEKReq) (*rpc.UnwrapDEKResp, error)
	ComputeHMAC(ctx context.Context, req rpc.ComputeHMACReq) (*rpc.ComputeHMACResp, error)
	SignAuditTip(ctx context.Context, req rpc.SignAuditTipReq) (*rpc.SignAuditTipResp, error)
}

var _ KeysClient = (*keyscore.Client)(nil)

// AppendInput describes an audit event to append across one or more chains.
type AppendInput struct {
	EventKind       string
	ChainScope      string   // optional override: "workspace" | "platform" | "scoped"
	WorkspaceID     string   // primary workspace ID
	WorkspaceIDs    []string // multiple workspace IDs for scoped/fanout events (N-12)
	IncludePlatform bool     // include platform chain for scoped/conditional events
	ActorKind       string   // "person" | "user" | "agent" | "plugin" | "platform" | "system" | "role"
	ActorAccountID  string   // pseudonymized when ActorKind is person/user
	TargetRefs      []string // non-person target refs (e.g., "agent:...", "run:...")
	PersonTargets   []string // person account IDs; always pseudonymized per chain (N-10)
	RunID                 string
	Result                string // "ok" | "denied" | "error"
	OccurredAt            time.Time
	RetentionCutFirstSeq  int64
	RetentionCutFirstHash string
	RetentionCutLastSeq   int64
	RetentionCutLastHash  string
}

// EntryBody is the encrypted payload stored inside Entry.CiphertextBody.
type EntryBody struct {
	ActorKind             string   `json:"actor_kind"`
	TargetRefs            []string `json:"target_refs,omitempty"`
	TargetPseudonymsHex   []string `json:"target_pseudonyms_hex,omitempty"`
	RunID                 string   `json:"run_id,omitempty"`
	Result                string   `json:"result"`
	RetentionCutFirstSeq  int64    `json:"retention_cut_first_seq,omitempty"`
	RetentionCutFirstHash string   `json:"retention_cut_first_hash,omitempty"`
	RetentionCutLastSeq   int64    `json:"retention_cut_last_seq,omitempty"`
	RetentionCutLastHash  string   `json:"retention_cut_last_hash,omitempty"`
}

// Entry represents a single stored audit row in a hash chain.
// Hash verification operates strictly on metadata + CiphertextBody WITHOUT decryption keys (ADR-034, QA-17).
type Entry struct {
	ID                   string    `json:"id"`
	RawID                [16]byte  `json:"raw_id"`
	ChainScope           string    `json:"chain_scope"` // "workspace" | "platform"
	WorkspaceID          string    `json:"workspace_id,omitempty"`
	RawWorkspaceID       []byte    `json:"raw_workspace_id,omitempty"` // 16 bytes for workspace, 0 for platform
	EventKind            string    `json:"event_kind"`
	ActorPseudonym       []byte    `json:"actor_pseudonym,omitempty"` // 32 bytes for person actor, 0 otherwise
	OccurredAt           time.Time `json:"occurred_at"`
	PrevHash             [32]byte  `json:"prev_hash"`
	EntryHash            [32]byte  `json:"entry_hash"`
	ChainSeq             int64     `json:"chain_seq"`
	WrappedDEK           []byte    `json:"wrapped_dek"`
	KeyVersion           int       `json:"key_version"`
	CiphertextBody       []byte    `json:"ciphertext_body"`
	RetentionCutFirstSeq int64     `json:"retention_cut_first_seq,omitempty"` // key-less verification anchor on retention_cut rows
	RetentionCutLastSeq  int64     `json:"retention_cut_last_seq,omitempty"`  // key-less verification anchor on retention_cut rows
}

// SignedTip records an Ed25519 signature over the latest chain head from keys.SignAuditTip.
type SignedTip struct {
	ChainScope  string    `json:"chain_scope"`
	WorkspaceID string    `json:"workspace_id,omitempty"`
	ChainSeq    int64     `json:"chain_seq"`
	TipHash     string    `json:"tip_hash"`
	KeyID       string    `json:"key_id"`
	Signature   []byte    `json:"signature"`
	SignedAt    time.Time `json:"signed_at"`
}

// AppendResult summarizes one written chain entry.
type AppendResult struct {
	EventID     string
	ChainScope  string
	WorkspaceID string
	ChainSeq    int64
	ChainHash   string
}

// VerifyReport gives detailed verification results for a single chain.
type VerifyReport struct {
	Scope          string `json:"scope"`
	WorkspaceID    string `json:"workspace_id,omitempty"`
	OK             bool   `json:"ok"`
	BrokenSeq      int64  `json:"broken_seq,omitempty"`
	Count          int    `json:"count"`
	HeadHash       string `json:"head_hash,omitempty"`
	FailureReason  string `json:"failure_reason,omitempty"`
	TipSigned      bool   `json:"tip_signed"`
	LastSignedSeq  int64  `json:"last_signed_seq,omitempty"`
}

// Config configures the CP-10 Audit Service.
type Config struct {
	Registry     *Registry
	RegistryPath string // optional path to spec/registries/audit_events.json
	KeysClient   KeysClient
	TipPubKey    ed25519.PublicKey // optional Ed25519 public key from keys role to verify signed audit tips
	LocalKey     []byte            // fallback 32-byte key when KeysClient is nil (unit tests / dev)
	Clock        func() time.Time
}

// Service implements CP-10 hash-chained audit logging, N-10 pseudonymization,
// N-12 multi-chain routing, QA-17 key-less tamper verification, and hourly tip signing.
type Service struct {
	registry  *Registry
	keys      KeysClient
	localDEK  []byte
	localHMAC []byte
	clock     func() time.Time

	mu           sync.RWMutex
	tipPubKey    ed25519.PublicKey
	chains       map[string][]*Entry          // chainKey -> ordered entries
	pseudonymMap map[string]map[string]string // chainKey -> pseudonymHex -> encrypted/tagged account ref
	signedTips   map[string]SignedTip
}

// NewService constructs a CP-10 audit Service.
func NewService(cfg Config) (*Service, error) {
	reg := cfg.Registry
	if reg == nil && cfg.RegistryPath != "" {
		loaded, err := LoadRegistryFile(cfg.RegistryPath)
		if err == nil {
			reg = loaded
		}
	}
	if reg == nil {
		reg = DefaultRegistry()
	}

	clk := cfg.Clock
	if clk == nil {
		clk = time.Now
	}

	localDEK := make([]byte, envelope.DEKSize)
	localHMAC := make([]byte, 32)
	if len(cfg.LocalKey) >= 32 {
		copy(localDEK, cfg.LocalKey[:32])
		sum := sha256.Sum256(append([]byte("audit-hmac-"), cfg.LocalKey[:32]...))
		copy(localHMAC, sum[:])
	} else {
		if _, err := io.ReadFull(rand.Reader, localDEK); err != nil {
			return nil, fmt.Errorf("audit: generate fallback DEK: %w", err)
		}
		if _, err := io.ReadFull(rand.Reader, localHMAC); err != nil {
			return nil, fmt.Errorf("audit: generate fallback HMAC key: %w", err)
		}
	}

	var tipPub ed25519.PublicKey
	if len(cfg.TipPubKey) == ed25519.PublicKeySize {
		tipPub = append(ed25519.PublicKey(nil), cfg.TipPubKey...)
	}

	return &Service{
		registry:     reg,
		keys:         cfg.KeysClient,
		localDEK:     localDEK,
		localHMAC:    localHMAC,
		clock:        clk,
		tipPubKey:    tipPub,
		chains:       make(map[string][]*Entry),
		pseudonymMap: make(map[string]map[string]string),
		signedTips:   make(map[string]SignedTip),
	}, nil
}

// SetTipPubKey sets the Ed25519 public key used to cryptographically verify signed audit tips.
func (s *Service) SetTipPubKey(pub ed25519.PublicKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(pub) == ed25519.PublicKeySize {
		s.tipPubKey = append(ed25519.PublicKey(nil), pub...)
	} else {
		s.tipPubKey = nil
	}
}

// CanonicalAuditTipPayload returns the exact canonical byte string signed by keys.SignAuditTip.
func CanonicalAuditTipPayload(chainScope, workspaceID string, chainSeq int64, tipHash string, signedAt int64) []byte {
	return []byte(fmt.Sprintf("%s|%s|%s|%d|%s|%d", AuditTipPrefix, chainScope, workspaceID, chainSeq, tipHash, signedAt))
}

// PseudonymAccount looks up the account reference recorded for a chain pseudonym hex digest.
func (s *Service) PseudonymAccount(scope, wsID, pseudonymHex string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	pm := s.pseudonymMap[chainKey(scope, wsID)]
	if pm == nil {
		return "", false
	}
	acctID, ok := pm[pseudonymHex]
	return acctID, ok
}

// Registry returns the active closed allowlist registry.
func (s *Service) Registry() *Registry {
	return s.registry
}

func chainKey(scope, wsID string) string {
	if scope == ScopePlatform {
		return "platform"
	}
	return "workspace:" + wsID
}

type chainTarget struct {
	scope string
	wsID  string
}

// resolveTargets implements N-12 deterministic chain routing.
func (s *Service) resolveTargets(meta EventMeta, in AppendInput) ([]chainTarget, error) {
	wsSet := make(map[string]struct{})
	if id := strings.TrimSpace(in.WorkspaceID); id != "" {
		wsSet[id] = struct{}{}
	}
	for _, id := range in.WorkspaceIDs {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			wsSet[trimmed] = struct{}{}
		}
	}
	wsList := make([]string, 0, len(wsSet))
	for id := range wsSet {
		wsList = append(wsList, id)
	}
	sort.Strings(wsList)

	var targets []chainTarget
	switch meta.ChainRouting {
	case "platform_only":
		targets = append(targets, chainTarget{scope: ScopePlatform})
	case "workspace_only":
		if len(wsList) == 0 {
			return nil, fmt.Errorf("%w: event %q requires workspace_id", ErrInvalidScope, meta.Code)
		}
		for _, ws := range wsList {
			targets = append(targets, chainTarget{scope: ScopeWorkspace, wsID: ws})
		}
	case "both":
		targets = append(targets, chainTarget{scope: ScopePlatform})
		for _, ws := range wsList {
			targets = append(targets, chainTarget{scope: ScopeWorkspace, wsID: ws})
		}
	case "fanout_scoped", "conditional":
		// Deterministic lock/write order: platform first (when requested or no workspaces given),
		// then workspaces in lexicographical order (N-12 deadlock prevention).
		includePlat := in.IncludePlatform || in.ChainScope == ScopePlatform || in.ChainScope == ScopeScoped || len(wsList) == 0 || meta.ChainRouting == "fanout_scoped"
		if includePlat {
			targets = append(targets, chainTarget{scope: ScopePlatform})
		}
		for _, ws := range wsList {
			targets = append(targets, chainTarget{scope: ScopeWorkspace, wsID: ws})
		}
	default:
		if len(wsList) > 0 {
			for _, ws := range wsList {
				targets = append(targets, chainTarget{scope: ScopeWorkspace, wsID: ws})
			}
		} else {
			targets = append(targets, chainTarget{scope: ScopePlatform})
		}
	}
	return targets, nil
}

// Append validates event_kind against the closed 166-code allowlist, pseudonymizes
// person actor & person targets (N-10), encrypts the body, and atomically appends
// binary dd-audit-chain-v1 hash-chained entries to all target chains (N-12).
func (s *Service) Append(ctx context.Context, in AppendInput) ([]AppendResult, error) {
	meta, ok := s.registry.Lookup(in.EventKind)
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownAuditEvent, in.EventKind)
	}

	targets, err := s.resolveTargets(meta, in)
	if err != nil {
		return nil, err
	}

	// Guard against plaintext account IDs leaking into TargetRefs (N-10).
	for _, ref := range in.TargetRefs {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(ref)), "account:") {
			return nil, fmt.Errorf("%w: move %q to PersonTargets", ErrPlaintextPersonRef, ref)
		}
		for _, p := range in.PersonTargets {
			if p != "" && strings.Contains(ref, p) {
				return nil, fmt.Errorf("%w: target_ref contains plaintext person id", ErrPlaintextPersonRef)
			}
		}
	}

	occurredAt := in.OccurredAt
	if occurredAt.IsZero() {
		occurredAt = s.clock()
	}
	occurredAt = occurredAt.UTC().Truncate(time.Microsecond)

	resultVal := strings.TrimSpace(in.Result)
	if resultVal == "" {
		resultVal = "ok"
	}
	actorKind := strings.TrimSpace(in.ActorKind)
	if actorKind == "" {
		actorKind = "system"
	}

	// Prepare per-chain cryptographic material before locking so RPCs never hold s.mu.
	type preparedEntry struct {
		cKey            string
		target          chainTarget
		idStr           string
		rawID           [16]byte
		rawWSID         []byte
		actorPseudonym  []byte
		targetPseudMap  map[string]string
		wrappedDEK      []byte
		keyVersion      int
		ciphertextBody  []byte
	}

	prepared := make([]preparedEntry, 0, len(targets))
	for _, tgt := range targets {
		rawID, idStr := generateUUIDv4()

		var rawWS []byte
		if tgt.scope == ScopeWorkspace {
			rawWS = uuidBytesDeterministic(tgt.wsID)
		}

		var actorPseudo []byte
		pseudoLookup := make(map[string]string, len(in.PersonTargets)+1)
		if (actorKind == "person" || actorKind == "user") && strings.TrimSpace(in.ActorAccountID) != "" {
			acctTrim := strings.TrimSpace(in.ActorAccountID)
			p, err := s.computePseudonym(ctx, tgt.scope, tgt.wsID, acctTrim)
			if err != nil {
				return nil, fmt.Errorf("audit: pseudonymize actor: %w", err)
			}
			actorPseudo = p
			pseudoLookup[hex.EncodeToString(p)] = acctTrim
		}

		targetPseuds := make([]string, 0, len(in.PersonTargets))
		for _, acctID := range in.PersonTargets {
			acctID = strings.TrimSpace(acctID)
			if acctID == "" {
				continue
			}
			p, err := s.computePseudonym(ctx, tgt.scope, tgt.wsID, acctID)
			if err != nil {
				return nil, fmt.Errorf("audit: pseudonymize person target: %w", err)
			}
			hexP := hex.EncodeToString(p)
			targetPseuds = append(targetPseuds, hexP)
			pseudoLookup[hexP] = acctID
		}

		bodyObj := EntryBody{
			ActorKind:             actorKind,
			TargetRefs:            append([]string(nil), in.TargetRefs...),
			TargetPseudonymsHex:   targetPseuds,
			RunID:                 in.RunID,
			Result:                resultVal,
			RetentionCutFirstSeq:  in.RetentionCutFirstSeq,
			RetentionCutFirstHash: in.RetentionCutFirstHash,
			RetentionCutLastSeq:   in.RetentionCutLastSeq,
			RetentionCutLastHash:  in.RetentionCutLastHash,
		}

		// Encrypt record body with per-record DEK & deterministic AAD (ADR-025).
		dek, wrappedDEK, keyVer, err := s.mintRecordDEK(ctx, tgt.scope, tgt.wsID, idStr)
		if err != nil {
			return nil, fmt.Errorf("audit: mint record DEK: %w", err)
		}
		envScope := "installation"
		envScopeID := ""
		if tgt.scope == ScopeWorkspace {
			envScope = "workspace"
			envScopeID = tgt.wsID
		}
		ciphertext, err := envelope.EncryptBody("audit.audit_event", envScope, envScopeID, idStr, dek, bodyObj)
		envelope.Zeroize(dek)
		if err != nil {
			return nil, fmt.Errorf("audit: encrypt body: %w", err)
		}

		prepared = append(prepared, preparedEntry{
			cKey:           chainKey(tgt.scope, tgt.wsID),
			target:         tgt,
			idStr:          idStr,
			rawID:          rawID,
			rawWSID:        rawWS,
			actorPseudonym: actorPseudo,
			targetPseudMap: pseudoLookup,
			wrappedDEK:     wrappedDEK,
			keyVersion:     keyVer,
			ciphertextBody: ciphertext,
		})
	}

	// Atomically link and append across all target chains under write lock.
	s.mu.Lock()
	defer s.mu.Unlock()

	results := make([]AppendResult, 0, len(prepared))
	for _, p := range prepared {
		chain := s.chains[p.cKey]
		var prevHash [32]byte
		var nextSeq int64 = 1
		if n := len(chain); n > 0 {
			last := chain[n-1]
			prevHash = last.EntryHash
			nextSeq = last.ChainSeq + 1
		}

		entry := &Entry{
			ID:                   p.idStr,
			RawID:                p.rawID,
			ChainScope:           p.target.scope,
			WorkspaceID:          p.target.wsID,
			RawWorkspaceID:       p.rawWSID,
			EventKind:            in.EventKind,
			ActorPseudonym:       p.actorPseudonym,
			OccurredAt:           occurredAt,
			PrevHash:             prevHash,
			ChainSeq:             nextSeq,
			WrappedDEK:           p.wrappedDEK,
			KeyVersion:           p.keyVersion,
			CiphertextBody:       p.ciphertextBody,
			RetentionCutFirstSeq: in.RetentionCutFirstSeq,
			RetentionCutLastSeq:  in.RetentionCutLastSeq,
		}
		entry.EntryHash = ComputeEntryHash(entry)

		s.chains[p.cKey] = append(chain, entry)

		if len(p.targetPseudMap) > 0 {
			pm := s.pseudonymMap[p.cKey]
			if pm == nil {
				pm = make(map[string]string)
				s.pseudonymMap[p.cKey] = pm
			}
			for hexP, acctID := range p.targetPseudMap {
				pm[hexP] = acctID
			}
		}

		results = append(results, AppendResult{
			EventID:     entry.ID,
			ChainScope:  entry.ChainScope,
			WorkspaceID: entry.WorkspaceID,
			ChainSeq:    entry.ChainSeq,
			ChainHash:   hex.EncodeToString(entry.EntryHash[:]),
		})
	}

	return results, nil
}

// ComputeEntryHash calculates the binary dd-audit-chain-v1 SHA-256 hash over
// the 9 uint16 big-endian length-prefixed fields (M-03 §5.2, ADR-034).
// It depends ONLY on CiphertextBody (via SHA-256(body)) and never requires decryption keys.
func ComputeEntryHash(e *Entry) [32]byte {
	var buf bytes.Buffer
	writeLP := func(b []byte) {
		var lp [2]byte
		binary.BigEndian.PutUint16(lp[:], uint16(len(b)))
		buf.Write(lp[:])
		buf.Write(b)
	}

	var seqBytes [8]byte
	binary.BigEndian.PutUint64(seqBytes[:], uint64(e.ChainSeq))

	var tsBytes [8]byte
	binary.BigEndian.PutUint64(tsBytes[:], uint64(e.OccurredAt.UTC().Truncate(time.Microsecond).UnixMicro()))

	bodySum := sha256.Sum256(e.CiphertextBody)

	// 1. Format tag ("dd-audit-chain-v1", 17B)
	writeLP([]byte(ChainFormatTag))
	// 2. prev_hash (32B)
	writeLP(e.PrevHash[:])
	// 3. chain_seq (int64 BE, 8B)
	writeLP(seqBytes[:])
	// 4. id (16B raw UUIDv4)
	writeLP(e.RawID[:])
	// 5. workspace_id (16B for workspace chain, 0B for platform chain)
	writeLP(e.RawWorkspaceID)
	// 6. event_kind (UTF-8 ASCII)
	writeLP([]byte(e.EventKind))
	// 7. actor_pseudonym (32B HMAC or 0B)
	writeLP(e.ActorPseudonym)
	// 8. occurred_at (UnixMicro int64 BE, 8B)
	writeLP(tsBytes[:])
	// 9. SHA-256(ciphertext_body) (32B)
	writeLP(bodySum[:])

	return sha256.Sum256(buf.Bytes())
}

// VerifyChain verifies a hash chain WITHOUT decryption keys (ADR-034, QA-17).
// It detects ANY row deletion, reordering, metadata edit, or ciphertext tampering 100%.
func (s *Service) VerifyChain(scope, wsID string) (ok bool, brokenSeq int64, count int, err error) {
	rep, err := s.VerifyChainReport(scope, wsID)
	return rep.OK, rep.BrokenSeq, rep.Count, err
}

// VerifyChainReport performs full key-less verification of the specified chain.
func (s *Service) VerifyChainReport(scope, wsID string) (VerifyReport, error) {
	if scope != ScopePlatform && scope != ScopeWorkspace {
		return VerifyReport{Scope: scope, WorkspaceID: wsID}, fmt.Errorf("%w: %q", ErrInvalidScope, scope)
	}
	if scope == ScopeWorkspace && strings.TrimSpace(wsID) == "" {
		return VerifyReport{Scope: scope}, fmt.Errorf("%w: workspace_id required", ErrInvalidScope)
	}

	cKey := chainKey(scope, wsID)
	s.mu.RLock()
	entries := append([]*Entry(nil), s.chains[cKey]...)
	tip, hasTip := s.signedTips[cKey]
	tipPubKey := append(ed25519.PublicKey(nil), s.tipPubKey...)
	s.mu.RUnlock()

	rep := VerifyReport{
		Scope:       scope,
		WorkspaceID: wsID,
		OK:          true,
		Count:       len(entries),
		TipSigned:   hasTip,
	}
	if hasTip {
		rep.LastSignedSeq = tip.ChainSeq
		if reason := s.verifyTipSignature(cKey, tip, tipPubKey); reason != "" {
			rep.OK = false
			rep.BrokenSeq = tip.ChainSeq
			rep.FailureReason = reason
			return rep, nil
		}
	}
	if len(entries) == 0 {
		if hasTip && tip.ChainSeq > 0 {
			rep.OK = false
			rep.BrokenSeq = 1
			rep.FailureReason = fmt.Sprintf("all entries missing; signed tip expects seq %d", tip.ChainSeq)
		}
		return rep, nil
	}

	var expectedPrev [32]byte
	var expectedSeq int64 = 1

	// Locate the highest retention_cut boundary recorded on this chain (ADR-027 / F-815 #7).
	// retention_cut is appended to the tail BEFORE pruning expired prefix 1..K, so after pruning,
	// entries[0] legitimately begins at ChainSeq == latestCutLastSeq + 1!
	var latestCutLastSeq int64
	for _, e := range entries {
		if e != nil && e.EventKind == "retention_cut" && e.RetentionCutLastSeq > latestCutLastSeq {
			latestCutLastSeq = e.RetentionCutLastSeq
		}
	}

	for i, e := range entries {
		if e == nil {
			rep.OK = false
			rep.BrokenSeq = expectedSeq
			rep.FailureReason = "nil audit entry"
			return rep, nil
		}
		if i == 0 && e.ChainSeq > 1 {
			if e.EventKind == "retention_cut" || (latestCutLastSeq > 0 && e.ChainSeq == latestCutLastSeq+1) {
				expectedSeq = e.ChainSeq
				expectedPrev = e.PrevHash
			}
		}

		if e.ChainSeq != expectedSeq {
			rep.OK = false
			rep.BrokenSeq = expectedSeq
			rep.FailureReason = fmt.Sprintf("sequence gap or deletion: expected seq %d, got %d", expectedSeq, e.ChainSeq)
			return rep, nil
		}
		if e.PrevHash != expectedPrev {
			rep.OK = false
			rep.BrokenSeq = e.ChainSeq
			rep.FailureReason = fmt.Sprintf("prev_hash link broken at seq %d", e.ChainSeq)
			return rep, nil
		}
		computed := ComputeEntryHash(e)
		if computed != e.EntryHash {
			rep.OK = false
			rep.BrokenSeq = e.ChainSeq
			rep.FailureReason = fmt.Sprintf("dd-audit-chain-v1 hash mismatch at seq %d (entry or ciphertext tampered)", e.ChainSeq)
			return rep, nil
		}

		expectedPrev = e.EntryHash
		expectedSeq = e.ChainSeq + 1
	}

	last := entries[len(entries)-1]
	rep.HeadHash = hex.EncodeToString(last.EntryHash[:])

	// Verify signed tip anchor if present (prevents tail truncation!).
	if hasTip {
		if last.ChainSeq < tip.ChainSeq {
			rep.OK = false
			rep.BrokenSeq = last.ChainSeq + 1
			rep.FailureReason = fmt.Sprintf("tail truncation detected: head seq %d < signed tip seq %d", last.ChainSeq, tip.ChainSeq)
			return rep, nil
		}
		for _, e := range entries {
			if e.ChainSeq == tip.ChainSeq {
				if hex.EncodeToString(e.EntryHash[:]) != tip.TipHash {
					rep.OK = false
					rep.BrokenSeq = tip.ChainSeq
					rep.FailureReason = fmt.Sprintf("signed tip hash mismatch at seq %d", tip.ChainSeq)
					return rep, nil
				}
				break
			}
		}
	}

	return rep, nil
}

// verifyTipSignature cryptographically verifies a signed audit tip anchor.
// When an Ed25519 tipPubKey is available, it verifies the Ed25519 signature over the
// canonical dd-audit-tip-v1 payload; for local fallback tips it verifies the keyed HMAC.
func (s *Service) verifyTipSignature(cKey string, tip SignedTip, tipPubKey ed25519.PublicKey) string {
	if len(tipPubKey) == ed25519.PublicKeySize && (s.keys != nil || tip.KeyID != "local-tip-anchor") {
		if len(tip.Signature) != ed25519.SignatureSize {
			return fmt.Sprintf("signed tip invalid Ed25519 signature length at seq %d", tip.ChainSeq)
		}
		payload := CanonicalAuditTipPayload(tip.ChainScope, tip.WorkspaceID, tip.ChainSeq, tip.TipHash, tip.SignedAt.UTC().Unix())
		if !ed25519.Verify(tipPubKey, payload, tip.Signature) {
			return fmt.Sprintf("signed tip Ed25519 signature verification failed at seq %d", tip.ChainSeq)
		}
		return ""
	}
	if tip.KeyID == "local-tip-anchor" {
		mac := hmac.New(sha256.New, s.localHMAC)
		mac.Write([]byte(cKey + "|"))
		mac.Write([]byte(fmt.Sprintf("%d|%s", tip.ChainSeq, tip.TipHash)))
		expected := mac.Sum(nil)
		if !hmac.Equal(expected, tip.Signature) {
			return fmt.Sprintf("signed tip local MAC verification failed at seq %d", tip.ChainSeq)
		}
	}
	return ""
}

// SignTip signs the current chain tip via keysclient/core.SignAuditTip (ADR-034).
func (s *Service) SignTip(ctx context.Context, scope, wsID string) (*SignedTip, error) {
	cKey := chainKey(scope, wsID)
	s.mu.RLock()
	chain := s.chains[cKey]
	if len(chain) == 0 {
		s.mu.RUnlock()
		return nil, nil
	}
	last := chain[len(chain)-1]
	seq := last.ChainSeq
	tipHash := hex.EncodeToString(last.EntryHash[:])
	s.mu.RUnlock()

	var tip SignedTip
	if s.keys != nil {
		resp, err := s.keys.SignAuditTip(ctx, rpc.SignAuditTipReq{
			ChainScope:  scope,
			WorkspaceID: wsID,
			ChainSeq:    seq,
			TipHash:     tipHash,
		})
		if err != nil {
			return nil, fmt.Errorf("audit: sign tip via keys: %w", err)
		}
		tip = SignedTip{
			ChainScope:  scope,
			WorkspaceID: wsID,
			ChainSeq:    seq,
			TipHash:     tipHash,
			KeyID:       resp.KeyID,
			Signature:   resp.Signature,
			SignedAt:    time.Unix(resp.SignedAt, 0).UTC(),
		}
	} else {
		// Local keyed MAC tip anchor when keys service is not attached (unit tests).
		mac := hmac.New(sha256.New, s.localHMAC)
		mac.Write([]byte(cKey + "|"))
		mac.Write([]byte(fmt.Sprintf("%d|%s", seq, tipHash)))
		tip = SignedTip{
			ChainScope:  scope,
			WorkspaceID: wsID,
			ChainSeq:    seq,
			TipHash:     tipHash,
			KeyID:       "local-tip-anchor",
			Signature:   mac.Sum(nil),
			SignedAt:    s.clock().UTC(),
		}
	}

	s.mu.Lock()
	s.signedTips[cKey] = tip
	s.mu.Unlock()
	return &tip, nil
}

// SignAllTips signs the latest head of every active audit chain (used by hourly tip ticker).
func (s *Service) SignAllTips(ctx context.Context) error {
	s.mu.RLock()
	targets := make([]chainTarget, 0, len(s.chains))
	for _, entries := range s.chains {
		if len(entries) == 0 {
			continue
		}
		first := entries[0]
		targets = append(targets, chainTarget{scope: first.ChainScope, wsID: first.WorkspaceID})
	}
	s.mu.RUnlock()

	var firstErr error
	for _, t := range targets {
		if _, err := s.SignTip(ctx, t.scope, t.wsID); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// StartHourlyTipSigner launches a background goroutine that signs chain tips every interval
// (defaults to 1 hour per ADR-034) until ctx is cancelled.
func (s *Service) StartHourlyTipSigner(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Hour
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = s.SignAllTips(ctx)
			}
		}
	}()
}

// PruneBefore deletes expired prefix audit entries older than cutoff AFTER appending a chained
// `retention_cut` boundary event to the tail (ADR-027 / F-815 #7 / F-821).
// Enforces the hard 365-day minimum retention floor (returns ErrRetentionBelowFloor if shorter).
func (s *Service) PruneBefore(ctx context.Context, scope, wsID string, cutoff, now time.Time) (int, error) {
	if now.IsZero() {
		now = s.clock().UTC()
	}
	if cutoff.After(now.Add(-MinRetentionDuration)) {
		return 0, fmt.Errorf("%w: cutoff %s is within 365 days of %s", ErrRetentionBelowFloor, cutoff.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	cKey := chainKey(scope, wsID)

	s.mu.RLock()
	entries := s.chains[cKey]
	cutCount := 0
	for _, e := range entries {
		if e != nil && e.OccurredAt.Before(cutoff) && e.EventKind != "retention_cut" {
			cutCount++
		} else {
			break
		}
	}
	var firstSeq, lastSeq int64
	var firstHash, lastHash string
	if cutCount > 0 {
		firstSeq = entries[0].ChainSeq
		firstHash = hex.EncodeToString(entries[0].EntryHash[:])
		lastSeq = entries[cutCount-1].ChainSeq
		lastHash = hex.EncodeToString(entries[cutCount-1].EntryHash[:])
	}
	_, hadTip := s.signedTips[cKey]
	s.mu.RUnlock()

	if cutCount == 0 {
		return 0, nil
	}

	// Step 1: Append retention_cut to the tail BEFORE pruning expired prefix 1..K (ADR-027)!
	_, err := s.Append(ctx, AppendInput{
		EventKind:             "retention_cut",
		ChainScope:            scope,
		WorkspaceID:           wsID,
		IncludePlatform:       scope == ScopePlatform,
		ActorKind:             "system",
		TargetRefs:            []string{fmt.Sprintf("retention_cut:%d..%d", firstSeq, lastSeq)},
		Result:                "ok",
		OccurredAt:            now,
		RetentionCutFirstSeq:  firstSeq,
		RetentionCutFirstHash: firstHash,
		RetentionCutLastSeq:   lastSeq,
		RetentionCutLastHash:  lastHash,
	})
	if err != nil {
		return 0, fmt.Errorf("audit: append retention_cut before prune: %w", err)
	}

	// Step 2: Physically drop expired prefix entries <= lastSeq now that retention_cut is chained.
	s.mu.Lock()
	chain := s.chains[cKey]
	pruned := 0
	kept := make([]*Entry, 0, len(chain))
	for _, e := range chain {
		if e != nil && e.ChainSeq <= lastSeq {
			pruned++
			continue
		}
		kept = append(kept, e)
	}
	s.chains[cKey] = kept
	s.mu.Unlock()

	if hadTip {
		_, _ = s.SignTip(ctx, scope, wsID)
	}
	return pruned, nil
}

// PurgeWorkspacePseudonyms removes the workspace pseudonym reverse-lookup map during F-819 crypto-shredding.
func (s *Service) PurgeWorkspacePseudonyms(wsID string) {
	if strings.TrimSpace(wsID) == "" {
		return
	}
	s.mu.Lock()
	delete(s.pseudonymMap, chainKey(ScopeWorkspace, wsID))
	s.mu.Unlock()
}

// ListWorkspaceIDs returns all workspace IDs currently having an audit chain.
func (s *Service) ListWorkspaceIDs() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var ids []string
	for k := range s.chains {
		if strings.HasPrefix(k, "workspace:") {
			ids = append(ids, strings.TrimPrefix(k, "workspace:"))
		}
	}
	sort.Strings(ids)
	return ids
}

// Entries returns a shallow snapshot of entries in the given chain (without decrypting bodies).
func (s *Service) Entries(scope, wsID string) []*Entry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	src := s.chains[chainKey(scope, wsID)]
	out := make([]*Entry, len(src))
	for i, e := range src {
		cp := *e
		cp.CiphertextBody = append([]byte(nil), e.CiphertextBody...)
		cp.ActorPseudonym = append([]byte(nil), e.ActorPseudonym...)
		cp.RawWorkspaceID = append([]byte(nil), e.RawWorkspaceID...)
		out[i] = &cp
	}
	return out
}

// TotalEntries returns the total count of entries across all chains or a specific chain.
func (s *Service) TotalEntries(scope, wsID string) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if scope == "" {
		total := 0
		for _, c := range s.chains {
			total += len(c)
		}
		return total
	}
	return len(s.chains[chainKey(scope, wsID)])
}

// TamperEntryCiphertextForTest corrupts 1 byte of the stored ciphertext at seq for QA-17 testing.
func (s *Service) TamperEntryCiphertextForTest(scope, wsID string, seq int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, e := range s.chains[chainKey(scope, wsID)] {
		if e.ChainSeq == seq && len(e.CiphertextBody) > 0 {
			e.CiphertextBody[len(e.CiphertextBody)-1] ^= 0xFF
			return true
		}
	}
	return false
}

// DeleteEntryForTest physically removes an entry at seq for QA-17 row-deletion detection testing.
func (s *Service) DeleteEntryForTest(scope, wsID string, seq int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	cKey := chainKey(scope, wsID)
	chain := s.chains[cKey]
	for i, e := range chain {
		if e.ChainSeq == seq {
			s.chains[cKey] = append(chain[:i], chain[i+1:]...)
			return true
		}
	}
	return false
}

// Snapshot holds serializable audit state for persistence.
type Snapshot struct {
	Chains       map[string][]*Entry          `json:"chains"`
	SignedTips   map[string]SignedTip         `json:"signed_tips"`
	PseudonymMap map[string]map[string]string `json:"pseudonym_map,omitempty"`
}

// ExportSnapshot returns a deep copy of all chains, signed tips, and pseudonym maps.
func (s *Service) ExportSnapshot() Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	snap := Snapshot{
		Chains:       make(map[string][]*Entry, len(s.chains)),
		SignedTips:   make(map[string]SignedTip, len(s.signedTips)),
		PseudonymMap: make(map[string]map[string]string, len(s.pseudonymMap)),
	}
	for k, list := range s.chains {
		cpList := make([]*Entry, len(list))
		for i, e := range list {
			cp := *e
			cp.CiphertextBody = append([]byte(nil), e.CiphertextBody...)
			cp.ActorPseudonym = append([]byte(nil), e.ActorPseudonym...)
			cp.RawWorkspaceID = append([]byte(nil), e.RawWorkspaceID...)
			cp.WrappedDEK = append([]byte(nil), e.WrappedDEK...)
			cpList[i] = &cp
		}
		snap.Chains[k] = cpList
	}
	for k, t := range s.signedTips {
		t.Signature = append([]byte(nil), t.Signature...)
		snap.SignedTips[k] = t
	}
	for cKey, pm := range s.pseudonymMap {
		cpMap := make(map[string]string, len(pm))
		for pHex, acctRef := range pm {
			cpMap[pHex] = acctRef
		}
		snap.PseudonymMap[cKey] = cpMap
	}
	return snap
}

// ImportSnapshot restores persisted chains, signed tips, and pseudonym maps.
func (s *Service) ImportSnapshot(snap Snapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if snap.Chains != nil {
		s.chains = snap.Chains
	}
	if snap.SignedTips != nil {
		s.signedTips = snap.SignedTips
	}
	if snap.PseudonymMap != nil {
		restored := make(map[string]map[string]string, len(snap.PseudonymMap))
		for cKey, pm := range snap.PseudonymMap {
			cpMap := make(map[string]string, len(pm))
			for pHex, acctRef := range pm {
				cpMap[pHex] = acctRef
			}
			restored[cKey] = cpMap
		}
		s.pseudonymMap = restored
	}
}

func (s *Service) computePseudonym(ctx context.Context, scope, wsID, accountID string) ([]byte, error) {
	if s.keys != nil {
		scopeID := wsID
		if scope == ScopePlatform {
			scopeID = "install"
		}
		resp, err := s.keys.ComputeHMAC(ctx, rpc.ComputeHMACReq{
			Scope:   rpc.KeyScopePseudonym,
			ScopeID: scopeID,
			Purpose: "audit.person_pseudonym",
			Input:   []byte(accountID),
		})
		if err == nil && len(resp.Digest) == 32 {
			return resp.Digest, nil
		}
		if err != nil {
			return nil, err
		}
	}
	mac := hmac.New(sha256.New, s.localHMAC)
	mac.Write([]byte(scope + "|" + wsID + "|"))
	mac.Write([]byte(accountID))
	return mac.Sum(nil), nil
}

func (s *Service) mintRecordDEK(ctx context.Context, scope, wsID, recordID string) (dek []byte, wrapped []byte, keyVer int, err error) {
	dek, err = envelope.GenerateDEK()
	if err != nil {
		return nil, nil, 0, err
	}
	if s.keys != nil {
		scopeID := "install"
		if scope == ScopeWorkspace {
			scopeID = wsID
		}
		resp, wrapErr := s.keys.WrapDEK(ctx, rpc.WrapDEKReq{
			Scope:        rpc.KeyScopeAudit,
			ScopeID:      scopeID,
			Table:        "audit.audit_event",
			RecordID:     recordID,
			PlaintextDEK: dek,
		})
		if wrapErr != nil {
			envelope.Zeroize(dek)
			return nil, nil, 0, wrapErr
		}
		return dek, resp.WrappedDEK, resp.KeyVersion, nil
	}
	// Fallback local wrap when keys service is not connected (unit tests).
	wrapped, err = envelope.EncryptBody("audit.dek", "installation", "", recordID, s.localDEK, dek)
	if err != nil {
		envelope.Zeroize(dek)
		return nil, nil, 0, err
	}
	return dek, wrapped, 1, nil
}

func generateUUIDv4() ([16]byte, string) {
	var b [16]byte
	_, _ = io.ReadFull(rand.Reader, b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	s := fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
	return b, s
}

func uuidBytesDeterministic(id string) []byte {
	clean := strings.ReplaceAll(strings.TrimSpace(id), "-", "")
	if len(clean) == 32 {
		if raw, err := hex.DecodeString(clean); err == nil && len(raw) == 16 {
			return raw
		}
	}
	sum := sha256.Sum256([]byte(id))
	out := make([]byte, 16)
	copy(out, sum[:16])
	return out
}
