// SPDX-License-Identifier: AGPL-3.0-only
// Package keystore implements CP-06 DuckDuck's 3-zone key hierarchy, compiled
// TableOwnerACL, AES-256-GCM DEK wrapping/unwrapping with deterministic AAD,
// batched DEK/HMAC operations, crypto-shredding, and Zone 3 Guard proof &
// append-only signed audit tip management (ADR-031, OD-167, OD-169).
package keystore

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
)

const (
	// DefaultGuardKeyTTL is the default rotation period for RAM-only Guard proof Ed25519 keys.
	DefaultGuardKeyTTL = time.Hour

	// DefaultMaxWrapsPerVersion enforces NIST SP 800-38D / ADR-031's 2^31 GCM wrap cap.
	DefaultMaxWrapsPerVersion uint64 = 1 << 31

	// MaxBatchSize bounds BatchUnwrapDEK and BatchHMAC requests against DoS while
	// comfortably supporting 1,000+ item batches (SP-01 / SP-04 / SP-09).
	MaxBatchSize = 4096

	// KeySize is the required symmetric key size in bytes (AES-256 / HMAC-SHA256).
	KeySize = 32

	zone1Magic     = "DDKS01\x00\x00"
	zone1AAD       = "dd-keystore-zone1-v1"
	dekAADPrefix   = "dd-dek-aad-v1"
	auditTipPrefix = "dd-audit-tip-v1"
)

var (
	ErrInvalidConfig        = errors.New("keystore: invalid configuration")
	ErrInsecurePath         = errors.New("keystore: key path must not reside inside PG data directory")
	ErrInsecureKeyFilePerms = errors.New("keystore: key file permissions are too permissive (must have 0077 bits clear)")
	ErrInvalidRootKey       = errors.New("keystore: invalid 256-bit platform master key")
	ErrCorruptKeyStore      = errors.New("keystore: failed to decrypt or parse zone 1 key store")
	ErrAccessDenied         = errors.New("keystore: caller not authorized for key scope or operation")
	ErrTableOwnerMismatch   = errors.New("keystore: caller role does not own target table (TableOwnerACL)")
	ErrRunKeyForbidden      = errors.New("keystore: only guard role may wrap or unwrap Run-scoped DEKs (OD-156, QA-19)")
	ErrKeyNotFound          = errors.New("keystore: key not found")
	ErrKeyVersionNotFound   = errors.New("keystore: key version not found")
	ErrKeyDestroyed         = errors.New("keystore: key has been permanently crypto-shredded")
	ErrInvalidDEK           = errors.New("keystore: invalid DEK payload")
	ErrInvalidArgument      = errors.New("keystore: invalid argument")
	ErrDecryptFailed        = errors.New("keystore: DEK unwrap authentication failed")
	ErrBatchTooLarge        = errors.New("keystore: batch exceeds maximum item limit")
	ErrStoreClosed          = errors.New("keystore: key store is closed")
)

// TableOwnerACL compiles the closed table-to-owner-role mapping (OD-169, phase3-notes.md #33).
// Every DEK Wrap/Unwrap/BatchUnwrap verifies that the F-828 authenticated caller role
// owns the target table. Unknown tables fail closed.
var TableOwnerACL = map[string][]serviceauth.Role{
	// core-owned acct / app / ops / audit / inst / market tables
	"acct.account":                    {serviceauth.RoleCore},
	"acct.login_credential":           {serviceauth.RoleCore},
	"acct.login_session":              {serviceauth.RoleCore},
	"acct.session":                    {serviceauth.RoleCore},
	"acct.notification_address":       {serviceauth.RoleCore},
	"acct.user_preference":            {serviceauth.RoleCore},
	"acct.refresh_token_family":       {serviceauth.RoleCore},
	"acct.reauth_token":               {serviceauth.RoleCore},
	"app.workspace":                   {serviceauth.RoleCore},
	"app.workspace_member":            {serviceauth.RoleCore},
	"app.workspace_invite":            {serviceauth.RoleCore},
	"app.external_connection":         {serviceauth.RoleCore},
	"app.workspace_usage_stat":        {serviceauth.RoleCore},
	"app.plugin_install":              {serviceauth.RoleCore},
	"app.plugin_consent":              {serviceauth.RoleCore},
	"app.agent":                       {serviceauth.RoleCore},
	"app.assembly":                    {serviceauth.RoleCore},
	"app.assembly_working_copy":       {serviceauth.RoleCore},
	"app.brain_version":               {serviceauth.RoleCore},
	"app.brain_working_copy":          {serviceauth.RoleCore},
	"app.brain_change_proposal":       {serviceauth.RoleCore},
	"app.agent_revision":              {serviceauth.RoleCore},
	"app.revision_label":              {serviceauth.RoleCore},
	"app.revision_label_move":         {serviceauth.RoleCore},
	"app.comparison_batch":            {serviceauth.RoleCore},
	"app.trigger_config":              {serviceauth.RoleCore},
	"app.conversation":                {serviceauth.RoleCore},
	"app.conversation_message":        {serviceauth.RoleCore},
	"app.message":                     {serviceauth.RoleCore},
	"app.notification":                {serviceauth.RoleCore},
	"app.notification_rate_counter":   {serviceauth.RoleCore},
	"app.document":                    {serviceauth.RoleCore},
	"app.knowledge_document":          {serviceauth.RoleCore},
	"app.index_chunk":                 {serviceauth.RoleCore},
	"app.knowledge_chunk":             {serviceauth.RoleCore},
	"app.memory_item":                 {serviceauth.RoleCore},
	"ops.realtime_event":              {serviceauth.RoleCore},
	"ops.workspace_job":               {serviceauth.RoleCore},
	"ops.installation_job":            {serviceauth.RoleCore},
	"audit.audit_event":               {serviceauth.RoleCore},
	"audit_pseudo.pseudonym_map":      {serviceauth.RoleCore},
	"inst.installation_config":        {serviceauth.RoleCore},
	"inst.deletion_ledger":            {serviceauth.RoleCore},
	"inst.workspace_deletion_record":  {serviceauth.RoleCore},
	"inst.installation_invite":        {serviceauth.RoleCore},
	"inst.rating_manipulation_signal": {serviceauth.RoleCore},
	"market.catalog_edition":          {serviceauth.RoleCore},
	"market.plugin_package":           {serviceauth.RoleCore},
	"market.verification_report":      {serviceauth.RoleCore},
	"market.plugin_listing":           {serviceauth.RoleCore},
	"market.plugin_rating":            {serviceauth.RoleCore},

	// engine-owned tables
	"app.assembly_cache":       {serviceauth.RoleEngine},
	"app.compiled_brain_cache": {serviceauth.RoleEngine},
	"app.agent_run_state":      {serviceauth.RoleEngine},
	"app.trigger_state":        {serviceauth.RoleEngine},
	"app.processed_event":      {serviceauth.RoleEngine},
	"app.run":                  {serviceauth.RoleEngine},
	"app.run_step":             {serviceauth.RoleEngine},
	"app.tool_call":            {serviceauth.RoleEngine},
	"app.run_checkpoint":       {serviceauth.RoleEngine},
	"app.idempotency_record":   {serviceauth.RoleEngine},
	"app.approval_request":     {serviceauth.RoleEngine},
	"app.approved_recipient":   {serviceauth.RoleEngine},
	"app.site_grant":           {serviceauth.RoleEngine},
	"app.block_choice_request": {serviceauth.RoleEngine},
	"app.limit_counter":        {serviceauth.RoleEngine},
	"app.guard_verdict":        {serviceauth.RoleEngine},
	"app.plugin_storage_item":  {serviceauth.RoleEngine},
	"app.plugin_storage":       {serviceauth.RoleEngine},

	// D-C3 side value table (shared by core, engine, guard under dc3_field scope)
	"app.c3_side_value": {serviceauth.RoleCore, serviceauth.RoleEngine, serviceauth.RoleGuard},

	// egress-owned tables
	"app.proxy_value_map": {serviceauth.RoleEgress},

	// sandboxd-owned tables
	"sandbox.sandbox_record":   {serviceauth.RoleSandboxd},
	"sandbox.sandbox_session":  {serviceauth.RoleSandboxd},
	"sandbox.isolation_scan":   {serviceauth.RoleSandboxd},
	"sandbox.export_artifact":  {serviceauth.RoleSandboxd},
	"sandbox.sandbox_artifact": {serviceauth.RoleSandboxd},

	// guard-owned tables (Guard DB)
	"guard.workspace_guard_rule": {serviceauth.RoleGuard},
	"guard.exception_entry":      {serviceauth.RoleGuard},
	"guard.pseudonym_mapping":    {serviceauth.RoleGuard},
	"guard.run_accumulation":     {serviceauth.RoleGuard},
	"guard.canary_value":         {serviceauth.RoleGuard},

	// keys-internal secret tables (only keys/vault in-process; never external RPC callers)
	"secret.credential":          {serviceauth.RoleKeys},
	"secret.browser_login_state": {serviceauth.RoleKeys},
	"secret.payment_token":       {serviceauth.RoleKeys},
	"secret.secret_entry":        {serviceauth.RoleKeys},
}

// Config configures the 3-zone key store.
type Config struct {
	RootKeyPath        string
	StorePath          string
	AuditTipDir        string
	PGDataDir          string
	GuardKeyTTL        time.Duration
	MaxWrapsPerVersion uint64
	Now                func() time.Time
}

// AuditTipRecord is a single append-only JSONL entry in the Zone 3 audit tip file.
type AuditTipRecord struct {
	ChainScope  string `json:"chain_scope"`
	WorkspaceID string `json:"workspace_id,omitempty"`
	ChainSeq    int64  `json:"chain_seq"`
	TipHash     string `json:"tip_hash"`
	SignedAt    int64  `json:"signed_at"`
	KeyID       string `json:"key_id"`
	Signature   []byte `json:"signature"`
}

type keyVersionEntry struct {
	Version   int    `json:"version"`
	Key       []byte `json:"key"`
	WrapCount uint64 `json:"wrap_count"`
	CreatedAt int64  `json:"created_at"`

	wrapCounter atomic.Uint64 `json:"-"`
	aead        cipher.AEAD   `json:"-"`
}

type versionedKey struct {
	ActiveVersion int                      `json:"active_version"`
	Versions      map[int]*keyVersionEntry `json:"versions"`
}

type workspaceKeyBundle struct {
	WorkspaceID string        `json:"workspace_id"`
	Data        *versionedKey `json:"data"`
	Lookup      *versionedKey `json:"lookup"`
	Pseudonym   *versionedKey `json:"pseudonym"`
	Log         *versionedKey `json:"log"`
	Fingerprint *versionedKey `json:"fingerprint"`
	DC3Field    *versionedKey `json:"dc3_field"`
	CreatedAt   int64         `json:"created_at"`
}

type ed25519KeyRecord struct {
	KeyID      string `json:"key_id"`
	PrivateKey []byte `json:"private_key"`
	PublicKey  []byte `json:"public_key"`
	CreatedAt  int64  `json:"created_at"`
}

// zone1State is the ONLY structure serialized to disk (encrypted under the Platform Master Key).
// Zone 2 Run keys and Zone 3 Guard proof keys are strictly excluded from this structure.
type zone1State struct {
	FormatVersion       int                            `json:"format_version"`
	InstallData         *versionedKey                  `json:"install_data"`
	InstallLookup       *versionedKey                  `json:"install_lookup"`
	InstallPseudonym    *versionedKey                  `json:"install_pseudonym"`
	InstallAudit        *versionedKey                  `json:"install_audit"`
	PlatformSecret      *versionedKey                  `json:"platform_secret"`
	MarketOps           map[string]*versionedKey       `json:"market_ops"`
	Workspaces          map[string]*workspaceKeyBundle `json:"workspaces"`
	Accounts            map[string]*versionedKey       `json:"accounts"`
	AuditTipKey         *ed25519KeyRecord              `json:"audit_tip_key"`
	DestroyedWorkspaces map[string]int64               `json:"destroyed_workspaces,omitempty"`
	DestroyedAccounts   map[string]int64               `json:"destroyed_accounts,omitempty"`
}

type guardKeyPair struct {
	KeyID      string
	PrivateKey ed25519.PrivateKey
	PublicKey  ed25519.PublicKey
	CreatedAt  time.Time
	ExpiresAt  time.Time
}

// Store is DuckDuck's 3-zone key store.
type Store struct {
	rootKeyPath        string
	storePath          string
	auditTipDir        string
	guardKeyTTL        time.Duration
	maxWrapsPerVersion uint64
	nowFn              func() time.Time

	// Zone 1: Active persisted keys encrypted at rest with masterKey.
	mu         sync.RWMutex
	closed     bool
	masterKey  []byte
	masterAEAD cipher.AEAD
	state      *zone1State

	// Zone 2: Strictly RAM-only non-backed-up Run keys (DP-04, QA-19).
	runMu         sync.RWMutex
	runKeys       map[string][]byte
	runAEADs      map[string]cipher.AEAD
	destroyedRuns map[string]struct{}

	// Zone 3: Rotatable RAM-only Guard proof Ed25519 keypair + append-only audit tip file lock.
	guardMu     sync.RWMutex
	guardKey    *guardKeyPair
	guardKeySeq uint64
	auditMu     sync.Mutex
}

// Open loads or bootstraps the 3-zone key store.
func Open(cfg Config) (*Store, error) {
	if cfg.RootKeyPath == "" || cfg.StorePath == "" {
		return nil, fmt.Errorf("%w: RootKeyPath and StorePath are required", ErrInvalidConfig)
	}
	if cfg.AuditTipDir == "" {
		cfg.AuditTipDir = filepath.Join(filepath.Dir(cfg.StorePath), "audit_tips")
	}
	if cfg.GuardKeyTTL <= 0 {
		cfg.GuardKeyTTL = DefaultGuardKeyTTL
	}
	if cfg.MaxWrapsPerVersion == 0 {
		cfg.MaxWrapsPerVersion = DefaultMaxWrapsPerVersion
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	if cfg.PGDataDir != "" {
		if err := ensureOutsideDir(cfg.RootKeyPath, cfg.PGDataDir); err != nil {
			return nil, err
		}
		if err := ensureOutsideDir(cfg.StorePath, cfg.PGDataDir); err != nil {
			return nil, err
		}
	}

	masterKey, err := loadOrBootstrapRootKey(cfg.RootKeyPath)
	if err != nil {
		return nil, err
	}
	masterAEAD, err := newGCM(masterKey)
	if err != nil {
		clear(masterKey)
		return nil, err
	}

	s := &Store{
		rootKeyPath:        cfg.RootKeyPath,
		storePath:          cfg.StorePath,
		auditTipDir:        cfg.AuditTipDir,
		guardKeyTTL:        cfg.GuardKeyTTL,
		maxWrapsPerVersion: cfg.MaxWrapsPerVersion,
		nowFn:              cfg.Now,
		masterKey:          masterKey,
		masterAEAD:         masterAEAD,
		runKeys:            make(map[string][]byte),
		runAEADs:           make(map[string]cipher.AEAD),
		destroyedRuns:      make(map[string]struct{}),
	}

	if err := s.loadOrBootstrapZone1(); err != nil {
		clear(masterKey)
		return nil, err
	}
	if err := s.initGuardKeyPair(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// Close zeroes all sensitive in-memory key material across all 3 zones.
func (s *Store) Close() error {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		if s.state != nil {
			zeroZone1State(s.state)
			s.state = nil
		}
		clear(s.masterKey)
		s.masterKey = nil
		s.masterAEAD = nil
	}
	s.mu.Unlock()

	s.runMu.Lock()
	for id, k := range s.runKeys {
		clear(k)
		delete(s.runKeys, id)
	}
	clear(s.runAEADs)
	s.runMu.Unlock()

	s.guardMu.Lock()
	if s.guardKey != nil {
		clear(s.guardKey.PrivateKey)
		s.guardKey = nil
	}
	s.guardMu.Unlock()

	return nil
}

// AuditTipDir returns the directory where Zone 3 signed audit tip JSONL files are stored.
func (s *Store) AuditTipDir() string {
	return s.auditTipDir
}

// AuditTipPublicKey returns the current Zone 1 Audit Tip Ed25519 key ID and public key.
func (s *Store) AuditTipPublicKey() (string, ed25519.PublicKey, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return "", nil, ErrStoreClosed
	}
	pub := append([]byte(nil), s.state.AuditTipKey.PublicKey...)
	return s.state.AuditTipKey.KeyID, ed25519.PublicKey(pub), nil
}

// BuildDEKAAD builds the deterministic AAD per DP-02:
// dd-dek-aad-v1|<scope>|<scopeID>|<table>|<recordID>.
func BuildDEKAAD(scope rpc.KeyScope, scopeID, table, recordID string) ([]byte, error) {
	if scope == "" || table == "" || recordID == "" {
		return nil, fmt.Errorf("%w: scope, table, and record_id are required", ErrInvalidArgument)
	}
	if strings.ContainsRune(string(scope), '|') ||
		strings.ContainsRune(scopeID, '|') ||
		strings.ContainsRune(table, '|') ||
		strings.ContainsRune(recordID, '|') {
		return nil, fmt.Errorf("%w: AAD fields must not contain '|'", ErrInvalidArgument)
	}
	return []byte(dekAADPrefix + "|" + string(scope) + "|" + scopeID + "|" + table + "|" + recordID), nil
}

// ValidateDEKACL enforces compiled TableOwnerACL and scope/role restrictions (OD-156, OD-169, QA-19).
func ValidateDEKACL(caller serviceauth.Role, scope rpc.KeyScope, table string) error {
	if caller == "" {
		return ErrAccessDenied
	}
	if table == "" {
		return fmt.Errorf("%w: empty table name", ErrTableOwnerMismatch)
	}

	// Crucial security invariant (OD-156, QA-19):
	// Run-scoped DEK wrap/unwrap is permitted ONLY for guard.
	// Engine may only CreateRunKey / DestroyRunKey and must NEVER wrap/unwrap Run DEKs.
	if scope == rpc.KeyScopeRun {
		if caller != serviceauth.RoleGuard {
			return fmt.Errorf("%w: caller=%s", ErrRunKeyForbidden, caller)
		}
		if !isTableOwnedBy(table, caller) {
			return fmt.Errorf("%w: caller=%s table=%s", ErrTableOwnerMismatch, caller, table)
		}
		return nil
	}

	// Reject non-DEK scopes on DEK operations (ADR-031 decision 2: one key per purpose).
	switch scope {
	case rpc.KeyScopeWorkspace:
		if caller != serviceauth.RoleCore &&
			caller != serviceauth.RoleEngine &&
			caller != serviceauth.RoleGuard &&
			caller != serviceauth.RoleEgress &&
			caller != serviceauth.RoleSandboxd &&
			caller != serviceauth.RoleKeys {
			return fmt.Errorf("%w: caller=%s scope=%s", ErrAccessDenied, caller, scope)
		}
		if strings.HasPrefix(table, "acct.") ||
			strings.HasPrefix(table, "inst.") ||
			strings.HasPrefix(table, "market.") ||
			strings.HasPrefix(table, "audit.") ||
			strings.HasPrefix(table, "audit_pseudo.") {
			return fmt.Errorf("%w: table %s cannot use workspace scope", ErrAccessDenied, table)
		}
	case rpc.KeyScopeDC3Field:
		if caller != serviceauth.RoleCore &&
			caller != serviceauth.RoleEngine &&
			caller != serviceauth.RoleGuard {
			return fmt.Errorf("%w: caller=%s scope=%s", ErrAccessDenied, caller, scope)
		}
	case rpc.KeyScopeAccount:
		if caller != serviceauth.RoleCore {
			return fmt.Errorf("%w: caller=%s scope=%s", ErrAccessDenied, caller, scope)
		}
		if !strings.HasPrefix(table, "acct.") {
			return fmt.Errorf("%w: table %s cannot use account scope", ErrAccessDenied, table)
		}
	case rpc.KeyScopeInstall:
		if caller != serviceauth.RoleCore {
			return fmt.Errorf("%w: caller=%s scope=%s", ErrAccessDenied, caller, scope)
		}
		if !strings.HasPrefix(table, "inst.") && table != "audit_pseudo.pseudonym_map" && table != "audit.audit_event" {
			return fmt.Errorf("%w: table %s cannot use install scope", ErrAccessDenied, table)
		}
	case rpc.KeyScopeMarket:
		if caller != serviceauth.RoleCore {
			return fmt.Errorf("%w: caller=%s scope=%s", ErrAccessDenied, caller, scope)
		}
		if !strings.HasPrefix(table, "market.") {
			return fmt.Errorf("%w: table %s cannot use market scope", ErrAccessDenied, table)
		}
	case rpc.KeyScopeAudit:
		if caller != serviceauth.RoleCore {
			return fmt.Errorf("%w: caller=%s scope=%s", ErrAccessDenied, caller, scope)
		}
		if !strings.HasPrefix(table, "audit.") && !strings.HasPrefix(table, "audit_pseudo.") {
			return fmt.Errorf("%w: table %s cannot use audit scope", ErrAccessDenied, table)
		}
	default:
		return fmt.Errorf("%w: scope=%s is not valid for DEK operations", ErrAccessDenied, scope)
	}

	if !isTableOwnedBy(table, caller) {
		return fmt.Errorf("%w: caller=%s table=%s", ErrTableOwnerMismatch, caller, table)
	}
	return nil
}

func isTableOwnedBy(table string, caller serviceauth.Role) bool {
	owners, ok := TableOwnerACL[table]
	if !ok {
		return false
	}
	return slices.Contains(owners, caller)
}

// WrapDEK wraps a plaintext DEK using AES-256-GCM under the requested scope KEK with deterministic AAD.
func (s *Store) WrapDEK(caller serviceauth.Role, req rpc.WrapDEKReq) (*rpc.WrapDEKResp, error) {
	if err := ValidateDEKACL(caller, req.Scope, req.Table); err != nil {
		return nil, err
	}
	if len(req.PlaintextDEK) < 16 || len(req.PlaintextDEK) > 64 {
		return nil, fmt.Errorf("%w: plaintext DEK length %d out of bounds", ErrInvalidDEK, len(req.PlaintextDEK))
	}
	aad, err := BuildDEKAAD(req.Scope, req.ScopeID, req.Table, req.RecordID)
	if err != nil {
		return nil, err
	}

	if req.Scope == rpc.KeyScopeRun {
		return s.wrapRunDEK(req.ScopeID, req.PlaintextDEK, aad)
	}
	return s.wrapZone1DEK(req.Scope, req.ScopeID, req.PlaintextDEK, aad)
}

func (s *Store) wrapRunDEK(runID string, plaintextDEK, aad []byte) (*rpc.WrapDEKResp, error) {
	if runID == "" {
		return nil, fmt.Errorf("%w: run scope_id required", ErrInvalidArgument)
	}
	s.runMu.RLock()
	defer s.runMu.RUnlock()
	if _, destroyed := s.destroyedRuns[runID]; destroyed {
		return nil, fmt.Errorf("%w: run %s", ErrKeyDestroyed, runID)
	}
	aead, ok := s.runAEADs[runID]
	if !ok {
		return nil, fmt.Errorf("%w: run %s", ErrKeyNotFound, runID)
	}
	wrapped, err := sealGCM(aead, plaintextDEK, aad)
	if err != nil {
		return nil, err
	}
	return &rpc.WrapDEKResp{
		WrappedDEK: wrapped,
		KeyVersion: 1,
	}, nil
}

func (s *Store) wrapZone1DEK(scope rpc.KeyScope, scopeID string, plaintextDEK, aad []byte) (*rpc.WrapDEKResp, error) {
	// Fast path under RLock.
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return nil, ErrStoreClosed
	}
	vk, err := s.resolveZone1DEKKeyLocked(scope, scopeID, false)
	if err == nil {
		entry := vk.Versions[vk.ActiveVersion]
		if entry != nil && entry.wrapCounter.Load() < s.maxWrapsPerVersion {
			newCount := entry.wrapCounter.Add(1)
			if newCount <= s.maxWrapsPerVersion {
				wrapped, sealErr := sealGCM(entry.aead, plaintextDEK, aad)
				ver := entry.Version
				s.mu.RUnlock()
				if sealErr != nil {
					return nil, sealErr
				}
				return &rpc.WrapDEKResp{WrappedDEK: wrapped, KeyVersion: ver}, nil
			}
		}
	}
	s.mu.RUnlock()

	// Slow path under write lock (lazily initialize per-market key or rotate when wrap cap reached).
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrStoreClosed
	}
	vk, err = s.resolveZone1DEKKeyLocked(scope, scopeID, scope == rpc.KeyScopeMarket)
	if err != nil {
		return nil, err
	}
	entry := vk.Versions[vk.ActiveVersion]
	if entry == nil {
		return nil, ErrKeyVersionNotFound
	}
	if entry.wrapCounter.Load() >= s.maxWrapsPerVersion {
		rotated, rotErr := s.rotateVersionedKeyLocked(vk)
		if rotErr != nil {
			return nil, rotErr
		}
		if err := s.persistZone1Locked(); err != nil {
			return nil, err
		}
		entry = rotated
	}
	entry.wrapCounter.Add(1)
	wrapped, err := sealGCM(entry.aead, plaintextDEK, aad)
	if err != nil {
		return nil, err
	}
	return &rpc.WrapDEKResp{
		WrappedDEK: wrapped,
		KeyVersion: entry.Version,
	}, nil
}

// UnwrapDEK unwraps a single AES-256-GCM wrapped DEK after verifying ACL and deterministic AAD.
func (s *Store) UnwrapDEK(caller serviceauth.Role, req rpc.UnwrapDEKReq) (*rpc.UnwrapDEKResp, error) {
	if err := ValidateDEKACL(caller, req.Scope, req.Table); err != nil {
		return nil, err
	}
	if req.KeyVersion <= 0 {
		return nil, fmt.Errorf("%w: key_version must be >= 1", ErrInvalidArgument)
	}
	aad, err := BuildDEKAAD(req.Scope, req.ScopeID, req.Table, req.RecordID)
	if err != nil {
		return nil, err
	}

	if req.Scope == rpc.KeyScopeRun {
		return s.unwrapRunDEK(req.ScopeID, req.KeyVersion, req.WrappedDEK, aad)
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, ErrStoreClosed
	}
	vk, err := s.resolveZone1DEKKeyLocked(req.Scope, req.ScopeID, false)
	if err != nil {
		return nil, err
	}
	entry, ok := vk.Versions[req.KeyVersion]
	if !ok || entry == nil {
		return nil, fmt.Errorf("%w: version %d", ErrKeyVersionNotFound, req.KeyVersion)
	}
	pt, err := openGCM(entry.aead, req.WrappedDEK, aad)
	if err != nil {
		return nil, err
	}
	return &rpc.UnwrapDEKResp{PlaintextDEK: pt}, nil
}

func (s *Store) unwrapRunDEK(runID string, version int, wrapped, aad []byte) (*rpc.UnwrapDEKResp, error) {
	if runID == "" {
		return nil, fmt.Errorf("%w: run scope_id required", ErrInvalidArgument)
	}
	if version != 1 {
		return nil, fmt.Errorf("%w: run key version %d", ErrKeyVersionNotFound, version)
	}
	s.runMu.RLock()
	defer s.runMu.RUnlock()
	if _, destroyed := s.destroyedRuns[runID]; destroyed {
		return nil, fmt.Errorf("%w: run %s", ErrKeyDestroyed, runID)
	}
	aead, ok := s.runAEADs[runID]
	if !ok {
		return nil, fmt.Errorf("%w: run %s", ErrKeyNotFound, runID)
	}
	pt, err := openGCM(aead, wrapped, aad)
	if err != nil {
		return nil, err
	}
	return &rpc.UnwrapDEKResp{PlaintextDEK: pt}, nil
}

// BatchUnwrapDEK validates ACL on EVERY item before unwrapping (fail-closed) and
// unwraps all items in a single batch (OD-167, SP-01 / SP-04 / SP-09).
func (s *Store) BatchUnwrapDEK(caller serviceauth.Role, req rpc.BatchUnwrapDEKReq) (*rpc.BatchUnwrapDEKResp, error) {
	if len(req.Items) > MaxBatchSize {
		return nil, fmt.Errorf("%w: %d > %d", ErrBatchTooLarge, len(req.Items), MaxBatchSize)
	}
	if len(req.Items) == 0 {
		return &rpc.BatchUnwrapDEKResp{Items: []rpc.UnwrapDEKResp{}}, nil
	}

	// Phase 1: Validate ACL, KeyVersion, and AAD for EVERY item before revealing any plaintext.
	aads := make([][]byte, len(req.Items))
	hasZone1 := false
	hasRun := false
	for i := range req.Items {
		it := &req.Items[i]
		if err := ValidateDEKACL(caller, it.Scope, it.Table); err != nil {
			return nil, fmt.Errorf("item[%d]: %w", i, err)
		}
		if it.KeyVersion <= 0 {
			return nil, fmt.Errorf("item[%d]: %w: key_version must be >= 1", i, ErrInvalidArgument)
		}
		aad, err := BuildDEKAAD(it.Scope, it.ScopeID, it.Table, it.RecordID)
		if err != nil {
			return nil, fmt.Errorf("item[%d]: %w", i, err)
		}
		aads[i] = aad
		if it.Scope == rpc.KeyScopeRun {
			hasRun = true
		} else {
			hasZone1 = true
		}
	}

	// Phase 2: Acquire required read locks in fixed order (mu before runMu) to avoid deadlock
	// and decrypt all items using cached AEAD instances.
	if hasZone1 {
		s.mu.RLock()
		defer s.mu.RUnlock()
		if s.closed {
			return nil, ErrStoreClosed
		}
	}
	if hasRun {
		s.runMu.RLock()
		defer s.runMu.RUnlock()
	}

	out := make([]rpc.UnwrapDEKResp, len(req.Items))
	for i := range req.Items {
		it := &req.Items[i]
		var aead cipher.AEAD
		if it.Scope == rpc.KeyScopeRun {
			if it.ScopeID == "" {
				zeroUnwrapBatch(out[:i])
				return nil, fmt.Errorf("item[%d]: %w: run scope_id required", i, ErrInvalidArgument)
			}
			if it.KeyVersion != 1 {
				zeroUnwrapBatch(out[:i])
				return nil, fmt.Errorf("item[%d]: %w: run key version %d", i, ErrKeyVersionNotFound, it.KeyVersion)
			}
			if _, destroyed := s.destroyedRuns[it.ScopeID]; destroyed {
				zeroUnwrapBatch(out[:i])
				return nil, fmt.Errorf("item[%d]: %w: run %s", i, ErrKeyDestroyed, it.ScopeID)
			}
			var ok bool
			aead, ok = s.runAEADs[it.ScopeID]
			if !ok {
				zeroUnwrapBatch(out[:i])
				return nil, fmt.Errorf("item[%d]: %w: run %s", i, ErrKeyNotFound, it.ScopeID)
			}
		} else {
			vk, err := s.resolveZone1DEKKeyLocked(it.Scope, it.ScopeID, false)
			if err != nil {
				zeroUnwrapBatch(out[:i])
				return nil, fmt.Errorf("item[%d]: %w", i, err)
			}
			entry, ok := vk.Versions[it.KeyVersion]
			if !ok || entry == nil {
				zeroUnwrapBatch(out[:i])
				return nil, fmt.Errorf("item[%d]: %w: version %d", i, ErrKeyVersionNotFound, it.KeyVersion)
			}
			aead = entry.aead
		}

		pt, err := openGCM(aead, it.WrappedDEK, aads[i])
		if err != nil {
			zeroUnwrapBatch(out[:i])
			return nil, fmt.Errorf("item[%d]: %w", i, err)
		}
		out[i].PlaintextDEK = pt
	}

	return &rpc.BatchUnwrapDEKResp{Items: out}, nil
}

// RewrapDEK re-wraps an existing wrapped DEK under the active version of the same
// scope KEK without ever returning plaintext key material to the caller (F-810).
func (s *Store) RewrapDEK(caller serviceauth.Role, req rpc.RewrapDEKReq) (*rpc.RewrapDEKResp, error) {
	if caller != serviceauth.RoleCore {
		return nil, fmt.Errorf("%w: only core may rewrap DEKs", ErrAccessDenied)
	}
	if req.Scope == rpc.KeyScopeRun {
		return nil, fmt.Errorf("%w: run DEKs cannot be rewrapped", ErrRunKeyForbidden)
	}
	if err := ValidateDEKACL(caller, req.Scope, req.Table); err != nil {
		return nil, err
	}
	if req.KeyVersion <= 0 {
		return nil, fmt.Errorf("%w: key_version must be >= 1", ErrInvalidArgument)
	}
	aad, err := BuildDEKAAD(req.Scope, req.ScopeID, req.Table, req.RecordID)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrStoreClosed
	}
	vk, err := s.resolveZone1DEKKeyLocked(req.Scope, req.ScopeID, false)
	if err != nil {
		return nil, err
	}
	oldEntry, ok := vk.Versions[req.KeyVersion]
	if !ok || oldEntry == nil {
		return nil, fmt.Errorf("%w: version %d", ErrKeyVersionNotFound, req.KeyVersion)
	}
	pt, err := openGCM(oldEntry.aead, req.WrappedDEK, aad)
	if err != nil {
		return nil, err
	}
	defer clear(pt)

	activeEntry := vk.Versions[vk.ActiveVersion]
	if activeEntry == nil {
		return nil, ErrKeyVersionNotFound
	}
	if activeEntry.wrapCounter.Load() >= s.maxWrapsPerVersion {
		rotated, rotErr := s.rotateVersionedKeyLocked(vk)
		if rotErr != nil {
			return nil, rotErr
		}
		if err := s.persistZone1Locked(); err != nil {
			// Roll back uncommitted rotation so old active version stays intact (TC-810-5).
			zeroVersionEntry(rotated)
			delete(vk.Versions, rotated.Version)
			vk.ActiveVersion = activeEntry.Version
			return nil, err
		}
		activeEntry = rotated
	}
	activeEntry.wrapCounter.Add(1)
	wrapped, err := sealGCM(activeEntry.aead, pt, aad)
	if err != nil {
		return nil, err
	}
	return &rpc.RewrapDEKResp{
		WrappedDEK:      wrapped,
		KeyVersion:      activeEntry.Version,
		PreviousVersion: req.KeyVersion,
	}, nil
}

// RotateKey rotates the requested Zone 1 key (or master root key when scope=install & purpose=master_root)
// while preserving prior key versions so existing ciphertexts remain decryptable until rewrapped (F-810).
// On persistence failure, the in-memory rotation is rolled back so old keys stay active (TC-810-5).
func (s *Store) RotateKey(caller serviceauth.Role, req rpc.RotateKeyReq) (*rpc.RotateKeyResp, error) {
	if caller != serviceauth.RoleCore {
		return nil, fmt.Errorf("%w: only core may rotate keys", ErrAccessDenied)
	}
	purpose := strings.ToLower(strings.TrimSpace(req.Purpose))
	if req.Scope == rpc.KeyScopeInstall && purpose == "master_root" {
		return s.rotateMasterRootKey()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrStoreClosed
	}

	var targets []*versionedKey
	switch req.Scope {
	case rpc.KeyScopeWorkspace:
		b, err := s.getWorkspaceBundleLocked(req.ScopeID)
		if err != nil {
			return nil, err
		}
		switch purpose {
		case "", "all":
			targets = []*versionedKey{b.Data, b.Lookup, b.Pseudonym, b.Log, b.Fingerprint, b.DC3Field}
		case "data":
			targets = []*versionedKey{b.Data}
		case "lookup":
			targets = []*versionedKey{b.Lookup}
		case "pseudonym":
			targets = []*versionedKey{b.Pseudonym}
		case "log":
			targets = []*versionedKey{b.Log}
		case "fingerprint":
			targets = []*versionedKey{b.Fingerprint}
		case "dc3_field":
			targets = []*versionedKey{b.DC3Field}
		default:
			return nil, fmt.Errorf("%w: unsupported workspace key purpose %q", ErrInvalidArgument, req.Purpose)
		}
	case rpc.KeyScopeAccount:
		if req.ScopeID == "" {
			return nil, fmt.Errorf("%w: account scope_id required", ErrInvalidArgument)
		}
		if _, destroyed := s.state.DestroyedAccounts[req.ScopeID]; destroyed {
			return nil, fmt.Errorf("%w: account %s", ErrKeyDestroyed, req.ScopeID)
		}
		vk, ok := s.state.Accounts[req.ScopeID]
		if !ok {
			return nil, fmt.Errorf("%w: account %s", ErrKeyNotFound, req.ScopeID)
		}
		targets = []*versionedKey{vk}
	case rpc.KeyScopeInstall:
		switch purpose {
		case "", "data":
			targets = []*versionedKey{s.state.InstallData}
		case "lookup":
			targets = []*versionedKey{s.state.InstallLookup}
		case "pseudonym":
			targets = []*versionedKey{s.state.InstallPseudonym}
		case "platform_secret":
			targets = []*versionedKey{s.state.PlatformSecret}
		case "all":
			targets = []*versionedKey{s.state.InstallData, s.state.InstallLookup, s.state.InstallPseudonym, s.state.InstallAudit, s.state.PlatformSecret}
		default:
			return nil, fmt.Errorf("%w: unsupported install key purpose %q", ErrInvalidArgument, req.Purpose)
		}
	case rpc.KeyScopeAudit:
		targets = []*versionedKey{s.state.InstallAudit}
	case rpc.KeyScopeMarket:
		marketID := req.ScopeID
		if marketID == "" {
			marketID = "default"
		}
		vk, ok := s.state.MarketOps[marketID]
		if !ok {
			return nil, fmt.Errorf("%w: market %s", ErrKeyNotFound, marketID)
		}
		targets = []*versionedKey{vk}
	default:
		return nil, fmt.Errorf("%w: scope %s cannot be rotated", ErrAccessDenied, req.Scope)
	}

	type rollbackItem struct {
		vk      *versionedKey
		prevVer int
		added   *keyVersionEntry
	}
	var rotated []rollbackItem
	rollbackAll := func() {
		for _, item := range rotated {
			zeroVersionEntry(item.added)
			delete(item.vk.Versions, item.added.Version)
			item.vk.ActiveVersion = item.prevVer
		}
	}

	for _, vk := range targets {
		if vk == nil {
			continue
		}
		prevVer := vk.ActiveVersion
		entry, err := s.rotateVersionedKeyLocked(vk)
		if err != nil {
			rollbackAll()
			return nil, err
		}
		rotated = append(rotated, rollbackItem{vk: vk, prevVer: prevVer, added: entry})
	}
	if len(rotated) == 0 {
		return nil, ErrKeyNotFound
	}
	if err := s.persistZone1Locked(); err != nil {
		rollbackAll()
		return nil, err
	}
	return &rpc.RotateKeyResp{
		KeyVersion:      rotated[0].added.Version,
		PreviousVersion: rotated[0].prevVer,
		Status:          "rotated",
	}, nil
}

// rotateMasterRootKey generates a new 256-bit Platform Master Key, re-encrypts the entire
// Zone 1 keystore under it, persists atomically, and ONLY destroys the old master key after
// every key bundle has been safely re-wrapped (F-810 AC-810-7).
func (s *Store) rotateMasterRootKey() (*rpc.RotateKeyResp, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrStoreClosed
	}

	newMaster, err := randomBytes(KeySize)
	if err != nil {
		return nil, err
	}
	newAEAD, err := newGCM(newMaster)
	if err != nil {
		clear(newMaster)
		return nil, err
	}

	// Re-encrypt all Zone 1 workspace/account/install key bundles under the new master key first.
	syncZone1Counters(s.state)
	pt, err := json.Marshal(s.state)
	if err != nil {
		clear(newMaster)
		return nil, fmt.Errorf("marshal zone 1 state: %w", err)
	}
	defer clear(pt)

	enc, err := sealGCM(newAEAD, pt, []byte(zone1AAD))
	if err != nil {
		clear(newMaster)
		return nil, fmt.Errorf("encrypt zone 1 state under new master key: %w", err)
	}
	blob := make([]byte, 0, len(zone1Magic)+len(enc))
	blob = append(blob, zone1Magic...)
	blob = append(blob, enc...)

	// Persist new encrypted store and new master root key; keep old master intact if any write fails.
	prevVer := s.state.FormatVersion
	if prevVer <= 0 {
		prevVer = 1
	}
	if err := WriteFileAtomic(s.storePath, blob, 0o600); err != nil {
		clear(newMaster)
		return nil, err
	}
	if err := WriteFileAtomic(s.rootKeyPath, newMaster, 0o600); err != nil {
		// Restore old encrypted store with old master key so storePath & rootKeyPath never diverge.
		_ = s.persistZone1Locked()
		clear(newMaster)
		return nil, err
	}

	// Only now destroy old master key material (AC-810-7).
	oldMaster := s.masterKey
	s.masterKey = newMaster
	s.masterAEAD = newAEAD
	clear(oldMaster)

	return &rpc.RotateKeyResp{
		KeyVersion:      prevVer + 1,
		PreviousVersion: prevVer,
		Status:          "rotated",
	}, nil
}

// ValidateKeyBackupRetention enforces OD-127 / AC-810-9: key backup retention days
// MUST NOT exceed data backup retention days.
func ValidateKeyBackupRetention(keyBackupDays, dataBackupDays int) error {
	if keyBackupDays <= 0 || dataBackupDays <= 0 {
		return fmt.Errorf("%w: backup retention days must be positive", ErrInvalidArgument)
	}
	if keyBackupDays > dataBackupDays {
		return fmt.Errorf("%w: key backup retention (%dd) cannot exceed data backup retention (%dd) (OD-127)", ErrInvalidArgument, keyBackupDays, dataBackupDays)
	}
	return nil
}

func zeroVersionEntry(e *keyVersionEntry) {
	if e != nil {
		clear(e.Key)
		e.aead = nil
	}
}

// WrapPlatformSecretDEK wraps a DEK under Zone 1's independent Platform Secret Key (ADR-030).
// Intended strictly for internal in-process use by keys/internal/vault.
func (s *Store) WrapPlatformSecretDEK(secretID string, plaintextDEK []byte) ([]byte, int, error) {
	if secretID == "" || strings.ContainsRune(secretID, '|') {
		return nil, 0, fmt.Errorf("%w: invalid secret_id", ErrInvalidArgument)
	}
	if len(plaintextDEK) < 16 || len(plaintextDEK) > 64 {
		return nil, 0, ErrInvalidDEK
	}
	aad := []byte(dekAADPrefix + "|platform_secret|platform|secret.credential|" + secretID)

	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return nil, 0, ErrStoreClosed
	}
	vk := s.state.PlatformSecret
	entry := vk.Versions[vk.ActiveVersion]
	if entry != nil && entry.wrapCounter.Load() < s.maxWrapsPerVersion {
		if entry.wrapCounter.Add(1) <= s.maxWrapsPerVersion {
			wrapped, err := sealGCM(entry.aead, plaintextDEK, aad)
			ver := entry.Version
			s.mu.RUnlock()
			return wrapped, ver, err
		}
	}
	s.mu.RUnlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, 0, ErrStoreClosed
	}
	vk = s.state.PlatformSecret
	entry = vk.Versions[vk.ActiveVersion]
	if entry.wrapCounter.Load() >= s.maxWrapsPerVersion {
		var err error
		entry, err = s.rotateVersionedKeyLocked(vk)
		if err != nil {
			return nil, 0, err
		}
		if err := s.persistZone1Locked(); err != nil {
			return nil, 0, err
		}
	}
	entry.wrapCounter.Add(1)
	wrapped, err := sealGCM(entry.aead, plaintextDEK, aad)
	return wrapped, entry.Version, err
}

// UnwrapPlatformSecretDEK unwraps a DEK previously wrapped by WrapPlatformSecretDEK.
func (s *Store) UnwrapPlatformSecretDEK(secretID string, wrappedDEK []byte, keyVersion int) ([]byte, error) {
	if secretID == "" || strings.ContainsRune(secretID, '|') || keyVersion <= 0 {
		return nil, ErrInvalidArgument
	}
	aad := []byte(dekAADPrefix + "|platform_secret|platform|secret.credential|" + secretID)

	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, ErrStoreClosed
	}
	entry, ok := s.state.PlatformSecret.Versions[keyVersion]
	if !ok || entry == nil {
		return nil, fmt.Errorf("%w: platform secret key version %d", ErrKeyVersionNotFound, keyVersion)
	}
	return openGCM(entry.aead, wrappedDEK, aad)
}

// ValidateHMACACL enforces role-to-HMAC-key-purpose boundaries (ADR-031 decision 9 & 14).
func ValidateHMACACL(caller serviceauth.Role, scope rpc.KeyScope, scopeID, purpose string) error {
	switch scope {
	case rpc.KeyScopeLookup:
		if scopeID == "" || scopeID == "install" {
			// Install lookup key is core-only.
			if caller != serviceauth.RoleCore {
				return fmt.Errorf("%w: caller=%s install lookup", ErrAccessDenied, caller)
			}
			return nil
		}
		// Workspace lookup key: core and engine only.
		if caller != serviceauth.RoleCore && caller != serviceauth.RoleEngine {
			return fmt.Errorf("%w: caller=%s workspace lookup", ErrAccessDenied, caller)
		}
		return nil
	case rpc.KeyScopePseudonym:
		// Pseudonym keys are strictly core (CP-10) only.
		if caller != serviceauth.RoleCore {
			return fmt.Errorf("%w: caller=%s pseudonym", ErrAccessDenied, caller)
		}
		return nil
	case rpc.KeyScopeFingerprint:
		// Fingerprint keys are strictly guard (and internal keys/vault) only (ADR-030 #7, ADR-031 #14).
		if caller != serviceauth.RoleGuard && caller != serviceauth.RoleKeys {
			return fmt.Errorf("%w: caller=%s fingerprint", ErrAccessDenied, caller)
		}
		return nil
	case rpc.KeyScopeLog:
		if caller != serviceauth.RoleCore &&
			caller != serviceauth.RoleEngine &&
			caller != serviceauth.RoleGuard &&
			caller != serviceauth.RoleEgress &&
			caller != serviceauth.RoleSandboxd {
			return fmt.Errorf("%w: caller=%s log", ErrAccessDenied, caller)
		}
		return nil
	case rpc.KeyScopeInstall:
		if caller != serviceauth.RoleCore {
			return fmt.Errorf("%w: caller=%s install hmac", ErrAccessDenied, caller)
		}
		if purpose != "lookup" && purpose != "pseudonym" {
			return fmt.Errorf("%w: unsupported install hmac purpose %q", ErrAccessDenied, purpose)
		}
		return nil
	case rpc.KeyScopeWorkspace:
		switch purpose {
		case "lookup":
			return ValidateHMACACL(caller, rpc.KeyScopeLookup, scopeID, purpose)
		case "pseudonym":
			return ValidateHMACACL(caller, rpc.KeyScopePseudonym, scopeID, purpose)
		case "fingerprint":
			return ValidateHMACACL(caller, rpc.KeyScopeFingerprint, scopeID, purpose)
		case "log":
			return ValidateHMACACL(caller, rpc.KeyScopeLog, scopeID, purpose)
		default:
			return fmt.Errorf("%w: unsupported workspace hmac purpose %q", ErrAccessDenied, purpose)
		}
	default:
		return fmt.Errorf("%w: scope=%s is not valid for HMAC operations", ErrAccessDenied, scope)
	}
}

// ComputeHMAC computes a domain-separated HMAC-SHA256 digest without ever exposing raw key bytes.
func (s *Store) ComputeHMAC(caller serviceauth.Role, req rpc.ComputeHMACReq) (*rpc.ComputeHMACResp, error) {
	if err := ValidateHMACACL(caller, req.Scope, req.ScopeID, req.Purpose); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, ErrStoreClosed
	}
	entry, err := s.resolveHMACKeyLocked(req.Scope, req.ScopeID, req.Purpose)
	if err != nil {
		return nil, err
	}
	return &rpc.ComputeHMACResp{
		Digest:     computeHMACSHA256(entry.Key, req.Purpose, req.Input),
		KeyVersion: entry.Version,
	}, nil
}

// BatchHMAC validates ACL on every item before computing HMAC-SHA256 digests in one batch (OD-167).
func (s *Store) BatchHMAC(caller serviceauth.Role, req rpc.BatchHMACReq) (*rpc.BatchHMACResp, error) {
	if len(req.Items) > MaxBatchSize {
		return nil, fmt.Errorf("%w: %d > %d", ErrBatchTooLarge, len(req.Items), MaxBatchSize)
	}
	if len(req.Items) == 0 {
		return &rpc.BatchHMACResp{Items: []rpc.ComputeHMACResp{}}, nil
	}

	// Phase 1: Validate ACL on every single item before computing any digest.
	for i := range req.Items {
		it := &req.Items[i]
		if err := ValidateHMACACL(caller, it.Scope, it.ScopeID, it.Purpose); err != nil {
			return nil, fmt.Errorf("item[%d]: %w", i, err)
		}
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, ErrStoreClosed
	}

	out := make([]rpc.ComputeHMACResp, len(req.Items))
	for i := range req.Items {
		it := &req.Items[i]
		entry, err := s.resolveHMACKeyLocked(it.Scope, it.ScopeID, it.Purpose)
		if err != nil {
			return nil, fmt.Errorf("item[%d]: %w", i, err)
		}
		out[i] = rpc.ComputeHMACResp{
			Digest:     computeHMACSHA256(entry.Key, it.Purpose, it.Input),
			KeyVersion: entry.Version,
		}
	}
	return &rpc.BatchHMACResp{Items: out}, nil
}

// CreateWorkspaceKeys creates an independent 6-key Workspace Key Bundle (D-84) in Zone 1.
func (s *Store) CreateWorkspaceKeys(caller serviceauth.Role, workspaceID string) (*rpc.ScopeKeyResp, error) {
	if caller != serviceauth.RoleCore {
		return nil, fmt.Errorf("%w: only core may create workspace keys", ErrAccessDenied)
	}
	if workspaceID == "" || strings.ContainsRune(workspaceID, '|') {
		return nil, fmt.Errorf("%w: invalid workspace_id", ErrInvalidArgument)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrStoreClosed
	}
	if _, destroyed := s.state.DestroyedWorkspaces[workspaceID]; destroyed {
		return nil, fmt.Errorf("%w: workspace %s", ErrKeyDestroyed, workspaceID)
	}
	if existing, ok := s.state.Workspaces[workspaceID]; ok {
		return &rpc.ScopeKeyResp{
			KeyVersion: existing.Data.ActiveVersion,
			Status:     "active",
		}, nil
	}

	nowUnix := s.nowFn().UTC().Unix()
	bundle, err := newWorkspaceKeyBundle(workspaceID, nowUnix)
	if err != nil {
		return nil, err
	}
	s.state.Workspaces[workspaceID] = bundle
	if err := s.persistZone1Locked(); err != nil {
		zeroWorkspaceBundle(bundle)
		delete(s.state.Workspaces, workspaceID)
		return nil, err
	}
	return &rpc.ScopeKeyResp{
		KeyVersion: bundle.Data.ActiveVersion,
		Status:     "active",
	}, nil
}

// DestroyWorkspaceKeys permanently crypto-shreds all keys for a workspace (ADR-032).
func (s *Store) DestroyWorkspaceKeys(caller serviceauth.Role, workspaceID string) (*rpc.ScopeKeyResp, error) {
	if caller != serviceauth.RoleCore {
		return nil, fmt.Errorf("%w: only core may destroy workspace keys", ErrAccessDenied)
	}
	if workspaceID == "" {
		return nil, fmt.Errorf("%w: invalid workspace_id", ErrInvalidArgument)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrStoreClosed
	}
	if _, destroyed := s.state.DestroyedWorkspaces[workspaceID]; destroyed {
		return &rpc.ScopeKeyResp{KeyVersion: 0, Status: "destroyed"}, nil
	}
	bundle, ok := s.state.Workspaces[workspaceID]
	if !ok {
		return nil, fmt.Errorf("%w: workspace %s", ErrKeyNotFound, workspaceID)
	}
	prevVer := bundle.Data.ActiveVersion
	zeroWorkspaceBundle(bundle)
	delete(s.state.Workspaces, workspaceID)
	s.state.DestroyedWorkspaces[workspaceID] = s.nowFn().UTC().Unix()
	if err := s.persistZone1Locked(); err != nil {
		return nil, err
	}
	return &rpc.ScopeKeyResp{KeyVersion: prevVer, Status: "destroyed"}, nil
}

// CreateAccountKey creates an independent 256-bit Account Key (D-95) in Zone 1.
func (s *Store) CreateAccountKey(caller serviceauth.Role, accountID string) (*rpc.ScopeKeyResp, error) {
	if caller != serviceauth.RoleCore {
		return nil, fmt.Errorf("%w: only core may create account keys", ErrAccessDenied)
	}
	if accountID == "" || strings.ContainsRune(accountID, '|') {
		return nil, fmt.Errorf("%w: invalid account_id", ErrInvalidArgument)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrStoreClosed
	}
	if _, destroyed := s.state.DestroyedAccounts[accountID]; destroyed {
		return nil, fmt.Errorf("%w: account %s", ErrKeyDestroyed, accountID)
	}
	if existing, ok := s.state.Accounts[accountID]; ok {
		return &rpc.ScopeKeyResp{
			KeyVersion: existing.ActiveVersion,
			Status:     "active",
		}, nil
	}

	vk, err := newVersionedKey(s.nowFn().UTC().Unix())
	if err != nil {
		return nil, err
	}
	s.state.Accounts[accountID] = vk
	if err := s.persistZone1Locked(); err != nil {
		zeroVersionedKey(vk)
		delete(s.state.Accounts, accountID)
		return nil, err
	}
	return &rpc.ScopeKeyResp{
		KeyVersion: vk.ActiveVersion,
		Status:     "active",
	}, nil
}

// DestroyAccountKey permanently crypto-shreds an Account Key (D-95).
func (s *Store) DestroyAccountKey(caller serviceauth.Role, accountID string) (*rpc.ScopeKeyResp, error) {
	if caller != serviceauth.RoleCore {
		return nil, fmt.Errorf("%w: only core may destroy account keys", ErrAccessDenied)
	}
	if accountID == "" {
		return nil, fmt.Errorf("%w: invalid account_id", ErrInvalidArgument)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, ErrStoreClosed
	}
	if _, destroyed := s.state.DestroyedAccounts[accountID]; destroyed {
		return &rpc.ScopeKeyResp{KeyVersion: 0, Status: "destroyed"}, nil
	}
	vk, ok := s.state.Accounts[accountID]
	if !ok {
		return nil, fmt.Errorf("%w: account %s", ErrKeyNotFound, accountID)
	}
	prevVer := vk.ActiveVersion
	zeroVersionedKey(vk)
	delete(s.state.Accounts, accountID)
	s.state.DestroyedAccounts[accountID] = s.nowFn().UTC().Unix()
	if err := s.persistZone1Locked(); err != nil {
		return nil, err
	}
	return &rpc.ScopeKeyResp{KeyVersion: prevVer, Status: "destroyed"}, nil
}

// CreateRunKey allocates a strictly RAM-only 256-bit Run Key in Zone 2 (DP-04, QA-19, OD-156).
// Never writes to disk or backup, and never returns raw key material to the caller.
func (s *Store) CreateRunKey(caller serviceauth.Role, runID string) (*rpc.ScopeKeyResp, error) {
	if caller != serviceauth.RoleEngine {
		return nil, fmt.Errorf("%w: only engine may create run keys", ErrAccessDenied)
	}
	if runID == "" || strings.ContainsRune(runID, '|') {
		return nil, fmt.Errorf("%w: invalid run_id", ErrInvalidArgument)
	}

	s.runMu.Lock()
	defer s.runMu.Unlock()
	if _, destroyed := s.destroyedRuns[runID]; destroyed {
		return nil, fmt.Errorf("%w: run %s", ErrKeyDestroyed, runID)
	}
	if _, exists := s.runKeys[runID]; exists {
		return &rpc.ScopeKeyResp{KeyVersion: 1, Status: "active"}, nil
	}

	key, err := randomBytes(KeySize)
	if err != nil {
		return nil, err
	}
	aead, err := newGCM(key)
	if err != nil {
		clear(key)
		return nil, err
	}
	s.runKeys[runID] = key
	s.runAEADs[runID] = aead
	return &rpc.ScopeKeyResp{KeyVersion: 1, Status: "active"}, nil
}

// DestroyRunKey zeroes and removes a RAM-only Zone 2 Run Key so subsequent unwraps fail closed (QA-19).
func (s *Store) DestroyRunKey(caller serviceauth.Role, runID string) (*rpc.ScopeKeyResp, error) {
	if caller != serviceauth.RoleEngine {
		return nil, fmt.Errorf("%w: only engine may destroy run keys", ErrAccessDenied)
	}
	if runID == "" {
		return nil, fmt.Errorf("%w: invalid run_id", ErrInvalidArgument)
	}

	s.runMu.Lock()
	defer s.runMu.Unlock()
	if _, destroyed := s.destroyedRuns[runID]; destroyed {
		return &rpc.ScopeKeyResp{KeyVersion: 0, Status: "destroyed"}, nil
	}
	key, ok := s.runKeys[runID]
	if !ok {
		return nil, fmt.Errorf("%w: run %s", ErrKeyNotFound, runID)
	}
	clear(key)
	delete(s.runKeys, runID)
	delete(s.runAEADs, runID)
	s.destroyedRuns[runID] = struct{}{}
	return &rpc.ScopeKeyResp{KeyVersion: 1, Status: "destroyed"}, nil
}

// GetGuardSigningKey returns the Zone 3 Guard proof Ed25519 signing keypair (guard role ONLY).
func (s *Store) GetGuardSigningKey(caller serviceauth.Role) (*rpc.GuardSigningKeyResp, error) {
	if caller != serviceauth.RoleGuard {
		return nil, fmt.Errorf("%w: only guard may fetch guard signing key", ErrAccessDenied)
	}
	kp, err := s.ensureFreshGuardKeyPair()
	if err != nil {
		return nil, err
	}
	return &rpc.GuardSigningKeyResp{
		KeyID:      kp.KeyID,
		PrivateKey: append([]byte(nil), kp.PrivateKey...),
		PublicKey:  append([]byte(nil), kp.PublicKey...),
		ExpiresAt:  kp.ExpiresAt.UTC().Unix(),
	}, nil
}

// GetGuardPublicKey returns the Zone 3 Guard proof Ed25519 public key (engine, egress, sandboxd, guard).
func (s *Store) GetGuardPublicKey(caller serviceauth.Role) (*rpc.GuardPublicKeyResp, error) {
	if caller != serviceauth.RoleEngine &&
		caller != serviceauth.RoleEgress &&
		caller != serviceauth.RoleSandboxd &&
		caller != serviceauth.RoleGuard {
		return nil, fmt.Errorf("%w: caller %s not allowed to fetch guard public key", ErrAccessDenied, caller)
	}
	kp, err := s.ensureFreshGuardKeyPair()
	if err != nil {
		return nil, err
	}
	return &rpc.GuardPublicKeyResp{
		KeyID:     kp.KeyID,
		PublicKey: append([]byte(nil), kp.PublicKey...),
		ExpiresAt: kp.ExpiresAt.UTC().Unix(),
	}, nil
}

// RotateGuardSigningKey rotates the Zone 3 RAM-only Guard proof Ed25519 keypair immediately.
func (s *Store) RotateGuardSigningKey() (*rpc.GuardPublicKeyResp, error) {
	s.guardMu.Lock()
	defer s.guardMu.Unlock()
	kp, err := s.rotateGuardKeyPairLocked()
	if err != nil {
		return nil, err
	}
	return &rpc.GuardPublicKeyResp{
		KeyID:     kp.KeyID,
		PublicKey: append([]byte(nil), kp.PublicKey...),
		ExpiresAt: kp.ExpiresAt.UTC().Unix(),
	}, nil
}

// SignAuditTip signs an audit chain tip with the Audit Tip Ed25519 key and appends
// the signed record to the Zone 3 append-only audit tip file (mode 0644, readable by core).
func (s *Store) SignAuditTip(caller serviceauth.Role, req rpc.SignAuditTipReq) (*rpc.SignAuditTipResp, error) {
	if caller != serviceauth.RoleCore {
		return nil, fmt.Errorf("%w: only core may sign audit chain tips", ErrAccessDenied)
	}
	if !isSafeIdentifier(req.ChainScope) || req.TipHash == "" || req.ChainSeq < 0 {
		return nil, fmt.Errorf("%w: invalid audit tip request", ErrInvalidArgument)
	}
	if req.ChainScope == "workspace" && !isSafeIdentifier(req.WorkspaceID) {
		return nil, fmt.Errorf("%w: valid workspace_id required for workspace audit chain", ErrInvalidArgument)
	}
	if req.WorkspaceID != "" && !isSafeIdentifier(req.WorkspaceID) {
		return nil, fmt.Errorf("%w: invalid workspace_id", ErrInvalidArgument)
	}

	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return nil, ErrStoreClosed
	}
	keyID := s.state.AuditTipKey.KeyID
	privKey := ed25519.PrivateKey(append([]byte(nil), s.state.AuditTipKey.PrivateKey...))
	s.mu.RUnlock()
	defer clear(privKey)

	signedAt := s.nowFn().UTC().Unix()
	msg := CanonicalAuditTipPayload(req.ChainScope, req.WorkspaceID, req.ChainSeq, req.TipHash, signedAt)
	sig := ed25519.Sign(privKey, msg)

	rec := AuditTipRecord{
		ChainScope:  req.ChainScope,
		WorkspaceID: req.WorkspaceID,
		ChainSeq:    req.ChainSeq,
		TipHash:     req.TipHash,
		SignedAt:    signedAt,
		KeyID:       keyID,
		Signature:   sig,
	}
	if err := s.appendAuditTipRecord(rec); err != nil {
		return nil, err
	}

	return &rpc.SignAuditTipResp{
		KeyID:     keyID,
		Signature: sig,
		SignedAt:  signedAt,
	}, nil
}

// GetAuditPublicKey returns the Ed25519 public key used by SignAuditTip so core
// can cryptographically verify signed audit chain tips (F-815, ADR-034).
func (s *Store) GetAuditPublicKey(caller serviceauth.Role) (*rpc.AuditPublicKeyResp, error) {
	if caller != serviceauth.RoleCore {
		return nil, fmt.Errorf("%w: only core may fetch audit tip public key", ErrAccessDenied)
	}
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return nil, ErrStoreClosed
	}
	keyID := s.state.AuditTipKey.KeyID
	pub := append([]byte(nil), s.state.AuditTipKey.PublicKey...)
	s.mu.RUnlock()
	if len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("keystore: audit tip public key unavailable")
	}
	return &rpc.AuditPublicKeyResp{
		KeyID:     keyID,
		PublicKey: pub,
	}, nil
}

// CanonicalAuditTipPayload returns the canonical byte string signed by SignAuditTip.
func CanonicalAuditTipPayload(chainScope, workspaceID string, chainSeq int64, tipHash string, signedAt int64) []byte {
	return []byte(fmt.Sprintf("%s|%s|%s|%d|%s|%d", auditTipPrefix, chainScope, workspaceID, chainSeq, tipHash, signedAt))
}

// VerifyAuditTipSignature verifies an Ed25519 audit tip signature against pub.
func VerifyAuditTipSignature(pub ed25519.PublicKey, rec AuditTipRecord) bool {
	if len(pub) != ed25519.PublicKeySize || len(rec.Signature) != ed25519.SignatureSize {
		return false
	}
	msg := CanonicalAuditTipPayload(rec.ChainScope, rec.WorkspaceID, rec.ChainSeq, rec.TipHash, rec.SignedAt)
	return ed25519.Verify(pub, msg, rec.Signature)
}

func (s *Store) appendAuditTipRecord(rec AuditTipRecord) error {
	s.auditMu.Lock()
	defer s.auditMu.Unlock()

	if err := os.MkdirAll(s.auditTipDir, 0o755); err != nil {
		return fmt.Errorf("create audit tip dir: %w", err)
	}
	suffix := "platform"
	if rec.WorkspaceID != "" {
		suffix = rec.WorkspaceID
	}
	filePath := filepath.Join(s.auditTipDir, rec.ChainScope+"_"+suffix+".tips.jsonl")

	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return fmt.Errorf("open audit tip file: %w", err)
	}
	defer f.Close()

	if err := f.Chmod(0o644); err != nil {
		return fmt.Errorf("chmod audit tip file: %w", err)
	}
	if _, err := f.Write(line); err != nil {
		return fmt.Errorf("write audit tip record: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync audit tip file: %w", err)
	}
	return nil
}

// --- Internal helpers ---

func (s *Store) initGuardKeyPair() error {
	s.guardMu.Lock()
	defer s.guardMu.Unlock()
	_, err := s.rotateGuardKeyPairLocked()
	return err
}

func (s *Store) ensureFreshGuardKeyPair() (*guardKeyPair, error) {
	now := s.nowFn().UTC()

	s.guardMu.RLock()
	if s.guardKey != nil && now.Before(s.guardKey.ExpiresAt) {
		kp := &guardKeyPair{
			KeyID:      s.guardKey.KeyID,
			PrivateKey: append([]byte(nil), s.guardKey.PrivateKey...),
			PublicKey:  append([]byte(nil), s.guardKey.PublicKey...),
			CreatedAt:  s.guardKey.CreatedAt,
			ExpiresAt:  s.guardKey.ExpiresAt,
		}
		s.guardMu.RUnlock()
		return kp, nil
	}
	s.guardMu.RUnlock()

	s.guardMu.Lock()
	defer s.guardMu.Unlock()
	if s.guardKey == nil || !now.Before(s.guardKey.ExpiresAt) {
		if _, err := s.rotateGuardKeyPairLocked(); err != nil {
			return nil, err
		}
	}
	return &guardKeyPair{
		KeyID:      s.guardKey.KeyID,
		PrivateKey: append([]byte(nil), s.guardKey.PrivateKey...),
		PublicKey:  append([]byte(nil), s.guardKey.PublicKey...),
		CreatedAt:  s.guardKey.CreatedAt,
		ExpiresAt:  s.guardKey.ExpiresAt,
	}, nil
}

func (s *Store) rotateGuardKeyPairLocked() (*guardKeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate guard ed25519 key: %w", err)
	}
	suffix, err := randomBytes(4)
	if err != nil {
		clear(priv)
		return nil, err
	}
	s.guardKeySeq++
	now := s.nowFn().UTC()
	if s.guardKey != nil {
		clear(s.guardKey.PrivateKey)
	}
	s.guardKey = &guardKeyPair{
		KeyID:      fmt.Sprintf("gk-%d-%s", s.guardKeySeq, hex.EncodeToString(suffix)),
		PrivateKey: priv,
		PublicKey:  pub,
		CreatedAt:  now,
		ExpiresAt:  now.Add(s.guardKeyTTL),
	}
	return s.guardKey, nil
}

func (s *Store) resolveZone1DEKKeyLocked(scope rpc.KeyScope, scopeID string, createMarketIfMissing bool) (*versionedKey, error) {
	switch scope {
	case rpc.KeyScopeWorkspace:
		if scopeID == "" {
			return nil, fmt.Errorf("%w: workspace scope_id required", ErrInvalidArgument)
		}
		if _, destroyed := s.state.DestroyedWorkspaces[scopeID]; destroyed {
			return nil, fmt.Errorf("%w: workspace %s", ErrKeyDestroyed, scopeID)
		}
		b, ok := s.state.Workspaces[scopeID]
		if !ok {
			return nil, fmt.Errorf("%w: workspace %s", ErrKeyNotFound, scopeID)
		}
		return b.Data, nil
	case rpc.KeyScopeDC3Field:
		if scopeID == "" {
			return nil, fmt.Errorf("%w: workspace scope_id required for dc3_field", ErrInvalidArgument)
		}
		if _, destroyed := s.state.DestroyedWorkspaces[scopeID]; destroyed {
			return nil, fmt.Errorf("%w: workspace %s", ErrKeyDestroyed, scopeID)
		}
		b, ok := s.state.Workspaces[scopeID]
		if !ok {
			return nil, fmt.Errorf("%w: workspace %s", ErrKeyNotFound, scopeID)
		}
		return b.DC3Field, nil
	case rpc.KeyScopeAccount:
		if scopeID == "" {
			return nil, fmt.Errorf("%w: account scope_id required", ErrInvalidArgument)
		}
		if _, destroyed := s.state.DestroyedAccounts[scopeID]; destroyed {
			return nil, fmt.Errorf("%w: account %s", ErrKeyDestroyed, scopeID)
		}
		vk, ok := s.state.Accounts[scopeID]
		if !ok {
			return nil, fmt.Errorf("%w: account %s", ErrKeyNotFound, scopeID)
		}
		return vk, nil
	case rpc.KeyScopeInstall:
		return s.state.InstallData, nil
	case rpc.KeyScopeAudit:
		return s.state.InstallAudit, nil
	case rpc.KeyScopeMarket:
		marketID := scopeID
		if marketID == "" {
			marketID = "default"
		}
		if vk, ok := s.state.MarketOps[marketID]; ok {
			return vk, nil
		}
		if !createMarketIfMissing {
			return nil, fmt.Errorf("%w: market %s", ErrKeyNotFound, marketID)
		}
		vk, err := newVersionedKey(s.nowFn().UTC().Unix())
		if err != nil {
			return nil, err
		}
		s.state.MarketOps[marketID] = vk
		if err := s.persistZone1Locked(); err != nil {
			zeroVersionedKey(vk)
			delete(s.state.MarketOps, marketID)
			return nil, err
		}
		return vk, nil
	default:
		return nil, fmt.Errorf("%w: unsupported DEK scope %s", ErrAccessDenied, scope)
	}
}

func (s *Store) resolveHMACKeyLocked(scope rpc.KeyScope, scopeID, purpose string) (*keyVersionEntry, error) {
	var vk *versionedKey
	switch scope {
	case rpc.KeyScopeInstall:
		if purpose == "pseudonym" {
			vk = s.state.InstallPseudonym
		} else {
			vk = s.state.InstallLookup
		}
	case rpc.KeyScopeLookup:
		if scopeID == "" || scopeID == "install" {
			vk = s.state.InstallLookup
		} else {
			b, err := s.getWorkspaceBundleLocked(scopeID)
			if err != nil {
				return nil, err
			}
			vk = b.Lookup
		}
	case rpc.KeyScopePseudonym:
		if scopeID == "" || scopeID == "install" || scopeID == "platform" {
			vk = s.state.InstallPseudonym
		} else {
			b, err := s.getWorkspaceBundleLocked(scopeID)
			if err != nil {
				return nil, err
			}
			vk = b.Pseudonym
		}
	case rpc.KeyScopeFingerprint:
		b, err := s.getWorkspaceBundleLocked(scopeID)
		if err != nil {
			return nil, err
		}
		vk = b.Fingerprint
	case rpc.KeyScopeLog:
		b, err := s.getWorkspaceBundleLocked(scopeID)
		if err != nil {
			return nil, err
		}
		vk = b.Log
	case rpc.KeyScopeWorkspace:
		b, err := s.getWorkspaceBundleLocked(scopeID)
		if err != nil {
			return nil, err
		}
		switch purpose {
		case "lookup":
			vk = b.Lookup
		case "pseudonym":
			vk = b.Pseudonym
		case "fingerprint":
			vk = b.Fingerprint
		case "log":
			vk = b.Log
		default:
			return nil, fmt.Errorf("%w: unsupported purpose %q", ErrAccessDenied, purpose)
		}
	default:
		return nil, fmt.Errorf("%w: unsupported HMAC scope %s", ErrAccessDenied, scope)
	}
	if vk == nil {
		return nil, ErrKeyNotFound
	}
	entry := vk.Versions[vk.ActiveVersion]
	if entry == nil {
		return nil, ErrKeyVersionNotFound
	}
	return entry, nil
}

func (s *Store) getWorkspaceBundleLocked(workspaceID string) (*workspaceKeyBundle, error) {
	if workspaceID == "" {
		return nil, fmt.Errorf("%w: workspace scope_id required", ErrInvalidArgument)
	}
	if _, destroyed := s.state.DestroyedWorkspaces[workspaceID]; destroyed {
		return nil, fmt.Errorf("%w: workspace %s", ErrKeyDestroyed, workspaceID)
	}
	b, ok := s.state.Workspaces[workspaceID]
	if !ok {
		return nil, fmt.Errorf("%w: workspace %s", ErrKeyNotFound, workspaceID)
	}
	return b, nil
}

func (s *Store) rotateVersionedKeyLocked(vk *versionedKey) (*keyVersionEntry, error) {
	nextVer := vk.ActiveVersion + 1
	raw, err := randomBytes(KeySize)
	if err != nil {
		return nil, err
	}
	aead, err := newGCM(raw)
	if err != nil {
		clear(raw)
		return nil, err
	}
	entry := &keyVersionEntry{
		Version:   nextVer,
		Key:       raw,
		CreatedAt: s.nowFn().UTC().Unix(),
		aead:      aead,
	}
	vk.Versions[nextVer] = entry
	vk.ActiveVersion = nextVer
	return entry, nil
}

func (s *Store) loadOrBootstrapZone1() error {
	info, err := os.Stat(s.storePath)
	if err == nil {
		if info.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("%w: %s has mode %04o", ErrInsecureKeyFilePerms, s.storePath, info.Mode().Perm())
		}
		raw, readErr := os.ReadFile(s.storePath)
		if readErr != nil {
			return fmt.Errorf("read zone 1 store: %w", readErr)
		}
		if len(raw) < len(zone1Magic)+s.masterAEAD.NonceSize()+s.masterAEAD.Overhead() ||
			!bytes.Equal(raw[:len(zone1Magic)], []byte(zone1Magic)) {
			return fmt.Errorf("%w: bad header", ErrCorruptKeyStore)
		}
		pt, decErr := openGCM(s.masterAEAD, raw[len(zone1Magic):], []byte(zone1AAD))
		if decErr != nil {
			return fmt.Errorf("%w: %v", ErrCorruptKeyStore, decErr)
		}
		defer clear(pt)

		var st zone1State
		if err := json.Unmarshal(pt, &st); err != nil {
			return fmt.Errorf("%w: %v", ErrCorruptKeyStore, err)
		}
		if err := hydrateZone1State(&st); err != nil {
			zeroZone1State(&st)
			return err
		}
		s.state = &st
		return nil
	}
	if !os.IsNotExist(err) {
		return fmt.Errorf("stat zone 1 store: %w", err)
	}

	nowUnix := s.nowFn().UTC().Unix()
	st, err := bootstrapZone1State(nowUnix)
	if err != nil {
		return err
	}
	s.state = st
	return s.persistZone1Locked()
}

func (s *Store) persistZone1Locked() error {
	syncZone1Counters(s.state)
	pt, err := json.Marshal(s.state)
	if err != nil {
		return fmt.Errorf("marshal zone 1 state: %w", err)
	}
	defer clear(pt)

	enc, err := sealGCM(s.masterAEAD, pt, []byte(zone1AAD))
	if err != nil {
		return fmt.Errorf("encrypt zone 1 state: %w", err)
	}
	blob := make([]byte, 0, len(zone1Magic)+len(enc))
	blob = append(blob, zone1Magic...)
	blob = append(blob, enc...)
	return WriteFileAtomic(s.storePath, blob, 0o600)
}

func loadOrBootstrapRootKey(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err == nil {
		if info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("%w: %s has mode %04o", ErrInsecureKeyFilePerms, path, info.Mode().Perm())
		}
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil, fmt.Errorf("read root key: %w", readErr)
		}
		if len(raw) != KeySize {
			clear(raw)
			return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrInvalidRootKey, KeySize, len(raw))
		}
		return raw, nil
	}
	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("stat root key: %w", err)
	}

	key, err := randomBytes(KeySize)
	if err != nil {
		return nil, err
	}
	if err := WriteFileAtomic(path, key, 0o600); err != nil {
		clear(key)
		return nil, fmt.Errorf("bootstrap root key: %w", err)
	}
	return key, nil
}

// WriteFileAtomic writes data to path atomically via temp file + chmod + fsync + rename + dir fsync.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".dd-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false

	if df, err := os.Open(dir); err == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}

func ensureOutsideDir(targetPath, forbiddenDir string) error {
	absTarget, err := filepath.Abs(filepath.Clean(targetPath))
	if err != nil {
		return err
	}
	absForbidden, err := filepath.Abs(filepath.Clean(forbiddenDir))
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(absForbidden, absTarget)
	if err != nil {
		return nil
	}
	if rel == "." || (!strings.HasPrefix(rel, ".."+string(filepath.Separator)) && rel != "..") {
		return fmt.Errorf("%w: %s is inside %s", ErrInsecurePath, absTarget, absForbidden)
	}
	return nil
}

func bootstrapZone1State(nowUnix int64) (*zone1State, error) {
	installData, err := newVersionedKey(nowUnix)
	if err != nil {
		return nil, err
	}
	installLookup, err := newVersionedKey(nowUnix)
	if err != nil {
		return nil, err
	}
	installPseudonym, err := newVersionedKey(nowUnix)
	if err != nil {
		return nil, err
	}
	installAudit, err := newVersionedKey(nowUnix)
	if err != nil {
		return nil, err
	}
	platformSecret, err := newVersionedKey(nowUnix)
	if err != nil {
		return nil, err
	}
	defaultMarket, err := newVersionedKey(nowUnix)
	if err != nil {
		return nil, err
	}
	auditTipKey, err := newEd25519KeyRecord("at-1", nowUnix)
	if err != nil {
		return nil, err
	}
	return &zone1State{
		FormatVersion:       1,
		InstallData:         installData,
		InstallLookup:       installLookup,
		InstallPseudonym:    installPseudonym,
		InstallAudit:        installAudit,
		PlatformSecret:      platformSecret,
		MarketOps:           map[string]*versionedKey{"default": defaultMarket},
		Workspaces:          make(map[string]*workspaceKeyBundle),
		Accounts:            make(map[string]*versionedKey),
		AuditTipKey:         auditTipKey,
		DestroyedWorkspaces: make(map[string]int64),
		DestroyedAccounts:   make(map[string]int64),
	}, nil
}

func newWorkspaceKeyBundle(workspaceID string, nowUnix int64) (*workspaceKeyBundle, error) {
	// ADR-031 decision 2: every key in the bundle is an independent CSPRNG 256-bit key (no HKDF).
	dataKey, err := newVersionedKey(nowUnix)
	if err != nil {
		return nil, err
	}
	lookupKey, err := newVersionedKey(nowUnix)
	if err != nil {
		return nil, err
	}
	pseudonymKey, err := newVersionedKey(nowUnix)
	if err != nil {
		return nil, err
	}
	logKey, err := newVersionedKey(nowUnix)
	if err != nil {
		return nil, err
	}
	fingerprintKey, err := newVersionedKey(nowUnix)
	if err != nil {
		return nil, err
	}
	dc3Key, err := newVersionedKey(nowUnix)
	if err != nil {
		return nil, err
	}
	return &workspaceKeyBundle{
		WorkspaceID: workspaceID,
		Data:        dataKey,
		Lookup:      lookupKey,
		Pseudonym:   pseudonymKey,
		Log:         logKey,
		Fingerprint: fingerprintKey,
		DC3Field:    dc3Key,
		CreatedAt:   nowUnix,
	}, nil
}

func newVersionedKey(nowUnix int64) (*versionedKey, error) {
	raw, err := randomBytes(KeySize)
	if err != nil {
		return nil, err
	}
	aead, err := newGCM(raw)
	if err != nil {
		clear(raw)
		return nil, err
	}
	return &versionedKey{
		ActiveVersion: 1,
		Versions: map[int]*keyVersionEntry{
			1: {
				Version:   1,
				Key:       raw,
				CreatedAt: nowUnix,
				aead:      aead,
			},
		},
	}, nil
}

func newEd25519KeyRecord(prefix string, nowUnix int64) (*ed25519KeyRecord, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	suffix, err := randomBytes(4)
	if err != nil {
		clear(priv)
		return nil, err
	}
	return &ed25519KeyRecord{
		KeyID:      prefix + "-" + hex.EncodeToString(suffix),
		PrivateKey: priv,
		PublicKey:  pub,
		CreatedAt:  nowUnix,
	}, nil
}

func hydrateZone1State(st *zone1State) error {
	if st.MarketOps == nil {
		st.MarketOps = make(map[string]*versionedKey)
	}
	if st.Workspaces == nil {
		st.Workspaces = make(map[string]*workspaceKeyBundle)
	}
	if st.Accounts == nil {
		st.Accounts = make(map[string]*versionedKey)
	}
	if st.DestroyedWorkspaces == nil {
		st.DestroyedWorkspaces = make(map[string]int64)
	}
	if st.DestroyedAccounts == nil {
		st.DestroyedAccounts = make(map[string]int64)
	}
	if st.AuditTipKey == nil || len(st.AuditTipKey.PrivateKey) != ed25519.PrivateKeySize || len(st.AuditTipKey.PublicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: missing or invalid audit tip signing key", ErrCorruptKeyStore)
	}

	allVK := []*versionedKey{
		st.InstallData,
		st.InstallLookup,
		st.InstallPseudonym,
		st.InstallAudit,
		st.PlatformSecret,
	}
	for _, vk := range st.MarketOps {
		allVK = append(allVK, vk)
	}
	for _, vk := range st.Accounts {
		allVK = append(allVK, vk)
	}
	for _, b := range st.Workspaces {
		allVK = append(allVK, b.Data, b.Lookup, b.Pseudonym, b.Log, b.Fingerprint, b.DC3Field)
	}
	for _, vk := range allVK {
		if vk == nil {
			return fmt.Errorf("%w: missing required key entry", ErrCorruptKeyStore)
		}
		if err := hydrateVersionedKey(vk); err != nil {
			return err
		}
	}
	return nil
}

func hydrateVersionedKey(vk *versionedKey) error {
	for _, entry := range vk.Versions {
		if len(entry.Key) != KeySize {
			return fmt.Errorf("%w: invalid key size %d", ErrCorruptKeyStore, len(entry.Key))
		}
		aead, err := newGCM(entry.Key)
		if err != nil {
			return err
		}
		entry.aead = aead
		entry.wrapCounter.Store(entry.WrapCount)
	}
	return nil
}

func syncZone1Counters(st *zone1State) {
	syncVK := func(vk *versionedKey) {
		if vk == nil {
			return
		}
		for _, e := range vk.Versions {
			e.WrapCount = e.wrapCounter.Load()
		}
	}
	syncVK(st.InstallData)
	syncVK(st.InstallLookup)
	syncVK(st.InstallPseudonym)
	syncVK(st.InstallAudit)
	syncVK(st.PlatformSecret)
	for _, vk := range st.MarketOps {
		syncVK(vk)
	}
	for _, vk := range st.Accounts {
		syncVK(vk)
	}
	for _, b := range st.Workspaces {
		syncVK(b.Data)
		syncVK(b.Lookup)
		syncVK(b.Pseudonym)
		syncVK(b.Log)
		syncVK(b.Fingerprint)
		syncVK(b.DC3Field)
	}
}

func zeroZone1State(st *zone1State) {
	zeroVersionedKey(st.InstallData)
	zeroVersionedKey(st.InstallLookup)
	zeroVersionedKey(st.InstallPseudonym)
	zeroVersionedKey(st.InstallAudit)
	zeroVersionedKey(st.PlatformSecret)
	for _, vk := range st.MarketOps {
		zeroVersionedKey(vk)
	}
	for _, vk := range st.Accounts {
		zeroVersionedKey(vk)
	}
	for _, b := range st.Workspaces {
		zeroWorkspaceBundle(b)
	}
	if st.AuditTipKey != nil {
		clear(st.AuditTipKey.PrivateKey)
	}
}

func zeroWorkspaceBundle(b *workspaceKeyBundle) {
	if b == nil {
		return
	}
	zeroVersionedKey(b.Data)
	zeroVersionedKey(b.Lookup)
	zeroVersionedKey(b.Pseudonym)
	zeroVersionedKey(b.Log)
	zeroVersionedKey(b.Fingerprint)
	zeroVersionedKey(b.DC3Field)
}

func zeroVersionedKey(vk *versionedKey) {
	if vk == nil {
		return
	}
	for _, e := range vk.Versions {
		clear(e.Key)
		e.aead = nil
	}
}

func zeroUnwrapBatch(items []rpc.UnwrapDEKResp) {
	for i := range items {
		clear(items[i].PlaintextDEK)
		items[i].PlaintextDEK = nil
	}
}

func newGCM(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func sealGCM(aead cipher.AEAD, plaintext, aad []byte) ([]byte, error) {
	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(plaintext)+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, plaintext, aad), nil
}

func openGCM(aead cipher.AEAD, ciphertext, aad []byte) ([]byte, error) {
	ns := aead.NonceSize()
	if len(ciphertext) < ns+aead.Overhead() {
		return nil, ErrDecryptFailed
	}
	pt, err := aead.Open(nil, ciphertext[:ns], ciphertext[ns:], aad)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return pt, nil
}

func computeHMACSHA256(key []byte, purpose string, input []byte) []byte {
	mac := hmac.New(sha256.New, key)
	if purpose != "" {
		mac.Write([]byte(purpose))
		mac.Write([]byte{0})
	}
	mac.Write(input)
	return mac.Sum(nil)
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

func isSafeIdentifier(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	if s == "." || s == ".." || strings.Contains(s, "..") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			continue
		}
		return false
	}
	return true
}
