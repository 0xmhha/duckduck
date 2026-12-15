// SPDX-License-Identifier: AGPL-3.0-only
// Package vault implements CP-07 DuckDuck's built-in encrypted Secret Vault (ADR-030)
// enforcing envelope encryption under workspace/platform keys and the 4 strict
// release conditions (DP-09, OD-05, QA-12, ADR-034).
package vault

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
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
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/roles/keys/internal/keystore"
)

const (
	PurposeEgressProxy   = "egress_proxy"
	PurposeModelCaller   = "model_caller"
	PurposeWebhookVerify = "webhook_verify"

	StatusActive  = "active"
	StatusDeleted = "deleted"

	secretBodyAADPrefix = "dd-secret-body-v1"
)

var (
	ErrInvalidConfig         = errors.New("vault: invalid configuration")
	ErrInvalidSecret         = errors.New("vault: invalid secret request")
	ErrAccessDenied          = errors.New("vault: caller not authorized for secret operation")
	ErrSecretNotFound        = errors.New("vault: secret not found")
	ErrSecretDeleted         = errors.New("vault: secret has been deleted")
	ErrSecretReleaseDenied   = errors.New("vault: secret release denied (DP-09)")
	ErrInvalidReleasePurpose = fmt.Errorf("%w: invalid release purpose", ErrSecretReleaseDenied)
	ErrHostNotAllowed        = fmt.Errorf("%w: target host not in allowed_hosts (OD-05, QA-12)", ErrSecretReleaseDenied)
	ErrSecretNotActive       = fmt.Errorf("%w: secret missing, wrong workspace, or not active", ErrSecretReleaseDenied)
	ErrAuditFailed           = fmt.Errorf("%w: release audit failed (fail-closed, ADR-034)", ErrSecretReleaseDenied)
	ErrDecryptFailed         = errors.New("vault: secret decryption failed")
	ErrInsecurePath          = errors.New("vault: vault path must not reside inside PG data directory")
	ErrInsecureFilePerms     = errors.New("vault: vault file permissions are too permissive (must have 0077 bits clear)")
)

// ReleaseAuditEvent carries non-secret metadata for synchronous release auditing (ADR-034).
// Plaintext secret values are NEVER included.
type ReleaseAuditEvent struct {
	Caller      serviceauth.Role
	WorkspaceID string
	SecretID    string
	Name        string
	Purpose     string
	TargetHost  string
	Allowed     bool
	Reason      string
	OccurredAt  time.Time
}

// ReleaseAuditFunc is invoked synchronously before returning plaintext on ReleaseSecret.
// Returning a non-nil error aborts release (fail-closed per ADR-034).
type ReleaseAuditFunc func(ctx context.Context, ev ReleaseAuditEvent) error

// Config configures the CP-07 encrypted Secret Vault.
type Config struct {
	VaultPath       string
	PGDataDir       string
	KeyStore        *keystore.Store
	Now             func() time.Time
	OnSecretRelease ReleaseAuditFunc
}

type secretRecord struct {
	SecretID           string   `json:"secret_id"`
	WorkspaceID        string   `json:"workspace_id,omitempty"`
	Name               string   `json:"name"`
	IsPlatformProvider bool     `json:"is_platform_provider,omitempty"`
	AllowedHosts       []string `json:"allowed_hosts"`
	Status             string   `json:"status"`
	Fingerprint        string   `json:"fingerprint"`
	WrappedDEK         []byte   `json:"wrapped_dek,omitempty"`
	KeyVersion         int      `json:"key_version"`
	Ciphertext         []byte   `json:"ciphertext,omitempty"`
	CreatedAt          int64    `json:"created_at"`
	UpdatedAt          int64    `json:"updated_at"`
}

type persistedVault struct {
	FormatVersion int                      `json:"format_version"`
	Secrets       map[string]*secretRecord `json:"secrets"`
}

// Vault is the built-in encrypted secret store owned exclusively by the keys role.
type Vault struct {
	vaultPath       string
	ks              *keystore.Store
	nowFn           func() time.Time
	onSecretRelease ReleaseAuditFunc

	mu      sync.RWMutex
	closed  bool
	records map[string]*secretRecord
}

// Open loads or initializes the encrypted secret vault on disk (mode 0600).
func Open(cfg Config) (*Vault, error) {
	if cfg.VaultPath == "" || cfg.KeyStore == nil {
		return nil, fmt.Errorf("%w: VaultPath and KeyStore are required", ErrInvalidConfig)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.PGDataDir != "" {
		if err := ensureOutsideDir(cfg.VaultPath, cfg.PGDataDir); err != nil {
			return nil, err
		}
	}

	v := &Vault{
		vaultPath:       cfg.VaultPath,
		ks:              cfg.KeyStore,
		nowFn:           cfg.Now,
		onSecretRelease: cfg.OnSecretRelease,
		records:         make(map[string]*secretRecord),
	}

	if err := v.load(); err != nil {
		return nil, err
	}
	return v, nil
}

// Close clears in-memory vault structures.
func (v *Vault) Close() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.closed = true
	for k, rec := range v.records {
		clear(rec.Ciphertext)
		clear(rec.WrappedDEK)
		delete(v.records, k)
	}
	return nil
}

// StoreSecret encrypts a secret under the workspace data key (or platform secret key for
// platform providers) using envelope encryption and computes its SHA-256 fingerprint (ADR-030).
// Plaintext secret values are never persisted to disk or returned.
func (v *Vault) StoreSecret(caller serviceauth.Role, req rpc.StoreSecretReq) (*rpc.StoreSecretResp, error) {
	if caller != serviceauth.RoleCore {
		return nil, fmt.Errorf("%w: only core may store secrets", ErrAccessDenied)
	}
	if req.SecretValue == "" {
		return nil, fmt.Errorf("%w: secret_value is required", ErrInvalidSecret)
	}
	if !req.IsPlatformProvider && req.WorkspaceID == "" {
		return nil, fmt.Errorf("%w: workspace_id is required for workspace secrets", ErrInvalidSecret)
	}
	if req.IsPlatformProvider && req.WorkspaceID != "" {
		return nil, fmt.Errorf("%w: platform provider secrets must not set workspace_id", ErrInvalidSecret)
	}
	if strings.ContainsRune(req.WorkspaceID, '|') || strings.ContainsRune(req.WorkspaceID, '\x00') {
		return nil, fmt.Errorf("%w: invalid workspace_id", ErrInvalidSecret)
	}

	secretID := req.SecretID
	if secretID == "" {
		idBytes := make([]byte, 16)
		if _, err := rand.Read(idBytes); err != nil {
			return nil, err
		}
		secretID = "sec_" + hex.EncodeToString(idBytes)
	} else if strings.ContainsAny(secretID, "|\x00 \t\r\n") {
		return nil, fmt.Errorf("%w: invalid secret_id", ErrInvalidSecret)
	}

	allowedHosts, err := normalizeAllowedHosts(req.AllowedHosts)
	if err != nil {
		return nil, err
	}

	// Compute SHA-256 fingerprint over plaintext secret bytes.
	plaintext := []byte(req.SecretValue)
	defer clear(plaintext)
	sum := sha256.Sum256(plaintext)
	fingerprint := hex.EncodeToString(sum[:])

	// Generate fresh 256-bit DEK for envelope encryption and zero after use.
	dek := make([]byte, keystore.KeySize)
	if _, err := rand.Read(dek); err != nil {
		return nil, err
	}
	defer clear(dek)

	var wrappedDEK []byte
	var keyVersion int
	if req.IsPlatformProvider {
		wrappedDEK, keyVersion, err = v.ks.WrapPlatformSecretDEK(secretID, dek)
		if err != nil {
			return nil, err
		}
	} else {
		wrapResp, wrapErr := v.ks.WrapDEK(serviceauth.RoleKeys, rpc.WrapDEKReq{
			Scope:        rpc.KeyScopeWorkspace,
			ScopeID:      req.WorkspaceID,
			Table:        "secret.credential",
			RecordID:     secretID,
			PlaintextDEK: dek,
		})
		if wrapErr != nil {
			return nil, wrapErr
		}
		wrappedDEK = wrapResp.WrappedDEK
		keyVersion = wrapResp.KeyVersion
	}

	aad := buildSecretBodyAAD(req.WorkspaceID, secretID, req.IsPlatformProvider)
	ciphertext, err := sealBodyAESGCM(dek, plaintext, aad)
	if err != nil {
		return nil, err
	}

	nowUnix := v.nowFn().UTC().Unix()
	key := storageKey(req.WorkspaceID, secretID)

	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return nil, ErrInvalidConfig
	}
	if prev, exists := v.records[key]; exists && prev.Status == StatusDeleted {
		return nil, ErrSecretDeleted
	}
	createdAt := nowUnix
	if prev, exists := v.records[key]; exists {
		createdAt = prev.CreatedAt
	}

	rec := &secretRecord{
		SecretID:           secretID,
		WorkspaceID:        req.WorkspaceID,
		Name:               req.Name,
		IsPlatformProvider: req.IsPlatformProvider,
		AllowedHosts:       allowedHosts,
		Status:             StatusActive,
		Fingerprint:        fingerprint,
		WrappedDEK:         wrappedDEK,
		KeyVersion:         keyVersion,
		Ciphertext:         ciphertext,
		CreatedAt:          createdAt,
		UpdatedAt:          nowUnix,
	}
	prevRec := v.records[key]
	v.records[key] = rec
	if err := v.persistLocked(); err != nil {
		if prevRec != nil {
			v.records[key] = prevRec
		} else {
			delete(v.records, key)
		}
		return nil, err
	}

	return &rpc.StoreSecretResp{
		SecretID:    secretID,
		Fingerprint: fingerprint,
		KeyVersion:  keyVersion,
	}, nil
}

// DeleteSecret permanently revokes and wipes ciphertext/DEK for a secret.
func (v *Vault) DeleteSecret(caller serviceauth.Role, req rpc.DeleteSecretReq) error {
	if caller != serviceauth.RoleCore {
		return fmt.Errorf("%w: only core may delete secrets", ErrAccessDenied)
	}
	if req.SecretID == "" {
		return fmt.Errorf("%w: secret_id is required", ErrInvalidSecret)
	}

	key := storageKey(req.WorkspaceID, req.SecretID)

	v.mu.Lock()
	defer v.mu.Unlock()
	if v.closed {
		return ErrInvalidConfig
	}
	rec, ok := v.records[key]
	if !ok {
		return ErrSecretNotFound
	}
	if rec.Status == StatusDeleted {
		return nil
	}

	clear(rec.Ciphertext)
	clear(rec.WrappedDEK)
	rec.Ciphertext = nil
	rec.WrappedDEK = nil
	rec.Status = StatusDeleted
	rec.UpdatedAt = v.nowFn().UTC().Unix()
	return v.persistLocked()
}

// ReleaseSecret enforces ALL 4 strict DP-09 release conditions before decrypting
// and returning a secret plaintext exclusively to serviceauth.RoleEgress:
//  1. Caller MUST be serviceauth.RoleEgress.
//  2. Purpose MUST be one of "egress_proxy", "model_caller", "webhook_verify".
//  3. Secret MUST exist, belong to WorkspaceID, and be active (not deleted/revoked).
//  4. TargetHost MUST match one of the secret's AllowedHosts (case-insensitive exact host match).
func (v *Vault) ReleaseSecret(ctx context.Context, caller serviceauth.Role, req rpc.ReleaseSecretReq) (*rpc.ReleaseSecretResp, error) {
	// Condition 1: Caller MUST be egress (defense-in-depth alongside F-828 middleware).
	if caller != serviceauth.RoleEgress {
		v.emitDeniedAudit(ctx, caller, req, "", "caller_not_egress")
		return nil, fmt.Errorf("%w: caller=%s is not egress", ErrSecretReleaseDenied, caller)
	}

	// Condition 2: Purpose MUST be in the closed 3-purpose allowlist.
	if !isAllowedPurpose(req.Purpose) {
		v.emitDeniedAudit(ctx, caller, req, "", "invalid_purpose")
		return nil, fmt.Errorf("%w: %q", ErrInvalidReleasePurpose, req.Purpose)
	}

	// Validate target host syntax early before matching.
	normHost, err := normalizeHost(req.TargetHost)
	if err != nil {
		v.emitDeniedAudit(ctx, caller, req, "", "invalid_target_host")
		return nil, fmt.Errorf("%w: %v", ErrHostNotAllowed, err)
	}

	if req.SecretID == "" {
		v.emitDeniedAudit(ctx, caller, req, "", "missing_secret_id")
		return nil, ErrSecretNotActive
	}

	// Condition 3: Secret MUST exist, belong to WorkspaceID (or be an active platform
	// model provider secret when Purpose == PurposeModelCaller, F-814), and be active.
	key := storageKey(req.WorkspaceID, req.SecretID)
	v.mu.RLock()
	if v.closed {
		v.mu.RUnlock()
		return nil, ErrSecretReleaseDenied
	}
	rec, ok := v.records[key]
	if (!ok || rec == nil || rec.WorkspaceID != req.WorkspaceID) && req.Purpose == PurposeModelCaller && req.WorkspaceID != "" {
		if platRec, platOK := v.records[storageKey("", req.SecretID)]; platOK && platRec != nil && platRec.IsPlatformProvider {
			rec = platRec
			ok = true
		}
	}
	if !ok || rec == nil || rec.Status != StatusActive {
		v.mu.RUnlock()
		v.emitDeniedAudit(ctx, caller, req, "", "not_found_or_inactive")
		return nil, ErrSecretNotActive
	}
	if !rec.IsPlatformProvider && rec.WorkspaceID != req.WorkspaceID {
		v.mu.RUnlock()
		v.emitDeniedAudit(ctx, caller, req, "", "not_found_or_inactive")
		return nil, ErrSecretNotActive
	}
	// Copy immutable fields needed outside the lock.
	secretName := rec.Name
	recWorkspaceID := rec.WorkspaceID
	isPlatform := rec.IsPlatformProvider
	allowedHosts := append([]string(nil), rec.AllowedHosts...)
	wrappedDEK := append([]byte(nil), rec.WrappedDEK...)
	keyVersion := rec.KeyVersion
	ciphertext := append([]byte(nil), rec.Ciphertext...)
	v.mu.RUnlock()

	// Condition 4: TargetHost MUST case-insensitively exact-match an entry in AllowedHosts.
	if !slices.Contains(allowedHosts, normHost) {
		v.emitDeniedAudit(ctx, caller, req, secretName, "host_not_allowed")
		return nil, fmt.Errorf("%w: host %q not permitted", ErrHostNotAllowed, normHost)
	}

	// Unwrap DEK via keystore (automatically fails closed if workspace keys were shredded).
	var dek []byte
	if isPlatform {
		dek, err = v.ks.UnwrapPlatformSecretDEK(req.SecretID, wrappedDEK, keyVersion)
	} else {
		var unwrapResp *rpc.UnwrapDEKResp
		unwrapResp, err = v.ks.UnwrapDEK(serviceauth.RoleKeys, rpc.UnwrapDEKReq{
			Scope:      rpc.KeyScopeWorkspace,
			ScopeID:    recWorkspaceID,
			Table:      "secret.credential",
			RecordID:   req.SecretID,
			WrappedDEK: wrappedDEK,
			KeyVersion: keyVersion,
		})
		if err == nil {
			dek = unwrapResp.PlaintextDEK
		}
	}
	if err != nil {
		v.emitDeniedAudit(ctx, caller, req, secretName, "dek_unwrap_failed")
		return nil, fmt.Errorf("%w: %v", ErrSecretReleaseDenied, err)
	}
	defer clear(dek)

	aad := buildSecretBodyAAD(recWorkspaceID, req.SecretID, isPlatform)
	pt, err := openBodyAESGCM(dek, ciphertext, aad)
	if err != nil {
		v.emitDeniedAudit(ctx, caller, req, secretName, "decrypt_failed")
		return nil, ErrDecryptFailed
	}
	defer clear(pt)

	// Synchronous fail-closed audit hook before releasing plaintext (ADR-034).
	if v.onSecretRelease != nil {
		auditErr := v.onSecretRelease(ctx, ReleaseAuditEvent{
			Caller:      caller,
			WorkspaceID: req.WorkspaceID,
			SecretID:    req.SecretID,
			Name:        secretName,
			Purpose:     req.Purpose,
			TargetHost:  normHost,
			Allowed:     true,
			OccurredAt:  v.nowFn().UTC(),
		})
		if auditErr != nil {
			return nil, fmt.Errorf("%w: %v", ErrAuditFailed, auditErr)
		}
	}

	return &rpc.ReleaseSecretResp{SecretValue: string(pt)}, nil
}

func (v *Vault) emitDeniedAudit(ctx context.Context, caller serviceauth.Role, req rpc.ReleaseSecretReq, name, reason string) {
	if v.onSecretRelease == nil {
		return
	}
	_ = v.onSecretRelease(ctx, ReleaseAuditEvent{
		Caller:      caller,
		WorkspaceID: req.WorkspaceID,
		SecretID:    req.SecretID,
		Name:        name,
		Purpose:     req.Purpose,
		TargetHost:  strings.ToLower(strings.TrimSpace(req.TargetHost)),
		Allowed:     false,
		Reason:      reason,
		OccurredAt:  v.nowFn().UTC(),
	})
}

func (v *Vault) load() error {
	info, err := os.Stat(v.vaultPath)
	if os.IsNotExist(err) {
		return v.persistLocked()
	}
	if err != nil {
		return fmt.Errorf("stat vault file: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%w: %s has mode %04o", ErrInsecureFilePerms, v.vaultPath, info.Mode().Perm())
	}
	raw, err := os.ReadFile(v.vaultPath)
	if err != nil {
		return fmt.Errorf("read vault file: %w", err)
	}
	var pv persistedVault
	if err := json.Unmarshal(raw, &pv); err != nil {
		return fmt.Errorf("parse vault file: %w", err)
	}
	if pv.Secrets != nil {
		v.records = pv.Secrets
	}
	return nil
}

func (v *Vault) persistLocked() error {
	pv := persistedVault{
		FormatVersion: 1,
		Secrets:       v.records,
	}
	raw, err := json.Marshal(pv)
	if err != nil {
		return err
	}
	return keystore.WriteFileAtomic(v.vaultPath, raw, 0o600)
}

func isAllowedPurpose(p string) bool {
	return p == PurposeEgressProxy || p == PurposeModelCaller || p == PurposeWebhookVerify
}

func normalizeAllowedHosts(hosts []string) ([]string, error) {
	if len(hosts) == 0 {
		return nil, fmt.Errorf("%w: at least one allowed_host is required", ErrInvalidSecret)
	}
	out := make([]string, 0, len(hosts))
	for _, h := range hosts {
		nh, err := normalizeHost(h)
		if err != nil {
			return nil, fmt.Errorf("%w: allowed_host %q: %v", ErrInvalidSecret, h, err)
		}
		if !slices.Contains(out, nh) {
			out = append(out, nh)
		}
	}
	return out, nil
}

// normalizeHost enforces a strict, wildcard-free, scheme-free host (or host:port) token
// and normalizes ASCII case to lowercase for exact case-insensitive matching (OD-05, QA-12).
func normalizeHost(h string) (string, error) {
	if h == "" {
		return "", errors.New("empty host")
	}
	if strings.ContainsAny(h, "* \t\r\n/\\?#@") {
		return "", errors.New("host contains forbidden wildcard, scheme, path, userinfo, or whitespace")
	}
	if strings.Contains(h, "://") {
		return "", errors.New("host must not include URL scheme")
	}
	lower := strings.ToLower(h)
	if strings.HasPrefix(lower, ".") || strings.HasSuffix(lower, ".") || strings.Contains(lower, "..") {
		return "", errors.New("malformed host label")
	}
	return lower, nil
}

func storageKey(workspaceID, secretID string) string {
	return workspaceID + "\x00" + secretID
}

func buildSecretBodyAAD(workspaceID, secretID string, isPlatform bool) []byte {
	scope := workspaceID
	if isPlatform {
		scope = "platform"
	}
	return []byte(secretBodyAADPrefix + "|" + scope + "|" + secretID)
}

func sealBodyAESGCM(dek, plaintext, aad []byte) ([]byte, error) {
	blk, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize(), gcm.NonceSize()+len(plaintext)+gcm.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, aad), nil
}

func openBodyAESGCM(dek, ciphertext, aad []byte) ([]byte, error) {
	blk, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(ciphertext) < ns+gcm.Overhead() {
		return nil, ErrDecryptFailed
	}
	pt, err := gcm.Open(nil, ciphertext[:ns], ciphertext[ns:], aad)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return pt, nil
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
