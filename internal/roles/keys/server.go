// SPDX-License-Identifier: AGPL-3.0-only
// Package keys implements DuckDuck's isolated `keys` process role (CP-06 Key Hierarchy &
// Service Identity + CP-07 Secret Vault, ADR-001, ADR-030, ADR-031, OD-167, OD-169).
package keys

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/lib/obs"
	"github.com/0xmhha/duckduck/internal/roles/keys/internal/keystore"
	"github.com/0xmhha/duckduck/internal/roles/keys/internal/vault"
)

const maxRequestBodyBytes = 8 << 20 // 8 MiB (matches serviceauth UDSClient limit)

// SecretReleaseEvent carries non-secret metadata for synchronous F-812 release auditing.
type SecretReleaseEvent = vault.ReleaseAuditEvent

// SecretReleaseAuditFunc is invoked synchronously before returning plaintext on ReleaseSecret.
type SecretReleaseAuditFunc = vault.ReleaseAuditFunc

// Config configures the isolated keys role server.
type Config struct {
	// Identity is the F-828 service identity for RoleKeys. Required.
	Identity *serviceauth.Identity

	// DataDir is the root persistence directory for keys (must be outside PG data dir).
	// Individual paths default under DataDir when left empty.
	DataDir string

	RootKeyPath        string
	StorePath          string
	VaultPath          string
	AuditTipDir        string
	PGDataDir          string
	GuardKeyTTL        time.Duration
	MaxWrapsPerVersion uint64
	Now                func() time.Time
	OnSecretRelease    vault.ReleaseAuditFunc
	Logger             *obs.Logger
}

// Server exposes DuckDuck's keys RPC endpoints over HTTP-on-UDS with F-828 enforcement.
type Server struct {
	id      *serviceauth.Identity
	store   *keystore.Store
	vault   *vault.Vault
	now     func() time.Time
	logger  *obs.Logger
	handler http.Handler

	mu       sync.Mutex
	httpSrv  *http.Server
	ln       net.Listener
	serveErr chan error
	closed   bool
}

// NewServer initializes the 3-zone keystore, CP-07 secret vault, and F-828 authenticated HTTP handler.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Identity == nil || cfg.Identity.Self != serviceauth.RoleKeys {
		return nil, errors.New("keys: valid RoleKeys serviceauth.Identity is required")
	}

	rootKeyPath := cfg.RootKeyPath
	storePath := cfg.StorePath
	vaultPath := cfg.VaultPath
	auditTipDir := cfg.AuditTipDir

	if cfg.DataDir != "" {
		if rootKeyPath == "" {
			rootKeyPath = filepath.Join(cfg.DataDir, "root", "master_root.key")
		}
		if storePath == "" {
			storePath = filepath.Join(cfg.DataDir, "store", "keystore.enc")
		}
		if vaultPath == "" {
			vaultPath = filepath.Join(cfg.DataDir, "vault", "vault.enc")
		}
		if auditTipDir == "" {
			auditTipDir = filepath.Join(cfg.DataDir, "audit_tips")
		}
	}

	st, err := keystore.Open(keystore.Config{
		RootKeyPath:        rootKeyPath,
		StorePath:          storePath,
		AuditTipDir:        auditTipDir,
		PGDataDir:          cfg.PGDataDir,
		GuardKeyTTL:        cfg.GuardKeyTTL,
		MaxWrapsPerVersion: cfg.MaxWrapsPerVersion,
		Now:                cfg.Now,
	})
	if err != nil {
		return nil, fmt.Errorf("open keystore: %w", err)
	}

	vt, err := vault.Open(vault.Config{
		VaultPath:       vaultPath,
		PGDataDir:       cfg.PGDataDir,
		KeyStore:        st,
		Now:             cfg.Now,
		OnSecretRelease: cfg.OnSecretRelease,
	})
	if err != nil {
		_ = st.Close()
		return nil, fmt.Errorf("open secret vault: %w", err)
	}

	logger := cfg.Logger
	if logger == nil {
		logger = obs.NewLogger(io.Discard, "keys", "keys")
	}

	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	s := &Server{
		id:     cfg.Identity,
		store:  st,
		vault:  vt,
		now:    nowFn,
		logger: logger,
	}
	s.handler = s.buildHandler()
	return s, nil
}

// Handler returns the F-828 authenticated HTTP handler for all keys RPC endpoints.
func (s *Server) Handler() http.Handler {
	return s.handler
}

// AuditTipDir returns the Zone 3 append-only signed audit tips directory.
func (s *Server) AuditTipDir() string {
	return s.store.AuditTipDir()
}

// AuditTipPublicKey returns the Ed25519 key ID and public key used to sign audit chain tips.
func (s *Server) AuditTipPublicKey() (string, ed25519.PublicKey, error) {
	return s.store.AuditTipPublicKey()
}

// RotateGuardSigningKey rotates the Zone 3 RAM-only Guard proof Ed25519 keypair.
func (s *Server) RotateGuardSigningKey() (*rpc.GuardPublicKeyResp, error) {
	return s.store.RotateGuardSigningKey()
}

// Serve serves HTTP requests on an already-created listener until Shutdown/Close.
func (s *Server) Serve(ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errors.New("keys: server already closed")
	}
	s.httpSrv = srv
	s.ln = ln
	s.mu.Unlock()

	err := srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// ServeUDS binds a 0600 Unix Domain Socket at socketPath and serves until Shutdown/Close.
func (s *Server) ServeUDS(socketPath string) error {
	ln, err := serviceauth.ListenUDS(socketPath)
	if err != nil {
		return err
	}
	return s.Serve(ln)
}

// StartUDS binds a 0600 Unix Domain Socket at socketPath and starts serving in the background.
// The socket is ready to accept connections as soon as StartUDS returns nil.
func (s *Server) StartUDS(socketPath string) error {
	ln, err := serviceauth.ListenUDS(socketPath)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	done := make(chan error, 1)

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = ln.Close()
		return errors.New("keys: server already closed")
	}
	s.httpSrv = srv
	s.ln = ln
	s.serveErr = done
	s.mu.Unlock()

	go func() {
		err := srv.Serve(ln)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		done <- err
	}()
	return nil
}

// Shutdown gracefully stops the HTTP/UDS server and zeroes all in-memory key material.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	srv := s.httpSrv
	done := s.serveErr
	s.mu.Unlock()

	var firstErr error
	if srv != nil {
		if err := srv.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
		if done != nil {
			if err := <-done; err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	if err := s.vault.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	if err := s.store.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// Close shuts down the server with a bounded timeout and zeroes all in-memory keys.
func (s *Server) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return s.Shutdown(ctx)
}

func (s *Server) buildHandler() http.Handler {
	mux := http.NewServeMux()

	// Unauthenticated health probe
	mux.HandleFunc("/healthz", s.handleHealthz)

	// DEK endpoints (OD-167, DP-02, OD-169 TableOwnerACL, F-810)
	mux.Handle("/keys/v1/dek/wrap", serviceauth.RequireCaller(s.id, "dek.wrap", postOnly(s.handleWrapDEK)))
	mux.Handle("/keys/v1/dek/unwrap", serviceauth.RequireCaller(s.id, "dek.unwrap", postOnly(s.handleUnwrapDEK)))
	mux.Handle("/keys/v1/dek/batch-unwrap", serviceauth.RequireCaller(s.id, "dek.batch_unwrap", postOnly(s.handleBatchUnwrapDEK)))
	mux.Handle("/keys/v1/dek/rewrap", serviceauth.RequireCaller(s.id, "dek.rewrap", postOnly(s.handleRewrapDEK)))
	mux.Handle("/keys/v1/key/rotate", serviceauth.RequireCaller(s.id, "key.rotate", postOnly(s.handleRotateKey)))

	// HMAC endpoints (OD-167)
	mux.Handle("/keys/v1/hmac/compute", serviceauth.RequireCaller(s.id, "hmac.compute", postOnly(s.handleComputeHMAC)))
	mux.Handle("/keys/v1/hmac/batch", serviceauth.RequireCaller(s.id, "hmac.batch", postOnly(s.handleBatchHMAC)))

	// Workspace & Account key lifecycle (Zone 1 persisted + crypto-shredding)
	mux.Handle("/keys/v1/workspace/create", serviceauth.RequireCaller(s.id, "workspace_keys.create", postOnly(s.handleCreateWorkspaceKeys)))
	mux.Handle("/keys/v1/workspace/destroy", serviceauth.RequireCaller(s.id, "workspace_keys.destroy", postOnly(s.handleDestroyWorkspaceKeys)))
	mux.Handle("/keys/v1/account/create", serviceauth.RequireCaller(s.id, "account_key.create", postOnly(s.handleCreateAccountKey)))
	mux.Handle("/keys/v1/account/destroy", serviceauth.RequireCaller(s.id, "account_key.destroy", postOnly(s.handleDestroyAccountKey)))

	// Run key lifecycle (Zone 2 RAM-only, engine creates/destroys, ONLY guard unwraps)
	mux.Handle("/keys/v1/run/create", serviceauth.RequireCaller(s.id, "run_key.create", postOnly(s.handleCreateRunKey)))
	mux.Handle("/keys/v1/run/destroy", serviceauth.RequireCaller(s.id, "run_key.destroy", postOnly(s.handleDestroyRunKey)))

	// Zone 3 Guard proof Ed25519 keys & append-only audit chain tip signing
	mux.Handle("/keys/v1/guard/signkey", serviceauth.RequireCaller(s.id, "guard_signkey.get", postOnly(s.handleGetGuardSigningKey)))
	mux.Handle("/keys/v1/guard/pubkey", serviceauth.RequireCaller(s.id, "guard_pubkey.get", postOnly(s.handleGetGuardPublicKey)))
	mux.Handle("/keys/v1/audit/sign-tip", serviceauth.RequireCaller(s.id, "audit.sign_tip", postOnly(s.handleSignAuditTip)))
	mux.Handle("/keys/v1/audit/pubkey", serviceauth.RequireCaller(s.id, "audit_pubkey.get", postOnly(s.handleGetAuditPublicKey)))

	// CP-07 Built-in Encrypted Secret Vault (ADR-030, DP-09, F-812)
	mux.Handle("/keys/v1/secret/store", serviceauth.RequireCaller(s.id, "secret.store", postOnly(s.handleStoreSecret)))
	mux.Handle("/keys/v1/secret/status", serviceauth.RequireCaller(s.id, "secret.status", postOnly(s.handleSetSecretStatus)))
	mux.Handle("/keys/v1/secret/release", serviceauth.RequireCaller(s.id, "secret.release", postOnly(s.handleReleaseSecret)))
	mux.Handle("/keys/v1/secret/delete", serviceauth.RequireCaller(s.id, "secret.delete", postOnly(s.handleDeleteSecret)))

	// F-828 Service identity revocation
	mux.Handle("/keys/v1/identity/revoke", serviceauth.RequireCaller(s.id, "identity.revoke", postOnly(s.handleIdentityRevoke)))

	return mux
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "ok",
		"role":   string(serviceauth.RoleKeys),
	})
}

func (s *Server) handleWrapDEK(w http.ResponseWriter, r *http.Request) {
	caller, ok := serviceauth.CallerFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req rpc.WrapDEKReq
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	defer clear(req.PlaintextDEK)

	resp, err := s.store.WrapDEK(caller, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleUnwrapDEK(w http.ResponseWriter, r *http.Request) {
	caller, ok := serviceauth.CallerFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req rpc.UnwrapDEKReq
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := s.store.UnwrapDEK(caller, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	defer clear(resp.PlaintextDEK)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleBatchUnwrapDEK(w http.ResponseWriter, r *http.Request) {
	caller, ok := serviceauth.CallerFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req rpc.BatchUnwrapDEKReq
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := s.store.BatchUnwrapDEK(caller, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	defer func() {
		for i := range resp.Items {
			clear(resp.Items[i].PlaintextDEK)
		}
	}()
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRewrapDEK(w http.ResponseWriter, r *http.Request) {
	caller, ok := serviceauth.CallerFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req rpc.RewrapDEKReq
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := s.store.RewrapDEK(caller, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRotateKey(w http.ResponseWriter, r *http.Request) {
	caller, ok := serviceauth.CallerFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req rpc.RotateKeyReq
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := s.store.RotateKey(caller, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleComputeHMAC(w http.ResponseWriter, r *http.Request) {
	caller, ok := serviceauth.CallerFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req rpc.ComputeHMACReq
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := s.store.ComputeHMAC(caller, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleBatchHMAC(w http.ResponseWriter, r *http.Request) {
	caller, ok := serviceauth.CallerFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req rpc.BatchHMACReq
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := s.store.BatchHMAC(caller, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleCreateWorkspaceKeys(w http.ResponseWriter, r *http.Request) {
	caller, ok := serviceauth.CallerFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req rpc.ScopeKeyReq
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := s.store.CreateWorkspaceKeys(caller, req.ScopeID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDestroyWorkspaceKeys(w http.ResponseWriter, r *http.Request) {
	caller, ok := serviceauth.CallerFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req rpc.ScopeKeyReq
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := s.store.DestroyWorkspaceKeys(caller, req.ScopeID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleCreateAccountKey(w http.ResponseWriter, r *http.Request) {
	caller, ok := serviceauth.CallerFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req rpc.ScopeKeyReq
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := s.store.CreateAccountKey(caller, req.ScopeID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDestroyAccountKey(w http.ResponseWriter, r *http.Request) {
	caller, ok := serviceauth.CallerFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req rpc.ScopeKeyReq
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := s.store.DestroyAccountKey(caller, req.ScopeID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleCreateRunKey(w http.ResponseWriter, r *http.Request) {
	caller, ok := serviceauth.CallerFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req rpc.ScopeKeyReq
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := s.store.CreateRunKey(caller, req.ScopeID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDestroyRunKey(w http.ResponseWriter, r *http.Request) {
	caller, ok := serviceauth.CallerFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req rpc.ScopeKeyReq
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := s.store.DestroyRunKey(caller, req.ScopeID)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGetGuardSigningKey(w http.ResponseWriter, r *http.Request) {
	caller, ok := serviceauth.CallerFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if caller != serviceauth.RoleGuard {
		http.Error(w, keystore.ErrAccessDenied.Error(), http.StatusForbidden)
		return
	}
	resp, err := s.store.GetGuardSigningKey(caller)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	defer clear(resp.PrivateKey)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGetGuardPublicKey(w http.ResponseWriter, r *http.Request) {
	caller, ok := serviceauth.CallerFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	resp, err := s.store.GetGuardPublicKey(caller)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleSignAuditTip(w http.ResponseWriter, r *http.Request) {
	caller, ok := serviceauth.CallerFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if caller != serviceauth.RoleCore {
		http.Error(w, keystore.ErrAccessDenied.Error(), http.StatusForbidden)
		return
	}
	var req rpc.SignAuditTipReq
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := s.store.SignAuditTip(caller, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGetAuditPublicKey(w http.ResponseWriter, r *http.Request) {
	caller, ok := serviceauth.CallerFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if caller != serviceauth.RoleCore {
		http.Error(w, keystore.ErrAccessDenied.Error(), http.StatusForbidden)
		return
	}
	resp, err := s.store.GetAuditPublicKey(caller)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleStoreSecret(w http.ResponseWriter, r *http.Request) {
	caller, ok := serviceauth.CallerFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if caller != serviceauth.RoleCore {
		http.Error(w, vault.ErrAccessDenied.Error(), http.StatusForbidden)
		return
	}
	var req rpc.StoreSecretReq
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := s.vault.StoreSecret(caller, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleReleaseSecret(w http.ResponseWriter, r *http.Request) {
	caller, ok := serviceauth.CallerFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	// Defense-in-depth DP-09 Condition 1 enforced inside handler as well as F-828 middleware & vault.
	if caller != serviceauth.RoleEgress {
		http.Error(w, vault.ErrSecretReleaseDenied.Error(), http.StatusForbidden)
		return
	}
	var req rpc.ReleaseSecretReq
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := s.vault.ReleaseSecret(r.Context(), caller, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleSetSecretStatus(w http.ResponseWriter, r *http.Request) {
	caller, ok := serviceauth.CallerFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if caller != serviceauth.RoleCore {
		http.Error(w, vault.ErrAccessDenied.Error(), http.StatusForbidden)
		return
	}
	var req rpc.SetSecretStatusReq
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := s.vault.SetSecretStatus(caller, req)
	if err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleIdentityRevoke(w http.ResponseWriter, r *http.Request) {
	caller, ok := serviceauth.CallerFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if caller != serviceauth.RoleCore {
		http.Error(w, keystore.ErrAccessDenied.Error(), http.StatusForbidden)
		return
	}
	var req rpc.IdentityRevokeReq
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	target := serviceauth.Role(strings.ToLower(strings.TrimSpace(req.Role)))
	if target == "" || target == serviceauth.RoleCore {
		http.Error(w, "invalid role to revoke: must be non-empty and cannot revoke core", http.StatusBadRequest)
		return
	}
	s.id.RevokeRole(target)
	writeJSON(w, http.StatusOK, rpc.IdentityRevokeResp{
		Role:      string(target),
		Revoked:   true,
		RevokedAt: s.now().UTC(),
	})
}

func (s *Server) handleDeleteSecret(w http.ResponseWriter, r *http.Request) {
	caller, ok := serviceauth.CallerFromContext(r.Context())
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if caller != serviceauth.RoleCore {
		http.Error(w, vault.ErrAccessDenied.Error(), http.StatusForbidden)
		return
	}
	var req rpc.DeleteSecretReq
	if err := readJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.vault.DeleteSecret(caller, req); err != nil {
		writeDomainError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func postOnly(fn http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		fn(w, r)
	})
}

func readJSON(r *http.Request, dst any) error {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxRequestBodyBytes+1))
	if err != nil {
		return fmt.Errorf("read request body: %w", err)
	}
	if len(raw) > maxRequestBodyBytes {
		return errors.New("request body too large")
	}
	if len(raw) == 0 {
		return errors.New("empty request body")
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("invalid json payload: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		http.Error(w, "internal encoding error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

func writeDomainError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, keystore.ErrAccessDenied),
		errors.Is(err, keystore.ErrTableOwnerMismatch),
		errors.Is(err, keystore.ErrRunKeyForbidden),
		errors.Is(err, vault.ErrAccessDenied),
		errors.Is(err, vault.ErrSecretExpired),
		errors.Is(err, vault.ErrSecretReleaseDenied):
		http.Error(w, err.Error(), http.StatusForbidden)
	case errors.Is(err, keystore.ErrKeyDestroyed),
		errors.Is(err, vault.ErrSecretDeleted):
		http.Error(w, err.Error(), http.StatusGone)
	case errors.Is(err, keystore.ErrKeyNotFound),
		errors.Is(err, keystore.ErrKeyVersionNotFound),
		errors.Is(err, vault.ErrSecretNotFound):
		http.Error(w, err.Error(), http.StatusNotFound)
	case errors.Is(err, keystore.ErrInvalidArgument),
		errors.Is(err, keystore.ErrInvalidDEK),
		errors.Is(err, keystore.ErrBatchTooLarge),
		errors.Is(err, keystore.ErrDecryptFailed),
		errors.Is(err, vault.ErrInvalidSecret),
		errors.Is(err, vault.ErrDecryptFailed):
		http.Error(w, err.Error(), http.StatusBadRequest)
	default:
		http.Error(w, "internal keys error", http.StatusInternalServerError)
	}
}
