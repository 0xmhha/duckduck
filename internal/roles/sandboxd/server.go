// SPDX-License-Identifier: AGPL-3.0-only
// Package sandboxd implements DuckDuck's isolated sandboxd role (CP-25, ADR-004, OD-166):
// F-502 isolation status reporting, F-520 safe web reading via egress proxy,
// F-530 file inspection, GP-4 proof-verified container MCP execution (fail-closed on no_isolation),
// and F-552 run resource cleanup.
package sandboxd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	sandboxkeys "github.com/0xmhha/duckduck/internal/contracts/keysclient/sandboxd"
	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/lib/obs"
	"github.com/0xmhha/duckduck/internal/roles/sandboxd/internal/inspect"
	"github.com/0xmhha/duckduck/internal/roles/sandboxd/internal/runtime"
)

// Compile-time check that the scoped sandboxd keys client satisfies KeysClient.
var _ KeysClient = (*sandboxkeys.Client)(nil)

const (
	// MaxProofTTLSeconds enforces the 30s VerdictProof TTL (with small rounding margin).
	MaxProofTTLSeconds = 35
	// MaxProofClockSkewSeconds allows minor clock drift on IssuedAt.
	MaxProofClockSkewSeconds = 5
	// MaxFileInspectEnvelopeBytes allows a >10 MiB file (base64 encoded in JSON) to reach InspectFile for explicit bomb rejection.
	MaxFileInspectEnvelopeBytes = 20 << 20
)

// Sentinel errors for sandboxd GP-4 proof verification and proxy dependency enforcement.
var (
	ErrProofMissing       = errors.New("ERR_GUARD_PROOF_MISSING")
	ErrProofInvalid       = errors.New("ERR_GUARD_PROOF_INVALID")
	ErrProofExpired       = errors.New("ERR_GUARD_PROOF_EXPIRED")
	ErrProofVerdictDenied = errors.New("ERR_GUARD_VERDICT_DENIED")
	ErrProofHashMismatch  = errors.New("ERR_GUARD_HASH_MISMATCH")
	ErrGuardPubKeyFailed  = errors.New("ERR_GUARD_PUBKEY_UNAVAILABLE")
	ErrEgressUnavailable  = errors.New("ERR_SANDBOX_EGRESS_UNAVAILABLE")
)

// KeysClient is the minimal keys RPC subset allowed for the sandboxd role (OD-167).
type KeysClient interface {
	GetGuardPublicKey(ctx context.Context) (*rpc.GuardPublicKeyResp, error)
}

// EgressProxyClient delegates outbound HTTP fetches strictly through the isolated egress role (ADR-014).
// sandboxd MUST NEVER initiate direct external network connections.
type EgressProxyClient interface {
	ProxyHTTP(ctx context.Context, req rpc.EgressHTTPReq) (*rpc.EgressHTTPResp, error)
}

type udsEgressClient struct {
	uds *serviceauth.UDSClient
}

// NewUDSEgressClient wraps a serviceauth UDSClient targeting the egress role.
func NewUDSEgressClient(uds *serviceauth.UDSClient) EgressProxyClient {
	if uds == nil {
		return nil
	}
	return &udsEgressClient{uds: uds}
}

func (c *udsEgressClient) ProxyHTTP(ctx context.Context, req rpc.EgressHTTPReq) (*rpc.EgressHTTPResp, error) {
	var resp rpc.EgressHTTPResp
	if err := c.uds.PostJSON(ctx, "/egress/v1/http/proxy", "http.proxy", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// Config configures the isolated sandboxd role server.
type Config struct {
	Identity     *serviceauth.Identity
	KeysClient   KeysClient
	EgressClient EgressProxyClient
	EgressUDS    *serviceauth.UDSClient // Convenience alternative to EgressClient
	Driver       runtime.SandboxRuntime // Optional explicit driver; if nil, auto-detected via DetectStatus
	DevAllowRunc bool                   // --sandbox-dev-runc opt-in for local dev Docker
	DockerBin    string                 // Optional custom docker binary path
	Now          func() time.Time
	Logger       *obs.Logger
}

// Server serves sandboxd RPCs over an internal UDS (or in-process HTTP handler for tests).
type Server struct {
	id     *serviceauth.Identity
	keys   KeysClient
	egress EgressProxyClient
	driver runtime.SandboxRuntime
	now    func() time.Time
	logger *obs.Logger
	mux    *http.ServeMux

	pubMu  sync.RWMutex
	pubKey cachedPubKey
}

type cachedPubKey struct {
	keyID     string
	key       ed25519.PublicKey
	expiresAt int64
}

// NewServer constructs an isolated sandboxd role server.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Identity == nil || cfg.Identity.Self != serviceauth.RoleSandboxd {
		return nil, errors.New("sandboxd: valid sandboxd serviceauth.Identity is required")
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	egressClient := cfg.EgressClient
	if egressClient == nil && cfg.EgressUDS != nil {
		egressClient = NewUDSEgressClient(cfg.EgressUDS)
	}
	drv := cfg.Driver
	if drv == nil {
		drv, _ = runtime.SelectDriver(cfg.DevAllowRunc, cfg.DockerBin)
	}

	logger := cfg.Logger
	if logger == nil {
		logger = obs.NewLogger(io.Discard, "sandboxd", "sandboxd")
	}

	s := &Server{
		id:     cfg.Identity,
		keys:   cfg.KeysClient,
		egress: egressClient,
		driver: drv,
		now:    nowFn,
		logger: logger,
	}

	mux := http.NewServeMux()
	mux.Handle("/sandbox/v1/status", serviceauth.RequireCaller(cfg.Identity, "sandbox.status", http.HandlerFunc(s.handleStatus)))
	mux.Handle("/sandbox/v1/web-read", serviceauth.RequireCaller(cfg.Identity, "sandbox.web_read", http.HandlerFunc(s.handleWebRead)))
	mux.Handle("/sandbox/v1/file-inspect", serviceauth.RequireCaller(cfg.Identity, "sandbox.file_inspect", http.HandlerFunc(s.handleFileInspect)))
	mux.Handle("/sandbox/v1/mcp-exec", serviceauth.RequireCaller(cfg.Identity, "sandbox.mcp_exec", http.HandlerFunc(s.handleMCPExec)))
	mux.Handle("/sandbox/v1/cleanup", serviceauth.RequireCaller(cfg.Identity, "sandbox.cleanup", http.HandlerFunc(s.handleCleanup)))
	mux.HandleFunc("/healthz", s.handleHealthz)
	s.mux = mux

	return s, nil
}

// Handler returns the root HTTP handler (for UDS serving or in-process testing).
func (s *Server) Handler() http.Handler { return s.mux }

// Driver returns the active SandboxRuntime driver.
func (s *Server) Driver() runtime.SandboxRuntime { return s.driver }

// Serve accepts connections on ln until ctx is cancelled or Serve returns an error.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()
	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// ListenAndServeUDS opens a 0600 Unix Domain Socket at socketPath and serves until ctx is cancelled.
func (s *Server) ListenAndServeUDS(ctx context.Context, socketPath string) error {
	ln, err := serviceauth.ListenUDS(socketPath)
	if err != nil {
		return err
	}
	defer ln.Close()
	return s.Serve(ctx, ln)
}

// --- Canonical Proof Helpers (Shared Spec with guard) ---

// CanonicalProofPayload returns the exact canonical string signed with Ed25519 by the guard role.
func CanonicalProofPayload(p *rpc.VerdictProof) string {
	return fmt.Sprintf("dd-guard-proof-v1|%s|%s|%s|%s|%s|%s|%d|%d",
		p.GP, p.WorkspaceID, p.RunID, p.StepID, p.RequestHash, p.Verdict, p.IssuedAt, p.ExpiresAt)
}

// HashContent computes lowercase hex SHA-256 of inspected content.
func HashContent(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// CanonicalWebReadContent returns the canonical inspected text for GP-4 web-read calls.
func CanonicalWebReadContent(rawURL string) string {
	return rawURL
}

// CanonicalMCPExecContent returns the canonical inspected text for GP-4 mcp-exec calls.
func CanonicalMCPExecContent(toolName string, args map[string]any) string {
	argsJSON := "{}"
	if len(args) > 0 {
		if b, err := json.Marshal(args); err == nil {
			argsJSON = string(b)
		}
	}
	return toolName + "|" + argsJSON
}

func webReadHashCandidates(rawURL string) []string {
	payloadJSON, _ := json.Marshal(struct {
		Method string `json:"method"`
		URL    string `json:"url"`
		Body   string `json:"body"`
	}{Method: http.MethodGet, URL: rawURL, Body: ""})
	return []string{
		HashContent(rawURL),
		HashContent("GET " + rawURL),
		HashContent("GET " + rawURL + "\n"),
		HashContent(rawURL + "\n"),
		HashContent(string(payloadJSON)),
	}
}

func mcpExecHashCandidates(req rpc.MCPExecReq) []string {
	argsJSON := "{}"
	if len(req.Arguments) > 0 {
		if b, err := json.Marshal(req.Arguments); err == nil {
			argsJSON = string(b)
		}
	}
	rawArgsJSON := "null"
	if req.Arguments != nil {
		if b, err := json.Marshal(req.Arguments); err == nil {
			rawArgsJSON = string(b)
		}
	}
	callJSON, _ := json.Marshal(struct {
		ToolName  string         `json:"tool_name"`
		Arguments map[string]any `json:"arguments,omitempty"`
	}{ToolName: req.ToolName, Arguments: req.Arguments})

	return []string{
		HashContent(req.ToolName + "|" + argsJSON),
		HashContent(req.ToolName + "|" + rawArgsJSON),
		HashContent(req.ToolName + "\n" + argsJSON),
		HashContent(req.ToolName + " " + argsJSON),
		HashContent(req.Image + "|" + req.ToolName + "|" + argsJSON),
		HashContent(string(callJSON)),
	}
}

// VerifyGP4Proof strictly verifies an Ed25519 GP-4 VerdictProof fail-closed (QA-02, QA-20).
func (s *Server) VerifyGP4Proof(
	ctx context.Context,
	p *rpc.VerdictProof,
	workspaceID, runID, stepID string,
	expectedHashes []string,
) error {
	if p == nil {
		return ErrProofMissing
	}
	if len(p.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid signature length", ErrProofInvalid)
	}
	if p.GP != rpc.GP4 {
		return fmt.Errorf("%w: expected GP-4, got %q", ErrProofInvalid, p.GP)
	}
	if p.Verdict != rpc.VerdictAllow && p.Verdict != rpc.VerdictMask {
		return fmt.Errorf("%w: verdict %q", ErrProofVerdictDenied, p.Verdict)
	}
	if workspaceID == "" || p.WorkspaceID != workspaceID {
		return fmt.Errorf("%w: workspace_id mismatch", ErrProofInvalid)
	}
	if p.RunID != runID {
		return fmt.Errorf("%w: run_id mismatch", ErrProofInvalid)
	}
	if p.StepID != stepID {
		return fmt.Errorf("%w: step_id mismatch", ErrProofInvalid)
	}

	nowUnix := s.now().UTC().Unix()
	if p.IssuedAt <= 0 || p.ExpiresAt <= p.IssuedAt {
		return fmt.Errorf("%w: invalid timestamp range", ErrProofExpired)
	}
	if p.ExpiresAt <= nowUnix {
		return fmt.Errorf("%w: proof expired", ErrProofExpired)
	}
	if p.IssuedAt > nowUnix+MaxProofClockSkewSeconds {
		return fmt.Errorf("%w: issued_at in future", ErrProofExpired)
	}
	if p.ExpiresAt-p.IssuedAt > MaxProofTTLSeconds {
		return fmt.Errorf("%w: ttl exceeds 30s policy", ErrProofExpired)
	}

	if !isLowerHexSHA256(p.RequestHash) {
		return fmt.Errorf("%w: malformed request_hash", ErrProofHashMismatch)
	}
	hashMatched := false
	proofHashBytes := []byte(p.RequestHash)
	for _, cand := range expectedHashes {
		if len(cand) == len(proofHashBytes) && subtle.ConstantTimeCompare(proofHashBytes, []byte(cand)) == 1 {
			hashMatched = true
			break
		}
	}
	if !hashMatched {
		return ErrProofHashMismatch
	}

	pubKey, err := s.guardPublicKey(ctx, p.KeyID, nowUnix)
	if err != nil {
		return err
	}
	canonical := CanonicalProofPayload(p)
	if !ed25519.Verify(pubKey, []byte(canonical), p.Signature) {
		return fmt.Errorf("%w: ed25519 signature verification failed", ErrProofInvalid)
	}
	return nil
}

func (s *Server) guardPublicKey(ctx context.Context, requiredKeyID string, nowUnix int64) (ed25519.PublicKey, error) {
	s.pubMu.RLock()
	cached := s.pubKey
	s.pubMu.RUnlock()

	cacheValid := len(cached.key) == ed25519.PublicKeySize &&
		(cached.expiresAt == 0 || nowUnix < cached.expiresAt) &&
		(requiredKeyID == "" || cached.keyID == "" || cached.keyID == requiredKeyID)
	if cacheValid {
		return cached.key, nil
	}

	if s.keys == nil {
		return nil, fmt.Errorf("%w: keys client not configured", ErrGuardPubKeyFailed)
	}
	resp, err := s.keys.GetGuardPublicKey(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrGuardPubKeyFailed, err)
	}
	if resp == nil || len(resp.PublicKey) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: invalid guard public key", ErrGuardPubKeyFailed)
	}

	pubCopy := make(ed25519.PublicKey, ed25519.PublicKeySize)
	copy(pubCopy, resp.PublicKey)

	s.pubMu.Lock()
	s.pubKey = cachedPubKey{
		keyID:     resp.KeyID,
		key:       pubCopy,
		expiresAt: resp.ExpiresAt,
	}
	s.pubMu.Unlock()

	if requiredKeyID != "" && resp.KeyID != "" && resp.KeyID != requiredKeyID {
		return nil, fmt.Errorf("%w: key_id mismatch", ErrProofInvalid)
	}
	return pubCopy, nil
}

func isLowerHexSHA256(h string) bool {
	if len(h) != 64 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// --- Handlers ---

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status": "ok",
		"role":   string(serviceauth.RoleSandboxd),
		"mode":   string(s.driver.Mode()),
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, s.driver.Status())
}

func (s *Server) handleWebRead(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.WebReadReq
	if err := decodeJSON(r.Body, 1<<20, &req); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.URL) == "" {
		http.Error(w, "url is required", http.StatusBadRequest)
		return
	}

	// Gate 1: Verify GP-4 Ed25519 VerdictProof fail-closed (QA-02, QA-20).
	if err := s.VerifyGP4Proof(r.Context(), req.Proof, req.WorkspaceID, req.RunID, req.StepID, webReadHashCandidates(req.URL)); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	// Gate 2: Fetch strictly via isolated egress proxy (NEVER direct outbound network from sandboxd!).
	if s.egress == nil {
		http.Error(w, ErrEgressUnavailable.Error()+": egress proxy client not configured", http.StatusServiceUnavailable)
		return
	}
	httpResp, err := s.egress.ProxyHTTP(r.Context(), rpc.EgressHTTPReq{
		WorkspaceID: req.WorkspaceID,
		RunID:       req.RunID,
		StepID:      req.StepID,
		Method:      http.MethodGet,
		URL:         req.URL,
		Headers: map[string]string{
			"Accept":     "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.1",
			"User-Agent": "DuckDuck-SafeWebRead/1.0",
		},
		Allowlist: req.Allowlist,
		Proof:     req.Proof,
	})
	if err != nil {
		http.Error(w, "egress fetch failed: "+err.Error(), http.StatusBadGateway)
		return
	}

	// Gate 3: Inspect HTML for CAPTCHA/WAF/login blocks, strip scripts/hidden text, extract clean text (F-520).
	result := inspect.InspectHTTPResponse(req.URL, httpResp.StatusCode, httpResp.Headers, httpResp.Body)
	result.IsolationUsed = s.driver.Mode()
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleFileInspect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.FileInspectReq
	if err := decodeJSON(r.Body, MaxFileInspectEnvelopeBytes, &req); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	result := inspect.InspectFile(req.Filename, req.Content)
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleMCPExec(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.MCPExecReq
	if err := decodeJSON(r.Body, 2<<20, &req); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}

	// Gate 1: Verify GP-4 Ed25519 VerdictProof fail-closed BEFORE invoking runtime (QA-02, QA-20).
	if err := s.VerifyGP4Proof(r.Context(), req.Proof, req.WorkspaceID, req.RunID, req.StepID, mcpExecHashCandidates(req)); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	// Gate 2: Run MCP stdio tool inside isolated container runtime; fail closed on no_isolation (OD-65)!
	resp, err := s.driver.MCPExec(r.Context(), req)
	if err != nil {
		if errors.Is(err, runtime.ErrIsolationUnavailable) {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		if errors.Is(err, runtime.ErrInvalidImage) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if errors.Is(err, runtime.ErrExecTimeout) {
			http.Error(w, err.Error(), http.StatusGatewayTimeout)
			return
		}
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleCleanup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.SandboxCleanupReq
	if err := decodeJSON(r.Body, 64<<10, &req); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.driver.CleanupRun(r.Context(), req.WorkspaceID, req.RunID); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "cleaned"})
}

func decodeJSON(r io.Reader, limit int64, dst any) error {
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return err
	}
	if int64(len(raw)) > limit {
		return errors.New("payload exceeds limit")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
