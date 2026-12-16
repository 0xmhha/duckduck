// SPDX-License-Identifier: AGPL-3.0-only
// Package sandboxd implements DuckDuck's isolated sandboxd role (CP-25, ADR-004, OD-166):
//   - F-501 D-61 immutable 4-profile registry & tighten-only limits
//   - F-502 3-tier isolation runtime, startup/hourly/manual self-check & fail-closed enforcement
//   - F-503 hardened container execution, digest pinning & per-workspace concurrency quotas
//   - F-504 8-step lifecycle teardown, orphan reaper & F-513 surrogate revocation
//   - F-520/F-521 safe web reading & headless browser isolation via egress proxy
//   - F-530 8-step file inspection with D-62 signed malware bundles inside isolated --network=none worker
//   - F-540/F-612 GP-4 proof-verified container plugin / MCP execution & active-sandbox revocation
//   - F-550 7-stage Single Export Gate (incl. GP-6 Guard inspection)
//   - F-551/F-552 workspace-isolated D-21 records/scans/artifacts & 5-scope retention cleanup
package sandboxd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	sandboxkeys "github.com/0xmhha/duckduck/internal/contracts/keysclient/sandboxd"
	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/lib/obs"
	"github.com/0xmhha/duckduck/internal/roles/sandboxd/internal/browser"
	"github.com/0xmhha/duckduck/internal/roles/sandboxd/internal/d21"
	"github.com/0xmhha/duckduck/internal/roles/sandboxd/internal/exportgate"
	"github.com/0xmhha/duckduck/internal/roles/sandboxd/internal/inspect"
	"github.com/0xmhha/duckduck/internal/roles/sandboxd/internal/profile"
	"github.com/0xmhha/duckduck/internal/roles/sandboxd/internal/runtime"
)

// Compile-time check that the scoped sandboxd keys client satisfies KeysClient.
var _ KeysClient = (*sandboxkeys.Client)(nil)

const (
	// MaxProofTTLSeconds enforces the 30s VerdictProof TTL (with small rounding margin).
	MaxProofTTLSeconds = 35
	// MaxProofClockSkewSeconds allows minor clock drift on IssuedAt.
	MaxProofClockSkewSeconds = 5
	// MaxFileInspectEnvelopeBytes allows a 25 MiB raw file (base64 encoded in JSON + envelope metadata) to reach F-530 Step 1.
	MaxFileInspectEnvelopeBytes = 40 << 20
	// DefaultSelfCheckInterval is the F-502 hourly runtime recheck cadence.
	DefaultSelfCheckInterval = time.Hour
	// DefaultOrphanReapInterval is the F-504 orphan container sweep cadence.
	DefaultOrphanReapInterval = 5 * time.Minute
)

// Sentinel errors for sandboxd GP-4 proof verification, isolation enforcement, and policy gates.
var (
	ErrProofMissing       = errors.New("ERR_GUARD_PROOF_MISSING")
	ErrProofInvalid       = errors.New("ERR_GUARD_PROOF_INVALID")
	ErrProofExpired       = errors.New("ERR_GUARD_PROOF_EXPIRED")
	ErrProofVerdictDenied = errors.New("ERR_GUARD_VERDICT_DENIED")
	ErrProofHashMismatch  = errors.New("ERR_GUARD_HASH_MISMATCH")
	ErrGuardPubKeyFailed  = errors.New("ERR_GUARD_PUBKEY_UNAVAILABLE")
	ErrEgressUnavailable  = errors.New("ERR_SANDBOX_EGRESS_UNAVAILABLE")
	ErrPluginRevoked      = errors.New("ERR_PLUGIN_REVOKED")
	ErrUnverifiedSecret   = errors.New("ERR_UNVERIFIED_PLUGIN_SECRET_DENIED")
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

// EgressSurrogateClient manages F-513 D-58 opaque surrogates inside egress (optional interface satisfied by UDS client).
type EgressSurrogateClient interface {
	IssueSurrogate(ctx context.Context, req rpc.IssueSurrogateReq) (*rpc.IssueSurrogateResp, error)
	RevokeSurrogate(ctx context.Context, req rpc.RevokeSurrogateReq) (*rpc.RevokeSurrogateResp, error)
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

func (c *udsEgressClient) IssueSurrogate(ctx context.Context, req rpc.IssueSurrogateReq) (*rpc.IssueSurrogateResp, error) {
	var resp rpc.IssueSurrogateResp
	if err := c.uds.PostJSON(ctx, "/egress/v1/surrogate/issue", "surrogate.issue", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *udsEgressClient) RevokeSurrogate(ctx context.Context, req rpc.RevokeSurrogateReq) (*rpc.RevokeSurrogateResp, error) {
	var resp rpc.RevokeSurrogateResp
	if err := c.uds.PostJSON(ctx, "/egress/v1/surrogate/revoke", "surrogate.revoke", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// Config configures the isolated sandboxd role server.
type Config struct {
	Identity           *serviceauth.Identity
	KeysClient         KeysClient
	EgressClient       EgressProxyClient
	EgressUDS          *serviceauth.UDSClient // Convenience alternative to EgressClient
	GuardUDS           *serviceauth.UDSClient // F-550 Stage 7 GP-6 Guard inspection
	GP6Checker         exportgate.GP6Checker  // Optional test override for GP-6
	CoreUDS            *serviceauth.UDSClient // F-502/F-551/F-552 audit + urgent sandbox alerts
	CoreAuditFn        func(ctx context.Context, req rpc.AuditAppendReq) error
	CoreAlertFn        func(ctx context.Context, req rpc.SandboxAlertReq) error
	Driver             runtime.SandboxRuntime // Optional explicit driver; if nil, auto-detected via DetectStatus
	DevAllowRunc       bool                   // --sandbox-dev-runc opt-in for local dev Docker
	DockerBin          string                 // Optional custom docker binary path
	DataDir            string                 // Encrypted D-21 store directory (empty = memory-only)
	ProxyNetwork       string                 // Isolated egress-proxy container network (when proxy_only)
	ProxyURL           string                 // Egress proxy URL visible inside sandbox network
	ProfileImages      map[string]string      // Optional digest-pinned @sha256: image overrides per profile
	MalwareBundleMgr   *inspect.MalwareBundleManager
	ImageVerifyPubKey  ed25519.PublicKey // Optional F-540/F-612 Ed25519 signature verifier for plugin images
	SelfCheckInterval  time.Duration
	OrphanReapInterval time.Duration
	Now                func() time.Time
	Logger             *obs.Logger
}

// Server serves sandboxd RPCs over an internal UDS (or in-process HTTP handler for tests).
type Server struct {
	id                *serviceauth.Identity
	keys              KeysClient
	egress            EgressProxyClient
	surrogates        EgressSurrogateClient
	gp6               exportgate.GP6Checker
	coreUDS           *serviceauth.UDSClient
	coreAuditFn       func(ctx context.Context, req rpc.AuditAppendReq) error
	coreAlertFn       func(ctx context.Context, req rpc.SandboxAlertReq) error
	driver            runtime.SandboxRuntime
	profiles          *profile.Registry
	d21               *d21.Store
	malwareMgr        *inspect.MalwareBundleManager
	proxyNetwork      string
	proxyURL          string
	imageVerifyPubKey ed25519.PublicKey
	selfCheckInt      time.Duration
	orphanReapInt     time.Duration
	now               func() time.Time
	logger            *obs.Logger
	mux               *http.ServeMux

	pubMu  sync.RWMutex
	pubKey cachedPubKey

	revMu          sync.RWMutex
	revokedDigests map[string]string // sha256:... -> reason
	revokedPlugins map[string]string // plugin_id -> reason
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
	var surrClient EgressSurrogateClient
	if sc, ok := egressClient.(EgressSurrogateClient); ok {
		surrClient = sc
	}

	gp6Fn := cfg.GP6Checker
	if gp6Fn == nil && cfg.GuardUDS != nil {
		guardUDS := cfg.GuardUDS
		gp6Fn = func(ctx context.Context, req rpc.GuardCheckReq) (*rpc.GuardCheckResp, error) {
			var resp rpc.GuardCheckResp
			if err := guardUDS.PostJSON(ctx, "/guard/v1/check", "guard.check", req, &resp); err != nil {
				return nil, err
			}
			return &resp, nil
		}
	}

	drv := cfg.Driver
	if drv == nil {
		drv, _ = runtime.SelectDriver(cfg.DevAllowRunc, cfg.DockerBin)
	}

	reg, err := profile.NewDefaultRegistry(cfg.ProfileImages)
	if err != nil {
		return nil, fmt.Errorf("sandboxd: init D-61 profile registry: %w", err)
	}

	d21Store, err := d21.NewStore(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("sandboxd: init D-21 store: %w", err)
	}

	malwareMgr := cfg.MalwareBundleMgr
	if malwareMgr == nil {
		malwareMgr = inspect.NewMalwareBundleManager(nil, nowFn, true)
	}

	selfCheckInt := cfg.SelfCheckInterval
	if selfCheckInt <= 0 {
		selfCheckInt = DefaultSelfCheckInterval
	}
	orphanReapInt := cfg.OrphanReapInterval
	if orphanReapInt <= 0 {
		orphanReapInt = DefaultOrphanReapInterval
	}

	logger := cfg.Logger
	if logger == nil {
		logger = obs.NewLogger(io.Discard, "sandboxd", "sandboxd")
	}

	s := &Server{
		id:                cfg.Identity,
		keys:              cfg.KeysClient,
		egress:            egressClient,
		surrogates:        surrClient,
		gp6:               gp6Fn,
		coreUDS:           cfg.CoreUDS,
		coreAuditFn:       cfg.CoreAuditFn,
		coreAlertFn:       cfg.CoreAlertFn,
		driver:            drv,
		profiles:          reg,
		d21:               d21Store,
		malwareMgr:        malwareMgr,
		proxyNetwork:      strings.TrimSpace(cfg.ProxyNetwork),
		proxyURL:          strings.TrimSpace(cfg.ProxyURL),
		imageVerifyPubKey: cfg.ImageVerifyPubKey,
		selfCheckInt:      selfCheckInt,
		orphanReapInt:     orphanReapInt,
		now:               nowFn,
		logger:            logger,
		revokedDigests:    make(map[string]string),
		revokedPlugins:    make(map[string]string),
	}

	mux := http.NewServeMux()
	mux.Handle("/sandbox/v1/status", serviceauth.RequireCaller(cfg.Identity, "sandbox.status", http.HandlerFunc(s.handleStatus)))
	mux.Handle("/sandbox/v1/self-check", serviceauth.RequireCaller(cfg.Identity, "sandbox.self_check", http.HandlerFunc(s.handleSelfCheck)))
	mux.Handle("/sandbox/v1/web-read", serviceauth.RequireCaller(cfg.Identity, "sandbox.web_read", http.HandlerFunc(s.handleWebRead)))
	mux.Handle("/sandbox/v1/file-inspect", serviceauth.RequireCaller(cfg.Identity, "sandbox.file_inspect", http.HandlerFunc(s.handleFileInspect)))
	mux.Handle("/sandbox/v1/mcp-exec", serviceauth.RequireCaller(cfg.Identity, "sandbox.mcp_exec", http.HandlerFunc(s.handleMCPExec)))
	mux.Handle("/sandbox/v1/plugin-check", serviceauth.RequireCaller(cfg.Identity, "sandbox.plugin_check", http.HandlerFunc(s.handlePluginCheck)))
	mux.Handle("/sandbox/v1/cleanup", serviceauth.RequireCaller(cfg.Identity, "sandbox.cleanup", http.HandlerFunc(s.handleCleanup)))
	mux.Handle("/sandbox/v1/records", serviceauth.RequireCaller(cfg.Identity, "sandbox.records", http.HandlerFunc(s.handleRecords)))
	mux.Handle("/sandbox/v1/revoke-digest", serviceauth.RequireCaller(cfg.Identity, "sandbox.revoke_digest", http.HandlerFunc(s.handleRevokeDigest)))
	mux.Handle("/sandbox/v1/profile-limits", serviceauth.RequireCaller(cfg.Identity, "sandbox.profile_limits", http.HandlerFunc(s.handleProfileLimits)))
	mux.Handle("/sandbox/v1/identity/revoke", serviceauth.RequireCaller(cfg.Identity, "identity.revoke", http.HandlerFunc(s.handleIdentityRevoke)))
	mux.HandleFunc("/healthz", s.handleHealthz)
	s.mux = mux

	return s, nil
}

// Handler returns the root HTTP handler (for UDS serving or in-process testing).
func (s *Server) Handler() http.Handler { return s.mux }

// Driver returns the active SandboxRuntime driver.
func (s *Server) Driver() runtime.SandboxRuntime { return s.driver }

// Profiles returns the D-61 Sandbox Profile registry.
func (s *Server) Profiles() *profile.Registry { return s.profiles }

// D21Store returns the workspace-isolated D-21 store.
func (s *Server) D21Store() *d21.Store { return s.d21 }

// StartBackgroundLoops starts the F-502 hourly isolation self-check and F-504 orphan container reaper.
func (s *Server) StartBackgroundLoops(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(s.selfCheckInt)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.RunSelfCheck(ctx)
			}
		}
	}()
	go func() {
		ticker := time.NewTicker(s.orphanReapInt)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_, _ = s.driver.ReapOrphans(ctx, time.Duration(profile.MaxSandboxLifetimeSec)*time.Second)
			}
		}
	}()
}

// CurrentStatus returns SandboxStatusResp enriched with immutable D-61 profile digests.
func (s *Server) CurrentStatus() rpc.SandboxStatusResp {
	st := s.driver.Status()
	st.Profiles = s.profiles.Digests()
	return st
}

// RunSelfCheck executes an F-502 runtime isolation self-check, emits audit events, and alerts core
// if the host transitions to fail-closed no_isolation.
func (s *Server) RunSelfCheck(ctx context.Context) rpc.SandboxStatusResp {
	prevMode := s.driver.Mode()
	res := s.driver.SelfCheck(ctx)
	auditResult := "ok"
	if !res.Passed {
		auditResult = "denied"
	}
	s.emitAudit(ctx, rpc.AuditAppendReq{
		ChainScope: "platform",
		EventKind:  "isolation_check_run",
		ActorKind:  "system",
		TargetRefs: []string{"mode:" + string(res.Mode), "reason:" + res.ReasonCode},
		Result:     auditResult,
	})
	if prevMode != res.Mode {
		s.emitAudit(ctx, rpc.AuditAppendReq{
			ChainScope: "platform",
			EventKind:  "isolation_runtime_changed",
			ActorKind:  "system",
			TargetRefs: []string{"from:" + string(prevMode), "to:" + string(res.Mode)},
			Result:     auditResult,
		})
		if res.Mode == rpc.IsolationNone {
			s.emitAlert(ctx, rpc.SandboxAlertReq{
				EventKind: "sandbox_unavailable_features_disabled",
				Title:     "격리 런타임 장애로 격리 기능이 중단되었어요",
				Body:      fmt.Sprintf("격리 런타임 자체 점검에 실패(%s)하여 웹 읽기, 파일 검사, 컨테이너 플러그인 실행을 안전하게 차단했어요.", res.ReasonCode),
			})
		}
	}
	return s.CurrentStatus()
}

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

func (s *Server) isRevoked(pluginID, image string) (bool, string) {
	dig := profile.ExtractDigest(image)
	s.revMu.RLock()
	defer s.revMu.RUnlock()
	if pluginID != "" {
		if reason, ok := s.revokedPlugins[pluginID]; ok {
			return true, reason
		}
	}
	if dig != "" {
		if reason, ok := s.revokedDigests[strings.ToLower(dig)]; ok {
			return true, reason
		}
	}
	return false, ""
}

func (s *Server) emitAudit(ctx context.Context, req rpc.AuditAppendReq) {
	if s.coreAuditFn != nil {
		_ = s.coreAuditFn(ctx, req)
		return
	}
	if s.coreUDS != nil {
		var resp rpc.AuditAppendResp
		_ = s.coreUDS.PostJSON(ctx, "/internal/v1/audit/append", "audit.append", req, &resp)
	}
}

func (s *Server) emitAlert(ctx context.Context, req rpc.SandboxAlertReq) {
	if s.coreAlertFn != nil {
		_ = s.coreAlertFn(ctx, req)
		return
	}
	if s.coreUDS != nil {
		var resp rpc.SandboxAlertResp
		_ = s.coreUDS.PostJSON(ctx, "/internal/v1/sandbox/alert", "sandbox.alert", req, &resp)
	}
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
	writeJSON(w, http.StatusOK, s.CurrentStatus())
}

func (s *Server) handleSelfCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, s.RunSelfCheck(r.Context()))
}

func (s *Server) handleWebRead(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Gate 0 (F-502 MUST 3 / F-520 MUST 1): Fail closed when no isolation runtime is available!
	if s.driver.Mode() == rpc.IsolationNone {
		http.Error(w, runtime.ErrIsolationUnavailable.Error()+": 격리 검사 환경이 없어 이 기능을 쓸 수 없어요", http.StatusServiceUnavailable)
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

	// Gate 2: Resolve fixed D-61 web_read profile (caller can NEVER override or loosen profile, F-501).
	prof, err := s.profiles.ResolveForToolKind("web_read")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var browserSpec browser.LaunchSpec
	liveBrowser := false
	if req.BrowserMode {
		var bErr error
		browserSpec, bErr = browser.BuildLaunchSpec(req.URL, req.Allowlist, s.proxyURL, req.Locale, req.Timezone, prof.Limits.OpTimeoutSec)
		if bErr != nil {
			http.Error(w, bErr.Error(), http.StatusForbidden)
			return
		}
		if s.proxyNetwork != "" && s.proxyURL != "" {
			liveBrowser = true
			browserSpec.LiveBrowser = true
			browserSpec.InsideHardenedContainer = true
		}
	}

	// Gate 3: Fetch strictly via isolated egress proxy when not running live in-sandbox CDP browser
	// (live browser connects exclusively through isolated ProxyNetwork + ProxyURL!).
	if !liveBrowser && s.egress == nil {
		http.Error(w, ErrEgressUnavailable.Error()+": egress proxy client not configured", http.StatusServiceUnavailable)
		return
	}

	sandboxID := d21.NewID("sbx")
	now := s.now().UTC()
	s.d21.RecordSandbox(rpc.SandboxRecordDTO{
		SandboxID:       sandboxID,
		WorkspaceID:     req.WorkspaceID,
		RunID:           req.RunID,
		StepID:          req.StepID,
		ProfileName:     prof.Name,
		ProfileEdition:  prof.Edition,
		IsolationMode:   s.driver.Mode(),
		ImageDigest:     profile.ExtractDigest(prof.ImageDigest),
		EffectiveLimits: prof.Limits,
		CreatedAt:       now,
		SourceKind:      d21.SourceRun,
	})
	s.d21.BindAgent(req.WorkspaceID, req.AgentID, sandboxID, req.RunID)
	endReason := "completed"
	defer func() {
		s.d21.MarkDestroyed(sandboxID, endReason, 0, s.now().UTC())
	}()

	var httpResp *rpc.EgressHTTPResp
	finalURL := req.URL
	if !liveBrowser {
		var fetchErr error
		httpResp, fetchErr = s.egress.ProxyHTTP(r.Context(), rpc.EgressHTTPReq{
			WorkspaceID:    req.WorkspaceID,
			RunID:          req.RunID,
			StepID:         req.StepID,
			SandboxID:      sandboxID,
			ProfileName:    prof.Name,
			Method:         http.MethodGet,
			URL:            req.URL,
			Headers:        map[string]string{"Accept": "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.1", "User-Agent": "DuckDuck-SafeWebRead/1.0"},
			Allowlist:      req.Allowlist,
			AllowedMethods: prof.AllowedMethods,
			Proof:          req.Proof,
		})
		if fetchErr != nil {
			endReason = "egress_failed"
			http.Error(w, "egress fetch failed: "+fetchErr.Error(), http.StatusBadGateway)
			return
		}

		s.d21.AppendBehaviorEvent(sandboxID, rpc.BehaviorEventDTO{
			Timestamp: s.now().UTC(),
			Category:  "connect",
			Target:    req.URL,
			Verdict:   "allow",
			BytesSent: httpResp.BytesSent,
			BytesRecv: httpResp.BytesReceived,
		})

		if httpResp.FinalURL != "" {
			finalURL = httpResp.FinalURL
		}

		// Gate 3b (F-520): Reject cross-registrable-domain redirects & download responses BEFORE opening body!
		if inspect.IsCrossRegistrableDomain(req.URL, finalURL) {
			endReason = "cross_domain_redirect"
			s.d21.AppendBehaviorEvent(sandboxID, rpc.BehaviorEventDTO{
				Timestamp:  s.now().UTC(),
				Category:   "block",
				Target:     finalURL,
				Verdict:    "block",
				Suspicious: true,
				Detail:     "cross_domain_redirect",
			})
			scan := s.d21.RecordScan(rpc.IsolationScanDTO{
				WorkspaceID:   req.WorkspaceID,
				SandboxID:     sandboxID,
				RunOrCheckID:  req.RunID,
				SourceKind:    d21.SourceRun,
				Target:        req.URL,
				Verdict:       d21.VerdictSuspicious,
				PassedToAgent: false,
				Checked:       []string{"redirect_domain_boundary"},
				Unchecked:     []string{"html_sanitize"},
				BlockedCount:  1,
			}, false)
			writeJSON(w, http.StatusOK, rpc.WebReadResp{
				URL:            req.URL,
				FinalURL:       finalURL,
				UnopenedReason: "cross_domain_redirect",
				SandboxID:      sandboxID,
				ScanID:         scan.ScanID,
				Verdict:        d21.VerdictSuspicious,
				Checked:        scan.Checked,
				Unchecked:      scan.Unchecked,
				IsolationUsed:  s.driver.Mode(),
			})
			return
		}

		if inspect.IsDownloadResponse(httpResp.Headers) {
			endReason = "download_attempt"
			s.d21.AppendBehaviorEvent(sandboxID, rpc.BehaviorEventDTO{
				Timestamp:  s.now().UTC(),
				Category:   "download",
				Target:     req.URL,
				Verdict:    "block",
				Suspicious: true,
				Detail:     "download_attempt",
			})
			scan := s.d21.RecordScan(rpc.IsolationScanDTO{
				WorkspaceID:   req.WorkspaceID,
				SandboxID:     sandboxID,
				RunOrCheckID:  req.RunID,
				SourceKind:    d21.SourceRun,
				Target:        req.URL,
				Verdict:       d21.VerdictSuspicious,
				PassedToAgent: false,
				Checked:       []string{"download_header_check"},
				Unchecked:     []string{"html_sanitize"},
				BlockedCount:  1,
			}, false)
			writeJSON(w, http.StatusOK, rpc.WebReadResp{
				URL:            req.URL,
				FinalURL:       finalURL,
				UnopenedReason: "download_attempt",
				SandboxID:      sandboxID,
				ScanID:         scan.ScanID,
				Verdict:        d21.VerdictSuspicious,
				Checked:        scan.Checked,
				Unchecked:      scan.Unchecked,
				IsolationUsed:  s.driver.Mode(),
			})
			return
		}
	}

	// Gate 4: Execute HTML / browser extraction inside isolated D-61 web_read sandbox container!
	var workerStdin []byte
	workerSubcmd := "web-read"
	execProf := prof
	execSpec := runtime.ProfileExecSpec{
		SandboxID:   sandboxID,
		WorkspaceID: req.WorkspaceID,
		RunID:       req.RunID,
		StepID:      req.StepID,
		Limits:      prof.Limits,
	}
	if req.BrowserMode {
		workerSubcmd = "browser-read"
		if liveBrowser {
			execProf.NetworkMode = profile.NetProxyOnly
			execSpec.ProxyNetwork = s.proxyNetwork
			execSpec.ProxyURL = s.proxyURL
			workerStdin, _ = json.Marshal(WorkerBrowserReadPayload{
				Spec: browserSpec,
			})
		} else {
			execProf.NetworkMode = profile.NetNone
			workerStdin, _ = json.Marshal(WorkerBrowserReadPayload{
				Spec:       browserSpec,
				FinalURL:   finalURL,
				StatusCode: httpResp.StatusCode,
				Headers:    httpResp.Headers,
				Body:       httpResp.Body,
			})
		}
	} else {
		execProf.NetworkMode = profile.NetNone // Fetch already occurred via egress; extraction worker needs zero sockets!
		workerStdin, _ = json.Marshal(WorkerWebReadPayload{
			URL:        req.URL,
			FinalURL:   finalURL,
			StatusCode: httpResp.StatusCode,
			Headers:    httpResp.Headers,
			Body:       httpResp.Body,
		})
	}
	execSpec.Profile = execProf
	execSpec.Command = []string{"duckduck", "sandbox-worker", workerSubcmd}
	execSpec.Stdin = workerStdin

	execRes, execErr := s.driver.ExecProfile(r.Context(), execSpec)
	if execErr != nil {
		if errors.Is(execErr, browser.ErrBrowserCrashed) || strings.Contains(execErr.Error(), browser.ErrBrowserCrashed.Error()) {
			endReason = "browser_crashed"
			http.Error(w, browser.ErrBrowserCrashed.Error()+": "+execErr.Error(), http.StatusBadGateway)
			return
		}
		endReason = "worker_failed"
		if errors.Is(execErr, runtime.ErrIsolationUnavailable) {
			http.Error(w, execErr.Error(), http.StatusServiceUnavailable)
			return
		}
		if errors.Is(execErr, runtime.ErrQuotaExceeded) {
			http.Error(w, execErr.Error(), http.StatusTooManyRequests)
			return
		}
		if errors.Is(execErr, runtime.ErrExecTimeout) {
			http.Error(w, execErr.Error(), http.StatusGatewayTimeout)
			return
		}
		http.Error(w, "sandbox web-read worker failed: "+execErr.Error(), http.StatusBadGateway)
		return
	}
	if execRes.ExitCode != 0 {
		stderrMsg := strings.TrimSpace(string(execRes.Stderr))
		if strings.Contains(stderrMsg, browser.ErrBrowserCrashed.Error()) {
			endReason = "browser_crashed"
			http.Error(w, browser.ErrBrowserCrashed.Error()+": "+stderrMsg, http.StatusBadGateway)
			return
		}
		endReason = "worker_failed"
		http.Error(w, "sandbox web-read worker failed: "+stderrMsg, http.StatusBadGateway)
		return
	}

	var result rpc.WebReadResp
	var workerEvents []rpc.BehaviorEventDTO
	if req.BrowserMode {
		var wrapped WorkerBrowserReadOutput
		if err := json.Unmarshal(execRes.Stdout, &wrapped); err == nil && (wrapped.Resp.URL != "" || wrapped.Resp.FinalURL != "" || wrapped.Resp.Verdict != "" || wrapped.Resp.UnopenedReason != "" || len(wrapped.BehaviorEvents) > 0) {
			result = wrapped.Resp
			workerEvents = wrapped.BehaviorEvents
		} else if err := json.Unmarshal(execRes.Stdout, &result); err != nil {
			endReason = "worker_invalid_output"
			http.Error(w, "sandbox web-read worker returned invalid envelope", http.StatusBadGateway)
			return
		}
	} else {
		if err := json.Unmarshal(execRes.Stdout, &result); err != nil {
			endReason = "worker_invalid_output"
			http.Error(w, "sandbox web-read worker returned invalid envelope", http.StatusBadGateway)
			return
		}
	}
	for _, ev := range workerEvents {
		s.d21.AppendBehaviorEvent(sandboxID, ev)
	}
	if result.FinalURL == "" {
		result.FinalURL = finalURL
	}

	// Gate 5 (F-550): 7-Stage Single Export Gate (+ GP-6 Guard) on all exported web text!
	verdict := d21.VerdictSafe
	passedToAgent := !result.ServiceBlocked && result.UnopenedReason == ""
	if result.ServiceBlocked {
		verdict = d21.VerdictSuspicious
		passedToAgent = false
		endReason = "site_blocked"
	} else if result.UnopenedReason != "" {
		verdict = d21.VerdictSuspicious
		passedToAgent = false
		endReason = result.UnopenedReason
	} else if result.CleanText != "" {
		gateRes, gateErr := exportgate.Evaluate(r.Context(), exportgate.Envelope{
			Kind:          exportgate.KindText,
			Content:       []byte(result.CleanText),
			AllowTruncate: true,
			AllowedKinds:  prof.AllowedExports,
			WorkspaceID:   req.WorkspaceID,
			ExpectedWS:    req.WorkspaceID,
			RunID:         req.RunID,
			ExpectedRun:   req.RunID,
			AgentID:       req.AgentID,
			SandboxID:     sandboxID,
			SourceURL:     req.URL,
			ChecksRun:     result.Checked,
			Timestamp:     s.now().UTC(),
		}, s.gp6)
		if gateErr != nil {
			verdict = d21.VerdictDangerous
			passedToAgent = false
			endReason = "export_gate_blocked"
			result.Title = ""
			result.CleanText = ""
			result.Links = nil
			result.UnopenedReason = "export_gate_blocked"
			result.BlockReason = gateErr.Error()
			s.emitAlert(r.Context(), rpc.SandboxAlertReq{
				WorkspaceID: req.WorkspaceID,
				AgentID:     req.AgentID,
				RunID:       req.RunID,
				EventKind:   "sandbox_dangerous_behavior_killed",
				Title:       "격리 웹 읽기에서 위험 콘텐츠가 차단되었어요",
				Body:        "격리 반출 게이트 검사에서 허용되지 않는 패턴이 발견되어 결과를 에이전트에 전달하지 않고 폐기했어요.",
				TargetRef:   sandboxID,
			})
		} else {
			result.CleanText = gateRes.Text
			result.Truncated = result.Truncated || gateRes.Truncated
			if gateRes.InjectionTaint || result.HiddenTextFound {
				verdict = d21.VerdictSuspicious
			}
		}
	}

	// Gate 6 (F-551 / F-552): Persist redacted D-21 scan & artifact metadata.
	scan := s.d21.RecordScan(rpc.IsolationScanDTO{
		WorkspaceID:   req.WorkspaceID,
		SandboxID:     sandboxID,
		RunOrCheckID:  req.RunID,
		SourceKind:    d21.SourceRun,
		Target:        req.URL,
		Verdict:       verdict,
		PassedToAgent: passedToAgent,
		Checked:       result.Checked,
		Unchecked:     result.Unchecked,
	}, false)
	art := s.d21.RecordArtifact(d21.ExportArtifact{
		WorkspaceID: req.WorkspaceID,
		SandboxID:   sandboxID,
		RunID:       req.RunID,
		AgentID:     req.AgentID,
		SourceKind:  d21.SourceRun,
		SizeBytes:   len(result.CleanText),
		CreatedAt:   s.now().UTC(),
	})
	result.SandboxID = sandboxID
	result.ScanID = scan.ScanID
	result.ArtifactID = art.ArtifactID
	result.Verdict = verdict
	result.IsolationUsed = s.driver.Mode()
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleFileInspect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Gate 0 (F-502 MUST 3 / F-530 MUST 1): Fail closed when no isolation runtime is available!
	if s.driver.Mode() == rpc.IsolationNone {
		http.Error(w, runtime.ErrIsolationUnavailable.Error()+": 격리 검사 환경이 없어 이 기능을 쓸 수 없어요", http.StatusServiceUnavailable)
		return
	}

	var req rpc.FileInspectReq
	if err := decodeJSON(r.Body, MaxFileInspectEnvelopeBytes, &req); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}

	prof, err := s.profiles.ResolveForToolKind("file_inspect")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	sourceKind := strings.TrimSpace(req.SourceKind)
	if sourceKind == "" {
		sourceKind = d21.SourceKnowledgeUpload
	}

	sandboxID := d21.NewID("sbx")
	s.d21.RecordSandbox(rpc.SandboxRecordDTO{
		SandboxID:       sandboxID,
		WorkspaceID:     req.WorkspaceID,
		RunID:           req.RunID,
		ProfileName:     prof.Name,
		ProfileEdition:  prof.Edition,
		IsolationMode:   s.driver.Mode(),
		ImageDigest:     profile.ExtractDigest(prof.ImageDigest),
		EffectiveLimits: prof.Limits,
		CreatedAt:       s.now().UTC(),
		SourceKind:      sourceKind,
		TargetID:        req.DocID,
	})
	endReason := "completed"
	defer func() {
		s.d21.MarkDestroyed(sandboxID, endReason, 0, s.now().UTC())
	}()

	// F-530 Step 2: Randomize filename inside sandbox (preserve only safe lowercase extension for magic consistency check).
	safeExt := sanitizeFileExt(req.Filename)
	randName := randomHexName(safeExt)
	payloadBytes, _ := json.Marshal(WorkerFileInspectPayload{
		Filename:       randName,
		ContentType:    req.ContentType,
		UnpackArchives: req.UnpackArchives,
		Content:        req.Content,
	})

	// F-530: Run inside isolated --network=none file_inspect container; retry ONCE on crash -> else inconclusive!
	var result rpc.FileInspectResp
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		execRes, execErr := s.driver.ExecProfile(r.Context(), runtime.ProfileExecSpec{
			SandboxID:   sandboxID,
			WorkspaceID: req.WorkspaceID,
			RunID:       req.RunID,
			Profile:     prof, // NetworkMode == NetNone (immutable)
			Limits:      prof.Limits,
			Command:     []string{"duckduck", "sandbox-worker", "file-inspect"},
			Stdin:       payloadBytes,
		})
		if execErr != nil {
			if errors.Is(execErr, runtime.ErrIsolationUnavailable) {
				endReason = "isolation_unavailable"
				http.Error(w, execErr.Error(), http.StatusServiceUnavailable)
				return
			}
			if errors.Is(execErr, runtime.ErrQuotaExceeded) {
				endReason = "quota_exceeded"
				http.Error(w, execErr.Error(), http.StatusTooManyRequests)
				return
			}
			lastErr = execErr
			continue
		}
		if execRes.ExitCode != 0 {
			lastErr = fmt.Errorf("file-inspect worker exited with code %d", execRes.ExitCode)
			continue
		}
		if decErr := json.Unmarshal(execRes.Stdout, &result); decErr != nil {
			lastErr = decErr
			continue
		}
		lastErr = nil
		break
	}

	if lastErr != nil {
		endReason = "worker_crashed"
		result = rpc.FileInspectResp{
			Safe:          false,
			Verdict:       inspect.VerdictInconclusive,
			BlockedReason: "sandbox_worker_failed: " + lastErr.Error(),
			Checked:       []string{"sandbox_launch"},
			Unchecked:     []string{"file_parse", "malware_signature_scan"},
		}
	}

	// Gate 2 (F-550): 7-Stage Single Export Gate (+ GP-6) on extracted file text!
	if result.Safe && result.CleanText != "" {
		gateRes, gateErr := exportgate.Evaluate(r.Context(), exportgate.Envelope{
			Kind:          exportgate.KindText,
			Content:       []byte(result.CleanText),
			AllowTruncate: true,
			AllowedKinds:  prof.AllowedExports,
			WorkspaceID:   req.WorkspaceID,
			ExpectedWS:    req.WorkspaceID,
			RunID:         req.RunID,
			ExpectedRun:   req.RunID,
			SandboxID:     sandboxID,
			ChecksRun:     result.Checked,
			Timestamp:     s.now().UTC(),
		}, s.gp6)
		if gateErr != nil {
			result.Safe = false
			result.Verdict = inspect.VerdictDangerous
			result.CleanText = ""
			result.BlockedReason = gateErr.Error()
		} else {
			result.CleanText = gateRes.Text
			result.Truncated = result.Truncated || gateRes.Truncated
		}
	}

	// Map inspect 4-way verdict to D-21 scan verdict.
	d21Verdict := mapFileVerdictToD21(result.Verdict, result.Safe, result.HiddenTextFound)
	passedToAgent := result.Safe && d21Verdict != d21.VerdictDangerous && d21Verdict != d21.VerdictInconclusive
	if d21Verdict == d21.VerdictDangerous {
		endReason = "dangerous_file_blocked"
		s.emitAlert(r.Context(), rpc.SandboxAlertReq{
			WorkspaceID: req.WorkspaceID,
			RunID:       req.RunID,
			EventKind:   "sandbox_dangerous_behavior_killed",
			Title:       "파일 격리 검사에서 위험 파일이 차단되었어요",
			Body:        fmt.Sprintf("파일 격리 검사 결과 위험 요소(%s)가 발견되어 즉시 차단하고 폐기했어요.", result.BlockedReason),
			TargetRef:   sandboxID,
		})
	}

	scan := s.d21.RecordScan(rpc.IsolationScanDTO{
		WorkspaceID:      req.WorkspaceID,
		SandboxID:        sandboxID,
		RunOrCheckID:     req.RunID,
		SourceKind:       sourceKind,
		TargetID:         req.DocID,
		Target:           req.Filename,
		Verdict:          d21Verdict,
		PassedToAgent:    passedToAgent,
		Checked:          result.Checked,
		Unchecked:        result.Unchecked,
		SignatureEdition: result.SignatureEdition,
		SignatureStale:   result.SignatureStale,
	}, false)
	art := s.d21.RecordArtifact(d21.ExportArtifact{
		WorkspaceID: req.WorkspaceID,
		SandboxID:   sandboxID,
		RunID:       req.RunID,
		SourceKind:  sourceKind,
		TargetID:    req.DocID,
		SizeBytes:   len(result.CleanText),
		CreatedAt:   s.now().UTC(),
	})

	result.SandboxID = sandboxID
	result.ScanID = scan.ScanID
	result.ArtifactID = art.ArtifactID
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleMCPExec(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Gate 0 (F-502 MUST 3 / OD-65): Fail closed on no_isolation!
	if s.driver.Mode() == rpc.IsolationNone {
		http.Error(w, runtime.ErrIsolationUnavailable.Error()+": 격리 검사 환경이 없어 이 기능을 쓸 수 없어요", http.StatusServiceUnavailable)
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

	// Gate 2 (F-540 MUST 4): Refuse revoked plugin or image digest immediately!
	if revoked, reason := s.isRevoked(req.PluginID, req.Image); revoked {
		http.Error(w, fmt.Sprintf("%s: %s", ErrPluginRevoked.Error(), reason), http.StatusForbidden)
		return
	}

	// Gate 3 (F-501/F-540/F-612): Resolve fixed plugin_run profile, enforce @sha256: digest & host arch, tighten-only limits!
	prof, err := s.profiles.ResolveForToolKind("plugin_run")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := profile.ValidateImageDigest(req.Image, req.TargetArch, s.imageVerifyPubKey, req.ImageSignature); err != nil {
		http.Error(w, runtime.ErrInvalidImage.Error()+": "+err.Error(), http.StatusBadRequest)
		return
	}
	effLimits, clamped := profile.TightenLimits(prof.Limits, req.ResourceLimits)

	sandboxID := d21.NewID("sbx")

	// Gate 4 (F-513 D-58 / OD-63): Issue opaque surrogates via egress — NEVER place plaintext secrets into sandbox!
	surrogateEnv := make(map[string]string)
	issuedSurrogates := false
	if len(req.SecretRefs) > 0 {
		if req.UnverifiedDevMode {
			http.Error(w, ErrUnverifiedSecret.Error()+": unverified dev plugins cannot access secrets (OD-63)", http.StatusForbidden)
			return
		}
		if s.surrogates == nil {
			http.Error(w, ErrEgressUnavailable.Error()+": egress surrogate manager not configured", http.StatusServiceUnavailable)
			return
		}
		for i, secretID := range req.SecretRefs {
			sResp, sErr := s.surrogates.IssueSurrogate(r.Context(), rpc.IssueSurrogateReq{
				WorkspaceID:       req.WorkspaceID,
				RunID:             req.RunID,
				SandboxID:         sandboxID,
				PluginID:          req.PluginID,
				SecretID:          secretID,
				SecretScopeHosts:  req.AllowedDomains,
				AllowlistHosts:    req.AllowedDomains,
				UnverifiedDevMode: req.UnverifiedDevMode,
			})
			if sErr != nil {
				_, _ = s.surrogates.RevokeSurrogate(r.Context(), rpc.RevokeSurrogateReq{
					WorkspaceID: req.WorkspaceID,
					SandboxID:   sandboxID,
					Reason:      "issue_failed_rollback",
				})
				http.Error(w, "surrogate issuance refused: "+sErr.Error(), http.StatusForbidden)
				return
			}
			surrogateEnv[fmt.Sprintf("DD_SECRET_%d", i)] = sResp.SurrogateToken
			issuedSurrogates = true
		}
	}

	// F-504 Step 6: Immediately revoke surrogates on sandbox teardown!
	defer func() {
		if issuedSurrogates && s.surrogates != nil {
			_, _ = s.surrogates.RevokeSurrogate(context.Background(), rpc.RevokeSurrogateReq{
				WorkspaceID: req.WorkspaceID,
				SandboxID:   sandboxID,
				Reason:      "sandbox_teardown",
			})
		}
	}()

	s.d21.RecordSandbox(rpc.SandboxRecordDTO{
		SandboxID:       sandboxID,
		WorkspaceID:     req.WorkspaceID,
		RunID:           req.RunID,
		StepID:          req.StepID,
		ProfileName:     prof.Name,
		ProfileEdition:  prof.Edition,
		IsolationMode:   s.driver.Mode(),
		PluginID:        req.PluginID,
		PluginVersion:   req.PluginVersion,
		ImageDigest:     profile.ExtractDigest(req.Image),
		EffectiveLimits: effLimits,
		LimitsClamped:   clamped,
		CreatedAt:       s.now().UTC(),
		SourceKind:      d21.SourceRun,
		TargetID:        req.PluginID,
	})
	s.d21.BindAgent(req.WorkspaceID, req.AgentID, sandboxID, req.RunID)
	endReason := "completed"
	defer func() {
		s.d21.MarkDestroyed(sandboxID, endReason, 0, s.now().UTC())
	}()

	// Gate 5: Run MCP stdio tool inside isolated hardened container runtime!
	resp, err := s.driver.MCPExecWithOptions(r.Context(), req, runtime.MCPExecOptions{
		SandboxID:    sandboxID,
		Profile:      &prof,
		Limits:       &effLimits,
		Env:          surrogateEnv,
		ProxyNetwork: s.proxyNetwork,
		ProxyURL:     s.proxyURL,
		VerifyPubKey: s.imageVerifyPubKey,
	})
	if err != nil {
		endReason = "exec_error"
		if errors.Is(err, runtime.ErrIsolationUnavailable) {
			http.Error(w, err.Error(), http.StatusServiceUnavailable)
			return
		}
		if errors.Is(err, runtime.ErrInvalidImage) {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if errors.Is(err, runtime.ErrQuotaExceeded) {
			http.Error(w, err.Error(), http.StatusTooManyRequests)
			return
		}
		if errors.Is(err, runtime.ErrExecTimeout) {
			endReason = "timeout"
			http.Error(w, err.Error(), http.StatusGatewayTimeout)
			return
		}
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	// Gate 6 (F-550 / F-540 / F-612): 7-Stage Single Export Gate (incl. OutputSchema & GP-6 Guard)!
	verdict := d21.VerdictSafe
	if resp.Output != "" {
		envKind := exportgate.KindText
		if len(req.OutputSchema) > 0 && json.Valid([]byte(resp.Output)) {
			envKind = exportgate.KindStructured
		}
		gateRes, gateErr := exportgate.Evaluate(r.Context(), exportgate.Envelope{
			Kind:          envKind,
			Content:       []byte(resp.Output),
			AllowTruncate: envKind == exportgate.KindText,
			AllowedKinds:  prof.AllowedExports,
			OutputSchema:  req.OutputSchema,
			WorkspaceID:   req.WorkspaceID,
			ExpectedWS:    req.WorkspaceID,
			RunID:         req.RunID,
			ExpectedRun:   req.RunID,
			AgentID:       req.AgentID,
			SandboxID:     sandboxID,
			ChecksRun:     []string{"image_digest", "gp4_proof", "export_gate_7stage"},
			Timestamp:     s.now().UTC(),
		}, s.gp6)
		if gateErr != nil {
			endReason = "export_gate_blocked"
			s.d21.RecordScan(rpc.IsolationScanDTO{
				WorkspaceID:   req.WorkspaceID,
				SandboxID:     sandboxID,
				RunOrCheckID:  req.RunID,
				SourceKind:    d21.SourceRun,
				TargetID:      req.PluginID,
				Target:        req.ToolName,
				Verdict:       d21.VerdictDangerous,
				PassedToAgent: false,
				Checked:       []string{"image_digest", "gp4_proof", "export_gate_7stage"},
				BlockedCount:  1,
			}, false)
			s.emitAlert(r.Context(), rpc.SandboxAlertReq{
				WorkspaceID: req.WorkspaceID,
				AgentID:     req.AgentID,
				RunID:       req.RunID,
				EventKind:   "sandbox_dangerous_behavior_killed",
				Title:       "컨테이너 플러그인 출력이 반출 게이트에서 차단되었어요",
				Body:        fmt.Sprintf("플러그인(%s) 출력이 반출 게이트 검증(%s)을 통과하지 못해 에이전트에 전달하지 않았어요.", req.ToolName, gateErr.Error()),
				TargetRef:   sandboxID,
			})
			http.Error(w, "export gate rejected plugin output: "+gateErr.Error(), http.StatusUnprocessableEntity)
			return
		}
		resp.Output = gateRes.Text
		resp.Truncated = gateRes.Truncated
		resp.StorageLabels = gateRes.StorageLabels
		if gateRes.InjectionTaint {
			verdict = d21.VerdictSuspicious
		}
	}

	scan := s.d21.RecordScan(rpc.IsolationScanDTO{
		WorkspaceID:   req.WorkspaceID,
		SandboxID:     sandboxID,
		RunOrCheckID:  req.RunID,
		SourceKind:    d21.SourceRun,
		TargetID:      req.PluginID,
		Target:        req.ToolName,
		Verdict:       verdict,
		PassedToAgent: true,
		Checked:       []string{"image_digest", "gp4_proof", "export_gate_7stage"},
	}, false)
	s.d21.RecordArtifact(d21.ExportArtifact{
		WorkspaceID: req.WorkspaceID,
		SandboxID:   sandboxID,
		RunID:       req.RunID,
		AgentID:     req.AgentID,
		SourceKind:  d21.SourceRun,
		TargetID:    req.PluginID,
		SizeBytes:   len(resp.Output),
		CreatedAt:   s.now().UTC(),
	})

	resp.SandboxID = sandboxID
	resp.ScanID = scan.ScanID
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

	scope := strings.ToLower(strings.TrimSpace(req.Scope))
	if scope == "" {
		if req.RunID != "" {
			scope = "run"
		} else if req.TargetID != "" {
			scope = "data_item"
		} else if req.ExpiredBefore != nil {
			scope = "expired"
		} else {
			scope = "workspace"
		}
	}

	var failedScopes []string
	deleted := 0

	switch scope {
	case "run":
		if err := s.driver.CleanupRun(r.Context(), req.WorkspaceID, req.RunID); err != nil {
			failedScopes = append(failedScopes, "runtime_run:"+err.Error())
		}
	case "agent":
		// F-103 agent cascade cleanup: terminate active runtime sandboxes for any runs belonging
		// to TargetID (agentID) inside WorkspaceID, revoke their surrogates, then purge D-21
		// records/scans/artifacts below (preserving public plugin_check records per AC-552-3).
		if req.WorkspaceID != "" && req.TargetID != "" {
			for _, rid := range s.d21.RunIDsForAgent(req.WorkspaceID, req.TargetID) {
				if err := s.driver.CleanupRun(r.Context(), req.WorkspaceID, rid); err != nil {
					failedScopes = append(failedScopes, "runtime_agent_run:"+err.Error())
				}
			}
			if s.surrogates != nil {
				for _, sid := range s.d21.SandboxIDsForAgent(req.WorkspaceID, req.TargetID) {
					_, _ = s.surrogates.RevokeSurrogate(r.Context(), rpc.RevokeSurrogateReq{
						WorkspaceID: req.WorkspaceID,
						SandboxID:   sid,
						Reason:      "agent_deleted",
					})
				}
			}
		}
	case "workspace":
		killed, err := s.driver.CleanupWorkspace(r.Context(), req.WorkspaceID)
		deleted += killed
		if err != nil {
			failedScopes = append(failedScopes, "runtime_workspace:"+err.Error())
		}
		if s.surrogates != nil && req.WorkspaceID != "" {
			_, _ = s.surrogates.RevokeSurrogate(r.Context(), rpc.RevokeSurrogateReq{
				WorkspaceID: req.WorkspaceID,
				Reason:      "workspace_cleanup",
			})
		}
	case "connection":
		if s.surrogates != nil && req.TargetID != "" {
			_, _ = s.surrogates.RevokeSurrogate(r.Context(), rpc.RevokeSurrogateReq{
				WorkspaceID: req.WorkspaceID,
				SecretID:    req.TargetID,
				Reason:      "connection_deleted",
			})
		}
	}

	refNow := s.now().UTC()
	if req.ExpiredBefore != nil && !req.ExpiredBefore.IsZero() {
		// Allow caller (e.g. daily F-821 scheduler or test) to drive cutoff timestamp explicitly.
		refNow = req.ExpiredBefore.UTC()
	}
	deleted += s.d21.Cleanup(scope, req.WorkspaceID, req.RunID, req.TargetID, refNow)

	if deleted > 0 || scope == "workspace" || scope == "data_item" || scope == "agent" {
		chainScope := "workspace"
		if req.WorkspaceID == "" {
			chainScope = "platform"
		}
		s.emitAudit(r.Context(), rpc.AuditAppendReq{
			ChainScope:  chainScope,
			EventKind:   "sandbox_artifacts_deleted",
			WorkspaceID: req.WorkspaceID,
			ActorKind:   "system",
			TargetRefs:  []string{"scope:" + scope, "target:" + req.TargetID, "run:" + req.RunID},
			Result:      "ok",
		})
	}

	status := "cleaned"
	if len(failedScopes) > 0 {
		status = "partial"
	}
	writeJSON(w, http.StatusOK, rpc.SandboxCleanupResp{
		Status:       status,
		DeletedCount: deleted,
		CleanedAt:    s.now().UTC(),
		FailedScopes: failedScopes,
	})
}

func (s *Server) handleRecords(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.SandboxRecordsReq
	if err := decodeJSON(r.Body, 64<<10, &req); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	records, scans := s.d21.ListByWorkspace(req.WorkspaceID, req.Limit)
	if records == nil {
		records = []rpc.SandboxRecordDTO{}
	}
	if scans == nil {
		scans = []rpc.IsolationScanDTO{}
	}
	writeJSON(w, http.StatusOK, rpc.SandboxRecordsResp{
		Records: records,
		Scans:   scans,
	})
}

func (s *Server) handleRevokeDigest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.SandboxRevokeDigestReq
	if err := decodeJSON(r.Body, 64<<10, &req); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "plugin_revoked"
	}
	s.revMu.Lock()
	if strings.TrimSpace(req.PluginID) != "" {
		s.revokedPlugins[strings.TrimSpace(req.PluginID)] = reason
	}
	if strings.TrimSpace(req.ImageDigest) != "" {
		dig := strings.ToLower(strings.TrimSpace(req.ImageDigest))
		if extracted := profile.ExtractDigest(dig); extracted != "" {
			dig = strings.ToLower(extracted)
		}
		s.revokedDigests[dig] = reason
	}
	s.revMu.Unlock()

	killed := s.driver.KillByPluginOrDigest(r.Context(), req.PluginID, req.ImageDigest)
	if s.surrogates != nil && req.PluginID != "" {
		_, _ = s.surrogates.RevokeSurrogate(r.Context(), rpc.RevokeSurrogateReq{
			PluginID: req.PluginID,
			Reason:   reason,
		})
	}
	writeJSON(w, http.StatusOK, rpc.SandboxRevokeDigestResp{KilledSandboxes: killed})
}

func (s *Server) handleProfileLimits(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.SandboxLimitUpdateReq
	if err := decodeJSON(r.Body, 64<<10, &req); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	updated, err := s.profiles.ApplyOperatorLimits(req.ProfileName, req.Limits)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, profile.ErrImmutableProfile) {
			status = http.StatusForbidden
		}
		http.Error(w, err.Error(), status)
		return
	}
	s.emitAudit(r.Context(), rpc.AuditAppendReq{
		ChainScope: "platform",
		EventKind:  "sandbox_limit_changed",
		ActorKind:  "user",
		TargetRefs: []string{"profile:" + updated.Name, fmt.Sprintf("edition:%d", updated.Edition)},
		Result:     "ok",
	})
	s.emitAudit(r.Context(), rpc.AuditAppendReq{
		ChainScope: "platform",
		EventKind:  "profile_version_changed",
		ActorKind:  "system",
		TargetRefs: []string{"profile:" + updated.Name, fmt.Sprintf("edition:%d", updated.Edition)},
		Result:     "ok",
	})
	writeJSON(w, http.StatusOK, rpc.SandboxLimitUpdateResp{
		Profile: rpc.SandboxProfileDigest{
			Name:        updated.Name,
			Edition:     updated.Edition,
			ContentHash: updated.ContentHash,
			Network:     updated.NetworkMode,
			ImageDigest: updated.ImageDigest,
		},
		Limits: updated.Limits,
	})
}

func (s *Server) handlePluginCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Gate 0 (OD-65 / F-625): Fail closed when no isolation runtime is available!
	if s.driver.Mode() == rpc.IsolationNone {
		http.Error(w, runtime.ErrIsolationUnavailable.Error()+": 격리 검사 환경이 없어 플러그인 동적 검증을 실행할 수 없어요", http.StatusServiceUnavailable)
		return
	}

	var req rpc.SandboxPluginCheckReq
	if err := decodeJSON(r.Body, 512<<10, &req); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	pluginID := strings.TrimSpace(req.PluginID)
	if pluginID == "" {
		http.Error(w, "plugin_id is required", http.StatusBadRequest)
		return
	}

	// Gate 1 (F-501 / D-61): Resolve fixed plugin_check profile.
	prof, err := s.profiles.ResolveForToolKind("plugin_check")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	imgRef := strings.TrimSpace(req.ContainerImage)
	if imgRef != "" {
		if err := profile.ValidateImageDigest(imgRef, "", s.imageVerifyPubKey); err != nil {
			http.Error(w, runtime.ErrInvalidImage.Error()+": "+err.Error(), http.StatusBadRequest)
			return
		}
	} else {
		imgRef = prof.ImageDigest
	}

	canary := strings.TrimSpace(req.Canary)
	if canary == "" {
		canary = "dd-canary-" + d21.NewID("chk")
	}

	declaredSet := make(map[string]struct{}, len(req.DeclaredHosts))
	for _, h := range req.DeclaredHosts {
		nh := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if nh != "" && !strings.Contains(nh, "*") {
			declaredSet[nh] = struct{}{}
		}
	}

	sandboxID := d21.NewID("sbx")
	now := s.now().UTC()
	s.d21.RecordSandbox(rpc.SandboxRecordDTO{
		SandboxID:       sandboxID,
		WorkspaceID:     req.WorkspaceID,
		ProfileName:     prof.Name,
		ProfileEdition:  prof.Edition,
		IsolationMode:   s.driver.Mode(),
		PluginID:        pluginID,
		PluginVersion:   req.Version,
		ImageDigest:     profile.ExtractDigest(imgRef),
		EffectiveLimits: prof.Limits,
		CreatedAt:       now,
		SourceKind:      d21.SourcePluginCheck,
		TargetID:        pluginID,
	})
	endReason := "completed"
	defer func() {
		s.d21.MarkDestroyed(sandboxID, endReason, 0, s.now().UTC())
	}()

	payloadBytes, _ := json.Marshal(WorkerPluginCheckPayload{
		PluginID:      pluginID,
		Version:       req.Version,
		Command:       req.Command,
		DeclaredHosts: req.DeclaredHosts,
		Canary:        canary,
	})
	execCmd := []string{"duckduck", "sandbox-worker", "plugin-check"}
	if strings.TrimSpace(req.ContainerImage) != "" && len(req.Command) > 0 {
		execCmd = req.Command
	}

	execRes, execErr := s.driver.ExecProfile(r.Context(), runtime.ProfileExecSpec{
		SandboxID:    sandboxID,
		WorkspaceID:  req.WorkspaceID,
		PluginID:     pluginID,
		Profile:      prof,
		Limits:       prof.Limits,
		Image:        imgRef,
		Command:      execCmd,
		Stdin:        payloadBytes,
		Env:          map[string]string{"DD_CHECK_CANARY": canary},
		ProxyNetwork: s.proxyNetwork,
		ProxyURL:     s.proxyURL,
	})
	if execErr != nil {
		endReason = "plugin_check_failed"
		if errors.Is(execErr, runtime.ErrIsolationUnavailable) {
			http.Error(w, execErr.Error(), http.StatusServiceUnavailable)
			return
		}
		if errors.Is(execErr, runtime.ErrQuotaExceeded) {
			http.Error(w, execErr.Error(), http.StatusTooManyRequests)
			return
		}
		if errors.Is(execErr, runtime.ErrExecTimeout) {
			http.Error(w, execErr.Error(), http.StatusGatewayTimeout)
			return
		}
		http.Error(w, "plugin check execution failed: "+execErr.Error(), http.StatusBadGateway)
		return
	}

	var workerOut WorkerPluginCheckOutput
	parsedWorkerJSON := json.Unmarshal(execRes.Stdout, &workerOut) == nil && (len(workerOut.ObservedHosts) > 0 || len(workerOut.BehaviorEvents) > 0 || workerOut.CanaryLeaked || workerOut.Detail != "")

	canaryLeaked := workerOut.CanaryLeaked
	rawCombined := string(execRes.Stdout) + "\n" + string(execRes.Stderr)
	if canary != "" && strings.Contains(rawCombined, canary) {
		canaryLeaked = true
	}

	var observedHosts []string
	seenHost := make(map[string]struct{})
	addObserved := func(raw string) {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if h == "" {
			return
		}
		if _, dup := seenHost[h]; !dup {
			seenHost[h] = struct{}{}
			observedHosts = append(observedHosts, h)
		}
	}
	for _, h := range workerOut.ObservedHosts {
		addObserved(h)
	}
	for _, rawURL := range workerURLHostRE.FindAllString(rawCombined, -1) {
		if u, uErr := url.Parse(rawURL); uErr == nil {
			addObserved(u.Hostname())
		}
	}
	slices.Sort(observedHosts)

	var undeclaredHosts []string
	for _, h := range observedHosts {
		if _, declared := declaredSet[h]; !declared {
			undeclaredHosts = append(undeclaredHosts, h)
		}
	}

	behaviorEvents := append([]rpc.BehaviorEventDTO(nil), workerOut.BehaviorEvents...)
	if !parsedWorkerJSON {
		behaviorEvents = append(behaviorEvents, rpc.BehaviorEventDTO{
			Timestamp: s.now().UTC(),
			Category:  "exec",
			Target:    pluginID,
			Verdict:   "allow",
			Detail:    "plugin_check_container_probe",
		})
	}
	if canaryLeaked {
		behaviorEvents = append(behaviorEvents, rpc.BehaviorEventDTO{
			Timestamp:  s.now().UTC(),
			Category:   "secret_mismatch",
			Target:     pluginID,
			Verdict:    "block",
			Suspicious: true,
			Detail:     "canary_leaked",
		})
	}
	for _, uh := range undeclaredHosts {
		behaviorEvents = append(behaviorEvents, rpc.BehaviorEventDTO{
			Timestamp:  s.now().UTC(),
			Category:   "block",
			Target:     uh,
			Verdict:    "block",
			Suspicious: true,
			Detail:     "undeclared_host",
		})
	}
	for _, ev := range behaviorEvents {
		s.d21.AppendBehaviorEvent(sandboxID, ev)
	}

	passed := !canaryLeaked && len(undeclaredHosts) == 0 && execRes.ExitCode == 0
	verdict := d21.VerdictSafe
	detail := "dynamic plugin check passed"
	blockedCount := len(undeclaredHosts)
	if canaryLeaked {
		blockedCount++
	}
	if !passed {
		verdict = d21.VerdictDangerous
		endReason = "plugin_check_rejected"
		var reasons []string
		if canaryLeaked {
			reasons = append(reasons, "canary_leaked")
		}
		if len(undeclaredHosts) > 0 {
			reasons = append(reasons, "undeclared_hosts:"+strings.Join(undeclaredHosts, ","))
		}
		if execRes.ExitCode != 0 {
			reasons = append(reasons, fmt.Sprintf("exit_code:%d", execRes.ExitCode))
		}
		detail = "plugin check failed: " + strings.Join(reasons, "; ")
	}

	// Record E-78 IsolationScan with SourceKind = SourcePluginCheck; publishedPlugin=passed preserves AC-552-3!
	s.d21.RecordScan(rpc.IsolationScanDTO{
		WorkspaceID:   req.WorkspaceID,
		SandboxID:     sandboxID,
		RunOrCheckID:  pluginID + "@" + req.Version,
		SourceKind:    d21.SourcePluginCheck,
		TargetID:      pluginID,
		Target:        pluginID,
		Verdict:       verdict,
		PassedToAgent: false,
		Checked:       []string{"plugin_check_profile", "canary_leak_scan", "declared_host_boundary"},
		BlockedCount:  blockedCount,
	}, passed)

	writeJSON(w, http.StatusOK, rpc.SandboxPluginCheckResp{
		Passed:          passed,
		ObservedHosts:   observedHosts,
		UndeclaredHosts: undeclaredHosts,
		CanaryLeaked:    canaryLeaked,
		BehaviorEvents:  behaviorEvents,
		Detail:          detail,
		IsolationUsed:   s.driver.Mode(),
	})
}

func (s *Server) handleIdentityRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.IdentityRevokeReq
	if err := decodeJSON(r.Body, 16<<10, &req); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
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

func sanitizeFileExt(filename string) string {
	ext := strings.ToLower(strings.TrimSpace(filepath.Ext(filename)))
	if len(ext) == 0 || len(ext) > 12 || !strings.HasPrefix(ext, ".") {
		return ""
	}
	for i := 1; i < len(ext); i++ {
		c := ext[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return ""
		}
	}
	return ext
}

func randomHexName(ext string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "rand-" + hex.EncodeToString(b[:]) + ext
}

func mapFileVerdictToD21(v string, safe, hidden bool) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case inspect.VerdictDangerous:
		return d21.VerdictDangerous
	case inspect.VerdictInconclusive:
		return d21.VerdictInconclusive
	case inspect.VerdictRejected:
		return d21.VerdictSuspicious
	case inspect.VerdictSafe:
		if hidden {
			return d21.VerdictSuspicious
		}
		return d21.VerdictSafe
	default:
		if !safe {
			return d21.VerdictInconclusive
		}
		return d21.VerdictSafe
	}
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
