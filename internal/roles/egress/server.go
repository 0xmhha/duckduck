// SPDX-License-Identifier: AGPL-3.0-only
// Package egress implements DuckDuck's isolated egress role (CP-09 Model Caller & CP-26 Single Egress Proxy / Webhook Verifier).
// It enforces GP-3/GP-4/GP-5 Ed25519 VerdictProof verification (QA-02, QA-20), 6-class SSRF blocking (QA-11),
// surrogate secret injection (QA-12), D-85 model provider terms (DP-27), and constant-time HMAC webhook verification (ADR-014).
package egress

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	egresskeys "github.com/0xmhha/duckduck/internal/contracts/keysclient/egress"
	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/lib/obs"
	"github.com/0xmhha/duckduck/internal/roles/egress/internal/models"
	"github.com/0xmhha/duckduck/internal/roles/egress/internal/ssrf"
)

// Compile-time check that the scoped egress keys client satisfies KeysClient.
var _ KeysClient = (*egresskeys.Client)(nil)

const (
	// MaxProofTTLSeconds enforces the 30s VerdictProof TTL (with a small rounding margin).
	MaxProofTTLSeconds = 35
	// MaxProofClockSkewSeconds allows minor clock drift on IssuedAt.
	MaxProofClockSkewSeconds = 5

	// MaxWebhookBodyBytes enforces ADR-014 decision 4 (1 MiB max webhook body).
	MaxWebhookBodyBytes = 1 << 20
	// DefaultMaxProxyRespBytes bounds outbound HTTP proxy response reads (5 MiB).
	DefaultMaxProxyRespBytes = 5 << 20
	// MaxMarketFetchBytes bounds F-663 marketplace fetch responses (4 MiB).
	MaxMarketFetchBytes = 4 << 20
	// DefaultRateLimitPerMin enforces SR-63 workspace egress rate limit.
	DefaultRateLimitPerMin = 600
)

// Sentinel errors for proof verification and secret injection.
var (
	ErrProofMissing         = errors.New("ERR_GUARD_PROOF_MISSING")
	ErrProofInvalid         = errors.New("ERR_GUARD_PROOF_INVALID")
	ErrProofExpired         = errors.New("ERR_GUARD_PROOF_EXPIRED")
	ErrProofVerdictDenied   = errors.New("ERR_GUARD_VERDICT_DENIED")
	ErrProofHashMismatch    = errors.New("ERR_GUARD_HASH_MISMATCH")
	ErrGuardPubKeyFailed    = errors.New("ERR_GUARD_PUBKEY_UNAVAILABLE")
	ErrSecretHostMismatch   = errors.New("ERR_SECRET_HOST_MISMATCH")
	ErrSecretUnbound        = errors.New("ERR_SECRET_UNBOUND")
	ErrRateLimited          = errors.New("ERR_EGRESS_RATE_LIMITED")
	ErrInvalidProxyMethod   = errors.New("ERR_EGRESS_INVALID_METHOD")
)

var (
	secretPlaceholderRE    = regexp.MustCompile(`(?i)\{\{SECRET:([A-Za-z0-9._-]+)\}\}`)
	encSecretPlaceholderRE = regexp.MustCompile(`(?i)%7b%7bsecret%3a([A-Za-z0-9._-]+)%7d%7d`)
)

// KeysClient is the minimal keys RPC subset required by the isolated egress role (OD-167).
type KeysClient interface {
	ReleaseSecret(ctx context.Context, req rpc.ReleaseSecretReq) (*rpc.ReleaseSecretResp, error)
	GetGuardPublicKey(ctx context.Context) (*rpc.GuardPublicKeyResp, error)
}

// Config configures the isolated egress role server.
type Config struct {
	Identity          *serviceauth.Identity
	KeysClient        KeysClient
	GuardClient       GuardChecker
	GuardUDS          *serviceauth.UDSClient
	CoreAuditClient   CoreAuditClient
	CoreUsageFn       func(ctx context.Context, req rpc.UsageRecordReq) error
	CoreUDS           *serviceauth.UDSClient
	SSRFBlocker       *ssrf.Blocker
	Terms             *models.TermsRegistry
	ModelProviders    map[string]models.Provider
	ModelHTTPClient   *http.Client
	HTTPClient        *http.Client // Optional test hook for market.fetch / connection.test / oauth.*
	RetryBaseDelay    time.Duration
	MaxRetries        int
	AllowInsecureURL  bool // Tests only (local httptest model servers).
	MaxProxyRespSize  int64
	RateLimitPerMin   int
	DistinctHostLimit int // F-510/M-07 distinct hosts/min cap (default 50)
	Now               func() time.Time
	Logger            *obs.Logger
}

// Server serves egress role RPCs over an internal UDS (or in-process HTTP handler for tests).
type Server struct {
	id                *serviceauth.Identity
	keys              KeysClient
	guard             GuardChecker
	coreAudit         CoreAuditClient
	coreClient        *serviceauth.UDSClient
	coreUsageFn       func(ctx context.Context, req rpc.UsageRecordReq) error
	httpClient        *http.Client
	ssrf              *ssrf.Blocker
	models            *models.Service
	surrogates        *surrogateStore
	maxProxyRespSize  int64
	now               func() time.Time
	logger            *obs.Logger
	mux               *http.ServeMux
	usageSeq          atomic.Uint64

	pubMu  sync.RWMutex
	pubKey cachedPubKey

	rateMu            sync.Mutex
	rateLimit         int
	distinctHostLimit int
	rates             map[string]*rateWindow
	hostRates         map[string]*hostRateWindow
}

type cachedPubKey struct {
	keyID     string
	key       ed25519.PublicKey
	expiresAt int64
}

type rateWindow struct {
	windowStart time.Time
	count       int
}

// NewServer constructs an isolated egress role server.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Identity == nil || cfg.Identity.Self != serviceauth.RoleEgress {
		return nil, errors.New("egress: valid egress serviceauth.Identity is required")
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	blocker := cfg.SSRFBlocker
	if blocker == nil {
		blocker = ssrf.NewBlocker(ssrf.Config{})
	}
	maxResp := cfg.MaxProxyRespSize
	if maxResp <= 0 {
		maxResp = DefaultMaxProxyRespBytes
	}
	rateLim := cfg.RateLimitPerMin
	if rateLim <= 0 {
		rateLim = DefaultRateLimitPerMin
	}

	logger := cfg.Logger
	if logger == nil {
		logger = obs.NewLogger(io.Discard, "egress", "egress")
	}

	guardClient := cfg.GuardClient
	if guardClient == nil && cfg.GuardUDS != nil {
		guardClient = NewUDSGuardClient(cfg.GuardUDS)
	}
	coreAudit := cfg.CoreAuditClient
	if coreAudit == nil && cfg.CoreUDS != nil {
		coreAudit = NewUDSCoreAuditClient(cfg.CoreUDS)
	}
	distinctHostLim := cfg.DistinctHostLimit
	if distinctHostLim <= 0 {
		distinctHostLim = DefaultDistinctHostsPerMin
	}

	s := &Server{
		id:                cfg.Identity,
		keys:              cfg.KeysClient,
		guard:             guardClient,
		coreAudit:         coreAudit,
		coreClient:        cfg.CoreUDS,
		coreUsageFn:       cfg.CoreUsageFn,
		httpClient:        cfg.HTTPClient,
		ssrf:              blocker,
		surrogates:        newSurrogateStore(),
		maxProxyRespSize:  maxResp,
		now:               nowFn,
		logger:            logger,
		rateLimit:         rateLim,
		distinctHostLimit: distinctHostLim,
		rates:             make(map[string]*rateWindow),
		hostRates:         make(map[string]*hostRateWindow),
	}

	s.models = models.NewService(models.ServiceConfig{
		KeysClient:       cfg.KeysClient,
		SSRFBlocker:      blocker,
		Terms:            cfg.Terms,
		HTTPClient:       cfg.ModelHTTPClient,
		Providers:        cfg.ModelProviders,
		MaxRetries:       cfg.MaxRetries,
		RetryBaseDelay:   cfg.RetryBaseDelay,
		AllowInsecureURL: cfg.AllowInsecureURL,
		VerifyProof: func(ctx context.Context, proof *rpc.VerdictProof, workspaceID, runID, stepID, provider, model string, msgs []rpc.ChatMessage) error {
			candidates := modelRequestHashCandidates(provider, model, msgs)
			return s.VerifyVerdictProof(ctx, proof, []rpc.GuardPoint{rpc.GP3}, workspaceID, runID, stepID, candidates)
		},
	})

	mux := http.NewServeMux()
	mux.Handle("/egress/v1/model/call", serviceauth.RequireCaller(cfg.Identity, "model.call", http.HandlerFunc(s.handleModelCall)))
	mux.Handle("/egress/v1/model/terms", serviceauth.RequireCaller(cfg.Identity, "model.terms_sync", http.HandlerFunc(s.handleModelTermsSync)))
	mux.Handle("/egress/v1/model/test", serviceauth.RequireCaller(cfg.Identity, "model.test", http.HandlerFunc(s.handleModelTest)))
	mux.Handle("/egress/v1/http/proxy", serviceauth.RequireCaller(cfg.Identity, "http.proxy", http.HandlerFunc(s.handleHTTPProxy)))
	mux.Handle("/egress/v1/webhook/verify", serviceauth.RequireCaller(cfg.Identity, "webhook.verify", http.HandlerFunc(s.handleWebhookVerify)))
	mux.Handle("/egress/v1/surrogate/issue", serviceauth.RequireCaller(cfg.Identity, "surrogate.issue", http.HandlerFunc(s.handleIssueSurrogate)))
	mux.Handle("/egress/v1/surrogate/revoke", serviceauth.RequireCaller(cfg.Identity, "surrogate.revoke", http.HandlerFunc(s.handleRevokeSurrogate)))
	mux.Handle("/egress/v1/market/fetch", serviceauth.RequireCaller(cfg.Identity, "market.fetch", http.HandlerFunc(s.handleMarketFetch)))
	mux.Handle("/egress/v1/connection/test", serviceauth.RequireCaller(cfg.Identity, "connection.test", http.HandlerFunc(s.handleConnectionTest)))
	mux.Handle("/egress/v1/oauth/exchange", serviceauth.RequireCaller(cfg.Identity, "oauth.exchange", http.HandlerFunc(s.handleOAuthExchange)))
	mux.Handle("/egress/v1/oauth/refresh", serviceauth.RequireCaller(cfg.Identity, "oauth.refresh", http.HandlerFunc(s.handleOAuthRefresh)))
	mux.Handle("/egress/v1/oauth/revoke", serviceauth.RequireCaller(cfg.Identity, "oauth.revoke", http.HandlerFunc(s.handleOAuthRevoke)))
	mux.Handle("/egress/v1/identity/revoke", serviceauth.RequireCaller(cfg.Identity, "identity.revoke", http.HandlerFunc(s.handleIdentityRevoke)))
	mux.HandleFunc("/healthz", s.handleHealthz)
	s.mux = mux

	return s, nil
}

// Handler returns the root HTTP handler (for UDS serving or in-process testing).
func (s *Server) Handler() http.Handler { return s.mux }

// Models returns the underlying CP-09 Model Service (e.g. for terms inspection/registration).
func (s *Server) Models() *models.Service { return s.models }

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

// --- Canonical Proof Signing & Hashing Helpers (Shared Spec with guard) ---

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

// CanonicalModelContent returns the canonical inspected text for GP-3 model calls.
func CanonicalModelContent(messages []rpc.ChatMessage) string {
	lines := make([]string, 0, len(messages))
	for _, m := range messages {
		lines = append(lines, m.Role+":"+m.Content)
	}
	return strings.Join(lines, "\n")
}

// CanonicalModelDestinationContent binds provider:model together with all messages.
func CanonicalModelDestinationContent(provider, model string, messages []rpc.ChatMessage) string {
	return provider + ":" + model + "\n" + CanonicalModelContent(messages)
}

// CanonicalHTTPProxyContent returns the canonical inspected text for GP-4/GP-5 HTTP proxy calls.
func CanonicalHTTPProxyContent(method, rawURL, body string) string {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = http.MethodGet
	}
	if body == "" {
		return m + " " + rawURL
	}
	return m + " " + rawURL + "\n" + body
}

func modelRequestHashCandidates(provider, model string, messages []rpc.ChatMessage) []string {
	roleColon := make([]string, 0, len(messages))
	roleColonSpace := make([]string, 0, len(messages))
	contentOnly := make([]string, 0, len(messages))
	for _, m := range messages {
		roleColon = append(roleColon, m.Role+":"+m.Content)
		roleColonSpace = append(roleColonSpace, m.Role+": "+m.Content)
		contentOnly = append(contentOnly, m.Content)
	}
	sColon := strings.Join(roleColon, "\n")
	sColonSpace := strings.Join(roleColonSpace, "\n")
	sContent := strings.Join(contentOnly, "\n")
	msgJSON, _ := json.Marshal(messages)
	dest := provider + ":" + model

	return []string{
		HashContent(sColon),
		HashContent(sColon + "\n"),
		HashContent(sColonSpace),
		HashContent(sColonSpace + "\n"),
		HashContent(sContent),
		HashContent(sContent + "\n"),
		HashContent(string(msgJSON)),
		HashContent(dest + "\n" + sColon),
		HashContent(dest + "\n" + sColonSpace),
		HashContent(dest + "\n" + sContent),
		HashContent(dest + "\n" + string(msgJSON)),
	}
}

func httpProxyHashCandidates(method, rawURL, body string) []string {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = http.MethodGet
	}
	payloadJSON, _ := json.Marshal(struct {
		Method string `json:"method"`
		URL    string `json:"url"`
		Body   string `json:"body"`
	}{Method: m, URL: rawURL, Body: body})

	cands := []string{
		HashContent(m + " " + rawURL + "\n" + body),
		HashContent(rawURL + "\n" + body),
		HashContent(string(payloadJSON)),
	}
	if body == "" {
		cands = append(cands,
			HashContent(m+" "+rawURL),
			HashContent(rawURL),
		)
	}
	return cands
}

// VerifyVerdictProof strictly verifies an Ed25519 guard VerdictProof fail-closed (QA-02, QA-20).
func (s *Server) VerifyVerdictProof(
	ctx context.Context,
	p *rpc.VerdictProof,
	allowedGPs []rpc.GuardPoint,
	workspaceID, runID, stepID string,
	expectedHashes []string,
) error {
	if p == nil {
		return ErrProofMissing
	}
	if len(p.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid signature length", ErrProofInvalid)
	}

	gpAllowed := false
	for _, gp := range allowedGPs {
		if p.GP == gp {
			gpAllowed = true
			break
		}
	}
	if !gpAllowed {
		return fmt.Errorf("%w: unexpected guard point %q", ErrProofInvalid, p.GP)
	}

	// Only allow or mask may proceed; block and require_approval are ALWAYS rejected fail-closed.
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
		"role":   string(serviceauth.RoleEgress),
	})
}

func (s *Server) handleModelCall(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.ModelCallReq
	if err := decodeJSON(r.Body, 4<<20, &req); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	if !s.allowRate(req.WorkspaceID) {
		http.Error(w, ErrRateLimited.Error(), http.StatusTooManyRequests)
		return
	}

	resp, err := s.models.Call(r.Context(), req)
	if err != nil {
		status := http.StatusBadGateway
		switch {
		case errors.Is(err, models.ErrGuardProofRequired),
			errors.Is(err, models.ErrFallbackProofRequired),
			errors.Is(err, models.ErrProviderTermsViolation),
			errors.Is(err, ssrf.ErrSSRFBlocked),
			errors.Is(err, ssrf.ErrHostDenied),
			errors.Is(err, ErrProofMissing),
			errors.Is(err, ErrProofInvalid),
			errors.Is(err, ErrProofExpired),
			errors.Is(err, ErrProofVerdictDenied),
			errors.Is(err, ErrProofHashMismatch):
			status = http.StatusForbidden
		case errors.Is(err, models.ErrProviderUnknown),
			errors.Is(err, models.ErrProviderBadRequest),
			errors.Is(err, models.ErrInsecureEndpoint):
			status = http.StatusBadRequest
		case errors.Is(err, models.ErrSecretReleaseFailed):
			status = http.StatusForbidden
		}
		http.Error(w, err.Error(), status)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleModelTermsSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.ModelProviderTermsSyncReq
	if err := decodeJSON(r.Body, 256<<10, &req); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	prov := strings.ToLower(strings.TrimSpace(req.Provider))
	if prov == "" {
		http.Error(w, "provider is required", http.StatusBadRequest)
		return
	}
	if !req.Active {
		if prov != models.ProviderLocalMock {
			s.models.Terms().Revoke(prov)
		}
		writeJSON(w, http.StatusOK, rpc.ModelProviderTermsSyncResp{Provider: prov, Active: false})
		return
	}
	maxGrade := strings.TrimSpace(req.AllowedMaxGrade)
	if maxGrade == "" {
		maxGrade = "D-C3"
	}
	terms := models.ProviderTerms{
		Provider:          prov,
		ZeroDataRetention: req.ZeroDataRetention,
		NoTraining:        req.NoTraining,
		RetentionPolicy:   strings.TrimSpace(req.RetentionPolicy),
		Region:            strings.TrimSpace(req.Region),
		EvidenceURL:       strings.TrimSpace(req.EvidenceURL),
		ConfirmedBy:       strings.TrimSpace(req.ConfirmedBy),
		AllowedMaxGrade:   maxGrade,
		ApprovedAt:        req.ConfirmedAt,
		ExpiresAt:         req.ExpiresAt,
		Active:            true,
	}
	if err := models.ValidateStrictD85Terms(terms); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.models.Terms().Register(terms)
	writeJSON(w, http.StatusOK, rpc.ModelProviderTermsSyncResp{Provider: prov, Active: true})
}

func (s *Server) handleModelTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.ModelProviderTestReq
	if err := decodeJSON(r.Body, 256<<10, &req); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := s.models.TestConnection(r.Context(), req)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, models.ErrSecretReleaseFailed) {
			status = http.StatusForbidden
		}
		http.Error(w, err.Error(), status)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleHTTPProxy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.EgressHTTPReq
	if err := decodeJSON(r.Body, 4<<20, &req); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	if !s.allowRate(req.WorkspaceID) {
		s.emitUsage(r.Context(), req.WorkspaceID, req.PluginID, req.PluginVersion, "egress_blocked_count", 1)
		http.Error(w, ErrRateLimited.Error(), http.StatusTooManyRequests)
		return
	}

	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		s.emitUsage(r.Context(), req.WorkspaceID, req.PluginID, req.PluginVersion, "egress_blocked_count", 1)
		http.Error(w, fmt.Sprintf("%s: %q", ErrInvalidProxyMethod, method), http.StatusBadRequest)
		return
	}
	if len(req.AllowedMethods) > 0 && !slices.Contains(req.AllowedMethods, method) {
		s.emitUsage(r.Context(), req.WorkspaceID, req.PluginID, req.PluginVersion, "egress_blocked_count", 1)
		http.Error(w, fmt.Sprintf("%s: method %q forbidden by profile", ErrInvalidProxyMethod, method), http.StatusMethodNotAllowed)
		return
	}

	// Gate 1: Verify GP-4 or GP-5 Ed25519 VerdictProof fail-closed (QA-02, QA-20).
	candidates := httpProxyHashCandidates(method, req.URL, req.Body)
	if err := s.VerifyVerdictProof(r.Context(), req.Proof, []rpc.GuardPoint{rpc.GP4, rpc.GP5}, req.WorkspaceID, req.RunID, req.StepID, candidates); err != nil {
		s.emitUsage(r.Context(), req.WorkspaceID, req.PluginID, req.PluginVersion, "egress_blocked_count", 1)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	// Gate 2: Normalize allowlist (rejects wildcards & IP literals) and validate target URL (Classes 1-3).
	allowlist, err := ssrf.NormalizeAllowlist(req.Allowlist)
	if err != nil {
		s.emitUsage(r.Context(), req.WorkspaceID, req.PluginID, req.PluginVersion, "egress_blocked_count", 1)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	parsedURL, normHost, _, err := s.ssrf.ValidateURL(req.URL, allowlist)
	if err != nil {
		s.auditUndeclaredDomainBlocked(r.Context(), req.WorkspaceID, req.RunID, req.PluginID, parsedHostOrRaw(req.URL))
		s.emitUsage(r.Context(), req.WorkspaceID, req.PluginID, req.PluginVersion, "egress_blocked_count", 1)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	// F-505 / F-510: Enforce 50 distinct hosts/min cap per workspace & sandbox in addition to 600 req/min!
	if !s.allowRateAndHost("ws:"+req.WorkspaceID, normHost) || (req.SandboxID != "" && !s.allowRateAndHost("sbx:"+req.SandboxID, normHost)) {
		s.emitUsage(r.Context(), req.WorkspaceID, req.PluginID, req.PluginVersion, "egress_blocked_count", 1)
		http.Error(w, ErrRateLimited.Error(), http.StatusTooManyRequests)
		return
	}

	// Gate 3: Surrogate secret injection bound strictly to normHost (F-513, QA-12).
	// Never allow secret placeholders in host/scheme/path-confusion positions.
	if secretPlaceholderRE.MatchString(parsedURL.Host) ||
		secretPlaceholderRE.MatchString(parsedURL.Scheme) ||
		secretPlaceholderRE.MatchString(parsedURL.Path) ||
		secretPlaceholderRE.MatchString(parsedURL.RawPath) {
		s.emitUsage(r.Context(), req.WorkspaceID, req.PluginID, req.PluginVersion, "egress_blocked_count", 1)
		http.Error(w, ErrSecretUnbound.Error(), http.StatusForbidden)
		return
	}

	headers := make(map[string]string, len(req.Headers))
	for k, v := range req.Headers {
		headers[k] = v
	}
	bodyStr := req.Body
	rawQuery := parsedURL.RawQuery

	var releasedSecrets [][]byte
	defer func() {
		for _, sec := range releasedSecrets {
			clear(sec)
		}
	}()

	secretBoundHost := ""
	if len(req.SecretBindings) > 0 {
		if s.keys == nil {
			http.Error(w, ErrSecretHostMismatch.Error()+": keys client unavailable", http.StatusForbidden)
			return
		}
		secretBoundHost = normHost
		for rawPlaceholder, secretID := range req.SecretBindings {
			secResp, err := s.keys.ReleaseSecret(r.Context(), rpc.ReleaseSecretReq{
				WorkspaceID: req.WorkspaceID,
				SecretID:    secretID,
				TargetHost:  normHost,
				Purpose:     "egress_proxy",
			})
			if err != nil {
				s.emitUsage(r.Context(), req.WorkspaceID, req.PluginID, req.PluginVersion, "egress_blocked_count", 1)
				http.Error(w, fmt.Sprintf("%s: secret denied for host %q", ErrSecretHostMismatch, normHost), http.StatusForbidden)
				return
			}
			secBytes := []byte(secResp.SecretValue)
			releasedSecrets = append(releasedSecrets, secBytes)

			tokens := placeholderVariants(rawPlaceholder)
			secVal := string(secBytes)
			escapedSecVal := url.QueryEscape(secVal)
			for _, tok := range tokens {
				for hk, hv := range headers {
					if strings.Contains(hv, tok) {
						headers[hk] = strings.ReplaceAll(hv, tok, secVal)
					}
				}
				if strings.Contains(bodyStr, tok) {
					bodyStr = strings.ReplaceAll(bodyStr, tok, secVal)
				}
				if strings.Contains(rawQuery, tok) {
					rawQuery = strings.ReplaceAll(rawQuery, tok, escapedSecVal)
				}
				// Also support URL-encoded placeholder form in RawQuery (upper and lower hex).
				encTok := url.QueryEscape(tok)
				if strings.Contains(rawQuery, encTok) {
					rawQuery = strings.ReplaceAll(rawQuery, encTok, escapedSecVal)
				}
				if encLower := strings.ToLower(encTok); encLower != encTok && strings.Contains(rawQuery, encLower) {
					rawQuery = strings.ReplaceAll(rawQuery, encLower, escapedSecVal)
				}
			}
			// Handle any mixed-case {{Secret:<id>}} variant matching the same placeholder ID.
			if id, ok := extractPlaceholderID(rawPlaceholder); ok {
				for hk, hv := range headers {
					headers[hk] = replacePlaceholderCaseInsensitive(hv, id, secVal)
				}
				bodyStr = replacePlaceholderCaseInsensitive(bodyStr, id, secVal)
				rawQuery = replacePlaceholderCaseInsensitive(rawQuery, id, escapedSecVal)
				rawQuery = replaceEncodedPlaceholderCaseInsensitive(rawQuery, id, escapedSecVal)
			}
		}
	}

	// Also resolve & enforce F-513 D-58 opaque surrogates (__dd_secret_<32hex>__)!
	var opaquePairs []resolvedSecretPair
	bodyStr, rawQuery, opaquePairs, err = s.resolveOpaqueSurrogates(r.Context(), req.WorkspaceID, req.SandboxID, normHost, headers, bodyStr, rawQuery)
	for _, p := range opaquePairs {
		releasedSecrets = append(releasedSecrets, p.rawBytes)
	}
	if err != nil {
		s.emitUsage(r.Context(), req.WorkspaceID, req.PluginID, req.PluginVersion, "egress_blocked_count", 1)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if len(opaquePairs) > 0 && secretBoundHost == "" {
		secretBoundHost = normHost
	}

	// Reject fail-closed if any unbound {{SECRET:...}} placeholder remains anywhere in the request.
	if hasUnresolvedPlaceholder(headers, bodyStr, rawQuery) {
		s.emitUsage(r.Context(), req.WorkspaceID, req.PluginID, req.PluginVersion, "egress_blocked_count", 1)
		http.Error(w, ErrSecretUnbound.Error()+": unresolved secret placeholder", http.StatusForbidden)
		return
	}

	outURL := *parsedURL
	outURL.RawQuery = rawQuery

	var bodyReader io.Reader
	if bodyStr != "" {
		bodyReader = strings.NewReader(bodyStr)
	}
	outReq, err := http.NewRequestWithContext(r.Context(), method, outURL.String(), bodyReader)
	if err != nil {
		http.Error(w, scrubSecrets("failed to build outbound request: "+err.Error(), releasedSecrets), http.StatusBadRequest)
		return
	}
	for k, v := range headers {
		// Prevent host-header smuggling.
		if strings.EqualFold(k, "Host") {
			continue
		}
		outReq.Header.Set(k, v)
	}
	// F-321: Forward platform-generated Idempotency-Key header on outbound requests.
	if idemKey := strings.TrimSpace(req.IdempotencyKey); idemKey != "" {
		outReq.Header.Set("Idempotency-Key", idemKey)
	}

	// Gate 4: Execute outbound HTTP through 6-class SSRF SafeDialContext + CheckRedirect.
	client := s.ssrf.NewHTTPClient(allowlist, ssrf.ClientOptions{
		Timeout:         30 * time.Second,
		SecretBoundHost: secretBoundHost,
	})
	resp, err := client.Do(outReq)
	if err != nil {
		safeMsg := scrubSecrets(err.Error(), releasedSecrets)
		if errors.Is(err, ssrf.ErrSSRFBlocked) || errors.Is(err, ssrf.ErrHostDenied) {
			s.emitUsage(r.Context(), req.WorkspaceID, req.PluginID, req.PluginVersion, "egress_blocked_count", 1)
			http.Error(w, safeMsg, http.StatusForbidden)
			return
		}
		http.Error(w, safeMsg, http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	s.emitUsage(r.Context(), req.WorkspaceID, req.PluginID, req.PluginVersion, "egress_request_count", 1)

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, s.maxProxyRespSize))
	if err != nil {
		http.Error(w, scrubSecrets("failed to read upstream response: "+err.Error(), releasedSecrets), http.StatusBadGateway)
		return
	}

	// Scrub any accidental echoed secrets from both response headers and body (QA-12, F-513).
	// For F-513 opaque surrogates, swap echoed secrets back to their original surrogate token first.
	respHeaders := make(map[string]string, len(resp.Header))
	for k, vals := range resp.Header {
		if len(vals) > 0 {
			v := swapEchoedSecretsToSurrogate(strings.Join(vals, ", "), opaquePairs)
			respHeaders[k] = scrubSecrets(v, releasedSecrets)
		}
	}
	cleanBody := scrubSecrets(swapEchoedSecretsToSurrogate(string(respBytes), opaquePairs), releasedSecrets)
	finalURL := outURL.String()
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}

	writeJSON(w, http.StatusOK, rpc.EgressHTTPResp{
		StatusCode:         resp.StatusCode,
		Headers:            respHeaders,
		Body:               cleanBody,
		FinalURL:           finalURL,
		BytesSent:          int64(len(bodyStr)),
		BytesReceived:      int64(len(respBytes)),
		ContentType:        resp.Header.Get("Content-Type"),
		ContentDisposition: resp.Header.Get("Content-Disposition"),
	})
}

func (s *Server) handleWebhookVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// Limit JSON envelope size cleanly (1 MiB payload base64-encodes to ~1.34 MiB + envelope overhead).
	var req rpc.WebhookVerifyReq
	if err := decodeJSON(r.Body, 2<<20, &req); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}

	// ADR-014 Decision 4: enforce 1 MiB raw body limit, never expose secret or expected MAC.
	if len(req.Payload) > MaxWebhookBodyBytes || req.WorkspaceID == "" || req.SecretID == "" || strings.TrimSpace(req.Signature) == "" {
		writeJSON(w, http.StatusOK, rpc.WebhookVerifyResp{Valid: false})
		return
	}
	if s.keys == nil {
		writeJSON(w, http.StatusOK, rpc.WebhookVerifyResp{Valid: false})
		return
	}

	sigHex := strings.TrimSpace(req.Signature)
	if len(sigHex) >= 7 && strings.EqualFold(sigHex[:7], "sha256=") {
		sigHex = sigHex[7:]
	}
	sigBytes, err := hex.DecodeString(sigHex)
	if err != nil || len(sigBytes) != sha256.Size {
		writeJSON(w, http.StatusOK, rpc.WebhookVerifyResp{Valid: false})
		return
	}

	secResp, err := s.keys.ReleaseSecret(r.Context(), rpc.ReleaseSecretReq{
		WorkspaceID: req.WorkspaceID,
		SecretID:    req.SecretID,
		TargetHost:  "webhook_verify",
		Purpose:     "webhook_verify",
	})
	if err != nil || secResp == nil || secResp.SecretValue == "" {
		writeJSON(w, http.StatusOK, rpc.WebhookVerifyResp{Valid: false})
		return
	}

	secretBytes := []byte(secResp.SecretValue)
	defer clear(secretBytes)

	mac := hmac.New(sha256.New, secretBytes)
	mac.Write(req.Payload)
	expected := mac.Sum(nil)
	defer clear(expected)

	valid := hmac.Equal(expected, sigBytes)
	writeJSON(w, http.StatusOK, rpc.WebhookVerifyResp{Valid: valid})
}

// --- PR-E F-663 Market Fetch, F-813 Connection Test & OAuth, F-828 Identity Revoke ---

func (s *Server) validateAndClientHTTPS(rawURL string, allowedHosts []string, secretBound bool, timeout time.Duration) (*url.URL, string, *http.Client, int, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, "", nil, http.StatusBadRequest, errors.New("url is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Opaque != "" || u.Host == "" || u.User != nil {
		return nil, "", nil, http.StatusBadRequest, errors.New("invalid url")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, "", nil, http.StatusForbidden, fmt.Errorf("%w: only https scheme is allowed", ssrf.ErrSchemeDenied)
	}

	if s.httpClient != nil {
		rawHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
		if rawHost == "" || strings.Contains(rawHost, "*") {
			return nil, "", nil, http.StatusForbidden, fmt.Errorf("%w: invalid host %q", ssrf.ErrHostDenied, u.Hostname())
		}
		if addr, parseErr := netip.ParseAddr(rawHost); parseErr == nil {
			if !addr.IsLoopback() {
				if ipErr := ssrf.IsBlockedIP(addr); ipErr != nil {
					return nil, "", nil, http.StatusForbidden, ipErr
				}
			}
		} else {
			switch rawHost {
			case "metadata", "metadata.google.internal", "metadata.goog", "instance-data", "instance-data.ec2.internal":
				return nil, "", nil, http.StatusForbidden, fmt.Errorf("%w: %q", ssrf.ErrMetadataDenied, rawHost)
			}
		}
		if len(allowedHosts) > 0 {
			matched := false
			for _, h := range allowedHosts {
				nh := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
				if strings.Contains(nh, "*") {
					return nil, "", nil, http.StatusForbidden, fmt.Errorf("%w: %q", ssrf.ErrWildcardDenied, h)
				}
				if nh != "" && nh == rawHost {
					matched = true
					break
				}
			}
			if !matched {
				return nil, "", nil, http.StatusForbidden, fmt.Errorf("%w: %q not in allowed_hosts", ssrf.ErrHostDenied, rawHost)
			}
		}
		return u, rawHost, s.httpClient, 0, nil
	}

	var allowSet map[string]struct{}
	if len(allowedHosts) > 0 {
		allowSet, err = ssrf.NormalizeAllowlist(allowedHosts)
		if err != nil {
			return nil, "", nil, http.StatusForbidden, err
		}
	} else {
		nh, hErr := ssrf.NormalizeHost(u.Hostname())
		if hErr != nil {
			return nil, "", nil, http.StatusForbidden, hErr
		}
		allowSet, err = ssrf.NormalizeAllowlist([]string{nh})
		if err != nil {
			return nil, "", nil, http.StatusForbidden, err
		}
	}
	parsedURL, normHost, _, err := s.ssrf.ValidateURL(u.String(), allowSet)
	if err != nil {
		return nil, "", nil, http.StatusForbidden, err
	}
	opts := ssrf.ClientOptions{Timeout: timeout}
	if secretBound {
		opts.SecretBoundHost = normHost
	}
	return parsedURL, normHost, s.ssrf.NewHTTPClient(allowSet, opts), 0, nil
}

func (s *Server) handleMarketFetch(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.MarketFetchReq
	if err := decodeJSON(r.Body, 64<<10, &req); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	parsedURL, _, client, errStatus, err := s.validateAndClientHTTPS(req.URL, nil, false, 30*time.Second)
	if err != nil {
		http.Error(w, err.Error(), errStatus)
		return
	}

	// Strictly zero workspace headers or secrets sent upstream (F-663).
	outReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, parsedURL.String(), nil)
	if err != nil {
		http.Error(w, "failed to build market fetch request", http.StatusBadRequest)
		return
	}
	outReq.Header.Set("User-Agent", "DuckDuck-MarketFetch/1.0")
	outReq.Header.Set("Accept", "application/json, application/octet-stream, */*;q=0.1")

	resp, err := client.Do(outReq)
	if err != nil {
		if errors.Is(err, ssrf.ErrSSRFBlocked) || errors.Is(err, ssrf.ErrHostDenied) {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		http.Error(w, "market fetch failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxMarketFetchBytes+1))
	if err != nil {
		http.Error(w, "read market response failed", http.StatusBadGateway)
		return
	}
	if len(body) > MaxMarketFetchBytes {
		http.Error(w, "market fetch response exceeds 4 MiB limit", http.StatusRequestEntityTooLarge)
		return
	}

	writeJSON(w, http.StatusOK, rpc.MarketFetchResp{
		StatusCode:  resp.StatusCode,
		ContentType: resp.Header.Get("Content-Type"),
		Body:        body,
	})
}

func (s *Server) handleConnectionTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.ConnectionTestReq
	if err := decodeJSON(r.Body, 64<<10, &req); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.WorkspaceID) == "" || strings.TrimSpace(req.SecretID) == "" || len(req.AllowedHosts) == 0 {
		http.Error(w, "workspace_id, secret_id, and allowed_hosts are required", http.StatusBadRequest)
		return
	}
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	if method != http.MethodGet && method != http.MethodHead {
		http.Error(w, fmt.Sprintf("%s: connection test only permits GET or HEAD", ErrInvalidProxyMethod), http.StatusBadRequest)
		return
	}

	parsedURL, normHost, client, errStatus, err := s.validateAndClientHTTPS(req.URL, req.AllowedHosts, true, 15*time.Second)
	if err != nil {
		http.Error(w, err.Error(), errStatus)
		return
	}
	if s.keys == nil {
		http.Error(w, ErrSecretHostMismatch.Error()+": keys client unavailable", http.StatusForbidden)
		return
	}

	secResp, err := s.keys.ReleaseSecret(r.Context(), rpc.ReleaseSecretReq{
		WorkspaceID: req.WorkspaceID,
		SecretID:    req.SecretID,
		TargetHost:  normHost,
		Purpose:     "egress_proxy",
	})
	if err != nil || secResp == nil || secResp.SecretValue == "" {
		http.Error(w, fmt.Sprintf("%s: secret release denied for host %q", ErrSecretHostMismatch, normHost), http.StatusForbidden)
		return
	}
	secBytes := []byte(secResp.SecretValue)
	defer clear(secBytes)
	secrets := [][]byte{secBytes}

	start := s.now()
	outReq, err := http.NewRequestWithContext(r.Context(), method, parsedURL.String(), nil)
	if err != nil {
		http.Error(w, scrubSecrets("invalid connection test request: "+err.Error(), secrets), http.StatusBadRequest)
		return
	}
	hdrName := strings.TrimSpace(req.HeaderName)
	if hdrName == "" || strings.EqualFold(hdrName, "Authorization") {
		outReq.Header.Set("Authorization", "Bearer "+string(secBytes))
	} else {
		if strings.EqualFold(hdrName, "Host") || strings.ContainsAny(hdrName, "\r\n:") {
			http.Error(w, "invalid header_name", http.StatusBadRequest)
			return
		}
		outReq.Header.Set(hdrName, string(secBytes))
	}

	resp, err := client.Do(outReq)
	latencyMs := s.now().Sub(start).Milliseconds()
	if latencyMs < 0 {
		latencyMs = 0
	}
	if err != nil {
		safeErr := scrubSecrets(err.Error(), secrets)
		if errors.Is(err, ssrf.ErrSSRFBlocked) || errors.Is(err, ssrf.ErrHostDenied) {
			http.Error(w, safeErr, http.StatusForbidden)
			return
		}
		low := strings.ToLower(safeErr)
		tlsOK := !strings.Contains(low, "x509") && !strings.Contains(low, "tls") && !strings.Contains(low, "certificate")
		writeJSON(w, http.StatusOK, rpc.ConnectionTestResp{
			OK:           false,
			TLSVerified:  tlsOK,
			LatencyMs:    latencyMs,
			ErrorSummary: truncateSummary(safeErr, 240),
		})
		return
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	tlsVerified := resp.TLS != nil
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		writeJSON(w, http.StatusOK, rpc.ConnectionTestResp{
			OK:          true,
			StatusCode:  resp.StatusCode,
			TLSVerified: tlsVerified,
			LatencyMs:   latencyMs,
		})
		return
	}

	summary := fmt.Sprintf("HTTP %d: %s", resp.StatusCode, truncateSummary(strings.TrimSpace(string(respBody)), 220))
	summary = scrubSecrets(summary, secrets)
	writeJSON(w, http.StatusOK, rpc.ConnectionTestResp{
		OK:           false,
		StatusCode:   resp.StatusCode,
		TLSVerified:  tlsVerified,
		LatencyMs:    latencyMs,
		ErrorSummary: summary,
	})
}

func (s *Server) handleOAuthExchange(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.OAuthExchangeReq
	if err := decodeJSON(r.Body, 64<<10, &req); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.TokenURL) == "" || strings.TrimSpace(req.Code) == "" || strings.TrimSpace(req.RedirectURI) == "" || strings.TrimSpace(req.ClientID) == "" {
		http.Error(w, "token_url, code, redirect_uri, and client_id are required", http.StatusBadRequest)
		return
	}

	parsedURL, _, client, errStatus, err := s.validateAndClientHTTPS(req.TokenURL, nil, true, 15*time.Second)
	if err != nil {
		http.Error(w, err.Error(), errStatus)
		return
	}

	codeBytes := []byte(req.Code)
	verifierBytes := []byte(req.CodeVerifier)
	defer clear(codeBytes)
	defer clear(verifierBytes)
	secrets := [][]byte{codeBytes, verifierBytes}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", req.Code)
	form.Set("redirect_uri", req.RedirectURI)
	form.Set("client_id", req.ClientID)
	if strings.TrimSpace(req.CodeVerifier) != "" {
		form.Set("code_verifier", req.CodeVerifier)
	}

	s.executeOAuthTokenPost(w, r.Context(), client, parsedURL.String(), form, secrets)
}

func (s *Server) handleOAuthRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.OAuthRefreshReq
	if err := decodeJSON(r.Body, 64<<10, &req); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.WorkspaceID) == "" || strings.TrimSpace(req.TokenURL) == "" || strings.TrimSpace(req.RefreshSecretID) == "" || strings.TrimSpace(req.ClientID) == "" || len(req.AllowedHosts) == 0 {
		http.Error(w, "workspace_id, token_url, refresh_secret_id, client_id, and allowed_hosts are required", http.StatusBadRequest)
		return
	}

	parsedURL, normHost, client, errStatus, err := s.validateAndClientHTTPS(req.TokenURL, req.AllowedHosts, true, 15*time.Second)
	if err != nil {
		http.Error(w, err.Error(), errStatus)
		return
	}
	if s.keys == nil {
		http.Error(w, ErrSecretHostMismatch.Error()+": keys client unavailable", http.StatusForbidden)
		return
	}

	secResp, err := s.keys.ReleaseSecret(r.Context(), rpc.ReleaseSecretReq{
		WorkspaceID: req.WorkspaceID,
		SecretID:    req.RefreshSecretID,
		TargetHost:  normHost,
		Purpose:     "egress_proxy",
	})
	if err != nil || secResp == nil || secResp.SecretValue == "" {
		http.Error(w, fmt.Sprintf("%s: refresh secret release denied for host %q", ErrSecretHostMismatch, normHost), http.StatusForbidden)
		return
	}
	refreshBytes := []byte(secResp.SecretValue)
	defer clear(refreshBytes)
	secrets := [][]byte{refreshBytes}

	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", string(refreshBytes))
	form.Set("client_id", req.ClientID)

	s.executeOAuthTokenPost(w, r.Context(), client, parsedURL.String(), form, secrets)
}

func (s *Server) executeOAuthTokenPost(w http.ResponseWriter, ctx context.Context, client *http.Client, targetURL string, form url.Values, secrets [][]byte) {
	outReq, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, strings.NewReader(form.Encode()))
	if err != nil {
		http.Error(w, scrubSecrets("invalid oauth request: "+err.Error(), secrets), http.StatusBadRequest)
		return
	}
	outReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	outReq.Header.Set("Accept", "application/json")

	resp, err := client.Do(outReq)
	if err != nil {
		safeErr := scrubSecrets(err.Error(), secrets)
		if errors.Is(err, ssrf.ErrSSRFBlocked) || errors.Is(err, ssrf.ErrHostDenied) {
			http.Error(w, safeErr, http.StatusForbidden)
			return
		}
		http.Error(w, "oauth token request failed: "+safeErr, http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		http.Error(w, "failed to read oauth token response", http.StatusBadGateway)
		return
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		safeBody := scrubSecrets(truncateSummary(strings.TrimSpace(string(raw)), 240), secrets)
		http.Error(w, fmt.Sprintf("oauth provider rejected token request (%d): %s", resp.StatusCode, safeBody), http.StatusBadGateway)
		return
	}

	var tokenResp rpc.OAuthTokenResp
	if err := json.Unmarshal(raw, &tokenResp); err != nil || strings.TrimSpace(tokenResp.AccessToken) == "" {
		http.Error(w, "oauth provider returned invalid token payload", http.StatusBadGateway)
		return
	}
	writeJSON(w, http.StatusOK, tokenResp)
}

func (s *Server) handleOAuthRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.OAuthRevokeReq
	if err := decodeJSON(r.Body, 64<<10, &req); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.WorkspaceID) == "" || strings.TrimSpace(req.RevokeURL) == "" || strings.TrimSpace(req.SecretID) == "" || len(req.AllowedHosts) == 0 {
		http.Error(w, "workspace_id, revoke_url, secret_id, and allowed_hosts are required", http.StatusBadRequest)
		return
	}

	parsedURL, normHost, client, errStatus, err := s.validateAndClientHTTPS(req.RevokeURL, req.AllowedHosts, true, 15*time.Second)
	if err != nil {
		http.Error(w, err.Error(), errStatus)
		return
	}
	if s.keys == nil {
		http.Error(w, ErrSecretHostMismatch.Error()+": keys client unavailable", http.StatusForbidden)
		return
	}

	secResp, err := s.keys.ReleaseSecret(r.Context(), rpc.ReleaseSecretReq{
		WorkspaceID: req.WorkspaceID,
		SecretID:    req.SecretID,
		TargetHost:  normHost,
		Purpose:     "egress_proxy",
	})
	if err != nil || secResp == nil || secResp.SecretValue == "" {
		http.Error(w, fmt.Sprintf("%s: secret release denied for host %q", ErrSecretHostMismatch, normHost), http.StatusForbidden)
		return
	}
	tokBytes := []byte(secResp.SecretValue)
	defer clear(tokBytes)
	secrets := [][]byte{tokBytes}

	form := url.Values{}
	form.Set("token", string(tokBytes))
	if cid := strings.TrimSpace(req.ClientID); cid != "" {
		form.Set("client_id", cid)
	}

	outReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, parsedURL.String(), strings.NewReader(form.Encode()))
	if err != nil {
		http.Error(w, scrubSecrets("invalid oauth revoke request: "+err.Error(), secrets), http.StatusBadRequest)
		return
	}
	outReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	outReq.Header.Set("Accept", "application/json")

	resp, err := client.Do(outReq)
	if err != nil {
		safeErr := scrubSecrets(err.Error(), secrets)
		if errors.Is(err, ssrf.ErrSSRFBlocked) || errors.Is(err, ssrf.ErrHostDenied) {
			http.Error(w, safeErr, http.StatusForbidden)
			return
		}
		writeJSON(w, http.StatusOK, rpc.OAuthRevokeResp{
			Revoked:      false,
			ErrorSummary: truncateSummary(safeErr, 240),
		})
		return
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		writeJSON(w, http.StatusOK, rpc.OAuthRevokeResp{
			Revoked:    true,
			StatusCode: resp.StatusCode,
		})
		return
	}
	summary := scrubSecrets(fmt.Sprintf("HTTP %d: %s", resp.StatusCode, truncateSummary(strings.TrimSpace(string(respBody)), 220)), secrets)
	writeJSON(w, http.StatusOK, rpc.OAuthRevokeResp{
		Revoked:      false,
		StatusCode:   resp.StatusCode,
		ErrorSummary: summary,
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

func (s *Server) emitUsage(ctx context.Context, workspaceID, pluginID, pluginVersion, metric string, delta int64) {
	if delta == 0 || (s.coreUsageFn == nil && s.coreClient == nil) {
		return
	}
	seq := s.usageSeq.Add(1)
	req := rpc.UsageRecordReq{
		EventID:       fmt.Sprintf("egress-%d-%d", s.now().UTC().UnixNano(), seq),
		WorkspaceID:   workspaceID,
		PluginID:      pluginID,
		PluginVersion: pluginVersion,
		Metric:        metric,
		Delta:         delta,
	}
	if s.coreUsageFn != nil {
		_ = s.coreUsageFn(ctx, req)
		return
	}
	if s.coreClient != nil {
		var resp rpc.UsageRecordResp
		_ = s.coreClient.PostJSON(ctx, "/internal/v1/usage/record", "usage.record", req, &resp)
	}
}

func (s *Server) allowRate(workspaceID string) bool {
	if s.rateLimit <= 0 {
		return true
	}
	key := workspaceID
	if key == "" {
		key = "_default"
	}
	now := s.now()
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	if len(s.rates) > 256 {
		for k, rw := range s.rates {
			if now.Sub(rw.windowStart) >= time.Minute {
				delete(s.rates, k)
			}
		}
	}
	w, ok := s.rates[key]
	if !ok || now.Sub(w.windowStart) >= time.Minute {
		s.rates[key] = &rateWindow{windowStart: now, count: 1}
		return true
	}
	if w.count >= s.rateLimit {
		return false
	}
	w.count++
	return true
}

func placeholderVariants(key string) []string {
	k := strings.TrimSpace(key)
	if k == "" {
		return nil
	}
	if strings.HasPrefix(k, "__dd_secret_") {
		return []string{k}
	}
	id := k
	if m := secretPlaceholderRE.FindStringSubmatch(k); len(m) == 2 && m[0] == k {
		id = m[1]
	}
	upper := "{{SECRET:" + id + "}}"
	lower := "{{secret:" + id + "}}"
	variants := []string{upper, lower}
	if k != upper && k != lower && secretPlaceholderRE.MatchString(k) {
		variants = append(variants, k)
	}
	return variants
}

func extractPlaceholderID(key string) (string, bool) {
	k := strings.TrimSpace(key)
	if k == "" || strings.HasPrefix(k, "__dd_secret_") {
		return "", false
	}
	if m := secretPlaceholderRE.FindStringSubmatch(k); len(m) == 2 && m[0] == k {
		return m[1], true
	}
	return k, true
}

func replacePlaceholderCaseInsensitive(s, id, replacement string) string {
	if !secretPlaceholderRE.MatchString(s) {
		return s
	}
	return secretPlaceholderRE.ReplaceAllStringFunc(s, func(match string) string {
		sub := secretPlaceholderRE.FindStringSubmatch(match)
		if len(sub) == 2 && sub[1] == id {
			return replacement
		}
		return match
	})
}

func replaceEncodedPlaceholderCaseInsensitive(s, id, replacement string) string {
	if !encSecretPlaceholderRE.MatchString(s) {
		return s
	}
	return encSecretPlaceholderRE.ReplaceAllStringFunc(s, func(match string) string {
		sub := encSecretPlaceholderRE.FindStringSubmatch(match)
		if len(sub) == 2 && sub[1] == id {
			return replacement
		}
		return match
	})
}

func truncateSummary(s string, maxLen int) string {
	if maxLen <= 0 || len(s) <= maxLen {
		return s
	}
	r := []rune(s)
	if len(r) <= maxLen {
		return s
	}
	return string(r[:maxLen]) + "..."
}

func hasUnresolvedPlaceholder(headers map[string]string, body, rawQuery string) bool {
	if secretPlaceholderRE.MatchString(body) || secretPlaceholderRE.MatchString(rawQuery) {
		return true
	}
	if unesc, err := url.QueryUnescape(rawQuery); err == nil && secretPlaceholderRE.MatchString(unesc) {
		return true
	}
	for _, v := range headers {
		if secretPlaceholderRE.MatchString(v) {
			return true
		}
	}
	return false
}

func scrubSecrets(text string, secrets [][]byte) string {
	out := text
	for _, sec := range secrets {
		if len(sec) == 0 {
			continue
		}
		raw := string(sec)
		out = strings.ReplaceAll(out, raw, "[REDACTED_SECRET]")
		esc := url.QueryEscape(raw)
		if esc != raw {
			out = strings.ReplaceAll(out, esc, "[REDACTED_SECRET]")
		}
	}
	return out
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
