// SPDX-License-Identifier: AGPL-3.0-only
// Package models implements DuckDuck's CP-09 Model connection layer (ADR-006, DP-27, QA-15):
// D-85 provider terms enforcement, local_mock / openai_compat / anthropic_compat adapters,
// transient retry (up to 2x), and GP-3 re-verified failover.
package models

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/roles/egress/internal/ssrf"
)

// Sentinel errors for CP-09 Model calls.
var (
	ErrGuardProofRequired     = errors.New("ERR_GP3_PROOF_INVALID: valid GP-3 verdict proof is required")
	ErrFallbackProofRequired  = errors.New("ERR_GP3_FALLBACK_PROOF_INVALID: valid GP-3 fallback proof is required for failover")
	ErrProviderTermsViolation = errors.New("ERR_PROVIDER_TERMS_VIOLATION: provider not registered or violates D-85 terms")
	ErrProviderUnknown        = errors.New("ERR_PROVIDER_UNKNOWN: unsupported model provider")
	ErrProviderUnavailable    = errors.New("ERR_PROVIDER_UNAVAILABLE")
	ErrProviderBadRequest     = errors.New("ERR_PROVIDER_BAD_REQUEST")
	ErrInsecureEndpoint       = errors.New("ERR_PROVIDER_INSECURE_ENDPOINT: model endpoint must use https")
	ErrSecretReleaseFailed    = errors.New("ERR_SECRET_RELEASE_FAILED")
)

const (
	ProviderLocalMock       = "local_mock"
	ProviderOpenAICompat    = "openai_compat"
	ProviderAnthropicCompat = "anthropic_compat"

	DefaultOpenAIEndpoint    = "https://api.openai.com/v1/chat/completions"
	DefaultAnthropicEndpoint = "https://api.anthropic.com/v1/messages"
	DefaultAnthropicVersion  = "2023-06-01"

	DefaultCallTimeout = 120 * time.Second
	DefaultMaxRetries  = 2
)

// TransientError marks a provider error (5xx, 408, 429, timeout, network) eligible for retry & failover.
type TransientError struct {
	StatusCode int
	Err        error
}

func (e *TransientError) Error() string {
	if e.StatusCode > 0 {
		return fmt.Sprintf("%s (status %d): %v", ErrProviderUnavailable, e.StatusCode, e.Err)
	}
	return fmt.Sprintf("%s: %v", ErrProviderUnavailable, e.Err)
}

func (e *TransientError) Unwrap() error { return e.Err }

// IsTransient reports whether err is a transient provider error eligible for retry/failover.
func IsTransient(err error) bool {
	var te *TransientError
	return errors.As(err, &te)
}

// ProviderTerms records D-85 provider retention & training compliance (DP-27, E-21, F-814).
type ProviderTerms struct {
	Provider          string
	ZeroDataRetention bool
	NoTraining        bool
	RetentionPolicy   string // e.g. "0 days (zero retention)"
	Region            string // e.g. "us", "eu", "local"
	EvidenceURL       string // URL documenting no-training / retention terms (required for external providers)
	ConfirmedBy       string // account ID of administrator who verified terms
	AllowedMaxGrade   string // e.g. "D-C3"; D-C4 is never permitted
	ApprovedAt        time.Time
	ExpiresAt         time.Time // optional 6-month re-verification deadline (F-814)
	Active            bool
}

// TermsRegistry enforces D-85 registered provider terms before any outbound or mock call.
type TermsRegistry struct {
	mu    sync.RWMutex
	terms map[string]ProviderTerms
}

// DefaultTermsRegistry creates a registry pre-seeded ONLY with the built-in zero-key
// local_mock provider. External providers (openai_compat, anthropic_compat) MUST NOT
// be marked active without explicit administrator-verified D-85 terms (F-814 MUST 1 / MUST NOT 1).
func DefaultTermsRegistry() *TermsRegistry {
	now := time.Now().UTC()
	r := &TermsRegistry{terms: make(map[string]ProviderTerms, 1)}
	r.terms[ProviderLocalMock] = ProviderTerms{
		Provider:          ProviderLocalMock,
		ZeroDataRetention: true,
		NoTraining:        true,
		RetentionPolicy:   "in-process ephemeral (zero outbound transfer)",
		Region:            "local",
		EvidenceURL:       "local://built-in-mock",
		ConfirmedBy:       "platform",
		AllowedMaxGrade:   "D-C3",
		ApprovedAt:        now,
		Active:            true,
	}
	return r
}

// ValidateStrictD85Terms validates all mandatory F-814 D-85 fields before activating an external provider.
func ValidateStrictD85Terms(t ProviderTerms) error {
	prov := strings.ToLower(strings.TrimSpace(t.Provider))
	if prov == "" {
		return fmt.Errorf("%w: provider name is required", ErrProviderTermsViolation)
	}
	if !t.ZeroDataRetention || !t.NoTraining {
		return fmt.Errorf("%w: provider %q requires zero-data-retention and no-training guarantees (SR-25)", ErrProviderTermsViolation, prov)
	}
	if strings.EqualFold(strings.TrimSpace(t.AllowedMaxGrade), "D-C4") {
		return fmt.Errorf("%w: provider %q cannot allow D-C4 data", ErrProviderTermsViolation, prov)
	}
	if prov != ProviderLocalMock {
		if strings.TrimSpace(t.EvidenceURL) == "" {
			return fmt.Errorf("%w: provider %q requires evidence_url documenting terms (F-814 MUST NOT 1)", ErrProviderTermsViolation, prov)
		}
		u, err := url.Parse(strings.TrimSpace(t.EvidenceURL))
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("%w: provider %q evidence_url must be a valid HTTP(S) URL", ErrProviderTermsViolation, prov)
		}
		if strings.TrimSpace(t.Region) == "" {
			return fmt.Errorf("%w: provider %q requires processing region (F-814)", ErrProviderTermsViolation, prov)
		}
		if strings.TrimSpace(t.RetentionPolicy) == "" {
			return fmt.Errorf("%w: provider %q requires retention_policy (F-814)", ErrProviderTermsViolation, prov)
		}
		if t.ApprovedAt.IsZero() {
			return fmt.Errorf("%w: provider %q requires confirmed_at timestamp (F-814 MUST NOT 1)", ErrProviderTermsViolation, prov)
		}
		if strings.TrimSpace(t.ConfirmedBy) == "" {
			return fmt.Errorf("%w: provider %q requires confirmed_by identity (F-814)", ErrProviderTermsViolation, prov)
		}
	}
	return nil
}

// NewTermsRegistry creates an empty registry where providers must be explicitly registered.
func NewTermsRegistry(initial ...ProviderTerms) *TermsRegistry {
	r := &TermsRegistry{terms: make(map[string]ProviderTerms, len(initial))}
	for _, t := range initial {
		r.Register(t)
	}
	return r
}

// Register adds or updates a provider's D-85 terms record.
func (r *TermsRegistry) Register(t ProviderTerms) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.terms[strings.ToLower(strings.TrimSpace(t.Provider))] = t
}

// Revoke removes a provider from the D-85 registry.
func (r *TermsRegistry) Revoke(provider string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.terms, strings.ToLower(strings.TrimSpace(provider)))
}

// Check verifies that provider has active, compliant, unexpired D-85 terms (DP-27, F-814).
func (r *TermsRegistry) Check(provider string) error {
	if r == nil {
		return fmt.Errorf("%w: terms registry not configured", ErrProviderTermsViolation)
	}
	key := strings.ToLower(strings.TrimSpace(provider))
	r.mu.RLock()
	t, ok := r.terms[key]
	r.mu.RUnlock()
	if !ok || !t.Active {
		return fmt.Errorf("%w: provider %q is not registered or inactive (F-814)", ErrProviderTermsViolation, provider)
	}
	if !t.ZeroDataRetention || !t.NoTraining {
		return fmt.Errorf("%w: provider %q lacks zero-retention/no-training guarantee", ErrProviderTermsViolation, provider)
	}
	if strings.EqualFold(t.AllowedMaxGrade, "D-C4") {
		return fmt.Errorf("%w: provider %q illegally permits D-C4", ErrProviderTermsViolation, provider)
	}
	if !t.ExpiresAt.IsZero() && time.Now().UTC().After(t.ExpiresAt) {
		return fmt.Errorf("%w: provider %q D-85 terms verification expired (re-verification required)", ErrProviderTermsViolation, provider)
	}
	return nil
}

// SecretReleaser fetches provider API keys strictly at egress from the isolated keys role.
type SecretReleaser interface {
	ReleaseSecret(ctx context.Context, req rpc.ReleaseSecretReq) (*rpc.ReleaseSecretResp, error)
}

// ProofVerifyFunc validates a GP-3 VerdictProof bound to the specific provider, model, and messages.
type ProofVerifyFunc func(ctx context.Context, proof *rpc.VerdictProof, workspaceID, runID, stepID, provider, model string, messages []rpc.ChatMessage) error

// CallParams holds normalized parameters passed to a Provider implementation.
type CallParams struct {
	WorkspaceID string
	RunID       string
	StepID      string
	Provider    string
	Model       string
	EndpointURL string
	APIKey      []byte // Nil for local_mock; zeroized by caller immediately after Call returns.
	Messages    []rpc.ChatMessage
	Tools       []rpc.ToolDef
}

// Provider executes a single model inference request against a concrete backend.
type Provider interface {
	Name() string
	Call(ctx context.Context, params CallParams) (*rpc.ModelCallResp, error)
}

// ServiceConfig configures the CP-09 Model Service.
type ServiceConfig struct {
	KeysClient       SecretReleaser
	SSRFBlocker      *ssrf.Blocker
	Terms            *TermsRegistry
	HTTPClient       *http.Client
	Providers        map[string]Provider
	VerifyProof      ProofVerifyFunc
	MaxRetries       int
	RetryBaseDelay   time.Duration
	CallTimeout      time.Duration
	AllowInsecureURL bool // Tests only (for local httptest HTTP endpoints).
}

// Service coordinates GP-3 verification, D-85 terms checks, secret injection, retries, and failover.
type Service struct {
	keys             SecretReleaser
	ssrfBlocker      *ssrf.Blocker
	httpClient       *http.Client
	terms            *TermsRegistry
	verifyProof      ProofVerifyFunc
	providers        map[string]Provider
	maxRetries       int
	retryBaseDelay   time.Duration
	callTimeout      time.Duration
	allowInsecureURL bool
	mu               sync.RWMutex
}

// NewService creates a CP-09 Model Service with default local_mock, openai_compat, and anthropic_compat adapters.
func NewService(cfg ServiceConfig) *Service {
	terms := cfg.Terms
	if terms == nil {
		terms = DefaultTermsRegistry()
	}
	maxRetries := cfg.MaxRetries
	if maxRetries <= 0 {
		maxRetries = DefaultMaxRetries
	}
	baseDelay := cfg.RetryBaseDelay
	if baseDelay <= 0 {
		baseDelay = 250 * time.Millisecond
	}
	callTimeout := cfg.CallTimeout
	if callTimeout <= 0 {
		callTimeout = DefaultCallTimeout
	}
	ssrfBlocker := cfg.SSRFBlocker
	if ssrfBlocker == nil && !cfg.AllowInsecureURL {
		ssrfBlocker = ssrf.NewBlocker(ssrf.Config{})
	}

	openAIProv := NewOpenAICompatProvider(cfg.HTTPClient, cfg.AllowInsecureURL)
	openAIProv.ssrfBlocker = ssrfBlocker
	openAIProv.callTimeout = callTimeout

	anthropicProv := NewAnthropicCompatProvider(cfg.HTTPClient, cfg.AllowInsecureURL)
	anthropicProv.ssrfBlocker = ssrfBlocker
	anthropicProv.callTimeout = callTimeout

	provs := map[string]Provider{
		ProviderLocalMock:       NewLocalMockProvider(),
		ProviderOpenAICompat:    openAIProv,
		ProviderAnthropicCompat: anthropicProv,
	}
	for k, v := range cfg.Providers {
		provs[strings.ToLower(strings.TrimSpace(k))] = v
	}

	return &Service{
		keys:             cfg.KeysClient,
		ssrfBlocker:      ssrfBlocker,
		httpClient:       cfg.HTTPClient,
		terms:            terms,
		verifyProof:      cfg.VerifyProof,
		providers:        provs,
		maxRetries:       maxRetries,
		retryBaseDelay:   baseDelay,
		callTimeout:      callTimeout,
		allowInsecureURL: cfg.AllowInsecureURL,
	}
}

// RegisterProvider replaces or registers a Provider adapter (useful for custom providers or tests).
func (s *Service) RegisterProvider(name string, p Provider) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.providers[strings.ToLower(strings.TrimSpace(name))] = p
}

// Terms returns the active D-85 TermsRegistry.
func (s *Service) Terms() *TermsRegistry {
	return s.terms
}

// Call executes a model request with strict fail-closed GP-3 proof verification, D-85 check,
// transient retry (up to 2x), and GP-3 re-verified failover (QA-02, QA-15, QA-20, DP-27).
func (s *Service) Call(ctx context.Context, req rpc.ModelCallReq) (*rpc.ModelCallResp, error) {
	if s.verifyProof == nil {
		return nil, fmt.Errorf("%w: proof verifier not configured", ErrGuardProofRequired)
	}
	// Gate 1 (Primary): GP-3 Ed25519 proof verification — applies to ALL providers including local_mock!
	// If guard rejected or proof is invalid/missing/expired, NEVER retry and NEVER fail over (QA-15).
	if err := s.verifyProof(ctx, req.Proof, req.WorkspaceID, req.RunID, req.StepID, req.Provider, req.Model, req.Messages); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrGuardProofRequired, err)
	}

	// Gate 2 (Primary): D-85 registered provider terms check (DP-27).
	if err := s.terms.Check(req.Provider); err != nil {
		return nil, err
	}

	callCtx, cancel := context.WithTimeout(ctx, s.callTimeout)
	defer cancel()

	primaryResp, primaryErr := s.invokeWithRetry(callCtx, req, req.Provider, req.Model, req.EndpointURL)
	if primaryErr == nil {
		primaryResp.ProviderUsed = req.Provider
		primaryResp.ModelUsed = req.Model
		primaryResp.FailoverUsed = false
		return primaryResp, nil
	}

	// Only fail over on transient provider errors (5xx/timeout/network) AND when a fallback is configured.
	if !IsTransient(primaryErr) || strings.TrimSpace(req.FallbackProvider) == "" || strings.TrimSpace(req.FallbackModel) == "" {
		return nil, primaryErr
	}

	// Failover Gate 1 (QA-15): Fallback MUST carry a valid GP-3 re-check proof!
	if req.FallbackProof == nil {
		return nil, fmt.Errorf("%w: primary failed (%v) and fallback_proof is missing", ErrFallbackProofRequired, primaryErr)
	}
	if err := s.verifyProof(callCtx, req.FallbackProof, req.WorkspaceID, req.RunID, req.StepID, req.FallbackProvider, req.FallbackModel, req.Messages); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFallbackProofRequired, err)
	}

	// Failover Gate 2: D-85 terms check on fallback provider.
	if err := s.terms.Check(req.FallbackProvider); err != nil {
		return nil, err
	}

	// Clear primary EndpointURL if switching provider kind so fallback uses its own default endpoint.
	fallbackEndpoint := ""
	if strings.EqualFold(req.FallbackProvider, req.Provider) {
		fallbackEndpoint = req.EndpointURL
	}
	fbResp, fbErr := s.invokeWithRetry(callCtx, req, req.FallbackProvider, req.FallbackModel, fallbackEndpoint)
	if fbErr != nil {
		return nil, fmt.Errorf("primary failed (%v); fallback %s/%s failed: %w", primaryErr, req.FallbackProvider, req.FallbackModel, fbErr)
	}
	fbResp.ProviderUsed = req.FallbackProvider
	fbResp.ModelUsed = req.FallbackModel
	fbResp.FailoverUsed = true
	return fbResp, nil
}

func (s *Service) getProvider(name string) (Provider, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.providers[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrProviderUnknown, name)
	}
	return p, nil
}

func (s *Service) invokeWithRetry(ctx context.Context, req rpc.ModelCallReq, providerName, modelName, endpointURL string) (*rpc.ModelCallResp, error) {
	prov, err := s.getProvider(providerName)
	if err != nil {
		return nil, err
	}

	// Fetch API key strictly at egress for non-local_mock providers, zeroizing immediately after return.
	var apiKey []byte
	if !strings.EqualFold(strings.TrimSpace(providerName), ProviderLocalMock) {
		if strings.TrimSpace(req.SecretID) != "" {
			if s.keys == nil {
				return nil, fmt.Errorf("%w: keys client unavailable", ErrSecretReleaseFailed)
			}
			targetHost, err := resolveProviderHost(providerName, endpointURL, s.ssrfBlocker, s.allowInsecureURL)
			if err != nil {
				return nil, err
			}
			secResp, err := s.keys.ReleaseSecret(ctx, rpc.ReleaseSecretReq{
				WorkspaceID: req.WorkspaceID,
				SecretID:    req.SecretID,
				TargetHost:  targetHost,
				Purpose:     "model_caller",
			})
			if err != nil {
				return nil, fmt.Errorf("%w: %v", ErrSecretReleaseFailed, err)
			}
			apiKey = []byte(secResp.SecretValue)
			defer clear(apiKey)
		} else if strings.TrimSpace(endpointURL) != "" && !s.allowInsecureURL {
			if _, err := resolveProviderHost(providerName, endpointURL, s.ssrfBlocker, false); err != nil {
				return nil, err
			}
		}
	}

	params := CallParams{
		WorkspaceID: req.WorkspaceID,
		RunID:       req.RunID,
		StepID:      req.StepID,
		Provider:    providerName,
		Model:       modelName,
		EndpointURL: endpointURL,
		APIKey:      apiKey,
		Messages:    req.Messages,
		Tools:       req.Tools,
	}

	var lastErr error
	for attempt := 0; attempt <= s.maxRetries; attempt++ {
		if attempt > 0 {
			delay := s.retryBaseDelay * time.Duration(1<<(attempt-1))
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, &TransientError{Err: ctx.Err()}
			case <-timer.C:
			}
		}

		resp, err := prov.Call(ctx, params)
		if err == nil {
			return resp, nil
		}
		lastErr = sanitizeSecretFromError(err, apiKey)
		if !IsTransient(err) {
			return nil, lastErr
		}
	}
	return nil, lastErr
}

// TestConnection performs an SR-27 TLS-verified connectivity probe against a model provider
// without leaking API keys in responses or errors (F-814).
func (s *Service) TestConnection(ctx context.Context, req rpc.ModelProviderTestReq) (*rpc.ModelProviderTestResp, error) {
	start := time.Now()
	providerName := strings.ToLower(strings.TrimSpace(req.Provider))
	if providerName == "" {
		return nil, fmt.Errorf("%w: provider is required", ErrProviderBadRequest)
	}
	if providerName == ProviderLocalMock {
		return &rpc.ModelProviderTestResp{
			OK:          true,
			TLSVerified: true,
			StatusCode:  http.StatusOK,
			LatencyMs:   time.Since(start).Milliseconds(),
		}, nil
	}
	if providerName != ProviderOpenAICompat && providerName != ProviderAnthropicCompat {
		return nil, fmt.Errorf("%w: %q", ErrProviderUnknown, req.Provider)
	}

	targetHost, err := resolveProviderHost(providerName, req.EndpointURL, s.ssrfBlocker, s.allowInsecureURL)
	if err != nil {
		return &rpc.ModelProviderTestResp{
			OK:           false,
			TLSVerified:  false,
			LatencyMs:    time.Since(start).Milliseconds(),
			ErrorSummary: err.Error(),
		}, nil
	}

	var apiKey []byte
	if strings.TrimSpace(req.SecretID) != "" {
		if s.keys == nil {
			return nil, fmt.Errorf("%w: keys client unavailable", ErrSecretReleaseFailed)
		}
		secResp, err := s.keys.ReleaseSecret(ctx, rpc.ReleaseSecretReq{
			WorkspaceID: req.WorkspaceID,
			SecretID:    req.SecretID,
			TargetHost:  targetHost,
			Purpose:     "model_caller",
		})
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrSecretReleaseFailed, err)
		}
		apiKey = []byte(secResp.SecretValue)
		defer clear(apiKey)
	}

	testCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	var endpoint string
	var bodyBytes []byte
	headers := map[string]string{"Content-Type": "application/json"}

	switch providerName {
	case ProviderOpenAICompat:
		endpoint = normalizeEndpoint(req.EndpointURL, DefaultOpenAIEndpoint, "/v1/chat/completions")
		u, uErr := url.Parse(endpoint)
		if uErr != nil || u.Hostname() == "" || (!s.allowInsecureURL && u.Scheme != "https") {
			return &rpc.ModelProviderTestResp{OK: false, TLSVerified: false, LatencyMs: time.Since(start).Milliseconds(), ErrorSummary: ErrInsecureEndpoint.Error()}, nil
		}
		modelName := defaultModelName(req.Model, "gpt-4o-mini")
		bodyBytes, _ = json.Marshal(map[string]any{
			"model":      modelName,
			"messages":   []map[string]string{{"role": "user", "content": "ping"}},
			"max_tokens": 1,
		})
		if len(apiKey) > 0 {
			headers["Authorization"] = "Bearer " + string(apiKey)
		}
	case ProviderAnthropicCompat:
		endpoint = normalizeEndpoint(req.EndpointURL, DefaultAnthropicEndpoint, "/v1/messages")
		u, uErr := url.Parse(endpoint)
		if uErr != nil || u.Hostname() == "" || (!s.allowInsecureURL && u.Scheme != "https") {
			return &rpc.ModelProviderTestResp{OK: false, TLSVerified: false, LatencyMs: time.Since(start).Milliseconds(), ErrorSummary: ErrInsecureEndpoint.Error()}, nil
		}
		modelName := defaultModelName(req.Model, "claude-sonnet-4-20250514")
		bodyBytes, _ = json.Marshal(map[string]any{
			"model":      modelName,
			"max_tokens": 1,
			"messages":   []map[string]string{{"role": "user", "content": "ping"}},
		})
		headers["anthropic-version"] = DefaultAnthropicVersion
		if len(apiKey) > 0 {
			headers["x-api-key"] = string(apiKey)
		}
	}

	httpReq, err := http.NewRequestWithContext(testCtx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		httpReq.Header.Set(k, v)
	}

	client := s.httpClient
	if client == nil {
		if s.allowInsecureURL {
			client = defaultInsecureHTTPClient(15 * time.Second)
		} else {
			blocker := s.ssrfBlocker
			if blocker == nil {
				blocker = ssrf.NewBlocker(ssrf.Config{})
			}
			normHost, allowlist, vErr := validateEndpointSSRF(endpoint, blocker)
			if vErr != nil {
				return &rpc.ModelProviderTestResp{
					OK:           false,
					TLSVerified:  false,
					LatencyMs:    time.Since(start).Milliseconds(),
					ErrorSummary: vErr.Error(),
				}, nil
			}
			client = blocker.NewHTTPClient(allowlist, ssrf.ClientOptions{
				Timeout:         15 * time.Second,
				SecretBoundHost: normHost,
			})
		}
	}
	httpResp, err := client.Do(httpReq)
	if err != nil {
		safeErr := sanitizeSecretFromError(err, apiKey)
		lower := strings.ToLower(safeErr.Error())
		tlsOK := !strings.Contains(lower, "x509") && !strings.Contains(lower, "tls") && !strings.Contains(lower, "certificate")
		return &rpc.ModelProviderTestResp{
			OK:           false,
			TLSVerified:  tlsOK,
			LatencyMs:    time.Since(start).Milliseconds(),
			ErrorSummary: safeErr.Error(),
		}, nil
	}
	defer httpResp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(httpResp.Body, 4096))
	tlsVerified := httpResp.TLS != nil || s.allowInsecureURL

	if httpResp.StatusCode >= 200 && httpResp.StatusCode < 300 {
		return &rpc.ModelProviderTestResp{
			OK:          true,
			TLSVerified: tlsVerified,
			StatusCode:  httpResp.StatusCode,
			LatencyMs:   time.Since(start).Milliseconds(),
		}, nil
	}

	summary := fmt.Sprintf("HTTP %d: %s", httpResp.StatusCode, truncateText(strings.TrimSpace(string(respBody)), 220))
	summary = sanitizeSecretFromError(errors.New(summary), apiKey).Error()
	return &rpc.ModelProviderTestResp{
		OK:           false,
		TLSVerified:  tlsVerified,
		StatusCode:   httpResp.StatusCode,
		LatencyMs:    time.Since(start).Milliseconds(),
		ErrorSummary: summary,
	}, nil
}

func resolveProviderHost(providerName, endpointURL string, blocker *ssrf.Blocker, allowInsecure bool) (string, error) {
	ep := strings.TrimSpace(endpointURL)
	if ep == "" {
		switch strings.ToLower(strings.TrimSpace(providerName)) {
		case ProviderOpenAICompat:
			ep = DefaultOpenAIEndpoint
		case ProviderAnthropicCompat:
			ep = DefaultAnthropicEndpoint
		default:
			return "", fmt.Errorf("%w: endpoint required for %q", ErrProviderBadRequest, providerName)
		}
	}
	u, err := url.Parse(ep)
	if err != nil || u.Hostname() == "" {
		return "", fmt.Errorf("%w: invalid endpoint URL", ErrProviderBadRequest)
	}
	if !strings.EqualFold(u.Scheme, "https") && !(allowInsecure && strings.EqualFold(u.Scheme, "http")) {
		return "", ErrInsecureEndpoint
	}
	if !allowInsecure {
		normHost, _, err := validateEndpointSSRF(ep, blocker)
		if err != nil {
			return "", err
		}
		return normHost, nil
	}
	return strings.ToLower(u.Hostname()), nil
}

func validateEndpointSSRF(endpoint string, blocker *ssrf.Blocker) (string, map[string]struct{}, error) {
	if blocker == nil {
		blocker = ssrf.NewBlocker(ssrf.Config{})
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" {
		return "", nil, fmt.Errorf("%w: invalid endpoint URL", ErrProviderBadRequest)
	}
	normHost, err := ssrf.NormalizeHost(u.Hostname())
	if err != nil {
		return "", nil, err
	}
	allowlist := map[string]struct{}{normHost: {}}
	_, normHost, _, err = blocker.ValidateURL(endpoint, allowlist)
	if err != nil {
		return "", nil, err
	}
	return normHost, allowlist, nil
}

func defaultInsecureHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = DefaultCallTimeout
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: nil,
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: false,
			},
		},
	}
}

func sanitizeSecretFromError(err error, secret []byte) error {
	if err == nil || len(secret) == 0 {
		return err
	}
	s := string(secret)
	msg := err.Error()
	if !strings.Contains(msg, s) {
		return err
	}
	redacted := strings.ReplaceAll(msg, s, "[REDACTED_SECRET]")
	var te *TransientError
	if errors.As(err, &te) {
		return &TransientError{StatusCode: te.StatusCode, Err: errors.New(redacted)}
	}
	return errors.New(redacted)
}

// --- 1. local_mock Provider (Zero-key deterministic Korean/English assistant) ---

type LocalMockProvider struct{}

func NewLocalMockProvider() *LocalMockProvider { return &LocalMockProvider{} }

func (p *LocalMockProvider) Name() string { return ProviderLocalMock }

const layer7StartMarker = "<<<DDK_SECTION:layer_7_external_content:START>>>"

var (
	urlExtractRE     = regexp.MustCompile(`https?://[^\s<>"'()]+`)
	ddkSectionTagRE  = regexp.MustCompile(`<<<DDK_SECTION:[^>\n]+>>>`)
	untrustedDataRE  = regexp.MustCompile(`(?s)<untrusted_data[^>]*>(.*?)</untrusted_data>`)
	toolRiskSuffixRE = regexp.MustCompile(`\s*\(risk=[^)]*\)`)
)

var (
	webToolKeywords      = []string{"web_read", "safe_web_read", "safe-web", "web_search", "웹", "페이지", "브라우즈", "검색", "web", "fetch", "browse"}
	emailToolKeywords    = []string{"email_draft", "mail_draft", "send_email", "이메일", "메일", "답장", "초안", "email", "mail", "draft", "smtp"}
	calendarToolKeywords = []string{"캘린더", "일정", "달력", "회의", "calendar", "schedule", "event", "meeting"}
	priceToolKeywords    = []string{"price_watch", "가격", "감시", "최저가", "시세", "price", "watch", "monitor", "track", "alert"}
)

func (p *LocalMockProvider) Call(ctx context.Context, params CallParams) (*rpc.ModelCallResp, error) {
	if err := ctx.Err(); err != nil {
		return nil, &TransientError{Err: err}
	}

	var systemParts []string
	var layer7Parts []string
	var lastUser string
	var lastTurnUserIdx = -1
	var toolOutputs []string

	for i, m := range params.Messages {
		switch strings.ToLower(strings.TrimSpace(m.Role)) {
		case "system":
			systemParts = append(systemParts, m.Content)
		case "user":
			lastTurnUserIdx = i
			trimmedUser := strings.TrimSpace(m.Content)
			if strings.Contains(m.Content, layer7StartMarker) || strings.HasPrefix(trimmedUser, "<untrusted_data") {
				layer7Parts = append(layer7Parts, m.Content)
				continue
			}
			lastUser = stripDDKSectionTags(m.Content)
		}
	}
	for i, m := range params.Messages {
		if i > lastTurnUserIdx && strings.EqualFold(strings.TrimSpace(m.Role), "tool") {
			cleanOut := unwrapToolOutput(m.Content)
			if cleanOut != "" {
				toolOutputs = append(toolOutputs, cleanOut)
			}
		}
	}

	systemText := strings.Join(systemParts, "\n")
	persona := extractSectionHint(systemText, []string{"persona:", "페르소나:", "역할:", "persona"})
	skills := extractSectionHint(systemText, []string{"skills:", "스킬:", "<<<ddk_section:layer_5_skills:start>>>", "skills"})
	snippets := mergeSnippets(extractSnippets(systemText), extractUntrustedSnippets(layer7Parts), 6)
	policyAsk := extractSectionHint(systemText, []string{"policy_ask_first", "ask_first:", "ask first:", "확인 필요:"})
	policyDont := extractSectionHint(systemText, []string{"policy_dont", "dont:", "don't:", "금지:"})

	promptTokens := estimateTokens(systemText) + estimateTokens(lastUser)
	for _, l7 := range layer7Parts {
		promptTokens += estimateTokens(l7)
	}
	for _, out := range toolOutputs {
		promptTokens += estimateTokens(out)
	}

	// If tools are declared and no tool output has been returned for the current user turn yet,
	// decide whether a relevant tool should be invoked based strictly on the authenticated user request.
	if len(params.Tools) > 0 && len(toolOutputs) == 0 && strings.TrimSpace(lastUser) != "" {
		if planned := planMockToolCall(lastUser, params.Tools); planned != nil {
			summary := fmt.Sprintf("요청하신 작업을 처리하기 위해 `%s` 도구를 호출합니다.", planned.ToolName)
			return &rpc.ModelCallResp{
				ProviderUsed: ProviderLocalMock,
				ModelUsed:    defaultModelName(params.Model, "duckduck-local-v1"),
				Content:      summary,
				ToolCalls:    []rpc.PlannedToolCall{*planned},
				PromptTokens: promptTokens,
				OutputTokens: estimateTokens(summary) + 16,
			}, nil
		}
	}

	// Build crisp, helpful Korean response honoring tool results, knowledge/memory snippets, and Brain persona/policy.
	var sb strings.Builder
	if persona != "" {
		sb.WriteString(fmt.Sprintf("[%s] ", truncateText(persona, 60)))
	}

	if len(toolOutputs) > 0 {
		combined := strings.Join(toolOutputs, "\n")
		sb.WriteString("도구 실행 결과를 바탕으로 정리해 드립니다.\n\n")
		sb.WriteString(truncateText(strings.TrimSpace(combined), 800))
		if len(snippets) > 0 {
			sb.WriteString("\n\n참고한 워크스페이스 지식/기억:\n- ")
			sb.WriteString(strings.Join(snippets, "\n- "))
		}
	} else {
		sb.WriteString(buildKoreanDirectReply(lastUser, snippets, skills, policyAsk, policyDont))
	}

	content := stripDDKSectionTags(sb.String())
	return &rpc.ModelCallResp{
		ProviderUsed: ProviderLocalMock,
		ModelUsed:    defaultModelName(params.Model, "duckduck-local-v1"),
		Content:      content,
		PromptTokens: promptTokens,
		OutputTokens: estimateTokens(content),
	}, nil
}

func stripDDKSectionTags(s string) string {
	if s == "" {
		return ""
	}
	cleaned := ddkSectionTagRE.ReplaceAllString(s, "")
	return strings.TrimSpace(cleaned)
}

func unwrapToolOutput(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if matches := untrustedDataRE.FindAllStringSubmatch(trimmed, -1); len(matches) > 0 {
		parts := make([]string, 0, len(matches))
		for _, m := range matches {
			if body := cleanUntrustedBlockBody(m[1]); body != "" {
				parts = append(parts, body)
			}
		}
		if len(parts) > 0 {
			return strings.Join(parts, "\n")
		}
	}
	return stripDDKSectionTags(trimmed)
}

func cleanUntrustedBlockBody(inner string) string {
	lines := strings.Split(strings.TrimSpace(inner), "\n")
	start := 0
	if len(lines) > 0 {
		first := strings.TrimSpace(lines[0])
		if strings.HasPrefix(first, "[source=") && strings.HasSuffix(first, "]") {
			start = 1
		}
	}
	kept := make([]string, 0, len(lines)-start)
	for _, l := range lines[start:] {
		c := stripDDKSectionTags(l)
		if c != "" {
			kept = append(kept, c)
		}
	}
	return strings.TrimSpace(strings.Join(kept, "\n"))
}

func extractUntrustedSnippets(layer7Parts []string) []string {
	var out []string
	for _, part := range layer7Parts {
		matches := untrustedDataRE.FindAllStringSubmatch(part, -1)
		for _, m := range matches {
			body := cleanUntrustedBlockBody(m[1])
			if body != "" {
				out = append(out, truncateText(strings.ReplaceAll(body, "\n", " "), 160))
			}
		}
	}
	return out
}

func mergeSnippets(primary, secondary []string, maxCount int) []string {
	seen := make(map[string]struct{}, len(primary)+len(secondary))
	out := make([]string, 0, maxCount)
	for _, list := range [][]string{primary, secondary} {
		for _, item := range list {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if _, dup := seen[item]; dup {
				continue
			}
			seen[item] = struct{}{}
			out = append(out, item)
			if len(out) >= maxCount {
				return out
			}
		}
	}
	return out
}

func cleanToolSearchText(t rpc.ToolDef) string {
	desc := toolRiskSuffixRE.ReplaceAllString(t.Description, "")
	return strings.ToLower(strings.TrimSpace(t.Name + " " + desc))
}

func isWebTool(t rpc.ToolDef) bool {
	hay := cleanToolSearchText(t)
	return containsAny(hay, webToolKeywords...)
}

func planMockToolCall(userPrompt string, tools []rpc.ToolDef) *rpc.PlannedToolCall {
	lower := strings.ToLower(userPrompt)
	foundURL := strings.TrimRight(urlExtractRE.FindString(userPrompt), ".,;:!?")

	// 1. Exact tool name mention in user prompt.
	for _, t := range tools {
		tLower := strings.ToLower(strings.TrimSpace(t.Name))
		if tLower != "" && strings.Contains(lower, tLower) {
			// Prevent empty-URL crashes when a web-read tool is mentioned without a real URL.
			if isWebTool(t) && foundURL == "" {
				continue
			}
			return buildToolCallForDef(t, userPrompt, foundURL)
		}
	}

	// 2. When a real http(s) URL is present: honor explicit price-watch intent first if a price tool exists,
	// otherwise route to a web-read tool. Never plan web-read without a real URL!
	if foundURL != "" {
		if containsAny(lower, "가격", "감시", "최저가", "할인", "시세", "모니터링", "price", "watch", "track", "monitor") {
			if t, ok := findMatchingTool(tools, priceToolKeywords...); ok {
				return buildToolCallForDef(t, userPrompt, foundURL)
			}
		}
		if t, ok := findMatchingTool(tools, webToolKeywords...); ok {
			return buildToolCallForDef(t, userPrompt, foundURL)
		}
	}

	// 3. Email draft / send intent.
	if containsAny(lower, "이메일", "메일", "답장", "초안", "발송", "email", "mail", "draft", "reply", "smtp") {
		if t, ok := findMatchingTool(tools, emailToolKeywords...); ok {
			return buildToolCallForDef(t, userPrompt, foundURL)
		}
	}

	// 4. Calendar / schedule intent.
	if containsAny(lower, "달력", "일정", "캘린더", "회의", "미팅", "약속", "스케줄", "calendar", "schedule", "meeting", "event") {
		if t, ok := findMatchingTool(tools, calendarToolKeywords...); ok {
			return buildToolCallForDef(t, userPrompt, foundURL)
		}
	}

	// 5. Price watch / monitoring intent.
	if containsAny(lower, "가격", "최저가", "할인", "시세", "알림", "모니터링", "감시", "price", "watch", "track", "monitor", "alert") {
		if t, ok := findMatchingTool(tools, priceToolKeywords...); ok {
			return buildToolCallForDef(t, userPrompt, foundURL)
		}
	}

	return nil
}

func findMatchingTool(tools []rpc.ToolDef, keywords ...string) (rpc.ToolDef, bool) {
	for _, kw := range keywords {
		for _, t := range tools {
			hay := cleanToolSearchText(t)
			if strings.Contains(hay, kw) {
				return t, true
			}
		}
	}
	return rpc.ToolDef{}, false
}

func buildToolCallForDef(t rpc.ToolDef, userPrompt, foundURL string) *rpc.PlannedToolCall {
	hay := cleanToolSearchText(t)
	args := map[string]any{}
	dest := t.Name

	switch {
	case containsAny(hay, priceToolKeywords...):
		args["item"] = strings.TrimSpace(userPrompt)
		args["action"] = "check_price"
		if foundURL != "" {
			args["url"] = foundURL
		}
		dest = "price_watch"
	case containsAny(hay, emailToolKeywords...):
		args["mode"] = "draft"
		args["subject"] = "요청하신 메일 초안"
		args["body"] = strings.TrimSpace(userPrompt)
		dest = "mail"
	case containsAny(hay, calendarToolKeywords...):
		args["action"] = "list_or_create"
		args["query"] = strings.TrimSpace(userPrompt)
		dest = "calendar"
	case containsAny(hay, webToolKeywords...):
		if foundURL != "" {
			args["url"] = foundURL
			if u, err := url.Parse(foundURL); err == nil && u.Hostname() != "" {
				dest = strings.ToLower(u.Hostname())
			}
		} else {
			args["query"] = strings.TrimSpace(userPrompt)
			dest = "web"
		}
	default:
		args["input"] = strings.TrimSpace(userPrompt)
	}

	return &rpc.PlannedToolCall{
		CallID:      "call_mock_1",
		ToolName:    t.Name,
		Destination: dest,
		Arguments:   args,
	}
}

func buildKoreanDirectReply(userPrompt string, snippets []string, skills, policyAsk, policyDont string) string {
	trimmed := strings.TrimSpace(userPrompt)
	lower := strings.ToLower(trimmed)

	var sb strings.Builder
	switch {
	case trimmed == "":
		sb.WriteString("안녕하세요! 무엇을 도와드릴까요? 필요한 작업이나 질문을 말씀해 주세요.")
	case containsAny(lower, "안녕", "hello", "hi", "반가", "도움"):
		sb.WriteString("안녕하세요! DuckDuck 에이전트입니다. 질문이나 자동화할 작업을 알려주시면 안전 정책에 따라 도와드리겠습니다.")
	case containsAny(lower, "요약", "정리", "summary", "summarize"):
		sb.WriteString("요청하신 내용을 핵심 위주로 정리했습니다:\n")
		sb.WriteString("- 요청 주제: " + truncateText(trimmed, 180))
	case containsAny(lower, "이메일", "메일", "초안", "email", "draft"):
		sb.WriteString("요청하신 이메일 초안입니다. 외부 발송 전 내용을 확인해 주세요.\n\n")
		sb.WriteString("제목: 안내 말씀드립니다\n")
		sb.WriteString("본문: 안녕하세요. 요청하신 내용(" + truncateText(trimmed, 120) + ")에 대해 공유드립니다. 감사합니다.")
	case containsAny(lower, "일정", "회의", "캘린더", "달력", "schedule", "meeting", "calendar"):
		sb.WriteString("일정 관련 요청을 확인했습니다. 다음 사항을 반영해 정리했습니다:\n")
		sb.WriteString("- 대상 일정: " + truncateText(trimmed, 180))
	case containsAny(lower, "가격", "최저가", "할인", "시세", "감시", "price", "watch"):
		sb.WriteString("가격 추적 요청을 확인했습니다. 기준 조건을 설정해 변동 시 알려드릴 수 있습니다:\n")
		sb.WriteString("- 추적 대상: " + truncateText(trimmed, 180))
	default:
		sb.WriteString("요청하신 내용을 확인했습니다: ")
		sb.WriteString(truncateText(trimmed, 220))
		sb.WriteString("\n핵심 단계와 안전 기준에 따라 처리 결과를 안내해 드립니다.")
	}

	if len(snippets) > 0 {
		sb.WriteString("\n\n참고한 지식/기억:\n")
		for _, sn := range snippets {
			sb.WriteString("- " + sn + "\n")
		}
	}
	if skills != "" {
		sb.WriteString("\n※ 활성 스킬: " + truncateText(skills, 120))
	}
	if policyAsk != "" {
		sb.WriteString("\n※ 정책 안내(사전 확인): " + truncateText(policyAsk, 120))
	}
	if policyDont != "" {
		sb.WriteString("\n※ 정책 준수(금지 항목): " + truncateText(policyDont, 120))
	}
	return strings.TrimSpace(sb.String())
}

func isNumberedListItem(s string) bool {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return i > 0 && i < len(s) && s[i] == '.'
}

func collectHeadingItems(lines []string, startIdx int) string {
	var items []string
	for j := startIdx; j < len(lines); j++ {
		sub := strings.TrimSpace(lines[j])
		if sub == "" || strings.HasPrefix(sub, "<<<DDK_SECTION:") {
			break
		}
		if !strings.HasPrefix(sub, "-") && !strings.HasPrefix(sub, "*") && !strings.HasPrefix(sub, "•") && !isNumberedListItem(sub) {
			break
		}
		clean := stripDDKSectionTags(strings.TrimSpace(strings.TrimLeft(sub, "-*• ")))
		if clean != "" && clean != "(none)" {
			items = append(items, clean)
			if len(items) >= 3 {
				break
			}
		}
	}
	return strings.Join(items, "; ")
}

func extractSectionHint(systemText string, prefixes []string) string {
	lines := strings.Split(systemText, "\n")
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		for _, pfx := range prefixes {
			if !strings.HasPrefix(lower, pfx) {
				continue
			}
			// Match DDK_SECTION heading blocks (e.g. layer_5_skills).
			if strings.HasPrefix(pfx, "<<<ddk_section:") {
				var items []string
				for j := i + 1; j < len(lines); j++ {
					sub := strings.TrimSpace(lines[j])
					if sub == "" || strings.HasPrefix(sub, "<<<DDK_SECTION:") {
						break
					}
					if sub == "(none)" || sub == "(default neutral assistant)" {
						continue
					}
					clean := stripDDKSectionTags(strings.TrimSpace(strings.TrimLeft(sub, "-*• ")))
					if clean != "" {
						items = append(items, clean)
						if len(items) >= 3 {
							break
						}
					}
				}
				if len(items) > 0 {
					return strings.Join(items, "; ")
				}
				continue
			}

			rest := trimmed[len(pfx):]
			var inlineVal string
			if strings.HasSuffix(pfx, ":") {
				inlineVal = strings.TrimSpace(rest)
			} else {
				// Require separator after heading token (e.g. "policy_dont:", "policy_dont (...):")
				if rest != "" && rest[0] != ':' && rest[0] != ' ' && rest[0] != '(' {
					continue
				}
				colonIdx := strings.IndexByte(rest, ':')
				if colonIdx < 0 {
					continue
				}
				inlineVal = strings.TrimSpace(rest[colonIdx+1:])
			}

			if inlineVal != "" {
				cleaned := stripDDKSectionTags(inlineVal)
				if cleaned != "" && cleaned != "(none)" && cleaned != "(default neutral assistant)" {
					return cleaned
				}
			}
			if multi := collectHeadingItems(lines, i+1); multi != "" {
				return multi
			}
		}
	}
	return ""
}

func extractSnippets(systemText string) []string {
	var out []string
	inSection := false
	for _, line := range strings.Split(systemText, "\n") {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		if trimmed == "" || strings.HasPrefix(trimmed, "<<<DDK_SECTION:") {
			inSection = false
			continue
		}
		if containsAny(lower, "[knowledge]", "[memory]", "knowledge:", "memory:", "지식:", "기억:", "참고 자료:") {
			inSection = true
			// Also capture inline text after colon if present.
			if idx := strings.IndexByte(trimmed, ':'); idx >= 0 {
				rest := stripDDKSectionTags(strings.TrimSpace(trimmed[idx+1:]))
				if rest != "" {
					out = append(out, truncateText(rest, 160))
				}
			}
			continue
		}
		if inSection && len(out) < 4 {
			clean := stripDDKSectionTags(strings.TrimLeft(trimmed, "-*• "))
			if clean != "" {
				out = append(out, truncateText(clean, 160))
			}
		}
	}
	return out
}

func containsAny(haystack string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}

func truncateText(s string, maxRunes int) string {
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes]) + "..."
}

func estimateTokens(s string) int {
	if s == "" {
		return 0
	}
	n := len([]rune(s)) / 3
	if n < 1 {
		return 1
	}
	return n
}

func defaultModelName(m, fallback string) string {
	if strings.TrimSpace(m) != "" {
		return m
	}
	return fallback
}

// --- Shared Tool Sanitization & Schema Helpers for Real LLM Providers ---

var validToolNameRE = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

type toolNameMapper struct {
	origToSanitized map[string]string
	sanitizedToOrig map[string]string
	used            map[string]struct{}
}

func newToolNameMapper(tools []rpc.ToolDef) *toolNameMapper {
	m := &toolNameMapper{
		origToSanitized: make(map[string]string, len(tools)),
		sanitizedToOrig: make(map[string]string, len(tools)),
		used:            make(map[string]struct{}, len(tools)),
	}
	for _, t := range tools {
		m.register(t.Name)
	}
	return m
}

func (m *toolNameMapper) register(orig string) string {
	if san, ok := m.origToSanitized[orig]; ok {
		return san
	}
	idx := len(m.origToSanitized)
	san := sanitizeToolName(orig, idx, m.used)
	m.used[san] = struct{}{}
	m.origToSanitized[orig] = san
	m.sanitizedToOrig[san] = orig
	return san
}

func (m *toolNameMapper) toSanitized(orig string) string {
	return m.register(orig)
}

func (m *toolNameMapper) toOriginal(sanitized string) string {
	if orig, ok := m.sanitizedToOrig[sanitized]; ok {
		return orig
	}
	return sanitized
}

func sanitizeToolName(orig string, idx int, used map[string]struct{}) string {
	if validToolNameRE.MatchString(orig) {
		if _, taken := used[orig]; !taken {
			return orig
		}
	}
	var asciiBuf strings.Builder
	prevUnderscore := false
	for _, r := range orig {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-':
			asciiBuf.WriteRune(r)
			prevUnderscore = false
		case r == '_' || r == ' ' || r == '.' || r == '/' || r == ':':
			if asciiBuf.Len() > 0 && !prevUnderscore {
				asciiBuf.WriteByte('_')
				prevUnderscore = true
			}
		}
	}
	asciiPart := strings.Trim(asciiBuf.String(), "_-")
	base := fmt.Sprintf("tool_%d", idx)
	if asciiPart != "" {
		base = base + "_" + asciiPart
	}
	if len(base) > 64 {
		base = strings.TrimRight(base[:64], "_-")
		if base == "" {
			base = fmt.Sprintf("tool_%d", idx)
		}
	}
	cand := base
	for suffix := 1; ; suffix++ {
		if _, taken := used[cand]; !taken && validToolNameRE.MatchString(cand) {
			return cand
		}
		suf := fmt.Sprintf("_%d", suffix)
		maxBase := 64 - len(suf)
		if len(base) > maxBase {
			cand = base[:maxBase] + suf
		} else {
			cand = base + suf
		}
	}
}

func toolParametersSchema(t rpc.ToolDef) map[string]any {
	if len(t.Parameters) > 0 {
		return t.Parameters
	}
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"url":       map[string]any{"type": "string"},
			"query":     map[string]any{"type": "string"},
			"subject":   map[string]any{"type": "string"},
			"body":      map[string]any{"type": "string"},
			"recipient": map[string]any{"type": "string"},
		},
	}
}

func removePendingID(pending []string, id string) []string {
	for i, existing := range pending {
		if existing == id {
			return append(pending[:i], pending[i+1:]...)
		}
	}
	return pending
}

// --- 2. openai_compat Provider ---

type OpenAICompatProvider struct {
	client        *http.Client
	ssrfBlocker   *ssrf.Blocker
	callTimeout   time.Duration
	allowInsecure bool
}

func NewOpenAICompatProvider(client *http.Client, allowInsecure bool) *OpenAICompatProvider {
	return &OpenAICompatProvider{
		client:        client,
		callTimeout:   DefaultCallTimeout,
		allowInsecure: allowInsecure,
	}
}

func (p *OpenAICompatProvider) Name() string { return ProviderOpenAICompat }

type openAIRequest struct {
	Model    string          `json:"model"`
	Messages []openAIMessage `json:"messages"`
	Tools    []openAITool    `json:"tools,omitempty"`
}

type openAIMessage struct {
	Role       string           `json:"role"`
	Content    string           `json:"content"`
	ToolCalls  []openAIToolCall `json:"tool_calls,omitempty"`
	ToolCallID string           `json:"tool_call_id,omitempty"`
}

type openAIToolCall struct {
	ID       string             `json:"id"`
	Type     string             `json:"type"`
	Function openAIToolCallFunc `json:"function"`
}

type openAIToolCallFunc struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

type openAITool struct {
	Type     string         `json:"type"`
	Function openAIFunction `json:"function"`
}

type openAIFunction struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	Parameters  map[string]any `json:"parameters,omitempty"`
}

type openAIResponse struct {
	Model   string `json:"model"`
	Choices []struct {
		Message struct {
			Content   string `json:"content"`
			ToolCalls []struct {
				ID       string `json:"id"`
				Type     string `json:"type"`
				Function struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"message"`
	} `json:"choices"`
	Usage struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
	} `json:"usage"`
}

func (p *OpenAICompatProvider) httpClientForEndpoint(endpoint string) (*http.Client, error) {
	if p.allowInsecure {
		if p.client != nil {
			return p.client, nil
		}
		return defaultInsecureHTTPClient(p.callTimeout), nil
	}
	blocker := p.ssrfBlocker
	if blocker == nil {
		blocker = ssrf.NewBlocker(ssrf.Config{})
	}
	normHost, allowlist, err := validateEndpointSSRF(endpoint, blocker)
	if err != nil {
		return nil, err
	}
	if p.client != nil {
		return p.client, nil
	}
	return blocker.NewHTTPClient(allowlist, ssrf.ClientOptions{
		Timeout:         p.callTimeout,
		SecretBoundHost: normHost,
	}), nil
}

func (p *OpenAICompatProvider) Call(ctx context.Context, params CallParams) (*rpc.ModelCallResp, error) {
	endpoint := normalizeEndpoint(params.EndpointURL, DefaultOpenAIEndpoint, "/v1/chat/completions")
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("%w: invalid openai endpoint", ErrProviderBadRequest)
	}
	if !strings.EqualFold(u.Scheme, "https") && !(p.allowInsecure && strings.EqualFold(u.Scheme, "http")) {
		return nil, ErrInsecureEndpoint
	}

	httpClient, err := p.httpClientForEndpoint(endpoint)
	if err != nil {
		return nil, err
	}

	mapper := newToolNameMapper(params.Tools)

	msgs := make([]openAIMessage, 0, len(params.Messages))
	var pendingCallIDs []string
	callSeq := 0
	for _, m := range params.Messages {
		role := strings.ToLower(strings.TrimSpace(m.Role))
		switch role {
		case "assistant":
			pendingCallIDs = nil
			om := openAIMessage{Role: "assistant", Content: m.Content}
			for _, tc := range m.ToolCalls {
				cid := strings.TrimSpace(tc.CallID)
				if cid == "" {
					callSeq++
					cid = fmt.Sprintf("call_%d", callSeq)
				}
				pendingCallIDs = append(pendingCallIDs, cid)
				argsStr := "{}"
				if len(tc.Arguments) > 0 {
					if b, err := json.Marshal(tc.Arguments); err == nil {
						argsStr = string(b)
					}
				}
				om.ToolCalls = append(om.ToolCalls, openAIToolCall{
					ID:   cid,
					Type: "function",
					Function: openAIToolCallFunc{
						Name:      mapper.toSanitized(tc.ToolName),
						Arguments: argsStr,
					},
				})
			}
			msgs = append(msgs, om)
		case "tool":
			cid := strings.TrimSpace(m.ToolCallID)
			if cid == "" {
				if len(pendingCallIDs) > 0 {
					cid = pendingCallIDs[0]
					pendingCallIDs = pendingCallIDs[1:]
				} else {
					callSeq++
					cid = fmt.Sprintf("call_fallback_%d", callSeq)
				}
			} else {
				pendingCallIDs = removePendingID(pendingCallIDs, cid)
			}
			msgs = append(msgs, openAIMessage{
				Role:       "tool",
				Content:    m.Content,
				ToolCallID: cid,
			})
		default:
			pendingCallIDs = nil
			msgs = append(msgs, openAIMessage{Role: m.Role, Content: m.Content})
		}
	}

	var tools []openAITool
	for _, t := range params.Tools {
		tools = append(tools, openAITool{
			Type: "function",
			Function: openAIFunction{
				Name:        mapper.toSanitized(t.Name),
				Description: t.Description,
				Parameters:  toolParametersSchema(t),
			},
		})
	}

	payload, err := json.Marshal(openAIRequest{
		Model:    defaultModelName(params.Model, "gpt-4o-mini"),
		Messages: msgs,
		Tools:    tools,
	})
	if err != nil {
		return nil, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if len(params.APIKey) > 0 {
		httpReq.Header.Set("Authorization", "Bearer "+string(params.APIKey))
	}

	resp, err := httpClient.Do(httpReq)
	if err != nil {
		if errors.Is(err, ssrf.ErrSSRFBlocked) || errors.Is(err, ssrf.ErrHostDenied) {
			return nil, err
		}
		return nil, &TransientError{Err: err}
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, &TransientError{Err: err}
	}
	if err := classifyProviderHTTPStatus(resp.StatusCode, body); err != nil {
		return nil, err
	}

	var parsed openAIResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("%w: decode openai response: %v", ErrProviderBadRequest, err)
	}

	out := &rpc.ModelCallResp{
		ProviderUsed: ProviderOpenAICompat,
		ModelUsed:    defaultModelName(parsed.Model, params.Model),
		PromptTokens: parsed.Usage.PromptTokens,
		OutputTokens: parsed.Usage.CompletionTokens,
	}
	if len(parsed.Choices) > 0 {
		msg := parsed.Choices[0].Message
		out.Content = msg.Content
		for _, tc := range msg.ToolCalls {
			var args map[string]any
			if strings.TrimSpace(tc.Function.Arguments) != "" {
				_ = json.Unmarshal([]byte(tc.Function.Arguments), &args)
			}
			if args == nil {
				args = map[string]any{}
			}
			origName := mapper.toOriginal(tc.Function.Name)
			out.ToolCalls = append(out.ToolCalls, rpc.PlannedToolCall{
				CallID:      tc.ID,
				ToolName:    origName,
				Destination: origName,
				Arguments:   args,
			})
		}
	}
	return out, nil
}

// --- 3. anthropic_compat Provider ---

type AnthropicCompatProvider struct {
	client        *http.Client
	ssrfBlocker   *ssrf.Blocker
	callTimeout   time.Duration
	allowInsecure bool
}

func NewAnthropicCompatProvider(client *http.Client, allowInsecure bool) *AnthropicCompatProvider {
	return &AnthropicCompatProvider{
		client:        client,
		callTimeout:   DefaultCallTimeout,
		allowInsecure: allowInsecure,
	}
}

func (p *AnthropicCompatProvider) Name() string { return ProviderAnthropicCompat }

type anthropicRequest struct {
	Model     string             `json:"model"`
	MaxTokens int                `json:"max_tokens"`
	System    string             `json:"system,omitempty"`
	Messages  []anthropicMessage `json:"messages"`
	Tools     []anthropicTool    `json:"tools,omitempty"`
}

type anthropicMessage struct {
	Role    string `json:"role"`
	Content any    `json:"content"`
}

type anthropicTextBlock struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type anthropicToolUseBlock struct {
	Type  string         `json:"type"`
	ID    string         `json:"id"`
	Name  string         `json:"name"`
	Input map[string]any `json:"input"`
}

type anthropicToolResultBlock struct {
	Type      string `json:"type"`
	ToolUseID string `json:"tool_use_id"`
	Content   string `json:"content"`
}

type anthropicTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description,omitempty"`
	InputSchema map[string]any `json:"input_schema"`
}

type anthropicResponse struct {
	Model   string `json:"model"`
	Content []struct {
		Type  string         `json:"type"`
		ID    string         `json:"id,omitempty"`
		Text  string         `json:"text,omitempty"`
		Name  string         `json:"name,omitempty"`
		Input map[string]any `json:"input,omitempty"`
	} `json:"content"`
	Usage struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
	} `json:"usage"`
}

func (p *AnthropicCompatProvider) httpClientForEndpoint(endpoint string) (*http.Client, error) {
	if p.allowInsecure {
		if p.client != nil {
			return p.client, nil
		}
		return defaultInsecureHTTPClient(p.callTimeout), nil
	}
	blocker := p.ssrfBlocker
	if blocker == nil {
		blocker = ssrf.NewBlocker(ssrf.Config{})
	}
	normHost, allowlist, err := validateEndpointSSRF(endpoint, blocker)
	if err != nil {
		return nil, err
	}
	if p.client != nil {
		return p.client, nil
	}
	return blocker.NewHTTPClient(allowlist, ssrf.ClientOptions{
		Timeout:         p.callTimeout,
		SecretBoundHost: normHost,
	}), nil
}

type anthropicTurn struct {
	role     string
	blocks   []any
	onlyText bool
}

func buildAnthropicMessages(in []rpc.ChatMessage, mapper *toolNameMapper) (string, []anthropicMessage) {
	var sysParts []string
	var turns []anthropicTurn
	var pendingToolUseIDs []string
	var activeToolUseSet map[string]bool
	callSeq := 0

	appendTurn := func(role string, blocks []any, isPlainText bool) {
		if len(blocks) == 0 {
			return
		}
		if len(turns) > 0 && turns[len(turns)-1].role == role {
			turns[len(turns)-1].blocks = append(turns[len(turns)-1].blocks, blocks...)
			turns[len(turns)-1].onlyText = turns[len(turns)-1].onlyText && isPlainText
			return
		}
		turns = append(turns, anthropicTurn{
			role:     role,
			blocks:   blocks,
			onlyText: isPlainText,
		})
	}

	for _, m := range in {
		role := strings.ToLower(strings.TrimSpace(m.Role))
		switch role {
		case "system":
			sysParts = append(sysParts, m.Content)
		case "assistant":
			pendingToolUseIDs = nil
			activeToolUseSet = nil
			if len(m.ToolCalls) > 0 {
				activeToolUseSet = make(map[string]bool, len(m.ToolCalls))
				blocks := make([]any, 0, len(m.ToolCalls)+1)
				if strings.TrimSpace(m.Content) != "" {
					blocks = append(blocks, anthropicTextBlock{Type: "text", Text: m.Content})
				}
				for _, tc := range m.ToolCalls {
					cid := strings.TrimSpace(tc.CallID)
					if cid == "" {
						callSeq++
						cid = fmt.Sprintf("toolu_%d", callSeq)
					}
					pendingToolUseIDs = append(pendingToolUseIDs, cid)
					activeToolUseSet[cid] = true
					input := tc.Arguments
					if input == nil {
						input = map[string]any{}
					}
					blocks = append(blocks, anthropicToolUseBlock{
						Type:  "tool_use",
						ID:    cid,
						Name:  mapper.toSanitized(tc.ToolName),
						Input: input,
					})
				}
				appendTurn("assistant", blocks, false)
			} else if m.Content != "" {
				appendTurn("assistant", []any{anthropicTextBlock{Type: "text", Text: m.Content}}, true)
			}
		case "tool":
			// Only emit tool_result block when paired with an active tool_use from the immediately preceding assistant turn.
			if len(activeToolUseSet) > 0 {
				cid := strings.TrimSpace(m.ToolCallID)
				if cid == "" && len(pendingToolUseIDs) > 0 {
					cid = pendingToolUseIDs[0]
					pendingToolUseIDs = pendingToolUseIDs[1:]
				} else if cid != "" {
					pendingToolUseIDs = removePendingID(pendingToolUseIDs, cid)
				}
				if cid != "" && activeToolUseSet[cid] {
					appendTurn("user", []any{anthropicToolResultBlock{
						Type:      "tool_result",
						ToolUseID: cid,
						Content:   m.Content,
					}}, false)
					continue
				}
			}
			// Orphan historical tool message without a matching preceding tool_use: merge cleanly as user text.
			appendTurn("user", []any{anthropicTextBlock{Type: "text", Text: m.Content}}, true)
		default:
			pendingToolUseIDs = nil
			activeToolUseSet = nil
			appendTurn("user", []any{anthropicTextBlock{Type: "text", Text: m.Content}}, true)
		}
	}

	if len(turns) == 0 {
		return strings.Join(sysParts, "\n"), []anthropicMessage{{Role: "user", Content: ""}}
	}

	msgs := make([]anthropicMessage, 0, len(turns)+1)
	if turns[0].role != "user" {
		msgs = append(msgs, anthropicMessage{Role: "user", Content: "Please continue."})
	}
	for _, turn := range turns {
		if turn.onlyText {
			parts := make([]string, 0, len(turn.blocks))
			for _, blk := range turn.blocks {
				if tb, ok := blk.(anthropicTextBlock); ok {
					if tb.Text != "" {
						parts = append(parts, tb.Text)
					}
				}
			}
			msgs = append(msgs, anthropicMessage{
				Role:    turn.role,
				Content: strings.Join(parts, "\n\n"),
			})
		} else {
			msgs = append(msgs, anthropicMessage{
				Role:    turn.role,
				Content: turn.blocks,
			})
		}
	}
	return strings.Join(sysParts, "\n"), msgs
}

func (p *AnthropicCompatProvider) Call(ctx context.Context, params CallParams) (*rpc.ModelCallResp, error) {
	endpoint := normalizeEndpoint(params.EndpointURL, DefaultAnthropicEndpoint, "/v1/messages")
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("%w: invalid anthropic endpoint", ErrProviderBadRequest)
	}
	if !strings.EqualFold(u.Scheme, "https") && !(p.allowInsecure && strings.EqualFold(u.Scheme, "http")) {
		return nil, ErrInsecureEndpoint
	}

	httpClient, err := p.httpClientForEndpoint(endpoint)
	if err != nil {
		return nil, err
	}

	mapper := newToolNameMapper(params.Tools)
	systemPrompt, msgs := buildAnthropicMessages(params.Messages, mapper)

	var tools []anthropicTool
	for _, t := range params.Tools {
		tools = append(tools, anthropicTool{
			Name:        mapper.toSanitized(t.Name),
			Description: t.Description,
			InputSchema: toolParametersSchema(t),
		})
	}

	payload, err := json.Marshal(anthropicRequest{
		Model:     defaultModelName(params.Model, "claude-3-5-sonnet-latest"),
		MaxTokens: 1024,
		System:    systemPrompt,
		Messages:  msgs,
		Tools:     tools,
	})
	if err != nil {
		return nil, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("anthropic-version", DefaultAnthropicVersion)
	if len(params.APIKey) > 0 {
		httpReq.Header.Set("x-api-key", string(params.APIKey))
	}

	resp, err := httpClient.Do(httpReq)
	if err != nil {
		if errors.Is(err, ssrf.ErrSSRFBlocked) || errors.Is(err, ssrf.ErrHostDenied) {
			return nil, err
		}
		return nil, &TransientError{Err: err}
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, &TransientError{Err: err}
	}
	if err := classifyProviderHTTPStatus(resp.StatusCode, body); err != nil {
		return nil, err
	}

	var parsed anthropicResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, fmt.Errorf("%w: decode anthropic response: %v", ErrProviderBadRequest, err)
	}

	out := &rpc.ModelCallResp{
		ProviderUsed: ProviderAnthropicCompat,
		ModelUsed:    defaultModelName(parsed.Model, params.Model),
		PromptTokens: parsed.Usage.InputTokens,
		OutputTokens: parsed.Usage.OutputTokens,
	}
	var texts []string
	for _, blk := range parsed.Content {
		switch blk.Type {
		case "text":
			if blk.Text != "" {
				texts = append(texts, blk.Text)
			}
		case "tool_use":
			args := blk.Input
			if args == nil {
				args = map[string]any{}
			}
			origName := mapper.toOriginal(blk.Name)
			out.ToolCalls = append(out.ToolCalls, rpc.PlannedToolCall{
				CallID:      blk.ID,
				ToolName:    origName,
				Destination: origName,
				Arguments:   args,
			})
		}
	}
	out.Content = strings.Join(texts, "\n")
	return out, nil
}

func normalizeEndpoint(raw, defaultEndpoint, pathSuffix string) string {
	ep := strings.TrimSpace(raw)
	if ep == "" {
		return defaultEndpoint
	}
	ep = strings.TrimRight(ep, "/")
	if strings.HasSuffix(ep, pathSuffix) {
		return ep
	}
	u, err := url.Parse(ep)
	if err == nil && (u.Path == "" || u.Path == "/") {
		return ep + pathSuffix
	}
	return ep
}

func classifyProviderHTTPStatus(statusCode int, body []byte) error {
	if statusCode >= 200 && statusCode < 300 {
		return nil
	}
	snippet := strings.TrimSpace(string(body))
	if len(snippet) > 256 {
		snippet = snippet[:256]
	}
	if statusCode == http.StatusRequestTimeout || statusCode == http.StatusTooManyRequests || statusCode >= 500 {
		return &TransientError{
			StatusCode: statusCode,
			Err:        fmt.Errorf("upstream status %d: %s", statusCode, snippet),
		}
	}
	return fmt.Errorf("%w: status %d: %s", ErrProviderBadRequest, statusCode, snippet)
}
