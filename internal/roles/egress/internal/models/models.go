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

// ProviderTerms records D-85 provider retention & training compliance (DP-27, E-21).
type ProviderTerms struct {
	Provider          string
	ZeroDataRetention bool
	NoTraining        bool
	AllowedMaxGrade   string // e.g. "D-C3"; D-C4 is never permitted
	ApprovedAt        time.Time
	Active            bool
}

// TermsRegistry enforces D-85 registered provider terms before any outbound or mock call.
type TermsRegistry struct {
	mu    sync.RWMutex
	terms map[string]ProviderTerms
}

// DefaultTermsRegistry creates a registry pre-seeded with DuckDuck's 3 standard M0 providers.
func DefaultTermsRegistry() *TermsRegistry {
	now := time.Now().UTC()
	r := &TermsRegistry{terms: make(map[string]ProviderTerms, 3)}
	for _, p := range []string{ProviderLocalMock, ProviderOpenAICompat, ProviderAnthropicCompat} {
		r.terms[p] = ProviderTerms{
			Provider:          p,
			ZeroDataRetention: true,
			NoTraining:        true,
			AllowedMaxGrade:   "D-C3",
			ApprovedAt:        now,
			Active:            true,
		}
	}
	return r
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

// Check verifies that provider has active, compliant D-85 terms (DP-27).
func (r *TermsRegistry) Check(provider string) error {
	if r == nil {
		return fmt.Errorf("%w: terms registry not configured", ErrProviderTermsViolation)
	}
	key := strings.ToLower(strings.TrimSpace(provider))
	r.mu.RLock()
	t, ok := r.terms[key]
	r.mu.RUnlock()
	if !ok || !t.Active {
		return fmt.Errorf("%w: provider %q is not registered", ErrProviderTermsViolation, provider)
	}
	if !t.ZeroDataRetention || !t.NoTraining {
		return fmt.Errorf("%w: provider %q lacks zero-retention/no-training guarantee", ErrProviderTermsViolation, provider)
	}
	if strings.EqualFold(t.AllowedMaxGrade, "D-C4") {
		return fmt.Errorf("%w: provider %q illegally permits D-C4", ErrProviderTermsViolation, provider)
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
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: DefaultCallTimeout,
			Transport: &http.Transport{
				Proxy: nil,
				TLSClientConfig: &tls.Config{
					MinVersion:         tls.VersionTLS12,
					InsecureSkipVerify: false,
				},
			},
		}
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

	provs := map[string]Provider{
		ProviderLocalMock:       NewLocalMockProvider(),
		ProviderOpenAICompat:    NewOpenAICompatProvider(httpClient, cfg.AllowInsecureURL),
		ProviderAnthropicCompat: NewAnthropicCompatProvider(httpClient, cfg.AllowInsecureURL),
	}
	for k, v := range cfg.Providers {
		provs[strings.ToLower(strings.TrimSpace(k))] = v
	}

	return &Service{
		keys:             cfg.KeysClient,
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
			targetHost, err := resolveProviderHost(providerName, endpointURL, s.allowInsecureURL)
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

func resolveProviderHost(providerName, endpointURL string, allowInsecure bool) (string, error) {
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
	return strings.ToLower(u.Hostname()), nil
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

var urlExtractRE = regexp.MustCompile(`https?://[^\s<>"'()]+`)

func (p *LocalMockProvider) Call(ctx context.Context, params CallParams) (*rpc.ModelCallResp, error) {
	if err := ctx.Err(); err != nil {
		return nil, &TransientError{Err: err}
	}

	var systemParts []string
	var lastUser string
	var lastUserIdx = -1
	var toolOutputs []string

	for i, m := range params.Messages {
		switch strings.ToLower(strings.TrimSpace(m.Role)) {
		case "system":
			systemParts = append(systemParts, m.Content)
		case "user":
			lastUser = m.Content
			lastUserIdx = i
		}
	}
	for i, m := range params.Messages {
		if i > lastUserIdx && strings.EqualFold(strings.TrimSpace(m.Role), "tool") {
			toolOutputs = append(toolOutputs, strings.TrimSpace(m.Content))
		}
	}

	systemText := strings.Join(systemParts, "\n")
	persona := extractSectionHint(systemText, []string{"persona:", "페르소나:", "역할:"})
	snippets := extractSnippets(systemText)
	policyAsk := extractSectionHint(systemText, []string{"ask_first:", "ask first:", "확인 필요:"})
	policyDont := extractSectionHint(systemText, []string{"dont:", "don't:", "금지:"})

	promptTokens := estimateTokens(systemText) + estimateTokens(lastUser)
	for _, out := range toolOutputs {
		promptTokens += estimateTokens(out)
	}

	// If tools are declared and no tool output has been returned for the current user turn yet,
	// decide whether a relevant tool should be invoked.
	if len(params.Tools) > 0 && len(toolOutputs) == 0 {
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
		sb.WriteString(buildKoreanDirectReply(lastUser, snippets, policyAsk, policyDont))
	}

	content := strings.TrimSpace(sb.String())
	return &rpc.ModelCallResp{
		ProviderUsed: ProviderLocalMock,
		ModelUsed:    defaultModelName(params.Model, "duckduck-local-v1"),
		Content:      content,
		PromptTokens: promptTokens,
		OutputTokens: estimateTokens(content),
	}, nil
}

func planMockToolCall(userPrompt string, tools []rpc.ToolDef) *rpc.PlannedToolCall {
	lower := strings.ToLower(userPrompt)
	foundURL := urlExtractRE.FindString(userPrompt)

	// 1. Exact tool name mention in user prompt.
	for _, t := range tools {
		tLower := strings.ToLower(t.Name)
		if tLower != "" && strings.Contains(lower, tLower) {
			return buildToolCallForDef(t, userPrompt, foundURL)
		}
	}

	// 2. Web read / search intent.
	if foundURL != "" || containsAny(lower, "웹", "검색", "읽어", "페이지", "기사", "뉴스", "사이트", "링크", "요약", "web", "search", "read", "browse", "fetch", "article") {
		if t, ok := findMatchingTool(tools, "web_read", "safe_web_read", "web_search", "web", "search", "fetch", "read", "browse"); ok {
			return buildToolCallForDef(t, userPrompt, foundURL)
		}
	}

	// 3. Email draft / send intent.
	if containsAny(lower, "이메일", "메일", "답장", "초안", "발송", "email", "mail", "draft", "reply") {
		if t, ok := findMatchingTool(tools, "email_draft", "mail_draft", "email", "mail", "draft", "smtp"); ok {
			return buildToolCallForDef(t, userPrompt, foundURL)
		}
	}

	// 4. Calendar / schedule intent.
	if containsAny(lower, "일정", "캘린더", "회의", "미팅", "약속", "스케줄", "calendar", "schedule", "meeting", "event") {
		if t, ok := findMatchingTool(tools, "calendar", "schedule", "event", "meeting"); ok {
			return buildToolCallForDef(t, userPrompt, foundURL)
		}
	}

	// 5. Price watch / monitoring intent.
	if containsAny(lower, "가격", "최저가", "할인", "시세", "알림", "모니터링", "감시", "price", "watch", "track", "monitor", "alert") {
		if t, ok := findMatchingTool(tools, "price_watch", "price", "watch", "monitor", "track", "alert"); ok {
			return buildToolCallForDef(t, userPrompt, foundURL)
		}
	}

	return nil
}

func findMatchingTool(tools []rpc.ToolDef, keywords ...string) (rpc.ToolDef, bool) {
	for _, kw := range keywords {
		for _, t := range tools {
			hay := strings.ToLower(t.Name + " " + t.Description)
			if strings.Contains(hay, kw) {
				return t, true
			}
		}
	}
	return rpc.ToolDef{}, false
}

func buildToolCallForDef(t rpc.ToolDef, userPrompt, foundURL string) *rpc.PlannedToolCall {
	hay := strings.ToLower(t.Name + " " + t.Description)
	args := map[string]any{}
	dest := t.Name

	switch {
	case containsAny(hay, "web", "fetch", "browse", "read", "search"):
		if foundURL != "" {
			args["url"] = foundURL
			if u, err := url.Parse(foundURL); err == nil && u.Hostname() != "" {
				dest = strings.ToLower(u.Hostname())
			}
		} else {
			args["query"] = strings.TrimSpace(userPrompt)
			dest = "web"
		}
	case containsAny(hay, "email", "mail", "draft"):
		args["mode"] = "draft"
		args["subject"] = "요청하신 메일 초안"
		args["body"] = strings.TrimSpace(userPrompt)
		dest = "mail"
	case containsAny(hay, "calendar", "schedule", "event"):
		args["action"] = "list_or_create"
		args["query"] = strings.TrimSpace(userPrompt)
		dest = "calendar"
	case containsAny(hay, "price", "watch", "monitor", "track"):
		args["item"] = strings.TrimSpace(userPrompt)
		args["action"] = "check_price"
		if foundURL != "" {
			args["url"] = foundURL
		}
		dest = "price_watch"
	default:
		args["input"] = strings.TrimSpace(userPrompt)
	}

	return &rpc.PlannedToolCall{
		ToolName:    t.Name,
		Destination: dest,
		Arguments:   args,
	}
}

func buildKoreanDirectReply(userPrompt string, snippets []string, policyAsk, policyDont string) string {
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
	case containsAny(lower, "일정", "회의", "캘린더", "schedule", "meeting", "calendar"):
		sb.WriteString("일정 관련 요청을 확인했습니다. 다음 사항을 반영해 정리했습니다:\n")
		sb.WriteString("- 대상 일정: " + truncateText(trimmed, 180))
	case containsAny(lower, "가격", "최저가", "할인", "price", "watch"):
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
	if policyAsk != "" {
		sb.WriteString("\n※ 정책 안내(사전 확인): " + truncateText(policyAsk, 120))
	}
	if policyDont != "" {
		sb.WriteString("\n※ 정책 준수(금지 항목): " + truncateText(policyDont, 120))
	}
	return strings.TrimSpace(sb.String())
}

func extractSectionHint(systemText string, prefixes []string) string {
	for _, line := range strings.Split(systemText, "\n") {
		trimmed := strings.TrimSpace(line)
		lower := strings.ToLower(trimmed)
		for _, pfx := range prefixes {
			if strings.HasPrefix(lower, pfx) {
				val := strings.TrimSpace(trimmed[len(pfx):])
				if val != "" {
					return val
				}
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
		if trimmed == "" {
			inSection = false
			continue
		}
		if containsAny(lower, "[knowledge]", "[memory]", "knowledge:", "memory:", "지식:", "기억:", "참고 자료:") {
			inSection = true
			// Also capture inline text after colon if present.
			if idx := strings.IndexByte(trimmed, ':'); idx >= 0 {
				rest := strings.TrimSpace(trimmed[idx+1:])
				if rest != "" {
					out = append(out, truncateText(rest, 160))
				}
			}
			continue
		}
		if inSection && len(out) < 4 {
			clean := strings.TrimLeft(trimmed, "-*• ")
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

// --- 2. openai_compat Provider ---

type OpenAICompatProvider struct {
	client        *http.Client
	allowInsecure bool
}

func NewOpenAICompatProvider(client *http.Client, allowInsecure bool) *OpenAICompatProvider {
	return &OpenAICompatProvider{client: client, allowInsecure: allowInsecure}
}

func (p *OpenAICompatProvider) Name() string { return ProviderOpenAICompat }

type openAIRequest struct {
	Model    string          `json:"model"`
	Messages []openAIMessage `json:"messages"`
	Tools    []openAITool    `json:"tools,omitempty"`
}

type openAIMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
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

func (p *OpenAICompatProvider) Call(ctx context.Context, params CallParams) (*rpc.ModelCallResp, error) {
	endpoint := normalizeEndpoint(params.EndpointURL, DefaultOpenAIEndpoint, "/v1/chat/completions")
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("%w: invalid openai endpoint", ErrProviderBadRequest)
	}
	if !strings.EqualFold(u.Scheme, "https") && !(p.allowInsecure && strings.EqualFold(u.Scheme, "http")) {
		return nil, ErrInsecureEndpoint
	}

	msgs := make([]openAIMessage, 0, len(params.Messages))
	for _, m := range params.Messages {
		msgs = append(msgs, openAIMessage{Role: m.Role, Content: m.Content})
	}
	var tools []openAITool
	for _, t := range params.Tools {
		tools = append(tools, openAITool{
			Type: "function",
			Function: openAIFunction{
				Name:        t.Name,
				Description: t.Description,
				Parameters:  map[string]any{"type": "object", "properties": map[string]any{}},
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

	resp, err := p.client.Do(httpReq)
	if err != nil {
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
			out.ToolCalls = append(out.ToolCalls, rpc.PlannedToolCall{
				ToolName:    tc.Function.Name,
				Destination: tc.Function.Name,
				Arguments:   args,
			})
		}
	}
	return out, nil
}

// --- 3. anthropic_compat Provider ---

type AnthropicCompatProvider struct {
	client        *http.Client
	allowInsecure bool
}

func NewAnthropicCompatProvider(client *http.Client, allowInsecure bool) *AnthropicCompatProvider {
	return &AnthropicCompatProvider{client: client, allowInsecure: allowInsecure}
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
	Content string `json:"content"`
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
		Text  string         `json:"text,omitempty"`
		Name  string         `json:"name,omitempty"`
		Input map[string]any `json:"input,omitempty"`
	} `json:"content"`
	Usage struct {
		InputTokens  int `json:"input_tokens"`
		OutputTokens int `json:"output_tokens"`
	} `json:"usage"`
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

	var sysParts []string
	msgs := make([]anthropicMessage, 0, len(params.Messages))
	for _, m := range params.Messages {
		role := strings.ToLower(strings.TrimSpace(m.Role))
		switch role {
		case "system":
			sysParts = append(sysParts, m.Content)
		case "assistant":
			msgs = append(msgs, anthropicMessage{Role: "assistant", Content: m.Content})
		default:
			msgs = append(msgs, anthropicMessage{Role: "user", Content: m.Content})
		}
	}
	if len(msgs) == 0 {
		msgs = append(msgs, anthropicMessage{Role: "user", Content: ""})
	}

	var tools []anthropicTool
	for _, t := range params.Tools {
		tools = append(tools, anthropicTool{
			Name:        t.Name,
			Description: t.Description,
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		})
	}

	payload, err := json.Marshal(anthropicRequest{
		Model:     defaultModelName(params.Model, "claude-3-5-sonnet-latest"),
		MaxTokens: 1024,
		System:    strings.Join(sysParts, "\n"),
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

	resp, err := p.client.Do(httpReq)
	if err != nil {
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
			out.ToolCalls = append(out.ToolCalls, rpc.PlannedToolCall{
				ToolName:    blk.Name,
				Destination: blk.Name,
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
