// SPDX-License-Identifier: Apache-2.0

// Package duckduck provides a zero-dependency Apache-2.0 Go HTTP client for the
// DuckDuck public REST API (/api/v1, see spec/openapi/v1.yaml).
package duckduck

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultSessionCookieName matches the cookieAuth security scheme in spec/openapi/v1.yaml.
	DefaultSessionCookieName = "ddk_session"

	// HeaderReauthToken carries the single-use F-805 step-up re-authentication token.
	HeaderReauthToken = "X-Reauth-Token"

	maxResponseBytes = 8 * 1024 * 1024
)

// APIError represents a non-2xx response returned by the DuckDuck API.
type APIError struct {
	StatusCode int    `json:"-"`
	Code       string `json:"code"`
	Message    string `json:"message"`
	RequestID  string `json:"request_id,omitempty"`
}

func (e *APIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("duckduck api %d (%s): %s", e.StatusCode, e.Code, e.Message)
	}
	return fmt.Sprintf("duckduck api %d: %s", e.StatusCode, e.Message)
}

// Client invokes DuckDuck /api/v1 HTTP endpoints using Go's standard net/http.
type Client struct {
	baseURL       string
	httpClient    *http.Client
	bearerToken   string
	sessionCookie string
	reauthToken   string
}

// Option customizes a Client created by New.
type Option func(*Client)

// WithHTTPClient overrides the default http.Client.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			c.httpClient = hc
		}
	}
}

// WithBearerToken configures Authorization: Bearer <token> authentication.
func WithBearerToken(token string) Option {
	return func(c *Client) {
		c.bearerToken = strings.TrimSpace(token)
	}
}

// WithSessionCookie configures Cookie: ddk_session=<value> authentication.
func WithSessionCookie(value string) Option {
	return func(c *Client) {
		c.sessionCookie = strings.TrimSpace(value)
	}
}

// WithReauthToken configures a default X-Reauth-Token header value.
func WithReauthToken(token string) Option {
	return func(c *Client) {
		c.reauthToken = strings.TrimSpace(token)
	}
}

// New constructs a Client targeting baseURL (e.g. "https://duckduck.example.com"
// or "https://duckduck.example.com/api/v1").
func New(baseURL string, opts ...Option) (*Client, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if trimmed == "" {
		return nil, errors.New("baseURL is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid baseURL %q: expected http(s)://host", baseURL)
	}
	if !strings.HasSuffix(u.Path, "/api/v1") {
		trimmed += "/api/v1"
	}

	c := &Client{
		baseURL: trimmed,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c, nil
}

// Agent represents a DuckDuck agent resource.
type Agent struct {
	ID                  string    `json:"id"`
	WorkspaceID         string    `json:"workspace_id"`
	Name                string    `json:"name"`
	Description         string    `json:"description,omitempty"`
	State               string    `json:"state"`
	Paused              bool      `json:"paused"`
	AutonomyLevel       string    `json:"autonomy_level"`
	LiveRevisionID      string    `json:"live_revision_id,omitempty"`
	CandidateRevisionID string    `json:"candidate_revision_id,omitempty"`
	LatestRevisionID    string    `json:"latest_revision_id,omitempty"`
	CreatedAt           time.Time `json:"created_at,omitempty"`
	UpdatedAt           time.Time `json:"updated_at,omitempty"`
}

// CreateAgentRequest is the payload for POST /api/v1/agents.
type CreateAgentRequest struct {
	Name          string `json:"name"`
	Description   string `json:"description,omitempty"`
	TemplateID    string `json:"template_id,omitempty"`
	AutonomyLevel string `json:"autonomy_level,omitempty"`
}

// BrainVersion represents an immutable saved Brain snapshot.
type BrainVersion struct {
	ID            string    `json:"id"`
	AgentID       string    `json:"agent_id"`
	VersionNumber int       `json:"version_number"`
	ContentSHA256 string    `json:"content_sha256"`
	Persona       string    `json:"persona,omitempty"`
	Skills        []string  `json:"skills,omitempty"`
	Policy        string    `json:"policy,omitempty"`
	RawText       string    `json:"raw_text,omitempty"`
	AutonomyLevel string    `json:"autonomy_level"`
	Label         string    `json:"label,omitempty"`
	Erased        bool      `json:"erased,omitempty"`
	CreatedAt     time.Time `json:"created_at,omitempty"`
}

// UpdateBrainRequest is the payload for PUT /api/v1/agents/{agentId}/brain.
type UpdateBrainRequest struct {
	Mode          string   `json:"mode"`       // "form" | "text"
	ApplyMode     string   `json:"apply_mode"` // "hot_apply" | "candidate"
	Persona       string   `json:"persona,omitempty"`
	Skills        []string `json:"skills,omitempty"`
	Policy        string   `json:"policy,omitempty"`
	RawText       string   `json:"raw_text,omitempty"`
	AutonomyLevel string   `json:"autonomy_level,omitempty"`
	ReauthToken   string   `json:"-"` // Optional per-call override sent via X-Reauth-Token.
}

// TriggerRunRequest is the payload for POST /api/v1/agents/{agentId}/runs.
type TriggerRunRequest struct {
	Input          string         `json:"input"`
	TriggerKind    string         `json:"trigger_kind,omitempty"`
	IdempotencyKey string         `json:"idempotency_key,omitempty"`
	Metadata       map[string]any `json:"metadata,omitempty"`
}

// Run represents a single execution of a pinned Agent revision.
type Run struct {
	ID                string     `json:"id"`
	AgentID           string     `json:"agent_id"`
	RevisionID        string     `json:"revision_id"`
	Status            string     `json:"status"`
	ExternalReadMark  bool       `json:"external_read_mark,omitempty"`
	SensitiveReadMark bool       `json:"sensitive_read_mark,omitempty"`
	TestRun           bool       `json:"test_run,omitempty"`
	ResponseText      string     `json:"response_text,omitempty"`
	CreatedAt         time.Time  `json:"created_at,omitempty"`
	CompletedAt       *time.Time `json:"completed_at,omitempty"`
}

// EmergencyStopResponse is returned by POST /api/v1/agents/{agentId}/emergency-stop.
type EmergencyStopResponse struct {
	AgentID       string   `json:"agent_id"`
	Paused        bool     `json:"paused"`
	StoppedRunIDs []string `json:"stopped_run_ids"`
}

// ApproveActionRequest is the payload for POST /api/v1/approvals/{approvalId}/decide.
type ApproveActionRequest struct {
	Decision    string     `json:"decision"` // "approve" | "reject"
	Scope       string     `json:"scope"`    // "once" | "this_run" | "site_until" | "always"
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	ReauthToken string     `json:"-"` // Required for site_until and always scopes.
}

// ApprovalDecision is returned by POST /api/v1/approvals/{approvalId}/decide.
type ApprovalDecision struct {
	ApprovalID  string    `json:"approval_id"`
	Status      string    `json:"status"`
	Scope       string    `json:"scope"`
	SiteGrantID string    `json:"site_grant_id,omitempty"`
	DecidedAt   time.Time `json:"decided_at"`
}

// ListMarketplaceOptions specifies optional query filters for GET /api/v1/marketplace/plugins.
type ListMarketplaceOptions struct {
	Query   string
	Kind    string
	Catalog string
	Limit   int
	Cursor  string
}

// MarketplacePlugin describes a plugin listing entry returned by ListMarketplace.
type MarketplacePlugin struct {
	PluginRef         string   `json:"plugin_ref"`
	ID                string   `json:"id"`
	Market            string   `json:"market"`
	Name              string   `json:"name"`
	Version           string   `json:"version"`
	Publisher         string   `json:"publisher"`
	Description       string   `json:"description,omitempty"`
	Runtime           string   `json:"runtime"`
	Status            string   `json:"status"`
	DigestSHA256      string   `json:"digest_sha256"`
	PermissionSummary []string `json:"permission_summary,omitempty"`
	AverageRating     float64  `json:"average_rating,omitempty"`
	RatingCount       int      `json:"rating_count,omitempty"`
}

// MarketplaceListResponse is returned by GET /api/v1/marketplace/plugins.
type MarketplaceListResponse struct {
	Plugins    []MarketplacePlugin `json:"plugins"`
	NextCursor string              `json:"next_cursor,omitempty"`
}

// CreateAgent calls POST /api/v1/agents.
func (c *Client) CreateAgent(ctx context.Context, req CreateAgentRequest) (*Agent, error) {
	if strings.TrimSpace(req.Name) == "" {
		return nil, errors.New("agent name is required")
	}
	var out Agent
	if err := c.doJSON(ctx, http.MethodPost, "/agents", "", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GetAgent calls GET /api/v1/agents/{agentId}.
func (c *Client) GetAgent(ctx context.Context, agentID string) (*Agent, error) {
	if strings.TrimSpace(agentID) == "" {
		return nil, errors.New("agentID is required")
	}
	var out Agent
	if err := c.doJSON(ctx, http.MethodGet, "/agents/"+url.PathEscape(agentID), "", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteAgent calls DELETE /api/v1/agents/{agentId}.
func (c *Client) DeleteAgent(ctx context.Context, agentID, reauthToken string) error {
	if strings.TrimSpace(agentID) == "" {
		return errors.New("agentID is required")
	}
	return c.doJSON(ctx, http.MethodDelete, "/agents/"+url.PathEscape(agentID), reauthToken, nil, nil)
}

// UpdateBrain calls PUT /api/v1/agents/{agentId}/brain.
func (c *Client) UpdateBrain(ctx context.Context, agentID string, req UpdateBrainRequest) (*BrainVersion, error) {
	if strings.TrimSpace(agentID) == "" {
		return nil, errors.New("agentID is required")
	}
	var out BrainVersion
	path := "/agents/" + url.PathEscape(agentID) + "/brain"
	if err := c.doJSON(ctx, http.MethodPut, path, req.ReauthToken, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// TriggerRun calls POST /api/v1/agents/{agentId}/runs.
func (c *Client) TriggerRun(ctx context.Context, agentID string, req TriggerRunRequest) (*Run, error) {
	if strings.TrimSpace(agentID) == "" {
		return nil, errors.New("agentID is required")
	}
	if strings.TrimSpace(req.Input) == "" {
		return nil, errors.New("run input is required")
	}
	var out Run
	path := "/agents/" + url.PathEscape(agentID) + "/runs"
	if err := c.doJSON(ctx, http.MethodPost, path, "", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// EmergencyStop calls POST /api/v1/agents/{agentId}/emergency-stop.
func (c *Client) EmergencyStop(ctx context.Context, agentID, reason string) (*EmergencyStopResponse, error) {
	if strings.TrimSpace(agentID) == "" {
		return nil, errors.New("agentID is required")
	}
	body := map[string]string{}
	if reason != "" {
		body["reason"] = reason
	}
	var out EmergencyStopResponse
	path := "/agents/" + url.PathEscape(agentID) + "/emergency-stop"
	if err := c.doJSON(ctx, http.MethodPost, path, "", body, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ApproveAction calls POST /api/v1/approvals/{approvalId}/decide.
func (c *Client) ApproveAction(ctx context.Context, approvalID string, req ApproveActionRequest) (*ApprovalDecision, error) {
	if strings.TrimSpace(approvalID) == "" {
		return nil, errors.New("approvalID is required")
	}
	if req.Decision != "approve" && req.Decision != "reject" {
		return nil, fmt.Errorf("invalid decision %q: expected approve or reject", req.Decision)
	}
	if req.Scope == "" {
		req.Scope = "once"
	}
	var out ApprovalDecision
	path := "/approvals/" + url.PathEscape(approvalID) + "/decide"
	if err := c.doJSON(ctx, http.MethodPost, path, req.ReauthToken, req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListMarketplace calls GET /api/v1/marketplace/plugins.
func (c *Client) ListMarketplace(ctx context.Context, opts ListMarketplaceOptions) (*MarketplaceListResponse, error) {
	q := url.Values{}
	if opts.Query != "" {
		q.Set("q", opts.Query)
	}
	if opts.Kind != "" {
		q.Set("kind", opts.Kind)
	}
	if opts.Catalog != "" {
		q.Set("catalog", opts.Catalog)
	}
	if opts.Limit > 0 {
		q.Set("limit", strconv.Itoa(opts.Limit))
	}
	if opts.Cursor != "" {
		q.Set("cursor", opts.Cursor)
	}

	path := "/marketplace/plugins"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}

	var out MarketplaceListResponse
	if err := c.doJSON(ctx, http.MethodGet, path, "", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) doJSON(ctx context.Context, method, path, reauthOverride string, body any, dst any) error {
	var bodyReader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("marshal request body: %w", err)
		}
		bodyReader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bodyReader)
	if err != nil {
		return fmt.Errorf("build http request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearerToken)
	}
	if c.sessionCookie != "" {
		req.AddCookie(&http.Cookie{Name: DefaultSessionCookieName, Value: c.sessionCookie})
	}
	reauth := c.reauthToken
	if strings.TrimSpace(reauthOverride) != "" {
		reauth = strings.TrimSpace(reauthOverride)
	}
	if reauth != "" {
		req.Header.Set(HeaderReauthToken, reauth)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("http %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, maxResponseBytes)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return fmt.Errorf("read response body: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		apiErr := &APIError{StatusCode: resp.StatusCode}
		if len(raw) > 0 {
			if unmarshalErr := json.Unmarshal(raw, apiErr); unmarshalErr != nil || apiErr.Message == "" {
				apiErr.Message = strings.TrimSpace(string(raw))
			}
		}
		if apiErr.Message == "" {
			apiErr.Message = http.StatusText(resp.StatusCode)
		}
		return apiErr
	}

	if dst != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, dst); err != nil {
			return fmt.Errorf("decode response json: %w", err)
		}
	}
	return nil
}
