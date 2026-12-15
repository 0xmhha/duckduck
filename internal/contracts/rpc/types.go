// SPDX-License-Identifier: AGPL-3.0-only
// Package rpc defines the shared JSON request/response payloads across DuckDuck's
// 6 isolated process roles (core, engine, guard, egress, sandboxd, keys).
package rpc

import (
	"time"

	"github.com/0xmhha/duckduck/sdk/manifest"
)

// --- Keys RPC (CP-06 / CP-07, OD-167 22+2 batch endpoints) ---

type KeyScope string

const (
	KeyScopeWorkspace   KeyScope = "workspace"
	KeyScopeAccount     KeyScope = "account"
	KeyScopeInstall     KeyScope = "install"
	KeyScopeMarket      KeyScope = "market"
	KeyScopeRun         KeyScope = "run"
	KeyScopeDC3Field    KeyScope = "dc3_field"
	KeyScopeAudit       KeyScope = "audit"
	KeyScopeLookup      KeyScope = "lookup"
	KeyScopePseudonym   KeyScope = "pseudonym"
	KeyScopeLog         KeyScope = "log"
	KeyScopeFingerprint KeyScope = "fingerprint"
)

type WrapDEKReq struct {
	Scope       KeyScope `json:"scope"`
	ScopeID     string   `json:"scope_id"`
	Table       string   `json:"table"`
	RecordID    string   `json:"record_id"`
	PlaintextDEK []byte  `json:"plaintext_dek"`
}

type WrapDEKResp struct {
	WrappedDEK []byte `json:"wrapped_dek"`
	KeyVersion int    `json:"key_version"`
}

type UnwrapDEKReq struct {
	Scope      KeyScope `json:"scope"`
	ScopeID    string   `json:"scope_id"`
	Table      string   `json:"table"`
	RecordID   string   `json:"record_id"`
	WrappedDEK []byte   `json:"wrapped_dek"`
	KeyVersion int      `json:"key_version"`
}

type UnwrapDEKResp struct {
	PlaintextDEK []byte `json:"plaintext_dek"`
}

type BatchUnwrapDEKReq struct {
	Items []UnwrapDEKReq `json:"items"`
}

type BatchUnwrapDEKResp struct {
	Items []UnwrapDEKResp `json:"items"`
}

type ComputeHMACReq struct {
	Scope   KeyScope `json:"scope"`
	ScopeID string   `json:"scope_id"`
	Purpose string   `json:"purpose"`
	Input   []byte   `json:"input"`
}

type ComputeHMACResp struct {
	Digest     []byte `json:"digest"`
	KeyVersion int    `json:"key_version"`
}

type BatchHMACReq struct {
	Items []ComputeHMACReq `json:"items"`
}

type BatchHMACResp struct {
	Items []ComputeHMACResp `json:"items"`
}

type ScopeKeyReq struct {
	ScopeID string `json:"scope_id"`
}

type ScopeKeyResp struct {
	KeyVersion int    `json:"key_version"`
	Status     string `json:"status"`
}

// RotateKeyReq rotates a versioned key in Zone 1 without losing prior versions (F-810).
type RotateKeyReq struct {
	Scope   KeyScope `json:"scope"`
	ScopeID string   `json:"scope_id,omitempty"`
	Purpose string   `json:"purpose,omitempty"` // "", "all", "data", "lookup", "pseudonym", "log", "fingerprint", "dc3_field"
}

// RotateKeyResp reports the new active key version after rotation (F-810).
type RotateKeyResp struct {
	KeyVersion      int    `json:"key_version"`
	PreviousVersion int    `json:"previous_version"`
	Status          string `json:"status"`
}

// RewrapDEKReq re-wraps an existing wrapped DEK under the active key version without exposing plaintext (F-810).
type RewrapDEKReq struct {
	Scope      KeyScope `json:"scope"`
	ScopeID    string   `json:"scope_id"`
	Table      string   `json:"table"`
	RecordID   string   `json:"record_id"`
	WrappedDEK []byte   `json:"wrapped_dek"`
	KeyVersion int      `json:"key_version"`
}

// RewrapDEKResp returns the re-wrapped DEK ciphertext and new key version (F-810).
type RewrapDEKResp struct {
	WrappedDEK      []byte `json:"wrapped_dek"`
	KeyVersion      int    `json:"key_version"`
	PreviousVersion int    `json:"previous_version"`
}

type GuardSigningKeyResp struct {
	KeyID      string `json:"key_id"`
	PrivateKey []byte `json:"private_key"`
	PublicKey  []byte `json:"public_key"`
	ExpiresAt  int64  `json:"expires_at"`
}

type GuardPublicKeyResp struct {
	KeyID     string `json:"key_id"`
	PublicKey []byte `json:"public_key"`
	ExpiresAt int64  `json:"expires_at"`
}

type SignAuditTipReq struct {
	ChainScope  string `json:"chain_scope"`
	WorkspaceID string `json:"workspace_id,omitempty"`
	ChainSeq    int64  `json:"chain_seq"`
	TipHash     string `json:"tip_hash"`
}

type SignAuditTipResp struct {
	KeyID     string `json:"key_id"`
	Signature []byte `json:"signature"`
	SignedAt  int64  `json:"signed_at"`
}

type StoreSecretReq struct {
	WorkspaceID        string   `json:"workspace_id"`
	SecretID           string   `json:"secret_id"`
	Name               string   `json:"name"`
	AllowedHosts       []string `json:"allowed_hosts"`
	SecretValue        string   `json:"secret_value"`
	IsPlatformProvider bool     `json:"is_platform_provider,omitempty"`
}

type StoreSecretResp struct {
	SecretID    string `json:"secret_id"`
	Fingerprint string `json:"fingerprint"`
	KeyVersion  int    `json:"key_version"`
}

type ReleaseSecretReq struct {
	WorkspaceID string `json:"workspace_id"`
	SecretID    string `json:"secret_id"`
	TargetHost  string `json:"target_host"`
	Purpose     string `json:"purpose"` // "egress_proxy" | "model_caller" | "webhook_verify"
}

type ReleaseSecretResp struct {
	SecretValue string `json:"secret_value"`
}

type DeleteSecretReq struct {
	WorkspaceID string `json:"workspace_id"`
	SecretID    string `json:"secret_id"`
}

// --- Guard RPC (CP-23 / CP-24, ADR-015) ---

type GuardPoint string

const (
	GP1 GuardPoint = "GP-1"
	GP2 GuardPoint = "GP-2"
	GP3 GuardPoint = "GP-3"
	GP4 GuardPoint = "GP-4"
	GP5 GuardPoint = "GP-5"
	GP6 GuardPoint = "GP-6"
	GP7 GuardPoint = "GP-7"
	GP8 GuardPoint = "GP-8"
	GP9 GuardPoint = "GP-9"
)

type GuardVerdict string

const (
	VerdictAllow           GuardVerdict = "allow"
	VerdictMask            GuardVerdict = "mask"
	VerdictBlock           GuardVerdict = "block"
	VerdictRequireApproval GuardVerdict = "require_approval"
)

const (
	ChannelInApp        = "in_app"
	ChannelPush         = "push"
	ChannelEmail        = "email"
	ChannelMail         = "mail"
	ChannelMessenger    = "messenger"
	ChannelExternalChat = "external_chat"
	ChannelWebhook      = "webhook"
)

type GuardFinding struct {
	RuleID        string             `json:"rule_id"`
	Category      string             `json:"category"` // rrn, card, phone, email, secret, otp, prompt_injection, exfil_accum
	DataClass     manifest.DataClass `json:"data_class"`
	Action        GuardVerdict       `json:"action"`
	Summary       string             `json:"summary"`
	MaskedSpan    string             `json:"masked_span,omitempty"`
	Unoverridable bool               `json:"unoverridable,omitempty"`
	Confidence    string             `json:"confidence,omitempty"` // confirmed | suspected (OD-92)
}

// VerdictProof is signed with Ed25519 by the isolated guard role (ADR-015, QA-02, QA-20).
type VerdictProof struct {
	KeyID       string       `json:"key_id"`
	GP          GuardPoint   `json:"gp"`
	WorkspaceID string       `json:"workspace_id"`
	RunID       string       `json:"run_id"`
	StepID      string       `json:"step_id"`
	RequestHash string       `json:"request_hash"`
	Verdict     GuardVerdict `json:"verdict"`
	IssuedAt    int64        `json:"issued_at"`
	ExpiresAt   int64        `json:"expires_at"`
	Signature   []byte       `json:"signature"`
}

// ExtraGuardRule allows tighten-only custom guard blocks (OD-03, OD-04).
type ExtraGuardRule struct {
	BlockID  string       `json:"block_id"`
	Priority int          `json:"priority"`
	Pattern  string       `json:"pattern"`
	Action   GuardVerdict `json:"action"` // only mask or block
}

type GuardCheckReq struct {
	GP                  GuardPoint          `json:"gp"`
	WorkspaceID         string              `json:"workspace_id"`
	AgentID             string              `json:"agent_id,omitempty"`
	RunID               string              `json:"run_id,omitempty"`
	StepID              string              `json:"step_id,omitempty"`
	Provenance          manifest.Provenance `json:"provenance"`
	DataClass           manifest.DataClass  `json:"data_class,omitempty"`
	Destination         string              `json:"destination,omitempty"`
	ChannelKind         string              `json:"channel_kind,omitempty"`           // in_app | push | email | mail | messenger | external_chat | webhook (F-437)
	ToolName            string              `json:"tool_name,omitempty"`              // F-434 tool context
	ActionKind          manifest.ActionKind `json:"action_kind,omitempty"`            // F-434 action kind
	Approved            bool                `json:"approved,omitempty"`               // F-420/F-434 true on post-approval GP-4 re-check
	AllowedDomains      []string            `json:"allowed_domains,omitempty"`        // F-434/F-437/F-442 allowlist context
	OwnerSources        []string            `json:"owner_sources,omitempty"`          // F-442 owner prompt / approved recipients
	ExternalRead        bool                `json:"external_read,omitempty"`          // F-442 Run has read external content
	DataGradeCap        manifest.DataClass  `json:"data_grade_cap,omitempty"`         // F-434 plugin permission data_grade_cap
	MaxResultChars      int                 `json:"max_result_chars,omitempty"`       // F-436 GP-6 truncation ceiling
	ReplyToOriginalFrom string              `json:"reply_to_original_from,omitempty"` // F-442 Reply-To trap check
	StorageTarget       string              `json:"storage_target,omitempty"`         // F-438 GP-8 target: record | memory | log
	Content             string              `json:"content"`
	ExtraRules          []ExtraGuardRule    `json:"extra_rules,omitempty"`
}

type GuardCheckResp struct {
	Verdict               GuardVerdict        `json:"verdict"`
	SanitizedText         string              `json:"sanitized_text"`
	DataClass             manifest.DataClass  `json:"data_class"`
	Provenance            manifest.Provenance `json:"provenance"`
	InjectionTaint        bool                `json:"injection_taint"`
	Unoverridable         bool                `json:"unoverridable,omitempty"`
	Truncated             bool                `json:"truncated,omitempty"`
	OriginalLen           int                 `json:"original_len,omitempty"`
	MemoryHeld            bool                `json:"memory_held,omitempty"`
	DestinationProvenance manifest.Provenance `json:"destination_provenance,omitempty"`
	ApprovalFingerprint   string              `json:"approval_fingerprint,omitempty"`
	ApprovalWarning       string              `json:"approval_warning,omitempty"`
	RequireOnceOnly       bool                `json:"require_once_only,omitempty"`
	MaskedPreview         string              `json:"masked_preview,omitempty"`
	Findings              []GuardFinding      `json:"findings"`
	Proof                 *VerdictProof       `json:"proof,omitempty"`
	LatencyMicros         int64               `json:"latency_micros"`
}

type RestorePseudonymsReq struct {
	WorkspaceID string `json:"workspace_id"`
	RunID       string `json:"run_id"`
	Text        string `json:"text"`
	ChannelKind string `json:"channel_kind,omitempty"` // F-423/F-437: external channels MUST NOT restore pseudonyms
	ForOwner    bool   `json:"for_owner,omitempty"`    // F-420/F-423: owner in-app display (card last-4 only)
	ForExecutor bool   `json:"for_executor,omitempty"` // F-423: GP-4 approved executor full restore
}

type RestorePseudonymsResp struct {
	Text string `json:"text"`
}

type RunEndNotifyReq struct {
	WorkspaceID string `json:"workspace_id"`
	RunID       string `json:"run_id"`
}

type GuardEventSummary struct {
	ID                string              `json:"id"`
	WorkspaceID       string              `json:"workspace_id"`
	AgentID           string              `json:"agent_id,omitempty"`
	RunID             string              `json:"run_id"`
	GP                GuardPoint          `json:"gp"`
	Verdict           GuardVerdict        `json:"verdict"`
	DataClass         manifest.DataClass  `json:"data_class"`
	Provenance        manifest.Provenance `json:"provenance,omitempty"`
	RuleID            string              `json:"rule_id,omitempty"`
	Destination       string              `json:"destination,omitempty"`
	Unoverridable     bool                `json:"unoverridable,omitempty"`
	BrainRuleProposal string              `json:"brain_rule_proposal,omitempty"`
	Summary           string              `json:"summary"`
	OccurredAt        time.Time           `json:"occurred_at"`
}

type GuardEventsReq struct {
	WorkspaceID string `json:"workspace_id"`
	Limit       int    `json:"limit"`
}

type GuardEventsResp struct {
	Events []GuardEventSummary `json:"events"`
}

// --- Egress RPC (CP-09 / CP-26, ADR-006 / ADR-014) ---

type ChatMessage struct {
	Role       string            `json:"role"` // system, user, assistant, tool
	Content    string            `json:"content"`
	ToolCallID string            `json:"tool_call_id,omitempty"`
	ToolName   string            `json:"tool_name,omitempty"`
	ToolCalls  []PlannedToolCall `json:"tool_calls,omitempty"`
}

type ToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters,omitempty"`
}

type ModelCallReq struct {
	WorkspaceID      string        `json:"workspace_id"`
	RunID            string        `json:"run_id"`
	StepID           string        `json:"step_id"`
	Provider         string        `json:"provider"` // local_mock | openai_compat | anthropic_compat
	Model            string        `json:"model"`
	FallbackProvider string        `json:"fallback_provider,omitempty"`
	FallbackModel    string        `json:"fallback_model,omitempty"`
	EndpointURL      string        `json:"endpoint_url,omitempty"`
	SecretID         string        `json:"secret_id,omitempty"`
	Messages         []ChatMessage `json:"messages"`
	Tools            []ToolDef     `json:"tools,omitempty"`
	Proof            *VerdictProof `json:"proof"`
	FallbackProof    *VerdictProof `json:"fallback_proof,omitempty"`
}

type PlannedToolCall struct {
	CallID      string         `json:"call_id,omitempty"`
	ToolName    string         `json:"tool_name"`
	Destination string         `json:"destination"`
	Arguments   map[string]any `json:"arguments"`
}

type ModelCallResp struct {
	ProviderUsed string            `json:"provider_used"`
	ModelUsed    string            `json:"model_used"`
	Content      string            `json:"content"`
	ToolCalls    []PlannedToolCall `json:"tool_calls,omitempty"`
	PromptTokens int               `json:"prompt_tokens"`
	OutputTokens int               `json:"output_tokens"`
	FailoverUsed bool              `json:"failover_used"`
}

type EgressHTTPReq struct {
	WorkspaceID    string            `json:"workspace_id"`
	RunID          string            `json:"run_id"`
	StepID         string            `json:"step_id"`
	Method         string            `json:"method"`
	URL            string            `json:"url"`
	Headers        map[string]string `json:"headers,omitempty"`
	Body           string            `json:"body,omitempty"`
	Allowlist      []string          `json:"allowlist"`
	SecretBindings map[string]string `json:"secret_bindings,omitempty"` // placeholder -> secret_id
	IdempotencyKey string            `json:"idempotency_key,omitempty"` // F-321 platform-generated idempotency key
	Proof          *VerdictProof     `json:"proof"`
}

type EgressHTTPResp struct {
	StatusCode int               `json:"status_code"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body"`
}

type WebhookVerifyReq struct {
	WorkspaceID string `json:"workspace_id"`
	SecretID    string `json:"secret_id"`
	Payload     []byte `json:"payload"`
	Signature   string `json:"signature"`
}

type WebhookVerifyResp struct {
	Valid bool `json:"valid"`
}

// --- Sandbox RPC (CP-25, ADR-004, OD-166) ---

type IsolationMode string

const (
	IsolationGVisor        IsolationMode = "isolated"
	IsolationDockerDevRunc IsolationMode = "container_runc_dev"
	IsolationNone          IsolationMode = "no_isolation"
)

type SandboxStatusResp struct {
	Mode            IsolationMode `json:"mode"`
	RuntimeName     string        `json:"runtime_name"`
	KernelIsolated  bool          `json:"kernel_isolated"`
	WarningBanner   string        `json:"warning_banner,omitempty"`
	CheckedAt       time.Time     `json:"checked_at"`
}

type WebReadReq struct {
	WorkspaceID string        `json:"workspace_id"`
	RunID       string        `json:"run_id"`
	StepID      string        `json:"step_id"`
	URL         string        `json:"url"`
	Allowlist   []string      `json:"allowlist"`
	Proof       *VerdictProof `json:"proof"`
}

type WebReadResp struct {
	URL              string   `json:"url"`
	Title            string   `json:"title"`
	CleanText        string   `json:"clean_text"`
	StrippedScripts  int      `json:"stripped_scripts"`
	HiddenTextFound  bool     `json:"hidden_text_found"`
	ServiceBlocked   bool     `json:"service_blocked"`
	BlockReason      string   `json:"block_reason,omitempty"`
	IsolationUsed    IsolationMode `json:"isolation_used"`
}

type FileInspectReq struct {
	WorkspaceID string `json:"workspace_id"`
	RunID       string `json:"run_id"`
	Filename    string `json:"filename"`
	Content     []byte `json:"content"`
}

type FileInspectResp struct {
	Safe            bool     `json:"safe"`
	CleanText       string   `json:"clean_text"`
	Warnings        []string `json:"warnings,omitempty"`
	HiddenTextFound bool     `json:"hidden_text_found"`
	BlockedReason   string   `json:"blocked_reason,omitempty"`
}

type MCPExecReq struct {
	WorkspaceID    string         `json:"workspace_id"`
	RunID          string         `json:"run_id"`
	StepID         string         `json:"step_id"`
	Image          string         `json:"image"`
	Command        []string       `json:"command"`
	ToolName       string         `json:"tool_name"`
	Arguments      map[string]any `json:"arguments"`
	TimeoutSec     int            `json:"timeout_sec"`
	IdempotencyKey string         `json:"idempotency_key,omitempty"` // F-321 platform-generated idempotency key
	Proof          *VerdictProof  `json:"proof"`
}

type MCPExecResp struct {
	Output        string        `json:"output"`
	IsError       bool          `json:"is_error"`
	IsolationUsed IsolationMode `json:"isolation_used"`
}

type SandboxCleanupReq struct {
	WorkspaceID string `json:"workspace_id"`
	RunID       string `json:"run_id"`
}

// --- Engine RPC (CP-20 / CP-21 / CP-22) ---

type TriggerRunReq struct {
	WorkspaceID    string              `json:"workspace_id"`
	AgentID        string              `json:"agent_id"`
	RunID          string              `json:"run_id,omitempty"`          // optional caller-assigned UUID
	RequestID      string              `json:"request_id,omitempty"`      // F-301 idempotency key
	RevisionID     string              `json:"revision_id,omitempty"`     // empty -> uncached live lookup (QA-03)
	ConversationID string              `json:"conversation_id,omitempty"`
	TriggerID      string              `json:"trigger_id,omitempty"`      // F-302/F-304/F-319 per-trigger failure tracking
	TriggerKind    string              `json:"trigger_kind"`              // user_request, schedule, condition_watch, webhook
	ChannelKind    string              `json:"channel_kind,omitempty"`    // F-437 response delivery channel (default in_app)
	InputText      string              `json:"input_text"`
	Provenance     manifest.Provenance `json:"provenance"`
	IsTestRun      bool                `json:"is_test_run"`
	Async          bool                `json:"async,omitempty"`           // F-303/F-307 return queued immediately and execute detached
	ChainDepth     int                 `json:"chain_depth,omitempty"`     // F-305 self-trigger chain depth
	ActorAccountID string              `json:"actor_account_id,omitempty"`
	AgentSnapshot  *AgentRuntimeSpec   `json:"agent_snapshot"`
}

// RunBudgetConfig carries the F-318 3-tier budget limits resolved from Brain Policy (D-41)
// and workspace caps. Zero values fall back to F-318 canonical defaults.
type RunBudgetConfig struct {
	MaxSteps              int     `json:"max_steps,omitempty"`                // default 50 (5..500)
	MaxActiveSeconds      int     `json:"max_active_seconds,omitempty"`       // default 600 / 10m (60..7200)
	MaxWallClockSeconds   int     `json:"max_wall_clock_seconds,omitempty"`   // default 86400 / 24h (600..604800)
	MaxTokens             int     `json:"max_tokens,omitempty"`               // default 200000 (10000..2000000)
	MaxCostKRW            float64 `json:"max_cost_krw,omitempty"`             // default 1000 (100..50000)
	AgentDailyRunCap      int     `json:"agent_daily_run_cap,omitempty"`      // default 200 (1..2000)
	AgentDailyCostKRW     float64 `json:"agent_daily_cost_krw,omitempty"`     // default 10000 (1000..500000)
	AgentActionRatePerMin int     `json:"agent_action_rate_per_min,omitempty"` // fixed ceiling 60/min (SR-63)
}

// AgentRuntimeSpec carries the immutable Agent Revision snapshot pinned at intake (QA-03).
type AgentRuntimeSpec struct {
	AgentID                 string                 `json:"agent_id"`
	AgentName               string                 `json:"agent_name"`
	RevisionID              string                 `json:"revision_id"`
	RevisionNumber          int                    `json:"revision_number"`
	BrainVersionID          string                 `json:"brain_version_id"`
	BrainVersionNumber      int                    `json:"brain_version_number"`
	BrainContentHash        string                 `json:"brain_content_hash"`
	AutonomyLevel           manifest.AutonomyLevel `json:"autonomy_level"`
	WorkspaceCap            manifest.AutonomyLevel `json:"workspace_cap"`
	Persona                 string                 `json:"persona"`
	Skills                  []string               `json:"skills"`
	PolicyDo                []string               `json:"policy_do"`
	PolicyDont              []string               `json:"policy_dont"`
	PolicyAskFirst          []string               `json:"policy_ask_first"`
	AllowedDomains          []string               `json:"allowed_domains"`
	Budgets                 *RunBudgetConfig       `json:"budgets,omitempty"`
	ApprovalWaitTimeoutSecs int                    `json:"approval_wait_timeout_secs,omitempty"` // F-104/F-314 (default 3600s, 300..86400)
	TriggerWaitTimeoutSecs  int                    `json:"trigger_wait_timeout_secs,omitempty"`  // F-314 shorter-only trigger deadline
	ChannelKind             string                 `json:"channel_kind,omitempty"`               // F-437 default in_app
	Blocks                  []RuntimeBlock         `json:"blocks"`
	KnowledgeSnippets       []ContextSnippet       `json:"knowledge_snippets,omitempty"`
	MemorySnippets          []ContextSnippet       `json:"memory_snippets,omitempty"`
	ChatHistory             []ChatMessage          `json:"chat_history,omitempty"`
}

type RuntimeBlock struct {
	BlockID          string                 `json:"block_id"`
	PluginID         string                 `json:"plugin_id"`
	PluginDigest     string                 `json:"plugin_digest"`
	Name             string                 `json:"name"`
	Kind             manifest.BlockKind     `json:"kind"`
	Slot             manifest.Slot          `json:"slot"`
	Priority         int                    `json:"priority"`
	Enabled          bool                   `json:"enabled"`
	Runtime          manifest.PluginRuntime `json:"runtime"`
	RiskTier         manifest.RiskTier      `json:"risk_tier"`
	MaxAutonomy      manifest.AutonomyLevel `json:"max_autonomy"`
	ActionKind       manifest.ActionKind    `json:"action_kind"`
	Idempotent       bool                   `json:"idempotent,omitempty"`     // F-321/F-603 verification-confirmed idempotency support
	DataGradeCap     manifest.DataClass     `json:"data_grade_cap,omitempty"` // F-434/F-604 plugin data grade cap
	Endpoint         string                 `json:"endpoint,omitempty"`
	AllowedDomains   []string               `json:"allowed_domains,omitempty"`
	GuardPattern     string                 `json:"guard_pattern,omitempty"`
	GuardAction      GuardVerdict           `json:"guard_action,omitempty"`
	Provider         string                 `json:"provider,omitempty"`
	Model            string                 `json:"model,omitempty"`
	SecretID         string                 `json:"secret_id,omitempty"`
	ContainerImage   string                 `json:"container_image,omitempty"`
	ContainerCommand []string               `json:"container_command,omitempty"`
}

type ContextSnippet struct {
	ID         string              `json:"id"`
	Source     string              `json:"source"` // knowledge | memory
	Text       string              `json:"text"`
	Provenance manifest.Provenance `json:"provenance"`
	DataClass  manifest.DataClass  `json:"data_class"`
}

type StepRecord struct {
	StepID         string       `json:"step_id"`
	Stage          string       `json:"stage"` // trigger, intake_guard, context, think, action_guard, act, result, respond, record
	Status         string       `json:"status"`
	Summary        string       `json:"summary"`
	GuardVerdict   GuardVerdict `json:"guard_verdict,omitempty"`
	UnknownOutcome bool         `json:"unknown_outcome,omitempty"`
	StartedAt      time.Time    `json:"started_at"`
	FinishedAt     time.Time    `json:"finished_at"`
}

type PendingApproval struct {
	ApprovalID      string           `json:"approval_id"`
	WorkspaceID     string           `json:"workspace_id"`
	RunID           string           `json:"run_id"`
	StepID          string           `json:"step_id"`
	AgentID         string           `json:"agent_id"`
	AgentName       string           `json:"agent_name"`
	ToolName        string           `json:"tool_name"`
	ActionKind      string           `json:"action_kind"`
	Destination     string           `json:"destination"`
	ParsedArgs      map[string]any   `json:"parsed_args"`
	ArgsHash        string           `json:"args_hash"`
	Reason          string           `json:"reason"`
	AlwaysApprove   bool             `json:"always_approve"`
	AllowedScopes   []string         `json:"allowed_scopes"`
	Kind            string           `json:"kind"`   // "approval" | "guard_block_choice" | "policy_changed_approval"
	Status          string           `json:"status"` // open/pending, approved, approved_edited, rejected, cancelled, expired, closed_used
	GuardRule       string           `json:"guard_rule,omitempty"`
	GuardStage      string           `json:"guard_stage,omitempty"`
	MaskedPreview   string           `json:"masked_preview,omitempty"`
	OutboundSummary string           `json:"outbound_summary,omitempty"`
	RiskLevel       string           `json:"risk_level,omitempty"`
	PolicyDiffs     []PolicyDiffItem `json:"policy_diffs,omitempty"`
	CreatedAt       time.Time        `json:"created_at"`
	ExpiresAt       time.Time        `json:"expires_at"`
}

// PolicyDiffItem describes an incomparable policy field shown when F-307/F-313 wakeup fails closed (OD-129).
type PolicyDiffItem struct {
	Field  string `json:"field"`
	Pinned string `json:"pinned"`
	Live   string `json:"live"`
}

// PolicySnapshot carries current uncached live Brain & workspace policy for F-307/F-313 wakeup comparison (OD-129).
type PolicySnapshot struct {
	BrainVersionID   string                 `json:"brain_version_id,omitempty"`
	BrainContentHash string                 `json:"brain_content_hash,omitempty"`
	AutonomyLevel    manifest.AutonomyLevel `json:"autonomy_level,omitempty"`
	WorkspaceCap     manifest.AutonomyLevel `json:"workspace_cap,omitempty"`
	PolicyDo         []string               `json:"policy_do,omitempty"`
	PolicyDont       []string               `json:"policy_dont,omitempty"`
	PolicyAskFirst   []string               `json:"policy_ask_first,omitempty"`
	AllowedDomains   []string               `json:"allowed_domains,omitempty"`
	ReadFailed       bool                   `json:"read_failed,omitempty"`
}

type TriggerRunResp struct {
	RunID               string           `json:"run_id"`
	Status              string           `json:"status"`
	OverallStatus       string           `json:"overall_status,omitempty"`
	TerminationReason   string           `json:"termination_reason,omitempty"`
	PolicyWakeupVerdict string           `json:"policy_wakeup_verdict,omitempty"`
	PriorApprovalStatus string           `json:"prior_approval_status,omitempty"`
	RevisionID          string           `json:"revision_id"`
	BrainVersionID      string           `json:"brain_version_id"`
	ResponseText        string           `json:"response_text"`
	Steps               []StepRecord     `json:"steps"`
	PendingApproval     *PendingApproval `json:"pending_approval,omitempty"`
	GuardBlocks         int              `json:"guard_blocks"`
	LatencyMs           int64            `json:"latency_ms"`
	PromptTokens        int              `json:"prompt_tokens"`
	OutputTokens        int              `json:"output_tokens"`
	ExternalReadMark    bool             `json:"external_read_mark"`
	SensitiveReadMark   bool             `json:"sensitive_read_mark"`
	MemoryCandidates    []string         `json:"memory_candidates,omitempty"`
}

type ResumeRunReq struct {
	WorkspaceID      string          `json:"workspace_id"`
	RunID            string          `json:"run_id"`
	ApprovalID       string          `json:"approval_id"`
	Decision         string          `json:"decision"` // approve | reject | mask_and_send | cancel | edit
	Scope            string          `json:"scope"`    // once | this_run | site_until | always
	SiteGrantTTLSecs int64           `json:"site_grant_ttl_secs,omitempty"` // optional custom TTL <= 7d (OD-88)
	EditedText       string          `json:"edited_text,omitempty"`
	LivePolicy       *PolicySnapshot `json:"live_policy,omitempty"` // F-307/F-313 uncached live policy for wakeup check (OD-129)
}

// RunUpdateNotifyReq notifies core when a detached/async engine Run transitions,
// emits safety notifications (F-310/F-314/F-318/F-319/F-321), auto-pauses an agent, or completes.
type RunUpdateNotifyReq struct {
	WorkspaceID       string          `json:"workspace_id"`
	AgentID           string          `json:"agent_id"`
	Run               *TriggerRunResp `json:"run"`
	EventKind         string          `json:"event_kind,omitempty"`
	NotificationTitle string          `json:"notification_title,omitempty"`
	NotificationBody  string          `json:"notification_body,omitempty"`
	AutoPauseAgent    bool            `json:"auto_pause_agent,omitempty"`
	AutoPauseReason   string          `json:"auto_pause_reason,omitempty"`
}

type RunUpdateNotifyResp struct {
	Accepted bool `json:"accepted"`
}

type EmergencyStopReq struct {
	WorkspaceID string `json:"workspace_id"`
	AgentID     string `json:"agent_id"`
	Reason      string `json:"reason"`
}

type EmergencyStopResp struct {
	StoppedRuns int       `json:"stopped_runs"`
	StoppedAt   time.Time `json:"stopped_at"`
}

type AgentUnpauseReq struct {
	WorkspaceID string `json:"workspace_id"`
	AgentID     string `json:"agent_id"`
}

type AgentUnpauseResp struct {
	Unpaused bool `json:"unpaused"`
}

type PluginInvalidateReq struct {
	PluginID string `json:"plugin_id"` // empty clears entire cache
}

type PluginInvalidateResp struct {
	Invalidated bool `json:"invalidated"`
}

type PluginCheckReq struct {
	WorkspaceID  string `json:"workspace_id"`
	AgentID      string `json:"agent_id"`
	PluginID     string `json:"plugin_id"`
	PluginDigest string `json:"plugin_digest"`
}

type PluginCheckResp struct {
	Allowed bool   `json:"allowed"`
	Status  string `json:"status"` // active, deprecated, suspended, revoked, unconsented
	Reason  string `json:"reason,omitempty"`
}

type AuditAppendReq struct {
	WorkspaceID    string   `json:"workspace_id,omitempty"`
	ChainScope     string   `json:"chain_scope"` // workspace | platform | scoped
	EventKind      string   `json:"event_kind"`
	ActorAccountID string   `json:"actor_account_id,omitempty"`
	ActorKind      string   `json:"actor_kind"` // user | system | role
	TargetRefs     []string `json:"target_refs,omitempty"`
	PersonTargets  []string `json:"person_targets,omitempty"` // pseudonymized per N-10
	RunID          string   `json:"run_id,omitempty"`
	Result         string   `json:"result"` // ok | denied | error
}

type AuditAppendResp struct {
	EventID   string `json:"event_id"`
	ChainSeq  int64  `json:"chain_seq"`
	ChainHash string `json:"chain_hash"`
}

// AuditPublicKeyResp returns the Ed25519 public key used by keys.SignAuditTip (F-815).
type AuditPublicKeyResp struct {
	KeyID     string `json:"key_id"`
	PublicKey []byte `json:"public_key"`
}

// ModelProviderTermsSyncReq synchronizes a verified D-85 model provider terms record from core to egress (F-814, DP-27).
type ModelProviderTermsSyncReq struct {
	Provider          string    `json:"provider"`
	ZeroDataRetention bool      `json:"zero_data_retention"`
	NoTraining        bool      `json:"no_training"`
	RetentionPolicy   string    `json:"retention_policy"`
	Region            string    `json:"region"`
	EvidenceURL       string    `json:"evidence_url"`
	ConfirmedAt       time.Time `json:"confirmed_at"`
	ConfirmedBy       string    `json:"confirmed_by"`
	AllowedMaxGrade   string    `json:"allowed_max_grade"`
	ExpiresAt         time.Time `json:"expires_at,omitempty"`
	Active            bool      `json:"active"`
}

type ModelProviderTermsSyncResp struct {
	Provider string `json:"provider"`
	Active   bool   `json:"active"`
}

// ModelProviderTestReq runs an HTTPS TLS-verified connectivity test for a registered model provider via egress (F-814, SR-27).
type ModelProviderTestReq struct {
	WorkspaceID string `json:"workspace_id"`
	Provider    string `json:"provider"`
	Model       string `json:"model"`
	EndpointURL string `json:"endpoint_url,omitempty"`
	SecretID    string `json:"secret_id,omitempty"`
}

type ModelProviderTestResp struct {
	OK           bool   `json:"ok"`
	TLSVerified  bool   `json:"tls_verified"`
	StatusCode   int    `json:"status_code"`
	LatencyMs    int64  `json:"latency_ms"`
	ErrorSummary string `json:"error_summary,omitempty"`
}
