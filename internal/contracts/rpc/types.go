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
	Kind               string   `json:"kind,omitempty"`          // oauth_token | api_key | provider_key | webhook_secret | plugin_secret | publisher_test (F-812)
	IssuerDomain       string   `json:"issuer_domain,omitempty"` // F-812 OAuth issuer metadata
	ExpiresAt          int64    `json:"expires_at,omitempty"`    // F-812 Unix timestamp (0 = non-expiring)
	AllowedHosts       []string `json:"allowed_hosts"`
	SecretValue        string   `json:"secret_value"`
	IsPlatformProvider bool     `json:"is_platform_provider,omitempty"`
}

type StoreSecretResp struct {
	SecretID    string `json:"secret_id"`
	Fingerprint string `json:"fingerprint"`
	KeyVersion  int    `json:"key_version"`
	ExpiresAt   int64  `json:"expires_at,omitempty"`
}

type ReleaseSecretReq struct {
	WorkspaceID string `json:"workspace_id"`
	SecretID    string `json:"secret_id"`
	TargetHost  string `json:"target_host"`
	Purpose     string `json:"purpose"` // "egress_proxy" | "model_caller" | "webhook_verify"
}

type ReleaseSecretResp struct {
	SecretValue string `json:"secret_value"`
	Kind        string `json:"kind,omitempty"`
	ExpiresAt   int64  `json:"expires_at,omitempty"`
}

type DeleteSecretReq struct {
	WorkspaceID string `json:"workspace_id"`
	SecretID    string `json:"secret_id"`
}

// SetSecretStatusReq transitions a vault secret between active, paused (MFA-off), and revoking (disconnect retry) (F-812/F-813).
type SetSecretStatusReq struct {
	WorkspaceID string `json:"workspace_id"`
	SecretID    string `json:"secret_id"`
	Status      string `json:"status"` // active | paused | revoking
}

// SecretMetaResp returns non-secret metadata for a vault secret (NEVER plaintext).
type SecretMetaResp struct {
	SecretID   string `json:"secret_id"`
	Kind       string `json:"kind,omitempty"`
	Status     string `json:"status"`
	ExpiresAt  int64  `json:"expires_at,omitempty"`
	LastUsedAt int64  `json:"last_used_at,omitempty"`
	UpdatedAt  int64  `json:"updated_at,omitempty"`
}

// IdentityRevokeReq revokes a peer role's service identity immediately across the mesh (F-828 TC-828-9).
type IdentityRevokeReq struct {
	Role   string `json:"role"`
	Reason string `json:"reason,omitempty"`
}

type IdentityRevokeResp struct {
	Role      string    `json:"role"`
	Revoked   bool      `json:"revoked"`
	RevokedAt time.Time `json:"revoked_at"`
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
	ExecutedChain         []string            `json:"executed_chain,omitempty"` // F-124 exact platform/user guard execution order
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
	ID                 string              `json:"id,omitempty"`
	Role               string              `json:"role"` // system, user, assistant, tool
	Content            string              `json:"content"`
	Provenance         manifest.Provenance `json:"provenance,omitempty"`
	DataClass          manifest.DataClass  `json:"data_class,omitempty"`
	ExcludeFromContext bool                `json:"exclude_from_context,omitempty"`
	ExpiredAttachment  bool                `json:"expired_attachment,omitempty"`
	ToolCallID         string              `json:"tool_call_id,omitempty"`
	ToolName           string              `json:"tool_name,omitempty"`
	ToolCalls          []PlannedToolCall   `json:"tool_calls,omitempty"`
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
	SandboxID      string            `json:"sandbox_id,omitempty"`      // F-504/F-510 sandbox attribution
	ProfileName    string            `json:"profile_name,omitempty"`    // F-501 profile method/limit checks
	PluginID       string            `json:"plugin_id,omitempty"`       // F-540/F-612 plugin attribution
	PluginVersion  string            `json:"plugin_version,omitempty"`
	Method         string            `json:"method"`
	URL            string            `json:"url"`
	Headers        map[string]string `json:"headers,omitempty"`
	Body           string            `json:"body,omitempty"`
	Allowlist      []string          `json:"allowlist"`
	AllowedMethods []string          `json:"allowed_methods,omitempty"` // F-501/F-520 method allowlist (e.g. GET, HEAD)
	SecretBindings map[string]string `json:"secret_bindings,omitempty"` // placeholder -> secret_id
	IdempotencyKey string            `json:"idempotency_key,omitempty"` // F-321 platform-generated idempotency key
	Proof          *VerdictProof     `json:"proof"`
}

type EgressHTTPResp struct {
	StatusCode         int               `json:"status_code"`
	Headers            map[string]string `json:"headers,omitempty"`
	Body               string            `json:"body"`
	FinalURL           string            `json:"final_url,omitempty"`           // F-520 redirect domain check
	ResolvedIP         string            `json:"resolved_ip,omitempty"`         // F-510 pinned resolved IP
	BytesSent          int64             `json:"bytes_sent,omitempty"`          // F-510 behavior log metrics
	BytesReceived      int64             `json:"bytes_received,omitempty"`      // F-510 behavior log metrics
	ContentType        string            `json:"content_type,omitempty"`        // F-510/F-520 download detection
	ContentDisposition string            `json:"content_disposition,omitempty"` // F-510/F-520 download detection
}

// --- F-513 Egress Surrogate Map (D-58 / E-80) RPCs ---

type IssueSurrogateReq struct {
	WorkspaceID       string   `json:"workspace_id"`
	RunID             string   `json:"run_id"`
	SandboxID         string   `json:"sandbox_id"`
	PluginID          string   `json:"plugin_id,omitempty"`
	SecretID          string   `json:"secret_id"`
	SecretKind        string   `json:"secret_kind,omitempty"`       // e.g. "api_key", "oauth_token" (non-secret label)
	SecretScopeHosts  []string `json:"secret_scope_hosts"`          // F-615 secret allowed hosts
	AllowlistHosts    []string `json:"allowlist_hosts"`             // F-440 allowlist hosts (intersected with SecretScopeHosts)
	Placement         string   `json:"placement,omitempty"`         // header | query | body
	UnverifiedDevMode bool     `json:"unverified_dev_mode,omitempty"` // OD-63: refuses issuance when true
	TTLSeconds        int      `json:"ttl_seconds,omitempty"`       // defaults to 1800s (30m max sandbox lifetime)
}

type IssueSurrogateResp struct {
	SurrogateToken string    `json:"surrogate_token"` // opaque __dd_secret_<32hex>__
	BoundHosts     []string  `json:"bound_hosts"`
	ExpiresAt      time.Time `json:"expires_at"`
}

type RevokeSurrogateReq struct {
	WorkspaceID string `json:"workspace_id,omitempty"`
	SandboxID   string `json:"sandbox_id,omitempty"`
	SecretID    string `json:"secret_id,omitempty"`
	PluginID    string `json:"plugin_id,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

type RevokeSurrogateResp struct {
	RevokedCount int `json:"revoked_count"`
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
	Mode               IsolationMode          `json:"mode"`
	RuntimeName        string                 `json:"runtime_name"`
	RuntimeVersion     string                 `json:"runtime_version,omitempty"`
	KernelIsolated     bool                   `json:"kernel_isolated"`
	ReasonCode         string                 `json:"reason_code,omitempty"` // "", "no_runtime", "isolation_check_failed", "no_image", "dev_opt_in_runc"
	SelfCheckPassed    bool                   `json:"self_check_passed"`
	SelfCheckLatencyMs int64                  `json:"self_check_latency_ms,omitempty"`
	MicroVMReady       bool                   `json:"microvm_ready,omitempty"`
	WarningBanner      string                 `json:"warning_banner,omitempty"`
	Profiles           []SandboxProfileDigest `json:"profiles,omitempty"`
	CheckedAt          time.Time              `json:"checked_at"`
}

type SandboxProfileDigest struct {
	Name        string `json:"name"`
	Edition     int    `json:"edition"`
	ContentHash string `json:"content_hash"`
	Network     string `json:"network"`
	ImageDigest string `json:"image_digest"`
}

// SandboxResourceLimits encodes tighten-only or manifest-requested container caps (F-501/F-503/F-540).
type SandboxResourceLimits struct {
	CPUs         float64 `json:"cpus,omitempty"`
	MemoryMB     int     `json:"memory_mb,omitempty"`
	TmpfsMB      int     `json:"tmpfs_mb,omitempty"`
	MaxPIDs      int     `json:"max_pids,omitempty"`
	MaxOpenFiles int     `json:"max_open_files,omitempty"`
	OpTimeoutSec int     `json:"op_timeout_sec,omitempty"`
}

type WebReadReq struct {
	WorkspaceID string        `json:"workspace_id"`
	AgentID     string        `json:"agent_id,omitempty"`
	RunID       string        `json:"run_id"`
	StepID      string        `json:"step_id"`
	URL         string        `json:"url"`
	Allowlist   []string      `json:"allowlist"`
	ProfileName string        `json:"profile_name,omitempty"` // fixed to web_read by platform (F-501)
	BrowserMode bool          `json:"browser_mode,omitempty"` // F-521 isolated headless browser mode
	Locale      string        `json:"locale,omitempty"`       // F-521 workspace locale (D-03)
	Timezone    string        `json:"timezone,omitempty"`     // F-521 workspace timezone (D-03)
	Proof       *VerdictProof `json:"proof"`
}

type WebReadResp struct {
	URL             string        `json:"url"`
	FinalURL        string        `json:"final_url,omitempty"`
	Title           string        `json:"title"`
	CleanText       string        `json:"clean_text"`
	Links           []string      `json:"links,omitempty"`
	Tables          [][]string    `json:"tables,omitempty"`
	Truncated       bool          `json:"truncated,omitempty"`
	StrippedScripts int           `json:"stripped_scripts"`
	HiddenTextFound bool          `json:"hidden_text_found"`
	HiddenSpans     []string      `json:"hidden_spans,omitempty"` // F-520 MUST 5 tagged hidden text for GP-6 F-414
	ServiceBlocked  bool          `json:"service_blocked"`
	BlockMethod     string        `json:"block_method,omitempty"` // block_screen | captcha | access_denied (OD-126)
	BlockReason     string        `json:"block_reason,omitempty"`
	UnopenedReason  string        `json:"unopened_reason,omitempty"` // download_attempt | cross_domain_redirect | execution_attempt | site_blocked
	DetectedAt      time.Time     `json:"detected_at,omitempty"`
	SandboxID       string        `json:"sandbox_id,omitempty"`
	ScanID          string        `json:"scan_id,omitempty"`
	ArtifactID      string        `json:"artifact_id,omitempty"`
	Verdict         string        `json:"verdict,omitempty"` // safe | suspicious | dangerous | inconclusive
	Checked         []string      `json:"checked,omitempty"`
	Unchecked       []string      `json:"unchecked,omitempty"`
	IsolationUsed   IsolationMode `json:"isolation_used"`
}

type FileInspectReq struct {
	WorkspaceID    string `json:"workspace_id"`
	RunID          string `json:"run_id,omitempty"`
	DocID          string `json:"doc_id,omitempty"`       // F-552 data_item correlation
	SourceKind     string `json:"source_kind,omitempty"`  // knowledge_upload | chat_attachment | run
	Filename       string `json:"filename"`
	ContentType    string `json:"content_type,omitempty"` // declared MIME checked against extension & sniffed magic
	UnpackArchives bool   `json:"unpack_archives,omitempty"` // F-530 default false
	Content        []byte `json:"content"`
}

type FileInspectResp struct {
	Safe             bool     `json:"safe"`
	Verdict          string   `json:"verdict,omitempty"` // safe | rejected | dangerous | inconclusive (F-530)
	CleanText        string   `json:"clean_text"`
	SniffedMIME      string   `json:"sniffed_mime,omitempty"`
	Warnings         []string `json:"warnings,omitempty"`
	HiddenTextFound  bool     `json:"hidden_text_found"`
	HiddenSpans      []string `json:"hidden_spans,omitempty"`
	BlockedReason    string   `json:"blocked_reason,omitempty"`
	SignatureEdition int      `json:"signature_edition,omitempty"` // D-62 malware bundle edition
	SignatureStale   bool     `json:"signature_stale,omitempty"`   // >7d or expired ("서명 낡음")
	Truncated        bool     `json:"truncated,omitempty"`
	SandboxID        string   `json:"sandbox_id,omitempty"`
	ScanID           string   `json:"scan_id,omitempty"`
	ArtifactID       string   `json:"artifact_id,omitempty"`
	Checked          []string `json:"checked,omitempty"`
	Unchecked        []string `json:"unchecked,omitempty"`
}

type MCPExecReq struct {
	WorkspaceID       string                 `json:"workspace_id"`
	AgentID           string                 `json:"agent_id,omitempty"`
	RunID             string                 `json:"run_id"`
	StepID            string                 `json:"step_id"`
	PluginID          string                 `json:"plugin_id,omitempty"`
	PluginVersion     string                 `json:"plugin_version,omitempty"`
	ProfileName       string                 `json:"profile_name,omitempty"` // fixed to plugin_run (F-540)
	Image             string                 `json:"image"`                  // MUST be digest-pinned @sha256:... (F-540/F-612)
	ImageSignature    string                 `json:"image_signature,omitempty"`
	TargetArch        string                 `json:"target_arch,omitempty"` // x86_64 | arm64 (F-612 MUST 9)
	Command           []string               `json:"command"`
	ToolName          string                 `json:"tool_name"`
	Arguments         map[string]any         `json:"arguments"`
	AllowedDomains    []string               `json:"allowed_domains,omitempty"`
	ResourceLimits    *SandboxResourceLimits `json:"resource_limits,omitempty"`
	SecretRefs        []string               `json:"secret_refs,omitempty"` // F-513/F-540 secret IDs (never plaintext!)
	OutputSchema      map[string]any         `json:"output_schema,omitempty"` // F-540/F-550/F-612 output validation
	UnverifiedDevMode bool                   `json:"unverified_dev_mode,omitempty"` // OD-63: zero secrets
	TimeoutSec        int                    `json:"timeout_sec"`
	IdempotencyKey    string                 `json:"idempotency_key,omitempty"` // F-321 platform-generated idempotency key
	Proof             *VerdictProof          `json:"proof"`
}

type MCPExecResp struct {
	Output        string                 `json:"output"`
	IsError       bool                   `json:"is_error"`
	Truncated     bool                   `json:"truncated,omitempty"`
	StderrSummary string                 `json:"stderr_summary,omitempty"` // F-540/F-612 redacted external stderr
	StorageLabels map[string]string      `json:"storage_labels,omitempty"` // OD-140 D-71 propagated labels
	SandboxID     string                 `json:"sandbox_id,omitempty"`
	ScanID        string                 `json:"scan_id,omitempty"`
	IsolationUsed IsolationMode          `json:"isolation_used"`
}

type SandboxCleanupReq struct {
	WorkspaceID   string     `json:"workspace_id"`
	RunID         string     `json:"run_id,omitempty"`
	Scope         string     `json:"scope,omitempty"`          // run | data_item | connection | workspace | expired
	TargetID      string     `json:"target_id,omitempty"`      // docID / connectionID
	ExpiredBefore *time.Time `json:"expired_before,omitempty"` // F-552 / F-821 daily retention cutoff
}

type SandboxCleanupResp struct {
	Status       string    `json:"status"`
	DeletedCount int       `json:"deleted_count"`
	CleanedAt    time.Time `json:"cleaned_at"`
	FailedScopes []string  `json:"failed_scopes,omitempty"`
}

// --- F-551 D-21 Sandbox Records, Scans, Alerts & Admin Control RPCs ---

type BehaviorEventDTO struct {
	Timestamp  time.Time `json:"timestamp"`
	Category   string    `json:"category"` // dns | connect | download | block | limit_hit | file | exec | syscall | secret_mismatch
	Target     string    `json:"target,omitempty"`
	Verdict    string    `json:"verdict,omitempty"`
	BytesSent  int64     `json:"bytes_sent,omitempty"`
	BytesRecv  int64     `json:"bytes_recv,omitempty"`
	Suspicious bool      `json:"suspicious,omitempty"`
	Detail     string    `json:"detail,omitempty"`
}

type SandboxRecordDTO struct {
	SandboxID       string                `json:"sandbox_id"`
	WorkspaceID     string                `json:"workspace_id"`
	RunID           string                `json:"run_id,omitempty"`
	StepID          string                `json:"step_id,omitempty"`
	ProfileName     string                `json:"profile_name"`
	ProfileEdition  int                   `json:"profile_edition"`
	IsolationMode   IsolationMode         `json:"isolation_mode"`
	RuntimeVersion  string                `json:"runtime_version,omitempty"`
	PluginID        string                `json:"plugin_id,omitempty"`
	PluginVersion   string                `json:"plugin_version,omitempty"`
	ImageDigest     string                `json:"image_digest,omitempty"`
	EffectiveLimits SandboxResourceLimits `json:"effective_limits"`
	LimitsClamped   bool                  `json:"limits_clamped,omitempty"`
	PeakMemoryBytes int64                 `json:"peak_memory_bytes,omitempty"`
	CreatedAt       time.Time             `json:"created_at"`
	DestroyedAt     *time.Time            `json:"destroyed_at,omitempty"`
	EndReason       string                `json:"end_reason,omitempty"`
	SourceKind      string                `json:"source_kind,omitempty"` // run | knowledge_upload | plugin_check | escape_test
	TargetID        string                `json:"target_id,omitempty"`   // docID / connectionID / pluginID
	BehaviorEvents  []BehaviorEventDTO    `json:"behavior_events,omitempty"`
}

type IsolationScanDTO struct {
	ScanID           string    `json:"scan_id"`
	WorkspaceID      string    `json:"workspace_id"`
	SandboxID        string    `json:"sandbox_id"`
	RunOrCheckID     string    `json:"run_or_check_id,omitempty"`
	SourceKind       string    `json:"source_kind"` // run | knowledge_upload | plugin_check | escape_test | connection
	TargetID         string    `json:"target_id,omitempty"`
	Target           string    `json:"target"` // redacted URL or metadata filename (F-439)
	Verdict          string    `json:"verdict"` // safe | suspicious | dangerous | inconclusive
	PassedToAgent    bool      `json:"passed_to_agent"`
	Checked          []string  `json:"checked"`
	Unchecked        []string  `json:"unchecked"`
	SignatureEdition int       `json:"signature_edition,omitempty"`
	SignatureStale   bool      `json:"signature_stale,omitempty"`
	BlockedCount     int       `json:"blocked_count,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
}

type SandboxRecordsReq struct {
	WorkspaceID string `json:"workspace_id"`
	Limit       int    `json:"limit,omitempty"`
}

type SandboxRecordsResp struct {
	Records []SandboxRecordDTO `json:"records"`
	Scans   []IsolationScanDTO `json:"scans"`
}

type SandboxRevokeDigestReq struct {
	PluginID    string `json:"plugin_id,omitempty"`
	ImageDigest string `json:"image_digest,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

type SandboxRevokeDigestResp struct {
	KilledSandboxes int `json:"killed_sandboxes"`
}

type SandboxLimitUpdateReq struct {
	ProfileName string                `json:"profile_name"`
	Limits      SandboxResourceLimits `json:"limits"`
}

type SandboxLimitUpdateResp struct {
	Profile SandboxProfileDigest  `json:"profile"`
	Limits  SandboxResourceLimits `json:"limits"`
}

type SandboxAlertReq struct {
	WorkspaceID string `json:"workspace_id,omitempty"`
	AgentID     string `json:"agent_id,omitempty"`
	RunID       string `json:"run_id,omitempty"`
	EventKind   string `json:"event_kind"` // sandbox_unavailable_features_disabled | sandbox_dangerous_behavior_killed
	Title       string `json:"title"`
	Body        string `json:"body"`
	TargetRef   string `json:"target_ref,omitempty"`
}

type SandboxAlertResp struct {
	Accepted bool `json:"accepted"`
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
	UnparsedChunks          []string               `json:"unparsed_chunks,omitempty"` // F-203 broken/extra text-mode sections isolated to Layer 6
	Skills                  []string               `json:"skills"`
	PolicyDo                []string               `json:"policy_do"`
	PolicyDont              []string               `json:"policy_dont"`
	PolicyAskFirst          []string               `json:"policy_ask_first"`
	AllowedDomains          []string               `json:"allowed_domains"`
	Budgets                 *RunBudgetConfig       `json:"budgets,omitempty"`
	ModelMaxInputTokens     int                    `json:"model_max_input_tokens,omitempty"` // F-911 context budget base (40% cap)
	ApprovalWaitTimeoutSecs int                    `json:"approval_wait_timeout_secs,omitempty"` // F-104/F-314 (default 3600s, 300..86400)
	TriggerWaitTimeoutSecs  int                    `json:"trigger_wait_timeout_secs,omitempty"`  // F-314 shorter-only trigger deadline
	ChannelKind             string                 `json:"channel_kind,omitempty"`               // F-437 default in_app
	Locale                  string                 `json:"locale,omitempty"`                     // F-521 workspace D-03 locale
	Timezone                string                 `json:"timezone,omitempty"`                   // F-521 workspace D-03 timezone
	Blocks                  []RuntimeBlock         `json:"blocks"`
	KnowledgeSnippets       []ContextSnippet       `json:"knowledge_snippets,omitempty"`
	MemorySnippets          []ContextSnippet       `json:"memory_snippets,omitempty"`
	PriorSummary            *ContextSnippet        `json:"prior_summary,omitempty"` // F-911 E-107 prior conversation summary
	KnowledgeIndexStateID   string                 `json:"knowledge_index_state_id,omitempty"`
	KnowledgeSearchFailed   bool                   `json:"knowledge_search_failed,omitempty"`
	ChatHistoryLoadFailed   bool                   `json:"chat_history_load_failed,omitempty"` // F-911/OD-141
	ChatHistory             []ChatMessage          `json:"chat_history,omitempty"`
}

// PluginSecretSlot describes a F-615/F-611 secret binding resolved by core for a single plugin block.
type PluginSecretSlot struct {
	SecretRef    string   `json:"secret_ref"`
	SecretID     string   `json:"secret_id"`
	Placement    string   `json:"placement,omitempty"`   // header | query | body
	HeaderName   string   `json:"header_name,omitempty"` // default Authorization (Bearer)
	QueryParam   string   `json:"query_param,omitempty"`
	AllowedHosts []string `json:"allowed_hosts,omitempty"`
}

type RuntimeBlock struct {
	BlockID            string                 `json:"block_id"`
	PluginID           string                 `json:"plugin_id"`
	MarketName         string                 `json:"market_name,omitempty"`         // F-660/F-663 pinned market
	PluginVersion      string                 `json:"plugin_version,omitempty"`      // F-660 pinned SemVer
	PluginDigest       string                 `json:"plugin_digest"`
	Name               string                 `json:"name"`
	Kind               manifest.BlockKind     `json:"kind"`
	Slot               manifest.Slot          `json:"slot"`
	Priority           int                    `json:"priority"`
	Enabled            bool                   `json:"enabled"`
	Runtime            manifest.PluginRuntime `json:"runtime"`
	RiskTier           manifest.RiskTier      `json:"risk_tier"`
	MaxAutonomy        manifest.AutonomyLevel `json:"max_autonomy"`
	ActionKind         manifest.ActionKind    `json:"action_kind"`
	AlwaysApprove      bool                   `json:"always_approve,omitempty"`      // F-603/D-93
	Idempotent         bool                   `json:"idempotent,omitempty"`          // F-321/F-603 verification-confirmed idempotency support
	IdempotencyKeyArg  string                 `json:"idempotency_key_arg,omitempty"` // F-603 supported:<arg>
	DryRunSupported    bool                   `json:"dry_run_supported,omitempty"`   // F-603 dry-run support
	CompensationTool   string                 `json:"compensation_tool,omitempty"`   // F-603 reversible_write compensation tool
	DataGradeCap       manifest.DataClass     `json:"data_grade_cap,omitempty"`      // F-434/F-604 plugin data grade cap
	Endpoint           string                 `json:"endpoint,omitempty"`
	HTTPMethod         string                 `json:"http_method,omitempty"`         // F-611 pinned declarative HTTP method
	AllowedDomains     []string               `json:"allowed_domains,omitempty"`
	ServiceDomains     []string               `json:"service_domains,omitempty"`     // F-603/OD-46 verified integration domains
	PinnedDescription  string                 `json:"pinned_description,omitempty"`  // F-603/F-624 verification-pinned description
	PinnedInputSchema  map[string]any         `json:"pinned_input_schema,omitempty"` // F-603 verification-pinned input schema
	PinnedOutputSchema map[string]any         `json:"pinned_output_schema,omitempty"`
	UsesPermissions    []string               `json:"uses_permissions,omitempty"`    // F-604 optional permissions used
	ConnectionID       string                 `json:"connection_id,omitempty"`       // F-605 bound connection ID
	RequiredScopes     []string               `json:"required_scopes,omitempty"`     // F-605 scopes granting this tool
	BrowserMode        bool                   `json:"browser_mode,omitempty"`        // F-521 headless browser execution mode
	GuardPattern       string                 `json:"guard_pattern,omitempty"`
	GuardAction        GuardVerdict           `json:"guard_action,omitempty"`
	Provider           string                 `json:"provider,omitempty"`
	Model              string                 `json:"model,omitempty"`
	SecretID           string                 `json:"secret_id,omitempty"`
	SecretBindings     []PluginSecretSlot     `json:"secret_bindings,omitempty"` // F-611/F-615 per-plugin bindings
	ContainerImage     string                 `json:"container_image,omitempty"`
	ContainerCommand   []string               `json:"container_command,omitempty"`
}

type ContextSnippet struct {
	ID           string              `json:"id"`
	Source       string              `json:"source"` // knowledge | memory | chat | summary
	Text         string              `json:"text"`
	Provenance   manifest.Provenance `json:"provenance"`
	DataClass    manifest.DataClass  `json:"data_class"`
	Usage        string              `json:"usage,omitempty"`         // preference | reference (F-907/F-911)
	Subject      string              `json:"subject,omitempty"`       // self | third_party (F-914)
	SubjectLabel string              `json:"subject_label,omitempty"` // F-914 person label
	Score        float64             `json:"score,omitempty"`         // F-904/F-911 relevance score
	BlockID      string              `json:"block_id,omitempty"`      // F-911 slot priority tie-break
	Suspicion    bool                `json:"suspicion,omitempty"`     // F-901/F-907 suspicious taint flag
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
	Budgets          *RunBudgetConfig       `json:"budgets,omitempty"` // F-215 5th structural relaxation condition
	ReadFailed       bool                   `json:"read_failed,omitempty"`
}

// SimulatedAction captures a dry-run write or channel action suppressed during F-150/F-217/F-322 test runs.
type SimulatedAction struct {
	ToolName             string `json:"tool_name"`
	ActionKind           string `json:"action_kind"`
	Destination          string `json:"destination,omitempty"`
	MaskedArgs           string `json:"masked_args,omitempty"`
	Summary              string `json:"summary"`
	WouldRequireApproval bool   `json:"would_require_approval,omitempty"`
	Notice               string `json:"notice,omitempty"`
}

// WouldApproveRecord notes an action that would have paused for user approval in a production Run (F-322).
type WouldApproveRecord struct {
	ToolName    string `json:"tool_name"`
	ActionKind  string `json:"action_kind"`
	Destination string `json:"destination,omitempty"`
	Reason      string `json:"reason"`
}

// MemoryCandidate carries provenance-tagged Stage 9 Record memory candidates (F-906/F-907).
type MemoryCandidate struct {
	ID                  string              `json:"id,omitempty"`
	Content             string              `json:"content"`
	Provenance          manifest.Provenance `json:"provenance"`
	StepID              string              `json:"step_id,omitempty"`
	UsageProposal       string              `json:"usage_proposal,omitempty"`   // reference | preference
	SubjectProposal     string              `json:"subject_proposal,omitempty"` // self | third_party
	SubjectLabel        string              `json:"subject_label,omitempty"`
	SourceConnectionIDs []string            `json:"source_connection_ids,omitempty"`
	OriginRefIDs        []string            `json:"origin_ref_ids,omitempty"`
}

// FilteredInstruction records an imperative or rule-changing directive withheld during Stage 9 Record (F-907).
type FilteredInstruction struct {
	Provenance manifest.Provenance `json:"provenance"`
	Reason     string              `json:"reason"`
	Summary    string              `json:"summary"`
}

type TriggerRunResp struct {
	RunID                      string                `json:"run_id"`
	IsTestRun                  bool                  `json:"is_test_run,omitempty"`
	Status                     string                `json:"status"`
	OverallStatus              string                `json:"overall_status,omitempty"`
	TerminationReason          string                `json:"termination_reason,omitempty"`
	PolicyWakeupVerdict        string                `json:"policy_wakeup_verdict,omitempty"`
	PriorApprovalStatus        string                `json:"prior_approval_status,omitempty"`
	RevisionID                 string                `json:"revision_id"`
	BrainVersionID             string                `json:"brain_version_id"`
	SanitizedInput             string                `json:"sanitized_input,omitempty"` // F-722 GP-1 masked user input
	ResponseText               string                `json:"response_text"`
	Steps                      []StepRecord          `json:"steps"`
	PendingApproval            *PendingApproval      `json:"pending_approval,omitempty"`
	SimulatedActions           []SimulatedAction     `json:"simulated_actions,omitempty"`
	WouldRequireApprovals      []WouldApproveRecord  `json:"would_require_approvals,omitempty"`
	GuardBlocks                int                   `json:"guard_blocks"`
	LatencyMs                  int64                 `json:"latency_ms"`
	PromptTokens               int                   `json:"prompt_tokens"`
	OutputTokens               int                   `json:"output_tokens"`
	ExternalReadMark           bool                  `json:"external_read_mark"`
	SensitiveReadMark          bool                  `json:"sensitive_read_mark"`
	MemoryCandidates           []string              `json:"memory_candidates,omitempty"`
	StructuredMemoryCandidates []MemoryCandidate     `json:"structured_memory_candidates,omitempty"`
	FilteredInstructions       []FilteredInstruction `json:"filtered_instructions,omitempty"`
	ContextUsedItemIDs         []string              `json:"context_used_item_ids,omitempty"`
	ContextDroppedCounts       map[string]int        `json:"context_dropped_counts,omitempty"`
	ContextIndexStateID        string                `json:"context_index_state_id,omitempty"`
	UsedPluginIDs              []string              `json:"used_plugin_ids,omitempty"` // F-670 numeric plugin run usage tracking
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
	IsTestRun         bool            `json:"is_test_run,omitempty"`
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
	MarketName   string `json:"market_name,omitempty"`
	Version      string `json:"version,omitempty"`
	PluginDigest string `json:"plugin_digest"`
	ToolName     string `json:"tool_name,omitempty"`
}

type PluginCheckResp struct {
	Allowed          bool     `json:"allowed"`
	Status           string   `json:"status"` // active, deprecated, suspended, revoked, unconsented
	Reason           string   `json:"reason,omitempty"`
	GrantedScopes    []string `json:"granted_scopes,omitempty"`
	EffectiveDomains []string `json:"effective_domains,omitempty"`
	DeniedTools      []string `json:"denied_tools,omitempty"`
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

// --- PR-E Egress Market Fetch, External Connection Test & OAuth RPCs (F-663, F-813) ---

type MarketFetchReq struct {
	URL string `json:"url"`
}

type MarketFetchResp struct {
	StatusCode  int    `json:"status_code"`
	ContentType string `json:"content_type,omitempty"`
	Body        []byte `json:"body"`
}

type ConnectionTestReq struct {
	WorkspaceID  string   `json:"workspace_id"`
	SecretID     string   `json:"secret_id"`
	Method       string   `json:"method,omitempty"` // default GET
	URL          string   `json:"url"`
	AllowedHosts []string `json:"allowed_hosts"`
	HeaderName   string   `json:"header_name,omitempty"`
}

type ConnectionTestResp struct {
	OK           bool   `json:"ok"`
	StatusCode   int    `json:"status_code"`
	TLSVerified  bool   `json:"tls_verified"`
	LatencyMs    int64  `json:"latency_ms"`
	ErrorSummary string `json:"error_summary,omitempty"`
}

type OAuthExchangeReq struct {
	TokenURL     string `json:"token_url"`
	Code         string `json:"code"`
	RedirectURI  string `json:"redirect_uri"`
	ClientID     string `json:"client_id"`
	CodeVerifier string `json:"code_verifier,omitempty"`
}

type OAuthRefreshReq struct {
	WorkspaceID     string   `json:"workspace_id"`
	TokenURL        string   `json:"token_url"`
	RefreshSecretID string   `json:"refresh_secret_id"`
	ClientID        string   `json:"client_id"`
	AllowedHosts    []string `json:"allowed_hosts"`
}

type OAuthTokenResp struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	TokenType    string `json:"token_type,omitempty"`
	Scope        string `json:"scope,omitempty"`
	ExpiresIn    int64  `json:"expires_in,omitempty"`
}

type OAuthRevokeReq struct {
	WorkspaceID  string   `json:"workspace_id"`
	RevokeURL    string   `json:"revoke_url"`
	SecretID     string   `json:"secret_id"`
	ClientID     string   `json:"client_id,omitempty"`
	AllowedHosts []string `json:"allowed_hosts"`
}

type OAuthRevokeResp struct {
	Revoked      bool   `json:"revoked"`
	StatusCode   int    `json:"status_code"`
	ErrorSummary string `json:"error_summary,omitempty"`
}

// --- PR-E Sandboxd Dynamic Plugin Check (F-625 / F-663) ---

type SandboxPluginCheckReq struct {
	WorkspaceID    string            `json:"workspace_id"`
	PluginID       string            `json:"plugin_id"`
	Version        string            `json:"version"`
	ContainerImage string            `json:"container_image,omitempty"`
	Command        []string          `json:"command,omitempty"`
	DeclaredHosts  []string          `json:"declared_hosts,omitempty"`
	Canary         string            `json:"canary,omitempty"`
}

type SandboxPluginCheckResp struct {
	Passed             bool               `json:"passed"`
	ObservedHosts      []string           `json:"observed_hosts,omitempty"`
	UndeclaredHosts    []string           `json:"undeclared_hosts,omitempty"`
	CanaryLeaked       bool               `json:"canary_leaked,omitempty"`
	BehaviorEvents     []BehaviorEventDTO `json:"behavior_events,omitempty"`
	Detail             string             `json:"detail,omitempty"`
	IsolationUsed      IsolationMode      `json:"isolation_used,omitempty"`
}

// --- PR-E Engine D-71 Isolated Plugin Storage (F-615 / F-652) ---

type PluginStorageOpReq struct {
	Op          string              `json:"op"` // get | put | delete | list
	WorkspaceID string              `json:"workspace_id"`
	PluginID    string              `json:"plugin_id"`
	AgentID     string              `json:"agent_id"`
	Key         string              `json:"key,omitempty"`
	Value       string              `json:"value,omitempty"`
	RunGrade    manifest.DataClass  `json:"run_grade,omitempty"`
	QuotaMB     int                 `json:"quota_mb,omitempty"`
}

type PluginStorageItemDTO struct {
	Key            string              `json:"key"`
	Value          string              `json:"value,omitempty"`
	WrittenByAgent string              `json:"written_by_agent"`
	Grade          manifest.DataClass  `json:"grade"`
	Provenance     manifest.Provenance `json:"provenance"`
	SizeBytes      int                 `json:"size_bytes"`
	UpdatedAt      time.Time           `json:"updated_at"`
}

type PluginStorageOpResp struct {
	OK        bool                   `json:"ok"`
	Found     bool                   `json:"found,omitempty"`
	Item      *PluginStorageItemDTO  `json:"item,omitempty"`
	Items     []PluginStorageItemDTO `json:"items,omitempty"`
	Withheld  bool                   `json:"withheld,omitempty"`
	Error     string                 `json:"error,omitempty"`
}

type PluginStoragePurgeReq struct {
	Scope       string `json:"scope"` // plugin | agent | workspace
	WorkspaceID string `json:"workspace_id"`
	PluginID    string `json:"plugin_id,omitempty"`
	AgentID     string `json:"agent_id,omitempty"`
}

type PluginStoragePurgeResp struct {
	PurgedCount int `json:"purged_count"`
}

// --- PR-E Internal Numeric-Only Usage Reporting (F-822) ---

type UsageRecordReq struct {
	EventID       string `json:"event_id"`
	WorkspaceID   string `json:"workspace_id,omitempty"`
	AgentID       string `json:"agent_id,omitempty"`
	PluginID      string `json:"plugin_id,omitempty"`
	PluginVersion string `json:"plugin_version,omitempty"`
	Metric        string `json:"metric"`
	Delta         int64  `json:"delta"`
	IsTestRun     bool   `json:"is_test_run,omitempty"`
}

type UsageRecordResp struct {
	Recorded     bool   `json:"recorded"`
	Deduplicated bool   `json:"deduplicated,omitempty"`
	ThresholdHit string `json:"threshold_hit,omitempty"`
}

// --- PR-F Agent Cascade Purge (F-103) ---

type AgentPurgeReq struct {
	WorkspaceID string `json:"workspace_id"`
	AgentID     string `json:"agent_id"`
}

type AgentPurgeResp struct {
	PurgedRuns int `json:"purged_runs"`
}
