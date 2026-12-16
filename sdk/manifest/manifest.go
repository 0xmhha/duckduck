// SPDX-License-Identifier: Apache-2.0

// Package manifest defines the Apache-2.0 DuckDuck Plugin Manifest v1 model,
// Kind-Slot compatibility rules (F-120), OD-94 guard network isolation,
// marketplace catalog/revocation types, and Ed25519 signature verification.
package manifest

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// BlockKind identifies the closed set of composable plugin block kinds (OD-11).
type BlockKind string

const (
	BlockKindTrigger   BlockKind = "trigger"
	BlockKindKnowledge BlockKind = "knowledge"
	BlockKindModel     BlockKind = "model"
	BlockKindTool      BlockKind = "tool"
	BlockKindGuard     BlockKind = "guard"
	BlockKindChannel   BlockKind = "channel"
)

// Valid reports whether k is one of the 6 closed BlockKind values.
func (k BlockKind) Valid() bool {
	switch k {
	case BlockKindTrigger, BlockKindKnowledge, BlockKindModel,
		BlockKindTool, BlockKindGuard, BlockKindChannel:
		return true
	default:
		return false
	}
}

// Slot identifies one of the 9 agent execution flow stages (OD-01, F-120).
type Slot string

const (
	SlotTrigger     Slot = "trigger"
	SlotIntakeGuard Slot = "intake_guard"
	SlotContext     Slot = "context"
	SlotThink       Slot = "think"
	SlotActionGuard Slot = "action_guard"
	SlotAct         Slot = "act"
	SlotResult      Slot = "result"
	SlotRespond     Slot = "respond"
	SlotRecord      Slot = "record" // Platform-only per OD-36.
)

// Valid reports whether s is a defined Flow Slot.
func (s Slot) Valid() bool {
	switch s {
	case SlotTrigger, SlotIntakeGuard, SlotContext, SlotThink,
		SlotActionGuard, SlotAct, SlotResult, SlotRespond, SlotRecord:
		return true
	default:
		return false
	}
}

// IsPlatformOnly reports whether s is reserved exclusively for platform internals (OD-36).
func (s Slot) IsPlatformOnly() bool {
	return s == SlotRecord
}

// SlotMode defines how multiple blocks attached to the same slot execute (OD-12).
type SlotMode string

const (
	SlotModeWaterfall SlotMode = "waterfall"
	SlotModeSeries    SlotMode = "series"
	SlotModeBail      SlotMode = "bail"
	SlotModeMerge     SlotMode = "merge"
	SlotModeExclusive SlotMode = "exclusive"
)

// Valid reports whether m is a recognized SlotMode.
func (m SlotMode) Valid() bool {
	switch m {
	case SlotModeWaterfall, SlotModeSeries, SlotModeBail, SlotModeMerge, SlotModeExclusive:
		return true
	default:
		return false
	}
}

// RiskTier classifies the operational impact of an Action/Tool (OD-08, F-603).
type RiskTier string

const (
	RiskTierRead              RiskTier = "read"
	RiskTierReversibleWrite   RiskTier = "reversible_write"
	RiskTierIrreversibleWrite RiskTier = "irreversible_write"
)

// Valid reports whether r is a valid RiskTier.
func (r RiskTier) Valid() bool {
	switch r {
	case RiskTierRead, RiskTierReversibleWrite, RiskTierIrreversibleWrite:
		return true
	default:
		return false
	}
}

// AutonomyLevel defines how far an agent may act without interactive approval (OD-07).
type AutonomyLevel string

const (
	AutonomyL0 AutonomyLevel = "L0"
	AutonomyL1 AutonomyLevel = "L1"
	AutonomyL2 AutonomyLevel = "L2"
	AutonomyL3 AutonomyLevel = "L3"
)

// Valid reports whether l is a valid AutonomyLevel.
func (l AutonomyLevel) Valid() bool {
	switch l {
	case AutonomyL0, AutonomyL1, AutonomyL2, AutonomyL3:
		return true
	default:
		return false
	}
}

// DataClass classifies data sensitivity from public (D-C0) to secret (D-C4).
type DataClass string

const (
	DataClassC0 DataClass = "D-C0"
	DataClassC1 DataClass = "D-C1"
	DataClassC2 DataClass = "D-C2"
	DataClassC3 DataClass = "D-C3"
	DataClassC4 DataClass = "D-C4"
)

// Valid reports whether d is a valid DataClass.
func (d DataClass) Valid() bool {
	switch d {
	case DataClassC0, DataClassC1, DataClassC2, DataClassC3, DataClassC4:
		return true
	default:
		return false
	}
}

// Provenance identifies the trust origin of data (OD-09, OD-68).
type Provenance string

const (
	ProvenanceOwner    Provenance = "owner"
	ProvenancePlatform Provenance = "platform"
	ProvenanceExternal Provenance = "external"
	ProvenanceModel    Provenance = "model"
)

// Valid reports whether p is a valid Provenance label.
func (p Provenance) Valid() bool {
	switch p {
	case ProvenanceOwner, ProvenancePlatform, ProvenanceExternal, ProvenanceModel:
		return true
	default:
		return false
	}
}

// PluginRuntime identifies how plugin artifacts execute (OD-13).
type PluginRuntime string

const (
	RuntimeDeclarative PluginRuntime = "declarative"
	RuntimeContainer   PluginRuntime = "container"
	RuntimeRemoteMCP   PluginRuntime = "remote_mcp"
	RuntimeWASM        PluginRuntime = "wasm"
)

// Valid reports whether r is a supported PluginRuntime value.
func (r PluginRuntime) Valid() bool {
	switch r {
	case RuntimeDeclarative, RuntimeContainer, RuntimeRemoteMCP, RuntimeWASM:
		return true
	default:
		return false
	}
}

// ActionKind identifies always-approve action marks per F-311 / D-93.
type ActionKind string

const (
	ActionKindNone                     ActionKind = "none"
	ActionKindMoneyOut                 ActionKind = "money_out"
	ActionKindPermanentDelete          ActionKind = "permanent_delete"
	ActionKindPermissionOrSecretChange ActionKind = "permission_or_secret_change"
	ActionKindPluginInstall            ActionKind = "plugin_install"
	ActionKindExternalSend             ActionKind = "external_send"
	ActionKindUnknownWrite             ActionKind = "unknown_write"
)

// Valid reports whether a is a recognized F-311 ActionKind.
func (a ActionKind) Valid() bool {
	switch a {
	case ActionKindNone, ActionKindMoneyOut, ActionKindPermanentDelete,
		ActionKindPermissionOrSecretChange, ActionKindPluginInstall,
		ActionKindExternalSend, ActionKindUnknownWrite:
		return true
	default:
		return false
	}
}

// RevocationStatus identifies the publication or revocation status of a plugin version (F-661).
type RevocationStatus string

const (
	StatusPublished  RevocationStatus = "published"
	StatusDeprecated RevocationStatus = "deprecated"
	StatusSuspended  RevocationStatus = "suspended"
	StatusRevoked    RevocationStatus = "revoked"
)

// Valid reports whether s is a valid RevocationStatus.
func (s RevocationStatus) Valid() bool {
	switch s {
	case StatusPublished, StatusDeprecated, StatusSuspended, StatusRevoked:
		return true
	default:
		return false
	}
}

// RevocationReasonCategory classifies why a plugin version or digest was revoked (OD-147).
type RevocationReasonCategory string

const (
	ReasonSecurity      RevocationReasonCategory = "security"
	ReasonRights        RevocationReasonCategory = "rights"
	ReasonNotWorking    RevocationReasonCategory = "not_working"
	ReasonAuthorRequest RevocationReasonCategory = "author_request"
)

// Valid reports whether c is a valid RevocationReasonCategory.
func (c RevocationReasonCategory) Valid() bool {
	switch c {
	case ReasonSecurity, ReasonRights, ReasonNotWorking, ReasonAuthorRequest:
		return true
	default:
		return false
	}
}

// Manifest is the DuckDuck Plugin Manifest v1 document (F-601..F-605).
// Note: Signature and DigestSHA256 are carried on signed catalog/package envelopes and
// are rejected when present inside raw submitted manifest JSON (F-601 MUST NOT 1).
type Manifest struct {
	ManifestVersion  string             `json:"manifest_version,omitempty"`
	ID               string             `json:"id"`
	Name             string             `json:"name"`
	Version          string             `json:"version"`
	Publisher        string             `json:"publisher"`
	Description      string             `json:"description"`
	Summary          string             `json:"summary,omitempty"`
	License          string             `json:"license,omitempty"`
	Source           string             `json:"source,omitempty"`
	Market           string             `json:"market,omitempty"`
	Icon             string             `json:"icon,omitempty"`
	Changelog        string             `json:"changelog,omitempty"`
	DataHandling     string             `json:"data_handling,omitempty"`
	PrivacyPolicyURL string             `json:"privacy_policy_url,omitempty"`
	Categories       []string           `json:"categories,omitempty"`
	Keywords         []string           `json:"keywords,omitempty"`
	Examples         []ExampleSpec      `json:"examples,omitempty"`
	Compatibility    *CompatibilitySpec `json:"compatibility,omitempty"`
	Artifact         *ArtifactSpec      `json:"artifact,omitempty"`
	MCP              *MCPSpec           `json:"mcp,omitempty"`
	Operator         *OperatorSpec      `json:"operator,omitempty"`
	Content          []ContentFileSpec  `json:"content,omitempty"`
	Dependencies     []DependencySpec   `json:"dependencies,omitempty"`
	Connections      []ConnectionSpec   `json:"connections,omitempty"`
	Skills           []any              `json:"skills,omitempty"`
	Policies         []any              `json:"policies,omitempty"`
	Runtime          PluginRuntime      `json:"runtime"`
	Blocks           []BlockSpec        `json:"blocks"`
	Permissions      Permissions        `json:"permissions"`
	Signature        string             `json:"signature,omitempty"`
	DigestSHA256     string             `json:"digest_sha256,omitempty"`
}

// ExampleSpec documents a usage example for a plugin (F-601).
type ExampleSpec struct {
	Input          string   `json:"input"`
	ExpectedResult string   `json:"expected_result"`
	Permissions    []string `json:"permissions,omitempty"`
}

// CompatibilitySpec declares platform and MCP protocol compatibility bounds (F-601, F-650).
type CompatibilitySpec struct {
	Platform    string `json:"platform,omitempty"`
	MCPProtocol string `json:"mcp_protocol,omitempty"`
}

// ArtifactSpec pins container image digest and supported CPU architectures (F-601, F-612).
type ArtifactSpec struct {
	Image        string   `json:"image"`
	DigestSHA256 string   `json:"digest_sha256,omitempty"`
	Arch         []string `json:"arch,omitempty"`
}

// MCPSpec describes MCP protocol metadata for container/remote_mcp plugins (F-601).
type MCPSpec struct {
	Transport string `json:"transport,omitempty"` // stdio | http
	Endpoint  string `json:"endpoint,omitempty"`
}

// OperatorSpec identifies the external operator for remote_mcp plugins (F-601, F-604).
type OperatorSpec struct {
	Name   string `json:"name"`
	Region string `json:"region"`
}

// ContentFileSpec declares an embedded text/config file inside a plugin package (F-601, F-611).
type ContentFileSpec struct {
	Path         string `json:"path"`
	DigestSHA256 string `json:"digest_sha256"`
	Content      string `json:"content,omitempty"`
}

// DependencySpec declares another plugin required by this plugin (F-650: never auto-installed).
type DependencySpec struct {
	PluginID string `json:"plugin_id"`
	Version  string `json:"version,omitempty"`
	Optional bool   `json:"optional,omitempty"`
}

// ConnectionMethod identifies how a plugin connects to an external service (F-605, OD-112).
type ConnectionMethod string

const (
	ConnectionMethodDelegatedAuth  ConnectionMethod = "delegated_auth"
	ConnectionMethodAPIKey         ConnectionMethod = "api_key"
	ConnectionMethodBrowserSession ConnectionMethod = "browser_session"
)

// Valid reports whether m is a recognized ConnectionMethod.
func (m ConnectionMethod) Valid() bool {
	switch m {
	case ConnectionMethodDelegatedAuth, ConnectionMethodAPIKey, ConnectionMethodBrowserSession:
		return true
	default:
		return false
	}
}

// ConnectionScopeSpec defines a selectable permission scope on an external service connection (F-605).
type ConnectionScopeSpec struct {
	ScopeID     string   `json:"scope_id"`
	Label       string   `json:"label"`
	Description string   `json:"description,omitempty"`
	Tools       []string `json:"tools,omitempty"`
	OAuthScopes []string `json:"oauth_scopes,omitempty"`
	ReadOnly    bool     `json:"read_only,omitempty"`
}

// ConnectionSpec declares an external service account requirement & scope structure (F-605).
type ConnectionSpec struct {
	ConnectionID    string                `json:"connection_id"`
	ServiceName     string                `json:"service_name"`
	ServiceCategory string                `json:"service_category"` // shopping | reservation | messenger | public_service | mail | calendar | other
	Domains         []string              `json:"domains"`
	Method          ConnectionMethod      `json:"method"`
	SecretRef       string                `json:"secret_ref"`
	Scopes          []ConnectionScopeSpec `json:"scopes"`
	UserInputSteps  []string              `json:"user_input_steps,omitempty"`
}

// ConfigFieldSpec defines a typed configurable parameter on a block (F-123).
type ConfigFieldSpec struct {
	Key      string   `json:"key"`
	Label    string   `json:"label"`
	Kind     string   `json:"kind"` // normal | free_text | connection | sensitive
	Required bool     `json:"required,omitempty"`
	Min      *float64 `json:"min,omitempty"`
	Max      *float64 `json:"max,omitempty"`
	Options  []string `json:"options,omitempty"`
	Default  any      `json:"default,omitempty"`
}

// SlotRule defines a single row in the versioned F-120 Slot-Kind compatibility table (D-33).
type SlotRule struct {
	Slot                 Slot        `json:"slot"`
	DisplayNameKo        string      `json:"display_name_ko"`
	AllowedKinds         []BlockKind `json:"allowed_kinds"`
	SlotMode             string      `json:"slot_mode"` // simple | advanced | platform_only
	PriorityMeaningKo    string      `json:"priority_meaning_ko"`
	PlatformGuardOrderKo string      `json:"platform_guard_order_ko,omitempty"`
	PlatformOnly         bool        `json:"platform_only,omitempty"`
}

// SlotTableEdition captures a versioned F-120 Slot-Kind pairing table (E-39 / D-33).
type SlotTableEdition struct {
	Edition int        `json:"edition"`
	Slots   []SlotRule `json:"slots"`
}

// DefaultSlotTableEdition returns the canonical M0 v1 F-120 Slot-Kind pairing table.
func DefaultSlotTableEdition() SlotTableEdition {
	return SlotTableEdition{
		Edition: 1,
		Slots: []SlotRule{
			{Slot: SlotTrigger, DisplayNameKo: "언제 시작할지", AllowedKinds: []BlockKind{BlockKindTrigger}, SlotMode: "simple", PriorityMeaningKo: "여러 시작 조건이 동시에 도착했을 때 접수 순서"},
			{Slot: SlotIntakeGuard, DisplayNameKo: "입력 검사", AllowedKinds: []BlockKind{BlockKindGuard}, SlotMode: "advanced", PriorityMeaningKo: "실행 순서 (플랫폼 기본 가드 GP-1 뒤)", PlatformGuardOrderKo: "GP-1 뒤"},
			{Slot: SlotContext, DisplayNameKo: "참고할 것", AllowedKinds: []BlockKind{BlockKindKnowledge}, SlotMode: "simple", PriorityMeaningKo: "같은 예산 안에서 먼저 챙길 자료 순서"},
			{Slot: SlotThink, DisplayNameKo: "생각하기", AllowedKinds: []BlockKind{BlockKindModel}, SlotMode: "simple", PriorityMeaningKo: "앞 모델이 장애일 때 대신 쓸 대체 순서"},
			{Slot: SlotActionGuard, DisplayNameKo: "행동 검사", AllowedKinds: []BlockKind{BlockKindGuard}, SlotMode: "advanced", PriorityMeaningKo: "실행 순서 (플랫폼 기본 가드 GP-4 앞)", PlatformGuardOrderKo: "GP-4 앞"},
			{Slot: SlotAct, DisplayNameKo: "할 일 (도구)", AllowedKinds: []BlockKind{BlockKindTool}, SlotMode: "simple", PriorityMeaningKo: "같은 기능을 가진 도구 중 우선 선택 순서"},
			{Slot: SlotResult, DisplayNameKo: "결과 검사", AllowedKinds: []BlockKind{BlockKindGuard}, SlotMode: "advanced", PriorityMeaningKo: "실행 순서 (플랫폼 기본 가드 GP-6 뒤)", PlatformGuardOrderKo: "GP-6 뒤"},
			{Slot: SlotRespond, DisplayNameKo: "알려주기", AllowedKinds: []BlockKind{BlockKindChannel, BlockKindGuard}, SlotMode: "simple", PriorityMeaningKo: "응답 전달 채널 우선순위 (검사 블록은 GP-7 앞)", PlatformGuardOrderKo: "GP-7 앞"},
			{Slot: SlotRecord, DisplayNameKo: "기록", AllowedKinds: []BlockKind{}, SlotMode: "platform_only", PriorityMeaningKo: "플랫폼 고정 단계 (블록을 꽂을 수 없음)", PlatformOnly: true},
		},
	}
}

// BlockSpec describes a single composable Lego block provided by a plugin (F-602, F-603).
type BlockSpec struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	Kind             BlockKind         `json:"kind"`
	Slot             Slot              `json:"slot"`
	Description      string            `json:"description"`
	RiskTier         RiskTier          `json:"risk_tier,omitempty"`
	MaxAutonomyLevel AutonomyLevel     `json:"max_autonomy_level,omitempty"`
	ActionKind       ActionKind        `json:"action_kind,omitempty"`
	ActionCategories []ActionKind      `json:"action_categories,omitempty"`
	HTTPEndpoint     string            `json:"http_endpoint,omitempty"`
	HTTPMethod       string            `json:"http_method,omitempty"`
	MCPCommand       []string          `json:"mcp_command,omitempty"`
	Provides         []string          `json:"provides,omitempty"`
	Uses             []string          `json:"uses,omitempty"` // optional permission IDs required by this block/tool (F-604)
	ConnectionID     string            `json:"connection_id,omitempty"`
	IdempotencyKey   string            `json:"idempotency_key,omitempty"` // supported:<arg> | unsupported | not_needed
	DryRun           string            `json:"dry_run,omitempty"`         // supported | unsupported
	Compensation     string            `json:"compensation,omitempty"`    // <same_plugin_tool_id> | none
	Relay            string            `json:"relay,omitempty"`           // end_to_end | server_readable | none
	ServiceDomains   []string          `json:"service_domains,omitempty"`
	ConfigSchema     []ConfigFieldSpec `json:"config_schema,omitempty"`
	InputSchema      map[string]any    `json:"input_schema,omitempty"`
	OutputSchema     map[string]any    `json:"output_schema,omitempty"`
}

// NetworkPermission describes a structured network destination with reason & optionality (F-604).
type NetworkPermission struct {
	ID       string `json:"id,omitempty"`
	Host     string `json:"host"`
	Port     int    `json:"port,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Optional bool   `json:"optional,omitempty"`
}

// SecretPermission describes a structured secret reference with host binding & placement (F-604, F-615).
type SecretPermission struct {
	ID          string   `json:"id"`
	Name        string   `json:"name,omitempty"`
	Purpose     string   `json:"purpose,omitempty"`
	Scope       string   `json:"scope,omitempty"`
	TargetHosts []string `json:"target_hosts,omitempty"`
	Placement   string   `json:"placement,omitempty"` // header | query | body
	HeaderName  string   `json:"header_name,omitempty"`
	QueryParam  string   `json:"query_param,omitempty"`
	Optional    bool     `json:"optional,omitempty"`
}

// Permissions declares the least-privilege permission boundary of a plugin (F-604, SR-34).
type Permissions struct {
	NetworkDestinations []string            `json:"network_destinations,omitempty"`
	NetworkRules        []NetworkPermission `json:"network_rules,omitempty"`
	DataClasses         []DataClass         `json:"data_classes,omitempty"`
	DataReason          string              `json:"data_reason,omitempty"`
	Secrets             []string            `json:"secrets,omitempty"`
	SecretRules         []SecretPermission  `json:"secret_rules,omitempty"`
	OptionalIDs         []string            `json:"optional_ids,omitempty"`
	StorageMB           int                 `json:"storage_mb,omitempty"`
	MemoryMB            int                 `json:"memory_mb,omitempty"`
	TimeoutSec          int                 `json:"timeout_sec,omitempty"`
}

// SignedCatalog represents a signed official or custom marketplace catalog (F-663).
type SignedCatalog struct {
	CatalogVersion int64           `json:"catalog_version"`
	Market         string          `json:"market"`
	KeyID          string          `json:"key_id"`
	GeneratedAt    time.Time       `json:"generated_at"`
	ExpiresAt      time.Time       `json:"expires_at"`
	Entries        []CatalogEntry  `json:"entries"`
	Revocations    *RevocationList `json:"revocations,omitempty"`
	Signature      string          `json:"signature"`
}

// CatalogEntry describes a single published plugin version inside a SignedCatalog.
type CatalogEntry struct {
	ID                 string           `json:"id"`
	Version            string           `json:"version"`
	Status             RevocationStatus `json:"status"`
	DigestSHA256       string           `json:"digest_sha256"`
	ReportDigestSHA256 string           `json:"report_digest_sha256,omitempty"`
	DownloadURL        string           `json:"download_url,omitempty"`
}

// RevocationEntry revokes a plugin by version and/or package SHA-256 digest (F-661, OD-140, OD-147).
type RevocationEntry struct {
	ID             string                   `json:"id,omitempty"`
	Version        string                   `json:"version,omitempty"`
	DigestSHA256   string                   `json:"digest_sha256,omitempty"`
	Status         RevocationStatus         `json:"status"`
	ReasonCategory RevocationReasonCategory `json:"reason_category,omitempty"`
	RevokedAt      time.Time                `json:"revoked_at"`
}

// RevocationList is a signed list of deprecated, suspended, or revoked plugins/digests (F-661, F-663).
type RevocationList struct {
	ListVersion int64             `json:"list_version"`
	Market      string            `json:"market"`
	KeyID       string            `json:"key_id"`
	GeneratedAt time.Time         `json:"generated_at"`
	ExpiresAt   time.Time         `json:"expires_at"`
	Entries     []RevocationEntry `json:"entries"`
	Signature   string            `json:"signature"`
}

// Sentinel validation and verification errors.
var (
	ErrNilManifest           = errors.New("manifest is nil")
	ErrInvalidID             = errors.New("invalid plugin id")
	ErrInvalidVersion        = errors.New("invalid semver version")
	ErrInvalidRuntime        = errors.New("invalid plugin runtime")
	ErrInvalidBlock          = errors.New("invalid block declaration")
	ErrPlatformOnlySlot      = errors.New("slot is platform-only and cannot accept plugin blocks (OD-36)")
	ErrKindSlotMismatch      = errors.New("block kind is not permitted in declared slot (F-120)")
	ErrGuardNetworkForbidden = errors.New("guard blocks must not declare network destinations or remote_mcp runtime (OD-94)")
	ErrInvalidDestination    = errors.New("invalid network destination")
	ErrWildcardDestination   = errors.New("wildcard network destination is not allowed")
	ErrForbiddenDataClass    = errors.New("data class is invalid or forbidden in permissions.data_classes")
	ErrInvalidResourceLimit  = errors.New("invalid permission resource limit")
	ErrInvalidDigest         = errors.New("invalid sha256 digest format")
	ErrInvalidSignature      = errors.New("invalid ed25519 signature encoding")
	ErrSignatureMismatch     = errors.New("ed25519 signature verification failed")
	ErrCatalogRollback       = errors.New("catalog or revocation version rollback detected")
	ErrCatalogExpired        = errors.New("catalog or revocation list has expired")
)

var (
	pluginIDPattern   = regexp.MustCompile(`^[a-z0-9]+(\.[a-z0-9-]+)+/[a-z0-9][a-z0-9._-]{0,63}$`)
	blockIDPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	semverPattern     = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-((?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$`)
	dnsHostPattern    = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)
	secretRefPattern  = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9._-]{0,63}$`)
	digestSHA256Regex = regexp.MustCompile(`^(sha256:)?[0-9a-f]{64}$`)
)

const (
	maxStorageMB  = 1024
	maxMemoryMB   = 4096
	maxTimeoutSec = 300
)

// kindSlotTable encodes F-120 Kind-Slot Table v1 (9 valid pairs out of 54).
var kindSlotTable = map[BlockKind][]Slot{
	BlockKindTrigger:   {SlotTrigger},
	BlockKindKnowledge: {SlotContext},
	BlockKindModel:     {SlotThink},
	BlockKindTool:      {SlotAct},
	BlockKindChannel:   {SlotRespond},
	BlockKindGuard:     {SlotIntakeGuard, SlotActionGuard, SlotResult, SlotRespond},
}

// AllowedSlotsForKind returns a copy of the Flow slots permitted for kind per F-120.
func AllowedSlotsForKind(kind BlockKind) []Slot {
	slots := kindSlotTable[kind]
	if len(slots) == 0 {
		return nil
	}
	out := make([]Slot, len(slots))
	copy(out, slots)
	return out
}

// IsKindAllowedInSlot reports whether a block of kind may attach to slot per F-120.
func IsKindAllowedInSlot(kind BlockKind, slot Slot) bool {
	if slot.IsPlatformOnly() {
		return false
	}
	for _, allowed := range kindSlotTable[kind] {
		if allowed == slot {
			return true
		}
	}
	return false
}

// SlotModeFor returns the execution SlotMode for a valid (slot, kind) pair per F-120 / OD-12.
func SlotModeFor(slot Slot, kind BlockKind) (SlotMode, bool) {
	if !IsKindAllowedInSlot(kind, slot) {
		return "", false
	}
	switch slot {
	case SlotTrigger:
		return SlotModeSeries, true
	case SlotIntakeGuard:
		return SlotModeWaterfall, true
	case SlotContext:
		return SlotModeMerge, true
	case SlotThink:
		return SlotModeExclusive, true
	case SlotActionGuard:
		return SlotModeMerge, true
	case SlotAct:
		return SlotModeSeries, true
	case SlotResult:
		return SlotModeWaterfall, true
	case SlotRespond:
		if kind == BlockKindGuard {
			return SlotModeMerge, true
		}
		return SlotModeExclusive, true
	default:
		return "", false
	}
}

// ValidateManifest validates a DuckDuck Plugin Manifest v1.
// If m.Market is set to a non-official marketplace slug, custom-market restrictions
// (such as forbidding wildcard domains per OD-57/OD-132) are automatically enforced.
func ValidateManifest(m *Manifest) error {
	if m == nil {
		return ErrNilManifest
	}
	customMarket := m.Market != "" && m.Market != "official"
	return ValidateManifestForMarket(m, customMarket)
}

// ValidateManifestForMarket validates a manifest with explicit official vs custom market rules.
func ValidateManifestForMarket(m *Manifest, customMarket bool) error {
	if m == nil {
		return ErrNilManifest
	}
	if len(m.ID) > 128 || !pluginIDPattern.MatchString(m.ID) {
		return fmt.Errorf("%w: %q must match <reverse-domain>/<slug>", ErrInvalidID, m.ID)
	}
	if strings.TrimSpace(m.Name) == "" || len(m.Name) > 100 {
		return fmt.Errorf("%w: name must be 1..100 characters", ErrInvalidBlock)
	}
	if strings.TrimSpace(m.Publisher) == "" || len(m.Publisher) > 128 {
		return fmt.Errorf("%w: publisher must be 1..128 characters", ErrInvalidBlock)
	}
	if strings.TrimSpace(m.Description) == "" || len(m.Description) > 4000 {
		return fmt.Errorf("%w: description must be 1..4000 characters", ErrInvalidBlock)
	}
	if len(m.Version) > 64 || !semverPattern.MatchString(m.Version) {
		return fmt.Errorf("%w: %q is not valid SemVer 2.0.0", ErrInvalidVersion, m.Version)
	}
	if !m.Runtime.Valid() {
		return fmt.Errorf("%w: %q", ErrInvalidRuntime, m.Runtime)
	}
	if len(m.Blocks) == 0 {
		return fmt.Errorf("%w: manifest must declare at least one block", ErrInvalidBlock)
	}

	seenBlockIDs := make(map[string]struct{}, len(m.Blocks))
	hasGuardBlock := false

	for i, b := range m.Blocks {
		if !blockIDPattern.MatchString(b.ID) {
			return fmt.Errorf("%w: blocks[%d].id %q is invalid", ErrInvalidBlock, i, b.ID)
		}
		if _, dup := seenBlockIDs[b.ID]; dup {
			return fmt.Errorf("%w: duplicate block id %q", ErrInvalidBlock, b.ID)
		}
		seenBlockIDs[b.ID] = struct{}{}

		if strings.TrimSpace(b.Name) == "" || len(b.Name) > 100 {
			return fmt.Errorf("%w: blocks[%d].name is required", ErrInvalidBlock, i)
		}
		if strings.TrimSpace(b.Description) == "" || len(b.Description) > 2000 {
			return fmt.Errorf("%w: blocks[%d].description is required", ErrInvalidBlock, i)
		}
		if !b.Kind.Valid() {
			return fmt.Errorf("%w: blocks[%d].kind %q is unknown", ErrInvalidBlock, i, b.Kind)
		}
		if !b.Slot.Valid() {
			return fmt.Errorf("%w: blocks[%d].slot %q is unknown", ErrInvalidBlock, i, b.Slot)
		}
		if b.Slot.IsPlatformOnly() {
			return fmt.Errorf("%w: blocks[%d].slot=%q", ErrPlatformOnlySlot, i, b.Slot)
		}
		if !IsKindAllowedInSlot(b.Kind, b.Slot) {
			return fmt.Errorf("%w: kind=%q cannot attach to slot=%q", ErrKindSlotMismatch, b.Kind, b.Slot)
		}

		if b.Kind == BlockKindGuard {
			hasGuardBlock = true
			if b.HTTPEndpoint != "" || len(b.ServiceDomains) > 0 {
				return fmt.Errorf("%w: guard block %q cannot declare endpoints or service domains", ErrGuardNetworkForbidden, b.ID)
			}
		}

		if b.RiskTier != "" && !b.RiskTier.Valid() {
			return fmt.Errorf("%w: blocks[%d].risk_tier %q is invalid", ErrInvalidBlock, i, b.RiskTier)
		}
		if b.Kind == BlockKindTool && b.RiskTier == "" {
			return fmt.Errorf("%w: tool block %q must declare risk_tier", ErrInvalidBlock, b.ID)
		}
		if b.MaxAutonomyLevel != "" && !b.MaxAutonomyLevel.Valid() {
			return fmt.Errorf("%w: blocks[%d].max_autonomy_level %q is invalid", ErrInvalidBlock, i, b.MaxAutonomyLevel)
		}
		if b.ActionKind != "" && !b.ActionKind.Valid() {
			return fmt.Errorf("%w: blocks[%d].action_kind %q is invalid", ErrInvalidBlock, i, b.ActionKind)
		}
		if b.HTTPEndpoint != "" {
			if err := validateHTTPEndpoint(b.HTTPEndpoint); err != nil {
				return fmt.Errorf("%w: blocks[%d].http_endpoint: %v", ErrInvalidBlock, i, err)
			}
		}
		if len(b.MCPCommand) > 0 {
			for j, arg := range b.MCPCommand {
				if strings.TrimSpace(arg) == "" {
					return fmt.Errorf("%w: blocks[%d].mcp_command[%d] is empty", ErrInvalidBlock, i, j)
				}
			}
		}
		for _, dom := range b.ServiceDomains {
			if err := validateNetworkDestination(dom, customMarket); err != nil {
				return fmt.Errorf("blocks[%d].service_domains: %w", i, err)
			}
		}
	}

	// OD-94: guard kind blocks MUST NOT declare non-empty network_destinations or remote_mcp runtime.
	if hasGuardBlock {
		if len(m.Permissions.NetworkDestinations) > 0 {
			return fmt.Errorf("%w: manifest with guard block declares %d network_destinations", ErrGuardNetworkForbidden, len(m.Permissions.NetworkDestinations))
		}
		if m.Runtime == RuntimeRemoteMCP {
			return fmt.Errorf("%w: manifest with guard block cannot use remote_mcp runtime", ErrGuardNetworkForbidden)
		}
	}

	if err := validatePermissions(m.Permissions, customMarket); err != nil {
		return err
	}

	if m.DigestSHA256 != "" && !digestSHA256Regex.MatchString(m.DigestSHA256) {
		return fmt.Errorf("%w: %q", ErrInvalidDigest, m.DigestSHA256)
	}
	if m.Signature != "" {
		if _, err := DecodeSignature(m.Signature); err != nil {
			return err
		}
	}
	return nil
}

func validatePermissions(p Permissions, customMarket bool) error {
	for _, dest := range p.NetworkDestinations {
		if err := validateNetworkDestination(dest, customMarket); err != nil {
			return err
		}
	}
	for _, dc := range p.DataClasses {
		if !dc.Valid() {
			return fmt.Errorf("%w: unknown data class %q", ErrForbiddenDataClass, dc)
		}
		if dc == DataClassC4 {
			return fmt.Errorf("%w: D-C4 secrets must be declared in permissions.secrets, not data_classes", ErrForbiddenDataClass)
		}
	}
	for _, sec := range p.Secrets {
		if !secretRefPattern.MatchString(sec) {
			return fmt.Errorf("%w: invalid secret reference %q", ErrInvalidBlock, sec)
		}
	}
	if p.StorageMB < 0 || p.StorageMB > maxStorageMB {
		return fmt.Errorf("%w: storage_mb=%d out of range [0,%d]", ErrInvalidResourceLimit, p.StorageMB, maxStorageMB)
	}
	if p.MemoryMB < 0 || p.MemoryMB > maxMemoryMB {
		return fmt.Errorf("%w: memory_mb=%d out of range [0,%d]", ErrInvalidResourceLimit, p.MemoryMB, maxMemoryMB)
	}
	if p.TimeoutSec < 0 || p.TimeoutSec > maxTimeoutSec {
		return fmt.Errorf("%w: timeout_sec=%d out of range [0,%d]", ErrInvalidResourceLimit, p.TimeoutSec, maxTimeoutSec)
	}
	return nil
}

func validateNetworkDestination(dest string, customMarket bool) error {
	if dest == "" || strings.TrimSpace(dest) != dest {
		return fmt.Errorf("%w: destination %q must be non-empty without whitespace", ErrInvalidDestination, dest)
	}

	host := strings.ToLower(dest)
	if idx := strings.LastIndex(host, ":"); idx != -1 {
		// Reject IPv6 brackets or multiple colons outright.
		if strings.Count(host, ":") > 1 {
			return fmt.Errorf("%w: IPv6 literals are not allowed: %q", ErrInvalidDestination, dest)
		}
		portStr := host[idx+1:]
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("%w: invalid port in %q", ErrInvalidDestination, dest)
		}
		host = host[:idx]
	}

	if host == "*" || host == "*.*" {
		return fmt.Errorf("%w: blanket wildcard %q is forbidden (F-604)", ErrWildcardDestination, dest)
	}

	if strings.Contains(host, "*") {
		if customMarket {
			return fmt.Errorf("%w: wildcard domain %q is forbidden on custom markets (OD-57, OD-132)", ErrWildcardDestination, dest)
		}
		if !strings.HasPrefix(host, "*.") {
			return fmt.Errorf("%w: invalid wildcard placement in %q", ErrWildcardDestination, dest)
		}
		base := strings.TrimPrefix(host, "*.")
		if strings.Contains(base, "*") {
			return fmt.Errorf("%w: nested wildcards are forbidden in %q", ErrWildcardDestination, dest)
		}
		host = base
	}

	if isForbiddenHost(host) {
		return fmt.Errorf("%w: forbidden IP/private/metadata host %q (SR-22)", ErrInvalidDestination, dest)
	}
	if !dnsHostPattern.MatchString(host) {
		return fmt.Errorf("%w: %q is not a valid DNS domain", ErrInvalidDestination, dest)
	}
	return nil
}

func validateHTTPEndpoint(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	if u.Scheme != "https" {
		return fmt.Errorf("scheme must be https, got %q", u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || isForbiddenHost(host) || !dnsHostPattern.MatchString(host) {
		return fmt.Errorf("disallowed endpoint host %q", host)
	}
	return nil
}

func isForbiddenHost(host string) bool {
	if host == "" || host == "localhost" ||
		strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".local") ||
		strings.HasSuffix(host, ".internal") {
		return true
	}
	if net.ParseIP(host) != nil {
		return true
	}
	return false
}

// ComputeDigestSHA256 computes the lowercase hex SHA-256 digest of payload with the "sha256:" prefix.
func ComputeDigestSHA256(payload []byte) string {
	sum := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// DecodeSignature decodes an Ed25519 signature encoded as 128-character hex or standard/URL base64.
func DecodeSignature(signature string) ([]byte, error) {
	sig := strings.TrimSpace(signature)
	if sig == "" {
		return nil, fmt.Errorf("%w: empty signature", ErrInvalidSignature)
	}
	if len(sig) == ed25519.SignatureSize*2 {
		if raw, err := hex.DecodeString(sig); err == nil && len(raw) == ed25519.SignatureSize {
			return raw, nil
		}
	}
	decoders := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	for _, enc := range decoders {
		if raw, err := enc.DecodeString(sig); err == nil && len(raw) == ed25519.SignatureSize {
			return raw, nil
		}
	}
	return nil, fmt.Errorf("%w: expected 64-byte Ed25519 hex or base64 signature", ErrInvalidSignature)
}

// VerifyEd25519 verifies an Ed25519 signature (hex or base64) over payload using pubKey.
// Returns an error on malformed keys, malformed signatures, or signature mismatch (fail-closed).
func VerifyEd25519(pubKey ed25519.PublicKey, payload []byte, signature string) error {
	if len(pubKey) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid Ed25519 public key length %d", ErrInvalidSignature, len(pubKey))
	}
	rawSig, err := DecodeSignature(signature)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pubKey, payload, rawSig) {
		return ErrSignatureMismatch
	}
	return nil
}

// VerifyCatalog enforces F-663 signature, monotonic version anti-rollback, and expiration checks.
func VerifyCatalog(cat *SignedCatalog, pubKey ed25519.PublicKey, signedPayload []byte, now time.Time, minVersion int64) error {
	if cat == nil {
		return fmt.Errorf("%w: catalog is nil", ErrInvalidSignature)
	}
	if err := VerifyEd25519(pubKey, signedPayload, cat.Signature); err != nil {
		return err
	}
	if cat.CatalogVersion < minVersion {
		return fmt.Errorf("%w: got version %d < previous %d", ErrCatalogRollback, cat.CatalogVersion, minVersion)
	}
	if cat.ExpiresAt.IsZero() || !now.Before(cat.ExpiresAt) {
		return fmt.Errorf("%w: expired at %s", ErrCatalogExpired, cat.ExpiresAt.Format(time.RFC3339))
	}
	return nil
}

// VerifyRevocationList enforces F-661/F-663 signature, anti-rollback, and expiration checks.
func VerifyRevocationList(rl *RevocationList, pubKey ed25519.PublicKey, signedPayload []byte, now time.Time, minVersion int64) error {
	if rl == nil {
		return fmt.Errorf("%w: revocation list is nil", ErrInvalidSignature)
	}
	if err := VerifyEd25519(pubKey, signedPayload, rl.Signature); err != nil {
		return err
	}
	if rl.ListVersion < minVersion {
		return fmt.Errorf("%w: got version %d < previous %d", ErrCatalogRollback, rl.ListVersion, minVersion)
	}
	if rl.ExpiresAt.IsZero() || !now.Before(rl.ExpiresAt) {
		return fmt.Errorf("%w: expired at %s", ErrCatalogExpired, rl.ExpiresAt.Format(time.RFC3339))
	}
	return nil
}
