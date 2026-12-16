// SPDX-License-Identifier: Apache-2.0

// Package manifest F-601/F-603/F-604/F-605/F-611 strict intake validator,
// risk-ordered platform permission summary generator, and SemVer comparator.
package manifest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	// MaxRawManifestBytes caps submitted manifest JSON size before parsing (F-601 MUST 3, PA-12).
	MaxRawManifestBytes = 256 * 1024
	// MaxManifestJSONDepth caps JSON object/array nesting depth (F-601 MUST 3, PA-12).
	MaxManifestJSONDepth = 16
	// MaxManifestBlocks caps blocks declared in a single manifest.
	MaxManifestBlocks = 32
)

var (
	// ErrManifestInvalid wraps structured multi-error intake validation failures (F-601).
	ErrManifestInvalid = errors.New("ERR_MANIFEST_INVALID")
)

// ValidationError describes a single field-level manifest intake violation (F-601 MUST 6).
type ValidationError struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e ValidationError) Error() string {
	if e.Field != "" {
		return fmt.Sprintf("%s [%s]: %s", e.Field, e.Code, e.Message)
	}
	return fmt.Sprintf("[%s]: %s", e.Code, e.Message)
}

// ValidateOptions configures strictness of F-601..F-611 intake validation.
type ValidateOptions struct {
	CustomMarket          bool // enforce custom-market restrictions (OD-57, OD-132)
	M0Strict              bool // enforce M0 restrictions (OD-112: no wildcards, no D-C3, no browser_session/public_service, no declarative skills/policies)
	AllowPlatformNamespace bool // true ONLY when verified by platform trust key (OD-105)
	RequireFullMeta       bool // require manifest_version, license, summary, data_handling, examples, compatibility.platform
}

var (
	forbiddenTopLevelFields = map[string]string{
		"signature":           "F601_FORBIDDEN_FIELD",
		"digest_sha256":       "F601_FORBIDDEN_FIELD",
		"provenance":          "F601_FORBIDDEN_FIELD",
		"verification_result": "F601_FORBIDDEN_FIELD",
		"verified":            "F601_FORBIDDEN_FIELD",
		"rating":              "F601_FORBIDDEN_FIELD",
		"priority":            "F601_FORBIDDEN_FIELD",
	}

	supportedManifestVersions = map[string]bool{
		"duckduck.plugin.v1": true,
		"1.0":                true,
		"1":                  true,
		"v1":                 true,
	}

	// Secret-format literal detectors for F-601 MUST 5 (never log matched value!).
	manifestSecretPatterns = []*regexp.Regexp{
		regexp.MustCompile(`sk-[A-Za-z0-9_-]{20,}`),
		regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
		regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`),
		regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{16,}`),
		regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`),
		regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`),
	}

	forbiddenToolInputKeys = map[string]bool{
		"password":          true,
		"passwd":            true,
		"passphrase":        true,
		"secret":            true,
		"secret_value":      true,
		"api_key":           true,
		"access_token":      true,
		"refresh_token":     true,
		"otp":               true,
		"otp_code":          true,
		"totp":              true,
		"auth_code":         true,
		"verification_code": true,
		"card_number":       true,
		"credit_card":       true,
		"cvv":               true,
		"cvc":               true,
		"pin":               true,
		"rrn":               true,
		"ssn":               true,
		"resident_number":   true,
		"passport_number":   true,
		"national_id":       true,
	}

	forbiddenDeclarativeExts = map[string]bool{
		".sh": true, ".bash": true, ".zsh": true, ".py": true, ".js": true, ".mjs": true, ".cjs": true,
		".ts": true, ".rb": true, ".pl": true, ".php": true, ".exe": true, ".dll": true, ".so": true,
		".dylib": true, ".wasm": true, ".bin": true, ".elf": true, ".bat": true, ".cmd": true, ".ps1": true,
	}

	supportedSecretPlacements = map[string]bool{
		"header": true,
		"query":  true,
		"body":   true,
	}

	idempotencyArgPattern = regexp.MustCompile(`^supported:[a-zA-Z][a-zA-Z0-9._-]{0,63}$`)
)

// IsPlatformNamespace reports whether pluginID uses a platform-reserved namespace (OD-105, F-601 MUST 10).
func IsPlatformNamespace(pluginID string) bool {
	low := strings.ToLower(strings.TrimSpace(pluginID))
	return strings.HasPrefix(low, "duckduck.platform/") ||
		strings.HasPrefix(low, "platform/") ||
		strings.HasPrefix(low, "io.duckduck.platform/")
}

// ParseAndValidateRaw performs full F-601/F-603/F-604/F-605/F-611 strict intake parsing and validation
// over raw JSON manifest bytes, returning the parsed manifest, its SHA-256 digest, and ALL validation
// errors collected in a single pass (F-601 MUST 1..6, MUST NOT 1..3).
func ParseAndValidateRaw(raw []byte, opts ValidateOptions) (*Manifest, string, []ValidationError) {
	var errs []ValidationError
	if len(raw) == 0 {
		return nil, "", []ValidationError{{Field: "", Code: "F601_EMPTY", Message: "manifest payload is empty"}}
	}
	if len(raw) > MaxRawManifestBytes {
		return nil, "", []ValidationError{{Field: "", Code: "F601_TOO_LARGE", Message: fmt.Sprintf("manifest exceeds %d bytes", MaxRawManifestBytes)}}
	}
	digest := ComputeDigestSHA256(raw)

	// Depth check before full decode (F-601 MUST 3, PA-12).
	if depth, ok := measureJSONDepth(raw); !ok {
		return nil, digest, []ValidationError{{Field: "", Code: "F601_INVALID_JSON", Message: "manifest is not valid JSON"}}
	} else if depth > MaxManifestJSONDepth {
		return nil, digest, []ValidationError{{Field: "", Code: "F601_MAX_DEPTH", Message: fmt.Sprintf("JSON nesting depth %d exceeds limit %d", depth, MaxManifestJSONDepth)}}
	}

	// Inspect raw top-level object for forbidden fields BEFORE struct decode (F-601 MUST NOT 1).
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rawMap); err != nil {
		return nil, digest, []ValidationError{{Field: "", Code: "F601_INVALID_JSON", Message: "manifest root must be a JSON object"}}
	}
	for k := range rawMap {
		low := strings.ToLower(strings.TrimSpace(k))
		if code, bad := forbiddenTopLevelFields[low]; bad {
			errs = append(errs, ValidationError{
				Field:   k,
				Code:    code,
				Message: fmt.Sprintf("field %q MUST NOT be declared inside manifest (carried externally by platform/catalog)", k),
			})
		}
	}

	// Reject unknown fields so permission typos can never be silently dropped (F-601 MUST 2).
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		errs = append(errs, ValidationError{
			Field:   "",
			Code:    "F601_UNKNOWN_OR_MALFORMED_FIELD",
			Message: sanitizeDecodeError(err),
		})
		return nil, digest, errs
	}
	// Ensure no trailing garbage after JSON object.
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		errs = append(errs, ValidationError{
			Field:   "",
			Code:    "F601_TRAILING_DATA",
			Message: "unexpected trailing content after manifest JSON object",
		})
	}

	// Scan raw JSON strings for embedded secret literals without leaking values (F-601 MUST 5).
	scanRawForSecrets(rawMap, "", &errs)

	// Run full multi-error semantic validation (F-601, F-603, F-604, F-605, F-611).
	errs = append(errs, ValidateManifestStrict(&m, opts)...)
	if len(errs) > 0 {
		return &m, digest, errs
	}
	return &m, digest, nil
}

// ValidateManifestStrict collects ALL field-level errors across F-601, F-603, F-604, F-605, and F-611
// in a single pass without stopping at the first error (F-601 MUST 6).
func ValidateManifestStrict(m *Manifest, opts ValidateOptions) []ValidationError {
	if m == nil {
		return []ValidationError{{Field: "", Code: "F601_NIL", Message: "manifest is nil"}}
	}
	var errs []ValidationError
	add := func(field, code, msg string) {
		errs = append(errs, ValidationError{Field: field, Code: code, Message: msg})
	}

	customMarket := opts.CustomMarket || (m.Market != "" && m.Market != "official")

	// F-601: manifest_version check (MUST 1, MUST NOT 3).
	if strings.TrimSpace(m.ManifestVersion) == "" {
		if opts.RequireFullMeta {
			add("manifest_version", "F601_MISSING_VERSION", "manifest_version is required")
		}
	} else if !supportedManifestVersions[strings.TrimSpace(m.ManifestVersion)] {
		add("manifest_version", "F601_UNSUPPORTED_VERSION", fmt.Sprintf("unsupported or deprecated manifest_version %q", m.ManifestVersion))
	}

	// Core identifiers & metadata.
	if len(m.ID) > 128 || !pluginIDPattern.MatchString(m.ID) {
		add("id", "F601_INVALID_ID", fmt.Sprintf("%q must match <reverse-domain>/<slug>", m.ID))
	} else if IsPlatformNamespace(m.ID) && !opts.AllowPlatformNamespace {
		add("id", "F601_PLATFORM_NAMESPACE_RESERVED", "platform-reserved namespace requires platform trust signature (OD-105)")
	}
	if strings.TrimSpace(m.Name) == "" || len(m.Name) > 100 {
		add("name", "F601_INVALID_NAME", "name must be 1..100 characters")
	}
	if strings.TrimSpace(m.Publisher) == "" || len(m.Publisher) > 128 {
		add("publisher", "F601_INVALID_PUBLISHER", "publisher must be 1..128 characters")
	}
	if strings.TrimSpace(m.Description) == "" || len(m.Description) > 4000 {
		add("description", "F601_INVALID_DESCRIPTION", "description must be 1..4000 characters")
	}
	if len(m.Version) > 64 || !semverPattern.MatchString(m.Version) {
		add("version", "F601_INVALID_SEMVER", fmt.Sprintf("%q is not valid SemVer 2.0.0", m.Version))
	}
	if !m.Runtime.Valid() {
		add("runtime", "F601_INVALID_RUNTIME", fmt.Sprintf("unsupported runtime %q", m.Runtime))
	}

	if opts.RequireFullMeta {
		if strings.TrimSpace(m.Summary) == "" || len(m.Summary) > 200 {
			add("summary", "F601_MISSING_SUMMARY", "summary must be 1..200 characters")
		}
		if strings.TrimSpace(m.License) == "" || len(m.License) > 128 {
			add("license", "F601_MISSING_LICENSE", "SPDX license is required")
		}
		if strings.TrimSpace(m.DataHandling) == "" || len(m.DataHandling) > 2000 {
			add("data_handling", "F601_MISSING_DATA_HANDLING", "data_handling disclosure is required")
		}
		if len(m.Examples) == 0 {
			add("examples", "F601_MISSING_EXAMPLES", "at least one usage example is required")
		}
		if m.Compatibility == nil || strings.TrimSpace(m.Compatibility.Platform) == "" {
			add("compatibility.platform", "F601_MISSING_COMPATIBILITY", "compatibility.platform is required")
		}
	}
	for i, ex := range m.Examples {
		if strings.TrimSpace(ex.Input) == "" || strings.TrimSpace(ex.ExpectedResult) == "" {
			add(fmt.Sprintf("examples[%d]", i), "F601_INVALID_EXAMPLE", "example requires non-empty input and expected_result")
		}
	}

	// Conditional required fields per runtime (F-601).
	if m.Runtime == RuntimeContainer {
		if m.Source != "" {
			if err := validateHTTPEndpoint(m.Source); err != nil {
				add("source", "F601_INVALID_SOURCE", fmt.Sprintf("source must be valid https URI: %v", err))
			}
		} else if opts.RequireFullMeta {
			add("source", "F601_MISSING_SOURCE", "container runtime requires https source URL")
		}
		if m.Artifact != nil {
			if strings.TrimSpace(m.Artifact.Image) == "" {
				add("artifact.image", "F601_MISSING_ARTIFACT_IMAGE", "artifact.image is required")
			}
			if m.Artifact.DigestSHA256 != "" && !digestSHA256Regex.MatchString(m.Artifact.DigestSHA256) {
				add("artifact.digest_sha256", "F601_INVALID_ARTIFACT_DIGEST", "artifact.digest_sha256 must be valid sha256 digest")
			}
		}
	}
	if m.Runtime == RuntimeRemoteMCP {
		if m.Operator == nil || strings.TrimSpace(m.Operator.Name) == "" || strings.TrimSpace(m.Operator.Region) == "" {
			add("operator", "F601_MISSING_OPERATOR", "remote_mcp runtime requires operator.name and operator.region")
		}
		if m.PrivacyPolicyURL == "" {
			add("privacy_policy_url", "F601_MISSING_PRIVACY_POLICY", "remote_mcp runtime requires https privacy_policy_url")
		}
	}
	if m.PrivacyPolicyURL != "" {
		if err := validateHTTPEndpoint(m.PrivacyPolicyURL); err != nil {
			add("privacy_policy_url", "F601_INVALID_PRIVACY_POLICY", fmt.Sprintf("privacy_policy_url must be https: %v", err))
		}
	}
	if len(m.Permissions.NetworkDestinations) > 0 && opts.RequireFullMeta && m.PrivacyPolicyURL == "" && strings.Contains(strings.ToLower(m.DataHandling), "외부") {
		add("privacy_policy_url", "F601_MISSING_PRIVACY_POLICY", "privacy_policy_url is required when transmitting data externally")
	}

	// F-611: declarative runtime checks (zero executables, M0 ban on skills/policies).
	if m.Runtime == RuntimeDeclarative {
		if opts.M0Strict && (len(m.Skills) > 0 || len(m.Policies) > 0) {
			add("skills", "F611_SKILLS_POLICIES_UNSUPPORTED", "Skill을 넣는 기능이 아직 없다 (M0 declarative runtime does not support skills[] or policies[])")
		}
		for i, cf := range m.Content {
			ext := strings.ToLower(path.Ext(strings.TrimSpace(cf.Path)))
			if forbiddenDeclarativeExts[ext] {
				add(fmt.Sprintf("content[%d].path", i), "F611_EXECUTABLE_FORBIDDEN", fmt.Sprintf("declarative plugin cannot include executable/script file %q; use container runtime", cf.Path))
			}
			if looksLikeExecutableOrScript(cf.Content) {
				add(fmt.Sprintf("content[%d].content", i), "F611_EXECUTABLE_FORBIDDEN", "declarative plugin content cannot contain executable binary or script shebang")
			}
		}
	}

	// Gather all declared network destinations (simple + structured) for subset validation.
	allowedNetHosts := make(map[string]bool)
	for i, dest := range m.Permissions.NetworkDestinations {
		if err := validateNetworkDestinationStrict(dest, customMarket, opts.M0Strict); err != nil {
			add(fmt.Sprintf("permissions.network_destinations[%d]", i), "F604_INVALID_NETWORK", err.Error())
		} else {
			allowedNetHosts[normalizeDestHost(dest)] = true
		}
	}
	for i, nr := range m.Permissions.NetworkRules {
		dest := nr.Host
		if nr.Port > 0 {
			dest = fmt.Sprintf("%s:%d", nr.Host, nr.Port)
		}
		if err := validateNetworkDestinationStrict(dest, customMarket, opts.M0Strict); err != nil {
			add(fmt.Sprintf("permissions.network_rules[%d]", i), "F604_INVALID_NETWORK", err.Error())
		} else {
			allowedNetHosts[normalizeDestHost(nr.Host)] = true
		}
	}

	// Permissions data_classes, secrets, resource caps (F-604).
	for i, dc := range m.Permissions.DataClasses {
		if !dc.Valid() {
			add(fmt.Sprintf("permissions.data_classes[%d]", i), "F604_INVALID_DATA_CLASS", fmt.Sprintf("unknown data class %q", dc))
		} else if dc == DataClassC4 {
			add(fmt.Sprintf("permissions.data_classes[%d]", i), "F604_DC4_FORBIDDEN", "D-C4 secrets must be declared in permissions.secrets, not data_classes")
		} else if opts.M0Strict && dc == DataClassC3 {
			add(fmt.Sprintf("permissions.data_classes[%d]", i), "F604_DC3_M0_REJECTED", "D-C3 data class requires F-626 human review and is rejected in M0 (OD-57/OD-112)")
		}
	}

	declaredSecrets := make(map[string]bool)
	for i, sec := range m.Permissions.Secrets {
		if !secretRefPattern.MatchString(sec) {
			add(fmt.Sprintf("permissions.secrets[%d]", i), "F604_INVALID_SECRET_REF", fmt.Sprintf("invalid secret reference %q", sec))
		} else {
			declaredSecrets[sec] = true
		}
	}
	for i, sr := range m.Permissions.SecretRules {
		if !secretRefPattern.MatchString(sr.ID) {
			add(fmt.Sprintf("permissions.secret_rules[%d].id", i), "F604_INVALID_SECRET_REF", fmt.Sprintf("invalid secret rule id %q", sr.ID))
		} else {
			declaredSecrets[sr.ID] = true
		}
		if sr.Placement != "" && !supportedSecretPlacements[strings.ToLower(strings.TrimSpace(sr.Placement))] {
			add(fmt.Sprintf("permissions.secret_rules[%d].placement", i), "F615_INVALID_PLACEMENT", fmt.Sprintf("placement %q must be one of header, query, body", sr.Placement))
		}
		for j, th := range sr.TargetHosts {
			nh := normalizeDestHost(th)
			if !allowedNetHosts[nh] {
				add(fmt.Sprintf("permissions.secret_rules[%d].target_hosts[%d]", i, j), "F604_SECRET_HOST_UNDECLARED", fmt.Sprintf("secret target host %q must be declared in permissions.network_destinations", th))
			}
		}
	}
	if m.Permissions.StorageMB < 0 || m.Permissions.StorageMB > maxStorageMB {
		add("permissions.storage_mb", "F604_INVALID_LIMIT", fmt.Sprintf("storage_mb=%d out of range [0,%d]", m.Permissions.StorageMB, maxStorageMB))
	}
	if m.Permissions.MemoryMB < 0 || m.Permissions.MemoryMB > maxMemoryMB {
		add("permissions.memory_mb", "F604_INVALID_LIMIT", fmt.Sprintf("memory_mb=%d out of range [0,%d]", m.Permissions.MemoryMB, maxMemoryMB))
	}
	if m.Permissions.TimeoutSec < 0 || m.Permissions.TimeoutSec > maxTimeoutSec {
		add("permissions.timeout_sec", "F604_INVALID_LIMIT", fmt.Sprintf("timeout_sec=%d out of range [0,%d]", m.Permissions.TimeoutSec, maxTimeoutSec))
	}

	// Blocks & Tools validation (F-602, F-603).
	if len(m.Blocks) == 0 && len(m.Skills) == 0 && len(m.Policies) == 0 {
		add("blocks", "F601_NO_BLOCKS", "manifest must declare at least one block")
	}
	if len(m.Blocks) > MaxManifestBlocks {
		add("blocks", "F601_TOO_MANY_BLOCKS", fmt.Sprintf("manifest declares %d blocks (max %d)", len(m.Blocks), MaxManifestBlocks))
	}

	toolBlocks := make(map[string]BlockSpec, len(m.Blocks))
	seenBlockIDs := make(map[string]bool, len(m.Blocks))
	hasGuardBlock := false
	for _, b := range m.Blocks {
		if b.Kind == BlockKindTool {
			toolBlocks[b.ID] = b
		}
	}

	for i, b := range m.Blocks {
		prefix := fmt.Sprintf("blocks[%d]", i)
		if !blockIDPattern.MatchString(b.ID) {
			add(prefix+".id", "F602_INVALID_BLOCK_ID", fmt.Sprintf("block id %q is invalid", b.ID))
		} else if seenBlockIDs[b.ID] {
			add(prefix+".id", "F602_DUPLICATE_BLOCK_ID", fmt.Sprintf("duplicate block id %q", b.ID))
		}
		seenBlockIDs[b.ID] = true

		if strings.TrimSpace(b.Name) == "" || len(b.Name) > 100 {
			add(prefix+".name", "F602_INVALID_BLOCK_NAME", "block name must be 1..100 characters")
		}
		if strings.TrimSpace(b.Description) == "" || len(b.Description) > 2000 {
			add(prefix+".description", "F602_INVALID_BLOCK_DESC", "block description must be 1..2000 characters")
		}
		if !b.Kind.Valid() {
			add(prefix+".kind", "F602_INVALID_KIND", fmt.Sprintf("unknown block kind %q", b.Kind))
		}
		if !b.Slot.Valid() {
			add(prefix+".slot", "F602_INVALID_SLOT", fmt.Sprintf("unknown slot %q", b.Slot))
		} else if b.Slot.IsPlatformOnly() {
			add(prefix+".slot", "F602_PLATFORM_ONLY_SLOT", fmt.Sprintf("slot %q is platform-only (OD-36)", b.Slot))
		} else if b.Kind.Valid() && !IsKindAllowedInSlot(b.Kind, b.Slot) {
			add(prefix+".slot", "F602_KIND_SLOT_MISMATCH", fmt.Sprintf("kind %q cannot attach to slot %q (F-120)", b.Kind, b.Slot))
		}

		if b.Kind == BlockKindGuard {
			hasGuardBlock = true
			if b.HTTPEndpoint != "" || len(b.ServiceDomains) > 0 {
				add(prefix, "OD94_GUARD_NETWORK_FORBIDDEN", "guard block cannot declare http_endpoint or service_domains")
			}
		}

		if b.RiskTier != "" && !b.RiskTier.Valid() {
			add(prefix+".risk_tier", "F603_INVALID_RISK_TIER", fmt.Sprintf("invalid risk_tier %q", b.RiskTier))
		}
		if b.MaxAutonomyLevel != "" && !b.MaxAutonomyLevel.Valid() {
			add(prefix+".max_autonomy_level", "F603_INVALID_AUTONOMY", fmt.Sprintf("invalid max_autonomy_level %q", b.MaxAutonomyLevel))
		}
		if b.ActionKind != "" && !b.ActionKind.Valid() {
			add(prefix+".action_kind", "F603_INVALID_ACTION_KIND", fmt.Sprintf("invalid action_kind %q", b.ActionKind))
		}
		for j, ac := range b.ActionCategories {
			if !ac.Valid() {
				add(fmt.Sprintf("%s.action_categories[%d]", prefix, j), "F603_INVALID_ACTION_KIND", fmt.Sprintf("invalid action_category %q", ac))
			}
		}

		if b.HTTPEndpoint != "" {
			if err := validateHTTPEndpoint(b.HTTPEndpoint); err != nil {
				add(prefix+".http_endpoint", "F602_INVALID_ENDPOINT", err.Error())
			}
		}

		// F-603 strict tool declaration validation.
		if b.Kind == BlockKindTool {
			if b.RiskTier == "" {
				add(prefix+".risk_tier", "F603_MISSING_RISK_TIER", "tool block must declare risk_tier")
			}
			// Idempotency key rules (F-603 MUST 1).
			if b.IdempotencyKey != "" {
				ik := strings.TrimSpace(b.IdempotencyKey)
				switch {
				case ik == "not_needed":
					if b.RiskTier != RiskTierRead {
						add(prefix+".idempotency_key", "F603_IDEMPOTENCY_NOT_NEEDED_WRITE", "idempotency_key='not_needed' is only valid for risk_tier='read'")
					}
				case ik == "unsupported":
					// valid
				case idempotencyArgPattern.MatchString(ik):
					// valid supported:<arg>
				default:
					add(prefix+".idempotency_key", "F603_INVALID_IDEMPOTENCY_KEY", fmt.Sprintf("invalid idempotency_key %q (must be supported:<arg>, unsupported, or not_needed)", b.IdempotencyKey))
				}
			} else if opts.RequireFullMeta {
				add(prefix+".idempotency_key", "F603_MISSING_IDEMPOTENCY_KEY", "tool block must declare idempotency_key")
			}

			// Dry-run rules (F-603 MUST 1).
			if b.DryRun != "" && b.DryRun != "supported" && b.DryRun != "unsupported" {
				add(prefix+".dry_run", "F603_INVALID_DRY_RUN", fmt.Sprintf("dry_run %q must be supported or unsupported", b.DryRun))
			} else if b.DryRun == "" && opts.RequireFullMeta {
				add(prefix+".dry_run", "F603_MISSING_DRY_RUN", "tool block must declare dry_run")
			}

			// Compensation rules (F-603 MUST 2).
			if b.RiskTier == RiskTierReversibleWrite {
				comp := strings.TrimSpace(b.Compensation)
				if comp == "" || comp == "none" {
					add(prefix+".compensation", "F603_MISSING_COMPENSATION", "reversible_write tool must declare a non-'none' compensation tool in the same plugin")
				} else if _, exists := toolBlocks[comp]; !exists {
					add(prefix+".compensation", "F603_COMPENSATION_NOT_FOUND", fmt.Sprintf("compensation tool %q not found in plugin blocks", comp))
				}
			} else if b.Compensation != "" && b.Compensation != "none" {
				if _, exists := toolBlocks[strings.TrimSpace(b.Compensation)]; !exists {
					add(prefix+".compensation", "F603_COMPENSATION_NOT_FOUND", fmt.Sprintf("compensation tool %q not found in plugin blocks", b.Compensation))
				}
			}

			// Write tool action_kind / action_categories requirement (F-603 MUST 9-10).
			if (b.RiskTier == RiskTierReversibleWrite || b.RiskTier == RiskTierIrreversibleWrite) && opts.RequireFullMeta {
				if (b.ActionKind == "" || b.ActionKind == ActionKindNone) && len(b.ActionCategories) == 0 {
					add(prefix+".action_kind", "F603_MISSING_ACTION_KIND", "write tool must declare action_kind or action_categories")
				}
			}

			// M0 ban on money_out (OD-57/OD-112).
			if opts.M0Strict && b.ActionKind == ActionKindMoneyOut {
				add(prefix+".action_kind", "F603_MONEY_OUT_M0_REJECTED", "money_out payment tools require F-626 review and are rejected in M0")
			}

			// ServiceDomains must be subset of permissions.network_destinations (F-603 MUST 11).
			for j, dom := range b.ServiceDomains {
				if err := validateNetworkDestinationStrict(dom, customMarket, opts.M0Strict); err != nil {
					add(fmt.Sprintf("%s.service_domains[%d]", prefix, j), "F603_INVALID_SERVICE_DOMAIN", err.Error())
				} else if len(allowedNetHosts) > 0 && !allowedNetHosts[normalizeDestHost(dom)] {
					add(fmt.Sprintf("%s.service_domains[%d]", prefix, j), "F603_SERVICE_DOMAIN_UNDECLARED", fmt.Sprintf("service_domain %q must be declared in permissions.network_destinations", dom))
				}
			}

			// InputSchema must never accept credentials, OTP, payment cards, or national IDs (F-603 MUST NOT 5, F-605 MUST NOT 4).
			if len(b.InputSchema) > 0 {
				checkForbiddenInputSchemaKeys(b.InputSchema, prefix+".input_schema", &errs)
			}
		}
	}

	// OD-94: guard block network isolation.
	if hasGuardBlock {
		if len(allowedNetHosts) > 0 {
			add("permissions.network_destinations", "OD94_GUARD_NETWORK_FORBIDDEN", "manifest with guard block cannot declare network_destinations")
		}
		if len(m.Connections) > 0 {
			add("connections", "OD94_GUARD_NETWORK_FORBIDDEN", "manifest with guard block cannot declare external connections")
		}
		if m.Runtime == RuntimeRemoteMCP {
			add("runtime", "OD94_GUARD_NETWORK_FORBIDDEN", "manifest with guard block cannot use remote_mcp runtime")
		}
	}

	// F-605: connections[] validation.
	seenConnIDs := make(map[string]bool)
	referencedSecrets := make(map[string]bool)
	for i, c := range m.Connections {
		cprefix := fmt.Sprintf("connections[%d]", i)
		if strings.TrimSpace(c.ConnectionID) == "" {
			add(cprefix+".connection_id", "F605_MISSING_CONNECTION_ID", "connection_id is required")
		} else if seenConnIDs[c.ConnectionID] {
			add(cprefix+".connection_id", "F605_DUPLICATE_CONNECTION_ID", fmt.Sprintf("duplicate connection_id %q", c.ConnectionID))
		}
		seenConnIDs[c.ConnectionID] = true

		if strings.TrimSpace(c.ServiceName) == "" {
			add(cprefix+".service_name", "F605_MISSING_SERVICE_NAME", "service_name is required")
		}
		if !c.Method.Valid() {
			add(cprefix+".method", "F605_INVALID_METHOD", fmt.Sprintf("invalid connection method %q", c.Method))
		} else if opts.M0Strict && c.Method == ConnectionMethodBrowserSession {
			add(cprefix+".method", "F605_BROWSER_SESSION_M0_REJECTED", "이 설치본에서 쓸 수 없는 방식 (browser_session is not supported in M0, OD-112)")
		}
		if opts.M0Strict && strings.EqualFold(strings.TrimSpace(c.ServiceCategory), "public_service") {
			add(cprefix+".service_category", "F605_PUBLIC_SERVICE_M0_REJECTED", "public_service connections are rejected in M0 (OD-57/OD-112)")
		}

		if c.SecretRef == "" || !declaredSecrets[c.SecretRef] {
			add(cprefix+".secret_ref", "F605_UNDECLARED_SECRET_REF", fmt.Sprintf("secret_ref %q must be declared in permissions.secrets", c.SecretRef))
		} else {
			referencedSecrets[c.SecretRef] = true
		}

		if len(c.Domains) == 0 {
			add(cprefix+".domains", "F605_MISSING_DOMAINS", "connection must declare at least one service domain")
		}
		for j, d := range c.Domains {
			if err := validateNetworkDestinationStrict(d, customMarket, opts.M0Strict); err != nil {
				add(fmt.Sprintf("%s.domains[%d]", cprefix, j), "F605_INVALID_DOMAIN", err.Error())
			} else if !allowedNetHosts[normalizeDestHost(d)] {
				add(fmt.Sprintf("%s.domains[%d]", cprefix, j), "F605_DOMAIN_UNDECLARED", fmt.Sprintf("connection domain %q must be subset of permissions.network_destinations", d))
			}
		}

		if len(c.Scopes) == 0 {
			add(cprefix+".scopes", "F605_MISSING_SCOPES", "connection must declare at least one scope")
		}
		hasReadTool := false
		hasWriteTool := false
		hasReadOnlyScope := false
		scopedTools := make(map[string]bool)
		seenScopeIDs := make(map[string]bool)
		for j, sc := range c.Scopes {
			sprefix := fmt.Sprintf("%s.scopes[%d]", cprefix, j)
			if strings.TrimSpace(sc.ScopeID) == "" || strings.TrimSpace(sc.Label) == "" {
				add(sprefix, "F605_INVALID_SCOPE", "scope requires scope_id and label")
			} else if seenScopeIDs[sc.ScopeID] {
				add(sprefix+".scope_id", "F605_DUPLICATE_SCOPE", fmt.Sprintf("duplicate scope_id %q", sc.ScopeID))
			}
			seenScopeIDs[sc.ScopeID] = true

			scopeHasWrite := false
			for _, tid := range sc.Tools {
				scopedTools[tid] = true
				if tb, ok := toolBlocks[tid]; ok {
					if tb.RiskTier == RiskTierRead {
						hasReadTool = true
					} else {
						hasWriteTool = true
						scopeHasWrite = true
					}
				}
			}
			if sc.ReadOnly || (!scopeHasWrite && len(sc.Tools) > 0) {
				hasReadOnlyScope = true
			}
		}
		// F-605 MUST 2: If connection has both read and write tools, it MUST offer a read-only scope.
		if hasReadTool && hasWriteTool && !hasReadOnlyScope {
			add(cprefix+".scopes", "F605_READONLY_SCOPE_REQUIRED", "connection with both read and write tools must provide a read-only scope")
		}
		// F-605 MUST 3: Every tool bound to this connection must appear in at least one scope.
		for _, tb := range toolBlocks {
			if tb.ConnectionID == c.ConnectionID && !scopedTools[tb.ID] {
				add(cprefix+".scopes", "F605_UNSCOPED_TOOL", fmt.Sprintf("tool %q referencing connection %q must appear in at least one scope", tb.ID, c.ConnectionID))
			}
		}
	}

	// F-605 MUST 1: When connections[] is enforced (RequireFullMeta or connections declared), every permissions.secrets[] MUST be referenced by a connection.
	if len(declaredSecrets) > 0 && (opts.RequireFullMeta || len(m.Connections) > 0) {
		for sec := range declaredSecrets {
			if !referencedSecrets[sec] {
				add("connections", "F605_SECRET_WITHOUT_CONNECTION", fmt.Sprintf("permissions.secrets entry %q must be referenced by a connections[] entry", sec))
			}
		}
	}

	return errs
}

// PermissionSummaryItem is a single platform-generated, risk-ranked permission entry (F-604 MUST 6-7).
type PermissionSummaryItem struct {
	ID              string     `json:"id"`
	RiskRank        int        `json:"risk_rank"` // 1 = highest risk .. 9 = lowest
	Category        string     `json:"category"`
	Title           string     `json:"title"`
	PlatformText    string     `json:"platform_text"`
	PublisherReason string     `json:"publisher_reason,omitempty"`
	Provenance      Provenance `json:"provenance"` // always "platform" for summary item
	Required        bool       `json:"required"`
	Optional        bool       `json:"optional,omitempty"`
}

// PermissionSummary is the complete deterministic F-604 platform permission summary + digest (D-65 binding).
type PermissionSummary struct {
	Items        []PermissionSummaryItem `json:"items"`
	DigestSHA256 string                  `json:"digest_sha256"`
}

// ToolSummaryInput carries verification-confirmed effective tool info into BuildPermissionSummary.
type ToolSummaryInput struct {
	BlockID       string
	Name          string
	EffectiveRisk RiskTier
	ActionKind    ActionKind
	AlwaysApprove bool
}

// BuildPermissionSummary constructs the platform-authored, risk-descending F-604 Permission Summary
// with deterministic SHA-256 digest (F-604 MUST 6-7, F-651 MUST 6).
func BuildPermissionSummary(m *Manifest, effectiveTools []ToolSummaryInput) (*PermissionSummary, error) {
	if m == nil {
		return nil, ErrNilManifest
	}
	effByID := make(map[string]ToolSummaryInput, len(effectiveTools))
	for _, et := range effectiveTools {
		effByID[et.BlockID] = et
	}
	optSet := make(map[string]bool, len(m.Permissions.OptionalIDs))
	for _, oid := range m.Permissions.OptionalIDs {
		optSet[oid] = true
	}

	var items []PermissionSummaryItem

	// Rank 1: External operator / remote_mcp data transfer.
	if m.Runtime == RuntimeRemoteMCP {
		opName := "외부 운영자"
		opRegion := "미상"
		if m.Operator != nil {
			if m.Operator.Name != "" {
				opName = m.Operator.Name
			}
			if m.Operator.Region != "" {
				opRegion = m.Operator.Region
			}
		}
		items = append(items, PermissionSummaryItem{
			ID:           "external_operator",
			RiskRank:     1,
			Category:     "external_operator",
			Title:        "외부 운영자 서버로 데이터 전송",
			PlatformText: fmt.Sprintf("외부 운영자(%s, 지역: %s) 서버에서 실행되며 전송된 데이터는 DuckDuck이 지울 수 없다.", opName, opRegion),
			Provenance:   ProvenancePlatform,
			Required:     true,
		})
	}

	// Rank 2: Irreversible write tools.
	for _, b := range m.Blocks {
		if b.Kind != BlockKindTool {
			continue
		}
		effRisk := b.RiskTier
		if et, ok := effByID[b.ID]; ok && et.EffectiveRisk != "" {
			effRisk = et.EffectiveRisk
		}
		if effRisk == RiskTierIrreversibleWrite {
			items = append(items, PermissionSummaryItem{
				ID:           "tool_irreversible:" + b.ID,
				RiskRank:     2,
				Category:     "irreversible_write",
				Title:        fmt.Sprintf("되돌리기 어려운 쓰기 도구 (%s)", b.Name),
				PlatformText: fmt.Sprintf("도구 %q는 되돌리기 어려운 외부 쓰기(irreversible_write)를 수행한다.", b.Name),
				Provenance:   ProvenancePlatform,
				Required:     true,
			})
		}
	}

	// Rank 3: D-C3 sensitive data read.
	for _, dc := range m.Permissions.DataClasses {
		if dc == DataClassC3 {
			items = append(items, PermissionSummaryItem{
				ID:              "data_class:D-C3",
				RiskRank:        3,
				Category:        "data_c3",
				Title:           "민감 개인정보(D-C3) 읽기",
				PlatformText:    "민감 등급(D-C3) 데이터 접근을 요구한다.",
				PublisherReason: m.Permissions.DataReason,
				Provenance:      ProvenancePlatform,
				Required:        true,
			})
		}
	}

	// Rank 4: Secrets / external service credentials.
	secretRuleByID := make(map[string]SecretPermission, len(m.Permissions.SecretRules))
	for _, sr := range m.Permissions.SecretRules {
		secretRuleByID[sr.ID] = sr
	}
	seenSec := make(map[string]bool)
	for _, sec := range m.Permissions.Secrets {
		seenSec[sec] = true
		sr := secretRuleByID[sec]
		isOpt := sr.Optional || optSet[sec]
		hosts := strings.Join(sr.TargetHosts, ", ")
		if hosts == "" {
			hosts = strings.Join(m.Permissions.NetworkDestinations, ", ")
		}
		items = append(items, PermissionSummaryItem{
			ID:              "secret:" + sec,
			RiskRank:        4,
			Category:        "secret",
			Title:           fmt.Sprintf("외부 자격증명 대리 사용 (%s)", sec),
			PlatformText:    fmt.Sprintf("시크릿 %q를 Egress 프록시에서 지정 호스트(%s) 요청에만 대리 주입한다(Plugin은 원문을 보지 못한다).", sec, hosts),
			PublisherReason: sr.Purpose,
			Provenance:      ProvenancePlatform,
			Required:        !isOpt,
			Optional:        isOpt,
		})
	}
	for _, sr := range m.Permissions.SecretRules {
		if seenSec[sr.ID] {
			continue
		}
		isOpt := sr.Optional || optSet[sr.ID]
		items = append(items, PermissionSummaryItem{
			ID:              "secret:" + sr.ID,
			RiskRank:        4,
			Category:        "secret",
			Title:           fmt.Sprintf("외부 자격증명 대리 사용 (%s)", sr.ID),
			PlatformText:    fmt.Sprintf("시크릿 %q를 Egress 프록시에서 지정 호스트(%s) 요청에만 대리 주입한다.", sr.ID, strings.Join(sr.TargetHosts, ", ")),
			PublisherReason: sr.Purpose,
			Provenance:      ProvenancePlatform,
			Required:        !isOpt,
			Optional:        isOpt,
		})
	}

	// Rank 5 (wildcard network) & Rank 6 (specific network hosts).
	netRuleByHost := make(map[string]NetworkPermission, len(m.Permissions.NetworkRules))
	for _, nr := range m.Permissions.NetworkRules {
		netRuleByHost[strings.ToLower(nr.Host)] = nr
	}
	var wildcards, specifics []string
	for _, dest := range m.Permissions.NetworkDestinations {
		if strings.Contains(dest, "*") {
			wildcards = append(wildcards, dest)
		} else {
			specifics = append(specifics, dest)
		}
	}
	sort.Strings(wildcards)
	sort.Strings(specifics)
	for _, w := range wildcards {
		nr := netRuleByHost[strings.ToLower(w)]
		isOpt := nr.Optional || optSet["network:"+w]
		items = append(items, PermissionSummaryItem{
			ID:              "network:" + w,
			RiskRank:        5,
			Category:        "network_wildcard",
			Title:           fmt.Sprintf("넓은 외부 도메인 접속 (%s)", w),
			PlatformText:    fmt.Sprintf("하위 도메인 전체(%s)로 외부 네트워크 요청을 보낸다.", w),
			PublisherReason: nr.Reason,
			Provenance:      ProvenancePlatform,
			Required:        !isOpt,
			Optional:        isOpt,
		})
	}
	for _, s := range specifics {
		nr := netRuleByHost[strings.ToLower(s)]
		isOpt := nr.Optional || optSet["network:"+s]
		items = append(items, PermissionSummaryItem{
			ID:              "network:" + s,
			RiskRank:        6,
			Category:        "network_host",
			Title:           fmt.Sprintf("외부 호스트 접속 (%s)", s),
			PlatformText:    fmt.Sprintf("지정 호스트(%s)로만 Egress 프록시를 통해 접속한다.", s),
			PublisherReason: nr.Reason,
			Provenance:      ProvenancePlatform,
			Required:        !isOpt,
			Optional:        isOpt,
		})
	}

	// Rank 7: Reversible write tools.
	for _, b := range m.Blocks {
		if b.Kind != BlockKindTool {
			continue
		}
		effRisk := b.RiskTier
		if et, ok := effByID[b.ID]; ok && et.EffectiveRisk != "" {
			effRisk = et.EffectiveRisk
		}
		if effRisk == RiskTierReversibleWrite {
			items = append(items, PermissionSummaryItem{
				ID:           "tool_reversible:" + b.ID,
				RiskRank:     7,
				Category:     "reversible_write",
				Title:        fmt.Sprintf("되돌릴 수 있는 쓰기 도구 (%s)", b.Name),
				PlatformText: fmt.Sprintf("도구 %q는 되돌릴 수 있는 쓰기(reversible_write, 되돌리기: %s)를 수행한다.", b.Name, b.Compensation),
				Provenance:   ProvenancePlatform,
				Required:     true,
			})
		}
	}

	// Rank 8: D-C2 data read.
	for _, dc := range m.Permissions.DataClasses {
		if dc == DataClassC2 {
			items = append(items, PermissionSummaryItem{
				ID:              "data_class:D-C2",
				RiskRank:        8,
				Category:        "data_c2",
				Title:           "일반 개인정보(D-C2) 읽기",
				PlatformText:    "일반 개인정보(D-C2) 등급까지의 데이터를 다룬다.",
				PublisherReason: m.Permissions.DataReason,
				Provenance:      ProvenancePlatform,
				Required:        true,
			})
		}
	}

	// Rank 9: Isolated storage & container resource caps.
	if m.Permissions.StorageMB > 0 {
		items = append(items, PermissionSummaryItem{
			ID:           "storage_quota",
			RiskRank:     9,
			Category:     "storage",
			Title:        fmt.Sprintf("Plugin 전용 격리 저장소 (%d MiB)", m.Permissions.StorageMB),
			PlatformText: fmt.Sprintf("workspace별 암호화 격리 저장소(D-71) 최대 %d MiB를 사용한다.", m.Permissions.StorageMB),
			Provenance:   ProvenancePlatform,
			Required:     true,
		})
	}
	if m.Runtime == RuntimeContainer {
		mem := m.Permissions.MemoryMB
		if mem <= 0 {
			mem = 512
		}
		tsec := m.Permissions.TimeoutSec
		if tsec <= 0 {
			tsec = 30
		}
		items = append(items, PermissionSummaryItem{
			ID:           "container_resources",
			RiskRank:     9,
			Category:     "container_limits",
			Title:        fmt.Sprintf("격리 컨테이너 자원 한도 (%d MiB / %d초)", mem, tsec),
			PlatformText: fmt.Sprintf("플랫폼 격리 프로파일(plugin_run) 안에서 메모리 %d MiB, 실행 시간 %d초 상한으로 실행한다.", mem, tsec),
			Provenance:   ProvenancePlatform,
			Required:     true,
		})
	}
	if len(items) == 0 {
		items = append(items, PermissionSummaryItem{
			ID:           "none",
			RiskRank:     9,
			Category:     "none",
			Title:        "추가 외부 권한 없음",
			PlatformText: "외부 네트워크 접속, 시크릿, 민감 데이터 접근 권한을 요구하지 않는다.",
			Provenance:   ProvenancePlatform,
			Required:     true,
		})
	}

	// Deterministic risk-descending sort (RiskRank ascending: 1 = highest risk, tie-break by ID).
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].RiskRank != items[j].RiskRank {
			return items[i].RiskRank < items[j].RiskRank
		}
		return items[i].ID < items[j].ID
	})

	raw, err := json.Marshal(items)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	return &PermissionSummary{
		Items:        items,
		DigestSHA256: "sha256:" + hex.EncodeToString(sum[:]),
	}, nil
}

// ParseSemVer parses major.minor.patch from a SemVer 2.0.0 string (ignoring pre-release/build for core tuple).
func ParseSemVer(v string) (major, minor, patch int, prerelease string, ok bool) {
	if !semverPattern.MatchString(v) {
		return 0, 0, 0, "", false
	}
	core := v
	if idx := strings.IndexByte(core, '+'); idx >= 0 {
		core = core[:idx]
	}
	if idx := strings.IndexByte(core, '-'); idx >= 0 {
		prerelease = core[idx+1:]
		core = core[:idx]
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return 0, 0, 0, "", false
	}
	maj, e1 := strconv.Atoi(parts[0])
	min, e2 := strconv.Atoi(parts[1])
	pat, e3 := strconv.Atoi(parts[2])
	if e1 != nil || e2 != nil || e3 != nil {
		return 0, 0, 0, "", false
	}
	return maj, min, pat, prerelease, true
}

// CompareSemVer returns -1 if a < b, 0 if a == b, +1 if a > b.
func CompareSemVer(a, b string) int {
	aMaj, aMin, aPat, aPre, aOK := ParseSemVer(a)
	bMaj, bMin, bPat, bPre, bOK := ParseSemVer(b)
	if !aOK || !bOK {
		return strings.Compare(a, b)
	}
	if aMaj != bMaj {
		if aMaj < bMaj {
			return -1
		}
		return 1
	}
	if aMin != bMin {
		if aMin < bMin {
			return -1
		}
		return 1
	}
	if aPat != bPat {
		if aPat < bPat {
			return -1
		}
		return 1
	}
	if aPre == bPre {
		return 0
	}
	if aPre == "" {
		return 1
	}
	if bPre == "" {
		return -1
	}
	return strings.Compare(aPre, bPre)
}

// IsPatchUpgradeOnly reports whether target is strictly a same major.minor higher patch version (F-660).
func IsPatchUpgradeOnly(current, target string) bool {
	cMaj, cMin, cPat, cPre, cOK := ParseSemVer(current)
	tMaj, tMin, tPat, tPre, tOK := ParseSemVer(target)
	if !cOK || !tOK || cPre != "" || tPre != "" {
		return false
	}
	return cMaj == tMaj && cMin == tMin && tPat > cPat
}

// ExtractIdempotencyArg extracts `<arg>` from `supported:<arg>`, returning ("", false) otherwise.
func ExtractIdempotencyArg(decl string) (string, bool) {
	s := strings.TrimSpace(decl)
	if !idempotencyArgPattern.MatchString(s) {
		return "", false
	}
	return strings.TrimPrefix(s, "supported:"), true
}

func validateNetworkDestinationStrict(dest string, customMarket, m0Strict bool) error {
	// In M0, wildcards are banned for ALL markets (OD-57/OD-112).
	if m0Strict && strings.Contains(dest, "*") {
		return fmt.Errorf("%w: wildcard domain %q requires F-626 review and is forbidden in M0 (OD-57/OD-112)", ErrWildcardDestination, dest)
	}
	return validateNetworkDestination(dest, customMarket)
}

func normalizeDestHost(dest string) string {
	h := strings.ToLower(strings.TrimSpace(dest))
	if strings.HasPrefix(h, "https://") || strings.HasPrefix(h, "http://") {
		if u, err := url.Parse(h); err == nil && u.Hostname() != "" {
			return strings.ToLower(u.Hostname())
		}
	}
	if idx := strings.LastIndex(h, ":"); idx != -1 {
		h = h[:idx]
	}
	return h
}

func measureJSONDepth(raw []byte) (int, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	depth := 0
	maxDepth := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return 0, false
		}
		if delim, ok := tok.(json.Delim); ok {
			switch delim {
			case '{', '[':
				depth++
				if depth > maxDepth {
					maxDepth = depth
				}
			case '}', ']':
				depth--
			}
		}
	}
	return maxDepth, true
}

func scanRawForSecrets(m map[string]json.RawMessage, prefix string, errs *[]ValidationError) {
	for k, v := range m {
		field := k
		if prefix != "" {
			field = prefix + "." + k
		}
		var nested map[string]json.RawMessage
		if json.Unmarshal(v, &nested) == nil {
			scanRawForSecrets(nested, field, errs)
			continue
		}
		var arr []json.RawMessage
		if json.Unmarshal(v, &arr) == nil {
			for i, item := range arr {
				elemField := fmt.Sprintf("%s[%d]", field, i)
				var elemMap map[string]json.RawMessage
				if json.Unmarshal(item, &elemMap) == nil {
					scanRawForSecrets(elemMap, elemField, errs)
					continue
				}
				var s string
				if json.Unmarshal(item, &s) == nil && containsSecretLiteral(s) {
					*errs = append(*errs, ValidationError{
						Field:   elemField,
						Code:    "F601_SECRET_LITERAL_FORBIDDEN",
						Message: "secret-format literal detected in manifest field (redacted)",
					})
				}
			}
			continue
		}
		var s string
		if json.Unmarshal(v, &s) == nil && containsSecretLiteral(s) {
			*errs = append(*errs, ValidationError{
				Field:   field,
				Code:    "F601_SECRET_LITERAL_FORBIDDEN",
				Message: "secret-format literal detected in manifest field (redacted)",
			})
		}
	}
}

func containsSecretLiteral(s string) bool {
	if len(s) < 16 {
		return false
	}
	for _, pat := range manifestSecretPatterns {
		if pat.MatchString(s) {
			return true
		}
	}
	return false
}

func checkForbiddenInputSchemaKeys(schema map[string]any, prefix string, errs *[]ValidationError) {
	props, ok := schema["properties"].(map[string]any)
	if !ok {
		return
	}
	for k, v := range props {
		low := strings.ToLower(strings.TrimSpace(k))
		if forbiddenToolInputKeys[low] {
			*errs = append(*errs, ValidationError{
				Field:   prefix + ".properties." + k,
				Code:    "F603_FORBIDDEN_CREDENTIAL_PARAM",
				Message: fmt.Sprintf("tool input_schema MUST NOT accept credential/payment/unique-ID field %q (F-603 MUST NOT 5)", k),
			})
		}
		if sub, ok := v.(map[string]any); ok {
			checkForbiddenInputSchemaKeys(sub, prefix+".properties."+k, errs)
		}
	}
}

func looksLikeExecutableOrScript(content string) bool {
	if len(content) == 0 {
		return false
	}
	if strings.HasPrefix(content, "#!") {
		return true
	}
	if strings.HasPrefix(content, "\x7fELF") || strings.HasPrefix(content, "\x00asm") || strings.HasPrefix(content, "MZ") {
		return true
	}
	return false
}

func sanitizeDecodeError(err error) string {
	msg := err.Error()
	if strings.Contains(msg, "unknown field") {
		return msg
	}
	return "malformed manifest JSON syntax or field type"
}
