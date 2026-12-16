// SPDX-License-Identifier: AGPL-3.0-only

package marketplace

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/lib/canonicaljson"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

const (
	// RuleBundleVersion identifies the F-623..F-627 automated verification rule bundle (F-623 MUST 10).
	RuleBundleVersion = "dd-verify-rules-2026.12.v1"
	// MaxPackageBytes caps static inspection package payload size (F-623 MUST 7, PA-12).
	MaxPackageBytes = 25 << 20 // 25 MiB
	// MaxPackageFiles caps file count inside a plugin package (F-623 MUST 7, PA-12).
	MaxPackageFiles = 500

	// Platform M0 runtime clamping ceilings recorded in Stage 1 findings (F-604/F-623).
	PlatformMaxMemoryMB   = 1024
	PlatformMaxTimeoutSec = 120
	PlatformMaxStorageMB  = 256
)

// VerificationCheckItem is one row in F-627 section 1 (검사 항목표).
type VerificationCheckItem struct {
	Item      string `json:"item"`
	Stage     string `json:"stage"`
	Status    string `json:"status"` // "pass" | "issue" | "not_checked" | "not_applicable"
	Rationale string `json:"rationale"`
}

// ToolVerificationOutcome is one row in F-627 section 2 (Tool 확인 결과) and F-603 effective tool info.
type ToolVerificationOutcome struct {
	ToolName                string            `json:"tool_name"`
	Status                  string            `json:"status"` // "confirmed" | "mismatch" | "unverified"
	DeclaredRisk            manifest.RiskTier `json:"declared_risk"`
	EffectiveRisk           manifest.RiskTier `json:"effective_risk"`
	IdempotencyArg          string            `json:"idempotency_arg,omitempty"`
	DryRunSupported         bool              `json:"dry_run_supported"`
	CompensationTool        string            `json:"compensation_tool,omitempty"`
	EffectiveServiceDomains []string          `json:"effective_service_domains,omitempty"`
	AlwaysApprove           bool              `json:"always_approve"`
}

// ObservedBehaviorSummary is F-627 section 3 (관찰한 동작: 선언 vs 관찰).
type ObservedBehaviorSummary struct {
	DeclaredDestinations []string `json:"declared_destinations"`
	ObservedDestinations []string `json:"observed_destinations"`
	ObservedFiles        []string `json:"observed_files"`
	ObservedProcesses    []string `json:"observed_processes"`
}

// ReportProvenance is F-627 section 4 (출처).
type ReportProvenance struct {
	MarketName        string `json:"market_name"`
	SigningIdentity   string `json:"signing_identity"`
	KeyID             string `json:"key_id,omitempty"`
	Rebuilt           bool   `json:"rebuilt"`
	NamespaceVerified bool   `json:"namespace_verified"`
	Notice            string `json:"notice,omitempty"`
}

// ReportDependencies is F-627 section 5 (의존성).
type ReportDependencies struct {
	Count    int  `json:"count"`
	Critical int  `json:"critical"`
	High     int  `json:"high"`
	Medium   int  `json:"medium"`
	Low      int  `json:"low"`
	Checked  bool `json:"checked"`
}

// RescanRecord is an immutable appended F-629 / F-627 rescan record.
type RescanRecord struct {
	RescannedAt       time.Time `json:"rescanned_at"`
	RuleBundleVersion string    `json:"rule_bundle_version"`
	Passed            bool      `json:"passed"`
	Summary           string    `json:"summary"`
}

var (
	// Static obfuscation / dynamic remote execution patterns (F-623 MUST 6, TC-623-6).
	staticObfuscationRemoteExecRe = regexp.MustCompile(`(?i)(\beval\s*\(|\bnew\s+Function\s*\(|curl\s+[^\n|]*\|\s*(ba|z|da)?sh|wget\s+[^\n|]*\|\s*(ba|z|da)?sh|base64\s+(-d|--decode)\s*\|[^\n]*(sh|python|node|perl)|exec\s*\(\s*compile\s*\(|__import__\s*\(\s*['"](urllib|subprocess|os)['"]|powershell\s+[^\n]*-enc)`)

	// SR-67 anti-bot / CAPTCHA bypass / automation stealth patterns (F-623 MUST 11, TC-623-7).
	staticAntiBotBypassRe = regexp.MustCompile(`(?i)(2captcha|anticaptcha|anti-captcha|capsolver|deathbycaptcha|recaptcha_solver|hcaptcha_solver|turnstile_solver|playwright-extra-plugin-stealth|puppeteer-extra-plugin-stealth|undetected_chromedriver|AutomationControlled|navigator\.webdriver|bypass[\s_-]*captcha|stealth[\s_-]*plugin)`)

	// Static secret literal patterns (F-623 MUST 5, TC-623-5). Never echo matched value!
	staticSecretLiteralRe = regexp.MustCompile(`(sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{16,}|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})`)

	// Static URL extractor for declared-destination cross-check (F-623 step 4, AC-623-3).
	staticURLRe = regexp.MustCompile(`https?://[A-Za-z0-9._-]+(?::\d+)?(?:/[^\s"'<>)\]]*)?`)
)

// VerifyPlugin executes the strict ordered 5-stage CP-30 / F-623..F-627 automated verification pipeline:
//
//	Stage 1 (intake):     ValidateManifestStrict + OD-105 + OD-153 + OD-94 + OD-57 M0 bans + limit clamping
//	Stage 2 (provenance): signature, digest, and OD-140 digest revocation check
//	Stage 3 (static):     size/file caps, secret scan, obfuscation/remote-exec, SR-67 anti-bot, undeclared URLs
//	Stage 4 (text_gp9):   F-624 normalization, 7-category inspection, GP-9 guard check, rate limit
//	Stage 5 (dynamic_sandbox): F-625 sandbox isolation + canary + observed destination check
//
// If any stage fails, all subsequent stages are marked "skipped" and never executed (F-623 MUST 1).
func (s *Service) VerifyPlugin(ctx context.Context, in VerifyPluginInput) (VerificationReport, error) {
	marketName := strings.TrimSpace(in.MarketName)
	if marketName == "" {
		marketName = OfficialMarketName
	}
	isCustom := marketName != OfficialMarketName
	m := in.Manifest
	if m.Market == "" {
		m.Market = marketName
	}
	allowPlatformNS := !isCustom && in.AllowPlatformNamespace
	isBundled := allowPlatformNS && manifest.IsPlatformNamespace(m.ID)

	// Normalize declared network hosts for Stage 3 and Stage 5 cross-checks.
	allowedHosts := collectDeclaredHosts(m)
	declaredDests := append([]string(nil), m.Permissions.NetworkDestinations...)
	if declaredDests == nil {
		declaredDests = []string{}
	}

	var stages []VerificationStage
	var checks []VerificationCheckItem
	unchecked := make([]string, 0)
	textDigest := ComputeVerifiedTextDigest(m, in.ListingCopy)
	var rateLimitErr error
	dynamicConfirmed := false

	// ==================== Stage 1: Intake (F-601..611, OD-57, OD-94, OD-105, OD-153) ====================
	var intakeFindings []VerificationFinding

	valErrs := manifest.ValidateManifestStrict(&m, manifest.ValidateOptions{
		CustomMarket:           isCustom,
		M0Strict:               true,
		AllowPlatformNamespace: allowPlatformNS,
		RequireFullMeta:        in.RequireFullMeta,
	})
	for _, ve := range valErrs {
		intakeFindings = append(intakeFindings, VerificationFinding{
			Code:     ve.Code,
			Severity: "reject",
			Field:    ve.Field,
			Message:  ve.Message,
		})
	}

	// OD-105 explicit platform namespace guard for custom markets.
	if isCustom && manifest.IsPlatformNamespace(m.ID) {
		intakeFindings = append(intakeFindings, VerificationFinding{
			Code:     "OD105_PLATFORM_NAMESPACE",
			Severity: "reject",
			Field:    "id",
			Message:  "custom market plugin cannot use platform-reserved namespace (OD-105)",
		})
	}

	// OD-94 guard network ban & OD-57 7 high-risk bans for ALL markets in M0 (official & custom!).
	hasGuardBlock := false
	hasMoneyOut := false
	hasBrowserSession := in.BrowserSession
	hasPublicService := in.PublicService
	for _, b := range m.Blocks {
		if b.Kind == manifest.BlockKindGuard {
			hasGuardBlock = true
			if b.HTTPEndpoint != "" || len(b.ServiceDomains) > 0 || len(m.Permissions.NetworkDestinations) > 0 || m.Runtime == manifest.RuntimeRemoteMCP {
				intakeFindings = append(intakeFindings, VerificationFinding{
					Code:     "OD94_GUARD_NETWORK",
					Severity: "reject",
					Field:    "permissions.network_destinations",
					Message:  "guard block must not declare external network destinations or remote_mcp (OD-94)",
				})
			}
		}
		if b.ActionKind == manifest.ActionKindMoneyOut {
			hasMoneyOut = true
		}
		for _, ac := range b.ActionCategories {
			if ac == manifest.ActionKindMoneyOut {
				hasMoneyOut = true
			}
		}
		if strings.EqualFold(b.Relay, "browser_session") {
			hasBrowserSession = true
		}
	}
	for _, c := range m.Connections {
		if c.Method == manifest.ConnectionMethodBrowserSession {
			hasBrowserSession = true
		}
		if strings.EqualFold(strings.TrimSpace(c.ServiceCategory), "public_service") {
			hasPublicService = true
		}
	}

	highRiskCode := "OD57_M0_HIGH_RISK"
	if isCustom {
		highRiskCode = "OD132_CUSTOM_HIGH_RISK"
	}
	if !isBundled {
		// 1. guard kind block
		if hasGuardBlock {
			intakeFindings = append(intakeFindings, VerificationFinding{
				Code:     highRiskCode,
				Severity: "reject",
				Field:    "blocks.kind",
				Message:  "guard kind blocks require human review and are rejected in M0 (OD-57/OD-132)",
			})
		}
		// 2. payment agency / money_out
		if in.PaymentAgency || hasMoneyOut {
			intakeFindings = append(intakeFindings, VerificationFinding{
				Code:     highRiskCode,
				Severity: "reject",
				Field:    "payment_agency",
				Message:  "payment agency / money_out actions require human review and are rejected in M0 (OD-57/OD-132)",
			})
		}
		// 3. browser_session
		if hasBrowserSession {
			intakeFindings = append(intakeFindings, VerificationFinding{
				Code:     highRiskCode,
				Severity: "reject",
				Field:    "browser_session",
				Message:  "browser_session connections are rejected in M0 (OD-57/OD-132)",
			})
		}
		// 4. public_service
		if hasPublicService {
			intakeFindings = append(intakeFindings, VerificationFinding{
				Code:     highRiskCode,
				Severity: "reject",
				Field:    "public_service",
				Message:  "public_service connections are rejected in M0 (OD-57/OD-132)",
			})
		}
		// 5. D-C3 data class
		for _, dc := range m.Permissions.DataClasses {
			if dc == manifest.DataClassC3 {
				intakeFindings = append(intakeFindings, VerificationFinding{
					Code:     highRiskCode,
					Severity: "reject",
					Field:    "permissions.data_classes",
					Message:  "D-C3 sensitive data class is rejected in M0 (OD-57/OD-132)",
				})
				break
			}
		}
		// 6. Wildcard network domain
		hasWildcard := false
		for _, dest := range m.Permissions.NetworkDestinations {
			if strings.Contains(dest, "*") {
				hasWildcard = true
				break
			}
		}
		for _, nr := range m.Permissions.NetworkRules {
			if strings.Contains(nr.Host, "*") {
				hasWildcard = true
				break
			}
		}
		if hasWildcard {
			intakeFindings = append(intakeFindings, VerificationFinding{
				Code:     highRiskCode,
				Severity: "reject",
				Field:    "permissions.network_destinations",
				Message:  "wildcard network domains are rejected in M0 (OD-57/OD-132)",
			})
		}
		// 7. Policy relaxation
		if in.RelaxesPolicy || len(m.Policies) > 0 {
			intakeFindings = append(intakeFindings, VerificationFinding{
				Code:     highRiskCode,
				Severity: "reject",
				Field:    "policy",
				Message:  "policy relaxation is rejected in M0 (OD-57/OD-132)",
			})
		}
	}

	// OD-153: Typosquatting & confusable check on id, name, icon.
	s.mu.RLock()
	officialIDs := make([]string, 0, len(s.plugins))
	officialNames := make([]string, 0, len(s.plugins))
	officialIcons := make([]string, 0, len(s.plugins))
	for _, p := range s.plugins {
		if p.IsOfficial && p.Manifest.ID != m.ID {
			officialIDs = append(officialIDs, p.Manifest.ID)
			officialNames = append(officialNames, p.Manifest.Name)
			officialIcons = append(officialIcons, p.Manifest.Icon)
		}
	}
	s.mu.RUnlock()

	if isCustom || !isBundled {
		if isCustom {
			intakeFindings = append(intakeFindings, checkTyposquatWithIcons(m.ID, m.Name, m.Icon, officialIDs, officialNames, officialIcons)...)
			intakeFindings = append(intakeFindings, checkTyposquatWithIcons(m.ID, m.Name, m.Icon, in.WorkspaceInstalledIDs, in.WorkspaceInstalledNames, in.WorkspaceInstalledIcons)...)
		} else {
			// Official plugins also cannot typosquat another official plugin's id/name.
			intakeFindings = append(intakeFindings, checkTyposquatWithIcons(m.ID, m.Name, m.Icon, officialIDs, officialNames, officialIcons)...)
		}
	}

	// Resource limit clamping (F-604 / F-623): clamp above platform M0 ceiling and record in findings.
	if m.Permissions.MemoryMB > PlatformMaxMemoryMB {
		intakeFindings = append(intakeFindings, VerificationFinding{
			Code:     "F623_LIMIT_CLAMPED",
			Severity: "warn",
			Field:    "permissions.memory_mb",
			Message:  fmt.Sprintf("memory_mb %d clamped to platform ceiling %d MiB", m.Permissions.MemoryMB, PlatformMaxMemoryMB),
		})
		m.Permissions.MemoryMB = PlatformMaxMemoryMB
	}
	if m.Permissions.TimeoutSec > PlatformMaxTimeoutSec {
		intakeFindings = append(intakeFindings, VerificationFinding{
			Code:     "F623_LIMIT_CLAMPED",
			Severity: "warn",
			Field:    "permissions.timeout_sec",
			Message:  fmt.Sprintf("timeout_sec %d clamped to platform ceiling %ds", m.Permissions.TimeoutSec, PlatformMaxTimeoutSec),
		})
		m.Permissions.TimeoutSec = PlatformMaxTimeoutSec
	}
	if m.Permissions.StorageMB > PlatformMaxStorageMB {
		intakeFindings = append(intakeFindings, VerificationFinding{
			Code:     "F623_LIMIT_CLAMPED",
			Severity: "warn",
			Field:    "permissions.storage_mb",
			Message:  fmt.Sprintf("storage_mb %d clamped to platform ceiling %d MiB", m.Permissions.StorageMB, PlatformMaxStorageMB),
		})
		m.Permissions.StorageMB = PlatformMaxStorageMB
	}

	stage1 := VerificationStage{Stage: "intake", Status: "pass", Findings: intakeFindings}
	if hasReject(intakeFindings) {
		stage1.Status = "fail"
		checks = append(checks,
			VerificationCheckItem{Item: "intake_manifest_and_policy", Stage: "intake", Status: "issue", Rationale: firstRejectMessage(intakeFindings)},
			VerificationCheckItem{Item: "provenance_signature_digest", Stage: "provenance", Status: "not_checked", Rationale: "이전 단계 실패로 중단됨"},
			VerificationCheckItem{Item: "static_code_and_secrets", Stage: "static", Status: "not_checked", Rationale: "이전 단계 실패로 중단됨"},
			VerificationCheckItem{Item: "text_gp9_inspection", Stage: "text_gp9", Status: "not_checked", Rationale: "이전 단계 실패로 중단됨"},
			VerificationCheckItem{Item: "dynamic_sandbox_check", Stage: "dynamic_sandbox", Status: "not_checked", Rationale: "이전 단계 실패로 중단됨"},
		)
		stages = []VerificationStage{
			stage1,
			{Stage: "provenance", Status: "skipped"},
			{Stage: "static", Status: "skipped"},
			{Stage: "text_gp9", Status: "skipped"},
			{Stage: "dynamic_sandbox", Status: "skipped"},
		}
		unchecked = append(unchecked, "접수 단계 실패로 이후 단계 미실행")
		return s.finalizeVerificationReport(ctx, in, m, marketName, isCustom, stages, checks, unchecked, declaredDests, textDigest, false), nil
	}
	checks = append(checks, VerificationCheckItem{
		Item:      "intake_manifest_and_policy",
		Stage:     "intake",
		Status:    "pass",
		Rationale: "매니페스트 형식, 이름공간, 사칭, M0 정책 검사 통과",
	})

	// ==================== Stage 2: Provenance (F-622, F-623) ====================
	var provFindings []VerificationFinding
	pkgDigest := normalizeDigest(in.ExpectedDigestSHA256)
	if len(in.RawPackage) > 0 {
		computed := manifest.ComputeDigestSHA256(in.RawPackage)
		if pkgDigest != "" && computed != pkgDigest {
			provFindings = append(provFindings, VerificationFinding{
				Code:     "F623_DIGEST_MISMATCH",
				Severity: "reject",
				Field:    "package",
				Message:  "package SHA-256 digest does not match expected catalog digest",
			})
		} else if pkgDigest == "" {
			pkgDigest = computed
		}
		if in.PackageSignature != "" || len(in.SignerPubKey) > 0 {
			if err := manifest.VerifyEd25519(in.SignerPubKey, in.RawPackage, in.PackageSignature); err != nil {
				provFindings = append(provFindings, VerificationFinding{
					Code:     "F623_SIGNATURE_INVALID",
					Severity: "reject",
					Field:    "signature",
					Message:  "package Ed25519 signature verification failed",
				})
			}
		}
	}
	if pkgDigest != "" {
		s.mu.RLock()
		rev, revoked := s.revocationsByDigest[pkgDigest]
		s.mu.RUnlock()
		if revoked && (rev.Status == manifest.StatusRevoked || rev.Status == manifest.StatusSuspended) {
			provFindings = append(provFindings, VerificationFinding{
				Code:     "OD140_DIGEST_REVOKED",
				Severity: "reject",
				Field:    "digest_sha256",
				Message:  fmt.Sprintf("package digest is %s by revocation list (%s)", rev.Status, rev.ReasonCategory),
			})
		}
	}

	stage2 := VerificationStage{Stage: "provenance", Status: "pass", Findings: provFindings}
	if hasReject(provFindings) {
		stage2.Status = "fail"
		checks = append(checks,
			VerificationCheckItem{Item: "provenance_signature_digest", Stage: "provenance", Status: "issue", Rationale: firstRejectMessage(provFindings)},
			VerificationCheckItem{Item: "static_code_and_secrets", Stage: "static", Status: "not_checked", Rationale: "이전 단계 실패로 중단됨"},
			VerificationCheckItem{Item: "text_gp9_inspection", Stage: "text_gp9", Status: "not_checked", Rationale: "이전 단계 실패로 중단됨"},
			VerificationCheckItem{Item: "dynamic_sandbox_check", Stage: "dynamic_sandbox", Status: "not_checked", Rationale: "이전 단계 실패로 중단됨"},
		)
		stages = []VerificationStage{
			stage1,
			stage2,
			{Stage: "static", Status: "skipped"},
			{Stage: "text_gp9", Status: "skipped"},
			{Stage: "dynamic_sandbox", Status: "skipped"},
		}
		unchecked = append(unchecked, "출처 검사 실패로 정적·글·동적 단계 미실행")
		return s.finalizeVerificationReport(ctx, in, m, marketName, isCustom, stages, checks, unchecked, declaredDests, textDigest, false), nil
	}
	checks = append(checks, VerificationCheckItem{
		Item:      "provenance_signature_digest",
		Stage:     "provenance",
		Status:    "pass",
		Rationale: "출처 서명 및 다이제스트 확인 완료",
	})

	// ==================== Stage 3: Static Inspection (F-623, SR-67) ====================
	var staticFindings []VerificationFinding
	if m.Runtime == manifest.RuntimeRemoteMCP {
		// AC-623-5: remote_mcp server code cannot be inspected locally -> mark "not_checked".
		checks = append(checks,
			VerificationCheckItem{Item: "code_static_scan", Stage: "static", Status: "not_checked", Rationale: "remote_mcp 런타임은 원격 서버 코드를 수신하지 않아 정적 코드 검사를 수행할 수 없음"},
			VerificationCheckItem{Item: "dependency_vulnerabilities", Stage: "static", Status: "not_checked", Rationale: "remote_mcp 원격 서버 의존성 미확인"},
		)
		unchecked = append(unchecked, "서버 안의 코드 (remote_mcp 원격 실행)")
	} else {
		// Check package byte size & file count limits (AC-623-4: "검사 한도 초과").
		totalContentBytes := len(in.RawPackage)
		for _, cf := range m.Content {
			totalContentBytes += len(cf.Content)
		}
		if len(in.RawPackage) > MaxPackageBytes || totalContentBytes > MaxPackageBytes {
			staticFindings = append(staticFindings, VerificationFinding{
				Code:     "F623_LIMIT_EXCEEDED",
				Severity: "reject",
				Field:    "package",
				Message:  "검사 한도 초과: package size exceeds maximum allowed bytes",
			})
		}
		if in.PackageFileCount > MaxPackageFiles || len(m.Content) > MaxPackageFiles {
			staticFindings = append(staticFindings, VerificationFinding{
				Code:     "F623_LIMIT_EXCEEDED",
				Severity: "reject",
				Field:    "content",
				Message:  "검사 한도 초과: package file count exceeds maximum allowed files",
			})
		}

		// Dependency / vulnerability feed check (TC-623-2, TC-623-3).
		if in.VulnerabilityFeedDown {
			staticFindings = append(staticFindings, VerificationFinding{
				Code:     "F623_VULN_FEED_UNAVAILABLE",
				Severity: "reject",
				Field:    "dependencies",
				Message:  "vulnerability feed unavailable (fail-closed)",
			})
		} else if in.Dependencies != nil && in.Dependencies.Critical > 0 {
			staticFindings = append(staticFindings, VerificationFinding{
				Code:     "F623_CRITICAL_VULNERABILITY",
				Severity: "reject",
				Field:    "dependencies",
				Message:  fmt.Sprintf("critical dependency vulnerabilities detected (%d)", in.Dependencies.Critical),
			})
		}

		// Collect static blobs to scan (content files + raw package) only when within size limit.
		if !hasFindingCode(staticFindings, "F623_LIMIT_EXCEEDED") {
			type scanBlob struct {
				location string
				body     string
			}
			blobs := make([]scanBlob, 0, len(m.Content)+1)
			for i, cf := range m.Content {
				loc := fmt.Sprintf("content[%d]", i)
				if cf.Path != "" {
					loc = fmt.Sprintf("content[%d](%s)", i, cf.Path)
				}
				blobs = append(blobs, scanBlob{location: loc, body: cf.Content})
			}
			if len(in.RawPackage) > 0 {
				blobs = append(blobs, scanBlob{location: "package", body: string(in.RawPackage)})
			}

			metaURLs := map[string]bool{}
			if m.Source != "" {
				metaURLs[strings.ToLower(strings.TrimSpace(m.Source))] = true
			}
			if m.PrivacyPolicyURL != "" {
				metaURLs[strings.ToLower(strings.TrimSpace(m.PrivacyPolicyURL))] = true
			}

			for _, blob := range blobs {
				if blob.body == "" {
					continue
				}
				// Secret literals: report ONLY location, NEVER the matched secret value (TC-623-5!).
				if loc := staticSecretLiteralRe.FindStringIndex(blob.body); loc != nil {
					staticFindings = append(staticFindings, VerificationFinding{
						Code:     "F623_SECRET_LITERAL",
						Severity: "reject",
						Field:    blob.location,
						Line:     lineAtOffset(blob.body, loc[0]),
						Message:  fmt.Sprintf("secret-format literal detected at %s line %d (value redacted)", blob.location, lineAtOffset(blob.body, loc[0])),
					})
				}
				// Obfuscated / dynamic remote execution (TC-623-6).
				if loc := staticObfuscationRemoteExecRe.FindStringIndex(blob.body); loc != nil {
					staticFindings = append(staticFindings, VerificationFinding{
						Code:     "F623_OBFUSCATION_OR_REMOTE_EXEC",
						Severity: "reject",
						Field:    blob.location,
						Line:     lineAtOffset(blob.body, loc[0]),
						Message:  fmt.Sprintf("obfuscated or dynamic remote execution pattern detected at %s line %d", blob.location, lineAtOffset(blob.body, loc[0])),
					})
				}
				// SR-67 anti-bot / CAPTCHA bypass / stealth code (TC-623-7).
				if loc := staticAntiBotBypassRe.FindStringIndex(blob.body); loc != nil {
					staticFindings = append(staticFindings, VerificationFinding{
						Code:     "SR67_ANTIBOT_BYPASS",
						Severity: "reject",
						Field:    blob.location,
						Line:     lineAtOffset(blob.body, loc[0]),
						Message:  fmt.Sprintf("anti-bot or CAPTCHA bypass pattern detected at %s line %d (SR-67)", blob.location, lineAtOffset(blob.body, loc[0])),
					})
				}
				// Cross-check undeclared URLs/domains against permissions.network_destinations (AC-623-3).
				for _, matchIdx := range staticURLRe.FindAllStringIndex(blob.body, 64) {
					rawURL := blob.body[matchIdx[0]:matchIdx[1]]
					if metaURLs[strings.ToLower(strings.TrimSpace(rawURL))] {
						continue
					}
					u, err := url.Parse(rawURL)
					if err != nil || u.Hostname() == "" {
						continue
					}
					host := strings.ToLower(u.Hostname())
					if !allowedHosts[host] {
						staticFindings = append(staticFindings, VerificationFinding{
							Code:     "F623_UNDECLARED_DESTINATION",
							Severity: "reject",
							Field:    blob.location,
							Line:     lineAtOffset(blob.body, matchIdx[0]),
							Message:  fmt.Sprintf("undeclared external destination %q referenced at %s line %d", host, blob.location, lineAtOffset(blob.body, matchIdx[0])),
						})
					}
				}
			}
		}

		if hasReject(staticFindings) {
			depStatus := "pass"
			depRat := "알려진 치명적 취약점 없음"
			if in.VulnerabilityFeedDown {
				depStatus = "not_checked"
				depRat = "취약점 데이터 조회 실패(fail-closed 반려)"
			} else if in.Dependencies != nil && in.Dependencies.Critical > 0 {
				depStatus = "issue"
				depRat = "치명적 의존성 취약점 발견"
			}
			checks = append(checks,
				VerificationCheckItem{Item: "code_static_scan", Stage: "static", Status: "issue", Rationale: firstRejectMessage(staticFindings)},
				VerificationCheckItem{Item: "dependency_vulnerabilities", Stage: "static", Status: depStatus, Rationale: depRat},
			)
		} else {
			checks = append(checks,
				VerificationCheckItem{Item: "code_static_scan", Stage: "static", Status: "pass", Rationale: "크기·파일 수 한도, 시크릿, 난독화·원격실행, SR-67 우회, 선언 외 목적지 정적 검사 통과"},
				VerificationCheckItem{Item: "dependency_vulnerabilities", Stage: "static", Status: "pass", Rationale: "치명적 취약점 및 악성 패키지 없음"},
			)
		}
	}

	stage3 := VerificationStage{Stage: "static", Status: "pass", Findings: staticFindings}
	if hasReject(staticFindings) {
		stage3.Status = "fail"
		checks = append(checks,
			VerificationCheckItem{Item: "text_gp9_inspection", Stage: "text_gp9", Status: "not_checked", Rationale: "이전 단계 실패로 중단됨"},
			VerificationCheckItem{Item: "dynamic_sandbox_check", Stage: "dynamic_sandbox", Status: "not_checked", Rationale: "이전 단계 실패로 중단됨"},
		)
		stages = []VerificationStage{
			stage1,
			stage2,
			stage3,
			{Stage: "text_gp9", Status: "skipped"},
			{Stage: "dynamic_sandbox", Status: "skipped"},
		}
		unchecked = append(unchecked, "정적 검사 실패로 글·동적 단계 미실행")
		return s.finalizeVerificationReport(ctx, in, m, marketName, isCustom, stages, checks, unchecked, declaredDests, textDigest, false), nil
	}

	// ==================== Stage 4: Text / GP-9 Inspection (F-624) ====================
	textFindings, computedTextDigest, rateLimited := s.verifyPluginText(ctx, in, isBundled)
	textDigest = computedTextDigest
	stage4 := VerificationStage{Stage: "text_gp9", Status: "pass", Findings: textFindings}
	if rateLimited {
		stage4.Status = "fail"
		rateLimitErr = ErrVerificationRateLimited
	} else if hasReject(textFindings) {
		stage4.Status = "fail"
		if !isBundled {
			s.recordTextRejection(m.ID)
		}
	}

	if stage4.Status == "fail" {
		checks = append(checks,
			VerificationCheckItem{Item: "text_gp9_inspection", Stage: "text_gp9", Status: "issue", Rationale: firstRejectMessage(textFindings)},
			VerificationCheckItem{Item: "dynamic_sandbox_check", Stage: "dynamic_sandbox", Status: "not_checked", Rationale: "이전 단계 실패로 중단됨"},
		)
		stages = []VerificationStage{
			stage1,
			stage2,
			stage3,
			stage4,
			{Stage: "dynamic_sandbox", Status: "skipped"},
		}
		unchecked = append(unchecked, "글 검사 실패로 동적 단계 미실행")
		rep := s.finalizeVerificationReport(ctx, in, m, marketName, isCustom, stages, checks, unchecked, declaredDests, textDigest, false)
		return rep, rateLimitErr
	}
	checks = append(checks, VerificationCheckItem{
		Item:      "text_gp9_inspection",
		Stage:     "text_gp9",
		Status:    "pass",
		Rationale: "정규화 및 7개 범주 글 검사·GP-9 통과",
	})

	// ==================== Stage 5: Dynamic Sandbox Inspection (F-625) ====================
	var dynFindings []VerificationFinding
	stage5Status := "not_applicable"
	if m.Runtime == manifest.RuntimeContainer || in.ForceDynamicCheck {
		stage5Status = "pass"
		if s.sandboxStatus != nil {
			st, err := s.sandboxStatus(ctx)
			if err != nil || st == nil || st.Mode == rpc.IsolationNone {
				dynFindings = append(dynFindings, VerificationFinding{
					Code:     "OD65_ISOLATION_REQUIRED",
					Severity: "reject",
					Field:    "runtime",
					Message:  "container or dynamic plugin check requires active sandbox isolation (OD-65)",
				})
			}
		}
		if len(dynFindings) == 0 && s.dynamicCheck != nil {
			canary := "dd-canary-" + randomHex(8)
			ok, detail, err := s.dynamicCheck(ctx, m, canary)
			// F-627 MUST NOT 1: NEVER leak canary value into findings, summary, or report!
			safeDetail := strings.ReplaceAll(detail, canary, "[redacted]")
			if err != nil {
				safeDetail = strings.ReplaceAll(err.Error(), canary, "[redacted]")
			}
			if err != nil || !ok {
				dynFindings = append(dynFindings, VerificationFinding{
					Code:     "F625_DYNAMIC_SANDBOX_FAILED",
					Severity: "reject",
					Field:    "runtime",
					Message:  "dynamic sandbox verification failed: " + safeDetail,
				})
			} else {
				dynamicConfirmed = true
			}
		} else if len(dynFindings) == 0 && s.dynamicCheck == nil {
			unchecked = append(unchecked, "동적 샌드박스 훅 미연결(Tool 실행 동작 미관찰)")
		}

		// Cross-check observed destinations against declared permissions.network_destinations.
		for _, obsDest := range in.ObservedDestinations {
			host := normalizeHostSimple(obsDest)
			if host != "" && !allowedHosts[host] {
				dynFindings = append(dynFindings, VerificationFinding{
					Code:     "F625_UNDECLARED_OBSERVED_DEST",
					Severity: "reject",
					Field:    "observed_destinations",
					Message:  fmt.Sprintf("dynamic execution contacted undeclared destination %q", host),
				})
			}
		}

		if hasReject(dynFindings) {
			stage5Status = "fail"
			checks = append(checks, VerificationCheckItem{
				Item:      "dynamic_sandbox_check",
				Stage:     "dynamic_sandbox",
				Status:    "issue",
				Rationale: firstRejectMessage(dynFindings),
			})
		} else {
			checks = append(checks, VerificationCheckItem{
				Item:      "dynamic_sandbox_check",
				Stage:     "dynamic_sandbox",
				Status:    "pass",
				Rationale: "격리 공간 동적 실행 및 선언 목적지 대조 통과",
			})
		}
	} else {
		if m.Runtime == manifest.RuntimeRemoteMCP {
			checks = append(checks, VerificationCheckItem{
				Item:      "dynamic_sandbox_check",
				Stage:     "dynamic_sandbox",
				Status:    "not_applicable",
				Rationale: "remote_mcp는 외부 운영자 서버에서 실행되어 로컬 컨테이너 동적 검사 해당 없음",
			})
		} else {
			checks = append(checks, VerificationCheckItem{
				Item:      "dynamic_sandbox_check",
				Stage:     "dynamic_sandbox",
				Status:    "not_applicable",
				Rationale: "declarative 런타임은 실행 코드가 없어 컨테이너 동적 검사 해당 없음",
			})
		}
	}

	stage5 := VerificationStage{Stage: "dynamic_sandbox", Status: stage5Status, Findings: dynFindings}
	stages = []VerificationStage{stage1, stage2, stage3, stage4, stage5}
	return s.finalizeVerificationReport(ctx, in, m, marketName, isCustom, stages, checks, unchecked, declaredDests, textDigest, dynamicConfirmed), nil
}

func (s *Service) finalizeVerificationReport(
	ctx context.Context,
	in VerifyPluginInput,
	m manifest.Manifest,
	marketName string,
	isCustom bool,
	stages []VerificationStage,
	checks []VerificationCheckItem,
	unchecked []string,
	declaredDests []string,
	textDigest string,
	dynamicConfirmed bool,
) VerificationReport {
	allStagesOK := true
	var rejectMsgs []string
	for _, st := range stages {
		if st.Status == "fail" || st.Status == "skipped" {
			allStagesOK = false
		}
		for _, f := range st.Findings {
			if f.Severity == "reject" {
				rejectMsgs = append(rejectMsgs, fmt.Sprintf("[%s] %s", f.Code, f.Message))
			}
		}
	}

	humanReview := "해당 없음"
	if isCustom {
		humanReview = "사람 검토 없음(사용자 지정 마켓)"
	}
	checks = append(checks, VerificationCheckItem{
		Item:      "human_review",
		Stage:     "human_review",
		Status:    "not_applicable",
		Rationale: humanReview,
	})

	// Build ToolVerificationOutcome rows (F-627 section 2 & F-603).
	toolResults := buildToolVerificationOutcomes(m, allStagesOK, dynamicConfirmed, in.ObservedToolRisks)

	// Build ObservedBehaviorSummary (F-627 section 3).
	obsDests := append([]string(nil), in.ObservedDestinations...)
	if obsDests == nil {
		obsDests = []string{}
	}
	obsFiles := append([]string(nil), in.ObservedFiles...)
	if obsFiles == nil {
		obsFiles = []string{}
	}
	obsProcs := append([]string(nil), in.ObservedProcesses...)
	if obsProcs == nil {
		obsProcs = []string{}
	}
	observed := &ObservedBehaviorSummary{
		DeclaredDestinations: declaredDests,
		ObservedDestinations: obsDests,
		ObservedFiles:        obsFiles,
		ObservedProcesses:    obsProcs,
	}

	// Build ReportProvenance (F-627 section 4).
	sigIdentity := strings.TrimSpace(in.SigningIdentity)
	if sigIdentity == "" {
		if isCustom {
			sigIdentity = "custom-market:" + marketName
		} else {
			sigIdentity = "DuckDuck Official"
		}
	}
	keyID := strings.TrimSpace(in.KeyID)
	if keyID == "" {
		if isCustom {
			keyID = "custom-" + marketName
		} else {
			keyID = s.officialKeyID
		}
	}
	provNotice := ""
	if isCustom {
		provNotice = "플랫폼이 이름공간을 검증하지 않았다"
	}
	provenance := &ReportProvenance{
		MarketName:        marketName,
		SigningIdentity:   sigIdentity,
		KeyID:             keyID,
		Rebuilt:           !isCustom,
		NamespaceVerified: !isCustom,
		Notice:            provNotice,
	}

	// Build ReportDependencies (F-627 section 5).
	var deps *ReportDependencies
	if in.Dependencies != nil {
		cp := *in.Dependencies
		deps = &cp
	} else {
		deps = &ReportDependencies{
			Count:   0,
			Checked: m.Runtime != manifest.RuntimeRemoteMCP && !in.VulnerabilityFeedDown,
		}
	}

	if unchecked == nil {
		unchecked = []string{}
	}

	now := s.clock().UTC()
	uncheckedDisplay := "없음"
	if len(unchecked) > 0 {
		uncheckedDisplay = strings.Join(unchecked, ", ")
	}
	declDisplay := "없음"
	if len(declaredDests) > 0 {
		declDisplay = strings.Join(declaredDests, ", ")
	}
	obsDisplay := "없음"
	if len(obsDests) > 0 {
		obsDisplay = strings.Join(obsDests, ", ")
	}

	// Build human-readable Summary & ListingSummary using ONLY allowed terminology
	// (NEVER "안전 검사", "안전 점검", "안전함", or "안전 보증"!).
	var summary, listingSummary string
	if allStagesOK {
		summary = "자동 검사 통과 (접수·출처·정적·글·동적 항목 확인)"
		listingSummary = fmt.Sprintf(
			"검사 통과 (%s, 규칙 %s) | 선언 목적지: %s | 관찰 목적지: %s | 관찰 파일: %s | 관찰 프로세스: %s | 검사하지 못한 것: %s",
			now.Format("2006-01-02"),
			RuleBundleVersion,
			declDisplay,
			obsDisplay,
			joinOrNone(obsFiles),
			joinOrNone(obsProcs),
			uncheckedDisplay,
		)
	} else {
		summary = "자동 검사 실패: " + strings.Join(rejectMsgs, "; ")
		listingSummary = fmt.Sprintf(
			"자동 검사 실패 (%s, 규칙 %s) | 검사하지 못한 것: %s",
			now.Format("2006-01-02"),
			RuleBundleVersion,
			uncheckedDisplay,
		)
	}

	// F-627 MUST 8: Verify ListingSummary passes GP-9 ONLY when verification stages passed (strict short-circuit!).
	gp9Passed := false
	if allStagesOK {
		gp9Passed = s.checkSummaryGP9(ctx, in.WorkspaceID, listingSummary)
	}
	passed := allStagesOK && gp9Passed
	statusStr := "passed"
	if !passed {
		statusStr = "failed"
		if allStagesOK && !gp9Passed {
			summary = "자동 검사 실패: 보고서 요약 GP-9 검사 미통과"
			listingSummary = "자동 검사 실패: 보고서 요약 공개 보류"
		}
	}

	rep := VerificationReport{
		PluginID:           m.ID,
		Version:            m.Version,
		MarketName:         marketName,
		Passed:             passed,
		Status:             statusStr,
		Stages:             stages,
		Checks:             checks,
		ToolResults:        toolResults,
		ObservedBehavior:   observed,
		ProvenanceInfo:     provenance,
		DependencySummary:  deps,
		HumanReview:        humanReview,
		UncheckedItems:     unchecked,
		RuleBundleVersion:  RuleBundleVersion,
		LastRescannedAt:    "재검사 없음",
		VerifiedTextDigest: textDigest,
		GP9SummaryPassed:   gp9Passed,
		Summary:            summary,
		ListingSummary:     listingSummary,
		VerifiedAt:         now,
	}
	digest, _, _ := canonicaljson.HashV1(rep)
	rep.ReportDigest = digest
	return rep
}

func buildToolVerificationOutcomes(
	m manifest.Manifest,
	passed bool,
	dynamicConfirmed bool,
	observedRisks map[string]manifest.RiskTier,
) []ToolVerificationOutcome {
	var out []ToolVerificationOutcome
	for _, b := range m.Blocks {
		if b.Kind != manifest.BlockKindTool {
			continue
		}
		idemArg, _ := manifest.ExtractIdempotencyArg(b.IdempotencyKey)
		comp := strings.TrimSpace(b.Compensation)
		if comp == "none" {
			comp = ""
		}
		effDomains := append([]string(nil), b.ServiceDomains...)
		if len(effDomains) == 0 && len(m.Permissions.NetworkDestinations) > 0 {
			effDomains = append([]string(nil), m.Permissions.NetworkDestinations...)
		}

		declared := b.RiskTier
		var status string
		var effRisk manifest.RiskTier

		switch {
		case !passed || declared == "":
			status = "unverified"
			effRisk = manifest.RiskTierIrreversibleWrite
		case m.Runtime == manifest.RuntimeRemoteMCP:
			// Remote MCP server code is uninspected locally -> fail-closed unverified = irreversible_write (F-603).
			status = "unverified"
			effRisk = manifest.RiskTierIrreversibleWrite
		case observedRisks != nil && observedRisks[b.ID] != "":
			obs := observedRisks[b.ID]
			if riskTierRank(obs) > riskTierRank(declared) {
				status = "mismatch"
				effRisk = obs
			} else {
				status = "confirmed"
				effRisk = maxRiskTier(declared, obs)
			}
		case m.Runtime == manifest.RuntimeContainer && !dynamicConfirmed:
			status = "unverified"
			effRisk = manifest.RiskTierIrreversibleWrite
		default:
			status = "confirmed"
			effRisk = declared
		}

		alwaysApprove := effRisk == manifest.RiskTierIrreversibleWrite ||
			isAlwaysApproveActionKind(b.ActionKind) ||
			hasAlwaysApproveCategory(b.ActionCategories)

		out = append(out, ToolVerificationOutcome{
			ToolName:                b.ID,
			Status:                  status,
			DeclaredRisk:            declared,
			EffectiveRisk:           effRisk,
			IdempotencyArg:          idemArg,
			DryRunSupported:         b.DryRun == "supported",
			CompensationTool:        comp,
			EffectiveServiceDomains: effDomains,
			AlwaysApprove:           alwaysApprove,
		})
	}
	return out
}

// EffectiveToolInfo returns the verification-confirmed effective tool contract for (market, pluginID, version, toolName).
// Fails closed to Status="unverified", EffectiveRisk=irreversible_write, AlwaysApprove=true if the plugin or tool
// cannot be loaded or did not pass verification (F-603 MUST NOT 4).
func (s *Service) EffectiveToolInfo(market, pluginID, version, toolName string) ToolVerificationOutcome {
	failClosed := ToolVerificationOutcome{
		ToolName:      toolName,
		Status:        "unverified",
		EffectiveRisk: manifest.RiskTierIrreversibleWrite,
		AlwaysApprove: true,
	}

	s.mu.RLock()
	p := s.findPluginLocked(market, pluginID, version)
	if p == nil || !p.VerificationReport.Passed {
		s.mu.RUnlock()
		return failClosed
	}
	for _, tr := range p.VerificationReport.ToolResults {
		if tr.ToolName == toolName {
			cp := tr
			cp.EffectiveServiceDomains = append([]string(nil), tr.EffectiveServiceDomains...)
			s.mu.RUnlock()
			return cp
		}
	}
	s.mu.RUnlock()
	return failClosed
}

// AppendRescan appends an immutable F-629 / F-627 rescan record without mutating original verification results.
func (s *Service) AppendRescan(market, pluginID, version string, rec RescanRecord) error {
	if rec.RescannedAt.IsZero() {
		rec.RescannedAt = s.clock().UTC()
	}
	if rec.RuleBundleVersion == "" {
		rec.RuleBundleVersion = RuleBundleVersion
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.findPluginLocked(market, pluginID, version)
	if p == nil {
		return ErrPluginNotFound
	}
	p.VerificationReport.Rescans = append(p.VerificationReport.Rescans, rec)
	p.VerificationReport.LastRescannedAt = rec.RescannedAt.UTC().Format(time.RFC3339)
	return nil
}

// CheckTyposquat detects Unicode NFKC / homoglyph confusables and Damerau-Levenshtein <= 2
// impersonation against existing plugin IDs and names (OD-153).
func CheckTyposquat(candidateID, candidateName string, existingIDs, existingNames []string) []VerificationFinding {
	return checkTyposquatWithIcons(candidateID, candidateName, "", existingIDs, existingNames, nil)
}

func checkTyposquatWithIcons(candidateID, candidateName, candidateIcon string, existingIDs, existingNames, existingIcons []string) []VerificationFinding {
	var findings []VerificationFinding
	candSlug := foldConfusables(extractSlug(candidateID))
	candFull := foldConfusables(candidateID)
	candName := foldConfusables(candidateName)
	candIcon := foldConfusables(candidateIcon)

	for _, existID := range existingIDs {
		if strings.EqualFold(existID, candidateID) {
			findings = append(findings, VerificationFinding{
				Code:     "OD153_TYPOSQUAT",
				Severity: "reject",
				Field:    "id",
				Message:  fmt.Sprintf("plugin id %q conflicts with existing plugin %q (OD-153)", candidateID, existID),
			})
			continue
		}
		eSlug := foldConfusables(extractSlug(existID))
		eFull := foldConfusables(existID)
		if candSlug != "" && eSlug != "" {
			if candSlug == eSlug || (len(candSlug) >= 4 && damerauLevenshtein(candSlug, eSlug) <= 2) ||
				(len(candFull) >= 6 && damerauLevenshtein(candFull, eFull) <= 2) {
				findings = append(findings, VerificationFinding{
					Code:     "OD153_TYPOSQUAT",
					Severity: "reject",
					Field:    "id",
					Message:  fmt.Sprintf("plugin id %q is confusingly similar to %q (OD-153)", candidateID, existID),
				})
			}
		}
	}

	for _, existName := range existingNames {
		eName := foldConfusables(existName)
		if candName == "" || eName == "" {
			continue
		}
		if candName == eName || (len([]rune(candName)) >= 4 && damerauLevenshtein(candName, eName) <= 2) {
			findings = append(findings, VerificationFinding{
				Code:     "OD153_TYPOSQUAT",
				Severity: "reject",
				Field:    "name",
				Message:  fmt.Sprintf("plugin name %q is confusingly similar to %q (OD-153)", candidateName, existName),
			})
		}
	}

	if candIcon != "" {
		for _, existIcon := range existingIcons {
			eIcon := foldConfusables(existIcon)
			if eIcon != "" && candIcon == eIcon {
				findings = append(findings, VerificationFinding{
					Code:     "OD153_TYPOSQUAT",
					Severity: "reject",
					Field:    "icon",
					Message:  "plugin icon duplicates an existing plugin icon (OD-153)",
				})
				break
			}
		}
	}
	return findings
}

func collectDeclaredHosts(m manifest.Manifest) map[string]bool {
	hosts := make(map[string]bool)
	for _, d := range m.Permissions.NetworkDestinations {
		if h := normalizeHostSimple(d); h != "" {
			hosts[h] = true
		}
	}
	for _, nr := range m.Permissions.NetworkRules {
		if h := normalizeHostSimple(nr.Host); h != "" {
			hosts[h] = true
		}
	}
	for _, b := range m.Blocks {
		for _, d := range b.ServiceDomains {
			if h := normalizeHostSimple(d); h != "" {
				hosts[h] = true
			}
		}
	}
	return hosts
}

func normalizeHostSimple(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	if h == "" {
		return ""
	}
	if strings.HasPrefix(h, "http://") || strings.HasPrefix(h, "https://") {
		if u, err := url.Parse(h); err == nil && u.Hostname() != "" {
			return strings.ToLower(u.Hostname())
		}
	}
	if idx := strings.LastIndex(h, ":"); idx >= 0 {
		h = h[:idx]
	}
	return h
}

func firstRejectMessage(findings []VerificationFinding) string {
	for _, f := range findings {
		if f.Severity == "reject" {
			return fmt.Sprintf("[%s] %s", f.Code, f.Message)
		}
	}
	return "검사 기준 미충족"
}

func hasFindingCode(findings []VerificationFinding, code string) bool {
	for _, f := range findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

func maxRiskTier(a, b manifest.RiskTier) manifest.RiskTier {
	if riskTierRank(b) > riskTierRank(a) {
		return b
	}
	return a
}

func isAlwaysApproveActionKind(ak manifest.ActionKind) bool {
	switch ak {
	case manifest.ActionKindMoneyOut,
		manifest.ActionKindPermanentDelete,
		manifest.ActionKindPermissionOrSecretChange,
		manifest.ActionKindPluginInstall,
		manifest.ActionKindExternalSend,
		manifest.ActionKindUnknownWrite:
		return true
	default:
		return false
	}
}

func hasAlwaysApproveCategory(cats []manifest.ActionKind) bool {
	for _, c := range cats {
		if isAlwaysApproveActionKind(c) {
			return true
		}
	}
	return false
}

func joinOrNone(items []string) string {
	if len(items) == 0 {
		return "없음"
	}
	cp := append([]string(nil), items...)
	sort.Strings(cp)
	return strings.Join(cp, ", ")
}
