// SPDX-License-Identifier: AGPL-3.0-only
// Package marketplace implements DuckDuck's CP-28 (Plugin Install, Consent, Revocation),
// CP-29 (Ed25519-Signed Official & Custom Market Catalogs, Local Ratings), CP-30
// (Static/Text/Dynamic Automated Verification Reports, OD-94, OD-132, OD-153, QA-13, QA-14),
// and PR-E F-601..F-671 Marketplace & Verification contracts.
package marketplace

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/text/unicode/norm"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/lib/canonicaljson"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

const (
	OfficialMarketName   = "official"
	RevocationMaxAge     = 5 * time.Minute // QA-13 5-minute revocation enforcement window
	CurrentPlatformVer   = "0.1.0"
	MinRatingRuns        = 3              // F-670 eligibility minimum run count
	MinRatingTenure      = 24 * time.Hour // F-670 eligibility minimum tenure since first use
	LowSampleThreshold   = 10             // F-671 UX-S-07 low sample badge threshold
	bayesianPriorWeight  = 10.0           // F-641 Bayesian ranking prior weight
	bayesianPriorMean    = 3.5            // F-641 Bayesian ranking prior mean
	ConsentStatusActive  = "active"
	ConsentStatusRevoked = "revoked"
	RecallDisabledNotice = "회수 소식이 닿지 않는다"
)

var (
	ErrMarketExists               = errors.New("marketplace: market name already exists")
	ErrMarketNotFound             = errors.New("marketplace: market not found")
	ErrReservedMarketName         = errors.New("marketplace: 'official' is a reserved market name")
	ErrInvalidMarketURL           = errors.New("marketplace: custom market URL must use https://")
	ErrInvalidPublicKey           = errors.New("marketplace: invalid Ed25519 public key hex (expected 64 hex chars)")
	ErrFingerprintMismatch        = errors.New("marketplace: Ed25519 public key fingerprint mismatch")
	ErrFingerprintRequired        = errors.New("marketplace: expected Ed25519 public key fingerprint is required (F-663)")
	ErrMarketNameConfusable       = errors.New("marketplace: custom market name is confusingly similar to an existing or reserved market (F-663)")
	ErrPlatformNamespaceInCatalog = errors.New("marketplace: custom market catalog contains platform-reserved namespace (OD-105)")
	ErrKeyRotationUnauthorized    = errors.New("marketplace: new key must be signed by previous market key (F-663)")
	ErrPackageDigestMismatch      = errors.New("marketplace: package SHA-256 digest does not match signed catalog")
	ErrPluginNotFound             = errors.New("marketplace: plugin not found")
	ErrPluginRevoked              = errors.New("marketplace: plugin is suspended or revoked")
	ErrPluginDeprecated           = errors.New("marketplace: deprecated plugin cannot be newly installed (F-650)")
	ErrCompatibilityMismatch      = errors.New("marketplace: plugin is incompatible with host platform or architecture (F-650)")
	ErrPluginVerification         = errors.New("marketplace: plugin failed automated verification")
	ErrPluginNotInstalled         = errors.New("marketplace: plugin is not installed in this workspace")
	ErrConsentRequired            = errors.New("marketplace: explicit consent is required to bind plugin to agent")
	ErrConsentSummaryStale        = errors.New("marketplace: permission_summary_digest does not match current plugin version (F-651)")
	ErrIsolationRequired          = errors.New("marketplace: sandbox isolation is required (OD-65)")
	ErrReconsentRequired          = errors.New("marketplace: plugin update expands permissions or changes text and requires re-consent (OD-14, F-660)")
	ErrUpdateBlocked              = errors.New("marketplace: plugin update blocked by policy or verification (F-660)")
	ErrRiskDowngradeForbidden     = errors.New("marketplace: cannot downgrade tool risk_tier across plugin versions (F-603)")
	ErrRevocationFeedStale        = errors.New("marketplace: revocation feed is stale (fail-closed, F-641/F-610)")
	ErrOfficialMarketDisabled     = errors.New("marketplace: official market is disabled in market settings (OD-142)")
	ErrInvalidRating              = errors.New("marketplace: rating score must be between 1 and 5")
	ErrRatingIneligible           = errors.New("marketplace: account does not meet rating eligibility requirements (F-670)")
)

// GuardCheckFunc optionally delegates text inspection to the isolated guard role (GP-9).
type GuardCheckFunc func(ctx context.Context, workspaceID, text string) (*rpc.GuardCheckResp, error)

// SandboxStatusFunc optionally queries sandboxd isolation status for OD-65 checks.
type SandboxStatusFunc func(ctx context.Context) (*rpc.SandboxStatusResp, error)

// DynamicSandboxFunc optionally executes a plugin_check canary inside sandboxd (F-625).
type DynamicSandboxFunc func(ctx context.Context, m manifest.Manifest, canary string) (passed bool, detail string, err error)

// CatalogFetchFunc fetches remote marketplace catalog JSON through the egress proxy (zero net/http in marketplace).
type CatalogFetchFunc func(ctx context.Context, rawURL string) (statusCode int, body []byte, err error)

// MarketConnection stores a trusted marketplace endpoint & Ed25519 public key (E-84, D-72).
type MarketConnection struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	URL            string    `json:"url"`
	PublicKeyHex   string    `json:"public_key_hex"`
	FingerprintHex string    `json:"fingerprint_hex"`
	IsOfficial     bool      `json:"is_official"`
	AddedBy        string    `json:"added_by,omitempty"`
	LastEdition    int64     `json:"last_edition"`
	LastSyncedAt   time.Time `json:"last_synced_at"`
	Verified       bool      `json:"verified"`
	CreatedAt      time.Time `json:"created_at"`
}

// MarketSettings persists independent toggles for official market browsing vs official recall list (OD-142, OD-145).
type MarketSettings struct {
	OfficialMarketEnabled bool       `json:"official_market_enabled"`
	OfficialMirrorURL     string     `json:"official_mirror_url,omitempty"`
	OfficialRecallEnabled bool       `json:"official_recall_enabled"`
	RecallDisabledBy      string     `json:"recall_disabled_by,omitempty"`
	RecallDisabledAt      *time.Time `json:"recall_disabled_at,omitempty"`
	RecallWarning         string     `json:"recall_warning,omitempty"`
}

// AddCustomMarketInput configures strict F-663 custom market onboarding.
type AddCustomMarketInput struct {
	Name                   string
	URL                    string
	PublicKeyHex           string
	ExpectedFingerprintHex string
	AddedBy                string
	FetchRemote            bool
}

// SyncMarketResult summarizes a signed remote market catalog sync.
type SyncMarketResult struct {
	MarketName         string            `json:"market_name"`
	Edition            int64             `json:"edition"`
	EntriesProcessed   int               `json:"entries_processed"`
	RevocationsApplied int               `json:"revocations_applied"`
	Collisions         map[string]string `json:"collisions,omitempty"`
}

// VerificationFinding captures a single static/text/dynamic verification issue (CP-30).
type VerificationFinding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"` // "reject" | "warn"
	Field    string `json:"field"`
	Line     int    `json:"line,omitempty"`
	Message  string `json:"message"`
}

// VerificationStage captures one of the ordered automated verification stages (F-623..625).
type VerificationStage struct {
	Stage    string                `json:"stage"`  // "intake" | "provenance" | "static" | "text_gp9" | "dynamic_sandbox"
	Status   string                `json:"status"` // "pass" | "fail" | "skipped" | "not_applicable"
	Findings []VerificationFinding `json:"findings,omitempty"`
}

// VerificationReport is the immutable E-87 / F-627 verification report containing all 8 required sections.
type VerificationReport struct {
	PluginID           string                    `json:"plugin_id"`
	Version            string                    `json:"version"`
	MarketName         string                    `json:"market_name"`
	Passed             bool                      `json:"passed"`
	Status             string                    `json:"status"` // "passed" | "failed"
	Stages             []VerificationStage       `json:"stages"`
	Checks             []VerificationCheckItem   `json:"checks"`
	ToolResults        []ToolVerificationOutcome `json:"tool_results,omitempty"`
	ObservedBehavior   *ObservedBehaviorSummary  `json:"observed_behavior,omitempty"`
	ProvenanceInfo     *ReportProvenance         `json:"provenance_info,omitempty"`
	DependencySummary  *ReportDependencies       `json:"dependency_summary,omitempty"`
	HumanReview        string                    `json:"human_review"`
	UncheckedItems     []string                  `json:"unchecked_items"`
	RuleBundleVersion  string                    `json:"rule_bundle_version"`
	LastRescannedAt    string                    `json:"last_rescanned_at"`
	VerifiedTextDigest string                    `json:"verified_text_digest,omitempty"`
	GP9SummaryPassed   bool                      `json:"gp9_summary_passed"`
	Rescans            []RescanRecord            `json:"rescans,omitempty"`
	Summary            string                    `json:"summary"`
	ListingSummary     string                    `json:"listing_summary,omitempty"`
	ReportDigest       string                    `json:"report_digest"`
	VerifiedAt         time.Time                 `json:"verified_at"`
}

// PluginReview is a local-only installation user rating (F-670/F-671, never sent upstream).
// AccountID is persisted internally for per-account deduplication and account withdrawal deletion (OD-162),
// and MUST NEVER be exposed in PublicReviewDTO.
type PluginReview struct {
	AccountID      string     `json:"account_id,omitempty"`
	Author         string     `json:"author"`
	Score          int        `json:"score"`
	Review         string     `json:"review"`
	Version        string     `json:"version,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      *time.Time `json:"updated_at,omitempty"`
	VersionRevoked bool       `json:"version_revoked,omitempty"`
	PublisherReply string     `json:"publisher_reply,omitempty"`
	HelpfulCount   int        `json:"helpful_count,omitempty"`
}

// PublicReviewDTO is the public-facing review payload containing ZERO AccountID or WorkspaceID (F-670 MUST 6).
type PublicReviewDTO struct {
	Author         string     `json:"author"`
	Score          int        `json:"score"`
	Review         string     `json:"review"`
	Version        string     `json:"version"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      *time.Time `json:"updated_at,omitempty"`
	VersionRevoked bool       `json:"version_revoked,omitempty"`
	PublisherReply string     `json:"publisher_reply,omitempty"`
	HelpfulCount   int        `json:"helpful_count,omitempty"`
}

// RatingSummary aggregates deduplicated per-account ratings and version metrics (F-671).
type RatingSummary struct {
	Average               float64   `json:"average"`
	AccountCount          int       `json:"account_count"`
	Distribution          [5]int    `json:"distribution"` // 0=>1-star .. 4=>5-star
	CurrentVersionAverage float64   `json:"current_version_average"`
	CurrentVersionCount   int       `json:"current_version_count"`
	MajorChangeNotice     bool      `json:"major_change_notice"`
	ComputedAt            time.Time `json:"computed_at"`
	LowSample             bool      `json:"low_sample"`
	Empty                 bool      `json:"empty"`
}

// RatingEligibility explains whether an account satisfies all 4 F-670 rating rules.
type RatingEligibility struct {
	Eligible       bool   `json:"eligible"`
	Reason         string `json:"reason,omitempty"`
	RunsRemaining  int    `json:"runs_remaining,omitempty"`
	HoursRemaining int    `json:"hours_remaining,omitempty"`
}

// RatePluginInput carries eligibility context and review content for F-670 rating submission.
type RatePluginInput struct {
	WorkspaceID string
	AccountID   string
	AuthorName  string
	PluginID    string
	Version     string
	Score       int
	Review      string
	Runs        int
	FirstUsedAt time.Time
	IsPublisher bool
}

// CatalogPlugin holds a verified catalog plugin entry + manifest + permission summary + verification report.
type CatalogPlugin struct {
	Manifest            manifest.Manifest                 `json:"manifest"`
	MarketName          string                            `json:"market_name"`
	IsOfficial          bool                              `json:"is_official"`
	IsBundledPlatform   bool                              `json:"is_bundled_platform"`
	FlowSummary         string                            `json:"flow_summary"`
	Status              manifest.RevocationStatus         `json:"status"`
	ReasonCategory      manifest.RevocationReasonCategory `json:"reason_category,omitempty"`
	DigestSHA256        string                            `json:"digest_sha256"`
	SignatureVerified   bool                              `json:"signature_verified"`
	Ed25519KeyID        string                            `json:"ed25519_key_id"`
	PermissionSummary   *manifest.PermissionSummary       `json:"permission_summary,omitempty"`
	VerificationReport  VerificationReport                `json:"verification_report"`
	Reviews             []PluginReview                    `json:"reviews,omitempty"`
	PublishedAt         time.Time                         `json:"published_at,omitempty"`
	InstallCount        int                               `json:"install_count,omitempty"`
	MajorChangeFromPrev bool                              `json:"major_change_from_prev,omitempty"`
	PublisherAccountID  string                            `json:"publisher_account_id,omitempty"`
}

// DisplayName formats official plugins plainly and custom market plugins as "Name@Market" (F-663).
func (p *CatalogPlugin) DisplayName() string {
	if p.IsOfficial || p.MarketName == "" || p.MarketName == OfficialMarketName {
		return p.Manifest.Name
	}
	return fmt.Sprintf("%s@%s", p.Manifest.Name, p.MarketName)
}

// PluginInstall pins a verified plugin version & SHA-256 digest in a workspace (E-91).
type PluginInstall struct {
	ID           string    `json:"id"`
	WorkspaceID  string    `json:"workspace_id"`
	PluginID     string    `json:"plugin_id"`
	MarketName   string    `json:"market_name"`
	Version      string    `json:"version"`
	DigestSHA256 string    `json:"digest_sha256"`
	InstalledAt  time.Time `json:"installed_at"`
}

// InstallOptions configures hardened F-650 workspace installation.
type InstallOptions struct {
	WorkspaceID     string
	MarketName      string
	PluginID        string
	Version         string
	AgentID         string
	Consented       bool
	PackageBytes    []byte
	SkipCompatCheck bool
}

// InstallResult returns the created install record, declared dependencies (never auto-installed), and report.
type InstallResult struct {
	Install            *PluginInstall            `json:"install"`
	Dependencies       []manifest.DependencySpec `json:"dependencies,omitempty"`
	VerificationReport *VerificationReport       `json:"verification_report,omitempty"`
}

// PluginConsent records per-agent granular permission consent (E-92, F-651).
type PluginConsent struct {
	WorkspaceID             string              `json:"workspace_id"`
	AgentID                 string              `json:"agent_id"`
	PluginID                string              `json:"plugin_id"`
	MarketName              string              `json:"market_name,omitempty"`
	Version                 string              `json:"version,omitempty"`
	GrantedScopes           []string            `json:"granted_scopes,omitempty"`
	GrantedOptionalPerms    []string            `json:"granted_optional_perms,omitempty"`
	GrantedConnectionScopes map[string][]string `json:"granted_connection_scopes,omitempty"`
	ConsentedBy             string              `json:"consented_by,omitempty"`
	PermissionSummaryDigest string              `json:"permission_summary_digest,omitempty"`
	Status                  string              `json:"status,omitempty"` // "active" | "revoked"
	ConsentedAt             time.Time           `json:"consented_at"`
	RevokedAt               *time.Time          `json:"revoked_at,omitempty"`
}

// ConsentInput configures F-651 granular per-agent consent creation or update.
type ConsentInput struct {
	WorkspaceID             string
	AgentID                 string
	PluginID                string
	MarketName              string
	Version                 string
	GrantedScopes           []string
	GrantedOptionalPerms    []string
	GrantedConnectionScopes map[string][]string
	ConsentedBy             string
	PermissionSummaryDigest string
}

// UpdatePlan summarizes F-660 update evaluation across all 6 auto-update conditions + OD-147 verification.
type UpdatePlan struct {
	WorkspaceID          string              `json:"workspace_id"`
	MarketName           string              `json:"market_name"`
	PluginID             string              `json:"plugin_id"`
	FromVersion          string              `json:"from_version"`
	ToVersion            string              `json:"to_version"`
	EligibleForAuto      bool                `json:"eligible_for_auto"`
	RequiresReconsent    bool                `json:"requires_reconsent"`
	PermissionExpanded   bool                `json:"permission_expanded"`
	PermissionReasons    []string            `json:"permission_reasons,omitempty"`
	TextChanged          bool                `json:"text_changed"`
	StructureChanged     bool                `json:"structure_changed"`
	StructureReasons     []string            `json:"structure_reasons,omitempty"`
	AutoUpdateEnabled    bool                `json:"auto_update_enabled"`
	CustomMarketVerified bool                `json:"custom_market_verified"`
	VerificationReport   *VerificationReport `json:"verification_report,omitempty"`
	BlockReasons         []string            `json:"block_reasons,omitempty"`
	Changelog            string              `json:"changelog,omitempty"`
}

// SearchQuery filters and ranks catalog plugins for F-641 marketplace search.
type SearchQuery struct {
	Query              string
	Slot               manifest.Slot
	Kind               manifest.BlockKind
	Market             string
	Category           string
	NoNetwork          bool
	NoPayment          bool
	NoExternalOperator bool
	MinRatings         int
	Sort               string // "rating" | "popular" | "recent"
	IncludeDeprecated  bool
	InstalledOnly      bool
}

// AgentBlockRef is a lightweight descriptor used for OD-60 revocation pause evaluation.
type AgentBlockRef struct {
	ID           string
	PluginID     string
	PluginDigest string
	Kind         manifest.BlockKind
	Slot         manifest.Slot
	Enabled      bool
}

// VerifyPluginInput configures 5-stage CP-30 / F-623..627 verification.
type VerifyPluginInput struct {
	Manifest                manifest.Manifest
	MarketName              string
	WorkspaceID             string
	ListingCopy             string
	WorkspaceInstalledIDs   []string
	WorkspaceInstalledNames []string
	WorkspaceInstalledIcons []string
	// Extra policy/risk flags for OD-57 / OD-132 high-risk verification
	PublicService     bool
	PaymentAgency     bool
	BrowserSession    bool
	RelaxesPolicy     bool
	ForceDynamicCheck bool
	// PR-E additions for F-623..627
	RequireFullMeta        bool
	AllowPlatformNamespace bool
	RawPackage             []byte
	ExpectedDigestSHA256   string
	PackageSignature       string
	SignerPubKey           ed25519.PublicKey
	SigningIdentity        string
	KeyID                  string
	PackageFileCount       int
	ObservedDestinations   []string
	ObservedFiles          []string
	ObservedProcesses      []string
	ObservedToolRisks      map[string]manifest.RiskTier
	Dependencies           *ReportDependencies
	VulnerabilityFeedDown  bool
}

// Config configures the Marketplace Service (CP-28/29/30 & PR-E).
type Config struct {
	OfficialPubKey    ed25519.PublicKey
	OfficialPrivKey   ed25519.PrivateKey
	OfficialKeyID     string
	GuardCheck        GuardCheckFunc
	SandboxStatus     SandboxStatusFunc
	DynamicSandbox    DynamicSandboxFunc
	CatalogFetch      CatalogFetchFunc
	Clock             func() time.Time
	AirGappedNoRecall bool
}

// Service implements CP-28, CP-29, CP-30, and PR-E F-601..F-671 Marketplace & Verification.
type Service struct {
	officialKeyID string
	officialPub   ed25519.PublicKey
	officialPriv  ed25519.PrivateKey
	guardCheck    GuardCheckFunc
	sandboxStatus SandboxStatusFunc
	dynamicCheck  DynamicSandboxFunc
	catalogFetch  CatalogFetchFunc
	clock         func() time.Time

	mu                  sync.RWMutex
	markets             map[string]*MarketConnection              // marketName -> connection
	settings            MarketSettings                            // OD-142/OD-145 independent toggles
	plugins             map[string]*CatalogPlugin                 // pluginID -> latest entry
	pluginVersions      map[string]map[string]*CatalogPlugin      // qualifiedKey(market,id) -> version -> entry
	officialCatalog     *manifest.SignedCatalog
	revocationsByID     map[string]manifest.RevocationEntry       // pluginID or id@ver -> entry
	revocationsByDigest map[string]manifest.RevocationEntry       // digest_sha256 -> entry
	revocationFetchedAt time.Time
	airGappedNoRecall   bool
	installs            map[string]map[string]*PluginInstall      // wsID -> pluginID -> latest install
	installVersions     map[string]map[string]*PluginInstall      // wsID -> qualifiedVerKey -> install
	everInstalled       map[string]map[string]bool                // wsID -> pluginID -> ever installed (F-670)
	consents            map[string]map[string]*PluginConsent      // wsID:agentID -> pluginID -> consent
	autoUpdatePrefs     map[string]map[string]bool                // wsID -> qualifiedKey -> enabled (default true)
	deferredUpdates     map[string]map[string]string              // wsID -> qualifiedKey -> deferred version
	secretBindings      map[string]*SecretBinding                 // 4-tuple key -> secret binding (F-615)
	textRejections      map[string][]time.Time                    // pluginID -> 24h rejection timestamps (F-624)
	officialCollisions  map[string]map[string]string              // wsID -> customPluginID -> collision warning (OD-153)
}

// NewService constructs a Marketplace Service pre-seeded with the Ed25519-signed Official
// Catalog containing the 5 bundled platform blocks (OD-140/OD-142) + 3 official sample integrations.
func NewService(cfg Config) (*Service, error) {
	clk := cfg.Clock
	if clk == nil {
		clk = time.Now
	}
	pub := cfg.OfficialPubKey
	priv := cfg.OfficialPrivKey
	if len(pub) != ed25519.PublicKeySize || len(priv) != ed25519.PrivateKeySize {
		var err error
		pub, priv, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("marketplace: generate official Ed25519 key: %w", err)
		}
	}
	keyID := cfg.OfficialKeyID
	if keyID == "" {
		keyID = "dd-official-ed25519-01"
	}

	now := clk().UTC()
	fp := sha256.Sum256(pub)

	s := &Service{
		officialKeyID: keyID,
		officialPub:   pub,
		officialPriv:  priv,
		guardCheck:    cfg.GuardCheck,
		sandboxStatus: cfg.SandboxStatus,
		dynamicCheck:  cfg.DynamicSandbox,
		catalogFetch:  cfg.CatalogFetch,
		clock:         clk,
		markets:       make(map[string]*MarketConnection),
		settings: MarketSettings{
			OfficialMarketEnabled: true,
			OfficialRecallEnabled: !cfg.AirGappedNoRecall,
		},
		plugins:             make(map[string]*CatalogPlugin),
		pluginVersions:      make(map[string]map[string]*CatalogPlugin),
		revocationsByID:     make(map[string]manifest.RevocationEntry),
		revocationsByDigest: make(map[string]manifest.RevocationEntry),
		revocationFetchedAt: now,
		airGappedNoRecall:   cfg.AirGappedNoRecall,
		installs:            make(map[string]map[string]*PluginInstall),
		installVersions:     make(map[string]map[string]*PluginInstall),
		everInstalled:       make(map[string]map[string]bool),
		consents:            make(map[string]map[string]*PluginConsent),
		autoUpdatePrefs:     make(map[string]map[string]bool),
		deferredUpdates:     make(map[string]map[string]string),
		secretBindings:      make(map[string]*SecretBinding),
		textRejections:      make(map[string][]time.Time),
		officialCollisions:  make(map[string]map[string]string),
	}

	s.markets[OfficialMarketName] = &MarketConnection{
		ID:             "mkt-official",
		Name:           OfficialMarketName,
		URL:            "https://market.duckduck.local/official/catalog.v1.json",
		PublicKeyHex:   hex.EncodeToString(pub),
		FingerprintHex: hex.EncodeToString(fp[:]),
		IsOfficial:     true,
		LastEdition:    1,
		LastSyncedAt:   now,
		Verified:       true,
		CreatedAt:      now,
	}

	if err := s.seedOfficialCatalog(now); err != nil {
		return nil, err
	}
	return s, nil
}

// OfficialPublicKey returns the Ed25519 public key verifying the official catalog.
func (s *Service) OfficialPublicKey() ed25519.PublicKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(ed25519.PublicKey, len(s.officialPub))
	copy(out, s.officialPub)
	return out
}

// OfficialCatalog returns a copy of the signed official catalog.
func (s *Service) OfficialCatalog() *manifest.SignedCatalog {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.officialCatalog == nil {
		return nil
	}
	cp := *s.officialCatalog
	cp.Entries = append([]manifest.CatalogEntry(nil), s.officialCatalog.Entries...)
	return &cp
}

// SignCatalog signs a SignedCatalog using canonicaljson.HashV1 and privKey.
func SignCatalog(cat *manifest.SignedCatalog, privKey ed25519.PrivateKey) ([]byte, error) {
	if cat == nil {
		return nil, errors.New("marketplace: nil catalog")
	}
	unsigned := *cat
	unsigned.Signature = ""
	_, canonical, err := canonicaljson.HashV1(unsigned)
	if err != nil {
		return nil, fmt.Errorf("marketplace: canonicalize catalog: %w", err)
	}
	sig := ed25519.Sign(privKey, canonical)
	cat.Signature = hex.EncodeToString(sig)
	return canonical, nil
}

// SignRevocationList signs a RevocationList using canonicaljson.HashV1 and privKey (F-661/F-663).
func SignRevocationList(rl *manifest.RevocationList, privKey ed25519.PrivateKey) ([]byte, error) {
	if rl == nil {
		return nil, errors.New("marketplace: nil revocation list")
	}
	unsigned := *rl
	unsigned.Signature = ""
	_, canonical, err := canonicaljson.HashV1(unsigned)
	if err != nil {
		return nil, fmt.Errorf("marketplace: canonicalize revocation list: %w", err)
	}
	sig := ed25519.Sign(privKey, canonical)
	rl.Signature = hex.EncodeToString(sig)
	return canonical, nil
}

// VerifyCatalog validates a SignedCatalog against the market's trusted Ed25519 public key,
// enforcing signature validity, monotonic anti-rollback edition numbers, expiration, and
// package SHA-256 digest matching (QA-14).
func (s *Service) VerifyCatalog(marketName string, cat *manifest.SignedCatalog, packagePayloads map[string][]byte) error {
	if cat == nil {
		return fmt.Errorf("%w: nil catalog", manifest.ErrInvalidSignature)
	}

	s.mu.RLock()
	mkt, ok := s.markets[marketName]
	var pubKey ed25519.PublicKey
	var lastEdition int64
	if ok {
		rawPub, _ := hex.DecodeString(mkt.PublicKeyHex)
		pubKey = ed25519.PublicKey(rawPub)
		lastEdition = mkt.LastEdition
	}
	s.mu.RUnlock()

	if !ok {
		return fmt.Errorf("%w: %s", ErrMarketNotFound, marketName)
	}

	unsigned := *cat
	unsigned.Signature = ""
	_, canonical, err := canonicaljson.HashV1(unsigned)
	if err != nil {
		return fmt.Errorf("marketplace: canonicalize catalog: %w", err)
	}

	now := s.clock().UTC()
	if err := manifest.VerifyCatalog(cat, pubKey, canonical, now, lastEdition); err != nil {
		return err
	}

	// Verify package SHA-256 digests for all supplied package payloads (QA-14).
	for _, entry := range cat.Entries {
		if payload, supplied := packagePayloads[entry.ID]; supplied {
			got := manifest.ComputeDigestSHA256(payload)
			expected := normalizeDigest(entry.DigestSHA256)
			if got != expected {
				return fmt.Errorf("%w: plugin %s expected %s, got %s", ErrPackageDigestMismatch, entry.ID, expected, got)
			}
		}
	}

	// Update monotonic edition watermark & process embedded revocations if any.
	s.mu.Lock()
	if m, exists := s.markets[marketName]; exists {
		if cat.CatalogVersion > m.LastEdition {
			m.LastEdition = cat.CatalogVersion
		}
		m.LastSyncedAt = now
	}
	s.mu.Unlock()

	if cat.Revocations != nil {
		for _, rev := range cat.Revocations.Entries {
			s.ApplyRevocation(rev)
		}
		s.mu.Lock()
		s.revocationFetchedAt = now
		s.mu.Unlock()
	}

	return nil
}

// GetMarketSettings returns the current official market & recall list settings (OD-142, OD-145).
func (s *Service) GetMarketSettings() MarketSettings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := s.settings
	if st.RecallDisabledAt != nil {
		cp := *st.RecallDisabledAt
		st.RecallDisabledAt = &cp
	}
	if !st.OfficialRecallEnabled {
		st.RecallWarning = RecallDisabledNotice
	} else {
		st.RecallWarning = ""
	}
	return st
}

// UpdateMarketSettings updates OfficialMarketEnabled and optional OfficialMirrorURL.
// Per OD-142 MUST NOT 7, disabling the official market NEVER disables OfficialRecallEnabled!
func (s *Service) UpdateMarketSettings(officialEnabled bool, mirrorURL string) (MarketSettings, error) {
	trimmed := strings.TrimSpace(mirrorURL)
	if trimmed != "" {
		u, err := url.Parse(trimmed)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return MarketSettings{}, ErrInvalidMarketURL
		}
	}

	s.mu.Lock()
	s.settings.OfficialMarketEnabled = officialEnabled
	s.settings.OfficialMirrorURL = trimmed
	if mkt := s.markets[OfficialMarketName]; mkt != nil && trimmed != "" {
		mkt.URL = trimmed
	}
	st := s.settings
	if !st.OfficialRecallEnabled {
		st.RecallWarning = RecallDisabledNotice
	}
	s.mu.Unlock()
	return st, nil
}

// SetOfficialRecallEnabled independently enables or disables the official revocation list feed (OD-142, OD-145).
func (s *Service) SetOfficialRecallEnabled(enabled bool, actorID string) MarketSettings {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settings.OfficialRecallEnabled = enabled
	if !enabled {
		now := s.clock().UTC()
		s.settings.RecallDisabledBy = strings.TrimSpace(actorID)
		s.settings.RecallDisabledAt = &now
		s.settings.RecallWarning = RecallDisabledNotice
	} else {
		s.settings.RecallDisabledBy = ""
		s.settings.RecallDisabledAt = nil
		s.settings.RecallWarning = ""
	}
	st := s.settings
	if st.RecallDisabledAt != nil {
		cp := *st.RecallDisabledAt
		st.RecallDisabledAt = &cp
	}
	return st
}

// AddCustomMarket registers an admin-verified custom marketplace with manual Ed25519 pubkey (backward-compatible).
func (s *Service) AddCustomMarket(name, rawURL, pubKeyHex, expectedFingerprintHex string) (*MarketConnection, error) {
	cleanName := strings.ToLower(strings.TrimSpace(name))
	if cleanName == "" || cleanName == OfficialMarketName {
		return nil, ErrReservedMarketName
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, ErrInvalidMarketURL
	}
	rawPub, err := hex.DecodeString(strings.TrimSpace(pubKeyHex))
	if err != nil || len(rawPub) != ed25519.PublicKeySize {
		return nil, ErrInvalidPublicKey
	}
	fp := sha256.Sum256(rawPub)
	fpHex := hex.EncodeToString(fp[:])
	if trimmed := strings.TrimSpace(expectedFingerprintHex); trimmed != "" && !strings.EqualFold(trimmed, fpHex) {
		return nil, ErrFingerprintMismatch
	}

	now := s.clock().UTC()
	conn := &MarketConnection{
		ID:             "mkt-" + cleanName,
		Name:           cleanName,
		URL:            strings.TrimSpace(rawURL),
		PublicKeyHex:   strings.ToLower(strings.TrimSpace(pubKeyHex)),
		FingerprintHex: fpHex,
		IsOfficial:     false,
		LastEdition:    0,
		LastSyncedAt:   now,
		Verified:       true,
		CreatedAt:      now,
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.markets[cleanName]; exists {
		return nil, ErrMarketExists
	}
	if isMarketNameConfusableLocked(cleanName, s.markets) {
		return nil, ErrMarketNameConfusable
	}
	s.markets[cleanName] = conn
	cp := *conn
	return &cp, nil
}

// AddCustomMarketWithOptions enforces full F-663 / OD-65 / OD-105 / OD-132 custom market onboarding:
// mandatory fingerprint verification, confusable/typosquat name rejection, fail-closed sandbox isolation check,
// and optional remote catalog fetch + Ed25519 verification + platform-namespace rejection.
func (s *Service) AddCustomMarketWithOptions(ctx context.Context, in AddCustomMarketInput) (*MarketConnection, error) {
	cleanName := strings.ToLower(strings.TrimSpace(in.Name))
	if cleanName == "" || cleanName == OfficialMarketName || cleanName == "platform" || cleanName == "duckduck" {
		return nil, ErrReservedMarketName
	}
	u, err := url.Parse(strings.TrimSpace(in.URL))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, ErrInvalidMarketURL
	}
	rawPub, err := hex.DecodeString(strings.TrimSpace(in.PublicKeyHex))
	if err != nil || len(rawPub) != ed25519.PublicKeySize {
		return nil, ErrInvalidPublicKey
	}
	expectedFP := strings.TrimSpace(in.ExpectedFingerprintHex)
	if expectedFP == "" {
		return nil, ErrFingerprintRequired
	}
	fp := sha256.Sum256(rawPub)
	fpHex := hex.EncodeToString(fp[:])
	if !strings.EqualFold(expectedFP, fpHex) {
		return nil, ErrFingerprintMismatch
	}

	// OD-65 / OD-132: Fail-closed sandbox isolation requirement before onboarding custom market.
	if s.sandboxStatus == nil {
		return nil, ErrIsolationRequired
	}
	st, err := s.sandboxStatus(ctx)
	if err != nil || st == nil || st.Mode == rpc.IsolationNone {
		return nil, ErrIsolationRequired
	}

	s.mu.RLock()
	_, exists := s.markets[cleanName]
	confusable := isMarketNameConfusableLocked(cleanName, s.markets)
	s.mu.RUnlock()
	if exists {
		return nil, ErrMarketExists
	}
	if confusable {
		return nil, ErrMarketNameConfusable
	}

	var fetchedCat *manifest.SignedCatalog
	if in.FetchRemote {
		if s.catalogFetch == nil {
			return nil, errors.New("marketplace: catalog fetcher unavailable (fail-closed)")
		}
		code, body, err := s.catalogFetch(ctx, strings.TrimSpace(in.URL))
		if err != nil {
			return nil, fmt.Errorf("marketplace: fetch custom catalog: %w", err)
		}
		if code < 200 || code >= 300 {
			return nil, fmt.Errorf("marketplace: custom catalog HTTP status %d", code)
		}
		var cat manifest.SignedCatalog
		if err := json.Unmarshal(body, &cat); err != nil {
			return nil, fmt.Errorf("marketplace: parse custom catalog: %w", err)
		}
		// OD-105: Reject the ENTIRE custom market if any entry declares a platform-reserved namespace!
		for _, entry := range cat.Entries {
			if manifest.IsPlatformNamespace(entry.ID) {
				return nil, fmt.Errorf("%w: %s", ErrPlatformNamespaceInCatalog, entry.ID)
			}
		}
		unsigned := cat
		unsigned.Signature = ""
		_, canonical, err := canonicaljson.HashV1(unsigned)
		if err != nil {
			return nil, fmt.Errorf("marketplace: canonicalize custom catalog: %w", err)
		}
		now := s.clock().UTC()
		if err := manifest.VerifyCatalog(&cat, ed25519.PublicKey(rawPub), canonical, now, 0); err != nil {
			return nil, err
		}
		fetchedCat = &cat
	}

	now := s.clock().UTC()
	conn := &MarketConnection{
		ID:             "mkt-" + cleanName,
		Name:           cleanName,
		URL:            strings.TrimSpace(in.URL),
		PublicKeyHex:   strings.ToLower(strings.TrimSpace(in.PublicKeyHex)),
		FingerprintHex: fpHex,
		IsOfficial:     false,
		AddedBy:        strings.TrimSpace(in.AddedBy),
		LastEdition:    0,
		LastSyncedAt:   now,
		Verified:       true,
		CreatedAt:      now,
	}
	if fetchedCat != nil {
		conn.LastEdition = fetchedCat.CatalogVersion
	}

	s.mu.Lock()
	if _, dup := s.markets[cleanName]; dup {
		s.mu.Unlock()
		return nil, ErrMarketExists
	}
	if isMarketNameConfusableLocked(cleanName, s.markets) {
		s.mu.Unlock()
		return nil, ErrMarketNameConfusable
	}
	s.markets[cleanName] = conn
	if fetchedCat != nil {
		s.applyFetchedCatalogEntriesLocked(cleanName, fetchedCat, now)
	}
	cp := *conn
	s.mu.Unlock()

	if fetchedCat != nil && fetchedCat.Revocations != nil {
		for _, rev := range fetchedCat.Revocations.Entries {
			s.ApplyRevocation(rev)
		}
	}
	return &cp, nil
}

// SyncCustomMarket fetches and verifies the latest signed catalog for marketName via CatalogFetchFunc (F-663).
func (s *Service) SyncCustomMarket(ctx context.Context, marketName string) (*SyncMarketResult, error) {
	if s.catalogFetch == nil {
		return nil, errors.New("marketplace: catalog fetcher unavailable (fail-closed)")
	}
	s.mu.RLock()
	mkt, ok := s.markets[marketName]
	var mktURL string
	var isOfficial bool
	if ok {
		mktURL = mkt.URL
		isOfficial = mkt.IsOfficial
	}
	s.mu.RUnlock()
	if !ok {
		return nil, ErrMarketNotFound
	}

	code, body, err := s.catalogFetch(ctx, mktURL)
	if err != nil {
		return nil, fmt.Errorf("marketplace: fetch catalog %s: %w", marketName, err)
	}
	if code < 200 || code >= 300 {
		return nil, fmt.Errorf("marketplace: catalog %s returned HTTP %d", marketName, code)
	}
	var cat manifest.SignedCatalog
	if err := json.Unmarshal(body, &cat); err != nil {
		return nil, fmt.Errorf("marketplace: parse catalog %s: %w", marketName, err)
	}
	if !isOfficial {
		for _, entry := range cat.Entries {
			if manifest.IsPlatformNamespace(entry.ID) {
				return nil, fmt.Errorf("%w: %s", ErrPlatformNamespaceInCatalog, entry.ID)
			}
		}
	}
	if err := s.VerifyCatalog(marketName, &cat, nil); err != nil {
		return nil, err
	}

	now := s.clock().UTC()
	s.mu.Lock()
	s.applyFetchedCatalogEntriesLocked(marketName, &cat, now)
	s.mu.Unlock()

	revCount := 0
	if cat.Revocations != nil {
		revCount = len(cat.Revocations.Entries)
	}
	return &SyncMarketResult{
		MarketName:         marketName,
		Edition:            cat.CatalogVersion,
		EntriesProcessed:   len(cat.Entries),
		RevocationsApplied: revCount,
	}, nil
}

func (s *Service) applyFetchedCatalogEntriesLocked(marketName string, cat *manifest.SignedCatalog, now time.Time) {
	for _, entry := range cat.Entries {
		qk := qualifiedKey(marketName, entry.ID)
		if s.pluginVersions[qk] == nil {
			s.pluginVersions[qk] = make(map[string]*CatalogPlugin)
		}
		normDig := normalizeDigest(entry.DigestSHA256)
		if existing, ok := s.pluginVersions[qk][entry.Version]; ok {
			existing.Status = entry.Status
			if normDig != "" {
				existing.DigestSHA256 = normDig
			}
			continue
		}
		p := &CatalogPlugin{
			Manifest: manifest.Manifest{
				ID:           entry.ID,
				Name:         extractSlug(entry.ID),
				Version:      entry.Version,
				Market:       marketName,
				DigestSHA256: normDig,
			},
			MarketName:        marketName,
			IsOfficial:        marketName == OfficialMarketName,
			Status:            entry.Status,
			DigestSHA256:      normDig,
			SignatureVerified: true,
			Ed25519KeyID:      cat.KeyID,
			PublishedAt:       now,
		}
		s.pluginVersions[qk][entry.Version] = p
		if cur, exists := s.plugins[entry.ID]; !exists || (cur.MarketName == marketName && manifest.CompareSemVer(entry.Version, cur.Manifest.Version) >= 0) {
			s.plugins[entry.ID] = p
		}
	}
}

// ConfirmMarketKeyRotation rotates a custom market's Ed25519 public key ONLY when the new key is signed
// by the previous trusted market key AND matches the admin-confirmed fingerprint (F-663).
func (s *Service) ConfirmMarketKeyRotation(marketName, newPubKeyHex, newFingerprintHex, oldKeySig string) error {
	cleanHex := strings.ToLower(strings.TrimSpace(newPubKeyHex))
	rawNewPub, err := hex.DecodeString(cleanHex)
	if err != nil || len(rawNewPub) != ed25519.PublicKeySize {
		return ErrInvalidPublicKey
	}
	expectedFP := strings.TrimSpace(newFingerprintHex)
	if expectedFP == "" {
		return ErrFingerprintRequired
	}
	fp := sha256.Sum256(rawNewPub)
	fpHex := hex.EncodeToString(fp[:])
	if !strings.EqualFold(expectedFP, fpHex) {
		return ErrFingerprintMismatch
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	mkt, ok := s.markets[marketName]
	if !ok {
		return ErrMarketNotFound
	}
	if mkt.IsOfficial {
		return ErrReservedMarketName
	}
	rawOldPub, err := hex.DecodeString(mkt.PublicKeyHex)
	if err != nil || len(rawOldPub) != ed25519.PublicKeySize {
		return ErrInvalidPublicKey
	}
	// Accept old-key signature over either raw 32-byte new pubkey or lowercase hex string.
	if errRaw := manifest.VerifyEd25519(ed25519.PublicKey(rawOldPub), rawNewPub, oldKeySig); errRaw != nil {
		if errHex := manifest.VerifyEd25519(ed25519.PublicKey(rawOldPub), []byte(cleanHex), oldKeySig); errHex != nil {
			return fmt.Errorf("%w: %v", ErrKeyRotationUnauthorized, errRaw)
		}
	}
	mkt.PublicKeyHex = cleanHex
	mkt.FingerprintHex = fpHex
	mkt.LastSyncedAt = s.clock().UTC()
	return nil
}

// ScanOfficialNameCollisions checks custom-market plugins already installed in wsID against the current
// official catalog (OD-153 post-sync rule). It NEVER stops running plugins; it returns warnings for management UI.
func (s *Service) ScanOfficialNameCollisions(wsID string) map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()

	var officialIDs, officialNames []string
	for _, p := range s.plugins {
		if p != nil && p.IsOfficial {
			officialIDs = append(officialIDs, p.Manifest.ID)
			officialNames = append(officialNames, p.Manifest.Name)
		}
	}

	warnings := make(map[string]string)
	for _, inst := range s.installs[wsID] {
		if inst == nil || inst.MarketName == "" || inst.MarketName == OfficialMarketName {
			continue
		}
		p := s.findPluginLocked(inst.MarketName, inst.PluginID, inst.Version)
		if p == nil {
			continue
		}
		if findings := CheckTyposquat(p.Manifest.ID, p.Manifest.Name, officialIDs, officialNames); len(findings) > 0 {
			warnings[p.Manifest.ID] = fmt.Sprintf("이름이 비슷한 공식 Plugin이 있다 (%s)", findings[0].Message)
		}
	}
	if len(warnings) > 0 {
		s.officialCollisions[wsID] = warnings
	} else {
		delete(s.officialCollisions, wsID)
	}
	out := make(map[string]string, len(warnings))
	for k, v := range warnings {
		out[k] = v
	}
	return out
}

// RemoveCustomMarket removes a custom market and suspends all plugins installed from it (OD-140).
func (s *Service) RemoveCustomMarket(nameOrID string) error {
	_, err := s.RemoveCustomMarketWithAffected(nameOrID)
	return err
}

// RemoveCustomMarketWithAffected removes a custom market, suspends all plugins from it,
// and returns the sorted list of affected plugin IDs so callers can invalidate caches and run OD-60 checks.
func (s *Service) RemoveCustomMarketWithAffected(nameOrID string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var targetName string
	for name, m := range s.markets {
		if name == nameOrID || m.ID == nameOrID {
			if m.IsOfficial {
				return nil, ErrReservedMarketName
			}
			targetName = name
			break
		}
	}
	if targetName == "" {
		return nil, ErrMarketNotFound
	}
	delete(s.markets, targetName)
	now := s.clock().UTC()
	affectedSet := make(map[string]bool)

	suspendPlugin := func(id string, p *CatalogPlugin) {
		p.Status = manifest.StatusSuspended
		p.ReasonCategory = manifest.ReasonAuthorRequest
		affectedSet[id] = true
		s.revocationsByID[id] = manifest.RevocationEntry{
			ID:             id,
			Version:        p.Manifest.Version,
			DigestSHA256:   p.DigestSHA256,
			Status:         manifest.StatusSuspended,
			ReasonCategory: manifest.ReasonAuthorRequest,
			RevokedAt:      now,
		}
	}
	for id, p := range s.plugins {
		if p != nil && p.MarketName == targetName {
			suspendPlugin(id, p)
		}
	}
	for _, vers := range s.pluginVersions {
		for _, p := range vers {
			if p != nil && p.MarketName == targetName {
				suspendPlugin(p.Manifest.ID, p)
			}
		}
	}
	affected := make([]string, 0, len(affectedSet))
	for id := range affectedSet {
		affected = append(affected, id)
	}
	sort.Strings(affected)
	return affected, nil
}

// ListMarkets returns all registered marketplaces including the official market.
func (s *Service) ListMarkets() []*MarketConnection {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*MarketConnection, 0, len(s.markets))
	for _, m := range s.markets {
		cp := *m
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsOfficial != out[j].IsOfficial {
			return out[i].IsOfficial
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// ListCustomMarkets returns all non-official registered marketplaces.
func (s *Service) ListCustomMarkets() []*MarketConnection {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*MarketConnection, 0)
	for _, m := range s.markets {
		if !m.IsOfficial {
			cp := *m
			out = append(out, &cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// RegisterCustomPlugin verifies and registers a plugin from a registered custom market.
func (s *Service) RegisterCustomPlugin(ctx context.Context, in VerifyPluginInput, rawPackage []byte) (*CatalogPlugin, *VerificationReport, error) {
	if in.MarketName == "" || in.MarketName == OfficialMarketName {
		return nil, nil, ErrReservedMarketName
	}
	s.mu.RLock()
	mkt, ok := s.markets[in.MarketName]
	s.mu.RUnlock()
	if !ok {
		return nil, nil, ErrMarketNotFound
	}

	in.RawPackage = rawPackage
	report, err := s.VerifyPlugin(ctx, in)
	if err != nil {
		return nil, &report, err
	}
	if !report.Passed {
		return nil, &report, fmt.Errorf("%w: %s", ErrPluginVerification, report.Summary)
	}

	digest := manifest.ComputeDigestSHA256(rawPackage)
	if len(rawPackage) == 0 {
		rawM, _ := json.Marshal(in.Manifest)
		digest = manifest.ComputeDigestSHA256(rawM)
	}
	in.Manifest.Market = in.MarketName
	in.Manifest.DigestSHA256 = digest
	permSummary, _ := buildPermissionSummaryFromReport(&in.Manifest, report)

	p := &CatalogPlugin{
		Manifest:           in.Manifest,
		MarketName:         in.MarketName,
		IsOfficial:         false,
		IsBundledPlatform:  false,
		FlowSummary:        in.Manifest.Summary,
		Status:             manifest.StatusPublished,
		DigestSHA256:       digest,
		SignatureVerified:  true,
		Ed25519KeyID:       "custom-" + mkt.Name,
		PermissionSummary:  permSummary,
		VerificationReport: report,
		PublishedAt:        s.clock().UTC(),
	}

	s.mu.Lock()
	// Check if digest was previously revoked officially (OD-140 digest-level revocation!).
	if rev, revoked := s.revocationsByDigest[digest]; revoked && (rev.Status == manifest.StatusRevoked || rev.Status == manifest.StatusSuspended) {
		p.Status = rev.Status
		p.ReasonCategory = rev.ReasonCategory
		s.mu.Unlock()
		return nil, &report, fmt.Errorf("%w: package digest %s is revoked", ErrPluginRevoked, digest)
	}
	if err := s.registerPluginVersionLocked(p); err != nil {
		s.mu.Unlock()
		return nil, &report, err
	}
	s.mu.Unlock()
	return clonePlugin(p), &report, nil
}

// RegisterPluginVersion registers a specific plugin version in the multi-version catalog.
// Enforces F-603 MUST 8 (forbids downgrading any tool block's risk_tier compared to a prior version).
func (s *Service) RegisterPluginVersion(p *CatalogPlugin) error {
	if p == nil || p.Manifest.ID == "" || p.Manifest.Version == "" {
		return errors.New("marketplace: plugin id and version are required")
	}
	cp := clonePlugin(p)
	if cp.MarketName == "" {
		cp.MarketName = OfficialMarketName
	}
	if cp.Manifest.Market == "" {
		cp.Manifest.Market = cp.MarketName
	}
	if cp.Status == "" {
		cp.Status = manifest.StatusPublished
	}
	if cp.PublishedAt.IsZero() {
		cp.PublishedAt = s.clock().UTC()
	}
	if cp.DigestSHA256 == "" {
		rawM, _ := json.Marshal(cp.Manifest)
		cp.DigestSHA256 = manifest.ComputeDigestSHA256(rawM)
	}
	if cp.PermissionSummary == nil {
		cp.PermissionSummary, _ = buildPermissionSummaryFromReport(&cp.Manifest, cp.VerificationReport)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	return s.registerPluginVersionLocked(cp)
}

func (s *Service) registerPluginVersionLocked(p *CatalogPlugin) error {
	qk := qualifiedKey(p.MarketName, p.Manifest.ID)
	vers := s.pluginVersions[qk]
	if vers == nil {
		vers = make(map[string]*CatalogPlugin)
		s.pluginVersions[qk] = vers
	}

	// Find the highest prior version (< p.Manifest.Version) for F-603 MUST 8 & F-671 MajorChangeNotice.
	var prev *CatalogPlugin
	for v, existing := range vers {
		if manifest.CompareSemVer(v, p.Manifest.Version) < 0 {
			if prev == nil || manifest.CompareSemVer(v, prev.Manifest.Version) > 0 {
				prev = existing
			}
		}
	}
	if prev != nil {
		// F-603 MUST 8: Tool risk_tier MUST NEVER be downgraded across versions.
		prevTools := make(map[string]manifest.RiskTier)
		for _, ob := range prev.Manifest.Blocks {
			if ob.Kind == manifest.BlockKindTool {
				prevTools[ob.ID] = ob.RiskTier
			}
		}
		for _, nb := range p.Manifest.Blocks {
			if nb.Kind != manifest.BlockKindTool {
				continue
			}
			if oldRisk, existed := prevTools[nb.ID]; existed && riskTierRank(nb.RiskTier) < riskTierRank(oldRisk) {
				return fmt.Errorf("%w: tool %q downgraded from %s to %s", ErrRiskDowngradeForbidden, nb.ID, oldRisk, nb.RiskTier)
			}
		}
		if expanded, _ := ComparePermissions(prev.Manifest, p.Manifest); expanded {
			p.MajorChangeFromPrev = true
		}
		// Preserve existing reviews across versions on the latest catalog projection.
		if len(p.Reviews) == 0 && len(prev.Reviews) > 0 {
			p.Reviews = append([]PluginReview(nil), prev.Reviews...)
		}
	}

	vers[p.Manifest.Version] = p
	cur, exists := s.plugins[p.Manifest.ID]
	if !exists || (cur.MarketName == p.MarketName && manifest.CompareSemVer(p.Manifest.Version, cur.Manifest.Version) >= 0) {
		s.plugins[p.Manifest.ID] = p
	}
	return nil
}

// InstallPlugin installs the latest version of pluginID into wsID and optionally grants per-agent consent (backward-compatible).
func (s *Service) InstallPlugin(ctx context.Context, wsID, pluginID, agentID string, consented bool) (*PluginInstall, error) {
	res, err := s.InstallPluginDetailed(ctx, InstallOptions{
		WorkspaceID: wsID,
		PluginID:    pluginID,
		AgentID:     agentID,
		Consented:   consented,
	})
	if err != nil {
		return nil, err
	}
	return res.Install, nil
}

// InstallPluginDetailed implements hardened F-650 workspace installation:
// enforces published status (rejecting deprecated/suspended/revoked), SHA-256 digest match,
// platform & host CPU architecture compatibility, fail-closed sandbox isolation for container or custom plugins,
// full local verification + OD-153 cross-market workspace collision checks for custom plugins,
// and reports dependencies without ever auto-installing them.
func (s *Service) InstallPluginDetailed(ctx context.Context, opts InstallOptions) (*InstallResult, error) {
	s.mu.RLock()
	p := s.findPluginLocked(opts.MarketName, opts.PluginID, opts.Version)
	var pCopy *CatalogPlugin
	var wsInstalledIDs, wsInstalledNames, wsInstalledIcons []string
	if p != nil {
		pCopy = clonePlugin(p)
		for instID, inst := range s.installs[opts.WorkspaceID] {
			if inst == nil {
				continue
			}
			// OD-153: Compare against OTHER markets installed in this workspace (same market same ID is allowed for upgrades).
			if inst.MarketName != p.MarketName {
				wsInstalledIDs = append(wsInstalledIDs, instID)
				if existingP := s.findPluginLocked(inst.MarketName, instID, inst.Version); existingP != nil {
					wsInstalledNames = append(wsInstalledNames, existingP.Manifest.Name)
					wsInstalledIcons = append(wsInstalledIcons, existingP.Manifest.Icon)
				}
			}
		}
	}
	revByID, hasRevID := s.revocationsByID[opts.PluginID]
	var revByVer manifest.RevocationEntry
	var hasRevVer bool
	var revByDig manifest.RevocationEntry
	var hasRevDig bool
	if pCopy != nil {
		revByVer, hasRevVer = s.revocationsByID[opts.PluginID+"@"+pCopy.Manifest.Version]
		revByDig, hasRevDig = s.revocationsByDigest[pCopy.DigestSHA256]
	}
	officialEnabled := s.settings.OfficialMarketEnabled
	s.mu.RUnlock()

	if pCopy == nil {
		return nil, fmt.Errorf("%w: %s", ErrPluginNotFound, opts.PluginID)
	}
	if pCopy.IsOfficial && !pCopy.IsBundledPlatform && !officialEnabled {
		return nil, ErrOfficialMarketDisabled
	}

	// Enforce revocation & status gate: ONLY "published" can be newly installed (F-650).
	if pCopy.Status == manifest.StatusRevoked || pCopy.Status == manifest.StatusSuspended ||
		(hasRevID && (revByID.Status == manifest.StatusRevoked || revByID.Status == manifest.StatusSuspended)) ||
		(hasRevVer && (revByVer.Status == manifest.StatusRevoked || revByVer.Status == manifest.StatusSuspended)) ||
		(hasRevDig && (revByDig.Status == manifest.StatusRevoked || revByDig.Status == manifest.StatusSuspended)) {
		return nil, fmt.Errorf("%w: %s", ErrPluginRevoked, opts.PluginID)
	}
	if pCopy.Status == manifest.StatusDeprecated ||
		(hasRevID && revByID.Status == manifest.StatusDeprecated) ||
		(hasRevVer && revByVer.Status == manifest.StatusDeprecated) {
		return nil, fmt.Errorf("%w: %s@%s", ErrPluginDeprecated, opts.PluginID, pCopy.Manifest.Version)
	}

	// Package SHA-256 digest re-verification when package bytes are provided (F-650, QA-14).
	if len(opts.PackageBytes) > 0 {
		gotDigest := manifest.ComputeDigestSHA256(opts.PackageBytes)
		expectedDigest := normalizeDigest(pCopy.DigestSHA256)
		if expectedDigest != "" && gotDigest != expectedDigest {
			return nil, fmt.Errorf("%w: expected %s, got %s", ErrPackageDigestMismatch, expectedDigest, gotDigest)
		}
	}

	// Compatibility & CPU architecture check (F-650).
	if !opts.SkipCompatCheck {
		if err := checkPluginCompatibility(pCopy.Manifest); err != nil {
			return nil, err
		}
	}

	// Fail-closed OD-65 sandbox isolation gate for container OR custom-market plugins.
	// Official declarative plugins succeed even under no_isolation!
	if pCopy.Manifest.Runtime == manifest.RuntimeContainer || !pCopy.IsOfficial {
		if s.sandboxStatus == nil {
			return nil, ErrIsolationRequired
		}
		st, err := s.sandboxStatus(ctx)
		if err != nil || st == nil || st.Mode == rpc.IsolationNone {
			return nil, ErrIsolationRequired
		}
	}

	// Custom market plugins MUST pass full local automated verification + workspace OD-153 collision check (F-663).
	rep := pCopy.VerificationReport
	if !pCopy.IsOfficial {
		var err error
		rep, err = s.VerifyPlugin(ctx, VerifyPluginInput{
			Manifest:                pCopy.Manifest,
			MarketName:              pCopy.MarketName,
			WorkspaceID:             opts.WorkspaceID,
			WorkspaceInstalledIDs:   wsInstalledIDs,
			WorkspaceInstalledNames: wsInstalledNames,
			WorkspaceInstalledIcons: wsInstalledIcons,
			RawPackage:              opts.PackageBytes,
			ExpectedDigestSHA256:    pCopy.DigestSHA256,
		})
		if err != nil || !rep.Passed {
			return nil, fmt.Errorf("%w: %s", ErrPluginVerification, rep.Summary)
		}
	}

	if opts.AgentID != "" && !opts.Consented {
		return nil, ErrConsentRequired
	}

	now := s.clock().UTC()
	inst := &PluginInstall{
		ID:           fmt.Sprintf("inst-%s-%s-%s", opts.WorkspaceID, opts.PluginID, pCopy.Manifest.Version),
		WorkspaceID:  opts.WorkspaceID,
		PluginID:     opts.PluginID,
		MarketName:   pCopy.MarketName,
		Version:      pCopy.Manifest.Version,
		DigestSHA256: pCopy.DigestSHA256,
		InstalledAt:  now,
	}

	s.mu.Lock()
	if s.installs[opts.WorkspaceID] == nil {
		s.installs[opts.WorkspaceID] = make(map[string]*PluginInstall)
	}
	s.installs[opts.WorkspaceID][opts.PluginID] = inst

	if s.installVersions[opts.WorkspaceID] == nil {
		s.installVersions[opts.WorkspaceID] = make(map[string]*PluginInstall)
	}
	vk := qualifiedVerKey(pCopy.MarketName, opts.PluginID, pCopy.Manifest.Version)
	instVerCopy := *inst
	s.installVersions[opts.WorkspaceID][vk] = &instVerCopy

	if s.everInstalled[opts.WorkspaceID] == nil {
		s.everInstalled[opts.WorkspaceID] = make(map[string]bool)
	}
	s.everInstalled[opts.WorkspaceID][opts.PluginID] = true

	if liveP := s.findPluginLocked(pCopy.MarketName, opts.PluginID, pCopy.Manifest.Version); liveP != nil {
		liveP.InstallCount++
		if !pCopy.IsOfficial {
			liveP.VerificationReport = rep
		}
	}

	if opts.AgentID != "" && opts.Consented {
		cKey := consentKey(opts.WorkspaceID, opts.AgentID)
		if s.consents[cKey] == nil {
			s.consents[cKey] = make(map[string]*PluginConsent)
		}
		var digest string
		if pCopy.PermissionSummary != nil {
			digest = pCopy.PermissionSummary.DigestSHA256
		}
		s.consents[cKey][opts.PluginID] = &PluginConsent{
			WorkspaceID:             opts.WorkspaceID,
			AgentID:                 opts.AgentID,
			PluginID:                opts.PluginID,
			MarketName:              pCopy.MarketName,
			Version:                 pCopy.Manifest.Version,
			PermissionSummaryDigest: digest,
			Status:                  ConsentStatusActive,
			ConsentedAt:             now,
		}
	}
	s.mu.Unlock()

	cpInst := *inst
	deps := append([]manifest.DependencySpec(nil), pCopy.Manifest.Dependencies...)
	repCopy := cloneVerificationReport(rep)
	return &InstallResult{
		Install:            &cpInst,
		Dependencies:       deps, // Declared dependencies are returned to UI, NEVER auto-installed (F-650)!
		VerificationReport: &repCopy,
	}, nil
}

// InstalledPlugins returns all active plugin installs (including multi-version installs) in wsID.
func (s *Service) InstalledPlugins(wsID string) []*PluginInstall {
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := make(map[string]bool)
	var out []*PluginInstall
	for vk, inst := range s.installVersions[wsID] {
		if inst != nil {
			seen[vk] = true
			cp := *inst
			out = append(out, &cp)
		}
	}
	for _, inst := range s.installs[wsID] {
		if inst != nil {
			vk := qualifiedVerKey(inst.MarketName, inst.PluginID, inst.Version)
			if !seen[vk] {
				cp := *inst
				out = append(out, &cp)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].PluginID != out[j].PluginID {
			return out[i].PluginID < out[j].PluginID
		}
		return manifest.CompareSemVer(out[i].Version, out[j].Version) < 0
	})
	return out
}

// InstalledAgentIDs returns sorted agent IDs with active consent for pluginID in wsID.
func (s *Service) InstalledAgentIDs(wsID, pluginID string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	prefix := wsID + ":"
	var ids []string
	for cKey, cmap := range s.consents {
		if !strings.HasPrefix(cKey, prefix) {
			continue
		}
		if c := cmap[pluginID]; isConsentActive(c) {
			ids = append(ids, strings.TrimPrefix(cKey, prefix))
		}
	}
	sort.Strings(ids)
	return ids
}

// GrantConsent grants per-agent granular permission consent for an already installed plugin (backward-compatible).
func (s *Service) GrantConsent(wsID, agentID, pluginID string, scopes []string) (*PluginConsent, error) {
	c, _, err := s.GrantOrUpdateConsent(ConsentInput{
		WorkspaceID:   wsID,
		AgentID:       agentID,
		PluginID:      pluginID,
		GrantedScopes: scopes,
	})
	return c, err
}

// GrantOrUpdateConsent creates or updates a per-agent F-651 consent record.
// When PermissionSummaryDigest is supplied, it MUST match the current plugin version's summary digest (ErrConsentSummaryStale).
// Returns (consent, widened, error) where widened reports whether permissions broadened vs prior active consent.
func (s *Service) GrantOrUpdateConsent(in ConsentInput) (*PluginConsent, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	inst := s.installs[in.WorkspaceID][in.PluginID]
	p := s.findPluginLocked(in.MarketName, in.PluginID, in.Version)
	if inst == nil && (p == nil || !p.IsBundledPlatform) {
		return nil, false, ErrPluginNotInstalled
	}
	if p == nil && inst != nil {
		p = s.findPluginLocked(inst.MarketName, inst.PluginID, inst.Version)
	}

	var expectedDigest, marketName, version string
	if p != nil {
		marketName = p.MarketName
		version = p.Manifest.Version
		if p.PermissionSummary == nil {
			p.PermissionSummary, _ = buildPermissionSummaryFromReport(&p.Manifest, p.VerificationReport)
		}
		if p.PermissionSummary != nil {
			expectedDigest = p.PermissionSummary.DigestSHA256
		}
	} else if inst != nil {
		marketName = inst.MarketName
		version = inst.Version
	}

	if in.PermissionSummaryDigest != "" && expectedDigest != "" &&
		normalizeDigest(in.PermissionSummaryDigest) != normalizeDigest(expectedDigest) {
		return nil, false, ErrConsentSummaryStale
	}

	cKey := consentKey(in.WorkspaceID, in.AgentID)
	if s.consents[cKey] == nil {
		s.consents[cKey] = make(map[string]*PluginConsent)
	}
	prev := s.consents[cKey][in.PluginID]

	next := &PluginConsent{
		WorkspaceID:             in.WorkspaceID,
		AgentID:                 in.AgentID,
		PluginID:                in.PluginID,
		MarketName:              marketName,
		Version:                 version,
		GrantedScopes:           append([]string(nil), in.GrantedScopes...),
		GrantedOptionalPerms:    append([]string(nil), in.GrantedOptionalPerms...),
		GrantedConnectionScopes: cloneStringSliceMap(in.GrantedConnectionScopes),
		ConsentedBy:             in.ConsentedBy,
		PermissionSummaryDigest: expectedDigest,
		Status:                  ConsentStatusActive,
		ConsentedAt:             s.clock().UTC(),
		RevokedAt:               nil,
	}
	widened := IsConsentWidening(prev, next)
	s.consents[cKey][in.PluginID] = next
	return cloneConsent(next), widened, nil
}

// IsConsentWidening reports whether next adds any scopes, optional permissions, or connection scopes
// beyond an existing active consent prev (F-651, OD-41).
func IsConsentWidening(prev, next *PluginConsent) bool {
	if next == nil || prev == nil || !isConsentActive(prev) {
		return false
	}
	prevScopes := stringSet(prev.GrantedScopes)
	for _, sc := range next.GrantedScopes {
		if !prevScopes[sc] {
			return true
		}
	}
	prevOpt := stringSet(prev.GrantedOptionalPerms)
	for _, op := range next.GrantedOptionalPerms {
		if !prevOpt[op] {
			return true
		}
	}
	for connID, scopes := range next.GrantedConnectionScopes {
		prevConnScopes := stringSet(prev.GrantedConnectionScopes[connID])
		for _, sc := range scopes {
			if !prevConnScopes[sc] {
				return true
			}
		}
	}
	return false
}

// RevokeConsent immediately marks an agent's consent as "revoked" while preserving the record
// for audit history until F-652 plugin uninstall or agent deletion.
func (s *Service) RevokeConsent(wsID, agentID, pluginID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := s.consents[consentKey(wsID, agentID)]; m != nil {
		if c := m[pluginID]; c != nil {
			now := s.clock().UTC()
			c.Status = ConsentStatusRevoked
			c.RevokedAt = &now
		}
	}
}

// HasConsent reports whether (wsID, agentID, pluginID) currently has an active (non-revoked) consent.
func (s *Service) HasConsent(wsID, agentID, pluginID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m := s.consents[consentKey(wsID, agentID)]
	if m == nil {
		return false
	}
	return isConsentActive(m[pluginID])
}

// ListConsents lists consent records matching non-empty filters (including revoked records for audit inspection).
func (s *Service) ListConsents(wsID, agentID, pluginID string) []*PluginConsent {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*PluginConsent
	for _, m := range s.consents {
		for _, c := range m {
			if c == nil {
				continue
			}
			if wsID != "" && c.WorkspaceID != wsID {
				continue
			}
			if agentID != "" && c.AgentID != agentID {
				continue
			}
			if pluginID != "" && c.PluginID != pluginID {
				continue
			}
			out = append(out, cloneConsent(c))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].WorkspaceID != out[j].WorkspaceID {
			return out[i].WorkspaceID < out[j].WorkspaceID
		}
		if out[i].AgentID != out[j].AgentID {
			return out[i].AgentID < out[j].AgentID
		}
		return out[i].PluginID < out[j].PluginID
	})
	return out
}

// DeleteAgentConsents removes all plugin consents and secret bindings belonging to agentID (F-103 / F-652 cascade delete).
func (s *Service) DeleteAgentConsents(wsID, agentID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	cKey := consentKey(wsID, agentID)
	count := len(s.consents[cKey])
	delete(s.consents, cKey)
	s.deleteAgentSecretBindingsLocked(wsID, agentID)
	return count
}

// DeleteWorkspaceInstallsAndConsents deletes all plugin installs, consents, preferences, and secret bindings for wsID (F-652).
func (s *Service) DeleteWorkspaceInstallsAndConsents(wsID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	deleted := len(s.installs[wsID])
	delete(s.installs, wsID)
	delete(s.installVersions, wsID)
	delete(s.autoUpdatePrefs, wsID)
	delete(s.deferredUpdates, wsID)
	delete(s.officialCollisions, wsID)
	prefix := wsID + ":"
	for cKey, m := range s.consents {
		if strings.HasPrefix(cKey, prefix) {
			deleted += len(m)
			delete(s.consents, cKey)
		}
	}
	deleted += s.deleteWorkspaceSecretBindingsLocked(wsID)
	return deleted
}

// UninstallPlugin removes a plugin install (all versions) and all agent consents in wsID,
// while keeping everInstalled history for F-670 rating eligibility and disconnecting secret bindings (F-652).
func (s *Service) UninstallPlugin(wsID, pluginID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	wsInst := s.installs[wsID]
	if wsInst == nil {
		return ErrPluginNotInstalled
	}
	if _, ok := wsInst[pluginID]; !ok {
		return ErrPluginNotInstalled
	}
	delete(wsInst, pluginID)
	for vk, inst := range s.installVersions[wsID] {
		if inst != nil && inst.PluginID == pluginID {
			delete(s.installVersions[wsID], vk)
		}
	}
	prefix := wsID + ":"
	for cKey, m := range s.consents {
		if strings.HasPrefix(cKey, prefix) {
			delete(m, pluginID)
		}
	}
	now := s.clock().UTC()
	for _, b := range s.secretBindings {
		if b != nil && b.WorkspaceID == wsID && b.PluginID == pluginID {
			b.Status = SecretBindingStatusDisconnecting
			b.UpdatedAt = now
		}
	}
	return nil
}

// IntersectConnectionScopes computes the strict per-connection intersection connScopes ∩ consentScopes (F-605).
func IntersectConnectionScopes(connScopes, consentScopes map[string][]string) map[string][]string {
	out := make(map[string][]string)
	for connID, cScopes := range connScopes {
		allowedByConsent := stringSet(consentScopes[connID])
		var inter []string
		for _, sc := range cScopes {
			if allowedByConsent[sc] {
				inter = append(inter, sc)
			}
		}
		sort.Strings(inter)
		if len(inter) > 0 {
			out[connID] = inter
		}
	}
	return out
}

// AllowedToolsForConsent determines which tools in manifest m are permitted vs denied under the
// intersection of connection scopes, per-agent consent connection scopes, and granted optional permissions (F-604, F-605, F-651).
func AllowedToolsForConsent(
	m manifest.Manifest,
	connScopes map[string][]string,
	consentScopes map[string][]string,
	grantedOptionalPerms []string,
) (allowed []string, denied []string) {
	optDeclared := stringSet(m.Permissions.OptionalIDs)
	for _, nr := range m.Permissions.NetworkRules {
		if nr.Optional {
			if nr.ID != "" {
				optDeclared[nr.ID] = true
			}
			optDeclared["network:"+nr.Host] = true
		}
	}
	for _, sr := range m.Permissions.SecretRules {
		if sr.Optional {
			optDeclared[sr.ID] = true
			optDeclared["secret:"+sr.ID] = true
		}
	}
	optGranted := stringSet(grantedOptionalPerms)

	connByID := make(map[string]manifest.ConnectionSpec, len(m.Connections))
	for _, c := range m.Connections {
		connByID[c.ConnectionID] = c
	}

	effScopes := IntersectConnectionScopes(connScopes, consentScopes)

	for _, b := range m.Blocks {
		if b.Kind != manifest.BlockKindTool {
			continue
		}
		toolDenied := false
		// Check optional permission uses[].
		for _, useID := range b.Uses {
			if optDeclared[useID] && !optGranted[useID] {
				toolDenied = true
				break
			}
		}
		// Check connection scope intersection when tool binds to a declared connection.
		if !toolDenied && b.ConnectionID != "" {
			if connSpec, ok := connByID[b.ConnectionID]; ok && len(connSpec.Scopes) > 0 {
				activeSet := stringSet(effScopes[b.ConnectionID])
				permittedByScope := false
				for _, sc := range connSpec.Scopes {
					if !activeSet[sc.ScopeID] {
						continue
					}
					for _, tid := range sc.Tools {
						if tid == b.ID {
							permittedByScope = true
							break
						}
					}
					if permittedByScope {
						break
					}
				}
				if !permittedByScope {
					toolDenied = true
				}
			}
		}
		if toolDenied {
			denied = append(denied, b.ID)
		} else {
			allowed = append(allowed, b.ID)
		}
	}
	sort.Strings(allowed)
	sort.Strings(denied)
	return allowed, denied
}

// IsUnofficialServiceIntegration reports whether a plugin connects to an external service outside the
// publisher's verified domain or uses an unofficial connection method (F-605).
func IsUnofficialServiceIntegration(m manifest.Manifest) bool {
	if len(m.Connections) == 0 {
		return false
	}
	for _, c := range m.Connections {
		if c.Method == manifest.ConnectionMethodBrowserSession {
			return true
		}
	}
	if m.Market != "" && m.Market != OfficialMarketName {
		return true
	}
	// Compare reverse-domain prefix of plugin ID against connection domains.
	slash := strings.IndexByte(m.ID, '/')
	if slash <= 0 {
		return true
	}
	parts := strings.Split(strings.ToLower(m.ID[:slash]), ".")
	for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
		parts[i], parts[j] = parts[j], parts[i]
	}
	pubDomain := strings.Join(parts, ".")
	if pubDomain == "official.duckduck" || pubDomain == "platform.duckduck" {
		return false
	}
	for _, c := range m.Connections {
		for _, d := range c.Domains {
			nh := normalizeHostSimple(d)
			if nh != pubDomain && !strings.HasSuffix(nh, "."+pubDomain) {
				return true
			}
		}
	}
	return false
}

// ComparePermissions detects ALL 7 F-604 permission expansion criteria between oldM and newM (OD-14, F-660):
// 1. network added/widened, 2. data class raised, 3. secrets added/widened,
// 4. write tool added / risk raised / action_kind added / max_autonomy raised,
// 5. optional -> required, 6. runtime -> remote_mcp or operator changed,
// 7. connections scope/tools/method expanded.
func ComparePermissions(oldM, newM manifest.Manifest) (expanded bool, reasons []string) {
	// 1. Network added or widened (including specific -> wildcard).
	oldHosts := make(map[string]struct{}, len(oldM.Permissions.NetworkDestinations)+len(oldM.Permissions.NetworkRules))
	for _, h := range oldM.Permissions.NetworkDestinations {
		oldHosts[strings.ToLower(strings.TrimSpace(h))] = struct{}{}
	}
	for _, nr := range oldM.Permissions.NetworkRules {
		key := strings.ToLower(strings.TrimSpace(nr.Host))
		if nr.Port > 0 {
			key = fmt.Sprintf("%s:%d", key, nr.Port)
		}
		oldHosts[key] = struct{}{}
	}
	for _, h := range newM.Permissions.NetworkDestinations {
		normH := strings.ToLower(strings.TrimSpace(h))
		if _, ok := oldHosts[normH]; !ok {
			expanded = true
			reasons = append(reasons, fmt.Sprintf("added or widened network destination %q", h))
		}
	}
	for _, nr := range newM.Permissions.NetworkRules {
		key := strings.ToLower(strings.TrimSpace(nr.Host))
		if nr.Port > 0 {
			key = fmt.Sprintf("%s:%d", key, nr.Port)
		}
		if _, ok := oldHosts[key]; !ok {
			expanded = true
			reasons = append(reasons, fmt.Sprintf("added network rule %q", key))
		}
	}

	// 2. Data class raised or new data class added.
	if maxDataClassRank(newM.Permissions.DataClasses) > maxDataClassRank(oldM.Permissions.DataClasses) {
		expanded = true
		reasons = append(reasons, "raised data_class sensitivity cap")
	}
	oldDCs := make(map[manifest.DataClass]bool, len(oldM.Permissions.DataClasses))
	for _, dc := range oldM.Permissions.DataClasses {
		oldDCs[dc] = true
	}
	for _, dc := range newM.Permissions.DataClasses {
		if !oldDCs[dc] {
			expanded = true
			reasons = append(reasons, fmt.Sprintf("added data_class %q", dc))
		}
	}

	// 3. Secrets added or widened (target hosts / placement).
	oldSecrets := make(map[string]struct{}, len(oldM.Permissions.Secrets))
	for _, sec := range oldM.Permissions.Secrets {
		oldSecrets[sec] = struct{}{}
	}
	for _, sec := range newM.Permissions.Secrets {
		if _, ok := oldSecrets[sec]; !ok {
			expanded = true
			reasons = append(reasons, fmt.Sprintf("added secret reference %q", sec))
		}
	}
	oldSecRules := make(map[string]manifest.SecretPermission, len(oldM.Permissions.SecretRules))
	for _, sr := range oldM.Permissions.SecretRules {
		oldSecRules[sr.ID] = sr
	}
	for _, nsr := range newM.Permissions.SecretRules {
		osr, existed := oldSecRules[nsr.ID]
		if !existed {
			expanded = true
			reasons = append(reasons, fmt.Sprintf("added secret rule %q", nsr.ID))
			continue
		}
		oldTargetSet := stringSetLower(osr.TargetHosts)
		for _, th := range nsr.TargetHosts {
			if !oldTargetSet[strings.ToLower(strings.TrimSpace(th))] {
				expanded = true
				reasons = append(reasons, fmt.Sprintf("widened target_hosts on secret %q to %q", nsr.ID, th))
			}
		}
		if osr.Placement != "" && nsr.Placement != "" && !strings.EqualFold(osr.Placement, nsr.Placement) {
			expanded = true
			reasons = append(reasons, fmt.Sprintf("changed placement on secret %q", nsr.ID))
		}
	}

	// 4. Blocks / Tools added, risk raised, action_kind added, or max_autonomy raised.
	oldBlocks := make(map[string]manifest.BlockSpec, len(oldM.Blocks))
	for _, b := range oldM.Blocks {
		oldBlocks[b.ID] = b
	}
	for _, nb := range newM.Blocks {
		ob, existed := oldBlocks[nb.ID]
		if !existed {
			expanded = true
			reasons = append(reasons, fmt.Sprintf("added block %q", nb.ID))
			continue
		}
		if riskTierRank(nb.RiskTier) > riskTierRank(ob.RiskTier) {
			expanded = true
			reasons = append(reasons, fmt.Sprintf("raised risk_tier on block %q", nb.ID))
		}
		if nb.ActionKind != "" && nb.ActionKind != manifest.ActionKindNone && nb.ActionKind != ob.ActionKind {
			expanded = true
			reasons = append(reasons, fmt.Sprintf("added or changed action_kind %q on block %q", nb.ActionKind, nb.ID))
		}
		oldCats := make(map[manifest.ActionKind]bool, len(ob.ActionCategories))
		for _, ac := range ob.ActionCategories {
			oldCats[ac] = true
		}
		for _, ac := range nb.ActionCategories {
			if ac != manifest.ActionKindNone && !oldCats[ac] {
				expanded = true
				reasons = append(reasons, fmt.Sprintf("added action_category %q on block %q", ac, nb.ID))
			}
		}
		if autonomyRank(nb.MaxAutonomyLevel) > autonomyRank(ob.MaxAutonomyLevel) {
			expanded = true
			reasons = append(reasons, fmt.Sprintf("raised max_autonomy_level on block %q", nb.ID))
		}
	}

	// 5. Optional -> Required promotion.
	newOptIDs := stringSet(newM.Permissions.OptionalIDs)
	for _, oid := range oldM.Permissions.OptionalIDs {
		if !newOptIDs[oid] {
			// Check if the underlying permission is still present (now required!).
			if permissionStillPresent(newM, oid) {
				expanded = true
				reasons = append(reasons, fmt.Sprintf("optional permission %q became required", oid))
			}
		}
	}
	newNetRules := make(map[string]manifest.NetworkPermission, len(newM.Permissions.NetworkRules))
	for _, nr := range newM.Permissions.NetworkRules {
		newNetRules[strings.ToLower(nr.Host)] = nr
	}
	for _, onr := range oldM.Permissions.NetworkRules {
		if onr.Optional {
			if nnr, stillThere := newNetRules[strings.ToLower(onr.Host)]; stillThere && !nnr.Optional {
				expanded = true
				reasons = append(reasons, fmt.Sprintf("optional network host %q became required", onr.Host))
			}
		}
	}
	newSecRules := make(map[string]manifest.SecretPermission, len(newM.Permissions.SecretRules))
	for _, sr := range newM.Permissions.SecretRules {
		newSecRules[sr.ID] = sr
	}
	for _, osr := range oldM.Permissions.SecretRules {
		if osr.Optional {
			if nsr, stillThere := newSecRules[osr.ID]; stillThere && !nsr.Optional {
				expanded = true
				reasons = append(reasons, fmt.Sprintf("optional secret %q became required", osr.ID))
			}
		}
	}

	// 6. Runtime changed to remote_mcp or remote operator changed.
	if newM.Runtime == manifest.RuntimeRemoteMCP && oldM.Runtime != manifest.RuntimeRemoteMCP {
		expanded = true
		reasons = append(reasons, "runtime changed to remote_mcp")
	} else if newM.Runtime == manifest.RuntimeRemoteMCP && oldM.Runtime == manifest.RuntimeRemoteMCP {
		oldName, oldRegion := operatorTuple(oldM.Operator)
		newName, newRegion := operatorTuple(newM.Operator)
		if oldName != newName || oldRegion != newRegion {
			expanded = true
			reasons = append(reasons, "remote_mcp external operator changed")
		}
	}

	// 7. Connections scope, tools, domains, or method expanded.
	oldConns := make(map[string]manifest.ConnectionSpec, len(oldM.Connections))
	for _, c := range oldM.Connections {
		oldConns[c.ConnectionID] = c
	}
	for _, nc := range newM.Connections {
		oc, existed := oldConns[nc.ConnectionID]
		if !existed {
			expanded = true
			reasons = append(reasons, fmt.Sprintf("added external connection %q", nc.ConnectionID))
			continue
		}
		if nc.Method != oc.Method {
			expanded = true
			reasons = append(reasons, fmt.Sprintf("changed connection %q method from %s to %s", nc.ConnectionID, oc.Method, nc.Method))
		}
		oldDomSet := stringSetLower(oc.Domains)
		for _, d := range nc.Domains {
			if !oldDomSet[strings.ToLower(strings.TrimSpace(d))] {
				expanded = true
				reasons = append(reasons, fmt.Sprintf("added domain %q on connection %q", d, nc.ConnectionID))
			}
		}
		oldScopes := make(map[string]manifest.ConnectionScopeSpec, len(oc.Scopes))
		for _, sc := range oc.Scopes {
			oldScopes[sc.ScopeID] = sc
		}
		for _, nsc := range nc.Scopes {
			osc, scExisted := oldScopes[nsc.ScopeID]
			if !scExisted {
				expanded = true
				reasons = append(reasons, fmt.Sprintf("added scope %q on connection %q", nsc.ScopeID, nc.ConnectionID))
				continue
			}
			if osc.ReadOnly && !nsc.ReadOnly {
				expanded = true
				reasons = append(reasons, fmt.Sprintf("scope %q on connection %q changed from read-only to write", nsc.ScopeID, nc.ConnectionID))
			}
			oldToolSet := stringSet(osc.Tools)
			for _, t := range nsc.Tools {
				if !oldToolSet[t] {
					expanded = true
					reasons = append(reasons, fmt.Sprintf("added tool %q to scope %q on connection %q", t, nsc.ScopeID, nc.ConnectionID))
				}
			}
		}
	}

	return expanded, reasons
}

// EvaluateUpdate evaluates all 6 F-660 auto-update conditions plus OD-147 local re-verification for custom markets.
func (s *Service) EvaluateUpdate(ctx context.Context, wsID, market, pluginID, fromVer, toVer string) (*UpdatePlan, error) {
	if market == "" {
		market = OfficialMarketName
	}

	s.mu.RLock()
	oldP := s.findPluginLocked(market, pluginID, fromVer)
	newP := s.findPluginLocked(market, pluginID, toVer)
	if oldP == nil || newP == nil {
		s.mu.RUnlock()
		return nil, ErrPluginNotFound
	}
	oldCopy := clonePlugin(oldP)
	newCopy := clonePlugin(newP)
	autoEnabled := s.getAutoUpdateLocked(wsID, market, pluginID)
	s.mu.RUnlock()

	plan := &UpdatePlan{
		WorkspaceID:       wsID,
		MarketName:        market,
		PluginID:          pluginID,
		FromVersion:       oldCopy.Manifest.Version,
		ToVersion:         newCopy.Manifest.Version,
		AutoUpdateEnabled: autoEnabled,
		Changelog:         newCopy.Manifest.Changelog,
	}

	// Condition 1: Same major.minor, strictly higher patch (never downgrade).
	isPatch := manifest.IsPatchUpgradeOnly(oldCopy.Manifest.Version, newCopy.Manifest.Version)
	if !isPatch {
		plan.BlockReasons = append(plan.BlockReasons, "not a patch-only upgrade within same major.minor")
	}

	// Condition 2: Zero permission expansion (F-604).
	permExpanded, permReasons := ComparePermissions(oldCopy.Manifest, newCopy.Manifest)
	plan.PermissionExpanded = permExpanded
	plan.PermissionReasons = permReasons
	if permExpanded {
		plan.BlockReasons = append(plan.BlockReasons, "permissions expanded")
	}

	// Condition 3: Unchanged VerifiedTextDigest + Tool definitions + Skills/Policies (SR-36).
	oldTextDigest := ComputeVerifiedTextDigest(oldCopy.Manifest, "")
	newTextDigest := ComputeVerifiedTextDigest(newCopy.Manifest, "")
	if oldTextDigest != newTextDigest || !toolDefinitionsEqual(oldCopy.Manifest, newCopy.Manifest) {
		plan.TextChanged = true
		plan.BlockReasons = append(plan.BlockReasons, "publisher text or tool definitions changed")
	}

	// Condition 4: Unchanged kind, slots, runtime, operator, and Channel Block relay not downgraded from end_to_end.
	structChanged, structReasons := comparePluginStructure(oldCopy.Manifest, newCopy.Manifest)
	plan.StructureChanged = structChanged
	plan.StructureReasons = structReasons
	if structChanged {
		plan.BlockReasons = append(plan.BlockReasons, "plugin structure, runtime, operator, or channel relay changed")
	}

	// Condition 5: Target version status is "published".
	if newCopy.Status != manifest.StatusPublished {
		plan.BlockReasons = append(plan.BlockReasons, fmt.Sprintf("target version status is %q (must be published)", newCopy.Status))
	}

	// Condition 6: Workspace auto-update preference enabled.
	if !autoEnabled {
		plan.BlockReasons = append(plan.BlockReasons, "workspace auto_update is disabled for this plugin")
	}

	// OD-147: Custom market updates MUST pass local automated verification + sandbox isolation before applying!
	if market != OfficialMarketName {
		if s.sandboxStatus == nil {
			plan.BlockReasons = append(plan.BlockReasons, "sandbox isolation required for custom market update (OD-65/OD-147)")
		} else if st, err := s.sandboxStatus(ctx); err != nil || st == nil || st.Mode == rpc.IsolationNone {
			plan.BlockReasons = append(plan.BlockReasons, "sandbox isolation unavailable for custom market update (OD-65/OD-147)")
		} else {
			rep, err := s.VerifyPlugin(ctx, VerifyPluginInput{
				Manifest:    newCopy.Manifest,
				MarketName:  market,
				WorkspaceID: wsID,
			})
			repCopy := cloneVerificationReport(rep)
			plan.VerificationReport = &repCopy
			if err != nil || !rep.Passed {
				plan.BlockReasons = append(plan.BlockReasons, "custom market local verification failed (OD-147): "+rep.Summary)
			} else {
				plan.CustomMarketVerified = true
			}
		}
	} else {
		plan.CustomMarketVerified = true
	}

	plan.RequiresReconsent = plan.PermissionExpanded || plan.TextChanged || plan.StructureChanged
	plan.EligibleForAuto = isPatch &&
		!plan.PermissionExpanded &&
		!plan.TextChanged &&
		!plan.StructureChanged &&
		newCopy.Status == manifest.StatusPublished &&
		autoEnabled &&
		plan.CustomMarketVerified

	return plan, nil
}

// ApplyPluginUpdate applies a plugin version upgrade in wsID while preserving prior installed version records
// for multi-version Agent revision pinning (F-660).
func (s *Service) ApplyPluginUpdate(ctx context.Context, wsID, market, pluginID, targetVer string, allowManual bool) (*PluginInstall, *UpdatePlan, error) {
	if market == "" {
		market = OfficialMarketName
	}

	s.mu.RLock()
	curInst := s.installs[wsID][pluginID]
	if curInst == nil {
		s.mu.RUnlock()
		return nil, nil, ErrPluginNotInstalled
	}
	if curInst.MarketName != "" && curInst.MarketName != market {
		s.mu.RUnlock()
		return nil, nil, fmt.Errorf("%w: cross-market updates are forbidden (%s != %s)", ErrUpdateBlocked, curInst.MarketName, market)
	}
	fromVer := curInst.Version
	s.mu.RUnlock()

	plan, err := s.EvaluateUpdate(ctx, wsID, market, pluginID, fromVer, targetVer)
	if err != nil {
		return nil, nil, err
	}
	if !plan.CustomMarketVerified {
		return nil, plan, fmt.Errorf("%w: custom market verification failed", ErrUpdateBlocked)
	}

	s.mu.RLock()
	targetP := s.findPluginLocked(market, pluginID, targetVer)
	if targetP == nil {
		s.mu.RUnlock()
		return nil, plan, ErrPluginNotFound
	}
	if targetP.Status != manifest.StatusPublished {
		s.mu.RUnlock()
		return nil, plan, fmt.Errorf("%w: status=%s", ErrUpdateBlocked, targetP.Status)
	}
	targetDigest := targetP.DigestSHA256
	s.mu.RUnlock()

	if !plan.EligibleForAuto && !allowManual {
		if plan.RequiresReconsent {
			return nil, plan, ErrReconsentRequired
		}
		return nil, plan, fmt.Errorf("%w: %s", ErrUpdateBlocked, strings.Join(plan.BlockReasons, "; "))
	}

	now := s.clock().UTC()
	inst := &PluginInstall{
		ID:           fmt.Sprintf("inst-%s-%s-%s", wsID, pluginID, targetVer),
		WorkspaceID:  wsID,
		PluginID:     pluginID,
		MarketName:   market,
		Version:      targetVer,
		DigestSHA256: targetDigest,
		InstalledAt:  now,
	}

	s.mu.Lock()
	if s.installs[wsID] == nil {
		s.installs[wsID] = make(map[string]*PluginInstall)
	}
	s.installs[wsID][pluginID] = inst
	if s.installVersions[wsID] == nil {
		s.installVersions[wsID] = make(map[string]*PluginInstall)
	}
	instCopy := *inst
	s.installVersions[wsID][qualifiedVerKey(market, pluginID, targetVer)] = &instCopy
	if s.deferredUpdates[wsID] != nil {
		delete(s.deferredUpdates[wsID], qualifiedKey(market, pluginID))
	}
	s.mu.Unlock()

	cp := *inst
	return &cp, plan, nil
}

// SetAutoUpdate enables or disables F-660 automatic patch updates for (wsID, market, pluginID).
func (s *Service) SetAutoUpdate(wsID, market, pluginID string, enabled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.autoUpdatePrefs[wsID] == nil {
		s.autoUpdatePrefs[wsID] = make(map[string]bool)
	}
	s.autoUpdatePrefs[wsID][qualifiedKey(market, pluginID)] = enabled
}

// GetAutoUpdate reports whether automatic patch updates are enabled (defaults to true per F-660).
func (s *Service) GetAutoUpdate(wsID, market, pluginID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.getAutoUpdateLocked(wsID, market, pluginID)
}

func (s *Service) getAutoUpdateLocked(wsID, market, pluginID string) bool {
	if m := s.autoUpdatePrefs[wsID]; m != nil {
		if val, ok := m[qualifiedKey(market, pluginID)]; ok {
			return val
		}
	}
	return true
}

// DeferUpdate records that wsID deferred updating (market, pluginID) to version (F-660 UC-202 A1).
func (s *Service) DeferUpdate(wsID, market, pluginID, version string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deferredUpdates[wsID] == nil {
		s.deferredUpdates[wsID] = make(map[string]string)
	}
	s.deferredUpdates[wsID][qualifiedKey(market, pluginID)] = version
}

// DeferredUpdate returns the deferred target version for (wsID, market, pluginID), if any.
func (s *Service) DeferredUpdate(wsID, market, pluginID string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if m := s.deferredUpdates[wsID]; m != nil {
		return m[qualifiedKey(market, pluginID)]
	}
	return ""
}

// CanRollbackToVersion checks whether rolling an Agent revision back to (market, pluginID, version)
// is permitted under F-660 SR-07 (rejects suspended/revoked versions).
func (s *Service) CanRollbackToVersion(market, pluginID, version string) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if rev, ok := s.revocationsByID[pluginID+"@"+version]; ok && (rev.Status == manifest.StatusRevoked || rev.Status == manifest.StatusSuspended) {
		return fmt.Errorf("%w: %s@%s is %s", ErrPluginRevoked, pluginID, version, rev.Status)
	}
	if rev, ok := s.revocationsByID[pluginID]; ok && (rev.Version == "" || rev.Version == version) && (rev.Status == manifest.StatusRevoked || rev.Status == manifest.StatusSuspended) {
		return fmt.Errorf("%w: %s is %s", ErrPluginRevoked, pluginID, rev.Status)
	}
	if p := s.findPluginLocked(market, pluginID, version); p != nil {
		if p.Status == manifest.StatusRevoked || p.Status == manifest.StatusSuspended {
			return fmt.Errorf("%w: %s@%s is %s", ErrPluginRevoked, pluginID, version, p.Status)
		}
		if rev, ok := s.revocationsByDigest[p.DigestSHA256]; ok && (rev.Status == manifest.StatusRevoked || rev.Status == manifest.StatusSuspended) {
			return fmt.Errorf("%w: digest %s is %s", ErrPluginRevoked, p.DigestSHA256, rev.Status)
		}
	}
	return nil
}

// ApplyRevocation records a deprecated/suspended/revoked status by plugin ID, version, and/or SHA-256 digest (QA-13, OD-140).
func (s *Service) ApplyRevocation(entry manifest.RevocationEntry) {
	if entry.RevokedAt.IsZero() {
		entry.RevokedAt = s.clock().UTC()
	}
	normDigest := normalizeDigest(entry.DigestSHA256)
	entry.DigestSHA256 = normDigest

	s.mu.Lock()
	defer s.mu.Unlock()
	if entry.ID != "" {
		if entry.Version != "" {
			s.revocationsByID[entry.ID+"@"+entry.Version] = entry
		} else {
			s.revocationsByID[entry.ID] = entry
		}
		if p, ok := s.plugins[entry.ID]; ok {
			if entry.Version == "" || p.Manifest.Version == entry.Version {
				p.Status = entry.Status
				p.ReasonCategory = entry.ReasonCategory
			}
		}
		for _, vers := range s.pluginVersions {
			for ver, p := range vers {
				if p != nil && p.Manifest.ID == entry.ID && (entry.Version == "" || ver == entry.Version) {
					p.Status = entry.Status
					p.ReasonCategory = entry.ReasonCategory
				}
			}
		}
	}
	if normDigest != "" {
		s.revocationsByDigest[normDigest] = entry
		for _, p := range s.plugins {
			if p != nil && p.DigestSHA256 == normDigest {
				p.Status = entry.Status
				p.ReasonCategory = entry.ReasonCategory
			}
		}
		for _, vers := range s.pluginVersions {
			for _, p := range vers {
				if p != nil && p.DigestSHA256 == normDigest {
					p.Status = entry.Status
					p.ReasonCategory = entry.ReasonCategory
				}
			}
		}
	}
	s.revocationFetchedAt = s.clock().UTC()
}

// SetRevocationFetchedAt allows tests to simulate stale revocation lists (>5m, QA-13).
func (s *Service) SetRevocationFetchedAt(t time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revocationFetchedAt = t
}

// RefreshRevocationTimestamp records a fresh local revocation feed check (F-610 / QA-13).
func (s *Service) RefreshRevocationTimestamp() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revocationFetchedAt = s.clock().UTC()
}

// MarkRevocationFeedRefreshed is an alias for RefreshRevocationTimestamp.
func (s *Service) MarkRevocationFeedRefreshed() {
	s.RefreshRevocationTimestamp()
}

// CheckPluginExecution implements F-610 / internal /internal/v1/plugin/check for engine CP-27 (QA-13, OD-140, OD-145).
func (s *Service) CheckPluginExecution(req rpc.PluginCheckReq) rpc.PluginCheckResp {
	return s.CheckPluginExecutionDetailed(req, nil)
}

// CheckPluginExecutionDetailed verifies revocation, staleness (respecting OfficialRecallEnabled & OD-145),
// workspace install & digest pin, active per-agent consent, optional permission uses[], and F-605 connection_scopes ∩ consent_scopes.
func (s *Service) CheckPluginExecutionDetailed(req rpc.PluginCheckReq, connScopes map[string][]string) rpc.PluginCheckResp {
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := s.clock().UTC()
	normDigest := normalizeDigest(req.PluginDigest)

	// 1. Check digest-level revocation first (catches re-uploads across custom markets, OD-140!).
	if normDigest != "" {
		if rev, ok := s.revocationsByDigest[normDigest]; ok {
			if rev.Status == manifest.StatusRevoked || rev.Status == manifest.StatusSuspended {
				return rpc.PluginCheckResp{
					Allowed: false,
					Status:  string(rev.Status),
					Reason:  fmt.Sprintf("plugin digest %s is %s (%s)", normDigest, rev.Status, rev.ReasonCategory),
				}
			}
		}
	}

	// 2. Check plugin-ID and plugin-ID@version revocation.
	if req.Version != "" {
		if rev, ok := s.revocationsByID[req.PluginID+"@"+req.Version]; ok {
			if rev.Status == manifest.StatusRevoked || rev.Status == manifest.StatusSuspended {
				return rpc.PluginCheckResp{
					Allowed: false,
					Status:  string(rev.Status),
					Reason:  fmt.Sprintf("plugin %s@%s is %s (%s)", req.PluginID, req.Version, rev.Status, rev.ReasonCategory),
				}
			}
		}
	}
	if rev, ok := s.revocationsByID[req.PluginID]; ok {
		if (rev.Version == "" || req.Version == "" || rev.Version == req.Version) &&
			(rev.Status == manifest.StatusRevoked || rev.Status == manifest.StatusSuspended) {
			return rpc.PluginCheckResp{
				Allowed: false,
				Status:  string(rev.Status),
				Reason:  fmt.Sprintf("plugin %s is %s (%s)", req.PluginID, rev.Status, rev.ReasonCategory),
			}
		}
	}

	p := s.findPluginLocked(req.MarketName, req.PluginID, req.Version)

	// 3. Bundled platform blocks ALWAYS work even if revocation feed is stale or never fetched (OD-145),
	//    unless explicitly revoked by ID/digest above!
	if p != nil && p.IsBundledPlatform {
		if p.Status == manifest.StatusRevoked || p.Status == manifest.StatusSuspended {
			return rpc.PluginCheckResp{Allowed: false, Status: string(p.Status), Reason: "bundled block revoked"}
		}
		return rpc.PluginCheckResp{
			Allowed:          true,
			Status:           "active",
			EffectiveDomains: append([]string(nil), p.Manifest.Permissions.NetworkDestinations...),
		}
	}

	// 4. For marketplace plugins, enforce 5-minute revocation list freshness ONLY when OfficialRecallEnabled && !airGappedNoRecall (QA-13, OD-142, OD-145).
	if s.settings.OfficialRecallEnabled && !s.airGappedNoRecall {
		if s.revocationFetchedAt.IsZero() || now.Sub(s.revocationFetchedAt) > RevocationMaxAge {
			return rpc.PluginCheckResp{
				Allowed: false,
				Status:  "suspended",
				Reason:  "revocation_list_stale: revocation feed older than 5 minutes (fail-closed)",
			}
		}
	}

	// 5. Verify workspace install & pinned digest match (supports multi-version installVersions lookup!).
	var inst *PluginInstall
	if req.Version != "" && s.installVersions[req.WorkspaceID] != nil {
		mkt := req.MarketName
		if mkt == "" && p != nil {
			mkt = p.MarketName
		}
		inst = s.installVersions[req.WorkspaceID][qualifiedVerKey(mkt, req.PluginID, req.Version)]
	}
	if inst == nil && s.installs[req.WorkspaceID] != nil {
		inst = s.installs[req.WorkspaceID][req.PluginID]
	}
	if inst == nil {
		return rpc.PluginCheckResp{Allowed: false, Status: "unconsented", Reason: "plugin not installed in workspace"}
	}
	if normDigest != "" && inst.DigestSHA256 != "" && normDigest != inst.DigestSHA256 {
		return rpc.PluginCheckResp{Allowed: false, Status: "revoked", Reason: "digest_mismatch against installed pin"}
	}
	if rev, ok := s.revocationsByDigest[inst.DigestSHA256]; ok && (rev.Status == manifest.StatusRevoked || rev.Status == manifest.StatusSuspended) {
		return rpc.PluginCheckResp{Allowed: false, Status: string(rev.Status), Reason: "installed package digest revoked"}
	}

	// 6. Verify active per-agent consent (F-651) and F-605 connection_scopes ∩ consent_scopes!
	var activeConsent *PluginConsent
	if req.AgentID != "" {
		cMap := s.consents[consentKey(req.WorkspaceID, req.AgentID)]
		if cMap == nil || !isConsentActive(cMap[req.PluginID]) {
			return rpc.PluginCheckResp{Allowed: false, Status: "unconsented", Reason: "agent consent missing or revoked"}
		}
		activeConsent = cMap[req.PluginID]
	}

	var grantedScopes, effDomains, deniedTools []string
	if p != nil {
		effDomains = append([]string(nil), p.Manifest.Permissions.NetworkDestinations...)
	}
	if activeConsent != nil {
		grantedScopes = append([]string(nil), activeConsent.GrantedScopes...)
		if p != nil && (connScopes != nil || len(activeConsent.GrantedConnectionScopes) > 0 || len(activeConsent.GrantedOptionalPerms) > 0 || len(p.Manifest.Permissions.OptionalIDs) > 0) {
			effectiveConnScopes := connScopes
			if effectiveConnScopes == nil {
				// Default connection scopes to all manifest-declared scopes when caller did not narrow at connection level,
				// unless consent explicitly narrows GrantedConnectionScopes.
				if len(activeConsent.GrantedConnectionScopes) > 0 {
					effectiveConnScopes = make(map[string][]string, len(p.Manifest.Connections))
					for _, c := range p.Manifest.Connections {
						for _, sc := range c.Scopes {
							effectiveConnScopes[c.ConnectionID] = append(effectiveConnScopes[c.ConnectionID], sc.ScopeID)
						}
					}
				}
			}
			consentConnScopes := activeConsent.GrantedConnectionScopes
			if connScopes != nil && len(consentConnScopes) == 0 && len(p.Manifest.Connections) > 0 {
				// If caller supplied connection scopes and consent has no connection scopes granted, intersection is empty (fail-closed!).
				consentConnScopes = map[string][]string{}
			}
			if effectiveConnScopes != nil || len(p.Manifest.Permissions.OptionalIDs) > 0 {
				_, deniedTools = AllowedToolsForConsent(p.Manifest, effectiveConnScopes, consentConnScopes, activeConsent.GrantedOptionalPerms)
			}
		}
	}

	if req.ToolName != "" {
		for _, dt := range deniedTools {
			if dt == req.ToolName {
				return rpc.PluginCheckResp{
					Allowed:          false,
					Status:           "unconsented",
					Reason:           fmt.Sprintf("tool %q not permitted by active consent or connection scope intersection", req.ToolName),
					GrantedScopes:    grantedScopes,
					EffectiveDomains: effDomains,
					DeniedTools:      deniedTools,
				}
			}
		}
	}

	status := "active"
	if p != nil && p.Status == manifest.StatusDeprecated {
		status = "deprecated"
	}
	return rpc.PluginCheckResp{
		Allowed:          true,
		Status:           status,
		GrantedScopes:    grantedScopes,
		EffectiveDomains: effDomains,
		DeniedTools:      deniedTools,
	}
}

// EvaluateAgentRevocationImpact determines whether an agent must be auto-paused (OD-60)
// when revokedPluginID / revokedDigest is suspended or revoked.
// Returns mustPause=true if the plugin provides a guard block OR is the ONLY enabled block
// in trigger, think (model), or respond (channel).
func EvaluateAgentRevocationImpact(blocks []AgentBlockRef, revokedPluginID, revokedDigest string) (mustPause bool, disabledBlockIDs []string, reason string) {
	normRevDigest := normalizeDigest(revokedDigest)
	matches := func(b AgentBlockRef) bool {
		if !b.Enabled {
			return false
		}
		if revokedPluginID != "" && b.PluginID == revokedPluginID {
			return true
		}
		if normRevDigest != "" && normalizeDigest(b.PluginDigest) == normRevDigest {
			return true
		}
		return false
	}

	slotCounts := make(map[manifest.Slot]int)
	for _, b := range blocks {
		if b.Enabled {
			slotCounts[b.Slot]++
		}
	}

	for _, b := range blocks {
		if !matches(b) {
			continue
		}
		disabledBlockIDs = append(disabledBlockIDs, b.ID)
		if b.Kind == manifest.BlockKindGuard {
			mustPause = true
			reason = fmt.Sprintf("guard block %q revoked (OD-60)", b.ID)
		}
		if b.Slot == manifest.SlotTrigger || b.Slot == manifest.SlotThink || b.Slot == manifest.SlotRespond {
			if slotCounts[b.Slot] <= 1 {
				mustPause = true
				reason = fmt.Sprintf("only enabled %s block %q revoked (OD-60)", b.Slot, b.ID)
			}
		}
	}
	return mustPause, disabledBlockIDs, reason
}

// EvaluateRevocationPause is an alias for EvaluateAgentRevocationImpact.
func EvaluateRevocationPause(blocks []AgentBlockRef, revokedPluginID, revokedDigest string) (bool, []string, string) {
	return EvaluateAgentRevocationImpact(blocks, revokedPluginID, revokedDigest)
}

// AllowedKindsForSlot returns all F-120 BlockKinds allowed to attach to slot.
func AllowedKindsForSlot(slot manifest.Slot) []manifest.BlockKind {
	allKinds := []manifest.BlockKind{
		manifest.BlockKindTrigger,
		manifest.BlockKindKnowledge,
		manifest.BlockKindModel,
		manifest.BlockKindTool,
		manifest.BlockKindGuard,
		manifest.BlockKindChannel,
	}
	var out []manifest.BlockKind
	for _, k := range allKinds {
		if manifest.IsKindAllowedInSlot(k, slot) {
			out = append(out, k)
		}
	}
	return out
}

// BayesianRating computes the F-641 deterministic Bayesian weighted rating:
// (v/(v+10.0))*R + (10.0/(v+10.0))*3.5 so small sample 5.0 ratings never outrank large high-rated plugins (TC-641-1).
func BayesianRating(avg float64, count int) float64 {
	v := float64(count)
	if v <= 0 {
		return bayesianPriorMean
	}
	return (v/(v+bayesianPriorWeight))*avg + (bayesianPriorWeight/(v+bayesianPriorWeight))*bayesianPriorMean
}

// SearchPlugins implements F-641 marketplace search, filtering, and deterministic Bayesian ranking.
// Fails closed with ErrRevocationFeedStale if the revocation list is stale while OfficialRecallEnabled is true.
func (s *Service) SearchPlugins(wsID string, q SearchQuery) ([]*CatalogPlugin, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := s.clock().UTC()
	if s.settings.OfficialRecallEnabled && !s.airGappedNoRecall {
		if s.revocationFetchedAt.IsZero() || now.Sub(s.revocationFetchedAt) > RevocationMaxAge {
			return nil, ErrRevocationFeedStale
		}
	}

	// Gather latest entry per (market, pluginID) so custom-market and official plugins never shadow each other.
	candidates := make([]*CatalogPlugin, 0, len(s.plugins))
	seenQual := make(map[string]bool)
	for qk, vers := range s.pluginVersions {
		var latest *CatalogPlugin
		for _, p := range vers {
			if p == nil {
				continue
			}
			if latest == nil || manifest.CompareSemVer(p.Manifest.Version, latest.Manifest.Version) > 0 {
				latest = p
			}
		}
		if latest != nil {
			seenQual[qk] = true
			candidates = append(candidates, latest)
		}
	}
	for _, p := range s.plugins {
		if p == nil {
			continue
		}
		qk := qualifiedKey(p.MarketName, p.Manifest.ID)
		if !seenQual[qk] {
			seenQual[qk] = true
			candidates = append(candidates, p)
		}
	}

	needle := strings.ToLower(strings.TrimSpace(q.Query))
	allowedSlotKinds := make(map[manifest.BlockKind]bool)
	if q.Slot != "" {
		for _, k := range AllowedKindsForSlot(q.Slot) {
			allowedSlotKinds[k] = true
		}
	}

	type rankedItem struct {
		plugin *CatalogPlugin
		bayes  float64
		count  int
	}
	var matched []rankedItem

	for _, p := range candidates {
		// Always hide revoked and suspended plugins from search/browse (AC-641-3).
		if p.Status == manifest.StatusRevoked || p.Status == manifest.StatusSuspended {
			continue
		}
		if rev, ok := s.revocationsByDigest[p.DigestSHA256]; ok && (rev.Status == manifest.StatusRevoked || rev.Status == manifest.StatusSuspended) {
			continue
		}
		if p.Status == manifest.StatusDeprecated && !q.IncludeDeprecated && !q.InstalledOnly {
			continue
		}
		if q.InstalledOnly {
			if !p.IsBundledPlatform && (s.installs[wsID] == nil || s.installs[wsID][p.Manifest.ID] == nil) {
				continue
			}
		}
		if q.Market != "" && !strings.EqualFold(p.MarketName, q.Market) {
			continue
		}
		if q.Slot != "" {
			hasSlot := false
			for _, b := range p.Manifest.Blocks {
				if b.Slot == q.Slot && allowedSlotKinds[b.Kind] {
					hasSlot = true
					break
				}
			}
			if !hasSlot {
				continue
			}
		}
		if q.Kind != "" {
			hasKind := false
			for _, b := range p.Manifest.Blocks {
				if b.Kind == q.Kind {
					hasKind = true
					break
				}
			}
			if !hasKind {
				continue
			}
		}
		if q.Category != "" {
			catMatch := false
			for _, c := range p.Manifest.Categories {
				if strings.EqualFold(c, q.Category) {
					catMatch = true
					break
				}
			}
			if !catMatch {
				for _, conn := range p.Manifest.Connections {
					if strings.EqualFold(conn.ServiceCategory, q.Category) {
						catMatch = true
						break
					}
				}
			}
			if !catMatch {
				continue
			}
		}
		if q.NoNetwork {
			if len(p.Manifest.Permissions.NetworkDestinations) > 0 ||
				len(p.Manifest.Permissions.NetworkRules) > 0 ||
				p.Manifest.Runtime == manifest.RuntimeRemoteMCP {
				continue
			}
		}
		if q.NoPayment {
			hasPay := false
			for _, b := range p.Manifest.Blocks {
				if b.ActionKind == manifest.ActionKindMoneyOut {
					hasPay = true
					break
				}
				for _, ac := range b.ActionCategories {
					if ac == manifest.ActionKindMoneyOut {
						hasPay = true
						break
					}
				}
			}
			if hasPay {
				continue
			}
		}
		if q.NoExternalOperator {
			if p.Manifest.Runtime == manifest.RuntimeRemoteMCP || p.Manifest.Operator != nil {
				continue
			}
		}

		sum := ComputeRatingSummary(p)
		if q.MinRatings > 0 && sum.AccountCount < q.MinRatings {
			continue
		}
		if needle != "" && !matchesSearchQuery(p, needle) {
			continue
		}

		exactAvg := exactDeduplicatedAverage(p.Reviews)
		matched = append(matched, rankedItem{
			plugin: clonePlugin(p),
			bayes:  BayesianRating(exactAvg, sum.AccountCount),
			count:  sum.AccountCount,
		})
	}

	sortMode := strings.ToLower(strings.TrimSpace(q.Sort))
	sort.Slice(matched, func(i, j int) bool {
		a, b := matched[i], matched[j]
		switch sortMode {
		case "rating":
			if math.Abs(a.bayes-b.bayes) > 1e-9 {
				return a.bayes > b.bayes
			}
			if a.count != b.count {
				return a.count > b.count
			}
			return a.plugin.Manifest.ID < b.plugin.Manifest.ID
		case "popular":
			if a.plugin.InstallCount != b.plugin.InstallCount {
				return a.plugin.InstallCount > b.plugin.InstallCount
			}
			if a.count != b.count {
				return a.count > b.count
			}
			return a.plugin.Manifest.ID < b.plugin.Manifest.ID
		case "recent":
			if !a.plugin.PublishedAt.Equal(b.plugin.PublishedAt) {
				return a.plugin.PublishedAt.After(b.plugin.PublishedAt)
			}
			return a.plugin.Manifest.ID < b.plugin.Manifest.ID
		default:
			if a.plugin.IsBundledPlatform != b.plugin.IsBundledPlatform {
				return a.plugin.IsBundledPlatform
			}
			if math.Abs(a.bayes-b.bayes) > 1e-9 {
				return a.bayes > b.bayes
			}
			return a.plugin.Manifest.ID < b.plugin.Manifest.ID
		}
	})

	out := make([]*CatalogPlugin, len(matched))
	for i, item := range matched {
		out[i] = item.plugin
	}
	return out, nil
}

// CheckRatingEligibility checks all 4 F-670 rating eligibility rules:
// 1. EverInstalled in wsID (or bundled), 2. runs >= 3, 3. now - firstUsedAt >= 24h, 4. not publisher/market-adder.
func (s *Service) CheckRatingEligibility(wsID, accountID, pluginID string, runs int, firstUsedAt time.Time) RatingEligibility {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.checkRatingEligibilityLocked(wsID, accountID, pluginID, runs, firstUsedAt, false)
}

func (s *Service) checkRatingEligibilityLocked(wsID, accountID, pluginID string, runs int, firstUsedAt time.Time, explicitPublisher bool) RatingEligibility {
	p, ok := s.plugins[pluginID]
	if !ok || p == nil {
		return RatingEligibility{Eligible: false, Reason: "plugin not found"}
	}
	if explicitPublisher || (accountID != "" && p.PublisherAccountID != "" && p.PublisherAccountID == accountID) {
		return RatingEligibility{Eligible: false, Reason: "publisher cannot rate own plugin"}
	}
	if mkt := s.markets[p.MarketName]; mkt != nil && accountID != "" && mkt.AddedBy != "" && mkt.AddedBy == accountID {
		return RatingEligibility{Eligible: false, Reason: "market operator cannot rate plugins from own market"}
	}
	ever := p.IsBundledPlatform ||
		(s.installs[wsID] != nil && s.installs[wsID][pluginID] != nil) ||
		(s.everInstalled[wsID] != nil && s.everInstalled[wsID][pluginID])
	if !ever {
		return RatingEligibility{Eligible: false, Reason: "plugin was never installed in this workspace"}
	}
	if runs < MinRatingRuns {
		return RatingEligibility{
			Eligible:      false,
			Reason:        fmt.Sprintf("plugin must be used in at least %d runs", MinRatingRuns),
			RunsRemaining: MinRatingRuns - runs,
		}
	}
	now := s.clock().UTC()
	if firstUsedAt.IsZero() || now.Sub(firstUsedAt) < MinRatingTenure {
		rem := MinRatingTenure
		if !firstUsedAt.IsZero() {
			rem = MinRatingTenure - now.Sub(firstUsedAt)
		}
		hoursRem := int(math.Ceil(rem.Hours()))
		if hoursRem < 1 {
			hoursRem = 1
		}
		return RatingEligibility{
			Eligible:       false,
			Reason:         "must wait 24 hours after first plugin use before rating",
			HoursRemaining: hoursRem,
		}
	}
	return RatingEligibility{Eligible: true}
}

// RatePluginWithEligibility enforces all 4 F-670 eligibility rules, GP-9/PII screening,
// per-(AccountID, Version) upsert (setting UpdatedAt on edits), and returns PublicReviewDTO (ZERO AccountID/WorkspaceID!).
func (s *Service) RatePluginWithEligibility(ctx context.Context, in RatePluginInput) (*PublicReviewDTO, error) {
	if in.Score < 1 || in.Score > 5 {
		return nil, ErrInvalidRating
	}
	if strings.TrimSpace(in.AccountID) == "" {
		return nil, fmt.Errorf("%w: account_id is required", ErrRatingIneligible)
	}

	s.mu.RLock()
	elig := s.checkRatingEligibilityLocked(in.WorkspaceID, in.AccountID, in.PluginID, in.Runs, in.FirstUsedAt, in.IsPublisher)
	p, ok := s.plugins[in.PluginID]
	var defaultVer string
	if ok && p != nil {
		defaultVer = p.Manifest.Version
	}
	if inst := s.installs[in.WorkspaceID][in.PluginID]; inst != nil && inst.Version != "" {
		defaultVer = inst.Version
	}
	s.mu.RUnlock()

	if !ok {
		return nil, ErrPluginNotFound
	}
	if !elig.Eligible {
		return nil, fmt.Errorf("%w: %s", ErrRatingIneligible, elig.Reason)
	}

	sanitizedReview, _, err := s.sanitizeReviewText(ctx, in.WorkspaceID, in.Review)
	if err != nil {
		return nil, err
	}

	ver := strings.TrimSpace(in.Version)
	if ver == "" {
		ver = defaultVer
	}
	author := strings.TrimSpace(in.AuthorName)
	if author == "" {
		author = "사용자"
	}

	now := s.clock().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok = s.plugins[in.PluginID]
	if !ok || p == nil {
		return nil, ErrPluginNotFound
	}

	var stored PluginReview
	replaced := false
	for i, existing := range p.Reviews {
		if existing.AccountID == in.AccountID && existing.Version == ver {
			upd := now
			existing.Author = author
			existing.Score = in.Score
			existing.Review = sanitizedReview
			existing.UpdatedAt = &upd
			p.Reviews[i] = existing
			stored = existing
			replaced = true
			break
		}
	}
	if !replaced {
		stored = PluginReview{
			AccountID: in.AccountID,
			Author:    author,
			Score:     in.Score,
			Review:    sanitizedReview,
			Version:   ver,
			CreatedAt: now,
		}
		p.Reviews = append([]PluginReview{stored}, p.Reviews...)
	}

	dto := toPublicReviewDTO(stored, s.isPluginVersionRevokedLocked(p.MarketName, p.Manifest.ID, ver))
	return &dto, nil
}

// RatePlugin records a local installation user rating for an installed plugin (backward-compatible).
func (s *Service) RatePlugin(wsID, accountID, authorName, pluginID string, score int, review string) (*PluginReview, error) {
	if score < 1 || score > 5 {
		return nil, ErrInvalidRating
	}
	sanitized, _, err := s.sanitizeReviewText(context.Background(), wsID, review)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.plugins[pluginID]
	if !ok {
		return nil, ErrPluginNotFound
	}
	if !p.IsBundledPlatform {
		ever := (s.installs[wsID] != nil && s.installs[wsID][pluginID] != nil) ||
			(s.everInstalled[wsID] != nil && s.everInstalled[wsID][pluginID])
		if !ever {
			return nil, ErrPluginNotInstalled
		}
	}
	if strings.TrimSpace(authorName) == "" {
		authorName = "사용자"
	}
	ver := p.Manifest.Version
	if inst := s.installs[wsID][pluginID]; inst != nil && inst.Version != "" {
		ver = inst.Version
	}
	now := s.clock().UTC()
	rev := PluginReview{
		AccountID: accountID,
		Author:    strings.TrimSpace(authorName),
		Score:     score,
		Review:    sanitized,
		Version:   ver,
		CreatedAt: now,
	}
	replaced := false
	for i, existing := range p.Reviews {
		if existing.AccountID != "" && existing.AccountID == accountID && (existing.Version == "" || existing.Version == ver) {
			upd := now
			rev.CreatedAt = existing.CreatedAt
			rev.UpdatedAt = &upd
			p.Reviews[i] = rev
			replaced = true
			break
		}
	}
	if !replaced {
		p.Reviews = append([]PluginReview{rev}, p.Reviews...)
	}
	cp := rev
	return &cp, nil
}

// DeleteRating removes a specific rating (or all versions if version=="") authored by accountID on pluginID (F-670).
func (s *Service) DeleteRating(accountID, pluginID, version string) bool {
	if accountID == "" || pluginID == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.plugins[pluginID]
	if !ok || p == nil {
		return false
	}
	kept := p.Reviews[:0]
	removed := false
	for _, r := range p.Reviews {
		if r.AccountID == accountID && (version == "" || r.Version == version) {
			removed = true
			continue
		}
		kept = append(kept, r)
	}
	p.Reviews = kept
	return removed
}

// DeleteAccountRatings deletes ALL ratings and attached Publisher replies authored by accountID
// across ALL plugins and versions upon account withdrawal (F-670 OD-162).
func (s *Service) DeleteAccountRatings(accountID string) int {
	if accountID == "" {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := 0
	seen := make(map[*CatalogPlugin]bool)
	purge := func(p *CatalogPlugin) {
		if p == nil || seen[p] {
			return
		}
		seen[p] = true
		kept := p.Reviews[:0]
		for _, r := range p.Reviews {
			if r.AccountID == accountID {
				removed++
				continue
			}
			kept = append(kept, r)
		}
		p.Reviews = kept
	}
	for _, p := range s.plugins {
		purge(p)
	}
	for _, vers := range s.pluginVersions {
		for _, p := range vers {
			purge(p)
		}
	}
	return removed
}

// ListPublicReviews returns PublicReviewDTO entries for pluginID with ZERO AccountID/WorkspaceID (F-670 MUST 6).
func (s *Service) ListPublicReviews(pluginID string) []PublicReviewDTO {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.plugins[pluginID]
	if !ok || p == nil {
		return nil
	}
	out := make([]PublicReviewDTO, 0, len(p.Reviews))
	for _, r := range p.Reviews {
		verRevoked := r.VersionRevoked || s.isPluginVersionRevokedLocked(p.MarketName, p.Manifest.ID, r.Version)
		out = append(out, toPublicReviewDTO(r, verRevoked))
	}
	return out
}

// GetRatingSummary returns the F-671 RatingSummary for pluginID stamped with service clock.
func (s *Service) GetRatingSummary(pluginID string) (RatingSummary, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.plugins[pluginID]
	if !ok || p == nil {
		return RatingSummary{}, false
	}
	sum := ComputeRatingSummary(p)
	sum.ComputedAt = s.clock().UTC()
	return sum, true
}

// ComputeRatingSummary computes the F-671 RatingSummary for p, deduplicating to 1 most-recent rating
// per AccountID across versions so a single account is never counted multiple times (F-670 MUST 3, F-671).
func ComputeRatingSummary(p *CatalogPlugin) RatingSummary {
	now := time.Now().UTC()
	if p == nil {
		return RatingSummary{ComputedAt: now, Empty: true}
	}
	deduped := deduplicateReviewsByAccount(p.Reviews)
	var sumTotal int
	var dist [5]int
	for _, r := range deduped {
		if r.Score >= 1 && r.Score <= 5 {
			sumTotal += r.Score
			dist[r.Score-1]++
		}
	}
	count := len(deduped)
	avg := 0.0
	if count > 0 {
		avg = math.Round((float64(sumTotal)/float64(count))*10) / 10
	}

	// Current version summary (deduplicated per account within current version).
	var curReviews []PluginReview
	for _, r := range p.Reviews {
		if r.Version == "" || r.Version == p.Manifest.Version {
			curReviews = append(curReviews, r)
		}
	}
	curDeduped := deduplicateReviewsByAccount(curReviews)
	curSum := 0
	for _, r := range curDeduped {
		curSum += r.Score
	}
	curAvg := 0.0
	if len(curDeduped) > 0 {
		curAvg = math.Round((float64(curSum)/float64(len(curDeduped)))*10) / 10
	}

	return RatingSummary{
		Average:               avg,
		AccountCount:          count,
		Distribution:          dist,
		CurrentVersionAverage: curAvg,
		CurrentVersionCount:   len(curDeduped),
		MajorChangeNotice:     p.MajorChangeFromPrev,
		ComputedAt:            now,
		LowSample:             count > 0 && count < LowSampleThreshold,
		Empty:                 count == 0,
	}
}

// ListPlugins returns all catalog plugins annotated with workspace install & active agent consent status.
func (s *Service) ListPlugins(wsID string) ([]*CatalogPlugin, map[string]bool, map[string][]string) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	list := make([]*CatalogPlugin, 0, len(s.plugins))
	installed := make(map[string]bool)
	agentIDs := make(map[string][]string)

	for _, p := range s.plugins {
		list = append(list, clonePlugin(p))
		if p.IsBundledPlatform || (s.installs[wsID] != nil && s.installs[wsID][p.Manifest.ID] != nil) {
			installed[p.Manifest.ID] = true
		}
	}
	prefix := wsID + ":"
	for cKey, cmap := range s.consents {
		if !strings.HasPrefix(cKey, prefix) {
			continue
		}
		aid := strings.TrimPrefix(cKey, prefix)
		for pid, c := range cmap {
			if isConsentActive(c) {
				agentIDs[pid] = append(agentIDs[pid], aid)
			}
		}
	}
	for pid := range agentIDs {
		sort.Strings(agentIDs[pid])
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].IsBundledPlatform != list[j].IsBundledPlatform {
			return list[i].IsBundledPlatform
		}
		return list[i].Manifest.ID < list[j].Manifest.ID
	})
	return list, installed, agentIDs
}

// GetPlugin returns the latest catalog plugin by ID.
func (s *Service) GetPlugin(pluginID string) (*CatalogPlugin, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.plugins[pluginID]
	if !ok {
		return nil, false
	}
	return clonePlugin(p), true
}

// GetPluginVersion returns a specific version of a plugin from market.
func (s *Service) GetPluginVersion(market, pluginID, version string) (*CatalogPlugin, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p := s.findPluginLocked(market, pluginID, version)
	if p == nil {
		return nil, false
	}
	return clonePlugin(p), true
}

// ListPluginVersions returns all versions of (market, pluginID) sorted ascending by SemVer.
func (s *Service) ListPluginVersions(market, pluginID string) []*CatalogPlugin {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if market == "" {
		market = OfficialMarketName
	}
	vers := s.pluginVersions[qualifiedKey(market, pluginID)]
	out := make([]*CatalogPlugin, 0, len(vers))
	for _, p := range vers {
		if p != nil {
			out = append(out, clonePlugin(p))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return manifest.CompareSemVer(out[i].Manifest.Version, out[j].Manifest.Version) < 0
	})
	return out
}

// Snapshot holds serializable marketplace state for encrypted persistence.
type Snapshot struct {
	OfficialKeyID       string                                      `json:"official_key_id,omitempty"`
	OfficialPub         []byte                                      `json:"official_pub,omitempty"`
	OfficialPriv        []byte                                      `json:"official_priv,omitempty"`
	OfficialCatalog     *manifest.SignedCatalog                     `json:"official_catalog,omitempty"`
	Settings            *MarketSettings                             `json:"settings,omitempty"`
	Markets             map[string]*MarketConnection                `json:"markets,omitempty"`
	Plugins             map[string]*CatalogPlugin                   `json:"plugins,omitempty"`
	PluginVersions      map[string]map[string]*CatalogPlugin        `json:"plugin_versions,omitempty"`
	RevocationsByID     map[string]manifest.RevocationEntry         `json:"revocations_by_id,omitempty"`
	RevocationsByDigest map[string]manifest.RevocationEntry         `json:"revocations_by_digest,omitempty"`
	Installs            map[string]map[string]*PluginInstall        `json:"installs,omitempty"`
	InstallVersions     map[string]map[string]*PluginInstall        `json:"install_versions,omitempty"`
	EverInstalled       map[string]map[string]bool                  `json:"ever_installed,omitempty"`
	Consents            map[string]map[string]*PluginConsent        `json:"consents,omitempty"`
	AutoUpdatePrefs     map[string]map[string]bool                  `json:"auto_update_prefs,omitempty"`
	DeferredUpdates     map[string]map[string]string                `json:"deferred_updates,omitempty"`
	SecretBindings      map[string]*SecretBinding                   `json:"secret_bindings,omitempty"`
}

// ExportSnapshot returns a deep copy of all marketplace state for encrypted persistence.
func (s *Service) ExportSnapshot() Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	stCopy := s.settings
	if stCopy.RecallDisabledAt != nil {
		t := *stCopy.RecallDisabledAt
		stCopy.RecallDisabledAt = &t
	}

	snap := Snapshot{
		OfficialKeyID:       s.officialKeyID,
		OfficialPub:         append([]byte(nil), s.officialPub...),
		OfficialPriv:        append([]byte(nil), s.officialPriv...),
		Settings:            &stCopy,
		Markets:             make(map[string]*MarketConnection, len(s.markets)),
		Plugins:             make(map[string]*CatalogPlugin, len(s.plugins)),
		PluginVersions:      make(map[string]map[string]*CatalogPlugin, len(s.pluginVersions)),
		RevocationsByID:     make(map[string]manifest.RevocationEntry, len(s.revocationsByID)),
		RevocationsByDigest: make(map[string]manifest.RevocationEntry, len(s.revocationsByDigest)),
		Installs:            make(map[string]map[string]*PluginInstall, len(s.installs)),
		InstallVersions:     make(map[string]map[string]*PluginInstall, len(s.installVersions)),
		EverInstalled:       make(map[string]map[string]bool, len(s.everInstalled)),
		Consents:            make(map[string]map[string]*PluginConsent, len(s.consents)),
		AutoUpdatePrefs:     make(map[string]map[string]bool, len(s.autoUpdatePrefs)),
		DeferredUpdates:     make(map[string]map[string]string, len(s.deferredUpdates)),
		SecretBindings:      make(map[string]*SecretBinding, len(s.secretBindings)),
	}
	if s.officialCatalog != nil {
		catCopy := *s.officialCatalog
		catCopy.Entries = append([]manifest.CatalogEntry(nil), s.officialCatalog.Entries...)
		snap.OfficialCatalog = &catCopy
	}
	for k, m := range s.markets {
		if m != nil {
			cp := *m
			snap.Markets[k] = &cp
		}
	}
	for k, p := range s.plugins {
		if p != nil {
			snap.Plugins[k] = clonePlugin(p)
		}
	}
	for qk, vers := range s.pluginVersions {
		cpVers := make(map[string]*CatalogPlugin, len(vers))
		for v, p := range vers {
			if p != nil {
				cpVers[v] = clonePlugin(p)
			}
		}
		snap.PluginVersions[qk] = cpVers
	}
	for k, r := range s.revocationsByID {
		snap.RevocationsByID[k] = r
	}
	for k, r := range s.revocationsByDigest {
		snap.RevocationsByDigest[k] = r
	}
	for wsID, m := range s.installs {
		cpMap := make(map[string]*PluginInstall, len(m))
		for pid, inst := range m {
			if inst != nil {
				cp := *inst
				cpMap[pid] = &cp
			}
		}
		snap.Installs[wsID] = cpMap
	}
	for wsID, m := range s.installVersions {
		cpMap := make(map[string]*PluginInstall, len(m))
		for vk, inst := range m {
			if inst != nil {
				cp := *inst
				cpMap[vk] = &cp
			}
		}
		snap.InstallVersions[wsID] = cpMap
	}
	for wsID, m := range s.everInstalled {
		cpMap := make(map[string]bool, len(m))
		for pid, v := range m {
			cpMap[pid] = v
		}
		snap.EverInstalled[wsID] = cpMap
	}
	for cKey, m := range s.consents {
		cpMap := make(map[string]*PluginConsent, len(m))
		for pid, c := range m {
			if c != nil {
				cpMap[pid] = cloneConsent(c)
			}
		}
		snap.Consents[cKey] = cpMap
	}
	for wsID, m := range s.autoUpdatePrefs {
		cpMap := make(map[string]bool, len(m))
		for k, v := range m {
			cpMap[k] = v
		}
		snap.AutoUpdatePrefs[wsID] = cpMap
	}
	for wsID, m := range s.deferredUpdates {
		cpMap := make(map[string]string, len(m))
		for k, v := range m {
			cpMap[k] = v
		}
		snap.DeferredUpdates[wsID] = cpMap
	}
	for k, b := range s.secretBindings {
		if b != nil {
			snap.SecretBindings[k] = cloneSecretBinding(b)
		}
	}
	return snap
}

// ImportSnapshot restores persisted marketplace state onto the service.
func (s *Service) ImportSnapshot(snap Snapshot) {
	if len(snap.OfficialPub) == 0 && len(snap.Markets) == 0 && len(snap.Plugins) == 0 &&
		len(snap.Installs) == 0 && len(snap.Consents) == 0 &&
		len(snap.RevocationsByID) == 0 && len(snap.RevocationsByDigest) == 0 &&
		len(snap.SecretBindings) == 0 && snap.Settings == nil {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if len(snap.OfficialPub) == ed25519.PublicKeySize && len(snap.OfficialPriv) == ed25519.PrivateKeySize {
		s.officialPub = append(ed25519.PublicKey(nil), snap.OfficialPub...)
		s.officialPriv = append(ed25519.PrivateKey(nil), snap.OfficialPriv...)
		if snap.OfficialKeyID != "" {
			s.officialKeyID = snap.OfficialKeyID
		}
	}
	if snap.OfficialCatalog != nil {
		catCopy := *snap.OfficialCatalog
		catCopy.Entries = append([]manifest.CatalogEntry(nil), snap.OfficialCatalog.Entries...)
		s.officialCatalog = &catCopy
	}
	if snap.Settings != nil {
		st := *snap.Settings
		if st.RecallDisabledAt != nil {
			t := *st.RecallDisabledAt
			st.RecallDisabledAt = &t
		}
		s.settings = st
	}
	if snap.Markets != nil {
		restored := make(map[string]*MarketConnection, len(snap.Markets))
		for k, m := range snap.Markets {
			if m != nil {
				cp := *m
				restored[k] = &cp
			}
		}
		if _, ok := restored[OfficialMarketName]; !ok && s.markets[OfficialMarketName] != nil {
			restored[OfficialMarketName] = s.markets[OfficialMarketName]
		}
		s.markets = restored
	}
	if snap.Plugins != nil {
		for k, p := range snap.Plugins {
			if p != nil {
				cp := clonePlugin(p)
				s.plugins[k] = cp
				qk := qualifiedKey(cp.MarketName, cp.Manifest.ID)
				if s.pluginVersions[qk] == nil {
					s.pluginVersions[qk] = make(map[string]*CatalogPlugin)
				}
				s.pluginVersions[qk][cp.Manifest.Version] = cp
			}
		}
	}
	if snap.PluginVersions != nil {
		for qk, vers := range snap.PluginVersions {
			if s.pluginVersions[qk] == nil {
				s.pluginVersions[qk] = make(map[string]*CatalogPlugin, len(vers))
			}
			for v, p := range vers {
				if p != nil {
					s.pluginVersions[qk][v] = clonePlugin(p)
				}
			}
		}
	}
	if snap.RevocationsByID != nil {
		s.revocationsByID = make(map[string]manifest.RevocationEntry, len(snap.RevocationsByID))
		for k, r := range snap.RevocationsByID {
			s.revocationsByID[k] = r
		}
	}
	if snap.RevocationsByDigest != nil {
		s.revocationsByDigest = make(map[string]manifest.RevocationEntry, len(snap.RevocationsByDigest))
		for k, r := range snap.RevocationsByDigest {
			s.revocationsByDigest[k] = r
		}
	}
	if snap.Installs != nil {
		s.installs = make(map[string]map[string]*PluginInstall, len(snap.Installs))
		for wsID, m := range snap.Installs {
			cpMap := make(map[string]*PluginInstall, len(m))
			if s.everInstalled[wsID] == nil {
				s.everInstalled[wsID] = make(map[string]bool)
			}
			for pid, inst := range m {
				if inst != nil {
					cp := *inst
					cpMap[pid] = &cp
					s.everInstalled[wsID][pid] = true
				}
			}
			s.installs[wsID] = cpMap
		}
	}
	if snap.InstallVersions != nil {
		s.installVersions = make(map[string]map[string]*PluginInstall, len(snap.InstallVersions))
		for wsID, m := range snap.InstallVersions {
			cpMap := make(map[string]*PluginInstall, len(m))
			for vk, inst := range m {
				if inst != nil {
					cp := *inst
					cpMap[vk] = &cp
				}
			}
			s.installVersions[wsID] = cpMap
		}
	}
	if snap.EverInstalled != nil {
		for wsID, m := range snap.EverInstalled {
			if s.everInstalled[wsID] == nil {
				s.everInstalled[wsID] = make(map[string]bool, len(m))
			}
			for pid, v := range m {
				s.everInstalled[wsID][pid] = v
			}
		}
	}
	if snap.Consents != nil {
		s.consents = make(map[string]map[string]*PluginConsent, len(snap.Consents))
		for cKey, m := range snap.Consents {
			cpMap := make(map[string]*PluginConsent, len(m))
			for pid, c := range m {
				if c != nil {
					cpMap[pid] = cloneConsent(c)
				}
			}
			s.consents[cKey] = cpMap
		}
	}
	if snap.AutoUpdatePrefs != nil {
		s.autoUpdatePrefs = make(map[string]map[string]bool, len(snap.AutoUpdatePrefs))
		for wsID, m := range snap.AutoUpdatePrefs {
			cpMap := make(map[string]bool, len(m))
			for k, v := range m {
				cpMap[k] = v
			}
			s.autoUpdatePrefs[wsID] = cpMap
		}
	}
	if snap.DeferredUpdates != nil {
		s.deferredUpdates = make(map[string]map[string]string, len(snap.DeferredUpdates))
		for wsID, m := range snap.DeferredUpdates {
			cpMap := make(map[string]string, len(m))
			for k, v := range m {
				cpMap[k] = v
			}
			s.deferredUpdates[wsID] = cpMap
		}
	}
	if snap.SecretBindings != nil {
		s.secretBindings = make(map[string]*SecretBinding, len(snap.SecretBindings))
		for k, b := range snap.SecretBindings {
			if b != nil {
				s.secretBindings[k] = cloneSecretBinding(b)
			}
		}
	}
	// Refresh revocation timestamp at startup so local dev restarts don't trigger false stale blocks.
	s.revocationFetchedAt = s.clock().UTC()
}

func (s *Service) seedOfficialCatalog(now time.Time) error {
	type seedDef struct {
		m       manifest.Manifest
		bundled bool
		flow    string
	}

	defaultCompat := func() *manifest.CompatibilitySpec {
		return &manifest.CompatibilitySpec{Platform: ">=0.1.0"}
	}

	seeds := []seedDef{
		// ---- 5 Bundled Default Platform Blocks (OD-140 / OD-142) ----
		{
			bundled: true,
			flow:    "사용자 대화 시작 > 에이전트 실행",
			m: manifest.Manifest{
				ManifestVersion: "duckduck.plugin.v1",
				ID:              "duckduck.platform/user-request-trigger",
				Name:            "사용자 요청 시작",
				Version:         "1.0.0",
				Publisher:       "DuckDuck 플랫폼",
				License:         "AGPL-3.0-only",
				Description:     "앱 대화에서 사용자가 말을 걸면 에이전트 실행을 시작해요.",
				Summary:         "사용자 요청 트리거",
				DataHandling:    "사용자 대화 요청은 설치본 내부 워크스페이스에서만 처리하며 외부로 전송하지 않아요.",
				Categories:      []string{"platform", "trigger"},
				Keywords:        []string{"chat", "trigger", "대화"},
				Examples: []manifest.ExampleSpec{{
					Input:          "오늘 일정 알려 줘",
					ExpectedResult: "대화 메시지로 새 에이전트 실행을 시작함",
				}},
				Compatibility: defaultCompat(),
				Market:        OfficialMarketName,
				Runtime:       manifest.RuntimeDeclarative,
				Blocks: []manifest.BlockSpec{{
					ID:          "user-request-trigger",
					Name:        "사용자 요청 시작",
					Kind:        manifest.BlockKindTrigger,
					Slot:        manifest.SlotTrigger,
					Description: "사용자 채팅 메시지를 접수해요.",
				}},
				Permissions: manifest.Permissions{DataClasses: []manifest.DataClass{manifest.DataClassC1}},
			},
		},
		{
			bundled: true,
			flow:    "정한 예약 시각 > 에이전트 자동 실행",
			m: manifest.Manifest{
				ManifestVersion: "duckduck.plugin.v1",
				ID:              "duckduck.platform/schedule-trigger",
				Name:            "예약 시각 시작",
				Version:         "1.0.0",
				Publisher:       "DuckDuck 플랫폼",
				License:         "AGPL-3.0-only",
				Description:     "매일 또는 정한 주기에 맞춰 에이전트를 깨워 일을 시작해요.",
				Summary:         "Cron 예약 스케줄 트리거",
				DataHandling:    "예약 시각 메타데이터만 설치본 내부에서 사용해요.",
				Categories:      []string{"platform", "trigger", "schedule"},
				Keywords:        []string{"cron", "schedule", "예약"},
				Examples: []manifest.ExampleSpec{{
					Input:          "매일 오전 9시 실행",
					ExpectedResult: "지정 시각에 에이전트 실행을 시작함",
				}},
				Compatibility: defaultCompat(),
				Market:        OfficialMarketName,
				Runtime:       manifest.RuntimeDeclarative,
				Blocks: []manifest.BlockSpec{{
					ID:          "schedule-trigger",
					Name:        "예약 시각",
					Kind:        manifest.BlockKindTrigger,
					Slot:        manifest.SlotTrigger,
					Description: "예약된 주기로 Run을 시작해요.",
				}},
				Permissions: manifest.Permissions{DataClasses: []manifest.DataClass{manifest.DataClassC0}},
			},
		},
		{
			bundled: true,
			flow:    "결과 검사 통과 > 앱 대화·알림으로 전달",
			m: manifest.Manifest{
				ManifestVersion: "duckduck.plugin.v1",
				ID:              "duckduck.platform/app-chat-channel",
				Name:            "앱 대화·알림",
				Version:         "1.0.0",
				Publisher:       "DuckDuck 플랫폼",
				License:         "AGPL-3.0-only",
				Description:     "에이전트의 답변과 결과를 앱 대화와 실시간 알림으로 전달해요.",
				Summary:         "기본 앱 응답 채널",
				DataHandling:    "응답 텍스트를 설치본 앱 대화창과 SSE 알림으로만 전달해요.",
				Categories:      []string{"platform", "channel"},
				Keywords:        []string{"chat", "notify", "알림"},
				Examples: []manifest.ExampleSpec{{
					Input:          "요약 결과 전달",
					ExpectedResult: "앱 대화창과 알림함에 결과를 표시함",
				}},
				Compatibility: defaultCompat(),
				Market:        OfficialMarketName,
				Runtime:       manifest.RuntimeDeclarative,
				Blocks: []manifest.BlockSpec{{
					ID:          "app-chat-channel",
					Name:        "앱 대화·알림",
					Kind:        manifest.BlockKindChannel,
					Slot:        manifest.SlotRespond,
					Description: "앱 대화창과 SSE 알림으로 결과를 보내요.",
					Relay:       "end_to_end",
				}},
				Permissions: manifest.Permissions{DataClasses: []manifest.DataClass{manifest.DataClassC1}},
			},
		},
		{
			bundled: true,
			flow:    "허용 도메인 확인 > 격리 웹 읽기 > 본문 요약",
			m: manifest.Manifest{
				ManifestVersion: "duckduck.plugin.v1",
				ID:              "duckduck.platform/safe-web-read",
				Name:            "격리 웹 페이지 읽기",
				Version:         "1.0.0",
				Publisher:       "DuckDuck 플랫폼",
				License:         "AGPL-3.0-only",
				Description:     "격리 공간에서 스크립트를 제거하고 허용된 웹 페이지 본문만 읽어요.",
				Summary:         "격리 웹 읽기 기본 도구",
				DataHandling:    "허용된 웹 본문만 읽어 워크스페이스 안에서 요약에 사용해요.",
				Categories:      []string{"platform", "web"},
				Keywords:        []string{"web", "read", "웹"},
				Examples: []manifest.ExampleSpec{{
					Input:          "지정 기사 본문 요약",
					ExpectedResult: "스크립트를 제거한 웹 본문 텍스트를 반환함",
				}},
				Compatibility: defaultCompat(),
				Market:        OfficialMarketName,
				Runtime:       manifest.RuntimeDeclarative,
				Blocks: []manifest.BlockSpec{{
					ID:               "safe-web-read",
					Name:             "웹 페이지 읽기",
					Kind:             manifest.BlockKindTool,
					Slot:             manifest.SlotAct,
					Description:      "허용 도메인 웹 페이지 본문을 읽어요.",
					RiskTier:         manifest.RiskTierRead,
					MaxAutonomyLevel: manifest.AutonomyL2,
					ActionKind:       manifest.ActionKindNone,
					IdempotencyKey:   "not_needed",
					DryRun:           "unsupported",
					Compensation:     "none",
				}},
				Permissions: manifest.Permissions{DataClasses: []manifest.DataClass{manifest.DataClassC1}},
			},
		},
		{
			bundled: true,
			flow:    "지시·기억 정리 > 언어 모델 생각 > 다음 행동 계획",
			m: manifest.Manifest{
				ManifestVersion: "duckduck.plugin.v1",
				ID:              "duckduck.platform/default-model",
				Name:            "기본 언어 모델",
				Version:         "1.0.0",
				Publisher:       "DuckDuck 플랫폼",
				License:         "AGPL-3.0-only",
				Description:     "로컬 모의 모델과 연결된 클라우드 모델(OpenAI/Anthropic 호환)을 단일 Egress로 호출해요.",
				Summary:         "로컬·클라우드 기본 모델 블록",
				DataHandling:    "가드 검사를 거친 대화 문맥만 설정된 모델 제공자로 전달해요.",
				Categories:      []string{"platform", "model"},
				Keywords:        []string{"llm", "model", "모델"},
				Examples: []manifest.ExampleSpec{{
					Input:          "요청에 맞는 답변 생성",
					ExpectedResult: "응답 텍스트 또는 다음 도구 호출 계획을 생성함",
				}},
				Compatibility: defaultCompat(),
				Market:        OfficialMarketName,
				Runtime:       manifest.RuntimeDeclarative,
				Blocks: []manifest.BlockSpec{{
					ID:          "default-model",
					Name:        "기본 언어 모델",
					Kind:        manifest.BlockKindModel,
					Slot:        manifest.SlotThink,
					Description: "에이전트의 생각 단계를 담당해요.",
				}},
				Permissions: manifest.Permissions{DataClasses: []manifest.DataClass{manifest.DataClassC2}},
			},
		},

		// ---- 3 Official Sample Integrations (Full F-601/603/605/611 Metadata) ----
		{
			bundled: false,
			flow:    "일정 조회 > 겹치는 시간 확인 > 일정 생성·취소 관리",
			m: manifest.Manifest{
				ManifestVersion:  "duckduck.plugin.v1",
				ID:               "duckduck.official/calendar-tool",
				Name:             "달력 일정 도우미",
				Version:          "1.2.0",
				Publisher:        "DuckDuck 공식",
				License:          "Apache-2.0",
				Description:      "오늘과 이번 주 일정을 읽고 겹치는 회의를 찾아 새 일정을 만들거나 취소할 수 있어요.",
				Summary:          "달력 일정 조회·생성·취소 도구",
				DataHandling:     "일정 제목과 시간 정보를 외부 달력 API(calendar.example.com)와 주고받아요.",
				PrivacyPolicyURL: "https://calendar.example.com/privacy",
				Categories:       []string{"productivity", "calendar"},
				Keywords:         []string{"calendar", "schedule", "달력", "일정"},
				Examples: []manifest.ExampleSpec{
					{
						Input:          "내일 회의 일정 보여 줘",
						ExpectedResult: "내일 예정된 일정 목록을 반환함",
					},
					{
						Input:          "내일 오후 3시에 팀 미팅 등록해 줘",
						ExpectedResult: "새 일정을 생성하고 취소 가능한 일정 ID를 반환함",
					},
				},
				Compatibility: defaultCompat(),
				Market:        OfficialMarketName,
				Runtime:       manifest.RuntimeDeclarative,
				Blocks: []manifest.BlockSpec{
					{
						ID:               "calendar-read",
						Name:             "달력 일정 읽기",
						Kind:             manifest.BlockKindTool,
						Slot:             manifest.SlotAct,
						Description:      "연결된 달력의 일정 제목과 시간을 읽어요.",
						RiskTier:         manifest.RiskTierRead,
						MaxAutonomyLevel: manifest.AutonomyL2,
						ActionKind:       manifest.ActionKindNone,
						HTTPEndpoint:     "https://calendar.example.com/api/v1/events",
						HTTPMethod:       "GET",
						ConnectionID:     "conn-calendar",
						IdempotencyKey:   "not_needed",
						DryRun:           "supported",
						Compensation:     "none",
						ServiceDomains:   []string{"calendar.example.com"},
					},
					{
						ID:               "create-calendar-event",
						Name:             "달력 일정 만들기",
						Kind:             manifest.BlockKindTool,
						Slot:             manifest.SlotAct,
						Description:      "연결된 달력에 새 일정을 등록해요.",
						RiskTier:         manifest.RiskTierReversibleWrite,
						MaxAutonomyLevel: manifest.AutonomyL1,
						ActionKind:       manifest.ActionKindExternalSend,
						HTTPEndpoint:     "https://calendar.example.com/api/v1/events",
						HTTPMethod:       "POST",
						ConnectionID:     "conn-calendar",
						IdempotencyKey:   "supported:client_event_id",
						DryRun:           "supported",
						Compensation:     "cancel-calendar-event",
						ServiceDomains:   []string{"calendar.example.com"},
					},
					{
						ID:               "cancel-calendar-event",
						Name:             "달력 일정 취소",
						Kind:             manifest.BlockKindTool,
						Slot:             manifest.SlotAct,
						Description:      "등록한 달력 일정을 취소해 되돌려요.",
						RiskTier:         manifest.RiskTierReversibleWrite,
						MaxAutonomyLevel: manifest.AutonomyL1,
						ActionKind:       manifest.ActionKindExternalSend,
						HTTPEndpoint:     "https://calendar.example.com/api/v1/events/cancel",
						HTTPMethod:       "POST",
						ConnectionID:     "conn-calendar",
						IdempotencyKey:   "supported:cancel_request_id",
						DryRun:           "supported",
						Compensation:     "create-calendar-event",
						ServiceDomains:   []string{"calendar.example.com"},
					},
				},
				Permissions: manifest.Permissions{
					NetworkDestinations: []string{"calendar.example.com"},
					DataClasses:         []manifest.DataClass{manifest.DataClassC2},
					Secrets:             []string{"calendar_oauth_token"},
					SecretRules: []manifest.SecretPermission{{
						ID:          "calendar_oauth_token",
						Purpose:     "달력 일정 조회·등록을 위한 OAuth 토큰",
						TargetHosts: []string{"calendar.example.com"},
						Placement:   "header",
						HeaderName:  "Authorization",
					}},
				},
				Connections: []manifest.ConnectionSpec{{
					ConnectionID:    "conn-calendar",
					ServiceName:     "달력 서비스",
					ServiceCategory: "calendar",
					Domains:         []string{"calendar.example.com"},
					Method:          manifest.ConnectionMethodDelegatedAuth,
					SecretRef:       "calendar_oauth_token",
					Scopes: []manifest.ConnectionScopeSpec{
						{
							ScopeID:     "calendar.read",
							Label:       "일정 읽기",
							Description: "일정 목록을 조회만 해요.",
							Tools:       []string{"calendar-read"},
							ReadOnly:    true,
						},
						{
							ScopeID:     "calendar.write",
							Label:       "일정 만들기·취소",
							Description: "새 일정을 등록하거나 취소해요.",
							Tools:       []string{"create-calendar-event", "cancel-calendar-event"},
							ReadOnly:    false,
						},
					},
				}},
			},
		},
		{
			bundled: false,
			flow:    "메일 읽기 > 답장 초안 작성 > 민감정보 검사 > 승인 후 발송",
			m: manifest.Manifest{
				ManifestVersion:  "duckduck.plugin.v1",
				ID:               "duckduck.official/email-draft-tool",
				Name:             "메일 초안·발송 도우미",
				Version:          "1.1.0",
				Publisher:        "DuckDuck 공식",
				License:          "Apache-2.0",
				Description:      "중요 메일을 세 줄로 정리하고 답장 초안을 작성해 보내기 전에 꼭 확인을 받아요.",
				Summary:          "이메일 조회·초안 및 승인 발송 도구",
				DataHandling:     "메일 제목과 본문을 외부 메일 API(mail.example.com)와 주고받아요.",
				PrivacyPolicyURL: "https://mail.example.com/privacy",
				Categories:       []string{"communication", "mail"},
				Keywords:         []string{"email", "mail", "메일", "답장"},
				Examples: []manifest.ExampleSpec{{
					Input:          "받은 중요 메일 요약하고 답장 초안 써 줘",
					ExpectedResult: "메일 요약과 승인 대기 중인 답장 초안을 준비함",
				}},
				Compatibility: defaultCompat(),
				Market:        OfficialMarketName,
				Runtime:       manifest.RuntimeDeclarative,
				Blocks: []manifest.BlockSpec{
					{
						ID:               "email-read",
						Name:             "메일 목록 읽기",
						Kind:             manifest.BlockKindTool,
						Slot:             manifest.SlotAct,
						Description:      "받은 메일함의 제목과 요약을 읽어요.",
						RiskTier:         manifest.RiskTierRead,
						MaxAutonomyLevel: manifest.AutonomyL2,
						ActionKind:       manifest.ActionKindNone,
						HTTPEndpoint:     "https://mail.example.com/api/v1/messages",
						HTTPMethod:       "GET",
						ConnectionID:     "conn-mail",
						IdempotencyKey:   "not_needed",
						DryRun:           "supported",
						Compensation:     "none",
						ServiceDomains:   []string{"mail.example.com"},
					},
					{
						ID:               "email-draft-send",
						Name:             "메일 답장 초안·보내기",
						Kind:             manifest.BlockKindTool,
						Slot:             manifest.SlotAct,
						Description:      "외부로 메일 답장을 보내기 전 승인 카드를 띄워요.",
						RiskTier:         manifest.RiskTierIrreversibleWrite,
						MaxAutonomyLevel: manifest.AutonomyL1,
						ActionKind:       manifest.ActionKindExternalSend,
						HTTPEndpoint:     "https://mail.example.com/api/v1/messages",
						HTTPMethod:       "POST",
						ConnectionID:     "conn-mail",
						IdempotencyKey:   "supported:message_request_id",
						DryRun:           "supported",
						Compensation:     "none",
						ServiceDomains:   []string{"mail.example.com"},
					},
				},
				Permissions: manifest.Permissions{
					NetworkDestinations: []string{"mail.example.com"},
					DataClasses:         []manifest.DataClass{manifest.DataClassC2},
					Secrets:             []string{"mail_oauth_token"},
					SecretRules: []manifest.SecretPermission{{
						ID:          "mail_oauth_token",
						Purpose:     "메일 조회 및 발송을 위한 OAuth 토큰",
						TargetHosts: []string{"mail.example.com"},
						Placement:   "header",
						HeaderName:  "Authorization",
					}},
				},
				Connections: []manifest.ConnectionSpec{{
					ConnectionID:    "conn-mail",
					ServiceName:     "메일 서비스",
					ServiceCategory: "mail",
					Domains:         []string{"mail.example.com"},
					Method:          manifest.ConnectionMethodDelegatedAuth,
					SecretRef:       "mail_oauth_token",
					Scopes: []manifest.ConnectionScopeSpec{
						{
							ScopeID:     "mail.read",
							Label:       "메일 읽기",
							Description: "받은 메일을 읽기만 해요.",
							Tools:       []string{"email-read"},
							ReadOnly:    true,
						},
						{
							ScopeID:     "mail.send",
							Label:       "메일 답장 발송",
							Description: "승인 후 외부 메일을 발송해요.",
							Tools:       []string{"email-draft-send"},
							ReadOnly:    false,
						},
					},
				}},
			},
		},
		{
			bundled: false,
			flow:    "가격 변화 감시 > 허용 페이지 읽기 > 목표 도달 시 알림",
			m: manifest.Manifest{
				ManifestVersion:  "duckduck.plugin.v1",
				ID:               "duckduck.official/price-watch-tool",
				Name:             "가격·웹 변화 감시",
				Version:          "1.0.3",
				Publisher:        "DuckDuck 공식",
				License:          "Apache-2.0",
				Description:      "관심 상품이나 공지 페이지의 가격·내용 변화를 주기적으로 확인해 조건에 맞으면 바로 알려 줘요.",
				Summary:          "가격·웹 변화 감시 도구",
				DataHandling:     "지정된 상품 주소(shop.example.com)의 공개 가격 정보만 외부에서 읽어요.",
				PrivacyPolicyURL: "https://shop.example.com/privacy",
				Categories:       []string{"shopping", "monitoring"},
				Keywords:         []string{"price", "watch", "가격", "감시"},
				Examples: []manifest.ExampleSpec{{
					Input:          "관심 상품이 목표 가격 아래로 내려가면 알려 줘",
					ExpectedResult: "현재 가격을 확인해 목표 도달 시 알림을 보냄",
				}},
				Compatibility: defaultCompat(),
				Market:        OfficialMarketName,
				Runtime:       manifest.RuntimeDeclarative,
				Blocks: []manifest.BlockSpec{
					{
						ID:          "price-watch-trigger",
						Name:        "가격 변화 감시 시작",
						Kind:        manifest.BlockKindTrigger,
						Slot:        manifest.SlotTrigger,
						Description: "정한 주기마다 가격 변동을 확인해요.",
					},
					{
						ID:               "price-watch-fetch",
						Name:             "가격 정보 조회",
						Kind:             manifest.BlockKindTool,
						Slot:             manifest.SlotAct,
						Description:      "허용된 상점 페이지에서 가격을 읽어요.",
						RiskTier:         manifest.RiskTierRead,
						MaxAutonomyLevel: manifest.AutonomyL2,
						ActionKind:       manifest.ActionKindNone,
						HTTPEndpoint:     "https://shop.example.com/api/v1/price",
						HTTPMethod:       "GET",
						IdempotencyKey:   "not_needed",
						DryRun:           "supported",
						Compensation:     "none",
						ServiceDomains:   []string{"shop.example.com"},
					},
				},
				Permissions: manifest.Permissions{
					NetworkDestinations: []string{"shop.example.com"},
					DataClasses:         []manifest.DataClass{manifest.DataClassC1},
				},
			},
		},
	}

	entries := make([]manifest.CatalogEntry, 0, len(seeds))
	for _, sd := range seeds {
		if errs := manifest.ValidateManifestStrict(&sd.m, manifest.ValidateOptions{
			M0Strict:               true,
			AllowPlatformNamespace: sd.bundled,
			RequireFullMeta:        true,
		}); len(errs) > 0 {
			return fmt.Errorf("marketplace: invalid seeded manifest %s: %v", sd.m.ID, errs[0])
		}
		rawM, err := json.Marshal(sd.m)
		if err != nil {
			return err
		}
		digest := manifest.ComputeDigestSHA256(rawM)
		sd.m.DigestSHA256 = digest

		rep, _ := s.VerifyPlugin(context.Background(), VerifyPluginInput{
			Manifest:               sd.m,
			MarketName:             OfficialMarketName,
			AllowPlatformNamespace: sd.bundled,
			RequireFullMeta:        true,
			SigningIdentity:        "DuckDuck Official",
			KeyID:                  s.officialKeyID,
		})
		permSummary, err := buildPermissionSummaryFromReport(&sd.m, rep)
		if err != nil {
			return fmt.Errorf("marketplace: permission summary %s: %w", sd.m.ID, err)
		}

		cp := &CatalogPlugin{
			Manifest:           sd.m,
			MarketName:         OfficialMarketName,
			IsOfficial:         true,
			IsBundledPlatform:  sd.bundled,
			FlowSummary:        sd.flow,
			Status:             manifest.StatusPublished,
			DigestSHA256:       digest,
			SignatureVerified:  true,
			Ed25519KeyID:       s.officialKeyID,
			PermissionSummary:  permSummary,
			VerificationReport: rep,
			PublishedAt:        now,
		}
		s.plugins[sd.m.ID] = cp
		qk := qualifiedKey(OfficialMarketName, sd.m.ID)
		s.pluginVersions[qk] = map[string]*CatalogPlugin{sd.m.Version: cp}

		entries = append(entries, manifest.CatalogEntry{
			ID:                 sd.m.ID,
			Version:            sd.m.Version,
			Status:             manifest.StatusPublished,
			DigestSHA256:       digest,
			ReportDigestSHA256: rep.ReportDigest,
		})
	}

	cat := &manifest.SignedCatalog{
		CatalogVersion: 1,
		Market:         OfficialMarketName,
		KeyID:          s.officialKeyID,
		GeneratedAt:    now,
		ExpiresAt:      now.Add(24 * time.Hour),
		Entries:        entries,
	}
	if _, err := SignCatalog(cat, s.officialPriv); err != nil {
		return err
	}
	s.officialCatalog = cat
	return nil
}

// --- Internal & Shared Helpers ---

func (s *Service) findPluginLocked(market, pluginID, version string) *CatalogPlugin {
	if market != "" && version != "" {
		if vers := s.pluginVersions[qualifiedKey(market, pluginID)]; vers != nil {
			if p, ok := vers[version]; ok {
				return p
			}
		}
	}
	if market != "" && version == "" {
		if vers := s.pluginVersions[qualifiedKey(market, pluginID)]; vers != nil {
			var latest *CatalogPlugin
			for _, p := range vers {
				if p == nil {
					continue
				}
				if latest == nil || manifest.CompareSemVer(p.Manifest.Version, latest.Manifest.Version) > 0 {
					latest = p
				}
			}
			if latest != nil {
				return latest
			}
		}
	}
	if market == "" && version != "" {
		for _, vers := range s.pluginVersions {
			if p, ok := vers[version]; ok && p != nil && p.Manifest.ID == pluginID {
				return p
			}
		}
	}
	if p, ok := s.plugins[pluginID]; ok && p != nil {
		if (market == "" || p.MarketName == market) && (version == "" || p.Manifest.Version == version) {
			return p
		}
	}
	return nil
}

func (s *Service) isPluginVersionRevokedLocked(market, pluginID, version string) bool {
	if version != "" {
		if rev, ok := s.revocationsByID[pluginID+"@"+version]; ok && (rev.Status == manifest.StatusRevoked || rev.Status == manifest.StatusSuspended) {
			return true
		}
	}
	if rev, ok := s.revocationsByID[pluginID]; ok && (rev.Version == "" || rev.Version == version) && (rev.Status == manifest.StatusRevoked || rev.Status == manifest.StatusSuspended) {
		return true
	}
	if p := s.findPluginLocked(market, pluginID, version); p != nil {
		if p.Status == manifest.StatusRevoked || p.Status == manifest.StatusSuspended {
			return true
		}
		if rev, ok := s.revocationsByDigest[p.DigestSHA256]; ok && (rev.Status == manifest.StatusRevoked || rev.Status == manifest.StatusSuspended) {
			return true
		}
	}
	return false
}

func isMarketNameConfusableLocked(cleanName string, existing map[string]*MarketConnection) bool {
	cand := foldConfusables(cleanName)
	if cand == "" {
		return true
	}
	reserved := []string{OfficialMarketName, "platform", "duckduck"}
	for _, r := range reserved {
		rf := foldConfusables(r)
		if cand == rf || (len(cand) >= 4 && damerauLevenshtein(cand, rf) <= 2) {
			return true
		}
	}
	for name := range existing {
		nf := foldConfusables(name)
		if cand == nf || (len(cand) >= 4 && damerauLevenshtein(cand, nf) <= 2) {
			return true
		}
	}
	return false
}

func checkPluginCompatibility(m manifest.Manifest) error {
	if m.Artifact != nil && len(m.Artifact.Arch) > 0 {
		hostArch := normalizeArch(runtime.GOARCH)
		matched := false
		for _, a := range m.Artifact.Arch {
			if normalizeArch(a) == hostArch {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%w: host arch %s not in %v", ErrCompatibilityMismatch, runtime.GOARCH, m.Artifact.Arch)
		}
	}
	if m.Compatibility != nil && strings.TrimSpace(m.Compatibility.Platform) != "" {
		req := strings.TrimSpace(m.Compatibility.Platform)
		if !satisfiesPlatformConstraint(CurrentPlatformVer, req) {
			return fmt.Errorf("%w: platform %s does not satisfy %q", ErrCompatibilityMismatch, CurrentPlatformVer, req)
		}
	}
	return nil
}

func normalizeArch(a string) string {
	switch strings.ToLower(strings.TrimSpace(a)) {
	case "amd64", "x86_64", "x64":
		return "amd64"
	case "arm64", "aarch64":
		return "arm64"
	default:
		return strings.ToLower(strings.TrimSpace(a))
	}
}

func satisfiesPlatformConstraint(current, constraint string) bool {
	parts := strings.Split(constraint, ",")
	for _, raw := range parts {
		c := strings.TrimSpace(raw)
		if c == "" || c == "*" {
			continue
		}
		switch {
		case strings.HasPrefix(c, ">="):
			if manifest.CompareSemVer(current, strings.TrimSpace(c[2:])) < 0 {
				return false
			}
		case strings.HasPrefix(c, "<="):
			if manifest.CompareSemVer(current, strings.TrimSpace(c[2:])) > 0 {
				return false
			}
		case strings.HasPrefix(c, ">"):
			if manifest.CompareSemVer(current, strings.TrimSpace(c[1:])) <= 0 {
				return false
			}
		case strings.HasPrefix(c, "<"):
			if manifest.CompareSemVer(current, strings.TrimSpace(c[1:])) >= 0 {
				return false
			}
		case strings.HasPrefix(c, "="):
			if manifest.CompareSemVer(current, strings.TrimSpace(c[1:])) != 0 {
				return false
			}
		default:
			// Exact semver or major.minor prefix check.
			if strings.Count(c, ".") == 2 {
				if manifest.CompareSemVer(current, c) != 0 {
					return false
				}
			} else if _, err := strconv.Atoi(strings.Split(c, ".")[0]); err == nil {
				if !strings.HasPrefix(current, c) {
					return false
				}
			}
		}
	}
	return true
}

func buildPermissionSummaryFromReport(m *manifest.Manifest, rep VerificationReport) (*manifest.PermissionSummary, error) {
	if m == nil {
		return nil, manifest.ErrNilManifest
	}
	toolInputs := make([]manifest.ToolSummaryInput, 0, len(rep.ToolResults))
	for _, tr := range rep.ToolResults {
		toolInputs = append(toolInputs, manifest.ToolSummaryInput{
			BlockID:       tr.ToolName,
			Name:          tr.ToolName,
			EffectiveRisk: tr.EffectiveRisk,
			AlwaysApprove: tr.AlwaysApprove,
		})
	}
	return manifest.BuildPermissionSummary(m, toolInputs)
}

func toolDefinitionsEqual(oldM, newM manifest.Manifest) bool {
	if len(oldM.Skills) != len(newM.Skills) || len(oldM.Policies) != len(newM.Policies) {
		return false
	}
	oldTools := make(map[string]manifest.BlockSpec)
	for _, b := range oldM.Blocks {
		if b.Kind == manifest.BlockKindTool {
			oldTools[b.ID] = b
		}
	}
	newTools := make(map[string]manifest.BlockSpec)
	for _, b := range newM.Blocks {
		if b.Kind == manifest.BlockKindTool {
			newTools[b.ID] = b
		}
	}
	if len(oldTools) != len(newTools) {
		return false
	}
	for id, ob := range oldTools {
		nb, ok := newTools[id]
		if !ok {
			return false
		}
		if ob.Description != nb.Description || ob.Name != nb.Name || ob.RiskTier != nb.RiskTier ||
			ob.IdempotencyKey != nb.IdempotencyKey || ob.DryRun != nb.DryRun || ob.Compensation != nb.Compensation ||
			ob.ActionKind != nb.ActionKind {
			return false
		}
		h1, _, _ := canonicaljson.HashV1(ob.InputSchema)
		h2, _, _ := canonicaljson.HashV1(nb.InputSchema)
		if h1 != h2 {
			return false
		}
	}
	return true
}

func comparePluginStructure(oldM, newM manifest.Manifest) (bool, []string) {
	var reasons []string
	if oldM.Runtime != newM.Runtime {
		reasons = append(reasons, fmt.Sprintf("runtime changed from %s to %s", oldM.Runtime, newM.Runtime))
	}
	oldOpName, oldOpReg := operatorTuple(oldM.Operator)
	newOpName, newOpReg := operatorTuple(newM.Operator)
	if oldOpName != newOpName || oldOpReg != newOpReg {
		reasons = append(reasons, "external operator changed")
	}
	oldBlocks := make(map[string]manifest.BlockSpec, len(oldM.Blocks))
	for _, b := range oldM.Blocks {
		oldBlocks[b.ID] = b
	}
	if len(oldM.Blocks) != len(newM.Blocks) {
		reasons = append(reasons, "block list changed")
	}
	for _, nb := range newM.Blocks {
		ob, ok := oldBlocks[nb.ID]
		if !ok {
			reasons = append(reasons, fmt.Sprintf("block %q added", nb.ID))
			continue
		}
		if ob.Kind != nb.Kind {
			reasons = append(reasons, fmt.Sprintf("block %q kind changed from %s to %s", nb.ID, ob.Kind, nb.Kind))
		}
		if ob.Slot != nb.Slot {
			reasons = append(reasons, fmt.Sprintf("block %q slot changed from %s to %s", nb.ID, ob.Slot, nb.Slot))
		}
		if ob.Kind == manifest.BlockKindChannel && strings.EqualFold(ob.Relay, "end_to_end") && !strings.EqualFold(nb.Relay, "end_to_end") {
			reasons = append(reasons, fmt.Sprintf("channel block %q relay weakened from end_to_end to %q", nb.ID, nb.Relay))
		}
	}
	return len(reasons) > 0, reasons
}

func operatorTuple(op *manifest.OperatorSpec) (string, string) {
	if op == nil {
		return "", ""
	}
	return strings.TrimSpace(op.Name), strings.TrimSpace(op.Region)
}

func permissionStillPresent(m manifest.Manifest, permID string) bool {
	if strings.HasPrefix(permID, "network:") {
		target := strings.ToLower(strings.TrimPrefix(permID, "network:"))
		for _, d := range m.Permissions.NetworkDestinations {
			if strings.ToLower(d) == target {
				return true
			}
		}
		for _, nr := range m.Permissions.NetworkRules {
			if strings.ToLower(nr.Host) == target {
				return true
			}
		}
		return false
	}
	secTarget := strings.TrimPrefix(permID, "secret:")
	for _, sec := range m.Permissions.Secrets {
		if sec == secTarget || sec == permID {
			return true
		}
	}
	for _, sr := range m.Permissions.SecretRules {
		if sr.ID == secTarget || sr.ID == permID {
			return true
		}
	}
	return false
}

func matchesSearchQuery(p *CatalogPlugin, needle string) bool {
	fields := []string{
		p.Manifest.ID,
		p.Manifest.Name,
		p.DisplayName(),
		p.Manifest.Summary,
		p.Manifest.Description,
		p.FlowSummary,
	}
	fields = append(fields, p.Manifest.Categories...)
	fields = append(fields, p.Manifest.Keywords...)
	for _, f := range fields {
		if strings.Contains(strings.ToLower(f), needle) {
			return true
		}
	}
	return false
}

func deduplicateReviewsByAccount(reviews []PluginReview) []PluginReview {
	latestByAccount := make(map[string]PluginReview)
	var anon []PluginReview
	for _, r := range reviews {
		if r.AccountID == "" {
			anon = append(anon, r)
			continue
		}
		prev, ok := latestByAccount[r.AccountID]
		if !ok || reviewEffectiveTime(r).After(reviewEffectiveTime(prev)) {
			latestByAccount[r.AccountID] = r
		}
	}
	out := make([]PluginReview, 0, len(latestByAccount)+len(anon))
	for _, r := range latestByAccount {
		out = append(out, r)
	}
	out = append(out, anon...)
	return out
}

func exactDeduplicatedAverage(reviews []PluginReview) float64 {
	deduped := deduplicateReviewsByAccount(reviews)
	if len(deduped) == 0 {
		return 0
	}
	sum := 0
	for _, r := range deduped {
		sum += r.Score
	}
	return float64(sum) / float64(len(deduped))
}

func reviewEffectiveTime(r PluginReview) time.Time {
	if r.UpdatedAt != nil && !r.UpdatedAt.IsZero() {
		return *r.UpdatedAt
	}
	return r.CreatedAt
}

func toPublicReviewDTO(r PluginReview, versionRevoked bool) PublicReviewDTO {
	var upd *time.Time
	if r.UpdatedAt != nil {
		t := *r.UpdatedAt
		upd = &t
	}
	return PublicReviewDTO{
		Author:         r.Author,
		Score:          r.Score,
		Review:         r.Review,
		Version:        r.Version,
		CreatedAt:      r.CreatedAt,
		UpdatedAt:      upd,
		VersionRevoked: versionRevoked,
		PublisherReply: r.PublisherReply,
		HelpfulCount:   r.HelpfulCount,
	}
}

func isConsentActive(c *PluginConsent) bool {
	if c == nil {
		return false
	}
	return c.Status == "" || c.Status == ConsentStatusActive
}

func hasReject(findings []VerificationFinding) bool {
	for _, f := range findings {
		if f.Severity == "reject" {
			return true
		}
	}
	return false
}

func extractSlug(pluginID string) string {
	if idx := strings.LastIndexByte(pluginID, '/'); idx >= 0 {
		return pluginID[idx+1:]
	}
	return pluginID
}

// foldConfusables applies Unicode NFKC + Latin/Cyrillic/digit homoglyph folding for OD-153.
func foldConfusables(s string) string {
	nfkc := strings.ToLower(norm.NFKC.String(strings.TrimSpace(s)))
	var b strings.Builder
	b.Grow(len(nfkc))
	for _, r := range nfkc {
		switch r {
		case '0', 'о', 'ο': // digit zero, Cyrillic o, Greek omicron
			b.WriteByte('o')
		case '1', 'і', 'ı', '|': // digit one, Cyrillic i, dotless i
			b.WriteByte('l')
		case '3':
			b.WriteByte('e')
		case '5':
			b.WriteByte('s')
		case 'а': // Cyrillic a
			b.WriteByte('a')
		case 'е': // Cyrillic e
			b.WriteByte('e')
		case 'р': // Cyrillic er
			b.WriteByte('p')
		case 'с': // Cyrillic es
			b.WriteByte('c')
		case 'х': // Cyrillic ha
			b.WriteByte('x')
		case '-', '_', '.', ' ':
			// collapse separators to detect delimiter-insertion squatting
		default:
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

func damerauLevenshtein(a, b string) int {
	ra := []rune(a)
	rb := []rune(b)
	la, lb := len(ra), len(rb)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	d := make([][]int, la+1)
	for i := range d {
		d[i] = make([]int, lb+1)
		d[i][0] = i
	}
	for j := 0; j <= lb; j++ {
		d[0][j] = j
	}
	for i := 1; i <= la; i++ {
		for j := 1; j <= lb; j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			m := min(d[i-1][j]+1, min(d[i][j-1]+1, d[i-1][j-1]+cost))
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				if trans := d[i-2][j-2] + cost; trans < m {
					m = trans
				}
			}
			d[i][j] = m
		}
	}
	return d[la][lb]
}

func normalizeDigest(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	if d == "" {
		return ""
	}
	if !strings.HasPrefix(d, "sha256:") && len(d) == 64 {
		return "sha256:" + d
	}
	return d
}

func consentKey(wsID, agentID string) string {
	return wsID + ":" + agentID
}

func qualifiedKey(market, pluginID string) string {
	if market == "" {
		market = OfficialMarketName
	}
	return market + "\x00" + pluginID
}

func qualifiedVerKey(market, pluginID, version string) string {
	if market == "" {
		market = OfficialMarketName
	}
	return market + "\x00" + pluginID + "\x00" + version
}

func maxDataClassRank(dcs []manifest.DataClass) int {
	m := 0
	for _, dc := range dcs {
		r := 0
		switch dc {
		case manifest.DataClassC0:
			r = 0
		case manifest.DataClassC1:
			r = 1
		case manifest.DataClassC2:
			r = 2
		case manifest.DataClassC3:
			r = 3
		case manifest.DataClassC4:
			r = 4
		}
		if r > m {
			m = r
		}
	}
	return m
}

func riskTierRank(rt manifest.RiskTier) int {
	switch rt {
	case manifest.RiskTierRead:
		return 1
	case manifest.RiskTierReversibleWrite:
		return 2
	case manifest.RiskTierIrreversibleWrite:
		return 3
	default:
		return 0
	}
}

func autonomyRank(a manifest.AutonomyLevel) int {
	switch a {
	case manifest.AutonomyL0:
		return 0
	case manifest.AutonomyL1:
		return 1
	case manifest.AutonomyL2:
		return 2
	case manifest.AutonomyL3:
		return 3
	default:
		return 0
	}
}

func stringSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		m[s] = true
	}
	return m
}

func stringSetLower(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		m[strings.ToLower(strings.TrimSpace(s))] = true
	}
	return m
}

func cloneStringSliceMap(in map[string][]string) map[string][]string {
	if in == nil {
		return nil
	}
	out := make(map[string][]string, len(in))
	for k, v := range in {
		out[k] = append([]string(nil), v...)
	}
	return out
}

func cloneConsent(c *PluginConsent) *PluginConsent {
	if c == nil {
		return nil
	}
	cp := *c
	cp.GrantedScopes = append([]string(nil), c.GrantedScopes...)
	cp.GrantedOptionalPerms = append([]string(nil), c.GrantedOptionalPerms...)
	cp.GrantedConnectionScopes = cloneStringSliceMap(c.GrantedConnectionScopes)
	if c.RevokedAt != nil {
		t := *c.RevokedAt
		cp.RevokedAt = &t
	}
	return &cp
}

func cloneVerificationReport(rep VerificationReport) VerificationReport {
	cp := rep
	if rep.Stages != nil {
		cp.Stages = make([]VerificationStage, len(rep.Stages))
		for i, st := range rep.Stages {
			stCopy := st
			stCopy.Findings = append([]VerificationFinding(nil), st.Findings...)
			cp.Stages[i] = stCopy
		}
	}
	cp.Checks = append([]VerificationCheckItem(nil), rep.Checks...)
	if rep.ToolResults != nil {
		cp.ToolResults = make([]ToolVerificationOutcome, len(rep.ToolResults))
		for i, tr := range rep.ToolResults {
			trCopy := tr
			trCopy.EffectiveServiceDomains = append([]string(nil), tr.EffectiveServiceDomains...)
			cp.ToolResults[i] = trCopy
		}
	}
	if rep.ObservedBehavior != nil {
		ob := *rep.ObservedBehavior
		ob.DeclaredDestinations = append([]string(nil), ob.DeclaredDestinations...)
		ob.ObservedDestinations = append([]string(nil), ob.ObservedDestinations...)
		ob.ObservedFiles = append([]string(nil), ob.ObservedFiles...)
		ob.ObservedProcesses = append([]string(nil), ob.ObservedProcesses...)
		cp.ObservedBehavior = &ob
	}
	if rep.ProvenanceInfo != nil {
		pr := *rep.ProvenanceInfo
		cp.ProvenanceInfo = &pr
	}
	if rep.DependencySummary != nil {
		dep := *rep.DependencySummary
		cp.DependencySummary = &dep
	}
	if rep.UncheckedItems != nil {
		cp.UncheckedItems = make([]string, len(rep.UncheckedItems))
		copy(cp.UncheckedItems, rep.UncheckedItems)
	} else {
		cp.UncheckedItems = []string{}
	}
	cp.Rescans = append([]RescanRecord(nil), rep.Rescans...)
	return cp
}

func clonePlugin(p *CatalogPlugin) *CatalogPlugin {
	if p == nil {
		return nil
	}
	cp := *p
	cp.Manifest.Blocks = append([]manifest.BlockSpec(nil), p.Manifest.Blocks...)
	cp.Manifest.Categories = append([]string(nil), p.Manifest.Categories...)
	cp.Manifest.Keywords = append([]string(nil), p.Manifest.Keywords...)
	cp.Manifest.Examples = append([]manifest.ExampleSpec(nil), p.Manifest.Examples...)
	cp.Manifest.Content = append([]manifest.ContentFileSpec(nil), p.Manifest.Content...)
	cp.Manifest.Dependencies = append([]manifest.DependencySpec(nil), p.Manifest.Dependencies...)
	if p.Manifest.Connections != nil {
		cp.Manifest.Connections = make([]manifest.ConnectionSpec, len(p.Manifest.Connections))
		for i, c := range p.Manifest.Connections {
			cCopy := c
			cCopy.Domains = append([]string(nil), c.Domains...)
			cCopy.Scopes = append([]manifest.ConnectionScopeSpec(nil), c.Scopes...)
			cCopy.UserInputSteps = append([]string(nil), c.UserInputSteps...)
			cp.Manifest.Connections[i] = cCopy
		}
	}
	cp.Manifest.Permissions.NetworkDestinations = append([]string(nil), p.Manifest.Permissions.NetworkDestinations...)
	cp.Manifest.Permissions.NetworkRules = append([]manifest.NetworkPermission(nil), p.Manifest.Permissions.NetworkRules...)
	cp.Manifest.Permissions.DataClasses = append([]manifest.DataClass(nil), p.Manifest.Permissions.DataClasses...)
	cp.Manifest.Permissions.Secrets = append([]string(nil), p.Manifest.Permissions.Secrets...)
	cp.Manifest.Permissions.SecretRules = append([]manifest.SecretPermission(nil), p.Manifest.Permissions.SecretRules...)
	cp.Manifest.Permissions.OptionalIDs = append([]string(nil), p.Manifest.Permissions.OptionalIDs...)
	if p.PermissionSummary != nil {
		ps := *p.PermissionSummary
		ps.Items = append([]manifest.PermissionSummaryItem(nil), p.PermissionSummary.Items...)
		cp.PermissionSummary = &ps
	}
	cp.VerificationReport = cloneVerificationReport(p.VerificationReport)
	cp.Reviews = append([]PluginReview(nil), p.Reviews...)
	return &cp
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
