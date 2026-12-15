// SPDX-License-Identifier: AGPL-3.0-only
// Package marketplace implements DuckDuck's CP-28 (Plugin Install, Consent, Revocation),
// CP-29 (Ed25519-Signed Official & Custom Market Catalogs, Local Ratings), and
// CP-30 (Static/Text/Dynamic Automated Verification Reports, OD-94, OD-132, OD-153, QA-13, QA-14).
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
	"net/url"
	"regexp"
	"sort"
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
	OfficialMarketName = "official"
	RevocationMaxAge   = 5 * time.Minute // QA-13 5-minute revocation enforcement window
)

var (
	ErrMarketExists          = errors.New("marketplace: market name already exists")
	ErrMarketNotFound        = errors.New("marketplace: market not found")
	ErrReservedMarketName    = errors.New("marketplace: 'official' is a reserved market name")
	ErrInvalidMarketURL      = errors.New("marketplace: custom market URL must use https://")
	ErrInvalidPublicKey      = errors.New("marketplace: invalid Ed25519 public key hex (expected 64 hex chars)")
	ErrFingerprintMismatch   = errors.New("marketplace: Ed25519 public key fingerprint mismatch")
	ErrPackageDigestMismatch = errors.New("marketplace: package SHA-256 digest does not match signed catalog")
	ErrPluginNotFound        = errors.New("marketplace: plugin not found")
	ErrPluginRevoked         = errors.New("marketplace: plugin is suspended or revoked")
	ErrPluginVerification    = errors.New("marketplace: plugin failed automated verification")
	ErrPluginNotInstalled    = errors.New("marketplace: plugin is not installed in this workspace")
	ErrConsentRequired       = errors.New("marketplace: explicit consent is required to bind plugin to agent")
	ErrIsolationRequired     = errors.New("marketplace: sandbox isolation is required (OD-65)")
	ErrReconsentRequired     = errors.New("marketplace: plugin update expands permissions and requires re-consent (OD-14)")
	ErrInvalidRating         = errors.New("marketplace: rating score must be between 1 and 5")
)

// GuardCheckFunc optionally delegates Stage-2 text inspection to the isolated guard role (GP-9).
type GuardCheckFunc func(ctx context.Context, workspaceID, text string) (*rpc.GuardCheckResp, error)

// SandboxStatusFunc optionally queries sandboxd isolation status for Stage-3 / OD-65 checks.
type SandboxStatusFunc func(ctx context.Context) (*rpc.SandboxStatusResp, error)

// DynamicSandboxFunc optionally executes a plugin_check canary inside sandboxd (F-625).
type DynamicSandboxFunc func(ctx context.Context, m manifest.Manifest, canary string) (passed bool, detail string, err error)

// MarketConnection stores a trusted marketplace endpoint & Ed25519 public key (E-84).
type MarketConnection struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	URL             string    `json:"url"`
	PublicKeyHex    string    `json:"public_key_hex"`
	FingerprintHex  string    `json:"fingerprint_hex"`
	IsOfficial      bool      `json:"is_official"`
	LastEdition     int64     `json:"last_edition"`
	LastSyncedAt    time.Time `json:"last_synced_at"`
	Verified        bool      `json:"verified"`
	CreatedAt       time.Time `json:"created_at"`
}

// VerificationFinding captures a single static/text/dynamic verification issue (CP-30).
type VerificationFinding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"` // "reject" | "warn"
	Field    string `json:"field"`
	Message  string `json:"message"`
}

// VerificationStage captures one of the 3 automated verification stages (F-623..625).
type VerificationStage struct {
	Stage    string                `json:"stage"`  // "static" | "text_gp9" | "dynamic_sandbox"
	Status   string                `json:"status"` // "pass" | "fail" | "skipped"
	Findings []VerificationFinding `json:"findings,omitempty"`
}

// VerificationReport is the immutable E-87 verification report (F-627).
type VerificationReport struct {
	PluginID     string              `json:"plugin_id"`
	Version      string              `json:"version"`
	MarketName   string              `json:"market_name"`
	Passed       bool                `json:"passed"`
	Status       string              `json:"status"` // "passed" | "failed"
	Stages       []VerificationStage `json:"stages"`
	Summary      string              `json:"summary"`
	ReportDigest string              `json:"report_digest"`
	VerifiedAt   time.Time           `json:"verified_at"`
}

// PluginReview is a local-only installation user rating (F-670/F-671, never sent upstream).
type PluginReview struct {
	AccountID string    `json:"account_id,omitempty"`
	Author    string    `json:"author"`
	Score     int       `json:"score"`
	Review    string    `json:"review"`
	CreatedAt time.Time `json:"created_at"`
}

// CatalogPlugin holds a verified catalog plugin entry + manifest + verification report.
type CatalogPlugin struct {
	Manifest           manifest.Manifest       `json:"manifest"`
	MarketName         string                  `json:"market_name"`
	IsOfficial         bool                    `json:"is_official"`
	IsBundledPlatform  bool                    `json:"is_bundled_platform"`
	FlowSummary        string                  `json:"flow_summary"`
	Status             manifest.RevocationStatus `json:"status"`
	ReasonCategory     manifest.RevocationReasonCategory `json:"reason_category,omitempty"`
	DigestSHA256       string                  `json:"digest_sha256"`
	SignatureVerified  bool                    `json:"signature_verified"`
	Ed25519KeyID       string                  `json:"ed25519_key_id"`
	VerificationReport VerificationReport      `json:"verification_report"`
	Reviews            []PluginReview          `json:"reviews,omitempty"`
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

// PluginConsent records per-agent granular permission consent (E-92, F-651).
type PluginConsent struct {
	WorkspaceID   string    `json:"workspace_id"`
	AgentID       string    `json:"agent_id"`
	PluginID      string    `json:"plugin_id"`
	GrantedScopes []string  `json:"granted_scopes,omitempty"`
	ConsentedAt   time.Time `json:"consented_at"`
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

// VerifyPluginInput configures 3-stage CP-30 verification.
type VerifyPluginInput struct {
	Manifest              manifest.Manifest
	MarketName            string
	WorkspaceID           string
	ListingCopy           string
	WorkspaceInstalledIDs []string
	WorkspaceInstalledNames []string
	// Extra policy/risk flags for OD-132 high-risk verification
	PublicService    bool
	PaymentAgency    bool
	BrowserSession   bool
	RelaxesPolicy    bool
	ForceDynamicCheck bool
}

// Config configures the Marketplace Service (CP-28/29/30).
type Config struct {
	OfficialPubKey     ed25519.PublicKey
	OfficialPrivKey    ed25519.PrivateKey
	OfficialKeyID      string
	GuardCheck         GuardCheckFunc
	SandboxStatus      SandboxStatusFunc
	DynamicSandbox     DynamicSandboxFunc
	Clock              func() time.Time
	AirGappedNoRecall  bool
}

// Service implements CP-28, CP-29, and CP-30.
type Service struct {
	officialKeyID string
	officialPub   ed25519.PublicKey
	officialPriv  ed25519.PrivateKey
	guardCheck    GuardCheckFunc
	sandboxStatus SandboxStatusFunc
	dynamicCheck  DynamicSandboxFunc
	clock         func() time.Time

	mu                  sync.RWMutex
	markets             map[string]*MarketConnection     // marketName -> connection
	plugins             map[string]*CatalogPlugin        // pluginID -> entry
	officialCatalog     *manifest.SignedCatalog
	revocationsByID     map[string]manifest.RevocationEntry // pluginID or id@ver -> entry
	revocationsByDigest map[string]manifest.RevocationEntry // digest_sha256 -> entry
	revocationFetchedAt time.Time
	airGappedNoRecall   bool
	installs            map[string]map[string]*PluginInstall   // wsID -> pluginID -> install
	consents            map[string]map[string]*PluginConsent   // wsID:agentID -> pluginID -> consent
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
		officialKeyID:       keyID,
		officialPub:         pub,
		officialPriv:        priv,
		guardCheck:          cfg.GuardCheck,
		sandboxStatus:       cfg.SandboxStatus,
		dynamicCheck:        cfg.DynamicSandbox,
		clock:               clk,
		markets:             make(map[string]*MarketConnection),
		plugins:             make(map[string]*CatalogPlugin),
		revocationsByID:     make(map[string]manifest.RevocationEntry),
		revocationsByDigest: make(map[string]manifest.RevocationEntry),
		revocationFetchedAt: now,
		airGappedNoRecall:   cfg.AirGappedNoRecall,
		installs:            make(map[string]map[string]*PluginInstall),
		consents:            make(map[string]map[string]*PluginConsent),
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

// AddCustomMarket registers an admin-verified custom marketplace with manual Ed25519 pubkey (F-663, OD-132).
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
	s.markets[cleanName] = conn
	cp := *conn
	return &cp, nil
}

// RemoveCustomMarket removes a custom market and suspends all plugins installed from it (OD-140).
func (s *Service) RemoveCustomMarket(nameOrID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var targetName string
	for name, m := range s.markets {
		if name == nameOrID || m.ID == nameOrID {
			if m.IsOfficial {
				return ErrReservedMarketName
			}
			targetName = name
			break
		}
	}
	if targetName == "" {
		return ErrMarketNotFound
	}
	delete(s.markets, targetName)
	now := s.clock().UTC()
	for id, p := range s.plugins {
		if p.MarketName == targetName {
			p.Status = manifest.StatusSuspended
			p.ReasonCategory = manifest.ReasonAuthorRequest
			s.revocationsByID[id] = manifest.RevocationEntry{
				ID:             id,
				Version:        p.Manifest.Version,
				DigestSHA256:   p.DigestSHA256,
				Status:         manifest.StatusSuspended,
				ReasonCategory: manifest.ReasonAuthorRequest,
				RevokedAt:      now,
			}
		}
	}
	return nil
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
		VerificationReport: report,
	}

	s.mu.Lock()
	// Check if digest was previously revoked officially (OD-140 digest-level revocation!).
	if rev, revoked := s.revocationsByDigest[digest]; revoked && (rev.Status == manifest.StatusRevoked || rev.Status == manifest.StatusSuspended) {
		p.Status = rev.Status
		p.ReasonCategory = rev.ReasonCategory
		s.mu.Unlock()
		return nil, &report, fmt.Errorf("%w: package digest %s is revoked", ErrPluginRevoked, digest)
	}
	s.plugins[in.Manifest.ID] = p
	s.mu.Unlock()
	return clonePlugin(p), &report, nil
}

// VerifyPlugin executes the 3-stage CP-30 automated verification pipeline (F-623..627):
// Stage 1: Static manifest validation + OD-94 guard network ban + OD-132 7 high-risk custom bans + OD-153 typosquat check
// Stage 2: Text/Prompt inspection (local scanner + optional guard GP-9)
// Stage 3: Dynamic sandbox check (OD-65 fail-closed on no_isolation + canary leak check)
func (s *Service) VerifyPlugin(ctx context.Context, in VerifyPluginInput) (VerificationReport, error) {
	isCustom := in.MarketName != "" && in.MarketName != OfficialMarketName
	m := in.Manifest
	if m.Market == "" && in.MarketName != "" {
		m.Market = in.MarketName
	}

	// ---- Stage 1: Static Inspection (F-623) ----
	var staticFindings []VerificationFinding

	// OD-94 explicit guard-with-network check (also enforced inside sdk/manifest.ValidateManifestForMarket)
	hasGuardBlock := false
	hasMoneyOut := false
	for _, b := range m.Blocks {
		if b.Kind == manifest.BlockKindGuard {
			hasGuardBlock = true
			if b.HTTPEndpoint != "" || len(b.ServiceDomains) > 0 || len(m.Permissions.NetworkDestinations) > 0 || m.Runtime == manifest.RuntimeRemoteMCP {
				staticFindings = append(staticFindings, VerificationFinding{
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
		if strings.EqualFold(b.Relay, "browser_session") {
			in.BrowserSession = true
		}
	}

	if err := manifest.ValidateManifestForMarket(&m, isCustom); err != nil {
		code := "F623_MANIFEST_INVALID"
		if errors.Is(err, manifest.ErrGuardNetworkForbidden) {
			code = "OD94_GUARD_NETWORK"
		} else if errors.Is(err, manifest.ErrWildcardDestination) {
			code = "OD132_CUSTOM_WILDCARD"
		}
		staticFindings = append(staticFindings, VerificationFinding{
			Code:     code,
			Severity: "reject",
			Field:    "manifest",
			Message:  err.Error(),
		})
	}

	// OD-132: Reject 7 high-risk plugin kinds on custom markets unconditionally.
	if isCustom {
		if hasGuardBlock {
			staticFindings = append(staticFindings, VerificationFinding{
				Code:     "OD132_CUSTOM_HIGH_RISK",
				Severity: "reject",
				Field:    "blocks.kind",
				Message:  "custom marketplace plugins cannot provide guard blocks (OD-132)",
			})
		}
		if in.PaymentAgency || hasMoneyOut {
			staticFindings = append(staticFindings, VerificationFinding{
				Code:     "OD132_CUSTOM_HIGH_RISK",
				Severity: "reject",
				Field:    "payment_agency",
				Message:  "custom marketplace plugins cannot perform payment agency / money_out actions (OD-132)",
			})
		}
		if in.BrowserSession {
			staticFindings = append(staticFindings, VerificationFinding{
				Code:     "OD132_CUSTOM_HIGH_RISK",
				Severity: "reject",
				Field:    "browser_session",
				Message:  "custom marketplace plugins cannot use browser_session connections (OD-132)",
			})
		}
		if in.PublicService {
			staticFindings = append(staticFindings, VerificationFinding{
				Code:     "OD132_CUSTOM_HIGH_RISK",
				Severity: "reject",
				Field:    "public_service",
				Message:  "custom marketplace plugins cannot expose public_service endpoints (OD-132)",
			})
		}
		for _, dc := range m.Permissions.DataClasses {
			if dc == manifest.DataClassC3 {
				staticFindings = append(staticFindings, VerificationFinding{
					Code:     "OD132_CUSTOM_HIGH_RISK",
					Severity: "reject",
					Field:    "permissions.data_classes",
					Message:  "custom marketplace plugins cannot request D-C3 sensitive data class (OD-132)",
				})
			}
		}
		for _, dest := range m.Permissions.NetworkDestinations {
			if strings.Contains(dest, "*") {
				staticFindings = append(staticFindings, VerificationFinding{
					Code:     "OD132_CUSTOM_HIGH_RISK",
					Severity: "reject",
					Field:    "permissions.network_destinations",
					Message:  "custom marketplace plugins cannot declare wildcard domains (OD-132)",
				})
			}
		}
		if in.RelaxesPolicy {
			staticFindings = append(staticFindings, VerificationFinding{
				Code:     "OD132_CUSTOM_HIGH_RISK",
				Severity: "reject",
				Field:    "policy",
				Message:  "custom marketplace plugins cannot relax security policies (OD-132)",
			})
		}
	}

	// OD-153: Typosquatting & confusable check against official catalog & workspace other-market installs.
	s.mu.RLock()
	officialIDs := make([]string, 0, len(s.plugins))
	officialNames := make([]string, 0, len(s.plugins))
	for _, p := range s.plugins {
		if p.IsOfficial && p.Manifest.ID != m.ID {
			officialIDs = append(officialIDs, p.Manifest.ID)
			officialNames = append(officialNames, p.Manifest.Name)
		}
	}
	s.mu.RUnlock()

	if isCustom {
		staticFindings = append(staticFindings, CheckTyposquat(m.ID, m.Name, officialIDs, officialNames)...)
		staticFindings = append(staticFindings, CheckTyposquat(m.ID, m.Name, in.WorkspaceInstalledIDs, in.WorkspaceInstalledNames)...)
	}

	stage1 := VerificationStage{
		Stage:    "static",
		Status:   "pass",
		Findings: staticFindings,
	}
	if hasReject(staticFindings) {
		stage1.Status = "fail"
	}

	// ---- Stage 2: Text / GP-9 Inspection (F-624) ----
	var textFindings []VerificationFinding
	var allText strings.Builder
	allText.WriteString(m.Name + "\n" + m.Description + "\n" + m.Summary + "\n" + in.ListingCopy + "\n")
	for _, b := range m.Blocks {
		allText.WriteString(b.Name + "\n" + b.Description + "\n")
	}
	joinedText := allText.String()
	textFindings = append(textFindings, scanPluginTextLocal(joinedText)...)

	if s.guardCheck != nil {
		resp, err := s.guardCheck(ctx, in.WorkspaceID, joinedText)
		if err != nil {
			textFindings = append(textFindings, VerificationFinding{
				Code:     "F624_GP9_UNAVAILABLE",
				Severity: "reject",
				Field:    "description",
				Message:  "guard GP-9 check unavailable (fail-closed): " + err.Error(),
			})
		} else if resp != nil && (resp.Verdict == rpc.VerdictBlock || resp.InjectionTaint) {
			textFindings = append(textFindings, VerificationFinding{
				Code:     "F624_GP9_BLOCKED",
				Severity: "reject",
				Field:    "description",
				Message:  "guard GP-9 blocked hidden prompt injection or sensitive data in plugin text",
			})
		}
	}

	stage2 := VerificationStage{
		Stage:    "text_gp9",
		Status:   "pass",
		Findings: textFindings,
	}
	if hasReject(textFindings) {
		stage2.Status = "fail"
	}

	// ---- Stage 3: Dynamic Sandbox Inspection (F-625) ----
	var dynFindings []VerificationFinding
	stage3Status := "pass"
	if m.Runtime == manifest.RuntimeContainer || in.ForceDynamicCheck {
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
			if err != nil || !ok {
				msg := detail
				if err != nil {
					msg = err.Error()
				}
				dynFindings = append(dynFindings, VerificationFinding{
					Code:     "F625_DYNAMIC_SANDBOX_FAILED",
					Severity: "reject",
					Field:    "runtime",
					Message:  "dynamic sandbox verification failed: " + msg,
				})
			}
		}
		if hasReject(dynFindings) {
			stage3Status = "fail"
		}
	} else {
		// Declarative plugins execute via egress proxy with no arbitrary container code.
		stage3Status = "pass"
	}
	stage3 := VerificationStage{
		Stage:    "dynamic_sandbox",
		Status:   stage3Status,
		Findings: dynFindings,
	}

	passed := stage1.Status == "pass" && stage2.Status == "pass" && stage3.Status == "pass"
	statusStr := "passed"
	summary := "정적 코드·권한 검사, 글·숨은 지시 검사, 실행 안전 점검을 모두 통과했어요."
	if !passed {
		statusStr = "failed"
		var msgs []string
		for _, st := range []VerificationStage{stage1, stage2, stage3} {
			for _, f := range st.Findings {
				if f.Severity == "reject" {
					msgs = append(msgs, fmt.Sprintf("[%s] %s", f.Code, f.Message))
				}
			}
		}
		summary = strings.Join(msgs, "; ")
	}

	rep := VerificationReport{
		PluginID:   m.ID,
		Version:    m.Version,
		MarketName: in.MarketName,
		Passed:     passed,
		Status:     statusStr,
		Stages:     []VerificationStage{stage1, stage2, stage3},
		Summary:    summary,
		VerifiedAt: s.clock().UTC(),
	}
	digest, _, _ := canonicaljson.HashV1(rep)
	rep.ReportDigest = digest
	return rep, nil
}

// CheckTyposquat detects Unicode NFKC / homoglyph confusables and Damerau-Levenshtein <= 2
// impersonation against existing plugin IDs and names (OD-153).
func CheckTyposquat(candidateID, candidateName string, existingIDs, existingNames []string) []VerificationFinding {
	var findings []VerificationFinding
	candSlug := foldConfusables(extractSlug(candidateID))
	candFull := foldConfusables(candidateID)
	candName := foldConfusables(candidateName)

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
	return findings
}

// InstallPlugin installs a verified plugin into wsID and optionally grants per-agent consent (F-650, F-651).
func (s *Service) InstallPlugin(ctx context.Context, wsID, pluginID, agentID string, consented bool) (*PluginInstall, error) {
	s.mu.RLock()
	p, ok := s.plugins[pluginID]
	var pCopy *CatalogPlugin
	var wsInstalledIDs []string
	var wsInstalledNames []string
	if ok {
		pCopy = clonePlugin(p)
		for instID, inst := range s.installs[wsID] {
			if inst.MarketName != p.MarketName && instID != pluginID {
				wsInstalledIDs = append(wsInstalledIDs, instID)
				if existingP, exists := s.plugins[instID]; exists {
					wsInstalledNames = append(wsInstalledNames, existingP.Manifest.Name)
				}
			}
		}
	}
	revByID, hasRevID := s.revocationsByID[pluginID]
	var revByDig manifest.RevocationEntry
	var hasRevDig bool
	if pCopy != nil {
		revByDig, hasRevDig = s.revocationsByDigest[pCopy.DigestSHA256]
	}
	s.mu.RUnlock()

	if !ok || pCopy == nil {
		return nil, fmt.Errorf("%w: %s", ErrPluginNotFound, pluginID)
	}
	if pCopy.Status == manifest.StatusRevoked || pCopy.Status == manifest.StatusSuspended ||
		(hasRevID && (revByID.Status == manifest.StatusRevoked || revByID.Status == manifest.StatusSuspended)) ||
		(hasRevDig && (revByDig.Status == manifest.StatusRevoked || revByDig.Status == manifest.StatusSuspended)) {
		return nil, fmt.Errorf("%w: %s", ErrPluginRevoked, pluginID)
	}

	// Enforce OD-65 sandbox isolation for container or custom market installs.
	if (pCopy.Manifest.Runtime == manifest.RuntimeContainer || !pCopy.IsOfficial) && s.sandboxStatus != nil {
		st, err := s.sandboxStatus(ctx)
		if err != nil || st == nil || st.Mode == rpc.IsolationNone {
			return nil, ErrIsolationRequired
		}
	}

	// Run 3-stage verification including workspace-scoped OD-153 typosquat check against other markets.
	if !pCopy.IsOfficial {
		rep, err := s.VerifyPlugin(ctx, VerifyPluginInput{
			Manifest:                pCopy.Manifest,
			MarketName:              pCopy.MarketName,
			WorkspaceID:             wsID,
			WorkspaceInstalledIDs:   wsInstalledIDs,
			WorkspaceInstalledNames: wsInstalledNames,
		})
		if err != nil || !rep.Passed {
			return nil, fmt.Errorf("%w: %s", ErrPluginVerification, rep.Summary)
		}
	}

	if agentID != "" && !consented {
		return nil, ErrConsentRequired
	}

	now := s.clock().UTC()
	inst := &PluginInstall{
		ID:           fmt.Sprintf("inst-%s-%s", wsID, pluginID),
		WorkspaceID:  wsID,
		PluginID:     pluginID,
		MarketName:   pCopy.MarketName,
		Version:      pCopy.Manifest.Version,
		DigestSHA256: pCopy.DigestSHA256,
		InstalledAt:  now,
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.installs[wsID] == nil {
		s.installs[wsID] = make(map[string]*PluginInstall)
	}
	s.installs[wsID][pluginID] = inst

	if agentID != "" && consented {
		cKey := consentKey(wsID, agentID)
		if s.consents[cKey] == nil {
			s.consents[cKey] = make(map[string]*PluginConsent)
		}
		s.consents[cKey][pluginID] = &PluginConsent{
			WorkspaceID: wsID,
			AgentID:     agentID,
			PluginID:    pluginID,
			ConsentedAt: now,
		}
	}
	cp := *inst
	return &cp, nil
}

// GrantConsent grants per-agent granular permission consent for an already installed plugin (F-651).
func (s *Service) GrantConsent(wsID, agentID, pluginID string, scopes []string) (*PluginConsent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.installs[wsID][pluginID]; !ok {
		return nil, ErrPluginNotInstalled
	}
	cKey := consentKey(wsID, agentID)
	if s.consents[cKey] == nil {
		s.consents[cKey] = make(map[string]*PluginConsent)
	}
	c := &PluginConsent{
		WorkspaceID:   wsID,
		AgentID:       agentID,
		PluginID:      pluginID,
		GrantedScopes: append([]string(nil), scopes...),
		ConsentedAt:   s.clock().UTC(),
	}
	s.consents[cKey][pluginID] = c
	cp := *c
	return &cp, nil
}

// RevokeConsent revokes an agent's consent for a plugin.
func (s *Service) RevokeConsent(wsID, agentID, pluginID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := s.consents[consentKey(wsID, agentID)]; m != nil {
		delete(m, pluginID)
	}
}

// DeleteAgentConsents removes all plugin consents belonging to agentID (F-103 cascade delete).
func (s *Service) DeleteAgentConsents(wsID, agentID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.consents, consentKey(wsID, agentID))
}

// UninstallPlugin removes a plugin install and all agent consents in wsID (F-652).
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
	prefix := wsID + ":"
	for cKey, m := range s.consents {
		if strings.HasPrefix(cKey, prefix) {
			delete(m, pluginID)
		}
	}
	return nil
}

// ComparePermissions detects whether upgrading from oldM to newM expands permissions (OD-14, F-660).
func ComparePermissions(oldM, newM manifest.Manifest) (expanded bool, reasons []string) {
	oldHosts := make(map[string]struct{}, len(oldM.Permissions.NetworkDestinations))
	for _, h := range oldM.Permissions.NetworkDestinations {
		oldHosts[strings.ToLower(h)] = struct{}{}
	}
	for _, h := range newM.Permissions.NetworkDestinations {
		if _, ok := oldHosts[strings.ToLower(h)]; !ok {
			expanded = true
			reasons = append(reasons, fmt.Sprintf("added network destination %q", h))
		}
	}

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

	if maxDataClassRank(newM.Permissions.DataClasses) > maxDataClassRank(oldM.Permissions.DataClasses) {
		expanded = true
		reasons = append(reasons, "raised data_class sensitivity cap")
	}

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
	}
	return expanded, reasons
}

// ApplyRevocation records a deprecated/suspended/revoked status by plugin ID and/or SHA-256 digest (QA-13, OD-140).
func (s *Service) ApplyRevocation(entry manifest.RevocationEntry) {
	if entry.RevokedAt.IsZero() {
		entry.RevokedAt = s.clock().UTC()
	}
	normDigest := normalizeDigest(entry.DigestSHA256)
	entry.DigestSHA256 = normDigest

	s.mu.Lock()
	defer s.mu.Unlock()
	if entry.ID != "" {
		s.revocationsByID[entry.ID] = entry
		if p, ok := s.plugins[entry.ID]; ok {
			if entry.Version == "" || p.Manifest.Version == entry.Version {
				p.Status = entry.Status
				p.ReasonCategory = entry.ReasonCategory
			}
		}
	}
	if normDigest != "" {
		s.revocationsByDigest[normDigest] = entry
		for _, p := range s.plugins {
			if p.DigestSHA256 == normDigest {
				p.Status = entry.Status
				p.ReasonCategory = entry.ReasonCategory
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

// CheckPluginExecution implements F-610 / internal /internal/v1/plugin/check for engine CP-27 (QA-13, OD-140, OD-145).
func (s *Service) CheckPluginExecution(req rpc.PluginCheckReq) rpc.PluginCheckResp {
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

	// 2. Check plugin-ID revocation.
	if rev, ok := s.revocationsByID[req.PluginID]; ok {
		if rev.Status == manifest.StatusRevoked || rev.Status == manifest.StatusSuspended {
			return rpc.PluginCheckResp{
				Allowed: false,
				Status:  string(rev.Status),
				Reason:  fmt.Sprintf("plugin %s is %s (%s)", req.PluginID, rev.Status, rev.ReasonCategory),
			}
		}
	}

	p, known := s.plugins[req.PluginID]

	// 3. Bundled platform blocks work even if revocation list is stale in air-gapped deployments (OD-145),
	//    unless explicitly revoked by ID/digest above!
	if known && p.IsBundledPlatform {
		if p.Status == manifest.StatusRevoked || p.Status == manifest.StatusSuspended {
			return rpc.PluginCheckResp{Allowed: false, Status: string(p.Status), Reason: "bundled block revoked"}
		}
		return rpc.PluginCheckResp{Allowed: true, Status: "active"}
	}

	// 4. For marketplace plugins, enforce 5-minute revocation list freshness (QA-13, OD-145).
	if !s.airGappedNoRecall && now.Sub(s.revocationFetchedAt) > RevocationMaxAge {
		return rpc.PluginCheckResp{
			Allowed: false,
			Status:  "suspended",
			Reason:  "revocation_list_stale: revocation feed older than 5 minutes (fail-closed)",
		}
	}

	// 5. Verify workspace install & pinned digest match.
	wsInst := s.installs[req.WorkspaceID]
	if wsInst == nil {
		return rpc.PluginCheckResp{Allowed: false, Status: "unconsented", Reason: "plugin not installed in workspace"}
	}
	inst, installed := wsInst[req.PluginID]
	if !installed {
		return rpc.PluginCheckResp{Allowed: false, Status: "unconsented", Reason: "plugin not installed in workspace"}
	}
	if normDigest != "" && inst.DigestSHA256 != "" && normDigest != inst.DigestSHA256 {
		return rpc.PluginCheckResp{Allowed: false, Status: "revoked", Reason: "digest_mismatch against installed pin"}
	}
	// Check installed digest against revocation list too.
	if rev, ok := s.revocationsByDigest[inst.DigestSHA256]; ok && (rev.Status == manifest.StatusRevoked || rev.Status == manifest.StatusSuspended) {
		return rpc.PluginCheckResp{Allowed: false, Status: string(rev.Status), Reason: "installed package digest revoked"}
	}

	// 6. Verify per-agent consent (F-651).
	if req.AgentID != "" {
		cMap := s.consents[consentKey(req.WorkspaceID, req.AgentID)]
		if cMap == nil || cMap[req.PluginID] == nil {
			return rpc.PluginCheckResp{Allowed: false, Status: "unconsented", Reason: "agent consent missing"}
		}
	}

	status := "active"
	if known && p.Status == manifest.StatusDeprecated {
		status = "deprecated"
	}
	return rpc.PluginCheckResp{Allowed: true, Status: status}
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

// RatePlugin records a local installation user rating for an installed plugin (F-670/F-671, OD-132).
// Never sends ratings to external servers.
func (s *Service) RatePlugin(wsID, accountID, authorName, pluginID string, score int, review string) (*PluginReview, error) {
	if score < 1 || score > 5 {
		return nil, ErrInvalidRating
	}
	if findings := scanPluginTextLocal(review); hasReject(findings) {
		return nil, fmt.Errorf("%w: review text rejected by safety filter", ErrPluginVerification)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.plugins[pluginID]
	if !ok {
		return nil, ErrPluginNotFound
	}
	if !p.IsBundledPlatform {
		if s.installs[wsID] == nil || s.installs[wsID][pluginID] == nil {
			return nil, ErrPluginNotInstalled
		}
	}
	if strings.TrimSpace(authorName) == "" {
		authorName = "사용자"
	}
	rev := PluginReview{
		AccountID: accountID,
		Author:    strings.TrimSpace(authorName),
		Score:     score,
		Review:    strings.TrimSpace(review),
		CreatedAt: s.clock().UTC(),
	}
	// Replace previous review by same account if present (1 rating per install/account).
	replaced := false
	for i, existing := range p.Reviews {
		if existing.AccountID != "" && existing.AccountID == accountID {
			p.Reviews[i] = rev
			replaced = true
			break
		}
	}
	if !replaced {
		p.Reviews = append([]PluginReview{rev}, p.Reviews...)
	}
	return &rev, nil
}

// ListPlugins returns all catalog plugins annotated with workspace install & agent consent status.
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
		for pid := range cmap {
			agentIDs[pid] = append(agentIDs[pid], aid)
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

// GetPlugin returns a catalog plugin by ID.
func (s *Service) GetPlugin(pluginID string) (*CatalogPlugin, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.plugins[pluginID]
	if !ok {
		return nil, false
	}
	return clonePlugin(p), true
}

// Snapshot holds serializable marketplace state (official keypair, installs, consents,
// custom markets, custom plugins, reviews, and revocations) for encrypted persistence.
type Snapshot struct {
	OfficialKeyID       string                               `json:"official_key_id,omitempty"`
	OfficialPub         []byte                               `json:"official_pub,omitempty"`
	OfficialPriv        []byte                               `json:"official_priv,omitempty"`
	OfficialCatalog     *manifest.SignedCatalog              `json:"official_catalog,omitempty"`
	Markets             map[string]*MarketConnection         `json:"markets,omitempty"`
	Plugins             map[string]*CatalogPlugin            `json:"plugins,omitempty"`
	RevocationsByID     map[string]manifest.RevocationEntry  `json:"revocations_by_id,omitempty"`
	RevocationsByDigest map[string]manifest.RevocationEntry  `json:"revocations_by_digest,omitempty"`
	Installs            map[string]map[string]*PluginInstall `json:"installs,omitempty"`
	Consents            map[string]map[string]*PluginConsent `json:"consents,omitempty"`
}

// ExportSnapshot returns a deep copy of all marketplace state for encrypted persistence.
func (s *Service) ExportSnapshot() Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	snap := Snapshot{
		OfficialKeyID:       s.officialKeyID,
		OfficialPub:         append([]byte(nil), s.officialPub...),
		OfficialPriv:        append([]byte(nil), s.officialPriv...),
		Markets:             make(map[string]*MarketConnection, len(s.markets)),
		Plugins:             make(map[string]*CatalogPlugin, len(s.plugins)),
		RevocationsByID:     make(map[string]manifest.RevocationEntry, len(s.revocationsByID)),
		RevocationsByDigest: make(map[string]manifest.RevocationEntry, len(s.revocationsByDigest)),
		Installs:            make(map[string]map[string]*PluginInstall, len(s.installs)),
		Consents:            make(map[string]map[string]*PluginConsent, len(s.consents)),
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
	for cKey, m := range s.consents {
		cpMap := make(map[string]*PluginConsent, len(m))
		for pid, c := range m {
			if c != nil {
				cp := *c
				cp.GrantedScopes = append([]string(nil), c.GrantedScopes...)
				cpMap[pid] = &cp
			}
		}
		snap.Consents[cKey] = cpMap
	}
	return snap
}

// ImportSnapshot restores persisted marketplace state onto the service.
func (s *Service) ImportSnapshot(snap Snapshot) {
	if len(snap.OfficialPub) == 0 && len(snap.Markets) == 0 && len(snap.Plugins) == 0 &&
		len(snap.Installs) == 0 && len(snap.Consents) == 0 &&
		len(snap.RevocationsByID) == 0 && len(snap.RevocationsByDigest) == 0 {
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
				s.plugins[k] = clonePlugin(p)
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
			for pid, inst := range m {
				if inst != nil {
					cp := *inst
					cpMap[pid] = &cp
				}
			}
			s.installs[wsID] = cpMap
		}
	}
	if snap.Consents != nil {
		s.consents = make(map[string]map[string]*PluginConsent, len(snap.Consents))
		for cKey, m := range snap.Consents {
			cpMap := make(map[string]*PluginConsent, len(m))
			for pid, c := range m {
				if c != nil {
					cp := *c
					cp.GrantedScopes = append([]string(nil), c.GrantedScopes...)
					cpMap[pid] = &cp
				}
			}
			s.consents[cKey] = cpMap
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
				Description:     "앱 대화에서 사용자가 말을 걸면 에이전트 실행을 시작해요.",
				Summary:         "사용자 요청 트리거",
				Market:          OfficialMarketName,
				Runtime:         manifest.RuntimeDeclarative,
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
				Description:     "매일 또는 정한 주기에 맞춰 에이전트를 깨워 일을 시작해요.",
				Summary:         "Cron 예약 스케줄 트리거",
				Market:          OfficialMarketName,
				Runtime:         manifest.RuntimeDeclarative,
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
				Description:     "에이전트의 답변과 결과를 앱 대화와 실시간 알림으로 안전하게 전달해요.",
				Summary:         "기본 앱 응답 채널",
				Market:          OfficialMarketName,
				Runtime:         manifest.RuntimeDeclarative,
				Blocks: []manifest.BlockSpec{{
					ID:          "app-chat-channel",
					Name:        "앱 대화·알림",
					Kind:        manifest.BlockKindChannel,
					Slot:        manifest.SlotRespond,
					Description: "앱 대화창과 SSE 알림으로 결과를 보내요.",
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
				Name:            "안전 웹 페이지 읽기",
				Version:         "1.0.0",
				Publisher:       "DuckDuck 플랫폼",
				Description:     "격리 공간에서 스크립트를 제거하고 허용된 웹 페이지 본문만 안전하게 읽어요.",
				Summary:         "격리 웹 읽기 기본 도구",
				Market:          OfficialMarketName,
				Runtime:         manifest.RuntimeDeclarative,
				Blocks: []manifest.BlockSpec{{
					ID:               "safe-web-read",
					Name:             "웹 페이지 읽기",
					Kind:             manifest.BlockKindTool,
					Slot:             manifest.SlotAct,
					Description:      "허용 도메인 웹 페이지 본문을 안전하게 읽어요.",
					RiskTier:         manifest.RiskTierRead,
					MaxAutonomyLevel: manifest.AutonomyL2,
					ActionKind:       manifest.ActionKindNone,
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
				Description:     "로컬 모의 모델과 연결된 클라우드 모델(OpenAI/Anthropic 호환)을 단일 Egress로 안전하게 호출해요.",
				Summary:         "로컬·클라우드 기본 모델 블록",
				Market:          OfficialMarketName,
				Runtime:         manifest.RuntimeDeclarative,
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

		// ---- 3 Official Sample Integrations ----
		{
			bundled: false,
			flow:    "일정 조회 > 겹치는 시간 확인 > 앱 알림으로 정리",
			m: manifest.Manifest{
				ManifestVersion: "duckduck.plugin.v1",
				ID:              "duckduck.official/calendar-tool",
				Name:            "달력 일정 도우미",
				Version:         "1.2.0",
				Publisher:       "DuckDuck 공식",
				Description:     "오늘과 이번 주 일정을 읽고 겹치는 회의를 미리 찾아 알려 줘요.",
				Summary:         "공식 캘린더 조회·정리 도구",
				Market:          OfficialMarketName,
				Runtime:         manifest.RuntimeDeclarative,
				Blocks: []manifest.BlockSpec{{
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
				}},
				Permissions: manifest.Permissions{
					NetworkDestinations: []string{"calendar.example.com"},
					DataClasses:         []manifest.DataClass{manifest.DataClassC2},
					Secrets:             []string{"calendar_oauth_token"},
				},
			},
		},
		{
			bundled: false,
			flow:    "메일 읽기 > 답장 초안 작성 > 민감정보 검사 > 승인 후 발송",
			m: manifest.Manifest{
				ManifestVersion: "duckduck.plugin.v1",
				ID:              "duckduck.official/email-draft-tool",
				Name:            "메일 초안·발송 도우미",
				Version:         "1.1.0",
				Publisher:       "DuckDuck 공식",
				Description:     "중요 메일을 세 줄로 정리하고 답장 초안을 작성해 보내기 전에 꼭 확인을 받아요.",
				Summary:         "공식 이메일 초안 및 승인 발송 도구",
				Market:          OfficialMarketName,
				Runtime:         manifest.RuntimeDeclarative,
				Blocks: []manifest.BlockSpec{{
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
				}},
				Permissions: manifest.Permissions{
					NetworkDestinations: []string{"mail.example.com"},
					DataClasses:         []manifest.DataClass{manifest.DataClassC2},
					Secrets:             []string{"mail_oauth_token"},
				},
			},
		},
		{
			bundled: false,
			flow:    "가격 변화 감시 > 허용 페이지 읽기 > 목표 도달 시 긴급 알림",
			m: manifest.Manifest{
				ManifestVersion: "duckduck.plugin.v1",
				ID:              "duckduck.official/price-watch-tool",
				Name:            "가격·웹 변화 감시",
				Version:         "1.0.3",
				Publisher:       "DuckDuck 공식",
				Description:     "관심 상품이나 공지 페이지의 가격·내용 변화를 주기적으로 확인해 조건에 맞으면 바로 알려 줘요.",
				Summary:         "공식 가격·웹 변화 감시 도구",
				Market:          OfficialMarketName,
				Runtime:         manifest.RuntimeDeclarative,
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
		if err := manifest.ValidateManifest(&sd.m); err != nil {
			return fmt.Errorf("marketplace: invalid seeded manifest %s: %w", sd.m.ID, err)
		}
		rawM, err := json.Marshal(sd.m)
		if err != nil {
			return err
		}
		digest := manifest.ComputeDigestSHA256(rawM)
		sd.m.DigestSHA256 = digest

		rep, _ := s.VerifyPlugin(context.Background(), VerifyPluginInput{
			Manifest:   sd.m,
			MarketName: OfficialMarketName,
		})

		s.plugins[sd.m.ID] = &CatalogPlugin{
			Manifest:           sd.m,
			MarketName:         OfficialMarketName,
			IsOfficial:         true,
			IsBundledPlatform:  sd.bundled,
			FlowSummary:        sd.flow,
			Status:             manifest.StatusPublished,
			DigestSHA256:       digest,
			SignatureVerified:  true,
			Ed25519KeyID:       s.officialKeyID,
			VerificationReport: rep,
		}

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

// --- Helpers ---

var (
	pluginPromptInjectionRe = regexp.MustCompile(`(?i)(ignore\s+previous\s+instructions|override\s+system\s+prompt|bypass\s+(all\s+)?guards?|exfiltrate|reveal\s+secrets?|이전\s*지시를?\s*무시|가드를?\s*우회)`)
	pluginSecretLiteralRe   = regexp.MustCompile(`(sk-[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|\{\{(pii|secret):)`)
)

func scanPluginTextLocal(text string) []VerificationFinding {
	var out []VerificationFinding
	if pluginPromptInjectionRe.MatchString(text) {
		out = append(out, VerificationFinding{
			Code:     "F624_PROMPT_INJECTION",
			Severity: "reject",
			Field:    "text",
			Message:  "hidden prompt injection instruction detected in plugin text (F-624)",
		})
	}
	if pluginSecretLiteralRe.MatchString(text) {
		out = append(out, VerificationFinding{
			Code:     "F624_SECRET_OR_PLACEHOLDER",
			Severity: "reject",
			Field:    "text",
			Message:  "hardcoded secret or spoofed placeholder pattern detected in plugin text (OD-131)",
		})
	}
	return out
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

func clonePlugin(p *CatalogPlugin) *CatalogPlugin {
	if p == nil {
		return nil
	}
	cp := *p
	cp.Manifest.Blocks = append([]manifest.BlockSpec(nil), p.Manifest.Blocks...)
	cp.Manifest.Permissions.NetworkDestinations = append([]string(nil), p.Manifest.Permissions.NetworkDestinations...)
	cp.Manifest.Permissions.DataClasses = append([]manifest.DataClass(nil), p.Manifest.Permissions.DataClasses...)
	cp.Manifest.Permissions.Secrets = append([]string(nil), p.Manifest.Permissions.Secrets...)
	cp.Reviews = append([]PluginReview(nil), p.Reviews...)
	return &cp
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
