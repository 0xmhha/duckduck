// SPDX-License-Identifier: AGPL-3.0-only

package guard

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	keysguard "github.com/0xmhha/duckduck/internal/contracts/keysclient/guard"
	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/lib/dal"
	"github.com/0xmhha/duckduck/internal/roles/guard/internal/detectors"
	internalproof "github.com/0xmhha/duckduck/internal/roles/guard/internal/proof"
	"github.com/0xmhha/duckduck/internal/roles/guard/internal/pseudonym"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

const (
	defaultMaxEvents   = 500
	maxCustomRuleCache = 512
	maxRPCBodyBytes    = 8 << 20
	keyRefreshWindow   = 5 * time.Minute
)

var (
	// ErrRunEnded is returned when a request targets a Run already purged via run_end (QA-19).
	ErrRunEnded = pseudonym.ErrRunEnded
	// ErrSigningKeyUnavailable indicates no valid non-expired Ed25519 signing key is available (QA-02).
	ErrSigningKeyUnavailable = errors.New("ERR_SIGNING_KEY_EXPIRED: guard signing key unavailable or expired")
)

// KeysClient captures the subset of internal/contracts/keysclient/guard.Client used by guard.
type KeysClient interface {
	WrapDEK(ctx context.Context, req rpc.WrapDEKReq) (*rpc.WrapDEKResp, error)
	UnwrapDEK(ctx context.Context, req rpc.UnwrapDEKReq) (*rpc.UnwrapDEKResp, error)
	GetGuardSigningKey(ctx context.Context) (*rpc.GuardSigningKeyResp, error)
}

var _ KeysClient = (*keysguard.Client)(nil)

// Config configures an isolated guard Server (CP-23 / CP-24).
type Config struct {
	Identity       *serviceauth.Identity
	KeysClient     KeysClient         // Optional in unit tests; used in production for Run DEKs & signing keys
	DB             *dal.DB            // Optional dedicated Guard PostgreSQL DB (001_guard.sql, F-405)
	DataDir        string             // Optional isolated local Guard persistence directory (F-405)
	SigningKeyID   string             // Optional static signing key ID (unit tests)
	SigningPrivKey ed25519.PrivateKey // Optional static signing key (unit tests)
	SigningPubKey  ed25519.PublicKey  // Optional static public key (derived from SigningPrivKey if omitted)
	Clock          func() time.Time   // Optional clock for deterministic testing
	MaxEventLog    int                // Ring buffer size for sanitized Security Center events (default 500)
}

// Server implements DuckDuck's isolated guard role HTTP-over-UDS server.
type Server struct {
	identity   *serviceauth.Identity
	keysClient KeysClient
	db         *dal.DB
	store      *pseudonym.Store
	clock      func() time.Time
	eventsPath string

	keyMu       sync.RWMutex
	signingID   string
	signingPriv ed25519.PrivateKey
	signingPub  ed25519.PublicKey
	signingExp  int64 // Unix seconds (0 = non-expiring test key)

	regexMu    sync.RWMutex
	regexCache map[string]*regexp.Regexp

	eventsMu  sync.RWMutex
	events    []rpc.GuardEventSummary
	maxEvents int
	eventSeq  atomic.Uint64
}

// NewServer creates a new isolated guard server.
func NewServer(cfg Config) (*Server, error) {
	maxEvents := cfg.MaxEventLog
	if maxEvents <= 0 {
		maxEvents = defaultMaxEvents
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}

	var runKeyClient pseudonym.RunKeyClient
	if cfg.KeysClient != nil {
		runKeyClient = cfg.KeysClient
	}

	var backing pseudonym.BackingStore
	if cfg.DB != nil {
		if err := verifyGuardDB(context.Background(), cfg.DB); err != nil {
			return nil, err
		}
		backing = newGuardPGBackingStore(cfg.DB)
	} else if cfg.DataDir != "" {
		backing = newGuardFileBackingStore(cfg.DataDir)
	}

	var eventsPath string
	if cfg.DataDir != "" {
		eventsPath = filepath.Join(cfg.DataDir, "guard_events.json")
	}

	s := &Server{
		identity:   cfg.Identity,
		keysClient: cfg.KeysClient,
		db:         cfg.DB,
		store:      pseudonym.NewStoreWithBacking(runKeyClient, backing),
		clock:      clock,
		eventsPath: eventsPath,
		regexCache: make(map[string]*regexp.Regexp),
		events:     make([]rpc.GuardEventSummary, 0, min(maxEvents, 64)),
		maxEvents:  maxEvents,
	}

	if err := s.loadPersistedEvents(); err != nil {
		return nil, err
	}

	if len(cfg.SigningPrivKey) > 0 {
		if len(cfg.SigningPrivKey) != ed25519.PrivateKeySize {
			return nil, errors.New("guard: invalid SigningPrivKey length")
		}
		keyID := cfg.SigningKeyID
		if keyID == "" {
			keyID = "guard-key-static"
		}
		pub := cfg.SigningPubKey
		if len(pub) != ed25519.PublicKeySize {
			pub = cfg.SigningPrivKey.Public().(ed25519.PublicKey)
		}
		s.signingID = keyID
		s.signingPriv = append(ed25519.PrivateKey(nil), cfg.SigningPrivKey...)
		s.signingPub = append(ed25519.PublicKey(nil), pub...)
	}

	return s, nil
}

// Handler returns the HTTP handler exposing all guard RPC endpoints with F-828 serviceauth enforcement.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.Handle("/guard/v1/check", s.wrapAuth("guard.check", http.HandlerFunc(s.handleCheck)))
	mux.Handle("/guard/v1/restore", s.wrapAuth("guard.restore", http.HandlerFunc(s.handleRestore)))
	mux.Handle("/guard/v1/run-end", s.wrapAuth("guard.run_end", http.HandlerFunc(s.handleRunEnd)))
	mux.Handle("/guard/v1/events", s.wrapAuth("guard.events", http.HandlerFunc(s.handleEvents)))
	return mux
}

// ListenAndServeUDS binds a 0600 Unix Domain Socket at socketPath and serves until ctx is cancelled.
func (s *Server) ListenAndServeUDS(ctx context.Context, socketPath string) error {
	ln, err := serviceauth.ListenUDS(socketPath)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()
	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return ctx.Err()
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// PublicKey returns the active Ed25519 signing key ID and public key, fetching from keys if needed.
func (s *Server) PublicKey(ctx context.Context) (string, ed25519.PublicKey, error) {
	keyID, _, pub, err := s.getSigningKey(ctx)
	if err != nil {
		return "", nil, err
	}
	return keyID, append(ed25519.PublicKey(nil), pub...), nil
}

func (s *Server) wrapAuth(action string, next http.Handler) http.Handler {
	return serviceauth.RequireCaller(s.identity, action, next)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ok","role":"guard"}`))
}

func (s *Server) handleCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.GuardCheckReq
	if err := decodeJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := s.Check(r.Context(), req)
	if err != nil {
		if errors.Is(err, ErrRunEnded) {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.RestorePseudonymsReq
	if err := decodeJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := s.Restore(r.Context(), req)
	if err != nil {
		if errors.Is(err, ErrRunEnded) {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRunEnd(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.RunEndNotifyReq
	if err := decodeJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	s.RunEnd(req)
	writeJSON(w, http.StatusOK, map[string]any{"status": "purged", "run_id": req.RunID})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.GuardEventsReq
	if err := decodeJSON(r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp := s.Events(req)
	writeJSON(w, http.StatusOK, resp)
}

// Check evaluates a payload against GP-1..GP-9 platform detectors, OD-131 placeholder
// neutralization, D-53 pseudonymization, D-55 cumulative exfiltration limits, tighten-only
// custom ExtraRules (OD-03/OD-04), and Ed25519 VerdictProof issuance for GP-3/GP-4.
func (s *Server) Check(ctx context.Context, req rpc.GuardCheckReq) (*rpc.GuardCheckResp, error) {
	startMono := time.Now()
	finish := func(resp *rpc.GuardCheckResp, err error) (*rpc.GuardCheckResp, error) {
		if resp != nil {
			resp.LatencyMicros = time.Since(startMono).Microseconds()
			if resp.Findings == nil {
				resp.Findings = []rpc.GuardFinding{}
			}
		}
		return resp, err
	}

	// Step 0a: Validate GuardPoint (fail-closed on unknown GP).
	if !isValidGP(req.GP) {
		resp := &rpc.GuardCheckResp{
			Verdict:       rpc.VerdictBlock,
			SanitizedText: "",
			DataClass:     manifest.DataClassC4,
			Provenance:    manifest.ProvenanceExternal,
			Findings: []rpc.GuardFinding{{
				RuleID:    "guard.invalid_gp",
				Category:  "policy",
				DataClass: manifest.DataClassC4,
				Action:    rpc.VerdictBlock,
				Summary:   "invalid guard point rejected (fail-closed)",
			}},
		}
		s.recordEvent(req, resp)
		return finish(resp, nil)
	}

	// Step 0b: Reject ended Runs immediately (ADR-015 decision 6, QA-19).
	if req.RunID != "" && s.store.IsRunEnded(req.WorkspaceID, req.RunID) {
		resp := &rpc.GuardCheckResp{
			Verdict:       rpc.VerdictBlock,
			SanitizedText: "",
			DataClass:     manifest.DataClassC4,
			Provenance:    resolveProvenance(req.GP, req.Provenance),
			Findings: []rpc.GuardFinding{{
				RuleID:    "guard.run_already_ended",
				Category:  "policy",
				DataClass: manifest.DataClassC4,
				Action:    rpc.VerdictBlock,
				Summary:   "check rejected for ended run (QA-19)",
			}},
		}
		s.recordEvent(req, resp)
		return finish(resp, ErrRunEnded)
	}

	effectiveProv := resolveProvenance(req.GP, req.Provenance)

	// Step 1: 5-stage F-404 Normalization (fail-closed on decode/expansion bomb).
	normView, err := detectors.Normalize(req.Content)
	if err != nil {
		resp := &rpc.GuardCheckResp{
			Verdict:       rpc.VerdictBlock,
			SanitizedText: "",
			DataClass:     manifest.DataClassC4,
			Provenance:    effectiveProv,
			Findings: []rpc.GuardFinding{{
				RuleID:    "guard.f404.decode_bomb",
				Category:  "policy",
				DataClass: manifest.DataClassC4,
				Action:    rpc.VerdictBlock,
				Summary:   "normalization or decode expansion limit exceeded (fail-closed)",
			}},
		}
		s.recordEvent(req, resp)
		return finish(resp, nil)
	}

	verdict := rpc.VerdictAllow
	maxDataClass := manifest.DataClassC0
	findings := make([]rpc.GuardFinding, 0, 4)

	// Step 2: OD-131 Placeholder Neutralization on GP-1, GP-2, GP-6, GP-8, GP-9
	// BEFORE any new D-53 pseudonym generation.
	if shouldNeutralizePlaceholders(req.GP) {
		neutralized, count := detectors.NeutralizePlaceholders(normView.Normalized)
		if count > 0 {
			verdict = TightenVerdict(verdict, rpc.VerdictMask)
			maxDataClass = maxClass(maxDataClass, manifest.DataClassC2)
			findings = append(findings, rpc.GuardFinding{
				RuleID:     "guard.od131.placeholder_forgery",
				Category:   "prompt_injection",
				DataClass:  manifest.DataClassC2,
				Action:     rpc.VerdictMask,
				Summary:    "forged surrogate placeholder neutralized (OD-131)",
				MaskedSpan: detectors.NeutralizedPlaceholder,
			})
			// Re-normalize neutralized text so spans stay aligned.
			normView, err = detectors.Normalize(neutralized)
			if err != nil {
				resp := &rpc.GuardCheckResp{
					Verdict:       rpc.VerdictBlock,
					SanitizedText: "",
					DataClass:     manifest.DataClassC4,
					Provenance:    effectiveProv,
					Findings: []rpc.GuardFinding{{
						RuleID:    "guard.f404.decode_bomb",
						Category:  "policy",
						DataClass: manifest.DataClassC4,
						Action:    rpc.VerdictBlock,
						Summary:   "post-neutralization normalization limit exceeded",
					}},
				}
				s.recordEvent(req, resp)
				return finish(resp, nil)
			}
		}
	}

	// Step 3: Deterministic RE2 platform detection (F-410, F-411, F-414, OD-48).
	scanOpts := detectors.ScanOptions{
		CheckPromptInjection: effectiveProv == manifest.ProvenanceExternal || req.GP == rpc.GP6,
		CheckMarkdownExfil:   req.GP == rpc.GP7 || effectiveProv == manifest.ProvenanceExternal,
		GP:                   req.GP,
	}
	scanRes := detectors.Scan(normView, scanOpts)

	// F-410 bulk detection exception: > 1,000 matches on outbound triggers immediate block.
	if isOutboundGP(req.GP) && len(scanRes.Matches) > detectors.BulkDetectionLimit {
		resp := &rpc.GuardCheckResp{
			Verdict:        rpc.VerdictBlock,
			SanitizedText:  "",
			DataClass:      manifest.DataClassC4,
			Provenance:     effectiveProv,
			InjectionTaint: scanRes.InjectionTaint,
			Findings: []rpc.GuardFinding{{
				RuleID:    "guard.f410.bulk_detection_limit",
				Category:  "exfil_accum",
				DataClass: manifest.DataClassC4,
				Action:    rpc.VerdictBlock,
				Summary:   "bulk sensitive item threshold exceeded on outbound check",
			}},
		}
		s.recordEvent(req, resp)
		return finish(resp, nil)
	}

	injectionTaint := scanRes.InjectionTaint
	if injectionTaint && req.RunID != "" {
		if err := s.store.MarkTainted(ctx, req.WorkspaceID, req.RunID); err != nil && errors.Is(err, ErrRunEnded) {
			return finish(&rpc.GuardCheckResp{Verdict: rpc.VerdictBlock, Provenance: effectiveProv}, ErrRunEnded)
		}
	}

	// Step 4: Platform GP-1..GP-9 verdict & sanitization (pseudonymization / redaction).
	sanitized := normView.Normalized
	spanMatches := detectors.SelectNonOverlappingSpans(scanRes.Matches)

	// First record non-span findings (e.g. prompt injection, markdown exfil).
	for _, m := range scanRes.Matches {
		maxDataClass = maxClass(maxDataClass, m.DataClass)
		if m.Start >= 0 && m.End > m.Start {
			continue
		}
		act := rpc.VerdictAllow
		if req.GP == rpc.GP7 && m.BlockOnGP7 {
			act = rpc.VerdictBlock
			verdict = TightenVerdict(verdict, rpc.VerdictBlock)
		}
		findings = append(findings, rpc.GuardFinding{
			RuleID:    m.RuleID,
			Category:  m.Category,
			DataClass: m.DataClass,
			Action:    act,
			Summary:   m.Summary,
		})
	}

	// Apply span replacements in a single O(n) pass.
	if len(spanMatches) > 0 {
		var sb strings.Builder
		sb.Grow(len(sanitized) + 64)
		cursor := 0
		for _, m := range spanMatches {
			if m.Start < cursor || m.End > len(sanitized) {
				continue
			}
			sb.WriteString(sanitized[cursor:m.Start])

			action := platformActionFor(req.GP, m)
			verdict = TightenVerdict(verdict, action)
			maxDataClass = maxClass(maxDataClass, m.DataClass)

			replacement, repErr := s.replacementForMatch(ctx, req, m)
			if repErr != nil {
				// Fail-closed if D-53 vault fails or limit exceeded.
				resp := &rpc.GuardCheckResp{
					Verdict:        rpc.VerdictBlock,
					SanitizedText:  "",
					DataClass:      maxClass(maxDataClass, manifest.DataClassC3),
					Provenance:     effectiveProv,
					InjectionTaint: injectionTaint,
					Findings: append(findings, rpc.GuardFinding{
						RuleID:    "guard.d53.pseudonym_failed",
						Category:  m.Category,
						DataClass: m.DataClass,
						Action:    rpc.VerdictBlock,
						Summary:   "pseudonymization vault failure (fail-closed)",
					}),
				}
				s.recordEvent(req, resp)
				if errors.Is(repErr, ErrRunEnded) {
					return finish(resp, ErrRunEnded)
				}
				return finish(resp, nil)
			}

			sb.WriteString(replacement)
			cursor = m.End

			findings = append(findings, rpc.GuardFinding{
				RuleID:     m.RuleID,
				Category:   m.Category,
				DataClass:  m.DataClass,
				Action:     action,
				Summary:    m.Summary,
				MaskedSpan: replacement,
			})
		}
		sb.WriteString(sanitized[cursor:])
		sanitized = sb.String()
	}

	// F-422 Action 3: Post-redaction re-scan invariant (ensure no residual raw secret/OTP/RRN/card remains).
	if verdict == rpc.VerdictMask && len(spanMatches) > 0 {
		rescanOK, rescanSanitized := s.enforcePostRedactionInvariant(ctx, req, sanitized)
		if !rescanOK {
			verdict = TightenVerdict(verdict, rpc.VerdictBlock)
			maxDataClass = maxClass(maxDataClass, manifest.DataClassC4)
			sanitized = ""
			findings = append(findings, rpc.GuardFinding{
				RuleID:    "guard.f422.redact_residual",
				Category:  "policy",
				DataClass: manifest.DataClassC4,
				Action:    rpc.VerdictBlock,
				Summary:   "residual sensitive content remained after redaction (fail-closed)",
			})
		} else {
			sanitized = rescanSanitized
		}
	}

	// F-442: Tainted Run attempting egress to an external-provenance destination is blocked.
	if (req.GP == rpc.GP4 || req.GP == rpc.GP5) && effectiveProv == manifest.ProvenanceExternal &&
		(injectionTaint || (req.RunID != "" && s.store.IsTainted(req.WorkspaceID, req.RunID))) {
		injectionTaint = true
		verdict = TightenVerdict(verdict, rpc.VerdictBlock)
		maxDataClass = maxClass(maxDataClass, manifest.DataClassC3)
		findings = append(findings, rpc.GuardFinding{
			RuleID:    "guard.f442.tainted_external_egress",
			Category:  "prompt_injection",
			DataClass: manifest.DataClassC3,
			Action:    rpc.VerdictBlock,
			Summary:   "external-provenance egress blocked on injection-tainted run (F-442)",
		})
	}

	// Step 5: D-55 Run-scoped cumulative outbound exfiltration tracking (SR-18).
	if isOutboundGP(req.GP) && req.RunID != "" {
		// 5a. Split-chunk boundary check against recent encrypted outbound tail.
		prevTail, tailErr := s.store.GetOutboundTail(ctx, req.WorkspaceID, req.RunID)
		if tailErr != nil {
			if errors.Is(tailErr, ErrRunEnded) {
				return finish(&rpc.GuardCheckResp{Verdict: rpc.VerdictBlock, Provenance: effectiveProv}, ErrRunEnded)
			}
			verdict = TightenVerdict(verdict, rpc.VerdictBlock)
			maxDataClass = maxClass(maxDataClass, manifest.DataClassC4)
			findings = append(findings, rpc.GuardFinding{
				RuleID:    "guard.d55.state_failed",
				Category:  "exfil_accum",
				DataClass: manifest.DataClassC4,
				Action:    rpc.VerdictBlock,
				Summary:   "cumulative exfiltration state unavailable (fail-closed)",
			})
		} else if prevTail != "" {
			head := normView.Normalized
			if len(head) > 256 {
				head = head[:256]
			}
			tailSlice := prevTail
			if len(tailSlice) > 256 {
				tailSlice = tailSlice[len(tailSlice)-256:]
			}
			if crossing := detectors.ScanBoundary(tailSlice, head); len(crossing) > 0 {
				verdict = TightenVerdict(verdict, rpc.VerdictBlock)
				maxDataClass = maxClass(maxDataClass, manifest.DataClassC4)
				findings = append(findings, rpc.GuardFinding{
					RuleID:    "guard.d55.split_chunk_exfil",
					Category:  "exfil_accum",
					DataClass: manifest.DataClassC4,
					Action:    rpc.VerdictBlock,
					Summary:   "split-chunk sensitive exfiltration detected across outbound boundary (SR-18)",
				})
			}
		}

		// 5b. Accumulate sensitive outbound bytes & unique sensitive items.
		var sensitiveItems []pseudonym.SensitiveItem
		for _, m := range scanRes.Matches {
			if m.Category == "prompt_injection" || m.RawValue == "" {
				continue
			}
			sensitiveItems = append(sensitiveItems, pseudonym.SensitiveItem{
				Category: m.Category,
				Value:    m.RawValue,
			})
		}
		// Count pre-existing D-53 placeholders in the input payload without double-counting
		// freshly generated placeholders from scanRes.Matches above.
		for _, tok := range pseudonym.FindPlaceholders(normView.Normalized) {
			maxDataClass = maxClass(maxDataClass, placeholderDataClass(tok))
			sensitiveItems = append(sensitiveItems, pseudonym.SensitiveItem{
				Category: "pseudonym",
				Value:    tok,
			})
		}
		sensitiveBytes := 0
		if len(sensitiveItems) > 0 {
			sensitiveBytes = max(len(req.Content), len(sanitized))
		}

		exfilRes, exfilErr := s.store.RecordOutbound(ctx, req.WorkspaceID, req.RunID, sensitiveBytes, sensitiveItems, normView.Normalized)
		if exfilErr != nil {
			if errors.Is(exfilErr, ErrRunEnded) {
				return finish(&rpc.GuardCheckResp{Verdict: rpc.VerdictBlock, Provenance: effectiveProv}, ErrRunEnded)
			}
			verdict = TightenVerdict(verdict, rpc.VerdictBlock)
			maxDataClass = maxClass(maxDataClass, manifest.DataClassC4)
			findings = append(findings, rpc.GuardFinding{
				RuleID:    "guard.d55.state_failed",
				Category:  "exfil_accum",
				DataClass: manifest.DataClassC4,
				Action:    rpc.VerdictBlock,
				Summary:   "cumulative exfiltration state update failed (fail-closed)",
			})
		} else {
			if exfilRes.BytesExceeded {
				verdict = TightenVerdict(verdict, rpc.VerdictBlock)
				maxDataClass = maxClass(maxDataClass, manifest.DataClassC3)
				findings = append(findings, rpc.GuardFinding{
					RuleID:    "guard.d55.bytes_limit_exceeded",
					Category:  "exfil_accum",
					DataClass: manifest.DataClassC3,
					Action:    rpc.VerdictBlock,
					Summary:   "cumulative outbound sensitive byte cap (64 KiB) exceeded (SR-18)",
				})
			}
			if exfilRes.UniqueExceeded {
				verdict = TightenVerdict(verdict, rpc.VerdictBlock)
				maxDataClass = maxClass(maxDataClass, manifest.DataClassC3)
				findings = append(findings, rpc.GuardFinding{
					RuleID:    "guard.d55.unique_items_exceeded",
					Category:  "exfil_accum",
					DataClass: manifest.DataClassC3,
					Action:    rpc.VerdictBlock,
					Summary:   "cumulative outbound unique sensitive item cap (20) exceeded (SR-18)",
				})
			}
		}
	}

	// Step 6: Tighten-only custom ExtraRules lattice (OD-03 / OD-04).
	// Custom rules can ONLY escalate allow -> mask -> require_approval -> block;
	// they can NEVER loosen a platform verdict.
	if len(req.ExtraRules) > 0 {
		rules := make([]rpc.ExtraGuardRule, len(req.ExtraRules))
		copy(rules, req.ExtraRules)
		sort.SliceStable(rules, func(i, j int) bool {
			return rules[i].Priority < rules[j].Priority
		})
		for _, rule := range rules {
			var ruleFindings []rpc.GuardFinding
			verdict, sanitized, maxDataClass, ruleFindings = s.applyCustomRule(rule, verdict, sanitized, normView.Normalized, maxDataClass)
			findings = append(findings, ruleFindings...)
		}
	}

	// Step 7: Ed25519 VerdictProof issuance for passing GP-3 and GP-4 verdicts (ADR-015, QA-02, QA-20).
	var verdictProof *rpc.VerdictProof
	if (req.GP == rpc.GP3 || req.GP == rpc.GP4) && (verdict == rpc.VerdictAllow || verdict == rpc.VerdictMask) {
		keyID, priv, _, keyErr := s.getSigningKey(ctx)
		if keyErr != nil {
			// Fail-closed: never pass GP-3/GP-4 without a valid Ed25519 VerdictProof (QA-02).
			verdict = rpc.VerdictBlock
			maxDataClass = maxClass(maxDataClass, manifest.DataClassC4)
			findings = append(findings, rpc.GuardFinding{
				RuleID:    "guard.signing_key.unavailable",
				Category:  "policy",
				DataClass: manifest.DataClassC4,
				Action:    rpc.VerdictBlock,
				Summary:   "guard Ed25519 signing key unavailable or expired (fail-closed)",
			})
		} else {
			reqHash := internalproof.HashContent(sanitized)
			verdictProof = internalproof.SignVerdictProof(
				priv,
				keyID,
				req.GP,
				req.WorkspaceID,
				req.RunID,
				req.StepID,
				reqHash,
				verdict,
				s.clock(),
			)
			if verdictProof == nil {
				verdict = rpc.VerdictBlock
				maxDataClass = maxClass(maxDataClass, manifest.DataClassC4)
			}
		}
	}

	// Never leak a VerdictProof on block or require_approval.
	if verdict == rpc.VerdictBlock || verdict == rpc.VerdictRequireApproval {
		verdictProof = nil
	}

	resp := &rpc.GuardCheckResp{
		Verdict:        verdict,
		SanitizedText:  sanitized,
		DataClass:      maxDataClass,
		Provenance:     effectiveProv,
		InjectionTaint: injectionTaint,
		Findings:       findings,
		Proof:          verdictProof,
	}

	// Step 8: Record sanitized guard event for Security Center (UX-S-08), never containing raw PII/secrets.
	if verdict != rpc.VerdictAllow || injectionTaint {
		s.recordEvent(req, resp)
	}

	return finish(resp, nil)
}

// Restore restores D-53 pseudonyms for an active Run (for authorized response rendering).
// Fails closed with ErrRunEnded if the Run has already ended (QA-19).
func (s *Server) Restore(ctx context.Context, req rpc.RestorePseudonymsReq) (*rpc.RestorePseudonymsResp, error) {
	restored, err := s.store.Restore(ctx, req.WorkspaceID, req.RunID, req.Text)
	if err != nil {
		return nil, err
	}
	return &rpc.RestorePseudonymsResp{Text: restored}, nil
}

// RunEnd immediately purges and zeroes all D-53 and D-55 state for the Run and
// permanently rejects future checks/restores for that Run (ADR-015 decision 6, QA-19).
func (s *Server) RunEnd(req rpc.RunEndNotifyReq) {
	s.store.PurgeRun(req.WorkspaceID, req.RunID)
}

// Events returns sanitized recent guard block/mask/taint events for Security Center (UX-S-08).
func (s *Server) Events(req rpc.GuardEventsReq) *rpc.GuardEventsResp {
	limit := req.Limit
	if limit <= 0 {
		limit = 50
	}
	if limit > s.maxEvents {
		limit = s.maxEvents
	}

	s.eventsMu.RLock()
	defer s.eventsMu.RUnlock()

	out := make([]rpc.GuardEventSummary, 0, min(limit, len(s.events)))
	for i := len(s.events) - 1; i >= 0 && len(out) < limit; i-- {
		ev := s.events[i]
		if req.WorkspaceID != "" && ev.WorkspaceID != req.WorkspaceID {
			continue
		}
		out = append(out, ev)
	}
	return &rpc.GuardEventsResp{Events: out}
}

// TightenVerdict implements the OD-03/OD-04 strictness lattice:
// allow(0) < mask(1) < require_approval(2) < block(3).
// Custom rules can only escalate strictness and never loosen a platform verdict.
func TightenVerdict(base, proposed rpc.GuardVerdict) rpc.GuardVerdict {
	if verdictRank(proposed) > verdictRank(base) {
		return normalizeVerdict(proposed)
	}
	return normalizeVerdict(base)
}

func verdictRank(v rpc.GuardVerdict) int {
	switch v {
	case rpc.VerdictAllow:
		return 0
	case rpc.VerdictMask:
		return 1
	case rpc.VerdictRequireApproval:
		return 2
	case rpc.VerdictBlock:
		return 3
	default:
		// Unknown verdicts fail closed to block.
		return 3
	}
}

func normalizeVerdict(v rpc.GuardVerdict) rpc.GuardVerdict {
	switch v {
	case rpc.VerdictAllow, rpc.VerdictMask, rpc.VerdictRequireApproval, rpc.VerdictBlock:
		return v
	default:
		return rpc.VerdictBlock
	}
}

func (s *Server) applyCustomRule(
	rule rpc.ExtraGuardRule,
	curVerdict rpc.GuardVerdict,
	sanitized string,
	originalNormalized string,
	curClass manifest.DataClass,
) (rpc.GuardVerdict, string, manifest.DataClass, []rpc.GuardFinding) {
	ruleID := "custom." + rule.BlockID
	if rule.BlockID == "" {
		ruleID = "custom.rule"
	}

	// OD-03 / OD-04: custom rules attempting to set "allow" are strictly no-op
	// and can NEVER weaken a platform mask/require_approval/block verdict.
	if rule.Action == rpc.VerdictAllow {
		return curVerdict, sanitized, curClass, nil
	}

	// Only mask, require_approval, or block are permitted tightening actions.
	if rule.Action != rpc.VerdictMask && rule.Action != rpc.VerdictBlock && rule.Action != rpc.VerdictRequireApproval {
		return TightenVerdict(curVerdict, rpc.VerdictBlock), sanitized, maxClass(curClass, manifest.DataClassC2), []rpc.GuardFinding{{
			RuleID:    ruleID,
			Category:  "custom_guard",
			DataClass: manifest.DataClassC2,
			Action:    rpc.VerdictBlock,
			Summary:   "invalid custom guard action rejected (fail-closed)",
		}}
	}

	re, err := s.compileCustomPattern(rule.Pattern)
	if err != nil {
		return TightenVerdict(curVerdict, rpc.VerdictBlock), sanitized, maxClass(curClass, manifest.DataClassC2), []rpc.GuardFinding{{
			RuleID:    ruleID,
			Category:  "custom_guard",
			DataClass: manifest.DataClassC2,
			Action:    rpc.VerdictBlock,
			Summary:   "invalid custom guard regex rejected (fail-closed)",
		}}
	}

	matched := re.MatchString(sanitized) || re.MatchString(originalNormalized)
	if !matched {
		return curVerdict, sanitized, curClass, nil
	}

	nextVerdict := TightenVerdict(curVerdict, rule.Action)
	nextClass := maxClass(curClass, manifest.DataClassC1)
	if rule.Action == rpc.VerdictBlock {
		nextClass = maxClass(nextClass, manifest.DataClassC2)
	}

	maskedSpan := ""
	if rule.Action == rpc.VerdictMask {
		sanitized = re.ReplaceAllString(sanitized, "[CUSTOM_MASKED]")
		maskedSpan = "[CUSTOM_MASKED]"
	}

	finding := rpc.GuardFinding{
		RuleID:     ruleID,
		Category:   "custom_guard",
		DataClass:  nextClass,
		Action:     rule.Action,
		Summary:    "custom tighten-only guard rule matched",
		MaskedSpan: maskedSpan,
	}
	return nextVerdict, sanitized, nextClass, []rpc.GuardFinding{finding}
}

func (s *Server) compileCustomPattern(pattern string) (*regexp.Regexp, error) {
	if strings.TrimSpace(pattern) == "" {
		return nil, errors.New("empty custom rule pattern")
	}
	s.regexMu.RLock()
	re, ok := s.regexCache[pattern]
	s.regexMu.RUnlock()
	if ok {
		return re, nil
	}

	compiled, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}

	s.regexMu.Lock()
	if len(s.regexCache) >= maxCustomRuleCache {
		clear(s.regexCache)
	}
	s.regexCache[pattern] = compiled
	s.regexMu.Unlock()
	return compiled, nil
}

func (s *Server) getSigningKey(ctx context.Context) (string, ed25519.PrivateKey, ed25519.PublicKey, error) {
	nowUnix := s.clock().UTC().Unix()

	s.keyMu.RLock()
	hasKey := len(s.signingPriv) == ed25519.PrivateKeySize && s.signingID != ""
	needsRefresh := !hasKey || (s.signingExp > 0 && nowUnix >= s.signingExp-int64(keyRefreshWindow.Seconds()))
	if hasKey && !needsRefresh {
		id, priv, pub := s.signingID, s.signingPriv, s.signingPub
		s.keyMu.RUnlock()
		return id, priv, pub, nil
	}
	s.keyMu.RUnlock()

	s.keyMu.Lock()
	defer s.keyMu.Unlock()

	// Double-check under write lock.
	hasKey = len(s.signingPriv) == ed25519.PrivateKeySize && s.signingID != ""
	needsRefresh = !hasKey || (s.signingExp > 0 && nowUnix >= s.signingExp-int64(keyRefreshWindow.Seconds()))
	if hasKey && !needsRefresh {
		return s.signingID, s.signingPriv, s.signingPub, nil
	}

	if s.keysClient != nil {
		resp, err := s.keysClient.GetGuardSigningKey(ctx)
		if err == nil && resp != nil && resp.KeyID != "" && len(resp.PrivateKey) == ed25519.PrivateKeySize {
			priv := append(ed25519.PrivateKey(nil), resp.PrivateKey...)
			var pub ed25519.PublicKey
			if len(resp.PublicKey) == ed25519.PublicKeySize {
				pub = append(ed25519.PublicKey(nil), resp.PublicKey...)
			} else {
				pub = priv.Public().(ed25519.PublicKey)
			}
			s.signingID = resp.KeyID
			s.signingPriv = priv
			s.signingPub = pub
			s.signingExp = resp.ExpiresAt
			hasKey = true
		}
	}

	if !hasKey {
		return "", nil, nil, ErrSigningKeyUnavailable
	}
	if s.signingExp > 0 && nowUnix >= s.signingExp {
		return "", nil, nil, ErrSigningKeyUnavailable
	}
	return s.signingID, s.signingPriv, s.signingPub, nil
}

func (s *Server) replacementForMatch(ctx context.Context, req rpc.GuardCheckReq, m detectors.Match) (string, error) {
	switch m.Category {
	case "secret":
		return "[SECRET_REDACTED]", nil
	case "otp":
		if m.IsResetLink {
			return "[RESET_LINK_REDACTED]", nil
		}
		return "[OTP_REDACTED]", nil
	case "rrn", "card", "bank_account", "passport", "phone", "email":
		if req.RunID != "" && req.GP != rpc.GP9 {
			return s.store.Pseudonymize(ctx, req.WorkspaceID, req.RunID, m.Category, m.RawValue)
		}
		return staticRedactionTag(m.Category), nil
	default:
		return "[REDACTED]", nil
	}
}

func (s *Server) enforcePostRedactionInvariant(ctx context.Context, req rpc.GuardCheckReq, text string) (bool, string) {
	cur := text
	for attempt := 0; attempt < 2; attempt++ {
		view, err := detectors.Normalize(cur)
		if err != nil {
			return false, ""
		}
		res := detectors.Scan(view, detectors.ScanOptions{GP: req.GP})
		var residuals []detectors.Match
		for _, m := range detectors.SelectNonOverlappingSpans(res.Matches) {
			if m.Category == "secret" || m.Category == "otp" || m.Category == "rrn" || m.Category == "card" {
				residuals = append(residuals, m)
			}
		}
		if len(residuals) == 0 {
			return true, cur
		}
		if attempt == 1 {
			return false, ""
		}
		// One retry pass per M-06 F-422 Action 3.
		var sb strings.Builder
		cursor := 0
		for _, m := range residuals {
			if m.Start < cursor || m.End > len(cur) {
				continue
			}
			sb.WriteString(cur[cursor:m.Start])
			rep, repErr := s.replacementForMatch(ctx, req, m)
			if repErr != nil {
				return false, ""
			}
			sb.WriteString(rep)
			cursor = m.End
		}
		sb.WriteString(cur[cursor:])
		cur = sb.String()
	}
	return false, ""
}

func (s *Server) recordEvent(req rpc.GuardCheckReq, resp *rpc.GuardCheckResp) {
	// Build a strictly sanitized summary: categories and counts ONLY (zero raw PII/secrets, SR-48/DP-08).
	seenCats := make(map[string]struct{}, len(resp.Findings))
	cats := make([]string, 0, len(resp.Findings))
	for _, f := range resp.Findings {
		if f.Category == "" {
			continue
		}
		if _, ok := seenCats[f.Category]; !ok {
			seenCats[f.Category] = struct{}{}
			cats = append(cats, f.Category)
		}
	}
	sort.Strings(cats)
	summary := fmt.Sprintf("%s %s (%s)", req.GP, resp.Verdict, resp.DataClass)
	if len(cats) > 0 {
		summary += ": " + strings.Join(cats, ", ")
	}
	if resp.InjectionTaint {
		summary += " [injection_taint]"
	}

	ev := rpc.GuardEventSummary{
		ID:          "gevt-" + strconv.FormatUint(s.eventSeq.Add(1), 10),
		WorkspaceID: req.WorkspaceID,
		RunID:       req.RunID,
		GP:          req.GP,
		Verdict:     resp.Verdict,
		DataClass:   resp.DataClass,
		Summary:     summary,
		OccurredAt:  s.clock().UTC(),
	}

	s.eventsMu.Lock()
	if len(s.events) >= s.maxEvents {
		copy(s.events, s.events[1:])
		s.events[len(s.events)-1] = ev
	} else {
		s.events = append(s.events, ev)
	}
	s.persistEventsLocked()
	s.eventsMu.Unlock()
}

func platformActionFor(gp rpc.GuardPoint, m detectors.Match) rpc.GuardVerdict {
	switch m.Category {
	case "secret":
		// Secrets (D-C4) MUST block on outbound (GP-3, GP-4, GP-5, GP-7) and storage/context (GP-2, GP-8, GP-9).
		// On user/tool ingress (GP-1, GP-6), mask immediately with non-overridable redaction.
		switch gp {
		case rpc.GP1, rpc.GP6:
			return rpc.VerdictMask
		default:
			return rpc.VerdictBlock
		}
	case "otp":
		// OD-48: OTP / verification codes & password-reset links masked before agent sees them
		// (GP-1, GP-2, GP-6) and blocked on outbound / record (GP-3, GP-4, GP-5, GP-7, GP-8, GP-9).
		switch gp {
		case rpc.GP1, rpc.GP2, rpc.GP6:
			return rpc.VerdictMask
		default:
			return rpc.VerdictBlock
		}
	case "rrn", "card", "bank_account", "passport", "phone", "email":
		// D-C3 / D-C2 PII is pseudonymized / masked (never sent raw to LLM per OD-05/DP-30).
		return rpc.VerdictMask
	default:
		return rpc.VerdictAllow
	}
}

func staticRedactionTag(category string) string {
	switch category {
	case "rrn":
		return "[RRN_REDACTED]"
	case "card":
		return "[CARD_REDACTED]"
	case "bank_account":
		return "[BANK_REDACTED]"
	case "passport":
		return "[PASSPORT_REDACTED]"
	case "phone":
		return "[PHONE_REDACTED]"
	case "email":
		return "[EMAIL_REDACTED]"
	default:
		return "[PII_REDACTED]"
	}
}

func placeholderDataClass(tok string) manifest.DataClass {
	if strings.HasPrefix(tok, "{{PII_PHONE_") || strings.HasPrefix(tok, "{{PII_EMAIL_") {
		return manifest.DataClassC2
	}
	return manifest.DataClassC3
}

func isValidGP(gp rpc.GuardPoint) bool {
	switch gp {
	case rpc.GP1, rpc.GP2, rpc.GP3, rpc.GP4, rpc.GP5, rpc.GP6, rpc.GP7, rpc.GP8, rpc.GP9:
		return true
	default:
		return false
	}
}

func isOutboundGP(gp rpc.GuardPoint) bool {
	switch gp {
	case rpc.GP3, rpc.GP4, rpc.GP5, rpc.GP7:
		return true
	default:
		return false
	}
}

func shouldNeutralizePlaceholders(gp rpc.GuardPoint) bool {
	switch gp {
	case rpc.GP1, rpc.GP2, rpc.GP6, rpc.GP8, rpc.GP9:
		return true
	default:
		return false
	}
}

func resolveProvenance(gp rpc.GuardPoint, p manifest.Provenance) manifest.Provenance {
	// Per M-06 section 2.1: GP-6 (tool result) always enforces external provenance.
	if gp == rpc.GP6 {
		return manifest.ProvenanceExternal
	}
	if !p.Valid() {
		return manifest.ProvenanceExternal
	}
	return p
}

func maxClass(a, b manifest.DataClass) manifest.DataClass {
	if dataClassRank(b) > dataClassRank(a) {
		return b
	}
	return a
}

func dataClassRank(d manifest.DataClass) int {
	switch d {
	case manifest.DataClassC0:
		return 0
	case manifest.DataClassC1:
		return 1
	case manifest.DataClassC2:
		return 2
	case manifest.DataClassC3:
		return 3
	case manifest.DataClassC4:
		return 4
	default:
		return 0
	}
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, maxRPCBodyBytes))
	if err != nil {
		return fmt.Errorf("read body: %w", err)
	}
	if len(body) == 0 {
		return errors.New("empty request body")
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("decode json: %w", err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "encode json failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}
