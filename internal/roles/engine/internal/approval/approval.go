// SPDX-License-Identifier: AGPL-3.0-only
// Package approval implements CP-22 (Action Verdict & Approval Engine):
// L0..L3 effective autonomy (OD-07, F-312), D-93 always-approve actions (OD-25, OD-117),
// external-read and sensitive-read mark overlays (SR-11, OD-50, OD-76, OD-77),
// canonical SHA-256 argument hashing (OD-43, QA-20), and scoped grants (OD-88, OD-130).
package approval

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/0xmhha/duckduck/sdk/manifest"
)

// Verdict represents the outcome of CP-22 action evaluation.
type Verdict string

const (
	VerdictAllow           Verdict = "allow"
	VerdictRequireApproval Verdict = "require_approval"
	VerdictDeny            Verdict = "deny"
)

// Approval scope codes (OD-45, OD-88, OD-130).
const (
	ScopeOnce      = "once"
	ScopeThisRun   = "this_run"
	ScopeSiteUntil = "site_until"
	ScopeAlways    = "always"
)

// MaxSiteGrantTTL is the hard 7-day ceiling on site_until grants (OD-88).
const MaxSiteGrantTTL = 7 * 24 * time.Hour

var (
	ErrInvalidGrant      = errors.New("approval: invalid grant fields")
	ErrGrantTTLExceeded  = errors.New("approval: site_until grant exceeds 7-day maximum TTL (OD-88)")
	ErrAlwaysApproveOnly = errors.New("approval: always-approve action only permits 'once' scope (D-93)")
	ErrArgsHashMismatch  = errors.New("approval: argument hash mismatch before execution (OD-43, QA-20)")
	ErrDisallowedScope   = errors.New("approval: requested scope is not permitted for this action")
)

// EffectiveAutonomy computes the strict minimum of (agent, wsCap, toolCap)
// where L0 < L1 < L2 < L3. It fails closed to L0 if any level is empty or
// unrecognized (OD-07, F-312).
func EffectiveAutonomy(agent, wsCap, toolCap manifest.AutonomyLevel) manifest.AutonomyLevel {
	r1, ok1 := autonomyRank(agent)
	r2, ok2 := autonomyRank(wsCap)
	r3, ok3 := autonomyRank(toolCap)
	if !ok1 || !ok2 || !ok3 {
		return manifest.AutonomyL0
	}
	minRank := min(r1, min(r2, r3))
	return rankToAutonomy(minRank)
}

func autonomyRank(l manifest.AutonomyLevel) (int, bool) {
	switch l {
	case manifest.AutonomyL0:
		return 0, true
	case manifest.AutonomyL1:
		return 1, true
	case manifest.AutonomyL2:
		return 2, true
	case manifest.AutonomyL3:
		return 3, true
	default:
		return 0, false
	}
}

func rankToAutonomy(r int) manifest.AutonomyLevel {
	switch r {
	case 1:
		return manifest.AutonomyL1
	case 2:
		return manifest.AutonomyL2
	case 3:
		return manifest.AutonomyL3
	default:
		return manifest.AutonomyL0
	}
}

// IsAlwaysApprove reports whether an action belongs to the immutable D-93
// always-approve set (OD-25, OD-117), which can NEVER be auto-executed at any
// autonomy level and only permits the "once" approval scope.
func IsAlwaysApprove(actionKind manifest.ActionKind, isFirstRecipient bool) bool {
	norm := strings.ToLower(strings.TrimSpace(string(actionKind)))
	switch norm {
	case "", string(manifest.ActionKindNone):
		return false
	case string(manifest.ActionKindMoneyOut),
		"payment",
		"purchase",
		"plan_change",
		string(manifest.ActionKindPermanentDelete),
		string(manifest.ActionKindPermissionOrSecretChange),
		"permission_change",
		"secret_change",
		string(manifest.ActionKindPluginInstall),
		string(manifest.ActionKindUnknownWrite),
		"first_recipient_send":
		return true
	case string(manifest.ActionKindExternalSend):
		return isFirstRecipient
	default:
		// Fail closed on unrecognized action kinds (D-93).
		return true
	}
}

// IsExternalSendKind reports whether actionKind represents an external send action.
func IsExternalSendKind(actionKind manifest.ActionKind) bool {
	norm := strings.ToLower(strings.TrimSpace(string(actionKind)))
	return norm == string(manifest.ActionKindExternalSend) || norm == "first_recipient_send"
}

// ActionDecisionReq carries all inputs required to evaluate an Action deterministically.
type ActionDecisionReq struct {
	WorkspaceID       string
	AgentID           string
	RunID             string
	ToolName          string
	RiskTier          manifest.RiskTier
	ActionKind        manifest.ActionKind
	AgentAutonomy     manifest.AutonomyLevel
	WorkspaceCap      manifest.AutonomyLevel
	ToolCap           manifest.AutonomyLevel
	Host              string
	Destination       string
	AllowedDests      []string
	PolicyDenied      bool
	PolicyAskFirst    bool
	AutoAllowedAtL3   bool
	ExternalReadMark  bool
	SensitiveReadMark bool
	IsFirstRecipient  bool
	IsExternalWrite   bool
	Now               time.Time
	Store             *GrantStore
}

// ActionDecision is the deterministic outcome of CP-22 evaluation.
type ActionDecision struct {
	Verdict           Verdict                `json:"verdict"`
	EffectiveAutonomy manifest.AutonomyLevel `json:"effective_autonomy"`
	AlwaysApprove     bool                   `json:"always_approve"`
	AllowedScopes     []string               `json:"allowed_scopes,omitempty"`
	Reason            string                 `json:"reason"`
	MatchedGrant      string                 `json:"matched_grant,omitempty"` // "", "this_run", "site_until", "always"
}

// Decide evaluates an Action against:
//  1. Effective autonomy L0..L3 (fail-closed to L0 on empty/unknown)
//  2. Policy deny rules (unoverridable)
//  3. D-93 Always-Approve list (allowed_scopes: ["once"] ONLY)
//  4. Sensitive-Read Mark (OD-50: off-task destination requires approval even for reads; site_until cannot bypass)
//  5. External-Read Mark (SR-11/OD-76: external writes require approval even at L3 unless exact active site_until grant per OD-130)
//  6. Policy ask-first & base L0..L3 risk matrix
//  7. Active this_run and site_until grants (only for non-always-approve actions)
func Decide(req ActionDecisionReq) ActionDecision {
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	eff := EffectiveAutonomy(req.AgentAutonomy, req.WorkspaceCap, req.ToolCap)

	// Normalize risk tier and action kind (fail-closed on unknown risk tier).
	risk := req.RiskTier
	actionKind := req.ActionKind
	if !risk.Valid() {
		risk = manifest.RiskTierIrreversibleWrite
		actionKind = manifest.ActionKindUnknownWrite
	}
	if actionKind == "" {
		actionKind = manifest.ActionKindNone
	}

	host := NormalizeHost(req.Host)
	if host == "" {
		host = NormalizeHost(req.Destination)
	}
	dest := strings.TrimSpace(req.Destination)

	// Check policy deny first — approval can never override PolicyDont.
	if req.PolicyDenied {
		return ActionDecision{
			Verdict:           VerdictDeny,
			EffectiveAutonomy: eff,
			Reason:            "action denied by policy",
		}
	}

	// Determine first-recipient status for external_send actions.
	isFirstRecipient := req.IsFirstRecipient
	if !isFirstRecipient && req.Store != nil && IsExternalSendKind(actionKind) && dest != "" {
		if !req.Store.IsRecipientApproved(req.WorkspaceID, req.AgentID, dest) {
			isFirstRecipient = true
		}
	}

	// D-93 Always-Approve check: allowed_scopes is strictly ["once"] ONLY.
	if IsAlwaysApprove(actionKind, isFirstRecipient) {
		reason := fmt.Sprintf("always-approve action (%s) requires explicit one-time approval (D-93)", actionKind)
		if IsExternalSendKind(actionKind) && isFirstRecipient {
			reason = "first-time external recipient requires explicit one-time approval (D-93)"
		}
		return ActionDecision{
			Verdict:           VerdictRequireApproval,
			EffectiveAutonomy: eff,
			AlwaysApprove:     true,
			AllowedScopes:     []string{ScopeOnce},
			Reason:            reason,
		}
	}

	// OD-50 / OD-77: Sensitive-Read Mark overlay.
	// Once D-C2+ data has been read from storage/external, any action (including reads)
	// targeting an off-task destination requires approval and CANNOT be bypassed by site_until.
	sensitiveOffTask := false
	if req.SensitiveReadMark {
		if !IsDestinationAllowed(host, dest, req.AllowedDests) {
			sensitiveOffTask = true
		}
	}

	if sensitiveOffTask {
		if req.Store != nil && req.Store.HasThisRunGrant(req.RunID, req.ToolName, actionKind, dest, req.ExternalReadMark, true) {
			return ActionDecision{
				Verdict:           VerdictAllow,
				EffectiveAutonomy: eff,
				Reason:            "allowed by this_run grant covering sensitive-read state",
				MatchedGrant:      ScopeThisRun,
			}
		}
		return ActionDecision{
			Verdict:           VerdictRequireApproval,
			EffectiveAutonomy: eff,
			AlwaysApprove:     false,
			AllowedScopes:     []string{ScopeOnce, ScopeThisRun},
			Reason:            "sensitive-read mark requires approval for off-task destination (OD-50)",
		}
	}

	// SR-11 / OD-76: External-Read Mark overlay.
	// External writes require approval even at L3 unless covered by an exact active
	// site_until grant bound to (agent, tool, action_kind, host, destination) (OD-130)
	// or a this_run grant created after external read.
	isExternalWrite := risk != manifest.RiskTierRead && (req.IsExternalWrite || IsExternalSendKind(actionKind) || risk == manifest.RiskTierIrreversibleWrite || host != "" || dest != "")
	if req.ExternalReadMark && isExternalWrite {
		if req.Store != nil {
			if req.Store.HasThisRunGrant(req.RunID, req.ToolName, actionKind, dest, true, req.SensitiveReadMark) {
				return ActionDecision{
					Verdict:           VerdictAllow,
					EffectiveAutonomy: eff,
					Reason:            "allowed by this_run grant covering external-read state",
					MatchedGrant:      ScopeThisRun,
				}
			}
			if req.Store.HasActiveSiteGrant(req.WorkspaceID, req.AgentID, req.ToolName, actionKind, host, dest, now) {
				return ActionDecision{
					Verdict:           VerdictAllow,
					EffectiveAutonomy: eff,
					Reason:            "allowed by active exact site_until grant (OD-130)",
					MatchedGrant:      ScopeSiteUntil,
				}
			}
			if req.Store.HasExactAlwaysGrant(req.WorkspaceID, req.AgentID, req.ToolName, actionKind, host, dest) {
				return ActionDecision{
					Verdict:           VerdictAllow,
					EffectiveAutonomy: eff,
					Reason:            "allowed by exact always grant covering destination",
					MatchedGrant:      ScopeAlways,
				}
			}
		}
		return ActionDecision{
			Verdict:           VerdictRequireApproval,
			EffectiveAutonomy: eff,
			AlwaysApprove:     false,
			AllowedScopes:     []string{ScopeOnce, ScopeThisRun, ScopeSiteUntil, ScopeAlways},
			Reason:            "external-read mark forces approval on external write even at L3 (SR-11, OD-76)",
		}
	}

	// Policy ask-first overlay.
	needsApproval := req.PolicyAskFirst
	reason := "action requires approval by policy ask_first"

	// Base L0..L3 autonomy matrix.
	if !needsApproval {
		switch risk {
		case manifest.RiskTierRead:
			return ActionDecision{
				Verdict:           VerdictAllow,
				EffectiveAutonomy: eff,
				Reason:            fmt.Sprintf("read action allowed at %s", eff),
			}
		case manifest.RiskTierReversibleWrite:
			if eff == manifest.AutonomyL2 || eff == manifest.AutonomyL3 {
				return ActionDecision{
					Verdict:           VerdictAllow,
					EffectiveAutonomy: eff,
					Reason:            fmt.Sprintf("reversible write allowed at %s", eff),
				}
			}
			needsApproval = true
			reason = fmt.Sprintf("reversible write requires approval at %s (OD-07)", eff)
		case manifest.RiskTierIrreversibleWrite:
			if eff == manifest.AutonomyL3 && req.AutoAllowedAtL3 {
				return ActionDecision{
					Verdict:           VerdictAllow,
					EffectiveAutonomy: eff,
					Reason:            "explicitly auto-allowed irreversible write at L3",
				}
			}
			needsApproval = true
			reason = fmt.Sprintf("irreversible write requires approval at %s (OD-07)", eff)
		default:
			needsApproval = true
			reason = "unknown risk tier requires approval"
		}
	}

	// Check active scoped grants (non-always-approve only).
	if needsApproval && req.Store != nil {
		if req.Store.HasThisRunGrant(req.RunID, req.ToolName, actionKind, dest, req.ExternalReadMark, req.SensitiveReadMark) {
			return ActionDecision{
				Verdict:           VerdictAllow,
				EffectiveAutonomy: eff,
				Reason:            "allowed by active this_run grant",
				MatchedGrant:      ScopeThisRun,
			}
		}
		if req.Store.HasActiveSiteGrant(req.WorkspaceID, req.AgentID, req.ToolName, actionKind, host, dest, now) {
			return ActionDecision{
				Verdict:           VerdictAllow,
				EffectiveAutonomy: eff,
				Reason:            "allowed by active exact site_until grant (OD-130)",
				MatchedGrant:      ScopeSiteUntil,
			}
		}
		if req.Store.HasAlwaysGrant(req.WorkspaceID, req.AgentID, req.ToolName, actionKind) {
			return ActionDecision{
				Verdict:           VerdictAllow,
				EffectiveAutonomy: eff,
				Reason:            "allowed by persistent always grant",
				MatchedGrant:      ScopeAlways,
			}
		}
	}

	return ActionDecision{
		Verdict:           VerdictRequireApproval,
		EffectiveAutonomy: eff,
		AlwaysApprove:     false,
		AllowedScopes:     []string{ScopeOnce, ScopeThisRun, ScopeSiteUntil, ScopeAlways},
		Reason:            reason,
	}
}

// NormalizeHost extracts a canonical lowercased host (without trailing dot or port)
// from either a bare host string or a full URL. Subdomains are preserved distinctly (OD-130).
func NormalizeHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		}
	}
	// If it looks like an email recipient (user@domain), extract the domain part as host.
	if at := strings.LastIndex(s, "@"); at > 0 && at < len(s)-1 && !strings.Contains(s, "/") {
		return strings.TrimSuffix(strings.ToLower(s[at+1:]), ".")
	}
	// Strip path if any (e.g. "api.example.com/v1/send").
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		s = s[:slash]
	}
	// Strip port if single colon.
	if strings.Count(s, ":") == 1 {
		if colon := strings.LastIndexByte(s, ':'); colon > 0 {
			s = s[:colon]
		}
	}
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
}

// IsDestinationAllowed reports whether (host, dest) matches an explicitly allowed
// destination entry for OD-50 sensitive-read enforcement.
func IsDestinationAllowed(host, dest string, allowed []string) bool {
	if host == "" && dest == "" {
		return true
	}
	normHost := NormalizeHost(host)
	if normHost == "" {
		normHost = NormalizeHost(dest)
	}
	normDest := strings.ToLower(strings.TrimSpace(dest))

	for _, entry := range allowed {
		e := strings.ToLower(strings.TrimSpace(entry))
		if e == "" || e == "*" || e == "*.*" {
			continue
		}
		if normDest != "" && normDest == e {
			return true
		}
		eHost := NormalizeHost(e)
		if normHost != "" && eHost != "" && normHost == eHost {
			return true
		}
	}
	return false
}

// CanonicalJSON serializes v into deterministic canonical JSON with sorted object keys,
// no extraneous whitespace, no HTML escaping, and normalized -0 numbers.
func CanonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := encodeCanonical(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func encodeCanonical(buf *bytes.Buffer, v any) error {
	if v == nil {
		buf.WriteString("null")
		return nil
	}
	switch x := v.(type) {
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
		return nil
	case string:
		writeJSONString(buf, x)
		return nil
	case json.Number:
		f, err := x.Float64()
		if err != nil {
			return fmt.Errorf("canonicaljson: invalid number %q: %w", x, err)
		}
		return encodeFloat(buf, f)
	case float64:
		return encodeFloat(buf, x)
	case float32:
		return encodeFloat(buf, float64(x))
	case int:
		buf.WriteString(strconv.FormatInt(int64(x), 10))
		return nil
	case int8:
		buf.WriteString(strconv.FormatInt(int64(x), 10))
		return nil
	case int16:
		buf.WriteString(strconv.FormatInt(int64(x), 10))
		return nil
	case int32:
		buf.WriteString(strconv.FormatInt(int64(x), 10))
		return nil
	case int64:
		buf.WriteString(strconv.FormatInt(x, 10))
		return nil
	case uint:
		buf.WriteString(strconv.FormatUint(uint64(x), 10))
		return nil
	case uint8:
		buf.WriteString(strconv.FormatUint(uint64(x), 10))
		return nil
	case uint16:
		buf.WriteString(strconv.FormatUint(uint64(x), 10))
		return nil
	case uint32:
		buf.WriteString(strconv.FormatUint(uint64(x), 10))
		return nil
	case uint64:
		buf.WriteString(strconv.FormatUint(x, 10))
		return nil
	case map[string]any:
		return encodeStringMap(buf, x)
	case map[string]string:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJSONString(buf, k)
			buf.WriteByte(':')
			writeJSONString(buf, x[k])
		}
		buf.WriteByte('}')
		return nil
	case []any:
		buf.WriteByte('[')
		for i, elem := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := encodeCanonical(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
		return nil
	default:
		rv := reflect.ValueOf(v)
		if rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array {
			if rv.Kind() == reflect.Slice && rv.IsNil() {
				buf.WriteString("null")
				return nil
			}
			buf.WriteByte('[')
			for i := 0; i < rv.Len(); i++ {
				if i > 0 {
					buf.WriteByte(',')
				}
				if err := encodeCanonical(buf, rv.Index(i).Interface()); err != nil {
					return err
				}
			}
			buf.WriteByte(']')
			return nil
		}
		// Round-trip arbitrary structs/maps via json.Marshal -> generic map/slice.
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var generic any
		if err := dec.Decode(&generic); err != nil {
			return err
		}
		return encodeCanonical(buf, generic)
	}
}

func encodeStringMap(buf *bytes.Buffer, m map[string]any) error {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	buf.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			buf.WriteByte(',')
		}
		writeJSONString(buf, k)
		buf.WriteByte(':')
		if err := encodeCanonical(buf, m[k]); err != nil {
			return err
		}
	}
	buf.WriteByte('}')
	return nil
}

func encodeFloat(buf *bytes.Buffer, f float64) error {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return errors.New("canonicaljson: NaN and Inf are forbidden")
	}
	if f == 0 {
		buf.WriteByte('0')
		return nil
	}
	buf.WriteString(strconv.FormatFloat(f, 'f', -1, 64))
	return nil
}

func writeJSONString(buf *bytes.Buffer, s string) {
	var tmp bytes.Buffer
	enc := json.NewEncoder(&tmp)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	out := bytes.TrimSuffix(tmp.Bytes(), []byte{'\n'})
	buf.Write(out)
}

// ArgsHash computes the deterministic canonical SHA-256 digest of action arguments
// (OD-43, QA-20). Nil and empty argument maps both canonicalize to "{}".
func ArgsHash(args map[string]any) string {
	if args == nil {
		args = map[string]any{}
	}
	canonical, err := CanonicalJSON(args)
	if err != nil {
		// Fail closed with distinct hash prefix if arguments contain non-JSON values (NaN/Inf).
		sum := sha256.Sum256([]byte("invalid:" + err.Error()))
		return "sha256:invalid:" + hex.EncodeToString(sum[:])
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// VerifyArgsHash compares expectedHash with the canonical SHA-256 hash of args
// in constant time. Rejects empty hashes or any 1-byte argument mutation (OD-43, QA-20).
func VerifyArgsHash(expectedHash string, args map[string]any) bool {
	if expectedHash == "" || strings.HasPrefix(expectedHash, "sha256:invalid:") {
		return false
	}
	actual := ArgsHash(args)
	return subtle.ConstantTimeCompare([]byte(expectedHash), []byte(actual)) == 1
}

// SiteGrant represents a time-bounded (max 7d TTL, OD-88) approval grant strictly
// bound to exact (workspace, agent, tool, action_kind, host, destination) (OD-130).
type SiteGrant struct {
	GrantID     string              `json:"grant_id"`
	WorkspaceID string              `json:"workspace_id"`
	AgentID     string              `json:"agent_id"`
	ToolName    string              `json:"tool_name"`
	ActionKind  manifest.ActionKind `json:"action_kind"`
	Host        string              `json:"host"`
	Destination string              `json:"destination"`
	CreatedAt   time.Time           `json:"created_at"`
	ExpiresAt   time.Time           `json:"expires_at"`
}

// ThisRunGrant represents an approval scoped strictly to a single Run.
type ThisRunGrant struct {
	RunID             string              `json:"run_id"`
	ToolName          string              `json:"tool_name"`
	ActionKind        manifest.ActionKind `json:"action_kind"`
	Destination       string              `json:"destination"`
	WithExternalRead  bool                `json:"with_external_read"`
	WithSensitiveRead bool                `json:"with_sensitive_read"`
}

// AlwaysGrant represents a persistent workspace+agent+tool approval grant
// for non-always-approve actions (D-93 actions can NEVER use always scope).
type AlwaysGrant struct {
	GrantID     string              `json:"grant_id"`
	WorkspaceID string              `json:"workspace_id"`
	AgentID     string              `json:"agent_id"`
	ToolName    string              `json:"tool_name"`
	ActionKind  manifest.ActionKind `json:"action_kind"`
	Host        string              `json:"host,omitempty"`
	Destination string              `json:"destination,omitempty"`
	CreatedAt   time.Time           `json:"created_at"`
}

// GrantStore tracks site_until grants, always grants, this_run grants, and approved_recipients in memory.
type GrantStore struct {
	mu                 sync.RWMutex
	siteGrants         map[string]SiteGrant   // grantID -> SiteGrant
	alwaysGrants       map[string]AlwaysGrant // grantID -> AlwaysGrant
	runGrants          map[string][]ThisRunGrant
	approvedRecipients map[string]struct{} // key: wsID\x00agentID\x00recipient
}

// NewGrantStore creates an empty thread-safe GrantStore.
func NewGrantStore() *GrantStore {
	return &GrantStore{
		siteGrants:         make(map[string]SiteGrant),
		alwaysGrants:       make(map[string]AlwaysGrant),
		runGrants:          make(map[string][]ThisRunGrant),
		approvedRecipients: make(map[string]struct{}),
	}
}

func normalizeActionKind(k manifest.ActionKind) manifest.ActionKind {
	norm := strings.ToLower(strings.TrimSpace(string(k)))
	if norm == "" {
		return manifest.ActionKindNone
	}
	return manifest.ActionKind(norm)
}

// AddSiteGrant registers a site_until grant after enforcing:
//   - Non-empty agent, tool, host, destination
//   - Non-always-approve action kind (D-93: only "none" or "external_send" allowed)
//   - Strict max 7-day TTL (OD-88)
func (s *GrantStore) AddSiteGrant(g SiteGrant) error {
	if s == nil {
		return ErrInvalidGrant
	}
	g.ActionKind = normalizeActionKind(g.ActionKind)
	g.Host = NormalizeHost(g.Host)
	if g.Host == "" {
		g.Host = NormalizeHost(g.Destination)
	}
	g.Destination = strings.TrimSpace(g.Destination)
	if g.AgentID == "" || g.ToolName == "" || g.Host == "" || g.Destination == "" {
		return fmt.Errorf("%w: agent_id, tool_name, host, and destination are required", ErrInvalidGrant)
	}
	if IsAlwaysApprove(g.ActionKind, false) {
		return ErrAlwaysApproveOnly
	}
	if g.CreatedAt.IsZero() {
		g.CreatedAt = time.Now().UTC()
	}
	if g.ExpiresAt.IsZero() {
		g.ExpiresAt = g.CreatedAt.Add(MaxSiteGrantTTL)
	}
	if !g.ExpiresAt.After(g.CreatedAt) {
		return fmt.Errorf("%w: expires_at must be after created_at", ErrInvalidGrant)
	}
	if g.ExpiresAt.Sub(g.CreatedAt) > MaxSiteGrantTTL {
		return ErrGrantTTLExceeded
	}
	if g.GrantID == "" {
		g.GrantID = fmt.Sprintf("%s|%s|%s|%s|%s|%s", g.WorkspaceID, g.AgentID, g.ToolName, g.ActionKind, g.Host, g.Destination)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.siteGrants[g.GrantID] = g
	if IsExternalSendKind(g.ActionKind) {
		s.approvedRecipients[recipientKey(g.WorkspaceID, g.AgentID, g.Destination)] = struct{}{}
	}
	return nil
}

// HasActiveSiteGrant checks for an unexpired site_until grant matching the exact
// 6-tuple (workspace, agent, tool, action_kind, host, destination) (OD-130).
// Subdomains do NOT match parent domains; different destinations do NOT match.
func (s *GrantStore) HasActiveSiteGrant(workspaceID, agentID, toolName string, actionKind manifest.ActionKind, host, destination string, now time.Time) bool {
	if s == nil {
		return false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	normKind := normalizeActionKind(actionKind)
	normHost := NormalizeHost(host)
	if normHost == "" {
		normHost = NormalizeHost(destination)
	}
	normDest := strings.TrimSpace(destination)
	if normHost == "" || normDest == "" {
		return false
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, g := range s.siteGrants {
		if g.WorkspaceID == workspaceID &&
			g.AgentID == agentID &&
			g.ToolName == toolName &&
			g.ActionKind == normKind &&
			g.Host == normHost &&
			g.Destination == normDest &&
			now.Before(g.ExpiresAt) {
			return true
		}
	}
	return false
}

// RevokeSiteGrant immediately removes a site_until grant by ID.
func (s *GrantStore) RevokeSiteGrant(grantID string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.siteGrants, grantID)
}

// AddAlwaysGrant registers a persistent workspace+agent+tool approval grant
// while strictly rejecting D-93 always-approve action kinds (OD-25, OD-117).
func (s *GrantStore) AddAlwaysGrant(g AlwaysGrant) error {
	if s == nil {
		return ErrInvalidGrant
	}
	g.ActionKind = normalizeActionKind(g.ActionKind)
	g.Host = NormalizeHost(g.Host)
	if g.Host == "" {
		g.Host = NormalizeHost(g.Destination)
	}
	g.Destination = strings.TrimSpace(g.Destination)
	if g.AgentID == "" || g.ToolName == "" {
		return fmt.Errorf("%w: agent_id and tool_name are required", ErrInvalidGrant)
	}
	if IsAlwaysApprove(g.ActionKind, false) {
		return ErrAlwaysApproveOnly
	}
	if g.CreatedAt.IsZero() {
		g.CreatedAt = time.Now().UTC()
	}
	if g.GrantID == "" {
		g.GrantID = fmt.Sprintf("%s|%s|%s|%s|%s|%s", g.WorkspaceID, g.AgentID, g.ToolName, g.ActionKind, g.Host, g.Destination)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.alwaysGrants[g.GrantID] = g
	if IsExternalSendKind(g.ActionKind) && g.Destination != "" {
		s.approvedRecipients[recipientKey(g.WorkspaceID, g.AgentID, g.Destination)] = struct{}{}
	}
	return nil
}

// HasAlwaysGrant reports whether a persistent always grant exists for
// (workspaceID, agentID, toolName, actionKind).
func (s *GrantStore) HasAlwaysGrant(workspaceID, agentID, toolName string, actionKind manifest.ActionKind) bool {
	if s == nil || agentID == "" || toolName == "" {
		return false
	}
	normKind := normalizeActionKind(actionKind)
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, g := range s.alwaysGrants {
		if g.WorkspaceID == workspaceID &&
			g.AgentID == agentID &&
			g.ToolName == toolName &&
			g.ActionKind == normKind {
			return true
		}
	}
	return false
}

// HasExactAlwaysGrant reports whether a persistent always grant matches the exact
// 6-tuple (workspace, agent, tool, action_kind, host, destination) for SR-11/OD-130
// enforcement when ExternalReadMark is active.
func (s *GrantStore) HasExactAlwaysGrant(workspaceID, agentID, toolName string, actionKind manifest.ActionKind, host, destination string) bool {
	if s == nil || agentID == "" || toolName == "" {
		return false
	}
	normKind := normalizeActionKind(actionKind)
	normHost := NormalizeHost(host)
	if normHost == "" {
		normHost = NormalizeHost(destination)
	}
	normDest := strings.TrimSpace(destination)
	if normHost == "" || normDest == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, g := range s.alwaysGrants {
		if g.WorkspaceID == workspaceID &&
			g.AgentID == agentID &&
			g.ToolName == toolName &&
			g.ActionKind == normKind &&
			g.Host == normHost &&
			g.Destination == normDest {
			return true
		}
	}
	return false
}

// RevokeAlwaysGrant immediately removes a persistent always grant by ID.
func (s *GrantStore) RevokeAlwaysGrant(grantID string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.alwaysGrants, grantID)
}

// AddThisRunGrant records a grant scoped to a single Run.
func (s *GrantStore) AddThisRunGrant(g ThisRunGrant) {
	if s == nil || g.RunID == "" || g.ToolName == "" {
		return
	}
	g.ActionKind = normalizeActionKind(g.ActionKind)
	g.Destination = strings.TrimSpace(g.Destination)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.runGrants[g.RunID] = append(s.runGrants[g.RunID], g)
}

// HasThisRunGrant reports whether an active this_run grant matches (runID, toolName, actionKind, destination)
// and covers the current externalRead/sensitiveRead taint state.
func (s *GrantStore) HasThisRunGrant(runID, toolName string, actionKind manifest.ActionKind, destination string, externalRead, sensitiveRead bool) bool {
	if s == nil || runID == "" {
		return false
	}
	normKind := normalizeActionKind(actionKind)
	normDest := strings.TrimSpace(destination)

	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, g := range s.runGrants[runID] {
		if g.ToolName == toolName &&
			g.ActionKind == normKind &&
			g.Destination == normDest &&
			(!externalRead || g.WithExternalRead) &&
			(!sensitiveRead || g.WithSensitiveRead) {
			return true
		}
	}
	return false
}

// ClearRunGrants removes all this_run grants associated with a terminated Run.
func (s *GrantStore) ClearRunGrants(runID string) {
	if s == nil || runID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.runGrants, runID)
}

// ApproveRecipient records a recipient as previously approved for (workspace, agent).
func (s *GrantStore) ApproveRecipient(workspaceID, agentID, recipient string) {
	if s == nil || strings.TrimSpace(recipient) == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.approvedRecipients[recipientKey(workspaceID, agentID, recipient)] = struct{}{}
}

// IsRecipientApproved reports whether a recipient was previously approved for (workspace, agent).
func (s *GrantStore) IsRecipientApproved(workspaceID, agentID, recipient string) bool {
	if s == nil || strings.TrimSpace(recipient) == "" {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.approvedRecipients[recipientKey(workspaceID, agentID, recipient)]
	return ok
}

func recipientKey(workspaceID, agentID, recipient string) string {
	return workspaceID + "\x00" + agentID + "\x00" + strings.ToLower(strings.TrimSpace(recipient))
}

// ApprovedRecipientRecord represents a persisted D-49 approved recipient entry (F-312).
type ApprovedRecipientRecord struct {
	WorkspaceID string `json:"workspace_id"`
	AgentID     string `json:"agent_id"`
	Recipient   string `json:"recipient"`
}

// GrantSnapshot captures durable D-49 (approved_recipients) and D-52 (site_grants & always_grants) state (F-312).
type GrantSnapshot struct {
	SiteGrants         []SiteGrant               `json:"site_grants,omitempty"`
	AlwaysGrants       []AlwaysGrant             `json:"always_grants,omitempty"`
	ApprovedRecipients []ApprovedRecipientRecord `json:"approved_recipients,omitempty"`
}

// ExportSnapshot returns a serializable copy of all persistent grants and approved recipients (F-312).
func (s *GrantStore) ExportSnapshot() GrantSnapshot {
	if s == nil {
		return GrantSnapshot{}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	snap := GrantSnapshot{
		SiteGrants:         make([]SiteGrant, 0, len(s.siteGrants)),
		AlwaysGrants:       make([]AlwaysGrant, 0, len(s.alwaysGrants)),
		ApprovedRecipients: make([]ApprovedRecipientRecord, 0, len(s.approvedRecipients)),
	}
	for _, g := range s.siteGrants {
		snap.SiteGrants = append(snap.SiteGrants, g)
	}
	for _, g := range s.alwaysGrants {
		snap.AlwaysGrants = append(snap.AlwaysGrants, g)
	}
	for k := range s.approvedRecipients {
		parts := strings.SplitN(k, "\x00", 3)
		if len(parts) == 3 {
			snap.ApprovedRecipients = append(snap.ApprovedRecipients, ApprovedRecipientRecord{
				WorkspaceID: parts[0],
				AgentID:     parts[1],
				Recipient:   parts[2],
			})
		}
	}
	return snap
}

// ImportSnapshot restores persisted D-49 and D-52 grants on engine startup (F-312).
func (s *GrantStore) ImportSnapshot(snap GrantSnapshot) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, g := range snap.SiteGrants {
		if g.GrantID == "" {
			g.GrantID = fmt.Sprintf("%s|%s|%s|%s|%s|%s", g.WorkspaceID, g.AgentID, g.ToolName, g.ActionKind, g.Host, g.Destination)
		}
		s.siteGrants[g.GrantID] = g
	}
	for _, g := range snap.AlwaysGrants {
		if g.GrantID == "" {
			g.GrantID = fmt.Sprintf("%s|%s|%s|%s|%s|%s", g.WorkspaceID, g.AgentID, g.ToolName, g.ActionKind, g.Host, g.Destination)
		}
		s.alwaysGrants[g.GrantID] = g
	}
	for _, r := range snap.ApprovedRecipients {
		if r.Recipient != "" {
			s.approvedRecipients[recipientKey(r.WorkspaceID, r.AgentID, r.Recipient)] = struct{}{}
		}
	}
}

// ListRunGrants returns a copy of all active this_run grants for runID (for checkpointing, F-307).
func (s *GrantStore) ListRunGrants(runID string) []ThisRunGrant {
	if s == nil || runID == "" {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	list := s.runGrants[runID]
	if len(list) == 0 {
		return nil
	}
	out := make([]ThisRunGrant, len(list))
	copy(out, list)
	return out
}

// RestoreRunGrants restores checkpointed this_run grants for runID on startup recovery (F-307).
func (s *GrantStore) RestoreRunGrants(runID string, grants []ThisRunGrant) {
	if s == nil || runID == "" || len(grants) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]ThisRunGrant, len(grants))
	copy(cp, grants)
	s.runGrants[runID] = cp
}

// PurgeAgent removes all persistent site_until grants, always grants, and approved recipients
// scoped to (workspaceID, agentID) during F-103 agent cascade deletion.
func (s *GrantStore) PurgeAgent(workspaceID, agentID string) {
	if s == nil || workspaceID == "" || agentID == "" {
		return
	}
	prefix := workspaceID + "\x00" + agentID + "\x00"
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, g := range s.siteGrants {
		if g.WorkspaceID == workspaceID && g.AgentID == agentID {
			delete(s.siteGrants, id)
		}
	}
	for id, g := range s.alwaysGrants {
		if g.WorkspaceID == workspaceID && g.AgentID == agentID {
			delete(s.alwaysGrants, id)
		}
	}
	for k := range s.approvedRecipients {
		if strings.HasPrefix(k, prefix) {
			delete(s.approvedRecipients, k)
		}
	}
}
