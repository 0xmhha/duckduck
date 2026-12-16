// SPDX-License-Identifier: AGPL-3.0-only
// Package pluginhost implements CP-27 (Plugin Execution Host):
//   - declarative HTTP execution strictly via egress /egress/v1/http/proxy (DP-09)
//   - web_read execution strictly via sandboxd /sandbox/v1/web-read (F-520)
//   - container MCP stdio execution strictly via sandboxd /sandbox/v1/mcp-exec (ADR-005)
//   - core /internal/v1/plugin/check with 30s cache + invalidation hook (OD-14, OD-60, OD-160, QA-13)
//   - GP-4 VerdictProof enforcement (QA-20, ADR-015)
//   - OD-12 slot execution modes (exclusive model with Priority failover, waterfall guard, merge knowledge)
package pluginhost

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	keysengine "github.com/0xmhha/duckduck/internal/contracts/keysclient/engine"
	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

const (
	PathEgressHTTPProxy = "/egress/v1/http/proxy"
	PathSandboxWebRead  = "/sandbox/v1/web-read"
	PathSandboxMCPExec  = "/sandbox/v1/mcp-exec"
	PathCorePluginCheck = "/internal/v1/plugin/check"

	ActionEgressHTTPProxy = "http.proxy"
	ActionSandboxWebRead  = "sandbox.web_read"
	ActionSandboxMCPExec  = "sandbox.mcp_exec"
	ActionCorePluginCheck = "plugin.check"

	DefaultVerifyCacheTTL   = 30 * time.Second
	DefaultPluginCheckLimit = 2 * time.Second
	DefaultMCPTimeoutSec    = 30
	ProofClockSkewSec       = 5
)

var (
	ErrInvalidGP4Proof    = errors.New("pluginhost: invalid, expired, or missing GP-4 verdict proof (QA-20)")
	ErrPluginVerifyFailed = errors.New("pluginhost: plugin check via core failed (fail-closed, QA-13)")
	ErrPluginBlocked      = errors.New("pluginhost: plugin is revoked, suspended, or unconsented (OD-14, OD-60)")
	ErrAdapterNotEnabled  = errors.New("pluginhost: plugin runtime adapter is not enabled")
	ErrNoIsolation        = errors.New("pluginhost: sandbox reported no_isolation; refusing container execution (OD-65, OD-166)")
	ErrSiteBlocked        = errors.New("pluginhost: target site blocked automation or presented CAPTCHA (OD-126)")
	ErrGuardBlocked       = errors.New("pluginhost: guard blocked request; failover forbidden (QA-15)")
	ErrMissingPeerClient  = errors.New("pluginhost: required peer role client is not configured")
	ErrTransientUpstream  = errors.New("pluginhost: transient upstream failure")
)

// PluginBlockedError carries the exact plugin status that caused immediate blocking.
type PluginBlockedError struct {
	PluginID string
	Status   string
	Reason   string
}

func (e *PluginBlockedError) Error() string {
	return fmt.Sprintf("%s: plugin=%s status=%s reason=%s", ErrPluginBlocked, e.PluginID, e.Status, e.Reason)
}

func (e *PluginBlockedError) Unwrap() error { return ErrPluginBlocked }

// ProofVerifyFunc verifies a VerdictProof signature against the guard Ed25519 public key.
type ProofVerifyFunc func(pub ed25519.PublicKey, proof *rpc.VerdictProof) bool

// Config configures the PluginHost peer clients and hooks.
type Config struct {
	EgressClient    *serviceauth.UDSClient
	SandboxdClient  *serviceauth.UDSClient
	CoreClient      *serviceauth.UDSClient
	KeysClient      *keysengine.Client
	VerifyCacheTTL  time.Duration
	PluginCheckTTL  time.Duration // timeout per core check RPC (default 2s)
	Now             func() time.Time
	CustomProofFunc ProofVerifyFunc
}

type pluginCacheKey struct {
	WorkspaceID  string
	AgentID      string
	PluginID     string
	MarketName   string
	Version      string
	PluginDigest string
	ToolName     string
}

type pluginCacheEntry struct {
	resp      rpc.PluginCheckResp
	expiresAt time.Time
}

// Host is CP-27: the isolated plugin execution host inside the engine role.
type Host struct {
	egress     *serviceauth.UDSClient
	sandboxd   *serviceauth.UDSClient
	core       *serviceauth.UDSClient
	keys       *keysengine.Client
	cacheTTL   time.Duration
	checkLimit time.Duration
	nowFn      func() time.Time
	verifyFn   ProofVerifyFunc

	cacheMu sync.RWMutex
	cache   map[pluginCacheKey]pluginCacheEntry

	pubKeyMu  sync.RWMutex
	pubKeys   map[string]ed25519.PublicKey
	pubKeyExp map[string]int64
}

// New creates a new CP-27 PluginHost.
func New(cfg Config) *Host {
	ttl := cfg.VerifyCacheTTL
	if ttl <= 0 {
		ttl = DefaultVerifyCacheTTL
	}
	checkLimit := cfg.PluginCheckTTL
	if checkLimit <= 0 {
		checkLimit = DefaultPluginCheckLimit
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	verifyFn := cfg.CustomProofFunc
	if verifyFn == nil {
		verifyFn = DefaultVerifyProofSignature
	}
	return &Host{
		egress:     cfg.EgressClient,
		sandboxd:   cfg.SandboxdClient,
		core:       cfg.CoreClient,
		keys:       cfg.KeysClient,
		cacheTTL:   ttl,
		checkLimit: checkLimit,
		nowFn:      nowFn,
		verifyFn:   verifyFn,
		cache:      make(map[pluginCacheKey]pluginCacheEntry),
		pubKeys:    make(map[string]ed25519.PublicKey),
		pubKeyExp:  make(map[string]int64),
	}
}

// ToolExecRequest carries a single guarded tool invocation into CP-27.
type ToolExecRequest struct {
	WorkspaceID    string
	AgentID        string
	RunID          string
	StepID         string
	Block          rpc.RuntimeBlock
	ToolName       string
	Destination    string
	Arguments      map[string]any
	AllowedDomains []string
	GP4Proof       *rpc.VerdictProof
	IdempotencyKey string             // F-321 platform-generated idempotency key
	TimeoutSec     int
	Locale         string             // F-521 workspace locale (D-03)
	Timezone       string             // F-521 workspace timezone (D-03)
	BrowserMode    bool               // F-521 isolated headless browser mode
	RunGrade       manifest.DataClass // F-615 current Run sensitivity grade
	DryRun         bool               // F-603 side-effect-free dry-run preview mode
}

// ToolExecResult is the sanitized output and provenance returned by CP-27.
type ToolExecResult struct {
	Output        string
	Provenance    manifest.Provenance
	DataClass     manifest.DataClass
	Suspicion     bool
	SandboxUsed   bool
	Simulated     bool
	IsolationUsed rpc.IsolationMode
}

// IsPlatformPlugin reports whether pluginID is a built-in platform block
// that does not require external marketplace revocation/consent lookup.
func IsPlatformPlugin(pluginID string) bool {
	p := strings.TrimSpace(pluginID)
	return p == "" || strings.HasPrefix(p, "platform/") || strings.HasPrefix(p, "duckduck.platform/")
}

// InvalidatePlugin immediately evicts cached plugin verification entries for pluginID (OD-160).
// Passing an empty string clears the entire cache.
func (h *Host) InvalidatePlugin(pluginID string) {
	if h == nil {
		return
	}
	h.cacheMu.Lock()
	defer h.cacheMu.Unlock()
	if pluginID == "" {
		clear(h.cache)
		return
	}
	for k := range h.cache {
		if k.PluginID == pluginID {
			delete(h.cache, k)
		}
	}
}

// InvalidateWorkspace evicts all cached plugin verification entries for workspaceID.
func (h *Host) InvalidateWorkspace(workspaceID string) {
	if h == nil {
		return
	}
	h.cacheMu.Lock()
	defer h.cacheMu.Unlock()
	for k := range h.cache {
		if k.WorkspaceID == workspaceID {
			delete(h.cache, k)
		}
	}
}

// CheckPlugin verifies non-platform plugin status & consent via core /internal/v1/plugin/check
// with a 30s cache + invalidation hook (OD-14, OD-60, OD-160, QA-13).
// Fails closed if core is unreachable or if status is revoked, suspended, or unconsented.
func (h *Host) CheckPlugin(ctx context.Context, workspaceID, agentID, pluginID, pluginDigest string) error {
	_, err := h.CheckPluginDetailed(ctx, rpc.PluginCheckReq{
		WorkspaceID:  workspaceID,
		AgentID:      agentID,
		PluginID:     pluginID,
		PluginDigest: pluginDigest,
	})
	return err
}

// CheckPluginDetailed verifies non-platform plugin status, consent, market/version pin,
// and per-tool scope restrictions via core /internal/v1/plugin/check (F-605, F-651, QA-13).
func (h *Host) CheckPluginDetailed(ctx context.Context, req rpc.PluginCheckReq) (*rpc.PluginCheckResp, error) {
	if IsPlatformPlugin(req.PluginID) {
		return &rpc.PluginCheckResp{Allowed: true, Status: "active"}, nil
	}
	if h == nil || h.core == nil {
		return nil, fmt.Errorf("%w: core client unavailable", ErrPluginVerifyFailed)
	}

	key := pluginCacheKey{
		WorkspaceID:  req.WorkspaceID,
		AgentID:      req.AgentID,
		PluginID:     req.PluginID,
		MarketName:   req.MarketName,
		Version:      req.Version,
		PluginDigest: req.PluginDigest,
		ToolName:     req.ToolName,
	}
	now := h.nowFn()

	h.cacheMu.RLock()
	entry, ok := h.cache[key]
	h.cacheMu.RUnlock()
	if ok && now.Before(entry.expiresAt) {
		if err := evaluatePluginCheckResp(req.PluginID, req.ToolName, entry.resp); err != nil {
			return &entry.resp, err
		}
		cp := entry.resp
		return &cp, nil
	}

	checkCtx, cancel := context.WithTimeout(ctx, h.checkLimit)
	defer cancel()

	var resp rpc.PluginCheckResp
	err := h.core.PostJSON(checkCtx, PathCorePluginCheck, ActionCorePluginCheck, req, &resp)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPluginVerifyFailed, err)
	}

	if err := evaluatePluginCheckResp(req.PluginID, req.ToolName, resp); err != nil {
		// Evict any stale entry on block.
		h.InvalidatePlugin(req.PluginID)
		return &resp, err
	}

	h.cacheMu.Lock()
	h.cache[key] = pluginCacheEntry{
		resp:      resp,
		expiresAt: now.Add(h.cacheTTL),
	}
	h.cacheMu.Unlock()
	cp := resp
	return &cp, nil
}

func evaluatePluginCheckResp(pluginID, toolName string, resp rpc.PluginCheckResp) error {
	status := strings.ToLower(strings.TrimSpace(resp.Status))
	switch status {
	case "revoked", "suspended", "unconsented":
		return &PluginBlockedError{PluginID: pluginID, Status: status, Reason: resp.Reason}
	}
	if !resp.Allowed {
		if status == "" {
			status = "denied"
		}
		return &PluginBlockedError{PluginID: pluginID, Status: status, Reason: resp.Reason}
	}
	if isToolDenied(toolName, resp.DeniedTools) {
		reason := strings.TrimSpace(resp.Reason)
		if reason == "" {
			reason = fmt.Sprintf("tool %q is in denied_tools (F-605/F-651)", toolName)
		}
		return &PluginBlockedError{PluginID: pluginID, Status: "tool_denied", Reason: reason}
	}
	return nil
}

func isToolDenied(toolName string, denied []string) bool {
	tn := strings.TrimSpace(toolName)
	if tn == "" || len(denied) == 0 {
		return false
	}
	for _, d := range denied {
		if strings.EqualFold(strings.TrimSpace(d), tn) {
			return true
		}
	}
	return false
}

// VerifyGP4Proof validates structural binding, expiry, and Ed25519 signature of a GP-4 VerdictProof (QA-20).
func (h *Host) VerifyGP4Proof(ctx context.Context, req ToolExecRequest) error {
	p := req.GP4Proof
	if p == nil {
		return fmt.Errorf("%w: nil proof", ErrInvalidGP4Proof)
	}
	if p.GP != rpc.GP4 {
		return fmt.Errorf("%w: expected GP-4, got %q", ErrInvalidGP4Proof, p.GP)
	}
	if p.WorkspaceID != req.WorkspaceID || p.RunID != req.RunID || p.StepID != req.StepID {
		return fmt.Errorf("%w: proof binding mismatch", ErrInvalidGP4Proof)
	}
	if p.Verdict == "" || p.Verdict == rpc.VerdictBlock {
		return fmt.Errorf("%w: non-passing verdict %q", ErrInvalidGP4Proof, p.Verdict)
	}
	nowUnix := h.nowFn().Unix()
	if p.ExpiresAt <= 0 || nowUnix > p.ExpiresAt+ProofClockSkewSec {
		return fmt.Errorf("%w: proof expired", ErrInvalidGP4Proof)
	}
	if len(p.Signature) != ed25519.SignatureSize {
		return fmt.Errorf("%w: invalid signature length %d", ErrInvalidGP4Proof, len(p.Signature))
	}
	if p.RequestHash != "" {
		expectedHash := HashContent(CanonicalActionContent(req))
		if subtle.ConstantTimeCompare([]byte(p.RequestHash), []byte(expectedHash)) != 1 {
			return fmt.Errorf("%w: request_hash mismatch", ErrInvalidGP4Proof)
		}
	}

	// If keys client is wired, fetch and cache the guard public key and verify Ed25519 signature.
	if h != nil && h.keys != nil {
		pub, err := h.getGuardPublicKey(ctx, p.KeyID)
		if err != nil {
			return fmt.Errorf("%w: fetch guard public key: %v", ErrInvalidGP4Proof, err)
		}
		if !h.verifyFn(pub, p) {
			return fmt.Errorf("%w: ed25519 signature verification failed", ErrInvalidGP4Proof)
		}
	}
	return nil
}

func (h *Host) getGuardPublicKey(ctx context.Context, keyID string) (ed25519.PublicKey, error) {
	nowUnix := h.nowFn().Unix()
	if keyID != "" {
		h.pubKeyMu.RLock()
		pub, ok := h.pubKeys[keyID]
		exp := h.pubKeyExp[keyID]
		h.pubKeyMu.RUnlock()
		if ok && len(pub) == ed25519.PublicKeySize && (exp == 0 || nowUnix < exp) {
			return pub, nil
		}
	}

	resp, err := h.keys.GetGuardPublicKey(ctx)
	if err != nil {
		return nil, err
	}
	if resp == nil || len(resp.PublicKey) != ed25519.PublicKeySize {
		return nil, errors.New("invalid guard public key from keys role")
	}
	if keyID != "" && resp.KeyID != "" && resp.KeyID != keyID {
		return nil, fmt.Errorf("guard public key id mismatch: proof=%q keys=%q", keyID, resp.KeyID)
	}

	cacheID := resp.KeyID
	if cacheID == "" {
		cacheID = keyID
	}
	if cacheID != "" {
		h.pubKeyMu.Lock()
		h.pubKeys[cacheID] = append(ed25519.PublicKey(nil), resp.PublicKey...)
		h.pubKeyExp[cacheID] = resp.ExpiresAt
		h.pubKeyMu.Unlock()
	}
	return resp.PublicKey, nil
}

// CanonicalProofPayload returns the exact canonical byte string signed with Ed25519
// by the isolated guard role (ADR-015, shared spec with guard/egress/sandboxd):
//
//	"dd-guard-proof-v1|<gp>|<ws_id>|<run_id>|<step_id>|<req_hash>|<verdict>|<iat>|<exp>"
func CanonicalProofPayload(p *rpc.VerdictProof) string {
	return fmt.Sprintf("dd-guard-proof-v1|%s|%s|%s|%s|%s|%s|%d|%d",
		p.GP, p.WorkspaceID, p.RunID, p.StepID, p.RequestHash, p.Verdict, p.IssuedAt, p.ExpiresAt)
}

// HashContent returns the lowercase hex SHA-256 digest of s.
func HashContent(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// CanonicalActionContent returns the exact canonical payload string inspected at GP-4
// and hash-verified by pluginhost, egress (/egress/v1/http/proxy), and sandboxd
// (/sandbox/v1/web-read, /sandbox/v1/mcp-exec).
func CanonicalActionContent(req ToolExecRequest) string {
	if isWebReadTool(req.ToolName, req.Block) {
		return extractTargetURL(req)
	}
	runtime := resolveEffectiveRuntime(req)
	switch runtime {
	case manifest.RuntimeContainer:
		argsJSON := "{}"
		if len(req.Arguments) > 0 {
			if b, err := json.Marshal(req.Arguments); err == nil {
				argsJSON = string(b)
			}
		}
		return req.ToolName + "|" + argsJSON
	default:
		parts := buildDeclarativeHTTPParts(req)
		if parts.body == "" {
			return parts.method + " " + parts.targetURL
		}
		return parts.method + " " + parts.targetURL + "\n" + parts.body
	}
}

// DefaultVerifyProofSignature verifies an Ed25519 signature on a VerdictProof
// against the DuckDuck dd-guard-proof-v1 canonical signing string.
func DefaultVerifyProofSignature(pub ed25519.PublicKey, p *rpc.VerdictProof) bool {
	if len(pub) != ed25519.PublicKeySize || p == nil || len(p.Signature) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, []byte(CanonicalProofPayload(p)), p.Signature)
}

// ExecuteTool runs a single guarded tool invocation through its isolated adapter:
//   - web_read -> sandboxd /sandbox/v1/web-read
//   - declarative -> egress /egress/v1/http/proxy
//   - container -> sandboxd /sandbox/v1/mcp-exec
//
// Enforces BOTH GP-4 VerdictProof and core /internal/v1/plugin/check before dispatch.
func (h *Host) ExecuteTool(ctx context.Context, req ToolExecRequest) (*ToolExecResult, error) {
	// Gate 1: GP-4 VerdictProof verification (QA-20).
	if err := h.VerifyGP4Proof(ctx, req); err != nil {
		return nil, err
	}

	// Gate 2: Plugin revocation / suspension / consent / per-tool scope verification via core (QA-13, OD-14, OD-60, F-605, F-651).
	checkResp, err := h.CheckPluginDetailed(ctx, rpc.PluginCheckReq{
		WorkspaceID:  req.WorkspaceID,
		AgentID:      req.AgentID,
		PluginID:     req.Block.PluginID,
		MarketName:   req.Block.MarketName,
		Version:      req.Block.PluginVersion,
		PluginDigest: req.Block.PluginDigest,
		ToolName:     req.ToolName,
	})
	if err != nil {
		return nil, err
	}
	if checkResp != nil {
		if isToolDenied(req.Block.Name, checkResp.DeniedTools) || isToolDenied(req.Block.BlockID, checkResp.DeniedTools) {
			return nil, &PluginBlockedError{
				PluginID: req.Block.PluginID,
				Status:   "tool_denied",
				Reason:   fmt.Sprintf("tool %q is denied by plugin scope check", req.ToolName),
			}
		}
		if len(checkResp.EffectiveDomains) > 0 {
			req.AllowedDomains = IntersectAllowlists(req.AllowedDomains, checkResp.EffectiveDomains)
		}
	}

	// Gate 3 (F-603): Deterministic, side-effect-free dry-run preview without calling egress or sandboxd.
	if req.DryRun && req.Block.DryRunSupported {
		return h.execDryRunPreview(req), nil
	}

	// Adapter dispatch:
	if IsWebReadTool(req.ToolName, req.Block) {
		return h.execWebRead(ctx, req)
	}

	runtime := resolveEffectiveRuntime(req)

	// Built-in local platform tools (without a configured external API endpoint)
	// complete cleanly in honest preview/simulation mode AFTER passing Gate 1
	// (real Ed25519 GP-4 proof verification), Gate 2 (CheckPlugin), and CP-22 Approval!
	// Once req.Block.Endpoint is configured, execution routes strictly through egress.
	if isLocalPlatformTool(req, runtime) {
		return h.execLocalPlatformTool(req), nil
	}

	switch runtime {
	case manifest.RuntimeDeclarative:
		return h.execDeclarativeHTTP(ctx, req)
	case manifest.RuntimeContainer:
		return h.execContainerMCP(ctx, req)
	case manifest.RuntimeRemoteMCP, manifest.RuntimeWASM:
		return nil, fmt.Errorf("%w: %s", ErrAdapterNotEnabled, runtime)
	default:
		return nil, fmt.Errorf("%w: %q", ErrAdapterNotEnabled, runtime)
	}
}

// IsWebReadTool reports whether the tool call or runtime block corresponds to
// DuckDuck's built-in safe web-read tool (F-520).
func IsWebReadTool(toolName string, block rpc.RuntimeBlock) bool {
	name := strings.ToLower(strings.TrimSpace(toolName))
	blockName := strings.ToLower(strings.TrimSpace(block.Name))
	blockID := strings.ToLower(strings.TrimSpace(block.BlockID))
	pluginID := strings.ToLower(strings.TrimSpace(block.PluginID))
	return pluginID == "duckduck.platform/safe-web-read" ||
		pluginID == "platform/safe-web-read" ||
		name == "web_read" ||
		name == "safe_web_read" ||
		blockName == "web_read" ||
		blockName == "safe_web_read" ||
		blockID == "web_read" ||
		blockID == "safe_web_read" ||
		strings.Contains(blockName, "웹 페이지 읽기") ||
		strings.Contains(name, "웹 페이지 읽기")
}

func isWebReadTool(toolName string, block rpc.RuntimeBlock) bool {
	return IsWebReadTool(toolName, block)
}

func isLocalPlatformTool(req ToolExecRequest, runtime manifest.PluginRuntime) bool {
	return IsPlatformPlugin(req.Block.PluginID) &&
		strings.TrimSpace(req.Block.Endpoint) == "" &&
		!IsWebReadTool(req.ToolName, req.Block) &&
		req.Block.Runtime != manifest.RuntimeContainer &&
		runtime != manifest.RuntimeContainer &&
		runtime != manifest.RuntimeRemoteMCP &&
		runtime != manifest.RuntimeWASM
}

func (h *Host) execLocalPlatformTool(req ToolExecRequest) *ToolExecResult {
	displayName := strings.TrimSpace(req.Block.Name)
	if displayName == "" {
		displayName = strings.TrimSpace(req.ToolName)
	}
	if displayName == "" {
		displayName = req.Block.BlockID
	}
	argsPreview := "{}"
	if len(req.Arguments) > 0 {
		if b, err := json.Marshal(req.Arguments); err == nil {
			argsPreview = string(b)
		}
	}
	msg := fmt.Sprintf(
		"[플랫폼 내장 도구 시뮬레이션] '%s' 도구가 보안 가드(GP-4/GP-5) 검증과 승인 절차를 안전하게 통과했어요. "+
			"(전달된 인자: %s) 현재 외부 API 엔드포인트가 아직 연결되지 않아 실제 외부 전송 없이 미리보기 결과로 완료했어요. "+
			"보안 센터 또는 블록 설정에서 외부 API 엔드포인트를 연결하면 실제 외부 서비스로 실행돼요.",
		displayName,
		argsPreview,
	)
	return &ToolExecResult{
		Output:     msg,
		Provenance: manifest.ProvenancePlatform,
		DataClass:  manifest.DataClassC0,
		Simulated:  true,
	}
}

func (h *Host) execDryRunPreview(req ToolExecRequest) *ToolExecResult {
	runtime := resolveEffectiveRuntime(req)
	preview := map[string]any{
		"dry_run":     true,
		"tool":        req.ToolName,
		"plugin_id":   req.Block.PluginID,
		"action_kind": req.Block.ActionKind,
		"risk_tier":   req.Block.RiskTier,
		"runtime":     runtime,
	}
	if runtime == manifest.RuntimeDeclarative || (runtime == "" && req.Block.Endpoint != "") {
		parts := buildDeclarativeHTTPParts(req)
		preview["method"] = parts.method
		preview["destination"] = parts.targetURL
		if parts.body != "" {
			preview["body"] = parts.body
		}
	} else {
		dest := strings.TrimSpace(req.Destination)
		if dest == "" {
			dest = extractTargetURL(req)
		}
		preview["destination"] = dest
		if len(req.Arguments) > 0 {
			preview["arguments"] = req.Arguments
		}
	}
	raw, err := json.Marshal(preview)
	if err != nil {
		raw = []byte(`{"dry_run":true}`)
	}
	return &ToolExecResult{
		Output:     string(raw),
		Provenance: manifest.ProvenancePlatform,
		DataClass:  manifest.DataClassC0,
		Simulated:  true,
	}
}

func (h *Host) execWebRead(ctx context.Context, req ToolExecRequest) (*ToolExecResult, error) {
	if h.sandboxd == nil {
		return nil, fmt.Errorf("%w: sandboxd", ErrMissingPeerClient)
	}
	targetURL := extractTargetURL(req)
	allowlist := IntersectAllowlists(req.AllowedDomains, req.Block.AllowedDomains)

	var resp rpc.WebReadResp
	err := h.sandboxd.PostJSON(ctx, PathSandboxWebRead, ActionSandboxWebRead, rpc.WebReadReq{
		WorkspaceID: req.WorkspaceID,
		AgentID:     req.AgentID,
		RunID:       req.RunID,
		StepID:      req.StepID,
		URL:         targetURL,
		Allowlist:   allowlist,
		ProfileName: "web_read",
		BrowserMode: req.BrowserMode || req.Block.BrowserMode,
		Locale:      req.Locale,
		Timezone:    req.Timezone,
		Proof:       req.GP4Proof,
	}, &resp)
	if err != nil {
		return nil, err
	}
	if resp.ServiceBlocked {
		return nil, fmt.Errorf("%w: %s", ErrSiteBlocked, resp.BlockReason)
	}
	output := resp.CleanText
	if resp.Title != "" && output != "" {
		output = resp.Title + "\n\n" + output
	}
	return &ToolExecResult{
		Output:        output,
		Provenance:    manifest.ProvenanceExternal,
		DataClass:     manifest.DataClassC2, // F-403/F-550 safe default for external web content
		Suspicion:     resp.HiddenTextFound,
		SandboxUsed:   true,
		IsolationUsed: resp.IsolationUsed,
	}, nil
}

type declarativeHTTPParts struct {
	method         string
	targetURL      string
	headers        map[string]string
	body           string
	secretBindings map[string]string
}

func buildDeclarativeHTTPParts(req ToolExecRequest) declarativeHTTPParts {
	method := resolveHTTPMethod(req)
	targetURL := resolveDeclarativeURL(req)

	var headers map[string]string
	var secretBindings map[string]string
	var bodySecrets map[string]string

	if len(req.Block.SecretBindings) > 0 {
		for _, slot := range req.Block.SecretBindings {
			secretID := strings.TrimSpace(slot.SecretID)
			if secretID == "" {
				continue
			}
			placeholder := "{{SECRET:" + secretID + "}}"
			if secretBindings == nil {
				secretBindings = make(map[string]string, len(req.Block.SecretBindings))
			}
			secretBindings[placeholder] = secretID

			placement := strings.ToLower(strings.TrimSpace(slot.Placement))
			switch placement {
			case "", "header":
				if headers == nil {
					headers = make(map[string]string)
				}
				hdrName := strings.TrimSpace(slot.HeaderName)
				if hdrName == "" {
					headers["Authorization"] = "Bearer " + placeholder
				} else if strings.EqualFold(hdrName, "Authorization") {
					headers[hdrName] = "Bearer " + placeholder
				} else {
					headers[hdrName] = placeholder
				}
			case "query":
				qParam := strings.TrimSpace(slot.QueryParam)
				if qParam == "" {
					qParam = strings.TrimSpace(slot.SecretRef)
				}
				if qParam == "" {
					qParam = "api_key"
				}
				targetURL = appendQueryPlaceholder(targetURL, qParam, placeholder)
			case "body":
				fieldName := strings.TrimSpace(slot.SecretRef)
				if fieldName == "" {
					fieldName = strings.TrimSpace(slot.QueryParam)
				}
				if fieldName == "" {
					fieldName = strings.TrimSpace(slot.HeaderName)
				}
				if fieldName == "" {
					fieldName = "secret"
				}
				if bodySecrets == nil {
					bodySecrets = make(map[string]string)
				}
				bodySecrets[fieldName] = placeholder
			}
		}
	} else if req.Block.SecretID != "" {
		// Backward compatibility when SecretBindings is empty.
		placeholder := "{{SECRET:" + req.Block.SecretID + "}}"
		secretBindings = map[string]string{placeholder: req.Block.SecretID}
		headers = map[string]string{"Authorization": "Bearer " + placeholder}
	}

	bodyArgs := req.Arguments
	if len(bodySecrets) > 0 && method != "GET" && method != "HEAD" {
		cloned := make(map[string]any, len(req.Arguments)+len(bodySecrets))
		for k, v := range req.Arguments {
			cloned[k] = v
		}
		for k, v := range bodySecrets {
			cloned[k] = v
		}
		bodyArgs = cloned
	}

	body := resolveDeclarativeBody(method, bodyArgs)
	if body != "" {
		if headers == nil {
			headers = map[string]string{}
		}
		headers["Content-Type"] = "application/json"
	}

	return declarativeHTTPParts{
		method:         method,
		targetURL:      targetURL,
		headers:        headers,
		body:           body,
		secretBindings: secretBindings,
	}
}

func appendQueryPlaceholder(rawURL, param, placeholder string) string {
	if rawURL == "" || param == "" || placeholder == "" {
		return rawURL
	}
	pair := url.QueryEscape(param) + "=" + placeholder
	if strings.Contains(rawURL, pair) {
		return rawURL
	}
	base, frag, hasFrag := strings.Cut(rawURL, "#")
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	out := base + sep + pair
	if hasFrag {
		out += "#" + frag
	}
	return out
}

func (h *Host) execDeclarativeHTTP(ctx context.Context, req ToolExecRequest) (*ToolExecResult, error) {
	if h.egress == nil {
		return nil, fmt.Errorf("%w: egress", ErrMissingPeerClient)
	}
	parts := buildDeclarativeHTTPParts(req)
	allowlist := IntersectAllowlists(req.AllowedDomains, req.Block.AllowedDomains)

	var resp rpc.EgressHTTPResp
	err := h.egress.PostJSON(ctx, PathEgressHTTPProxy, ActionEgressHTTPProxy, rpc.EgressHTTPReq{
		WorkspaceID:    req.WorkspaceID,
		RunID:          req.RunID,
		StepID:         req.StepID,
		PluginID:       req.Block.PluginID,
		PluginVersion:  req.Block.PluginVersion,
		Method:         parts.method,
		URL:            parts.targetURL,
		Headers:        parts.headers,
		Body:           parts.body,
		Allowlist:      allowlist,
		SecretBindings: parts.secretBindings,
		IdempotencyKey: req.IdempotencyKey,
		Proof:          req.GP4Proof,
	}, &resp)
	if err != nil {
		return nil, err
	}
	// F-321: HTTP 409 with "already processed" for same Idempotency-Key counts as success.
	if resp.StatusCode == 409 && req.IdempotencyKey != "" &&
		(strings.Contains(strings.ToLower(resp.Body), "already processed") || strings.Contains(strings.ToLower(resp.Body), "idempotent")) {
		return &ToolExecResult{
			Output:     resp.Body,
			Provenance: manifest.ProvenanceExternal,
			DataClass:  manifest.DataClassC1,
		}, nil
	}
	if resp.StatusCode >= 500 || resp.StatusCode == 429 || resp.StatusCode == 408 {
		return nil, fmt.Errorf("%w: upstream HTTP %d", ErrTransientUpstream, resp.StatusCode)
	}
	return &ToolExecResult{
		Output:     resp.Body,
		Provenance: manifest.ProvenanceExternal,
		DataClass:  manifest.DataClassC1,
	}, nil
}

func (h *Host) execContainerMCP(ctx context.Context, req ToolExecRequest) (*ToolExecResult, error) {
	if h.sandboxd == nil {
		return nil, fmt.Errorf("%w: sandboxd", ErrMissingPeerClient)
	}
	// F-540/F-612: Refuse unpinned container image references fail-closed.
	if !strings.Contains(req.Block.ContainerImage, "@sha256:") {
		return nil, fmt.Errorf("pluginhost: container image %q must be digest-pinned (@sha256:...)", req.Block.ContainerImage)
	}
	timeoutSec := req.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = DefaultMCPTimeoutSec
	}
	allowlist := IntersectAllowlists(req.AllowedDomains, req.Block.AllowedDomains)
	var secretRefs []string
	if strings.TrimSpace(req.Block.SecretID) != "" {
		secretRefs = []string{strings.TrimSpace(req.Block.SecretID)}
	}

	var resp rpc.MCPExecResp
	err := h.sandboxd.PostJSON(ctx, PathSandboxMCPExec, ActionSandboxMCPExec, rpc.MCPExecReq{
		WorkspaceID:    req.WorkspaceID,
		AgentID:        req.AgentID,
		RunID:          req.RunID,
		StepID:         req.StepID,
		PluginID:       req.Block.PluginID,
		ProfileName:    "plugin_run",
		Image:          req.Block.ContainerImage,
		Command:        req.Block.ContainerCommand,
		ToolName:       req.ToolName,
		Arguments:      req.Arguments,
		AllowedDomains: allowlist,
		SecretRefs:     secretRefs,
		TimeoutSec:     timeoutSec,
		IdempotencyKey: req.IdempotencyKey,
		Proof:          req.GP4Proof,
	}, &resp)
	if err != nil {
		return nil, err
	}
	// OD-65 / OD-166: refuse container execution results claiming no_isolation.
	if resp.IsolationUsed == rpc.IsolationNone {
		return nil, ErrNoIsolation
	}
	if resp.IsError {
		return nil, fmt.Errorf("pluginhost: mcp tool %q returned error: %s", req.ToolName, resp.Output)
	}
	return &ToolExecResult{
		Output:        resp.Output,
		Provenance:    manifest.ProvenanceExternal,
		DataClass:     manifest.DataClassC2,
		SandboxUsed:   true,
		IsolationUsed: resp.IsolationUsed,
	}, nil
}

func extractTargetURL(req ToolExecRequest) string {
	if req.Arguments != nil {
		if u, ok := req.Arguments["url"].(string); ok && strings.TrimSpace(u) != "" {
			return strings.TrimSpace(u)
		}
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(req.Destination)), "http") {
		return strings.TrimSpace(req.Destination)
	}
	return strings.TrimSpace(req.Block.Endpoint)
}

func resolveDeclarativeURL(req ToolExecRequest) string {
	ep := strings.TrimSpace(req.Block.Endpoint)
	if ep != "" {
		// Substitute simple {arg} placeholders safely using URL path escaping.
		for k, v := range req.Arguments {
			placeholder := "{" + k + "}"
			if strings.Contains(ep, placeholder) {
				ep = strings.ReplaceAll(ep, placeholder, url.PathEscape(fmt.Sprint(v)))
			}
		}
		return ep
	}
	return extractTargetURL(req)
}

func resolveHTTPMethod(req ToolExecRequest) string {
	// F-611: Pin HTTP method to declared manifest HTTPMethod when non-empty;
	// arguments["method"] MUST NOT override the pinned manifest method.
	if pinned := strings.ToUpper(strings.TrimSpace(req.Block.HTTPMethod)); pinned != "" {
		switch pinned {
		case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE":
			return pinned
		}
	}
	if req.Arguments != nil {
		if m, ok := req.Arguments["method"].(string); ok {
			upper := strings.ToUpper(strings.TrimSpace(m))
			switch upper {
			case "GET", "POST", "PUT", "PATCH", "DELETE":
				return upper
			}
		}
	}
	if req.Block.RiskTier == manifest.RiskTierRead {
		return "GET"
	}
	return "POST"
}

func resolveEffectiveRuntime(req ToolExecRequest) manifest.PluginRuntime {
	if req.Block.Runtime != "" {
		return req.Block.Runtime
	}
	if req.Block.Endpoint != "" || strings.HasPrefix(strings.ToLower(req.Destination), "http") {
		return manifest.RuntimeDeclarative
	}
	if req.Block.ContainerImage != "" || len(req.Block.ContainerCommand) > 0 {
		return manifest.RuntimeContainer
	}
	return ""
}

func resolveDeclarativeBody(method string, args map[string]any) string {
	if method == "GET" || method == "HEAD" || len(args) == 0 {
		return ""
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return ""
	}
	return string(raw)
}

// IntersectAllowlists enforces F-435 / F-440 allowlist intersection between the agent
// policy layer and the block/plugin layer.
// Rules:
//   - Wildcards ("*", "*.example.com") and IP literals are always stripped/rejected.
//   - If agentDomains is empty, returns nil (fail-closed: plugins cannot expand beyond an empty agent allowlist).
//   - If blockDomains is empty (e.g., general built-in safe-web-read), returns sanitized agentDomains.
//   - If both layers declare domains, returns strictly agentDomains ∩ blockDomains.
func IntersectAllowlists(agentDomains, blockDomains []string) []string {
	cleanAgent := sanitizeDomainList(agentDomains)
	if len(cleanAgent) == 0 {
		return nil
	}
	if len(blockDomains) == 0 {
		return cleanAgent
	}
	cleanBlock := sanitizeDomainList(blockDomains)
	if len(cleanBlock) == 0 {
		return nil
	}
	blockSet := make(map[string]struct{}, len(cleanBlock))
	for _, d := range cleanBlock {
		blockSet[d] = struct{}{}
	}
	out := make([]string, 0, min(len(cleanAgent), len(cleanBlock)))
	for _, d := range cleanAgent {
		if _, ok := blockSet[d]; ok {
			out = append(out, d)
		}
	}
	slices.Sort(out)
	return out
}

func sanitizeDomainList(list []string) []string {
	seen := make(map[string]struct{}, len(list))
	out := make([]string, 0, len(list))
	for _, item := range list {
		norm := strings.ToLower(strings.TrimSpace(item))
		if norm == "" || strings.Contains(norm, "*") || strings.ContainsAny(norm, " /:\\@") {
			continue
		}
		if net.ParseIP(strings.Trim(norm, "[]")) != nil {
			continue
		}
		if _, ok := seen[norm]; !ok {
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	slices.Sort(out)
	return out
}

// --- OD-12 Slot Execution Modes ---

// ResolveSlotMode returns the canonical OD-12 slot mode for a (slot, kind) pair.
func ResolveSlotMode(slot manifest.Slot, kind manifest.BlockKind) (manifest.SlotMode, bool) {
	return manifest.SlotModeFor(slot, kind)
}

// SelectModelBlocks returns enabled model blocks ordered by ascending Priority
// for OD-12 "exclusive" mode with Priority failover (QA-15).
func SelectModelBlocks(blocks []rpc.RuntimeBlock) []rpc.RuntimeBlock {
	var models []rpc.RuntimeBlock
	for _, b := range blocks {
		if !b.Enabled {
			continue
		}
		if b.Kind != manifest.BlockKindModel {
			continue
		}
		if b.Slot != "" && b.Slot != manifest.SlotThink {
			continue
		}
		models = append(models, b)
	}
	slices.SortStableFunc(models, compareBlockPriority)
	return models
}

// CollectGuardRules returns active custom guard block rules ordered by ascending
// Priority for OD-12 "waterfall" execution. Rules are strictly tighten-only
// ("mask" or "block") so custom guards can NEVER weaken the locked platform guard (OD-03, OD-04).
func CollectGuardRules(blocks []rpc.RuntimeBlock, slot manifest.Slot) []rpc.ExtraGuardRule {
	var guardBlocks []rpc.RuntimeBlock
	for _, b := range blocks {
		if !b.Enabled || b.Kind != manifest.BlockKindGuard {
			continue
		}
		if slot != "" && b.Slot != "" && b.Slot != slot {
			continue
		}
		if strings.TrimSpace(b.GuardPattern) == "" {
			continue
		}
		guardBlocks = append(guardBlocks, b)
	}
	slices.SortStableFunc(guardBlocks, compareBlockPriority)

	rules := make([]rpc.ExtraGuardRule, 0, len(guardBlocks))
	for _, b := range guardBlocks {
		// Tighten-only enforcement (OD-03, OD-04): only mask or block permitted.
		action := b.GuardAction
		if action != rpc.VerdictMask && action != rpc.VerdictBlock {
			action = rpc.VerdictBlock
		}
		rules = append(rules, rpc.ExtraGuardRule{
			BlockID:  b.BlockID,
			Priority: b.Priority,
			Pattern:  b.GuardPattern,
			Action:   action,
		})
	}
	return rules
}

// SelectKnowledgeBlocks returns enabled knowledge blocks ordered by ascending
// Priority for OD-12 "merge" mode.
func SelectKnowledgeBlocks(blocks []rpc.RuntimeBlock) []rpc.RuntimeBlock {
	var kb []rpc.RuntimeBlock
	for _, b := range blocks {
		if !b.Enabled {
			continue
		}
		if b.Kind != manifest.BlockKindKnowledge {
			continue
		}
		if b.Slot != "" && b.Slot != manifest.SlotContext {
			continue
		}
		kb = append(kb, b)
	}
	slices.SortStableFunc(kb, compareBlockPriority)
	return kb
}

// ExecuteModelExclusive executes model blocks in OD-12 "exclusive" priority order
// with failover on transient errors. It IMMEDIATELY stops without failover when
// callFn returns an error wrapping ErrGuardBlocked (QA-15) or context cancellation.
func ExecuteModelExclusive[T any](
	ctx context.Context,
	models []rpc.RuntimeBlock,
	callFn func(ctx context.Context, block rpc.RuntimeBlock) (T, error),
) (result T, usedBlock rpc.RuntimeBlock, failoverUsed bool, err error) {
	if len(models) == 0 {
		var zero T
		return zero, rpc.RuntimeBlock{}, false, errors.New("pluginhost: no enabled model blocks available")
	}
	var lastErr error
	for i, m := range models {
		if ctx.Err() != nil {
			var zero T
			return zero, rpc.RuntimeBlock{}, i > 0, ctx.Err()
		}
		res, callErr := callFn(ctx, m)
		if callErr == nil {
			return res, m, i > 0, nil
		}
		lastErr = callErr
		// Never fail over on guard block or context cancellation (QA-15, QA-07).
		if errors.Is(callErr, ErrGuardBlocked) || errors.Is(callErr, context.Canceled) || errors.Is(callErr, context.DeadlineExceeded) {
			var zero T
			return zero, m, i > 0, callErr
		}
	}
	var zero T
	return zero, rpc.RuntimeBlock{}, len(models) > 1, fmt.Errorf("pluginhost: all %d model blocks failed: %w", len(models), lastErr)
}

func compareBlockPriority(a, b rpc.RuntimeBlock) int {
	if c := cmp.Compare(a.Priority, b.Priority); c != 0 {
		return c
	}
	return cmp.Compare(a.BlockID, b.BlockID)
}
