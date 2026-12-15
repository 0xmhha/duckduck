// SPDX-License-Identifier: AGPL-3.0-only
// Package egress F-510 Single Egress Proxy (CONNECT SNI verification without TLS MITM,
// delegated HTTP requests, 50 distinct hosts/min + 600 req/min rate caps, GP-5 live guard checks)
// and F-513 D-58 Surrogate Map (opaque per-sandbox __dd_secret_<32hex>__ tokens,
// SecretScope ∩ Allowlist binding, OD-63 dev-plugin refusal, wrong-host block + suspicious event,
// response echo swap back to surrogate, immediate revocation).
package egress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/roles/egress/internal/ssrf"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

const (
	// DefaultDistinctHostsPerMin enforces F-505 / F-510 / M-07 distinct host rate cap per sandbox/workspace.
	DefaultDistinctHostsPerMin = 50
	// DefaultSurrogateTTLSecs matches F-504 30-minute M0 maximum sandbox lifetime.
	DefaultSurrogateTTLSecs = 30 * 60
	// tlsExtECH is the TLS Encrypted Client Hello extension type (0xfe0d), blocked in M0 CONNECT tunnels (F-510).
	tlsExtECH = 0xfe0d
)

var (
	ErrSecretDevPluginForbidden = errors.New("ERR_SECRET_DEV_PLUGIN_FORBIDDEN")
	ErrSecretScopeEmpty         = errors.New("ERR_SECRET_SCOPE_EMPTY")
	ErrSNIMismatchOrMissing     = errors.New("ERR_EGRESS_SNI_MISMATCH")
	ErrECHForbidden             = errors.New("ERR_EGRESS_ECH_FORBIDDEN")
	ErrGP5Blocked               = errors.New("ERR_GUARD_GP5_BLOCKED")

	opaqueSurrogateRE = regexp.MustCompile(`__dd_secret_[0-9a-f]{32}__`)
)

// GuardChecker evaluates GP-5 on live container-initiated egress requests (F-510).
type GuardChecker interface {
	Check(ctx context.Context, req rpc.GuardCheckReq) (*rpc.GuardCheckResp, error)
}

type udsGuardClient struct {
	uds *serviceauth.UDSClient
}

// NewUDSGuardClient wraps a serviceauth UDSClient targeting the guard role.
func NewUDSGuardClient(uds *serviceauth.UDSClient) GuardChecker {
	if uds == nil {
		return nil
	}
	return &udsGuardClient{uds: uds}
}

func (c *udsGuardClient) Check(ctx context.Context, req rpc.GuardCheckReq) (*rpc.GuardCheckResp, error) {
	var resp rpc.GuardCheckResp
	if err := c.uds.PostJSON(ctx, "/guard/v1/check", "guard.check", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// CoreAuditClient appends egress security audit events (e.g. plugin_undeclared_domain_blocked) to core.
type CoreAuditClient interface {
	AppendAudit(ctx context.Context, req rpc.AuditAppendReq) error
}

type udsCoreAuditClient struct {
	uds *serviceauth.UDSClient
}

// NewUDSCoreAuditClient wraps a serviceauth UDSClient targeting core /internal/v1/audit/append.
func NewUDSCoreAuditClient(uds *serviceauth.UDSClient) CoreAuditClient {
	if uds == nil {
		return nil
	}
	return &udsCoreAuditClient{uds: uds}
}

func (c *udsCoreAuditClient) AppendAudit(ctx context.Context, req rpc.AuditAppendReq) error {
	var resp rpc.AuditAppendResp
	return c.uds.PostJSON(ctx, "/internal/v1/audit/append", "audit.append", req, &resp)
}

// --- F-513 D-58 Surrogate Map (Proxy-Side Only, Never Plaintext Secrets) ---

type surrogateEntry struct {
	Token       string
	WorkspaceID string
	RunID       string
	SandboxID   string
	PluginID    string
	SecretID    string
	SecretKind  string
	BoundHosts  []string
	Placement   string
	ExpiresAt   time.Time
}

type surrogateStore struct {
	mu      sync.RWMutex
	entries map[string]surrogateEntry // token -> entry
}

func newSurrogateStore() *surrogateStore {
	return &surrogateStore{entries: make(map[string]surrogateEntry)}
}

func (st *surrogateStore) Issue(req rpc.IssueSurrogateReq, now time.Time) (*rpc.IssueSurrogateResp, error) {
	if req.UnverifiedDevMode {
		return nil, fmt.Errorf("%w: secrets are forbidden for unverified/dev plugins (OD-63)", ErrSecretDevPluginForbidden)
	}
	if strings.TrimSpace(req.WorkspaceID) == "" || strings.TrimSpace(req.SecretID) == "" || strings.TrimSpace(req.SandboxID) == "" {
		return nil, fmt.Errorf("%w: workspace_id, sandbox_id, and secret_id are required", ErrSecretUnbound)
	}
	scopeHosts, err := ssrf.NormalizeAllowlist(req.SecretScopeHosts)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid secret_scope_hosts: %v", ErrSecretScopeEmpty, err)
	}
	allowHosts, err := ssrf.NormalizeAllowlist(req.AllowlistHosts)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid allowlist_hosts: %v", ErrSecretScopeEmpty, err)
	}
	bound := intersectHostMaps(scopeHosts, allowHosts)
	if len(bound) == 0 {
		return nil, fmt.Errorf("%w: intersection of secret_scope_hosts and allowlist_hosts is empty (F-513/OD-112)", ErrSecretScopeEmpty)
	}

	var rnd [16]byte
	if _, err := io.ReadFull(rand.Reader, rnd[:]); err != nil {
		return nil, err
	}
	tok := "__dd_secret_" + hex.EncodeToString(rnd[:]) + "__"

	ttl := req.TTLSeconds
	if ttl <= 0 || ttl > DefaultSurrogateTTLSecs {
		ttl = DefaultSurrogateTTLSecs
	}
	exp := now.UTC().Add(time.Duration(ttl) * time.Second)

	st.mu.Lock()
	st.entries[tok] = surrogateEntry{
		Token:       tok,
		WorkspaceID: req.WorkspaceID,
		RunID:       req.RunID,
		SandboxID:   req.SandboxID,
		PluginID:    req.PluginID,
		SecretID:    req.SecretID,
		SecretKind:  req.SecretKind,
		BoundHosts:  bound,
		Placement:   req.Placement,
		ExpiresAt:   exp,
	}
	st.mu.Unlock()

	return &rpc.IssueSurrogateResp{
		SurrogateToken: tok,
		BoundHosts:     bound,
		ExpiresAt:      exp,
	}, nil
}

func (st *surrogateStore) Lookup(token string, now time.Time) (surrogateEntry, bool) {
	st.mu.RLock()
	e, ok := st.entries[token]
	st.mu.RUnlock()
	if !ok || now.UTC().After(e.ExpiresAt) {
		return surrogateEntry{}, false
	}
	return e, true
}

func (st *surrogateStore) Revoke(req rpc.RevokeSurrogateReq) int {
	st.mu.Lock()
	defer st.mu.Unlock()
	removed := 0
	for tok, e := range st.entries {
		match := false
		if req.SandboxID != "" && e.SandboxID == req.SandboxID {
			match = true
		} else if req.SecretID != "" && e.SecretID == req.SecretID && (req.WorkspaceID == "" || e.WorkspaceID == req.WorkspaceID) {
			match = true
		} else if req.PluginID != "" && e.PluginID == req.PluginID && (req.WorkspaceID == "" || e.WorkspaceID == req.WorkspaceID) {
			match = true
		} else if req.WorkspaceID != "" && req.SandboxID == "" && req.SecretID == "" && req.PluginID == "" && e.WorkspaceID == req.WorkspaceID {
			match = true
		}
		if match {
			delete(st.entries, tok)
			removed++
		}
	}
	return removed
}

func intersectHostMaps(a, b map[string]struct{}) []string {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	var out []string
	for h := range a {
		if _, ok := b[h]; ok {
			out = append(out, h)
		}
	}
	slices.Sort(out)
	return out
}

// --- Dual Rate Limiter (600 req/min + 50 distinct hosts/min per sandbox & workspace, F-510/SR-63) ---

type hostRateWindow struct {
	windowStart time.Time
	count       int
	hosts       map[string]struct{}
}

func (s *Server) allowRateAndHost(scopeKey, normHost string) bool {
	if scopeKey == "" {
		scopeKey = "default"
	}
	now := s.now().UTC()
	s.rateMu.Lock()
	defer s.rateMu.Unlock()

	if s.hostRates == nil {
		s.hostRates = make(map[string]*hostRateWindow)
	}
	w, ok := s.hostRates[scopeKey]
	if !ok || now.Sub(w.windowStart) >= time.Minute {
		hosts := make(map[string]struct{}, 8)
		if normHost != "" {
			hosts[normHost] = struct{}{}
		}
		s.hostRates[scopeKey] = &hostRateWindow{
			windowStart: now,
			count:       1,
			hosts:       hosts,
		}
		return true
	}
	if w.count >= s.rateLimit {
		return false
	}
	if normHost != "" {
		if _, seen := w.hosts[normHost]; !seen {
			maxHosts := s.distinctHostLimit
			if maxHosts <= 0 {
				maxHosts = DefaultDistinctHostsPerMin
			}
			if len(w.hosts) >= maxHosts {
				return false
			}
			w.hosts[normHost] = struct{}{}
		}
	}
	w.count++
	return true
}

// --- Surrogate RPC Handlers ---

func (s *Server) handleIssueSurrogate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.IssueSurrogateReq
	if err := decodeJSON(r.Body, 64<<10, &req); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	resp, err := s.surrogates.Issue(req, s.now())
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleRevokeSurrogate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.RevokeSurrogateReq
	if err := decodeJSON(r.Body, 64<<10, &req); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	n := s.surrogates.Revoke(req)
	writeJSON(w, http.StatusOK, rpc.RevokeSurrogateResp{RevokedCount: n})
}

// --- F-513 Opaque Surrogate Scanning, Resolution & Echo Swap ---

type resolvedSecretPair struct {
	surrogate string
	rawBytes  []byte
}

func findOpaqueSurrogates(headers map[string]string, bodyStr, rawQuery string) []string {
	seen := make(map[string]struct{})
	var out []string
	collect := func(text string) {
		if !strings.Contains(text, "__dd_secret_") {
			return
		}
		for _, m := range opaqueSurrogateRE.FindAllString(text, -1) {
			if _, dup := seen[m]; !dup {
				seen[m] = struct{}{}
				out = append(out, m)
			}
		}
	}
	for _, v := range headers {
		collect(v)
	}
	collect(bodyStr)
	collect(rawQuery)
	if unesc, err := url.QueryUnescape(rawQuery); err == nil && unesc != rawQuery {
		collect(unesc)
	}
	return out
}

func (s *Server) resolveOpaqueSurrogates(
	ctx context.Context,
	workspaceID, sandboxID, normHost string,
	headers map[string]string,
	bodyStr, rawQuery string,
) (newBody, newQuery string, pairs []resolvedSecretPair, err error) {
	tokens := findOpaqueSurrogates(headers, bodyStr, rawQuery)
	if len(tokens) == 0 {
		return bodyStr, rawQuery, nil, nil
	}
	if s.keys == nil {
		return bodyStr, rawQuery, nil, fmt.Errorf("%w: keys client unavailable", ErrSecretHostMismatch)
	}

	now := s.now().UTC()
	newBody = bodyStr
	newQuery = rawQuery

	for _, tok := range tokens {
		entry, ok := s.surrogates.Lookup(tok, now)
		if !ok || entry.WorkspaceID != workspaceID || (sandboxID != "" && entry.SandboxID != sandboxID) {
			s.recordSuspiciousSecretEvent(ctx, workspaceID, sandboxID, "", normHost, "unknown_or_revoked_surrogate")
			return newBody, newQuery, pairs, fmt.Errorf("%w: surrogate unknown, expired, or revoked", ErrSecretHostMismatch)
		}
		if !slices.Contains(entry.BoundHosts, normHost) {
			s.recordSuspiciousSecretEvent(ctx, workspaceID, sandboxID, entry.SecretID, normHost, "surrogate_host_mismatch")
			return newBody, newQuery, pairs, fmt.Errorf("%w: surrogate secret %q not bound to host %q", ErrSecretHostMismatch, entry.SecretID, normHost)
		}
		secResp, rErr := s.keys.ReleaseSecret(ctx, rpc.ReleaseSecretReq{
			WorkspaceID: workspaceID,
			SecretID:    entry.SecretID,
			TargetHost:  normHost,
			Purpose:     "egress_proxy_surrogate",
		})
		if rErr != nil {
			s.recordSuspiciousSecretEvent(ctx, workspaceID, sandboxID, entry.SecretID, normHost, "secret_release_denied")
			return newBody, newQuery, pairs, fmt.Errorf("%w: keys denied secret for host %q", ErrSecretHostMismatch, normHost)
		}
		secBytes := []byte(secResp.SecretValue)
		pairs = append(pairs, resolvedSecretPair{surrogate: tok, rawBytes: secBytes})

		secVal := string(secBytes)
		escapedSec := url.QueryEscape(secVal)
		for hk, hv := range headers {
			if strings.Contains(hv, tok) {
				headers[hk] = strings.ReplaceAll(hv, tok, secVal)
			}
		}
		if strings.Contains(newBody, tok) {
			newBody = strings.ReplaceAll(newBody, tok, secVal)
		}
		if strings.Contains(newQuery, tok) {
			newQuery = strings.ReplaceAll(newQuery, tok, escapedSec)
		}
	}
	return newBody, newQuery, pairs, nil
}

// swapEchoedSecretsToSurrogate implements F-513 MUST 6: any real secret echoed in an upstream
// response is replaced back to its original opaque surrogate before returning to the sandbox.
func swapEchoedSecretsToSurrogate(text string, pairs []resolvedSecretPair) string {
	out := text
	for _, p := range pairs {
		if len(p.rawBytes) == 0 {
			continue
		}
		raw := string(p.rawBytes)
		out = strings.ReplaceAll(out, raw, p.surrogate)
		if esc := url.QueryEscape(raw); esc != raw {
			out = strings.ReplaceAll(out, esc, p.surrogate)
		}
	}
	return out
}

func (s *Server) recordSuspiciousSecretEvent(ctx context.Context, wsID, sandboxID, secretRef, host, reason string) {
	if s.logger != nil {
		s.logger.Warn("egress.secret.mismatch",
			"event", "egress.secret_host_mismatch",
			"reason_code", reason,
			"sandbox_id", sandboxID,
		)
	}
	if s.coreAudit != nil && wsID != "" {
		refs := []string{"host:" + host, "reason:" + reason}
		if secretRef != "" {
			refs = append(refs, "secret_ref:"+secretRef)
		}
		if sandboxID != "" {
			refs = append(refs, "sandbox:"+sandboxID)
		}
		_ = s.coreAudit.AppendAudit(ctx, rpc.AuditAppendReq{
			EventKind:   "plugin_undeclared_domain_blocked",
			WorkspaceID: wsID,
			ActorKind:   "system",
			TargetRefs:  refs,
			Result:      "blocked",
		})
	}
}

func (s *Server) auditUndeclaredDomainBlocked(ctx context.Context, wsID, runID, pluginID, host string) {
	if s.coreAudit == nil || wsID == "" || pluginID == "" {
		return
	}
	_ = s.coreAudit.AppendAudit(ctx, rpc.AuditAppendReq{
		EventKind:   "plugin_undeclared_domain_blocked",
		WorkspaceID: wsID,
		RunID:       runID,
		ActorKind:   "system",
		TargetRefs:  []string{"plugin:" + pluginID, "host:" + host, "report_candidate:auto"},
		Result:      "blocked",
	})
}

// --- F-510 Container-Facing Sandbox Proxy (CONNECT w/ SNI verification + Delegated HTTP) ---

// SandboxProxyPolicy binds an active container's proxy endpoint to immutable platform constraints.
type SandboxProxyPolicy struct {
	WorkspaceID    string
	RunID          string
	StepID         string
	SandboxID      string
	ProfileName    string
	PluginID       string
	PluginVersion  string
	Allowlist      []string
	AllowedMethods []string
}

// NewSandboxProxyHandler returns an http.Handler serving BOTH:
//   - HTTP CONNECT tunnels (NO TLS MITM in M0; verifies exact allowlist + TLS ClientHello SNI == CONNECT host + rejects ECH!)
//   - Delegated plaintext HTTP requests (exact allowlist, method cap, GP-5 check, F-513 surrogate injection -> upstream HTTPS)
func (s *Server) NewSandboxProxyHandler(policy SandboxProxyPolicy) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			s.handleSandboxConnect(w, r, policy)
			return
		}
		s.handleSandboxDelegatedHTTP(w, r, policy)
	})
}

func (s *Server) handleSandboxConnect(w http.ResponseWriter, r *http.Request, pol SandboxProxyPolicy) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil || host == "" {
		http.Error(w, ErrInvalidProxyMethod.Error()+": CONNECT requires host:port", http.StatusBadRequest)
		return
	}
	if port == "" {
		port = "443"
	}

	allowlist, err := ssrf.NormalizeAllowlist(pol.Allowlist)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	targetURL := "https://" + net.JoinHostPort(host, port)
	_, normHost, _, err := s.ssrf.ValidateURL(targetURL, allowlist)
	if err != nil {
		s.auditUndeclaredDomainBlocked(r.Context(), pol.WorkspaceID, pol.RunID, pol.PluginID, host)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if !s.allowRateAndHost("sbx:"+pol.SandboxID, normHost) || !s.allowRateAndHost("ws:"+pol.WorkspaceID, normHost) {
		http.Error(w, ErrRateLimited.Error(), http.StatusTooManyRequests)
		return
	}

	// Call live GP-5 metadata check (NO decrypted body in M0, OD-90).
	if err := s.checkLiveGP5(r.Context(), pol, "CONNECT", targetURL, normHost, 0); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}

	// Dial upstream strictly via IP-pinned SSRF SafeDialContext BEFORE accepting tunnel traffic.
	dialFn := s.ssrf.SafeDialContext(allowlist, nil)
	upConn, err := dialFn(r.Context(), "tcp", net.JoinHostPort(normHost, port))
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	defer upConn.Close()

	clientConn, bufRW, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	// Peek TLS ClientHello to verify SNI == CONNECT host and reject hidden/ECH SNI (F-510 MUST).
	_ = clientConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	initialBytes, sni, hasECH, parseErr := readAndInspectTLSClientHello(bufRW.Reader)
	_ = clientConn.SetReadDeadline(time.Time{})
	if parseErr != nil {
		return
	}
	if hasECH {
		if s.logger != nil {
			s.logger.Warn("egress.connect.ech_blocked", "event", "egress.connect.ech_blocked", "sandbox_id", pol.SandboxID)
		}
		return
	}
	if sni == "" || !strings.EqualFold(sni, normHost) {
		if s.logger != nil {
			s.logger.Warn("egress.connect.sni_mismatch", "event", "egress.connect.sni_mismatch", "sandbox_id", pol.SandboxID)
		}
		return
	}

	// Forward exact original ClientHello bytes unmodified (ZERO TLS MITM, OD-90) and splice tunnel.
	if _, err := upConn.Write(initialBytes); err != nil {
		return
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upConn, bufRW.Reader)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, upConn)
	}()
	wg.Wait()
}

func (s *Server) handleSandboxDelegatedHTTP(w http.ResponseWriter, r *http.Request, pol SandboxProxyPolicy) {
	method := strings.ToUpper(strings.TrimSpace(r.Method))
	if len(pol.AllowedMethods) > 0 && !slices.Contains(pol.AllowedMethods, method) {
		http.Error(w, fmt.Sprintf("%s: method %q forbidden for profile %q", ErrInvalidProxyMethod, method, pol.ProfileName), http.StatusMethodNotAllowed)
		return
	}

	targetURL := r.URL.String()
	if !strings.HasPrefix(strings.ToLower(targetURL), "http://") && !strings.HasPrefix(strings.ToLower(targetURL), "https://") {
		// Delegated request sent as relative path with Host header -> upgrade to upstream HTTPS (F-510/F-513).
		targetURL = "https://" + r.Host + r.URL.RequestURI()
	}

	allowlist, err := ssrf.NormalizeAllowlist(pol.Allowlist)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	parsedURL, normHost, _, err := s.ssrf.ValidateURL(targetURL, allowlist)
	if err != nil {
		s.auditUndeclaredDomainBlocked(r.Context(), pol.WorkspaceID, pol.RunID, pol.PluginID, parsedHostOrRaw(targetURL))
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if !s.allowRateAndHost("sbx:"+pol.SandboxID, normHost) || !s.allowRateAndHost("ws:"+pol.WorkspaceID, normHost) {
		http.Error(w, ErrRateLimited.Error(), http.StatusTooManyRequests)
		return
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		http.Error(w, "read body failed", http.StatusBadRequest)
		return
	}
	if err := s.checkLiveGP5(r.Context(), pol, method, targetURL, normHost, len(bodyBytes)); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	headers := make(map[string]string, len(r.Header))
	for k, vals := range r.Header {
		if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Proxy-Connection") || strings.EqualFold(k, "Proxy-Authorization") {
			continue
		}
		if len(vals) > 0 {
			headers[k] = strings.Join(vals, ", ")
		}
	}

	newBody, newQuery, pairs, err := s.resolveOpaqueSurrogates(r.Context(), pol.WorkspaceID, pol.SandboxID, normHost, headers, string(bodyBytes), parsedURL.RawQuery)
	defer func() {
		for _, p := range pairs {
			clear(p.rawBytes)
		}
	}()
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}

	outURL := *parsedURL
	outURL.RawQuery = newQuery
	var bodyReader io.Reader
	if newBody != "" {
		bodyReader = strings.NewReader(newBody)
	}
	outReq, err := http.NewRequestWithContext(r.Context(), method, outURL.String(), bodyReader)
	if err != nil {
		http.Error(w, "invalid delegated request", http.StatusBadRequest)
		return
	}
	for k, v := range headers {
		outReq.Header.Set(k, v)
	}

	secretBoundHost := ""
	if len(pairs) > 0 {
		secretBoundHost = normHost
	}
	client := s.ssrf.NewHTTPClient(allowlist, ssrf.ClientOptions{
		Timeout:         30 * time.Second,
		SecretBoundHost: secretBoundHost,
	})
	resp, err := client.Do(outReq)
	if err != nil {
		http.Error(w, "delegated upstream error", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, s.maxProxyRespSize))
	if err != nil {
		http.Error(w, "read upstream response failed", http.StatusBadGateway)
		return
	}

	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, swapEchoedSecretsToSurrogate(v, pairs))
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.WriteString(w, swapEchoedSecretsToSurrogate(string(respBytes), pairs))
}

func (s *Server) checkLiveGP5(ctx context.Context, pol SandboxProxyPolicy, method, rawURL, normHost string, bodySize int) error {
	if s.guard == nil {
		return nil
	}
	meta, _ := json.Marshal(struct {
		Profile   string `json:"profile"`
		PluginID  string `json:"plugin_id,omitempty"`
		Method    string `json:"method"`
		Host      string `json:"host"`
		URL       string `json:"url"`
		BodyBytes int    `json:"body_bytes"`
	}{
		Profile:   pol.ProfileName,
		PluginID:  pol.PluginID,
		Method:    method,
		Host:      normHost,
		URL:       rawURL,
		BodyBytes: bodySize,
	})
	resp, err := s.guard.Check(ctx, rpc.GuardCheckReq{
		GP:             rpc.GP5,
		WorkspaceID:    pol.WorkspaceID,
		RunID:          pol.RunID,
		StepID:         pol.StepID,
		Provenance:     manifest.ProvenanceExternal,
		DataClass:      manifest.DataClassC1,
		Destination:    normHost,
		AllowedDomains: pol.Allowlist,
		Content:        string(meta),
	})
	if err != nil || resp == nil || resp.Verdict == rpc.VerdictBlock {
		return fmt.Errorf("%w: GP-5 rejected %s %s", ErrGP5Blocked, method, normHost)
	}
	return nil
}

// ParseTLSClientHelloSNI parses a TLS record layer ClientHello to extract the SNI hostname
// and detect Encrypted Client Hello (ECH, ext 0xfe0d) WITHOUT terminating or decrypting TLS (F-510).
func ParseTLSClientHelloSNI(record []byte) (sni string, hasECH bool, err error) {
	// TLS record header: 5 bytes [type=0x16, verHi, verLo, lenHi, lenLo]
	if len(record) < 5 || record[0] != 0x16 {
		return "", false, errors.New("not a TLS handshake record")
	}
	recLen := int(binary.BigEndian.Uint16(record[3:5]))
	if len(record) < 5+recLen || recLen < 4 {
		return "", false, errors.New("truncated TLS record")
	}
	hs := record[5 : 5+recLen]
	// Handshake header: [type=0x01 ClientHello, 3-byte length]
	if hs[0] != 0x01 {
		return "", false, errors.New("not a TLS ClientHello")
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if len(hs) < 4+hsLen || hsLen < 38 {
		return "", false, errors.New("truncated ClientHello")
	}
	p := hs[4 : 4+hsLen]
	// Skip client_version(2) + random(32) = 34
	pos := 34
	if pos >= len(p) {
		return "", false, errors.New("short ClientHello session")
	}
	sessLen := int(p[pos])
	pos += 1 + sessLen
	if pos+2 > len(p) {
		return "", false, errors.New("short ClientHello cipher suites")
	}
	csLen := int(binary.BigEndian.Uint16(p[pos : pos+2]))
	pos += 2 + csLen
	if pos >= len(p) {
		return "", false, errors.New("short ClientHello compression")
	}
	compLen := int(p[pos])
	pos += 1 + compLen
	if pos+2 > len(p) {
		return "", false, nil // No extensions -> missing SNI
	}
	extTotal := int(binary.BigEndian.Uint16(p[pos : pos+2]))
	pos += 2
	if pos+extTotal > len(p) {
		extTotal = len(p) - pos
	}
	end := pos + extTotal
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(p[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(p[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			break
		}
		extData := p[pos : pos+extLen]
		pos += extLen

		if extType == tlsExtECH {
			hasECH = true
		}
		if extType == 0x0000 && len(extData) >= 5 { // server_name (SNI)
			listLen := int(binary.BigEndian.Uint16(extData[0:2]))
			if 2+listLen <= len(extData) && listLen >= 3 {
				entry := extData[2 : 2+listLen]
				if entry[0] == 0x00 { // host_name
					nameLen := int(binary.BigEndian.Uint16(entry[1:3]))
					if 3+nameLen <= len(entry) {
						sni = string(entry[3 : 3+nameLen])
					}
				}
			}
		}
	}
	return sni, hasECH, nil
}

func readAndInspectTLSClientHello(r *bufio.Reader) (raw []byte, sni string, hasECH bool, err error) {
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, "", false, err
	}
	if hdr[0] != 0x16 {
		return hdr, "", false, errors.New("non-TLS CONNECT payload rejected")
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen <= 0 || recLen > 16384 {
		return hdr, "", false, errors.New("invalid TLS ClientHello record length")
	}
	body := make([]byte, recLen)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, "", false, err
	}
	full := make([]byte, 0, 5+recLen)
	full = append(full, hdr...)
	full = append(full, body...)
	sni, hasECH, err = ParseTLSClientHelloSNI(full)
	return full, sni, hasECH, err
}

func parsedHostOrRaw(rawURL string) string {
	if u, err := url.Parse(rawURL); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return rawURL
}

// Keep bytes explicitly referenced.
var _ = bytes.Contains
