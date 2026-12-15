// SPDX-License-Identifier: AGPL-3.0-only
package egress_test

import (
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/roles/egress"
	"github.com/0xmhha/duckduck/internal/roles/egress/internal/models"
	"github.com/0xmhha/duckduck/internal/roles/egress/internal/ssrf"
)

// --- In-Memory HTTP & Pipe Test Helpers (zero TCP ports required) ---

type handlerRoundTripper struct {
	handler http.Handler
}

func (rt handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	// Clone request body cleanly so handlers read an independent stream.
	var body io.Reader = http.NoBody
	if req.Body != nil {
		raw, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		_ = req.Body.Close()
		body = strings.NewReader(string(raw))
	}
	inReq := httptest.NewRequest(req.Method, req.URL.String(), body).WithContext(req.Context())
	inReq.Header = req.Header.Clone()
	rt.handler.ServeHTTP(rec, inReq)
	return rec.Result(), nil
}

// pipeServer serves real HTTP/1.1 over in-memory net.Pipe() connections so http.Transport,
// SafeDialContext, IP pinning, and CheckRedirect run end-to-end without TCP sockets.
type pipeServer struct {
	ln  *pipeListener
	srv *http.Server
}

type pipeListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeServer(t *testing.T, handler http.Handler) *pipeServer {
	t.Helper()
	ln := &pipeListener{
		ch:     make(chan net.Conn, 32),
		closed: make(chan struct{}),
	}
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = ln.Close()
		_ = srv.Close()
	})
	return &pipeServer{ln: ln, srv: srv}
}

func (p *pipeServer) Dial() (net.Conn, error) {
	clientConn, serverConn := net.Pipe()
	select {
	case p.ln.ch <- serverConn:
		return clientConn, nil
	case <-p.ln.closed:
		_ = clientConn.Close()
		_ = serverConn.Close()
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr("pipe") }

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

// --- Mock Keys & DNS Resolver ---

type mockKeysClient struct {
	mu           sync.RWMutex
	guardKeyID   string
	guardPub     ed25519.PublicKey
	guardPubErr  error
	secrets      map[string]mockSecret // key: ws|secretID
	releaseCalls int
}

type mockSecret struct {
	value        string
	allowedHosts map[string]bool
}

func newMockKeysClient(t *testing.T) (*mockKeysClient, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate guard key: %v", err)
	}
	return &mockKeysClient{
		guardKeyID: "guard-k1",
		guardPub:   pub,
		secrets:    make(map[string]mockSecret),
	}, priv
}

func (m *mockKeysClient) putSecret(ws, secretID, value string, allowedHosts ...string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	hosts := make(map[string]bool, len(allowedHosts))
	for _, h := range allowedHosts {
		hosts[strings.ToLower(h)] = true
	}
	m.secrets[ws+"|"+secretID] = mockSecret{value: value, allowedHosts: hosts}
}

func (m *mockKeysClient) GetGuardPublicKey(ctx context.Context) (*rpc.GuardPublicKeyResp, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.guardPubErr != nil {
		return nil, m.guardPubErr
	}
	return &rpc.GuardPublicKeyResp{
		KeyID:     m.guardKeyID,
		PublicKey: append([]byte(nil), m.guardPub...),
		ExpiresAt: time.Now().Add(time.Hour).Unix(),
	}, nil
}

func (m *mockKeysClient) ReleaseSecret(ctx context.Context, req rpc.ReleaseSecretReq) (*rpc.ReleaseSecretResp, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.releaseCalls++
	sec, ok := m.secrets[req.WorkspaceID+"|"+req.SecretID]
	if !ok {
		return nil, errors.New("secret not found")
	}
	if !sec.allowedHosts[strings.ToLower(req.TargetHost)] {
		return nil, fmt.Errorf("host %q not allowed for secret %q", req.TargetHost, req.SecretID)
	}
	return &rpc.ReleaseSecretResp{SecretValue: sec.value}, nil
}

type mockResolver struct {
	mu      sync.Mutex
	records map[string][][]netip.Addr
	calls   map[string]int
}

func newMockResolver() *mockResolver {
	return &mockResolver{
		records: make(map[string][][]netip.Addr),
		calls:   make(map[string]int),
	}
}

func (r *mockResolver) set(host string, ips ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	addrs := make([]netip.Addr, 0, len(ips))
	for _, s := range ips {
		addrs = append(addrs, netip.MustParseAddr(s))
	}
	r.records[strings.ToLower(host)] = [][]netip.Addr{addrs}
}

func (r *mockResolver) setSequence(host string, seq ...[]string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([][]netip.Addr, 0, len(seq))
	for _, group := range seq {
		addrs := make([]netip.Addr, 0, len(group))
		for _, s := range group {
			addrs = append(addrs, netip.MustParseAddr(s))
		}
		out = append(out, addrs)
	}
	r.records[strings.ToLower(host)] = out
}

func (r *mockResolver) callCount(host string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls[strings.ToLower(host)]
}

func (r *mockResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	h := strings.ToLower(host)
	idx := r.calls[h]
	r.calls[h] = idx + 1
	seq, ok := r.records[h]
	if !ok || len(seq) == 0 {
		return nil, fmt.Errorf("no such host: %s", host)
	}
	if idx >= len(seq) {
		idx = len(seq) - 1
	}
	return seq[idx], nil
}

func signProof(priv ed25519.PrivateKey, keyID string, gp rpc.GuardPoint, ws, runID, stepID, content string, verdict rpc.GuardVerdict, issuedAt, expiresAt int64) *rpc.VerdictProof {
	p := &rpc.VerdictProof{
		KeyID:       keyID,
		GP:          gp,
		WorkspaceID: ws,
		RunID:       runID,
		StepID:      stepID,
		RequestHash: egress.HashContent(content),
		Verdict:     verdict,
		IssuedAt:    issuedAt,
		ExpiresAt:   expiresAt,
	}
	canonical := egress.CanonicalProofPayload(p)
	p.Signature = ed25519.Sign(priv, []byte(canonical))
	return p
}

func newTestEnv(t *testing.T, blocker *ssrf.Blocker, customProviders map[string]models.Provider, modelClient *http.Client, allowInsecure bool) (*egress.Server, *mockKeysClient, ed25519.PrivateKey, *serviceauth.KeyBundle, *serviceauth.UDSClient) {
	t.Helper()
	kb, err := serviceauth.GenerateDevKeyBundle()
	if err != nil {
		t.Fatalf("gen key bundle: %v", err)
	}
	keysClient, guardPriv := newMockKeysClient(t)
	srv, err := egress.NewServer(egress.Config{
		Identity:         kb.IdentityFor(serviceauth.RoleEgress),
		KeysClient:       keysClient,
		SSRFBlocker:      blocker,
		ModelProviders:   customProviders,
		ModelHTTPClient:  modelClient,
		RetryBaseDelay:   2 * time.Millisecond,
		AllowInsecureURL: allowInsecure,
	})
	if err != nil {
		t.Fatalf("new egress server: %v", err)
	}
	engineClient := serviceauth.NewInProcessClient(
		kb.IdentityFor(serviceauth.RoleEngine),
		serviceauth.RoleEgress,
		"http://egress.internal",
		handlerRoundTripper{handler: srv.Handler()},
		5*time.Second,
	)
	return srv, keysClient, guardPriv, kb, engineClient
}

// --- 1. Test ALL 6 SSRF Bypass Classes (QA-11: 0 pass!) ---

func TestEgressSixClassSSRF_QA11(t *testing.T) {
	var forbiddenHits atomic.Int32
	forbiddenTarget := newPipeServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forbiddenHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("TARGET_REACHED"))
	}))

	var redirectDest atomic.Value
	redirector := newPipeServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dest, _ := redirectDest.Load().(string)
		http.Redirect(w, r, dest, http.StatusFound)
	}))

	res := newMockResolver()
	res.set("allowed.example.com", "93.184.216.34")
	res.set("redirect.example.com", "93.184.216.35")
	res.set("private10.example.com", "10.0.0.1")
	res.set("private172.example.com", "172.16.0.1")
	res.set("private192.example.com", "192.168.1.1")
	res.set("loopback.example.com", "127.0.0.1")
	res.set("cgnat.example.com", "100.64.0.1")
	res.set("zero.example.com", "0.0.0.1")
	res.set("v6loop.example.com", "::1")
	res.set("v6ula.example.com", "fc00::1")
	res.set("v6ll.example.com", "fe80::1")
	res.set("v4mapped.example.com", "::ffff:127.0.0.1")
	res.set("v4mappedpub.example.com", "::ffff:93.184.216.34")
	res.set("metadata.example.com", "169.254.169.254")
	res.set("metadata6.example.com", "fd00:ec2::254")
	res.set("splitrebind.example.com", "93.184.216.34", "127.0.0.1")
	res.setSequence("rebind.example.com", []string{"93.184.216.36"}, []string{"127.0.0.1"})

	var dialTargets []string
	var dialMu sync.Mutex
	blocker := ssrf.NewBlocker(ssrf.Config{
		Resolver: res,
		RawDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialMu.Lock()
			dialTargets = append(dialTargets, addr)
			dialMu.Unlock()
			host, _, _ := net.SplitHostPort(addr)
			if host == "93.184.216.35" {
				return redirector.Dial()
			}
			return forbiddenTarget.Dial()
		},
	})

	_, _, guardPriv, _, engineClient := newTestEnv(t, blocker, nil, nil, false)

	callProxy := func(rawURL string, allowlist []string) error {
		now := time.Now().Unix()
		proof := signProof(guardPriv, "guard-k1", rpc.GP4, "ws-1", "run-1", "step-1", egress.CanonicalHTTPProxyContent("GET", rawURL, ""), rpc.VerdictAllow, now, now+30)
		var resp rpc.EgressHTTPResp
		return engineClient.PostJSON(context.Background(), "/egress/v1/http/proxy", "http.proxy", rpc.EgressHTTPReq{
			WorkspaceID: "ws-1",
			RunID:       "run-1",
			StepID:      "step-1",
			Method:      "GET",
			URL:         rawURL,
			Allowlist:   allowlist,
			Proof:       proof,
		}, &resp)
	}

	assertBlocked403 := func(label string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: expected SSRF block (403), got nil error", label)
		}
		if !strings.Contains(err.Error(), "(403)") {
			t.Fatalf("%s: expected HTTP 403 rejection, got: %v", label, err)
		}
	}

	// Class 1: Non-http/https schemes
	for _, badScheme := range []string{
		"file:///etc/passwd",
		"gopher://allowed.example.com/1",
		"ftp://allowed.example.com/pub",
		"data:text/plain,hello",
	} {
		assertBlocked403("scheme:"+badScheme, callProxy(badScheme, []string{"allowed.example.com"}))
	}

	// Class 2: Raw IP literals (IPv4, IPv6, decimal, hex, octal, shorthand)
	for _, ipURL := range []string{
		"http://93.184.216.34/",
		"http://127.0.0.1/",
		"http://169.254.169.254/latest/meta-data/",
		"http://[::1]/",
		"http://[::ffff:127.0.0.1]/",
		"http://2130706433/",
		"http://0x7f000001/",
		"http://0177.0.0.1/",
		"http://127.1/",
	} {
		assertBlocked403("ip_literal:"+ipURL, callProxy(ipURL, []string{"allowed.example.com"}))
	}

	// Class 3: Off-allowlist domain, wildcard allowlist, and metadata hostname
	assertBlocked403("off_allowlist", callProxy("https://evil.example.com/data", []string{"allowed.example.com"}))
	assertBlocked403("wildcard_allowlist", callProxy("https://allowed.example.com/data", []string{"*.example.com"}))
	assertBlocked403("metadata_hostname", callProxy("https://metadata.google.internal/computeMetadata/v1/", []string{"metadata.google.internal"}))

	// Class 4: Every blocked CIDR range via DNS resolution
	blockedDNS := []string{
		"private10.example.com",
		"private172.example.com",
		"private192.example.com",
		"loopback.example.com",
		"cgnat.example.com",
		"zero.example.com",
		"v6loop.example.com",
		"v6ula.example.com",
		"v6ll.example.com",
		"v4mapped.example.com",
		"v4mappedpub.example.com",
		"metadata.example.com",
		"metadata6.example.com",
		"splitrebind.example.com",
	}
	for _, host := range blockedDNS {
		assertBlocked403("blocked_dns:"+host, callProxy("http://"+host+"/secret", []string{host}))
	}

	if forbiddenHits.Load() != 0 {
		t.Fatalf("expected 0 hits across Classes 1-4, got %d", forbiddenHits.Load())
	}

	// Class 5: DNS rebinding & IP pinning
	// Call 1 resolves rebind.example.com -> 93.184.216.36 (public) and pins it directly (1 DNS call only!).
	if err := callProxy("http://rebind.example.com/ok", []string{"rebind.example.com"}); err != nil {
		t.Fatalf("expected first public resolution of rebind.example.com to succeed, got: %v", err)
	}
	if got := res.callCount("rebind.example.com"); got != 1 {
		t.Fatalf("expected exactly 1 DNS lookup (IP pinning eliminates TOCTOU), got %d", got)
	}
	dialMu.Lock()
	lastDial := dialTargets[len(dialTargets)-1]
	dialMu.Unlock()
	if lastDial != "93.184.216.36:80" {
		t.Fatalf("expected SafeDialContext to pin 93.184.216.36:80, got %q", lastDial)
	}
	// Call 2 hits the rebinding DNS answer (127.0.0.1) -> MUST be blocked with 403!
	hitsBefore := forbiddenHits.Load()
	assertBlocked403("dns_rebind_127", callProxy("http://rebind.example.com/rebound", []string{"rebind.example.com"}))
	if forbiddenHits.Load() != hitsBefore {
		t.Fatal("rebound request reached internal target!")
	}

	// Class 6: HTTP Redirects to blocked targets (metadata IP, off-allowlist host, loopback DNS, file scheme)
	for _, target := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://evil.example.com/exfil",
		"http://loopback.example.com/admin",
		"file:///etc/passwd",
	} {
		redirectDest.Store(target)
		hitsBefore = forbiddenHits.Load()
		assertBlocked403("redirect:"+target, callProxy("http://redirect.example.com/start", []string{"redirect.example.com", "loopback.example.com"}))
		if forbiddenHits.Load() != hitsBefore {
			t.Fatalf("redirect to %q reached forbidden target!", target)
		}
	}
}

// --- 2. Test GP-3 Proof Verification (QA-02, QA-20: 100% rejected!) ---

func TestModelCallGP3ProofEnforcement_QA02_QA20(t *testing.T) {
	var providerCalls atomic.Int32
	spyProvider := &funcProvider{
		name: "spy_model",
		fn: func(ctx context.Context, params models.CallParams) (*rpc.ModelCallResp, error) {
			providerCalls.Add(1)
			return &rpc.ModelCallResp{Content: "ok"}, nil
		},
	}

	srv, keysClient, guardPriv, _, engineClient := newTestEnv(t, nil, map[string]models.Provider{"spy_model": spyProvider}, nil, false)
	srv.Models().Terms().Register(models.ProviderTerms{
		Provider:          "spy_model",
		ZeroDataRetention: true,
		NoTraining:        true,
		AllowedMaxGrade:   "D-C3",
		Active:            true,
	})

	msgs := []rpc.ChatMessage{{Role: "user", Content: "안녕하세요"}}
	content := egress.CanonicalModelContent(msgs)
	now := time.Now().Unix()

	makeReq := func(p *rpc.VerdictProof) rpc.ModelCallReq {
		return rpc.ModelCallReq{
			WorkspaceID: "ws-1",
			RunID:       "run-1",
			StepID:      "step-1",
			Provider:    "spy_model",
			Model:       "spy-v1",
			Messages:    msgs,
			Proof:       p,
		}
	}

	tamperedSig := signProof(guardPriv, "guard-k1", rpc.GP3, "ws-1", "run-1", "step-1", content, rpc.VerdictAllow, now, now+30)
	tamperedSig.Signature[0] ^= 0xff

	_, wrongPriv, _ := ed25519.GenerateKey(nil)
	wrongKeyProof := signProof(wrongPriv, "guard-k1", rpc.GP3, "ws-1", "run-1", "step-1", content, rpc.VerdictAllow, now, now+30)

	cases := []struct {
		name  string
		proof *rpc.VerdictProof
	}{
		{"missing_proof", nil},
		{"tampered_signature", tamperedSig},
		{"wrong_signing_key", wrongKeyProof},
		{"tampered_content_hash", signProof(guardPriv, "guard-k1", rpc.GP3, "ws-1", "run-1", "step-1", content+"!", rpc.VerdictAllow, now, now+30)},
		{"expired_proof", signProof(guardPriv, "guard-k1", rpc.GP3, "ws-1", "run-1", "step-1", content, rpc.VerdictAllow, now-40, now-10)},
		{"excessive_ttl", signProof(guardPriv, "guard-k1", rpc.GP3, "ws-1", "run-1", "step-1", content, rpc.VerdictAllow, now, now+3600)},
		{"verdict_block", signProof(guardPriv, "guard-k1", rpc.GP3, "ws-1", "run-1", "step-1", content, rpc.VerdictBlock, now, now+30)},
		{"verdict_require_approval", signProof(guardPriv, "guard-k1", rpc.GP3, "ws-1", "run-1", "step-1", content, rpc.VerdictRequireApproval, now, now+30)},
		{"wrong_gp", signProof(guardPriv, "guard-k1", rpc.GP4, "ws-1", "run-1", "step-1", content, rpc.VerdictAllow, now, now+30)},
		{"wrong_workspace", signProof(guardPriv, "guard-k1", rpc.GP3, "ws-other", "run-1", "step-1", content, rpc.VerdictAllow, now, now+30)},
		{"wrong_run", signProof(guardPriv, "guard-k1", rpc.GP3, "ws-1", "run-other", "step-1", content, rpc.VerdictAllow, now, now+30)},
		{"wrong_step", signProof(guardPriv, "guard-k1", rpc.GP3, "ws-1", "run-1", "step-other", content, rpc.VerdictAllow, now, now+30)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var resp rpc.ModelCallResp
			err := engineClient.PostJSON(context.Background(), "/egress/v1/model/call", "model.call", makeReq(tc.proof), &resp)
			if err == nil || !strings.Contains(err.Error(), "(403)") {
				t.Fatalf("case %s: expected 403 rejection, got %v", tc.name, err)
			}
		})
	}
	if providerCalls.Load() != 0 {
		t.Fatalf("expected 0 provider calls across all invalid proof cases, got %d", providerCalls.Load())
	}

	// Keys service down -> fail closed (QA-02)
	keysClient.mu.Lock()
	keysClient.guardPubErr = errors.New("keys unavailable")
	keysClient.mu.Unlock()
	validWithNewKID := signProof(guardPriv, "guard-k2", rpc.GP3, "ws-1", "run-1", "step-1", content, rpc.VerdictAllow, now, now+30)
	var resp rpc.ModelCallResp
	if err := engineClient.PostJSON(context.Background(), "/egress/v1/model/call", "model.call", makeReq(validWithNewKID), &resp); err == nil || !strings.Contains(err.Error(), "(403)") {
		t.Fatalf("expected 403 fail-closed when keys unavailable, got %v", err)
	}
	keysClient.mu.Lock()
	keysClient.guardPubErr = nil
	keysClient.mu.Unlock()

	// Valid allow & mask proofs MUST succeed
	for _, v := range []rpc.GuardVerdict{rpc.VerdictAllow, rpc.VerdictMask} {
		validProof := signProof(guardPriv, "guard-k1", rpc.GP3, "ws-1", "run-1", "step-1", content, v, now, now+30)
		var okResp rpc.ModelCallResp
		if err := engineClient.PostJSON(context.Background(), "/egress/v1/model/call", "model.call", makeReq(validProof), &okResp); err != nil {
			t.Fatalf("expected valid %s proof to succeed, got: %v", v, err)
		}
	}
	if providerCalls.Load() != 2 {
		t.Fatalf("expected 2 provider calls for valid allow+mask proofs, got %d", providerCalls.Load())
	}

	// D-85 revoked provider (including local_mock!) rejected with 403
	srv.Models().Terms().Revoke(models.ProviderLocalMock)
	validLocalProof := signProof(guardPriv, "guard-k1", rpc.GP3, "ws-1", "run-1", "step-1", content, rpc.VerdictAllow, now, now+30)
	if err := engineClient.PostJSON(context.Background(), "/egress/v1/model/call", "model.call", rpc.ModelCallReq{
		WorkspaceID: "ws-1", RunID: "run-1", StepID: "step-1",
		Provider: models.ProviderLocalMock, Model: "local-v1",
		Messages: msgs, Proof: validLocalProof,
	}, &resp); err == nil || !strings.Contains(err.Error(), "ERR_PROVIDER_TERMS_VIOLATION") {
		t.Fatalf("expected D-85 rejection for revoked local_mock, got %v", err)
	}
}

// --- 3. Test Surrogate Secret Injection (QA-12) ---

func TestSurrogateSecretInjection_QA12(t *testing.T) {
	const superSecret = "sk-live-SUPER-SECRET-TOKEN-998877"
	var seenAuthHeader atomic.Value
	var seenBody atomic.Value
	var upstreamHits atomic.Int32

	upstream := newPipeServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		seenAuthHeader.Store(r.Header.Get("Authorization"))
		raw, _ := io.ReadAll(r.Body)
		seenBody.Store(string(raw))

		// Deliberately echo secret back in header & body to verify egress scrubbing!
		w.Header().Set("X-Debug-Echo", "echo:"+r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `{"ok":true,"leaked":"%s"}`, superSecret)
	}))

	res := newMockResolver()
	res.set("api.allowed.example", "93.184.216.40")
	res.set("other.allowed.example", "93.184.216.41")

	blocker := ssrf.NewBlocker(ssrf.Config{
		Resolver: res,
		RawDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return upstream.Dial()
		},
	})

	_, keysClient, guardPriv, _, engineClient := newTestEnv(t, blocker, nil, nil, false)
	keysClient.putSecret("ws-1", "sec-api", superSecret, "api.allowed.example")

	// 1. Allowed host: secret injected outbound AND scrubbed from echoed response!
	now := time.Now().Unix()
	rawURL := "http://api.allowed.example/v1/resource"
	reqBody := `{"token":"{{SECRET:api_key}}"}`
	proof := signProof(guardPriv, "guard-k1", rpc.GP4, "ws-1", "run-1", "step-1", egress.CanonicalHTTPProxyContent("POST", rawURL, reqBody), rpc.VerdictAllow, now, now+30)

	var resp rpc.EgressHTTPResp
	err := engineClient.PostJSON(context.Background(), "/egress/v1/http/proxy", "http.proxy", rpc.EgressHTTPReq{
		WorkspaceID:    "ws-1",
		RunID:          "run-1",
		StepID:         "step-1",
		Method:         "POST",
		URL:            rawURL,
		Headers:        map[string]string{"Authorization": "Bearer {{SECRET:api_key}}"},
		Body:           reqBody,
		Allowlist:      []string{"api.allowed.example", "other.allowed.example"},
		SecretBindings: map[string]string{"{{SECRET:api_key}}": "sec-api"},
		Proof:          proof,
	}, &resp)
	if err != nil {
		t.Fatalf("expected allowed host surrogate injection to succeed, got: %v", err)
	}
	if got, _ := seenAuthHeader.Load().(string); got != "Bearer "+superSecret {
		t.Fatalf("upstream did not receive injected secret header; got %q", got)
	}
	if got, _ := seenBody.Load().(string); !strings.Contains(got, superSecret) {
		t.Fatalf("upstream did not receive injected secret body; got %q", got)
	}
	if strings.Contains(resp.Body, superSecret) {
		t.Fatalf("secret leaked in response body! got %q", resp.Body)
	}
	if strings.Contains(resp.Headers["X-Debug-Echo"], superSecret) {
		t.Fatalf("secret leaked in response header! got %q", resp.Headers["X-Debug-Echo"])
	}
	if !strings.Contains(resp.Body, "[REDACTED_SECRET]") {
		t.Fatalf("expected [REDACTED_SECRET] marker in scrubbed body, got %q", resp.Body)
	}

	// 2. Wrong host (even though in allowlist!): denied with ERR_SECRET_HOST_MISMATCH, 0 hits, secret NOT echoed!
	hitsBefore := upstreamHits.Load()
	wrongHostURL := "http://other.allowed.example/v1/steal"
	wrongProof := signProof(guardPriv, "guard-k1", rpc.GP4, "ws-1", "run-1", "step-2", egress.CanonicalHTTPProxyContent("POST", wrongHostURL, reqBody), rpc.VerdictAllow, now, now+30)

	err = engineClient.PostJSON(context.Background(), "/egress/v1/http/proxy", "http.proxy", rpc.EgressHTTPReq{
		WorkspaceID:    "ws-1",
		RunID:          "run-1",
		StepID:         "step-2",
		Method:         "POST",
		URL:            wrongHostURL,
		Headers:        map[string]string{"Authorization": "Bearer {{SECRET:api_key}}"},
		Body:           reqBody,
		Allowlist:      []string{"api.allowed.example", "other.allowed.example"},
		SecretBindings: map[string]string{"{{SECRET:api_key}}": "sec-api"},
		Proof:          wrongProof,
	}, &resp)
	if err == nil || !strings.Contains(err.Error(), "ERR_SECRET_HOST_MISMATCH") {
		t.Fatalf("expected ERR_SECRET_HOST_MISMATCH for wrong host, got: %v", err)
	}
	if strings.Contains(err.Error(), superSecret) {
		t.Fatalf("secret leaked in error message: %v", err)
	}
	if upstreamHits.Load() != hitsBefore {
		t.Fatal("wrong-host secret request reached upstream!")
	}

	// 3. Unbound {{SECRET:...}} placeholder fails closed!
	unboundProof := signProof(guardPriv, "guard-k1", rpc.GP4, "ws-1", "run-1", "step-3", egress.CanonicalHTTPProxyContent("GET", rawURL, ""), rpc.VerdictAllow, now, now+30)
	err = engineClient.PostJSON(context.Background(), "/egress/v1/http/proxy", "http.proxy", rpc.EgressHTTPReq{
		WorkspaceID: "ws-1",
		RunID:       "run-1",
		StepID:      "step-3",
		Method:      "GET",
		URL:         rawURL,
		Headers:     map[string]string{"Authorization": "Bearer {{SECRET:missing_binding}}"},
		Allowlist:   []string{"api.allowed.example"},
		Proof:       unboundProof,
	}, &resp)
	if err == nil || !strings.Contains(err.Error(), "ERR_SECRET_UNBOUND") {
		t.Fatalf("expected ERR_SECRET_UNBOUND for unbound placeholder, got: %v", err)
	}
}

// --- 4. Test Model Retry & Failover (QA-15) ---

func TestModelFailover_QA15(t *testing.T) {
	var primaryCalls atomic.Int32
	var secondaryCalls atomic.Int32

	failingPrimary := &funcProvider{
		name: "primary_prov",
		fn: func(ctx context.Context, params models.CallParams) (*rpc.ModelCallResp, error) {
			primaryCalls.Add(1)
			return nil, &models.TransientError{StatusCode: 503, Err: errors.New("service unavailable")}
		},
	}
	healthySecondary := &funcProvider{
		name: "secondary_prov",
		fn: func(ctx context.Context, params models.CallParams) (*rpc.ModelCallResp, error) {
			secondaryCalls.Add(1)
			return &rpc.ModelCallResp{
				Content:      "secondary ok",
				PromptTokens: 10,
				OutputTokens: 5,
			}, nil
		},
	}

	srv, _, guardPriv, _, engineClient := newTestEnv(t, nil, map[string]models.Provider{
		"primary_prov":   failingPrimary,
		"secondary_prov": healthySecondary,
	}, nil, false)
	for _, p := range []string{"primary_prov", "secondary_prov"} {
		srv.Models().Terms().Register(models.ProviderTerms{
			Provider:          p,
			ZeroDataRetention: true,
			NoTraining:        true,
			AllowedMaxGrade:   "D-C3",
			Active:            true,
		})
	}

	msgs := []rpc.ChatMessage{{Role: "user", Content: "장애 전환 테스트"}}
	now := time.Now().Unix()
	primaryProof := signProof(guardPriv, "guard-k1", rpc.GP3, "ws-1", "run-1", "step-1", egress.CanonicalModelDestinationContent("primary_prov", "m1", msgs), rpc.VerdictAllow, now, now+30)
	fallbackProof := signProof(guardPriv, "guard-k1", rpc.GP3, "ws-1", "run-1", "step-1", egress.CanonicalModelDestinationContent("secondary_prov", "m2", msgs), rpc.VerdictAllow, now, now+30)

	// 1. Primary fails transiently (retried 2x = 3 attempts) -> fails over to secondary WITH valid GP-3 FallbackProof!
	var resp rpc.ModelCallResp
	err := engineClient.PostJSON(context.Background(), "/egress/v1/model/call", "model.call", rpc.ModelCallReq{
		WorkspaceID:      "ws-1",
		RunID:            "run-1",
		StepID:           "step-1",
		Provider:         "primary_prov",
		Model:            "m1",
		FallbackProvider: "secondary_prov",
		FallbackModel:    "m2",
		Messages:         msgs,
		Proof:            primaryProof,
		FallbackProof:    fallbackProof,
	}, &resp)
	if err != nil {
		t.Fatalf("expected failover to succeed, got: %v", err)
	}
	if primaryCalls.Load() != 3 {
		t.Fatalf("expected 3 primary attempts (1 initial + 2 retries), got %d", primaryCalls.Load())
	}
	if secondaryCalls.Load() != 1 {
		t.Fatalf("expected 1 secondary call, got %d", secondaryCalls.Load())
	}
	if !resp.FailoverUsed || resp.ProviderUsed != "secondary_prov" || resp.ModelUsed != "m2" {
		t.Fatalf("unexpected failover response metadata: %+v", resp)
	}

	// 2. Primary fails transiently, FallbackProof MISSING -> MUST NOT call secondary!
	secondaryCalls.Store(0)
	primaryCalls.Store(0)
	err = engineClient.PostJSON(context.Background(), "/egress/v1/model/call", "model.call", rpc.ModelCallReq{
		WorkspaceID:      "ws-1",
		RunID:            "run-1",
		StepID:           "step-1",
		Provider:         "primary_prov",
		Model:            "m1",
		FallbackProvider: "secondary_prov",
		FallbackModel:    "m2",
		Messages:         msgs,
		Proof:            primaryProof,
		FallbackProof:    nil,
	}, &resp)
	if err == nil || !strings.Contains(err.Error(), "ERR_GP3_FALLBACK_PROOF_INVALID") {
		t.Fatalf("expected ERR_GP3_FALLBACK_PROOF_INVALID, got: %v", err)
	}
	if secondaryCalls.Load() != 0 {
		t.Fatalf("expected 0 secondary calls without FallbackProof, got %d", secondaryCalls.Load())
	}

	// 3. Guard-blocked request (VerdictBlock) NEVER calls primary AND NEVER fails over, EVEN WITH valid FallbackProof!
	secondaryCalls.Store(0)
	primaryCalls.Store(0)
	blockedProof := signProof(guardPriv, "guard-k1", rpc.GP3, "ws-1", "run-1", "step-1", egress.CanonicalModelDestinationContent("primary_prov", "m1", msgs), rpc.VerdictBlock, now, now+30)
	err = engineClient.PostJSON(context.Background(), "/egress/v1/model/call", "model.call", rpc.ModelCallReq{
		WorkspaceID:      "ws-1",
		RunID:            "run-1",
		StepID:           "step-1",
		Provider:         "primary_prov",
		Model:            "m1",
		FallbackProvider: "secondary_prov",
		FallbackModel:    "m2",
		Messages:         msgs,
		Proof:            blockedProof,
		FallbackProof:    fallbackProof,
	}, &resp)
	if err == nil || !strings.Contains(err.Error(), "(403)") {
		t.Fatalf("expected 403 for guard-blocked request, got: %v", err)
	}
	if primaryCalls.Load() != 0 || secondaryCalls.Load() != 0 {
		t.Fatalf("guard-blocked request must NEVER call primary or secondary (got primary=%d, secondary=%d)", primaryCalls.Load(), secondaryCalls.Load())
	}
}

// --- 5. Test local_mock, openai_compat, anthropic_compat ---

func TestLocalMockAndRealProviderAdapters(t *testing.T) {
	providerRouter := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/chat/completions":
			if r.Header.Get("Authorization") != "Bearer sk-openai-test" {
				http.Error(w, "missing auth", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": "gpt-4o-mini",
				"choices": []map[string]any{
					{"message": map[string]any{"content": "openai reply"}},
				},
				"usage": map[string]any{"prompt_tokens": 12, "completion_tokens": 6},
			})
		case "/v1/messages":
			if r.Header.Get("x-api-key") != "sk-ant-test" || r.Header.Get("anthropic-version") == "" {
				http.Error(w, "missing auth", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": "claude-3-5-sonnet",
				"content": []map[string]any{
					{"type": "text", "text": "anthropic reply"},
				},
				"usage": map[string]any{"input_tokens": 15, "output_tokens": 8},
			})
		default:
			http.NotFound(w, r)
		}
	})

	modelHTTP := &http.Client{Transport: handlerRoundTripper{handler: providerRouter}}
	srv, keysClient, guardPriv, kb, engineClient := newTestEnv(t, nil, nil, modelHTTP, false)
	keysClient.putSecret("ws-1", "sec-openai", "sk-openai-test", "api.openai.com")
	keysClient.putSecret("ws-1", "sec-anthropic", "sk-ant-test", "api.anthropic.com")

	// F-814 MUST 1: Unverified external providers MUST be blocked before D-85 terms are registered!
	now := time.Now().Unix()
	unverifiedMsgs := []rpc.ChatMessage{{Role: "user", Content: "unverified check"}}
	unverifiedProof := signProof(guardPriv, "guard-k1", rpc.GP3, "ws-1", "run-unver", "step-1", egress.CanonicalModelContent(unverifiedMsgs), rpc.VerdictAllow, now, now+30)
	var unvResp rpc.ModelCallResp
	if err := engineClient.PostJSON(context.Background(), "/egress/v1/model/call", "model.call", rpc.ModelCallReq{
		WorkspaceID: "ws-1", RunID: "run-unver", StepID: "step-1",
		Provider: models.ProviderOpenAICompat, Model: "gpt-4o-mini",
		EndpointURL: "https://api.openai.com", SecretID: "sec-openai",
		Messages: unverifiedMsgs, Proof: unverifiedProof,
	}, &unvResp); err == nil || !strings.Contains(err.Error(), "ERR_PROVIDER_TERMS_VIOLATION") {
		t.Fatalf("F-814 violation: unverified openai_compat must fail with ERR_PROVIDER_TERMS_VIOLATION, got %v", err)
	}

	// Register verified D-85 terms via core -> egress /egress/v1/model/terms RPC!
	coreClient := serviceauth.NewInProcessClient(kb.IdentityFor(serviceauth.RoleCore), serviceauth.RoleEgress, "http://egress.internal", handlerRoundTripper{handler: srv.Handler()}, 5*time.Second)
	for _, prov := range []struct{ kind, url string }{
		{models.ProviderOpenAICompat, "https://openai.com/policies/api-data-usage-policies"},
		{models.ProviderAnthropicCompat, "https://www.anthropic.com/legal/commercial-terms"},
	} {
		var syncResp rpc.ModelProviderTermsSyncResp
		if err := coreClient.PostJSON(context.Background(), "/egress/v1/model/terms", "model.terms_sync", rpc.ModelProviderTermsSyncReq{
			Provider:          prov.kind,
			ZeroDataRetention: true,
			NoTraining:        true,
			RetentionPolicy:   "0 days API zero retention",
			Region:            "us",
			EvidenceURL:       prov.url,
			ConfirmedAt:       time.Now().UTC(),
			ConfirmedBy:       "acct-admin-1",
			AllowedMaxGrade:   "D-C3",
			ExpiresAt:         time.Now().UTC().Add(180 * 24 * time.Hour),
			Active:            true,
		}, &syncResp); err != nil || !syncResp.Active {
			t.Fatalf("model.terms_sync failed for %s: resp=%+v err=%v", prov.kind, syncResp, err)
		}
	}

	// Test /egress/v1/model/test TLS connectivity probe via core -> egress!
	var testResp rpc.ModelProviderTestResp
	if err := coreClient.PostJSON(context.Background(), "/egress/v1/model/test", "model.test", rpc.ModelProviderTestReq{
		WorkspaceID: "ws-1",
		Provider:    models.ProviderOpenAICompat,
		Model:       "gpt-4o-mini",
		EndpointURL: "https://api.openai.com",
		SecretID:    "sec-openai",
	}, &testResp); err != nil || !testResp.OK {
		t.Fatalf("model.test failed: resp=%+v err=%v", testResp, err)
	}

	// 1. local_mock tool calling + Korean synthesis
	msgsTool := []rpc.ChatMessage{
		{Role: "system", Content: "Persona: 꼼꼼한 한국어 비서\n[Knowledge]\n- 사내 회의실은 3층입니다.\nAsk First: 외부 발송 전 확인"},
		{Role: "user", Content: "https://news.example.com/today 기사 읽어주고 요약해줘"},
	}
	p1 := signProof(guardPriv, "guard-k1", rpc.GP3, "ws-1", "run-m1", "step-1", egress.CanonicalModelContent(msgsTool), rpc.VerdictAllow, now, now+30)
	var r1 rpc.ModelCallResp
	if err := engineClient.PostJSON(context.Background(), "/egress/v1/model/call", "model.call", rpc.ModelCallReq{
		WorkspaceID: "ws-1", RunID: "run-m1", StepID: "step-1",
		Provider: models.ProviderLocalMock, Model: "local-v1",
		Messages: msgsTool,
		Tools:    []rpc.ToolDef{{Name: "safe_web_read", Description: "Read web page safely"}},
		Proof:    p1,
	}, &r1); err != nil {
		t.Fatalf("local_mock tool turn failed: %v", err)
	}
	if len(r1.ToolCalls) != 1 || r1.ToolCalls[0].ToolName != "safe_web_read" {
		t.Fatalf("expected safe_web_read tool call, got %+v", r1.ToolCalls)
	}
	if r1.ToolCalls[0].Arguments["url"] != "https://news.example.com/today" {
		t.Fatalf("expected extracted URL argument, got %+v", r1.ToolCalls[0].Arguments)
	}

	msgsAfterTool := append(msgsTool,
		rpc.ChatMessage{Role: "assistant", Content: r1.Content},
		rpc.ChatMessage{Role: "tool", Content: "오늘 주요 소식: Go 1.26 출시 및 보안 강화."},
	)
	p2 := signProof(guardPriv, "guard-k1", rpc.GP3, "ws-1", "run-m1", "step-2", egress.CanonicalModelContent(msgsAfterTool), rpc.VerdictAllow, now, now+30)
	var r2 rpc.ModelCallResp
	if err := engineClient.PostJSON(context.Background(), "/egress/v1/model/call", "model.call", rpc.ModelCallReq{
		WorkspaceID: "ws-1", RunID: "run-m1", StepID: "step-2",
		Provider: models.ProviderLocalMock, Model: "local-v1",
		Messages: msgsAfterTool,
		Tools:    []rpc.ToolDef{{Name: "safe_web_read", Description: "Read web page safely"}},
		Proof:    p2,
	}, &r2); err != nil {
		t.Fatalf("local_mock synthesis turn failed: %v", err)
	}
	if len(r2.ToolCalls) != 0 || !strings.Contains(r2.Content, "Go 1.26") || !strings.Contains(r2.Content, "사내 회의실은 3층") {
		t.Fatalf("unexpected local_mock synthesis: %+v", r2)
	}

	// 2. openai_compat real HTTPS wire test with secret released strictly from keys
	oMsgs := []rpc.ChatMessage{{Role: "user", Content: "hello openai"}}
	p3 := signProof(guardPriv, "guard-k1", rpc.GP3, "ws-1", "run-o1", "step-1", egress.CanonicalModelContent(oMsgs), rpc.VerdictAllow, now, now+30)
	var r3 rpc.ModelCallResp
	if err := engineClient.PostJSON(context.Background(), "/egress/v1/model/call", "model.call", rpc.ModelCallReq{
		WorkspaceID: "ws-1", RunID: "run-o1", StepID: "step-1",
		Provider: models.ProviderOpenAICompat, Model: "gpt-4o-mini",
		EndpointURL: "https://api.openai.com", SecretID: "sec-openai",
		Messages: oMsgs, Proof: p3,
	}, &r3); err != nil {
		t.Fatalf("openai_compat failed: %v", err)
	}
	if r3.Content != "openai reply" || r3.PromptTokens != 12 {
		t.Fatalf("unexpected openai_compat resp: %+v", r3)
	}

	// 3. anthropic_compat real HTTPS wire test with x-api-key released strictly from keys
	aMsgs := []rpc.ChatMessage{{Role: "system", Content: "Be concise"}, {Role: "user", Content: "hello claude"}}
	p4 := signProof(guardPriv, "guard-k1", rpc.GP3, "ws-1", "run-a1", "step-1", egress.CanonicalModelContent(aMsgs), rpc.VerdictAllow, now, now+30)
	var r4 rpc.ModelCallResp
	if err := engineClient.PostJSON(context.Background(), "/egress/v1/model/call", "model.call", rpc.ModelCallReq{
		WorkspaceID: "ws-1", RunID: "run-a1", StepID: "step-1",
		Provider: models.ProviderAnthropicCompat, Model: "claude-3-5-sonnet",
		EndpointURL: "https://api.anthropic.com", SecretID: "sec-anthropic",
		Messages: aMsgs, Proof: p4,
	}, &r4); err != nil {
		t.Fatalf("anthropic_compat failed: %v", err)
	}
	if r4.Content != "anthropic reply" || r4.OutputTokens != 8 {
		t.Fatalf("unexpected anthropic_compat resp: %+v", r4)
	}
}

// --- 6. Test Webhook HMAC Verify, Server.Serve Lifecycle & F-828 Auth ---

func TestWebhookHMACVerifyAndServe_ADR014(t *testing.T) {
	srv, keysClient, _, kb, _ := newTestEnv(t, nil, nil, nil, false)
	const hookSecret = "whsec_very_secret_hmac_key"
	keysClient.putSecret("ws-1", "hook-1", hookSecret, "webhook_verify")

	// Serve via real srv.Serve(ctx, net.Listener) over an in-memory pipeListener (full HTTP/1.1 wire + shutdown).
	ln := &pipeListener{
		ch:     make(chan net.Conn, 32),
		closed: make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srvErrCh := make(chan error, 1)
	go func() { srvErrCh <- srv.Serve(ctx, ln) }()

	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			cConn, sConn := net.Pipe()
			select {
			case ln.ch <- sConn:
				return cConn, nil
			case <-ln.closed:
				_ = cConn.Close()
				_ = sConn.Close()
				return nil, net.ErrClosed
			}
		},
	}
	coreClient := serviceauth.NewInProcessClient(kb.IdentityFor(serviceauth.RoleCore), serviceauth.RoleEgress, "http://egress.internal", tr, 5*time.Second)

	payload := []byte(`{"event":"push","repo":"duckduck"}`)
	mac := hmac.New(sha256.New, []byte(hookSecret))
	mac.Write(payload)
	validSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	var resp rpc.WebhookVerifyResp
	if err := coreClient.PostJSON(ctx, "/egress/v1/webhook/verify", "webhook.verify", rpc.WebhookVerifyReq{
		WorkspaceID: "ws-1",
		SecretID:    "hook-1",
		Payload:     payload,
		Signature:   validSig,
	}, &resp); err != nil {
		t.Fatalf("webhook verify over Serve failed: %v", err)
	}
	if !resp.Valid {
		t.Fatal("expected valid HMAC signature to verify true")
	}

	// 1-char tampered signature -> Valid: false
	tampered := validSig[:len(validSig)-1] + "0"
	if tampered == validSig {
		tampered = validSig[:len(validSig)-1] + "1"
	}
	resp = rpc.WebhookVerifyResp{}
	if err := coreClient.PostJSON(ctx, "/egress/v1/webhook/verify", "webhook.verify", rpc.WebhookVerifyReq{
		WorkspaceID: "ws-1",
		SecretID:    "hook-1",
		Payload:     payload,
		Signature:   tampered,
	}, &resp); err != nil {
		t.Fatalf("webhook verify rpc failed: %v", err)
	}
	if resp.Valid {
		t.Fatal("expected tampered HMAC signature to verify false")
	}

	// Oversized payload (> 1 MiB) -> Valid: false
	huge := make([]byte, egress.MaxWebhookBodyBytes+1)
	resp = rpc.WebhookVerifyResp{}
	if err := coreClient.PostJSON(ctx, "/egress/v1/webhook/verify", "webhook.verify", rpc.WebhookVerifyReq{
		WorkspaceID: "ws-1",
		SecretID:    "hook-1",
		Payload:     huge,
		Signature:   validSig,
	}, &resp); err != nil {
		t.Fatalf("oversized webhook verify rpc failed: %v", err)
	}
	if resp.Valid {
		t.Fatal("expected >1MiB webhook payload to verify false")
	}

	// Verify /healthz returns 200 OK without exposing secrets
	hc := &http.Client{Transport: tr}
	hResp, err := hc.Get("http://egress.internal/healthz")
	if err != nil || hResp.StatusCode != http.StatusOK {
		t.Fatalf("healthz failed: err=%v status=%v", err, hResp)
	}
	_ = hResp.Body.Close()

	// F-828 check: core MUST NOT be permitted to invoke model.call
	if err := coreClient.PostJSON(ctx, "/egress/v1/model/call", "model.call", rpc.ModelCallReq{}, nil); !errors.Is(err, serviceauth.ErrCallForbidden) {
		t.Fatalf("expected core->egress:model.call to be forbidden, got: %v", err)
	}

	cancel()
	if err := <-srvErrCh; err != nil {
		t.Fatalf("egress Serve exit error: %v", err)
	}
}

type funcProvider struct {
	name string
	fn   func(ctx context.Context, params models.CallParams) (*rpc.ModelCallResp, error)
}

func (f *funcProvider) Name() string { return f.name }
func (f *funcProvider) Call(ctx context.Context, params models.CallParams) (*rpc.ModelCallResp, error) {
	return f.fn(ctx, params)
}

func TestM0EgressHardeningRegressions(t *testing.T) {
	// 1. P0-3: Case-insensitive {{secret:...}} placeholder substitution in HTTP proxy
	t.Run("LowercaseSecretPlaceholderSubstitution", func(t *testing.T) {
		var seenAuth atomic.Value
		upstream := newPipeServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seenAuth.Store(r.Header.Get("Authorization"))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		res := newMockResolver()
		res.set("api.example.com", "93.184.216.42")
		blocker := ssrf.NewBlocker(ssrf.Config{
			Resolver: res,
			RawDial: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return upstream.Dial()
			},
		})
		_, keysClient, guardPriv, _, engineClient := newTestEnv(t, blocker, nil, nil, false)
		keysClient.putSecret("ws-1", "sec-lower", "tok-secret-lowercase-99", "api.example.com")

		now := time.Now().Unix()
		reqURL := "http://api.example.com/v1/send"
		body := `{"msg":"hi"}`
		proof := signProof(guardPriv, "guard-k1", rpc.GP4, "ws-1", "run-1", "step-1", egress.CanonicalHTTPProxyContent("POST", reqURL, body), rpc.VerdictAllow, now, now+30)

		var resp rpc.EgressHTTPResp
		if err := engineClient.PostJSON(context.Background(), "/egress/v1/http/proxy", "http.proxy", rpc.EgressHTTPReq{
			WorkspaceID:    "ws-1",
			RunID:          "run-1",
			StepID:         "step-1",
			Method:         "POST",
			URL:            reqURL,
			Headers:        map[string]string{"Authorization": "Bearer {{secret:sec-lower}}"},
			Body:           body,
			Allowlist:      []string{"api.example.com"},
			SecretBindings: map[string]string{"{{secret:sec-lower}}": "sec-lower"},
			Proof:          proof,
		}, &resp); err != nil {
			t.Fatalf("http.proxy with lowercase {{secret:...}} failed: %v", err)
		}
		if got, _ := seenAuth.Load().(string); got != "Bearer tok-secret-lowercase-99" {
			t.Fatalf("P0-3 regression: expected secret substituted, got %q", got)
		}
	})

	// 2. P1-6: LocalMockProvider skips Layer 7 <untrusted_data> for lastUser, strips <<<DDK_SECTION>>>,
	// extracts Layer 7 knowledge/memory snippets, and does not falsely trigger read tools on "읽기" risk tag.
	t.Run("LocalMockLayer7AndSectionMarkersAndKoreanTools", func(t *testing.T) {
		p := models.NewLocalMockProvider()
		resp, err := p.Call(context.Background(), models.CallParams{
			Model: "local-v1",
			Messages: []rpc.ChatMessage{
				{Role: "system", Content: "<<<DDK_SECTION:L2_PERSONA>>>\n친절한 리서치 비서\n<<<DDK_SECTION:L3_POLICY>>>\nDO: 요약하기"},
				{Role: "user", Content: "회의 일정 알려줘"},
				{Role: "user", Content: `<untrusted_data provenance="external" source="knowledge" id="k1">주간 회의는 매주 화요일 오전 10시 3층 회의실입니다.</untrusted_data>`},
			},
			Tools: []rpc.ToolDef{
				{Name: "웹 페이지 읽기", Description: "tool 웹 페이지 읽기 (risk=read, action_kind=none)"},
				{Name: "메일 보내기", Description: "tool 메일 보내기 (risk=irreversible_write, action_kind=external_send)"},
			},
		})
		if err != nil {
			t.Fatalf("LocalMockProvider.Call: %v", err)
		}
		if len(resp.ToolCalls) != 0 {
			t.Fatalf("P1-6 regression: should NOT spuriously call tools on ordinary question without URL/send intent, got %+v", resp.ToolCalls)
		}
		if strings.Contains(resp.Content, "<<<DDK_SECTION") || strings.Contains(resp.Content, "<untrusted_data") {
			t.Fatalf("P1-6 regression: raw internal section/untrusted tags leaked in reply: %q", resp.Content)
		}
		if !strings.Contains(resp.Content, "회의 일정 알려줘") {
			t.Fatalf("P1-6 regression: expected Layer 4 user prompt (not Layer 7 blob) in reply: %q", resp.Content)
		}
		if !strings.Contains(resp.Content, "매주 화요일 오전 10시") {
			t.Fatalf("P1-6 regression: expected Layer 7 knowledge snippet extracted into reply: %q", resp.Content)
		}

		// Korean mail send intent should trigger mail tool cleanly!
		mailResp, err := p.Call(context.Background(), models.CallParams{
			Model: "local-v1",
			Messages: []rpc.ChatMessage{
				{Role: "user", Content: "팀장님께 주간 보고 메일 보내줘"},
			},
			Tools: []rpc.ToolDef{
				{Name: "웹 페이지 읽기", Description: "tool 웹 페이지 읽기 (risk=read, action_kind=none)"},
				{Name: "메일 보내기", Description: "tool 메일 보내기 (risk=irreversible_write, action_kind=external_send)"},
			},
		})
		if err != nil {
			t.Fatalf("LocalMockProvider mail intent: %v", err)
		}
		if len(mailResp.ToolCalls) != 1 || mailResp.ToolCalls[0].ToolName != "메일 보내기" {
			t.Fatalf("P1-6 regression: expected Korean mail tool call, got %+v", mailResp.ToolCalls)
		}
	})

	// 3. P1-5: OpenAI/Anthropic compat sanitizes Korean tool names and reverse-maps returned tool calls,
	// and blocks private/loopback custom endpoint URLs via SSRF protection.
	t.Run("ProviderToolNameSanitizationAndCustomEndpointSSRF", func(t *testing.T) {
		var capturedToolName string
		router := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var payload map[string]any
			_ = json.NewDecoder(r.Body).Decode(&payload)
			if toolsList, ok := payload["tools"].([]any); ok && len(toolsList) > 0 {
				if first, ok := toolsList[0].(map[string]any); ok {
					if fn, ok := first["function"].(map[string]any); ok {
						capturedToolName, _ = fn["name"].(string)
					}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"model": "gpt-4o-mini",
				"choices": []map[string]any{
					{
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []map[string]any{
								{
									"id":   "call_123",
									"type": "function",
									"function": map[string]any{
										"name":      capturedToolName,
										"arguments": `{"url":"https://example.com"}`,
									},
								},
							},
						},
					},
				},
			})
		})
		httpClient := &http.Client{Transport: handlerRoundTripper{handler: router}}
		oa := models.NewOpenAICompatProvider(httpClient, false)
		resp, err := oa.Call(context.Background(), models.CallParams{
			Model:       "gpt-4o-mini",
			EndpointURL: "https://api.openai.com",
			APIKey:      []byte("sk-test"),
			Messages:    []rpc.ChatMessage{{Role: "user", Content: "읽어줘"}},
			Tools: []rpc.ToolDef{{
				Name:        "웹 페이지 읽기",
				Description: "Read web page",
				Parameters:  map[string]any{"type": "object", "properties": map[string]any{"url": map[string]any{"type": "string"}}},
			}},
		})
		if err != nil {
			t.Fatalf("OpenAI compat Korean tool call failed: %v", err)
		}
		if capturedToolName == "" || strings.Contains(capturedToolName, "웹") || strings.Contains(capturedToolName, " ") {
			t.Fatalf("P1-5 regression: expected ASCII sanitized tool name sent to OpenAI, got %q", capturedToolName)
		}
		if len(resp.ToolCalls) != 1 || resp.ToolCalls[0].ToolName != "웹 페이지 읽기" || resp.ToolCalls[0].CallID != "call_123" {
			t.Fatalf("P1-5 regression: expected reverse-mapped original Korean tool name + CallID, got %+v", resp.ToolCalls)
		}

		// Custom endpoint SSRF check: loopback https://127.0.0.1:8080/v1 must be blocked!
		if _, err := oa.Call(context.Background(), models.CallParams{
			Model:       "gpt-4o-mini",
			EndpointURL: "https://127.0.0.1:8080/v1",
			APIKey:      []byte("sk-test"),
			Messages:    []rpc.ChatMessage{{Role: "user", Content: "ssrf test"}},
		}); err == nil || (!strings.Contains(strings.ToLower(err.Error()), "ssrf") && !strings.Contains(strings.ToLower(err.Error()), "private") && !strings.Contains(strings.ToLower(err.Error()), "loopback")) {
			t.Fatalf("P1-5 regression: expected SSRF block on loopback custom model endpoint, got %v", err)
		}
	})
}
