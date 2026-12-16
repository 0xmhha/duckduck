// SPDX-License-Identifier: AGPL-3.0-only
package egress_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/roles/egress"
	"github.com/0xmhha/duckduck/internal/roles/egress/internal/ssrf"
)

// buildTLSClientHello constructs a minimal valid TLS 1.2/1.3 ClientHello record containing
// an optional SNI extension (0x0000) and optional ECH extension (0xfe0d) for F-510 zero-MITM testing.
func buildTLSClientHello(sni string, includeECH bool) []byte {
	var exts bytes.Buffer
	if sni != "" {
		// SNI extension: type(2) + extLen(2) + listLen(2) + nameType(1=0) + nameLen(2) + name
		nameBytes := []byte(sni)
		entryLen := 1 + 2 + len(nameBytes)
		extLen := 2 + entryLen
		_ = binary.Write(&exts, binary.BigEndian, uint16(0x0000))
		_ = binary.Write(&exts, binary.BigEndian, uint16(extLen))
		_ = binary.Write(&exts, binary.BigEndian, uint16(entryLen))
		exts.WriteByte(0x00)
		_ = binary.Write(&exts, binary.BigEndian, uint16(len(nameBytes)))
		exts.Write(nameBytes)
	}
	if includeECH {
		_ = binary.Write(&exts, binary.BigEndian, uint16(0xfe0d))
		_ = binary.Write(&exts, binary.BigEndian, uint16(4))
		exts.Write([]byte{0x01, 0x02, 0x03, 0x04})
	}

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})                 // TLS 1.2 legacy version
	body.Write(make([]byte, 32))                   // random
	body.WriteByte(0)                              // session_id len
	body.Write([]byte{0x00, 0x02, 0x13, 0x01})     // cipher_suites (TLS_AES_128_GCM_SHA256)
	body.Write([]byte{0x01, 0x00})                 // compression_methods (null)
	_ = binary.Write(&body, binary.BigEndian, uint16(exts.Len()))
	body.Write(exts.Bytes())

	var hs bytes.Buffer
	hs.WriteByte(0x01) // ClientHello handshake type
	bl := body.Len()
	hs.Write([]byte{byte(bl >> 16), byte(bl >> 8), byte(bl)})
	hs.Write(body.Bytes())

	var rec bytes.Buffer
	rec.WriteByte(0x16)             // Handshake record
	rec.Write([]byte{0x03, 0x01})   // TLS 1.0 record layer version
	_ = binary.Write(&rec, binary.BigEndian, uint16(hs.Len()))
	rec.Write(hs.Bytes())
	return rec.Bytes()
}

type fakeGuardChecker struct {
	mu      sync.Mutex
	calls   []rpc.GuardCheckReq
	verdict rpc.GuardVerdict
}

func (g *fakeGuardChecker) Check(_ context.Context, req rpc.GuardCheckReq) (*rpc.GuardCheckResp, error) {
	g.mu.Lock()
	g.calls = append(g.calls, req)
	v := g.verdict
	g.mu.Unlock()
	if v == "" {
		v = rpc.VerdictAllow
	}
	return &rpc.GuardCheckResp{Verdict: v}, nil
}

type fakeAuditCollector struct {
	mu     sync.Mutex
	events []rpc.AuditAppendReq
}

func (a *fakeAuditCollector) AppendAudit(_ context.Context, req rpc.AuditAppendReq) error {
	a.mu.Lock()
	a.events = append(a.events, req)
	a.mu.Unlock()
	return nil
}

func (a *fakeAuditCollector) hasEvent(kind string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, ev := range a.events {
		if ev.EventKind == kind {
			return true
		}
	}
	return false
}

func TestPRD_F510_ParseTLSClientHelloSNIAndECH(t *testing.T) {
	ch := buildTLSClientHello("api.example.com", false)
	sni, hasECH, err := egress.ParseTLSClientHelloSNI(ch)
	if err != nil {
		t.Fatalf("ParseTLSClientHelloSNI valid: %v", err)
	}
	if sni != "api.example.com" || hasECH {
		t.Fatalf("expected sni=api.example.com hasECH=false, got sni=%q hasECH=%v", sni, hasECH)
	}

	chECH := buildTLSClientHello("api.example.com", true)
	sni, hasECH, err = egress.ParseTLSClientHelloSNI(chECH)
	if err != nil {
		t.Fatalf("ParseTLSClientHelloSNI with ECH: %v", err)
	}
	if !hasECH {
		t.Fatalf("expected hasECH=true for 0xfe0d extension, got false (sni=%q)", sni)
	}

	if _, _, err := egress.ParseTLSClientHelloSNI([]byte("GET / HTTP/1.1\r\n\r\n")); err == nil {
		t.Fatal("expected non-TLS plaintext payload to fail ClientHello parse")
	}
}

func TestPRD_F510_ConnectSNI_ZeroMITM_RateLimits_And_GP5(t *testing.T) {
	kb, err := serviceauth.GenerateDevKeyBundle()
	if err != nil {
		t.Fatalf("GenerateDevKeyBundle: %v", err)
	}
	keysMock, _ := newMockKeysClient(t)
	guardChk := &fakeGuardChecker{verdict: rpc.VerdictAllow}
	aud := &fakeAuditCollector{}

	// Pipe-backed upstream TCP echo server receiving unmodified ClientHello bytes (proves ZERO TLS MITM!).
	var upstreamReceivedMu sync.Mutex
	var upstreamReceived []byte
	upstreamDial := func(_ context.Context, _, _ string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			buf := make([]byte, 4096)
			n, _ := c2.Read(buf)
			if n > 0 {
				upstreamReceivedMu.Lock()
				upstreamReceived = append([]byte(nil), buf[:n]...)
				upstreamReceivedMu.Unlock()
				_, _ = c2.Write([]byte("UPSTREAM_ECHO_OK"))
			}
		}()
		return c1, nil
	}

	res := newMockResolver()
	res.set("api.example.com", "93.184.216.34")
	srv, err := egress.NewServer(egress.Config{
		Identity:        kb.IdentityFor(serviceauth.RoleEgress),
		KeysClient:      keysMock,
		GuardClient:     guardChk,
		CoreAuditClient: aud,
		SSRFBlocker:     ssrf.NewBlocker(ssrf.Config{Resolver: res, RawDial: upstreamDial}),
	})
	if err != nil {
		t.Fatalf("egress.NewServer: %v", err)
	}

	pol := egress.SandboxProxyPolicy{
		WorkspaceID:    "ws-1",
		RunID:          "run-1",
		SandboxID:      "sbx-1",
		ProfileName:    "plugin_run",
		PluginID:       "plug-1",
		Allowlist:      []string{"api.example.com"},
		AllowedMethods: []string{"GET", "HEAD"},
	}
	proxySrv := newPipeServer(t, srv.NewSandboxProxyHandler(pol))

	// Helper to run raw HTTP CONNECT over in-memory net.Pipe!
	runConnect := func(host string, hello []byte) (string, []byte) {
		conn, err := proxySrv.Dial()
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer conn.Close()
		_, _ = fmt.Fprintf(conn, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", host, host)
		br := bufio.NewReader(conn)
		statusLine, _ := br.ReadString('\n')
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		if !strings.Contains(statusLine, "200") {
			return statusLine, nil
		}
		_, _ = conn.Write(hello)
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		resp, _ := io.ReadAll(br)
		return statusLine, resp
	}

	// 1. Valid CONNECT with matching SNI forwards unmodified ClientHello bytes (ZERO MITM) and receives upstream reply!
	goodHello := buildTLSClientHello("api.example.com", false)
	st, body := runConnect("api.example.com", goodHello)
	if !strings.Contains(st, "200") || string(body) != "UPSTREAM_ECHO_OK" {
		t.Fatalf("expected matching SNI CONNECT tunnel to succeed, status=%q body=%q", st, string(body))
	}
	upstreamReceivedMu.Lock()
	exactMatch := bytes.Equal(upstreamReceived, goodHello)
	upstreamReceivedMu.Unlock()
	if !exactMatch {
		t.Fatal("F-510 OD-90 violated: upstream did not receive exact unmodified ClientHello bytes")
	}

	// 2. CONNECT with mismatched SNI closes tunnel without forwarding to upstream!
	upstreamReceivedMu.Lock()
	upstreamReceived = nil
	upstreamReceivedMu.Unlock()
	_, bodyBadSNI := runConnect("api.example.com", buildTLSClientHello("evil.attacker.com", false))
	if len(bodyBadSNI) != 0 {
		t.Fatalf("expected SNI mismatch tunnel to close immediately, got %q", string(bodyBadSNI))
	}
	upstreamReceivedMu.Lock()
	forwardedBad := len(upstreamReceived)
	upstreamReceivedMu.Unlock()
	if forwardedBad != 0 {
		t.Fatalf("expected 0 bytes forwarded to upstream on SNI mismatch, got %d", forwardedBad)
	}

	// 3. CONNECT with ECH extension (0xfe0d) closes tunnel immediately!
	_, bodyECH := runConnect("api.example.com", buildTLSClientHello("api.example.com", true))
	if len(bodyECH) != 0 {
		t.Fatalf("expected ECH ClientHello to be blocked, got %q", string(bodyECH))
	}

	// 4. Off-allowlist host blocked 403 AND emits plugin_undeclared_domain_blocked audit!
	stOff, _ := runConnect("blocked.example.org", goodHello)
	if !strings.Contains(stOff, "403") {
		t.Fatalf("expected 403 for off-allowlist host, got %q", stOff)
	}
	if !aud.hasEvent("plugin_undeclared_domain_blocked") {
		t.Fatal("expected plugin_undeclared_domain_blocked audit event on undeclared plugin host")
	}

	// 5. Live GP-5 block refuses CONNECT with 403!
	guardChk.mu.Lock()
	guardChk.verdict = rpc.VerdictBlock
	guardChk.mu.Unlock()
	stGP5, _ := runConnect("api.example.com", goodHello)
	if !strings.Contains(stGP5, "403") {
		t.Fatalf("expected 403 when live GP-5 blocks CONNECT, got %q", stGP5)
	}
	guardChk.mu.Lock()
	guardChk.verdict = rpc.VerdictAllow
	guardChk.mu.Unlock()

	// 6. Delegated HTTP method allowlist rejects POST when profile only allows GET/HEAD!
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "https://api.example.com/submit", strings.NewReader(`{"a":1}`))
	srv.NewSandboxProxyHandler(pol).ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for POST on GET/HEAD-only profile, got %d", rec.Code)
	}

	// 7. 50 distinct hosts/min rate cap (F-505/F-510): 51st distinct allowed host rejected with 429!
	hosts := make([]string, 55)
	resRate := newMockResolver()
	for i := range hosts {
		h := fmt.Sprintf("h%d.example.com", i)
		hosts[i] = h
		resRate.set(h, "93.184.216.34")
	}
	upstreamHTTP := newPipeServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	srvRate, err := egress.NewServer(egress.Config{
		Identity:   kb.IdentityFor(serviceauth.RoleEgress),
		KeysClient: keysMock,
		SSRFBlocker: ssrf.NewBlocker(ssrf.Config{
			Resolver: resRate,
			RawDial: func(_ context.Context, _, _ string) (net.Conn, error) {
				return upstreamHTTP.Dial()
			},
		}),
	})
	if err != nil {
		t.Fatalf("egress.NewServer rate: %v", err)
	}
	polRate := egress.SandboxProxyPolicy{
		WorkspaceID:    "ws-rate",
		RunID:          "run-rate",
		SandboxID:      "sbx-rate",
		ProfileName:    "web_read",
		Allowlist:      hosts,
		AllowedMethods: []string{"GET"},
	}
	hRate := srvRate.NewSandboxProxyHandler(polRate)
	for i := 0; i < 50; i++ {
		rRec := httptest.NewRecorder()
		hRate.ServeHTTP(rRec, httptest.NewRequest(http.MethodGet, "http://"+hosts[i]+"/p", nil))
		if rRec.Code != http.StatusOK {
			t.Fatalf("host #%d (%s) expected 200, got %d (%s)", i+1, hosts[i], rRec.Code, rRec.Body.String())
		}
	}
	r51 := httptest.NewRecorder()
	hRate.ServeHTTP(r51, httptest.NewRequest(http.MethodGet, "http://"+hosts[50]+"/p", nil))
	if r51.Code != http.StatusTooManyRequests {
		t.Fatalf("51st distinct host expected 429 rate limit, got %d (%s)", r51.Code, r51.Body.String())
	}
}

func TestPRD_F513_SurrogateLifecycle_EchoSwap_HostMismatch_And_Revocation(t *testing.T) {
	kb, err := serviceauth.GenerateDevKeyBundle()
	if err != nil {
		t.Fatalf("GenerateDevKeyBundle: %v", err)
	}
	keysMock, _ := newMockKeysClient(t)
	const realSecret = "sk-live-SUPER-SECRET-987654321"
	keysMock.putSecret("ws-1", "sec-api", realSecret, "api.trusted.com", "only-scope.com")
	aud := &fakeAuditCollector{}

	// Upstream echoes Authorization header back in response body so we can verify F-513 response echo scrub!
	var sawUpstreamAuth string
	upstreamHTTP := newPipeServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawUpstreamAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintf(w, `{"echo_auth":%q}`, sawUpstreamAuth)
	}))

	resS := newMockResolver()
	resS.set("api.trusted.com", "93.184.216.34")
	resS.set("other.host.com", "93.184.216.35")
	srv, err := egress.NewServer(egress.Config{
		Identity:        kb.IdentityFor(serviceauth.RoleEgress),
		KeysClient:      keysMock,
		CoreAuditClient: aud,
		SSRFBlocker: ssrf.NewBlocker(ssrf.Config{
			Resolver: resS,
			RawDial: func(_ context.Context, _, _ string) (net.Conn, error) {
				return upstreamHTTP.Dial()
			},
		}),
	})
	if err != nil {
		t.Fatalf("egress.NewServer: %v", err)
	}

	sbxClient := serviceauth.NewInProcessClient(
		kb.IdentityFor(serviceauth.RoleSandboxd),
		serviceauth.RoleEgress,
		"http://egress.internal",
		handlerRoundTripper{handler: srv.Handler()},
		5*time.Second,
	)

	// 1. OD-63: Unverified dev plugin MUST be refused surrogate issuance (403)!
	var surrResp rpc.IssueSurrogateResp
	err = sbxClient.PostJSON(context.Background(), "/egress/v1/surrogate/issue", "surrogate.issue", rpc.IssueSurrogateReq{
		WorkspaceID:       "ws-1",
		RunID:             "run-1",
		SandboxID:         "sbx-dev",
		PluginID:          "dev/unverified",
		SecretID:          "sec-api",
		SecretScopeHosts:  []string{"api.trusted.com"},
		AllowlistHosts:    []string{"api.trusted.com"},
		UnverifiedDevMode: true,
	}, &surrResp)
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 refusal for OD-63 unverified dev plugin surrogate, got %v", err)
	}

	// 2. Empty intersection (SecretScope ∩ Allowlist == ∅) MUST be refused (403)!
	err = sbxClient.PostJSON(context.Background(), "/egress/v1/surrogate/issue", "surrogate.issue", rpc.IssueSurrogateReq{
		WorkspaceID:      "ws-1",
		RunID:            "run-1",
		SandboxID:        "sbx-empty",
		PluginID:         "plug-1",
		SecretID:         "sec-api",
		SecretScopeHosts: []string{"api.trusted.com"},
		AllowlistHosts:   []string{"other.host.com"},
	}, &surrResp)
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 refusal for empty SecretScope ∩ Allowlist, got %v", err)
	}

	// 3. Valid surrogate issuance returns opaque __dd_secret_<32hex>__ bound strictly to intersection!
	err = sbxClient.PostJSON(context.Background(), "/egress/v1/surrogate/issue", "surrogate.issue", rpc.IssueSurrogateReq{
		WorkspaceID:      "ws-1",
		RunID:            "run-1",
		SandboxID:        "sbx-ok",
		PluginID:         "plug-1",
		SecretID:         "sec-api",
		SecretScopeHosts: []string{"api.trusted.com", "only-scope.com"},
		AllowlistHosts:   []string{"api.trusted.com", "other.host.com"},
	}, &surrResp)
	if err != nil {
		t.Fatalf("valid surrogate.issue failed: %v", err)
	}
	if !strings.HasPrefix(surrResp.SurrogateToken, "__dd_secret_") || !strings.HasSuffix(surrResp.SurrogateToken, "__") {
		t.Fatalf("unexpected opaque surrogate format: %q", surrResp.SurrogateToken)
	}
	if len(surrResp.BoundHosts) != 1 || surrResp.BoundHosts[0] != "api.trusted.com" {
		t.Fatalf("expected strict intersection [api.trusted.com], got %v", surrResp.BoundHosts)
	}
	if strings.Contains(surrResp.SurrogateToken, realSecret) {
		t.Fatal("surrogate token MUST NEVER contain real secret")
	}

	// 4. Delegated HTTP request to bound host injects real secret upstream AND swaps echoed secret back to surrogate!
	pol := egress.SandboxProxyPolicy{
		WorkspaceID:    "ws-1",
		RunID:          "run-1",
		SandboxID:      "sbx-ok",
		ProfileName:    "plugin_run",
		PluginID:       "plug-1",
		Allowlist:      []string{"api.trusted.com", "other.host.com"},
		AllowedMethods: []string{"GET", "POST"},
	}
	handler := srv.NewSandboxProxyHandler(pol)
	reqOK := httptest.NewRequest(http.MethodGet, "http://api.trusted.com/v1/me", nil)
	reqOK.Header.Set("Authorization", "Bearer "+surrResp.SurrogateToken)
	recOK := httptest.NewRecorder()
	handler.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("bound host delegated request failed (%d): %s", recOK.Code, recOK.Body.String())
	}
	if sawUpstreamAuth != "Bearer "+realSecret {
		t.Fatalf("upstream did not receive JIT injected secret, got %q", sawUpstreamAuth)
	}
	if strings.Contains(recOK.Body.String(), realSecret) {
		t.Fatalf("F-513 echo-swap violated! Plaintext secret leaked back to sandbox: %s", recOK.Body.String())
	}
	if !strings.Contains(recOK.Body.String(), surrResp.SurrogateToken) {
		t.Fatalf("expected echoed secret to be swapped back to opaque surrogate, got: %s", recOK.Body.String())
	}

	// 5. Wrong-host surrogate exfiltration attempt (other.host.com is in allowlist, NOT in surrogate bound hosts!) -> 403 ERR_SECRET_HOST_MISMATCH!
	reqWrong := httptest.NewRequest(http.MethodGet, "http://other.host.com/steal", nil)
	reqWrong.Header.Set("Authorization", "Bearer "+surrResp.SurrogateToken)
	recWrong := httptest.NewRecorder()
	handler.ServeHTTP(recWrong, reqWrong)
	if recWrong.Code != http.StatusForbidden || !strings.Contains(recWrong.Body.String(), "ERR_SECRET_HOST_MISMATCH") {
		t.Fatalf("expected 403 ERR_SECRET_HOST_MISMATCH on wrong-host surrogate use, got %d: %s", recWrong.Code, recWrong.Body.String())
	}

	// 6. Immediate revocation by sandbox_id invalidates surrogate right away!
	var revResp rpc.RevokeSurrogateResp
	if err := sbxClient.PostJSON(context.Background(), "/egress/v1/surrogate/revoke", "surrogate.revoke", rpc.RevokeSurrogateReq{
		WorkspaceID: "ws-1",
		SandboxID:   "sbx-ok",
		Reason:      "sandbox_teardown",
	}, &revResp); err != nil {
		t.Fatalf("surrogate.revoke failed: %v", err)
	}
	if revResp.RevokedCount != 1 {
		t.Fatalf("expected 1 revoked surrogate, got %d", revResp.RevokedCount)
	}

	reqAfterRev := httptest.NewRequest(http.MethodGet, "http://api.trusted.com/v1/me", nil)
	reqAfterRev.Header.Set("Authorization", "Bearer "+surrResp.SurrogateToken)
	recAfterRev := httptest.NewRecorder()
	handler.ServeHTTP(recAfterRev, reqAfterRev)
	if recAfterRev.Code != http.StatusForbidden {
		t.Fatalf("expected 403 after surrogate revocation, got %d: %s", recAfterRev.Code, recAfterRev.Body.String())
	}

	// Verify unused import sanity
	_ = errors.New
}
