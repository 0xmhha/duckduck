// SPDX-License-Identifier: AGPL-3.0-only
package egress_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/roles/egress"
	"github.com/0xmhha/duckduck/internal/roles/egress/internal/ssrf"
)

// newNamedTLSPipeServer serves HTTPS over in-memory net.Pipe with a self-signed certificate
// valid for dnsNames, returning the pipeServer and a *tls.Config trusting that cert.
func newNamedTLSPipeServer(t *testing.T, dnsNames []string, handler http.Handler) (*pipeServer, *tls.Config) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	x509Cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(x509Cert)

	ln := &pipeListener{
		ch:     make(chan net.Conn, 32),
		closed: make(chan struct{}),
	}
	tlsLn := tls.NewListener(ln, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(tlsLn) }()
	t.Cleanup(func() {
		_ = tlsLn.Close()
		_ = ln.Close()
		_ = srv.Close()
	})
	return &pipeServer{ln: ln, srv: srv}, &tls.Config{
		RootCAs:    pool,
		MinVersion: tls.VersionTLS12,
	}
}

type staticHostResolver struct {
	hosts map[string][]netip.Addr
}

func (r staticHostResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if addrs, ok := r.hosts[strings.ToLower(host)]; ok {
		return addrs, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host}
}

func TestPRE_F663_MarketFetch_HTTPS_SSRF_SizeCap_And_ZeroHeaders(t *testing.T) {
	ctx := context.Background()
	kb, err := serviceauth.GenerateDevKeyBundle()
	if err != nil {
		t.Fatalf("GenerateDevKeyBundle: %v", err)
	}

	var gotHeaders http.Header
	var hdrMu sync.Mutex
	tlsSrv, clientTLS := newNamedTLSPipeServer(t, []string{"market.example.com"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdrMu.Lock()
		gotHeaders = r.Header.Clone()
		hdrMu.Unlock()
		switch r.URL.Path {
		case "/index.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"plugins":[{"id":"duck.weather"}]}`))
		case "/huge.bin":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(bytes.Repeat([]byte("A"), egress.MaxMarketFetchBytes+128))
		default:
			http.NotFound(w, r)
		}
	}))

	blocker := ssrf.NewBlocker(ssrf.Config{
		Resolver: staticHostResolver{
			hosts: map[string][]netip.Addr{
				"market.example.com":  {netip.MustParseAddr("93.184.216.34")},
				"private.example.com": {netip.MustParseAddr("10.0.0.42")},
			},
		},
		RawDial: func(_ context.Context, _, _ string) (net.Conn, error) {
			return tlsSrv.Dial()
		},
		TLSConfig: clientTLS,
	})

	srv, err := egress.NewServer(egress.Config{
		Identity:    kb.IdentityFor(serviceauth.RoleEgress),
		SSRFBlocker: blocker,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	coreCli := serviceauth.NewInProcessClient(kb.IdentityFor(serviceauth.RoleCore), serviceauth.RoleEgress, "http://egress.local", handlerRoundTripper{handler: srv.Handler()}, 5*time.Second)

	// 1. Valid HTTPS fetch succeeds via IP-pinned SSRF dialer with zero workspace/auth headers.
	var resp rpc.MarketFetchResp
	if err := coreCli.PostJSON(ctx, "/egress/v1/market/fetch", "market.fetch", rpc.MarketFetchReq{
		URL: "https://market.example.com/index.json",
	}, &resp); err != nil {
		t.Fatalf("market.fetch valid HTTPS failed: %v", err)
	}
	if resp.StatusCode != 200 || !strings.Contains(resp.ContentType, "application/json") || !strings.Contains(string(resp.Body), "duck.weather") {
		t.Fatalf("unexpected MarketFetchResp: %+v body=%q", resp, string(resp.Body))
	}
	hdrMu.Lock()
	if gotHeaders.Get("Authorization") != "" || gotHeaders.Get("Cookie") != "" || gotHeaders.Get("X-DuckDuck-Service-Token") != "" {
		t.Fatalf("market.fetch leaked auth/service headers upstream: %+v", gotHeaders)
	}
	hdrMu.Unlock()

	// 2. Non-HTTPS (plain HTTP), IP literals, metadata, and private DNS MUST be blocked!
	blockedURLs := []string{
		"http://market.example.com/index.json",
		"https://127.0.0.1/index.json",
		"https://169.254.169.254/latest/meta-data",
		"https://10.0.0.1/internal",
		"https://metadata.google.internal/computeMetadata/v1/",
		"https://private.example.com/index.json",
	}
	for _, u := range blockedURLs {
		var r2 rpc.MarketFetchResp
		if err := coreCli.PostJSON(ctx, "/egress/v1/market/fetch", "market.fetch", rpc.MarketFetchReq{URL: u}, &r2); err == nil || !strings.Contains(err.Error(), "403") {
			t.Fatalf("expected 403 SSRF/HTTPS block for %q, got err=%v resp=%+v", u, err, r2)
		}
	}

	// 3. Responses exceeding 4 MiB cap MUST be rejected (413).
	var hugeResp rpc.MarketFetchResp
	if err := coreCli.PostJSON(ctx, "/egress/v1/market/fetch", "market.fetch", rpc.MarketFetchReq{
		URL: "https://market.example.com/huge.bin",
	}, &hugeResp); err == nil || !strings.Contains(err.Error(), "413") {
		t.Fatalf("expected 413 for >4MiB market fetch, got err=%v", err)
	}

	// 4. Test loopback hook via Config.HTTPClient works ONLY when explicitly injected, still blocking HTTP & metadata!
	loopbackHTTP := &http.Client{
		Transport: handlerRoundTripper{
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"ok":true}`))
			}),
		},
	}

	srvWithHook, err := egress.NewServer(egress.Config{
		Identity:   kb.IdentityFor(serviceauth.RoleEgress),
		HTTPClient: loopbackHTTP,
	})
	if err != nil {
		t.Fatalf("NewServer with HTTPClient: %v", err)
	}
	hookCli := serviceauth.NewInProcessClient(kb.IdentityFor(serviceauth.RoleCore), serviceauth.RoleEgress, "http://egress.local", handlerRoundTripper{handler: srvWithHook.Handler()}, 5*time.Second)

	var loopResp rpc.MarketFetchResp
	if err := hookCli.PostJSON(ctx, "/egress/v1/market/fetch", "market.fetch", rpc.MarketFetchReq{
		URL: "https://127.0.0.1:8443/manifest.json",
	}, &loopResp); err != nil || loopResp.StatusCode != 200 || !strings.Contains(string(loopResp.Body), `"ok":true`) {
		t.Fatalf("expected injected HTTPClient loopback HTTPS fetch to succeed, got resp=%+v err=%v", loopResp, err)
	}
	if err := hookCli.PostJSON(ctx, "/egress/v1/market/fetch", "market.fetch", rpc.MarketFetchReq{
		URL: "http://127.0.0.1:8443/manifest.json",
	}, &loopResp); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected plain HTTP still blocked even with test HTTPClient, got err=%v", err)
	}
	if err := hookCli.PostJSON(ctx, "/egress/v1/market/fetch", "market.fetch", rpc.MarketFetchReq{
		URL: "https://169.254.169.254/latest/meta-data",
	}, &loopResp); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected metadata IP still blocked even with test HTTPClient, got err=%v", err)
	}
}

func TestPRE_F813_ConnectionTest_And_OAuthFlows(t *testing.T) {
	ctx := context.Background()
	kb, err := serviceauth.GenerateDevKeyBundle()
	if err != nil {
		t.Fatalf("GenerateDevKeyBundle: %v", err)
	}
	keysClient, _ := newMockKeysClient(t)
	keysClient.putSecret("ws-conn", "sec-bearer", "SUPER_SECRET_BEARER_999", "api.partner.example")
	keysClient.putSecret("ws-conn", "sec-refresh", "REFRESH_SECRET_777", "auth.partner.example")
	keysClient.putSecret("ws-conn", "sec-revoke", "REVOKE_SECRET_555", "auth.partner.example")

	tlsSrv, clientTLS := newNamedTLSPipeServer(t, []string{"api.partner.example", "auth.partner.example"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/me":
			if r.Header.Get("Authorization") == "Bearer SUPER_SECRET_BEARER_999" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"user":"alice"}`))
				return
			}
			if r.Header.Get("X-Api-Key") == "SUPER_SECRET_BEARER_999" {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("invalid token"))
		case "/v1/echo-err":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("rejected credential: " + r.Header.Get("Authorization")))
		case "/oauth/token":
			body, _ := io.ReadAll(r.Body)
			vals, _ := url.ParseQuery(string(body))
			switch vals.Get("grant_type") {
			case "authorization_code":
				if vals.Get("code") == "bad_code_leak" {
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte("invalid_grant for code=" + vals.Get("code") + " verifier=" + vals.Get("code_verifier")))
					return
				}
				if vals.Get("code") != "auth-code-123" || vals.Get("code_verifier") != "pkce-ver-456" || vals.Get("client_id") != "cid-1" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(rpc.OAuthTokenResp{
					AccessToken:  "at_new_111",
					RefreshToken: "rt_new_222",
					TokenType:    "Bearer",
					Scope:        "read:user",
					ExpiresIn:    3600,
				})
			case "refresh_token":
				if vals.Get("refresh_token") != "REFRESH_SECRET_777" || vals.Get("client_id") != "cid-1" {
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte("bad refresh " + vals.Get("refresh_token")))
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(rpc.OAuthTokenResp{
					AccessToken:  "at_refreshed_333",
					RefreshToken: "rt_rotated_444",
					TokenType:    "Bearer",
					ExpiresIn:    7200,
				})
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		case "/oauth/token-err":
			body, _ := io.ReadAll(r.Body)
			vals, _ := url.ParseQuery(string(body))
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("revoked refresh token: " + vals.Get("refresh_token")))
		case "/oauth/revoke":
			body, _ := io.ReadAll(r.Body)
			vals, _ := url.ParseQuery(string(body))
			if vals.Get("token") == "REVOKE_SECRET_555" && vals.Get("client_id") == "cid-1" {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("cannot revoke " + vals.Get("token")))
		default:
			http.NotFound(w, r)
		}
	}))

	blocker := ssrf.NewBlocker(ssrf.Config{
		Resolver: staticHostResolver{
			hosts: map[string][]netip.Addr{
				"api.partner.example":  {netip.MustParseAddr("93.184.216.34")},
				"auth.partner.example": {netip.MustParseAddr("93.184.216.35")},
			},
		},
		RawDial: func(_ context.Context, _, _ string) (net.Conn, error) {
			return tlsSrv.Dial()
		},
		TLSConfig: clientTLS,
	})

	srv, err := egress.NewServer(egress.Config{
		Identity:    kb.IdentityFor(serviceauth.RoleEgress),
		KeysClient:  keysClient,
		SSRFBlocker: blocker,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	coreCli := serviceauth.NewInProcessClient(kb.IdentityFor(serviceauth.RoleCore), serviceauth.RoleEgress, "http://egress.local", handlerRoundTripper{handler: srv.Handler()}, 5*time.Second)

	// 1. Connection test GET with default Authorization: Bearer <secret>
	var testResp rpc.ConnectionTestResp
	if err := coreCli.PostJSON(ctx, "/egress/v1/connection/test", "connection.test", rpc.ConnectionTestReq{
		WorkspaceID:  "ws-conn",
		SecretID:     "sec-bearer",
		URL:          "https://api.partner.example/v1/me",
		AllowedHosts: []string{"api.partner.example"},
	}, &testResp); err != nil {
		t.Fatalf("connection.test GET: %v", err)
	}
	if !testResp.OK || testResp.StatusCode != 200 || !testResp.TLSVerified {
		t.Fatalf("unexpected ConnectionTestResp: %+v", testResp)
	}

	// 2. Connection test HEAD with custom HeaderName
	testResp = rpc.ConnectionTestResp{}
	if err := coreCli.PostJSON(ctx, "/egress/v1/connection/test", "connection.test", rpc.ConnectionTestReq{
		WorkspaceID:  "ws-conn",
		SecretID:     "sec-bearer",
		Method:       http.MethodHead,
		URL:          "https://api.partner.example/v1/me",
		AllowedHosts: []string{"api.partner.example"},
		HeaderName:   "X-Api-Key",
	}, &testResp); err != nil || !testResp.OK || testResp.StatusCode != 200 {
		t.Fatalf("connection.test HEAD custom header failed: resp=%+v err=%v", testResp, err)
	}

	// 3. Connection test rejects POST method (400) & host outside AllowedHosts (403)
	if err := coreCli.PostJSON(ctx, "/egress/v1/connection/test", "connection.test", rpc.ConnectionTestReq{
		WorkspaceID:  "ws-conn",
		SecretID:     "sec-bearer",
		Method:       http.MethodPost,
		URL:          "https://api.partner.example/v1/me",
		AllowedHosts: []string{"api.partner.example"},
	}, &testResp); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("expected 400 rejecting POST in connection.test, got %v", err)
	}
	if err := coreCli.PostJSON(ctx, "/egress/v1/connection/test", "connection.test", rpc.ConnectionTestReq{
		WorkspaceID:  "ws-conn",
		SecretID:     "sec-bearer",
		URL:          "https://api.partner.example/v1/me",
		AllowedHosts: []string{"other.partner.example"},
	}, &testResp); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 for host not in allowed_hosts, got %v", err)
	}

	// 4. Connection test scrubs echoed secret from upstream 401 error body!
	testResp = rpc.ConnectionTestResp{}
	if err := coreCli.PostJSON(ctx, "/egress/v1/connection/test", "connection.test", rpc.ConnectionTestReq{
		WorkspaceID:  "ws-conn",
		SecretID:     "sec-bearer",
		URL:          "https://api.partner.example/v1/echo-err",
		AllowedHosts: []string{"api.partner.example"},
	}, &testResp); err != nil {
		t.Fatalf("connection.test echo-err: %v", err)
	}
	if testResp.OK || testResp.StatusCode != 401 || strings.Contains(testResp.ErrorSummary, "SUPER_SECRET_BEARER_999") || !strings.Contains(testResp.ErrorSummary, "[REDACTED_SECRET]") {
		t.Fatalf("expected secret scrubbed from ConnectionTestResp.ErrorSummary, got %+v", testResp)
	}

	// 5. OAuth exchange success + secret scrubbing on error
	var tokResp rpc.OAuthTokenResp
	if err := coreCli.PostJSON(ctx, "/egress/v1/oauth/exchange", "oauth.exchange", rpc.OAuthExchangeReq{
		TokenURL:     "https://auth.partner.example/oauth/token",
		Code:         "auth-code-123",
		RedirectURI:  "https://app.duckduck.local/callback",
		ClientID:     "cid-1",
		CodeVerifier: "pkce-ver-456",
	}, &tokResp); err != nil {
		t.Fatalf("oauth.exchange: %v", err)
	}
	if tokResp.AccessToken != "at_new_111" || tokResp.RefreshToken != "rt_new_222" || tokResp.ExpiresIn != 3600 {
		t.Fatalf("unexpected oauth.exchange resp: %+v", tokResp)
	}
	if err := coreCli.PostJSON(ctx, "/egress/v1/oauth/exchange", "oauth.exchange", rpc.OAuthExchangeReq{
		TokenURL:     "https://auth.partner.example/oauth/token",
		Code:         "bad_code_leak",
		RedirectURI:  "https://app.duckduck.local/callback",
		ClientID:     "cid-1",
		CodeVerifier: "secret_verifier_leak",
	}, &tokResp); err == nil || strings.Contains(err.Error(), "bad_code_leak") || strings.Contains(err.Error(), "secret_verifier_leak") {
		t.Fatalf("expected code & verifier scrubbed from oauth.exchange error, got %v", err)
	}

	// 6. OAuth refresh success + refresh secret scrubbing on error
	tokResp = rpc.OAuthTokenResp{}
	if err := coreCli.PostJSON(ctx, "/egress/v1/oauth/refresh", "oauth.refresh", rpc.OAuthRefreshReq{
		WorkspaceID:     "ws-conn",
		TokenURL:        "https://auth.partner.example/oauth/token",
		RefreshSecretID: "sec-refresh",
		ClientID:        "cid-1",
		AllowedHosts:    []string{"auth.partner.example"},
	}, &tokResp); err != nil {
		t.Fatalf("oauth.refresh: %v", err)
	}
	if tokResp.AccessToken != "at_refreshed_333" || tokResp.RefreshToken != "rt_rotated_444" {
		t.Fatalf("unexpected oauth.refresh resp: %+v", tokResp)
	}
	if err := coreCli.PostJSON(ctx, "/egress/v1/oauth/refresh", "oauth.refresh", rpc.OAuthRefreshReq{
		WorkspaceID:     "ws-conn",
		TokenURL:        "https://auth.partner.example/oauth/token-err",
		RefreshSecretID: "sec-refresh",
		ClientID:        "cid-1",
		AllowedHosts:    []string{"auth.partner.example"},
	}, &tokResp); err == nil || strings.Contains(err.Error(), "REFRESH_SECRET_777") {
		t.Fatalf("expected refresh secret scrubbed from oauth.refresh error, got %v", err)
	}

	// 7. OAuth revoke (RFC 7009)
	var revResp rpc.OAuthRevokeResp
	if err := coreCli.PostJSON(ctx, "/egress/v1/oauth/revoke", "oauth.revoke", rpc.OAuthRevokeReq{
		WorkspaceID:  "ws-conn",
		RevokeURL:    "https://auth.partner.example/oauth/revoke",
		SecretID:     "sec-revoke",
		ClientID:     "cid-1",
		AllowedHosts: []string{"auth.partner.example"},
	}, &revResp); err != nil {
		t.Fatalf("oauth.revoke: %v", err)
	}
	if !revResp.Revoked || revResp.StatusCode != 200 {
		t.Fatalf("unexpected oauth.revoke resp: %+v", revResp)
	}
}

func TestPRE_F828_EgressIdentityRevoke_SecretPlacement_And_UsageMetering(t *testing.T) {
	ctx := context.Background()
	kb, err := serviceauth.GenerateDevKeyBundle()
	if err != nil {
		t.Fatalf("GenerateDevKeyBundle: %v", err)
	}
	keysClient, guardPriv := newMockKeysClient(t)
	keysClient.putSecret("ws-u", "sec-api", "MY_VAL_123+ABC", "api.tool.example")

	// Mock core handler receiving /internal/v1/usage/record over F-828 serviceauth!
	var usageMu sync.Mutex
	var usageEvents []rpc.UsageRecordReq
	coreMux := http.NewServeMux()
	coreID := kb.IdentityFor(serviceauth.RoleCore)
	coreMux.Handle("/internal/v1/usage/record", serviceauth.RequireCaller(coreID, "usage.record", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var ureq rpc.UsageRecordReq
		if err := json.NewDecoder(r.Body).Decode(&ureq); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		usageMu.Lock()
		usageEvents = append(usageEvents, ureq)
		usageMu.Unlock()
		_ = json.NewEncoder(w).Encode(rpc.UsageRecordResp{Recorded: true})
	})))

	var capturedHeader, capturedQuery, capturedBody string
	var capMu sync.Mutex
	upSrv := newPipeServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		capMu.Lock()
		capturedHeader = r.Header.Get("X-Auth")
		capturedQuery = r.URL.RawQuery
		capturedBody = string(b)
		capMu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("echo:" + string(b)))
	}))

	blocker := ssrf.NewBlocker(ssrf.Config{
		Resolver: staticHostResolver{
			hosts: map[string][]netip.Addr{
				"api.tool.example": {netip.MustParseAddr("93.184.216.34")},
			},
		},
		RawDial: func(_ context.Context, _, _ string) (net.Conn, error) {
			return upSrv.Dial()
		},
	})

	egressID := kb.IdentityFor(serviceauth.RoleEgress)
	srv, err := egress.NewServer(egress.Config{
		Identity:    egressID,
		KeysClient:  keysClient,
		CoreUDS:     serviceauth.NewInProcessClient(egressID, serviceauth.RoleCore, "http://core.local", handlerRoundTripper{handler: coreMux}, 5*time.Second),
		SSRFBlocker: blocker,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	rt := handlerRoundTripper{handler: srv.Handler()}
	coreCli := serviceauth.NewInProcessClient(kb.IdentityFor(serviceauth.RoleCore), serviceauth.RoleEgress, "http://egress.local", rt, 5*time.Second)
	engineCli := serviceauth.NewInProcessClient(kb.IdentityFor(serviceauth.RoleEngine), serviceauth.RoleEgress, "http://egress.local", rt, 5*time.Second)

	// 1. F-611/F-615 SecretBindings placement in header + URL query (incl. encoded) + body + echo scrubbing!
	now := time.Now().Unix()
	targetURL := "http://api.tool.example/v1/run?k1={{SECRET:api}}&k2=%7B%7BSecret%3Aapi%7D%7D"
	reqBody := `{"token":"{{SECRET:api}}"}`
	proof := &rpc.VerdictProof{
		KeyID:       "guard-k1",
		GP:          rpc.GP4,
		WorkspaceID: "ws-u",
		RunID:       "run-u1",
		StepID:      "step-1",
		RequestHash: egress.HashContent(egress.CanonicalHTTPProxyContent("POST", targetURL, reqBody)),
		Verdict:     rpc.VerdictAllow,
		IssuedAt:    now,
		ExpiresAt:   now + 30,
	}
	proof.Signature = signProofBytes(guardPriv, egress.CanonicalProofPayload(proof))

	var proxyResp rpc.EgressHTTPResp
	if err := engineCli.PostJSON(ctx, "/egress/v1/http/proxy", "http.proxy", rpc.EgressHTTPReq{
		WorkspaceID:    "ws-u",
		RunID:          "run-u1",
		StepID:         "step-1",
		PluginID:       "duck.tool",
		Method:         http.MethodPost,
		URL:            targetURL,
		Headers:        map[string]string{"X-Auth": "Bearer {{SECRET:api}}"},
		Body:           reqBody,
		Allowlist:      []string{"api.tool.example"},
		SecretBindings: map[string]string{"api": "sec-api"},
		Proof:          proof,
	}, &proxyResp); err != nil {
		t.Fatalf("http.proxy with header/query/body secret placement failed: %v", err)
	}

	capMu.Lock()
	if capturedHeader != "Bearer MY_VAL_123+ABC" {
		t.Fatalf("header secret not injected: %q", capturedHeader)
	}
	expectedEsc := url.QueryEscape("MY_VAL_123+ABC")
	if !strings.Contains(capturedQuery, "k1="+expectedEsc) || !strings.Contains(capturedQuery, "k2="+expectedEsc) {
		t.Fatalf("query secret not injected/escaped properly: %q", capturedQuery)
	}
	if capturedBody != `{"token":"MY_VAL_123+ABC"}` {
		t.Fatalf("body secret not injected: %q", capturedBody)
	}
	capMu.Unlock()
	if strings.Contains(proxyResp.Body, "MY_VAL_123+ABC") || !strings.Contains(proxyResp.Body, "[REDACTED_SECRET]") {
		t.Fatalf("expected echoed secret scrubbed from proxy response body: %q", proxyResp.Body)
	}

	// 2. Blocked SSRF/allowlist request emits egress_blocked_count usage metric.
	badURL := "http://evil.blocked.example/steal"
	badProof := &rpc.VerdictProof{
		KeyID:       "guard-k1",
		GP:          rpc.GP4,
		WorkspaceID: "ws-u",
		RunID:       "run-u1",
		StepID:      "step-2",
		RequestHash: egress.HashContent(egress.CanonicalHTTPProxyContent("GET", badURL, "")),
		Verdict:     rpc.VerdictAllow,
		IssuedAt:    now,
		ExpiresAt:   now + 30,
	}
	badProof.Signature = signProofBytes(guardPriv, egress.CanonicalProofPayload(badProof))
	_ = engineCli.PostJSON(ctx, "/egress/v1/http/proxy", "http.proxy", rpc.EgressHTTPReq{
		WorkspaceID: "ws-u",
		RunID:       "run-u1",
		StepID:      "step-2",
		PluginID:    "duck.tool",
		Method:      http.MethodGet,
		URL:         badURL,
		Allowlist:   []string{"api.tool.example"},
		Proof:       badProof,
	}, &proxyResp)

	usageMu.Lock()
	reqCount, blkCount := 0, 0
	for _, ev := range usageEvents {
		if ev.Metric == "egress_request_count" {
			reqCount += int(ev.Delta)
		}
		if ev.Metric == "egress_blocked_count" {
			blkCount += int(ev.Delta)
		}
	}
	usageMu.Unlock()
	if reqCount != 1 || blkCount != 1 {
		t.Fatalf("expected usage metrics egress_request_count=1 and egress_blocked_count=1, got req=%d blk=%d", reqCount, blkCount)
	}

	// 3. F-828 identity.revoke refuses core/empty (400) and immediately blocks revoked engine role (403)!
	var idRev rpc.IdentityRevokeResp
	if err := coreCli.PostJSON(ctx, "/egress/v1/identity/revoke", "identity.revoke", rpc.IdentityRevokeReq{Role: "core"}, &idRev); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("expected 400 revoking core, got %v", err)
	}
	if err := coreCli.PostJSON(ctx, "/egress/v1/identity/revoke", "identity.revoke", rpc.IdentityRevokeReq{Role: "engine", Reason: "compromise"}, &idRev); err != nil || !idRev.Revoked || idRev.Role != "engine" {
		t.Fatalf("identity.revoke(engine) failed: resp=%+v err=%v", idRev, err)
	}
	if err := engineCli.PostJSON(ctx, "/egress/v1/http/proxy", "http.proxy", rpc.EgressHTTPReq{
		WorkspaceID: "ws-u",
		Method:      http.MethodGet,
		URL:         "http://api.tool.example/v1/run",
		Allowlist:   []string{"api.tool.example"},
	}, &proxyResp); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected revoked engine caller to be rejected with 403, got %v", err)
	}
}

func signProofBytes(priv ed25519.PrivateKey, canonical string) []byte {
	return ed25519.Sign(priv, []byte(canonical))
}
