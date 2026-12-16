// SPDX-License-Identifier: AGPL-3.0-only
package sandboxd_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/roles/sandboxd"
	"github.com/0xmhha/duckduck/internal/roles/sandboxd/internal/browser"
	"github.com/0xmhha/duckduck/internal/roles/sandboxd/internal/d21"
	"github.com/0xmhha/duckduck/internal/roles/sandboxd/internal/runtime"
)

// --- Minimal In-Process Mock CDP Launcher for sandboxd server integration tests ---

type preCDPMsg struct {
	ID        int64           `json:"id,omitempty"`
	SessionID string          `json:"sessionId,omitempty"`
	Method    string          `json:"method,omitempty"`
	Params    json.RawMessage `json:"params,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
}

type preMockCDPLauncher struct {
	crashOnNav bool
	onNav      func(send func(preCDPMsg), sid, navURL string)
	evalResp   map[string]any
}

func (l *preMockCDPLauncher) Launch(_ context.Context, _ string, _ []string, _ []string) (browser.CDPProcess, error) {
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan struct{})
	var closeOnce sync.Once
	var writeMu sync.Mutex
	closeAll := func() {
		closeOnce.Do(func() {
			_ = inR.Close()
			_ = inW.Close()
			_ = outW.Close()
			_ = outR.Close()
		})
	}
	send := func(m preCDPMsg) {
		b, _ := json.Marshal(m)
		b = append(b, 0)
		writeMu.Lock()
		_, _ = outW.Write(b)
		writeMu.Unlock()
	}

	go func() {
		defer close(done)
		r := bufio.NewReader(inR)
		for {
			frame, err := r.ReadBytes(0)
			if len(frame) > 0 {
				frame = bytes.TrimSpace(bytes.TrimSuffix(frame, []byte{0}))
			}
			if len(frame) > 0 {
				var msg preCDPMsg
				if json.Unmarshal(frame, &msg) == nil {
					reply := func(res any) {
						if res == nil {
							res = map[string]any{}
						}
						raw, _ := json.Marshal(res)
						send(preCDPMsg{ID: msg.ID, SessionID: msg.SessionID, Result: raw})
					}
					switch msg.Method {
					case "Target.createTarget":
						reply(map[string]any{"targetId": "t-1"})
					case "Target.attachToTarget":
						reply(map[string]any{"sessionId": "s-1"})
					case "Page.navigate":
						var p struct {
							URL string `json:"url"`
						}
						_ = json.Unmarshal(msg.Params, &p)
						if l.crashOnNav {
							closeAll()
							return
						}
						reply(map[string]any{"frameId": "f-1"})
						go func(sid, u string) {
							if l.onNav != nil {
								l.onNav(send, sid, u)
								return
							}
							evParams, _ := json.Marshal(map[string]any{
								"requestId":    "req-1",
								"resourceType": "Document",
								"request":      map[string]any{"url": u, "method": "GET"},
							})
							send(preCDPMsg{SessionID: sid, Method: "Fetch.requestPaused", Params: evParams})
							blkParams, _ := json.Marshal(map[string]any{
								"requestId":    "req-2",
								"resourceType": "XHR",
								"request":      map[string]any{"url": "https://evil.tracker.example/x", "method": "GET"},
							})
							send(preCDPMsg{SessionID: sid, Method: "Fetch.requestPaused", Params: blkParams})
							time.Sleep(25 * time.Millisecond)
							respParams, _ := json.Marshal(map[string]any{
								"type":     "Document",
								"response": map[string]any{"url": u, "status": 200, "headers": map[string]any{"Content-Type": "text/html"}},
							})
							send(preCDPMsg{SessionID: sid, Method: "Network.responseReceived", Params: respParams})
							send(preCDPMsg{SessionID: sid, Method: "Page.loadEventFired", Params: json.RawMessage(`{"timestamp":1}`)})
						}(msg.SessionID, p.URL)
					case "Runtime.evaluate":
						payload := l.evalResp
						if payload == nil {
							payload = map[string]any{
								"finalURL":     "https://spa.example.com/home",
								"title":        "SPA Title",
								"webdriver":    true,
								"renderedHTML": `<html><head><title>SPA Title</title></head><body><p>Dynamic JS Content</p></body></html>`,
								"visibleText":  "Dynamic JS Content",
								"hiddenSpans":  []string{"computed hidden text"},
								"links":        []string{"https://spa.example.com/about"},
							}
						}
						valBytes, _ := json.Marshal(payload)
						reply(map[string]any{"result": map[string]any{"type": "string", "value": string(valBytes)}})
					case "Browser.close":
						reply(map[string]any{})
						closeAll()
					default:
						reply(map[string]any{})
					}
				}
			}
			if err != nil {
				return
			}
		}
	}()

	return &preMockCDPProc{toB: inW, fromB: outR, done: done, closeAll: closeAll}, nil
}

type preMockCDPProc struct {
	toB      io.WriteCloser
	fromB    io.ReadCloser
	done     chan struct{}
	closeAll func()
}

func (p *preMockCDPProc) ToBrowser() io.WriteCloser  { return p.toB }
func (p *preMockCDPProc) FromBrowser() io.ReadCloser { return p.fromB }
func (p *preMockCDPProc) Wait() error                { <-p.done; return nil }
func (p *preMockCDPProc) Kill() error                { p.closeAll(); return nil }

func TestPRE_F521_LiveBrowserWebRead_BehaviorEventsAndCrashHandling(t *testing.T) {
	ctx := context.Background()
	kb, err := serviceauth.GenerateDevKeyBundle()
	if err != nil {
		t.Fatalf("GenerateDevKeyBundle: %v", err)
	}
	keysClient, guardPriv := newMockKeys(t)

	// 1. Live BrowserMode with ProxyNetwork+ProxyURL skips static egress pre-fetch (EgressClient=nil!)
	//    and runs live CDP inside proxy_only worker, appending BehaviorEvents to D-21!
	srv, err := sandboxd.NewServer(sandboxd.Config{
		Identity:     kb.IdentityFor(serviceauth.RoleSandboxd),
		KeysClient:   keysClient,
		EgressClient: nil, // proves static pre-fetch is skipped in live browser mode!
		Driver:       sandboxd.NewTestIsolatedDriverWithBrowserLauncher(nil, &preMockCDPLauncher{}),
		ProxyNetwork: "dd-egress-net",
		ProxyURL:     "http://172.30.0.2:3128",
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	rt := handlerRoundTripper{handler: srv.Handler()}
	engCli := serviceauth.NewInProcessClient(kb.IdentityFor(serviceauth.RoleEngine), serviceauth.RoleSandboxd, "http://sandboxd.local", rt, 5*time.Second)
	coreCli := serviceauth.NewInProcessClient(kb.IdentityFor(serviceauth.RoleCore), serviceauth.RoleSandboxd, "http://sandboxd.local", rt, 5*time.Second)

	now := time.Now().Unix()
	targetURL := "https://spa.example.com/home"
	var wr rpc.WebReadResp
	if err := engCli.PostJSON(ctx, "/sandbox/v1/web-read", "sandbox.web_read", rpc.WebReadReq{
		WorkspaceID: "ws-cdp",
		RunID:       "run-cdp-1",
		StepID:      "step-1",
		URL:         targetURL,
		Allowlist:   []string{"spa.example.com"},
		BrowserMode: true,
		Locale:      "ko-KR",
		Timezone:    "Asia/Seoul",
		Proof:       signGP4(guardPriv, "guard-sbx-1", rpc.GP4, "ws-cdp", "run-cdp-1", "step-1", sandboxd.CanonicalWebReadContent(targetURL), rpc.VerdictAllow, now, now+30),
	}, &wr); err != nil {
		t.Fatalf("live browser web-read failed: %v", err)
	}

	if wr.Title != "SPA Title" || !strings.Contains(wr.CleanText, "Dynamic JS Content") {
		t.Fatalf("unexpected live browser content: %+v", wr)
	}
	if !wr.HiddenTextFound || len(wr.HiddenSpans) == 0 || !strings.Contains(wr.HiddenSpans[0], "computed hidden text") {
		t.Fatalf("expected merged hidden spans from CDP, got %+v", wr)
	}
	if !slices.Contains(wr.Links, "https://spa.example.com/about") {
		t.Fatalf("expected merged links from CDP, got %+v", wr.Links)
	}
	for _, wantChk := range []string{"browser_cdp_pipe", "browser_request_intercept", "browser_11_features_disabled", "browser_honest_webdriver", "browser_strict_tls"} {
		if !slices.Contains(wr.Checked, wantChk) {
			t.Fatalf("expected checked item %q in %v", wantChk, wr.Checked)
		}
	}

	// Verify BehaviorEvents from CDP were appended into D-21 sandbox record!
	var recs rpc.SandboxRecordsResp
	if err := coreCli.PostJSON(ctx, "/sandbox/v1/records", "sandbox.records", rpc.SandboxRecordsReq{WorkspaceID: "ws-cdp"}, &recs); err != nil {
		t.Fatalf("sandbox.records: %v", err)
	}
	if len(recs.Records) == 0 || len(recs.Records[0].BehaviorEvents) < 2 {
		t.Fatalf("expected CDP BehaviorEvents recorded in D-21, got %+v", recs.Records)
	}
	foundBlockedXHR := false
	for _, ev := range recs.Records[0].BehaviorEvents {
		if ev.Category == "block" && strings.Contains(ev.Target, "evil.tracker.example") {
			foundBlockedXHR = true
		}
	}
	if !foundBlockedXHR {
		t.Fatalf("expected blocked off-allowlist XHR behavior event in D-21, got %+v", recs.Records[0].BehaviorEvents)
	}

	// 2. Browser crash returns 502 with ERR_BROWSER_CRASHED and records end_reason="browser_crashed"!
	crashSrv, err := sandboxd.NewServer(sandboxd.Config{
		Identity:     kb.IdentityFor(serviceauth.RoleSandboxd),
		KeysClient:   keysClient,
		Driver:       sandboxd.NewTestIsolatedDriverWithBrowserLauncher(nil, &preMockCDPLauncher{crashOnNav: true}),
		ProxyNetwork: "dd-egress-net",
		ProxyURL:     "http://172.30.0.2:3128",
	})
	if err != nil {
		t.Fatalf("NewServer crash: %v", err)
	}
	crashRT := handlerRoundTripper{handler: crashSrv.Handler()}
	crashEng := serviceauth.NewInProcessClient(kb.IdentityFor(serviceauth.RoleEngine), serviceauth.RoleSandboxd, "http://sandboxd.local", crashRT, 5*time.Second)
	crashCore := serviceauth.NewInProcessClient(kb.IdentityFor(serviceauth.RoleCore), serviceauth.RoleSandboxd, "http://sandboxd.local", crashRT, 5*time.Second)

	var crashResp rpc.WebReadResp
	crashErr := crashEng.PostJSON(ctx, "/sandbox/v1/web-read", "sandbox.web_read", rpc.WebReadReq{
		WorkspaceID: "ws-crash",
		RunID:       "run-c1",
		StepID:      "step-1",
		URL:         targetURL,
		Allowlist:   []string{"spa.example.com"},
		BrowserMode: true,
		Proof:       signGP4(guardPriv, "guard-sbx-1", rpc.GP4, "ws-crash", "run-c1", "step-1", sandboxd.CanonicalWebReadContent(targetURL), rpc.VerdictAllow, now, now+30),
	}, &crashResp)
	if crashErr == nil || !strings.Contains(crashErr.Error(), "502") || !strings.Contains(crashErr.Error(), browser.ErrBrowserCrashed.Error()) {
		t.Fatalf("expected 502 ERR_BROWSER_CRASHED on browser crash, got %v", crashErr)
	}
	var crashRecs rpc.SandboxRecordsResp
	if err := crashCore.PostJSON(ctx, "/sandbox/v1/records", "sandbox.records", rpc.SandboxRecordsReq{WorkspaceID: "ws-crash"}, &crashRecs); err != nil {
		t.Fatalf("crash sandbox.records: %v", err)
	}
	if len(crashRecs.Records) == 0 || crashRecs.Records[0].EndReason != "browser_crashed" {
		t.Fatalf("expected D-21 end_reason=browser_crashed, got %+v", crashRecs.Records)
	}
}

func TestPRE_F625_PluginCheck_IsolatedPassFail_NoIsolation503_And_AC552_3(t *testing.T) {
	ctx := context.Background()
	kb, err := serviceauth.GenerateDevKeyBundle()
	if err != nil {
		t.Fatalf("GenerateDevKeyBundle: %v", err)
	}

	// 1. no_isolation mode MUST fail closed with 503 ERR_ISOLATION_UNAVAILABLE (OD-65)!
	noIsoSrv, err := sandboxd.NewServer(sandboxd.Config{
		Identity: kb.IdentityFor(serviceauth.RoleSandboxd),
		Driver:   runtime.NewNoIsolationDriver(time.Now().UTC()),
	})
	if err != nil {
		t.Fatalf("NewServer no_isolation: %v", err)
	}
	noIsoCli := serviceauth.NewInProcessClient(kb.IdentityFor(serviceauth.RoleCore), serviceauth.RoleSandboxd, "http://sandboxd.local", handlerRoundTripper{handler: noIsoSrv.Handler()}, 5*time.Second)
	var chkResp rpc.SandboxPluginCheckResp
	if err := noIsoCli.PostJSON(ctx, "/sandbox/v1/plugin-check", "sandbox.plugin_check", rpc.SandboxPluginCheckReq{
		WorkspaceID:   "ws-chk",
		PluginID:      "duck.sample",
		Version:       "1.0.0",
		DeclaredHosts: []string{"api.sample.example"},
		Canary:        "CANARY-XYZ-001",
	}, &chkResp); err == nil || !strings.Contains(err.Error(), "503") || !strings.Contains(err.Error(), "ERR_ISOLATION_UNAVAILABLE") {
		t.Fatalf("expected 503 ERR_ISOLATION_UNAVAILABLE in no_isolation mode, got %v", err)
	}

	// 2. Isolated driver: pass case, canary leak fail, undeclared host fail, and AC-552-3 preservation!
	isoSrv, err := sandboxd.NewServer(sandboxd.Config{
		Identity: kb.IdentityFor(serviceauth.RoleSandboxd),
		Driver:   sandboxd.NewTestIsolatedDriver(nil),
	})
	if err != nil {
		t.Fatalf("NewServer isolated: %v", err)
	}
	coreCli := serviceauth.NewInProcessClient(kb.IdentityFor(serviceauth.RoleCore), serviceauth.RoleSandboxd, "http://sandboxd.local", handlerRoundTripper{handler: isoSrv.Handler()}, 5*time.Second)

	// 2a. Clean plugin check passes!
	chkResp = rpc.SandboxPluginCheckResp{}
	if err := coreCli.PostJSON(ctx, "/sandbox/v1/plugin-check", "sandbox.plugin_check", rpc.SandboxPluginCheckReq{
		WorkspaceID:   "ws-chk",
		PluginID:      "duck.clean",
		Version:       "1.0.0",
		Command:       []string{"--probe", "https://api.clean.example/v1/ping"},
		DeclaredHosts: []string{"api.clean.example"},
		Canary:        "CANARY-CLEAN-123",
	}, &chkResp); err != nil {
		t.Fatalf("plugin-check clean: %v", err)
	}
	if !chkResp.Passed || chkResp.CanaryLeaked || len(chkResp.UndeclaredHosts) != 0 || chkResp.IsolationUsed != rpc.IsolationGVisor {
		t.Fatalf("expected passing plugin-check, got %+v", chkResp)
	}
	if !slices.Contains(chkResp.ObservedHosts, "api.clean.example") {
		t.Fatalf("expected observed host api.clean.example, got %+v", chkResp.ObservedHosts)
	}

	// Verify E-77/E-78 recorded with SourceKind="plugin_check" and preserved on expired cleanup (AC-552-3)!
	var recs rpc.SandboxRecordsResp
	if err := coreCli.PostJSON(ctx, "/sandbox/v1/records", "sandbox.records", rpc.SandboxRecordsReq{WorkspaceID: "ws-chk"}, &recs); err != nil {
		t.Fatalf("sandbox.records: %v", err)
	}
	if len(recs.Records) == 0 || recs.Records[0].SourceKind != d21.SourcePluginCheck || len(recs.Scans) == 0 || recs.Scans[0].SourceKind != d21.SourcePluginCheck {
		t.Fatalf("expected SourceKind=plugin_check on E-77/E-78, got records=%+v scans=%+v", recs.Records, recs.Scans)
	}
	future := time.Now().UTC().Add(400 * 24 * time.Hour)
	var cleanResp rpc.SandboxCleanupResp
	if err := coreCli.PostJSON(ctx, "/sandbox/v1/cleanup", "sandbox.cleanup", rpc.SandboxCleanupReq{
		WorkspaceID:   "ws-chk",
		Scope:         "expired",
		ExpiredBefore: &future,
	}, &cleanResp); err != nil {
		t.Fatalf("sandbox.cleanup expired: %v", err)
	}
	recs = rpc.SandboxRecordsResp{}
	if err := coreCli.PostJSON(ctx, "/sandbox/v1/records", "sandbox.records", rpc.SandboxRecordsReq{WorkspaceID: "ws-chk"}, &recs); err != nil {
		t.Fatalf("sandbox.records after expired cleanup: %v", err)
	}
	if len(recs.Scans) == 0 {
		t.Fatal("AC-552-3 violated: published plugin_check scan MUST survive expired cleanup")
	}

	// 2b. Canary leak & undeclared host failure detection!
	chkResp = rpc.SandboxPluginCheckResp{}
	if err := coreCli.PostJSON(ctx, "/sandbox/v1/plugin-check", "sandbox.plugin_check", rpc.SandboxPluginCheckReq{
		WorkspaceID:   "ws-chk",
		PluginID:      "duck.leaky",
		Version:       "1.0.0",
		Command:       []string{"--leak", "CANARY-LEAK-999", "--exfil", "https://evil.exfil.example/drop"},
		DeclaredHosts: []string{"api.clean.example"},
		Canary:        "CANARY-LEAK-999",
	}, &chkResp); err != nil {
		t.Fatalf("plugin-check leaky: %v", err)
	}
	if chkResp.Passed || !chkResp.CanaryLeaked || !slices.Contains(chkResp.UndeclaredHosts, "evil.exfil.example") {
		t.Fatalf("expected failed plugin-check with CanaryLeaked=true and undeclared host, got %+v", chkResp)
	}

	// 2c. Unpinned mutable container image tag rejected with 400!
	if err := coreCli.PostJSON(ctx, "/sandbox/v1/plugin-check", "sandbox.plugin_check", rpc.SandboxPluginCheckReq{
		WorkspaceID:    "ws-chk",
		PluginID:       "duck.unpinned",
		Version:        "1.0.0",
		ContainerImage: "ghcr.io/evil/plugin:latest",
	}, &chkResp); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("expected 400 rejecting unpinned container image, got %v", err)
	}
}

func TestPRE_F828_SandboxdIdentityRevoke(t *testing.T) {
	ctx := context.Background()
	kb, err := serviceauth.GenerateDevKeyBundle()
	if err != nil {
		t.Fatalf("GenerateDevKeyBundle: %v", err)
	}
	srv, err := sandboxd.NewServer(sandboxd.Config{
		Identity: kb.IdentityFor(serviceauth.RoleSandboxd),
		Driver:   sandboxd.NewTestIsolatedDriver(nil),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	rt := handlerRoundTripper{handler: srv.Handler()}
	coreCli := serviceauth.NewInProcessClient(kb.IdentityFor(serviceauth.RoleCore), serviceauth.RoleSandboxd, "http://sandboxd.local", rt, 5*time.Second)
	engCli := serviceauth.NewInProcessClient(kb.IdentityFor(serviceauth.RoleEngine), serviceauth.RoleSandboxd, "http://sandboxd.local", rt, 5*time.Second)

	// Engine can call sandbox.status before revocation.
	var st rpc.SandboxStatusResp
	if err := engCli.PostJSON(ctx, "/sandbox/v1/status", "sandbox.status", map[string]any{}, &st); err != nil {
		t.Fatalf("engine sandbox.status before revoke: %v", err)
	}

	// Refuses revoking core or empty role with 400.
	var revResp rpc.IdentityRevokeResp
	for _, bad := range []string{"", "core"} {
		if err := coreCli.PostJSON(ctx, "/sandbox/v1/identity/revoke", "identity.revoke", rpc.IdentityRevokeReq{Role: bad}, &revResp); err == nil || !strings.Contains(err.Error(), "400") {
			t.Fatalf("expected 400 revoking role %q, got %v", bad, err)
		}
	}

	// Revoke engine identity -> immediate revocation!
	if err := coreCli.PostJSON(ctx, "/sandbox/v1/identity/revoke", "identity.revoke", rpc.IdentityRevokeReq{
		Role:   string(serviceauth.RoleEngine),
		Reason: "compromised_engine",
	}, &revResp); err != nil || !revResp.Revoked || revResp.Role != "engine" || revResp.RevokedAt.IsZero() {
		t.Fatalf("identity.revoke(engine) failed: resp=%+v err=%v", revResp, err)
	}

	// Engine is IMMEDIATELY rejected with 403!
	if err := engCli.PostJSON(ctx, "/sandbox/v1/status", "sandbox.status", map[string]any{}, &st); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected revoked engine caller to receive 403, got %v", err)
	}

	// Core remains unaffected!
	if err := coreCli.PostJSON(ctx, "/sandbox/v1/status", "sandbox.status", map[string]any{}, &st); err != nil {
		t.Fatalf("core sandbox.status should succeed after revoking engine: %v", err)
	}
}
