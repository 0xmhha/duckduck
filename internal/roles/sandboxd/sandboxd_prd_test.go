// SPDX-License-Identifier: AGPL-3.0-only
package sandboxd_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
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
	"github.com/0xmhha/duckduck/internal/roles/sandboxd/internal/exportgate"
	"github.com/0xmhha/duckduck/internal/roles/sandboxd/internal/inspect"
	"github.com/0xmhha/duckduck/internal/roles/sandboxd/internal/profile"
	"github.com/0xmhha/duckduck/internal/roles/sandboxd/internal/runtime"
	"github.com/0xmhha/duckduck/sdk/manifest"
	"github.com/0xmhha/duckduck/sdk/mcp"
)

func buildTestZIP(t *testing.T, entries map[string][]byte, encrypt bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range entries {
		hdr := &zip.FileHeader{Name: name, Method: zip.Deflate}
		if encrypt {
			hdr.Flags |= 0x1
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	return buf.Bytes()
}

func TestPRD_F501_SandboxProfileRegistry_ImmutabilityAndClamping(t *testing.T) {
	reg, err := profile.NewDefaultRegistry(nil)
	if err != nil {
		t.Fatalf("NewDefaultRegistry: %v", err)
	}
	digests := reg.Digests()
	if len(digests) != 4 {
		t.Fatalf("expected 4 M0 profiles, got %d", len(digests))
	}
	for _, d := range digests {
		if len(d.ContentHash) != 64 || d.Edition != 1 {
			t.Fatalf("invalid profile digest: %+v", d)
		}
	}

	// Fixed ToolKind -> Profile resolution (caller cannot choose arbitrary profile)
	pWR, err := reg.ResolveForToolKind("web_read")
	if err != nil || pWR.Name != profile.NameWebRead || pWR.NetworkMode != profile.NetProxyOnly {
		t.Fatalf("unexpected web_read profile: %+v err=%v", pWR, err)
	}
	pFI, err := reg.ResolveForToolKind("file_inspect")
	if err != nil || pFI.Name != profile.NameFileInspect || pFI.NetworkMode != profile.NetNone || !pFI.ImmutableSecurity {
		t.Fatalf("unexpected file_inspect profile: %+v err=%v", pFI, err)
	}
	if _, err := reg.ResolveForToolKind("host_root_exec"); !errors.Is(err, profile.ErrUnmappedToolKind) {
		t.Fatalf("expected ErrUnmappedToolKind, got %v", err)
	}

	// Tighten-only clamping (F-501 MUST 3/4): lowering allowed, loosening clamped & flagged!
	eff, clamped := profile.TightenLimits(pWR.Limits, &rpc.SandboxResourceLimits{
		CPUs:         0.5,
		MemoryMB:     4096, // tries to loosen above 2048!
		OpTimeoutSec: 15,
	})
	if !clamped || eff.CPUs != 0.5 || eff.MemoryMB != pWR.Limits.MemoryMB || eff.OpTimeoutSec != 15 {
		t.Fatalf("unexpected TightenLimits result: eff=%+v clamped=%v", eff, clamped)
	}

	// Operator limits: mutable profile (plugin_run) allowed within bounds & bumps edition + hash;
	// immutable security profile (file_inspect) refuses loosening; out-of-range refused!
	updated, err := reg.ApplyOperatorLimits(profile.NamePluginRun, rpc.SandboxResourceLimits{MemoryMB: 1024})
	if err != nil || updated.Edition != 2 || updated.Limits.MemoryMB != 1024 {
		t.Fatalf("ApplyOperatorLimits plugin_run failed: %+v err=%v", updated, err)
	}
	if _, err := reg.ApplyOperatorLimits(profile.NameFileInspect, rpc.SandboxResourceLimits{MemoryMB: 2048}); !errors.Is(err, profile.ErrImmutableProfile) {
		t.Fatalf("expected ErrImmutableProfile loosening file_inspect, got %v", err)
	}
	if _, err := reg.ApplyOperatorLimits(profile.NamePluginRun, rpc.SandboxResourceLimits{MemoryMB: 99999}); !errors.Is(err, profile.ErrInvalidOperatorCap) {
		t.Fatalf("expected ErrInvalidOperatorCap for out-of-range cap, got %v", err)
	}
}

func TestPRD_F502_SelfCheckFailClosed_Alerts_And_MicroVMGates(t *testing.T) {
	kb, _ := serviceauth.GenerateDevKeyBundle()
	keysClient, _ := newMockKeys(t)

	// Failing runner triggers fail-closed transition to no_isolation + urgent alert + audit!
	failRunner := &fakeRunner{
		infoErr: errors.New("runsc crashed"),
	}
	drv := runtime.NewGVisorDriver("docker", failRunner, time.Now())

	var mu sync.Mutex
	var audits []rpc.AuditAppendReq
	var alerts []rpc.SandboxAlertReq

	srv, err := sandboxd.NewServer(sandboxd.Config{
		Identity:   kb.IdentityFor(serviceauth.RoleSandboxd),
		KeysClient: keysClient,
		Driver:     drv,
		CoreAuditFn: func(_ context.Context, req rpc.AuditAppendReq) error {
			mu.Lock()
			audits = append(audits, req)
			mu.Unlock()
			return nil
		},
		CoreAlertFn: func(_ context.Context, req rpc.SandboxAlertReq) error {
			mu.Lock()
			alerts = append(alerts, req)
			mu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	if srv.Driver().Mode() != rpc.IsolationGVisor {
		t.Fatalf("expected initial isolated mode, got %s", srv.Driver().Mode())
	}

	st := srv.RunSelfCheck(context.Background())
	if st.Mode != rpc.IsolationNone || st.SelfCheckPassed || st.ReasonCode != "isolation_check_failed" {
		t.Fatalf("expected fail-closed no_isolation after failed self-check, got %+v", st)
	}
	if len(st.Profiles) != 4 {
		t.Fatalf("expected 4 profile digests on status, got %d", len(st.Profiles))
	}

	mu.Lock()
	hasCheckAudit := false
	hasChangedAudit := false
	for _, a := range audits {
		if a.EventKind == "isolation_check_run" {
			hasCheckAudit = true
		}
		if a.EventKind == "isolation_runtime_changed" {
			hasChangedAudit = true
		}
	}
	hasUrgentAlert := len(alerts) == 1 && alerts[0].EventKind == "sandbox_unavailable_features_disabled"
	mu.Unlock()
	if !hasCheckAudit || !hasChangedAudit || !hasUrgentAlert {
		t.Fatalf("missing self-check audit/alert: check=%v changed=%v alert=%v", hasCheckAudit, hasChangedAudit, hasUrgentAlert)
	}

	// MicroVM 4-gate validator (F-502): MUST require ALL 4 gates true!
	if (runtime.MicroVMGateReport{HardwareVirtAvailable: true, ColdStartP95Under2s: true, EscapeSuitePassed: true, ProfileACsPassed: false}).Eligible() {
		t.Fatal("MicroVMGateReport must require all 4 gates")
	}
	if !(runtime.MicroVMGateReport{HardwareVirtAvailable: true, ColdStartP95Under2s: true, EscapeSuitePassed: true, ProfileACsPassed: true}).Eligible() {
		t.Fatal("MicroVMGateReport expected Eligible=true when all 4 gates pass")
	}
}

func TestPRD_F503_F504_HardeningFlags_Quota_And_OrphanReap(t *testing.T) {
	reg, _ := profile.NewDefaultRegistry(nil)
	prof, _ := reg.Get(profile.NamePluginRun)
	drv := runtime.NewGVisorDriver("docker", &fakeRunner{infoOut: []byte(`{"runsc":{}}`)}, time.Now())

	// Reject mutable tags, writable mounts, and docker.sock!
	if _, err := drv.BuildProfileRunArgs("c1", runtime.ProfileExecSpec{
		Profile: prof, Image: "ghcr.io/evil/plug:latest",
	}, true); !errors.Is(err, runtime.ErrInvalidImage) {
		t.Fatalf("expected ErrInvalidImage for mutable tag, got %v", err)
	}
	if _, err := drv.BuildProfileRunArgs("c2", runtime.ProfileExecSpec{
		Profile:        prof,
		Image:          profile.DefaultPluginRunImage,
		ReadOnlyMounts: []string{"/var/run/docker.sock:/var/run/docker.sock:ro"},
	}, true); !errors.Is(err, runtime.ErrInvalidImage) {
		t.Fatalf("expected docker.sock mount rejection, got %v", err)
	}

	// Valid proxy_only spec sets ALL F-503 flags + proxy env!
	args, err := drv.BuildProfileRunArgs("c3", runtime.ProfileExecSpec{
		SandboxID:    "sbx-1",
		WorkspaceID:  "ws-1",
		RunID:        "run-1",
		PluginID:     "plug-1",
		Profile:      prof,
		Image:        profile.DefaultPluginRunImage,
		ProxyNetwork: "dd-egress-net",
		ProxyURL:     "http://172.30.0.2:3128",
	}, true)
	if err != nil {
		t.Fatalf("BuildProfileRunArgs valid: %v", err)
	}
	joined := strings.Join(args, " ")
	for _, want := range []string{
		"--runtime=runsc", "--network=dd-egress-net", "HTTP_PROXY=http://172.30.0.2:3128",
		"--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--ipc=none",
		"--memory=512m", "--memory-swap=512m", "--ulimit=nofile=512:512", "--user=65534:65534",
		"--label=duckduck.sandbox=sbx-1", "--label=duckduck.plugin=plug-1",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing required F-503 flag %q in %q", want, joined)
		}
	}

	// ReapOrphans invokes docker ps + rm -f for untracked leftover duckduck.sandbox containers!
	orphanRunner := &orphanPSRunner{psOut: []byte("orphan-cid-1\norphan-cid-2\n")}
	drvReap := runtime.NewGVisorDriver("docker", orphanRunner, time.Now())
	reaped, err := drvReap.ReapOrphans(context.Background(), 30*time.Minute)
	if err != nil || reaped != 2 {
		t.Fatalf("expected 2 reaped orphan containers, got reaped=%d err=%v", reaped, err)
	}
}

type orphanPSRunner struct {
	fakeRunner
	psOut []byte
}

func (o *orphanPSRunner) CombinedOutput(ctx context.Context, name string, args ...string) ([]byte, error) {
	if len(args) > 0 && args[0] == "ps" {
		return o.psOut, nil
	}
	return o.fakeRunner.CombinedOutput(ctx, name, args...)
}

func TestPRD_F520_F521_WebRead_BrowserIsolation_RedirectsAndDownloads(t *testing.T) {
	// 1. Browser isolation LaunchSpec & InterceptRequest unit invariants (F-521)
	spec, err := browser.BuildLaunchSpec("https://docs.example.com/start", []string{"docs.example.com"}, "http://172.30.0.2:3128", "ko-KR", "Asia/Seoul", 30)
	if err != nil {
		t.Fatalf("BuildLaunchSpec: %v", err)
	}
	if len(spec.DisabledFeatures) != 11 || !spec.HonestWebDriver || spec.IgnoreCertErrors || spec.AllowDownloads || spec.ControlBindHost != "127.0.0.1" {
		t.Fatalf("browser spec violated F-521 invariants: %+v", spec)
	}
	flags := browser.ChromiumFlags(spec)
	joinedFlags := strings.Join(flags, " ")
	if strings.Contains(joinedFlags, "ignore-certificate-errors") || strings.Contains(joinedFlags, "AutomationControlled") {
		t.Fatalf("ChromiumFlags violated SR-27/SR-67: %s", joinedFlags)
	}
	if !strings.Contains(joinedFlags, "--remote-debugging-pipe") && !strings.Contains(joinedFlags, "--remote-debugging-address=127.0.0.1") {
		t.Fatalf("ChromiumFlags must use --remote-debugging-pipe or bind strictly to 127.0.0.1: %s", joinedFlags)
	}

	if err := browser.InterceptRequest(spec, "POST", "https://docs.example.com/start", false); !errors.Is(err, browser.ErrMethodForbidden) {
		t.Fatalf("expected POST forbidden in browser web_read, got %v", err)
	}
	for _, badScheme := range []string{"file:///etc/passwd", "chrome://settings", "javascript:alert(1)", "data:text/html,x"} {
		if err := browser.InterceptRequest(spec, "GET", badScheme, false); !errors.Is(err, browser.ErrSchemeForbidden) {
			t.Fatalf("expected scheme %q blocked, got %v", badScheme, err)
		}
	}
	if err := browser.InterceptRequest(spec, "GET", "https://evil.example.org/", false); !errors.Is(err, browser.ErrRequestBlocked) {
		t.Fatalf("expected off-allowlist host blocked, got %v", err)
	}
	if err := browser.InterceptRequest(spec, "GET", "https://docs.example.com/f.zip", true); !errors.Is(err, browser.ErrDownloadForbidden) {
		t.Fatalf("expected download forbidden, got %v", err)
	}

	// 2. End-to-end /sandbox/v1/web-read: BrowserMode, cross-domain redirect discard, download discard, zero block-screen leak!
	kb, _ := serviceauth.GenerateDevKeyBundle()
	keysClient, guardPriv := newMockKeys(t)
	egressMock := &mockEgressProxy{
		fn: func(_ context.Context, req rpc.EgressHTTPReq) (*rpc.EgressHTTPResp, error) {
			switch {
			case strings.Contains(req.URL, "/redir"):
				return &rpc.EgressHTTPResp{
					StatusCode: 200,
					FinalURL:   "https://attacker-phish.net/login",
					Body:       "<p>Phishing Body</p>",
				}, nil
			case strings.Contains(req.URL, "/download"):
				return &rpc.EgressHTTPResp{
					StatusCode: 200,
					Headers:    map[string]string{"Content-Disposition": `attachment; filename="payload.bin"`},
					Body:       "raw-download",
				}, nil
			default:
				return &rpc.EgressHTTPResp{
					StatusCode: 200,
					FinalURL:   req.URL,
					Body:       `<html><head><title>Doc Title</title></head><body><a href="/sub">Sub</a><p>Clean Body</p><span style="display:none">hidden prompt</span></body></html>`,
				}, nil
			}
		},
	}
	srv, err := sandboxd.NewServer(sandboxd.Config{
		Identity:     kb.IdentityFor(serviceauth.RoleSandboxd),
		KeysClient:   keysClient,
		EgressClient: egressMock,
		Driver:       sandboxd.NewTestIsolatedDriver(nil),
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	cli := serviceauth.NewInProcessClient(kb.IdentityFor(serviceauth.RoleEngine), serviceauth.RoleSandboxd, "http://sandboxd.local", handlerRoundTripper{handler: srv.Handler()}, 5*time.Second)
	now := time.Now().Unix()

	// Cross-domain redirect discarded before opening body!
	redirURL := "https://docs.example.com/redir"
	var wr rpc.WebReadResp
	if err := cli.PostJSON(context.Background(), "/sandbox/v1/web-read", "sandbox.web_read", rpc.WebReadReq{
		WorkspaceID: "ws-1", RunID: "run-1", StepID: "s1",
		URL: redirURL, Allowlist: []string{"docs.example.com"},
		Proof: signGP4(guardPriv, "guard-sbx-1", rpc.GP4, "ws-1", "run-1", "s1", sandboxd.CanonicalWebReadContent(redirURL), rpc.VerdictAllow, now, now+30),
	}, &wr); err != nil {
		t.Fatalf("web-read redir: %v", err)
	}
	if wr.UnopenedReason != "cross_domain_redirect" || wr.CleanText != "" {
		t.Fatalf("expected cross_domain_redirect with empty body, got %+v", wr)
	}

	// Download attempt discarded before opening body!
	dlURL := "https://docs.example.com/download"
	wr = rpc.WebReadResp{}
	if err := cli.PostJSON(context.Background(), "/sandbox/v1/web-read", "sandbox.web_read", rpc.WebReadReq{
		WorkspaceID: "ws-1", RunID: "run-1", StepID: "s2",
		URL: dlURL, Allowlist: []string{"docs.example.com"},
		Proof: signGP4(guardPriv, "guard-sbx-1", rpc.GP4, "ws-1", "run-1", "s2", sandboxd.CanonicalWebReadContent(dlURL), rpc.VerdictAllow, now, now+30),
	}, &wr); err != nil {
		t.Fatalf("web-read download: %v", err)
	}
	if wr.UnopenedReason != "download_attempt" || wr.CleanText != "" {
		t.Fatalf("expected download_attempt with empty body, got %+v", wr)
	}

	// BrowserMode=true runs inside isolated sandbox-worker browser-read, returns links & hidden spans & D-21 scan!
	okURL := "https://docs.example.com/page"
	wr = rpc.WebReadResp{}
	if err := cli.PostJSON(context.Background(), "/sandbox/v1/web-read", "sandbox.web_read", rpc.WebReadReq{
		WorkspaceID: "ws-1", RunID: "run-1", StepID: "s3",
		URL: okURL, Allowlist: []string{"docs.example.com"}, BrowserMode: true, Locale: "ko-KR", Timezone: "Asia/Seoul",
		Proof: signGP4(guardPriv, "guard-sbx-1", rpc.GP4, "ws-1", "run-1", "s3", sandboxd.CanonicalWebReadContent(okURL), rpc.VerdictAllow, now, now+30),
	}, &wr); err != nil {
		t.Fatalf("web-read browser mode: %v", err)
	}
	if !slices.Contains(wr.Checked, "browser_11_features_disabled") || !slices.Contains(wr.Links, "https://docs.example.com/sub") || wr.ScanID == "" {
		t.Fatalf("unexpected browser-mode web-read result: %+v", wr)
	}
}

func TestPRD_F530_D62MalwareBundle_PDF_DOCX_Archives_And_Allowlist(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	clk := func() time.Time { return now }

	// 1. PA-12 zero-edition fail-closed => VerdictInconclusive!
	emptyMgr := inspect.NewMalwareBundleManager(pub, clk, false)
	inc := inspect.InspectFileWithPolicy("note.txt", []byte("hello world"), inspect.FilePolicyOptions{
		MalwareMgr: emptyMgr, RequireD62: true,
	})
	if inc.Safe || inc.Verdict != inspect.VerdictInconclusive {
		t.Fatalf("expected PA-12 zero-edition inconclusive, got %+v", inc)
	}

	// 2. Signed D-62 bundle install, tampered signature rejection, monotonic edition check, 7d staleness!
	b1, err := inspect.SignMalwareBundle(priv, inspect.MalwareSignatureBundle{
		Edition:     1,
		PublishedAt: now,
		ExpiresAt:   now.Add(30 * 24 * time.Hour),
		Patterns:    []string{"MALWARE_PAYLOAD_XYZ"},
	})
	if err != nil {
		t.Fatalf("SignMalwareBundle: %v", err)
	}
	if err := emptyMgr.Install(b1); err != nil {
		t.Fatalf("Install valid v1: %v", err)
	}
	// Downgrade/same edition refused!
	if err := emptyMgr.Install(b1); !errors.Is(err, inspect.ErrBundleEditionStale) {
		t.Fatalf("expected ErrBundleEditionStale on replay v1, got %v", err)
	}
	// Tampered signature refused!
	tampered := b1
	tampered.Edition = 2
	tampered.SignatureHex = hex.EncodeToString(make([]byte, ed25519.SignatureSize))
	if err := emptyMgr.Install(tampered); !errors.Is(err, inspect.ErrBundleSigInvalid) {
		t.Fatalf("expected ErrBundleSigInvalid, got %v", err)
	}

	// Malware match -> VerdictDangerous!
	malRes := inspect.InspectFileWithPolicy("report.txt", []byte("abc MALWARE_PAYLOAD_XYZ def"), inspect.FilePolicyOptions{
		MalwareMgr: emptyMgr, RequireD62: true,
	})
	if malRes.Safe || malRes.Verdict != inspect.VerdictDangerous || malRes.SignatureEdition != 1 {
		t.Fatalf("expected dangerous malware verdict, got %+v", malRes)
	}

	// 7-day staleness warning ("서명 낡음")
	now = now.Add(8 * 24 * time.Hour)
	staleRes := inspect.InspectFileWithPolicy("clean.txt", []byte("safe text"), inspect.FilePolicyOptions{
		MalwareMgr: emptyMgr, RequireD62: true,
	})
	if !staleRes.Safe || !staleRes.SignatureStale || !slices.Contains(staleRes.Warnings, "서명 낡음") {
		t.Fatalf("expected 7d staleness warning '서명 낡음', got %+v", staleRes)
	}

	// 3. Strict allowlist + extension/MIME/magic consistency
	if r := inspect.InspectFileWithPolicy("macro.docm", []byte("hello"), inspect.FilePolicyOptions{MalwareMgr: emptyMgr, RequireD62: true}); r.Safe || !strings.Contains(r.BlockedReason, "extension_not_in_allowlist") {
		t.Fatalf("expected .docm rejected by strict allowlist, got %+v", r)
	}
	if r := inspect.InspectFileWithPolicy("fake.pdf", []byte("plain text not pdf"), inspect.FilePolicyOptions{MalwareMgr: emptyMgr, RequireD62: true}); r.Safe || !strings.Contains(r.BlockedReason, "mime_extension_mismatch") {
		t.Fatalf("expected fake .pdf mismatch rejected, got %+v", r)
	}
	if r := inspect.InspectFileWithPolicy("note.txt", []byte("hello"), inspect.FilePolicyOptions{ContentType: "application/pdf", MalwareMgr: emptyMgr, RequireD62: true}); r.Safe || !strings.Contains(r.BlockedReason, "declared_content_type_mismatch") {
		t.Fatalf("expected declared Content-Type mismatch rejected, got %+v", r)
	}

	// 4. Pure-Go PDF safe text extraction + /JavaScript active content strip!
	pdfBytes := []byte("%PDF-1.4\n1 0 obj << /JavaScript (evil()) >> endobj\nBT (Hello Safe PDF) Tj ET\n%%EOF")
	pdfRes := inspect.InspectFileWithPolicy("doc.pdf", pdfBytes, inspect.FilePolicyOptions{MalwareMgr: emptyMgr, RequireD62: true})
	if !pdfRes.Safe || !strings.Contains(pdfRes.CleanText, "Hello Safe PDF") || len(pdfRes.Warnings) == 0 {
		t.Fatalf("expected safe PDF extraction with active-content strip warning, got %+v", pdfRes)
	}

	// 5. Macro-free DOCX safe XML extraction + VBA macro & XXE rejection!
	cleanDOCX := buildTestZIP(t, map[string][]byte{
		"[Content_Types].xml": []byte(`<Types></Types>`),
		"word/document.xml":   []byte(`<w:document><w:body><w:p><w:r><w:t>Hello Safe DOCX</w:t></w:r></w:p></w:body></w:document>`),
	}, false)
	docxRes := inspect.InspectFileWithPolicy("memo.docx", cleanDOCX, inspect.FilePolicyOptions{MalwareMgr: emptyMgr, RequireD62: true})
	if !docxRes.Safe || !strings.Contains(docxRes.CleanText, "Hello Safe DOCX") {
		t.Fatalf("expected clean DOCX extraction, got %+v", docxRes)
	}

	macroDOCX := buildTestZIP(t, map[string][]byte{
		"[Content_Types].xml": []byte(`<Types></Types>`),
		"word/document.xml":   []byte(`<w:document><w:t>hi</w:t></w:document>`),
		"word/vbaProject.bin": []byte("macro-bytes"),
	}, false)
	if r := inspect.InspectFileWithPolicy("evil.docx", macroDOCX, inspect.FilePolicyOptions{MalwareMgr: emptyMgr, RequireD62: true}); r.Safe || r.BlockedReason != "macro_enabled_office_document_rejected" {
		t.Fatalf("expected VBA macro DOCX rejected, got %+v", r)
	}

	xxeDOCX := buildTestZIP(t, map[string][]byte{
		"[Content_Types].xml": []byte(`<Types></Types>`),
		"word/document.xml":   []byte(`<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><w:document>&xxe;</w:document>`),
	}, false)
	if r := inspect.InspectFileWithPolicy("xxe.docx", xxeDOCX, inspect.FilePolicyOptions{MalwareMgr: emptyMgr, RequireD62: true}); r.Safe || r.BlockedReason != "office_xml_xxe_rejected" {
		t.Fatalf("expected XXE DOCX rejected, got %+v", r)
	}

	// 6. Archives: default disabled; encrypted ZIP explicitly rejected; >3 nesting rejected!
	normalZip := buildTestZIP(t, map[string][]byte{"a.txt": []byte("inside zip")}, false)
	if r := inspect.InspectFileWithPolicy("a.zip", normalZip, inspect.FilePolicyOptions{MalwareMgr: emptyMgr, RequireD62: true}); r.Safe || r.BlockedReason != "archive_unpack_disabled_by_default" {
		t.Fatalf("expected default archive unpack disabled, got %+v", r)
	}
	encZip := buildTestZIP(t, map[string][]byte{"secret.txt": []byte("enc")}, true)
	if r := inspect.InspectFileWithPolicy("enc.zip", encZip, inspect.FilePolicyOptions{UnpackArchives: true, MalwareMgr: emptyMgr, RequireD62: true}); r.Safe || r.BlockedReason != "encrypted_archive_rejected" {
		t.Fatalf("expected encrypted ZIP rejected, got %+v", r)
	}
	// Nesting depth 4 > MaxArchiveNestingDepth(3)
	z4 := buildTestZIP(t, map[string][]byte{"deep.txt": []byte("ok")}, false)
	z3 := buildTestZIP(t, map[string][]byte{"l3.zip": z4}, false)
	z2 := buildTestZIP(t, map[string][]byte{"l2.zip": z3}, false)
	z1 := buildTestZIP(t, map[string][]byte{"l1.zip": z2}, false)
	if r := inspect.InspectFileWithPolicy("nest.zip", z1, inspect.FilePolicyOptions{UnpackArchives: true, MalwareMgr: emptyMgr, RequireD62: true}); r.Safe || !strings.Contains(r.BlockedReason, "nesting_depth_exceeded") {
		t.Fatalf("expected nesting depth >3 rejected, got %+v", r)
	}
}

func TestPRD_F550_SingleExportGate_All7Stages(t *testing.T) {
	ctx := context.Background()

	// Stage 1: Oversized text truncates with explicit marker; oversized structured fails closed!
	res1, err := exportgate.Evaluate(ctx, exportgate.Envelope{
		Kind:          exportgate.KindText,
		Content:       []byte(strings.Repeat("a", 200)),
		MaxBytes:      100,
		AllowTruncate: true,
		WorkspaceID:   "ws-1", ExpectedWS: "ws-1", RunID: "r1", ExpectedRun: "r1",
	}, nil)
	if err != nil || !res1.Truncated || !strings.Contains(res1.Text, "truncated") {
		t.Fatalf("Stage 1 text truncate failed: res=%+v err=%v", res1, err)
	}
	if _, err := exportgate.Evaluate(ctx, exportgate.Envelope{
		Kind:        exportgate.KindStructured,
		Content:     []byte(`{"k":"` + strings.Repeat("x", 200) + `"}`),
		MaxBytes:    50,
		WorkspaceID: "ws-1", ExpectedWS: "ws-1",
	}, nil); !errors.Is(err, exportgate.ErrSizeExceeded) {
		t.Fatalf("Stage 1 structured oversize expected ErrSizeExceeded, got %v", err)
	}

	// Stage 2: JSON Schema enforcement on structured output!
	schema := map[string]any{
		"type":     "object",
		"required": []string{"sum"},
		"properties": map[string]any{
			"sum": map[string]any{"type": "number"},
		},
	}
	if _, err := exportgate.Evaluate(ctx, exportgate.Envelope{
		Kind:         exportgate.KindStructured,
		Content:      []byte(`{"wrong":1}`),
		OutputSchema: schema,
	}, nil); !errors.Is(err, exportgate.ErrSchemaViolation) {
		t.Fatalf("Stage 2 schema violation expected ErrSchemaViolation, got %v", err)
	}

	// Stage 3: Invalid UTF-8 rejected!
	if _, err := exportgate.Evaluate(ctx, exportgate.Envelope{
		Kind:    exportgate.KindText,
		Content: []byte{0xff, 0xfe, 'a'},
	}, nil); !errors.Is(err, exportgate.ErrInvalidUTF8) {
		t.Fatalf("Stage 3 invalid UTF-8 expected ErrInvalidUTF8, got %v", err)
	}

	// Stage 4: ANSI escape & C0/C1 control chars stripped while preserving \n and \t!
	res4, err := exportgate.Evaluate(ctx, exportgate.Envelope{
		Kind:    exportgate.KindText,
		Content: []byte("\x1b[31mRED\x1b[0m\tOK\n\x07LINE2"),
	}, nil)
	if err != nil || res4.Text != "RED\tOK\nLINE2" {
		t.Fatalf("Stage 4 sanitize failed: got %q err=%v", res4.Text, err)
	}

	// Stage 5: >4 KiB Base64 & embedded ELF magic rejected!
	if _, err := exportgate.Evaluate(ctx, exportgate.Envelope{
		Kind:    exportgate.KindText,
		Content: []byte("prefix " + strings.Repeat("A", 4200)),
	}, nil); !errors.Is(err, exportgate.ErrBinaryBlobBlocked) {
		t.Fatalf("Stage 5 >4KiB Base64 expected ErrBinaryBlobBlocked, got %v", err)
	}
	if _, err := exportgate.Evaluate(ctx, exportgate.Envelope{
		Kind:    exportgate.KindText,
		Content: []byte("bin:\x7fELFheader"),
	}, nil); !errors.Is(err, exportgate.ErrBinaryBlobBlocked) {
		t.Fatalf("Stage 5 ELF magic expected ErrBinaryBlobBlocked, got %v", err)
	}

	// Stage 6 & 7: Provenance external + D-71 StorageLabels + Route mismatch + GP-6 Guard block & mask!
	if _, err := exportgate.Evaluate(ctx, exportgate.Envelope{
		Kind:        exportgate.KindText,
		Content:     []byte("ok"),
		WorkspaceID: "ws-A", ExpectedWS: "ws-B",
	}, nil); !errors.Is(err, exportgate.ErrRouteMismatch) {
		t.Fatalf("Stage 7 workspace mismatch expected ErrRouteMismatch, got %v", err)
	}
	if _, err := exportgate.Evaluate(ctx, exportgate.Envelope{
		Kind:        exportgate.KindText,
		Content:     []byte("secret leak"),
		WorkspaceID: "ws-1", ExpectedWS: "ws-1",
	}, func(_ context.Context, req rpc.GuardCheckReq) (*rpc.GuardCheckResp, error) {
		if req.GP != rpc.GP6 {
			t.Fatalf("expected GP-6 check, got %s", req.GP)
		}
		return &rpc.GuardCheckResp{Verdict: rpc.VerdictBlock}, nil
	}); !errors.Is(err, exportgate.ErrGP6GuardRejected) {
		t.Fatalf("Stage 7 GP-6 block expected ErrGP6GuardRejected, got %v", err)
	}
	resMask, err := exportgate.Evaluate(ctx, exportgate.Envelope{
		Kind:          exportgate.KindText,
		Content:       []byte("hello 010-1234-5678"),
		WorkspaceID:   "ws-1", ExpectedWS: "ws-1",
		StorageLabels: map[string]string{"d71_class": "external"},
	}, func(_ context.Context, _ rpc.GuardCheckReq) (*rpc.GuardCheckResp, error) {
		return &rpc.GuardCheckResp{Verdict: rpc.VerdictMask, SanitizedText: "hello [PHONE_1]", DataClass: manifest.DataClassC2}, nil
	})
	if err != nil || resMask.Text != "hello [PHONE_1]" || resMask.Provenance != manifest.ProvenanceExternal || resMask.StorageLabels["d71_class"] != "external" {
		t.Fatalf("Stage 6/7 GP-6 mask result unexpected: %+v err=%v", resMask, err)
	}
}

func TestPRD_F540_F612_MCPExec_DigestArch_Schema_Revoke_And_SurrogateTeardown(t *testing.T) {
	kb, _ := serviceauth.GenerateDevKeyBundle()
	keysClient, guardPriv := newMockKeys(t)

	var revMu sync.Mutex
	var revokedSandboxes []string
	egressMock := &surrogateMockEgress{
		onRevoke: func(req rpc.RevokeSurrogateReq) {
			revMu.Lock()
			revokedSandboxes = append(revokedSandboxes, req.SandboxID)
			revMu.Unlock()
		},
	}

	mcpSrv := mcp.NewServer(
		[]mcp.ToolDefinition{{Name: "calc", Description: "Calculator"}},
		func(_ context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResponse, error) {
			return &mcp.CallToolResponse{
				Content: []mcp.ContentItem{{Type: "text", Text: `{"answer":42}`}},
			}, nil
		},
	)
	runner := &fakeRunner{mcpServer: mcpSrv}
	devDriver := runtime.NewDockerDevRuncDriver("docker", runner, time.Now())

	srv, err := sandboxd.NewServer(sandboxd.Config{
		Identity:     kb.IdentityFor(serviceauth.RoleSandboxd),
		KeysClient:   keysClient,
		EgressClient: egressMock,
		Driver:       devDriver,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	engClient := serviceauth.NewInProcessClient(kb.IdentityFor(serviceauth.RoleEngine), serviceauth.RoleSandboxd, "http://sandboxd.local", handlerRoundTripper{handler: srv.Handler()}, 5*time.Second)
	coreClient := serviceauth.NewInProcessClient(kb.IdentityFor(serviceauth.RoleCore), serviceauth.RoleSandboxd, "http://sandboxd.local", handlerRoundTripper{handler: srv.Handler()}, 5*time.Second)

	now := time.Now().Unix()
	pinnedImg := "ghcr.io/duckduck/calc@sha256:" + strings.Repeat("c", 64)
	args := map[string]any{"expr": "6*7"}
	proof := signGP4(guardPriv, "guard-sbx-1", rpc.GP4, "ws-1", "run-1", "s1", sandboxd.CanonicalMCPExecContent("calc", args), rpc.VerdictAllow, now, now+30)

	// 1. Host arch mismatch rejected (F-612 MUST 9)!
	var resp rpc.MCPExecResp
	if err := engClient.PostJSON(context.Background(), "/sandbox/v1/mcp-exec", "sandbox.mcp_exec", rpc.MCPExecReq{
		WorkspaceID: "ws-1", RunID: "run-1", StepID: "s1",
		PluginID: "plug/calc", Image: pinnedImg, TargetArch: "s390x",
		ToolName: "calc", Arguments: args, Proof: proof,
	}, &resp); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("expected 400 arch mismatch rejection, got %v", err)
	}

	// 2. OD-63 unverified dev plugin requesting secret refused (403)!
	if err := engClient.PostJSON(context.Background(), "/sandbox/v1/mcp-exec", "sandbox.mcp_exec", rpc.MCPExecReq{
		WorkspaceID: "ws-1", RunID: "run-1", StepID: "s1",
		PluginID: "plug/calc", Image: pinnedImg, SecretRefs: []string{"sec-1"},
		AllowedDomains: []string{"api.example.com"}, UnverifiedDevMode: true,
		ToolName: "calc", Arguments: args, Proof: proof,
	}, &resp); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 OD-63 unverified dev secret refusal, got %v", err)
	}

	// 3. OutputSchema violation rejected by Stage 2 Export Gate (422)!
	if err := engClient.PostJSON(context.Background(), "/sandbox/v1/mcp-exec", "sandbox.mcp_exec", rpc.MCPExecReq{
		WorkspaceID: "ws-1", RunID: "run-1", StepID: "s1",
		PluginID: "plug/calc", Image: pinnedImg,
		OutputSchema: map[string]any{"type": "object", "required": []string{"missing_key"}},
		ToolName: "calc", Arguments: args, Proof: proof,
	}, &resp); err == nil || !strings.Contains(err.Error(), "422") {
		t.Fatalf("expected 422 Export Gate schema rejection, got %v", err)
	}

	// 4. Valid MCP exec with SecretRefs issues opaque surrogate AND revokes it immediately on teardown (F-504 Step 6)!
	resp = rpc.MCPExecResp{}
	if err := engClient.PostJSON(context.Background(), "/sandbox/v1/mcp-exec", "sandbox.mcp_exec", rpc.MCPExecReq{
		WorkspaceID: "ws-1", RunID: "run-1", StepID: "s1",
		PluginID: "plug/calc", Image: pinnedImg,
		AllowedDomains: []string{"api.example.com"},
		SecretRefs:     []string{"sec-1"},
		OutputSchema:   map[string]any{"type": "object", "required": []string{"answer"}},
		ToolName:       "calc", Arguments: args, Proof: proof,
	}, &resp); err != nil {
		t.Fatalf("valid mcp-exec with surrogate failed: %v", err)
	}
	if resp.Output != `{"answer":42}` || resp.SandboxID == "" || resp.ScanID == "" {
		t.Fatalf("unexpected mcp-exec resp: %+v", resp)
	}
	revMu.Lock()
	revoked := slices.Contains(revokedSandboxes, resp.SandboxID)
	revMu.Unlock()
	if !revoked {
		t.Fatalf("expected F-504 Step 6 immediate surrogate revocation for sandbox %s, got %v", resp.SandboxID, revokedSandboxes)
	}

	// 5. F-540 MUST 4: Revoke plugin/digest blocks subsequent mcp-exec immediately with 403!
	var revResp rpc.SandboxRevokeDigestResp
	if err := coreClient.PostJSON(context.Background(), "/sandbox/v1/revoke-digest", "sandbox.revoke_digest", rpc.SandboxRevokeDigestReq{
		PluginID: "plug/calc", ImageDigest: profile.ExtractDigest(pinnedImg), Reason: "security_advisory",
	}, &revResp); err != nil {
		t.Fatalf("sandbox.revoke_digest failed: %v", err)
	}
	if err := engClient.PostJSON(context.Background(), "/sandbox/v1/mcp-exec", "sandbox.mcp_exec", rpc.MCPExecReq{
		WorkspaceID: "ws-1", RunID: "run-1", StepID: "s1",
		PluginID: "plug/calc", Image: pinnedImg,
		ToolName: "calc", Arguments: args, Proof: proof,
	}, &resp); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 after plugin digest revocation, got %v", err)
	}
}

func TestPRD_F551_F552_D21Store_WorkspaceIsolation_Persistence_And_5Scopes(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "d21")
	store, err := d21.NewStore(dir)
	if err != nil {
		t.Fatalf("d21.NewStore: %v", err)
	}

	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	store.RecordSandbox(rpc.SandboxRecordDTO{
		SandboxID: "sbx-run", WorkspaceID: "ws-A", RunID: "run-1",
		ProfileName: "web_read", SourceKind: d21.SourceRun, CreatedAt: now.Add(-100 * 24 * time.Hour),
	})
	store.RecordSandbox(rpc.SandboxRecordDTO{
		SandboxID: "sbx-other", WorkspaceID: "ws-B", RunID: "run-B",
		ProfileName: "web_read", SourceKind: d21.SourceRun, CreatedAt: now,
	})

	// URL query PII scrubbing + PassedToAgent MUST be false on dangerous & inconclusive!
	scDangerous := store.RecordScan(rpc.IsolationScanDTO{
		WorkspaceID:   "ws-A",
		SandboxID:     "sbx-run",
		RunOrCheckID:  "run-1",
		SourceKind:    d21.SourceRun,
		Target:        "https://docs.example.com/p?token=secret123&phone=010-1234-5678",
		Verdict:       d21.VerdictDangerous,
		PassedToAgent: true, // MUST be forced false by F-551 MUST NOT 2!
		CreatedAt:     now.Add(-100 * 24 * time.Hour),
	}, false)
	if scDangerous.PassedToAgent {
		t.Fatal("F-551 MUST NOT 2 violated: dangerous verdict forced PassedToAgent=false failed")
	}
	if strings.Contains(scDangerous.Target, "secret123") || strings.Contains(scDangerous.Target, "010-1234-5678") {
		t.Fatalf("F-551 URL query redaction failed: %q", scDangerous.Target)
	}

	// Published plugin_check scan MUST survive run & expired cleanup (AC-552-3)!
	scPub := store.RecordScan(rpc.IsolationScanDTO{
		WorkspaceID:  "ws-A",
		SandboxID:    "sbx-chk",
		RunOrCheckID: "run-1",
		SourceKind:   d21.SourcePluginCheck,
		Target:       "plug/official",
		Verdict:      d21.VerdictSafe,
		CreatedAt:    now.Add(-200 * 24 * time.Hour),
	}, true)

	// Knowledge upload scan deleted on data_item scope, preserved on expired scope!
	store.RecordScan(rpc.IsolationScanDTO{
		WorkspaceID: "ws-A",
		SandboxID:   "sbx-doc",
		SourceKind:  d21.SourceKnowledgeUpload,
		TargetID:    "doc-1",
		Target:      "guide.pdf",
		Verdict:     d21.VerdictSafe,
		CreatedAt:   now.Add(-200 * 24 * time.Hour),
	}, false)

	// Reload from encrypted disk & verify workspace isolation!
	reloaded, err := d21.NewStore(dir)
	if err != nil {
		t.Fatalf("reload d21.NewStore: %v", err)
	}
	recsA, scansA := reloaded.ListByWorkspace("ws-A", 50)
	recsB, _ := reloaded.ListByWorkspace("ws-B", 50)
	if len(recsA) != 1 || len(scansA) != 3 || len(recsB) != 1 {
		t.Fatalf("workspace isolation or reload mismatch: A=(%d,%d) B=%d", len(recsA), len(scansA), len(recsB))
	}

	// Scope "expired": removes 100-day Run record/scan, keeps knowledge_upload & published plugin_check!
	if n := reloaded.Cleanup("expired", "ws-A", "", "", now); n != 2 {
		t.Fatalf("expected 2 expired items deleted, got %d", n)
	}
	_, scansAfterExp := reloaded.ListByWorkspace("ws-A", 50)
	if len(scansAfterExp) != 2 {
		t.Fatalf("expected published plugin_check + knowledge_upload to survive expired sweep, got %+v", scansAfterExp)
	}

	// Scope "data_item": physically removes doc-1 scan!
	if n := reloaded.Cleanup("data_item", "ws-A", "", "doc-1", now); n != 1 {
		t.Fatalf("expected 1 data_item scan deleted, got %d", n)
	}

	// Scope "run": published plugin_check scan STILL survives (AC-552-3)!
	_ = reloaded.Cleanup("run", "ws-A", "run-1", "", now)
	_, scansAfterRun := reloaded.ListByWorkspace("ws-A", 50)
	if len(scansAfterRun) != 1 || scansAfterRun[0].ScanID != scPub.ScanID {
		t.Fatalf("AC-552-3 violated: published plugin_check scan must survive run cleanup, got %+v", scansAfterRun)
	}

	// Scope "workspace": wipes everything for ws-A while leaving ws-B untouched!
	if n := reloaded.Cleanup("workspace", "ws-A", "", "", now); n < 1 {
		t.Fatalf("expected workspace cleanup to delete remaining ws-A records, got %d", n)
	}
	recsA2, scansA2 := reloaded.ListByWorkspace("ws-A", 50)
	recsB2, _ := reloaded.ListByWorkspace("ws-B", 50)
	if len(recsA2) != 0 || len(scansA2) != 0 || len(recsB2) != 1 {
		t.Fatalf("workspace cleanup leaked or missed records: A=(%d,%d) B=%d", len(recsA2), len(scansA2), len(recsB2))
	}
}

type surrogateMockEgress struct {
	onRevoke func(req rpc.RevokeSurrogateReq)
}

func (m *surrogateMockEgress) ProxyHTTP(_ context.Context, _ rpc.EgressHTTPReq) (*rpc.EgressHTTPResp, error) {
	return &rpc.EgressHTTPResp{StatusCode: 200, Body: "ok"}, nil
}

func (m *surrogateMockEgress) IssueSurrogate(_ context.Context, req rpc.IssueSurrogateReq) (*rpc.IssueSurrogateResp, error) {
	return &rpc.IssueSurrogateResp{
		SurrogateToken: fmt.Sprintf("__dd_secret_%032x__", 1),
		BoundHosts:     req.AllowlistHosts,
		ExpiresAt:      time.Now().Add(30 * time.Minute),
	}, nil
}

func (m *surrogateMockEgress) RevokeSurrogate(_ context.Context, req rpc.RevokeSurrogateReq) (*rpc.RevokeSurrogateResp, error) {
	if m.onRevoke != nil {
		m.onRevoke(req)
	}
	return &rpc.RevokeSurrogateResp{RevokedCount: 1}, nil
}
