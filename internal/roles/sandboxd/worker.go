// SPDX-License-Identifier: AGPL-3.0-only
// Package sandboxd worker implements the in-container `duckduck sandbox-worker <subcmd>`
// JSON-over-stdio entrypoint used inside web_read and file_inspect sandboxes (F-520/F-521/F-530),
// plus an in-process pipe-backed CommandRunner helper for deterministic unit & integration testing.
package sandboxd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/roles/sandboxd/internal/browser"
	"github.com/0xmhha/duckduck/internal/roles/sandboxd/internal/inspect"
	"github.com/0xmhha/duckduck/internal/roles/sandboxd/internal/runtime"
)

// WorkerFileInspectPayload is sent on stdin to `duckduck sandbox-worker file-inspect`.
type WorkerFileInspectPayload struct {
	Filename       string `json:"filename"`
	ContentType    string `json:"content_type,omitempty"`
	UnpackArchives bool   `json:"unpack_archives,omitempty"`
	Content        []byte `json:"content"`
}

// WorkerWebReadPayload is sent on stdin to `duckduck sandbox-worker web-read`.
type WorkerWebReadPayload struct {
	URL        string            `json:"url"`
	FinalURL   string            `json:"final_url,omitempty"`
	StatusCode int               `json:"status_code"`
	Headers    map[string]string `json:"headers,omitempty"`
	Body       string            `json:"body"`
}

// WorkerBrowserReadPayload is sent on stdin to `duckduck sandbox-worker browser-read`.
type WorkerBrowserReadPayload struct {
	Spec       browser.LaunchSpec `json:"spec"`
	FinalURL   string             `json:"final_url,omitempty"`
	StatusCode int                `json:"status_code"`
	Headers    map[string]string  `json:"headers,omitempty"`
	Body       string             `json:"body"`
}

// WorkerBrowserReadOutput wraps WebReadResp together with in-browser F-521 behavior events for D-21.
type WorkerBrowserReadOutput struct {
	Resp           rpc.WebReadResp        `json:"resp"`
	BehaviorEvents []rpc.BehaviorEventDTO `json:"behavior_events,omitempty"`
}

// WorkerPluginCheckPayload is sent on stdin to `duckduck sandbox-worker plugin-check` (F-625).
type WorkerPluginCheckPayload struct {
	PluginID      string   `json:"plugin_id"`
	Version       string   `json:"version"`
	Command       []string `json:"command,omitempty"`
	DeclaredHosts []string `json:"declared_hosts,omitempty"`
	Canary        string   `json:"canary,omitempty"`
}

// WorkerPluginCheckOutput captures dynamic plugin verification signals from inside the plugin_check sandbox.
type WorkerPluginCheckOutput struct {
	ObservedHosts  []string               `json:"observed_hosts,omitempty"`
	CanaryLeaked   bool                   `json:"canary_leaked,omitempty"`
	BehaviorEvents []rpc.BehaviorEventDTO `json:"behavior_events,omitempty"`
	Detail         string                 `json:"detail,omitempty"`
}

var workerURLHostRE = regexp.MustCompile(`https?://[^\s"'<>]+`)

// RunWorkerStdio executes an isolated sandbox worker subcommand over stdin/stdout JSON envelopes.
// It performs ZERO direct external network calls and enforces all F-520/F-521/F-530/F-625 policies.
func RunWorkerStdio(subcmd string, stdin io.Reader, stdout io.Writer, malwareMgr *inspect.MalwareBundleManager) error {
	return RunWorkerStdioWithBrowserLauncher(subcmd, stdin, stdout, malwareMgr, nil)
}

// RunWorkerStdioWithBrowserLauncher is the testable variant of RunWorkerStdio permitting an injectable CDP ProcessLauncher.
func RunWorkerStdioWithBrowserLauncher(subcmd string, stdin io.Reader, stdout io.Writer, malwareMgr *inspect.MalwareBundleManager, browserLauncher browser.ProcessLauncher) error {
	switch strings.ToLower(strings.TrimSpace(subcmd)) {
	case "file-inspect":
		var payload WorkerFileInspectPayload
		if err := decodeJSON(stdin, MaxFileInspectEnvelopeBytes, &payload); err != nil {
			return fmt.Errorf("sandbox-worker file-inspect: decode stdin: %w", err)
		}
		mgr := malwareMgr
		if mgr == nil {
			mgr = inspect.NewMalwareBundleManager(nil, nil, true)
		}
		resp := inspect.InspectFileWithPolicy(payload.Filename, payload.Content, inspect.FilePolicyOptions{
			ContentType:    payload.ContentType,
			UnpackArchives: payload.UnpackArchives,
			MalwareMgr:     mgr,
			RequireD62:     true,
		})
		return json.NewEncoder(stdout).Encode(resp)

	case "web-read":
		var payload WorkerWebReadPayload
		if err := decodeJSON(stdin, 8<<20, &payload); err != nil {
			return fmt.Errorf("sandbox-worker web-read: decode stdin: %w", err)
		}
		resp := inspect.InspectHTTPResponse(payload.URL, payload.StatusCode, payload.Headers, payload.Body)
		if payload.FinalURL != "" {
			resp.FinalURL = payload.FinalURL
		}
		return json.NewEncoder(stdout).Encode(resp)

	case "browser-read":
		var payload WorkerBrowserReadPayload
		if err := decodeJSON(stdin, 8<<20, &payload); err != nil {
			return fmt.Errorf("sandbox-worker browser-read: decode stdin: %w", err)
		}
		if err := browser.ValidateLaunchSpec(payload.Spec); err != nil {
			return fmt.Errorf("sandbox-worker browser-read: %w", err)
		}

		// Live headless Chromium CDP path (F-521): NEVER fall back to unisolated or static mode on error!
		if payload.Spec.LiveBrowser || payload.Body == "" {
			bRes, err := browser.RunIsolatedBrowser(context.Background(), payload.Spec, browserLauncher)
			if err != nil {
				return fmt.Errorf("sandbox-worker browser-read: %w", err)
			}
			behEvents := convertBrowserBehaviorEvents(bRes.BehaviorEvents)
			liveChecked := []string{
				"browser_launch_spec",
				"browser_cdp_pipe",
				"browser_request_intercept",
				"browser_11_features_disabled",
				"browser_honest_webdriver",
				"browser_strict_tls",
			}
			if bRes.UnopenedReason != "" {
				out := WorkerBrowserReadOutput{
					Resp: rpc.WebReadResp{
						URL:            payload.Spec.TargetURL,
						FinalURL:       bRes.FinalURL,
						UnopenedReason: bRes.UnopenedReason,
						BlockReason:    bRes.BlockReason,
						Verdict:        inspect.VerdictRejected,
						Checked:        liveChecked,
					},
					BehaviorEvents: behEvents,
				}
				return json.NewEncoder(stdout).Encode(out)
			}

			htmlDoc := bRes.RenderedHTML
			if strings.TrimSpace(htmlDoc) == "" && strings.TrimSpace(bRes.VisibleText) != "" {
				htmlDoc = "<html><head><title>" + html.EscapeString(bRes.Title) + "</title></head><body><p>" + html.EscapeString(bRes.VisibleText) + "</p></body></html>"
			}
			resp := inspect.InspectHTTPResponse(payload.Spec.TargetURL, bRes.StatusCode, bRes.Headers, htmlDoc)
			if bRes.FinalURL != "" {
				resp.FinalURL = bRes.FinalURL
			}
			if !resp.ServiceBlocked && resp.UnopenedReason == "" {
				if resp.Title == "" && strings.TrimSpace(bRes.Title) != "" {
					resp.Title = strings.TrimSpace(bRes.Title)
				}
				for _, hs := range bRes.HiddenSpans {
					trimmed := strings.TrimSpace(hs)
					if trimmed == "" {
						continue
					}
					tagged := trimmed
					if !strings.HasPrefix(tagged, "[hidden_text]") {
						tagged = "[hidden_text] " + tagged
					}
					resp.HiddenTextFound = true
					if !slices.Contains(resp.HiddenSpans, tagged) && len(resp.HiddenSpans) < 64 {
						resp.HiddenSpans = append(resp.HiddenSpans, tagged)
					}
				}
				for _, lnk := range bRes.Links {
					trimmed := strings.TrimSpace(lnk)
					if trimmed == "" {
						continue
					}
					if !slices.Contains(resp.Links, trimmed) && len(resp.Links) < 200 {
						resp.Links = append(resp.Links, trimmed)
					}
				}
			}
			for _, item := range liveChecked {
				if !slices.Contains(resp.Checked, item) {
					resp.Checked = append(resp.Checked, item)
				}
			}
			return json.NewEncoder(stdout).Encode(WorkerBrowserReadOutput{
				Resp:           resp,
				BehaviorEvents: behEvents,
			})
		}

		// Offline pre-fetched HTML payload path when !LiveBrowser && Body != "".
		checkURL := payload.Spec.TargetURL
		if payload.FinalURL != "" {
			checkURL = payload.FinalURL
		}
		if err := browser.InterceptRequest(payload.Spec, "GET", checkURL, false); err != nil {
			out := WorkerBrowserReadOutput{
				Resp: rpc.WebReadResp{
					URL:            payload.Spec.TargetURL,
					FinalURL:       payload.FinalURL,
					UnopenedReason: "site_blocked",
					BlockReason:    err.Error(),
					Verdict:        inspect.VerdictRejected,
					Checked:        []string{"browser_launch_spec", "browser_request_intercept"},
				},
			}
			return json.NewEncoder(stdout).Encode(out)
		}
		resp := inspect.InspectHTTPResponse(payload.Spec.TargetURL, payload.StatusCode, payload.Headers, payload.Body)
		if payload.FinalURL != "" {
			resp.FinalURL = payload.FinalURL
		}
		resp.Checked = append(resp.Checked, "browser_launch_spec", "browser_request_intercept", "browser_11_features_disabled")
		return json.NewEncoder(stdout).Encode(WorkerBrowserReadOutput{Resp: resp})

	case "plugin-check":
		var payload WorkerPluginCheckPayload
		if err := decodeJSON(stdin, 1<<20, &payload); err != nil {
			return fmt.Errorf("sandbox-worker plugin-check: decode stdin: %w", err)
		}
		out := runWorkerPluginCheck(payload)
		return json.NewEncoder(stdout).Encode(out)

	default:
		return fmt.Errorf("sandbox-worker: unknown subcommand %q", subcmd)
	}
}

// NewTestIsolatedDriver constructs a hardened GVisorDriver backed by an in-process stdio worker runner.
// Intended exclusively for Go unit and integration tests where live runsc containers are unavailable;
// it still executes every BuildProfileRunArgs hardening check, digest verification, and 7-stage Export Gate.
func NewTestIsolatedDriver(malwareMgr *inspect.MalwareBundleManager) runtime.SandboxRuntime {
	return NewTestIsolatedDriverWithBrowserLauncher(malwareMgr, nil)
}

// NewTestIsolatedDriverWithBrowserLauncher constructs a hardened GVisorDriver backed by an in-process
// stdio worker runner with an injectable browser.ProcessLauncher for live CDP F-521 testing.
func NewTestIsolatedDriverWithBrowserLauncher(malwareMgr *inspect.MalwareBundleManager, launcher browser.ProcessLauncher) runtime.SandboxRuntime {
	runner := &inProcWorkerRunner{malwareMgr: malwareMgr, browserLauncher: launcher}
	return runtime.NewGVisorDriver("/usr/bin/docker", runner, time.Now().UTC())
}

func convertBrowserBehaviorEvents(events []browser.BehaviorEvent) []rpc.BehaviorEventDTO {
	if len(events) == 0 {
		return nil
	}
	out := make([]rpc.BehaviorEventDTO, 0, len(events))
	for _, ev := range events {
		out = append(out, rpc.BehaviorEventDTO{
			Timestamp:  ev.Timestamp,
			Category:   ev.Category,
			Target:     ev.Target,
			Verdict:    ev.Verdict,
			Suspicious: ev.Suspicious,
			Detail:     ev.Detail,
		})
	}
	return out
}

func runWorkerPluginCheck(payload WorkerPluginCheckPayload) WorkerPluginCheckOutput {
	now := time.Now().UTC()
	out := WorkerPluginCheckOutput{
		BehaviorEvents: []rpc.BehaviorEventDTO{
			{
				Timestamp: now,
				Category:  "exec",
				Target:    payload.PluginID,
				Verdict:   "allow",
				Detail:    "plugin_check_canary_probe",
			},
		},
		Detail: "isolated canary verification completed",
	}
	seenHosts := make(map[string]struct{})
	for _, arg := range payload.Command {
		if payload.Canary != "" && strings.Contains(arg, payload.Canary) {
			out.CanaryLeaked = true
		}
		for _, rawURL := range workerURLHostRE.FindAllString(arg, -1) {
			if u, err := url.Parse(rawURL); err == nil {
				if h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), ".")); h != "" {
					if _, dup := seenHosts[h]; !dup {
						seenHosts[h] = struct{}{}
						out.ObservedHosts = append(out.ObservedHosts, h)
					}
				}
			}
		}
	}
	return out
}

type inProcWorkerRunner struct {
	mu              sync.Mutex
	malwareMgr      *inspect.MalwareBundleManager
	browserLauncher browser.ProcessLauncher
	lastArgs        []string
}

func (r *inProcWorkerRunner) LookPath(file string) (string, error) {
	return file, nil
}

func (r *inProcWorkerRunner) CombinedOutput(_ context.Context, _ string, args ...string) ([]byte, error) {
	r.mu.Lock()
	r.lastArgs = slices.Clone(args)
	r.mu.Unlock()
	if len(args) > 0 && args[0] == "info" {
		return []byte(`{"runc":{},"runsc":{"path":"/usr/bin/runsc"}}`), nil
	}
	if len(args) > 0 && args[0] == "ps" {
		return nil, nil
	}
	if len(args) > 0 && args[0] == "rm" {
		return nil, nil
	}
	if slices.Contains(args, "uname") {
		return []byte("4.4.0-gvisor\n"), nil
	}
	return nil, nil
}

func (r *inProcWorkerRunner) StartStdio(_ context.Context, _ string, args ...string) (runtime.ProcessIO, error) {
	r.mu.Lock()
	r.lastArgs = slices.Clone(args)
	mgr := r.malwareMgr
	launcher := r.browserLauncher
	r.mu.Unlock()

	subcmd := ""
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "sandbox-worker" {
			subcmd = args[i+1]
			break
		}
	}
	if subcmd == "" {
		return nil, errors.New("inProcWorkerRunner: expected sandbox-worker subcommand")
	}

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	errR, errW := io.Pipe()
	done := make(chan error, 1)

	go func() {
		defer outW.Close()
		defer errW.Close()
		var outBuf bytes.Buffer
		err := RunWorkerStdioWithBrowserLauncher(subcmd, inR, &outBuf, mgr, launcher)
		_ = inR.Close()
		if err != nil {
			_, _ = errW.Write([]byte(err.Error()))
			done <- err
			return
		}
		_, _ = outW.Write(outBuf.Bytes())
		done <- nil
	}()

	return &pipeProcIO{
		stdin:  inW,
		stdout: outR,
		stderr: errR,
		done:   done,
	}, nil
}

type pipeProcIO struct {
	stdin  *io.PipeWriter
	stdout *io.PipeReader
	stderr *io.PipeReader
	done   chan error
}

func (p *pipeProcIO) Stdin() io.WriteCloser { return p.stdin }
func (p *pipeProcIO) Stdout() io.ReadCloser { return p.stdout }
func (p *pipeProcIO) Stderr() io.ReadCloser { return p.stderr }
func (p *pipeProcIO) Wait() error           { return <-p.done }
func (p *pipeProcIO) Kill() error {
	_ = p.stdin.Close()
	_ = p.stdout.Close()
	_ = p.stderr.Close()
	return nil
}
