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
	"io"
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

// RunWorkerStdio executes an isolated sandbox worker subcommand over stdin/stdout JSON envelopes.
// It performs ZERO direct external network calls and enforces all F-520/F-521/F-530 policies.
func RunWorkerStdio(subcmd string, stdin io.Reader, stdout io.Writer, malwareMgr *inspect.MalwareBundleManager) error {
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
		checkURL := payload.Spec.TargetURL
		if payload.FinalURL != "" {
			checkURL = payload.FinalURL
		}
		if err := browser.InterceptRequest(payload.Spec, "GET", checkURL, false); err != nil {
			resp := rpc.WebReadResp{
				URL:            payload.Spec.TargetURL,
				FinalURL:       payload.FinalURL,
				UnopenedReason: "site_blocked",
				BlockReason:    err.Error(),
				Verdict:        inspect.VerdictRejected,
				Checked:        []string{"browser_launch_spec", "browser_request_intercept"},
			}
			return json.NewEncoder(stdout).Encode(resp)
		}
		resp := inspect.InspectHTTPResponse(payload.Spec.TargetURL, payload.StatusCode, payload.Headers, payload.Body)
		if payload.FinalURL != "" {
			resp.FinalURL = payload.FinalURL
		}
		resp.Checked = append(resp.Checked, "browser_launch_spec", "browser_request_intercept", "browser_11_features_disabled")
		return json.NewEncoder(stdout).Encode(resp)

	default:
		return fmt.Errorf("sandbox-worker: unknown subcommand %q", subcmd)
	}
}

// NewTestIsolatedDriver constructs a hardened GVisorDriver backed by an in-process stdio worker runner.
// Intended exclusively for Go unit and integration tests where live runsc containers are unavailable;
// it still executes every BuildProfileRunArgs hardening check, digest verification, and 7-stage Export Gate.
func NewTestIsolatedDriver(malwareMgr *inspect.MalwareBundleManager) runtime.SandboxRuntime {
	runner := &inProcWorkerRunner{malwareMgr: malwareMgr}
	return runtime.NewGVisorDriver("/usr/bin/docker", runner, time.Now().UTC())
}

type inProcWorkerRunner struct {
	mu         sync.Mutex
	malwareMgr *inspect.MalwareBundleManager
	lastArgs   []string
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
		err := RunWorkerStdio(subcmd, inR, &outBuf, mgr)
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
