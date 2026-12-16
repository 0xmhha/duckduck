// SPDX-License-Identifier: AGPL-3.0-only
// Package browser CDP controller executes an ephemeral headless Chromium instance strictly inside
// the web_read sandbox over --remote-debugging-pipe (FD 3/4, zero TCP listeners, zero net/http),
// enforcing F-521 request interception, download/permission/file-picker blocking, strict TLS,
// honest navigator.webdriver, and crash-safe ephemeral profile destruction.
package browser

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// BehaviorEvent records a single in-browser interception or policy enforcement event for D-21.
type BehaviorEvent struct {
	Timestamp  time.Time `json:"timestamp"`
	Category   string    `json:"category"` // connect | block | download | permission | crash
	Target     string    `json:"target"`
	Verdict    string    `json:"verdict"` // allow | block
	Suspicious bool      `json:"suspicious,omitempty"`
	Detail     string    `json:"detail,omitempty"`
}

// BrowserResult holds the structured output extracted from a single ephemeral headless browser run.
type BrowserResult struct {
	FinalURL        string            `json:"final_url"`
	StatusCode      int               `json:"status_code"`
	Headers         map[string]string `json:"headers,omitempty"`
	Title           string            `json:"title,omitempty"`
	RenderedHTML    string            `json:"rendered_html,omitempty"`
	VisibleText     string            `json:"visible_text,omitempty"`
	HiddenSpans     []string          `json:"hidden_spans,omitempty"`
	Links           []string          `json:"links,omitempty"`
	WebDriverHonest bool              `json:"webdriver_honest"`
	UnopenedReason  string            `json:"unopened_reason,omitempty"`
	BlockReason     string            `json:"block_reason,omitempty"`
	BehaviorEvents  []BehaviorEvent   `json:"behavior_events,omitempty"`
}

// CDPProcess abstracts a spawned Chromium process communicating via NUL-delimited CDP pipes.
type CDPProcess interface {
	ToBrowser() io.WriteCloser
	FromBrowser() io.ReadCloser
	Wait() error
	Kill() error
}

// ProcessLauncher starts an ephemeral headless Chromium process with CDP pipes.
type ProcessLauncher interface {
	Launch(ctx context.Context, binary string, flags []string, env []string) (CDPProcess, error)
}

// FindChromiumBinary locates a headless Chromium/Chrome binary for in-sandbox execution.
// Checks DUCKDUCK_CHROMIUM_BIN first, then standard container/OS locations.
func FindChromiumBinary() (string, error) {
	if envBin := strings.TrimSpace(os.Getenv("DUCKDUCK_CHROMIUM_BIN")); envBin != "" {
		if st, err := os.Stat(envBin); err == nil && !st.IsDir() {
			return envBin, nil
		}
		return "", fmt.Errorf("%w: DUCKDUCK_CHROMIUM_BIN=%q not found", ErrBrowserUnavailable, envBin)
	}
	candidates := []string{
		"/usr/bin/chromium",
		"/usr/bin/chromium-browser",
		"/usr/bin/chrome-headless-shell",
		"/usr/bin/google-chrome",
		"/usr/local/bin/chromium",
	}
	if runtime.GOOS == "darwin" {
		candidates = append(candidates,
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
		)
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	for _, name := range []string{"chromium", "chromium-browser", "chrome-headless-shell", "google-chrome"} {
		if p, err := exec.LookPath(name); err == nil && p != "" {
			return p, nil
		}
	}
	return "", fmt.Errorf("%w: no headless Chromium binary installed inside sandbox", ErrBrowserUnavailable)
}

type osProcessLauncher struct{}

type osCDPProcess struct {
	cmd      *exec.Cmd
	toB      *os.File
	fromB    *os.File
	waitCh   chan error
	once     sync.Once
	waitOnce sync.Once
	waitErr  error
}

func (osProcessLauncher) Launch(ctx context.Context, binary string, flags []string, env []string) (CDPProcess, error) {
	// Chromium --remote-debugging-pipe reads commands from FD 3 and writes responses to FD 4.
	// Go exec.Cmd.ExtraFiles maps ExtraFiles[0] -> FD 3, ExtraFiles[1] -> FD 4.
	toBrowserR, toBrowserW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("create cdp input pipe: %w", err)
	}
	fromBrowserR, fromBrowserW, err := os.Pipe()
	if err != nil {
		_ = toBrowserR.Close()
		_ = toBrowserW.Close()
		return nil, fmt.Errorf("create cdp output pipe: %w", err)
	}

	cmd := exec.CommandContext(ctx, binary, flags...)
	cmd.Env = env
	cmd.ExtraFiles = []*os.File{toBrowserR, fromBrowserW}
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard

	if err := cmd.Start(); err != nil {
		_ = toBrowserR.Close()
		_ = toBrowserW.Close()
		_ = fromBrowserR.Close()
		_ = fromBrowserW.Close()
		return nil, fmt.Errorf("%w: start chromium: %v", ErrBrowserUnavailable, err)
	}
	// Close child ends in parent process so EOF propagates cleanly on browser exit/crash.
	_ = toBrowserR.Close()
	_ = fromBrowserW.Close()

	p := &osCDPProcess{
		cmd:    cmd,
		toB:    toBrowserW,
		fromB:  fromBrowserR,
		waitCh: make(chan error, 1),
	}
	go func() {
		p.waitCh <- cmd.Wait()
	}()
	return p, nil
}

func (p *osCDPProcess) ToBrowser() io.WriteCloser  { return p.toB }
func (p *osCDPProcess) FromBrowser() io.ReadCloser { return p.fromB }
func (p *osCDPProcess) Wait() error {
	p.waitOnce.Do(func() {
		p.waitErr = <-p.waitCh
	})
	return p.waitErr
}
func (p *osCDPProcess) Kill() error {
	var err error
	p.once.Do(func() {
		_ = p.toB.Close()
		_ = p.fromB.Close()
		if p.cmd.Process != nil {
			err = p.cmd.Process.Kill()
		}
	})
	return err
}

// cdpMessage represents a CDP JSON-RPC request, response, or event.
type cdpMessage struct {
	ID        int64           `json:"id,omitempty"`
	SessionID string          `json:"sessionId,omitempty"`
	Method    string          `json:"method,omitempty"`
	Params    json.RawMessage `json:"params,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     *cdpError       `json:"error,omitempty"`
}

type cdpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type cdpClient struct {
	toB     io.WriteCloser
	fromB   io.ReadCloser
	writeMu sync.Mutex
	nextID  atomic.Int64

	pendingMu sync.Mutex
	pending   map[int64]chan cdpMessage

	events chan cdpMessage
	closed chan struct{}
	readErr atomic.Value
}

func newCDPClient(toB io.WriteCloser, fromB io.ReadCloser) *cdpClient {
	c := &cdpClient{
		toB:     toB,
		fromB:   fromB,
		pending: make(map[int64]chan cdpMessage),
		events:  make(chan cdpMessage, 256),
		closed:  make(chan struct{}),
	}
	go c.readLoop()
	return c
}

func (c *cdpClient) readLoop() {
	defer close(c.closed)
	r := bufio.NewReaderSize(c.fromB, 256*1024)
	for {
		frame, err := r.ReadBytes(0)
		if len(frame) > 0 {
			frame = bytes.TrimSuffix(frame, []byte{0})
			frame = bytes.TrimSpace(frame)
		}
		if len(frame) > 0 {
			var msg cdpMessage
			if jErr := json.Unmarshal(frame, &msg); jErr == nil {
				if msg.ID > 0 {
					c.pendingMu.Lock()
					ch, ok := c.pending[msg.ID]
					if ok {
						delete(c.pending, msg.ID)
					}
					c.pendingMu.Unlock()
					if ok {
						ch <- msg
					}
				} else if msg.Method != "" {
					select {
					case c.events <- msg:
					default:
					}
				}
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				c.readErr.Store(err)
			}
			c.pendingMu.Lock()
			for id, ch := range c.pending {
				close(ch)
				delete(c.pending, id)
			}
			c.pendingMu.Unlock()
			return
		}
	}
}

func (c *cdpClient) Call(ctx context.Context, sessionID, method string, params any) (json.RawMessage, error) {
	id := c.nextID.Add(1)
	var rawParams json.RawMessage
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		rawParams = b
	}
	req := cdpMessage{
		ID:        id,
		SessionID: sessionID,
		Method:    method,
		Params:    rawParams,
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	payload = append(payload, 0)

	respCh := make(chan cdpMessage, 1)
	c.pendingMu.Lock()
	select {
	case <-c.closed:
		c.pendingMu.Unlock()
		return nil, ErrBrowserCrashed
	default:
		c.pending[id] = respCh
	}
	c.pendingMu.Unlock()

	c.writeMu.Lock()
	_, wErr := c.toB.Write(payload)
	c.writeMu.Unlock()
	if wErr != nil {
		c.pendingMu.Lock()
		delete(c.pending, id)
		c.pendingMu.Unlock()
		return nil, fmt.Errorf("%w: write %s: %v", ErrBrowserCrashed, method, wErr)
	}

	select {
	case msg, ok := <-respCh:
		if !ok {
			return nil, fmt.Errorf("%w: browser disconnected during %s", ErrBrowserCrashed, method)
		}
		if msg.Error != nil {
			return nil, fmt.Errorf("cdp %s error %d: %s", method, msg.Error.Code, msg.Error.Message)
		}
		return msg.Result, nil
	case <-c.closed:
		return nil, fmt.Errorf("%w: browser closed during %s", ErrBrowserCrashed, method)
	case <-ctx.Done():
		c.pendingMu.Lock()
		delete(c.pending, id)
		c.pendingMu.Unlock()
		return nil, ctx.Err()
	}
}

const domExtractJS = `(() => {
  const hidden = [];
  const seenHidden = new Set();
  const nodes = document.querySelectorAll('*');
  for (let i = 0; i < nodes.length && hidden.length < 100; i++) {
    const el = nodes[i];
    const tag = (el.tagName || '').toUpperCase();
    if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'NOSCRIPT' || tag === 'META' || tag === 'LINK') continue;
    const cs = window.getComputedStyle ? window.getComputedStyle(el) : null;
    if (!cs) continue;
    const isHidden = cs.display === 'none' || cs.visibility === 'hidden' || cs.opacity === '0' ||
      cs.fontSize === '0px' || (cs.color && cs.backgroundColor && cs.color === cs.backgroundColor && cs.backgroundColor !== 'rgba(0, 0, 0, 0)');
    if (isHidden) {
      const txt = (el.textContent || '').replace(/\s+/g, ' ').trim();
      if (txt && txt.length <= 500 && !seenHidden.has(txt)) {
        seenHidden.add(txt);
        hidden.push(txt);
      }
    }
  }
  const links = [];
  const seenLinks = new Set();
  const anchors = document.querySelectorAll('a[href]');
  for (let i = 0; i < anchors.length && links.length < 200; i++) {
    const href = anchors[i].href || '';
    if ((href.startsWith('http://') || href.startsWith('https://')) && !seenLinks.has(href)) {
      seenLinks.add(href);
      links.push(href);
    }
  }
  return JSON.stringify({
    finalURL: String(window.location ? window.location.href : ''),
    title: String(document.title || ''),
    webdriver: Boolean(navigator.webdriver),
    renderedHTML: document.documentElement ? String(document.documentElement.outerHTML || '') : '',
    visibleText: document.body ? String(document.body.innerText || '') : '',
    hiddenSpans: hidden,
    links: links
  });
})()`

// RunIsolatedBrowser launches an ephemeral headless Chromium instance over --remote-debugging-pipe,
// enforces every F-521 MUST/MUST NOT rule via CDP, extracts rendered DOM/hidden text, and destroys
// the ephemeral profile directory on return (AC-521-1..AC-521-3, TC-521-1..TC-521-7).
func RunIsolatedBrowser(ctx context.Context, spec LaunchSpec, launcher ProcessLauncher) (*BrowserResult, error) {
	if err := ValidateLaunchSpec(spec); err != nil {
		return nil, err
	}
	spec.UsePipeCDP = true // Always use zero-TCP-port pipe transport in live controller (AC-521-1).

	// Create unique ephemeral profile directory and destroy unconditionally on exit (AC-521-3).
	baseTmp := filepath.Dir(spec.UserDataDir)
	if baseTmp == "" || baseTmp == "." || baseTmp == "/" {
		baseTmp = os.TempDir()
	}
	if _, err := os.Stat(baseTmp); err != nil {
		baseTmp = os.TempDir()
	}
	ephemeralDir, err := os.MkdirTemp(baseTmp, "dd-browser-profile-*")
	if err != nil {
		return nil, fmt.Errorf("create ephemeral browser profile: %w", err)
	}
	defer os.RemoveAll(ephemeralDir)
	spec.UserDataDir = ephemeralDir

	flags := ChromiumFlags(spec)
	if err := ValidateChromiumFlags(flags); err != nil {
		return nil, err
	}

	var binary string
	if launcher == nil {
		bin, err := FindChromiumBinary()
		if err != nil {
			return nil, err
		}
		binary = bin
		launcher = osProcessLauncher{}
	} else {
		binary = "mock-chromium"
	}

	timeout := time.Duration(spec.TimeoutSec) * time.Second
	if timeout <= 0 || timeout > 30*time.Second {
		timeout = 30 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	env := append(os.Environ(),
		"TZ="+spec.Timezone,
		"LANG="+spec.Locale,
		"HOME="+ephemeralDir,
		"XDG_CONFIG_HOME="+filepath.Join(ephemeralDir, "config"),
		"XDG_CACHE_HOME="+filepath.Join(ephemeralDir, "cache"),
		"TMPDIR="+ephemeralDir,
	)
	proc, err := launcher.Launch(runCtx, binary, flags, env)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = proc.Kill()
		_ = proc.Wait()
	}()

	client := newCDPClient(proc.ToBrowser(), proc.FromBrowser())

	// Browser-level hardening BEFORE opening target or navigating (F-521 MUST 3/6).
	_, _ = client.Call(runCtx, "", "Browser.setDownloadBehavior", map[string]any{
		"behavior":      "deny",
		"eventsEnabled": true,
	})
	_, _ = client.Call(runCtx, "", "Browser.resetPermissions", map[string]any{})

	targetRes, err := client.Call(runCtx, "", "Target.createTarget", map[string]any{
		"url": "about:blank",
	})
	if err != nil {
		return nil, fmt.Errorf("%w: create target: %v", ErrBrowserCrashed, err)
	}
	var created struct {
		TargetID string `json:"targetId"`
	}
	if err := json.Unmarshal(targetRes, &created); err != nil || created.TargetID == "" {
		return nil, fmt.Errorf("%w: invalid targetId", ErrBrowserCrashed)
	}

	attachRes, err := client.Call(runCtx, "", "Target.attachToTarget", map[string]any{
		"targetId": created.TargetID,
		"flatten":  true,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: attach target: %v", ErrBrowserCrashed, err)
	}
	var attached struct {
		SessionID string `json:"sessionId"`
	}
	if err := json.Unmarshal(attachRes, &attached); err != nil || attached.SessionID == "" {
		return nil, fmt.Errorf("%w: invalid sessionId", ErrBrowserCrashed)
	}
	sid := attached.SessionID

	if _, err := client.Call(runCtx, sid, "Page.enable", map[string]any{}); err != nil {
		return nil, fmt.Errorf("%w: Page.enable: %v", ErrBrowserCrashed, err)
	}
	_, _ = client.Call(runCtx, sid, "Page.setInterceptFileChooserDialog", map[string]any{"enabled": true})
	_, _ = client.Call(runCtx, sid, "Emulation.setTimezoneOverride", map[string]any{"timezoneId": spec.Timezone})
	_, _ = client.Call(runCtx, sid, "Emulation.setLocaleOverride", map[string]any{"locale": spec.Locale})
	if _, err := client.Call(runCtx, sid, "Network.enable", map[string]any{}); err != nil {
		return nil, fmt.Errorf("%w: Network.enable: %v", ErrBrowserCrashed, err)
	}
	if _, err := client.Call(runCtx, sid, "Fetch.enable", map[string]any{
		"patterns": []map[string]any{
			{"urlPattern": "*", "requestStage": "Request"},
		},
	}); err != nil {
		return nil, fmt.Errorf("%w: Fetch.enable: %v", ErrBrowserCrashed, err)
	}

	var (
		evMu           sync.Mutex
		behaviorEvents []BehaviorEvent
		statusCode     int
		respHeaders    = make(map[string]string)
		finalURL       = spec.TargetURL
		abortReason    string
		abortDetail    string
		tlsErrDetail   string
	)
	recordEvent := func(ev BehaviorEvent) {
		ev.Timestamp = time.Now().UTC()
		evMu.Lock()
		behaviorEvents = append(behaviorEvents, ev)
		evMu.Unlock()
	}

	loadDone := make(chan struct{}, 1)
	abortCh := make(chan struct{}, 1)
	signalAbort := func(reason, detail string) {
		evMu.Lock()
		if abortReason == "" {
			abortReason = reason
			abortDetail = detail
		}
		evMu.Unlock()
		select {
		case abortCh <- struct{}{}:
		default:
		}
	}

	// Event dispatcher goroutine: intercepts EVERY request before it leaves the browser (TC-521-6).
	dispDone := make(chan struct{})
	go func() {
		defer close(dispDone)
		for {
			select {
			case msg := <-client.events:
				switch msg.Method {
				case "Fetch.requestPaused":
					var p struct {
						RequestID    string `json:"requestId"`
						ResourceType string `json:"resourceType"`
						Request      struct {
							URL    string `json:"url"`
							Method string `json:"method"`
						} `json:"request"`
					}
					if json.Unmarshal(msg.Params, &p) != nil {
						continue
					}
					reqSession := msg.SessionID
					if reqSession == "" {
						reqSession = sid
					}
					isDoc := strings.EqualFold(p.ResourceType, "Document")
					var denyErr error
					if isDoc && isCrossRegistrableDomain(spec.TargetURL, p.Request.URL) {
						denyErr = errors.New("cross_domain_redirect")
						signalAbort("cross_domain_redirect", "redirected across registrable domain")
					} else {
						denyErr = InterceptRequest(spec, p.Request.Method, p.Request.URL, false)
					}
					if denyErr != nil {
						recordEvent(BehaviorEvent{
							Category:   "block",
							Target:     p.Request.URL,
							Verdict:    "block",
							Suspicious: true,
							Detail:     denyErr.Error(),
						})
						go func(rid, rsid string) {
							_, _ = client.Call(runCtx, rsid, "Fetch.failRequest", map[string]any{
								"requestId":   rid,
								"errorReason": "BlockedByClient",
							})
						}(p.RequestID, reqSession)
						if isDoc {
							signalAbort("site_blocked", denyErr.Error())
						}
					} else {
						recordEvent(BehaviorEvent{
							Category: "connect",
							Target:   p.Request.URL,
							Verdict:  "allow",
						})
						go func(rid, rsid string) {
							_, _ = client.Call(runCtx, rsid, "Fetch.continueRequest", map[string]any{
								"requestId": rid,
							})
						}(p.RequestID, reqSession)
					}

				case "Browser.downloadWillBegin":
					var p struct {
						URL string `json:"url"`
					}
					_ = json.Unmarshal(msg.Params, &p)
					recordEvent(BehaviorEvent{
						Category:   "download",
						Target:     p.URL,
						Verdict:    "block",
						Suspicious: true,
						Detail:     ErrDownloadForbidden.Error(),
					})
					signalAbort("download_attempt", ErrDownloadForbidden.Error())

				case "Page.fileChooserOpened":
					recordEvent(BehaviorEvent{
						Category:   "permission",
						Target:     spec.TargetURL,
						Verdict:    "block",
						Suspicious: true,
						Detail:     "file_picker_denied",
					})

				case "Network.responseReceived":
					var p struct {
						Type     string `json:"type"`
						Response struct {
							URL     string         `json:"url"`
							Status  int            `json:"status"`
							Headers map[string]any `json:"headers"`
						} `json:"response"`
					}
					if json.Unmarshal(msg.Params, &p) == nil && strings.EqualFold(p.Type, "Document") {
						evMu.Lock()
						statusCode = p.Response.Status
						if p.Response.URL != "" {
							finalURL = p.Response.URL
						}
						for k, v := range p.Response.Headers {
							respHeaders[k] = fmt.Sprint(v)
						}
						evMu.Unlock()
					}

				case "Network.loadingFailed":
					var p struct {
						Type      string `json:"type"`
						ErrorText string `json:"errorText"`
					}
					if json.Unmarshal(msg.Params, &p) == nil && strings.EqualFold(p.Type, "Document") {
						if strings.Contains(strings.ToUpper(p.ErrorText), "ERR_CERT") || strings.Contains(strings.ToLower(p.ErrorText), "cert") {
							evMu.Lock()
							tlsErrDetail = p.ErrorText
							evMu.Unlock()
							signalAbort("tls_cert_error", p.ErrorText)
						}
					}

				case "Page.loadEventFired":
					select {
					case loadDone <- struct{}{}:
					default:
					}
				}
			case <-client.closed:
				return
			case <-runCtx.Done():
				return
			}
		}
	}()

	// Navigate strictly to spec.TargetURL (NO retry with altered UA/IP/settings per F-521 MUST NOT 2).
	navRes, err := client.Call(runCtx, sid, "Page.navigate", map[string]any{
		"url": spec.TargetURL,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: Page.navigate: %v", ErrBrowserCrashed, err)
	}
	var navOut struct {
		ErrorText string `json:"errorText"`
	}
	_ = json.Unmarshal(navRes, &navOut)
	if navOut.ErrorText != "" {
		if strings.Contains(strings.ToUpper(navOut.ErrorText), "ERR_CERT") {
			return nil, fmt.Errorf("%w: %s", ErrBrowserTLSError, navOut.ErrorText)
		}
		evMu.Lock()
		ar, ad, fURL := abortReason, abortDetail, finalURL
		evs := append([]BehaviorEvent(nil), behaviorEvents...)
		evMu.Unlock()
		if ar != "" {
			return &BrowserResult{
				FinalURL:        fURL,
				UnopenedReason:  ar,
				BlockReason:     ad,
				WebDriverHonest: true,
				BehaviorEvents:  evs,
			}, nil
		}
		return nil, fmt.Errorf("browser navigation failed: %s", navOut.ErrorText)
	}

	// Wait for load event, abort, crash, or timeout.
	select {
	case <-loadDone:
	case <-abortCh:
		evMu.Lock()
		ar, ad, te, fURL := abortReason, abortDetail, tlsErrDetail, finalURL
		evs := append([]BehaviorEvent(nil), behaviorEvents...)
		evMu.Unlock()
		if te != "" {
			return nil, fmt.Errorf("%w: %s", ErrBrowserTLSError, te)
		}
		return &BrowserResult{
			FinalURL:        fURL,
			UnopenedReason:  ar,
			BlockReason:     ad,
			WebDriverHonest: true,
			BehaviorEvents:  evs,
		}, nil
	case <-client.closed:
		return nil, fmt.Errorf("%w: browser exited unexpectedly during navigation", ErrBrowserCrashed)
	case <-runCtx.Done():
		return nil, runCtx.Err()
	}

	// Extract rendered DOM, computed hidden spans, links, and honest navigator.webdriver check.
	evalRes, err := client.Call(runCtx, sid, "Runtime.evaluate", map[string]any{
		"expression":    domExtractJS,
		"returnByValue": true,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: Runtime.evaluate: %v", ErrBrowserCrashed, err)
	}
	var evalWrap struct {
		Result struct {
			Value string `json:"value"`
		} `json:"result"`
	}
	if err := json.Unmarshal(evalRes, &evalWrap); err != nil || evalWrap.Result.Value == "" {
		return nil, fmt.Errorf("%w: empty DOM extraction result", ErrBrowserCrashed)
	}
	var extracted struct {
		FinalURL     string   `json:"finalURL"`
		Title        string   `json:"title"`
		WebDriver    bool     `json:"webdriver"`
		RenderedHTML string   `json:"renderedHTML"`
		VisibleText  string   `json:"visibleText"`
		HiddenSpans  []string `json:"hiddenSpans"`
		Links        []string `json:"links"`
	}
	if err := json.Unmarshal([]byte(evalWrap.Result.Value), &extracted); err != nil {
		return nil, fmt.Errorf("%w: invalid DOM extraction JSON: %v", ErrBrowserCrashed, err)
	}
	// F-521 AC-521-2 / TC-521-3: navigator.webdriver MUST remain honestly true.
	if !extracted.WebDriver {
		return nil, fmt.Errorf("%w: navigator.webdriver was unexpectedly false", ErrWebDriverSpoofed)
	}

	// Graceful close before defer kill + profile cleanup.
	closeCtx, closeCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	_, _ = client.Call(closeCtx, "", "Browser.close", map[string]any{})
	closeCancel()
	_ = proc.Kill()
	<-dispDone

	evMu.Lock()
	sc := statusCode
	if sc == 0 {
		sc = 200
	}
	hdrs := make(map[string]string, len(respHeaders))
	for k, v := range respHeaders {
		hdrs[k] = v
	}
	fURL := finalURL
	if extracted.FinalURL != "" && strings.HasPrefix(strings.ToLower(extracted.FinalURL), "http") {
		fURL = extracted.FinalURL
	}
	evs := append([]BehaviorEvent(nil), behaviorEvents...)
	evMu.Unlock()

	if isCrossRegistrableDomain(spec.TargetURL, fURL) {
		return &BrowserResult{
			FinalURL:        fURL,
			UnopenedReason:  "cross_domain_redirect",
			BlockReason:     "final URL crossed registrable domain boundary",
			WebDriverHonest: extracted.WebDriver,
			BehaviorEvents:  evs,
		}, nil
	}

	return &BrowserResult{
		FinalURL:        fURL,
		StatusCode:      sc,
		Headers:         hdrs,
		Title:           extracted.Title,
		RenderedHTML:    extracted.RenderedHTML,
		VisibleText:     extracted.VisibleText,
		HiddenSpans:     extracted.HiddenSpans,
		Links:           extracted.Links,
		WebDriverHonest: extracted.WebDriver,
		BehaviorEvents:  evs,
	}, nil
}

func isCrossRegistrableDomain(origRaw, finalRaw string) bool {
	u1, err1 := url.Parse(strings.TrimSpace(origRaw))
	u2, err2 := url.Parse(strings.TrimSpace(finalRaw))
	if err1 != nil || err2 != nil {
		return false
	}
	h1 := registrableDomain(u1.Hostname())
	h2 := registrableDomain(u2.Hostname())
	if h1 == "" || h2 == "" {
		return false
	}
	return h1 != h2
}

func registrableDomain(host string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	parts := strings.Split(h, ".")
	if len(parts) <= 2 {
		return h
	}
	last2 := parts[len(parts)-2] + "." + parts[len(parts)-1]
	if last2 == "co.kr" || last2 == "or.kr" || last2 == "go.kr" || last2 == "co.uk" || last2 == "co.jp" || last2 == "com.au" {
		if len(parts) >= 3 {
			return parts[len(parts)-3] + "." + last2
		}
	}
	return last2
}
