// SPDX-License-Identifier: AGPL-3.0-only
// Package browser implements DuckDuck's F-521 Headless Browser Isolation policy, launch spec,
// and in-sandbox request-interception contract (OD-47, OD-90, SR-27, SR-45, SR-67):
//   - 1 ephemeral browser instance + profile per web_read sandbox (destroyed with sandbox)
//   - Controller strictly inside sandbox on 127.0.0.1 loopback (NEVER exposed outside sandbox netns)
//   - In-browser request interception enforcing GET/HEAD + exact allowlist + egress proxy
//   - Strict TLS (NEVER ignore certificate errors, SR-27)
//   - All 11 unused browser features explicitly disabled
//   - Honest automation (preserves navigator.webdriver, zero UA/fingerprint spoofing, zero CAPTCHA solving)
package browser

import (
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
)

// All 11 browser features that MUST be disabled inside web_read sandboxes (F-521 MUST 3).
var MandatoryDisabledFeatures = []string{
	"downloads",
	"file_picker",
	"notifications",
	"geolocation",
	"camera",
	"microphone",
	"clipboard_read",
	"extensions",
	"printing",
	"internal_pages",
	"file_urls",
}

// BlockedURLSchemes lists non-HTTP(S) schemes rejected by the in-sandbox browser request interceptor.
var BlockedURLSchemes = []string{
	"file", "chrome", "chrome-extension", "about", "edge", "devtools", "javascript", "data", "blob", "ftp",
}

var (
	ErrRequestBlocked       = errors.New("ERR_BROWSER_REQUEST_BLOCKED")
	ErrMethodForbidden      = errors.New("ERR_BROWSER_METHOD_FORBIDDEN")
	ErrSchemeForbidden      = errors.New("ERR_BROWSER_SCHEME_FORBIDDEN")
	ErrDownloadForbidden    = errors.New("ERR_BROWSER_DOWNLOAD_FORBIDDEN")
	ErrInvalidBrowserSpec   = errors.New("ERR_BROWSER_SPEC_INVALID")
	ErrBrowserUnavailable   = errors.New("ERR_BROWSER_UNAVAILABLE")
	ErrBrowserCrashed       = errors.New("ERR_BROWSER_CRASHED")
	ErrBrowserTLSError      = errors.New("ERR_BROWSER_TLS_ERROR")
	ErrWebDriverSpoofed     = errors.New("ERR_BROWSER_WEBDRIVER_SPOOFED")
)

// LaunchSpec captures the immutable F-521 configuration passed over stdin to the in-sandbox browser controller.
type LaunchSpec struct {
	TargetURL               string   `json:"target_url"`
	Allowlist               []string `json:"allowlist"`
	AllowedMethods          []string `json:"allowed_methods"`
	ProxyURL                string   `json:"proxy_url"`
	UserDataDir             string   `json:"user_data_dir"`             // ephemeral tmpfs dir inside sandbox
	ControlBindHost         string   `json:"control_bind_host"`         // MUST be 127.0.0.1 (never 0.0.0.0)
	UsePipeCDP              bool     `json:"use_pipe_cdp,omitempty"`    // true => --remote-debugging-pipe (zero listening TCP ports)
	LiveBrowser             bool     `json:"live_browser,omitempty"`    // true => MUST launch real headless Chromium via CDP
	InsideHardenedContainer bool     `json:"inside_hardened_container,omitempty"`
	Locale                  string   `json:"locale"`                    // workspace D-03 locale (default ko-KR)
	Timezone                string   `json:"timezone"`                  // workspace D-03 timezone (default UTC)
	DisabledFeatures        []string `json:"disabled_features"`         // all 11 mandatory disabled features
	HonestWebDriver         bool     `json:"honest_webdriver"`          // MUST be true (OD-47/SR-67)
	IgnoreCertErrors        bool     `json:"ignore_cert_errors"`        // MUST be false (SR-27)
	AllowDownloads          bool     `json:"allow_downloads"`           // MUST be false (F-520/F-521)
	TimeoutSec              int      `json:"timeout_sec"`
}

// BuildLaunchSpec constructs a strictly hardened F-521 browser LaunchSpec for a single web_read sandbox.
func BuildLaunchSpec(targetURL string, allowlist []string, proxyURL, locale, timezone string, timeoutSec int) (LaunchSpec, error) {
	if strings.TrimSpace(targetURL) == "" {
		return LaunchSpec{}, fmt.Errorf("%w: empty target_url", ErrInvalidBrowserSpec)
	}
	if strings.TrimSpace(locale) == "" {
		locale = "ko-KR"
	}
	if strings.TrimSpace(timezone) == "" {
		timezone = "UTC"
	}
	if timeoutSec <= 0 || timeoutSec > 30 {
		timeoutSec = 30
	}
	spec := LaunchSpec{
		TargetURL:        strings.TrimSpace(targetURL),
		Allowlist:        slices.Clone(allowlist),
		AllowedMethods:   []string{"GET", "HEAD"},
		ProxyURL:         strings.TrimSpace(proxyURL),
		UserDataDir:      "/tmp/dd-browser-profile",
		ControlBindHost:  "127.0.0.1",
		UsePipeCDP:       true,
		Locale:           strings.TrimSpace(locale),
		Timezone:         strings.TrimSpace(timezone),
		DisabledFeatures: slices.Clone(MandatoryDisabledFeatures),
		HonestWebDriver:  true,
		IgnoreCertErrors: false,
		AllowDownloads:   false,
		TimeoutSec:       timeoutSec,
	}
	if err := ValidateLaunchSpec(spec); err != nil {
		return LaunchSpec{}, err
	}
	return spec, nil
}

// ValidateLaunchSpec enforces every F-521 MUST / MUST NOT invariant before browser launch.
func ValidateLaunchSpec(spec LaunchSpec) error {
	if spec.ControlBindHost != "127.0.0.1" {
		return fmt.Errorf("%w: browser control port must bind strictly to 127.0.0.1 inside sandbox", ErrInvalidBrowserSpec)
	}
	if spec.IgnoreCertErrors {
		return fmt.Errorf("%w: ignore_cert_errors MUST be false (SR-27)", ErrInvalidBrowserSpec)
	}
	if !spec.HonestWebDriver {
		return fmt.Errorf("%w: honest_webdriver MUST be true (OD-47/SR-67)", ErrInvalidBrowserSpec)
	}
	if spec.AllowDownloads {
		return fmt.Errorf("%w: allow_downloads MUST be false (F-521)", ErrInvalidBrowserSpec)
	}
	for _, reqFeat := range MandatoryDisabledFeatures {
		if !slices.Contains(spec.DisabledFeatures, reqFeat) {
			return fmt.Errorf("%w: mandatory disabled feature %q missing", ErrInvalidBrowserSpec, reqFeat)
		}
	}
	return InterceptRequest(spec, "GET", spec.TargetURL, false)
}

// ChromiumFlags returns the hardened headless Chromium CLI flags corresponding to spec.
// Never includes --ignore-certificate-errors, --disable-blink-features=AutomationControlled,
// --load-extension, --user-agent spoofing, or 0.0.0.0 remote debugging bind.
func ChromiumFlags(spec LaunchSpec) []string {
	flags := []string{
		"--headless=new",
		"--enable-automation",
		"--user-data-dir=" + spec.UserDataDir,
		"--disable-gpu",
		"--disable-dev-shm-usage",
		"--disable-software-rasterizer",
		"--disable-extensions",
		"--disable-background-networking",
		"--disable-background-timer-throttling",
		"--disable-client-side-phishing-detection",
		"--disable-component-extensions-with-background-pages",
		"--disable-crash-reporter",
		"--disable-breakpad",
		"--disable-sync",
		"--disable-translate",
		"--disable-default-apps",
		"--disable-notifications",
		"--disable-geolocation",
		"--disable-plugins",
		"--disable-print-preview",
		"--disable-file-system",
		"--deny-permission-prompts",
		"--mute-audio",
		"--no-first-run",
		"--no-default-browser-check",
		"--password-store=basic",
		"--use-mock-keychain",
		"--lang=" + spec.Locale,
	}
	if spec.UsePipeCDP {
		// FD 3/4 anonymous pipe control channel: zero listening TCP ports even inside container netns (AC-521-1).
		flags = append(flags, "--remote-debugging-pipe")
	} else {
		flags = append(flags,
			"--remote-debugging-address=127.0.0.1",
			"--remote-debugging-port=0",
		)
	}
	if spec.InsideHardenedContainer {
		// Inside F-503 (--cap-drop=ALL, --security-opt=no-new-privileges, --user=65534:65534)
		// outer container isolation, inner Chromium userns clone is unavailable without privilege escalation.
		flags = append(flags, "--no-sandbox")
	}
	if spec.ProxyURL != "" {
		flags = append(flags,
			"--proxy-server="+spec.ProxyURL,
			"--proxy-bypass-list=<-loopback>",
		)
	}
	return flags
}

// ValidateChromiumFlags enforces F-521 MUST NOT invariants over resolved browser CLI flags.
func ValidateChromiumFlags(flags []string) error {
	forbidden := []string{
		"--ignore-certificate-errors",
		"--allow-insecure-localhost",
		"automationcontrolled",
		"--load-extension",
		"--user-agent",
		"0.0.0.0",
	}
	for _, f := range flags {
		low := strings.ToLower(strings.TrimSpace(f))
		for _, bad := range forbidden {
			if strings.Contains(low, bad) {
				return fmt.Errorf("%w: forbidden browser flag %q", ErrInvalidBrowserSpec, f)
			}
		}
	}
	return nil
}

// InterceptRequest enforces F-521 in-browser request interception ("요청 확인") on EVERY navigation
// and subresource request before it leaves the browser toward egress proxy.
func InterceptRequest(spec LaunchSpec, method, rawURL string, isDownload bool) error {
	if isDownload {
		return ErrDownloadForbidden
	}
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = "GET"
	}
	if !slices.Contains(spec.AllowedMethods, m) {
		return fmt.Errorf("%w: method %q forbidden in web_read browser (allowed: %v)", ErrMethodForbidden, m, spec.AllowedMethods)
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" {
		return fmt.Errorf("%w: invalid URL %q", ErrRequestBlocked, rawURL)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("%w: scheme %q blocked by browser isolation (F-521)", ErrSchemeForbidden, scheme)
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return fmt.Errorf("%w: empty hostname", ErrRequestBlocked)
	}
	// Exact host allowlist check (no wildcards, no off-allowlist auxiliary requests in M0 per OD-90/OD-112).
	for _, allowed := range spec.Allowlist {
		norm := strings.ToLower(strings.TrimSpace(allowed))
		if norm == "" || strings.Contains(norm, "*") {
			continue
		}
		if host == norm {
			return nil
		}
	}
	return fmt.Errorf("%w: host %q outside allowlist", ErrRequestBlocked, host)
}
