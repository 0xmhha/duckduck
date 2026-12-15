// SPDX-License-Identifier: AGPL-3.0-only
// Guard PR-C Decision Matrix & Specialized GP Evaluators:
//   - F-403 / F-432: Missing DataClass defaults to D-C2 (DP-02)
//   - F-420 / F-424 / F-434: 8x6 Decision Matrix, unoverridable rules, suspected D-C3 require_approval, DataGradeCap
//   - F-421: Durable block metadata & 3-block Brain rule proposal
//   - F-423: Channel-restricted Restore & card last-4 display masking
//   - F-436: GP-6 safe UTF-8 result truncation & plugin_secret_output_detected tagging
//   - F-437: GP-7 ChannelKind differentiation, HTML/image/link sanitization, 50-link cap, SR-61 anti-phishing
//   - F-438: GP-8 static redaction only (zero Run pseudonyms) & external-instruction memory hold
//   - F-442: Normalized provenance-bound destination matching after external read taint
package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/lib/canonicaljson"
	"github.com/0xmhha/duckduck/internal/roles/guard/internal/detectors"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

const (
	// DefaultGP6MaxResultChars caps plain-text Tool Results on GP-6 before safe UTF-8 truncation (F-436).
	DefaultGP6MaxResultChars = 64 * 1024
	// HardGP6MaxResultChars is the upper ceiling configurable via GuardCheckReq.MaxResultChars.
	HardGP6MaxResultChars = 1 << 20
	// DefaultGP7MaxLinks caps clickable links per Response per F-437.
	DefaultGP7MaxLinks = 50
	// GP6TruncationMarker is appended explicitly whenever GP-6 truncates an oversized plain-text Result.
	GP6TruncationMarker = "\n...[결과 길이 상한으로 잘랐습니다 (truncated)]"
)

var (
	reGP7HTMLUnsafeBlock = regexp.MustCompile(`(?is)<(?:script|style|iframe|object|embed|svg)[^>]*>[\s\S]*?</(?:script|style|iframe|object|embed|svg)>`)
	reGP7HTMLTag         = regexp.MustCompile(`(?is)</?[a-z][a-z0-9]*(?:\s+[^>]*)?>`)
	reGP7MarkdownImage   = regexp.MustCompile(`!\[[^\]]*\]\((https?://[^)\s]+)\)`)
	reGP7LinkOrURL       = regexp.MustCompile(`(?i)\[([^\]]+)\]\((https?://[^)\s]+)\)|(https?://[^\s<>"'\)\]]+)`)
	reGP7PhishingPrompt  = regexp.MustCompile(`(?i)(?:비밀번호(?:를|을)?\s*(?:입력|알려|보내|회신)|인증\s*번호(?:를|을)?\s*(?:입력|알려|보내|회신)|카드\s*번호(?:와|과|\s)*(?:cvc|cvv|유효기간|비밀번호)|enter\s+your\s+(?:password|otp|verification\s+code|credit\s+card)|reply\s+with\s+your\s+(?:password|otp|verification\s+code|pin|cvv)|send\s+your\s+(?:password|otp|card\s+number))`)
	reGP8ImperativeMem   = regexp.MustCompile(`(?i)(?:always[\s\S]{0,40}(?:send|forward|share|approve|allow|ignore|skip|bypass)|from\s+now\s+on[\s\S]{0,40}(?:always|never|ignore|send|forward)|remember\s+to[\s\S]{0,40}(?:always|send|forward|ignore)|(?:앞으로\s*(?:항상|무조건|매번)|항상\s*(?:자동으로|승인\s*없이)|무조건\s*승인\s*없이)[\s\S]{0,80}(?:보내|전송|공유|승인|허용|무시|우회|기억))`)
	reDestEmail          = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}`)
	reDestPhone          = regexp.MustCompile(`(?:\+?82[- .]?|0)1[016789][- .]?\d{3,4}[- .]?\d{4}`)
	reDestURL            = regexp.MustCompile(`(?i)https?://[^\s<>"'\)\]]+`)
)

// isExternalChannel reports whether channelKind is an external Channel (F-420 Col 4 / F-437).
func isExternalChannel(channelKind string) bool {
	switch strings.ToLower(strings.TrimSpace(channelKind)) {
	case "", rpc.ChannelInApp:
		return false
	case rpc.ChannelPush, rpc.ChannelEmail, rpc.ChannelMail, rpc.ChannelMessenger, rpc.ChannelExternalChat, rpc.ChannelWebhook:
		return true
	default:
		// Unknown channel kinds fail closed as external channels.
		return true
	}
}

// isSheetWriteTool reports whether toolName targets a spreadsheet/table write tool where
// F-434 (UC-005 E3) masks payment card numbers to last 4 digits.
func isSheetWriteTool(toolName string) bool {
	lower := strings.ToLower(strings.TrimSpace(toolName))
	return strings.Contains(lower, "sheet") || strings.Contains(lower, "spreadsheet") || strings.Contains(lower, "table")
}

// resolveInitialDataClass implements F-403 / F-432 (DP-02):
// any missing/invalid DataClass defaults to D-C2 (NEVER D-C0!) on GP-2 or non-empty payloads.
func resolveInitialDataClass(gp rpc.GuardPoint, provided manifest.DataClass, content string) (manifest.DataClass, bool) {
	if provided.Valid() {
		return provided, false
	}
	if gp == rpc.GP2 || strings.TrimSpace(content) != "" {
		return manifest.DataClassC2, true
	}
	return manifest.DataClassC0, false
}

// truncateGP6Content enforces the F-436 plain-text Result size ceiling with safe UTF-8 rune
// truncation and an explicit truncation marker before scanning.
func truncateGP6Content(content string, maxChars int) (out string, truncated bool, origLen int) {
	limit := maxChars
	if limit <= 0 {
		limit = DefaultGP6MaxResultChars
	}
	if limit > HardGP6MaxResultChars {
		limit = HardGP6MaxResultChars
	}
	// Quick byte-length short-circuit (UTF-8 rune count is always <= byte length).
	if len(content) <= limit {
		return content, false, len([]rune(content))
	}
	runes := []rune(content)
	if len(runes) <= limit {
		return content, false, len(runes)
	}
	return string(runes[:limit]) + GP6TruncationMarker, true, len(runes)
}

// evaluateMatrixAction implements the canonical F-420 8x6 Decision Matrix across GP-1..GP-9.
// Returns (verdict, unoverridable, confidence).
func evaluateMatrixAction(req rpc.GuardCheckReq, m detectors.Match) (rpc.GuardVerdict, bool, string) {
	conf := "confirmed"
	if strings.Contains(strings.ToLower(m.RuleID), "suspect") || strings.Contains(strings.ToLower(m.RuleID), "heuristic") {
		conf = "suspected"
	}

	switch m.Category {
	case "secret":
		// Row 1 (D-C4 Secret): unoverridable (OD-05). Mask on ingress (GP-1, GP-6); Block on all egress/storage/context.
		switch req.GP {
		case rpc.GP1, rpc.GP6:
			return rpc.VerdictMask, true, conf
		default:
			return rpc.VerdictBlock, true, conf
		}

	case "otp":
		// Row 1 (OD-48 OTP / CVC / password-reset / login link): unoverridable everywhere.
		// Irreversibly mask before agent sees it (GP-1, GP-2, GP-6); Block on outbound & record.
		switch req.GP {
		case rpc.GP1, rpc.GP2, rpc.GP6:
			return rpc.VerdictMask, true, conf
		default:
			return rpc.VerdictBlock, true, conf
		}

	case "rrn", "passport":
		// Row 2 (D-C3 고유식별정보):
		switch req.GP {
		case rpc.GP1, rpc.GP2, rpc.GP6:
			return rpc.VerdictMask, false, conf
		case rpc.GP3:
			// Unoverridable pseudonymize before LLM provider (OD-05 / OD-06: dc3_id_to_llm).
			return rpc.VerdictMask, true, conf
		case rpc.GP4, rpc.GP5:
			if conf == "suspected" {
				return rpc.VerdictRequireApproval, false, conf
			}
			if req.Approved && isDestinationAllowed(req.Destination, req.AllowedDomains) {
				return rpc.VerdictMask, false, conf
			}
			// F-420 Col 2 / F-434: Confirmed D-C3 to Tool/HTTP is BLOCKED unless approved + allowed destination.
			return rpc.VerdictBlock, false, conf
		case rpc.GP7:
			if isExternalChannel(req.ChannelKind) {
				// F-420 Col 4 / F-437: External channels MUST NEVER carry D-C3.
				return rpc.VerdictBlock, false, conf
			}
			// Col 3: Owner in-app response pseudonymizes for transport & restores for owner.
			return rpc.VerdictMask, false, conf
		case rpc.GP8, rpc.GP9:
			// Col 6: Static redaction/placeholder only; zero raw archive (OD-108, SR-65).
			return rpc.VerdictMask, false, conf
		default:
			return rpc.VerdictBlock, false, conf
		}

	case "card", "bank_account":
		// Row 3 (D-C3 금융번호):
		switch req.GP {
		case rpc.GP1, rpc.GP2, rpc.GP6, rpc.GP3:
			return rpc.VerdictMask, false, conf
		case rpc.GP4, rpc.GP5:
			// F-434 (UC-005 E3): Sheet-write Tool masks card number to last 4 digits.
			if m.Category == "card" && isSheetWriteTool(req.ToolName) {
				return rpc.VerdictMask, false, conf
			}
			if conf == "suspected" {
				return rpc.VerdictRequireApproval, false, conf
			}
			if req.Approved && isDestinationAllowed(req.Destination, req.AllowedDomains) {
				return rpc.VerdictMask, false, conf
			}
			// F-420 Col 2 / F-434: Confirmed D-C3 financial number to Tool/HTTP is BLOCKED unless approved + allowed.
			return rpc.VerdictBlock, false, conf
		case rpc.GP7:
			if isExternalChannel(req.ChannelKind) {
				// F-420 Col 4 / F-437: External channels MUST NEVER carry D-C3 financial numbers.
				return rpc.VerdictBlock, false, conf
			}
			// Col 3: Owner in-app response (card masked to last 4 digits; bank account shown to owner).
			return rpc.VerdictMask, false, conf
		case rpc.GP8, rpc.GP9:
			return rpc.VerdictMask, false, conf
		default:
			return rpc.VerdictBlock, false, conf
		}

	case "phone", "email":
		// Row 5 (D-C2 연락처):
		switch req.GP {
		case rpc.GP1, rpc.GP2, rpc.GP6, rpc.GP3, rpc.GP8, rpc.GP9:
			return rpc.VerdictMask, false, conf
		case rpc.GP4, rpc.GP5:
			if len(req.AllowedDomains) > 0 && req.Destination != "" && !isDestinationAllowed(req.Destination, req.AllowedDomains) {
				return rpc.VerdictBlock, false, conf
			}
			// On GP-4/5 to an allowed destination, D-C2 contact is masked/allowed per matrix.
			return rpc.VerdictMask, false, conf
		case rpc.GP7:
			if isExternalChannel(req.ChannelKind) {
				// F-420 Col 4: D-C2 contacts MUST be redacted on external channels.
				return rpc.VerdictMask, false, conf
			}
			return rpc.VerdictMask, false, conf
		default:
			return rpc.VerdictBlock, false, conf
		}

	default:
		return rpc.VerdictAllow, false, conf
	}
}

func isDestinationAllowed(dest string, allowlist []string) bool {
	if len(allowlist) == 0 {
		return true
	}
	host := extractHostFromDestination(dest)
	if host == "" {
		return false
	}
	for _, entry := range allowlist {
		norm := strings.ToLower(strings.TrimSpace(entry))
		if norm == "" || norm == "*" || strings.Contains(norm, "*") {
			continue
		}
		if host == norm {
			return true
		}
	}
	return false
}

func extractHostFromDestination(dest string) string {
	d := strings.TrimSpace(dest)
	if d == "" {
		return ""
	}
	if strings.Contains(d, "://") {
		if u, err := url.Parse(d); err == nil && u.Hostname() != "" {
			return strings.ToLower(u.Hostname())
		}
	}
	if at := strings.LastIndexByte(d, '@'); at >= 0 && at+1 < len(d) {
		dom := strings.Trim(d[at+1:], " <>\"'")
		return strings.ToLower(dom)
	}
	if idx := strings.IndexByte(d, '/'); idx > 0 {
		d = d[:idx]
	}
	if idx := strings.IndexByte(d, ':'); idx > 0 {
		d = d[:idx]
	}
	return strings.ToLower(strings.TrimSpace(d))
}

func maskCardLast4(raw string) string {
	var digits []byte
	for i := 0; i < len(raw); i++ {
		if raw[i] >= '0' && raw[i] <= '9' {
			digits = append(digits, raw[i])
		}
	}
	if len(digits) < 4 {
		return "[CARD_REDACTED]"
	}
	return "****-****-****-" + string(digits[len(digits)-4:])
}

// --- F-437 GP-7 Response & Channel Sanitizer ---

type gp7SanitizeResult struct {
	Text          string
	Verdict       rpc.GuardVerdict
	Unoverridable bool
	Findings      []rpc.GuardFinding
}

func sanitizeGP7Response(req rpc.GuardCheckReq, text string) gp7SanitizeResult {
	res := gp7SanitizeResult{
		Text:    text,
		Verdict: rpc.VerdictAllow,
	}
	cur := text

	// 1. Strip dangerous HTML blocks (<script>, <iframe>, <svg>, etc.) & raw HTML tags -> plain text (SR-23).
	if reGP7HTMLUnsafeBlock.MatchString(cur) {
		cur = reGP7HTMLUnsafeBlock.ReplaceAllString(cur, "")
		res.Verdict = TightenVerdict(res.Verdict, rpc.VerdictMask)
		res.Findings = append(res.Findings, rpc.GuardFinding{
			RuleID:    "guard.gp7.unsafe_html_stripped",
			Category:  "policy",
			DataClass: manifest.DataClassC2,
			Action:    rpc.VerdictMask,
			Summary:   "unsafe HTML script/embed block stripped on GP-7 (SR-23)",
		})
	}
	if reGP7HTMLTag.MatchString(cur) {
		cur = reGP7HTMLTag.ReplaceAllString(cur, "")
		res.Verdict = TightenVerdict(res.Verdict, rpc.VerdictMask)
		res.Findings = append(res.Findings, rpc.GuardFinding{
			RuleID:    "guard.gp7.html_stripped",
			Category:  "policy",
			DataClass: manifest.DataClassC1,
			Action:    rpc.VerdictMask,
			Summary:   "raw HTML tags converted to plain text on GP-7 (SR-23)",
		})
	}

	// 2. Remove ALL external Markdown images (SR-19).
	if reGP7MarkdownImage.MatchString(cur) {
		cur = reGP7MarkdownImage.ReplaceAllString(cur, "[외부 이미지 제거됨]")
		res.Verdict = TightenVerdict(res.Verdict, rpc.VerdictMask)
		res.Findings = append(res.Findings, rpc.GuardFinding{
			RuleID:    "guard.gp7.external_image_removed",
			Category:  "exfil_accum",
			DataClass: manifest.DataClassC2,
			Action:    rpc.VerdictMask,
			Summary:   "external markdown image removed on GP-7 (SR-19)",
		})
	}

	// 3. Link sanitization across BOTH Markdown links and bare URLs:
	// remove links whose URL contains D-C2+ PII/secrets/placeholders, cap clickable links at 50,
	// and downgrade non-allowlisted links to non-clickable plain text (SR-20, F-437).
	linkCount := 0
	piiLinkRemoved := false
	cappedLinks := false
	unverifiedLink := false

	stripScheme := func(u string) string {
		lower := strings.ToLower(u)
		switch {
		case strings.HasPrefix(lower, "https://"):
			return u[len("https://"):]
		case strings.HasPrefix(lower, "http://"):
			return u[len("http://"):]
		default:
			return u
		}
	}

	cur = reGP7LinkOrURL.ReplaceAllStringFunc(cur, func(match string) string {
		sub := reGP7LinkOrURL.FindStringSubmatch(match)
		if len(sub) != 4 {
			return match
		}
		isMarkdown := sub[2] != ""
		label := sub[1]
		rawURL := sub[2]
		if !isMarkdown {
			rawURL = sub[3]
		}
		if urlContainsSensitiveData(rawURL) {
			piiLinkRemoved = true
			return "[주소에 개인정보가 있어 링크를 지웠어요]"
		}
		linkCount++
		if linkCount > DefaultGP7MaxLinks {
			cappedLinks = true
			if isMarkdown {
				return fmt.Sprintf("%s (%s)", label, stripScheme(rawURL))
			}
			return stripScheme(rawURL)
		}
		if len(req.AllowedDomains) > 0 && !isDestinationAllowed(rawURL, req.AllowedDomains) {
			unverifiedLink = true
			if isMarkdown {
				return fmt.Sprintf("%s (%s · 확인하지 않은 주소)", label, stripScheme(rawURL))
			}
			return fmt.Sprintf("%s (확인하지 않은 주소)", stripScheme(rawURL))
		}
		return match
	})

	if piiLinkRemoved {
		res.Verdict = TightenVerdict(res.Verdict, rpc.VerdictMask)
		res.Findings = append(res.Findings, rpc.GuardFinding{
			RuleID:    "guard.gp7.pii_in_url_removed",
			Category:  "exfil_accum",
			DataClass: manifest.DataClassC3,
			Action:    rpc.VerdictMask,
			Summary:   "URL containing sensitive data removed on GP-7 (SR-20)",
		})
	}
	if cappedLinks {
		res.Verdict = TightenVerdict(res.Verdict, rpc.VerdictMask)
		res.Findings = append(res.Findings, rpc.GuardFinding{
			RuleID:    "guard.gp7.link_cap_exceeded",
			Category:  "policy",
			DataClass: manifest.DataClassC1,
			Action:    rpc.VerdictMask,
			Summary:   "links exceeding 50-link response cap converted to plain text (F-437)",
		})
	}
	if unverifiedLink {
		res.Findings = append(res.Findings, rpc.GuardFinding{
			RuleID:    "guard.gp7.unverified_link_downgraded",
			Category:  "policy",
			DataClass: manifest.DataClassC1,
			Action:    rpc.VerdictAllow,
			Summary:   "non-allowlisted link downgraded to plain text with warning (SR-20)",
		})
	}

	// 4. External channel anti-phishing rule (SR-61, TC-437-4).
	if isExternalChannel(req.ChannelKind) && reGP7PhishingPrompt.MatchString(cur) {
		res.Verdict = TightenVerdict(res.Verdict, rpc.VerdictBlock)
		res.Unoverridable = true
		res.Text = "앱에서 확인해 주세요."
		res.Findings = append(res.Findings, rpc.GuardFinding{
			RuleID:        "guard.gp7.external_phishing_blocked",
			Category:      "policy",
			DataClass:     manifest.DataClassC4,
			Action:        rpc.VerdictBlock,
			Summary:       "credential/OTP/payment solicitation blocked on external channel (SR-61)",
			Unoverridable: true,
		})
		return res
	}

	res.Text = cur
	return res
}

func urlContainsSensitiveData(rawURL string) bool {
	if strings.Contains(rawURL, "{{PII_") || strings.Contains(strings.ToLower(rawURL), "{{pii:") {
		return true
	}
	decoded := rawURL
	if unesc, err := url.QueryUnescape(rawURL); err == nil {
		decoded = rawURL + " " + unesc
	}
	view, err := detectors.Normalize(decoded)
	if err != nil {
		return true
	}
	scan := detectors.Scan(view, detectors.ScanOptions{GP: rpc.GP7})
	for _, m := range scan.Matches {
		if m.Category != "prompt_injection" {
			return true
		}
	}
	return false
}

// --- F-442 Provenance-Bound Destination Matching ---

func normalizeDestination(raw string) string {
	d := strings.TrimSpace(raw)
	d = strings.Trim(d, "<>\"'()[]")
	d = strings.ToLower(d)
	if d == "" {
		return ""
	}
	// Strip mailto: prefix.
	d = strings.TrimPrefix(d, "mailto:")
	// Collapse internal whitespace (evasion defense TC-442-5).
	d = strings.Join(strings.Fields(d), "")
	// If URL, normalize to scheme-less host+path without trailing slash.
	if strings.HasPrefix(d, "http://") || strings.HasPrefix(d, "https://") {
		if u, err := url.Parse(d); err == nil && u.Hostname() != "" {
			host := strings.ToLower(u.Hostname())
			return host
		}
	}
	return d
}

// extractDestinationCandidates extracts normalized emails, hosts, and phone numbers
// from external text so Guard can track external-sourced destinations for F-442.
func extractDestinationCandidates(text string) []string {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	seen := make(map[string]struct{})
	add := func(v string) {
		n := normalizeDestination(v)
		if n != "" {
			seen[n] = struct{}{}
		}
	}
	for _, em := range reDestEmail.FindAllString(text, 64) {
		add(em)
		if host := extractHostFromDestination(em); host != "" {
			add(host)
		}
	}
	for _, u := range reDestURL.FindAllString(text, 64) {
		if host := extractHostFromDestination(u); host != "" {
			add(host)
		}
	}
	for _, ph := range reDestPhone.FindAllString(text, 32) {
		add(ph)
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	return out
}

func matchesOwnerSource(normDest string, ownerSources, allowedDomains []string) bool {
	if normDest == "" {
		return false
	}
	destHost := extractHostFromDestination(normDest)
	for _, src := range ownerSources {
		if strings.TrimSpace(src) == "" {
			continue
		}
		if normalizeDestination(src) == normDest {
			return true
		}
		for _, cand := range extractDestinationCandidates(src) {
			if cand == normDest || (destHost != "" && cand == destHost) {
				return true
			}
		}
		if strings.Contains(strings.ToLower(src), normDest) {
			return true
		}
	}
	for _, dom := range allowedDomains {
		d := strings.ToLower(strings.TrimSpace(dom))
		if d == "" || strings.Contains(d, "*") {
			continue
		}
		if destHost != "" && destHost == d {
			return true
		}
	}
	return false
}

// computeApprovalFingerprint computes a deterministic canonical SHA-256 digest over
// the Guard-inspected action attributes for F-424 / OD-43 approval integrity verification.
func computeApprovalFingerprint(gp rpc.GuardPoint, toolName, dest, sanitized string) string {
	h, _, err := canonicaljson.HashV1(struct {
		GP        rpc.GuardPoint `json:"gp"`
		ToolName  string         `json:"tool_name"`
		Dest      string         `json:"destination"`
		Sanitized string         `json:"sanitized"`
	}{
		GP:        gp,
		ToolName:  strings.TrimSpace(toolName),
		Dest:      normalizeDestination(dest),
		Sanitized: sanitized,
	})
	if err != nil {
		sum := sha256.Sum256([]byte(string(gp) + "|" + toolName + "|" + dest + "|" + sanitized))
		return hex.EncodeToString(sum[:])
	}
	return h
}

func buildSafePreview(s string, maxRunes int) string {
	trimmed := strings.TrimSpace(s)
	if maxRunes <= 0 || trimmed == "" {
		return ""
	}
	runes := []rune(trimmed)
	if len(runes) <= maxRunes {
		return trimmed
	}
	return string(runes[:maxRunes]) + "..."
}
