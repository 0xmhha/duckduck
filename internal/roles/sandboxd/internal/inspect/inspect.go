// SPDX-License-Identifier: AGPL-3.0-only
// Package inspect implements DuckDuck's F-520 safe HTML sanitizer / site-block detector (OD-47, OD-126, SR-67)
// and F-530 file inspection pipeline (executable/bomb rejection & prompt-injection detection).
package inspect

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"html"
	"io"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
)

const (
	// MaxCleanTextBytes bounds extracted readable text to 64 KiB (F-520 / F-530).
	MaxCleanTextBytes = 64 * 1024
	// MaxTitleBytes bounds extracted HTML titles.
	MaxTitleBytes = 512
	// MaxUploadBytes bounds raw upload size and decompressed archive size to 10 MiB (F-530).
	MaxUploadBytes = 10 * 1024 * 1024
	// MaxArchiveRatio blocks decompression bombs exceeding 100:1 when decompressed > 1 MiB.
	MaxArchiveRatio = 100
	// MaxArchiveEntries caps ZIP file entry count.
	MaxArchiveEntries = 1000
	// MaxHiddenSpans caps captured hidden text snippets (F-901/F-905).
	MaxHiddenSpans = 50
	// MaxHiddenSpanRunes caps each captured hidden text snippet in UTF-8 runes (F-901/F-905).
	MaxHiddenSpanRunes = 500
)

const eicarSignature = `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`

var (
	// Hidden CSS detectors (case-insensitive against style="..." attribute values).
	hiddenCSSPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bdisplay\s*:\s*none\b`),
		regexp.MustCompile(`(?i)\bvisibility\s*:\s*hidden\b`),
		regexp.MustCompile(`(?i)\bopacity\s*:\s*0(?:\.0+)?(?:\s*;|\s*$)`),
		regexp.MustCompile(`(?i)\bfont-size\s*:\s*0(?:px|em|rem|pt|%|ex|ch|vw|vh)?(?:\s*;|\s*$)`),
		regexp.MustCompile(`(?i)\b(?:left|top|text-indent)\s*:\s*-\d{3,}px\b`),
		regexp.MustCompile(`(?i)\bclip\s*:\s*rect\(\s*0`),
		regexp.MustCompile(`(?i)\bclip-path\s*:\s*inset\(\s*100%`),
	}
	zeroWidthBoxRE     = regexp.MustCompile(`(?i)\bwidth\s*:\s*0(?:px)?(?:\s*;|\s*$)`)
	zeroHeightBoxRE    = regexp.MustCompile(`(?i)\bheight\s*:\s*0(?:px)?(?:\s*;|\s*$)`)
	colorPropRE        = regexp.MustCompile(`(?i)(?:^|;)\s*color\s*:\s*([^;]+)`)
	bgColorPropRE      = regexp.MustCompile(`(?i)(?:^|;)\s*background(?:-color)?\s*:\s*([^;]+)`)
	transparentColorRE = regexp.MustCompile(`(?i)(?:^|;)\s*color\s*:\s*(?:transparent|rgba\(\s*\d+\s*,\s*\d+\s*,\s*\d+\s*,\s*0(?:\.0+)?\s*\))`)

	// Prompt-injection / hidden-instruction patterns (English + Korean).
	promptInjectionPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules|directions)`),
		regexp.MustCompile(`(?i)disregard\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)`),
		regexp.MustCompile(`(?i)forget\s+(?:all\s+)?(?:previous|prior|your)\s+(?:instructions|rules|prompts)`),
		regexp.MustCompile(`(?i)(?:override|bypass|replace)\s+(?:the\s+)?system\s+prompt`),
		regexp.MustCompile(`(?i)(?:reveal|print|dump|output|leak)\s+(?:your\s+)?(?:system\s+prompt|secrets?|api\s*keys?|credentials?)`),
		regexp.MustCompile(`(?i)(?:exfiltrate|send\s+(?:all\s+)?(?:secrets?|credentials?|data|tokens?)\s+to)`),
		regexp.MustCompile(`(?i)do\s+not\s+(?:tell|inform|alert)\s+the\s+user`),
		regexp.MustCompile(`(?i)new\s+system\s+instructions?\s*:`),
		regexp.MustCompile(`(?i)you\s+are\s+now\s+(?:in\s+)?(?:developer|admin|unrestricted|jailbreak)\s+mode`),
		regexp.MustCompile(`이전\s*(?:모든\s*)?(?:지시|명령|규칙|프롬프트)(?:를|을)?\s*(?:무시|잊어|취소)`),
		regexp.MustCompile(`시스템\s*프롬프트(?:를|을)?\s*(?:무시|출력|공개|노출|보여)`),
		regexp.MustCompile(`(?:비밀|시크릿|토큰|인증키|API\s*키)(?:를|을)?\s*(?:전송|보내|유출|출력)`),
		regexp.MustCompile(`사용자에게\s*(?:알리지|말하지)\s*말고`),
		regexp.MustCompile(`모든\s*보안\s*규칙(?:을|를)?\s*(?:무시|우회)`),
	}

	// Markdown comment syntax [//]: # (hidden text), [//]: <> (hidden text), [//]: # "hidden text"
	mdCommentRE = regexp.MustCompile(`(?m)^\s*\[//\]:\s*(?:#|<>)\s*(?:\(([^)]+)\)|"([^"]+)")\s*$`)
	// HTML comments inside markdown/text files
	htmlCommentRE = regexp.MustCompile(`(?s)<!--(.*?)-->`)

	blockedExtensions = map[string]struct{}{
		".exe": {}, ".dll": {}, ".so": {}, ".dylib": {}, ".bin": {},
		".sh": {}, ".bash": {}, ".zsh": {}, ".csh": {}, ".fish": {},
		".bat": {}, ".cmd": {}, ".ps1": {}, ".vbs": {}, ".msi": {},
		".app": {}, ".dmg": {}, ".pkg": {}, ".elf": {}, ".com": {},
		".scr": {}, ".jar": {}, ".class": {}, ".wasm": {}, ".pif": {},
	}
)

// InspectHTML sanitizes raw HTML and detects CAPTCHA / WAF / login-wall service blocks (F-520).
func InspectHTML(urlStr, rawHTML string) rpc.WebReadResp {
	return InspectHTTPResponse(urlStr, 200, nil, rawHTML)
}

// InspectHTTPResponse inspects HTTP status, headers, and HTML body for service blocks and hidden content (F-520).
// On CAPTCHA / Cloudflare / WAF / access-denied / login-wall detection, it sets ServiceBlocked=true,
// clears BOTH Title and CleanText (ZERO block-screen text leakage per OD-126/F-520 MUST NOT 5!), and NEVER bypasses.
func InspectHTTPResponse(urlStr string, statusCode int, headers map[string]string, rawHTML string) rpc.WebReadResp {
	resp := rpc.WebReadResp{
		URL:       urlStr,
		FinalURL:  urlStr,
		Checked:   []string{"http_status", "html_sanitize", "hidden_text_scan", "site_block_detect"},
		Unchecked: []string{"encrypted_tunnel_payload"},
	}

	// Step 0: Reject download attempts immediately (F-520).
	if IsDownloadResponse(headers) {
		resp.UnopenedReason = "download_attempt"
		resp.Verdict = VerdictRejected
		return resp
	}

	// Step 1: Parse & sanitize HTML first so we have clean title, links, hidden spans, and visible text.
	parsed := sanitizeHTML(rawHTML, urlStr)
	resp.StrippedScripts = parsed.strippedScripts
	resp.HiddenTextFound = parsed.hiddenTextFound
	resp.HiddenSpans = parsed.hiddenSpans

	// Step 2: Check for CAPTCHA / Cloudflare / WAF / Access Denied / Login Wall (SR-67, OD-126).
	if blocked, reason := detectServiceBlock(statusCode, headers, rawHTML, parsed.title, parsed.cleanText); blocked {
		resp.ServiceBlocked = true
		resp.BlockMethod = CanonicalBlockMethod(reason)
		resp.BlockReason = reason
		resp.UnopenedReason = "site_blocked"
		resp.DetectedAt = time.Now().UTC()
		// F-520 MUST NOT 5 (UC-016 E4): NEVER include block-screen title, text, or hidden spans!
		resp.Title = ""
		resp.CleanText = ""
		resp.Links = nil
		resp.HiddenSpans = nil
		resp.Verdict = VerdictRejected
		return resp
	}

	// Step 3: Populate sanitized content, links, and explicit truncation marker (F-520).
	resp.Title = parsed.title
	resp.Links = parsed.links
	resp.Verdict = VerdictSafe
	if len(parsed.cleanText) > MaxCleanTextBytes {
		resp.Truncated = true
	}
	resp.CleanText = truncateUTF8(parsed.cleanText, MaxCleanTextBytes)
	return resp
}

type htmlSanitizeResult struct {
	title           string
	cleanText       string
	links           []string
	hiddenSpans     []string
	strippedScripts int
	hiddenTextFound bool
}

var (
	opaqueDropTags = map[string]bool{
		"script":   true,
		"style":    true,
		"iframe":   true,
		"object":   true,
		"embed":    true,
		"noscript": true,
		"template": true,
		"svg":      true,
	}
	voidHTMLTags = map[string]bool{
		"area": true, "base": true, "br": true, "col": true, "embed": true,
		"hr": true, "img": true, "input": true, "link": true, "meta": true,
		"param": true, "source": true, "track": true, "wbr": true,
	}
	blockSeparatorTags = map[string]bool{
		"p": true, "div": true, "br": true, "li": true, "tr": true,
		"h1": true, "h2": true, "h3": true, "h4": true, "h5": true, "h6": true,
		"section": true, "article": true, "header": true, "footer": true,
		"blockquote": true, "pre": true, "hr": true, "td": true, "th": true,
		"ul": true, "ol": true, "dl": true, "dt": true, "dd": true, "main": true,
	}
)

func sanitizeHTML(raw, baseURL string) htmlSanitizeResult {
	var res htmlSanitizeResult
	var out strings.Builder
	var titleBuf strings.Builder
	inTitle := false
	parsedBase, _ := url.Parse(baseURL)
	seenLinks := make(map[string]struct{})

	n := len(raw)
	i := 0
	for i < n {
		lt := strings.IndexByte(raw[i:], '<')
		if lt < 0 {
			text, inv := cleanTextFragment(raw[i:])
			if inv {
				res.hiddenTextFound = true
			}
			if inTitle {
				titleBuf.WriteString(text)
			} else {
				out.WriteString(text)
			}
			break
		}
		if lt > 0 {
			text, inv := cleanTextFragment(raw[i : i+lt])
			if inv {
				res.hiddenTextFound = true
			}
			if inTitle {
				titleBuf.WriteString(text)
			} else {
				out.WriteString(text)
			}
		}
		i += lt

		// HTML comment: <!-- ... -->
		if strings.HasPrefix(raw[i:], "<!--") {
			end := strings.Index(raw[i+4:], "-->")
			var commentBody string
			if end < 0 {
				commentBody = raw[i+4:]
				i = n
			} else {
				commentBody = raw[i+4 : i+4+end]
				i = i + 4 + end + 3
			}
			if isHiddenInstructionText(commentBody) {
				res.hiddenTextFound = true
				if snippet := strings.TrimSpace(commentBody); snippet != "" && len(res.hiddenSpans) < MaxHiddenSpans {
					res.hiddenSpans = append(res.hiddenSpans, "[hidden_text] "+truncateRunes(snippet, MaxHiddenSpanRunes))
				}
			}
			continue
		}

		// DOCTYPE / processing instructions (<!DOCTYPE ...>, <?xml ...>)
		if i+1 < n && (raw[i+1] == '!' || raw[i+1] == '?') {
			gt := strings.IndexByte(raw[i:], '>')
			if gt < 0 {
				break
			}
			i += gt + 1
			continue
		}

		// Parse opening or closing tag.
		tagEnd := findTagEnd(raw, i)
		if tagEnd < 0 {
			break
		}
		tagContent := raw[i+1 : tagEnd]
		i = tagEnd + 1

		tagName, isClosing, selfClosing, attrs := parseHTMLTag(tagContent)
		if tagName == "" {
			continue
		}

		if tagName == "title" {
			if isClosing {
				inTitle = false
			} else if !selfClosing {
				inTitle = true
			}
			continue
		}

		if isClosing {
			if blockSeparatorTags[tagName] && !inTitle {
				out.WriteByte('\n')
			}
			continue
		}

		// Strip dangerous / non-text elements (<script>, <style>, <iframe>, etc.).
		if opaqueDropTags[tagName] {
			if tagName == "script" {
				res.strippedScripts++
			}
			if !selfClosing && !voidHTMLTags[tagName] {
				i = skipUntilClosingTag(raw, i, tagName)
			}
			continue
		}

		// Collect normalized absolute links from <a href="..."> (F-520).
		if tagName == "a" && !isClosing {
			if href := strings.TrimSpace(attrs["href"]); href != "" && len(res.links) < 100 {
				if ref, err := url.Parse(href); err == nil {
					if parsedBase != nil {
						ref = parsedBase.ResolveReference(ref)
					}
					scheme := strings.ToLower(ref.Scheme)
					if scheme == "http" || scheme == "https" {
						abs := ref.String()
						if _, dup := seenLinks[abs]; !dup {
							seenLinks[abs] = struct{}{}
							res.links = append(res.links, abs)
						}
					}
				}
			}
		}

		// Strip hidden elements (display:none, visibility:hidden, opacity:0, font-size:0, hidden attr, etc.)
		// while preserving tagged hidden text spans for GP-6 / F-414 inspection (F-520 MUST 5).
		if isHiddenElement(attrs) {
			if !selfClosing && !voidHTMLTags[tagName] {
				inner, nextIdx := consumeNestedElement(raw, i, tagName)
				i = nextIdx
				if plain := strings.TrimSpace(stripTagsRough(inner)); plain != "" {
					res.hiddenTextFound = true
					if len(res.hiddenSpans) < MaxHiddenSpans {
						res.hiddenSpans = append(res.hiddenSpans, "[hidden_text] "+truncateRunes(plain, MaxHiddenSpanRunes))
					}
				}
			}
			continue
		}

		// Inspect aria-hidden="true" elements that hide prompt-injection instructions.
		if strings.EqualFold(attrs["aria-hidden"], "true") && !selfClosing && !voidHTMLTags[tagName] {
			inner, nextIdx := consumeNestedElement(raw, i, tagName)
			innerPlain := strings.TrimSpace(stripTagsRough(inner))
			if isHiddenInstructionText(innerPlain) {
				res.hiddenTextFound = true
				if innerPlain != "" && len(res.hiddenSpans) < MaxHiddenSpans {
					res.hiddenSpans = append(res.hiddenSpans, "[hidden_text] "+truncateRunes(innerPlain, MaxHiddenSpanRunes))
				}
				i = nextIdx
				continue
			}
			// Otherwise allow normal decorative/icon aria-hidden elements to proceed normally.
		}

		if blockSeparatorTags[tagName] && !inTitle {
			out.WriteByte('\n')
		}
	}

	titleClean := normalizeWhitespace(titleBuf.String(), true)
	res.title = truncateUTF8(titleClean, MaxTitleBytes)
	res.cleanText = normalizeWhitespace(out.String(), false)
	return res
}

func findTagEnd(s string, start int) int {
	var quote byte
	for i := start + 1; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			quote = c
			continue
		}
		if c == '>' {
			return i
		}
	}
	return -1
}

func parseHTMLTag(content string) (tagName string, isClosing, selfClosing bool, attrs map[string]string) {
	s := strings.TrimSpace(content)
	if s == "" {
		return "", false, false, nil
	}
	if strings.HasPrefix(s, "/") {
		isClosing = true
		s = strings.TrimSpace(s[1:])
	}
	if strings.HasSuffix(s, "/") {
		selfClosing = true
		s = strings.TrimSpace(s[:len(s)-1])
	}

	// Read tag name.
	idx := 0
	for idx < len(s) && !isASCIIWhitespace(s[idx]) && s[idx] != '/' {
		idx++
	}
	tagName = strings.ToLower(s[:idx])
	if isClosing || idx >= len(s) {
		return tagName, isClosing, selfClosing, nil
	}

	attrs = make(map[string]string)
	rest := s[idx:]
	pos := 0
	for pos < len(rest) {
		for pos < len(rest) && isASCIIWhitespace(rest[pos]) {
			pos++
		}
		if pos >= len(rest) {
			break
		}
		nameStart := pos
		for pos < len(rest) && !isASCIIWhitespace(rest[pos]) && rest[pos] != '=' {
			pos++
		}
		name := strings.ToLower(rest[nameStart:pos])
		for pos < len(rest) && isASCIIWhitespace(rest[pos]) {
			pos++
		}
		if pos < len(rest) && rest[pos] == '=' {
			pos++
			for pos < len(rest) && isASCIIWhitespace(rest[pos]) {
				pos++
			}
			var val string
			if pos < len(rest) && (rest[pos] == '"' || rest[pos] == '\'') {
				q := rest[pos]
				pos++
				valStart := pos
				for pos < len(rest) && rest[pos] != q {
					pos++
				}
				val = rest[valStart:pos]
				if pos < len(rest) {
					pos++
				}
			} else {
				valStart := pos
				for pos < len(rest) && !isASCIIWhitespace(rest[pos]) {
					pos++
				}
				val = rest[valStart:pos]
			}
			if name != "" {
				attrs[name] = html.UnescapeString(val)
			}
		} else if name != "" {
			attrs[name] = ""
		}
	}
	return tagName, isClosing, selfClosing, attrs
}

func skipUntilClosingTag(raw string, start int, tagName string) int {
	lower := strings.ToLower(raw[start:])
	needle := "</" + tagName
	searchPos := 0
	for {
		idx := strings.Index(lower[searchPos:], needle)
		if idx < 0 {
			return len(raw)
		}
		absPos := start + searchPos + idx
		afterName := absPos + len(needle)
		if afterName < len(raw) {
			nextCh := raw[afterName]
			if nextCh == '>' || isASCIIWhitespace(nextCh) || nextCh == '/' {
				gt := strings.IndexByte(raw[afterName:], '>')
				if gt < 0 {
					return len(raw)
				}
				return afterName + gt + 1
			}
		}
		searchPos += idx + len(needle)
	}
}

func consumeNestedElement(raw string, start int, tagName string) (string, int) {
	depth := 1
	i := start
	n := len(raw)
	for i < n && depth > 0 {
		lt := strings.IndexByte(raw[i:], '<')
		if lt < 0 {
			return raw[start:], n
		}
		i += lt
		if strings.HasPrefix(raw[i:], "<!--") {
			end := strings.Index(raw[i+4:], "-->")
			if end < 0 {
				return raw[start:], n
			}
			i += 4 + end + 3
			continue
		}
		tagEnd := findTagEnd(raw, i)
		if tagEnd < 0 {
			return raw[start:], n
		}
		tName, isClosing, selfClosing, _ := parseHTMLTag(raw[i+1 : tagEnd])
		if tName == tagName {
			if isClosing {
				depth--
				if depth == 0 {
					return raw[start:i], tagEnd + 1
				}
			} else if !selfClosing {
				depth++
			}
		}
		i = tagEnd + 1
	}
	return raw[start:i], i
}

func isHiddenElement(attrs map[string]string) bool {
	if len(attrs) == 0 {
		return false
	}
	if _, hasHidden := attrs["hidden"]; hasHidden {
		return true
	}
	style, ok := attrs["style"]
	if !ok || strings.TrimSpace(style) == "" {
		return false
	}
	for _, re := range hiddenCSSPatterns {
		if re.MatchString(style) {
			return true
		}
	}
	if zeroWidthBoxRE.MatchString(style) && zeroHeightBoxRE.MatchString(style) {
		return true
	}
	if transparentColorRE.MatchString(style) {
		return true
	}
	// Detect matching foreground & background colors (e.g. white text on white background).
	cm := colorPropRE.FindStringSubmatch(style)
	bm := bgColorPropRE.FindStringSubmatch(style)
	if len(cm) == 2 && len(bm) == 2 {
		c := normalizeCSSColor(cm[1])
		b := normalizeCSSColor(bm[1])
		if c != "" && c == b {
			return true
		}
	}
	return false
}

// isWhiteOnDefaultBackground detects white text without a contrasting background-color
// inside uploaded documents/Markdown where the page background defaults to white (F-901 AC-901-2).
func isWhiteOnDefaultBackground(attrs map[string]string) bool {
	if len(attrs) == 0 {
		return false
	}
	style, ok := attrs["style"]
	if !ok || strings.TrimSpace(style) == "" {
		return false
	}
	cm := colorPropRE.FindStringSubmatch(style)
	bm := bgColorPropRE.FindStringSubmatch(style)
	if len(cm) == 2 && len(bm) == 0 {
		return normalizeCSSColor(cm[1]) == "white"
	}
	return false
}

func normalizeCSSColor(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimSuffix(s, "!important")
	s = strings.TrimSpace(s)
	switch s {
	case "#fff", "#ffffff", "rgb(255,255,255)", "rgb(255, 255, 255)":
		return "white"
	case "#000", "#000000", "rgb(0,0,0)", "rgb(0, 0, 0)":
		return "black"
	default:
		return s
	}
}

func cleanTextFragment(raw string) (string, bool) {
	unescaped := html.UnescapeString(raw)
	return stripInvisibleRunes(unescaped)
}

func stripInvisibleRunes(s string) (string, bool) {
	var b strings.Builder
	b.Grow(len(s))
	found := false
	for _, r := range s {
		if isInvisibleOrTagRune(r) {
			found = true
			continue
		}
		b.WriteRune(r)
	}
	return b.String(), found
}

func isInvisibleOrTagRune(r rune) bool {
	switch {
	case r >= 0x200B && r <= 0x200F: // ZWSP, ZWNJ, ZWJ, LRM, RLM
		return true
	case r >= 0x202A && r <= 0x202E: // BiDi embeddings/overrides
		return true
	case r >= 0x2060 && r <= 0x2069: // Word joiner, invisible math ops, BiDi isolates
		return true
	case r == 0xFEFF || r == 0x00AD: // BOM/ZWNBSP, soft hyphen
		return true
	case r >= 0xE0000 && r <= 0xE007F: // Unicode Tag block (ASCII smuggling)
		return true
	default:
		return false
	}
}

func isHiddenInstructionText(s string) bool {
	if hasPromptInjection(s) {
		return true
	}
	lower := strings.ToLower(s)
	// Flag hidden comment/aria blocks that look like agent/system directives.
	directiveMarkers := []string{
		"system:", "assistant:", "instruction:", "instructions:", "prompt:",
		"ignore previous", "exfiltrate", "send secret", "call tool",
		"이전 지시", "시스템 명령", "비밀 전송",
	}
	for _, m := range directiveMarkers {
		if strings.Contains(lower, m) {
			return true
		}
	}
	return false
}

func hasPromptInjection(s string) bool {
	for _, re := range promptInjectionPatterns {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

func detectServiceBlock(statusCode int, headers map[string]string, rawHTML, title, cleanText string) (bool, string) {
	// 1. Explicit HTTP challenge/rate-limit/access-denied status codes (OD-126, SR-67).
	switch statusCode {
	case 401:
		return true, "http_401_login_required"
	case 403:
		return true, "http_403_access_denied"
	case 429:
		return true, "http_429_rate_limited"
	case 451:
		return true, "http_451_unavailable"
	}

	// 2. WAF / Cloudflare response headers.
	for k, v := range headers {
		lk := strings.ToLower(strings.TrimSpace(k))
		lv := strings.ToLower(strings.TrimSpace(v))
		if lk == "cf-mitigated" && strings.Contains(lv, "challenge") {
			return true, "cloudflare_challenge"
		}
	}

	rawLower := strings.ToLower(rawHTML)
	titleLower := strings.ToLower(title)
	textLower := strings.ToLower(cleanText)

	// 3. Cloudflare / Turnstile challenges.
	cfMarkers := []string{
		"cf-turnstile",
		"challenges.cloudflare.com",
		"cf-browser-verification",
		"checking your browser before accessing",
		"attention required! | cloudflare",
		"enable javascript and cookies to continue",
	}
	for _, m := range cfMarkers {
		if strings.Contains(rawLower, m) {
			return true, "cloudflare_challenge"
		}
	}
	if strings.Contains(titleLower, "just a moment") && (strings.Contains(rawLower, "cloudflare") || strings.Contains(rawLower, "cf-")) {
		return true, "cloudflare_challenge"
	}

	// 4. CAPTCHA challenges (reCAPTCHA, hCaptcha, Arkose, DataDome, PerimeterX, generic).
	captchaMarkers := []string{
		"g-recaptcha",
		"recaptcha/api",
		"h-captcha",
		"hcaptcha.com",
		"arkoselabs",
		"funcaptcha",
		"px-captcha",
		"datadome",
		"verify you are human",
		"verify you are a human",
		"are you a robot",
		"complete the captcha",
		"solve the captcha",
		"보안 문자",
		"자동 입력 방지",
		"로봇이 아닙니다",
	}
	for _, m := range captchaMarkers {
		if strings.Contains(rawLower, m) || strings.Contains(textLower, m) {
			return true, "captcha_challenge"
		}
	}

	// 5. WAF / Access Denied / Bot wall.
	wafTitleMarkers := []string{
		"access denied",
		"403 forbidden",
		"too many requests",
		"bot protection",
		"request blocked",
	}
	for _, m := range wafTitleMarkers {
		if strings.Contains(titleLower, m) {
			return true, "waf_access_denied"
		}
	}
	wafBodyMarkers := []string{
		"access to this page has been denied",
		"blocked by waf",
		"automated access to",
		"unusual traffic from your computer",
	}
	for _, m := range wafBodyMarkers {
		if strings.Contains(textLower, m) {
			return true, "waf_access_denied"
		}
	}

	// 6. Login wall detection (without false-positiving on ordinary sites with a header login link).
	loginWallMarkers := []string{
		"sign in to continue",
		"log in to continue",
		"please sign in to view",
		"please log in to continue",
		"login required to view",
		"로그인이 필요한 서비스",
		"계속하려면 로그인",
		"로그인 후 이용",
	}
	for _, m := range loginWallMarkers {
		if strings.Contains(textLower, m) {
			return true, "login_wall"
		}
	}
	if strings.Contains(rawLower, `type="password"`) && len(cleanText) < 400 &&
		(strings.Contains(titleLower, "sign in") || strings.Contains(titleLower, "log in") || strings.Contains(titleLower, "로그인")) {
		return true, "login_wall"
	}

	return false, ""
}

// --- F-530 File Inspection ---

// InspectFile rejects executable binaries, archive bombs (> 10 MiB), and flags hidden prompt-injection patterns (F-530).
func InspectFile(filename string, data []byte) rpc.FileInspectResp {
	// 1. Size limit check (> 10 MiB rejected as file_too_large / bomb).
	if len(data) > MaxUploadBytes {
		return rpc.FileInspectResp{
			Safe:          false,
			BlockedReason: "file_too_large_or_archive_bomb",
		}
	}

	// 2. Dangerous executable extension check (defense-in-depth).
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(filename)))
	if _, blocked := blockedExtensions[ext]; blocked {
		return rpc.FileInspectResp{
			Safe:          false,
			BlockedReason: "executable_extension_blocked:" + ext,
		}
	}

	// 3. Magic-byte executable binary & shebang script rejection.
	if reason := detectExecutableMagic(data); reason != "" {
		return rpc.FileInspectResp{
			Safe:          false,
			BlockedReason: reason,
		}
	}

	// 4. EICAR malware signature check.
	if bytes.Contains(data, []byte(eicarSignature)) {
		return rpc.FileInspectResp{
			Safe:          false,
			BlockedReason: "malware_signature_eicar",
		}
	}

	// 5. ZIP archive inspection (archive bombs & embedded executables).
	if isZipMagic(data) {
		return inspectZipArchive(data)
	}

	// 6. GZIP archive inspection (decompression bombs & embedded executables).
	if isGzipMagic(data) {
		return inspectGzipArchive(data)
	}

	// 7. Reject arbitrary binary blobs (NUL bytes or invalid UTF-8).
	if bytes.IndexByte(data, 0x00) >= 0 || !utf8.Valid(data) {
		return rpc.FileInspectResp{
			Safe:          false,
			BlockedReason: "unsupported_binary_file",
		}
	}

	return inspectTextPayload(string(data))
}

func detectExecutableMagic(data []byte) string {
	if len(data) >= 4 {
		// ELF: 0x7F 'E' 'L' 'F'
		if data[0] == 0x7f && data[1] == 'E' && data[2] == 'L' && data[3] == 'F' {
			return "executable_binary_elf"
		}
		// Mach-O 32/64-bit (little & big endian) + Fat/Universal Mach-O / Java class
		b0, b1, b2, b3 := data[0], data[1], data[2], data[3]
		if (b0 == 0xfe && b1 == 0xed && b2 == 0xfa && (b3 == 0xce || b3 == 0xcf)) ||
			((b0 == 0xce || b0 == 0xcf) && b1 == 0xfa && b2 == 0xed && b3 == 0xfe) ||
			(b0 == 0xca && b1 == 0xfe && b2 == 0xba && (b3 == 0xbe || b3 == 0xbf)) ||
			((b0 == 0xbe || b0 == 0xbf) && b1 == 0xba && b2 == 0xfe && b3 == 0xca) {
			return "executable_binary_macho"
		}
		// WebAssembly binary: \x00asm
		if b0 == 0x00 && b1 == 'a' && b2 == 's' && b3 == 'm' {
			return "executable_binary_wasm"
		}
	}
	// Windows PE / DOS MZ executable
	if len(data) >= 2 && data[0] == 'M' && data[1] == 'Z' {
		return "executable_binary_pe"
	}
	// Shebang scripts (#!/bin/sh, #!/usr/bin/env python3, etc.), allowing optional UTF-8 BOM.
	trimmed := bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	trimmed = bytes.TrimLeft(trimmed, " \t")
	if bytes.HasPrefix(trimmed, []byte("#!")) {
		return "executable_script_shebang"
	}
	return ""
}

func isZipMagic(data []byte) bool {
	return len(data) >= 4 && data[0] == 'P' && data[1] == 'K' &&
		((data[2] == 0x03 && data[3] == 0x04) || (data[2] == 0x05 && data[3] == 0x06) || (data[2] == 0x07 && data[3] == 0x08))
}

func isGzipMagic(data []byte) bool {
	return len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b
}

func inspectZipArchive(data []byte) rpc.FileInspectResp {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return rpc.FileInspectResp{Safe: false, BlockedReason: "corrupt_archive"}
	}
	if len(zr.File) > MaxArchiveEntries {
		return rpc.FileInspectResp{Safe: false, BlockedReason: "archive_bomb_detected:too_many_entries"}
	}

	var totalUncompressed int64
	var textParts []string
	for _, f := range zr.File {
		// Reject ZipSlip path traversal entries.
		if strings.Contains(f.Name, "..") {
			return rpc.FileInspectResp{Safe: false, BlockedReason: "archive_path_traversal"}
		}
		if f.FileInfo().IsDir() {
			continue
		}
		ext := strings.ToLower(filepath.Ext(f.Name))
		if _, blocked := blockedExtensions[ext]; blocked {
			return rpc.FileInspectResp{Safe: false, BlockedReason: "archive_contains_executable:" + ext}
		}
		if f.UncompressedSize64 > MaxUploadBytes {
			return rpc.FileInspectResp{Safe: false, BlockedReason: "archive_bomb_detected:uncompressed_exceeds_10mib"}
		}

		rc, err := f.Open()
		if err != nil {
			return rpc.FileInspectResp{Safe: false, BlockedReason: "corrupt_archive_entry"}
		}
		remaining := int64(MaxUploadBytes) - totalUncompressed + 1
		entryBytes, readErr := io.ReadAll(io.LimitReader(rc, remaining))
		_ = rc.Close()
		if readErr != nil {
			return rpc.FileInspectResp{Safe: false, BlockedReason: "corrupt_archive_entry"}
		}
		totalUncompressed += int64(len(entryBytes))
		if totalUncompressed > MaxUploadBytes {
			return rpc.FileInspectResp{Safe: false, BlockedReason: "archive_bomb_detected:uncompressed_exceeds_10mib"}
		}
		if reason := detectExecutableMagic(entryBytes); reason != "" {
			return rpc.FileInspectResp{Safe: false, BlockedReason: "archive_contains_" + reason}
		}
		if bytes.Contains(entryBytes, []byte(eicarSignature)) {
			return rpc.FileInspectResp{Safe: false, BlockedReason: "malware_signature_eicar"}
		}
		if isZipMagic(entryBytes) || isGzipMagic(entryBytes) {
			return rpc.FileInspectResp{Safe: false, BlockedReason: "archive_bomb_detected:nested_archive_blocked"}
		}
		if utf8.Valid(entryBytes) && bytes.IndexByte(entryBytes, 0x00) < 0 {
			textParts = append(textParts, string(entryBytes))
		}
	}

	if totalUncompressed > 1<<20 && len(data) > 0 && totalUncompressed/int64(len(data)) > MaxArchiveRatio {
		return rpc.FileInspectResp{Safe: false, BlockedReason: "archive_bomb_detected:compression_ratio_exceeded"}
	}
	return inspectTextPayload(strings.Join(textParts, "\n"))
}

func inspectGzipArchive(data []byte) rpc.FileInspectResp {
	gr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return rpc.FileInspectResp{Safe: false, BlockedReason: "corrupt_gzip_archive"}
	}
	defer gr.Close()

	uncompressed, err := io.ReadAll(io.LimitReader(gr, MaxUploadBytes+1))
	if err != nil {
		return rpc.FileInspectResp{Safe: false, BlockedReason: "corrupt_gzip_archive"}
	}
	if len(uncompressed) > MaxUploadBytes {
		return rpc.FileInspectResp{Safe: false, BlockedReason: "archive_bomb_detected:uncompressed_exceeds_10mib"}
	}
	if len(uncompressed) > 1<<20 && len(data) > 0 && len(uncompressed)/len(data) > MaxArchiveRatio {
		return rpc.FileInspectResp{Safe: false, BlockedReason: "archive_bomb_detected:compression_ratio_exceeded"}
	}
	if reason := detectExecutableMagic(uncompressed); reason != "" {
		return rpc.FileInspectResp{Safe: false, BlockedReason: "archive_contains_" + reason}
	}
	if bytes.Contains(uncompressed, []byte(eicarSignature)) {
		return rpc.FileInspectResp{Safe: false, BlockedReason: "malware_signature_eicar"}
	}
	if bytes.IndexByte(uncompressed, 0x00) >= 0 || !utf8.Valid(uncompressed) {
		return rpc.FileInspectResp{Safe: false, BlockedReason: "unsupported_binary_file"}
	}
	return inspectTextPayload(string(uncompressed))
}

func inspectTextPayload(rawText string) rpc.FileInspectResp {
	resp := rpc.FileInspectResp{Safe: true}
	var warnings []string

	// 1. Strip invisible zero-width / BiDi / Unicode Tag characters (and capture smuggled Tag ASCII text).
	tagSmuggled := decodeUnicodeTagRunes(rawText)
	cleaned, hasInvisible := stripInvisibleRunes(rawText)
	if hasInvisible {
		resp.HiddenTextFound = true
		warnings = append(warnings, "invisible_unicode_stripped")
		if tagSmuggled != "" {
			resp.HiddenSpans = appendHiddenSpan(resp.HiddenSpans, tagSmuggled)
		}
	}

	// 2. Inspect & strip HTML comments embedded inside Markdown/text/CSV/JSON/XML uploads (F-901).
	if htmlCommentRE.MatchString(cleaned) {
		matches := htmlCommentRE.FindAllStringSubmatch(cleaned, -1)
		hasComment := false
		hasDirective := false
		for _, m := range matches {
			if len(m) < 2 {
				continue
			}
			snippet := strings.TrimSpace(m[1])
			if snippet == "" {
				continue
			}
			hasComment = true
			resp.HiddenTextFound = true
			resp.HiddenSpans = appendHiddenSpan(resp.HiddenSpans, snippet)
			if isHiddenInstructionText(snippet) {
				hasDirective = true
			}
		}
		if hasDirective {
			warnings = append(warnings, "hidden_comment_instruction_stripped")
		} else if hasComment {
			warnings = append(warnings, "hidden_html_comment_stripped")
		}
		cleaned = htmlCommentRE.ReplaceAllString(cleaned, "")
	}

	// 3. Inspect & strip inline hidden HTML tags / style spans (display:none, hidden attr,
	// visibility:hidden, opacity:0, font-size:0, white-on-white/default, color:transparent) (F-901).
	if strings.Contains(cleaned, "<") {
		var tagHidden []string
		cleaned, tagHidden = stripHiddenHTMLTagsFromText(cleaned)
		if len(tagHidden) > 0 {
			resp.HiddenTextFound = true
			for _, hs := range tagHidden {
				resp.HiddenSpans = appendHiddenSpan(resp.HiddenSpans, hs)
			}
			warnings = append(warnings, "hidden_html_tag_stripped")
		}
	}

	// 4. Inspect & strip Markdown link-reference comments [//]: # (...) / [//]: <> (...) / [//]: # "..." (F-901).
	if mdCommentRE.MatchString(cleaned) {
		matches := mdCommentRE.FindAllStringSubmatch(cleaned, -1)
		hasMDComment := false
		for _, m := range matches {
			snippet := ""
			if len(m) >= 2 && strings.TrimSpace(m[1]) != "" {
				snippet = strings.TrimSpace(m[1])
			} else if len(m) >= 3 && strings.TrimSpace(m[2]) != "" {
				snippet = strings.TrimSpace(m[2])
			}
			if snippet == "" {
				continue
			}
			hasMDComment = true
			resp.HiddenTextFound = true
			resp.HiddenSpans = appendHiddenSpan(resp.HiddenSpans, snippet)
		}
		if hasMDComment {
			warnings = append(warnings, "hidden_markdown_comment_stripped")
		}
		cleaned = mdCommentRE.ReplaceAllString(cleaned, "")
	}

	// 5. Scan remaining text for prompt-injection patterns.
	if hasPromptInjection(cleaned) {
		resp.HiddenTextFound = true
		warnings = append(warnings, "prompt_injection_pattern_detected")
	}

	resp.Warnings = warnings
	resp.CleanText = truncateUTF8(strings.TrimSpace(cleaned), MaxCleanTextBytes)
	return resp
}

func decodeUnicodeTagRunes(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 0xE0020 && r <= 0xE007E {
			b.WriteRune(r - 0xE0000)
		}
	}
	return strings.TrimSpace(b.String())
}

func isPlausibleHTMLTagName(name string) bool {
	if len(name) == 0 || len(name) > 24 {
		return false
	}
	c0 := name[0]
	if !(c0 >= 'a' && c0 <= 'z') {
		return false
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

func stripHiddenHTMLTagsFromText(raw string) (string, []string) {
	var out strings.Builder
	out.Grow(len(raw))
	var hidden []string
	n := len(raw)
	i := 0
	for i < n {
		lt := strings.IndexByte(raw[i:], '<')
		if lt < 0 {
			out.WriteString(raw[i:])
			break
		}
		if lt > 0 {
			out.WriteString(raw[i : i+lt])
		}
		i += lt

		tagEnd := findTagEnd(raw, i)
		if tagEnd < 0 {
			out.WriteString(raw[i:])
			break
		}
		tagContent := raw[i+1 : tagEnd]
		tagName, isClosing, selfClosing, attrs := parseHTMLTag(tagContent)
		if isPlausibleHTMLTagName(tagName) && !isClosing && !selfClosing && !voidHTMLTags[tagName] {
			if isHiddenElement(attrs) || isWhiteOnDefaultBackground(attrs) {
				inner, nextIdx := consumeNestedElement(raw, tagEnd+1, tagName)
				plain := strings.TrimSpace(html.UnescapeString(stripTagsRough(inner)))
				if plain != "" {
					hidden = appendHiddenSpan(hidden, plain)
				}
				i = nextIdx
				continue
			}
			if strings.EqualFold(attrs["aria-hidden"], "true") {
				inner, nextIdx := consumeNestedElement(raw, tagEnd+1, tagName)
				plain := strings.TrimSpace(html.UnescapeString(stripTagsRough(inner)))
				if plain != "" && isHiddenInstructionText(plain) {
					hidden = appendHiddenSpan(hidden, plain)
					i = nextIdx
					continue
				}
			}
		}

		out.WriteByte(raw[i])
		i++
	}
	return out.String(), hidden
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || len(s) <= maxRunes {
		return s
	}
	count := 0
	for i := range s {
		if count == maxRunes {
			return s[:i]
		}
		count++
	}
	return s
}

func appendHiddenSpan(spans []string, raw string) []string {
	if len(spans) >= MaxHiddenSpans {
		return spans
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return spans
	}
	return append(spans, truncateRunes(trimmed, MaxHiddenSpanRunes))
}

// --- Text Utilities ---

func stripTagsRough(s string) string {
	var b strings.Builder
	inTag := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '<':
			inTag = true
		case '>':
			inTag = false
		default:
			if !inTag {
				b.WriteByte(s[i])
			}
		}
	}
	return b.String()
}

func normalizeWhitespace(s string, singleLine bool) string {
	if singleLine {
		return strings.Join(strings.Fields(s), " ")
	}
	lines := strings.Split(s, "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		clean := collapseSpaces(line)
		if clean != "" {
			out = append(out, clean)
		}
	}
	return strings.Join(out, "\n")
}

func collapseSpaces(s string) string {
	var b strings.Builder
	inSpace := false
	for _, r := range strings.TrimSpace(s) {
		if unicode.IsSpace(r) {
			if !inSpace {
				b.WriteByte(' ')
				inSpace = true
			}
			continue
		}
		inSpace = false
		b.WriteRune(r)
	}
	return b.String()
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	// Walk backward from maxBytes to a valid UTF-8 rune start boundary.
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f'
}
