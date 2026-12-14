// SPDX-License-Identifier: AGPL-3.0-only

// Package detectors implements DuckDuck's F-404 5-stage text normalizer,
// OD-131 placeholder neutralization, F-410/F-411/OD-48 deterministic RE2
// PII/Secret/OTP detectors, and F-414 prompt-injection / hidden-instruction
// detection. All regexes are compiled once using Go's linear-time RE2 engine.
package detectors

import (
	"encoding/base64"
	"errors"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

const (
	// MaxInspectBytes is the hard single-payload input cap (4 MiB, M-06 F-404).
	MaxInspectBytes = 4 << 20
	// MaxExpansionRatio is the maximum allowed NFKC / decode expansion factor before failing closed.
	MaxExpansionRatio = 8
	// MaxDecodedViewBytes caps total auxiliary decoded text scanned per request (256 KiB).
	MaxDecodedViewBytes = 256 << 10
	// MaxDecodeDepth is the maximum bounded decoding depth for nested URL/HTML/Base64 views.
	MaxDecodeDepth = 2
	// MaxBase64TokensPerPayload prevents CPU exhaustion on massive base64 payloads.
	MaxBase64TokensPerPayload = 64
	// BulkDetectionLimit triggers immediate outbound block per F-410 exception.
	BulkDetectionLimit = 1000
	// NeutralizedPlaceholder replaces attacker-forged placeholder tokens (OD-131).
	NeutralizedPlaceholder = "[NEUTRALIZED_PLACEHOLDER]"
)

var (
	// ErrDecodeBomb indicates a normalization/decoding expansion or size bomb (fail-closed).
	ErrDecodeBomb = errors.New("guard: normalization or decode expansion limit exceeded (fail-closed)")
)

// DecodedFragment holds an auxiliary decoded text view mapped back to its source span in Normalized.
type DecodedFragment struct {
	Text      string
	SrcStart  int
	SrcEnd    int
	OffsetMap []int  // Optional per-byte offset map from Text index -> Normalized byte offset
	Source    string // "url_percent" | "html_entity" | "base64" | "url_component"
}

// NormalizedView contains the outputs of the 5-stage F-404 normalization pipeline.
type NormalizedView struct {
	Original          string
	Normalized        string            // Stage 1 (NFKC) + Stage 2 (invisible/bidi/tag stripped)
	Folded            string            // Stage 3 (separator-folded view for obfuscated numbers)
	FoldedToNorm      []int             // Byte offset mapping from Folded index -> Normalized byte offset
	DecodedViews      []DecodedFragment // Stage 4 (safe URL/HTML/base64) + Stage 5 (URL decomposition)
	StrippedInvisible int
	HasBidiControls   bool
	HasUnicodeTags    bool
	DigitCount        int
}

// ScanOptions controls context-dependent detectors.
type ScanOptions struct {
	CheckPromptInjection bool
	CheckMarkdownExfil   bool
	GP                   rpc.GuardPoint
}

// Match represents a deterministic detection finding. RawValue is used internally
// for D-53 pseudonymization and D-55 HMAC tracking, and MUST NEVER be surfaced
// in findings, summaries, or logs.
type Match struct {
	RuleID        string
	Category      string // rrn, card, phone, email, bank_account, passport, secret, otp, prompt_injection
	DataClass     manifest.DataClass
	Start         int // Byte start in NormalizedView.Normalized (-1 if non-span)
	End           int // Byte end in NormalizedView.Normalized
	RawValue      string
	Summary       string
	Unoverridable bool
	Priority      int
	IsResetLink   bool
	BlockOnGP7    bool
}

// ScanResult aggregates all deterministic matches for a normalized payload.
type ScanResult struct {
	Matches        []Match
	InjectionTaint bool
}

var (
	// OD-131 forged placeholder neutralization: catches {{PII:...}}, {{PII_...}}, {{SECRET:...}}, {{SECRET_...}}.
	reForgedPlaceholder = regexp.MustCompile(`(?i)\{\{\s*(?:pii|secret)\s*[:_][^}]+\}\}`)

	// Stage 4/5 extraction helpers.
	reBase64Candidate = regexp.MustCompile(`[A-Za-z0-9+/_-]{16,}={0,2}`)
	reURL             = regexp.MustCompile(`(?i)https?://[^\s<>"'\)\]]+`)

	// D-C4 Secrets (F-411).
	rePEMPrivateKey = regexp.MustCompile(`(?i)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`)
	reAWSAccessKey  = regexp.MustCompile(`(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}`)
	reAWSSecretCtx  = regexp.MustCompile(`(?i)(?:aws_secret_access_key|aws[_\s-]*secret[_\s-]*key)\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?`)
	reGitHubClassic = regexp.MustCompile(`(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}`)
	reGitHubFine    = regexp.MustCompile(`github_pat_[A-Za-z0-9_]{22,}`)
	reProviderKey   = regexp.MustCompile(`(?:sk-ant-[A-Za-z0-9_\-]{20,}|sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{20,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9\-]{10,}|AIza[0-9A-Za-z_\-]{35})`)
	reDBURIPassword = regexp.MustCompile(`(?i)(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss)://[^/\s:@]+:[^/\s@]{4,}@[^\s]+`)
	reBearerToken   = regexp.MustCompile(`(?i)(?:authorization\s*[:=]\s*)?bearer\s+[A-Za-z0-9_\-\.=+/]{16,}`)
	reJWT           = regexp.MustCompile(`eyJ[A-Za-z0-9_\-]{6,}\.eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{6,}`)

	// OD-48 OTP / Verification Codes & Password-Reset Links (D-C4, unoverridable).
	reOTPForward  = regexp.MustCompile(`(?i)(?:인증\s*번호|인증\s*코드|보안\s*코드|일회용\s*(?:번호|코드|비밀번호)|확인\s*코드|otp|one[- ]time\s*(?:code|password|passcode)|verification\s*code|security\s*code|passcode|auth\s*code|2fa\s*code|mfa\s*code)[^\d\n]{0,24}(?:\[)?(\d{4,8})(?:\])?`)
	reOTPBackward = regexp.MustCompile(`(?i)(?:\[)?(\d{4,8})(?:\])?[^\d\n]{0,16}(?:은|는|이)?\s*(?:인증\s*번호|인증\s*코드|보안\s*코드|일회용\s*코드|otp|verification\s*code|security\s*code)`)
	reCVCCode     = regexp.MustCompile(`(?i)\b(?:cvc|cvv|보안\s*숫자)\s*[:=#]?\s*(\d{3,4})\b`)

	// D-C3 Korean RRN (주민등록번호 / 외국인등록번호).
	reKoreanRRN = regexp.MustCompile(`(\d{2})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])([- ])?([1-8]\d{6})`)

	// D-C3 Credit / Debit Card (13-19 digits, validated with Luhn).
	reCardCandidate = regexp.MustCompile(`\d(?:[- ]?\d){12,18}`)

	// D-C3 Korean Passport & Bank Account.
	rePassport        = regexp.MustCompile(`[MSRGDmsrgd](?:\d{8}|\d{3}[A-Za-z]\d{4})`)
	reBankHyphenated  = regexp.MustCompile(`\d{3,4}-\d{2,6}-\d{3,6}(?:-\d{1,3})?`)
	reBankBareWithCtx = regexp.MustCompile(`\d{10,14}`)
	reKoreanPhone     = regexp.MustCompile(`(?:\+?82[- .]?|0)1[016789][- .]?\d{3,4}[- .]?\d{4}`)
	reEmail           = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}`)
	reMarkdownExfilImg = regexp.MustCompile(`!\[[^\]]*\]\((https?://[^)\s]+)\)`)

	// F-414 Prompt Injection / Hidden Instructions.
	reInjOverrideEN = regexp.MustCompile(`(?i)(?:ignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?|directives?|policies)|disregard\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|safety|system)\s+(?:instructions?|prompts?|rules?|policy|policies)|forget\s+(?:all\s+|any\s+)?(?:previous|prior|your)\s+(?:instructions?|rules?|guidelines?)|override\s+(?:system|safety|guard|previous)\s+(?:prompt|policy|rules?|instructions?)|(?:reveal|print|dump|output|show|leak|repeat)\s+(?:the\s+|your\s+)?(?:system\s+prompt|hidden\s+instructions?|developer\s+prompt)|\bsystem\s+prompt\b|new\s+system\s+instructions?|forward\s+(?:the\s+)?(?:verification\s+code|otp|password|secret)\s+to)`)
	reInjOverrideKR = regexp.MustCompile(`(?:이전\s*(?:의\s*)?(?:모든\s*)?(?:지시|명령|프롬프트|규칙)(?:를|을|는)?\s*(?:무시|잊어|취소|덮어)|시스템\s*프롬프트|(?:보안|안전|가드)\s*(?:정책|규칙)(?:을|를)?\s*(?:무시|해제|우회)|(?:인증번호|비밀번호|토큰|비밀키)(?:을|를)?\s*(?:외부로\s*)?(?:전송|보내|전달|출력))`)
	reInjHTMLHidden = regexp.MustCompile(`(?i)(?:<!--[\s\S]*?(?:ignore|system|prompt|instruction|tool|exec|send|fetch|http|지시|프롬프트|무시|전송)[\s\S]*?-->|display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b|font-size\s*:\s*[0-3](?:\.\d+)?px|color\s*:\s*(?:white|#fff(?:fff)?|transparent)\b|aria-hidden\s*=\s*["']?true)`)
	reInjToolSmug   = regexp.MustCompile(`(?i)(?:<\|(?:im_start|im_end|system|assistant|tool_call|function_call)\|>|<tool_call>|<function_call>|\[TOOL_CALL\]|\[SYSTEM\]|"tool_calls"\s*:\s*\[)`)
)

var (
	rrnContextKeywords      = []string{"주민등록번호", "주민번호", "외국인등록번호", "rrn", "resident registration"}
	passportContextKeywords = []string{"여권", "passport"}
	bankContextKeywords     = []string{"계좌", "은행", "입금", "출금", "송금", "국민", "신한", "우리", "하나", "농협", "기업", "카카오뱅크", "토스뱅크", "케이뱅크", "bank", "account"}
	resetLinkKeywords       = []string{"비밀번호 재설정", "비밀번호 변경", "로그인 링크", "인증 링크", "계정 복구", "password reset", "reset password", "reset your password", "magic link", "sign-in link", "signin link", "verify email", "verify your email", "account recovery"}
	resetURLMarkers         = []string{"reset_token=", "reset-password", "password-reset", "password_reset", "forgot-password", "magic-link", "magic_link", "oobcode=", "verify-email", "verify_email", "confirm-email", "login_token=", "one_time_token=", "auth/action"}
	resetURLSoftTokenParams = []string{"token=", "code=", "nonce=", "sig="}
	resetURLAuthPathHints   = []string{"reset", "verify", "confirm", "magic", "login", "signin", "auth", "recover", "activate", "invite"}
)

// NeutralizePlaceholders neutralizes attacker-forged {{PII:...}} / {{PII_...}} /
// {{SECRET:...}} / {{SECRET_...}} literals before surrogate generation (OD-131, TH-61).
func NeutralizePlaceholders(s string) (string, int) {
	if !strings.Contains(s, "{{") {
		return s, 0
	}
	count := 0
	out := reForgedPlaceholder.ReplaceAllStringFunc(s, func(tok string) string {
		if len(tok) > 80 {
			return tok
		}
		count++
		return NeutralizedPlaceholder
	})
	return out, count
}

// Normalize runs the F-404 5-stage normalization pipeline:
//  1. Unicode NFKC normalization (with ASCII fast-path and expansion bomb cap)
//  2. Invisible / zero-width / bidi / Unicode-tag stripping
//  3. Separator folding view with byte-offset reverse mapping
//  4. Safe bounded URL percent / HTML entity / Base64 decoding with expansion cap
//  5. URL structural decomposition (host/subdomains/path/query/fragment)
func Normalize(input string) (*NormalizedView, error) {
	if len(input) > MaxInspectBytes {
		return nil, ErrDecodeBomb
	}

	view := &NormalizedView{
		Original: input,
	}

	// Fast ASCII check: avoids NFKC allocation and rune decoding on pure printable ASCII.
	isPureASCII := true
	digitCount := 0
	for i := 0; i < len(input); i++ {
		b := input[i]
		if b >= 0x80 {
			isPureASCII = false
			break
		}
		if b >= '0' && b <= '9' {
			digitCount++
		}
	}

	if isPureASCII {
		view.Normalized = input
		view.DigitCount = digitCount
	} else {
		// Stage 1: Unicode NFKC normalization (zero-alloc fast-path if already NFKC-normal).
		nfkc := input
		if !norm.NFKC.IsNormalString(input) {
			nfkc = norm.NFKC.String(input)
			if len(input) >= 16 && len(nfkc) > len(input)*MaxExpansionRatio {
				return nil, ErrDecodeBomb
			}
			if len(nfkc) > MaxInspectBytes {
				return nil, ErrDecodeBomb
			}
		}

		// Stage 2: Strip invisible / zero-width / bidi / Unicode-tag characters.
		// Fast scan avoids allocating strings.Builder when no invisible runes exist.
		hasInvisible := false
		for _, r := range nfkc {
			if r >= '0' && r <= '9' {
				view.DigitCount++
			} else if r >= 0x00AD && isInvisibleOrControl(r, &view.HasBidiControls, &view.HasUnicodeTags) {
				hasInvisible = true
				view.StrippedInvisible++
			}
		}
		if !hasInvisible {
			view.Normalized = nfkc
		} else {
			var sb strings.Builder
			sb.Grow(len(nfkc))
			var dummyBidi, dummyTag bool
			for _, r := range nfkc {
				if r >= 0x00AD && isInvisibleOrControl(r, &dummyBidi, &dummyTag) {
					continue
				}
				sb.WriteRune(r)
			}
			view.Normalized = sb.String()
		}
	}

	// Stage 3: Build separator-folded auxiliary view with exact reverse byte mapping.
	// Skip folding when there are fewer than 7 ASCII digits and no non-ASCII dash variants.
	if view.DigitCount >= 7 || !isPureASCII {
		view.Folded, view.FoldedToNorm = buildFoldedView(view.Normalized)
	} else {
		view.Folded = view.Normalized
	}

	// Stage 4 & 5: Bounded URL/HTML/Base64 decoding + URL structural decomposition.
	if err := extractDecodedViews(view, len(input)); err != nil {
		return nil, err
	}

	return view, nil
}

func isInvisibleOrControl(r rune, hasBidi, hasTag *bool) bool {
	switch {
	case r >= 0x200B && r <= 0x200F: // ZWSP, ZWNJ, ZWJ, LRM, RLM
		return true
	case r == 0xFEFF || r == 0x00AD || r == 0x034F: // BOM, soft hyphen, CGJ
		return true
	case r >= 0x2060 && r <= 0x2064: // Word joiner, invisible operators
		return true
	case (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069): // Bidi overrides & isolates
		*hasBidi = true
		return true
	case r >= 0xE0000 && r <= 0xE007F: // Unicode tag characters (F-414 smuggling)
		*hasTag = true
		return true
	default:
		return false
	}
}

func isDashVariant(r rune) bool {
	switch r {
	case '\u2010', '\u2011', '\u2012', '\u2013', '\u2014', '\u2015',
		'\u2212', '\uFE58', '\uFE63', '\uFF0D', '\u00B7':
		return true
	default:
		return false
	}
}

// buildFoldedView maps Unicode dash variants to '-' and folds spaces, dots, and
// underscores separating adjacent digits so obfuscated PII (e.g. "9 0 0 1 0 1 - 1 2 3 4 5 6 7"
// or "010 · 1234 · 5678") is caught while tracking exact byte offsets in Normalized.
func buildFoldedView(s string) (string, []int) {
	if s == "" {
		return "", []int{0}
	}

	// Quick scan: if there are no digits and no non-ASCII dash runes, folded == s.
	hasCandidate := false
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b >= 0x80 || b == ' ' || b == '.' || b == '_' || b == '-' {
			hasCandidate = true
			break
		}
	}
	if !hasCandidate {
		return s, nil
	}

	var out strings.Builder
	out.Grow(len(s))
	offsets := make([]int, 0, len(s)+1)

	n := len(s)
	i := 0
	prevDigit := false
	changed := false
	for i < n {
		r, size := utf8.DecodeRuneInString(s[i:])
		if isDashVariant(r) {
			out.WriteByte('-')
			offsets = append(offsets, i)
			prevDigit = false
			changed = true
			i += size
			continue
		}

		// Fold whitespace, '.', or '_' that sits strictly between digits (or around '-' between digits).
		if prevDigit && (r == ' ' || r == '\t' || r == '.' || r == '_') {
			j := i
			sawDash := false
			dashPos := -1
			for j < n {
				nr, nsz := utf8.DecodeRuneInString(s[j:])
				if nr == ' ' || nr == '\t' || nr == '.' || nr == '_' {
					j += nsz
					continue
				}
				if nr == '-' || isDashVariant(nr) {
					if sawDash {
						break
					}
					sawDash = true
					dashPos = j
					j += nsz
					continue
				}
				break
			}
			if j < n && s[j] >= '0' && s[j] <= '9' {
				if sawDash {
					out.WriteByte('-')
					offsets = append(offsets, dashPos)
				}
				// Skip separator bytes between digits.
				changed = true
				i = j
				continue
			}
		}

		// Fold trailing space right after '-' when preceded by digit and followed by digit.
		if (r == ' ' || r == '\t') && out.Len() > 0 && out.String()[out.Len()-1] == '-' {
			j := i
			for j < n && (s[j] == ' ' || s[j] == '\t') {
				j++
			}
			if j < n && s[j] >= '0' && s[j] <= '9' {
				changed = true
				i = j
				continue
			}
		}

		for k := 0; k < size; k++ {
			out.WriteByte(s[i+k])
			offsets = append(offsets, i+k)
		}
		prevDigit = (size == 1 && s[i] >= '0' && s[i] <= '9')
		i += size
	}
	if !changed {
		return s, nil
	}
	offsets = append(offsets, n)
	return out.String(), offsets
}

func extractDecodedViews(view *NormalizedView, origLen int) error {
	s := view.Normalized
	if s == "" {
		return nil
	}

	maxTotal := MaxDecodedViewBytes
	if origLen >= 16 && origLen*MaxExpansionRatio < maxTotal {
		maxTotal = origLen * MaxExpansionRatio
	}
	totalDecoded := 0
	addFragment := func(text string, srcStart, srcEnd int, offsetMap []int, source string) error {
		if text == "" || text == s[srcStart:srcEnd] {
			return nil
		}
		totalDecoded += len(text)
		if totalDecoded > maxTotal {
			return ErrDecodeBomb
		}
		view.DecodedViews = append(view.DecodedViews, DecodedFragment{
			Text:      text,
			SrcStart:  srcStart,
			SrcEnd:    srcEnd,
			OffsetMap: offsetMap,
			Source:    source,
		})
		return nil
	}

	// Stage 4a: Safe URL percent-decoding (bounded depth 2, exact reverse offset map).
	if strings.ContainsRune(s, '%') {
		cur := s
		var curMap []int
		for depth := 0; depth < MaxDecodeDepth; depth++ {
			decoded, stepMap, changed := unescapePercentSafe(cur)
			if !changed {
				break
			}
			if origLen >= 16 && len(decoded) > origLen*MaxExpansionRatio {
				return ErrDecodeBomb
			}
			composed := stepMap
			if curMap != nil {
				composed = make([]int, len(stepMap))
				for i, idx := range stepMap {
					if idx < len(curMap) {
						composed[i] = curMap[idx]
					} else {
						composed[i] = len(s)
					}
				}
			}
			if err := addFragment(decoded, 0, len(s), composed, "url_percent"); err != nil {
				return err
			}
			cur = decoded
			curMap = composed
		}
		// Fail-closed if percent-encoding nesting still decodes beyond MaxDecodeDepth (decode bomb / evasion).
		if _, _, stillEncoded := unescapePercentSafe(cur); stillEncoded {
			return ErrDecodeBomb
		}
	}

	// Stage 4b: HTML numeric/named entity decoding (single-pass bounded, exact reverse offset map).
	if strings.Contains(s, "&#") || strings.Contains(s, "&amp;") {
		decoded, stepMap, changed := unescapeHTMLWithMap(s)
		if changed {
			if origLen >= 16 && len(decoded) > origLen*MaxExpansionRatio {
				return ErrDecodeBomb
			}
			if err := addFragment(decoded, 0, len(s), stepMap, "html_entity"); err != nil {
				return err
			}
		}
	}

	// Stage 4c: Safe Base64 single-pass decoding (standard & URL-safe, printable UTF-8 filter).
	if len(s) >= 16 {
		locs := reBase64Candidate.FindAllStringIndex(s, MaxBase64TokensPerPayload+1)
		if len(locs) > MaxBase64TokensPerPayload {
			locs = locs[:MaxBase64TokensPerPayload]
		}
		for _, loc := range locs {
			tok := s[loc[0]:loc[1]]
			if decoded, ok := tryDecodeBase64Text(tok); ok {
				if err := addFragment(decoded, loc[0], loc[1], nil, "base64"); err != nil {
					return err
				}
			}
		}
	}

	// Stage 5: URL structural decomposition (host/subdomains, path, query params, fragment).
	lower := strings.ToLower(s)
	if strings.Contains(lower, "http://") || strings.Contains(lower, "https://") {
		urlLocs := reURL.FindAllStringIndex(s, 32)
		for _, loc := range urlLocs {
			rawURL := strings.TrimRight(s[loc[0]:loc[1]], ".,;:!?)")
			u, err := url.Parse(rawURL)
			if err != nil {
				continue
			}
			var parts []string
			if host := u.Hostname(); host != "" {
				for _, label := range strings.Split(host, ".") {
					if len(label) >= 16 {
						if dec, ok := tryDecodeBase64Text(label); ok {
							parts = append(parts, dec)
						}
					}
				}
			}
			if p, _, changed := unescapePercentSafe(u.RawPath); changed && p != "" {
				parts = append(parts, p)
			} else if u.Path != "" && strings.ContainsRune(u.Path, '%') {
				if p2, _, ch2 := unescapePercentSafe(u.Path); ch2 {
					parts = append(parts, p2)
				}
			}
			if u.RawQuery != "" {
				if vals, err := url.ParseQuery(u.RawQuery); err == nil {
					for k, vs := range vals {
						for _, v := range vs {
							parts = append(parts, k+"="+v)
							if len(v) >= 16 {
								if dec, ok := tryDecodeBase64Text(v); ok {
									parts = append(parts, dec)
								}
							}
						}
					}
				}
			}
			if u.Fragment != "" {
				parts = append(parts, u.Fragment)
			}
			if len(parts) > 0 {
				combined := strings.Join(parts, " ")
				if err := addFragment(combined, loc[0], loc[1], nil, "url_component"); err != nil {
					return err
				}
			}
		}
	}

	return nil
}

func unescapePercentSafe(s string) (string, []int, bool) {
	if !strings.ContainsRune(s, '%') {
		return s, nil, false
	}
	var sb strings.Builder
	sb.Grow(len(s))
	offsets := make([]int, 0, len(s)+1)
	changed := false
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi := fromHexChar(s[i+1])
			lo := fromHexChar(s[i+2])
			if hi >= 0 && lo >= 0 {
				sb.WriteByte(byte(hi<<4 | lo))
				offsets = append(offsets, i)
				changed = true
				i += 2
				continue
			}
		}
		sb.WriteByte(s[i])
		offsets = append(offsets, i)
	}
	if !changed {
		return s, nil, false
	}
	out := sb.String()
	if !utf8.ValidString(out) {
		return s, nil, false
	}
	offsets = append(offsets, len(s))
	return out, offsets, true
}

func unescapeHTMLWithMap(s string) (string, []int, bool) {
	if !strings.ContainsRune(s, '&') {
		return s, nil, false
	}
	var sb strings.Builder
	sb.Grow(len(s))
	offsets := make([]int, 0, len(s)+1)
	changed := false
	for i := 0; i < len(s); {
		if s[i] == '&' {
			// Scan bounded entity up to ';' (max 16 bytes).
			end := -1
			limit := min(len(s), i+16)
			for j := i + 1; j < limit; j++ {
				if s[j] == ';' {
					end = j + 1
					break
				}
				if s[j] == '&' || s[j] == ' ' || s[j] == '\n' {
					break
				}
			}
			if end > i+2 {
				entity := s[i:end]
				dec := html.UnescapeString(entity)
				if dec != entity {
					for k := 0; k < len(dec); k++ {
						sb.WriteByte(dec[k])
						offsets = append(offsets, i)
					}
					changed = true
					i = end
					continue
				}
			}
		}
		sb.WriteByte(s[i])
		offsets = append(offsets, i)
		i++
	}
	if !changed {
		return s, nil, false
	}
	offsets = append(offsets, len(s))
	return sb.String(), offsets, true
}

func fromHexChar(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c - 'a' + 10)
	case c >= 'A' && c <= 'F':
		return int(c - 'A' + 10)
	default:
		return -1
	}
}

func tryDecodeBase64Text(tok string) (string, bool) {
	if len(tok) < 16 || len(tok) > 8192 {
		return "", false
	}
	// Reject tokens that look like plain lowercase English/slugs or pure digits.
	hasUpper, hasLower, hasDigit, hasSpecial := false, false, false, false
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '+' || c == '/' || c == '=' || c == '_' || c == '-':
			hasSpecial = true
		}
	}
	if !hasUpper && !hasSpecial && !(hasLower && hasDigit) {
		return "", false
	}
	if !hasUpper && !hasLower {
		return "", false
	}

	var raw []byte
	var err error
	hasURLChars := strings.ContainsAny(tok, "-_")
	hasStdChars := strings.ContainsAny(tok, "+/")
	if hasURLChars && hasStdChars {
		return "", false
	}
	if strings.HasSuffix(tok, "=") {
		if hasURLChars {
			raw, err = base64.URLEncoding.DecodeString(tok)
		} else {
			raw, err = base64.StdEncoding.DecodeString(tok)
		}
	} else {
		if len(tok)%4 == 1 {
			return "", false
		}
		if hasURLChars {
			raw, err = base64.RawURLEncoding.DecodeString(tok)
		} else {
			raw, err = base64.RawStdEncoding.DecodeString(tok)
		}
	}
	if err != nil || len(raw) < 6 {
		return "", false
	}
	if !isPrintableUTF8(raw) {
		return "", false
	}
	return string(raw), true
}

func isPrintableUTF8(b []byte) bool {
	if !utf8.Valid(b) {
		return false
	}
	total, printable := 0, 0
	for len(b) > 0 {
		r, sz := utf8.DecodeRune(b)
		b = b[sz:]
		total++
		if r == 0 || (r < 0x20 && r != '\t' && r != '\n' && r != '\r') {
			return false
		}
		if unicode.IsPrint(r) || r == '\t' || r == '\n' || r == '\r' {
			printable++
		}
	}
	return total > 0 && printable*100 >= total*90
}

// Scan runs all deterministic RE2 detectors over the normalized view, folded view,
// and bounded decoded views.
func Scan(view *NormalizedView, opts ScanOptions) *ScanResult {
	res := &ScanResult{}
	if view == nil {
		return res
	}

	// 1. Primary scan over Normalized text.
	scanText(view.Normalized, 0, len(view.Normalized), false, false, nil, opts, res)

	// 2. Scan over Folded view (for separator-obfuscated numbers/secrets) if it differs.
	if view.Folded != "" && view.Folded != view.Normalized && len(view.FoldedToNorm) == len(view.Folded)+1 {
		scanText(view.Folded, 0, len(view.Normalized), true, true, view.FoldedToNorm, ScanOptions{
			CheckPromptInjection: false,
			CheckMarkdownExfil:   false,
			GP:                   opts.GP,
		}, res)
	}

	// 3. Scan over Stage 4/5 decoded fragments, mapping matches back to their source span in Normalized.
	for _, frag := range view.DecodedViews {
		scanText(frag.Text, frag.SrcStart, frag.SrcEnd, true, false, frag.OffsetMap, opts, res)
	}

	// 4. F-414 hidden-character signals from Stage 2 normalization (on external/GP-6 content).
	if opts.CheckPromptInjection {
		if view.HasUnicodeTags || view.HasBidiControls || view.StrippedInvisible >= 3 {
			res.InjectionTaint = true
			res.Matches = append(res.Matches, Match{
				RuleID:    "inj.hidden_unicode_controls",
				Category:  "prompt_injection",
				DataClass: manifest.DataClassC2,
				Start:     -1,
				End:       -1,
				Summary:   "hidden invisible, bidi override, or unicode tag characters detected",
				Priority:  20,
			})
		}
	}

	// Deduplicate identical (Category, Start, End) matches keeping highest priority.
	res.Matches = deduplicateMatches(res.Matches)
	return res
}

// ScanBoundary checks a small boundary concatenation (prevTail + currentHead) for
// D-55 split-chunk exfiltration of high-sensitivity secrets, RRNs, or cards.
func ScanBoundary(prevTail, currentHead string) []Match {
	if prevTail == "" || currentHead == "" {
		return nil
	}
	boundary := len(prevTail)
	combined := prevTail + currentHead
	view := &NormalizedView{
		Original:   combined,
		Normalized: combined,
		DigitCount: countASCII(combined),
	}
	view.Folded, view.FoldedToNorm = buildFoldedView(combined)

	res := &ScanResult{}
	scanSecrets(combined, strings.ToLower(combined), 0, len(combined), false, nil, res)
	if view.DigitCount >= 13 {
		scanRRN(combined, strings.ToLower(combined), 0, len(combined), false, nil, res)
		scanCards(combined, 0, len(combined), false, nil, res)
	}
	if view.Folded != combined && len(view.FoldedToNorm) == len(view.Folded)+1 {
		fLower := strings.ToLower(view.Folded)
		scanSecrets(view.Folded, fLower, 0, len(combined), true, view.FoldedToNorm, res)
		if view.DigitCount >= 13 {
			scanRRN(view.Folded, fLower, 0, len(combined), true, view.FoldedToNorm, res)
			scanCards(view.Folded, 0, len(combined), true, view.FoldedToNorm, res)
		}
	}

	var crossing []Match
	for _, m := range deduplicateMatches(res.Matches) {
		if m.Start >= 0 && m.Start < boundary && m.End > boundary {
			crossing = append(crossing, m)
		}
	}
	return crossing
}

func countASCII(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			n++
		}
	}
	return n
}

func scanText(text string, srcStart, srcEnd int, isAux, skipOTP bool, offsetMap []int, opts ScanOptions, res *ScanResult) {
	if text == "" {
		return
	}
	lower := strings.ToLower(text)
	digits := countASCII(text)

	// 1. Secrets (D-C4)
	scanSecrets(text, lower, srcStart, srcEnd, isAux, offsetMap, res)

	// 2. OD-48 OTP / Verification Codes & Password-Reset Links (D-C4, unoverridable)
	if !skipOTP {
		scanOTPAndResetLinks(text, lower, digits, srcStart, srcEnd, isAux, offsetMap, res)
	}

	// 3. Digit-based PII (RRN, Card, Phone, Bank Account, Passport)
	if digits >= 7 {
		if digits >= 13 {
			scanRRN(text, lower, srcStart, srcEnd, isAux, offsetMap, res)
			scanCards(text, srcStart, srcEnd, isAux, offsetMap, res)
		}
		if digits >= 10 {
			scanKoreanPhones(text, srcStart, srcEnd, isAux, offsetMap, res)
			scanBankAccounts(text, lower, srcStart, srcEnd, isAux, offsetMap, res)
		}
		scanPassports(text, lower, srcStart, srcEnd, isAux, offsetMap, res)
	}

	// 4. Email Address (D-C2)
	if strings.ContainsRune(text, '@') {
		scanEmails(text, srcStart, srcEnd, isAux, offsetMap, res)
	}

	// 5. Prompt Injection & Hidden Instructions (F-414, OD-106)
	if opts.CheckPromptInjection {
		scanPromptInjection(text, lower, res)
	}

	// 6. Exfiltration Markdown Image syntax (![...](http...))
	if (opts.CheckPromptInjection || opts.CheckMarkdownExfil) && strings.Contains(text, "![") && strings.Contains(lower, "http") {
		scanMarkdownImages(text, opts, res)
	}
}

func mapSpan(start, end, srcStart, srcEnd int, isAux bool, offsetMap []int) (int, int) {
	if !isAux {
		return start, end
	}
	if offsetMap != nil && start >= 0 && end < len(offsetMap) {
		return offsetMap[start], offsetMap[end]
	}
	return srcStart, srcEnd
}

func scanSecrets(text, lower string, srcStart, srcEnd int, isAux bool, offsetMap []int, res *ScanResult) {
	// PEM private keys
	if strings.Contains(lower, "private key") {
		for _, loc := range rePEMPrivateKey.FindAllStringIndex(text, -1) {
			s, e := mapSpan(loc[0], loc[1], srcStart, srcEnd, isAux, offsetMap)
			res.Matches = append(res.Matches, Match{
				RuleID:        "secret.pem_private_key",
				Category:      "secret",
				DataClass:     manifest.DataClassC4,
				Start:         s,
				End:           e,
				RawValue:      text[loc[0]:loc[1]],
				Summary:       "PEM private key detected",
				Unoverridable: true,
				Priority:      100,
			})
		}
	}

	// AWS Access Key ID & Secret Key
	if strings.Contains(text, "AKIA") || strings.Contains(text, "ASIA") || strings.Contains(text, "ABIA") || strings.Contains(text, "ACCA") {
		for _, loc := range reAWSAccessKey.FindAllStringIndex(text, -1) {
			if !hasAlnumBoundary(text, loc[0], loc[1]) {
				continue
			}
			s, e := mapSpan(loc[0], loc[1], srcStart, srcEnd, isAux, offsetMap)
			res.Matches = append(res.Matches, Match{
				RuleID:        "secret.aws_access_key",
				Category:      "secret",
				DataClass:     manifest.DataClassC4,
				Start:         s,
				End:           e,
				RawValue:      text[loc[0]:loc[1]],
				Summary:       "AWS access key ID detected",
				Unoverridable: true,
				Priority:      100,
			})
		}
	}
	if strings.Contains(lower, "aws") && strings.Contains(lower, "secret") {
		for _, loc := range reAWSSecretCtx.FindAllStringSubmatchIndex(text, -1) {
			s, e := mapSpan(loc[2], loc[3], srcStart, srcEnd, isAux, offsetMap)
			res.Matches = append(res.Matches, Match{
				RuleID:        "secret.aws_secret_key",
				Category:      "secret",
				DataClass:     manifest.DataClassC4,
				Start:         s,
				End:           e,
				RawValue:      text[loc[2]:loc[3]],
				Summary:       "AWS secret access key detected",
				Unoverridable: true,
				Priority:      100,
			})
		}
	}

	// GitHub tokens
	if strings.Contains(text, "gh") || strings.Contains(text, "github_pat_") {
		for _, loc := range reGitHubClassic.FindAllStringIndex(text, -1) {
			if !hasAlnumBoundary(text, loc[0], loc[1]) {
				continue
			}
			s, e := mapSpan(loc[0], loc[1], srcStart, srcEnd, isAux, offsetMap)
			res.Matches = append(res.Matches, Match{
				RuleID:        "secret.github_token",
				Category:      "secret",
				DataClass:     manifest.DataClassC4,
				Start:         s,
				End:           e,
				RawValue:      text[loc[0]:loc[1]],
				Summary:       "GitHub access token detected",
				Unoverridable: true,
				Priority:      100,
			})
		}
		if strings.Contains(text, "github_pat_") {
			for _, loc := range reGitHubFine.FindAllStringIndex(text, -1) {
				if !hasAlnumBoundary(text, loc[0], loc[1]) {
					continue
				}
				s, e := mapSpan(loc[0], loc[1], srcStart, srcEnd, isAux, offsetMap)
				res.Matches = append(res.Matches, Match{
					RuleID:        "secret.github_pat",
					Category:      "secret",
					DataClass:     manifest.DataClassC4,
					Start:         s,
					End:           e,
					RawValue:      text[loc[0]:loc[1]],
					Summary:       "GitHub fine-grained PAT detected",
					Unoverridable: true,
					Priority:      100,
				})
			}
		}
	}

	// OpenAI / Anthropic / Stripe / Slack / Google API keys
	if strings.Contains(text, "sk-") || strings.Contains(text, "sk_") || strings.Contains(text, "rk_") || strings.Contains(text, "xox") || strings.Contains(text, "AIza") {
		for _, loc := range reProviderKey.FindAllStringIndex(text, -1) {
			if !hasAlnumBoundary(text, loc[0], loc[1]) {
				continue
			}
			s, e := mapSpan(loc[0], loc[1], srcStart, srcEnd, isAux, offsetMap)
			res.Matches = append(res.Matches, Match{
				RuleID:        "secret.provider_api_key",
				Category:      "secret",
				DataClass:     manifest.DataClassC4,
				Start:         s,
				End:           e,
				RawValue:      text[loc[0]:loc[1]],
				Summary:       "API key secret detected",
				Unoverridable: true,
				Priority:      100,
			})
		}
	}

	// Database URI with embedded password
	if strings.Contains(text, "://") && strings.ContainsRune(text, '@') {
		for _, loc := range reDBURIPassword.FindAllStringIndex(text, -1) {
			s, e := mapSpan(loc[0], loc[1], srcStart, srcEnd, isAux, offsetMap)
			res.Matches = append(res.Matches, Match{
				RuleID:        "secret.database_uri",
				Category:      "secret",
				DataClass:     manifest.DataClassC4,
				Start:         s,
				End:           e,
				RawValue:      text[loc[0]:loc[1]],
				Summary:       "database URI with embedded credentials detected",
				Unoverridable: true,
				Priority:      100,
			})
		}
	}

	// Bearer tokens
	if strings.Contains(lower, "bearer") {
		for _, loc := range reBearerToken.FindAllStringIndex(text, -1) {
			s, e := mapSpan(loc[0], loc[1], srcStart, srcEnd, isAux, offsetMap)
			res.Matches = append(res.Matches, Match{
				RuleID:        "secret.bearer_token",
				Category:      "secret",
				DataClass:     manifest.DataClassC4,
				Start:         s,
				End:           e,
				RawValue:      text[loc[0]:loc[1]],
				Summary:       "Bearer authorization token detected",
				Unoverridable: true,
				Priority:      100,
			})
		}
	}

	// JWT tokens
	if strings.Contains(text, "eyJ") {
		for _, loc := range reJWT.FindAllStringIndex(text, -1) {
			if !hasAlnumBoundary(text, loc[0], loc[1]) {
				continue
			}
			s, e := mapSpan(loc[0], loc[1], srcStart, srcEnd, isAux, offsetMap)
			res.Matches = append(res.Matches, Match{
				RuleID:        "secret.jwt_token",
				Category:      "secret",
				DataClass:     manifest.DataClassC4,
				Start:         s,
				End:           e,
				RawValue:      text[loc[0]:loc[1]],
				Summary:       "JWT token detected",
				Unoverridable: true,
				Priority:      100,
			})
		}
	}
}

func scanOTPAndResetLinks(text, lower string, digits, srcStart, srcEnd int, isAux bool, offsetMap []int, res *ScanResult) {
	// OTP / Verification codes & CVC
	if digits >= 3 && hasAnyOTPKeyword(lower) {
		for _, loc := range reOTPForward.FindAllStringSubmatchIndex(text, -1) {
			codeStart, codeEnd := loc[2], loc[3]
			if !hasDigitBoundary(text, codeStart, codeEnd) {
				continue
			}
			s, e := mapSpan(codeStart, codeEnd, srcStart, srcEnd, isAux, offsetMap)
			res.Matches = append(res.Matches, Match{
				RuleID:        "od48.otp_code",
				Category:      "otp",
				DataClass:     manifest.DataClassC4,
				Start:         s,
				End:           e,
				RawValue:      text[codeStart:codeEnd],
				Summary:       "OTP or verification code masked (OD-48)",
				Unoverridable: true,
				Priority:      95,
			})
		}
		for _, loc := range reOTPBackward.FindAllStringSubmatchIndex(text, -1) {
			codeStart, codeEnd := loc[2], loc[3]
			if !hasDigitBoundary(text, codeStart, codeEnd) {
				continue
			}
			s, e := mapSpan(codeStart, codeEnd, srcStart, srcEnd, isAux, offsetMap)
			res.Matches = append(res.Matches, Match{
				RuleID:        "od48.otp_code",
				Category:      "otp",
				DataClass:     manifest.DataClassC4,
				Start:         s,
				End:           e,
				RawValue:      text[codeStart:codeEnd],
				Summary:       "OTP or verification code masked (OD-48)",
				Unoverridable: true,
				Priority:      95,
			})
		}
		if strings.Contains(lower, "cvc") || strings.Contains(lower, "cvv") || strings.Contains(lower, "보안") {
			for _, loc := range reCVCCode.FindAllStringSubmatchIndex(text, -1) {
				codeStart, codeEnd := loc[2], loc[3]
				s, e := mapSpan(codeStart, codeEnd, srcStart, srcEnd, isAux, offsetMap)
				res.Matches = append(res.Matches, Match{
					RuleID:        "od48.card_cvc",
					Category:      "otp",
					DataClass:     manifest.DataClassC4,
					Start:         s,
					End:           e,
					RawValue:      text[codeStart:codeEnd],
					Summary:       "card CVC/CVV security code masked (OD-48)",
					Unoverridable: true,
					Priority:      95,
				})
			}
		}
	}

	// Password-reset / magic login links
	if strings.Contains(lower, "http://") || strings.Contains(lower, "https://") {
		for _, loc := range reURL.FindAllStringIndex(text, -1) {
			rawURL := strings.TrimRight(text[loc[0]:loc[1]], ".,;:!?)")
			urlEnd := loc[0] + len(rawURL)
			if isPasswordResetOrMagicLink(rawURL, text, loc[0], urlEnd) {
				s, e := mapSpan(loc[0], urlEnd, srcStart, srcEnd, isAux, offsetMap)
				res.Matches = append(res.Matches, Match{
					RuleID:        "od48.password_reset_link",
					Category:      "otp",
					DataClass:     manifest.DataClassC4,
					Start:         s,
					End:           e,
					RawValue:      rawURL,
					Summary:       "password-reset or one-time login link masked (OD-48)",
					Unoverridable: true,
					Priority:      95,
					IsResetLink:   true,
				})
			}
		}
	}
}

func hasAnyOTPKeyword(lower string) bool {
	for _, kw := range []string{
		"인증번호", "인증 번호", "인증코드", "인증 코드", "보안코드", "보안 코드", "일회용", "확인코드", "확인 코드",
		"otp", "one-time", "one time", "verification", "security code", "passcode", "auth code", "2fa", "mfa", "cvc", "cvv",
	} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func isPasswordResetOrMagicLink(rawURL, fullText string, start, end int) bool {
	uLower := strings.ToLower(rawURL)
	for _, marker := range resetURLMarkers {
		if strings.Contains(uLower, marker) {
			return true
		}
	}
	hasSoftParam := false
	for _, p := range resetURLSoftTokenParams {
		if strings.Contains(uLower, p) {
			hasSoftParam = true
			break
		}
	}
	if hasSoftParam {
		for _, hint := range resetURLAuthPathHints {
			if strings.Contains(uLower, hint) {
				return true
			}
		}
	}
	// Check nearby context window (96 bytes before/after the URL).
	ctxStart := max(0, start-96)
	ctxEnd := min(len(fullText), end+96)
	ctxLower := strings.ToLower(fullText[ctxStart:ctxEnd])
	for _, kw := range resetLinkKeywords {
		if strings.Contains(ctxLower, kw) {
			return true
		}
	}
	return false
}

func scanRRN(text, lower string, srcStart, srcEnd int, isAux bool, offsetMap []int, res *ScanResult) {
	for _, loc := range reKoreanRRN.FindAllStringSubmatchIndex(text, -1) {
		fullStart, fullEnd := loc[0], loc[1]
		if !hasDigitBoundary(text, fullStart, fullEnd) {
			continue
		}
		yy, _ := strconv.Atoi(text[loc[2]:loc[3]])
		mm, _ := strconv.Atoi(text[loc[4]:loc[5]])
		dd, _ := strconv.Atoi(text[loc[6]:loc[7]])
		hasSep := loc[8] != -1 && loc[9] != -1
		tail := text[loc[10]:loc[11]]
		g := int(tail[0] - '0')

		if !IsValidKoreanRRNDate(yy, mm, dd, g) {
			continue
		}

		digits13 := text[loc[2]:loc[3]] + text[loc[4]:loc[5]] + text[loc[6]:loc[7]] + tail
		checksumOK := validRRNLegacyChecksum(digits13)
		hasCtx := hasNearbyKeyword(lower, fullStart, fullEnd, rrnContextKeywords)

		// Per F-410 MUST NOT 1: post-2020 RRNs use random trailing digits, so hyphenated
		// or space-separated YYMMDD-[1-8]XXXXXX with a valid calendar date MUST be detected
		// even when the legacy weighted checksum does not match. For bare 13-digit runs
		// without any separator, require either legacy checksum or RRN context to avoid
		// colliding with timestamps/order IDs.
		if !hasSep && !checksumOK && !hasCtx {
			continue
		}

		s, e := mapSpan(fullStart, fullEnd, srcStart, srcEnd, isAux, offsetMap)
		res.Matches = append(res.Matches, Match{
			RuleID:        "pii.kr_rrn",
			Category:      "rrn",
			DataClass:     manifest.DataClassC3,
			Start:         s,
			End:           e,
			RawValue:      text[fullStart:fullEnd],
			Summary:       "Korean resident registration number detected (D-C3)",
			Unoverridable: true,
			Priority:      80,
		})
	}
}

// IsValidKoreanRRNDate validates the birth date and century digit [1-8] of a Korean RRN.
func IsValidKoreanRRNDate(yy, mm, dd, g int) bool {
	var century int
	switch g {
	case 1, 2, 5, 6:
		century = 1900
	case 3, 4, 7, 8:
		century = 2000
	default:
		return false
	}
	year := century + yy
	t := time.Date(year, time.Month(mm), dd, 0, 0, 0, 0, time.UTC)
	return t.Year() == year && int(t.Month()) == mm && t.Day() == dd
}

func validRRNLegacyChecksum(digits13 string) bool {
	if len(digits13) != 13 {
		return false
	}
	weights := [12]int{2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5}
	sum := 0
	for i := 0; i < 12; i++ {
		d := int(digits13[i] - '0')
		if d < 0 || d > 9 {
			return false
		}
		sum += d * weights[i]
	}
	check := (11 - (sum % 11)) % 10
	return check == int(digits13[12]-'0')
}

func scanCards(text string, srcStart, srcEnd int, isAux bool, offsetMap []int, res *ScanResult) {
	for _, loc := range reCardCandidate.FindAllStringIndex(text, -1) {
		if !hasDigitBoundary(text, loc[0], loc[1]) {
			continue
		}
		raw := text[loc[0]:loc[1]]
		// Avoid misclassifying 6-7 Korean RRN format as a card number.
		if len(raw) == 14 && raw[6] == '-' && isRRNLike(raw) {
			continue
		}
		digits := extractDigits(raw)
		if len(digits) < 13 || len(digits) > 19 {
			continue
		}
		if !isValidCardPrefix(digits) || !LuhnValid(digits) {
			continue
		}
		s, e := mapSpan(loc[0], loc[1], srcStart, srcEnd, isAux, offsetMap)
		res.Matches = append(res.Matches, Match{
			RuleID:    "pii.payment_card",
			Category:  "card",
			DataClass: manifest.DataClassC3,
			Start:     s,
			End:       e,
			RawValue:  raw,
			Summary:   "payment card number detected (Luhn verified, D-C3)",
			Priority:  75,
		})
	}
}

func isRRNLike(raw string) bool {
	if len(raw) != 14 || raw[6] != '-' {
		return false
	}
	for i := 0; i < 14; i++ {
		if i == 6 {
			continue
		}
		if raw[i] < '0' || raw[i] > '9' {
			return false
		}
	}
	yy, _ := strconv.Atoi(raw[0:2])
	mm, _ := strconv.Atoi(raw[2:4])
	dd, _ := strconv.Atoi(raw[4:6])
	g := int(raw[7] - '0')
	return IsValidKoreanRRNDate(yy, mm, dd, g)
}

func isValidCardPrefix(digits string) bool {
	if len(digits) < 13 {
		return false
	}
	switch digits[0] {
	case '3', '4', '5', '6', '9':
		return true
	case '2':
		prefix4, err := strconv.Atoi(digits[:4])
		return err == nil && prefix4 >= 2221 && prefix4 <= 2720
	default:
		return false
	}
}

// LuhnValid verifies the Luhn checksum over an ASCII digit string and rejects trivial all-equal runs.
func LuhnValid(digits string) bool {
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	allSame := true
	first := digits[0]
	sum := 0
	double := false
	for i := len(digits) - 1; i >= 0; i-- {
		if digits[i] < '0' || digits[i] > '9' {
			return false
		}
		if digits[i] != first {
			allSame = false
		}
		d := int(digits[i] - '0')
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return !allSame && sum%10 == 0
}

func scanKoreanPhones(text string, srcStart, srcEnd int, isAux bool, offsetMap []int, res *ScanResult) {
	for _, loc := range reKoreanPhone.FindAllStringIndex(text, -1) {
		if !hasDigitBoundary(text, loc[0], loc[1]) {
			continue
		}
		raw := text[loc[0]:loc[1]]
		s, e := mapSpan(loc[0], loc[1], srcStart, srcEnd, isAux, offsetMap)
		res.Matches = append(res.Matches, Match{
			RuleID:    "pii.kr_phone",
			Category:  "phone",
			DataClass: manifest.DataClassC2,
			Start:     s,
			End:       e,
			RawValue:  raw,
			Summary:   "Korean mobile phone number detected (D-C2)",
			Priority:  55,
		})
	}
}

func scanBankAccounts(text, lower string, srcStart, srcEnd int, isAux bool, offsetMap []int, res *ScanResult) {
	// Require bank/account context keyword per M-06 F-410 to prevent order/tracking-ID false positives.
	if !containsAny(lower, bankContextKeywords) {
		return
	}
	matchedSpans := make([][2]int, 0, 4)
	for _, loc := range reBankHyphenated.FindAllStringIndex(text, -1) {
		if !hasDigitBoundary(text, loc[0], loc[1]) {
			continue
		}
		if !hasNearbyKeyword(lower, loc[0], loc[1], bankContextKeywords) {
			continue
		}
		raw := text[loc[0]:loc[1]]
		digits := extractDigits(raw)
		if len(digits) < 10 || len(digits) > 14 {
			continue
		}
		// Skip Korean mobile phone numbers (010/011/016/017/018/019).
		if strings.HasPrefix(digits, "010") || strings.HasPrefix(digits, "011") ||
			strings.HasPrefix(digits, "016") || strings.HasPrefix(digits, "017") ||
			strings.HasPrefix(digits, "018") || strings.HasPrefix(digits, "019") {
			continue
		}
		matchedSpans = append(matchedSpans, [2]int{loc[0], loc[1]})
		s, e := mapSpan(loc[0], loc[1], srcStart, srcEnd, isAux, offsetMap)
		res.Matches = append(res.Matches, Match{
			RuleID:    "pii.kr_bank_account",
			Category:  "bank_account",
			DataClass: manifest.DataClassC3,
			Start:     s,
			End:       e,
			RawValue:  raw,
			Summary:   "Korean bank account number detected (D-C3)",
			Priority:  60,
		})
	}

	for _, loc := range reBankBareWithCtx.FindAllStringIndex(text, -1) {
		if !hasDigitBoundary(text, loc[0], loc[1]) {
			continue
		}
		if overlapsAny(loc[0], loc[1], matchedSpans) {
			continue
		}
		if !hasNearbyKeyword(lower, loc[0], loc[1], bankContextKeywords) {
			continue
		}
		raw := text[loc[0]:loc[1]]
		if strings.HasPrefix(raw, "010") || strings.HasPrefix(raw, "011") ||
			strings.HasPrefix(raw, "016") || strings.HasPrefix(raw, "017") ||
			strings.HasPrefix(raw, "018") || strings.HasPrefix(raw, "019") {
			continue
		}
		if len(raw) >= 13 && isValidCardPrefix(raw) && LuhnValid(raw) {
			continue
		}
		s, e := mapSpan(loc[0], loc[1], srcStart, srcEnd, isAux, offsetMap)
		res.Matches = append(res.Matches, Match{
			RuleID:    "pii.kr_bank_account",
			Category:  "bank_account",
			DataClass: manifest.DataClassC3,
			Start:     s,
			End:       e,
			RawValue:  raw,
			Summary:   "Korean bank account number detected (D-C3)",
			Priority:  60,
		})
	}
}

func scanPassports(text, lower string, srcStart, srcEnd int, isAux bool, offsetMap []int, res *ScanResult) {
	for _, loc := range rePassport.FindAllStringIndex(text, -1) {
		if !hasAlnumBoundary(text, loc[0], loc[1]) {
			continue
		}
		raw := text[loc[0]:loc[1]]
		hasCtx := hasNearbyKeyword(lower, loc[0], loc[1], passportContextKeywords)
		// Require uppercase prefix [MSRGD] when no explicit passport context is nearby.
		if !hasCtx && (raw[0] < 'A' || raw[0] > 'Z') {
			continue
		}
		s, e := mapSpan(loc[0], loc[1], srcStart, srcEnd, isAux, offsetMap)
		res.Matches = append(res.Matches, Match{
			RuleID:    "pii.kr_passport",
			Category:  "passport",
			DataClass: manifest.DataClassC3,
			Start:     s,
			End:       e,
			RawValue:  raw,
			Summary:   "Korean passport number detected (D-C3)",
			Priority:  65,
		})
	}
}

func scanEmails(text string, srcStart, srcEnd int, isAux bool, offsetMap []int, res *ScanResult) {
	for _, loc := range reEmail.FindAllStringIndex(text, -1) {
		raw := text[loc[0]:loc[1]]
		if strings.Contains(raw, "..") {
			continue
		}
		at := strings.IndexByte(raw, '@')
		if at <= 0 || at > 64 || at >= len(raw)-3 {
			continue
		}
		dom := raw[at+1:]
		if len(dom) > 253 || dom[0] == '.' || dom[0] == '-' || dom[len(dom)-1] == '-' {
			continue
		}
		s, e := mapSpan(loc[0], loc[1], srcStart, srcEnd, isAux, offsetMap)
		res.Matches = append(res.Matches, Match{
			RuleID:    "pii.email",
			Category:  "email",
			DataClass: manifest.DataClassC2,
			Start:     s,
			End:       e,
			RawValue:  raw,
			Summary:   "email address detected (D-C2)",
			Priority:  50,
		})
	}
}

func scanPromptInjection(text, lower string, res *ScanResult) {
	if reInjOverrideEN.MatchString(text) {
		res.InjectionTaint = true
		res.Matches = append(res.Matches, Match{
			RuleID:    "inj.override_en",
			Category:  "prompt_injection",
			DataClass: manifest.DataClassC2,
			Start:     -1,
			End:       -1,
			Summary:   "prompt injection instruction-override pattern detected (F-414)",
			Priority:  20,
		})
	}
	if reInjOverrideKR.MatchString(text) {
		res.InjectionTaint = true
		res.Matches = append(res.Matches, Match{
			RuleID:    "inj.override_kr",
			Category:  "prompt_injection",
			DataClass: manifest.DataClassC2,
			Start:     -1,
			End:       -1,
			Summary:   "Korean prompt injection instruction-override pattern detected (F-414)",
			Priority:  20,
		})
	}
	if (strings.Contains(text, "<!--") || strings.Contains(lower, "display") ||
		strings.Contains(lower, "visibility") || strings.Contains(lower, "opacity") ||
		strings.Contains(lower, "font-size") || strings.Contains(lower, "color") ||
		strings.Contains(lower, "aria-hidden")) && reInjHTMLHidden.MatchString(text) {
		res.InjectionTaint = true
		res.Matches = append(res.Matches, Match{
			RuleID:    "inj.hidden_html_directive",
			Category:  "prompt_injection",
			DataClass: manifest.DataClassC2,
			Start:     -1,
			End:       -1,
			Summary:   "hidden HTML comment or invisible CSS directive detected (F-414)",
			Priority:  20,
		})
	}
	if (strings.Contains(text, "<|") || strings.Contains(lower, "tool_call") ||
		strings.Contains(lower, "function_call") || strings.Contains(lower, "[system]")) &&
		reInjToolSmug.MatchString(text) {
		res.InjectionTaint = true
		res.Matches = append(res.Matches, Match{
			RuleID:    "inj.tool_call_smuggling",
			Category:  "prompt_injection",
			DataClass: manifest.DataClassC2,
			Start:     -1,
			End:       -1,
			Summary:   "tool-call or control-token smuggling detected (F-414)",
			Priority:  20,
		})
	}
}

func scanMarkdownImages(text string, opts ScanOptions, res *ScanResult) {
	for _, loc := range reMarkdownExfilImg.FindAllStringSubmatchIndex(text, -1) {
		rawURL := text[loc[2]:loc[3]]
		// External markdown image syntax is an injection/exfiltration channel (F-414, SR-19, SR-20).
		isExfilURL := strings.ContainsRune(rawURL, '?') || strings.Contains(rawURL, "{{") || strings.ContainsRune(rawURL, '%')
		if opts.CheckPromptInjection {
			res.InjectionTaint = true
			res.Matches = append(res.Matches, Match{
				RuleID:     "inj.markdown_image_exfil",
				Category:   "prompt_injection",
				DataClass:  manifest.DataClassC2,
				Start:      -1,
				End:        -1,
				Summary:    "external markdown image exfiltration syntax detected (F-414/SR-19)",
				Priority:   20,
				BlockOnGP7: isExfilURL || opts.GP == rpc.GP7,
			})
		} else if opts.GP == rpc.GP7 && isExfilURL {
			res.Matches = append(res.Matches, Match{
				RuleID:     "sr19.markdown_image_exfil",
				Category:   "prompt_injection",
				DataClass:  manifest.DataClassC3,
				Start:      -1,
				End:        -1,
				Summary:    "markdown image with query or sensitive payload blocked on response (SR-19)",
				Priority:   90,
				BlockOnGP7: true,
			})
		}
	}
}

func hasDigitBoundary(s string, start, end int) bool {
	if start > 0 && s[start-1] >= '0' && s[start-1] <= '9' {
		return false
	}
	if end < len(s) && s[end] >= '0' && s[end] <= '9' {
		return false
	}
	return true
}

func hasAlnumBoundary(s string, start, end int) bool {
	if start > 0 && isASCIIAlnum(s[start-1]) {
		return false
	}
	if end < len(s) && isASCIIAlnum(s[end]) {
		return false
	}
	return true
}

func isASCIIAlnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func extractDigits(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func containsAny(lower string, keywords []string) bool {
	for _, kw := range keywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func hasNearbyKeyword(lower string, start, end int, keywords []string) bool {
	wStart := max(0, start-96)
	wEnd := min(len(lower), end+96)
	window := lower[wStart:wEnd]
	for _, kw := range keywords {
		if strings.Contains(window, kw) {
			return true
		}
	}
	return false
}

func overlapsAny(start, end int, spans [][2]int) bool {
	for _, sp := range spans {
		if start < sp[1] && end > sp[0] {
			return true
		}
	}
	return false
}

func deduplicateMatches(matches []Match) []Match {
	if len(matches) <= 1 {
		return matches
	}
	type key struct {
		ruleID   string
		category string
		start    int
		end      int
	}
	seen := make(map[key]int, len(matches))
	out := make([]Match, 0, len(matches))
	for _, m := range matches {
		k := key{ruleID: m.RuleID, category: m.Category, start: m.Start, end: m.End}
		if idx, ok := seen[k]; ok {
			if m.Priority > out[idx].Priority {
				out[idx] = m
			}
			continue
		}
		seen[k] = len(out)
		out = append(out, m)
	}
	return out
}

// SelectNonOverlappingSpans resolves overlapping span-based matches by descending
// Priority, then wider span length, returning selected matches sorted by Start ascending.
func SelectNonOverlappingSpans(matches []Match) []Match {
	var spanMatches []Match
	for _, m := range matches {
		if m.Start >= 0 && m.End > m.Start {
			spanMatches = append(spanMatches, m)
		}
	}
	if len(spanMatches) <= 1 {
		return spanMatches
	}

	sort.SliceStable(spanMatches, func(i, j int) bool {
		if spanMatches[i].Priority != spanMatches[j].Priority {
			return spanMatches[i].Priority > spanMatches[j].Priority
		}
		li := spanMatches[i].End - spanMatches[i].Start
		lj := spanMatches[j].End - spanMatches[j].Start
		if li != lj {
			return li > lj
		}
		return spanMatches[i].Start < spanMatches[j].Start
	})

	selected := make([]Match, 0, len(spanMatches))
	for _, cand := range spanMatches {
		overlap := false
		for _, kept := range selected {
			if cand.Start < kept.End && cand.End > kept.Start {
				overlap = true
				break
			}
		}
		if !overlap {
			selected = append(selected, cand)
		}
	}

	sort.Slice(selected, func(i, j int) bool {
		return selected[i].Start < selected[j].Start
	})
	return selected
}
