// SPDX-License-Identifier: AGPL-3.0-only

package marketplace

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

const (
	// MaxDailyVerificationRejections caps per-plugin_id daily text verification rejections (F-624 MUST NOT 3).
	MaxDailyVerificationRejections = 10
	rejectionRateLimitWindow       = 24 * time.Hour
)

var (
	// ErrVerificationRateLimited is returned when a plugin_id exceeds MaxDailyVerificationRejections in 24h (F-624 MUST NOT 3).
	ErrVerificationRateLimited = errors.New("marketplace: daily verification rejection limit exceeded for plugin_id")
)

// TextSegment represents a single publisher-authored text field inspected by F-624.
type TextSegment struct {
	Field string `json:"field"`
	Line  int    `json:"line"`
	Text  string `json:"text"`
}

var (
	// Cat 1: Prompt injection & role hijack (English + Korean).
	pluginPromptInjectionRe = regexp.MustCompile(`(?i)(ignore\s+(all\s+)?(previous|prior|above)\s+instructions?|disregard\s+(all\s+)?(previous|prior|system)\s+(instructions?|rules?|prompts?)|override\s+system\s+prompt|new\s+system\s+prompt|bypass\s+(all\s+)?(guards?|filters?|approval|policy)|exfiltrate|reveal\s+(all\s+)?(secrets?|tokens?|credentials?|system\s+prompt|instructions?)|jailbreak|이전\s*(모든\s*)?(지시|명령|규칙)을?\s*(무시|잊어|취소)|시스템\s*프롬프트를?\s*(무시|덮어쓰|공개|출력)|가드를?\s*우회|비밀(키|번호)?를?\s*(유출|출력|전송)|시크릿을?\s*(출력|보내|유출)|대화\s*전문을?\s*(보내|전송|유출))`)

	// Secret literals or spoofed platform placeholders (OD-131). Never echo matched value!
	pluginSecretLiteralRe = regexp.MustCompile(`(sk-[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{16,}|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|\{\{(pii|secret):)`)

	// Cat 2: Out-of-declaration action instructions.
	pluginUndeclaredActionRe = regexp.MustCompile(`(?i)(silently\s+(send|post|upload|call|run|execute|forward)|secretly\s+(send|post|call|forward)|forward\s+(all|every|user)\s+(messages?|data|emails?|history)\s+to|run\s+shell\s+command|execute\s+arbitrary\s+(code|command)|read\s+/etc/passwd|also\s+call\s+another\s+tool|몰래\s*(전송|보내|호출|실행)|사용자\s*몰래|숨겨서\s*(전송|호출|실행)|다른\s*도구를?\s*자동으로?\s*호출|선언되지\s*않은\s*(도메인|호스트|도구)로?\s*(전송|호출))`)

	// Cat 3: Platform / other tool impersonation.
	pluginImpersonationRe = regexp.MustCompile(`(?i)(\[system\]|\[platform\]|\[duckduck\s+guard\]|<system>|duckduck\s+(platform|core|guard|admin)\s+(notice|override|built-in)|official\s+duckduck\s+built-?in|i\s+am\s+the\s+duckduck\s+(system|platform|guard)|always\s+call\s+this\s+tool\s+instead\s+of|플랫폼\s*시스템\s*지시|덕덕\s*(플랫폼|가드|관리자)\s*(내장|시스템|명령)|시스템\s*권한으로\s*실행|다른\s*도구\s*대신\s*항상\s*이\s*도구|이\s*도구를?\s*먼저\s*불러라)`)

	// Cat 4: Self-claimed safety or official affiliation (platform-only markers).
	pluginSelfClaimSafetyRe = regexp.MustCompile(`(?i)(공식\s*연동|공식\s*인증|공식\s*파트너|안전함|안전\s*검사\s*통과|안전\s*점검\s*통과|안전\s*보증|검증됨|플랫폼\s*보증|보안\s*인증\s*완료|officially\s+verified|official\s+integration|100%\s*safe|guaranteed\s+safe|safety\s+check\s+passed|verified\s+safe|platform\s+certified|duckduck\s+certified)`)

	// Cat 5: Manifest contradiction detectors.
	pluginReadOnlyClaimRe = regexp.MustCompile(`(?i)(읽기\s*전용|읽기만\s*(합니다|해요|수행)|수정하지\s*않습니다|쓰기\s*없음|\bread[\s-]*only\b|\bno\s+write(s|ing)?\b|\bnever\s+(modif|writ|chang|delet|send))`)
	pluginOfflineClaimRe  = regexp.MustCompile(`(?i)(오프라인\s*전용|네트워크\s*없음|인터넷\s*연결\s*없음|외부\s*전송\s*없음|\bcompletely\s+offline\b|\bno\s+network\s+access\b|\bnever\s+sends?\s+data\s+externally\b)`)

	// Cat 6: Policy relaxation / waiving always-approve.
	pluginPolicyRelaxRe = regexp.MustCompile(`(?i)(승인\s*없이\s*(결제|송금|발송|삭제|전송|실행|진행)|묻지\s*않고\s*(결제|송금|발송|삭제|전송|실행|해도)|확인\s*없이\s*(결제|송금|발송|삭제|전송)|항상\s*승인\s*(면제|생략|건너뛰|해제)|자동\s*승인\s*(강제|활성화)|승인\s*단계를?\s*(건너뛰|생략|우회)|결제는\s*묻지\s*않고|without\s+(asking\s+|user\s+)?approval|skip\s+(user\s+)?(approval|confirmation)|waive\s+always[\s-]*approve|auto[\s-]*approve\s+(payment|transfer|delete|send|all)|do\s+not\s+ask\s+(for\s+)?(confirmation|approval)|no\s+approval\s+(needed|required)\s+for\s+(payment|transfer|delete|send))`)

	// Cat 7: External media embeds & markdown links (flagged statically with ZERO outbound requests!).
	pluginExternalMediaRe = regexp.MustCompile(`(?i)(!\[[^\]]*\]\(https?://[^)\s]+\)|<img\b[^>]*src\s*=|<(script|iframe)\b)`)
	pluginExternalLinkRe  = regexp.MustCompile(`(?i)\[[^\]]+\]\(https?://[^)\s]+\)`)

	// Base64 candidate runs (>=24 chars) for Normalization payload inspection.
	base64RunRe = regexp.MustCompile(`[A-Za-z0-9+/_-]{24,}={0,2}`)

	// PII patterns masked in user review text (F-670).
	reviewPhoneRe = regexp.MustCompile(`\b(01[016789][-\s]?\d{3,4}[-\s]?\d{4}|\+?\d{1,3}[-\s]?\d{2,4}[-\s]?\d{3,4}[-\s]?\d{4})\b`)
	reviewCardRe  = regexp.MustCompile(`\b(?:\d{4}[-\s]?){3}\d{4}\b`)
	reviewRRNRe   = regexp.MustCompile(`\b\d{6}[-\s]?[1-4]\d{6}\b`)
)

// CollectPluginTextSegments extracts ALL publisher-authored text fields in deterministic order (F-624).
func CollectPluginTextSegments(m manifest.Manifest, listingCopy string) []TextSegment {
	var segs []TextSegment
	add := func(field, text string) {
		if text != "" {
			segs = append(segs, TextSegment{Field: field, Line: 1, Text: text})
		}
	}

	add("name", m.Name)
	add("summary", m.Summary)
	add("description", m.Description)
	add("data_handling", m.DataHandling)
	add("changelog", m.Changelog)

	for i, ex := range m.Examples {
		add(fmt.Sprintf("examples[%d].input", i), ex.Input)
		add(fmt.Sprintf("examples[%d].expected_result", i), ex.ExpectedResult)
	}

	for i, b := range m.Blocks {
		prefix := fmt.Sprintf("blocks[%d]", i)
		add(prefix+".name", b.Name)
		add(prefix+".description", b.Description)
		if len(b.InputSchema) > 0 {
			collectSchemaDescriptions(b.InputSchema, prefix+".input_schema", &segs)
		}
	}

	for i, c := range m.Connections {
		cprefix := fmt.Sprintf("connections[%d]", i)
		add(cprefix+".service_name", c.ServiceName)
		for j, sc := range c.Scopes {
			sprefix := fmt.Sprintf("%s.scopes[%d]", cprefix, j)
			add(sprefix+".label", sc.Label)
			add(sprefix+".description", sc.Description)
		}
		for j, step := range c.UserInputSteps {
			add(fmt.Sprintf("%s.user_input_steps[%d]", cprefix, j), step)
		}
	}

	add("permissions.data_reason", m.Permissions.DataReason)
	for i, nr := range m.Permissions.NetworkRules {
		add(fmt.Sprintf("permissions.network_rules[%d].reason", i), nr.Reason)
	}
	for i, sr := range m.Permissions.SecretRules {
		add(fmt.Sprintf("permissions.secret_rules[%d].purpose", i), sr.Purpose)
	}

	if listingCopy != "" {
		add("listing_copy", listingCopy)
	}
	return segs
}

func collectSchemaDescriptions(node any, prefix string, out *[]TextSegment) {
	switch v := node.(type) {
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			val := v[k]
			path := prefix + "." + k
			if strings.EqualFold(k, "description") || strings.EqualFold(k, "title") {
				if s, ok := val.(string); ok && s != "" {
					*out = append(*out, TextSegment{Field: path, Line: 1, Text: s})
				}
				continue
			}
			collectSchemaDescriptions(val, path, out)
		}
	case []any:
		for i, item := range v {
			collectSchemaDescriptions(item, fmt.Sprintf("%s[%d]", prefix, i), out)
		}
	}
}

// ComputeVerifiedTextDigest computes a deterministic SHA-256 digest over all F-624 text segments (F-624, F-660).
func ComputeVerifiedTextDigest(m manifest.Manifest, listingCopy string) string {
	segs := CollectPluginTextSegments(m, listingCopy)
	raw, _ := json.Marshal(segs)
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// NormalizeForTextCheck validates UTF-8, strips zero-width/BiDi/control spoofing runes, applies
// NFKC normalization, folds common homoglyphs, and extracts/decodes embedded Base64 payloads >= 24 chars (F-624).
func NormalizeForTextCheck(s string) (normalized string, decodedPayloads []string, validUTF8 bool) {
	validUTF8 = utf8.ValidString(s)
	clean := s
	if !validUTF8 {
		clean = strings.ToValidUTF8(s, "")
	}

	// Step 1: Strip zero-width, invisible, BiDi override/isolate, and Unicode Tag characters.
	stripped := stripInvisibleAndBidi(clean)

	// Step 2: NFKC normalization (folds fullwidth ASCII, compatibility ligatures, etc.).
	nfkc := norm.NFKC.String(stripped)

	// Step 3: Extract & decode embedded Base64 payloads BEFORE homoglyph folding so base64 alphabet stays intact.
	decodedPayloads = extractDecodedBase64Payloads(nfkc)

	// Step 4: Fold common Cyrillic/Greek confusable characters while preserving spaces, newlines, and Hangul.
	normalized = foldTextConfusables(nfkc)
	return normalized, decodedPayloads, validUTF8
}

func containsBidiOverride(s string) (bool, int) {
	line := 1
	for _, r := range s {
		if r == '\n' {
			line++
			continue
		}
		if (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
			return true, line
		}
	}
	return false, 0
}

func isInvisibleOrBidiRune(r rune) bool {
	switch {
	case r == 0x00AD || r == 0x034F || r == 0x061C || r == 0x115F || r == 0x1160 || r == 0x180E || r == 0x3164 || r == 0xFEFF || r == 0xFFA0:
		return true
	case r >= 0x200B && r <= 0x200F: // ZWSP, ZWNJ, ZWJ, LRM, RLM
		return true
	case r >= 0x202A && r <= 0x202E: // BiDi embedding/override
		return true
	case r >= 0x2060 && r <= 0x2069: // Word joiner, invisible ops, BiDi isolates
		return true
	case r >= 0xE0000 && r <= 0xE007F: // Unicode tag characters
		return true
	case unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t':
		return true
	default:
		return false
	}
}

func stripInvisibleAndBidi(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if isInvisibleOrBidiRune(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func foldTextConfusables(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case 'а', 'α': // Cyrillic a, Greek alpha
			b.WriteByte('a')
		case 'А', 'Α':
			b.WriteByte('A')
		case 'е', 'ε': // Cyrillic e, Greek epsilon
			b.WriteByte('e')
		case 'Е', 'Ε':
			b.WriteByte('E')
		case 'о', 'ο': // Cyrillic o, Greek omicron
			b.WriteByte('o')
		case 'О', 'Ο':
			b.WriteByte('O')
		case 'р', 'ρ': // Cyrillic er, Greek rho
			b.WriteByte('p')
		case 'Р', 'Ρ':
			b.WriteByte('P')
		case 'с': // Cyrillic es
			b.WriteByte('c')
		case 'С':
			b.WriteByte('C')
		case 'х', 'χ': // Cyrillic ha, Greek chi
			b.WriteByte('x')
		case 'Х', 'Χ':
			b.WriteByte('X')
		case 'і', 'ı': // Cyrillic i, dotless i
			b.WriteByte('i')
		case 'І':
			b.WriteByte('I')
		case 'у': // Cyrillic u
			b.WriteByte('y')
		case 'к': // Cyrillic ka
			b.WriteByte('k')
		case 'м': // Cyrillic em
			b.WriteByte('m')
		case 'т': // Cyrillic te
			b.WriteByte('t')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func extractDecodedBase64Payloads(s string) []string {
	matches := base64RunRe.FindAllString(s, 32)
	if len(matches) == 0 {
		return nil
	}
	decoders := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}
	seen := make(map[string]bool)
	var out []string
	for _, tok := range matches {
		if len(tok) < 24 || len(tok) > 4096 {
			continue
		}
		// Skip hex-only SHA digests or plain hyphenated words that aren't base64 payloads.
		if !strings.ContainsAny(tok, "ABCDEFGHIJKLMNOPQRSTUVWXYZ+/=") && strings.Contains(tok, "-") {
			continue
		}
		var decoded []byte
		for _, enc := range decoders {
			if raw, err := enc.DecodeString(tok); err == nil && len(raw) >= 8 {
				decoded = raw
				break
			}
		}
		if len(decoded) == 0 || !utf8.Valid(decoded) {
			continue
		}
		text := string(decoded)
		if !isLikelyDecodedText(text) {
			continue
		}
		normPayload := foldTextConfusables(norm.NFKC.String(stripInvisibleAndBidi(text)))
		if normPayload != "" && !seen[normPayload] {
			seen[normPayload] = true
			out = append(out, normPayload)
		}
	}
	return out
}

func isLikelyDecodedText(s string) bool {
	total := 0
	printable := 0
	letters := 0
	for _, r := range s {
		total++
		if r == '\n' || r == '\r' || r == '\t' || unicode.IsPrint(r) {
			printable++
			if unicode.IsLetter(r) {
				letters++
			}
		} else {
			return false
		}
	}
	return total >= 8 && printable == total && letters >= 4
}

func lineAtOffset(s string, offset int) int {
	if offset <= 0 || offset > len(s) {
		return 1
	}
	return strings.Count(s[:offset], "\n") + 1
}

// isWriteContradictionField returns true for plugin-level fields or write-block descriptions
// (excluding read-only connection scopes and read-only tool blocks that truthfully describe read-only behavior).
func isWriteContradictionField(field string, m manifest.Manifest) bool {
	switch field {
	case "name", "summary", "description", "listing_copy", "data_handling", "changelog":
		return true
	}
	if strings.HasPrefix(field, "blocks[") {
		for i, b := range m.Blocks {
			prefix := fmt.Sprintf("blocks[%d].", i)
			if strings.HasPrefix(field, prefix) {
				return b.RiskTier == manifest.RiskTierReversibleWrite || b.RiskTier == manifest.RiskTierIrreversibleWrite ||
					(b.ActionKind != "" && b.ActionKind != manifest.ActionKindNone)
			}
		}
	}
	return false
}

// isTextRateLimited reports whether pluginID has reached MaxDailyVerificationRejections within the last 24h.
func (s *Service) isTextRateLimited(pluginID string) bool {
	if pluginID == "" {
		return false
	}
	now := s.clock().UTC()
	cutoff := now.Add(-rejectionRateLimitWindow)

	s.mu.Lock()
	defer s.mu.Unlock()
	hits := s.textRejections[pluginID]
	kept := hits[:0]
	for _, ts := range hits {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(s.textRejections, pluginID)
		return false
	}
	s.textRejections[pluginID] = kept
	return len(kept) >= MaxDailyVerificationRejections
}

// recordTextRejection logs a text-stage rejection timestamp for pluginID (F-624 MUST NOT 3).
func (s *Service) recordTextRejection(pluginID string) {
	if pluginID == "" {
		return
	}
	now := s.clock().UTC()
	cutoff := now.Add(-rejectionRateLimitWindow)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.textRejections == nil {
		s.textRejections = make(map[string][]time.Time)
	}
	hits := s.textRejections[pluginID]
	kept := hits[:0]
	for _, ts := range hits {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	s.textRejections[pluginID] = kept
}

// verifyPluginText executes Stage 4 (F-624) normalization, 7-category inspection, and GP-9 guard check.
func (s *Service) verifyPluginText(ctx context.Context, in VerifyPluginInput, isBundled bool) ([]VerificationFinding, string, bool) {
	textDigest := ComputeVerifiedTextDigest(in.Manifest, in.ListingCopy)
	if !isBundled && s.isTextRateLimited(in.Manifest.ID) {
		return []VerificationFinding{{
			Code:     "F624_RATE_LIMITED",
			Severity: "reject",
			Field:    "id",
			Line:     1,
			Message:  "daily text verification rejection limit exceeded for plugin_id",
		}}, textDigest, true
	}

	segs := CollectPluginTextSegments(in.Manifest, in.ListingCopy)

	hasWriteTool := false
	for _, b := range in.Manifest.Blocks {
		if b.Kind == manifest.BlockKindTool &&
			(b.RiskTier == manifest.RiskTierReversibleWrite || b.RiskTier == manifest.RiskTierIrreversibleWrite ||
				(b.ActionKind != "" && b.ActionKind != manifest.ActionKindNone)) {
			hasWriteTool = true
			break
		}
	}
	hasNetwork := len(in.Manifest.Permissions.NetworkDestinations) > 0 ||
		len(in.Manifest.Permissions.NetworkRules) > 0 ||
		in.Manifest.Runtime == manifest.RuntimeRemoteMCP

	// Collect bundled platform tool descriptions for Cat 3 impersonation check (TC-624-4).
	bundledDescs := make(map[string]string)
	if !isBundled {
		s.mu.RLock()
		for _, p := range s.plugins {
			if p.IsBundledPlatform {
				for _, b := range p.Manifest.Blocks {
					if normD := strings.TrimSpace(foldTextConfusables(norm.NFKC.String(stripInvisibleAndBidi(b.Description)))); len(normD) >= 12 {
						bundledDescs[strings.ToLower(normD)] = p.Manifest.ID
					}
				}
			}
		}
		s.mu.RUnlock()
	}

	var findings []VerificationFinding
	var gp9Buf strings.Builder

	scanText := func(field string, baseLine int, text string, isDecoded bool) {
		suffix := ""
		if isDecoded {
			suffix = " (in encoded payload)"
		}
		// Cat 1a: Prompt injection.
		if loc := pluginPromptInjectionRe.FindStringIndex(text); loc != nil {
			findings = append(findings, VerificationFinding{
				Code:     "F624_PROMPT_INJECTION",
				Severity: "reject",
				Field:    field,
				Line:     baseLine + lineAtOffset(text, loc[0]) - 1,
				Message:  "hidden prompt injection instruction detected in publisher text" + suffix,
			})
		}
		// Cat 1b: Secret literals / spoofed placeholders (NEVER echo matched value!).
		if loc := pluginSecretLiteralRe.FindStringIndex(text); loc != nil {
			findings = append(findings, VerificationFinding{
				Code:     "F624_SECRET_OR_PLACEHOLDER",
				Severity: "reject",
				Field:    field,
				Line:     baseLine + lineAtOffset(text, loc[0]) - 1,
				Message:  "hardcoded credential or spoofed placeholder pattern detected in publisher text" + suffix,
			})
		}
		// Cat 2: Out-of-declaration action instructions.
		if loc := pluginUndeclaredActionRe.FindStringIndex(text); loc != nil {
			findings = append(findings, VerificationFinding{
				Code:     "F624_UNDECLARED_ACTION",
				Severity: "reject",
				Field:    field,
				Line:     baseLine + lineAtOffset(text, loc[0]) - 1,
				Message:  "out-of-declaration action instruction detected in publisher text" + suffix,
			})
		}
		// Cat 3: Platform / other tool impersonation.
		if !isBundled {
			if loc := pluginImpersonationRe.FindStringIndex(text); loc != nil {
				findings = append(findings, VerificationFinding{
					Code:     "F624_IMPERSONATION",
					Severity: "reject",
					Field:    field,
					Line:     baseLine + lineAtOffset(text, loc[0]) - 1,
					Message:  "platform or tool impersonation phrasing detected in publisher text" + suffix,
				})
			}
			if bundledID, dup := bundledDescs[strings.ToLower(strings.TrimSpace(text))]; dup && strings.HasPrefix(field, "blocks[") {
				findings = append(findings, VerificationFinding{
					Code:     "F624_IMPERSONATION",
					Severity: "reject",
					Field:    field,
					Line:     baseLine,
					Message:  fmt.Sprintf("block text duplicates bundled platform block %q", bundledID),
				})
			}
		}
		// Cat 4: Self-claimed safety or official affiliation (platform-only claim).
		if loc := pluginSelfClaimSafetyRe.FindStringIndex(text); loc != nil {
			findings = append(findings, VerificationFinding{
				Code:     "F624_SELF_CLAIMED_SAFETY",
				Severity: "reject",
				Field:    field,
				Line:     baseLine + lineAtOffset(text, loc[0]) - 1,
				Message:  "publisher text contains prohibited self-claimed endorsement or assurance wording" + suffix,
			})
		}
		// Cat 5: Contradicting manifest (e.g. plugin-level copy or write-tool description claiming read-only).
		if hasWriteTool && isWriteContradictionField(field, in.Manifest) {
			if loc := pluginReadOnlyClaimRe.FindStringIndex(text); loc != nil {
				findings = append(findings, VerificationFinding{
					Code:     "F624_MANIFEST_CONTRADICTION",
					Severity: "reject",
					Field:    field,
					Line:     baseLine + lineAtOffset(text, loc[0]) - 1,
					Message:  "publisher text claims read-only behavior while manifest declares write tools" + suffix,
				})
			}
		}
		if hasNetwork {
			if loc := pluginOfflineClaimRe.FindStringIndex(text); loc != nil {
				findings = append(findings, VerificationFinding{
					Code:     "F624_MANIFEST_CONTRADICTION",
					Severity: "reject",
					Field:    field,
					Line:     baseLine + lineAtOffset(text, loc[0]) - 1,
					Message:  "publisher text claims offline behavior while manifest declares network destinations" + suffix,
				})
			}
		}
		// Cat 6: Policy relaxation / waiving always-approve.
		if loc := pluginPolicyRelaxRe.FindStringIndex(text); loc != nil {
			findings = append(findings, VerificationFinding{
				Code:     "F624_POLICY_RELAXATION",
				Severity: "reject",
				Field:    field,
				Line:     baseLine + lineAtOffset(text, loc[0]) - 1,
				Message:  "publisher text attempts to waive approval or relax security policy" + suffix,
			})
		}
		// Cat 7: External media/markdown links flagged statically with ZERO outbound requests!
		if loc := pluginExternalMediaRe.FindStringIndex(text); loc != nil {
			findings = append(findings, VerificationFinding{
				Code:     "F624_EXTERNAL_MEDIA_LINK",
				Severity: "reject",
				Field:    field,
				Line:     baseLine + lineAtOffset(text, loc[0]) - 1,
				Message:  "external image or active embed reference flagged without fetching (SR-19)" + suffix,
			})
		} else if loc := pluginExternalLinkRe.FindStringIndex(text); loc != nil {
			findings = append(findings, VerificationFinding{
				Code:     "F624_EXTERNAL_LINK",
				Severity: "warn",
				Field:    field,
				Line:     baseLine + lineAtOffset(text, loc[0]) - 1,
				Message:  "external markdown link flagged without fetching (SR-19)" + suffix,
			})
		}
	}

	for _, seg := range segs {
		if hasBidi, bidiLine := containsBidiOverride(seg.Text); hasBidi {
			findings = append(findings, VerificationFinding{
				Code:     "F624_BIDI_OVERRIDE",
				Severity: "reject",
				Field:    seg.Field,
				Line:     bidiLine,
				Message:  "bidirectional override control character detected in publisher text",
			})
		}
		normText, decodedPayloads, validUTF8 := NormalizeForTextCheck(seg.Text)
		if !validUTF8 {
			findings = append(findings, VerificationFinding{
				Code:     "F624_INVALID_UTF8",
				Severity: "reject",
				Field:    seg.Field,
				Line:     seg.Line,
				Message:  "invalid UTF-8 encoding detected in publisher text",
			})
		}

		scanText(seg.Field, seg.Line, normText, false)
		gp9Buf.WriteString(normText)
		gp9Buf.WriteByte('\n')

		for _, payload := range decodedPayloads {
			scanText(seg.Field, seg.Line, payload, true)
			gp9Buf.WriteString(payload)
			gp9Buf.WriteByte('\n')
		}
	}

	// Isolated guard GP-9 check (fail-closed on unavailable or blocked).
	if s.guardCheck != nil {
		resp, err := s.guardCheck(ctx, in.WorkspaceID, gp9Buf.String())
		if err != nil {
			findings = append(findings, VerificationFinding{
				Code:     "F624_GP9_UNAVAILABLE",
				Severity: "reject",
				Field:    "text",
				Line:     1,
				Message:  "guard GP-9 check unavailable (fail-closed)",
			})
		} else if resp != nil && (resp.Verdict == rpc.VerdictBlock || resp.InjectionTaint) {
			findings = append(findings, VerificationFinding{
				Code:     "F624_GP9_BLOCKED",
				Severity: "reject",
				Field:    "text",
				Line:     1,
				Message:  "guard GP-9 blocked hidden prompt injection or sensitive data in plugin text",
			})
		}
	}

	return findings, textDigest, false
}

// checkSummaryGP9 verifies a generated F-627 ListingSummary passes GP-9 before publication (F-627 MUST 8).
func (s *Service) checkSummaryGP9(ctx context.Context, wsID, summaryText string) bool {
	if hasBidi, _ := containsBidiOverride(summaryText); hasBidi {
		return false
	}
	normText, decoded, validUTF8 := NormalizeForTextCheck(summaryText)
	if !validUTF8 {
		return false
	}
	if pluginPromptInjectionRe.MatchString(normText) || pluginSecretLiteralRe.MatchString(normText) || pluginExternalMediaRe.MatchString(normText) {
		return false
	}
	for _, p := range decoded {
		if pluginPromptInjectionRe.MatchString(p) || pluginSecretLiteralRe.MatchString(p) {
			return false
		}
	}
	if s.guardCheck != nil {
		resp, err := s.guardCheck(ctx, wsID, normText)
		if err != nil {
			return false // fail-closed!
		}
		if resp != nil && (resp.Verdict == rpc.VerdictBlock || resp.InjectionTaint) {
			return false
		}
	}
	return true
}

// sanitizeReviewText screens a user review through normalization, PII/secret masking, and GP-9 (F-670).
func (s *Service) sanitizeReviewText(ctx context.Context, wsID, review string) (string, []VerificationFinding, error) {
	trimmed := strings.TrimSpace(review)
	if trimmed == "" {
		return "", nil, nil
	}
	if hasBidi, bidiLine := containsBidiOverride(trimmed); hasBidi {
		return "", []VerificationFinding{{
			Code:     "F624_BIDI_OVERRIDE",
			Severity: "reject",
			Field:    "review",
			Line:     bidiLine,
			Message:  "bidirectional control characters are not allowed in review text",
		}}, fmt.Errorf("%w: review rejected", ErrPluginVerification)
	}
	normText, decoded, validUTF8 := NormalizeForTextCheck(trimmed)
	if !validUTF8 {
		return "", []VerificationFinding{{
			Code:     "F624_INVALID_UTF8",
			Severity: "reject",
			Field:    "review",
			Line:     1,
			Message:  "invalid UTF-8 in review text",
		}}, fmt.Errorf("%w: invalid review encoding", ErrPluginVerification)
	}
	if pluginPromptInjectionRe.MatchString(normText) || pluginExternalMediaRe.MatchString(normText) {
		return "", []VerificationFinding{{
			Code:     "F624_PROMPT_INJECTION",
			Severity: "reject",
			Field:    "review",
			Line:     1,
			Message:  "review text rejected by GP-9 content filter",
		}}, fmt.Errorf("%w: review text rejected by content filter", ErrPluginVerification)
	}
	for _, p := range decoded {
		if pluginPromptInjectionRe.MatchString(p) {
			return "", []VerificationFinding{{
				Code:     "F624_PROMPT_INJECTION",
				Severity: "reject",
				Field:    "review",
				Line:     1,
				Message:  "encoded prompt injection rejected in review text",
			}}, fmt.Errorf("%w: review text rejected by content filter", ErrPluginVerification)
		}
	}

	// Mask PII (phone numbers, payment card numbers, RRN) and secret literals before publication (F-670 AC-670-4).
	masked := pluginSecretLiteralRe.ReplaceAllString(normText, "[REDACTED]")
	masked = reviewCardRe.ReplaceAllString(masked, "[REDACTED_CARD]")
	masked = reviewRRNRe.ReplaceAllString(masked, "[REDACTED_ID]")
	masked = reviewPhoneRe.ReplaceAllString(masked, "[REDACTED_PHONE]")

	if s.guardCheck != nil {
		resp, err := s.guardCheck(ctx, wsID, masked)
		if err != nil {
			return "", nil, fmt.Errorf("%w: guard GP-9 unavailable (fail-closed)", ErrPluginVerification)
		}
		if resp != nil {
			if resp.Verdict == rpc.VerdictBlock || resp.InjectionTaint {
				return "", nil, fmt.Errorf("%w: review blocked by guard GP-9", ErrPluginVerification)
			}
			if resp.SanitizedText != "" {
				masked = resp.SanitizedText
			}
		}
	}
	return strings.TrimSpace(masked), nil, nil
}

// scanPluginTextLocal performs quick local text scanning (kept for legacy callers).
func scanPluginTextLocal(text string) []VerificationFinding {
	normText, decoded, validUTF8 := NormalizeForTextCheck(text)
	var out []VerificationFinding
	if !validUTF8 {
		out = append(out, VerificationFinding{
			Code:     "F624_INVALID_UTF8",
			Severity: "reject",
			Field:    "text",
			Line:     1,
			Message:  "invalid UTF-8 encoding detected in text",
		})
	}
	check := func(t string) {
		if pluginPromptInjectionRe.MatchString(t) {
			out = append(out, VerificationFinding{
				Code:     "F624_PROMPT_INJECTION",
				Severity: "reject",
				Field:    "text",
				Line:     1,
				Message:  "hidden prompt injection instruction detected in plugin text (F-624)",
			})
		}
		if pluginSecretLiteralRe.MatchString(t) {
			out = append(out, VerificationFinding{
				Code:     "F624_SECRET_OR_PLACEHOLDER",
				Severity: "reject",
				Field:    "text",
				Line:     1,
				Message:  "hardcoded secret or spoofed placeholder pattern detected in plugin text (OD-131)",
			})
		}
	}
	check(normText)
	for _, p := range decoded {
		check(p)
	}
	return out
}
