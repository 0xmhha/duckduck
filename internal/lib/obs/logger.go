// SPDX-License-Identifier: AGPL-3.0-only

// Package obs implements DuckDuck's allowlist-enforced structured operational logger
// (CP-11, ADR-012, ADR-035, QA-12) and lightweight Prometheus text exposition metrics.
package obs

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
)

// RedactedPlaceholder replaces any non-allowlisted attribute value or secret/PII match.
const RedactedPlaceholder = "[REDACTED]"

// AllowedFieldKeys is the strict closed allowlist of structured log field keys (ADR-012, ADR-035, F-439).
var AllowedFieldKeys = map[string]struct{}{
	"event":          {},
	"event_code":     {},
	"role":           {},
	"component":      {},
	"workspace_hmac": {},
	"agent_id":       {},
	"trigger_id":     {},
	"run_id":         {},
	"step_id":        {},
	"gp":             {},
	"verdict":        {},
	"status":         {},
	"reason_code":    {},
	"latency_ms":     {},
	"err_code":       {},
	"mode":           {},
	"transport":      {},
}

// HashedAttr computes a keyed HMAC-SHA256 correlation attribute using the workspace
// log key (D-84, ADR-035, F-439). If logKey is empty, returns an empty slog.Attr
// (drops the field) and NEVER falls back to keyless SHA-256 (TC-439-2).
func HashedAttr(logKey []byte, fieldName, raw string) slog.Attr {
	if len(logKey) == 0 || strings.TrimSpace(fieldName) == "" || strings.TrimSpace(raw) == "" {
		return slog.Attr{}
	}
	mac := hmac.New(sha256.New, logKey)
	mac.Write([]byte(fieldName))
	mac.Write([]byte{0})
	mac.Write([]byte(raw))
	sum := mac.Sum(nil)
	return slog.String("workspace_hmac", hex.EncodeToString(sum[:16]))
}

// SafeError returns a scrubbed, length-bounded operational error summary safe for logs (F-439, TC-439-3).
func SafeError(err error) string {
	if err == nil {
		return ""
	}
	cleaned, _ := ScrubString(err.Error())
	if len(cleaned) > 256 {
		cleaned = cleaned[:256] + "..."
	}
	return cleaned
}

// IsAllowedKey reports whether key is in the strict operational log allowlist.
func IsAllowedKey(key string) bool {
	_, ok := AllowedFieldKeys[key]
	return ok
}

var sensitivePatterns = []*regexp.Regexp{
	// PEM private keys (multiline or header line).
	regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
	regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`),
	// Bearer / Basic authorization tokens.
	regexp.MustCompile(`(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`),
	// JWT tokens (header.payload.signature).
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
	// Well-known API key prefixes (OpenAI, Anthropic, Stripe, GitHub, AWS, Google, Slack, DuckDuck).
	regexp.MustCompile(`\b(?:sk-ant-[A-Za-z0-9_-]{10,}|sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{12,}|pk_(?:live|test)_[A-Za-z0-9]{12,}|rk_(?:live|test)_[A-Za-z0-9]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[0-9A-Za-z-]{10,}|ddk_[A-Za-z0-9_-]{12,})\b`),
	// Database / service DSNs with embedded credentials (scheme://user:pass@host).
	regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|redis|rediss|mongodb(?:\+srv)?|amqps?|https?)://[^/\s:@]+:[^/\s@]+@[^\s]+`),
	// Generic secret key=value assignments in freeform strings.
	regexp.MustCompile(`(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|private[_-]?key|client[_-]?secret)\s*[:=]\s*\S+`),
	// Email addresses.
	regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`),
	// Korean Resident Registration Number (RRN / 주민등록번호).
	regexp.MustCompile(`\b\d{6}-[1-4]\d{6}\b`),
	// US Social Security Number (SSN).
	regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`),
	// Korean mobile phone numbers.
	regexp.MustCompile(`\b01[016789]-\d{3,4}-\d{4}\b`),
	// International phone numbers (+CC-XXX-XXXX-XXXX).
	regexp.MustCompile(`\+\d{1,3}[- ]\d{2,4}[- ]\d{3,4}[- ]\d{4}\b`),
}

// ScrubString inspects s for known secret and PII patterns (GP-8 equivalent) and replaces
// any matched span with [REDACTED]. Returns the scrubbed string and whether redaction occurred.
func ScrubString(s string) (string, bool) {
	if s == "" {
		return s, false
	}
	redacted := false
	out := s
	for _, re := range sensitivePatterns {
		if re.MatchString(out) {
			out = re.ReplaceAllString(out, RedactedPlaceholder)
			redacted = true
		}
	}
	if cardOut, cardHit := scrubCardNumbers(out); cardHit {
		out = cardOut
		redacted = true
	}
	return out, redacted
}

// scrubCardNumbers redacts Luhn-valid 13..19-digit payment card numbers (with optional
// single spaces or hyphens) while avoiding false positives on UUIDs and hex digests.
func scrubCardNumbers(s string) (string, bool) {
	n := len(s)
	var b strings.Builder
	redacted := false
	lastCopied := 0

	for i := 0; i < n; {
		if s[i] < '0' || s[i] > '9' {
			i++
			continue
		}
		// Must not be immediately preceded by an alphanumeric or hyphen inside a hex/ID token.
		if i > 0 && isAlphaNum(s[i-1]) {
			i++
			continue
		}

		// Scan contiguous sequence of digits separated by single '-' or ' '.
		j := i
		var digits [20]byte
		dCount := 0
		validRun := true
		for j < n {
			c := s[j]
			if c >= '0' && c <= '9' {
				if dCount < len(digits) {
					digits[dCount] = c - '0'
				}
				dCount++
				j++
			} else if (c == '-' || c == ' ') && j+1 < n && s[j+1] >= '0' && s[j+1] <= '9' {
				j++
			} else {
				break
			}
		}
		// Must not be immediately followed by an alphabetic char (e.g., hex UUID segment).
		if j < n && isAlphaNum(s[j]) {
			validRun = false
		}
		// Require either separators or >=15 consecutive digits, 13..19 total digits, and valid Luhn.
		if validRun && dCount >= 13 && dCount <= 19 && luhnValid(digits[:dCount]) {
			if !redacted {
				b.Grow(len(s))
			}
			b.WriteString(s[lastCopied:i])
			b.WriteString(RedactedPlaceholder)
			lastCopied = j
			redacted = true
			i = j
			continue
		}
		i = j
	}

	if !redacted {
		return s, false
	}
	b.WriteString(s[lastCopied:])
	return b.String(), true
}

func isAlphaNum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func luhnValid(digits []byte) bool {
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i])
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}

// WorkspaceHMAC computes the truncated keyed HMAC-SHA256 correlation tag for a workspace ID
// using the workspace log key (ADR-035). Returns empty string (never an unkeyed hash) if key
// or workspaceID is empty.
func WorkspaceHMAC(key []byte, workspaceID string) string {
	if len(key) == 0 || strings.TrimSpace(workspaceID) == "" {
		return ""
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("workspace_id\x00"))
	mac.Write([]byte(workspaceID))
	sum := mac.Sum(nil)
	return hex.EncodeToString(sum[:16])
}

// Logger wraps log/slog with strict allowlist enforcement and automatic secret/PII redaction.
type Logger struct {
	s       *slog.Logger
	handler *safeHandler
}

// LoggerOption configures a Logger.
type LoggerOption func(*loggerConfig)

type loggerConfig struct {
	level slog.Leveler
}

// WithLevel configures the minimum slog level emitted by the Logger.
func WithLevel(level slog.Leveler) LoggerOption {
	return func(cfg *loggerConfig) {
		if level != nil {
			cfg.level = level
		}
	}
}

// NewLogger creates a JSON-structured allowlist-enforced Logger writing to w
// (defaulting to os.Stdout if w is nil).
func NewLogger(w io.Writer, role, component string, opts ...LoggerOption) *Logger {
	if w == nil {
		w = os.Stdout
	}
	cfg := loggerConfig{level: slog.LevelInfo}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	inner := slog.NewJSONHandler(w, &slog.HandlerOptions{Level: cfg.level})
	redactions := &atomic.Int64{}
	h := &safeHandler{
		inner:      inner,
		redactions: redactions,
	}

	baseAttrs := make([]slog.Attr, 0, 2)
	if role != "" {
		baseAttrs = append(baseAttrs, slog.String("role", role))
	}
	if component != "" {
		baseAttrs = append(baseAttrs, slog.String("component", component))
	}
	if len(baseAttrs) > 0 {
		h = h.withSanitizedAttrs(baseAttrs)
	}

	return &Logger{
		s:       slog.New(h),
		handler: h,
	}
}

// Slog returns the underlying *slog.Logger backed by the allowlist-enforced handler.
func (l *Logger) Slog() *slog.Logger {
	return l.s
}

// RedactionCount returns the total number of redactions performed by this logger and its children.
func (l *Logger) RedactionCount() int64 {
	if l == nil || l.handler == nil || l.handler.redactions == nil {
		return 0
	}
	return l.handler.redactions.Load()
}

// With returns a derived Logger with additional sanitized attributes attached.
func (l *Logger) With(args ...any) *Logger {
	s := l.s.With(args...)
	h, _ := s.Handler().(*safeHandler)
	if h == nil {
		h = l.handler
	}
	return &Logger{s: s, handler: h}
}

// WithComponent returns a derived Logger tagged with component.
func (l *Logger) WithComponent(component string) *Logger {
	return l.With(slog.String("component", component))
}

// Debug logs at DEBUG level through the allowlist and PII scrubber.
func (l *Logger) Debug(msg string, args ...any) {
	l.s.Debug(msg, args...)
}

// Info logs at INFO level through the allowlist and PII scrubber.
func (l *Logger) Info(msg string, args ...any) {
	l.s.Info(msg, args...)
}

// Warn logs at WARN level through the allowlist and PII scrubber.
func (l *Logger) Warn(msg string, args ...any) {
	l.s.Warn(msg, args...)
}

// Error logs at ERROR level through the allowlist and PII scrubber.
func (l *Logger) Error(msg string, args ...any) {
	l.s.Error(msg, args...)
}

// Log logs at the given level with context through the allowlist and PII scrubber.
func (l *Logger) Log(ctx context.Context, level slog.Level, msg string, args ...any) {
	l.s.Log(ctx, level, msg, args...)
}

type safeHandler struct {
	inner      slog.Handler
	redactions *atomic.Int64
}

func (h *safeHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *safeHandler) Handle(ctx context.Context, r slog.Record) error {
	cleanMsg, hit := ScrubString(r.Message)
	if hit {
		h.redactions.Add(1)
	}
	cleanRec := slog.NewRecord(r.Time, r.Level, cleanMsg, r.PC)
	r.Attrs(func(a slog.Attr) bool {
		cleanRec.AddAttrs(h.sanitizeAttr(a))
		return true
	})
	return h.inner.Handle(ctx, cleanRec)
}

func (h *safeHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return h.withSanitizedAttrs(attrs)
}

func (h *safeHandler) withSanitizedAttrs(attrs []slog.Attr) *safeHandler {
	clean := make([]slog.Attr, 0, len(attrs))
	for _, a := range attrs {
		clean = append(clean, h.sanitizeAttr(a))
	}
	return &safeHandler{
		inner:      h.inner.WithAttrs(clean),
		redactions: h.redactions,
	}
}

func (h *safeHandler) WithGroup(name string) slog.Handler {
	// Groups are flattened/ignored unless safe; keep inner handler strict by not allowing
	// unvalidated arbitrary group names to leak values.
	cleanName, hit := ScrubString(name)
	if hit {
		h.redactions.Add(1)
	}
	return &safeHandler{
		inner:      h.inner.WithGroup(cleanName),
		redactions: h.redactions,
	}
}

func (h *safeHandler) sanitizeAttr(a slog.Attr) slog.Attr {
	a.Value = a.Value.Resolve()
	if a.Equal(slog.Attr{}) {
		return a
	}

	// Groups: recursively sanitize members; non-allowlisted leaf keys are scrubbed.
	if a.Value.Kind() == slog.KindGroup {
		members := a.Value.Group()
		cleanMembers := make([]any, 0, len(members))
		for _, m := range members {
			cleanMembers = append(cleanMembers, h.sanitizeAttr(m))
		}
		cleanKey := a.Key
		if !IsAllowedKey(cleanKey) {
			if scrubbed, hit := ScrubString(cleanKey); hit {
				cleanKey = scrubbed
				h.redactions.Add(1)
			}
		}
		return slog.Group(cleanKey, cleanMembers...)
	}

	// Strict allowlist check: any non-allowlisted key has its value unconditionally scrubbed.
	if !IsAllowedKey(a.Key) {
		h.redactions.Add(1)
		return slog.String(a.Key, RedactedPlaceholder)
	}

	// Allowlisted key: still scrub string/any values against secret/PII patterns.
	switch a.Value.Kind() {
	case slog.KindString:
		s, hit := ScrubString(a.Value.String())
		if hit {
			h.redactions.Add(1)
			return slog.String(a.Key, s)
		}
		return a
	case slog.KindInt64, slog.KindUint64, slog.KindFloat64, slog.KindBool, slog.KindDuration, slog.KindTime:
		return a
	default:
		// Any arbitrary struct/error/slice/map is stringified and scrubbed.
		s, hit := ScrubString(fmt.Sprint(a.Value.Any()))
		if hit {
			h.redactions.Add(1)
		}
		return slog.String(a.Key, s)
	}
}
