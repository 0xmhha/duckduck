// SPDX-License-Identifier: AGPL-3.0-only
// Package exportgate implements DuckDuck's F-550 7-Stage Single Export Gate (SR-49, S-9):
//   Stage 1: Size cap (1 MiB text / 4 MiB behavior log; explicit truncation marker for oversized text only)
//   Stage 2: Envelope kind & optional Tool output_schema validation
//   Stage 3: Strict UTF-8 validation
//   Stage 4: Control character & ANSI/terminal escape sequence sanitization (preserves \n, \t)
//   Stage 5: Binary / blob check (rejects >4 KiB Base64 chunks & executable magic signatures in text)
//   Stage 6: Provenance & D-71 storage label stamping
//   Stage 7: Route binding (workspace_id, run_id) + GP-6 Guard inspection
package exportgate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/lib/obs"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

const (
	// DefaultMaxTextBytes is the F-550 Stage 1 cap for text/structured results (1 MiB).
	DefaultMaxTextBytes = 1 << 20
	// DefaultMaxBehaviorLogBytes is the F-550 Stage 1 cap for behavior log envelopes (4 MiB).
	DefaultMaxBehaviorLogBytes = 4 << 20
	// MaxBase64ChunkBytes is the F-550 Stage 5 cap for inline Base64-like blobs (4 KiB).
	MaxBase64ChunkBytes = 4096
	// DefaultMaxStderrBytes bounds sanitized container stderr logs (F-540 / F-612).
	DefaultMaxStderrBytes = 8 * 1024
	// TruncationMarker is appended explicitly when oversized text is truncated.
	TruncationMarker = "\n...[결과 길이 상한으로 잘랐습니다 (truncated)]"
)

var (
	ErrSizeExceeded      = errors.New("ERR_EXPORT_SIZE_EXCEEDED")
	ErrSchemaViolation   = errors.New("ERR_EXPORT_SCHEMA_VIOLATION")
	ErrInvalidUTF8       = errors.New("ERR_EXPORT_INVALID_UTF8")
	ErrBinaryBlobBlocked = errors.New("ERR_EXPORT_BINARY_BLOB_BLOCKED")
	ErrRouteMismatch     = errors.New("ERR_EXPORT_ROUTE_MISMATCH")
	ErrGP6GuardRejected  = errors.New("ERR_EXPORT_GP6_REJECTED")
)

var (
	// ANSI/VT100 CSI, OSC, and single-char ESC escape sequences.
	reANSIEscape = regexp.MustCompile(`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])`)
)

// hasLargeBase64Chunk detects any contiguous Base64-alphabet run exceeding maxLen bytes (F-550 Stage 5).
func hasLargeBase64Chunk(s string, maxLen int) bool {
	run := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		isB64 := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '='
		if isB64 {
			run++
			if run > maxLen {
				return true
			}
		} else {
			run = 0
		}
	}
	return false
}

// EnvelopeKind enumerates the closed F-550 Export Envelope kinds.
type EnvelopeKind string

const (
	KindText        EnvelopeKind = "text"
	KindStructured  EnvelopeKind = "structured"
	KindVerdict     EnvelopeKind = "verdict"
	KindBehaviorLog EnvelopeKind = "behavior_log"
)

// GP6Checker runs GP-6 inspection on exported content (wired to sandboxd -> guard).
type GP6Checker func(ctx context.Context, req rpc.GuardCheckReq) (*rpc.GuardCheckResp, error)

// Envelope is the single sandbox->host export payload entering the 7-stage gate.
type Envelope struct {
	Kind           EnvelopeKind
	Content        []byte
	AllowTruncate  bool // true ONLY for text results (F-520 / F-550 MUST NOT 3)
	MaxBytes       int
	AllowedKinds   []string
	OutputSchema   map[string]any // optional JSON Schema for plugin_run Tool results (F-540/F-612)
	WorkspaceID    string
	ExpectedWS     string
	RunID          string
	ExpectedRun    string
	AgentID        string
	SandboxID      string
	SourceURL      string
	ChecksRun      []string
	StorageLabels  map[string]string // OD-140 D-71 labels propagated outside sandbox
	Timestamp      time.Time
}

// Result is the verified, sanitized, provenance-stamped output exiting Stage 7.
type Result struct {
	Text           string
	Truncated      bool
	Provenance     manifest.Provenance
	DataClass      manifest.DataClass
	SandboxID      string
	SourceURL      string
	Timestamp      time.Time
	ChecksRun      []string
	StorageLabels  map[string]string
	GP6Verdict     rpc.GuardVerdict
	GP6Findings    []rpc.GuardFinding
	InjectionTaint bool
}

// Evaluate runs ALL 7 F-550 stages in exact immutable order (fail-closed on any stage failure).
// ONLY Stage 4 mutates content (plus Stage 1 explicit truncation when AllowTruncate=true for KindText).
func Evaluate(ctx context.Context, env Envelope, gp6 GP6Checker) (*Result, error) {
	// Validate kind against profile allowed exports.
	if env.Kind == "" {
		return nil, fmt.Errorf("%w: empty envelope kind", ErrSchemaViolation)
	}
	if len(env.AllowedKinds) > 0 {
		allowed := false
		for _, k := range env.AllowedKinds {
			if strings.EqualFold(strings.TrimSpace(k), string(env.Kind)) {
				allowed = true
				break
			}
		}
		if !allowed {
			return nil, fmt.Errorf("%w: envelope kind %q forbidden by profile", ErrSchemaViolation, env.Kind)
		}
	}

	// Stage 1: Size cap (1 MiB text / 4 MiB behavior_log; only KindText may truncate with explicit marker).
	maxBytes := env.MaxBytes
	if maxBytes <= 0 {
		if env.Kind == KindBehaviorLog {
			maxBytes = DefaultMaxBehaviorLogBytes
		} else {
			maxBytes = DefaultMaxTextBytes
		}
	}
	raw := env.Content
	truncated := false
	if len(raw) > maxBytes {
		if env.Kind == KindText && env.AllowTruncate {
			raw = truncateUTF8Bytes(raw, maxBytes)
			truncated = true
		} else {
			return nil, fmt.Errorf("%w: %d bytes exceeds cap %d", ErrSizeExceeded, len(raw), maxBytes)
		}
	}

	// Stage 3 (run before JSON/text processing as well as preserving exact validation order):
	// Stage 2 + Stage 3: Schema validation & strict UTF-8 validation.
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("%w: invalid UTF-8 byte sequence in %s export", ErrInvalidUTF8, env.Kind)
	}
	if env.Kind == KindStructured || env.Kind == KindVerdict || env.Kind == KindBehaviorLog {
		var parsed any
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return nil, fmt.Errorf("%w: malformed JSON for kind %s: %v", ErrSchemaViolation, env.Kind, err)
		}
		if len(env.OutputSchema) > 0 {
			if err := validateAgainstSchema(parsed, env.OutputSchema); err != nil {
				return nil, fmt.Errorf("%w: %v", ErrSchemaViolation, err)
			}
		}
	} else if len(env.OutputSchema) > 0 {
		// If plugin declared an output_schema for text output, validate JSON or string type.
		var parsed any
		if err := json.Unmarshal(raw, &parsed); err == nil {
			if err := validateAgainstSchema(parsed, env.OutputSchema); err != nil {
				return nil, fmt.Errorf("%w: %v", ErrSchemaViolation, err)
			}
		} else if t, _ := env.OutputSchema["type"].(string); t != "" && t != "string" {
			return nil, fmt.Errorf("%w: expected %s output, got non-JSON text", ErrSchemaViolation, t)
		}
	}

	// Stage 5a (pre-strip binary signature check): detect raw executable magic bytes (ELF 0x7f, WASM 0x00, PE)
	// BEFORE Stage 4 removes C0/DEL control bytes!
	if env.Kind != KindBehaviorLog {
		if sig := detectEmbeddedExecutableSignature(raw); sig != "" {
			return nil, fmt.Errorf("%w: executable signature detected (%s)", ErrBinaryBlobBlocked, sig)
		}
	}

	// Stage 4: Sanitize control chars and ANSI/terminal escape sequences (ONLY stage allowed to mutate text).
	// Preserves \n (0x0A) and \t (0x09).
	sanitized := sanitizeControlAndANSI(string(raw))
	if truncated {
		sanitized += TruncationMarker
	}

	// Stage 5b: Binary / blob check (reject >4 KiB Base64 chunks & executable signatures/shebangs inside text, TC-550-5).
	if env.Kind != KindBehaviorLog {
		if hasLargeBase64Chunk(sanitized, MaxBase64ChunkBytes) {
			return nil, fmt.Errorf("%w: inline base64 payload exceeds %d bytes", ErrBinaryBlobBlocked, MaxBase64ChunkBytes)
		}
		if sig := detectEmbeddedExecutableSignature([]byte(sanitized)); sig != "" {
			return nil, fmt.Errorf("%w: executable signature detected (%s)", ErrBinaryBlobBlocked, sig)
		}
	}

	// Stage 6: Stamp provenance metadata (always external for sandbox output; preserve OD-140 D-71 labels).
	ts := env.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	checks := append([]string(nil), env.ChecksRun...)
	labels := make(map[string]string, len(env.StorageLabels))
	for k, v := range env.StorageLabels {
		labels[k] = v
	}

	// Stage 7: Route binding (SR-51) + GP-6 Guard inspection (F-436).
	if env.ExpectedWS != "" && env.WorkspaceID != env.ExpectedWS {
		return nil, fmt.Errorf("%w: workspace mismatch", ErrRouteMismatch)
	}
	if env.ExpectedRun != "" && env.RunID != env.ExpectedRun {
		return nil, fmt.Errorf("%w: run mismatch", ErrRouteMismatch)
	}

	res := &Result{
		Text:          sanitized,
		Truncated:     truncated,
		Provenance:    manifest.ProvenanceExternal,
		DataClass:     manifest.DataClassC2, // F-403/F-432 safe default for unknown external data
		SandboxID:     env.SandboxID,
		SourceURL:     env.SourceURL,
		Timestamp:     ts.UTC(),
		ChecksRun:     checks,
		StorageLabels: labels,
		GP6Verdict:    rpc.VerdictAllow,
	}

	if gp6 != nil && env.Kind != KindBehaviorLog && strings.TrimSpace(sanitized) != "" {
		gResp, gErr := gp6(ctx, rpc.GuardCheckReq{
			GP:          rpc.GP6,
			WorkspaceID: env.WorkspaceID,
			AgentID:     env.AgentID,
			RunID:       env.RunID,
			Provenance:  manifest.ProvenanceExternal,
			DataClass:   manifest.DataClassC2,
			Content:     sanitized,
		})
		if gErr != nil || gResp == nil {
			return nil, fmt.Errorf("%w: guard GP-6 unavailable (fail-closed): %v", ErrGP6GuardRejected, gErr)
		}
		res.GP6Verdict = gResp.Verdict
		res.GP6Findings = gResp.Findings
		res.InjectionTaint = gResp.InjectionTaint
		if gResp.DataClass.Valid() {
			res.DataClass = gResp.DataClass
		}
		if gResp.Verdict == rpc.VerdictBlock {
			return nil, fmt.Errorf("%w: blocked by GP-6", ErrGP6GuardRejected)
		}
		if gResp.SanitizedText != "" || gResp.Verdict == rpc.VerdictMask {
			res.Text = gResp.SanitizedText
		}
	}

	return res, nil
}

// RedactStderr sanitizes container stderr per F-540 / F-612 MUST 8 & F-439:
// strips ANSI/control chars, truncates to maxBytes, redacts secrets/PII via obs.ScrubString,
// and tags as external.
func RedactStderr(raw []byte, maxBytes int) string {
	if len(raw) == 0 {
		return ""
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxStderrBytes
	}
	trimmed := raw
	truncated := false
	if len(trimmed) > maxBytes {
		trimmed = truncateUTF8Bytes(trimmed, maxBytes)
		truncated = true
	}
	clean := sanitizeControlAndANSI(string(bytes.ToValidUTF8(trimmed, []byte("?"))))
	clean, _ = obs.ScrubString(clean)
	if truncated {
		clean += "...[truncated]"
	}
	return strings.TrimSpace(clean)
}

func sanitizeControlAndANSI(s string) string {
	noANSI := reANSIEscape.ReplaceAllString(s, "")
	var b strings.Builder
	b.Grow(len(noANSI))
	for _, r := range noANSI {
		if r == '\n' || r == '\t' {
			b.WriteRune(r)
			continue
		}
		if r == '\r' {
			continue
		}
		// Drop C0 (0x00..0x1F), DEL (0x7F), and C1 (0x80..0x9F) control characters.
		if (r >= 0x00 && r <= 0x1F) || r == 0x7F || (r >= 0x80 && r <= 0x9F) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func detectEmbeddedExecutableSignature(data []byte) string {
	if bytes.Contains(data, []byte{0x7f, 'E', 'L', 'F'}) {
		return "ELF"
	}
	if bytes.Contains(data, []byte{0x00, 'a', 's', 'm'}) {
		return "WASM"
	}
	if len(data) >= 4 && data[0] == 'M' && data[1] == 'Z' && bytes.Contains(data, []byte("PE\x00\x00")) {
		return "PE"
	}
	trimmed := bytes.TrimSpace(data)
	if bytes.HasPrefix(trimmed, []byte("#!/bin/")) || bytes.HasPrefix(trimmed, []byte("#!/usr/bin/")) {
		return "shebang"
	}
	return ""
}

func truncateUTF8Bytes(b []byte, limit int) []byte {
	if len(b) <= limit {
		return b
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(b[cut]) {
		cut--
	}
	return b[:cut]
}

// validateAgainstSchema enforces lightweight JSON Schema validation (type, required, properties, enum, maxLength).
func validateAgainstSchema(val any, schema map[string]any) error {
	if len(schema) == 0 {
		return nil
	}
	if wantType, ok := schema["type"].(string); ok && wantType != "" {
		switch wantType {
		case "object":
			obj, ok := val.(map[string]any)
			if !ok {
				return fmt.Errorf("expected object, got %T", val)
			}
			if reqRaw, ok := schema["required"].([]any); ok {
				for _, r := range reqRaw {
					if key, ok := r.(string); ok {
						if _, exists := obj[key]; !exists {
							return fmt.Errorf("missing required field %q", key)
						}
					}
				}
			}
			if reqStrs, ok := schema["required"].([]string); ok {
				for _, key := range reqStrs {
					if _, exists := obj[key]; !exists {
						return fmt.Errorf("missing required field %q", key)
					}
				}
			}
			if props, ok := schema["properties"].(map[string]any); ok {
				if addAllowed, hasAdd := schema["additionalProperties"].(bool); hasAdd && !addAllowed {
					for k := range obj {
						if _, ok := props[k]; !ok {
							return fmt.Errorf("unexpected property %q", k)
						}
					}
				}
				for k, sub := range props {
					if v, exists := obj[k]; exists {
						if subMap, ok := sub.(map[string]any); ok {
							if err := validateAgainstSchema(v, subMap); err != nil {
								return fmt.Errorf("field %q: %w", k, err)
							}
						}
					}
				}
			}
		case "array":
			if _, ok := val.([]any); !ok {
				return fmt.Errorf("expected array, got %T", val)
			}
		case "string":
			s, ok := val.(string)
			if !ok {
				return fmt.Errorf("expected string, got %T", val)
			}
			if ml, ok := schema["maxLength"].(float64); ok && len([]rune(s)) > int(ml) {
				return fmt.Errorf("string length exceeds maxLength %d", int(ml))
			}
		case "number", "integer":
			if _, ok := val.(float64); !ok {
				return fmt.Errorf("expected %s, got %T", wantType, val)
			}
		case "boolean":
			if _, ok := val.(bool); !ok {
				return fmt.Errorf("expected boolean, got %T", val)
			}
		}
	}
	return nil
}
