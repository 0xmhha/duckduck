// SPDX-License-Identifier: AGPL-3.0-only

// Package canonicaljson implements DuckDuck's deterministic JSON canonicalization
// and hashing scheme jcs-nfc-sha256-v1 (OD-159, OD-165, RFC 8785, I-JSON RFC 7493).
package canonicaljson

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const (
	// SchemeV1 identifies the DuckDuck canonical JSON + SHA-256 scheme (OD-159, OD-165).
	SchemeV1 = "jcs-nfc-sha256-v1"

	// MaxSafeInteger is the maximum IEEE-754 exact safe integer (2^53 - 1).
	MaxSafeInteger int64 = 9007199254740991
	// MinSafeInteger is the minimum IEEE-754 exact safe integer (-(2^53 - 1)).
	MinSafeInteger int64 = -9007199254740991

	maxNestingDepth = 1000
)

var (
	// ErrInvalidUTF8 indicates invalid UTF-8 byte sequences in the input.
	ErrInvalidUTF8 = errors.New("canonicaljson: invalid UTF-8")
	// ErrLoneSurrogate indicates an unpaired UTF-16 surrogate escape (\uD800-\uDFFF).
	ErrLoneSurrogate = errors.New("canonicaljson: lone UTF-16 surrogate")
	// ErrDuplicateKey indicates duplicate object keys after LF and Unicode NFC normalization.
	ErrDuplicateKey = errors.New("canonicaljson: duplicate object key after NFC normalization")
	// ErrUnsafeNumber indicates a non-I-JSON number (NaN, Inf, malformed float, or integer outside [-2^53+1, 2^53-1]).
	ErrUnsafeNumber = errors.New("canonicaljson: unsafe or non-I-JSON number")
	// ErrInvalidJSON indicates malformed JSON syntax or excessive nesting depth.
	ErrInvalidJSON = errors.New("canonicaljson: invalid JSON syntax")
	// ErrDigestMismatch indicates a saved canonical payload does not match its expected SHA-256 digest.
	ErrDigestMismatch = errors.New("canonicaljson: digest mismatch")
)

// HashV1 marshals v to JSON (or uses raw bytes directly if v is json.RawMessage),
// canonicalizes it under jcs-nfc-sha256-v1, and returns the lowercase hex SHA-256 digest
// together with the canonical UTF-8 bytes.
func HashV1(v any) (hashHex string, canonical []byte, err error) {
	if raw, ok := v.(json.RawMessage); ok {
		return HashRawV1(raw)
	}
	if err := validateGoValue(reflect.ValueOf(v), 0); err != nil {
		return "", nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		if strings.Contains(err.Error(), "NaN") || strings.Contains(err.Error(), "Inf") {
			return "", nil, fmt.Errorf("%w: %v", ErrUnsafeNumber, err)
		}
		return "", nil, fmt.Errorf("%w: %v", ErrInvalidJSON, err)
	}
	return HashRawV1(bytes.TrimRight(buf.Bytes(), "\n"))
}

// HashRawV1 canonicalizes raw JSON bytes under jcs-nfc-sha256-v1 and computes its SHA-256 hex digest.
func HashRawV1(raw []byte) (hashHex string, canonical []byte, err error) {
	canonical, err = Canonicalize(raw)
	if err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), canonical, nil
}

// VerifySaved canonicalizes savedCanonical and verifies its SHA-256 hex digest equals expectedHex.
func VerifySaved(savedCanonical []byte, expectedHex string) error {
	got, _, err := HashRawV1(savedCanonical)
	if err != nil {
		return err
	}
	if !strings.EqualFold(got, strings.TrimSpace(expectedHex)) {
		return fmt.Errorf("%w: got %s, expected %s", ErrDigestMismatch, got, expectedHex)
	}
	return nil
}

// Canonicalize validates, normalizes (CRLF/CR -> LF and Unicode NFC), checks for duplicate keys
// after NFC normalization, rejects non-I-JSON numbers, and serializes raw JSON according to
// RFC 8785 (JCS).
func Canonicalize(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: empty input", ErrInvalidJSON)
	}
	if !utf8.Valid(raw) {
		return nil, ErrInvalidUTF8
	}

	p := &parser{src: raw}
	val, err := p.parseValue(0)
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if p.pos != len(p.src) {
		return nil, fmt.Errorf("%w: unexpected trailing data at byte %d", ErrInvalidJSON, p.pos)
	}

	var out bytes.Buffer
	out.Grow(len(raw))
	if err := serializeValue(&out, val); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// validateGoValue ensures Go string values are valid UTF-8 and float values are finite before
// encoding/json silently substitutes U+FFFD for invalid UTF-8 bytes.
func validateGoValue(rv reflect.Value, depth int) error {
	if !rv.IsValid() {
		return nil
	}
	if depth > maxNestingDepth {
		return fmt.Errorf("%w: maximum nesting depth exceeded", ErrInvalidJSON)
	}
	switch rv.Kind() {
	case reflect.String:
		if !utf8.ValidString(rv.String()) {
			return ErrInvalidUTF8
		}
	case reflect.Float32, reflect.Float64:
		f := rv.Float()
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return fmt.Errorf("%w: non-finite float %v", ErrUnsafeNumber, f)
		}
	case reflect.Int64:
		n := rv.Int()
		if n > MaxSafeInteger || n < MinSafeInteger {
			return fmt.Errorf("%w: integer %d outside safe IEEE-754 range", ErrUnsafeNumber, n)
		}
	case reflect.Uint64:
		n := rv.Uint()
		if n > uint64(MaxSafeInteger) {
			return fmt.Errorf("%w: unsigned integer %d outside safe IEEE-754 range", ErrUnsafeNumber, n)
		}
	case reflect.Int:
		n := rv.Int()
		if n > MaxSafeInteger || n < MinSafeInteger {
			return fmt.Errorf("%w: integer %d outside safe IEEE-754 range", ErrUnsafeNumber, n)
		}
	case reflect.Uint:
		n := rv.Uint()
		if n > uint64(MaxSafeInteger) {
			return fmt.Errorf("%w: unsigned integer %d outside safe IEEE-754 range", ErrUnsafeNumber, n)
		}
	case reflect.Interface, reflect.Pointer:
		if rv.IsNil() {
			return nil
		}
		return validateGoValue(rv.Elem(), depth+1)
	case reflect.Slice:
		if rv.IsNil() || rv.Type().Elem().Kind() == reflect.Uint8 {
			return nil
		}
		for i := 0; i < rv.Len(); i++ {
			if err := validateGoValue(rv.Index(i), depth+1); err != nil {
				return err
			}
		}
	case reflect.Array:
		if rv.Type().Elem().Kind() == reflect.Uint8 {
			return nil
		}
		for i := 0; i < rv.Len(); i++ {
			if err := validateGoValue(rv.Index(i), depth+1); err != nil {
				return err
			}
		}
	case reflect.Map:
		if rv.IsNil() {
			return nil
		}
		iter := rv.MapRange()
		for iter.Next() {
			if err := validateGoValue(iter.Key(), depth+1); err != nil {
				return err
			}
			if err := validateGoValue(iter.Value(), depth+1); err != nil {
				return err
			}
		}
	case reflect.Struct:
		// Respect custom json.Marshaler types (e.g., time.Time) without rejecting private fields.
		if rv.CanInterface() {
			if _, ok := rv.Interface().(json.Marshaler); ok {
				return nil
			}
		}
		t := rv.Type()
		for i := 0; i < rv.NumField(); i++ {
			sf := t.Field(i)
			if !sf.IsExported() {
				continue
			}
			if tag := sf.Tag.Get("json"); tag == "-" {
				continue
			}
			if err := validateGoValue(rv.Field(i), depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// --- Strict RFC 8259 + I-JSON parser ---

type valKind uint8

const (
	kindNull valKind = iota
	kindBool
	kindNumber
	kindString
	kindArray
	kindObject
)

type jsonValue struct {
	kind valKind
	b    bool
	num  float64
	str  string
	arr  []jsonValue
	obj  []objMember
}

type objMember struct {
	key string
	val jsonValue
}

type parser struct {
	src []byte
	pos int
}

func (p *parser) skipWS() {
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *parser) parseValue(depth int) (jsonValue, error) {
	if depth > maxNestingDepth {
		return jsonValue{}, fmt.Errorf("%w: nesting depth exceeds %d", ErrInvalidJSON, maxNestingDepth)
	}
	p.skipWS()
	if p.pos >= len(p.src) {
		return jsonValue{}, fmt.Errorf("%w: unexpected end of input", ErrInvalidJSON)
	}
	switch p.src[p.pos] {
	case '{':
		return p.parseObject(depth + 1)
	case '[':
		return p.parseArray(depth + 1)
	case '"':
		s, err := p.parseString()
		if err != nil {
			return jsonValue{}, err
		}
		return jsonValue{kind: kindString, str: s}, nil
	case 't':
		if bytes.HasPrefix(p.src[p.pos:], []byte("true")) {
			p.pos += 4
			return jsonValue{kind: kindBool, b: true}, nil
		}
		return jsonValue{}, fmt.Errorf("%w: invalid literal at byte %d", ErrInvalidJSON, p.pos)
	case 'f':
		if bytes.HasPrefix(p.src[p.pos:], []byte("false")) {
			p.pos += 5
			return jsonValue{kind: kindBool, b: false}, nil
		}
		return jsonValue{}, fmt.Errorf("%w: invalid literal at byte %d", ErrInvalidJSON, p.pos)
	case 'n':
		if bytes.HasPrefix(p.src[p.pos:], []byte("null")) {
			p.pos += 4
			return jsonValue{kind: kindNull}, nil
		}
		return jsonValue{}, fmt.Errorf("%w: invalid literal at byte %d", ErrInvalidJSON, p.pos)
	case 'N':
		if bytes.HasPrefix(p.src[p.pos:], []byte("NaN")) {
			return jsonValue{}, fmt.Errorf("%w: NaN is forbidden", ErrUnsafeNumber)
		}
		return jsonValue{}, fmt.Errorf("%w: unexpected token at byte %d", ErrInvalidJSON, p.pos)
	case 'I':
		if bytes.HasPrefix(p.src[p.pos:], []byte("Infinity")) {
			return jsonValue{}, fmt.Errorf("%w: Infinity is forbidden", ErrUnsafeNumber)
		}
		return jsonValue{}, fmt.Errorf("%w: unexpected token at byte %d", ErrInvalidJSON, p.pos)
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		return p.parseNumber()
	default:
		return jsonValue{}, fmt.Errorf("%w: unexpected byte %q at %d", ErrInvalidJSON, p.src[p.pos], p.pos)
	}
}

func (p *parser) parseObject(depth int) (jsonValue, error) {
	p.pos++ // consume '{'
	p.skipWS()
	if p.pos < len(p.src) && p.src[p.pos] == '}' {
		p.pos++
		return jsonValue{kind: kindObject}, nil
	}

	seen := make(map[string]struct{})
	var members []objMember

	for {
		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != '"' {
			return jsonValue{}, fmt.Errorf("%w: expected object key string at byte %d", ErrInvalidJSON, p.pos)
		}
		key, err := p.parseString()
		if err != nil {
			return jsonValue{}, err
		}
		if _, dup := seen[key]; dup {
			return jsonValue{}, fmt.Errorf("%w: %q", ErrDuplicateKey, key)
		}
		seen[key] = struct{}{}

		p.skipWS()
		if p.pos >= len(p.src) || p.src[p.pos] != ':' {
			return jsonValue{}, fmt.Errorf("%w: expected ':' after key at byte %d", ErrInvalidJSON, p.pos)
		}
		p.pos++

		val, err := p.parseValue(depth)
		if err != nil {
			return jsonValue{}, err
		}
		members = append(members, objMember{key: key, val: val})

		p.skipWS()
		if p.pos >= len(p.src) {
			return jsonValue{}, fmt.Errorf("%w: unterminated object", ErrInvalidJSON)
		}
		if p.src[p.pos] == '}' {
			p.pos++
			break
		}
		if p.src[p.pos] != ',' {
			return jsonValue{}, fmt.Errorf("%w: expected ',' or '}' in object at byte %d", ErrInvalidJSON, p.pos)
		}
		p.pos++
	}

	return jsonValue{kind: kindObject, obj: members}, nil
}

func (p *parser) parseArray(depth int) (jsonValue, error) {
	p.pos++ // consume '['
	p.skipWS()
	if p.pos < len(p.src) && p.src[p.pos] == ']' {
		p.pos++
		return jsonValue{kind: kindArray}, nil
	}

	var elems []jsonValue
	for {
		val, err := p.parseValue(depth)
		if err != nil {
			return jsonValue{}, err
		}
		elems = append(elems, val)

		p.skipWS()
		if p.pos >= len(p.src) {
			return jsonValue{}, fmt.Errorf("%w: unterminated array", ErrInvalidJSON)
		}
		if p.src[p.pos] == ']' {
			p.pos++
			break
		}
		if p.src[p.pos] != ',' {
			return jsonValue{}, fmt.Errorf("%w: expected ',' or ']' in array at byte %d", ErrInvalidJSON, p.pos)
		}
		p.pos++
	}
	return jsonValue{kind: kindArray, arr: elems}, nil
}

func (p *parser) parseString() (string, error) {
	p.pos++ // consume opening '"'
	var b strings.Builder

	for p.pos < len(p.src) {
		c := p.src[p.pos]
		if c == '"' {
			p.pos++
			return normalizeString(b.String()), nil
		}
		if c < 0x20 {
			return "", fmt.Errorf("%w: unescaped control character 0x%02x in string", ErrInvalidJSON, c)
		}
		if c == '\\' {
			p.pos++
			if p.pos >= len(p.src) {
				return "", fmt.Errorf("%w: unterminated escape sequence", ErrInvalidJSON)
			}
			esc := p.src[p.pos]
			p.pos++
			switch esc {
			case '"', '\\', '/':
				b.WriteByte(esc)
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				u1, err := p.parseHex4()
				if err != nil {
					return "", err
				}
				r := rune(u1)
				if utf16.IsSurrogate(r) {
					// Must be a high surrogate (0xD800..0xDBFF) immediately followed by \uDC00..0xDFFF.
					if u1 < 0xD800 || u1 > 0xDBFF {
						return "", fmt.Errorf("%w: unexpected low surrogate \\u%04X", ErrLoneSurrogate, u1)
					}
					if p.pos+6 > len(p.src) || p.src[p.pos] != '\\' || p.src[p.pos+1] != 'u' {
						return "", fmt.Errorf("%w: unpaired high surrogate \\u%04X", ErrLoneSurrogate, u1)
					}
					p.pos += 2
					u2, err := p.parseHex4()
					if err != nil {
						return "", err
					}
					if u2 < 0xDC00 || u2 > 0xDFFF {
						return "", fmt.Errorf("%w: invalid low surrogate \\u%04X after \\u%04X", ErrLoneSurrogate, u2, u1)
					}
					r = utf16.DecodeRune(rune(u1), rune(u2))
				}
				b.WriteRune(r)
			default:
				return "", fmt.Errorf("%w: invalid escape \\%c", ErrInvalidJSON, esc)
			}
			continue
		}
		// Copy valid UTF-8 rune directly.
		if c < utf8.RuneSelf {
			b.WriteByte(c)
			p.pos++
		} else {
			r, size := utf8.DecodeRune(p.src[p.pos:])
			if r == utf8.RuneError && size == 1 {
				return "", ErrInvalidUTF8
			}
			b.WriteRune(r)
			p.pos += size
		}
	}
	return "", fmt.Errorf("%w: unterminated string", ErrInvalidJSON)
}

func (p *parser) parseHex4() (uint16, error) {
	if p.pos+4 > len(p.src) {
		return 0, fmt.Errorf("%w: truncated \\u escape", ErrInvalidJSON)
	}
	var val uint16
	for i := 0; i < 4; i++ {
		c := p.src[p.pos+i]
		val <<= 4
		switch {
		case c >= '0' && c <= '9':
			val |= uint16(c - '0')
		case c >= 'a' && c <= 'f':
			val |= uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			val |= uint16(c-'A') + 10
		default:
			return 0, fmt.Errorf("%w: invalid hex digit %q in \\u escape", ErrInvalidJSON, c)
		}
	}
	p.pos += 4
	return val, nil
}

// normalizeString converts CRLF and CR line endings to LF and applies Unicode NFC (OD-159).
func normalizeString(s string) string {
	if strings.ContainsRune(s, '\r') {
		s = strings.ReplaceAll(s, "\r\n", "\n")
		s = strings.ReplaceAll(s, "\r", "\n")
	}
	if !norm.NFC.IsNormalString(s) {
		s = norm.NFC.String(s)
	}
	return s
}

func (p *parser) parseNumber() (jsonValue, error) {
	start := p.pos
	if p.src[p.pos] == '-' {
		p.pos++
		if p.pos < len(p.src) && bytes.HasPrefix(p.src[p.pos:], []byte("Infinity")) {
			return jsonValue{}, fmt.Errorf("%w: -Infinity is forbidden", ErrUnsafeNumber)
		}
		if p.pos >= len(p.src) {
			return jsonValue{}, fmt.Errorf("%w: bare '-'", ErrUnsafeNumber)
		}
	}

	if p.src[p.pos] == '0' {
		p.pos++
		if p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			return jsonValue{}, fmt.Errorf("%w: leading zero in number", ErrUnsafeNumber)
		}
	} else if p.src[p.pos] >= '1' && p.src[p.pos] <= '9' {
		p.pos++
		for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
		}
	} else {
		return jsonValue{}, fmt.Errorf("%w: invalid number start at byte %d", ErrUnsafeNumber, start)
	}

	hasFrac := false
	if p.pos < len(p.src) && p.src[p.pos] == '.' {
		hasFrac = true
		p.pos++
		if p.pos >= len(p.src) || p.src[p.pos] < '0' || p.src[p.pos] > '9' {
			return jsonValue{}, fmt.Errorf("%w: missing digits after decimal point", ErrUnsafeNumber)
		}
		for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
		}
	}

	hasExp := false
	if p.pos < len(p.src) && (p.src[p.pos] == 'e' || p.src[p.pos] == 'E') {
		hasExp = true
		p.pos++
		if p.pos < len(p.src) && (p.src[p.pos] == '+' || p.src[p.pos] == '-') {
			p.pos++
		}
		if p.pos >= len(p.src) || p.src[p.pos] < '0' || p.src[p.pos] > '9' {
			return jsonValue{}, fmt.Errorf("%w: missing exponent digits", ErrUnsafeNumber)
		}
		for p.pos < len(p.src) && p.src[p.pos] >= '0' && p.src[p.pos] <= '9' {
			p.pos++
		}
	}

	rawNum := string(p.src[start:p.pos])

	// Strict I-JSON integer safe-range check: integer literals must lie within [-(2^53-1), 2^53-1].
	if !hasFrac && !hasExp {
		n, err := strconv.ParseInt(rawNum, 10, 64)
		if err != nil || n > MaxSafeInteger || n < MinSafeInteger {
			return jsonValue{}, fmt.Errorf("%w: integer %s outside IEEE-754 safe range [-2^53+1, 2^53-1]", ErrUnsafeNumber, rawNum)
		}
		return jsonValue{kind: kindNumber, num: float64(n)}, nil
	}

	f, err := strconv.ParseFloat(rawNum, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
		return jsonValue{}, fmt.Errorf("%w: unrepresentable IEEE-754 float %s", ErrUnsafeNumber, rawNum)
	}
	if f == 0 && mantissaHasNonZeroDigit(rawNum) {
		return jsonValue{}, fmt.Errorf("%w: float underflow to zero %s", ErrUnsafeNumber, rawNum)
	}
	return jsonValue{kind: kindNumber, num: f}, nil
}

func mantissaHasNonZeroDigit(rawNum string) bool {
	for i := 0; i < len(rawNum); i++ {
		c := rawNum[i]
		if c == 'e' || c == 'E' {
			break
		}
		if c >= '1' && c <= '9' {
			return true
		}
	}
	return false
}

// --- RFC 8785 (JCS) Serializer ---

func serializeValue(buf *bytes.Buffer, v jsonValue) error {
	switch v.kind {
	case kindNull:
		buf.WriteString("null")
	case kindBool:
		if v.b {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case kindNumber:
		s, err := formatECMAScriptNumber(v.num)
		if err != nil {
			return err
		}
		buf.WriteString(s)
	case kindString:
		writeJCSString(buf, v.str)
	case kindArray:
		buf.WriteByte('[')
		for i, elem := range v.arr {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := serializeValue(buf, elem); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case kindObject:
		if len(v.obj) > 1 {
			sort.Slice(v.obj, func(i, j int) bool {
				return lessUTF16(v.obj[i].key, v.obj[j].key)
			})
		}
		buf.WriteByte('{')
		for i, m := range v.obj {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeJCSString(buf, m.key)
			buf.WriteByte(':')
			if err := serializeValue(buf, m.val); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("%w: unknown JSON value kind", ErrInvalidJSON)
	}
	return nil
}

// lessUTF16 compares two valid UTF-8 strings by their UTF-16 code-unit sequences
// as mandated by RFC 8785 Section 3.2.3.
func lessUTF16(a, b string) bool {
	ia, ib := 0, 0
	var pendA, pendB uint16
	hasPendA, hasPendB := false, false

	for {
		var ua, ub uint16
		var okA, okB bool

		if hasPendA {
			ua = pendA
			hasPendA = false
			okA = true
		} else if ia < len(a) {
			r, sz := utf8.DecodeRuneInString(a[ia:])
			ia += sz
			if r <= 0xFFFF {
				ua = uint16(r)
			} else {
				r1, r2 := utf16.EncodeRune(r)
				ua = uint16(r1)
				pendA = uint16(r2)
				hasPendA = true
			}
			okA = true
		}

		if hasPendB {
			ub = pendB
			hasPendB = false
			okB = true
		} else if ib < len(b) {
			r, sz := utf8.DecodeRuneInString(b[ib:])
			ib += sz
			if r <= 0xFFFF {
				ub = uint16(r)
			} else {
				r1, r2 := utf16.EncodeRune(r)
				ub = uint16(r1)
				pendB = uint16(r2)
				hasPendB = true
			}
			okB = true
		}

		if !okA || !okB {
			return !okA && okB
		}
		if ua != ub {
			return ua < ub
		}
	}
}

// writeJCSString serializes a string according to RFC 8785 Section 3.2.2.2.
func writeJCSString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				const hexDigits = "0123456789abcdef"
				buf.WriteString(`\u00`)
				buf.WriteByte(hexDigits[(r>>4)&0x0f])
				buf.WriteByte(hexDigits[r&0x0f])
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
}

// formatECMAScriptNumber formats an IEEE-754 float64 using ES2019 Number::toString(m, 10)
// rules as mandated by RFC 8785 Section 3.2.2.3.
func formatECMAScriptNumber(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", fmt.Errorf("%w: non-finite number", ErrUnsafeNumber)
	}
	if f == 0 {
		// Both +0 and -0 serialize to "0".
		return "0", nil
	}
	neg := f < 0
	if neg {
		f = -f
	}

	// Go's strconv.FormatFloat with 'e' and prec=-1 uses Ryu shortest round-trip
	// representation with round-to-even tie breaking (identical to ES2019).
	sci := strconv.FormatFloat(f, 'e', -1, 64)
	eIdx := strings.IndexByte(sci, 'e')
	mant := sci[:eIdx]
	exp, err := strconv.Atoi(sci[eIdx+1:])
	if err != nil {
		return "", fmt.Errorf("%w: failed parsing exponent %q", ErrUnsafeNumber, sci)
	}

	// Remove decimal point from mantissa to obtain significant digits s of length k.
	var digits string
	if dotIdx := strings.IndexByte(mant, '.'); dotIdx >= 0 {
		digits = mant[:dotIdx] + mant[dotIdx+1:]
	} else {
		digits = mant
	}
	k := len(digits)
	// In ECMA-262 Number::toString notation, n = exp + 1 such that value = int(digits) * 10^(n-k).
	n := exp + 1

	var b strings.Builder
	if neg {
		b.WriteByte('-')
	}

	switch {
	case k <= n && n <= 21:
		// Integer notation without exponent: digits followed by (n-k) zeros.
		b.WriteString(digits)
		for i := 0; i < n-k; i++ {
			b.WriteByte('0')
		}
	case 0 < n && n <= 21:
		// Decimal notation >= 1 with fractional part.
		b.WriteString(digits[:n])
		b.WriteByte('.')
		b.WriteString(digits[n:])
	case -6 < n && n <= 0:
		// Decimal notation in [1e-6, 1): "0." + (-n) zeros + digits.
		b.WriteString("0.")
		for i := 0; i < -n; i++ {
			b.WriteByte('0')
		}
		b.WriteString(digits)
	default:
		// Scientific notation (< 1e-6 or >= 1e+21), with explicit '+'/'-' sign and no leading exponent zeros.
		if k == 1 {
			b.WriteString(digits)
		} else {
			b.WriteByte(digits[0])
			b.WriteByte('.')
			b.WriteString(digits[1:])
		}
		b.WriteByte('e')
		if exp >= 0 {
			b.WriteByte('+')
			b.WriteString(strconv.Itoa(exp))
		} else {
			b.WriteByte('-')
			b.WriteString(strconv.Itoa(-exp))
		}
	}

	return b.String(), nil
}
