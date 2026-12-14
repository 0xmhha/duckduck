// SPDX-License-Identifier: AGPL-3.0-only

package canonicaljson

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"testing"
)

func TestRFC8785UTF16KeyOrder(t *testing.T) {
	// RFC 8785 Section 3.2.3 key ordering combined with jcs-nfc-sha256-v1 NFC normalization:
	// - U+1F600 (emoji 😀) encodes in UTF-16 as surrogate pair 0xD83D 0xDE00,
	//   so it MUST sort BEFORE NFC-invariant BMP code points above 0xDFFF
	//   (U+E000, U+FEFF, U+FF01), even though in UTF-8 / code-point order those come first.
	// - U+FB33 (Hebrew Dalet With Dagesh) is a Unicode NFC composition exclusion whose NFC form
	//   is U+05D3 U+05BC (דּ), so under jcs-nfc-sha256-v1 it normalizes FIRST and sorts at 0x05D3
	//   (before € = 0x20AC).
	input := []byte(`{
		"\u20ac": "Euro Sign",
		"\n": "Newline",
		"1": "One",
		"\u0080": "Control",
		"\ufb33": "Hebrew Letter Dalet With Dagesh",
		"\ud83d\ude00": "Emoji: Grinning Face",
		"\u00f6": "Latin Small Letter O With Diaeresis",
		"\ue000": "Private Use Area",
		"\uff01": "Fullwidth Exclamation"
	}`)

	got, err := Canonicalize(input)
	if err != nil {
		t.Fatalf("Canonicalize failed: %v", err)
	}

	// Expected UTF-16 code unit order after NFC normalization:
	// 0x000A ("\n"), 0x0031 ("1"), 0x0080, 0x00F6 ("ö"), 0x05D3 0x05BC (NFC of \ufb33),
	// 0x20AC ("€"), 0xD83D 0xDE00 ("😀"), 0xE000, 0xFF01 ("！")
	want := `{"\n":"Newline","1":"One","` + "\u0080" + `":"Control","ö":"Latin Small Letter O With Diaeresis","` + "\u05d3\u05bc" + `":"Hebrew Letter Dalet With Dagesh","€":"Euro Sign","😀":"Emoji: Grinning Face","` + "\ue000" + `":"Private Use Area","！":"Fullwidth Exclamation"}`
	if string(got) != want {
		t.Fatalf("UTF-16 key order mismatch:\n got: %s\nwant: %s", got, want)
	}
}

func TestRFC8785NumberVectors(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{`-0`, `0`},
		{`-0.0`, `0`},
		{`0.0`, `0`},
		{`-0e0`, `0`},
		{`1`, `1`},
		{`-1`, `-1`},
		{`4.50`, `4.5`},
		{`2e-3`, `0.002`},
		{`1e-6`, `0.000001`},
		{`1e-7`, `1e-7`},
		{`-1e-7`, `-1e-7`},
		{`1.23e-7`, `1.23e-7`},
		{`1e20`, `100000000000000000000`},
		{`1e21`, `1e+21`},
		{`-1e21`, `-1e+21`},
		{`1E30`, `1e+30`},
		{`333333333.33333329`, `333333333.3333333`},
		{`0.000000000000000000000000001`, `1e-27`},
		{`0.000000999999999999999954748111825886258685613938723690807819366455078125`, `0.000001`},
		{`5e-324`, `5e-324`},
		{`9007199254740991`, `9007199254740991`},
		{`-9007199254740991`, `-9007199254740991`},
	}

	for _, tc := range cases {
		got, err := Canonicalize([]byte(tc.in))
		if err != nil {
			t.Errorf("Canonicalize(%s) unexpected error: %v", tc.in, err)
			continue
		}
		if string(got) != tc.want {
			t.Errorf("Canonicalize(%s) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

func TestRFC8785StringEscapingAndNormalization(t *testing.T) {
	// Control chars < 0x20 escaped, '/', '<', '>', '&' NOT escaped, CRLF & CR -> LF, NFD -> NFC, NFKC preserved.
	in := []byte(`{"text":"a\r\nb\rc\/<>&\"\\\b\f\t\u0000\u001f","nfd":"e\u0301","hangul_nfd":"\u1112\u1161\u11ab\u1100\u1173\u11af","ligature":"\ufb01"}`)
	got, err := Canonicalize(in)
	if err != nil {
		t.Fatalf("Canonicalize failed: %v", err)
	}
	want := `{"hangul_nfd":"한글","ligature":"ﬁ","nfd":"é","text":"a\nb\nc/<>&\"\\\b\f\t\u0000\u001f"}`
	if string(got) != want {
		t.Fatalf("string canonicalization mismatch:\n got: %s\nwant: %s", got, want)
	}
}

func TestRejectDuplicateKeysAfterNFCAndLineEndingNormalization(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"exact_duplicate", `{"a":1,"a":2}`},
		{"latin_nfd_vs_nfc", `{"e\u0301":1,"\u00e9":2}`},
		{"hangul_nfd_vs_nfc", `{"\u1112\u1161\u11ab":1,"한":2}`},
		{"crlf_vs_lf_key", `{"line1\r\nline2":1,"line1\nline2":2}`},
		{"cr_vs_lf_key", `{"line1\rline2":1,"line1\nline2":2}`},
		{"nested_nfc_duplicate", `{"outer":{"e\u0301":true,"é":false}}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Canonicalize([]byte(tc.raw))
			if !errors.Is(err, ErrDuplicateKey) {
				t.Fatalf("expected ErrDuplicateKey for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestRejectUnsafeAndNonIJSONNumbers(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"int_above_max_safe", `9007199254740992`},
		{"int_below_min_safe", `-9007199254740992`},
		{"int64_max", `9223372036854775807`},
		{"uint64_max", `18446744073709551615`},
		{"huge_int", `999999999999999999999999999999`},
		{"nan_literal", `NaN`},
		{"inf_literal", `Infinity`},
		{"neg_inf_literal", `-Infinity`},
		{"float_overflow", `1e400`},
		{"float_underflow", `1e-400`},
		{"leading_zero", `01`},
		{"trailing_dot", `1.`},
		{"missing_exp_digits", `1e+`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Canonicalize([]byte(tc.raw))
			if !errors.Is(err, ErrUnsafeNumber) {
				t.Fatalf("expected ErrUnsafeNumber for %s (%s), got %v", tc.name, tc.raw, err)
			}
		})
	}

	// Verify HashV1 also rejects NaN, Inf, and unsafe Go int64/uint64.
	if _, _, err := HashV1(map[string]any{"x": math.NaN()}); !errors.Is(err, ErrUnsafeNumber) {
		t.Fatalf("expected ErrUnsafeNumber for NaN in HashV1, got %v", err)
	}
	if _, _, err := HashV1(map[string]any{"x": math.Inf(1)}); !errors.Is(err, ErrUnsafeNumber) {
		t.Fatalf("expected ErrUnsafeNumber for +Inf in HashV1, got %v", err)
	}
	if _, _, err := HashV1(map[string]any{"x": math.Inf(-1)}); !errors.Is(err, ErrUnsafeNumber) {
		t.Fatalf("expected ErrUnsafeNumber for -Inf in HashV1, got %v", err)
	}
	if _, _, err := HashV1(map[string]any{"id": int64(9007199254740992)}); !errors.Is(err, ErrUnsafeNumber) {
		t.Fatalf("expected ErrUnsafeNumber for unsafe int64 in HashV1, got %v", err)
	}
	if _, _, err := HashV1(map[string]any{"id": uint64(9007199254740992)}); !errors.Is(err, ErrUnsafeNumber) {
		t.Fatalf("expected ErrUnsafeNumber for unsafe uint64 in HashV1, got %v", err)
	}
}

func TestRejectInvalidUTF8AndLoneSurrogates(t *testing.T) {
	if _, err := Canonicalize([]byte{'"', 0xff, 0xfe, '"'}); !errors.Is(err, ErrInvalidUTF8) {
		t.Fatalf("expected ErrInvalidUTF8, got %v", err)
	}
	if _, _, err := HashV1(map[string]string{"bad": string([]byte{0xff, 0xfe})}); !errors.Is(err, ErrInvalidUTF8) {
		t.Fatalf("expected ErrInvalidUTF8 in HashV1, got %v", err)
	}

	surrogates := []string{
		`"\ud800"`,
		`"\udc00"`,
		`"\ud83d"`,
		`"\ud83d\u0041"`,
		`"\ud83d\ud83d"`,
	}
	for _, s := range surrogates {
		if _, err := Canonicalize([]byte(s)); !errors.Is(err, ErrLoneSurrogate) {
			t.Errorf("expected ErrLoneSurrogate for %s, got %v", s, err)
		}
	}
}

// TestSpikeSP08DeterministicBrainHashing verifies Spike SP-08: Brain version JSON
// hashes identically regardless of field order, whitespace, CRLF/CR/LF, or NFD/NFC.
func TestSpikeSP08DeterministicBrainHashing(t *testing.T) {
	type brainPolicy struct {
		Do       []string `json:"do"`
		Dont     []string `json:"dont"`
		AskFirst []string `json:"ask_first"`
	}
	type brainDocument struct {
		SchemaVersion int         `json:"schema_version"`
		AutonomyLevel string      `json:"autonomy_level"`
		Persona       string      `json:"persona"`
		Skills        []string    `json:"skills"`
		Policy        brainPolicy `json:"policy"`
		Temperature   float64     `json:"temperature"`
	}

	doc := brainDocument{
		SchemaVersion: 1,
		AutonomyLevel: "L1",
		Persona:       "당신은 안전한 업무 도우미입니다.\n항상 카페 café 규칙을 지킵니다.",
		Skills:        []string{"일정 정리", "문서 요약"},
		Policy: brainPolicy{
			Do:       []string{"출처를 표기한다"},
			Dont:     []string{"주민등록번호를 외부로 전송하지 않는다"},
			AskFirst: []string{"외부 이메일 발송"},
		},
		Temperature: 0.0,
	}

	h1, c1, err := HashV1(doc)
	if err != nil {
		t.Fatalf("HashV1(struct) failed: %v", err)
	}
	if len(h1) != 64 {
		t.Fatalf("expected 64-char sha256 hex, got %d (%q)", len(h1), h1)
	}

	// Same logical Brain document with shuffled keys, extra whitespace, CRLF line endings,
	// NFD Hangul + NFD Latin "cafe\u0301", and "-0.0" temperature.
	rawShuffled := json.RawMessage(`{
		"temperature": -0.0,
		"policy": {
			"ask_first": ["외부 이메일 발송"],
			"dont": ["주민등록번호를 외부로 전송하지 않는다"],
			"do": ["출처를 표기한다"]
		},
		"skills": ["\u110b\u1175\u11af\u110c\u1165\u11bc 정리", "문서 요약"],
		"persona": "당신은 안전한 업무 도우미입니다.\r\n항상 카페 cafe\u0301 규칙을 지킵니다.",
		"autonomy_level": "L1",
		"schema_version": 1
	}`)

	h2, c2, err := HashV1(rawShuffled)
	if err != nil {
		t.Fatalf("HashV1(rawShuffled) failed: %v", err)
	}

	if h1 != h2 {
		t.Fatalf("SP-08 determinism failed:\n h1=%s\n h2=%s\n c1=%s\n c2=%s", h1, h2, c1, c2)
	}
	if !bytes.Equal(c1, c2) {
		t.Fatalf("canonical bytes differ:\n c1=%s\n c2=%s", c1, c2)
	}

	if err := VerifySaved(c1, h1); err != nil {
		t.Fatalf("VerifySaved failed: %v", err)
	}
	if err := VerifySaved(c1, "0000000000000000000000000000000000000000000000000000000000000000"); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch, got %v", err)
	}
}

func BenchmarkSpikeSP08HashV1Brain(b *testing.B) {
	rawBrain := json.RawMessage(`{
		"schema_version": 1,
		"autonomy_level": "L2",
		"persona": "You are DuckDuck's careful research assistant.\r\nAlways verify sources and protect cafe\u0301 customer data.",
		"skills": ["summarize", "schedule", "calendar-check", "policy-audit"],
		"allowed_domains": ["api.example.com", "docs.example.com"],
		"policy": {
			"do": ["Cite every external source", "Mask PII before external calls"],
			"dont": ["Send credentials outside approved hosts", "Execute unverified scripts"],
			"ask_first": ["Send external emails", "Modify billing records", "Delete files"]
		},
		"blocks": [
			{"id": "blk-1", "slot": "intake_guard", "priority": 10},
			{"id": "blk-2", "slot": "think", "priority": 20},
			{"id": "blk-3", "slot": "act", "priority": 30}
		]
	}`)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h, _, err := HashV1(rawBrain)
		if err != nil || len(h) != 64 {
			b.Fatalf("HashV1 failed: err=%v len=%d", err, len(h))
		}
	}
}
