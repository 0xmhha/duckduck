// SPDX-License-Identifier: AGPL-3.0-only
package obs

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// TestPRCObsKeyedHMACAndSafeError verifies F-439 (TC-439-2 keyed HMAC only; TC-439-3 SafeError scrubbing).
func TestPRCObsKeyedHMACAndSafeError(t *testing.T) {
	// 1. TC-439-2: HashedAttr MUST drop field completely when key is empty (NEVER unkeyed SHA-256).
	if attr := HashedAttr(nil, "workspace_hmac", "ws-123"); attr.Key != "" {
		t.Fatalf("TC-439-2: empty logKey must drop HashedAttr, got key=%q val=%v", attr.Key, attr.Value)
	}
	if attr := HashedAttr([]byte{}, "workspace_hmac", "ws-123"); attr.Key != "" {
		t.Fatalf("TC-439-2: zero-length logKey must drop HashedAttr, got %+v", attr)
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	attr := HashedAttr(key, "workspace_hmac", "ws-123")
	if attr.Key != "workspace_hmac" || len(attr.Value.String()) != 32 {
		t.Fatalf("expected 32-char HMAC workspace_hmac, got key=%q val=%q", attr.Key, attr.Value.String())
	}

	// 2. TC-439-3: SafeError MUST scrub DSN, Bearer, JWT, API key, RRN, card, email from wrapped errors.
	rawErr := errors.New("dial postgres://admin:TopSecret99!@db.internal:5432/prod failed with Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig12345 and sk-live-SuperSecretKey1234567890 for alice@corp.example rrn 900101-1234567 card 4532-0151-1283-0366")
	safe := SafeError(rawErr)
	for _, secret := range []string{
		"TopSecret99!",
		"eyJhbGciOiJIUzI1NiJ9",
		"sk-live-SuperSecretKey1234567890",
		"alice@corp.example",
		"900101-1234567",
		"4532-0151-1283-0366",
	} {
		if strings.Contains(safe, secret) {
			t.Fatalf("TC-439-3: SafeError leaked %q in %q", secret, safe)
		}
	}
	if SafeError(nil) != "" {
		t.Fatalf("SafeError(nil) must return empty string")
	}

	// 3. New operational allowlisted keys pass cleanly while non-allowlisted keys stay [REDACTED].
	var buf bytes.Buffer
	logger := NewLogger(&buf, "engine", "engine")
	logger.Info("run.terminated",
		"event", "run.terminated",
		"reason_code", "loop_detected",
		"agent_id", "ag-1",
		"trigger_id", "trg-1",
		"rule_id", "R-1",
		"raw_body", "secret body text",
	)
	var line map[string]any
	if err := json.Unmarshal(buf.Bytes(), &line); err != nil {
		t.Fatalf("unmarshal log JSON: %v", err)
	}
	if line["reason_code"] != "loop_detected" || line["agent_id"] != "ag-1" || line["trigger_id"] != "trg-1" {
		t.Fatalf("expected operational allowlisted keys preserved: %+v", line)
	}
	if line["raw_body"] != RedactedPlaceholder {
		t.Fatalf("non-allowlisted key raw_body must be redacted: %+v", line)
	}
}
