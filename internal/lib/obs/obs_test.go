// SPDX-License-Identifier: AGPL-3.0-only

package obs

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"testing"
)

func TestLoggerNeverLeaksSecretsOrPII(t *testing.T) {
	var buf bytes.Buffer
	logKey := []byte("0123456789abcdef0123456789abcdef")
	wsHMAC := WorkspaceHMAC(logKey, "11111111-1111-4111-8111-111111111111")
	if len(wsHMAC) != 32 {
		t.Fatalf("expected 32-char workspace hmac, got %q", wsHMAC)
	}
	if got := WorkspaceHMAC(nil, "11111111-1111-4111-8111-111111111111"); got != "" {
		t.Fatalf("empty log key must not fall back to unkeyed hash, got %q", got)
	}

	logger := NewLogger(&buf, "guard", "CP-23")

	secrets := []string{
		"sk-live-superSecretAPIKey1234567890",
		"Bearer " + "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" + "." + "eyJzdWIiOiJ1c2VyLTEifQ" + "." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
		"alice.kim@secret-corp.example",
		"900101-1234567",
		"123-45-6789",
		"4532-0151-1283-0366",
		"010-9876-5432",
		"postgres://core:UltraSecretPass99@db.internal:5432/duckduck_main",
		"-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQ==\n-----END PRIVATE KEY-----",
		"super-sensitive-user-prompt-body",
		"my-secret-cookie-value",
	}

	// 1. Log with a mix of allowlisted safe fields and forbidden non-allowlisted fields.
	logger.Info("guard_check completed for alice.kim@secret-corp.example with sk-live-superSecretAPIKey1234567890",
		slog.String("event", "guard.check"),
		slog.String("workspace_hmac", wsHMAC),
		slog.String("run_id", "550e8400-e29b-41d4-a716-446655440000"),
		slog.String("step_id", "step-01"),
		slog.String("gp", "GP-1"),
		slog.String("verdict", "mask"),
		slog.String("status", "ok"),
		slog.Int("latency_ms", 4),
		// Non-allowlisted keys MUST be scrubbed to [REDACTED].
		slog.String("prompt", "super-sensitive-user-prompt-body"),
		slog.String("cookie", "my-secret-cookie-value"),
		slog.String("authorization", secrets[1]),
		// Allowlisted key containing embedded PII/secret MUST ALSO be scrubbed!
		slog.String("err_code", "err with rrn 900101-1234567 ssn 123-45-6789 card 4532-0151-1283-0366 phone 010-9876-5432 dsn postgres://core:UltraSecretPass99@db.internal:5432/duckduck_main"),
	)

	// 2. Log with With() and grouped attributes carrying PEM key and secrets.
	derived := logger.With(
		slog.String("raw_pem", secrets[8]),
		slog.Group("nested",
			slog.String("api_key", secrets[0]),
			slog.String("event", "nested.ok"),
		),
	)
	derived.Error("failed calling provider",
		slog.String("err_code", "ERR_UPSTREAM"),
		slog.String("body", "password=HiddenPassword42!"),
	)

	out := buf.String()

	// Assert ZERO sensitive values appear anywhere in the emitted log buffer.
	for _, secret := range secrets {
		if strings.Contains(out, secret) {
			t.Fatalf("SECRET LEAKED TO LOG BUFFER: found %q in:\n%s", secret, out)
		}
	}
	for _, leak := range []string{"UltraSecretPass99", "HiddenPassword42", "MIIEvQIBADANBgkqhkiG9w0BAQ", "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"} {
		if strings.Contains(out, leak) {
			t.Fatalf("SENSITIVE FRAGMENT LEAKED: found %q in:\n%s", leak, out)
		}
	}

	// Assert safe allowlisted fields survived intact.
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSON log lines, got %d:\n%s", len(lines), out)
	}

	var first map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatalf("log line 0 is not valid JSON: %v", err)
	}
	if first["role"] != "guard" || first["component"] != "CP-23" {
		t.Fatalf("missing role/component: %+v", first)
	}
	if first["workspace_hmac"] != wsHMAC {
		t.Fatalf("workspace_hmac corrupted: got %v, want %v", first["workspace_hmac"], wsHMAC)
	}
	if first["run_id"] != "550e8400-e29b-41d4-a716-446655440000" {
		t.Fatalf("UUID run_id should not be false-positive redacted, got %v", first["run_id"])
	}
	if first["prompt"] != RedactedPlaceholder {
		t.Fatalf("non-allowlisted key prompt must be [REDACTED], got %v", first["prompt"])
	}
	if first["cookie"] != RedactedPlaceholder {
		t.Fatalf("non-allowlisted key cookie must be [REDACTED], got %v", first["cookie"])
	}
	if logger.RedactionCount() == 0 {
		t.Fatalf("expected RedactionCount > 0")
	}
}

func TestLoggerConcurrencySafe(t *testing.T) {
	var mu sync.Mutex
	var buf bytes.Buffer
	syncWriter := writerFunc(func(p []byte) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		return buf.Write(p)
	})

	logger := NewLogger(syncWriter, "engine", "CP-21")
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				logger.Info("step",
					slog.String("event", "step.done"),
					slog.String("secret_input", "sk-concurrentSecret1234567890"),
				)
			}
		}()
	}
	wg.Wait()

	if strings.Contains(buf.String(), "sk-concurrentSecret1234567890") {
		t.Fatalf("secret leaked under concurrency")
	}
	if logger.RedactionCount() != 16*20 {
		t.Fatalf("expected %d redactions, got %d", 16*20, logger.RedactionCount())
	}
}

type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestMetricsRegistryPrometheusAndPercentiles(t *testing.T) {
	reg := NewRegistry()

	reqCounter := reg.Counter("dd_guard_checks_total", "Total guard checks executed",
		Label{Name: "gp", Value: "GP-1"},
		Label{Name: "verdict", Value: "allow"},
	)
	reqCounter.Inc()
	reqCounter.Add(4)
	reqCounter.Add(-10) // ignored

	if reqCounter.Value() != 5 {
		t.Fatalf("expected counter=5, got %v", reqCounter.Value())
	}

	latHist := reg.Histogram("dd_guard_latency_ms", "Guard evaluation latency in milliseconds",
		[]float64{1, 5, 10, 50, 100},
		Label{Name: "gp", Value: "GP-1"},
	)
	// Record 1..100 ms so p50=50, p95=95, p99=99.
	for i := 1; i <= 100; i++ {
		latHist.Observe(float64(i))
	}

	p50, p95, p99 := latHist.Percentiles()
	if p50 != 50 || p95 != 95 || p99 != 99 {
		t.Fatalf("unexpected percentiles: p50=%v p95=%v p99=%v, want 50/95/99", p50, p95, p99)
	}
	if latHist.Count() != 100 || latHist.Sum() != 5050 {
		t.Fatalf("unexpected count/sum: %d / %v", latHist.Count(), latHist.Sum())
	}

	// Ensure PII in metric labels is also scrubbed.
	piiCounter := reg.Counter("dd_label_scrub_test", "Scrub check", Label{Name: "info", Value: "user@example.com"})
	piiCounter.Inc()

	prom := reg.RenderPrometheus()
	for _, want := range []string{
		"# HELP dd_guard_checks_total Total guard checks executed",
		"# TYPE dd_guard_checks_total counter",
		`dd_guard_checks_total{gp="GP-1",verdict="allow"} 5`,
		"# TYPE dd_guard_latency_ms histogram",
		`dd_guard_latency_ms_bucket{gp="GP-1",le="10"} 10`,
		`dd_guard_latency_ms_bucket{gp="GP-1",le="+Inf"} 100`,
		`dd_guard_latency_ms_sum{gp="GP-1"} 5050`,
		`dd_guard_latency_ms_count{gp="GP-1"} 100`,
		`dd_label_scrub_test{info="[REDACTED]"} 1`,
	} {
		if !strings.Contains(prom, want) {
			t.Fatalf("RenderPrometheus missing %q:\n%s", want, prom)
		}
	}
	if strings.Contains(prom, "user@example.com") {
		t.Fatalf("PII leaked in Prometheus label:\n%s", prom)
	}
}
