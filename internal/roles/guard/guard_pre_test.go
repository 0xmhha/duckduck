// SPDX-License-Identifier: AGPL-3.0-only
package guard_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/roles/guard"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

type guardHandlerRT struct{ h http.Handler }

func (rt guardHandlerRT) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.h.ServeHTTP(rec, req)
	return rec.Result(), nil
}

// TestPREGuardIdentityRevokeAndNumericOnlyUsage verifies F-828 /guard/v1/identity/revoke
// and F-822 numeric-only usage metrics with zero canary/PII/URL leakage.
func TestPREGuardIdentityRevokeAndNumericOnlyUsage(t *testing.T) {
	ctx := context.Background()
	kb, err := serviceauth.GenerateDevKeyBundle()
	if err != nil {
		t.Fatalf("GenerateDevKeyBundle: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	var mu sync.Mutex
	var usageReqs []rpc.UsageRecordReq
	var usageRaw []string

	coreID := kb.IdentityFor(serviceauth.RoleCore)
	coreMux := http.NewServeMux()
	coreMux.Handle(guard.PathCoreUsageRecord, serviceauth.RequireCaller(coreID, guard.ActionCoreUsageRecord, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var req rpc.UsageRecordReq
		_ = json.Unmarshal(raw, &req)
		mu.Lock()
		usageRaw = append(usageRaw, string(raw))
		usageReqs = append(usageReqs, req)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(rpc.UsageRecordResp{Recorded: true})
	})))

	guardID := kb.IdentityFor(serviceauth.RoleGuard)
	coreClient := serviceauth.NewInProcessClient(guardID, serviceauth.RoleCore, "http://core.local", guardHandlerRT{h: coreMux}, 5*time.Second)

	fixedNow := time.Date(2026, 12, 16, 4, 30, 0, 0, time.UTC)
	srv, err := guard.NewServer(guard.Config{
		Identity:       guardID,
		CoreClient:     coreClient,
		SigningKeyID:   "guard-pre-k1",
		SigningPrivKey: priv,
		SigningPubKey:  pub,
		Clock:          func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatalf("guard.NewServer: %v", err)
	}

	coreToGuard := serviceauth.NewInProcessClient(coreID, serviceauth.RoleGuard, "http://guard.local", guardHandlerRT{h: srv.Handler()}, 5*time.Second)
	engineToGuard := serviceauth.NewInProcessClient(kb.IdentityFor(serviceauth.RoleEngine), serviceauth.RoleGuard, "http://guard.local", guardHandlerRT{h: srv.Handler()}, 5*time.Second)

	// --- Part A: F-822 Numeric-Only Usage Metrics (zero canary / PII / URL leakage) ---
	canarySecret := "sk-live-CANARYSECRETVALUE999999999999"
	canaryRRN := "900101-1234567"
	canaryURL := "https://canary-sensitive-host.example/internal?tok=canary777"

	// 1. Trigger guard_verdict_count + guard_block_count with canary secret & RRN & URL!
	var blkResp rpc.GuardCheckResp
	if err := engineToGuard.PostJSON(ctx, "/guard/v1/check", "guard.check", rpc.GuardCheckReq{
		GP:          rpc.GP4,
		WorkspaceID: "ws-guard-pre",
		AgentID:     "ag-guard-pre",
		RunID:       "run-guard-pre-1",
		StepID:      "step-1",
		Provenance:  manifest.ProvenanceOwner,
		Destination: canaryURL,
		Content:     "민감정보 " + canaryRRN + " 비밀키 " + canarySecret + " 주소 " + canaryURL,
	}, &blkResp); err != nil {
		t.Fatalf("guard.check block call: %v", err)
	}
	if blkResp.Verdict != rpc.VerdictBlock {
		t.Fatalf("expected block verdict, got %s", blkResp.Verdict)
	}

	// 2. Trigger guard_verdict_count + guard_release_count (approved clean request).
	var relResp rpc.GuardCheckResp
	if err := engineToGuard.PostJSON(ctx, "/guard/v1/check", "guard.check", rpc.GuardCheckReq{
		GP:             rpc.GP4,
		WorkspaceID:    "ws-guard-pre",
		AgentID:        "ag-guard-pre",
		RunID:          "run-guard-pre-2",
		StepID:         "step-2",
		Provenance:     manifest.ProvenanceOwner,
		Approved:       true,
		Destination:    "https://api.allowed.example/ok",
		AllowedDomains: []string{"api.allowed.example"},
		Content:        "안전한 공지 텍스트",
	}, &relResp); err != nil {
		t.Fatalf("guard.check release call: %v", err)
	}
	if relResp.Verdict != rpc.VerdictAllow {
		t.Fatalf("expected allow verdict for approved release, got %s", relResp.Verdict)
	}

	// 3. Trigger false_positive_report_count via POST /guard/v1/false-positive.
	var fpResp map[string]bool
	if err := coreToGuard.PostJSON(ctx, guard.RouteFalsePositive, guard.ActionFalsePositive, map[string]string{
		"workspace_id": "ws-guard-pre",
		"agent_id":     "ag-guard-pre",
	}, &fpResp); err != nil {
		t.Fatalf("guard.false_positive call: %v", err)
	}
	if !fpResp["recorded"] {
		t.Fatalf("expected recorded=true from false-positive endpoint, got %+v", fpResp)
	}

	// 4. Trigger guard_failure_count by checking an already-ended Run (QA-19 ErrRunEnded).
	srv.RunEnd(rpc.RunEndNotifyReq{WorkspaceID: "ws-guard-pre", RunID: "run-ended-fail"})
	_, endErr := srv.Check(ctx, rpc.GuardCheckReq{
		GP:          rpc.GP3,
		WorkspaceID: "ws-guard-pre",
		AgentID:     "ag-guard-pre",
		RunID:       "run-ended-fail",
		Provenance:  manifest.ProvenanceOwner,
		Content:     "ended run canary " + canarySecret,
	})
	if endErr == nil {
		t.Fatalf("expected ErrRunEnded on ended run")
	}

	// Wait for all async usage events to drain cleanly.
	srv.WaitUsage()

	mu.Lock()
	gotReqs := append([]rpc.UsageRecordReq(nil), usageReqs...)
	gotRaw := strings.Join(usageRaw, "\n")
	mu.Unlock()

	totals := make(map[string]int64)
	eventIDs := make(map[string]bool)
	for _, u := range gotReqs {
		if u.EventID == "" {
			t.Fatalf("F-822: usage event missing event_id: %+v", u)
		}
		if eventIDs[u.EventID] {
			t.Fatalf("F-822: duplicate usage event_id %q", u.EventID)
		}
		eventIDs[u.EventID] = true
		totals[u.Metric] += u.Delta
	}

	for _, wantMetric := range []string{
		"guard_verdict_count",
		"guard_block_count",
		"guard_release_count",
		"false_positive_report_count",
		"guard_failure_count",
	} {
		if totals[wantMetric] < 1 {
			t.Fatalf("F-822: expected metric %q >= 1, got totals=%+v", wantMetric, totals)
		}
	}

	// Verify ZERO canary secrets, PII, or URLs leaked into usage payloads!
	for _, forbidden := range []string{
		canarySecret,
		"CANARYSECRETVALUE",
		canaryRRN,
		canaryURL,
		"canary-sensitive-host.example",
		"canary777",
		"api.allowed.example",
		"민감정보",
	} {
		if strings.Contains(gotRaw, forbidden) {
			t.Fatalf("F-822 PRIVACY VIOLATION: canary %q leaked in guard usage payload: %s", forbidden, gotRaw)
		}
	}

	// --- Part B: F-828 POST /guard/v1/identity/revoke ---
	var revResp rpc.IdentityRevokeResp
	if err := coreToGuard.PostJSON(ctx, guard.RouteIdentityRevoke, guard.ActionIdentityRevoke, rpc.IdentityRevokeReq{
		Role:   string(serviceauth.RoleEngine),
		Reason: "compromised_engine_test",
	}, &revResp); err != nil {
		t.Fatalf("guard identity.revoke RPC: %v", err)
	}
	if !revResp.Revoked || revResp.Role != string(serviceauth.RoleEngine) || !revResp.RevokedAt.Equal(fixedNow) {
		t.Fatalf("unexpected guard identity.revoke resp: %+v", revResp)
	}

	// Revoked engine role MUST immediately get 403 Forbidden!
	var blockedAfterRevoke rpc.GuardCheckResp
	if err := engineToGuard.PostJSON(ctx, "/guard/v1/check", "guard.check", rpc.GuardCheckReq{
		GP:          rpc.GP1,
		WorkspaceID: "ws-guard-pre",
		Provenance:  manifest.ProvenanceOwner,
		Content:     "hello",
	}, &blockedAfterRevoke); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("F-828 TC-828-9: expected revoked engine caller to fail with 403, got %v", err)
	}

	// Non-revoked core role MUST still be able to call guard!
	var coreCheckResp rpc.GuardCheckResp
	if err := coreToGuard.PostJSON(ctx, "/guard/v1/check", "guard.check", rpc.GuardCheckReq{
		GP:          rpc.GP1,
		WorkspaceID: "ws-guard-pre",
		Provenance:  manifest.ProvenanceOwner,
		Content:     "hello from core",
	}, &coreCheckResp); err != nil || coreCheckResp.Verdict != rpc.VerdictAllow {
		t.Fatalf("expected non-revoked core caller to succeed, resp=%+v err=%v", coreCheckResp, err)
	}
	srv.WaitUsage()
}
