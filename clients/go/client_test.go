// SPDX-License-Identifier: Apache-2.0
package duckduck

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// handlerRoundTripper dispatches *http.Request directly to an http.Handler via
// httptest.NewRecorder so unit tests exercise the full net/http client/handler
// path cleanly offline and in sandboxed environments without binding TCP ports.
type handlerRoundTripper struct {
	handler http.Handler
}

func (rt handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.handler.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func TestNew_Validation(t *testing.T) {
	if _, err := New(""); err == nil {
		t.Fatal("expected error for empty baseURL")
	}
	if _, err := New("ftp://example.com"); err == nil {
		t.Fatal("expected error for unsupported scheme")
	}
	c1, err := New("https://duckduck.example.com/")
	if err != nil || c1.baseURL != "https://duckduck.example.com/api/v1" {
		t.Fatalf("unexpected normalized baseURL: %v, %v", c1, err)
	}
	c2, err := New("https://duckduck.example.com/api/v1")
	if err != nil || c2.baseURL != "https://duckduck.example.com/api/v1" {
		t.Fatalf("unexpected existing /api/v1 baseURL: %v, %v", c2, err)
	}
}

func TestClient_AllPrimaryEndpoints(t *testing.T) {
	now := time.Date(2026, 12, 14, 15, 0, 0, 0, time.UTC)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify session cookie + bearer auth propagation on every request.
		if got := r.Header.Get("Authorization"); got != "Bearer test-bearer-token" {
			http.Error(w, `{"code":"unauthorized","message":"missing bearer"}`, http.StatusUnauthorized)
			return
		}
		cookie, err := r.Cookie(DefaultSessionCookieName)
		if err != nil || cookie.Value != "sess-abc-123" {
			http.Error(w, `{"code":"unauthorized","message":"missing session cookie"}`, http.StatusUnauthorized)
			return
		}

		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agents":
			var req CreateAgentRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(Agent{
				ID:            "agt_01",
				WorkspaceID:   "ws_01",
				Name:          req.Name,
				Description:   req.Description,
				State:         "enabled",
				AutonomyLevel: req.AutonomyLevel,
				CreatedAt:     now,
			})

		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/agents/agt_01":
			_ = json.NewEncoder(w).Encode(Agent{
				ID:            "agt_01",
				WorkspaceID:   "ws_01",
				Name:          "Morning Assistant",
				State:         "enabled",
				AutonomyLevel: "L1",
				CreatedAt:     now,
			})

		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/agents/agt_01/brain":
			if r.Header.Get(HeaderReauthToken) != "reauth-xyz" {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(APIError{Code: "reauth_required", Message: "step-up reauth required"})
				return
			}
			var req UpdateBrainRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			_ = json.NewEncoder(w).Encode(BrainVersion{
				ID:            "bv_02",
				AgentID:       "agt_01",
				VersionNumber: 2,
				ContentSHA256: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
				Persona:       req.Persona,
				AutonomyLevel: req.AutonomyLevel,
				Label:         "live",
				CreatedAt:     now,
			})

		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agents/agt_01/runs":
			var req TriggerRunRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(Run{
				ID:         "run_99",
				AgentID:    "agt_01",
				RevisionID: "rev_04",
				Status:     "queued",
				CreatedAt:  now,
			})

		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/approvals/apr_55/decide":
			var req ApproveActionRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			_ = json.NewEncoder(w).Encode(ApprovalDecision{
				ApprovalID: "apr_55",
				Status:     "approved",
				Scope:      req.Scope,
				DecidedAt:  now,
			})

		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/marketplace/plugins":
			if r.URL.Query().Get("kind") != "tool" || r.URL.Query().Get("q") != "calendar" || r.URL.Query().Get("limit") != "10" {
				http.Error(w, `{"code":"bad_query","message":"unexpected query params"}`, http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(MarketplaceListResponse{
				Plugins: []MarketplacePlugin{
					{
						PluginRef:    "io.duckduck.core/calendar@official",
						ID:           "io.duckduck.core/calendar",
						Market:       "official",
						Name:         "Calendar",
						Version:      "1.0.0",
						Publisher:    "DuckDuck Platform",
						Runtime:      "container",
						Status:       "published",
						DigestSHA256: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
					},
				},
				NextCursor: "cursor-2",
			})

		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/agents/agt_01/emergency-stop":
			_ = json.NewEncoder(w).Encode(EmergencyStopResponse{
				AgentID:       "agt_01",
				Paused:        true,
				StoppedRunIDs: []string{"run_99"},
			})

		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/agents/agt_01":
			if r.Header.Get(HeaderReauthToken) != "reauth-del" {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(APIError{Code: "reauth_required", Message: "reauth required"})
				return
			}
			w.WriteHeader(http.StatusNoContent)

		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(APIError{Code: "not_found", Message: "unknown route"})
		}
	})

	client, err := New(
		"https://duckduck.example.com",
		WithHTTPClient(&http.Client{Transport: handlerRoundTripper{handler: handler}}),
		WithBearerToken("test-bearer-token"),
		WithSessionCookie("sess-abc-123"),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx := context.Background()

	// 1. CreateAgent & GetAgent
	agent, err := client.CreateAgent(ctx, CreateAgentRequest{
		Name:          "Morning Assistant",
		Description:   "Summarizes calendar and mail.",
		AutonomyLevel: "L1",
	})
	if err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}
	if agent.ID != "agt_01" || agent.Name != "Morning Assistant" {
		t.Fatalf("unexpected agent: %+v", agent)
	}
	fetched, err := client.GetAgent(ctx, "agt_01")
	if err != nil || fetched.ID != "agt_01" {
		t.Fatalf("GetAgent: %+v, err=%v", fetched, err)
	}

	// 2. UpdateBrain (missing reauth returns structured APIError; with reauth succeeds)
	_, err = client.UpdateBrain(ctx, "agt_01", UpdateBrainRequest{
		Mode:          "form",
		ApplyMode:     "hot_apply",
		Persona:       "Concise and helpful",
		AutonomyLevel: "L2",
	})
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden || apiErr.Code != "reauth_required" {
		t.Fatalf("expected 403 reauth_required APIError, got: %v", err)
	}

	bv, err := client.UpdateBrain(ctx, "agt_01", UpdateBrainRequest{
		Mode:          "form",
		ApplyMode:     "hot_apply",
		Persona:       "Concise and helpful",
		AutonomyLevel: "L2",
		ReauthToken:   "reauth-xyz",
	})
	if err != nil {
		t.Fatalf("UpdateBrain with reauth: %v", err)
	}
	if bv.ID != "bv_02" || bv.VersionNumber != 2 {
		t.Fatalf("unexpected BrainVersion: %+v", bv)
	}

	// 3. TriggerRun
	run, err := client.TriggerRun(ctx, "agt_01", TriggerRunRequest{
		Input:          "Check my schedule for tomorrow",
		TriggerKind:    "user_request",
		IdempotencyKey: "idem-001",
	})
	if err != nil {
		t.Fatalf("TriggerRun: %v", err)
	}
	if run.ID != "run_99" || run.Status != "queued" {
		t.Fatalf("unexpected Run: %+v", run)
	}

	// 4. ApproveAction
	dec, err := client.ApproveAction(ctx, "apr_55", ApproveActionRequest{
		Decision: "approve",
		Scope:    "once",
	})
	if err != nil {
		t.Fatalf("ApproveAction: %v", err)
	}
	if dec.ApprovalID != "apr_55" || dec.Status != "approved" || dec.Scope != "once" {
		t.Fatalf("unexpected ApprovalDecision: %+v", dec)
	}

	// 5. ListMarketplace
	mkt, err := client.ListMarketplace(ctx, ListMarketplaceOptions{
		Query: "calendar",
		Kind:  "tool",
		Limit: 10,
	})
	if err != nil {
		t.Fatalf("ListMarketplace: %v", err)
	}
	if len(mkt.Plugins) != 1 || mkt.Plugins[0].PluginRef != "io.duckduck.core/calendar@official" || mkt.NextCursor != "cursor-2" {
		t.Fatalf("unexpected MarketplaceListResponse: %+v", mkt)
	}

	// 6. EmergencyStop & DeleteAgent
	stopResp, err := client.EmergencyStop(ctx, "agt_01", "user requested halt")
	if err != nil || !stopResp.Paused || len(stopResp.StoppedRunIDs) != 1 {
		t.Fatalf("EmergencyStop: %+v, err=%v", stopResp, err)
	}
	if err := client.DeleteAgent(ctx, "agt_01", "reauth-del"); err != nil {
		t.Fatalf("DeleteAgent: %v", err)
	}
}

func TestClient_InputValidation(t *testing.T) {
	c, err := New("http://127.0.0.1:8080")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()

	if _, err := c.CreateAgent(ctx, CreateAgentRequest{}); err == nil {
		t.Error("expected error for empty agent name")
	}
	if _, err := c.UpdateBrain(ctx, "", UpdateBrainRequest{}); err == nil {
		t.Error("expected error for empty agentID")
	}
	if _, err := c.TriggerRun(ctx, "agt_1", TriggerRunRequest{}); err == nil {
		t.Error("expected error for empty run input")
	}
	if _, err := c.ApproveAction(ctx, "apr_1", ApproveActionRequest{Decision: "maybe"}); err == nil {
		t.Error("expected error for invalid approval decision")
	}
}
