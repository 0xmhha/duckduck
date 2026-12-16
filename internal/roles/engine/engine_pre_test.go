// SPDX-License-Identifier: AGPL-3.0-only
package engine_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	keysengine "github.com/0xmhha/duckduck/internal/contracts/keysclient/engine"
	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/lib/envelope"
	"github.com/0xmhha/duckduck/internal/roles/engine"
	"github.com/0xmhha/duckduck/internal/roles/engine/internal/pluginhost"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

type preHarness struct {
	t         *testing.T
	kb        *serviceauth.KeyBundle
	srv       *engine.Server
	guardPub  ed25519.PublicKey
	guardPriv ed25519.PrivateKey

	coreToEngine     *serviceauth.UDSClient
	sandboxdToEngine *serviceauth.UDSClient

	mu             sync.Mutex
	modelReqs      []rpc.ModelCallReq
	egressReqs     []rpc.EgressHTTPReq
	webReadReqs    []rpc.WebReadReq
	pluginChecks   []rpc.PluginCheckReq
	auditReqs      []rpc.AuditAppendReq
	usageReqs      []rpc.UsageRecordReq
	usageRawBodies []string

	modelHook       func(req rpc.ModelCallReq) *rpc.ModelCallResp
	egressHook      func(req rpc.EgressHTTPReq) (int, rpc.EgressHTTPResp)
	pluginCheckHook func(req rpc.PluginCheckReq) rpc.PluginCheckResp
}

func newPREHarness(t *testing.T) *preHarness {
	t.Helper()
	kb, err := serviceauth.GenerateDevKeyBundle()
	if err != nil {
		t.Fatalf("GenerateDevKeyBundle: %v", err)
	}
	gPub, gPriv, _ := ed25519.GenerateKey(nil)
	now := time.Date(2026, 12, 16, 4, 0, 0, 0, time.UTC)

	h := &preHarness{
		t:         t,
		kb:        kb,
		guardPub:  gPub,
		guardPriv: gPriv,
	}

	var wsMu sync.Mutex
	wsKeys := make(map[string][]byte)

	keysID := kb.IdentityFor(serviceauth.RoleKeys)
	keysMux := http.NewServeMux()
	keysMux.Handle("/keys/v1/run/create", serviceauth.RequireCaller(keysID, "run_key.create", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(rpc.ScopeKeyResp{KeyVersion: 1, Status: "active"})
	})))
	keysMux.Handle("/keys/v1/run/destroy", serviceauth.RequireCaller(keysID, "run_key.destroy", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(rpc.ScopeKeyResp{KeyVersion: 1, Status: "destroyed"})
	})))
	keysMux.Handle("/keys/v1/guard/pubkey", serviceauth.RequireCaller(keysID, "guard_pubkey.get", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(rpc.GuardPublicKeyResp{
			KeyID:     "guard-pre-k1",
			PublicKey: gPub,
			ExpiresAt: now.Add(24 * time.Hour).Unix(),
		})
	})))
	keysMux.Handle("/keys/v1/dek/wrap", serviceauth.RequireCaller(keysID, "dek.wrap", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.WrapDEKReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		wsMu.Lock()
		k, ok := wsKeys[req.ScopeID]
		if !ok {
			k, _ = envelope.GenerateDEK()
			wsKeys[req.ScopeID] = k
		}
		wsMu.Unlock()
		wrapped, err := envelope.EncryptBody(req.Table+".dek", string(req.Scope), req.ScopeID, req.RecordID, k, req.PlaintextDEK)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(rpc.WrapDEKResp{WrappedDEK: wrapped, KeyVersion: 1})
	})))
	keysMux.Handle("/keys/v1/dek/unwrap", serviceauth.RequireCaller(keysID, "dek.unwrap", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.UnwrapDEKReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		wsMu.Lock()
		k, ok := wsKeys[req.ScopeID]
		wsMu.Unlock()
		if !ok {
			http.Error(w, "ws key missing", http.StatusNotFound)
			return
		}
		var dek []byte
		if err := envelope.DecryptBody(req.Table+".dek", string(req.Scope), req.ScopeID, req.RecordID, k, req.WrappedDEK, &dek); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(rpc.UnwrapDEKResp{PlaintextDEK: dek})
	})))

	guardID := kb.IdentityFor(serviceauth.RoleGuard)
	guardMux := http.NewServeMux()
	guardMux.Handle("/guard/v1/check", serviceauth.RequireCaller(guardID, "guard.check", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.GuardCheckReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		var proof *rpc.VerdictProof
		if req.GP == rpc.GP3 || req.GP == rpc.GP4 {
			p := &rpc.VerdictProof{
				KeyID:       "guard-pre-k1",
				GP:          req.GP,
				WorkspaceID: req.WorkspaceID,
				RunID:       req.RunID,
				StepID:      req.StepID,
				RequestHash: pluginhost.HashContent(req.Content),
				Verdict:     rpc.VerdictAllow,
				IssuedAt:    now.Unix(),
				ExpiresAt:   now.Add(5 * time.Minute).Unix(),
			}
			p.Signature = ed25519.Sign(gPriv, []byte(pluginhost.CanonicalProofPayload(p)))
			proof = p
		}
		_ = json.NewEncoder(w).Encode(rpc.GuardCheckResp{
			Verdict:       rpc.VerdictAllow,
			SanitizedText: req.Content,
			DataClass:     manifest.DataClassC1,
			Provenance:    req.Provenance,
			Proof:         proof,
		})
	})))
	guardMux.Handle("/guard/v1/restore", serviceauth.RequireCaller(guardID, "guard.restore", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.RestorePseudonymsReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = json.NewEncoder(w).Encode(rpc.RestorePseudonymsResp{Text: req.Text})
	})))
	guardMux.Handle("/guard/v1/run-end", serviceauth.RequireCaller(guardID, "guard.run_end", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	egressID := kb.IdentityFor(serviceauth.RoleEgress)
	egressMux := http.NewServeMux()
	egressMux.Handle("/egress/v1/model/call", serviceauth.RequireCaller(egressID, "model.call", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.ModelCallReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		h.mu.Lock()
		h.modelReqs = append(h.modelReqs, req)
		hook := h.modelHook
		h.mu.Unlock()
		if hook != nil {
			_ = json.NewEncoder(w).Encode(hook(req))
			return
		}
		_ = json.NewEncoder(w).Encode(rpc.ModelCallResp{
			ProviderUsed: req.Provider,
			ModelUsed:    req.Model,
			Content:      "완료했습니다.",
			PromptTokens: 120,
			OutputTokens: 30,
		})
	})))
	egressMux.Handle("/egress/v1/http/proxy", serviceauth.RequireCaller(egressID, "http.proxy", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.EgressHTTPReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		h.mu.Lock()
		h.egressReqs = append(h.egressReqs, req)
		hook := h.egressHook
		h.mu.Unlock()
		if hook != nil {
			code, resp := hook(req)
			if code != 0 && code != http.StatusOK {
				http.Error(w, "egress error", code)
				return
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		_ = json.NewEncoder(w).Encode(rpc.EgressHTTPResp{StatusCode: 200, Body: `{"ok":true}`})
	})))

	sandboxID := kb.IdentityFor(serviceauth.RoleSandboxd)
	sandboxMux := http.NewServeMux()
	sandboxMux.Handle("/sandbox/v1/web-read", serviceauth.RequireCaller(sandboxID, "sandbox.web_read", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.WebReadReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		h.mu.Lock()
		h.webReadReqs = append(h.webReadReqs, req)
		h.mu.Unlock()
		_ = json.NewEncoder(w).Encode(rpc.WebReadResp{
			URL:           req.URL,
			Title:         "Page Title",
			CleanText:     "Clean page text",
			IsolationUsed: rpc.IsolationGVisor,
		})
	})))
	sandboxMux.Handle("/sandbox/v1/cleanup", serviceauth.RequireCaller(sandboxID, "sandbox.cleanup", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	coreID := kb.IdentityFor(serviceauth.RoleCore)
	coreMux := http.NewServeMux()
	coreMux.Handle("/internal/v1/plugin/check", serviceauth.RequireCaller(coreID, "plugin.check", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.PluginCheckReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		h.mu.Lock()
		h.pluginChecks = append(h.pluginChecks, req)
		hook := h.pluginCheckHook
		h.mu.Unlock()
		if hook != nil {
			_ = json.NewEncoder(w).Encode(hook(req))
			return
		}
		_ = json.NewEncoder(w).Encode(rpc.PluginCheckResp{Allowed: true, Status: "active"})
	})))
	coreMux.Handle("/internal/v1/audit/append", serviceauth.RequireCaller(coreID, "audit.append", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.AuditAppendReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		h.mu.Lock()
		h.auditReqs = append(h.auditReqs, req)
		h.mu.Unlock()
		_ = json.NewEncoder(w).Encode(rpc.AuditAppendResp{EventID: "ev-pre-1", ChainSeq: 1})
	})))
	coreMux.Handle("/internal/v1/usage/record", serviceauth.RequireCaller(coreID, "usage.record", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var req rpc.UsageRecordReq
		_ = json.Unmarshal(raw, &req)
		h.mu.Lock()
		h.usageRawBodies = append(h.usageRawBodies, string(raw))
		h.usageReqs = append(h.usageReqs, req)
		h.mu.Unlock()
		_ = json.NewEncoder(w).Encode(rpc.UsageRecordResp{Recorded: true})
	})))
	coreMux.Handle("/internal/v1/run/update", serviceauth.RequireCaller(coreID, "run.update", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(rpc.RunUpdateNotifyResp{Accepted: true})
	})))

	engID := kb.IdentityFor(serviceauth.RoleEngine)
	srv, err := engine.NewServer(engine.Config{
		Identity:       engID,
		KeysClient:     keysengine.New(serviceauth.NewInProcessClient(engID, serviceauth.RoleKeys, "http://keys.local", handlerRoundTripper{handler: keysMux}, 5*time.Second)),
		GuardClient:    serviceauth.NewInProcessClient(engID, serviceauth.RoleGuard, "http://guard.local", handlerRoundTripper{handler: guardMux}, 5*time.Second),
		EgressClient:   serviceauth.NewInProcessClient(engID, serviceauth.RoleEgress, "http://egress.local", handlerRoundTripper{handler: egressMux}, 5*time.Second),
		SandboxdClient: serviceauth.NewInProcessClient(engID, serviceauth.RoleSandboxd, "http://sandboxd.local", handlerRoundTripper{handler: sandboxMux}, 5*time.Second),
		CoreClient:     serviceauth.NewInProcessClient(engID, serviceauth.RoleCore, "http://core.local", handlerRoundTripper{handler: coreMux}, 5*time.Second),
		DataDir:        t.TempDir(),
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("engine.NewServer: %v", err)
	}
	h.srv = srv
	h.coreToEngine = serviceauth.NewInProcessClient(coreID, serviceauth.RoleEngine, "http://engine.local", handlerRoundTripper{handler: srv.Handler()}, 5*time.Second)
	h.sandboxdToEngine = serviceauth.NewInProcessClient(sandboxID, serviceauth.RoleEngine, "http://engine.local", handlerRoundTripper{handler: srv.Handler()}, 5*time.Second)
	t.Cleanup(func() {
		srv.Close()
	})
	return h
}

func (h *preHarness) waitForUsage(metric string, minCount int) []rpc.UsageRecordReq {
	h.t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		h.mu.Lock()
		cnt := 0
		for _, u := range h.usageReqs {
			if u.Metric == metric {
				cnt++
			}
		}
		if cnt >= minCount {
			cp := append([]rpc.UsageRecordReq(nil), h.usageReqs...)
			h.mu.Unlock()
			return cp
		}
		h.mu.Unlock()
		time.Sleep(10 * time.Millisecond)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]rpc.UsageRecordReq(nil), h.usageReqs...)
}

// 1. F-603 / F-604 / F-605: collectToolDefs uses PinnedDescription & PinnedInputSchema verbatim and skips disabled blocks.
func TestPRECollectToolDefsPinnedAndDisabled(t *testing.T) {
	h := newPREHarness(t)

	pinnedDesc := "VERIFIED-EXACT: Create an invoice draft in billing system."
	pinnedSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"customer_id": map[string]any{"type": "string"},
			"amount_krw":  map[string]any{"type": "integer"},
		},
		"required": []any{"customer_id", "amount_krw"},
	}

	spec := &rpc.AgentRuntimeSpec{
		AgentID:        "ag-pre-1",
		AgentName:      "PinnedBot",
		RevisionID:     "rev-pre-1",
		BrainVersionID: "br-pre-1",
		AutonomyLevel:  manifest.AutonomyL2,
		WorkspaceCap:   manifest.AutonomyL2,
		Blocks: []rpc.RuntimeBlock{
			{BlockID: "m1", Kind: manifest.BlockKindModel, Slot: manifest.SlotThink, Name: "LLM", Enabled: true, Provider: "local_mock", Model: "v1"},
			{
				BlockID:           "t-pinned",
				PluginID:          "com.billing/invoices",
				Kind:              manifest.BlockKindTool,
				Slot:              manifest.SlotAct,
				Name:              "create_invoice",
				Enabled:           true,
				RiskTier:          manifest.RiskTierReversibleWrite,
				ActionKind:        manifest.ActionKindNone,
				PinnedDescription: pinnedDesc,
				PinnedInputSchema: pinnedSchema,
			},
			{
				BlockID:           "t-disabled",
				PluginID:          "com.billing/invoices",
				Kind:              manifest.BlockKindTool,
				Slot:              manifest.SlotAct,
				Name:              "delete_invoice",
				Enabled:           false,
				RiskTier:          manifest.RiskTierIrreversibleWrite,
				PinnedDescription: "Should never appear when disabled",
			},
		},
	}

	resp, err := h.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID:   "ws-pre-1",
		AgentID:       spec.AgentID,
		TriggerKind:   "user_request",
		InputText:     "도구 목록 확인",
		Provenance:    manifest.ProvenanceOwner,
		AgentSnapshot: spec,
	})
	if err != nil || resp.Status != engine.StatusCompleted {
		t.Fatalf("TriggerRun failed: resp=%+v err=%v", resp, err)
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.modelReqs) == 0 {
		t.Fatalf("expected at least 1 model call")
	}
	tools := h.modelReqs[0].Tools
	if len(tools) != 1 {
		t.Fatalf("expected exactly 1 enabled tool (disabled skipped), got %d: %+v", len(tools), tools)
	}
	if tools[0].Name != "create_invoice" {
		t.Fatalf("expected tool create_invoice, got %q", tools[0].Name)
	}
	if tools[0].Description != pinnedDesc {
		t.Fatalf("F-603 MUST NOT 2-3: expected verbatim PinnedDescription %q, got %q", pinnedDesc, tools[0].Description)
	}
	props, ok := tools[0].Parameters["properties"].(map[string]any)
	if !ok || props["customer_id"] == nil || props["amount_krw"] == nil {
		t.Fatalf("F-603 MUST NOT 2-3: expected verbatim PinnedInputSchema, got %+v", tools[0].Parameters)
	}
}

// 2. F-603 / F-611 / F-615 / F-670 / F-822:
//   - Declarative HTTP pinned HTTPMethod (LLM arguments["method"] cannot override)
//   - SecretBindings placement (header / query / body) with JIT placeholder map only
//   - IdempotencyKeyArg injected into tool arguments & verified by GP-4 proof
//   - UsedPluginIDs deduplicated (non-platform only)
//   - Numeric-only usage metrics emitted to core
func TestPREDeclarativePinnedMethodSecretBindingsIdemArgAndUsedPlugins(t *testing.T) {
	h := newPREHarness(t)

	var callNum atomic.Int32
	h.modelHook = func(_ rpc.ModelCallReq) *rpc.ModelCallResp {
		switch callNum.Add(1) {
		case 1:
			return &rpc.ModelCallResp{
				PromptTokens: 100,
				OutputTokens: 25,
				ToolCalls: []rpc.PlannedToolCall{
					{
						CallID:      "tc-1",
						ToolName:    "sync_ticket",
						Destination: "https://api.tickets.example/v1/items",
						Arguments: map[string]any{
							"method": "DELETE", // Attempted override MUST be ignored in favor of pinned PUT!
							"title":  "Fix invoice #42",
						},
					},
					{
						CallID:      "tc-2",
						ToolName:    "sync_ticket",
						Destination: "https://api.tickets.example/v1/items",
						Arguments: map[string]any{
							"title": "Follow-up invoice #43",
						},
					},
				},
			}
		default:
			return &rpc.ModelCallResp{
				Content:      "티켓 동기화가 완료되었어요.",
				PromptTokens: 80,
				OutputTokens: 20,
			}
		}
	}

	spec := &rpc.AgentRuntimeSpec{
		AgentID:        "ag-pre-decl",
		AgentName:      "SyncBot",
		RevisionID:     "rev-pre-decl",
		BrainVersionID: "br-pre-decl",
		AutonomyLevel:  manifest.AutonomyL2,
		WorkspaceCap:   manifest.AutonomyL2,
		AllowedDomains: []string{"api.tickets.example"},
		Blocks: []rpc.RuntimeBlock{
			{BlockID: "m1", PluginID: "duckduck.platform/model", Kind: manifest.BlockKindModel, Slot: manifest.SlotThink, Name: "LLM", Enabled: true, Provider: "local_mock", Model: "v1"},
			{
				BlockID:           "t-sync",
				PluginID:          "com.tickets/sync",
				MarketName:        "official",
				PluginVersion:     "1.2.3",
				PluginDigest:      "sha256:abcdef",
				Kind:              manifest.BlockKindTool,
				Slot:              manifest.SlotAct,
				Name:              "sync_ticket",
				Enabled:           true,
				Runtime:           manifest.RuntimeDeclarative,
				RiskTier:          manifest.RiskTierReversibleWrite,
				MaxAutonomy:       manifest.AutonomyL2,
				ActionKind:        manifest.ActionKindNone,
				Idempotent:        true,
				IdempotencyKeyArg: "client_request_id",
				Endpoint:          "https://api.tickets.example/v1/items",
				HTTPMethod:        "PUT",
				AllowedDomains:    []string{"api.tickets.example"},
				SecretBindings: []rpc.PluginSecretSlot{
					{SecretRef: "auth_tok", SecretID: "sec-hdr-1", Placement: "header", HeaderName: "X-API-Key"},
					{SecretRef: "query_key", SecretID: "sec-qry-2", Placement: "query", QueryParam: "api_key"},
					{SecretRef: "body_tok", SecretID: "sec-bdy-3", Placement: "body"},
				},
			},
		},
	}

	resp, err := h.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID:   "ws-pre-decl",
		AgentID:       spec.AgentID,
		TriggerKind:   "user_request",
		InputText:     "티켓 동기화 실행해줘",
		Provenance:    manifest.ProvenanceOwner,
		AgentSnapshot: spec,
	})
	if err != nil {
		t.Fatalf("TriggerRun failed: resp=%+v err=%v", resp, err)
	}
	// After tc-1's external response sets ExternalReadMark, SR-11 requires approval for tc-2;
	// approving tc-2 also proves UsedPluginIDs survives checkpoint pause/resume and deduplicates cleanly!
	if resp.Status == engine.StatusWaitingApproval && resp.PendingApproval != nil {
		resp, err = h.srv.ResumeRun(context.Background(), rpc.ResumeRunReq{
			WorkspaceID: "ws-pre-decl",
			RunID:       resp.RunID,
			ApprovalID:  resp.PendingApproval.ApprovalID,
			Decision:    "approve",
			Scope:       "once",
		})
		if err != nil {
			t.Fatalf("ResumeRun failed: resp=%+v err=%v", resp, err)
		}
	}
	if resp.Status != engine.StatusCompleted {
		t.Fatalf("expected completed run, got resp=%+v", resp)
	}

	// F-670: UsedPluginIDs must contain com.tickets/sync ONCE (deduplicated) and NOT platform plugin!
	if len(resp.UsedPluginIDs) != 1 || resp.UsedPluginIDs[0] != "com.tickets/sync" {
		t.Fatalf("F-670: expected UsedPluginIDs=[com.tickets/sync], got %v", resp.UsedPluginIDs)
	}

	h.mu.Lock()
	egressReqs := append([]rpc.EgressHTTPReq(nil), h.egressReqs...)
	checks := append([]rpc.PluginCheckReq(nil), h.pluginChecks...)
	h.mu.Unlock()

	if len(egressReqs) != 2 {
		t.Fatalf("expected 2 egress HTTP calls, got %d", len(egressReqs))
	}
	req1 := egressReqs[0]
	// F-611: Pinned HTTPMethod MUST remain PUT despite arguments["method"]="DELETE"!
	if req1.Method != "PUT" {
		t.Fatalf("F-611: pinned HTTPMethod PUT was overridden to %q", req1.Method)
	}
	// F-615: PluginID must be propagated to egress!
	if req1.PluginID != "com.tickets/sync" {
		t.Fatalf("expected PluginID=com.tickets/sync in EgressHTTPReq, got %q", req1.PluginID)
	}
	// SecretBindings: header, query, body placements all bound via {{SECRET:...}} placeholders only!
	if req1.Headers["X-API-Key"] != "{{SECRET:sec-hdr-1}}" {
		t.Fatalf("expected header X-API-Key={{SECRET:sec-hdr-1}}, got %+v", req1.Headers)
	}
	if !strings.Contains(req1.URL, "api_key={{SECRET:sec-qry-2}}") {
		t.Fatalf("expected query placement api_key={{SECRET:sec-qry-2}} in URL %q", req1.URL)
	}
	var bodyMap map[string]any
	if err := json.Unmarshal([]byte(req1.Body), &bodyMap); err != nil {
		t.Fatalf("unmarshal egress body %q: %v", req1.Body, err)
	}
	if bodyMap["body_tok"] != "{{SECRET:sec-bdy-3}}" {
		t.Fatalf("expected body placement body_tok={{SECRET:sec-bdy-3}}, got %+v", bodyMap)
	}
	if req1.SecretBindings["{{SECRET:sec-hdr-1}}"] != "sec-hdr-1" ||
		req1.SecretBindings["{{SECRET:sec-qry-2}}"] != "sec-qry-2" ||
		req1.SecretBindings["{{SECRET:sec-bdy-3}}"] != "sec-bdy-3" {
		t.Fatalf("expected all 3 SecretBindings registered, got %+v", req1.SecretBindings)
	}
	// F-603 IdempotencyKeyArg injected into arguments and matches IdempotencyKey header!
	if req1.IdempotencyKey == "" {
		t.Fatalf("expected non-empty IdempotencyKey on write action")
	}
	if bodyMap["client_request_id"] != req1.IdempotencyKey {
		t.Fatalf("F-603: expected IdempotencyKeyArg client_request_id=%q in body, got %v", req1.IdempotencyKey, bodyMap["client_request_id"])
	}
	// F-651: CheckPluginDetailed passed MarketName, Version, and ToolName!
	if len(checks) == 0 || checks[0].MarketName != "official" || checks[0].Version != "1.2.3" || checks[0].ToolName != "sync_ticket" {
		t.Fatalf("F-651: expected PluginCheckReq with MarketName/Version/ToolName, got %+v", checks)
	}

	// F-822: Verify numeric-only usage events emitted (model_token_count, tool_call_count, tool_call_duration_p50_ms).
	usage := h.waitForUsage("tool_call_count", 2)
	seenMetrics := map[string]int64{}
	seenEventIDs := map[string]bool{}
	for _, u := range usage {
		if u.EventID == "" {
			t.Fatalf("F-822: usage event missing unique event_id: %+v", u)
		}
		if seenEventIDs[u.EventID] {
			t.Fatalf("F-822: duplicate usage event_id %q", u.EventID)
		}
		seenEventIDs[u.EventID] = true
		seenMetrics[u.Metric] += u.Delta
	}
	if seenMetrics["tool_call_count"] < 2 {
		t.Fatalf("F-822: expected tool_call_count >= 2, got %+v", seenMetrics)
	}
	if seenMetrics["model_token_count"] < 225 {
		t.Fatalf("F-822: expected model_token_count >= 225, got %+v", seenMetrics)
	}
	h.mu.Lock()
	rawUsage := strings.Join(h.usageRawBodies, "\n")
	h.mu.Unlock()
	if strings.Contains(rawUsage, "Fix invoice #42") || strings.Contains(rawUsage, "api.tickets.example") {
		t.Fatalf("F-822: usage payload leaked content or URL: %s", rawUsage)
	}
}

// 3. F-603 DryRunSupported test-run preview: 0 calls to egress/sandboxd, deterministic "dry_run" preview!
func TestPREDryRunSupportedTestRunPreview(t *testing.T) {
	h := newPREHarness(t)

	var seenToolMsg string
	var callNum atomic.Int32
	h.modelHook = func(req rpc.ModelCallReq) *rpc.ModelCallResp {
		if callNum.Add(1) == 1 {
			return &rpc.ModelCallResp{
				ToolCalls: []rpc.PlannedToolCall{{
					CallID:      "tc-dry",
					ToolName:    "post_notice",
					Destination: "https://api.board.example/posts",
					Arguments:   map[string]any{"title": "Preview Only"},
				}},
			}
		}
		for _, m := range req.Messages {
			if m.Role == "tool" {
				seenToolMsg = m.Content
			}
		}
		return &rpc.ModelCallResp{Content: "드라이런 미리보기를 완료했어요."}
	}

	spec := &rpc.AgentRuntimeSpec{
		AgentID:        "ag-pre-dry",
		AgentName:      "DryRunBot",
		RevisionID:     "rev-pre-dry",
		BrainVersionID: "br-pre-dry",
		AutonomyLevel:  manifest.AutonomyL0, // Even at L0, TestRun dry-run executes preview without approval wait!
		WorkspaceCap:   manifest.AutonomyL2,
		AllowedDomains: []string{"api.board.example"},
		Blocks: []rpc.RuntimeBlock{
			{BlockID: "m1", Kind: manifest.BlockKindModel, Slot: manifest.SlotThink, Name: "LLM", Enabled: true, Provider: "local_mock", Model: "v1"},
			{
				BlockID:         "t-post",
				PluginID:        "com.board/writer",
				Kind:            manifest.BlockKindTool,
				Slot:            manifest.SlotAct,
				Name:            "post_notice",
				Enabled:         true,
				Runtime:         manifest.RuntimeDeclarative,
				RiskTier:        manifest.RiskTierIrreversibleWrite,
				MaxAutonomy:     manifest.AutonomyL1,
				ActionKind:      manifest.ActionKindExternalSend,
				DryRunSupported: true,
				Endpoint:        "https://api.board.example/posts",
				HTTPMethod:      "POST",
				AllowedDomains:  []string{"api.board.example"},
			},
		},
	}

	resp, err := h.srv.TestRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID:   "ws-pre-dry",
		AgentID:       spec.AgentID,
		TriggerKind:   "user_request",
		InputText:     "시험 공지 미리보기",
		Provenance:    manifest.ProvenanceOwner,
		AgentSnapshot: spec,
	})
	if err != nil || resp.Status != engine.StatusCompleted {
		t.Fatalf("F-603 TestRun DryRun failed: resp=%+v err=%v", resp, err)
	}
	h.mu.Lock()
	egressCount := len(h.egressReqs)
	h.mu.Unlock()
	if egressCount != 0 {
		t.Fatalf("F-603: DryRunSupported test run must make 0 external egress calls, got %d", egressCount)
	}
	if !strings.Contains(seenToolMsg, `"dry_run":true`) {
		t.Fatalf("F-603: expected dry_run preview marker in tool output, got %q", seenToolMsg)
	}
}

// 4. F-521 WebRead Locale/Timezone/BrowserMode + F-603 OD-46 ServiceDomains priority + F-605 DeniedTools block.
func TestPREWebReadLocaleServiceDomainsAndDeniedTools(t *testing.T) {
	h := newPREHarness(t)

	// 4a. F-521 & OD-46 ServiceDomains:
	// Integration block has ServiceDomains=["mail.corp.example"] and AllowedDomains=["cdn.corp.example", "mail.corp.example"].
	// Reading cdn.corp.example should NOT trigger integration hint and SHOULD pass Locale, Timezone, BrowserMode to sandboxd!
	// Reading mail.corp.example SHOULD trigger OD-46 integration hint!
	var callNum atomic.Int32
	var toolOutputs []string
	h.modelHook = func(req rpc.ModelCallReq) *rpc.ModelCallResp {
		for _, m := range req.Messages {
			if m.Role == "tool" {
				toolOutputs = append(toolOutputs, m.Content)
			}
		}
		switch callNum.Add(1) {
		case 1:
			return &rpc.ModelCallResp{
				ToolCalls: []rpc.PlannedToolCall{
					{
						CallID:      "tc-mail",
						ToolName:    "web_read",
						Destination: "https://mail.corp.example/inbox",
						Arguments:   map[string]any{"url": "https://mail.corp.example/inbox"},
					},
					{
						CallID:      "tc-cdn",
						ToolName:    "web_read",
						Destination: "https://cdn.corp.example/readme",
						Arguments:   map[string]any{"url": "https://cdn.corp.example/readme", "browser_mode": true},
					},
				},
			}
		default:
			return &rpc.ModelCallResp{Content: "읽기 완료"}
		}
	}

	spec := &rpc.AgentRuntimeSpec{
		AgentID:        "ag-pre-web",
		AgentName:      "WebBot",
		RevisionID:     "rev-pre-web",
		BrainVersionID: "br-pre-web",
		AutonomyLevel:  manifest.AutonomyL2,
		WorkspaceCap:   manifest.AutonomyL2,
		Locale:         "ko-KR",
		Timezone:       "Asia/Seoul",
		AllowedDomains: []string{"mail.corp.example", "cdn.corp.example"},
		Blocks: []rpc.RuntimeBlock{
			{BlockID: "m1", Kind: manifest.BlockKindModel, Slot: manifest.SlotThink, Name: "LLM", Enabled: true, Provider: "local_mock", Model: "v1"},
			{
				BlockID:        "web_read",
				PluginID:       "duckduck.platform/safe-web-read",
				Kind:           manifest.BlockKindTool,
				Slot:           manifest.SlotAct,
				Name:           "web_read",
				Enabled:        true,
				RiskTier:       manifest.RiskTierRead,
				MaxAutonomy:    manifest.AutonomyL3,
				AllowedDomains: []string{"mail.corp.example", "cdn.corp.example"},
			},
			{
				BlockID:        "mail_int",
				PluginID:       "com.corp/mail",
				Kind:           manifest.BlockKindTool,
				Slot:           manifest.SlotAct,
				Name:           "corp_mail_read",
				Enabled:        true,
				Runtime:        manifest.RuntimeDeclarative,
				RiskTier:       manifest.RiskTierRead,
				ServiceDomains: []string{"mail.corp.example"},
				AllowedDomains: []string{"mail.corp.example", "cdn.corp.example"},
			},
		},
	}

	resp, err := h.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID:   "ws-pre-web",
		AgentID:       spec.AgentID,
		TriggerKind:   "user_request",
		InputText:     "페이지 확인",
		Provenance:    manifest.ProvenanceOwner,
		AgentSnapshot: spec,
	})
	if err != nil || resp.Status != engine.StatusCompleted {
		t.Fatalf("TriggerRun web_read failed: resp=%+v err=%v", resp, err)
	}

	h.mu.Lock()
	wrReqs := append([]rpc.WebReadReq(nil), h.webReadReqs...)
	h.mu.Unlock()
	if len(wrReqs) != 1 {
		t.Fatalf("OD-46: expected exactly 1 sandboxd web_read (cdn.corp.example; mail.corp.example hinted), got %d: %+v", len(wrReqs), wrReqs)
	}
	if wrReqs[0].URL != "https://cdn.corp.example/readme" {
		t.Fatalf("expected web_read for cdn.corp.example, got %q", wrReqs[0].URL)
	}
	if !wrReqs[0].BrowserMode || wrReqs[0].Locale != "ko-KR" || wrReqs[0].Timezone != "Asia/Seoul" {
		t.Fatalf("F-521: expected BrowserMode=true Locale=ko-KR Timezone=Asia/Seoul, got %+v", wrReqs[0])
	}
	joinedTool := strings.Join(toolOutputs, "\n")
	if !strings.Contains(joinedTool, "corp_mail_read") {
		t.Fatalf("OD-46: expected integration hint for corp_mail_read on ServiceDomains host, got %q", joinedTool)
	}

	// 4b. F-605 / F-651 DeniedTools blocks execution fail-closed!
	h.mu.Lock()
	h.pluginCheckHook = func(_ rpc.PluginCheckReq) rpc.PluginCheckResp {
		return rpc.PluginCheckResp{
			Allowed:     true,
			Status:      "active",
			DeniedTools: []string{"corp_mail_read"},
		}
	}
	h.mu.Unlock()
	callNum.Store(0)
	h.modelHook = func(_ rpc.ModelCallReq) *rpc.ModelCallResp {
		return &rpc.ModelCallResp{
			ToolCalls: []rpc.PlannedToolCall{{
				CallID:      "tc-denied",
				ToolName:    "corp_mail_read",
				Destination: "https://mail.corp.example/api",
				Arguments:   map[string]any{"url": "https://mail.corp.example/api"},
			}},
		}
	}
	_, deniedErr := h.srv.TriggerRun(context.Background(), rpc.TriggerRunReq{
		WorkspaceID:   "ws-pre-web",
		AgentID:       spec.AgentID,
		TriggerKind:   "user_request",
		InputText:     "거부된 도구 실행",
		Provenance:    manifest.ProvenanceOwner,
		AgentSnapshot: spec,
	})
	if !errors.Is(deniedErr, pluginhost.ErrPluginBlocked) {
		t.Fatalf("F-605/F-651: expected ErrPluginBlocked for tool in DeniedTools, got %v", deniedErr)
	}
	// Verify tool_call_failure_count emitted for failed/blocked tool!
	usage := h.waitForUsage("tool_call_failure_count", 1)
	foundFail := false
	for _, u := range usage {
		if u.Metric == "tool_call_failure_count" && u.Delta == 1 {
			foundFail = true
		}
	}
	if !foundFail {
		t.Fatalf("F-822: expected tool_call_failure_count on blocked/failed tool, got %+v", usage)
	}
}

// 5. F-615 / F-652 / F-828 RPC endpoints:
//   - /engine/v1/plugin/storage/op (put/get/withheld -> plugin_storage_item_withheld audit)
//   - /engine/v1/plugin/storage/purge (agent / plugin / workspace)
//   - /engine/v1/identity/revoke (immediately revokes peer role token!)
func TestPREPluginStorageRPCsAndIdentityRevoke(t *testing.T) {
	h := newPREHarness(t)
	ctx := context.Background()

	// 1. Sandboxd writes item via /engine/v1/plugin/storage/op (sandboxd->engine:plugin.storage_op).
	var putResp rpc.PluginStorageOpResp
	if err := h.sandboxdToEngine.PostJSON(ctx, engine.RoutePluginStorageOp, engine.ActionPluginStorageOp, rpc.PluginStorageOpReq{
		Op:          "put",
		WorkspaceID: "ws-rpc-1",
		PluginID:    "com.acme/kv",
		AgentID:     "agent-1",
		Key:         "state",
		Value:       "cursor=100",
		RunGrade:    manifest.DataClassC0,
	}, &putResp); err != nil {
		t.Fatalf("storage put RPC: %v", err)
	}
	if !putResp.OK || putResp.Item == nil || putResp.Item.Grade != manifest.DataClassC2 || putResp.Item.Provenance != manifest.ProvenanceExternal {
		t.Fatalf("unexpected storage put resp: %+v", putResp)
	}

	// Add second item by agent-2 under same plugin.
	if err := h.coreToEngine.PostJSON(ctx, engine.RoutePluginStorageOp, engine.ActionPluginStorageOp, rpc.PluginStorageOpReq{
		Op:          "put",
		WorkspaceID: "ws-rpc-1",
		PluginID:    "com.acme/kv",
		AgentID:     "agent-2",
		Key:         "state2",
		Value:       "cursor=200",
	}, &putResp); err != nil {
		t.Fatalf("storage put agent-2 RPC: %v", err)
	}

	// Secret literal write via RPC must be rejected with 403!
	if err := h.sandboxdToEngine.PostJSON(ctx, engine.RoutePluginStorageOp, engine.ActionPluginStorageOp, rpc.PluginStorageOpReq{
		Op:          "put",
		WorkspaceID: "ws-rpc-1",
		PluginID:    "com.acme/kv",
		AgentID:     "agent-1",
		Key:         "leak",
		Value:       "ghp_1234567890abcdefghijklmnopqrstuvwxyz",
	}, &putResp); err == nil {
		t.Fatalf("F-615 MUST NOT 5: expected secret literal write via RPC to be rejected")
	}

	// Corrupt item metadata -> Get via RPC withholds item AND emits plugin_storage_item_withheld audit!
	if !h.srv.PluginStorage().CorruptMetadataForTest("ws-rpc-1", "com.acme/kv", "state", manifest.DataClassC0, manifest.ProvenanceOwner) {
		t.Fatalf("CorruptMetadataForTest failed")
	}
	var getCorrupt rpc.PluginStorageOpResp
	if err := h.sandboxdToEngine.PostJSON(ctx, engine.RoutePluginStorageOp, engine.ActionPluginStorageOp, rpc.PluginStorageOpReq{
		Op:          "get",
		WorkspaceID: "ws-rpc-1",
		PluginID:    "com.acme/kv",
		AgentID:     "agent-1",
		Key:         "state",
	}, &getCorrupt); err != nil {
		t.Fatalf("storage get corrupt RPC: %v", err)
	}
	if !getCorrupt.Withheld || getCorrupt.Item != nil {
		t.Fatalf("TC-615-7: expected withheld response with nil item, got %+v", getCorrupt)
	}
	h.mu.Lock()
	foundAudit := false
	for _, a := range h.auditReqs {
		if a.EventKind == "plugin_storage_item_withheld" && a.WorkspaceID == "ws-rpc-1" {
			foundAudit = true
		}
	}
	h.mu.Unlock()
	if !foundAudit {
		t.Fatalf("TC-615-7: expected plugin_storage_item_withheld audit emitted to core")
	}

	// 2. Purge agent-1 via /engine/v1/plugin/storage/purge -> deletes only state, preserves state2 (agent-2)!
	var purgeResp rpc.PluginStoragePurgeResp
	if err := h.coreToEngine.PostJSON(ctx, engine.RoutePluginStoragePurge, engine.ActionPluginStoragePurge, rpc.PluginStoragePurgeReq{
		Scope:       "agent",
		WorkspaceID: "ws-rpc-1",
		AgentID:     "agent-1",
	}, &purgeResp); err != nil {
		t.Fatalf("storage purge RPC: %v", err)
	}
	if purgeResp.PurgedCount != 1 {
		t.Fatalf("expected PurgedCount=1 for agent-1, got %+v", purgeResp)
	}
	var getSurviving rpc.PluginStorageOpResp
	if err := h.coreToEngine.PostJSON(ctx, engine.RoutePluginStorageOp, engine.ActionPluginStorageOp, rpc.PluginStorageOpReq{
		Op:          "get",
		WorkspaceID: "ws-rpc-1",
		PluginID:    "com.acme/kv",
		Key:         "state2",
	}, &getSurviving); err != nil || !getSurviving.Found || getSurviving.Item == nil || getSurviving.Item.Value != "cursor=200" {
		t.Fatalf("expected agent-2 state2 to survive agent-1 purge, got resp=%+v err=%v", getSurviving, err)
	}

	// 3. F-828 /engine/v1/identity/revoke: core revokes sandboxd -> subsequent sandboxd calls immediately 403!
	var revResp rpc.IdentityRevokeResp
	if err := h.coreToEngine.PostJSON(ctx, engine.RouteIdentityRevoke, engine.ActionIdentityRevoke, rpc.IdentityRevokeReq{
		Role:   string(serviceauth.RoleSandboxd),
		Reason: "compromised_sandboxd_test",
	}, &revResp); err != nil {
		t.Fatalf("identity revoke RPC: %v", err)
	}
	if !revResp.Revoked || revResp.Role != string(serviceauth.RoleSandboxd) || revResp.RevokedAt.IsZero() {
		t.Fatalf("unexpected identity revoke resp: %+v", revResp)
	}
	// Sandboxd is now blocked immediately with 403!
	if err := h.sandboxdToEngine.PostJSON(ctx, engine.RoutePluginStorageOp, engine.ActionPluginStorageOp, rpc.PluginStorageOpReq{
		Op:          "list",
		WorkspaceID: "ws-rpc-1",
		PluginID:    "com.acme/kv",
	}, &getSurviving); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("F-828 TC-828-9: expected revoked sandboxd caller to fail with 403, got %v", err)
	}
	// Core caller remains authorized!
	if err := h.coreToEngine.PostJSON(ctx, engine.RoutePluginStoragePurge, engine.ActionPluginStoragePurge, rpc.PluginStoragePurgeReq{
		Scope:       "workspace",
		WorkspaceID: "ws-rpc-1",
	}, &purgeResp); err != nil || purgeResp.PurgedCount != 1 {
		t.Fatalf("expected non-revoked core caller to remain authorized, resp=%+v err=%v", purgeResp, err)
	}
}
