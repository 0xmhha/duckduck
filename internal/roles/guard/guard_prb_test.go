// SPDX-License-Identifier: AGPL-3.0-only
package guard_test

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	keysguard "github.com/0xmhha/duckduck/internal/contracts/keysclient/guard"
	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/lib/envelope"
	"github.com/0xmhha/duckduck/internal/roles/guard"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

type handlerRT struct {
	h http.Handler
}

func (rt handlerRT) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.h.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

// TestPRBGuardRestartRecoveryAndDurableEvents verifies F-405 & TC-307-8:
// - Guard writes encrypted D-53/D-55 run state (NEVER plaintext PII or DEK) to its isolated backing store.
// - After Guard restarts while keys stays alive, Guard reloads the encrypted blob, unwraps the DEK
//   via keys (KeyScopeRun), and restores pseudonyms accurately!
// - Sanitized Security Center events survive Guard restart with ZERO raw PII.
// - On RunEnd, backing state is physically deleted and Restore fails closed.
func TestPRBGuardRestartRecoveryAndDurableEvents(t *testing.T) {
	ctx := context.Background()
	kb, err := serviceauth.GenerateDevKeyBundle()
	if err != nil {
		t.Fatalf("GenerateDevKeyBundle: %v", err)
	}

	// Simulate an isolated keys process holding Zone 2 ephemeral Run keys in RAM.
	var kmMu sync.Mutex
	runKeys := make(map[string][]byte)
	keysID := kb.IdentityFor(serviceauth.RoleKeys)
	keysMux := http.NewServeMux()
	keysMux.Handle("/keys/v1/dek/wrap", serviceauth.RequireCaller(keysID, "dek.wrap", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.WrapDEKReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		kmMu.Lock()
		rk, ok := runKeys[req.ScopeID]
		if !ok {
			rk, _ = envelope.GenerateDEK()
			runKeys[req.ScopeID] = rk
		}
		kmMu.Unlock()
		wrapped, err := envelope.EncryptBody(req.Table+".dek", string(req.Scope), req.ScopeID, req.RecordID, rk, req.PlaintextDEK)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(rpc.WrapDEKResp{WrappedDEK: wrapped, KeyVersion: 1})
	})))
	keysMux.Handle("/keys/v1/dek/unwrap", serviceauth.RequireCaller(keysID, "dek.unwrap", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.UnwrapDEKReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		kmMu.Lock()
		rk, ok := runKeys[req.ScopeID]
		kmMu.Unlock()
		if !ok {
			http.Error(w, "run key destroyed", http.StatusNotFound)
			return
		}
		var dek []byte
		if err := envelope.DecryptBody(req.Table+".dek", string(req.Scope), req.ScopeID, req.RecordID, rk, req.WrappedDEK, &dek); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(rpc.UnwrapDEKResp{PlaintextDEK: dek})
	})))

	guardDataDir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(nil)

	newGuardSrv := func() *guard.Server {
		gID := kb.IdentityFor(serviceauth.RoleGuard)
		kc := keysguard.New(serviceauth.NewInProcessClient(gID, serviceauth.RoleKeys, "http://keys.local", handlerRT{h: keysMux}, 0))
		srv, err := guard.NewServer(guard.Config{
			Identity:       gID,
			KeysClient:     kc,
			DataDir:        guardDataDir,
			SigningKeyID:   "guard-prb-kid",
			SigningPrivKey: priv,
			SigningPubKey:  pub,
		})
		if err != nil {
			t.Fatalf("guard.NewServer: %v", err)
		}
		return srv
	}

	wsID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	runID := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
	rawPhone := "010-9876-5432"

	// 1. Guard instance #1 pseudonymizes PII at GP-1 and persists encrypted D-53/D-55 + sanitized event.
	srv1 := newGuardSrv()
	chkResp, err := srv1.Check(ctx, rpc.GuardCheckReq{
		GP:          rpc.GP1,
		WorkspaceID: wsID,
		RunID:       runID,
		StepID:      "step-1",
		Provenance:  manifest.ProvenanceOwner,
		Content:     "담당자 연락처는 " + rawPhone + " 입니다.",
	})
	if err != nil {
		t.Fatalf("GP-1 Check: %v", err)
	}
	if chkResp.Verdict != rpc.VerdictMask || strings.Contains(chkResp.SanitizedText, rawPhone) {
		t.Fatalf("expected GP-1 mask without raw phone, got verdict=%s text=%q", chkResp.Verdict, chkResp.SanitizedText)
	}

	// Verify persisted files on disk contain ZERO plaintext PII!
	runFiles, err := filepath.Glob(filepath.Join(guardDataDir, "runs", "*.enc"))
	if err != nil || len(runFiles) != 1 {
		t.Fatalf("expected 1 encrypted run blob in guard DataDir, got %d (err=%v)", len(runFiles), err)
	}
	rawBlob, _ := os.ReadFile(runFiles[0])
	if strings.Contains(string(rawBlob), rawPhone) {
		t.Fatalf("SECURITY VIOLATION: raw PII phone found in persisted guard run blob!")
	}
	evFile, _ := os.ReadFile(filepath.Join(guardDataDir, "guard_events.json"))
	if strings.Contains(string(evFile), rawPhone) {
		t.Fatalf("SECURITY VIOLATION: raw PII phone leaked into guard_events.json!")
	}

	// 2. Restart Guard (brand new in-memory instance #2, same DataDir + live keys, TC-307-8)!
	srv2 := newGuardSrv()
	restored, err := srv2.Restore(ctx, rpc.RestorePseudonymsReq{
		WorkspaceID: wsID,
		RunID:       runID,
		Text:        chkResp.SanitizedText,
	})
	if err != nil {
		t.Fatalf("Restore after guard restart failed (TC-307-8): %v", err)
	}
	if !strings.Contains(restored.Text, rawPhone) {
		t.Fatalf("expected restored text to contain %q after guard restart, got %q", rawPhone, restored.Text)
	}

	// Durable Security Center events survived restart too!
	evResp := srv2.Events(rpc.GuardEventsReq{WorkspaceID: wsID, Limit: 10})
	if len(evResp.Events) == 0 {
		t.Fatalf("expected persisted Security Center events after guard restart")
	}

	// 3. RunEnd purges backing store & destroying Run key makes any future restore fail closed!
	srv2.RunEnd(rpc.RunEndNotifyReq{WorkspaceID: wsID, RunID: runID})
	kmMu.Lock()
	delete(runKeys, runID)
	kmMu.Unlock()

	runFilesAfter, _ := filepath.Glob(filepath.Join(guardDataDir, "runs", "*.enc"))
	if len(runFilesAfter) != 0 {
		t.Fatalf("expected backing run blob deleted on RunEnd, still found %d", len(runFilesAfter))
	}
	if _, err := srv2.Restore(ctx, rpc.RestorePseudonymsReq{
		WorkspaceID: wsID,
		RunID:       runID,
		Text:        chkResp.SanitizedText,
	}); err == nil {
		t.Fatalf("expected Restore after RunEnd to fail closed")
	}
}
