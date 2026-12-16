// SPDX-License-Identifier: AGPL-3.0-only
package pluginstorage_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	keysengine "github.com/0xmhha/duckduck/internal/contracts/keysclient/engine"
	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/lib/envelope"
	"github.com/0xmhha/duckduck/internal/roles/engine/internal/pluginstorage"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

type handlerRT struct{ h http.Handler }

func (rt handlerRT) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.h.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func newTestKeysClient(t *testing.T, tableSeen *[]string, mu *sync.Mutex) *keysengine.Client {
	t.Helper()
	kb, err := serviceauth.GenerateDevKeyBundle()
	if err != nil {
		t.Fatalf("GenerateDevKeyBundle: %v", err)
	}
	keysID := kb.IdentityFor(serviceauth.RoleKeys)
	engID := kb.IdentityFor(serviceauth.RoleEngine)

	var wsMu sync.Mutex
	wsKeys := make(map[string][]byte)

	mux := http.NewServeMux()
	mux.Handle("/keys/v1/dek/wrap", serviceauth.RequireCaller(keysID, "dek.wrap", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.WrapDEKReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		if tableSeen != nil && mu != nil {
			mu.Lock()
			*tableSeen = append(*tableSeen, req.Table)
			mu.Unlock()
		}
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
	mux.Handle("/keys/v1/dek/unwrap", serviceauth.RequireCaller(keysID, "dek.unwrap", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.UnwrapDEKReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		wsMu.Lock()
		k, ok := wsKeys[req.ScopeID]
		wsMu.Unlock()
		if !ok {
			http.Error(w, "workspace key missing", http.StatusNotFound)
			return
		}
		var dek []byte
		if err := envelope.DecryptBody(req.Table+".dek", string(req.Scope), req.ScopeID, req.RecordID, k, req.WrappedDEK, &dek); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(rpc.UnwrapDEKResp{PlaintextDEK: dek})
	})))

	return keysengine.New(serviceauth.NewInProcessClient(engID, serviceauth.RoleKeys, "http://keys.local", handlerRT{h: mux}, 5*time.Second))
}

func TestPartitioningMetadataEncryptionAndPersistence(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()

	var mu sync.Mutex
	var tables []string
	kc := newTestKeysClient(t, &tables, &mu)

	st, err := pluginstorage.New(pluginstorage.Config{
		KeysClient: kc,
		DataDir:    dataDir,
	})
	if err != nil {
		t.Fatalf("pluginstorage.New: %v", err)
	}

	// Put under ws-1 / plugin-A with D-C0 run grade -> must floor Grade to D-C2 and lock Provenance=external!
	putA, err := st.Put(ctx, rpc.PluginStorageOpReq{
		Op:          "put",
		WorkspaceID: "ws-1",
		PluginID:    "com.acme/plugin-a",
		AgentID:     "agent-1",
		Key:         "cursor",
		Value:       "secret-free-cursor-value-42",
		RunGrade:    manifest.DataClassC0,
	})
	if err != nil || !putA.OK || putA.Item == nil {
		t.Fatalf("Put plugin-A: resp=%+v err=%v", putA, err)
	}
	if putA.Item.Grade != manifest.DataClassC2 {
		t.Fatalf("F-615 MUST 10: Grade must never be lower than D-C2, got %s", putA.Item.Grade)
	}
	if putA.Item.Provenance != manifest.ProvenanceExternal {
		t.Fatalf("F-615 MUST 10: Provenance must be locked to external, got %s", putA.Item.Provenance)
	}
	if putA.Item.WrittenByAgent != "agent-1" {
		t.Fatalf("expected WrittenByAgent=agent-1, got %q", putA.Item.WrittenByAgent)
	}

	// Put under ws-1 / plugin-A with D-C3 run grade -> must preserve higher D-C3 grade!
	putC3, err := st.Put(ctx, rpc.PluginStorageOpReq{
		Op:          "put",
		WorkspaceID: "ws-1",
		PluginID:    "com.acme/plugin-a",
		AgentID:     "agent-2",
		Key:         "summary",
		Value:       "sensitive-summary-data",
		RunGrade:    manifest.DataClassC3,
	})
	if err != nil || !putC3.OK {
		t.Fatalf("Put D-C3: resp=%+v err=%v", putC3, err)
	}
	if putC3.Item.Grade != manifest.DataClassC3 || putC3.Item.Provenance != manifest.ProvenanceExternal {
		t.Fatalf("expected Grade=D-C3 Provenance=external, got %+v", putC3.Item)
	}

	// Verify keys client was called with Table="app.plugin_storage".
	mu.Lock()
	sawTable := len(tables) > 0 && tables[0] == pluginstorage.TableName
	mu.Unlock()
	if !sawTable {
		t.Fatalf("expected keys WrapDEK with table=%q, got %v", pluginstorage.TableName, tables)
	}

	// Verify file on disk exists with 0600 permissions and contains ZERO plaintext values!
	encPath := filepath.Join(dataDir, "plugin_storage.enc")
	fi, err := os.Stat(encPath)
	if err != nil {
		t.Fatalf("stat %s: %v", encPath, err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected file mode 0600, got %o", fi.Mode().Perm())
	}
	rawDisk, err := os.ReadFile(encPath)
	if err != nil {
		t.Fatalf("read %s: %v", encPath, err)
	}
	if strings.Contains(string(rawDisk), "secret-free-cursor-value-42") || strings.Contains(string(rawDisk), "sensitive-summary-data") {
		t.Fatalf("plaintext value leaked in %s!", encPath)
	}

	// Strict partitioning (AC-615-5):
	// Plugin B in same workspace MUST NOT read or list Plugin A's keys.
	getB, err := st.Get(ctx, rpc.PluginStorageOpReq{
		WorkspaceID: "ws-1",
		PluginID:    "com.acme/plugin-b",
		Key:         "cursor",
	})
	if err != nil || getB.Found || getB.Item != nil {
		t.Fatalf("AC-615-5: plugin-b must not read plugin-a key, got resp=%+v err=%v", getB, err)
	}
	listB, err := st.List(ctx, rpc.PluginStorageOpReq{
		WorkspaceID: "ws-1",
		PluginID:    "com.acme/plugin-b",
	})
	if err != nil || len(listB.Items) != 0 {
		t.Fatalf("AC-615-5: plugin-b list must be empty, got %+v err=%v", listB, err)
	}

	// Workspace 2 with same Plugin A MUST NOT read Workspace 1's keys.
	getWS2, err := st.Get(ctx, rpc.PluginStorageOpReq{
		WorkspaceID: "ws-2",
		PluginID:    "com.acme/plugin-a",
		Key:         "cursor",
	})
	if err != nil || getWS2.Found || getWS2.Item != nil {
		t.Fatalf("AC-615-5: ws-2 must not read ws-1 key, got resp=%+v err=%v", getWS2, err)
	}

	// Reload from disk with a brand-new Store instance sharing the same keys client -> decrypts cleanly!
	stReloaded, err := pluginstorage.New(pluginstorage.Config{
		KeysClient: kc,
		DataDir:    dataDir,
	})
	if err != nil {
		t.Fatalf("reload store: %v", err)
	}
	gotA, err := stReloaded.Get(ctx, rpc.PluginStorageOpReq{
		WorkspaceID: "ws-1",
		PluginID:    "com.acme/plugin-a",
		Key:         "cursor",
	})
	if err != nil || !gotA.OK || !gotA.Found || gotA.Item == nil || gotA.Item.Value != "secret-free-cursor-value-42" {
		t.Fatalf("reloaded Get failed: resp=%+v err=%v", gotA, err)
	}
	if gotA.Item.Grade != manifest.DataClassC2 || gotA.Item.Provenance != manifest.ProvenanceExternal || gotA.Item.WrittenByAgent != "agent-1" {
		t.Fatalf("reloaded metadata mismatch: %+v", gotA.Item)
	}
}

func TestQuotaCapEnforcement(t *testing.T) {
	ctx := context.Background()
	st, err := pluginstorage.New(pluginstorage.Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Write ~600 KiB under a 1 MiB quota -> OK.
	chunk := strings.Repeat("a", 600*1024)
	if _, err := st.Put(ctx, rpc.PluginStorageOpReq{
		WorkspaceID: "ws-q",
		PluginID:    "com.acme/quota",
		AgentID:     "agent-1",
		Key:         "k1",
		Value:       chunk,
		QuotaMB:     1,
	}); err != nil {
		t.Fatalf("first 600KiB put should succeed: %v", err)
	}

	// Second 600 KiB key pushes total to 1.2 MiB > 1 MiB -> ErrQuotaExceeded!
	if _, err := st.Put(ctx, rpc.PluginStorageOpReq{
		WorkspaceID: "ws-q",
		PluginID:    "com.acme/quota",
		AgentID:     "agent-1",
		Key:         "k2",
		Value:       chunk,
		QuotaMB:     1,
	}); !errors.Is(err, pluginstorage.ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded, got %v", err)
	}

	// Overwriting k1 with a new 700 KiB value fits within 1 MiB quota!
	if _, err := st.Put(ctx, rpc.PluginStorageOpReq{
		WorkspaceID: "ws-q",
		PluginID:    "com.acme/quota",
		AgentID:     "agent-1",
		Key:         "k1",
		Value:       strings.Repeat("b", 700*1024),
		QuotaMB:     1,
	}); err != nil {
		t.Fatalf("overwrite within 1MiB quota should succeed: %v", err)
	}

	// Different plugin in same workspace has its own independent 1 MiB quota!
	if _, err := st.Put(ctx, rpc.PluginStorageOpReq{
		WorkspaceID: "ws-q",
		PluginID:    "com.acme/other",
		AgentID:     "agent-1",
		Key:         "k1",
		Value:       chunk,
		QuotaMB:     1,
	}); err != nil {
		t.Fatalf("other plugin partition should have independent quota: %v", err)
	}
}

func TestSecretLiteralAndGuardCheckRejection(t *testing.T) {
	ctx := context.Background()
	st, err := pluginstorage.New(pluginstorage.Config{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	secrets := []struct {
		name string
		val  string
	}{
		{"openai_sk", "token=" + "sk-" + "proj-ABCDEF1234567890abcdef1234567890"},
		{"aws_akia", "aws=" + "AKIA" + "IOSFODNN7EXAMPLE"},
		{"github_ghp", "gh=" + "ghp" + "_1234567890abcdefghijklmnopqrstuvwxyz"},
		{"pem_private_key", "-----BEGIN " + "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG\n-----END " + "PRIVATE KEY-----"},
		{"jwt", strings.Join([]string{"eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0", "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"}, ".")},
	}

	for _, tc := range secrets {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := st.Put(ctx, rpc.PluginStorageOpReq{
				WorkspaceID: "ws-sec",
				PluginID:    "com.acme/sec",
				AgentID:     "agent-1",
				Key:         "cfg",
				Value:       tc.val,
			})
			if !errors.Is(err, pluginstorage.ErrSecretStorageForbidden) {
				t.Fatalf("%s: expected ErrSecretStorageForbidden, got resp=%+v err=%v", tc.name, resp, err)
			}
			// Must NEVER echo secret value in error or response!
			if strings.Contains(err.Error(), tc.val) || (resp != nil && strings.Contains(resp.Error, tc.val)) {
				t.Fatalf("%s: secret literal leaked in error/response!", tc.name)
			}
		})
	}

	// Guard GP-8 callback returning a secret finding must also reject with ErrSecretStorageForbidden.
	stGuarded, err := pluginstorage.New(pluginstorage.Config{
		GuardCheck: func(_ context.Context, req rpc.GuardCheckReq) (*rpc.GuardCheckResp, error) {
			if req.GP != rpc.GP8 {
				t.Errorf("expected GP-8 guard check, got %s", req.GP)
			}
			return &rpc.GuardCheckResp{
				Verdict: rpc.VerdictMask,
				Findings: []rpc.GuardFinding{{
					RuleID:   "guard.secret.custom",
					Category: "secret",
				}},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("New guarded: %v", err)
	}
	if _, err := stGuarded.Put(ctx, rpc.PluginStorageOpReq{
		WorkspaceID: "ws-sec",
		PluginID:    "com.acme/sec",
		AgentID:     "agent-1",
		Key:         "custom_token",
		Value:       "opaque-non-regex-secret-detected-by-guard",
	}); !errors.Is(err, pluginstorage.ErrSecretStorageForbidden) {
		t.Fatalf("expected ErrSecretStorageForbidden on guard secret finding, got %v", err)
	}
}

func TestCorruptMetadataWithholdAndAuditCallback(t *testing.T) {
	ctx := context.Background()
	dataDir := t.TempDir()

	var mu sync.Mutex
	var withheldEvents []string

	onWithheld := func(_ context.Context, wsID, pluginID, agentID, key string) {
		mu.Lock()
		withheldEvents = append(withheldEvents, fmt.Sprintf("%s|%s|%s|%s", wsID, pluginID, agentID, key))
		mu.Unlock()
	}

	st, err := pluginstorage.New(pluginstorage.Config{
		DataDir:        dataDir,
		OnItemWithheld: onWithheld,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Write two valid items.
	for _, kv := range [][2]string{{"good_key", "safe-value"}, {"corrupt_key", "must-not-be-returned"}} {
		if _, err := st.Put(ctx, rpc.PluginStorageOpReq{
			WorkspaceID: "ws-w",
			PluginID:    "com.acme/p1",
			AgentID:     "agent-1",
			Key:         kv[0],
			Value:       kv[1],
		}); err != nil {
			t.Fatalf("Put %s: %v", kv[0], err)
		}
	}

	// Case 1: Downgrade Grade to D-C0 (invalid for D-71) and tamper Provenance to owner.
	if !st.CorruptMetadataForTest("ws-w", "com.acme/p1", "corrupt_key", manifest.DataClassC0, manifest.ProvenanceOwner) {
		t.Fatalf("CorruptMetadataForTest returned false")
	}

	// Get must withhold item, return NO value, and trigger OnItemWithheld callback (TC-615-7)!
	getResp, err := st.Get(ctx, rpc.PluginStorageOpReq{
		WorkspaceID: "ws-w",
		PluginID:    "com.acme/p1",
		AgentID:     "agent-reader",
		Key:         "corrupt_key",
	})
	if err != nil {
		t.Fatalf("Get corrupt returned unexpected err: %v", err)
	}
	if !getResp.Withheld || getResp.OK || getResp.Item != nil {
		t.Fatalf("TC-615-7: expected Withheld=true, OK=false, Item=nil; got %+v", getResp)
	}

	// List must return ONLY good_key, withhold corrupt_key, set Withheld=true, and invoke callback again!
	listResp, err := st.List(ctx, rpc.PluginStorageOpReq{
		WorkspaceID: "ws-w",
		PluginID:    "com.acme/p1",
		AgentID:     "agent-reader",
	})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if !listResp.Withheld {
		t.Fatalf("TC-615-7: List expected Withheld=true when any item is corrupt")
	}
	if len(listResp.Items) != 1 || listResp.Items[0].Key != "good_key" || listResp.Items[0].Value != "safe-value" {
		t.Fatalf("TC-615-7: List must include only valid good_key, got %+v", listResp.Items)
	}

	// Case 2: Reload from disk where missing Grade ("") was persisted -> still withheld!
	if !st.CorruptMetadataForTest("ws-w", "com.acme/p1", "corrupt_key", "", "") {
		t.Fatalf("CorruptMetadataForTest empty failed")
	}
	st2, err := pluginstorage.New(pluginstorage.Config{
		DataDir:        dataDir,
		OnItemWithheld: onWithheld,
	})
	if err != nil {
		t.Fatalf("reload store: %v", err)
	}
	getReloaded, err := st2.Get(ctx, rpc.PluginStorageOpReq{
		WorkspaceID: "ws-w",
		PluginID:    "com.acme/p1",
		AgentID:     "agent-reader",
		Key:         "corrupt_key",
	})
	if err != nil || !getReloaded.Withheld || getReloaded.Item != nil {
		t.Fatalf("reloaded corrupt Get must withhold, got %+v err=%v", getReloaded, err)
	}

	mu.Lock()
	gotEvents := append([]string(nil), withheldEvents...)
	mu.Unlock()
	if len(gotEvents) != 3 {
		t.Fatalf("TC-615-7: expected 3 OnItemWithheld callbacks (Get + List + reloaded Get), got %d: %v", len(gotEvents), gotEvents)
	}
	for _, ev := range gotEvents {
		if ev != "ws-w|com.acme/p1|agent-reader|corrupt_key" {
			t.Fatalf("unexpected callback payload: %q", ev)
		}
	}
}

func TestThreeScopePurgeAndConcurrency(t *testing.T) {
	ctx := context.Background()
	st, err := pluginstorage.New(pluginstorage.Config{DataDir: t.TempDir()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	seed := []rpc.PluginStorageOpReq{
		{WorkspaceID: "ws-1", PluginID: "com.acme/p1", AgentID: "agent-A", Key: "k1", Value: "v1"},
		{WorkspaceID: "ws-1", PluginID: "com.acme/p1", AgentID: "agent-B", Key: "k2", Value: "v2"},
		{WorkspaceID: "ws-1", PluginID: "com.acme/p2", AgentID: "agent-A", Key: "k3", Value: "v3"},
		{WorkspaceID: "ws-1", PluginID: "com.acme/p2", AgentID: "agent-B", Key: "k4", Value: "v4"},
		{WorkspaceID: "ws-2", PluginID: "com.acme/p1", AgentID: "agent-A", Key: "k5", Value: "v5"},
	}
	for _, req := range seed {
		if _, err := st.Put(ctx, req); err != nil {
			t.Fatalf("seed Put %+v: %v", req, err)
		}
	}

	// 1. Scope == "agent": purge agent-A in ws-1 -> deletes k1 & k3, preserves agent-B (k2, k4) and ws-2 (k5)!
	pAgent, err := st.Purge(ctx, rpc.PluginStoragePurgeReq{
		Scope:       "agent",
		WorkspaceID: "ws-1",
		AgentID:     "agent-A",
	})
	if err != nil || pAgent.PurgedCount != 2 {
		t.Fatalf("F-652 agent purge expected PurgedCount=2, got %+v err=%v", pAgent, err)
	}
	if r, _ := st.Get(ctx, rpc.PluginStorageOpReq{WorkspaceID: "ws-1", PluginID: "com.acme/p1", Key: "k1"}); r.Found {
		t.Fatalf("agent-A k1 should be purged")
	}
	if r, _ := st.Get(ctx, rpc.PluginStorageOpReq{WorkspaceID: "ws-1", PluginID: "com.acme/p1", Key: "k2"}); !r.Found || r.Item.Value != "v2" {
		t.Fatalf("TC-652-7: agent-B k2 must be preserved after agent-A purge, got %+v", r)
	}
	if r, _ := st.Get(ctx, rpc.PluginStorageOpReq{WorkspaceID: "ws-1", PluginID: "com.acme/p2", Key: "k4"}); !r.Found || r.Item.Value != "v4" {
		t.Fatalf("TC-652-7: agent-B k4 must be preserved, got %+v", r)
	}
	if r, _ := st.Get(ctx, rpc.PluginStorageOpReq{WorkspaceID: "ws-2", PluginID: "com.acme/p1", Key: "k5"}); !r.Found {
		t.Fatalf("ws-2 k5 must be untouched by ws-1 agent purge")
	}

	// 2. Scope == "plugin": purge com.acme/p1 in ws-1 -> deletes k2, preserves p2 (k4) and ws-2 (k5)!
	pPlug, err := st.Purge(ctx, rpc.PluginStoragePurgeReq{
		Scope:       "plugin",
		WorkspaceID: "ws-1",
		PluginID:    "com.acme/p1",
	})
	if err != nil || pPlug.PurgedCount != 1 {
		t.Fatalf("F-652 plugin purge expected PurgedCount=1, got %+v err=%v", pPlug, err)
	}
	if r, _ := st.Get(ctx, rpc.PluginStorageOpReq{WorkspaceID: "ws-1", PluginID: "com.acme/p1", Key: "k2"}); r.Found {
		t.Fatalf("p1 k2 should be purged")
	}
	if r, _ := st.Get(ctx, rpc.PluginStorageOpReq{WorkspaceID: "ws-1", PluginID: "com.acme/p2", Key: "k4"}); !r.Found {
		t.Fatalf("p2 k4 must be preserved by p1 purge")
	}

	// 3. Scope == "workspace": purge ws-1 -> deletes k4, preserves ws-2 (k5)!
	pWS, err := st.Purge(ctx, rpc.PluginStoragePurgeReq{
		Scope:       "workspace",
		WorkspaceID: "ws-1",
	})
	if err != nil || pWS.PurgedCount != 1 {
		t.Fatalf("F-652 workspace purge expected PurgedCount=1, got %+v err=%v", pWS, err)
	}
	if r, _ := st.Get(ctx, rpc.PluginStorageOpReq{WorkspaceID: "ws-1", PluginID: "com.acme/p2", Key: "k4"}); r.Found {
		t.Fatalf("ws-1 k4 should be purged")
	}
	if r, _ := st.Get(ctx, rpc.PluginStorageOpReq{WorkspaceID: "ws-2", PluginID: "com.acme/p1", Key: "k5"}); !r.Found {
		t.Fatalf("ws-2 k5 must be untouched by ws-1 workspace purge")
	}

	// 4. Race test: concurrent Put/Get/List across goroutines.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			key := fmt.Sprintf("k-%d", idx)
			_, _ = st.Put(ctx, rpc.PluginStorageOpReq{
				WorkspaceID: "ws-race",
				PluginID:    "com.acme/race",
				AgentID:     fmt.Sprintf("agent-%d", idx%2),
				Key:         key,
				Value:       fmt.Sprintf("val-%d", idx),
			})
			_, _ = st.Get(ctx, rpc.PluginStorageOpReq{
				WorkspaceID: "ws-race",
				PluginID:    "com.acme/race",
				Key:         key,
			})
			_, _ = st.List(ctx, rpc.PluginStorageOpReq{
				WorkspaceID: "ws-race",
				PluginID:    "com.acme/race",
			})
		}(i)
	}
	wg.Wait()
}
