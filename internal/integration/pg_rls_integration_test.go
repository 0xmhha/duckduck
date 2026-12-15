// SPDX-License-Identifier: AGPL-3.0-only
package integration_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	keyscore "github.com/0xmhha/duckduck/internal/contracts/keysclient/core"
	keysegress "github.com/0xmhha/duckduck/internal/contracts/keysclient/egress"
	keysengine "github.com/0xmhha/duckduck/internal/contracts/keysclient/engine"
	keysguard "github.com/0xmhha/duckduck/internal/contracts/keysclient/guard"
	keyssandbox "github.com/0xmhha/duckduck/internal/contracts/keysclient/sandboxd"
	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/lib/dal"
	"github.com/0xmhha/duckduck/internal/roles/core"
	"github.com/0xmhha/duckduck/internal/roles/egress"
	"github.com/0xmhha/duckduck/internal/roles/engine"
	"github.com/0xmhha/duckduck/internal/roles/guard"
	"github.com/0xmhha/duckduck/internal/roles/keys"
	"github.com/0xmhha/duckduck/internal/roles/sandboxd"
	"github.com/0xmhha/duckduck/sdk/manifest"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func findPGBin(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	for _, dir := range []string{"/opt/homebrew/bin", "/usr/local/bin", "/usr/lib/postgresql/17/bin"} {
		cand := filepath.Join(dir, name)
		if info, err := os.Stat(cand); err == nil && !info.IsDir() {
			return cand
		}
	}
	return ""
}

// TestPostgreSQL17ForceRLSAndGuardDBIsolation boots a REAL ephemeral PostgreSQL 17+ cluster,
// runs migrations/main/000_roles.sql + 001_m0_core.sql and migrations/guard/000_roles.sql + 001_guard.sql
// as non-superuser migrators, wires all 6 isolated roles with least-privilege DB roles
// (`core`, `engine`, `guard`), and verifies F-809, F-810, F-405, and F-307 end-to-end!
func TestPostgreSQL17ForceRLSAndGuardDBIsolation(t *testing.T) {
	initdbBin := findPGBin("initdb")
	pgCtlBin := findPGBin("pg_ctl")
	psqlBin := findPGBin("psql")
	if initdbBin == "" || pgCtlBin == "" || psqlBin == "" {
		t.Skip("PostgreSQL 17+ binaries (initdb/pg_ctl/psql) not installed; skipping real PG integration test")
	}

	// Keep PG socket path short (< 100 chars on macOS) and isolated inside /tmp.
	tmpRoot, err := os.MkdirTemp("", "ddk-pg17-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpRoot) })

	pgData := filepath.Join(tmpRoot, "pgdata")
	pgSock := filepath.Join(tmpRoot, "sock")
	if err := os.MkdirAll(pgSock, 0o700); err != nil {
		t.Fatalf("mkdir sock: %v", err)
	}

	runCmd := func(name string, args ...string) (string, error) {
		cmd := exec.Command(name, args...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	if out, err := runCmd(initdbBin, "-D", pgData, "-U", "postgres", "--auth=trust", "--encoding=UTF8", "--no-locale"); err != nil {
		if strings.Contains(out, "shmget") || strings.Contains(out, "Operation not permitted") {
			t.Skipf("PostgreSQL shared memory blocked by sandbox environment; run outside sandbox to execute real PG 17 test")
		}
		t.Fatalf("initdb failed: %v\n%s", err, out)
	}

	pgLog := filepath.Join(tmpRoot, "pg.log")
	opts := fmt.Sprintf("-k %s -h '' -c shared_buffers=32MB -c max_connections=40", pgSock)
	if out, err := runCmd(pgCtlBin, "-D", pgData, "-l", pgLog, "-o", opts, "-w", "start"); err != nil {
		logBytes, _ := os.ReadFile(pgLog)
		combined := out + "\n" + string(logBytes)
		if strings.Contains(combined, "shmget") || strings.Contains(combined, "Operation not permitted") {
			t.Skipf("PostgreSQL shared memory blocked by sandbox environment; run outside sandbox to execute real PG 17 test: %s", strings.TrimSpace(combined))
		}
		t.Fatalf("pg_ctl start failed: %v\n%s", err, combined)
	}
	t.Cleanup(func() {
		_, _ = runCmd(pgCtlBin, "-D", pgData, "-m", "immediate", "stop")
	})

	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("repoRoot: %v", err)
	}
	psqlExec := func(user, db, sqlOrFile string, isFile bool) {
		t.Helper()
		args := []string{"-h", pgSock, "-U", user, "-d", db, "-v", "ON_ERROR_STOP=1"}
		if isFile {
			args = append(args, "-f", sqlOrFile)
		} else {
			args = append(args, "-c", sqlOrFile)
		}
		if out, err := runCmd(psqlBin, args...); err != nil {
			t.Fatalf("psql (%s@%s %s) failed: %v\n%s", user, db, sqlOrFile, err, out)
		}
	}

	// Create separated Main DB & Guard DB and apply migrations as least-privilege migrators!
	psqlExec("postgres", "postgres", "CREATE DATABASE duckduck_main;", false)
	psqlExec("postgres", "postgres", "CREATE DATABASE duckduck_guard;", false)
	psqlExec("postgres", "duckduck_main", filepath.Join(repoRoot, "migrations", "main", "000_roles.sql"), true)
	psqlExec("postgres", "duckduck_guard", filepath.Join(repoRoot, "migrations", "guard", "000_roles.sql"), true)
	psqlExec("migrator", "duckduck_main", filepath.Join(repoRoot, "migrations", "main", "001_m0_core.sql"), true)
	psqlExec("guard_migrator", "duckduck_guard", filepath.Join(repoRoot, "migrations", "guard", "001_guard.sql"), true)

	ctx := context.Background()
	dsnFor := func(user, db string) string {
		return fmt.Sprintf("postgres://%s@/%s?host=%s&sslmode=disable", user, db, pgSock)
	}

	// 1. F-405 Database CONNECT Isolation: `core` CANNOT connect to Guard DB; `guard` CANNOT connect to Main DB!
	if badPool, err := pgxpool.New(ctx, dsnFor("core", "duckduck_guard")); err == nil {
		pingErr := badPool.Ping(ctx)
		badPool.Close()
		if pingErr == nil {
			t.Fatalf("F-405 VIOLATION: core role MUST NOT be able to connect to Guard DB!")
		}
	}
	if badPool, err := pgxpool.New(ctx, dsnFor("guard", "duckduck_main")); err == nil {
		pingErr := badPool.Ping(ctx)
		badPool.Close()
		if pingErr == nil {
			t.Fatalf("F-405 VIOLATION: guard role MUST NOT be able to connect to Main DB!")
		}
	}

	// Open least-privilege role pools (`core`, `engine`, `guard`)!
	openPool := func(user, db string) *pgxpool.Pool {
		p, err := pgxpool.New(ctx, dsnFor(user, db))
		if err != nil {
			t.Fatalf("pgxpool.New(%s@%s): %v", user, db, err)
		}
		if err := p.Ping(ctx); err != nil {
			p.Close()
			t.Fatalf("ping(%s@%s): %v", user, db, err)
		}
		t.Cleanup(p.Close)
		return p
	}
	corePool := openPool("core", "duckduck_main")
	enginePool := openPool("engine", "duckduck_main")
	guardPool := openPool("guard", "duckduck_guard")

	coreDB := dal.New(corePool)
	engineDB := dal.New(enginePool)
	guardDB := dal.New(guardPool)

	// 2. Wire ALL 6 isolated roles backed by REAL PostgreSQL 17+ Main DB & Guard DB!
	kb, err := serviceauth.GenerateDevKeyBundle()
	if err != nil {
		t.Fatalf("GenerateDevKeyBundle: %v", err)
	}
	keysDir := filepath.Join(tmpRoot, "keys")
	keysSrv, err := keys.NewServer(keys.Config{
		Identity: kb.IdentityFor(serviceauth.RoleKeys),
		DataDir:  keysDir,
	})
	if err != nil {
		t.Fatalf("keys.NewServer: %v", err)
	}
	t.Cleanup(func() { _ = keysSrv.Close() })
	keysRT := &switchableRT{handler: keysSrv.Handler()}

	guardID := kb.IdentityFor(serviceauth.RoleGuard)
	guardSrv1, err := guard.NewServer(guard.Config{
		Identity:   guardID,
		KeysClient: keysguard.New(serviceauth.NewInProcessClient(guardID, serviceauth.RoleKeys, "http://keys.local", keysRT, 5*time.Second)),
		DB:         guardDB,
		DataDir:    filepath.Join(tmpRoot, "guard1"),
	})
	if err != nil {
		t.Fatalf("guard.NewServer (with real Guard DB): %v", err)
	}
	guardRT := &switchableRT{handler: guardSrv1.Handler()}

	egressID := kb.IdentityFor(serviceauth.RoleEgress)
	egressSrv, err := egress.NewServer(egress.Config{
		Identity:   egressID,
		KeysClient: keysegress.New(serviceauth.NewInProcessClient(egressID, serviceauth.RoleKeys, "http://keys.local", keysRT, 5*time.Second)),
	})
	if err != nil {
		t.Fatalf("egress.NewServer: %v", err)
	}
	egressRT := &switchableRT{handler: egressSrv.Handler()}

	sandboxID := kb.IdentityFor(serviceauth.RoleSandboxd)
	sandboxSrv, err := sandboxd.NewServer(sandboxd.Config{
		Identity:   sandboxID,
		KeysClient: keyssandbox.New(serviceauth.NewInProcessClient(sandboxID, serviceauth.RoleKeys, "http://keys.local", keysRT, 5*time.Second)),
		EgressUDS:  serviceauth.NewInProcessClient(sandboxID, serviceauth.RoleEgress, "http://egress.local", egressRT, 10*time.Second),
	})
	if err != nil {
		t.Fatalf("sandboxd.NewServer: %v", err)
	}
	sandboxRT := &switchableRT{handler: sandboxSrv.Handler()}

	coreRT := &switchableRT{}
	engineID := kb.IdentityFor(serviceauth.RoleEngine)
	engineDir := filepath.Join(tmpRoot, "engine")
	engineSrv, err := engine.NewServer(engine.Config{
		Identity:       engineID,
		KeysClient:     keysengine.New(serviceauth.NewInProcessClient(engineID, serviceauth.RoleKeys, "http://keys.local", keysRT, 5*time.Second)),
		GuardClient:    serviceauth.NewInProcessClient(engineID, serviceauth.RoleGuard, "http://guard.local", guardRT, 5*time.Second),
		EgressClient:   serviceauth.NewInProcessClient(engineID, serviceauth.RoleEgress, "http://egress.local", egressRT, 10*time.Second),
		SandboxdClient: serviceauth.NewInProcessClient(engineID, serviceauth.RoleSandboxd, "http://sandboxd.local", sandboxRT, 10*time.Second),
		CoreClient:     serviceauth.NewInProcessClient(engineID, serviceauth.RoleCore, "http://core.local", coreRT, 5*time.Second),
		DB:             engineDB,
		DataDir:        engineDir,
	})
	if err != nil {
		t.Fatalf("engine.NewServer: %v", err)
	}
	t.Cleanup(engineSrv.Close)
	engineRT := &switchableRT{handler: engineSrv.Handler()}

	newCoreSrv := func(localDir string) *core.Server {
		cID := kb.IdentityFor(serviceauth.RoleCore)
		s, err := core.NewServer(core.Config{
			Identity:       cID,
			KeysClient:     keyscore.New(serviceauth.NewInProcessClient(cID, serviceauth.RoleKeys, "http://keys.local", keysRT, 5*time.Second)),
			GuardClient:    serviceauth.NewInProcessClient(cID, serviceauth.RoleGuard, "http://guard.local", guardRT, 5*time.Second),
			EgressClient:   serviceauth.NewInProcessClient(cID, serviceauth.RoleEgress, "http://egress.local", egressRT, 10*time.Second),
			SandboxdClient: serviceauth.NewInProcessClient(cID, serviceauth.RoleSandboxd, "http://sandboxd.local", sandboxRT, 10*time.Second),
			EngineClient:   serviceauth.NewInProcessClient(cID, serviceauth.RoleEngine, "http://engine.local", engineRT, 10*time.Second),
			DB:             coreDB,
			DataDir:        localDir,
		})
		if err != nil {
			t.Fatalf("core.NewServer: %v", err)
		}
		coreRT.setHandler(s.Handler())
		return s
	}

	coreSrv1 := newCoreSrv(filepath.Join(tmpRoot, "core1"))
	cli := &webClient{t: t, handler: coreSrv1.Handler()}

	// 3. Setup installation (wsA) + create wsB + create one agent in each workspace!
	rec := cli.do(http.MethodPost, "/api/v1/setup", map[string]any{
		"email": "pg@duckduck.local", "password": "StrongPass!2026", "display_name": "PGAdmin", "workspace_name": "PG-WS-A", "preview_ack": true,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("setup expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var boot core.BootstrapResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &boot)
	wsA := boot.Workspace.ID

	rec = cli.do(http.MethodPost, "/api/v1/agents", map[string]any{"name": "PG-Agent-A", "template_id": "blank", "autonomy_level": "L1"}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create agent A: %d %s", rec.Code, rec.Body.String())
	}
	var agA core.Agent
	_ = json.Unmarshal(rec.Body.Bytes(), &agA)

	rec = cli.do(http.MethodPost, "/api/v1/workspaces", map[string]any{"name": "PG-WS-B", "kind": "team"}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create wsB: %d %s", rec.Code, rec.Body.String())
	}
	var wsBObj core.Workspace
	_ = json.Unmarshal(rec.Body.Bytes(), &wsBObj)
	wsB := wsBObj.ID

	cli.wsID = wsB
	rec = cli.do(http.MethodPost, "/api/v1/agents", map[string]any{"name": "PG-Agent-B", "template_id": "blank", "autonomy_level": "L1"}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create agent B: %d %s", rec.Code, rec.Body.String())
	}

	// 4. F-809 FORCE RLS Verification directly against PostgreSQL 17+!
	// (a) Query without any workspace RLS context MUST return 0 rows!
	var zeroCount int
	if err := corePool.QueryRow(ctx, "SELECT COUNT(*) FROM app.agent").Scan(&zeroCount); err != nil {
		t.Fatalf("raw query app.agent: %v", err)
	}
	if zeroCount != 0 {
		t.Fatalf("F-809 FORCE RLS VIOLATION: raw query without workspace context returned %d rows (expected 0)", zeroCount)
	}
	// (b) QueryWorkspaceAgentsPG(wsA) returns ONLY PG-Agent-A; QueryWorkspaceAgentsPG(wsB) returns ONLY PG-Agent-B!
	agentsA, err := coreSrv1.QueryWorkspaceAgentsPG(ctx, wsA)
	if err != nil || len(agentsA) != 1 || agentsA[0].Name != "PG-Agent-A" {
		t.Fatalf("QueryWorkspaceAgentsPG(wsA) expected [PG-Agent-A], got %+v err=%v", agentsA, err)
	}
	agentsB, err := coreSrv1.QueryWorkspaceAgentsPG(ctx, wsB)
	if err != nil || len(agentsB) != 1 || agentsB[0].Name != "PG-Agent-B" {
		t.Fatalf("QueryWorkspaceAgentsPG(wsB) expected [PG-Agent-B], got %+v err=%v", agentsB, err)
	}

	// 5. Full Core Restart with COMPLETELY EMPTY Local DataDir -> reloads all workspaces & agents straight from PG 17!
	_ = coreSrv1.Close(ctx)
	coreSrv2 := newCoreSrv(filepath.Join(tmpRoot, "core2-empty"))
	defer func() { _ = coreSrv2.Close(ctx) }()

	cli2 := &webClient{t: t, handler: coreSrv2.Handler()}
	rec = cli2.do(http.MethodPost, "/api/v1/auth/login", map[string]any{
		"email": "pg@duckduck.local", "password": "StrongPass!2026",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login after PG-only restart expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	cli2.wsID = wsA
	rec = cli2.do(http.MethodGet, "/api/v1/agents", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "PG-Agent-A") || strings.Contains(rec.Body.String(), "PG-Agent-B") {
		t.Fatalf("PG-only restart wsA agents unexpected: %d %s", rec.Code, rec.Body.String())
	}
	cli2.wsID = wsB
	rec = cli2.do(http.MethodGet, "/api/v1/agents", nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "PG-Agent-B") || strings.Contains(rec.Body.String(), "PG-Agent-A") {
		t.Fatalf("PG-only restart wsB agents unexpected: %d %s", rec.Code, rec.Body.String())
	}

	// 6. F-405 / TC-307-8 Real Guard DB Persistence + Restart Recovery!
	runIDGuard := "77777777-7777-4777-8777-777777777777"
	engKC := keysengine.New(serviceauth.NewInProcessClient(engineID, serviceauth.RoleKeys, "http://keys.local", keysRT, 5*time.Second))
	if _, err := engKC.CreateRunKey(ctx, runIDGuard); err != nil {
		t.Fatalf("CreateRunKey: %v", err)
	}
	rawPhone := "010-5555-9999"
	gChk, err := guardSrv1.Check(ctx, rpc.GuardCheckReq{
		GP:          rpc.GP1,
		WorkspaceID: wsA,
		RunID:       runIDGuard,
		StepID:      "s1",
		Provenance:  manifest.ProvenanceOwner,
		Content:     "연락처 " + rawPhone,
	})
	if err != nil || gChk.Verdict != rpc.VerdictMask {
		t.Fatalf("Guard GP-1 with Guard DB failed: resp=%+v err=%v", gChk, err)
	}
	// Verify encrypted row exists in real guard.pseudonym_mapping under FORCE RLS and contains ZERO raw PII!
	var pgGuardRows int
	var pgGuardBody []byte
	if err := guardDB.WithWorkspaceTx(ctx, wsA, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "SELECT COUNT(*) FROM guard.pseudonym_mapping WHERE workspace_id = $1 AND run_id = $2", wsA, runIDGuard).Scan(&pgGuardRows); err != nil {
			return err
		}
		return tx.QueryRow(ctx, "SELECT body FROM guard.pseudonym_mapping WHERE workspace_id = $1 AND run_id = $2 LIMIT 1", wsA, runIDGuard).Scan(&pgGuardBody)
	}); err != nil || pgGuardRows != 1 {
		t.Fatalf("expected 1 encrypted row in guard.pseudonym_mapping, got count=%d err=%v", pgGuardRows, err)
	}
	if strings.Contains(string(pgGuardBody), rawPhone) {
		t.Fatalf("F-405 VIOLATION: raw PII phone stored unencrypted in guard.pseudonym_mapping!")
	}
	// Boot brand-new Guard server with EMPTY local dir against SAME real Guard DB + live keys -> restores pseudonym!
	guardSrv2, err := guard.NewServer(guard.Config{
		Identity:   guardID,
		KeysClient: keysguard.New(serviceauth.NewInProcessClient(guardID, serviceauth.RoleKeys, "http://keys.local", keysRT, 5*time.Second)),
		DB:         guardDB,
		DataDir:    filepath.Join(tmpRoot, "guard2-empty"),
	})
	if err != nil {
		t.Fatalf("guardSrv2: %v", err)
	}
	restored, err := guardSrv2.Restore(ctx, rpc.RestorePseudonymsReq{
		WorkspaceID: wsA,
		RunID:       runIDGuard,
		Text:        gChk.SanitizedText,
	})
	if err != nil || !strings.Contains(restored.Text, rawPhone) {
		t.Fatalf("TC-307-8 real Guard DB restart restore failed: resp=%+v err=%v", restored, err)
	}
	guardSrv2.RunEnd(rpc.RunEndNotifyReq{WorkspaceID: wsA, RunID: runIDGuard})
	_, _ = engKC.DestroyRunKey(ctx, runIDGuard)

	// 7. F-307 Real PG app.run & app.run_checkpoint Persistence + Terminal Deletion!
	// Execute a real chat Run through core -> engine (backed by PG 17 engineDB) and verify app.run persisted & checkpoint deleted on terminal!
	cli2.wsID = wsA
	rec = cli2.do(http.MethodPost, "/api/v1/agents/"+agA.ID+"/chat", map[string]any{
		"message":    "안녕하세요! 오늘 일정 요약해 줘.",
		"request_id": "pg-chat-1",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("PG-backed chat expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var chatOut struct {
		Run *core.Run `json:"run"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &chatOut)
	if chatOut.Run == nil || chatOut.Run.Status != "completed" {
		t.Fatalf("expected completed Run, got %+v", chatOut.Run)
	}
	var runRowStatus string
	var cpRowCount int
	if err := engineDB.WithWorkspaceTx(ctx, wsA, func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "SELECT status FROM app.run WHERE workspace_id = $1 AND id = $2", wsA, chatOut.Run.ID).Scan(&runRowStatus); err != nil {
			return err
		}
		return tx.QueryRow(ctx, "SELECT COUNT(*) FROM app.run_checkpoint WHERE workspace_id = $1 AND run_id = $2", wsA, chatOut.Run.ID).Scan(&cpRowCount)
	}); err != nil {
		t.Fatalf("verify app.run & app.run_checkpoint in PG 17: %v", err)
	}
	if runRowStatus != "completed" || cpRowCount != 0 {
		t.Fatalf("expected app.run status='completed' and 0 checkpoints on terminal Run, got status=%q checkpoints=%d", runRowStatus, cpRowCount)
	}
	// Cross-workspace query on app.run from wsB MUST see 0 rows for wsA's run!
	var wsBCrossCount int
	if err := engineDB.WithWorkspaceTx(ctx, wsB, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT COUNT(*) FROM app.run WHERE id = $1", chatOut.Run.ID).Scan(&wsBCrossCount)
	}); err != nil || wsBCrossCount != 0 {
		t.Fatalf("F-809 FORCE RLS VIOLATION: wsB saw %d rows of wsA's app.run (err=%v)", wsBCrossCount, err)
	}
}
