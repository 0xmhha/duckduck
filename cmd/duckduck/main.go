// SPDX-License-Identifier: AGPL-3.0-only
// Command duckduck is the single-binary runtime entrypoint for the DuckDuck personal
// AI agent platform (ADR-001, F-828, OD-166).
//
// Deployment modes:
//   - Production / container multi-process isolation (ADR-001):
//       duckduck keygen --keydir /run/duckduck/keys
//       duckduck --role keys     --keydir ... --socket /run/duckduck/keys.sock --data-dir /var/lib/duckduck/keys
//       duckduck --role guard    --keydir ... --socket /run/duckduck/guard.sock --keys-socket ...
//       duckduck --role egress   --keydir ... --socket /run/duckduck/egress.sock --keys-socket ...
//       duckduck --role sandboxd --keydir ... --socket /run/duckduck/sandboxd.sock --keys-socket ... --egress-socket ...
//       duckduck --role engine   --keydir ... --socket /run/duckduck/engine.sock --keys-socket ... --guard-socket ... --egress-socket ... --sandboxd-socket ... --core-socket ...
//       duckduck --role core     --keydir ... --socket /run/duckduck/core.sock --listen 127.0.0.1:8080 --static-dir web/dist ...
//
//   - Local all-in-one dev supervisor (runs all 6 F-828 isolated role servers):
//       duckduck up --listen 127.0.0.1:8080 --data-dir .duckduck-data --static-dir web/dist
package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	keyscore "github.com/0xmhha/duckduck/internal/contracts/keysclient/core"
	keysegress "github.com/0xmhha/duckduck/internal/contracts/keysclient/egress"
	keysengine "github.com/0xmhha/duckduck/internal/contracts/keysclient/engine"
	keysguard "github.com/0xmhha/duckduck/internal/contracts/keysclient/guard"
	keyssandbox "github.com/0xmhha/duckduck/internal/contracts/keysclient/sandboxd"
	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/lib/dal"
	"github.com/0xmhha/duckduck/internal/lib/obs"
	"github.com/0xmhha/duckduck/internal/roles/core"
	"github.com/0xmhha/duckduck/internal/roles/egress"
	"github.com/0xmhha/duckduck/internal/roles/engine"
	"github.com/0xmhha/duckduck/internal/roles/guard"
	"github.com/0xmhha/duckduck/internal/roles/keys"
	"github.com/0xmhha/duckduck/internal/roles/sandboxd"
	"github.com/jackc/pgx/v5/pgxpool"
)

const versionString = "0.1.0-preview"

var allRoles = []serviceauth.Role{
	serviceauth.RoleKeys,
	serviceauth.RoleGuard,
	serviceauth.RoleEgress,
	serviceauth.RoleSandboxd,
	serviceauth.RoleEngine,
	serviceauth.RoleCore,
}

func main() {
	rootLog := obs.NewLogger(os.Stderr, "cli", "duckduck")
	fatalLog := func(eventCode string, err error) {
		rootLog.Error("duckduck command failed", "event", eventCode, "err_code", obs.SafeError(err))
		os.Exit(1)
	}

	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "version", "--version", "-v":
			fmt.Printf("duckduck %s\n", versionString)
			return
		case "keygen":
			if err := runKeygen(args[1:]); err != nil {
				fatalLog("keygen_failed", err)
			}
			return
		case "up":
			if err := runUp(args[1:]); err != nil {
				fatalLog("up_failed", err)
			}
			return
		case "admin-reset":
			if err := runAdminReset(args[1:]); err != nil {
				fatalLog("admin_reset_failed", err)
			}
			return
		case "sandbox-worker":
			subcmd := ""
			if len(args) > 1 {
				subcmd = args[1]
			}
			if err := sandboxd.RunWorkerStdio(subcmd, os.Stdin, os.Stdout, nil); err != nil {
				fatalLog("sandbox_worker_failed", err)
			}
			return
		case "help", "--help", "-h":
			printUsage()
			return
		}
	}

	// Single-role mode when --role is passed, otherwise default to `up` if no flags.
	if hasRoleFlag(args) {
		if err := runSingleRole(args); err != nil {
			fatalLog("role_failed", err)
		}
		return
	}

	if err := runUp(args); err != nil {
		fatalLog("up_failed", err)
	}
}

func printUsage() {
	fmt.Println(`DuckDuck Personal AI Agent Platform (AGPL-3.0-only)

Usage:
  duckduck up [flags]               Start all 6 isolated F-828 roles locally (dev supervisor)
  duckduck --role <role> [flags]    Start a single isolated process role:
                                    keys | guard | egress | sandboxd | engine | core
  duckduck keygen --keydir <dir>    Generate per-role Ed25519 identity keys (0600) + public_keys.json
  duckduck admin-reset --data-dir <dir> --email <admin-email>
                                    Host-only 1-time 24h installation-admin reset (F-824 #9 / OD-135)
  duckduck version                  Print version information`)
}

// checkSafeStartupConfig fails closed if any forbidden safety-disable env flag is set (F-824 MUST 6 / TC-824-5).
func checkSafeStartupConfig() error {
	for _, envKey := range []string{
		"DUCKDUCK_DISABLE_GUARD",
		"DUCKDUCK_DISABLE_AUDIT",
		"DUCKDUCK_DISABLE_SANDBOX_CHECK",
		"DUCKDUCK_DISABLE_RECALL",
	} {
		v := strings.ToLower(strings.TrimSpace(os.Getenv(envKey)))
		if v == "1" || v == "true" || v == "yes" {
			return fmt.Errorf("startup refused: forbidden safety-disable flag %s is set (F-824)", envKey)
		}
	}
	return nil
}

func envBool(envKey string) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(envKey)))
	return v == "1" || v == "true" || v == "yes"
}

// runAdminReset executes the F-824 #9 / OD-135 host-only 1-time 24h installation-admin reset
// strictly on the host filesystem (NEVER exposed over network).
func runAdminReset(args []string) error {
	fs := flag.NewFlagSet("admin-reset", flag.ContinueOnError)
	dataDir := fs.String("data-dir", ".duckduck-data", "persistent DuckDuck data directory")
	email := fs.String("email", "", "installation admin email address to reset")
	auditRegistry := fs.String("audit-registry", defaultAuditRegistry(), "path to spec/registries/audit_events.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	targetEmail := strings.TrimSpace(*email)
	if targetEmail == "" {
		return errors.New("admin-reset: --email is required")
	}
	absData, err := filepath.Abs(*dataDir)
	if err != nil {
		return err
	}

	var keysSrv *keys.Server
	var kc *keyscore.Client
	var coreID *serviceauth.Identity
	keyDir := filepath.Join(absData, "identities")
	if kb, err := loadAllKeys(keyDir); err == nil && kb != nil {
		keysID := kb.IdentityFor(serviceauth.RoleKeys)
		if ks, kErr := keys.NewServer(keys.Config{
			Identity: keysID,
			DataDir:  filepath.Join(absData, "keys"),
		}); kErr == nil {
			keysSrv = ks
			defer func() { _ = keysSrv.Close() }()
			coreID = kb.IdentityFor(serviceauth.RoleCore)
			keysRT := &handlerRoundTripper{handler: keysSrv.Handler()}
			kc = keyscore.New(serviceauth.NewInProcessClient(coreID, serviceauth.RoleKeys, "http://keys.local", keysRT, 10*time.Second))
		}
	}

	coreSrv, err := core.NewServer(core.Config{
		Identity:          coreID,
		KeysClient:        kc,
		DataDir:           filepath.Join(absData, "core"),
		AuditRegistryPath: *auditRegistry,
		RequireSetupCode:  false,
	})
	if err != nil {
		return fmt.Errorf("admin-reset: open core state: %w", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = coreSrv.Close(shutCtx)
	}()

	tok, exp, err := coreSrv.HostOnlyAdminReset(context.Background(), targetEmail)
	if err != nil {
		return fmt.Errorf("admin-reset: %w", err)
	}
	fmt.Printf("One-time 24h admin reset issued for %s (expires %s)\n", targetEmail, exp.UTC().Format(time.RFC3339))
	fmt.Printf("reset_token=%s\n", tok)
	fmt.Printf("reset_url=/?reset=%s\n", tok)
	return nil
}

func hasRoleFlag(args []string) bool {
	for _, a := range args {
		if a == "--role" || a == "-role" || strings.HasPrefix(a, "--role=") || strings.HasPrefix(a, "-role=") {
			return true
		}
	}
	return false
}

// --- Per-role Ed25519 F-828 key persistence ---

type publicKeyBundleFile struct {
	Version int               `json:"version"`
	Keys    map[string]string `json:"keys"` // role -> base64url raw Ed25519 public key
}

func generateKeyDir(keyDir string, force bool) (*serviceauth.KeyBundle, error) {
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("create keydir: %w", err)
	}
	pubPath := filepath.Join(keyDir, "public_keys.json")
	if !force {
		if _, err := os.Stat(pubPath); err == nil {
			return loadAllKeys(keyDir)
		}
	}
	kb, err := serviceauth.GenerateDevKeyBundle()
	if err != nil {
		return nil, err
	}
	pubFile := publicKeyBundleFile{
		Version: 1,
		Keys:    make(map[string]string, len(allRoles)),
	}
	for _, role := range allRoles {
		privEnc := base64.RawURLEncoding.EncodeToString(kb.Private[role])
		privPath := filepath.Join(keyDir, string(role)+".key")
		if err := os.WriteFile(privPath, []byte(privEnc+"\n"), 0o600); err != nil {
			return nil, fmt.Errorf("write %s key: %w", role, err)
		}
		pubFile.Keys[string(role)] = base64.RawURLEncoding.EncodeToString(kb.Public[role])
	}
	rawPub, err := json.MarshalIndent(pubFile, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(pubPath, append(rawPub, '\n'), 0o644); err != nil {
		return nil, fmt.Errorf("write public_keys.json: %w", err)
	}
	return kb, nil
}

func loadAllKeys(keyDir string) (*serviceauth.KeyBundle, error) {
	pubMap, err := loadPublicKeys(keyDir)
	if err != nil {
		return nil, err
	}
	kb := &serviceauth.KeyBundle{
		Private: make(map[serviceauth.Role]ed25519.PrivateKey, len(allRoles)),
		Public:  pubMap,
	}
	for _, role := range allRoles {
		priv, err := loadPrivateKey(keyDir, role)
		if err != nil {
			return nil, err
		}
		kb.Private[role] = priv
	}
	return kb, nil
}

func loadRoleIdentity(keyDir string, role serviceauth.Role) (*serviceauth.Identity, error) {
	pubMap, err := loadPublicKeys(keyDir)
	if err != nil {
		return nil, err
	}
	priv, err := loadPrivateKey(keyDir, role)
	if err != nil {
		return nil, err
	}
	return &serviceauth.Identity{
		Self:     role,
		PrivKey:  priv,
		PeerKeys: pubMap,
	}, nil
}

func loadPublicKeys(keyDir string) (map[serviceauth.Role]ed25519.PublicKey, error) {
	raw, err := os.ReadFile(filepath.Join(keyDir, "public_keys.json"))
	if err != nil {
		return nil, fmt.Errorf("read public_keys.json: %w", err)
	}
	var pf publicKeyBundleFile
	if err := json.Unmarshal(raw, &pf); err != nil {
		return nil, fmt.Errorf("parse public_keys.json: %w", err)
	}
	out := make(map[serviceauth.Role]ed25519.PublicKey, len(pf.Keys))
	for r, b64 := range pf.Keys {
		dec, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(b64))
		if err != nil || len(dec) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid public key for role %q", r)
		}
		out[serviceauth.Role(r)] = ed25519.PublicKey(dec)
	}
	return out, nil
}

func loadPrivateKey(keyDir string, role serviceauth.Role) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(filepath.Join(keyDir, string(role)+".key"))
	if err != nil {
		return nil, fmt.Errorf("read %s private key: %w", role, err)
	}
	dec, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(dec) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid ed25519 private key for role %q", role)
	}
	return ed25519.PrivateKey(dec), nil
}

func runKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	keyDir := fs.String("keydir", ".duckduck-data/identities", "directory to write per-role Ed25519 keys")
	force := fs.Bool("force", false, "overwrite existing identity keys")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if _, err := generateKeyDir(*keyDir, *force); err != nil {
		return err
	}
	fmt.Printf("generated 6-role F-828 Ed25519 identities in %s\n", *keyDir)
	return nil
}

// --- Single Isolated Role Process Mode (ADR-001) ---

func runSingleRole(args []string) error {
	fs := flag.NewFlagSet("role", flag.ContinueOnError)
	roleName := fs.String("role", "", "isolated process role (keys|guard|egress|sandboxd|engine|core)")
	keyDir := fs.String("keydir", "/run/duckduck/identities", "directory with <role>.key and public_keys.json")
	socketPath := fs.String("socket", "", "UDS socket path for this role (defaults to /run/duckduck/<role>.sock)")
	dataDir := fs.String("data-dir", ".duckduck-data", "persistent data directory")
	pgDataDir := fs.String("pg-data-dir", "", "PostgreSQL data directory (asserted separate from keys/ledger)")
	pgDSN := fs.String("pg-dsn", "", "PostgreSQL 17+ DSN for Main DB (env: DUCKDUCK_PG_DSN)")
	pgCredFile := fs.String("pg-cred-file", "", "path to 0600 file containing PostgreSQL Main DB DSN")
	guardPGDSN := fs.String("guard-pg-dsn", "", "PostgreSQL 17+ DSN for isolated Guard DB (env: DUCKDUCK_GUARD_PG_DSN)")
	guardPGCredFile := fs.String("guard-pg-cred-file", "", "path to 0600 file containing Guard DB DSN")
	listenAddr := fs.String("listen", "127.0.0.1:8080", "public HTTP listen address (core role only)")
	staticDir := fs.String("static-dir", defaultStaticDir(), "SPA static asset directory (core role only)")
	auditRegistry := fs.String("audit-registry", defaultAuditRegistry(), "path to spec/registries/audit_events.json (core role only)")
	devAllowRunc := fs.Bool("sandbox-dev-runc", false, "opt-in hardened Docker runc driver for local dev (OD-166)")
	dockerBin := fs.String("docker-bin", "", "optional custom docker binary path")
	secureCookies := fs.Bool("secure-cookies", false, "set Secure flag on session cookies (enable behind TLS)")

	keysSock := fs.String("keys-socket", "/run/duckduck/keys.sock", "peer keys UDS socket")
	guardSock := fs.String("guard-socket", "/run/duckduck/guard.sock", "peer guard UDS socket")
	egressSock := fs.String("egress-socket", "/run/duckduck/egress.sock", "peer egress UDS socket")
	sandboxdSock := fs.String("sandboxd-socket", "/run/duckduck/sandboxd.sock", "peer sandboxd UDS socket")
	engineSock := fs.String("engine-socket", "/run/duckduck/engine.sock", "peer engine UDS socket")
	coreSock := fs.String("core-socket", "/run/duckduck/core.sock", "peer core internal UDS socket")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := checkSafeStartupConfig(); err != nil {
		return err
	}

	role := serviceauth.Role(strings.ToLower(strings.TrimSpace(*roleName)))
	if *socketPath == "" {
		*socketPath = filepath.Join("/run/duckduck", string(role)+".sock")
	}

	id, err := loadRoleIdentity(*keyDir, role)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	roleLog := obs.NewLogger(os.Stderr, string(role), string(role))

	switch role {
	case serviceauth.RoleKeys:
		var releaseAuditor keys.SecretReleaseAuditFunc
		if strings.TrimSpace(*coreSock) != "" {
			releaseAuditor = makeSecretReleaseAuditor(serviceauth.NewUDSClient(id, serviceauth.RoleCore, *coreSock, 10*time.Second))
		}
		srv, err := keys.NewServer(keys.Config{
			Identity:        id,
			DataDir:         filepath.Join(*dataDir, "keys"),
			PGDataDir:       *pgDataDir,
			OnSecretRelease: releaseAuditor,
			Logger:          roleLog,
		})
		if err != nil {
			return err
		}
		if err := srv.StartUDS(*socketPath); err != nil {
			_ = srv.Close()
			return err
		}
		roleLog.Info("role listening", "event", "role_started", "transport", "uds", "status", "ready")
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(shutCtx)

	case serviceauth.RoleGuard:
		guardDB, err := openOptionalPG(ctx, *guardPGDSN, *guardPGCredFile, "DUCKDUCK_GUARD_PG_DSN")
		if err != nil {
			return fmt.Errorf("guard pg: %w", err)
		}
		if guardDB != nil {
			defer guardDB.Close()
		}
		kc := keysguard.New(serviceauth.NewUDSClient(id, serviceauth.RoleKeys, *keysSock, 10*time.Second))
		srv, err := guard.NewServer(guard.Config{
			Identity:   id,
			KeysClient: kc,
			CoreClient: serviceauth.NewUDSClient(id, serviceauth.RoleCore, *coreSock, 10*time.Second),
			DB:         guardDB,
			DataDir:    filepath.Join(*dataDir, "guard"),
			Logger:     roleLog,
		})
		if err != nil {
			return err
		}
		roleLog.Info("role listening", "event", "role_started", "transport", "uds", "status", "ready")
		return srv.ListenAndServeUDS(ctx, *socketPath)

	case serviceauth.RoleEgress:
		kc := keysegress.New(serviceauth.NewUDSClient(id, serviceauth.RoleKeys, *keysSock, 10*time.Second))
		srv, err := egress.NewServer(egress.Config{
			Identity:   id,
			KeysClient: kc,
			GuardUDS:   serviceauth.NewUDSClient(id, serviceauth.RoleGuard, *guardSock, 15*time.Second),
			CoreUDS:    serviceauth.NewUDSClient(id, serviceauth.RoleCore, *coreSock, 10*time.Second),
			Logger:     roleLog,
		})
		if err != nil {
			return err
		}
		roleLog.Info("role listening", "event", "role_started", "transport", "uds", "status", "ready")
		return srv.ListenAndServeUDS(ctx, *socketPath)

	case serviceauth.RoleSandboxd:
		kc := keyssandbox.New(serviceauth.NewUDSClient(id, serviceauth.RoleKeys, *keysSock, 10*time.Second))
		egUDS := serviceauth.NewUDSClient(id, serviceauth.RoleEgress, *egressSock, 30*time.Second)
		srv, err := sandboxd.NewServer(sandboxd.Config{
			Identity:      id,
			KeysClient:    kc,
			EgressUDS:     egUDS,
			GuardUDS:      serviceauth.NewUDSClient(id, serviceauth.RoleGuard, *guardSock, 15*time.Second),
			CoreUDS:       serviceauth.NewUDSClient(id, serviceauth.RoleCore, *coreSock, 10*time.Second),
			DataDir:       filepath.Join(*dataDir, "sandboxd"),
			ProfileImages: envProfileImages(),
			DevAllowRunc:  effectiveDevAllowRunc(*devAllowRunc),
			DockerBin:     *dockerBin,
			Logger:        roleLog,
		})
		if err != nil {
			return err
		}
		srv.StartBackgroundLoops(ctx)
		roleLog.Info("role listening", "event", "role_started", "transport", "uds", "mode", string(srv.Driver().Mode()), "status", "ready")
		return srv.ListenAndServeUDS(ctx, *socketPath)

	case serviceauth.RoleEngine:
		engineDB, err := openOptionalPG(ctx, *pgDSN, *pgCredFile, "DUCKDUCK_PG_DSN")
		if err != nil {
			return fmt.Errorf("engine pg: %w", err)
		}
		if engineDB != nil {
			defer engineDB.Close()
		}
		srv, err := engine.NewServer(engine.Config{
			Identity:       id,
			KeysClient:     keysengine.New(serviceauth.NewUDSClient(id, serviceauth.RoleKeys, *keysSock, 10*time.Second)),
			GuardClient:    serviceauth.NewUDSClient(id, serviceauth.RoleGuard, *guardSock, 15*time.Second),
			EgressClient:   serviceauth.NewUDSClient(id, serviceauth.RoleEgress, *egressSock, 120*time.Second),
			SandboxdClient: serviceauth.NewUDSClient(id, serviceauth.RoleSandboxd, *sandboxdSock, 60*time.Second),
			CoreClient:     serviceauth.NewUDSClient(id, serviceauth.RoleCore, *coreSock, 15*time.Second),
			DB:             engineDB,
			DataDir:        filepath.Join(*dataDir, "engine"),
			Logger:         roleLog,
		})
		if err != nil {
			return err
		}
		defer srv.Close()
		roleLog.Info("role listening", "event", "role_started", "transport", "uds", "status", "ready")
		return srv.ListenAndServeUDS(ctx, *socketPath)

	case serviceauth.RoleCore:
		coreDB, err := openOptionalPG(ctx, *pgDSN, *pgCredFile, "DUCKDUCK_PG_DSN")
		if err != nil {
			return fmt.Errorf("core pg: %w", err)
		}
		if coreDB != nil {
			defer coreDB.Close()
		}
		srv, err := core.NewServer(core.Config{
			Identity:              id,
			KeysClient:            keyscore.New(serviceauth.NewUDSClient(id, serviceauth.RoleKeys, *keysSock, 10*time.Second)),
			GuardClient:           serviceauth.NewUDSClient(id, serviceauth.RoleGuard, *guardSock, 15*time.Second),
			EgressClient:          serviceauth.NewUDSClient(id, serviceauth.RoleEgress, *egressSock, 30*time.Second),
			SandboxdClient:        serviceauth.NewUDSClient(id, serviceauth.RoleSandboxd, *sandboxdSock, 60*time.Second),
			EngineClient:          serviceauth.NewUDSClient(id, serviceauth.RoleEngine, *engineSock, 120*time.Second),
			DB:                    coreDB,
			DataDir:               filepath.Join(*dataDir, "core"),
			PGDataDir:             *pgDataDir,
			StaticDir:             *staticDir,
			AuditRegistryPath:     *auditRegistry,
			SecureCookies:         *secureCookies,
			RequireSetupCode:      true,
			MailChannelConfigured: envBool("DUCKDUCK_MAIL_CHANNEL_CONFIGURED"),
			Logger:                roleLog,
		})
		if err != nil {
			return err
		}
		errCh := make(chan error, 2)
		go func() {
			roleLog.Info("core internal UDS listening", "event", "role_started", "transport", "uds", "status", "ready")
			errCh <- srv.ServeInternalUDS(*socketPath)
		}()
		go func() {
			roleLog.Info("core public HTTP listening", "event", "role_started", "transport", "http", "status", "ready")
			errCh <- srv.ListenAndServe(*listenAddr)
		}()
		select {
		case <-ctx.Done():
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			return srv.Close(shutCtx)
		case err := <-errCh:
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Close(shutCtx)
			return err
		}

	default:
		return fmt.Errorf("unknown --role %q (expected keys|guard|egress|sandboxd|engine|core)", *roleName)
	}
}

// --- Local Dev All-6-Roles Supervisor Mode (`duckduck up`) ---

func runUp(args []string) error {
	fs := flag.NewFlagSet("up", flag.ContinueOnError)
	listenAddr := fs.String("listen", "127.0.0.1:8080", "public HTTP listen address")
	dataDir := fs.String("data-dir", ".duckduck-data", "persistent local data directory")
	staticDir := fs.String("static-dir", defaultStaticDir(), "SPA static directory (web/dist)")
	auditRegistry := fs.String("audit-registry", defaultAuditRegistry(), "path to spec/registries/audit_events.json")
	transport := fs.String("transport", "uds", "inter-role transport: uds (6 0600 sockets) or inproc (F-828 signed HTTP in-process)")
	socketDir := fs.String("socket-dir", "", "directory for UDS sockets (defaults to <data-dir>/sockets)")
	devAllowRunc := fs.Bool("sandbox-dev-runc", false, "opt-in hardened Docker runc driver for local dev (OD-166)")
	dockerBin := fs.String("docker-bin", "", "optional custom docker binary path")
	pgDSN := fs.String("pg-dsn", "", "PostgreSQL 17+ DSN for Main DB core role (env: DUCKDUCK_PG_DSN)")
	pgCredFile := fs.String("pg-cred-file", "", "path to 0600 file containing Main DB DSN")
	enginePGDSN := fs.String("engine-pg-dsn", "", "optional separate PostgreSQL DSN for engine role (env: DUCKDUCK_ENGINE_PG_DSN)")
	guardPGDSN := fs.String("guard-pg-dsn", "", "PostgreSQL 17+ DSN for isolated Guard DB (env: DUCKDUCK_GUARD_PG_DSN)")
	guardPGCredFile := fs.String("guard-pg-cred-file", "", "path to 0600 file containing Guard DB DSN")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := checkSafeStartupConfig(); err != nil {
		return err
	}

	absData, err := filepath.Abs(*dataDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(absData, 0o700); err != nil {
		return err
	}

	keyDir := filepath.Join(absData, "identities")
	kb, err := generateKeyDir(keyDir, false)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	coreDB, err := openOptionalPG(ctx, *pgDSN, *pgCredFile, "DUCKDUCK_PG_DSN")
	if err != nil {
		return fmt.Errorf("init core pg: %w", err)
	}
	if coreDB != nil {
		defer coreDB.Close()
	}
	engineDB, err := openOptionalPG(ctx, *enginePGDSN, "", "DUCKDUCK_ENGINE_PG_DSN")
	if err != nil {
		return fmt.Errorf("init engine pg: %w", err)
	}
	if engineDB != nil {
		defer engineDB.Close()
	} else {
		engineDB = coreDB
	}
	guardDB, err := openOptionalPG(ctx, *guardPGDSN, *guardPGCredFile, "DUCKDUCK_GUARD_PG_DSN")
	if err != nil {
		return fmt.Errorf("init guard pg: %w", err)
	}
	if guardDB != nil {
		defer guardDB.Close()
	}

	pgHandles := upPGHandles{coreDB: coreDB, engineDB: engineDB, guardDB: guardDB}
	allowRunc := effectiveDevAllowRunc(*devAllowRunc)
	mode := strings.ToLower(strings.TrimSpace(*transport))
	switch mode {
	case "uds":
		sockDir := *socketDir
		if sockDir == "" {
			sockDir = filepath.Join(absData, "sockets")
		}
		return runUpUDS(ctx, kb, absData, sockDir, *listenAddr, *staticDir, *auditRegistry, allowRunc, *dockerBin, pgHandles)
	case "inproc":
		return runUpInProc(ctx, kb, absData, *listenAddr, *staticDir, *auditRegistry, allowRunc, *dockerBin, pgHandles)
	default:
		return fmt.Errorf("invalid --transport %q (expected uds or inproc)", *transport)
	}
}

type upPGHandles struct {
	coreDB   *dal.DB
	engineDB *dal.DB
	guardDB  *dal.DB
}

func openOptionalPG(ctx context.Context, dsnFlag, credFileFlag, envName string) (*dal.DB, error) {
	dsn := strings.TrimSpace(dsnFlag)
	if dsn == "" && strings.TrimSpace(credFileFlag) != "" {
		if err := dal.CheckCredFilePermissions(credFileFlag); err != nil {
			return nil, err
		}
		raw, err := os.ReadFile(credFileFlag)
		if err != nil {
			return nil, err
		}
		dsn = strings.TrimSpace(string(raw))
	}
	if dsn == "" && envName != "" {
		dsn = strings.TrimSpace(os.Getenv(envName))
	}
	if dsn == "" {
		return nil, nil
	}
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	return dal.New(pool), nil
}

func runUpUDS(
	ctx context.Context,
	kb *serviceauth.KeyBundle,
	dataDir, sockDir, listenAddr, staticDir, auditRegistry string,
	devAllowRunc bool,
	dockerBin string,
	pg upPGHandles,
) error {
	if err := os.MkdirAll(sockDir, 0o700); err != nil {
		return err
	}

	sockKeys := filepath.Join(sockDir, "keys.sock")
	sockGuard := filepath.Join(sockDir, "guard.sock")
	sockEgress := filepath.Join(sockDir, "egress.sock")
	sockSandboxd := filepath.Join(sockDir, "sandboxd.sock")
	sockEngine := filepath.Join(sockDir, "engine.sock")
	sockCore := filepath.Join(sockDir, "core.sock")

	upLog := obs.NewLogger(os.Stderr, "supervisor", "duckduck")

	// 1. Start isolated keys role first (with F-812 synchronous secret_released auditor -> core UDS).
	keysID := kb.IdentityFor(serviceauth.RoleKeys)
	keysSrv, err := keys.NewServer(keys.Config{
		Identity:        keysID,
		DataDir:         filepath.Join(dataDir, "keys"),
		OnSecretRelease: makeSecretReleaseAuditor(serviceauth.NewUDSClient(keysID, serviceauth.RoleCore, sockCore, 10*time.Second)),
		Logger:          obs.NewLogger(os.Stderr, "keys", "keys"),
	})
	if err != nil {
		return fmt.Errorf("init keys: %w", err)
	}
	if err := keysSrv.StartUDS(sockKeys); err != nil {
		_ = keysSrv.Close()
		return fmt.Errorf("start keys UDS: %w", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = keysSrv.Shutdown(shutCtx)
	}()

	// 2. Initialize guard, egress, sandboxd, engine, core with strictly role-scoped UDS clients.
	guardID := kb.IdentityFor(serviceauth.RoleGuard)
	guardSrv, err := guard.NewServer(guard.Config{
		Identity:   guardID,
		KeysClient: keysguard.New(serviceauth.NewUDSClient(guardID, serviceauth.RoleKeys, sockKeys, 10*time.Second)),
		CoreClient: serviceauth.NewUDSClient(guardID, serviceauth.RoleCore, sockCore, 10*time.Second),
		DB:         pg.guardDB,
		DataDir:    filepath.Join(dataDir, "guard"),
		Logger:     obs.NewLogger(os.Stderr, "guard", "guard"),
	})
	if err != nil {
		return fmt.Errorf("init guard: %w", err)
	}

	egressID := kb.IdentityFor(serviceauth.RoleEgress)
	egressSrv, err := egress.NewServer(egress.Config{
		Identity:   egressID,
		KeysClient: keysegress.New(serviceauth.NewUDSClient(egressID, serviceauth.RoleKeys, sockKeys, 10*time.Second)),
		GuardUDS:   serviceauth.NewUDSClient(egressID, serviceauth.RoleGuard, sockGuard, 15*time.Second),
		CoreUDS:    serviceauth.NewUDSClient(egressID, serviceauth.RoleCore, sockCore, 10*time.Second),
		Logger:     obs.NewLogger(os.Stderr, "egress", "egress"),
	})
	if err != nil {
		return fmt.Errorf("init egress: %w", err)
	}

	sandboxID := kb.IdentityFor(serviceauth.RoleSandboxd)
	sandboxSrv, err := sandboxd.NewServer(sandboxd.Config{
		Identity:      sandboxID,
		KeysClient:    keyssandbox.New(serviceauth.NewUDSClient(sandboxID, serviceauth.RoleKeys, sockKeys, 10*time.Second)),
		EgressUDS:     serviceauth.NewUDSClient(sandboxID, serviceauth.RoleEgress, sockEgress, 30*time.Second),
		GuardUDS:      serviceauth.NewUDSClient(sandboxID, serviceauth.RoleGuard, sockGuard, 15*time.Second),
		CoreUDS:       serviceauth.NewUDSClient(sandboxID, serviceauth.RoleCore, sockCore, 10*time.Second),
		DataDir:       filepath.Join(dataDir, "sandboxd"),
		ProfileImages: envProfileImages(),
		DevAllowRunc:  devAllowRunc,
		DockerBin:     dockerBin,
		Logger:        obs.NewLogger(os.Stderr, "sandboxd", "sandboxd"),
	})
	if err != nil {
		return fmt.Errorf("init sandboxd: %w", err)
	}

	// Remove stale peer sockets before launching listeners so readiness checks verify fresh binds.
	for _, stale := range []string{sockGuard, sockEgress, sockSandboxd, sockEngine, sockCore} {
		_ = os.Remove(stale)
	}

	subCtx, cancelAll := context.WithCancel(ctx)
	defer cancelAll()

	var wg sync.WaitGroup
	errCh := make(chan error, 6)
	launch := func(name string, fn func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := fn(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("%s: %w", name, err)
			}
		}()
	}

	// Start guard, egress, and sandboxd UDS listeners BEFORE initializing core
	// so marketplace.seedOfficialCatalog passes GP-9 verification cleanly on startup!
	launch("guard", func() error { return guardSrv.ListenAndServeUDS(subCtx, sockGuard) })
	launch("egress", func() error { return egressSrv.ListenAndServeUDS(subCtx, sockEgress) })
	launch("sandboxd", func() error { return sandboxSrv.ListenAndServeUDS(subCtx, sockSandboxd) })

	if err := waitForUDSSockets(subCtx, errCh, []string{sockGuard, sockEgress, sockSandboxd}, 2*time.Second); err != nil {
		cancelAll()
		wg.Wait()
		return fmt.Errorf("wait for peer UDS listeners: %w", err)
	}

	coreID := kb.IdentityFor(serviceauth.RoleCore)
	coreSrv, err := core.NewServer(core.Config{
		Identity:              coreID,
		KeysClient:            keyscore.New(serviceauth.NewUDSClient(coreID, serviceauth.RoleKeys, sockKeys, 10*time.Second)),
		GuardClient:           serviceauth.NewUDSClient(coreID, serviceauth.RoleGuard, sockGuard, 15*time.Second),
		EgressClient:          serviceauth.NewUDSClient(coreID, serviceauth.RoleEgress, sockEgress, 30*time.Second),
		SandboxdClient:        serviceauth.NewUDSClient(coreID, serviceauth.RoleSandboxd, sockSandboxd, 60*time.Second),
		EngineClient:          serviceauth.NewUDSClient(coreID, serviceauth.RoleEngine, sockEngine, 120*time.Second),
		DB:                    pg.coreDB,
		DataDir:               filepath.Join(dataDir, "core"),
		StaticDir:             staticDir,
		AuditRegistryPath:     auditRegistry,
		RequireSetupCode:      true,
		MailChannelConfigured: envBool("DUCKDUCK_MAIL_CHANNEL_CONFIGURED"),
		Logger:                obs.NewLogger(os.Stderr, "core", "core"),
	})
	if err != nil {
		cancelAll()
		wg.Wait()
		return fmt.Errorf("init core: %w", err)
	}

	// Start core internal UDS BEFORE initializing engine so F-307 startup recovery can verify
	// plugin revocations and push expired/stopped/resumed Run updates back to core immediately!
	launch("core-uds", func() error { return coreSrv.ServeInternalUDS(sockCore) })
	if err := waitForUDSSockets(subCtx, errCh, []string{sockCore}, 2*time.Second); err != nil {
		cancelAll()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = coreSrv.Close(shutCtx)
		wg.Wait()
		return fmt.Errorf("wait for core UDS listener: %w", err)
	}

	engineID := kb.IdentityFor(serviceauth.RoleEngine)
	engineSrv, err := engine.NewServer(engine.Config{
		Identity:       engineID,
		KeysClient:     keysengine.New(serviceauth.NewUDSClient(engineID, serviceauth.RoleKeys, sockKeys, 10*time.Second)),
		GuardClient:    serviceauth.NewUDSClient(engineID, serviceauth.RoleGuard, sockGuard, 15*time.Second),
		EgressClient:   serviceauth.NewUDSClient(engineID, serviceauth.RoleEgress, sockEgress, 120*time.Second),
		SandboxdClient: serviceauth.NewUDSClient(engineID, serviceauth.RoleSandboxd, sockSandboxd, 60*time.Second),
		CoreClient:     serviceauth.NewUDSClient(engineID, serviceauth.RoleCore, sockCore, 15*time.Second),
		DB:             pg.engineDB,
		DataDir:        filepath.Join(dataDir, "engine"),
		Logger:         obs.NewLogger(os.Stderr, "engine", "engine"),
	})
	if err != nil {
		cancelAll()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = coreSrv.Close(shutCtx)
		wg.Wait()
		return fmt.Errorf("init engine: %w", err)
	}
	defer engineSrv.Close()

	launch("engine", func() error { return engineSrv.ListenAndServeUDS(subCtx, sockEngine) })
	if err := waitForUDSSockets(subCtx, errCh, []string{sockEngine}, 2*time.Second); err != nil {
		cancelAll()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = coreSrv.Close(shutCtx)
		wg.Wait()
		return fmt.Errorf("wait for engine UDS listener: %w", err)
	}

	launch("core-http", func() error { return coreSrv.ListenAndServe(listenAddr) })
	sandboxSrv.StartBackgroundLoops(subCtx)

	upLog.Info("DuckDuck ready",
		"event", "supervisor_ready",
		"transport", "uds",
		"mode", string(sandboxSrv.Driver().Mode()),
		"status", "ready",
	)

	var runErr error
	select {
	case <-ctx.Done():
		upLog.Info("shutting down DuckDuck cleanly", "event", "supervisor_shutdown", "status", "stopping")
	case err := <-errCh:
		runErr = err
		upLog.Error("role server exited with error", "event", "supervisor_role_error", "err_code", obs.SafeError(err))
	}

	cancelAll()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	_ = coreSrv.Close(shutCtx)
	wg.Wait()
	return runErr
}

func runUpInProc(
	ctx context.Context,
	kb *serviceauth.KeyBundle,
	dataDir, listenAddr, staticDir, auditRegistry string,
	devAllowRunc bool,
	dockerBin string,
	pg upPGHandles,
) error {
	upLog := obs.NewLogger(os.Stderr, "supervisor", "duckduck")
	coreRT := &handlerRoundTripper{}

	keysID := kb.IdentityFor(serviceauth.RoleKeys)
	keysSrv, err := keys.NewServer(keys.Config{
		Identity:        keysID,
		DataDir:         filepath.Join(dataDir, "keys"),
		OnSecretRelease: makeSecretReleaseAuditor(serviceauth.NewInProcessClient(keysID, serviceauth.RoleCore, "http://core.local", coreRT, 10*time.Second)),
		Logger:          obs.NewLogger(os.Stderr, "keys", "keys"),
	})
	if err != nil {
		return fmt.Errorf("init keys: %w", err)
	}
	defer func() { _ = keysSrv.Close() }()

	keysRT := &handlerRoundTripper{handler: keysSrv.Handler()}

	guardID := kb.IdentityFor(serviceauth.RoleGuard)
	guardSrv, err := guard.NewServer(guard.Config{
		Identity:   guardID,
		KeysClient: keysguard.New(serviceauth.NewInProcessClient(guardID, serviceauth.RoleKeys, "http://keys.local", keysRT, 10*time.Second)),
		CoreClient: serviceauth.NewInProcessClient(guardID, serviceauth.RoleCore, "http://core.local", coreRT, 10*time.Second),
		DB:         pg.guardDB,
		DataDir:    filepath.Join(dataDir, "guard"),
		Logger:     obs.NewLogger(os.Stderr, "guard", "guard"),
	})
	if err != nil {
		return fmt.Errorf("init guard: %w", err)
	}
	guardRT := &handlerRoundTripper{handler: guardSrv.Handler()}

	egressID := kb.IdentityFor(serviceauth.RoleEgress)
	egressSrv, err := egress.NewServer(egress.Config{
		Identity:   egressID,
		KeysClient: keysegress.New(serviceauth.NewInProcessClient(egressID, serviceauth.RoleKeys, "http://keys.local", keysRT, 10*time.Second)),
		GuardUDS:   serviceauth.NewInProcessClient(egressID, serviceauth.RoleGuard, "http://guard.local", guardRT, 15*time.Second),
		CoreUDS:    serviceauth.NewInProcessClient(egressID, serviceauth.RoleCore, "http://core.local", coreRT, 10*time.Second),
		Logger:     obs.NewLogger(os.Stderr, "egress", "egress"),
	})
	if err != nil {
		return fmt.Errorf("init egress: %w", err)
	}
	egressRT := &handlerRoundTripper{handler: egressSrv.Handler()}

	sandboxID := kb.IdentityFor(serviceauth.RoleSandboxd)
	sandboxSrv, err := sandboxd.NewServer(sandboxd.Config{
		Identity:      sandboxID,
		KeysClient:    keyssandbox.New(serviceauth.NewInProcessClient(sandboxID, serviceauth.RoleKeys, "http://keys.local", keysRT, 10*time.Second)),
		EgressUDS:     serviceauth.NewInProcessClient(sandboxID, serviceauth.RoleEgress, "http://egress.local", egressRT, 30*time.Second),
		GuardUDS:      serviceauth.NewInProcessClient(sandboxID, serviceauth.RoleGuard, "http://guard.local", guardRT, 15*time.Second),
		CoreUDS:       serviceauth.NewInProcessClient(sandboxID, serviceauth.RoleCore, "http://core.local", coreRT, 10*time.Second),
		DataDir:       filepath.Join(dataDir, "sandboxd"),
		ProfileImages: envProfileImages(),
		DevAllowRunc:  devAllowRunc,
		DockerBin:     dockerBin,
		Logger:        obs.NewLogger(os.Stderr, "sandboxd", "sandboxd"),
	})
	if err != nil {
		return fmt.Errorf("init sandboxd: %w", err)
	}
	sandboxRT := &handlerRoundTripper{handler: sandboxSrv.Handler()}

	engineID := kb.IdentityFor(serviceauth.RoleEngine)
	engineSrv, err := engine.NewServer(engine.Config{
		Identity:       engineID,
		KeysClient:     keysengine.New(serviceauth.NewInProcessClient(engineID, serviceauth.RoleKeys, "http://keys.local", keysRT, 10*time.Second)),
		GuardClient:    serviceauth.NewInProcessClient(engineID, serviceauth.RoleGuard, "http://guard.local", guardRT, 15*time.Second),
		EgressClient:   serviceauth.NewInProcessClient(engineID, serviceauth.RoleEgress, "http://egress.local", egressRT, 120*time.Second),
		SandboxdClient: serviceauth.NewInProcessClient(engineID, serviceauth.RoleSandboxd, "http://sandboxd.local", sandboxRT, 60*time.Second),
		CoreClient:     serviceauth.NewInProcessClient(engineID, serviceauth.RoleCore, "http://core.local", coreRT, 15*time.Second),
		DB:             pg.engineDB,
		DataDir:        filepath.Join(dataDir, "engine"),
		Logger:         obs.NewLogger(os.Stderr, "engine", "engine"),
	})
	if err != nil {
		return fmt.Errorf("init engine: %w", err)
	}
	defer engineSrv.Close()
	engineRT := &handlerRoundTripper{handler: engineSrv.Handler()}

	coreID := kb.IdentityFor(serviceauth.RoleCore)
	coreSrv, err := core.NewServer(core.Config{
		Identity:              coreID,
		KeysClient:            keyscore.New(serviceauth.NewInProcessClient(coreID, serviceauth.RoleKeys, "http://keys.local", keysRT, 10*time.Second)),
		GuardClient:           serviceauth.NewInProcessClient(coreID, serviceauth.RoleGuard, "http://guard.local", guardRT, 15*time.Second),
		EgressClient:          serviceauth.NewInProcessClient(coreID, serviceauth.RoleEgress, "http://egress.local", egressRT, 30*time.Second),
		SandboxdClient:        serviceauth.NewInProcessClient(coreID, serviceauth.RoleSandboxd, "http://sandboxd.local", sandboxRT, 60*time.Second),
		EngineClient:          serviceauth.NewInProcessClient(coreID, serviceauth.RoleEngine, "http://engine.local", engineRT, 120*time.Second),
		DB:                    pg.coreDB,
		DataDir:               filepath.Join(dataDir, "core"),
		StaticDir:             staticDir,
		AuditRegistryPath:     auditRegistry,
		RequireSetupCode:      true,
		MailChannelConfigured: envBool("DUCKDUCK_MAIL_CHANNEL_CONFIGURED"),
		Logger:                obs.NewLogger(os.Stderr, "core", "core"),
	})
	if err != nil {
		return fmt.Errorf("init core: %w", err)
	}
	coreRT.set(coreSrv.InternalHandler())
	sandboxSrv.StartBackgroundLoops(ctx)

	errCh := make(chan error, 1)
	go func() {
		errCh <- coreSrv.ListenAndServe(listenAddr)
	}()

	upLog.Info("DuckDuck ready",
		"event", "supervisor_ready",
		"transport", "inproc",
		"mode", string(sandboxSrv.Driver().Mode()),
		"status", "ready",
	)

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return coreSrv.Close(shutCtx)
	case err := <-errCh:
		return err
	}
}

// handlerRoundTripper dispatches full HTTP requests (including F-828 Ed25519 tokens
// and JSON serialization) directly into an isolated role's http.Handler without socket I/O.
type handlerRoundTripper struct {
	mu      sync.RWMutex
	handler http.Handler
}

func (h *handlerRoundTripper) set(handler http.Handler) {
	h.mu.Lock()
	h.handler = handler
	h.mu.Unlock()
}

func (h *handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	h.mu.RLock()
	target := h.handler
	h.mu.RUnlock()
	if target == nil {
		return nil, errors.New("inproc transport: target role handler not initialized")
	}
	rec := &bufResponseWriter{
		header: make(http.Header),
		code:   http.StatusOK,
	}
	target.ServeHTTP(rec, req)
	return &http.Response{
		StatusCode:    rec.code,
		Status:        fmt.Sprintf("%d %s", rec.code, http.StatusText(rec.code)),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        rec.header,
		Body:          io.NopCloser(bytes.NewReader(rec.buf.Bytes())),
		ContentLength: int64(rec.buf.Len()),
		Request:       req,
	}, nil
}

type bufResponseWriter struct {
	header http.Header
	buf    bytes.Buffer
	code   int
	wrote  bool
}

func (w *bufResponseWriter) Header() http.Header { return w.header }
func (w *bufResponseWriter) WriteHeader(code int) {
	if !w.wrote {
		w.code = code
		w.wrote = true
	}
}
func (w *bufResponseWriter) Write(p []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.buf.Write(p)
}

func makeSecretReleaseAuditor(coreClient *serviceauth.UDSClient) keys.SecretReleaseAuditFunc {
	if coreClient == nil {
		return nil
	}
	return func(ctx context.Context, ev keys.SecretReleaseEvent) error {
		scope := "workspace"
		if strings.TrimSpace(ev.WorkspaceID) == "" {
			scope = "platform"
		}
		res := "ok"
		if !ev.Allowed {
			res = "denied"
		}
		var resp rpc.AuditAppendResp
		return coreClient.PostJSON(ctx, "/internal/v1/audit/append", "audit.append", rpc.AuditAppendReq{
			WorkspaceID: ev.WorkspaceID,
			ChainScope:  scope,
			EventKind:   "secret_released",
			ActorKind:   "role",
			TargetRefs: []string{
				"secret_ref:" + ev.SecretID,
				"host:" + ev.TargetHost,
				"purpose:" + ev.Purpose,
			},
			Result: res,
		}, &resp)
	}
}

func defaultStaticDir() string {
	if info, err := os.Stat("web/dist"); err == nil && info.IsDir() {
		return "web/dist"
	}
	return ""
}

func defaultAuditRegistry() string {
	p := filepath.Join("spec", "registries", "audit_events.json")
	if _, err := os.Stat(p); err == nil {
		return p
	}
	return ""
}

func effectiveDevAllowRunc(flagVal bool) bool {
	// F-502 MUST 5 / OD-166: NEVER allow --sandbox-dev-runc in production environments!
	for _, envKey := range []string{"DUCKDUCK_ENV", "GO_ENV"} {
		if strings.EqualFold(strings.TrimSpace(os.Getenv(envKey)), "production") {
			return false
		}
	}
	if flagVal {
		return true
	}
	v := strings.ToLower(strings.TrimSpace(os.Getenv("DUCKDUCK_SANDBOX_DEV_RUNC")))
	return v == "1" || v == "true" || v == "yes"
}

func envProfileImages() map[string]string {
	out := make(map[string]string)
	for profName, envKey := range map[string]string{
		"web_read":     "DUCKDUCK_SANDBOX_WEB_READ_IMAGE",
		"file_inspect": "DUCKDUCK_SANDBOX_FILE_INSPECT_IMAGE",
		"plugin_run":   "DUCKDUCK_SANDBOX_PLUGIN_RUN_IMAGE",
		"plugin_check": "DUCKDUCK_SANDBOX_PLUGIN_CHECK_IMAGE",
	} {
		if v := strings.TrimSpace(os.Getenv(envKey)); v != "" {
			out[profName] = v
		}
	}
	return out
}

func waitForUDSSockets(ctx context.Context, errCh <-chan error, paths []string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(15 * time.Millisecond)
	defer ticker.Stop()

	for {
		allReady := true
		for _, p := range paths {
			if _, err := os.Stat(p); err != nil {
				allReady = false
				break
			}
			conn, err := net.DialTimeout("unix", p, 100*time.Millisecond)
			if err != nil {
				allReady = false
				break
			}
			_ = conn.Close()
		}
		if allReady {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("timed out after %v waiting for sockets %v", timeout, paths)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-errCh:
			return err
		case <-ticker.C:
		}
	}
}
