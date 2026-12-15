// SPDX-License-Identifier: AGPL-3.0-only
// Package core implements DuckDuck's isolated `core` process role:
// CP-02 API Gateway & SSE Outbox, CP-03 Auth/Argon2id/Sessions/Reauth,
// CP-04 Workspace/RBAC, CP-08 External Connections, CP-10 Hash-Chained Audit Log,
// CP-12 Usage Metering, CP-13 Deletion Coordinator & D-94 Ledger, CP-14 Setup Wizard,
// CP-15..CP-17 Agent CRUD/LEGO Assembly/Revisions/Compare, CP-18 Brain Editor & Diff,
// CP-28..CP-30 Signed Marketplace & Verification, CP-32..CP-35 Notifications/Chat/Knowledge/Memory.
package core

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	keyscore "github.com/0xmhha/duckduck/internal/contracts/keysclient/core"
	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/lib/dal"
	"github.com/0xmhha/duckduck/internal/lib/obs"
	"github.com/0xmhha/duckduck/internal/lib/queue"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/audit"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/auth"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/brain"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/knowledge"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/marketplace"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/retention"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

const (
	maxJSONBodyBytes   = 2 << 20  // 2 MiB (M-03 §2.1)
	maxUploadBodyBytes = 50 << 20 // 50 MiB for /api/v1/knowledge
)

// Config configures the isolated core role Server.
type Config struct {
	Identity          *serviceauth.Identity
	KeysClient        *keyscore.Client
	KeysUDS           *serviceauth.UDSClient // convenience alternative to KeysClient
	GuardClient       *serviceauth.UDSClient
	EgressClient      *serviceauth.UDSClient
	SandboxdClient    *serviceauth.UDSClient
	EngineClient      *serviceauth.UDSClient
	DB                *dal.DB // optional PostgreSQL DAL hook
	DataDir           string  // root persistence directory (outside PGDataDir)
	LedgerDir         string  // D-94 ledger dir (defaults to <DataDir>/ledger)
	PGDataDir         string  // optional PG data dir to assert separation
	StaticDir         string  // optional web/dist directory for SPA static serving
	AuditRegistryPath string  // optional path to spec/registries/audit_events.json
	SecureCookies     bool
	DisablePreview    bool
	Logger            *obs.Logger
	Clock             func() time.Time
	RateLimitPerMin   int // optional override (default 240/min)
}

// Server serves DuckDuck's public /api/v1 REST + SSE API, optional SPA static assets,
// and F-828 internal role RPC endpoints (/internal/v1/plugin/check, /internal/v1/audit/append).
type Server struct {
	id             *serviceauth.Identity
	keysClient     *keyscore.Client
	guardClient    *serviceauth.UDSClient
	egressClient   *serviceauth.UDSClient
	sandboxdClient *serviceauth.UDSClient
	engineClient   *serviceauth.UDSClient
	db             *dal.DB
	logger         *obs.Logger
	clock          func() time.Time
	secureCookies  bool
	previewMode    bool
	staticDir      string

	statePath    string
	stateKeyPath string
	snapshotDEK  []byte

	auditSvc     *audit.Service
	authSvc      *auth.Service
	brainStore   *brain.Store
	marketSvc    *marketplace.Service
	knowledgeSvc *knowledge.Service
	retentionSvc *retention.Coordinator
	notifyRouter *NotificationRouter
	usageMeter   *UsageMeter

	mu             sync.RWMutex
	initialized    bool
	workspaces     map[string]*Workspace
	memberships    []Membership
	agents         map[string]*Agent
	runs           map[string]*Run
	approvals      map[string]*Approval
	connections    map[string]*Connection
	modelProviders map[string]*ModelProvider
	triggers       map[string]*AgentTrigger
	triggerSecrets map[string]string // triggerID -> local HMAC secret (standalone tests when egressClient == nil)
	settingsByAcct map[string]UserSettings
	chatHistory       map[string][]ChatMessageRecord // wsID:agentID -> messages
	compareBatches    map[string]*storedCompareBatch // batchID -> batch
	localGuardEvs     map[string][]GuardEventDTO     // wsID -> fallback guard events
	intakeRecords     []IntakeRecord                 // D-44 trigger intake log (F-305)
	processedWebhooks map[string]map[string]time.Time // wsID -> triggerID:eventID -> expiresAt (F-303 7-day replay)
	requestIDToRun    map[string]map[string]string   // wsID -> agentID:requestID -> runID (F-301 idempotency)
	c3SideValues      map[string]C3SideValue         // id -> F-306 30-day D-C3 side column (E-118)
	agentRateHits     map[string][]time.Time         // wsID:agentID -> recent run start timestamps (F-305 10/min)
	agentActiveRuns   map[string]int                 // wsID:agentID -> concurrent active runs (F-305 max 3)

	convMu    sync.Mutex
	convLocks map[string]*sync.Mutex // wsID:agentID:conversationID -> F-301 serialized conversation lock

	whQueueMu sync.Mutex
	whQueues  map[string]chan webhookJob // triggerID -> FIFO ordered async webhook queue (F-303)

	rateMu    sync.Mutex
	rateHits  map[string][]time.Time
	rateLimit int

	handler  http.Handler
	httpSrv  *http.Server
	udsSrv   *http.Server
	bgCtx    context.Context
	bgCancel context.CancelFunc
}

// NewServer initializes all CP-02..CP-35 subsystems, loads encrypted persisted state,
// runs the fail-closed D-94 restore replay gate (TC-819-11), and wires HTTP + F-828 routes.
func NewServer(cfg Config) (*Server, error) {
	clk := cfg.Clock
	if clk == nil {
		clk = time.Now
	}
	logger := cfg.Logger
	if logger == nil {
		logger = obs.NewLogger(io.Discard, "core", "core")
	}

	keysClient := cfg.KeysClient
	if keysClient == nil && cfg.KeysUDS != nil {
		keysClient = keyscore.New(cfg.KeysUDS)
	}

	var keysAudit audit.KeysClient
	var keysKnowledge knowledge.KeysClient
	var keysRetention retention.KeysClient
	if keysClient != nil {
		keysAudit = keysClient
		keysKnowledge = keysClient
		keysRetention = keysClient
	}

	var statePath, keyPath, ledgerDir string
	if cfg.DataDir != "" {
		statePath = filepath.Join(cfg.DataDir, "core_state.enc")
		keyPath = filepath.Join(cfg.DataDir, "core_state.key")
		ledgerDir = filepath.Join(cfg.DataDir, "ledger")
	}
	if cfg.LedgerDir != "" {
		ledgerDir = cfg.LedgerDir
	}

	snapDEK, err := loadOrCreateSnapshotKey(keyPath, statePath)
	if err != nil {
		return nil, fmt.Errorf("core: init state key: %w", err)
	}

	var auditTipPub ed25519.PublicKey
	if keysClient != nil {
		if pubResp, pubErr := keysClient.GetAuditPublicKey(context.Background()); pubErr == nil && pubResp != nil && len(pubResp.PublicKey) == ed25519.PublicKeySize {
			auditTipPub = ed25519.PublicKey(pubResp.PublicKey)
		}
	}

	auditSvc, err := audit.NewService(audit.Config{
		RegistryPath: cfg.AuditRegistryPath,
		KeysClient:   keysAudit,
		TipPubKey:    auditTipPub,
		LocalKey:     snapDEK,
		Clock:        clk,
	})
	if err != nil {
		return nil, fmt.Errorf("core: init audit: %w", err)
	}

	authSvc, err := auth.NewService(auth.Config{
		Clock: clk,
	})
	if err != nil {
		return nil, fmt.Errorf("core: init auth: %w", err)
	}

	brainStore := brain.NewStore(clk)
	knowledgeSvc := knowledge.NewService(knowledge.Config{
		KeysClient: keysKnowledge,
		Clock:      clk,
	})

	retentionSvc, err := retention.NewCoordinator(retention.Config{
		LedgerDir:  ledgerDir,
		PGDataDir:  cfg.PGDataDir,
		KeysClient: keysRetention,
		LocalDEK:   snapDEK,
		Clock:      clk,
	})
	if err != nil {
		return nil, fmt.Errorf("core: init retention: %w", err)
	}

	rateLimit := cfg.RateLimitPerMin
	if rateLimit <= 0 {
		rateLimit = 600
	}

	s := &Server{
		id:             cfg.Identity,
		keysClient:     keysClient,
		guardClient:    cfg.GuardClient,
		egressClient:   cfg.EgressClient,
		sandboxdClient: cfg.SandboxdClient,
		engineClient:   cfg.EngineClient,
		db:             cfg.DB,
		logger:         logger,
		clock:          clk,
		secureCookies:  cfg.SecureCookies,
		previewMode:    !cfg.DisablePreview,
		staticDir:      cfg.StaticDir,
		statePath:      statePath,
		stateKeyPath:   keyPath,
		snapshotDEK:    snapDEK,
		auditSvc:       auditSvc,
		authSvc:        authSvc,
		brainStore:     brainStore,
		knowledgeSvc:   knowledgeSvc,
		retentionSvc:   retentionSvc,
		notifyRouter:   NewNotificationRouter(clk),
		usageMeter:     NewUsageMeter(clk),
		workspaces:     make(map[string]*Workspace),
		agents:         make(map[string]*Agent),
		runs:           make(map[string]*Run),
		approvals:      make(map[string]*Approval),
		connections:    make(map[string]*Connection),
		modelProviders: make(map[string]*ModelProvider),
		triggers:       make(map[string]*AgentTrigger),
		triggerSecrets: make(map[string]string),
		settingsByAcct: make(map[string]UserSettings),
		chatHistory:       make(map[string][]ChatMessageRecord),
		compareBatches:    make(map[string]*storedCompareBatch),
		localGuardEvs:     make(map[string][]GuardEventDTO),
		processedWebhooks: make(map[string]map[string]time.Time),
		requestIDToRun:    make(map[string]map[string]string),
		c3SideValues:      make(map[string]C3SideValue),
		agentRateHits:     make(map[string][]time.Time),
		agentActiveRuns:   make(map[string]int),
		convLocks:         make(map[string]*sync.Mutex),
		whQueues:          make(map[string]chan webhookJob),
		rateHits:          make(map[string][]time.Time),
		rateLimit:         rateLimit,
	}

	var guardHook marketplace.GuardCheckFunc
	if s.guardClient != nil {
		guardHook = func(ctx context.Context, wsID, text string) (*rpc.GuardCheckResp, error) {
			return s.callGuardCheck(ctx, rpc.GuardCheckReq{
				GP:          rpc.GP9,
				WorkspaceID: wsID,
				Provenance:  manifest.ProvenanceExternal,
				Content:     text,
			})
		}
	}
	var sandboxHook marketplace.SandboxStatusFunc
	if s.sandboxdClient != nil {
		sandboxHook = func(ctx context.Context) (*rpc.SandboxStatusResp, error) {
			return s.callSandboxStatus(ctx)
		}
	}

	marketSvc, err := marketplace.NewService(marketplace.Config{
		GuardCheck:    guardHook,
		SandboxStatus: sandboxHook,
		Clock:         clk,
	})
	if err != nil {
		return nil, fmt.Errorf("core: init marketplace: %w", err)
	}
	s.marketSvc = marketSvc

	// Register idempotent deletion handlers with CP-13 Deletion Coordinator (ADR-033).
	s.registerRetentionHandlers()

	// Restore persisted state snapshot if present.
	if err := s.loadSnapshotIfExists(); err != nil {
		return nil, err
	}

	// Sync persisted active D-85 model provider terms to egress on startup (F-814).
	s.syncAllModelProvidersToEgress(context.Background())

	// TC-819-11 Fail-closed D-94 restore replay gate BEFORE serving HTTP traffic.
	if _, err := s.retentionSvc.ReplayLedgerBeforeServe(context.Background(), nil); err != nil {
		return nil, fmt.Errorf("core: D-94 replay gate failed (fail-closed): %w", err)
	}

	// Start background hourly audit tip signer (ADR-034), 15s F-302 schedule loop,
	// 60s F-610 revocation feed refresh loop, and 1h retention / D-39 expiry sweep ticker.
	bgCtx, cancel := context.WithCancel(context.Background())
	s.bgCtx = bgCtx
	s.bgCancel = cancel
	s.auditSvc.StartHourlyTipSigner(bgCtx, time.Hour)
	s.startScheduleTriggerLoop(bgCtx, 15*time.Second)
	s.startRevocationRefreshLoop(bgCtx, 60*time.Second)
	s.startRetentionSweepLoop(bgCtx, time.Hour)

	s.handler = s.buildHandler()
	return s, nil
}

// Subsystem accessors for testing & orchestration.
func (s *Server) Audit() *audit.Service           { return s.auditSvc }
func (s *Server) Auth() *auth.Service             { return s.authSvc }
func (s *Server) Brain() *brain.Store             { return s.brainStore }
func (s *Server) Marketplace() *marketplace.Service { return s.marketSvc }
func (s *Server) Knowledge() *knowledge.Service   { return s.knowledgeSvc }
func (s *Server) Retention() *retention.Coordinator { return s.retentionSvc }
func (s *Server) Notifications() *NotificationRouter { return s.notifyRouter }
func (s *Server) Usage() *UsageMeter              { return s.usageMeter }

// Handler returns the root HTTP handler (REST + SSE + internal F-828 + optional SPA).
func (s *Server) Handler() http.Handler {
	return s.handler
}

// ServeHTTP satisfies http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

// ListenAndServe starts the public HTTP API/UI server on addr.
func (s *Server) ListenAndServe(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	s.mu.Lock()
	s.httpSrv = srv
	s.mu.Unlock()
	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// ServeInternalUDS serves internal F-828 role endpoints on a 0600 Unix Domain Socket.
func (s *Server) ServeInternalUDS(socketPath string) error {
	ln, err := serviceauth.ListenUDS(socketPath)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	s.mu.Lock()
	s.udsSrv = srv
	s.mu.Unlock()
	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Close gracefully shuts down HTTP/UDS listeners and background tasks.
func (s *Server) Close(ctx context.Context) error {
	if s.bgCancel != nil {
		s.bgCancel()
	}
	s.mu.Lock()
	hSrv := s.httpSrv
	uSrv := s.udsSrv
	saveErr := s.saveSnapshotLocked()
	s.mu.Unlock()
	if errors.Is(saveErr, ErrSnapshotKeyChanged) && s.logger != nil {
		s.logger.Warn("core.snapshot.skipped_on_close", map[string]any{"reason": "state_key_removed_or_rotated"})
	}

	var firstErr error
	if hSrv != nil {
		if err := hSrv.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if uSrv != nil {
		if err := uSrv.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// RevokePluginAndEnforce applies a plugin/digest revocation and enforces OD-60 auto-pausing
// on any affected agent whose guard or sole required slot block is revoked.
func (s *Server) RevokePluginAndEnforce(ctx context.Context, entry manifest.RevocationEntry) error {
	s.marketSvc.ApplyRevocation(entry)

	// Immediately invalidate engine's plugin-check cache (QA-13, OD-160).
	if s.engineClient != nil {
		_, _ = s.callEngineInvalidatePlugin(ctx, entry.ID)
	}

	s.mu.Lock()
	type affectedAgent struct {
		wsID      string
		agentID   string
		agentName string
		mustPause bool
		reason    string
	}
	var affected []affectedAgent
	for _, ag := range s.agents {
		if ag.State == "deleting" {
			continue
		}
		refs := make([]marketplace.AgentBlockRef, 0, len(ag.Blocks))
		for _, b := range ag.Blocks {
			refs = append(refs, marketplace.AgentBlockRef{
				ID:           b.ID,
				PluginID:     b.PluginID,
				PluginDigest: b.PluginDigest,
				Kind:         manifest.BlockKind(b.Kind),
				Slot:         manifest.Slot(b.Slot),
				Enabled:      b.Enabled,
			})
		}
		mustPause, disabledIDs, reason := marketplace.EvaluateAgentRevocationImpact(refs, entry.ID, entry.DigestSHA256)
		if len(disabledIDs) == 0 && !mustPause {
			continue
		}
		disabledSet := make(map[string]struct{}, len(disabledIDs))
		for _, id := range disabledIDs {
			disabledSet[id] = struct{}{}
		}
		for i := range ag.Blocks {
			if _, ok := disabledSet[ag.Blocks[i].ID]; ok {
				ag.Blocks[i].Enabled = false
			}
		}
		if mustPause {
			ag.State = "paused"
		}
		ag.UpdatedAt = s.clock().UTC().Format(time.RFC3339)
		affected = append(affected, affectedAgent{
			wsID:      ag.WorkspaceID,
			agentID:   ag.ID,
			agentName: ag.Name,
			mustPause: mustPause,
			reason:    reason,
		})
	}
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	_, _ = s.auditSvc.Append(ctx, audit.AppendInput{
		EventKind:  "plugin_version_state_changed",
		ActorKind:  "platform",
		TargetRefs: []string{"plugin:" + entry.ID},
		Result:     string(entry.Status),
	})

	for _, aff := range affected {
		if aff.mustPause {
			if s.engineClient != nil {
				_, _ = s.callEngineEmergencyStop(ctx, rpc.EmergencyStopReq{
					WorkspaceID: aff.wsID,
					AgentID:     aff.agentID,
					Reason:      aff.reason,
				})
			}
			s.notifyRouter.Route(NotifyInput{
				WorkspaceID: aff.wsID,
				AgentID:     aff.agentID,
				AgentName:   aff.agentName,
				EventKind:   "agent_stopped_plugin_revoked",
				Body:        aff.reason,
				TargetRef:   entry.ID,
			})
		} else {
			s.notifyRouter.Route(NotifyInput{
				WorkspaceID: aff.wsID,
				AgentID:     aff.agentID,
				AgentName:   aff.agentName,
				EventKind:   "running_without_revoked_tool",
				Body:        fmt.Sprintf("회수된 플러그인(%s) 도구 블록이 자동으로 꺼졌어요.", entry.ID),
				TargetRef:   entry.ID,
			})
		}
	}
	s.persistState()
	return nil
}

func (s *Server) persistState() {
	s.mu.Lock()
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()
}

func (s *Server) startScheduleTriggerLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 15 * time.Second
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.EvaluateDueScheduleTriggers(ctx)
			}
		}
	}()
}

// EvaluateDueScheduleTriggers evaluates all enabled F-302 schedule triggers via queue.ParseCron
// and executes any due runs on active agents. Exported for deterministic unit testing.
func (s *Server) EvaluateDueScheduleTriggers(ctx context.Context) int {
	now := s.clock().UTC()
	type dueItem struct {
		trigger *AgentTrigger
		agent   *Agent
	}
	var due []dueItem
	updatedSkipped := false

	s.mu.Lock()
	for _, tr := range s.triggers {
		if tr == nil || tr.Kind != "schedule" || !tr.Enabled || strings.TrimSpace(tr.CronExpr) == "" {
			continue
		}
		ag := s.agents[tr.AgentID]
		if ag == nil || ag.WorkspaceID != tr.WorkspaceID || ag.State != "active" {
			continue
		}
		sched, err := queue.ParseCron(tr.CronExpr)
		if err != nil {
			continue
		}
		lastChecked := now.Add(-time.Minute)
		if tr.LastFiredAt != "" {
			if parsed, err := time.Parse(time.RFC3339, tr.LastFiredAt); err == nil {
				lastChecked = parsed.UTC()
			}
		} else if tr.CreatedAt != "" {
			if parsed, err := time.Parse(time.RFC3339, tr.CreatedAt); err == nil {
				lastChecked = parsed.UTC()
			}
		}
		fireAt, shouldFire, skipped := sched.ResolveDueFire(lastChecked, now, queue.DefaultOverdueSkipWindow)
		if shouldFire {
			tr.LastFiredAt = fireAt.UTC().Format(time.RFC3339)
			due = append(due, dueItem{
				trigger: cloneTrigger(tr),
				agent:   cloneAgent(ag),
			})
		} else if skipped > 0 {
			tr.LastFiredAt = now.Format(time.RFC3339)
			updatedSkipped = true
		}
	}
	if len(due) > 0 || updatedSkipped {
		_ = s.saveSnapshotLocked()
	}
	s.mu.Unlock()

	fired := 0
	for _, item := range due {
		if ctx.Err() != nil {
			break
		}
		if err := s.ValidateBackgroundJobContext(ctx, item.trigger.WorkspaceID, "schedule_trigger"); err != nil {
			continue
		}
		prompt := strings.TrimSpace(item.trigger.Prompt)
		if prompt == "" {
			prompt = "예약된 작업을 실행해 주세요."
		}
		if _, err := s.executeTriggeredRun(ctx, item.trigger, item.agent, "schedule", manifest.ProvenancePlatform, prompt); err == nil {
			fired++
		}
	}
	return fired
}

func (s *Server) startRevocationRefreshLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 60 * time.Second
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.marketSvc.RefreshRevocationTimestamp()
			}
		}
	}()
}

func (s *Server) startRetentionSweepLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Hour
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				summary, err := s.retentionSvc.RunDailyRetention(ctx, s.clock().UTC())
				if err == nil && (summary.ExpiredItemsDeleted > 0 || summary.LedgerLinesPruned > 0) {
					s.persistState()
				}
			}
		}
	}()
}

func (s *Server) registerRetentionHandlers() {
	s.retentionSvc.RegisterHandler("agent", func(ctx context.Context, target retention.DeleteTarget) error {
		var removedSecretIDs []string
		s.mu.Lock()
		delete(s.agents, target.RecordID)
		delete(s.chatHistory, target.WorkspaceID+":"+target.RecordID)
		for id, r := range s.runs {
			if r.WorkspaceID == target.WorkspaceID && r.AgentID == target.RecordID {
				delete(s.runs, id)
			}
		}
		for id, a := range s.approvals {
			if a.WorkspaceID == target.WorkspaceID && a.AgentID == target.RecordID {
				delete(s.approvals, id)
			}
		}
		for id, tr := range s.triggers {
			if tr.WorkspaceID == target.WorkspaceID && tr.AgentID == target.RecordID {
				if tr.SecretID != "" {
					removedSecretIDs = append(removedSecretIDs, tr.SecretID)
				}
				delete(s.triggers, id)
				delete(s.triggerSecrets, id)
			}
		}
		s.mu.Unlock()
		if s.keysClient != nil {
			for _, secID := range removedSecretIDs {
				_ = s.keysClient.DeleteSecret(ctx, rpc.DeleteSecretReq{
					WorkspaceID: target.WorkspaceID,
					SecretID:    secID,
				})
			}
		}
		s.brainStore.DeleteAgent(target.RecordID)
		s.knowledgeSvc.DeleteByAgent(target.WorkspaceID, target.RecordID)
		s.marketSvc.DeleteAgentConsents(target.WorkspaceID, target.RecordID)
		return nil
	})
	s.retentionSvc.RegisterHandler("knowledge", func(ctx context.Context, target retention.DeleteTarget) error {
		err := s.knowledgeSvc.DeleteDocument(ctx, target.WorkspaceID, target.RecordID)
		if errors.Is(err, knowledge.ErrDocNotFound) {
			return nil
		}
		return err
	})
	s.retentionSvc.RegisterHandler("memory", func(_ context.Context, target retention.DeleteTarget) error {
		err := s.knowledgeSvc.DeleteMemory(target.WorkspaceID, target.RecordID)
		if errors.Is(err, knowledge.ErrMemoryNotFound) {
			return nil
		}
		return err
	})
	s.retentionSvc.RegisterHandler("run", func(_ context.Context, target retention.DeleteTarget) error {
		s.mu.Lock()
		delete(s.runs, target.RecordID)
		s.mu.Unlock()
		return nil
	})
	s.retentionSvc.RegisterHandler("connection", func(_ context.Context, target retention.DeleteTarget) error {
		s.mu.Lock()
		delete(s.connections, target.RecordID)
		s.mu.Unlock()
		return nil
	})
	s.retentionSvc.RegisterHandler("plugin_install", func(_ context.Context, target retention.DeleteTarget) error {
		err := s.marketSvc.UninstallPlugin(target.WorkspaceID, target.RecordID)
		if errors.Is(err, marketplace.ErrPluginNotInstalled) {
			return nil
		}
		return err
	})
	s.retentionSvc.RegisterExpiryHook(func(ctx context.Context, now time.Time) (int, error) {
		deleted := s.knowledgeSvc.PruneExpired(now)
		c3Deleted, _ := s.DeleteExpiredC3SideValues(ctx, now)
		expiredApprovals := 0
		expiredWebhooks := 0
		s.mu.Lock()
		for _, appr := range s.approvals {
			if appr != nil && appr.Status == "pending" && appr.ExpiresAt != "" {
				if exp, err := time.Parse(time.RFC3339, appr.ExpiresAt); err == nil && !now.Before(exp) {
					appr.Status = "expired"
					appr.DecidedAt = now.UTC().Format(time.RFC3339)
					expiredApprovals++
				}
			}
		}
		for wsID, evs := range s.processedWebhooks {
			for k, exp := range evs {
				if !now.Before(exp) {
					delete(evs, k)
					expiredWebhooks++
				}
			}
			if len(evs) == 0 {
				delete(s.processedWebhooks, wsID)
			}
		}
		// Prune D-44 intake records older than 90 days (F-305).
		cutoff := now.Add(-90 * 24 * time.Hour)
		kept := s.intakeRecords[:0]
		for _, rec := range s.intakeRecords {
			if !rec.OccurredAt.Before(cutoff) {
				kept = append(kept, rec)
			}
		}
		s.intakeRecords = kept
		s.mu.Unlock()
		return len(deleted) + c3Deleted + expiredApprovals + expiredWebhooks, nil
	})
}

func (s *Server) buildHandler() http.Handler {
	mux := http.NewServeMux()

	// Health check
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "role": "core"})
	})

	// Internal F-828 Role RPC endpoints
	pluginCheckHandler := http.Handler(http.HandlerFunc(s.handleInternalPluginCheck))
	auditAppendHandler := http.Handler(http.HandlerFunc(s.handleInternalAuditAppend))
	runUpdateHandler := http.Handler(http.HandlerFunc(s.handleInternalRunUpdate))
	if s.id != nil {
		pluginCheckHandler = serviceauth.RequireCaller(s.id, "plugin.check", pluginCheckHandler)
		auditAppendHandler = serviceauth.RequireCaller(s.id, "audit.append", auditAppendHandler)
		runUpdateHandler = serviceauth.RequireCaller(s.id, "run.update", runUpdateHandler)
	}
	mux.Handle("/internal/v1/plugin/check", pluginCheckHandler)
	mux.Handle("/internal/v1/audit/append", auditAppendHandler)
	mux.Handle("/internal/v1/run/update", runUpdateHandler)

	// Public / Authenticated REST + SSE API under /api/v1/
	mux.HandleFunc("/api/v1/", s.handleAPIv1)

	// Optional SPA Static File Serving (web/dist) with index.html fallback (M-03 §2.1)
	mux.HandleFunc("/", s.handleSPAFallback)

	return s.securityMiddleware(mux)
}

func (s *Server) securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 1. Assign Request ID
		reqID := newCoreID("req")
		w.Header().Set("X-Request-ID", reqID)

		// 2. Strict Security Headers (SR-19 CSP prevents markdown external image exfil!)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'")

		// 3. Request body size limit (50 MiB for knowledge upload, 1 MiB for webhooks, 2 MiB otherwise)
		if r.Body != nil && r.URL.Path != "/api/v1/events/stream" {
			limit := int64(maxJSONBodyBytes)
			if r.URL.Path == "/api/v1/knowledge" {
				limit = maxUploadBodyBytes
			} else if strings.HasPrefix(r.URL.Path, "/api/v1/webhooks/") {
				limit = (1 << 20) + 1024
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
		}

		// 4. Lightweight token-bucket rate limiting on /api/v1/ (skip SSE & internal RPCs)
		if strings.HasPrefix(r.URL.Path, "/api/v1/") && r.URL.Path != "/api/v1/events/stream" {
			clientKey := r.RemoteAddr
			if idx := strings.LastIndex(clientKey, ":"); idx > 0 {
				clientKey = clientKey[:idx]
			}
			if !s.allowRate(clientKey) {
				w.Header().Set("Retry-After", "60")
				writeError(w, http.StatusTooManyRequests, "rate_limited", "요청이 너무 많아요. 잠시 후 다시 시도해 주세요.")
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) allowRate(key string) bool {
	now := s.clock().UTC()
	cutoff := now.Add(-time.Minute)

	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	if len(s.rateHits) > 512 {
		for k, tsList := range s.rateHits {
			kKept := tsList[:0]
			for _, ts := range tsList {
				if ts.After(cutoff) {
					kKept = append(kKept, ts)
				}
			}
			if len(kKept) == 0 {
				delete(s.rateHits, k)
			} else {
				s.rateHits[k] = kKept
			}
		}
	}
	hits := s.rateHits[key]
	kept := hits[:0]
	for _, ts := range hits {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= s.rateLimit {
		s.rateHits[key] = kept
		return false
	}
	s.rateHits[key] = append(kept, now)
	return true
}

func (s *Server) handleSPAFallback(w http.ResponseWriter, r *http.Request) {
	if s.staticDir == "" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.NotFound(w, r)
		return
	}
	clean := filepath.Clean(strings.TrimPrefix(r.URL.Path, "/"))
	if clean == "." {
		clean = "index.html"
	}
	full := filepath.Join(s.staticDir, clean)
	// Prevent directory traversal outside staticDir
	absStatic, err1 := filepath.Abs(s.staticDir)
	absTarget, err2 := filepath.Abs(full)
	if err1 != nil || err2 != nil || (!strings.HasPrefix(absTarget, absStatic+string(os.PathSeparator)) && absTarget != absStatic) {
		http.NotFound(w, r)
		return
	}
	if info, err := os.Stat(absTarget); err == nil && !info.IsDir() {
		http.FileServer(http.Dir(s.staticDir)).ServeHTTP(w, r)
		return
	}
	indexPath := filepath.Join(s.staticDir, "index.html")
	if _, err := os.Stat(indexPath); err != nil {
		http.NotFound(w, r)
		return
	}
	http.ServeFile(w, r, indexPath)
}

// --- Peer UDS RPC Helpers (strictly via serviceauth.UDSClient; zero direct net/http clients) ---

func (s *Server) callGuardCheck(ctx context.Context, req rpc.GuardCheckReq) (*rpc.GuardCheckResp, error) {
	if s.guardClient == nil {
		return nil, errors.New("core: guard client not configured")
	}
	var resp rpc.GuardCheckResp
	if err := s.guardClient.PostJSON(ctx, "/guard/v1/check", "guard.check", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (s *Server) callGuardEvents(ctx context.Context, wsID string, limit int) (*rpc.GuardEventsResp, error) {
	if s.guardClient == nil {
		return nil, errors.New("core: guard client not configured")
	}
	var resp rpc.GuardEventsResp
	if err := s.guardClient.PostJSON(ctx, "/guard/v1/events", "guard.events", rpc.GuardEventsReq{
		WorkspaceID: wsID,
		Limit:       limit,
	}, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (s *Server) callSandboxStatus(ctx context.Context) (*rpc.SandboxStatusResp, error) {
	if s.sandboxdClient == nil {
		return nil, errors.New("core: sandboxd client not configured")
	}
	var resp rpc.SandboxStatusResp
	if err := s.sandboxdClient.PostJSON(ctx, "/sandbox/v1/status", "sandbox.status", map[string]any{}, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (s *Server) callSandboxFileInspect(ctx context.Context, req rpc.FileInspectReq) (*rpc.FileInspectResp, error) {
	if s.sandboxdClient == nil {
		return nil, errors.New("core: sandboxd client not configured")
	}
	var resp rpc.FileInspectResp
	if err := s.sandboxdClient.PostJSON(ctx, "/sandbox/v1/file-inspect", "sandbox.file_inspect", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (s *Server) callEngineTrigger(ctx context.Context, req rpc.TriggerRunReq) (*rpc.TriggerRunResp, error) {
	if s.engineClient == nil {
		return nil, errors.New("core: engine client not configured")
	}
	path := "/engine/v1/run/trigger"
	action := "run.trigger"
	if req.IsTestRun {
		path = "/engine/v1/run/test"
		action = "run.test"
	}
	var resp rpc.TriggerRunResp
	if err := s.engineClient.PostJSON(ctx, path, action, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (s *Server) callEngineResume(ctx context.Context, req rpc.ResumeRunReq) (*rpc.TriggerRunResp, error) {
	if s.engineClient == nil {
		return nil, errors.New("core: engine client not configured")
	}
	var resp rpc.TriggerRunResp
	if err := s.engineClient.PostJSON(ctx, "/engine/v1/run/resume", "run.resume", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (s *Server) callEngineEmergencyStop(ctx context.Context, req rpc.EmergencyStopReq) (*rpc.EmergencyStopResp, error) {
	if s.engineClient == nil {
		return nil, errors.New("core: engine client not configured")
	}
	var resp rpc.EmergencyStopResp
	if err := s.engineClient.PostJSON(ctx, "/engine/v1/run/emergency-stop", "run.emergency_stop", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (s *Server) callEngineUnpause(ctx context.Context, wsID, agentID string) (*rpc.AgentUnpauseResp, error) {
	if s.engineClient == nil {
		return nil, errors.New("core: engine client not configured")
	}
	var resp rpc.AgentUnpauseResp
	if err := s.engineClient.PostJSON(ctx, "/engine/v1/agent/unpause", "agent.unpause", rpc.AgentUnpauseReq{
		WorkspaceID: wsID,
		AgentID:     agentID,
	}, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (s *Server) callEngineInvalidatePlugin(ctx context.Context, pluginID string) (*rpc.PluginInvalidateResp, error) {
	if s.engineClient == nil {
		return nil, errors.New("core: engine client not configured")
	}
	var resp rpc.PluginInvalidateResp
	if err := s.engineClient.PostJSON(ctx, "/engine/v1/plugin/invalidate", "plugin.invalidate", rpc.PluginInvalidateReq{
		PluginID: pluginID,
	}, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (s *Server) callEgressWebhookVerify(ctx context.Context, req rpc.WebhookVerifyReq) (*rpc.WebhookVerifyResp, error) {
	if s.egressClient == nil {
		return nil, errors.New("core: egress client not configured")
	}
	var resp rpc.WebhookVerifyResp
	if err := s.egressClient.PostJSON(ctx, "/egress/v1/webhook/verify", "webhook.verify", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (s *Server) callEgressModelTermsSync(ctx context.Context, req rpc.ModelProviderTermsSyncReq) (*rpc.ModelProviderTermsSyncResp, error) {
	if s.egressClient == nil {
		return nil, errors.New("core: egress client not configured")
	}
	var resp rpc.ModelProviderTermsSyncResp
	if err := s.egressClient.PostJSON(ctx, "/egress/v1/model/terms", "model.terms_sync", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (s *Server) callEgressModelTest(ctx context.Context, req rpc.ModelProviderTestReq) (*rpc.ModelProviderTestResp, error) {
	if s.egressClient == nil {
		return nil, errors.New("core: egress client not configured")
	}
	var resp rpc.ModelProviderTestResp
	if err := s.egressClient.PostJSON(ctx, "/egress/v1/model/test", "model.test", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// --- JSON response helpers ---

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, reason string) {
	writeJSON(w, status, map[string]any{
		"code":    code,
		"error":   code,
		"reason":  reason,
		"message": reason,
	})
}

func decodeJSON(r *http.Request, out any) error {
	if r.Body == nil {
		return errors.New("empty request body")
	}
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(out); err != nil {
		return err
	}
	return nil
}
