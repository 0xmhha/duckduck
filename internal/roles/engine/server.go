// SPDX-License-Identifier: AGPL-3.0-only
// Package engine implements DuckDuck's isolated engine role:
// CP-19 (Brain Assembler), CP-20 (Trigger Intake), CP-21 (Durable 9-Stage Run Executor),
// CP-22 (Action Verdict & Approval Engine), CP-27 (Plugin Execution Host), and CP-36 (Context Packing).
//
// Security invariants:
//   - Communicates exclusively over authenticated UDS RPC (serviceauth.UDSClient).
//   - Never opens external network connections directly (ADR-014).
//   - Never unwraps Run keys or accesses raw secrets (ADR-015, OD-156).
//   - Fails closed when guard, keys, or plugin verification is unavailable (QA-02, QA-13).
//   - Always invokes guard.run_end and keys.DestroyRunKey upon terminal Run states (QA-19).
package engine

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	keysengine "github.com/0xmhha/duckduck/internal/contracts/keysclient/engine"
	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/lib/dal"
	"github.com/0xmhha/duckduck/internal/lib/obs"
	"github.com/0xmhha/duckduck/internal/roles/engine/internal/approval"
	"github.com/0xmhha/duckduck/internal/roles/engine/internal/assembler"
	"github.com/0xmhha/duckduck/internal/roles/engine/internal/ctxpack"
	"github.com/0xmhha/duckduck/internal/roles/engine/internal/pluginhost"
	"github.com/0xmhha/duckduck/internal/roles/engine/internal/pluginstorage"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

// Engine HTTP-over-UDS routes & peer RPC paths.
const (
	RouteRunTrigger       = "/engine/v1/run/trigger"
	RouteRunResume        = "/engine/v1/run/resume"
	RouteRunEmergencyStop = "/engine/v1/run/emergency-stop"
	RouteRunTest          = "/engine/v1/run/test"
	RouteRunCompare       = "/engine/v1/run/compare"
	RouteRunStatus          = "/engine/v1/run/status"
	RouteAgentUnpause       = "/engine/v1/agent/unpause"
	RouteAgentPurge         = "/engine/v1/agent/purge"
	RoutePluginInvalidate   = "/engine/v1/plugin/invalidate"
	RoutePluginStorageOp    = "/engine/v1/plugin/storage/op"
	RoutePluginStoragePurge = "/engine/v1/plugin/storage/purge"
	RouteIdentityRevoke     = "/engine/v1/identity/revoke"
	RouteHealthz            = "/healthz"

	PathGuardCheck      = "/guard/v1/check"
	PathGuardRestore    = "/guard/v1/restore"
	PathGuardRunEnd     = "/guard/v1/run-end"
	PathEgressModel     = "/egress/v1/model/call"
	PathSandboxCleanup  = "/sandbox/v1/cleanup"
	PathCoreAudit       = "/internal/v1/audit/append"
	PathCoreUsageRecord = "/internal/v1/usage/record"

	ActionRunTrigger        = "run.trigger"
	ActionRunResume         = "run.resume"
	ActionRunEmergencyStop  = "run.emergency_stop"
	ActionRunTest           = "run.test"
	ActionRunCompare        = "run.compare"
	ActionRunStatus          = "run.status"
	ActionAgentUnpause       = "agent.unpause"
	ActionAgentPurge         = "agent.purge"
	ActionPluginInvalidate   = "plugin.invalidate"
	ActionPluginStorageOp   = "plugin.storage_op"
	ActionPluginStoragePurge = "plugin.storage_purge"
	ActionIdentityRevoke    = "identity.revoke"

	ActionGuardCheck      = "guard.check"
	ActionGuardRestore    = "guard.restore"
	ActionGuardRunEnd     = "guard.run_end"
	ActionEgressModel     = "model.call"
	ActionSandboxCleanup  = "sandbox.cleanup"
	ActionCoreAudit       = "audit.append"
	ActionCoreUsageRecord = "usage.record"

	StatusQueued          = "queued"
	StatusRunning         = "running"
	StatusWaitingApproval = "waiting_approval"
	StatusBlocked         = "blocked"
	StatusCompleted       = "completed"
	StatusFailed          = "failed"
	StatusStopped         = "stopped"
	StatusExpired         = "expired"

	DefaultMaxThinkIterations        = 8
	DefaultApprovalTTL               = 15 * time.Minute
	DefaultBlockChoiceTTL            = 1 * time.Hour
	DefaultMaxConcurrentRunsPerAgent = 3
	DefaultQueueWaitTTL              = 30 * time.Minute
	cleanupTimeout                   = 5 * time.Second
)

var (
	ErrInvalidRequest    = errors.New("engine: invalid request")
	ErrGuardUnavailable  = errors.New("engine: guard service unavailable (fail-closed, QA-02)")
	ErrKeysUnavailable   = errors.New("engine: keys service unavailable (fail-closed)")
	ErrEgressUnavailable = errors.New("engine: egress service unavailable")
	ErrAgentPaused       = errors.New("engine: agent is paused")
	ErrRunNotFound       = errors.New("engine: run not found")
	ErrRunNotPaused      = errors.New("engine: run is not paused for approval or block choice")
	ErrApprovalMismatch  = errors.New("engine: approval_id does not match pending request")
	ErrUnknownTool       = errors.New("engine: requested tool is not enabled on this agent revision")
	ErrUnknownDecision   = errors.New("engine: unsupported resume decision")
	ErrMaxIterations     = errors.New("engine: maximum think-act iterations exceeded")
)

// CompareRunReq runs two agent revisions in dry-run mode on identical input
// for blind A/B comparison (F-151).
type CompareRunReq struct {
	WorkspaceID    string                `json:"workspace_id"`
	AgentID        string                `json:"agent_id"`
	InputText      string                `json:"input_text"`
	Provenance     manifest.Provenance   `json:"provenance"`
	ActorAccountID string                `json:"actor_account_id,omitempty"`
	RevisionA      *rpc.AgentRuntimeSpec `json:"revision_a"`
	RevisionB      *rpc.AgentRuntimeSpec `json:"revision_b"`
}

// BlindCandidate represents one blinded dry-run output in a CompareRunResp.
type BlindCandidate struct {
	Label        string           `json:"label"` // "A" or "B"
	ResponseText string           `json:"response_text"`
	Status       string           `json:"status"`
	LatencyMs    int64            `json:"latency_ms"`
	PromptTokens int              `json:"prompt_tokens"`
	OutputTokens int              `json:"output_tokens"`
	GuardBlocks  int              `json:"guard_blocks"`
	Steps        []rpc.StepRecord `json:"steps"`
}

// CompareRunResp returns randomized blind A/B outputs plus a reveal mapping (F-151).
type CompareRunResp struct {
	ComparisonID string            `json:"comparison_id"`
	Candidates   []BlindCandidate  `json:"candidates"`
	Reveal       map[string]string `json:"reveal"` // "A"/"B" -> revision_id
}

// RunStatusReq queries the current status of a Run by WorkspaceID and RunID.
type RunStatusReq struct {
	WorkspaceID string `json:"workspace_id"`
	RunID       string `json:"run_id"`
}

// Config configures the isolated engine HTTP-over-UDS server and its peer clients.
type Config struct {
	Identity                  *serviceauth.Identity
	KeysClient                *keysengine.Client
	GuardClient               *serviceauth.UDSClient
	EgressClient              *serviceauth.UDSClient
	SandboxdClient            *serviceauth.UDSClient
	CoreClient                *serviceauth.UDSClient
	DB                        *dal.DB
	DataDir                   string
	InstanceID                string
	MaxThinkIterations        int
	MaxConcurrentRunsPerAgent int
	QueueWaitTTL              time.Duration
	CharBudget                int
	ApprovalTTL               time.Duration
	BlockChoiceTTL            time.Duration
	PluginCacheTTL            time.Duration
	RequireAuditOnTransition  bool
	GuardTimeout              time.Duration // F-402 per-GP Guard timeout ceiling (default 2s)
	ExpirySweepInterval       time.Duration // F-314 background expiry sweep interval (default 5s)
	RetryBaseDelay            time.Duration // F-321 retry backoff base delay (default 50ms)
	MaxRunActiveOverride      time.Duration // Optional test override for F-318 active time budget
	MaxRunWallOverride        time.Duration // Optional test override for F-318 wall-clock lifetime budget
	FailCheckpointForTest     func() error
	FailIdempotencyForTest    func() error
	FailSimulateWriteForTest  func() error
	CustomProofVerify         pluginhost.ProofVerifyFunc
	Now                       func() time.Time
	Logger                    *obs.Logger
}

type activeRunHandle struct {
	workspaceID string
	agentID     string
	cancel      context.CancelFunc
}

type blockPauseContext struct {
	gp             rpc.GuardPoint
	stage          string
	maskedText     string
	rawText        string
	destination    string
	modelBlock     *rpc.RuntimeBlock
	toolCall       *rpc.PlannedToolCall
	toolBlock      *rpc.RuntimeBlock
	gp4Proof       *rpc.VerdictProof
	remainingCalls []rpc.PlannedToolCall
}

type runState struct {
	mu                      sync.Mutex
	runID                   string
	workspaceID             string
	agentID                 string
	triggerID               string
	triggerKind             string
	channelKind             string
	actorAccountID          string
	isTestRun               bool
	provenance              manifest.Provenance
	sanitizedUserInput      string
	spec                    *rpc.AgentRuntimeSpec
	wakeupPolicy            *approval.PolicyRuleSet
	policyWakeupVerdict     string
	pendingLivePolicy       *approval.PolicyRuleSet
	status                  string
	terminationReason       string
	priorApprovalStatus     string
	responseText            string
	steps                   []rpc.StepRecord
	transitions             []RunTransition
	invalidTransitionCount  int
	stepSeq                 int
	pendingApproval         *rpc.PendingApproval
	guardBlocks             int
	startedAt               time.Time
	finishedAt              time.Time
	wallClockDeadline       time.Time
	activeDuration          time.Duration
	activeResumedAt         time.Time
	estimatedCostKRW        float64
	expiringSoonSent        bool
	consecutiveToolFailures int
	disallowedToolCalls     int
	toolCallHashSeq         []string
	succeededWriteHashes    map[string]bool
	outputChunkCounts       map[string]int
	integrationHintedHosts  map[string]bool
	ownerSources            []string
	actionSeq               int
	promptTokens            int
	outputTokens            int
	externalReadMark        bool
	sensitiveReadMark       bool
	maxDataClass               manifest.DataClass
	memoryCandidates           []string
	structuredMemoryCandidates []rpc.MemoryCandidate
	filteredInstructions       []rpc.FilteredInstruction
	simulatedActions           []rpc.SimulatedAction
	wouldRequireApprovals      []rpc.WouldApproveRecord
	contextUsedItemIDs         []string
	contextDroppedCounts       map[string]int
	contextIndexStateID        string
	sourceConnectionIDs        []string
	originRefIDs               []string
	usedPluginIDs              []string
	sandboxUsed             bool
	runKeyCreated           bool
	cleanedUp               bool
	leaseGeneration         int64

	// Checkpoint state for paused runs (waiting_approval / blocked, QA-06).
	messages          []rpc.ChatMessage
	iteration         int
	pendingCalls      []rpc.PlannedToolCall
	pendingBlock      rpc.RuntimeBlock
	pendingActionKind manifest.ActionKind
	pendingHost       string
	pendingDest       string
	pendingGP4Proof   *rpc.VerdictProof
	blockPause        *blockPauseContext
}

// Server is DuckDuck's isolated engine role server (CP-19..CP-22, CP-27, CP-36).
type Server struct {
	id         *serviceauth.Identity
	keys       *keysengine.Client
	guard      *serviceauth.UDSClient
	egress     *serviceauth.UDSClient
	sandboxd   *serviceauth.UDSClient
	core       *serviceauth.UDSClient
	db         *dal.DB
	dataDir    string
	instanceID string
	localDEK      []byte
	pluginHost    *pluginhost.Host
	pluginStorage *pluginstorage.Store
	grants        *approval.GrantStore

	maxIter                  int
	maxConcurrentPerAgent    int
	queueWaitTTL             time.Duration
	charBudget               int
	approvalTTL              time.Duration
	blockChoiceTTL           time.Duration
	requireAuditOnTransition bool
	guardTimeout             time.Duration
	retryBaseDelay           time.Duration
	maxRunActiveOverride     time.Duration
	maxRunWallOverride       time.Duration
	failCheckpointForTest    func() error
	failIdempotencyForTest   func() error
	failSimulateWriteForTest func() error
	nowFn                    func() time.Time
	logger                   *obs.Logger

	bgCtx    context.Context
	bgCancel context.CancelFunc
	usageSem chan struct{}
	usageWG  sync.WaitGroup

	mu                    sync.RWMutex
	pausedAgents          map[string]string
	activeCancels         map[string]*activeRunHandle
	runs                  map[string]*runState
	agentSemaphores       map[string]chan struct{}
	idempotency           map[string]*IdempotencyRecord
	agentDailyRuns        map[string]int
	agentDailyCost        map[string]float64
	agentActionHits       map[string][]time.Time
	agentBlockHits        map[string][]time.Time
	consecutiveFailedRuns map[string]int
}

// NewServer constructs a configured engine Server, restores persisted grants/pauses,
// and recovers any non-terminal Run checkpoints (F-307, F-312).
func NewServer(cfg Config) (*Server, error) {
	if cfg.Identity == nil {
		return nil, fmt.Errorf("%w: Identity is required", ErrInvalidRequest)
	}
	maxIter := cfg.MaxThinkIterations
	if maxIter <= 0 {
		maxIter = DefaultMaxThinkIterations
	}
	maxConc := cfg.MaxConcurrentRunsPerAgent
	if maxConc <= 0 {
		maxConc = DefaultMaxConcurrentRunsPerAgent
	}
	queueTTL := cfg.QueueWaitTTL
	if queueTTL <= 0 {
		queueTTL = DefaultQueueWaitTTL
	}
	// F-911: Keep CharBudget = 0 when not explicitly overridden so ctxpack computes
	// 40% of ModelMaxInputTokens (fallback 4096 tokens * 4 chars). Explicit >0 overrides it.
	charBudget := cfg.CharBudget
	approvalTTL := cfg.ApprovalTTL
	if approvalTTL <= 0 {
		approvalTTL = DefaultApprovalTTL
	}
	blockTTL := cfg.BlockChoiceTTL
	if blockTTL <= 0 {
		blockTTL = DefaultBlockChoiceTTL
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	instID := strings.TrimSpace(cfg.InstanceID)
	if instID == "" {
		instID = "engine-" + randomID()
	}

	localDEK, err := loadOrCreateEngineLocalKey(cfg.DataDir)
	if err != nil {
		return nil, fmt.Errorf("engine: init local state key: %w", err)
	}

	ph := pluginhost.New(pluginhost.Config{
		EgressClient:    cfg.EgressClient,
		SandboxdClient:  cfg.SandboxdClient,
		CoreClient:      cfg.CoreClient,
		KeysClient:      cfg.KeysClient,
		VerifyCacheTTL:  cfg.PluginCacheTTL,
		Now:             nowFn,
		CustomProofFunc: cfg.CustomProofVerify,
	})

	bgCtx, bgCancel := context.WithCancel(context.Background())

	logger := cfg.Logger
	if logger == nil {
		logger = obs.NewLogger(io.Discard, "engine", "engine")
	}

	retryBase := cfg.RetryBaseDelay
	if retryBase <= 0 {
		retryBase = 50 * time.Millisecond
	}

	srv := &Server{
		id:                       cfg.Identity,
		keys:                     cfg.KeysClient,
		guard:                    cfg.GuardClient,
		egress:                   cfg.EgressClient,
		sandboxd:                 cfg.SandboxdClient,
		core:                     cfg.CoreClient,
		db:                       cfg.DB,
		dataDir:                  cfg.DataDir,
		instanceID:               instID,
		localDEK:                 localDEK,
		pluginHost:               ph,
		grants:                   approval.NewGrantStore(),
		maxIter:                  maxIter,
		maxConcurrentPerAgent:    maxConc,
		queueWaitTTL:             queueTTL,
		charBudget:               charBudget,
		approvalTTL:              approvalTTL,
		blockChoiceTTL:           blockTTL,
		requireAuditOnTransition: cfg.RequireAuditOnTransition,
		guardTimeout:             cfg.GuardTimeout,
		retryBaseDelay:           retryBase,
		maxRunActiveOverride:     cfg.MaxRunActiveOverride,
		maxRunWallOverride:       cfg.MaxRunWallOverride,
		failCheckpointForTest:    cfg.FailCheckpointForTest,
		failIdempotencyForTest:   cfg.FailIdempotencyForTest,
		failSimulateWriteForTest: cfg.FailSimulateWriteForTest,
		nowFn:                    nowFn,
		logger:                   logger,
		bgCtx:                    bgCtx,
		bgCancel:                 bgCancel,
		usageSem:                 make(chan struct{}, 64),
		pausedAgents:             make(map[string]string),
		activeCancels:            make(map[string]*activeRunHandle),
		runs:                     make(map[string]*runState),
		agentSemaphores:          make(map[string]chan struct{}),
		idempotency:              make(map[string]*IdempotencyRecord),
		agentDailyRuns:           make(map[string]int),
		agentDailyCost:           make(map[string]float64),
		agentActionHits:          make(map[string][]time.Time),
		agentBlockHits:           make(map[string][]time.Time),
		consecutiveFailedRuns:    make(map[string]int),
	}

	ps, err := pluginstorage.New(pluginstorage.Config{
		KeysClient: cfg.KeysClient,
		DB:         cfg.DB,
		DataDir:    cfg.DataDir,
		LocalKey:   localDEK,
		GuardCheck: func(ctx context.Context, req rpc.GuardCheckReq) (*rpc.GuardCheckResp, error) {
			if srv.guard == nil {
				return nil, nil
			}
			return srv.callGuardCheck(ctx, req)
		},
		OnItemWithheld: func(ctx context.Context, wsID, pluginID, agentID, key string) {
			refs := []string{"plugin:" + pluginID}
			if agentID != "" {
				refs = append(refs, "agent:"+agentID)
			}
			if key != "" {
				refs = append(refs, "key:"+key)
			}
			srv.appendAuditBestEffort(ctx, rpc.AuditAppendReq{
				WorkspaceID: wsID,
				ChainScope:  "workspace",
				EventKind:   "plugin_storage_item_withheld",
				ActorKind:   "role",
				TargetRefs:  refs,
				Result:      "denied",
			})
		},
		Now: nowFn,
	})
	if err != nil {
		bgCancel()
		return nil, fmt.Errorf("engine: init plugin storage: %w", err)
	}
	srv.pluginStorage = ps

	if err := srv.loadEngineMeta(); err != nil {
		bgCancel()
		return nil, err
	}
	if err := srv.loadIdempotencyRecords(); err != nil {
		bgCancel()
		return nil, err
	}
	if _, err := srv.RecoverOnStartup(bgCtx); err != nil {
		bgCancel()
		return nil, err
	}
	srv.startExpirySweepLoop(bgCtx, cfg.ExpirySweepInterval)
	return srv, nil
}

// Close cancels the engine's detached lifecycle context cleanly on shutdown.
func (s *Server) Close() {
	if s.bgCancel != nil {
		s.bgCancel()
	}
	s.usageWG.Wait()
}

// PluginStorage returns the engine's D-71 isolated plugin storage store (F-615/F-652).
func (s *Server) PluginStorage() *pluginstorage.Store {
	return s.pluginStorage
}

// GrantStore returns the engine's approval grant store (site_until, this_run, approved_recipients).
func (s *Server) GrantStore() *approval.GrantStore {
	return s.grants
}

// InvalidatePluginCache evicts cached core plugin-check verdicts for pluginID (OD-160).
func (s *Server) InvalidatePluginCache(pluginID string) {
	s.pluginHost.InvalidatePlugin(pluginID)
}

// LiftAgentPause clears an emergency-stop pause for (workspaceID, agentID).
// An empty agentID (or "*") lifts a workspace-wide emergency-stop pause.
func (s *Server) LiftAgentPause(workspaceID, agentID string) {
	s.mu.Lock()
	if agentID == "" || agentID == "*" {
		delete(s.pausedAgents, pauseKey(workspaceID, "*"))
	} else {
		delete(s.pausedAgents, pauseKey(workspaceID, agentID))
	}
	s.mu.Unlock()
	_ = s.persistEngineMeta()
}

// Handler returns the HTTP handler exposing all F-828 authenticated engine routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle(RouteRunTrigger, serviceauth.RequireCaller(s.id, ActionRunTrigger, http.HandlerFunc(s.handleTrigger)))
	mux.Handle(RouteRunResume, serviceauth.RequireCaller(s.id, ActionRunResume, http.HandlerFunc(s.handleResume)))
	mux.Handle(RouteRunEmergencyStop, serviceauth.RequireCaller(s.id, ActionRunEmergencyStop, http.HandlerFunc(s.handleEmergencyStop)))
	mux.Handle(RouteRunTest, serviceauth.RequireCaller(s.id, ActionRunTest, http.HandlerFunc(s.handleTestRun)))
	mux.Handle(RouteRunCompare, serviceauth.RequireCaller(s.id, ActionRunCompare, http.HandlerFunc(s.handleCompare)))
	mux.Handle(RouteRunStatus, serviceauth.RequireCaller(s.id, ActionRunStatus, http.HandlerFunc(s.handleStatus)))
	mux.Handle(RouteAgentUnpause, serviceauth.RequireCaller(s.id, ActionAgentUnpause, http.HandlerFunc(s.handleAgentUnpause)))
	mux.Handle(RouteAgentPurge, serviceauth.RequireCaller(s.id, ActionAgentPurge, http.HandlerFunc(s.handleAgentPurge)))
	mux.Handle(RoutePluginInvalidate, serviceauth.RequireCaller(s.id, ActionPluginInvalidate, http.HandlerFunc(s.handlePluginInvalidate)))
	mux.Handle(RoutePluginStorageOp, serviceauth.RequireCaller(s.id, ActionPluginStorageOp, http.HandlerFunc(s.handlePluginStorageOp)))
	mux.Handle(RoutePluginStoragePurge, serviceauth.RequireCaller(s.id, ActionPluginStoragePurge, http.HandlerFunc(s.handlePluginStoragePurge)))
	mux.Handle(RouteIdentityRevoke, serviceauth.RequireCaller(s.id, ActionIdentityRevoke, http.HandlerFunc(s.handleIdentityRevoke)))
	mux.HandleFunc(RouteHealthz, s.handleHealthz)
	return mux
}

// ListenAndServeUDS binds a 0600-permissioned Unix Domain Socket and serves until ctx is cancelled.
func (s *Server) ListenAndServeUDS(ctx context.Context, socketPath string) error {
	ln, err := serviceauth.ListenUDS(socketPath)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()
	select {
	case <-ctx.Done():
		s.Close()
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return <-errCh
	case err := <-errCh:
		s.Close()
		return err
	}
}

// --- HTTP Handlers ---

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "role": string(serviceauth.RoleEngine)})
}

func (s *Server) handleTrigger(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.TriggerRunReq
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	resp, err := s.TriggerRun(r.Context(), req)
	if err != nil {
		writeRunError(w, resp, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleTestRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.TriggerRunReq
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	resp, err := s.TestRun(r.Context(), req)
	if err != nil {
		writeRunError(w, resp, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleResume(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.ResumeRunReq
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	resp, err := s.ResumeRun(r.Context(), req)
	if err != nil {
		writeRunError(w, resp, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleEmergencyStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.EmergencyStopReq
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	resp, err := s.EmergencyStop(r.Context(), req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleCompare(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req CompareRunReq
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	resp, err := s.CompareRuns(r.Context(), req)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, ErrInvalidRequest) {
			status = http.StatusBadRequest
		} else if errors.Is(err, ErrGuardUnavailable) {
			status = http.StatusServiceUnavailable
		}
		writeError(w, status, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	var req RunStatusReq
	switch r.Method {
	case http.MethodGet:
		req.WorkspaceID = r.URL.Query().Get("workspace_id")
		req.RunID = r.URL.Query().Get("run_id")
	case http.MethodPost:
		if err := decodeJSONBody(r, &req); err != nil {
			writeError(w, http.StatusBadRequest, err)
			return
		}
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	resp, err := s.GetRunStatus(r.Context(), req)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, ErrRunNotFound) {
			status = http.StatusNotFound
		}
		writeError(w, status, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAgentUnpause(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.AgentUnpauseReq
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	if strings.TrimSpace(req.WorkspaceID) == "" {
		writeError(w, http.StatusBadRequest, fmt.Errorf("%w: workspace_id is required", ErrInvalidRequest))
		return
	}
	s.LiftAgentPause(req.WorkspaceID, req.AgentID)
	writeJSON(w, http.StatusOK, rpc.AgentUnpauseResp{Unpaused: true})
}

func (s *Server) handleAgentPurge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.AgentPurgeReq
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	resp, err := s.PurgeAgent(r.Context(), req)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, ErrInvalidRequest) {
			status = http.StatusBadRequest
		}
		writeError(w, status, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// PurgeAgent removes all in-memory and persisted engine state scoped to (workspace_id, agent_id)
// during F-103 agent cascade deletion: runs, checkpoints, pauses, guard-block counters, daily
// run/cost counters, action-rate windows, consecutive failure counters, idempotency records,
// approval grants, and D-71 plugin storage items.
func (s *Server) PurgeAgent(ctx context.Context, req rpc.AgentPurgeReq) (*rpc.AgentPurgeResp, error) {
	wsID := strings.TrimSpace(req.WorkspaceID)
	agentID := strings.TrimSpace(req.AgentID)
	if wsID == "" || agentID == "" {
		return nil, fmt.Errorf("%w: workspace_id and agent_id are required", ErrInvalidRequest)
	}

	pKey := pauseKey(wsID, agentID)
	dailyPrefix := wsID + "|" + agentID + "|"

	var cancels []context.CancelFunc
	var runsToPurge []*runState
	purgedRunIDs := make(map[string]struct{})

	s.mu.Lock()
	for runID, h := range s.activeCancels {
		if h.workspaceID == wsID && h.agentID == agentID {
			cancels = append(cancels, h.cancel)
			delete(s.activeCancels, runID)
		}
	}
	for runID, st := range s.runs {
		if st.workspaceID == wsID && st.agentID == agentID {
			runsToPurge = append(runsToPurge, st)
			purgedRunIDs[runID] = struct{}{}
			delete(s.runs, runID)
		}
	}
	delete(s.pausedAgents, pKey)
	delete(s.agentBlockHits, pKey)
	delete(s.agentActionHits, pKey)
	delete(s.agentSemaphores, pKey)
	for k := range s.agentDailyRuns {
		if strings.HasPrefix(k, dailyPrefix) {
			delete(s.agentDailyRuns, k)
		}
	}
	for k := range s.agentDailyCost {
		if strings.HasPrefix(k, dailyPrefix) {
			delete(s.agentDailyCost, k)
		}
	}
	for k := range s.consecutiveFailedRuns {
		if strings.HasPrefix(k, dailyPrefix) {
			delete(s.consecutiveFailedRuns, k)
		}
	}
	idemDeleted := false
	for k, rec := range s.idempotency {
		if rec != nil && rec.WorkspaceID == wsID {
			if _, ok := purgedRunIDs[rec.RunID]; ok {
				delete(s.idempotency, k)
				idemDeleted = true
			}
		}
	}
	s.mu.Unlock()

	for _, cancel := range cancels {
		cancel()
	}
	for _, st := range runsToPurge {
		st.mu.Lock()
		if !isTerminalStatus(st.status) {
			st.status = StatusStopped
			st.terminationReason = ReasonPlatformStopped
			if st.finishedAt.IsZero() {
				st.finishedAt = s.nowFn().UTC()
			}
		}
		st.mu.Unlock()
		s.cleanupTerminalRun(st)
	}

	s.grants.PurgeAgent(wsID, agentID)
	if s.pluginStorage != nil {
		_, _ = s.pluginStorage.Purge(ctx, rpc.PluginStoragePurgeReq{
			Scope:       "agent",
			WorkspaceID: wsID,
			AgentID:     agentID,
		})
	}
	_ = s.persistEngineMeta()
	if idemDeleted {
		_ = s.persistIdempotencyRecords()
	}

	return &rpc.AgentPurgeResp{PurgedRuns: len(runsToPurge)}, nil
}

func (s *Server) handlePluginInvalidate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.PluginInvalidateReq
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	s.InvalidatePluginCache(req.PluginID)
	writeJSON(w, http.StatusOK, rpc.PluginInvalidateResp{Invalidated: true})
}

func (s *Server) handlePluginStorageOp(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.PluginStorageOpReq
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	resp, err := s.PluginStorageOp(r.Context(), req)
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, pluginstorage.ErrInvalidRequest):
			status = http.StatusBadRequest
		case errors.Is(err, pluginstorage.ErrSecretStorageForbidden):
			status = http.StatusForbidden
		case errors.Is(err, pluginstorage.ErrQuotaExceeded):
			status = http.StatusRequestEntityTooLarge
		}
		if resp != nil {
			writeJSON(w, status, resp)
			return
		}
		writeError(w, status, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handlePluginStoragePurge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.PluginStoragePurgeReq
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	resp, err := s.PluginStoragePurge(r.Context(), req)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, pluginstorage.ErrInvalidRequest) {
			status = http.StatusBadRequest
		}
		writeError(w, status, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleIdentityRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req rpc.IdentityRevokeReq
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	role := strings.TrimSpace(req.Role)
	if role == "" {
		writeError(w, http.StatusBadRequest, fmt.Errorf("%w: role is required", ErrInvalidRequest))
		return
	}
	s.id.RevokeRole(serviceauth.Role(role))
	writeJSON(w, http.StatusOK, rpc.IdentityRevokeResp{
		Role:      role,
		Revoked:   true,
		RevokedAt: s.nowFn().UTC(),
	})
}

// PluginStorageOp executes get|put|delete|list on the engine's isolated D-71 plugin store (F-615).
func (s *Server) PluginStorageOp(ctx context.Context, req rpc.PluginStorageOpReq) (*rpc.PluginStorageOpResp, error) {
	if s.pluginStorage == nil {
		return &rpc.PluginStorageOpResp{OK: false, Error: "plugin storage unavailable"}, errors.New("engine: plugin storage unavailable")
	}
	return s.pluginStorage.Op(ctx, req)
}

// PluginStoragePurge executes 3-scope purge (plugin|agent|workspace) on D-71 plugin storage (F-652).
func (s *Server) PluginStoragePurge(ctx context.Context, req rpc.PluginStoragePurgeReq) (*rpc.PluginStoragePurgeResp, error) {
	if s.pluginStorage == nil {
		return nil, errors.New("engine: plugin storage unavailable")
	}
	return s.pluginStorage.Purge(ctx, req)
}

// --- Core Engine Operations ---

// TestRun executes a Run strictly in dry-run Test Mode (OD-43):
// ALL write Actions are simulated with zero external side effects, while reads
// still execute through Guard.
func (s *Server) TestRun(ctx context.Context, req rpc.TriggerRunReq) (*rpc.TriggerRunResp, error) {
	req.IsTestRun = true
	return s.TriggerRun(ctx, req)
}

// CompareRuns executes two agent revisions on identical input in dry-run mode
// and returns randomized blind A/B outputs (F-151).
func (s *Server) CompareRuns(ctx context.Context, req CompareRunReq) (*CompareRunResp, error) {
	if req.WorkspaceID == "" || req.AgentID == "" || req.RevisionA == nil || req.RevisionB == nil {
		return nil, fmt.Errorf("%w: workspace_id, agent_id, revision_a, and revision_b are required", ErrInvalidRequest)
	}
	prov := req.Provenance
	if prov == "" {
		prov = manifest.ProvenanceOwner
	}

	reqA := rpc.TriggerRunReq{
		WorkspaceID:    req.WorkspaceID,
		AgentID:        req.AgentID,
		RevisionID:     req.RevisionA.RevisionID,
		TriggerKind:    "user_request",
		InputText:      req.InputText,
		Provenance:     prov,
		IsTestRun:      true,
		ActorAccountID: req.ActorAccountID,
		AgentSnapshot:  req.RevisionA,
	}
	reqB := rpc.TriggerRunReq{
		WorkspaceID:    req.WorkspaceID,
		AgentID:        req.AgentID,
		RevisionID:     req.RevisionB.RevisionID,
		TriggerKind:    "user_request",
		InputText:      req.InputText,
		Provenance:     prov,
		IsTestRun:      true,
		ActorAccountID: req.ActorAccountID,
		AgentSnapshot:  req.RevisionB,
	}

	type runOut struct {
		revID string
		resp  *rpc.TriggerRunResp
		err   error
	}
	chA := make(chan runOut, 1)
	chB := make(chan runOut, 1)
	go func() {
		r, err := s.TriggerRun(ctx, reqA)
		chA <- runOut{revID: req.RevisionA.RevisionID, resp: r, err: err}
	}()
	go func() {
		r, err := s.TriggerRun(ctx, reqB)
		chB <- runOut{revID: req.RevisionB.RevisionID, resp: r, err: err}
	}()

	outA := <-chA
	outB := <-chB
	if outA.err != nil {
		return nil, outA.err
	}
	if outB.err != nil {
		return nil, outB.err
	}

	// Cryptographically randomize A/B assignment for blind evaluation (F-151).
	var randByte [1]byte
	_, _ = rand.Read(randByte[:])
	swapped := (randByte[0] & 1) == 1

	first, second := outA, outB
	if swapped {
		first, second = outB, outA
	}

	return &CompareRunResp{
		ComparisonID: "cmp_" + randomID(),
		Candidates: []BlindCandidate{
			{
				Label:        "A",
				ResponseText: first.resp.ResponseText,
				Status:       first.resp.Status,
				LatencyMs:    first.resp.LatencyMs,
				PromptTokens: first.resp.PromptTokens,
				OutputTokens: first.resp.OutputTokens,
				GuardBlocks:  first.resp.GuardBlocks,
				Steps:        first.resp.Steps,
			},
			{
				Label:        "B",
				ResponseText: second.resp.ResponseText,
				Status:       second.resp.Status,
				LatencyMs:    second.resp.LatencyMs,
				PromptTokens: second.resp.PromptTokens,
				OutputTokens: second.resp.OutputTokens,
				GuardBlocks:  second.resp.GuardBlocks,
				Steps:        second.resp.Steps,
			},
		},
		Reveal: map[string]string{
			"A": first.revID,
			"B": second.revID,
		},
	}, nil
}

// GetRunStatus returns the current snapshot of a Run.
func (s *Server) GetRunStatus(_ context.Context, req RunStatusReq) (*rpc.TriggerRunResp, error) {
	if req.RunID == "" {
		return nil, fmt.Errorf("%w: run_id is required", ErrInvalidRequest)
	}
	s.mu.RLock()
	st, ok := s.runs[req.RunID]
	s.mu.RUnlock()
	if !ok || (req.WorkspaceID != "" && st.workspaceID != req.WorkspaceID) {
		return nil, ErrRunNotFound
	}
	return s.snapshot(st), nil
}

// EmergencyStop pauses the target agent (or whole workspace if agent_id is empty)
// and immediately cancels all active Run contexts and pending paused runs (< 100ms, QA-07).
func (s *Server) EmergencyStop(ctx context.Context, req rpc.EmergencyStopReq) (*rpc.EmergencyStopResp, error) {
	if req.WorkspaceID == "" {
		return nil, fmt.Errorf("%w: workspace_id is required", ErrInvalidRequest)
	}
	now := s.nowFn()
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "emergency_stop"
	}

	var cancels []context.CancelFunc
	var pausedToStop []*runState

	// Step 1: Mark paused FIRST (0 new runs accepted) & collect active/paused runs.
	s.mu.Lock()
	if req.AgentID == "" {
		s.pausedAgents[pauseKey(req.WorkspaceID, "*")] = reason
	} else {
		s.pausedAgents[pauseKey(req.WorkspaceID, req.AgentID)] = reason
	}
	for _, h := range s.activeCancels {
		if h.workspaceID == req.WorkspaceID && (req.AgentID == "" || h.agentID == req.AgentID) {
			cancels = append(cancels, h.cancel)
		}
	}
	for _, st := range s.runs {
		if st.workspaceID == req.WorkspaceID && (req.AgentID == "" || st.agentID == req.AgentID) {
			pausedToStop = append(pausedToStop, st)
		}
	}
	s.mu.Unlock()

	// Step 2: Cancel all active in-flight run contexts immediately (sub-millisecond).
	stopped := 0
	for _, cancel := range cancels {
		cancel()
		stopped++
	}

	// Step 3: Transition any waiting_approval / waiting_takeover / blocked / queued runs to stopped & release their Run keys.
	for _, st := range pausedToStop {
		st.mu.Lock()
		isWaiting := st.status == StatusWaitingApproval || st.status == StatusWaitingTakeover || st.status == StatusBlocked || st.status == StatusQueued
		if isWaiting {
			st.status = StatusStopped
			st.terminationReason = "emergency_stop"
			st.finishedAt = now
			st.responseText = "긴급 정지 요청으로 실행이 중단되었어요."
			if st.pendingApproval != nil && (st.pendingApproval.Status == "pending" || st.pendingApproval.Status == "open") {
				st.pendingApproval.Status = "cancelled"
			}
			st.appendStepLocked("record", "skipped", "stopped by emergency stop: "+reason, "", false, now, now)
			stopped++
		}
		st.mu.Unlock()
		if isWaiting {
			s.cleanupTerminalRun(st)
		}
	}

	_ = s.persistEngineMeta()

	// Best-effort audit record (must not block emergency stop responsiveness).
	s.appendAuditBestEffort(ctx, rpc.AuditAppendReq{
		WorkspaceID: req.WorkspaceID,
		ChainScope:  "scoped",
		EventKind:   "emergency_stop",
		ActorKind:   "role",
		TargetRefs:  []string{req.AgentID},
		Result:      "ok",
	})

	return &rpc.EmergencyStopResp{
		StoppedRuns: stopped,
		StoppedAt:   now,
	}, nil
}

// TriggerRun executes the full 9-stage DuckDuck Flow detached from caller HTTP cancellation (F-307):
// Trigger -> Intake Guard (GP-1) -> Context (GP-2) -> Think (GP-3) ->
// Action Guard (GP-4) -> Act (GP-5/Sandbox) -> Result (GP-6) -> Respond (GP-7) -> Record (GP-8).
func (s *Server) TriggerRun(ctx context.Context, req rpc.TriggerRunReq) (*rpc.TriggerRunResp, error) {
	if req.WorkspaceID == "" || req.AgentID == "" || req.AgentSnapshot == nil {
		return nil, fmt.Errorf("%w: workspace_id, agent_id, and agent_snapshot are required", ErrInvalidRequest)
	}
	if s.isAgentPaused(req.WorkspaceID, req.AgentID) {
		return nil, ErrAgentPaused
	}

	now := s.nowFn()
	runID := strings.TrimSpace(req.RunID)
	if runID == "" {
		runID = newUUID()
	}
	triggerKind := strings.TrimSpace(req.TriggerKind)
	if triggerKind == "" {
		triggerKind = "user_request"
	}

	// Enforce provenance boundary (TH-41, OD-09): webhook & watch are ALWAYS external.
	prov := req.Provenance
	if triggerKind == "webhook" || triggerKind == "condition_watch" || triggerKind == "watch" {
		prov = manifest.ProvenanceExternal
	} else if !prov.Valid() {
		prov = manifest.ProvenanceExternal
	}

	// F-318: Enforce agent daily run cap before creating a new Run.
	budgets := ResolveBudgets(req.AgentSnapshot.Budgets)
	if s.maxRunWallOverride > 0 {
		budgets.MaxWallClock = s.maxRunWallOverride
	}
	if _, ok := s.checkAndIncrementAgentDailyRun(req.WorkspaceID, req.AgentID, budgets, now); !ok {
		return nil, fmt.Errorf("%w: agent daily run cap (%d/day) reached", ErrBudgetExceeded, budgets.AgentDailyRuns)
	}
	if s.getAgentDailyCost(req.WorkspaceID, req.AgentID, now) >= budgets.AgentDailyCostKRW {
		return nil, fmt.Errorf("%w: agent daily cost cap (%.0f KRW) reached", ErrBudgetExceeded, budgets.AgentDailyCostKRW)
	}

	channelKind := strings.TrimSpace(req.ChannelKind)
	if channelKind == "" && req.AgentSnapshot != nil {
		channelKind = strings.TrimSpace(req.AgentSnapshot.ChannelKind)
	}
	if channelKind == "" {
		channelKind = rpc.ChannelInApp
	}

	var ownerSources []string
	if prov == manifest.ProvenanceOwner && strings.TrimSpace(req.InputText) != "" {
		ownerSources = append(ownerSources, req.InputText)
	}

	st := &runState{
		runID:                  runID,
		workspaceID:            req.WorkspaceID,
		agentID:                req.AgentID,
		triggerID:              strings.TrimSpace(req.TriggerID),
		triggerKind:            triggerKind,
		channelKind:            channelKind,
		actorAccountID:         req.ActorAccountID,
		isTestRun:              req.IsTestRun,
		provenance:             prov,
		spec:                   req.AgentSnapshot,
		status:                 "",
		startedAt:              now,
		wallClockDeadline:      now.Add(budgets.MaxWallClock),
		succeededWriteHashes:   make(map[string]bool),
		outputChunkCounts:      make(map[string]int),
		integrationHintedHosts: make(map[string]bool),
		ownerSources:           ownerSources,
		externalReadMark:       prov == manifest.ProvenanceExternal,
		maxDataClass:           manifest.DataClassC0,
		leaseGeneration:        1,
	}

	// F-306 / F-307: Transition "" -> queued and persist initial checkpoint BEFORE registering!
	st.mu.Lock()
	if err := s.transitionRunLocked(s.bgCtx, st, StatusQueued, "trigger_accepted", "platform"); err != nil {
		st.mu.Unlock()
		return s.snapshot(st), err
	}
	st.mu.Unlock()

	s.mu.Lock()
	s.runs[runID] = st
	s.mu.Unlock()

	type runOutcome struct {
		resp *rpc.TriggerRunResp
		err  error
	}
	doneCh := make(chan runOutcome, 1)

	// CRITICAL F-307 INVARIANT: Run execution context is derived from engine-owned s.bgCtx,
	// NEVER from HTTP request ctx, so client disconnect or closing the browser NEVER cancels the Run!
	go func() {
		resp, err := s.executeRunDetached(st, req)
		if req.Async {
			s.notifyCoreRunUpdate(st)
		}
		doneCh <- runOutcome{resp: resp, err: err}
	}()

	if req.Async {
		return s.snapshot(st), nil
	}

	select {
	case out := <-doneCh:
		return out.resp, out.err
	case <-ctx.Done():
		// Caller disconnected while detached Run continues running in background (F-307 MUST NOT 4)!
		// Notify core once the detached Run finishes so UI/chat history stay up-to-date.
		go func() {
			<-doneCh
			s.notifyCoreRunUpdate(st)
		}()
		return s.snapshot(st), nil
	}
}

func (s *Server) executeRunDetached(st *runState, req rpc.TriggerRunReq) (*rpc.TriggerRunResp, error) {
	runCtx, cancel := context.WithCancel(s.bgCtx)
	s.registerActiveRun(st.runID, st.workspaceID, st.agentID, cancel)
	defer func() {
		cancel()
		s.unregisterActiveRun(st.runID)
		st.mu.Lock()
		s.pauseActiveTimerLocked(st, s.nowFn().UTC())
		term := isTerminalStatus(st.status)
		if term && st.finishedAt.IsZero() {
			st.finishedAt = s.nowFn()
		}
		st.mu.Unlock()
		if term {
			s.cleanupTerminalRun(st)
			s.recordRunTerminalOutcome(s.bgCtx, st)
		} else {
			st.mu.Lock()
			_ = s.persistCheckpointLocked(s.bgCtx, st)
			st.mu.Unlock()
		}
	}()

	// F-305 MUST 5: Per-agent concurrency cap (default 3); excess runs wait in `queued` up to 30m.
	sem := s.agentSemaphore(st.workspaceID, st.agentID)
	waitTimer := time.NewTimer(s.queueWaitTTL)
	select {
	case sem <- struct{}{}:
		waitTimer.Stop()
		defer func() { <-sem }()
	case <-waitTimer.C:
		st.mu.Lock()
		_ = s.transitionRunLocked(runCtx, st, StatusExpired, "queue_wait_expired", "limit")
		st.terminationReason = "queue_wait_expired"
		st.responseText = "실행 대기열에서 30분 이상 기다려 실행이 만료되었어요."
		st.appendStepLocked("trigger", StepSkipped, "run expired waiting in agent concurrency queue (F-305/F-306)", "", false, s.nowFn(), s.nowFn())
		st.mu.Unlock()
		return s.snapshot(st), nil
	case <-runCtx.Done():
		st.mu.Lock()
		_ = s.transitionRunLocked(s.bgCtx, st, StatusStopped, "cancelled_while_queued", "user")
		st.terminationReason = "cancelled_while_queued"
		st.mu.Unlock()
		return s.snapshot(st), runCtx.Err()
	}

	// F-305 MUST 9 / TC-305-14: Re-check agent pause state right before queued -> running!
	if s.isAgentPaused(st.workspaceID, st.agentID) {
		st.mu.Lock()
		_ = s.transitionRunLocked(runCtx, st, StatusStopped, "agent_paused_while_queued", "platform")
		st.terminationReason = "agent_paused_while_queued"
		st.responseText = "대기 중 에이전트가 일시 정지되어 실행을 시작하지 않고 멈췄어요."
		st.appendStepLocked("trigger", StepSkipped, "agent paused before queued run started (TC-305-14)", "", false, s.nowFn(), s.nowFn())
		st.mu.Unlock()
		return s.snapshot(st), ErrAgentPaused
	}

	st.mu.Lock()
	if err := s.transitionRunLocked(runCtx, st, StatusRunning, "slot_acquired", "engine"); err != nil {
		st.mu.Unlock()
		return s.snapshot(st), err
	}
	s.resumeActiveTimerLocked(st, s.nowFn().UTC())
	st.mu.Unlock()

	runID := st.runID
	triggerKind := st.triggerKind
	prov := st.provenance

	// --- Stage 1: Trigger (CP-20) ---
	stage1Start := s.nowFn()
	// OD-07: automated triggers cannot wake an L0 agent.
	if triggerKind != "user_request" && !req.IsTestRun {
		eff := approval.EffectiveAutonomy(req.AgentSnapshot.AutonomyLevel, req.AgentSnapshot.WorkspaceCap, req.AgentSnapshot.AutonomyLevel)
		if eff == manifest.AutonomyL0 {
			st.mu.Lock()
			_ = s.transitionRunLocked(runCtx, st, StatusStopped, "autonomy_l0_automated_trigger", "platform")
			st.terminationReason = "autonomy_l0"
			st.responseText = "현재 자율 수준이 L0(수동 전용)으로 설정되어 있어 자동 트리거 실행을 멈췄어요."
			st.appendStepLocked("trigger", "skipped", "automated trigger rejected at L0 autonomy (OD-07)", "", false, stage1Start, s.nowFn())
			st.mu.Unlock()
			return s.snapshot(st), nil
		}
	}

	// Create ephemeral Run Key via keys role (OD-156: engine never unwraps Run keys!).
	if s.keys == nil {
		st.mu.Lock()
		_ = s.transitionRunLocked(runCtx, st, StatusFailed, "keys_unavailable", "platform")
		st.appendStepLocked("trigger", "failed", "keys client unavailable", "", false, stage1Start, s.nowFn())
		st.mu.Unlock()
		return s.snapshot(st), ErrKeysUnavailable
	}
	if _, err := s.keys.CreateRunKey(runCtx, runID); err != nil {
		st.mu.Lock()
		_ = s.transitionRunLocked(runCtx, st, statusForError(err), "run_key_create_failed", "platform")
		st.appendStepLocked("trigger", "failed", "create run key failed: "+err.Error(), "", false, stage1Start, s.nowFn())
		st.mu.Unlock()
		return s.snapshot(st), fmt.Errorf("%w: %v", ErrKeysUnavailable, err)
	}
	st.mu.Lock()
	st.runKeyCreated = true
	if cid := strings.TrimSpace(req.ConversationID); cid != "" {
		appendUniqueStringLocked(&st.originRefIDs, "conv:"+cid)
	}
	if tid := strings.TrimSpace(req.TriggerID); tid != "" {
		appendUniqueStringLocked(&st.originRefIDs, "trigger:"+tid)
	}
	st.appendStepLocked("trigger", "succeeded", fmt.Sprintf("accepted %s trigger (provenance=%s, test=%t)", triggerKind, prov, req.IsTestRun), "", false, stage1Start, s.nowFn())
	st.mu.Unlock()

	if err := s.checkCancelledOrPaused(runCtx, st); err != nil {
		return s.snapshot(st), err
	}

	// --- Stage 2: Intake Guard (GP-1 + active custom guard blocks) ---
	stage2Start := s.nowFn()
	intakeStepID := st.nextStepID("intake_guard")
	intakeRules := pluginhost.CollectGuardRules(req.AgentSnapshot.Blocks, manifest.SlotIntakeGuard)
	gp1Resp, err := s.callGuardCheck(runCtx, rpc.GuardCheckReq{
		GP:          rpc.GP1,
		WorkspaceID: req.WorkspaceID,
		AgentID:     req.AgentID,
		RunID:       runID,
		StepID:      intakeStepID,
		Provenance:  prov,
		Content:     req.InputText,
		ExtraRules:  intakeRules,
	})
	if err != nil {
		st.mu.Lock()
		st.terminationReason = ReasonFault
		_ = s.transitionRunLocked(runCtx, st, statusForError(err), ReasonFault, "platform")
		st.appendStepWithIDLocked(intakeStepID, "intake_guard", "failed", "guard GP-1 failed (fail-closed): "+err.Error(), "", false, stage2Start, s.nowFn())
		st.mu.Unlock()
		return s.snapshot(st), err
	}
	if gp1Resp.Verdict == rpc.VerdictBlock {
		st.mu.Lock()
		st.guardBlocks++
		st.terminationReason = ReasonRejected
		isTestRun := st.isTestRun
		_ = s.transitionRunLocked(runCtx, st, StatusStopped, ReasonRejected, "platform")
		st.responseText = "입력 내용에서 보안 규칙 위반이 감지되어 실행을 차단했어요. 민감정보나 위험한 지시를 제거한 뒤 다시 시도해 주세요."
		st.appendStepWithIDLocked(intakeStepID, "intake_guard", "blocked", "intake blocked by GP-1", gp1Resp.Verdict, false, stage2Start, s.nowFn())
		st.mu.Unlock()
		if !isTestRun {
			s.recordAgentGuardBlock(runCtx, req.WorkspaceID, req.AgentID, runID, extractGuardRuleID(gp1Resp.Findings, "guard.gp1.block"))
		}
		return s.snapshot(st), nil
	}
	sanitizedInput := req.InputText
	if gp1Resp.SanitizedText != "" || gp1Resp.Verdict == rpc.VerdictMask {
		sanitizedInput = gp1Resp.SanitizedText
	}
	st.mu.Lock()
	st.sanitizedUserInput = sanitizedInput
	if gp1Resp.InjectionTaint {
		st.externalReadMark = true
	}
	if gp1Resp.DataClass.Valid() {
		st.maxDataClass = ctxpack.MaxDataClass(st.maxDataClass, gp1Resp.DataClass)
	}
	// OD-77: user's own prompt does NOT set SensitiveReadMark; only external trigger input with D-C2+ does.
	if prov == manifest.ProvenanceExternal && ctxpack.IsSensitiveDataClass(gp1Resp.DataClass) {
		st.sensitiveReadMark = true
	}
	st.appendStepWithIDLocked(intakeStepID, "intake_guard", "succeeded", "GP-1 intake check passed", gp1Resp.Verdict, false, stage2Start, s.nowFn())
	st.mu.Unlock()

	if err := s.checkCancelledOrPaused(runCtx, st); err != nil {
		return s.snapshot(st), err
	}

	// --- Stage 3: Context Packing (CP-36, GP-2, F-911, F-914, F-470, OD-141) ---
	stage3Start := s.nowFn()
	ctxStepID := st.nextStepID("context")
	packed, err := ctxpack.Pack(runCtx, guardAdapter{s: s}, ctxpack.PackRequest{
		WorkspaceID:           req.WorkspaceID,
		AgentID:               req.AgentID,
		RunID:                 runID,
		StepID:                ctxStepID,
		TriggerKind:           triggerKind,
		QueryText:             sanitizedInput,
		ModelMaxInputTokens:   req.AgentSnapshot.ModelMaxInputTokens,
		ChatHistoryLoadFailed: req.AgentSnapshot.ChatHistoryLoadFailed,
		KnowledgeSearchFailed: req.AgentSnapshot.KnowledgeSearchFailed,
		Blocks:                req.AgentSnapshot.Blocks,
		ChatHistory:           req.AgentSnapshot.ChatHistory,
		PriorSummary:          req.AgentSnapshot.PriorSummary,
		KnowledgeSnippets:     req.AgentSnapshot.KnowledgeSnippets,
		MemorySnippets:        req.AgentSnapshot.MemorySnippets,
		ExtraRules:            intakeRules,
		CharBudget:            s.charBudget,
	})
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			st.mu.Lock()
			st.terminationReason = ReasonFault
			_ = s.transitionRunLocked(runCtx, st, statusForError(err), ReasonFault, "platform")
			st.appendStepWithIDLocked(ctxStepID, "context", "failed", "context GP-2 packing cancelled: "+err.Error(), "", false, stage3Start, s.nowFn())
			st.mu.Unlock()
			return s.snapshot(st), err
		}
		if triggerKind == "user_request" {
			// OD-141 / F-308 / F-911: Missing prior context or GP-2 failure on user conversation stops
			// cleanly with canonical ReasonMissingPriorHistory and 0 Model calls!
			st.mu.Lock()
			st.terminationReason = ReasonMissingPriorHistory
			st.contextIndexStateID = req.AgentSnapshot.KnowledgeIndexStateID
			if packed != nil {
				st.contextDroppedCounts = copyIntMap(packed.DroppedCounts)
			}
			_ = s.transitionRunLocked(runCtx, st, StatusStopped, ReasonMissingPriorHistory, "platform")
			st.responseText = "앞 대화를 불러오지 못해 안전을 위해 실행을 멈췄어요. 다시 시도해 주세요."
			st.appendStepWithIDLocked(ctxStepID, "context", "failed", "context GP-2 packing failed (fail-closed, OD-141): "+err.Error(), "", false, stage3Start, s.nowFn())
			st.mu.Unlock()
			return s.snapshot(st), fmt.Errorf("%w: %v", ErrGuardUnavailable, err)
		}
		// OD-141: Non-user_request (schedule/webhook/condition_watch) continues degraded with 0 unguarded snippets!
		degradedDropped := map[string]int{"gp2_error": 1}
		if packed != nil && len(packed.DroppedCounts) > 0 {
			degradedDropped = copyIntMap(packed.DroppedCounts)
		}
		packed = &ctxpack.PackResult{
			DroppedCounts:       degradedDropped,
			MissingPriorHistory: true,
			DegradedReasons:     []string{"gp2_unavailable"},
		}
	}

	// OD-141: ChatHistoryLoadFailed or MissingPriorHistory on user_request stops before Think (0 Model calls).
	if triggerKind == "user_request" && (req.AgentSnapshot.ChatHistoryLoadFailed || packed.MissingPriorHistory) {
		st.mu.Lock()
		st.terminationReason = ReasonMissingPriorHistory
		st.contextIndexStateID = req.AgentSnapshot.KnowledgeIndexStateID
		st.contextDroppedCounts = copyIntMap(packed.DroppedCounts)
		st.responseText = "앞 대화를 불러오지 못해 안전을 위해 실행을 멈췄어요. 다시 시도해 주세요."
		st.appendStepWithIDLocked(ctxStepID, "context", StepSkipped, "prior chat history unavailable; stopped before Think (OD-141)", "", false, stage3Start, s.nowFn())
		_ = s.transitionRunLocked(runCtx, st, StatusStopped, ReasonMissingPriorHistory, "platform")
		st.mu.Unlock()
		return s.snapshot(st), nil
	}

	st.mu.Lock()
	if packed.ExternalReadMark {
		st.externalReadMark = true
	}
	if packed.SensitiveReadMark {
		st.sensitiveReadMark = true
	}
	for _, sn := range packed.Snippets {
		if sn.DataClass.Valid() {
			st.maxDataClass = ctxpack.MaxDataClass(st.maxDataClass, sn.DataClass)
		}
	}
	st.contextUsedItemIDs = slices.Clone(packed.UsedItemIDs)
	st.contextDroppedCounts = copyIntMap(packed.DroppedCounts)
	st.contextIndexStateID = req.AgentSnapshot.KnowledgeIndexStateID
	for _, id := range packed.UsedItemIDs {
		appendUniqueStringLocked(&st.originRefIDs, id)
	}
	// F-906 / OD-52: Track connection references from knowledge blocks contributing snippets.
	if len(packed.KnowledgeSnippets) > 0 {
		for _, ksn := range packed.KnowledgeSnippets {
			if connID := findBlockConnectionID(req.AgentSnapshot.Blocks, ksn.BlockID, ksn.ID); connID != "" {
				appendUniqueStringLocked(&st.sourceConnectionIDs, connID)
			}
		}
	}
	st.guardBlocks += packed.DroppedBlocked
	ctxSummary := fmt.Sprintf("packed %d snippets (chat=%d pref=%d ref=%d know=%d, %d chars)",
		len(packed.Snippets), len(packed.ChatSnippets), len(packed.PreferenceMemories),
		len(packed.ReferenceMemories), len(packed.KnowledgeSnippets), packed.TotalChars)
	if len(packed.DegradedReasons) > 0 {
		ctxSummary += " [degraded: " + strings.Join(packed.DegradedReasons, ", ") + "]"
	}
	st.appendStepWithIDLocked(ctxStepID, "context", "succeeded", ctxSummary, rpc.VerdictAllow, false, stage3Start, s.nowFn())
	// Assemble deterministic 7-layer instruction hierarchy (CP-19, OD-09, F-203, F-908, F-911).
	st.messages = assembler.AssemblePacked(req.AgentSnapshot, sanitizedInput, prov, assembler.ReferenceContext{
		ChatSnippets:          packed.ChatSnippets,
		PreferenceMemories:    packed.PreferenceMemories,
		ReferenceMemories:     packed.ReferenceMemories,
		KnowledgeSnippets:     packed.KnowledgeSnippets,
		KnowledgeSearchFailed: req.AgentSnapshot.KnowledgeSearchFailed,
	})
	_ = s.persistCheckpointLocked(runCtx, st)
	st.mu.Unlock()

	// --- Stages 4..9: Think -> Action Guard -> Act -> Result -> Respond -> Record ---
	return s.executeThinkLoop(runCtx, st)
}

// ResumeRun resumes a paused Run in waiting_approval or blocked status (QA-06, QA-20, OD-43, OD-129, OD-152).
// Execution is detached from HTTP cancellation so client disconnect cannot abort an approved action (F-307).
func (s *Server) ResumeRun(ctx context.Context, req rpc.ResumeRunReq) (*rpc.TriggerRunResp, error) {
	if req.WorkspaceID == "" || req.RunID == "" || req.ApprovalID == "" {
		return nil, fmt.Errorf("%w: workspace_id, run_id, and approval_id are required", ErrInvalidRequest)
	}

	s.mu.RLock()
	st, ok := s.runs[req.RunID]
	s.mu.RUnlock()
	if !ok || st.workspaceID != req.WorkspaceID {
		return nil, ErrRunNotFound
	}

	// If agent was emergency-stopped while waiting, transition cleanly to stopped.
	if s.isAgentPaused(st.workspaceID, st.agentID) {
		st.mu.Lock()
		if !isTerminalStatus(st.status) {
			_ = s.transitionRunLocked(s.bgCtx, st, StatusStopped, "agent_paused", "platform")
			st.terminationReason = "agent_paused"
			st.finishedAt = s.nowFn()
			st.responseText = "긴급 정지로 에이전트가 일시 정지되어 대기 중이던 작업을 중단했어요."
			if st.pendingApproval != nil && (st.pendingApproval.Status == "pending" || st.pendingApproval.Status == "open") {
				st.pendingApproval.Status = "cancelled"
			}
		}
		st.mu.Unlock()
		s.cleanupTerminalRun(st)
		return s.snapshot(st), ErrAgentPaused
	}

	type resumeOutcome struct {
		resp *rpc.TriggerRunResp
		err  error
	}
	doneCh := make(chan resumeOutcome, 1)
	go func() {
		resp, err := s.executeResumeDetached(st, req)
		doneCh <- resumeOutcome{resp: resp, err: err}
	}()

	select {
	case out := <-doneCh:
		return out.resp, out.err
	case <-ctx.Done():
		go func() {
			<-doneCh
			s.notifyCoreRunUpdate(st)
		}()
		return s.snapshot(st), nil
	}
}

func (s *Server) executeResumeDetached(st *runState, req rpc.ResumeRunReq) (*rpc.TriggerRunResp, error) {
	runCtx, cancel := context.WithCancel(s.bgCtx)
	s.registerActiveRun(st.runID, st.workspaceID, st.agentID, cancel)
	defer func() {
		cancel()
		s.unregisterActiveRun(st.runID)
		st.mu.Lock()
		s.pauseActiveTimerLocked(st, s.nowFn().UTC())
		term := isTerminalStatus(st.status)
		if term && st.finishedAt.IsZero() {
			st.finishedAt = s.nowFn()
		}
		st.mu.Unlock()
		if term {
			s.cleanupTerminalRun(st)
			s.recordRunTerminalOutcome(s.bgCtx, st)
		} else {
			st.mu.Lock()
			_ = s.persistCheckpointLocked(s.bgCtx, st)
			st.mu.Unlock()
		}
	}()

	now := s.nowFn()
	decision := strings.ToLower(strings.TrimSpace(req.Decision))

	st.mu.Lock()
	st.priorApprovalStatus = ""
	if st.status != StatusWaitingApproval && st.status != StatusBlocked {
		st.mu.Unlock()
		return s.snapshot(st), ErrRunNotPaused
	}
	pending := st.pendingApproval
	if pending == nil || pending.ApprovalID != req.ApprovalID {
		st.mu.Unlock()
		return s.snapshot(st), ErrApprovalMismatch
	}
	if !pending.ExpiresAt.IsZero() && now.After(pending.ExpiresAt) {
		pending.Status = "expired"
		st.priorApprovalStatus = "expired"
		_ = s.transitionRunLocked(runCtx, st, StatusExpired, "approval_expired", "limit")
		st.terminationReason = "approval_expired"
		st.responseText = "승인 대기 시간이 만료되어 실행을 종료했어요. 필요하시면 다시 요청해 주세요."
		st.appendStepLocked("action_guard", StepSkipped, "pending approval/choice expired", "", false, now, now)
		st.mu.Unlock()
		return s.snapshot(st), nil
	}

	// Reject or cancel stops the run cleanly.
	if decision == "reject" || decision == "cancel" {
		if decision == "cancel" {
			pending.Status = "cancelled"
			st.priorApprovalStatus = "cancelled"
		} else {
			pending.Status = "rejected"
			st.priorApprovalStatus = "rejected"
		}
		reasonCode := "user_rejected"
		if pending.Kind == "policy_changed_approval" {
			reasonCode = "policy_changed"
		}
		_ = s.transitionRunLocked(runCtx, st, StatusStopped, reasonCode, "user")
		st.terminationReason = reasonCode
		st.responseText = "사용자 요청으로 대기 중이던 작업을 취소했어요."
		st.appendStepLocked("action_guard", StepSkipped, "user rejected or cancelled pending action", "", false, now, now)
		st.mu.Unlock()
		return s.snapshot(st), nil
	}

	kind := pending.Kind
	st.mu.Unlock()

	if kind == "guard_block_choice" {
		return s.resumeGuardBlockChoice(runCtx, st, req, decision)
	}
	return s.resumeApproval(runCtx, st, req, decision)
}

func (s *Server) resumeApproval(ctx context.Context, st *runState, req rpc.ResumeRunReq, decision string) (*rpc.TriggerRunResp, error) {
	if decision != "approve" && decision != "edit" {
		return s.snapshot(st), fmt.Errorf("%w: %q", ErrUnknownDecision, req.Decision)
	}

	st.mu.Lock()
	pending := st.pendingApproval
	if len(st.pendingCalls) == 0 {
		st.mu.Unlock()
		return s.snapshot(st), ErrRunNotPaused
	}
	tc := st.pendingCalls[0]
	block := st.pendingBlock
	actionKind := st.pendingActionKind
	host := st.pendingHost
	dest := st.pendingDest
	extMark := st.externalReadMark
	sensMark := st.sensitiveReadMark
	spec := st.spec

	scope := strings.ToLower(strings.TrimSpace(req.Scope))
	if scope == "" {
		scope = approval.ScopeOnce
	}

	// Enforce allowed_scopes strictly (D-93: always-approve only permits "once"!).
	if !slices.Contains(pending.AllowedScopes, scope) {
		st.mu.Unlock()
		if pending.AlwaysApprove {
			return s.snapshot(st), fmt.Errorf("%w: got scope %q", approval.ErrAlwaysApproveOnly, scope)
		}
		return s.snapshot(st), fmt.Errorf("%w: scope %q not in %v", approval.ErrDisallowedScope, scope, pending.AllowedScopes)
	}

	// Canonical SHA-256 ArgsHash verification (OD-43, QA-20, AC-313-13).
	if decision == "approve" {
		// Verify both stored call args and pending approval snapshot args have NOT been mutated.
		if !approval.VerifyArgsHash(pending.ArgsHash, tc.Arguments) || !approval.VerifyArgsHash(pending.ArgsHash, pending.ParsedArgs) {
			s.reissueOnArgsMismatchLocked(st, pending, tc, block, dest, actionKind)
			st.mu.Unlock()
			return s.snapshot(st), approval.ErrArgsHashMismatch
		}
		// If caller supplied arguments in EditedText alongside "approve", verify canonical hash matches!
		if strings.TrimSpace(req.EditedText) != "" {
			var supplied map[string]any
			if err := json.Unmarshal([]byte(req.EditedText), &supplied); err != nil || !approval.VerifyArgsHash(pending.ArgsHash, supplied) {
				s.reissueOnArgsMismatchLocked(st, pending, tc, block, dest, actionKind)
				st.mu.Unlock()
				return s.snapshot(st), approval.ErrArgsHashMismatch
			}
		}
	} else {
		// decision == "edit": owner explicitly edited arguments; parse and re-verify via GP-4 (OD-43).
		var editedArgs map[string]any
		if err := json.Unmarshal([]byte(req.EditedText), &editedArgs); err != nil {
			st.mu.Unlock()
			return s.snapshot(st), fmt.Errorf("%w: edited_text must be valid JSON object: %v", ErrInvalidRequest, err)
		}
		tc.Arguments = editedArgs
		st.pendingCalls[0] = tc
		pending.ParsedArgs = deepCopyMap(editedArgs)
		pending.ArgsHash = approval.ArgsHash(editedArgs)
	}

	// F-307 / F-313 (OD-129, OD-137, OD-139): Compare pinned Policy vs current live Policy on wakeup!
	if pending.Kind == "policy_changed_approval" {
		// User explicitly chose to continue after an incomparable Policy change:
		// merge both prohibitions & drop effective autonomy to L0 for the rest of the Run (OD-139, TC-307-11).
		pinnedPol := effectivePolicyLocked(st)
		livePol := pinnedPol
		if st.pendingLivePolicy != nil {
			livePol = *st.pendingLivePolicy
		} else if req.LivePolicy != nil && !req.LivePolicy.ReadFailed {
			livePol = policyFromRPC(req.LivePolicy, pinnedPol)
		}
		merged := approval.MergeIncomparablePolicies(pinnedPol, livePol)
		st.wakeupPolicy = &merged
		st.policyWakeupVerdict = string(approval.WakeupIncomparable) + "_merged_l0"
		st.pendingLivePolicy = nil
		// If the merged PolicyDont now prohibits this pending action, block immediately!
		if matchesPolicyList(merged.PolicyDont, tc.ToolName, actionKind, dest, true) {
			pending.Status = "rejected"
			st.priorApprovalStatus = "rejected"
			_ = s.transitionRunLocked(ctx, st, StatusStopped, "policy_changed", "platform")
			st.terminationReason = "Policy가 바뀜"
			st.responseText = "변경된 정책(Policy가 바뀜)에 따라 승인 요청된 작업을 실행하지 않고 중단했어요."
			st.appendStepLocked("action_guard", StepSkipped, "action prohibited by merged wakeup policy (OD-139)", "", false, s.nowFn(), s.nowFn())
			st.mu.Unlock()
			return s.snapshot(st), nil
		}
	} else if req.LivePolicy != nil {
		pinnedPol := effectivePolicyLocked(st)
		if req.LivePolicy.ReadFailed {
			// Fail-closed (AC-313-12, TC-307-10): close prior approval as closed_used & ask fresh once-only confirmation.
			s.issuePolicyChangedApprovalLocked(st, pending, tc, block, dest, actionKind, nil, []rpc.PolicyDiffItem{{
				Field:  "live_policy",
				Pinned: fmt.Sprintf("%s", pinnedPol.AutonomyLevel),
				Live:   "unreadable (fail-closed)",
			}}, "현재 적용 중인 Policy를 읽지 못해 안전을 위해 다시 확인이 필요해요 (OD-129).")
			st.mu.Unlock()
			return s.snapshot(st), nil
		}
		livePol := policyFromRPC(req.LivePolicy, pinnedPol)
		verdict, diffs := approval.CompareWakeupPolicies(pinnedPol, livePol)
		st.policyWakeupVerdict = string(verdict)
		switch verdict {
		case approval.WakeupIncomparable:
			// Mixed tightening & relaxation -> fail-closed: close as closed_used & request fresh confirmation (AC-307-9).
			s.issuePolicyChangedApprovalLocked(st, pending, tc, block, dest, actionKind, &livePol, diffs, "승인을 기다리는 동안 Policy에 완화와 강화가 함께 변경되어 다시 확인이 필요해요 (OD-129).")
			st.mu.Unlock()
			return s.snapshot(st), nil
		case approval.WakeupStricterCurrent:
			// Adopt tightened live policy (keeping pinned RevisionID & BrainVersionID unchanged, AC-307-6).
			cpPol := livePol
			st.wakeupPolicy = &cpPol
			if matchesPolicyList(cpPol.PolicyDont, tc.ToolName, actionKind, dest, true) {
				// AC-313-11: tightened live policy now forbids this action -> stop cleanly without executing!
				pending.Status = "rejected"
				st.priorApprovalStatus = "rejected"
				_ = s.transitionRunLocked(ctx, st, StatusStopped, "policy_changed", "platform")
				st.terminationReason = "Policy가 바뀜"
				st.responseText = "Policy가 바뀌어 승인한 일을 실행하지 않았어요."
				st.appendStepLocked("action_guard", StepSkipped, "action prohibited by tightened live policy on wakeup (AC-313-11)", "", false, s.nowFn(), s.nowFn())
				st.mu.Unlock()
				return s.snapshot(st), nil
			}
		case approval.WakeupStricterPinned:
			// Keep pinned policy; never retroactively relax (AC-307-7).
		}
	}

	// Validate site_until custom TTL ceiling (<= 7d, OD-88, AC-313-8) BEFORE mutating state.
	siteGrantTTL := approval.MaxSiteGrantTTL
	if scope == approval.ScopeSiteUntil && req.SiteGrantTTLSecs > 0 {
		customTTL := time.Duration(req.SiteGrantTTLSecs) * time.Second
		if customTTL > approval.MaxSiteGrantTTL {
			st.mu.Unlock()
			return s.snapshot(st), approval.ErrGrantTTLExceeded
		}
		siteGrantTTL = customTTL
	}

	approvedHash := pending.ArgsHash
	approvedStepID := pending.StepID
	isTestRun := st.isTestRun
	st.mu.Unlock()

	// Re-check guard GP-4 right before execution (fresh proof + current guard rules).
	if _, err := approval.CanonicalJSON(tc.Arguments); err != nil {
		return s.snapshot(st), fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	gp4Content := pluginhost.CanonicalActionContent(pluginhost.ToolExecRequest{
		WorkspaceID: st.workspaceID,
		AgentID:     st.agentID,
		RunID:       st.runID,
		StepID:      approvedStepID,
		Block:       block,
		ToolName:    tc.ToolName,
		Destination: dest,
		Arguments:   tc.Arguments,
	})
	actionGuardRules := pluginhost.CollectGuardRules(spec.Blocks, manifest.SlotActionGuard)
	recheckProv := st.provenance
	if decision == "edit" {
		recheckProv = manifest.ProvenanceOwner
	}
	gp4Resp, err := s.callGuardCheck(ctx, rpc.GuardCheckReq{
		GP:             rpc.GP4,
		WorkspaceID:    st.workspaceID,
		AgentID:        st.agentID,
		RunID:          st.runID,
		StepID:         approvedStepID,
		Provenance:     recheckProv,
		Destination:    dest,
		ToolName:       tc.ToolName,
		ActionKind:     actionKind,
		Approved:       true,
		AllowedDomains: effectiveAllowedDomains(st),
		OwnerSources:   append([]string(nil), st.ownerSources...),
		ExternalRead:   extMark,
		DataGradeCap:   block.DataGradeCap,
		Content:        gp4Content,
		ExtraRules:     actionGuardRules,
	})
	if err != nil {
		st.mu.Lock()
		st.terminationReason = ReasonFault
		st.status = statusForError(err)
		st.mu.Unlock()
		return s.snapshot(st), err
	}
	if gp4Resp.Verdict == rpc.VerdictBlock {
		st.mu.Lock()
		st.guardBlocks++
		if st.isTestRun {
			st.pendingApproval = nil
			st.terminationReason = ReasonRejected
			st.responseText = "시험 실행 중 보안 가드(GP-4)에 의해 작업이 차단되었어요."
			_ = s.transitionRunLocked(ctx, st, StatusStopped, "gp4_blocked_test_run", "platform")
			st.mu.Unlock()
			return s.snapshot(st), nil
		}
		st.status = StatusBlocked
		remaining := cloneToolCalls(st.pendingCalls[1:])
		tcCopy := cloneToolCall(tc)
		blkCopy := block
		s.setBlockChoiceLocked(st, approvedStepID, "action_guard", rpc.GP4, gp4Resp.SanitizedText, gp4Content, dest, gp4Resp.Findings, nil, &tcCopy, &blkCopy, nil, remaining)
		st.mu.Unlock()
		s.recordAgentGuardBlock(ctx, st.workspaceID, st.agentID, st.runID, extractGuardRuleID(gp4Resp.Findings, "guard.gp4.block"))
		return s.snapshot(st), nil
	}
	if gp4Resp.Proof == nil {
		st.mu.Lock()
		st.status = StatusFailed
		st.mu.Unlock()
		return s.snapshot(st), fmt.Errorf("%w: missing GP-4 proof on resume", ErrGuardUnavailable)
	}

	// If owner edited args and guard masked/transformed them, require fresh approval card (OD-43).
	if decision == "edit" && gp4Resp.Verdict == rpc.VerdictMask {
		if maskedArgs, ok := extractArgsFromGP4Sanitized(tc, block, gp4Resp.SanitizedText); ok {
			now := s.nowFn()
			st.mu.Lock()
			pending.Status = "rejected"
			st.pendingCalls[0].Arguments = maskedArgs
			st.pendingApproval = &rpc.PendingApproval{
				ApprovalID:      "apr_" + randomID(),
				WorkspaceID:     st.workspaceID,
				RunID:           st.runID,
				StepID:          approvedStepID,
				AgentID:         st.agentID,
				AgentName:       spec.AgentName,
				ToolName:        tc.ToolName,
				ActionKind:      string(actionKind),
				Destination:     dest,
				ParsedArgs:      deepCopyMap(maskedArgs),
				ArgsHash:        approval.ArgsHash(maskedArgs),
				Reason:          "edited arguments were transformed by guard GP-4; re-confirmation required (OD-43)",
				AlwaysApprove:   pending.AlwaysApprove,
				AllowedScopes:   pending.AllowedScopes,
				Kind:            "approval",
				Status:          "pending",
				GuardRule:       extractGuardRuleID(gp4Resp.Findings, "guard.gp4.mask"),
				GuardStage:      string(rpc.GP4),
				MaskedPreview:   truncatePreview(gp4Resp.SanitizedText, 400),
				OutboundSummary: buildOutboundSummary(tc.ToolName, dest, actionKind, block.RiskTier),
				RiskLevel:       riskLevelForAction(block.RiskTier, pending.AlwaysApprove),
				CreatedAt:       now,
				ExpiresAt:       now.Add(s.approvalTTL),
			}
			st.status = StatusWaitingApproval
			st.responseText = fmt.Sprintf("수정하신 '%s' 도구 인자에서 민감정보가 가려져 다시 한 번 확인이 필요해요. 승인 카드에서 내용을 확인해 주세요.", displayToolName(tc.ToolName, block))
			st.mu.Unlock()
			return s.snapshot(st), nil
		}
	}

	// Align NFKC-normalized GP-4 payload cleanly so pluginhost/sandboxd/egress hashes match Proof.RequestHash.
	if gp4Resp.Verdict == rpc.VerdictAllow && gp4Resp.SanitizedText != "" && gp4Resp.SanitizedText != gp4Content {
		if decision == "edit" || pluginhost.IsWebReadTool(tc.ToolName, block) {
			alignToolCallWithGP4(&tc, &dest, block, gp4Resp.SanitizedText)
			if newHost := approval.NormalizeHost(dest); newHost != "" {
				host = newHost
			}
			approvedHash = approval.ArgsHash(tc.Arguments)
		}
	}

	// Record approved recipient & scoped grants (NEVER persist grants on test runs, F-313 MUST NOT 7).
	if !isTestRun {
		grantsChanged := false
		if approval.IsExternalSendKind(actionKind) && dest != "" {
			s.grants.ApproveRecipient(st.workspaceID, st.agentID, dest)
			grantsChanged = true
		}
		switch scope {
		case approval.ScopeThisRun:
			s.grants.AddThisRunGrant(approval.ThisRunGrant{
				RunID:             st.runID,
				ToolName:          tc.ToolName,
				ActionKind:        actionKind,
				Destination:       dest,
				WithExternalRead:  extMark,
				WithSensitiveRead: sensMark,
			})
		case approval.ScopeSiteUntil:
			now := s.nowFn()
			if err := s.grants.AddSiteGrant(approval.SiteGrant{
				WorkspaceID: st.workspaceID,
				AgentID:     st.agentID,
				ToolName:    tc.ToolName,
				ActionKind:  actionKind,
				Host:        host,
				Destination: dest,
				CreatedAt:   now,
				ExpiresAt:   now.Add(siteGrantTTL),
			}); err != nil {
				return s.snapshot(st), err
			}
			grantsChanged = true
		case approval.ScopeAlways:
			if err := s.grants.AddAlwaysGrant(approval.AlwaysGrant{
				WorkspaceID: st.workspaceID,
				AgentID:     st.agentID,
				ToolName:    tc.ToolName,
				ActionKind:  actionKind,
				Host:        host,
				Destination: dest,
				CreatedAt:   s.nowFn(),
			}); err != nil {
				return s.snapshot(st), err
			}
			grantsChanged = true
		}
		if grantsChanged {
			_ = s.persistEngineMeta()
		}
	}

	// Final pre-execution canonical ArgsHash check immediately before Act (QA-20, AC-313-13).
	if !approval.VerifyArgsHash(approvedHash, tc.Arguments) {
		st.mu.Lock()
		s.reissueOnArgsMismatchLocked(st, pending, tc, block, dest, actionKind)
		st.mu.Unlock()
		return s.snapshot(st), approval.ErrArgsHashMismatch
	}

	st.mu.Lock()
	if decision == "edit" {
		pending.Status = "approved_edited"
		st.priorApprovalStatus = "approved_edited"
	} else {
		pending.Status = "approved"
		st.priorApprovalStatus = "approved"
	}
	st.pendingApproval = nil
	st.expiringSoonSent = false
	if err := s.transitionRunLocked(ctx, st, StatusRunning, "approval_granted", "user"); err != nil {
		st.mu.Unlock()
		return s.snapshot(st), err
	}
	s.resumeActiveTimerLocked(st, s.nowFn().UTC())
	remaining := cloneToolCalls(st.pendingCalls[1:])
	st.pendingCalls = nil
	st.mu.Unlock()

	// Execute the approved action through Stage 6 (Act) + Stage 7 (Result).
	paused, err := s.executeSingleAction(ctx, st, tc, block, dest, approvedStepID, gp4Resp.Proof, remaining)
	if err != nil || paused {
		return s.snapshot(st), err
	}

	// Process any remaining planned tool calls from the same Think iteration.
	if len(remaining) > 0 {
		paused, err := s.processToolCalls(ctx, st, remaining)
		if err != nil || paused {
			return s.snapshot(st), err
		}
	}

	// Continue Think -> Respond -> Record loop.
	return s.executeThinkLoop(ctx, st)
}

func (s *Server) resumeGuardBlockChoice(ctx context.Context, st *runState, req rpc.ResumeRunReq, decision string) (*rpc.TriggerRunResp, error) {
	if decision != "mask_and_send" && decision != "edit" {
		return s.snapshot(st), fmt.Errorf("%w: %q for guard_block_choice", ErrUnknownDecision, req.Decision)
	}

	st.mu.Lock()
	bp := st.blockPause
	pending := st.pendingApproval
	if bp == nil || pending == nil {
		st.mu.Unlock()
		return s.snapshot(st), ErrRunNotPaused
	}
	candidateText := bp.maskedText
	prov := st.provenance
	if decision == "edit" {
		candidateText = req.EditedText
		prov = manifest.ProvenanceOwner
	}
	gp := bp.gp
	stage := bp.stage
	stepID := pending.StepID
	spec := st.spec
	dest := bp.destination
	var tcCopy rpc.PlannedToolCall
	var blkCopy rpc.RuntimeBlock
	hasTool := bp.toolCall != nil && bp.toolBlock != nil
	if hasTool {
		tcCopy = cloneToolCall(*bp.toolCall)
		blkCopy = *bp.toolBlock
	}
	remaining := cloneToolCalls(bp.remainingCalls)
	st.mu.Unlock()

	// For action_guard (GP-4) / act (GP-5), apply masked/edited payload onto the tool call first
	// so re-checking Guard inspects exact CanonicalActionContent and produces a matching Proof!
	checkContent := candidateText
	if (stage == "action_guard" || stage == "act") && hasTool {
		if applyGP4TextToToolCall(&tcCopy, blkCopy, candidateText) {
			dest = resolveActionDestination(tcCopy, blkCopy)
			if dest == "" {
				dest = bp.destination
			}
			checkContent = pluginhost.CanonicalActionContent(pluginhost.ToolExecRequest{
				WorkspaceID: st.workspaceID,
				AgentID:     st.agentID,
				RunID:       st.runID,
				StepID:      stepID,
				Block:       blkCopy,
				ToolName:    tcCopy.ToolName,
				Destination: dest,
				Arguments:   tcCopy.Arguments,
			})
		}
	}

	// Re-check through guard at the paused GuardPoint.
	var extraRules []rpc.ExtraGuardRule
	switch gp {
	case rpc.GP4:
		extraRules = pluginhost.CollectGuardRules(spec.Blocks, manifest.SlotActionGuard)
	case rpc.GP7:
		extraRules = pluginhost.CollectGuardRules(spec.Blocks, manifest.SlotRespond)
	}
	checkResp, err := s.callGuardCheck(ctx, rpc.GuardCheckReq{
		GP:             gp,
		WorkspaceID:    st.workspaceID,
		AgentID:        st.agentID,
		RunID:          st.runID,
		StepID:         stepID,
		Provenance:     prov,
		Destination:    dest,
		ChannelKind:    st.channelKind,
		AllowedDomains: effectiveAllowedDomains(st),
		Content:        checkContent,
		ExtraRules:     extraRules,
	})
	if err != nil {
		st.mu.Lock()
		st.terminationReason = ReasonFault
		st.status = statusForError(err)
		st.mu.Unlock()
		return s.snapshot(st), err
	}
	if checkResp.Verdict == rpc.VerdictBlock {
		st.mu.Lock()
		st.guardBlocks++
		isTest := st.isTestRun
		if isTest {
			st.pendingApproval = nil
			st.terminationReason = ReasonRejected
			st.responseText = fmt.Sprintf("시험 실행 중 보안 가드(%s)에 의해 차단되었어요.", gp)
			_ = s.transitionRunLocked(ctx, st, StatusStopped, "guard_blocked_test_run", "platform")
			st.mu.Unlock()
			return s.snapshot(st), nil
		}
		bp.maskedText = checkResp.SanitizedText
		bp.rawText = checkContent
		if st.pendingApproval != nil {
			st.pendingApproval.GuardRule = extractGuardRuleID(checkResp.Findings, st.pendingApproval.GuardRule)
			st.pendingApproval.MaskedPreview = buildMaskedPreview(stage, checkResp.SanitizedText)
		}
		st.responseText = buildBlockChoiceResponseText(stage, gp, tcCopy.ToolName, blkCopy)
		st.mu.Unlock()
		s.recordAgentGuardBlock(ctx, st.workspaceID, st.agentID, st.runID, extractGuardRuleID(checkResp.Findings, "guard."+strings.ToLower(string(gp))+".block"))
		return s.snapshot(st), nil
	}

	finalText := checkResp.SanitizedText
	if finalText == "" {
		finalText = checkContent
	}

	st.mu.Lock()
	// F-307 / OD-139: Apply wakeup policy tightening when resuming from blocked choice too.
	if req.LivePolicy != nil && !req.LivePolicy.ReadFailed {
		pinnedPol := effectivePolicyLocked(st)
		livePol := policyFromRPC(req.LivePolicy, pinnedPol)
		verdict, _ := approval.CompareWakeupPolicies(pinnedPol, livePol)
		st.policyWakeupVerdict = string(verdict)
		if verdict == approval.WakeupStricterCurrent {
			cpPol := livePol
			st.wakeupPolicy = &cpPol
		}
	}
	pending.Status = "approved"
	st.priorApprovalStatus = "approved"
	st.pendingApproval = nil
	st.blockPause = nil
	if err := s.transitionRunLocked(ctx, st, StatusRunning, "block_choice_resolved", "user"); err != nil {
		st.mu.Unlock()
		return s.snapshot(st), err
	}
	s.resumeActiveTimerLocked(st, s.nowFn().UTC())
	st.mu.Unlock()

	switch stage {
	case "respond":
		return s.finishRespondAndRecord(ctx, st, finalText)
	case "think":
		// P2-4: GP-3 payload is JSON-encoded []rpc.ChatMessage. Parse and replace st.messages cleanly;
		// only fall back to updating the last Layer-4 user message if finalText is plain text!
		st.mu.Lock()
		var parsedMsgs []rpc.ChatMessage
		if json.Unmarshal([]byte(finalText), &parsedMsgs) == nil && isValidChatMessageSlice(parsedMsgs) {
			if decision == "edit" && len(st.messages) > 0 && st.messages[0].Role == "system" {
				// Prevent user edit from overwriting immutable Layer 1-3 system prompt.
				merged := make([]rpc.ChatMessage, 0, len(parsedMsgs)+1)
				merged = append(merged, st.messages[0])
				for _, m := range parsedMsgs {
					if m.Role != "system" {
						merged = append(merged, m)
					}
				}
				st.messages = merged
			} else {
				st.messages = parsedMsgs
			}
		} else {
			replaceLayer4UserMessage(st.messages, finalText)
		}
		st.mu.Unlock()
		return s.executeThinkLoop(ctx, st)
	case "action_guard":
		if hasTool {
			if (checkResp.Verdict == rpc.VerdictAllow || checkResp.Verdict == rpc.VerdictMask) &&
				checkResp.SanitizedText != "" && checkResp.SanitizedText != checkContent {
				alignToolCallWithGP4(&tcCopy, &dest, blkCopy, checkResp.SanitizedText)
			}
			// P0-6: NEVER bypass approval.Decide (CP-22 / D-93) after GP-4 guard_block_choice!
			paused, err := s.finishToolCallAfterGP4(ctx, st, tcCopy, blkCopy, dest, stepID, s.nowFn(), checkResp, remaining)
			if err != nil || paused {
				return s.snapshot(st), err
			}
			if len(remaining) > 0 {
				paused, err = s.processToolCalls(ctx, st, remaining)
				if err != nil || paused {
					return s.snapshot(st), err
				}
			}
		}
		return s.executeThinkLoop(ctx, st)
	case "act":
		if hasTool {
			if checkResp.SanitizedText != "" && checkResp.SanitizedText != checkContent {
				alignToolCallWithGP4(&tcCopy, &dest, blkCopy, checkResp.SanitizedText)
			}
			// Re-route modified payload through processToolCalls for fresh GP-4 proof & CP-22/D-93 check!
			callsToRun := make([]rpc.PlannedToolCall, 0, 1+len(remaining))
			callsToRun = append(callsToRun, tcCopy)
			callsToRun = append(callsToRun, remaining...)
			paused, err := s.processToolCalls(ctx, st, callsToRun)
			if err != nil || paused {
				return s.snapshot(st), err
			}
		}
		return s.executeThinkLoop(ctx, st)
	default:
		return s.executeThinkLoop(ctx, st)
	}
}

// --- 9-Stage Flow Internal Execution ---

func (s *Server) executeThinkLoop(ctx context.Context, st *runState) (*rpc.TriggerRunResp, error) {
	for {
		if err := s.checkCancelledOrPaused(ctx, st); err != nil {
			return s.snapshot(st), err
		}

		// F-308 Step 1 Pre-Iteration Gate: Check Budget (F-318) & Loop Detection (F-320) BEFORE Think!
		if budgetDetail, ok := s.checkRunBudgets(st); !ok {
			return s.stopRunForBudget(ctx, st, budgetDetail), nil
		}

		st.mu.Lock()
		if patLen, looped := HasRepeatingToolPattern(st.toolCallHashSeq); looped {
			st.mu.Unlock()
			return s.stopRunForLoop(ctx, st, fmt.Sprintf("tool_pattern_len=%d_x%d", patLen, LoopToolRepeatCount)), nil
		}
		iter := st.iteration
		if iter >= s.maxIter {
			st.terminationReason = ReasonBudgetExceeded
			st.status = StatusFailed
			st.appendStepLocked("think", "failed", ErrMaxIterations.Error(), "", false, s.nowFn(), s.nowFn())
			st.mu.Unlock()
			return s.snapshot(st), ErrMaxIterations
		}
		st.iteration++
		spec := st.spec
		messages := slices.Clone(st.messages)
		prov := st.provenance
		st.mu.Unlock()

		// --- Stage 4: Think (GP-3 + egress model.call with OD-12 exclusive Priority failover) ---
		thinkStart := s.nowFn()
		thinkStepID := st.nextStepID("think")
		toolDefs := collectToolDefs(spec.Blocks)
		models := pluginhost.SelectModelBlocks(spec.Blocks)
		if len(models) == 0 {
			models = []rpc.RuntimeBlock{{
				BlockID:  "default-model",
				Name:     "default",
				Kind:     manifest.BlockKindModel,
				Slot:     manifest.SlotThink,
				Priority: 100,
				Enabled:  true,
				Provider: "local_mock",
				Model:    "default",
			}}
		}

		serializedMsgs, _ := json.Marshal(messages)
		var gp3BlockedResp *rpc.GuardCheckResp
		var gp3BlockedBlock *rpc.RuntimeBlock
		var gp3BlockedDest string

		modelResp, usedModel, failoverUsed, err := pluginhost.ExecuteModelExclusive(ctx, models, func(callCtx context.Context, m rpc.RuntimeBlock) (*rpc.ModelCallResp, error) {
			if err := s.checkCancelledOrPaused(callCtx, st); err != nil {
				return nil, err
			}
			provider := m.Provider
			if provider == "" {
				provider = "local_mock"
			}
			modelName := m.Model
			if modelName == "" {
				modelName = m.Name
			}
			dest := provider + ":" + modelName

			// Mandatory GP-3 check before EVERY model provider call (including failovers, QA-15).
			gp3Resp, guardErr := s.callGuardCheck(callCtx, rpc.GuardCheckReq{
				GP:          rpc.GP3,
				WorkspaceID: st.workspaceID,
				AgentID:     st.agentID,
				RunID:       st.runID,
				StepID:      thinkStepID,
				Provenance:  prov,
				Destination: dest,
				Content:     string(serializedMsgs),
			})
			if guardErr != nil {
				// Fail-closed: guard unreachable aborts immediately with 0 calls to egress (QA-02).
				return nil, fmt.Errorf("%w: %w", pluginhost.ErrGuardBlocked, guardErr)
			}
			if gp3Resp.Verdict == rpc.VerdictBlock {
				gp3BlockedResp = gp3Resp
				blockCopy := m
				gp3BlockedBlock = &blockCopy
				gp3BlockedDest = dest
				return nil, pluginhost.ErrGuardBlocked
			}
			if gp3Resp.Proof == nil {
				return nil, fmt.Errorf("%w: missing GP-3 proof", pluginhost.ErrGuardBlocked)
			}

			// P0-4: ALWAYS align outMsgs from gp3Resp.SanitizedText when present (for BOTH VerdictAllow
			// AND VerdictMask) so NFKC normalization in guard never causes ERR_GUARD_HASH_MISMATCH at egress!
			outMsgs := messages
			if (gp3Resp.Verdict == rpc.VerdictAllow || gp3Resp.Verdict == rpc.VerdictMask) && gp3Resp.SanitizedText != "" {
				var parsed []rpc.ChatMessage
				if json.Unmarshal([]byte(gp3Resp.SanitizedText), &parsed) == nil && len(parsed) > 0 {
					outMsgs = parsed
				}
			}

			if s.egress == nil {
				return nil, ErrEgressUnavailable
			}
			var resp rpc.ModelCallResp
			callErr := s.egress.PostJSON(callCtx, PathEgressModel, ActionEgressModel, rpc.ModelCallReq{
				WorkspaceID: st.workspaceID,
				RunID:       st.runID,
				StepID:      thinkStepID,
				Provider:    provider,
				Model:       modelName,
				EndpointURL: m.Endpoint,
				SecretID:    m.SecretID,
				Messages:    outMsgs,
				Tools:       toolDefs,
				Proof:       gp3Resp.Proof,
			}, &resp)
			if callErr != nil {
				return nil, callErr
			}
			return &resp, nil
		})

		if gp3BlockedResp != nil {
			// GP-3 blocked: in TestRun NEVER create block choice or increment C-16 counter (F-322).
			// In real runs, pause in blocked choice state (OD-152, QA-15: no failover).
			st.mu.Lock()
			st.guardBlocks++
			s.pauseActiveTimerLocked(st, s.nowFn().UTC())
			st.appendStepWithIDLocked(thinkStepID, "think", "blocked", "outbound model prompt blocked by GP-3", rpc.VerdictBlock, false, thinkStart, s.nowFn())
			if st.isTestRun {
				st.pendingApproval = nil
				st.terminationReason = ReasonRejected
				st.responseText = "시험 실행 중 보안 가드(GP-3)에 의해 모델 요청이 차단되었어요."
				_ = s.transitionRunLocked(ctx, st, StatusStopped, "gp3_blocked_test_run", "platform")
				st.mu.Unlock()
				return s.snapshot(st), nil
			}
			s.setBlockChoiceLocked(st, thinkStepID, "think", rpc.GP3, gp3BlockedResp.SanitizedText, string(serializedMsgs), gp3BlockedDest, gp3BlockedResp.Findings, gp3BlockedBlock, nil, nil, nil, nil)
			_ = s.transitionRunLocked(ctx, st, StatusBlocked, "gp3_blocked", "platform")
			st.mu.Unlock()
			s.recordAgentGuardBlock(ctx, st.workspaceID, st.agentID, st.runID, extractGuardRuleID(gp3BlockedResp.Findings, "guard.gp3.block"))
			return s.snapshot(st), nil
		}

		if err != nil {
			st.mu.Lock()
			st.terminationReason = ReasonFault
			_ = s.transitionRunLocked(ctx, st, statusForError(err), ReasonFault, "platform")
			st.appendStepWithIDLocked(thinkStepID, "think", "failed", "think failed: "+err.Error(), "", false, thinkStart, s.nowFn())
			st.mu.Unlock()
			if errors.Is(err, ErrGuardUnavailable) {
				return s.snapshot(st), ErrGuardUnavailable
			}
			return s.snapshot(st), err
		}

		// Ensure every PlannedToolCall has a stable CallID for multi-turn OpenAI/Anthropic tool calling.
		toolCalls := cloneToolCalls(modelResp.ToolCalls)
		for i := range toolCalls {
			if strings.TrimSpace(toolCalls[i].CallID) == "" {
				toolCalls[i].CallID = fmt.Sprintf("call_%s_%d", thinkStepID, i+1)
			}
		}

		callCost := estimateTokensCostKRW(usedModel.Provider, modelResp.PromptTokens, modelResp.OutputTokens)
		s.addAgentDailyCost(st.workspaceID, st.agentID, callCost, s.nowFn().UTC())

		st.mu.Lock()
		st.promptTokens += modelResp.PromptTokens
		st.outputTokens += modelResp.OutputTokens
		st.estimatedCostKRW += callCost
		recordUsedPluginLocked(st, usedModel.PluginID)
		isTestRun := st.isTestRun
		if st.outputChunkCounts == nil {
			st.outputChunkCounts = make(map[string]int)
		}
		chunkHash, chunkCnt, outputLooped := RecordAndCheckOutputChunks(st.outputChunkCounts, modelResp.Content)
		summary := fmt.Sprintf("model %s/%s responded (tool_calls=%d, failover=%t)", usedModel.Provider, usedModel.Model, len(toolCalls), failoverUsed || modelResp.FailoverUsed)
		st.appendStepWithIDLocked(thinkStepID, "think", "succeeded", summary, rpc.VerdictAllow, false, thinkStart, s.nowFn())
		if modelResp.Content != "" || len(toolCalls) > 0 {
			st.messages = append(st.messages, rpc.ChatMessage{
				Role:      "assistant",
				Content:   modelResp.Content,
				ToolCalls: cloneToolCalls(toolCalls),
			})
		}
		// F-307 Checkpoint Point 2: persist immediately after Model call completes!
		_ = s.persistCheckpointLocked(ctx, st)
		st.mu.Unlock()

		// F-822: Best-effort non-blocking numeric-only model token usage reporting.
		if totalTokens := int64(modelResp.PromptTokens + modelResp.OutputTokens); totalTokens > 0 {
			s.emitUsageBestEffort(rpc.UsageRecordReq{
				WorkspaceID:   st.workspaceID,
				AgentID:       st.agentID,
				PluginID:      usedModel.PluginID,
				PluginVersion: usedModel.PluginVersion,
				Metric:        "model_token_count",
				Delta:         totalTokens,
				IsTestRun:     isTestRun,
			})
		}

		// F-320 Rule 2: Repeated 50-char output chunk (>=10 occurrences) stops Run immediately!
		if outputLooped {
			return s.stopRunForLoop(ctx, st, fmt.Sprintf("repeated_output_chunk=%s_x%d", chunkHash, chunkCnt)), nil
		}

		// If no tool calls, proceed to Stage 8 (Respond) & Stage 9 (Record).
		if len(toolCalls) == 0 {
			return s.finishRespondAndRecord(ctx, st, modelResp.Content)
		}

		// Execute Stages 5..7 (Action Guard -> Act -> Result).
		paused, err := s.processToolCalls(ctx, st, toolCalls)
		if err != nil || paused {
			return s.snapshot(st), err
		}
	}
}

func (s *Server) processToolCalls(ctx context.Context, st *runState, calls []rpc.PlannedToolCall) (paused bool, err error) {
	for i, tc := range calls {
		if err := s.checkCancelledOrPaused(ctx, st); err != nil {
			return false, err
		}

		// F-318 Pre-Action Budget & 60/min Action Rate Gate (SR-63).
		if budgetDetail, ok := s.checkRunBudgets(st); !ok {
			s.stopRunForBudget(ctx, st, budgetDetail)
			return true, nil
		}

		st.mu.Lock()
		spec := st.spec
		prov := st.provenance
		extMark := st.externalReadMark
		ownerSources := slices.Clone(st.ownerSources)
		budgets := ResolveBudgets(effectivePolicyLocked(st).Budgets)
		st.mu.Unlock()

		if !s.allowAgentActionRate(st.workspaceID, st.agentID, budgets.ActionRatePerMin, s.nowFn().UTC()) {
			s.stopRunForBudget(ctx, st, fmt.Sprintf("action_rate_limit (%d/min)", budgets.ActionRatePerMin))
			return true, nil
		}

		// --- Stage 5: Action Guard (GP-4 + custom guard blocks + CP-22 Approval Engine) ---
		agStart := s.nowFn()
		agStepID := st.nextStepID("action_guard")

		block, ok := findToolBlock(spec.Blocks, tc.ToolName)
		if !ok {
			// F-308: Unknown/unpinned Tool is NEVER executed; return error Result to Model.
			// >5 disallowed/unpinned tool calls in the same Run -> treat as loop & stop (F-320).
			st.mu.Lock()
			st.disallowedToolCalls++
			cnt := st.disallowedToolCalls
			st.appendStepWithIDLocked(agStepID, "action_guard", StepSkipped, "unknown or unpinned tool rejected (F-308): "+tc.ToolName, "", false, agStart, s.nowFn())
			st.mu.Unlock()
			if cnt > MaxDisallowedTools {
				s.stopRunForLoop(ctx, st, fmt.Sprintf("disallowed_tools_exceeded=%d", cnt))
				return true, nil
			}
			resPaused, resErr := s.executeResultStage(ctx, st, tc, &pluginhost.ToolExecResult{
				Output:     fmt.Sprintf("[도구 거부] '%s' 도구는 현재 에이전트에 고정되어 있지 않아 실행할 수 없어요.", tc.ToolName),
				Provenance: manifest.ProvenancePlatform,
				DataClass:  manifest.DataClassC0,
				Simulated:  true,
			})
			if resErr != nil || resPaused {
				return resPaused, resErr
			}
			continue
		}

		dest := resolveActionDestination(tc, block)
		if _, err := approval.CanonicalJSON(tc.Arguments); err != nil {
			return false, fmt.Errorf("%w: invalid tool arguments: %v", ErrInvalidRequest, err)
		}

		// OD-46 Deterministic Integration-First Gate (F-308 Step 5):
		// If browser web_read targets a domain covered by an integration Tool on 1st attempt, return integration hint.
		if pluginhost.IsWebReadTool(tc.ToolName, block) && dest != "" {
			if intTools := findIntegrationToolForURL(spec.Blocks, dest); len(intTools) > 0 {
				host := extractHostURL(dest)
				st.mu.Lock()
				if st.integrationHintedHosts == nil {
					st.integrationHintedHosts = make(map[string]bool)
				}
				alreadyHinted := st.integrationHintedHosts[host]
				if !alreadyHinted {
					st.integrationHintedHosts[host] = true
				}
				st.mu.Unlock()
				if !alreadyHinted {
					st.mu.Lock()
					st.appendStepWithIDLocked(agStepID, "action_guard", StepSkipped, "OD-46 integration-first redirect for host "+host, rpc.VerdictAllow, false, agStart, s.nowFn())
					st.mu.Unlock()
					resPaused, resErr := s.executeResultStage(ctx, st, tc, &pluginhost.ToolExecResult{
						Output:     fmt.Sprintf("[연동 우선 안내 (OD-46)] '%s' 도메인에는 전용 연동 도구(%s)가 있어요. 브라우저 대신 연동 도구를 먼저 사용해 주세요.", host, strings.Join(intTools, ", ")),
						Provenance: manifest.ProvenancePlatform,
						DataClass:  manifest.DataClassC0,
						Simulated:  true,
					})
					if resErr != nil || resPaused {
						return resPaused, resErr
					}
					continue
				}
			}
		}

		// F-320 Loop Detection Rules 1 & 3 (Hash-only, persisted in D-45).
		callHash := NormalizedToolCallHash(tc.ToolName, tc.Arguments)
		st.mu.Lock()
		if block.RiskTier != manifest.RiskTierRead && st.succeededWriteHashes[callHash] {
			st.mu.Unlock()
			s.stopRunForLoop(ctx, st, "duplicate_write_in_same_run:"+callHash[:12])
			return true, nil
		}
		st.toolCallHashSeq = append(st.toolCallHashSeq, callHash)
		if len(st.toolCallHashSeq) > 200 {
			st.toolCallHashSeq = st.toolCallHashSeq[len(st.toolCallHashSeq)-200:]
		}
		patLen, toolLooped := HasRepeatingToolPattern(st.toolCallHashSeq)
		st.mu.Unlock()
		if toolLooped {
			s.stopRunForLoop(ctx, st, fmt.Sprintf("repeated_tool_pattern_len=%d_x%d", patLen, LoopToolRepeatCount))
			return true, nil
		}

		gp4Content := pluginhost.CanonicalActionContent(pluginhost.ToolExecRequest{
			WorkspaceID: st.workspaceID,
			AgentID:     st.agentID,
			RunID:       st.runID,
			StepID:      agStepID,
			Block:       block,
			ToolName:    tc.ToolName,
			Destination: dest,
			Arguments:   tc.Arguments,
		})

		actionGuardRules := pluginhost.CollectGuardRules(spec.Blocks, manifest.SlotActionGuard)
		gp4Resp, err := s.callGuardCheck(ctx, rpc.GuardCheckReq{
			GP:             rpc.GP4,
			WorkspaceID:    st.workspaceID,
			AgentID:        st.agentID,
			RunID:          st.runID,
			StepID:         agStepID,
			Provenance:     prov,
			Destination:    dest,
			ToolName:       tc.ToolName,
			ActionKind:     block.ActionKind,
			AllowedDomains: effectiveAllowedDomains(st),
			OwnerSources:   ownerSources,
			ExternalRead:   extMark,
			DataGradeCap:   block.DataGradeCap,
			Content:        gp4Content,
			ExtraRules:     actionGuardRules,
		})
		if err != nil {
			st.mu.Lock()
			st.terminationReason = ReasonFault
			st.status = statusForError(err)
			st.appendStepWithIDLocked(agStepID, "action_guard", "failed", "guard GP-4 failed (fail-closed): "+err.Error(), "", false, agStart, s.nowFn())
			st.mu.Unlock()
			return false, err
		}
		remaining := cloneToolCalls(calls[i+1:])
		if gp4Resp.Verdict == rpc.VerdictBlock {
			st.mu.Lock()
			st.guardBlocks++
			s.pauseActiveTimerLocked(st, s.nowFn().UTC())
			st.appendStepWithIDLocked(agStepID, "action_guard", "blocked", "action blocked by GP-4", rpc.VerdictBlock, false, agStart, s.nowFn())
			if st.isTestRun {
				st.pendingApproval = nil
				st.terminationReason = ReasonRejected
				st.responseText = "시험 실행 중 보안 가드(GP-4)에 의해 작업이 차단되었어요."
				_ = s.transitionRunLocked(ctx, st, StatusStopped, "gp4_blocked_test_run", "platform")
				st.mu.Unlock()
				return true, nil
			}
			tcCopy := cloneToolCall(tc)
			blkCopy := block
			s.setBlockChoiceLocked(st, agStepID, "action_guard", rpc.GP4, gp4Resp.SanitizedText, gp4Content, dest, gp4Resp.Findings, nil, &tcCopy, &blkCopy, gp4Resp.Proof, remaining)
			_ = s.transitionRunLocked(ctx, st, StatusBlocked, "gp4_blocked", "platform")
			st.mu.Unlock()
			s.recordAgentGuardBlock(ctx, st.workspaceID, st.agentID, st.runID, extractGuardRuleID(gp4Resp.Findings, "guard.gp4.block"))
			return true, nil
		}

		// P0-4: Align NFKC-normalized or masked GP-4 payload so pluginhost/sandboxd/egress hashes match gp4Resp.Proof.RequestHash!
		if (gp4Resp.Verdict == rpc.VerdictAllow || gp4Resp.Verdict == rpc.VerdictMask) &&
			gp4Resp.SanitizedText != "" && gp4Resp.SanitizedText != gp4Content {
			alignToolCallWithGP4(&tc, &dest, block, gp4Resp.SanitizedText)
		}

		actPaused, actErr := s.finishToolCallAfterGP4(ctx, st, tc, block, dest, agStepID, agStart, gp4Resp, remaining)
		if actErr != nil || actPaused {
			return actPaused, actErr
		}
	}
	return false, nil
}

// finishToolCallAfterGP4 evaluates CP-22 Approval Engine (including D-93 Always-Approve,
// OD-50 SensitiveReadMark, SR-11 ExternalReadMark, OD-43 TestRun simulation) and dispatches
// Stage 6 (Act) + Stage 7 (Result). Shared by both processToolCalls and GP-4 guard_block_choice
// resume so CP-22/D-93 can NEVER be bypassed (P0-6).
func (s *Server) finishToolCallAfterGP4(
	ctx context.Context,
	st *runState,
	tc rpc.PlannedToolCall,
	block rpc.RuntimeBlock,
	dest string,
	agStepID string,
	agStart time.Time,
	gp4Resp *rpc.GuardCheckResp,
	remaining []rpc.PlannedToolCall,
) (bool, error) {
	st.mu.Lock()
	spec := st.spec
	activePol := effectivePolicyLocked(st)
	extMark := st.externalReadMark
	sensMark := st.sensitiveReadMark
	isTestRun := st.isTestRun
	st.mu.Unlock()

	host := approval.NormalizeHost(dest)
	if host == "" {
		host = approval.NormalizeHost(block.Endpoint)
	}
	if _, err := approval.CanonicalJSON(tc.Arguments); err != nil {
		return false, fmt.Errorf("%w: invalid tool arguments: %v", ErrInvalidRequest, err)
	}
	argsHash := approval.ArgsHash(tc.Arguments)

	allowedDests := pluginhost.IntersectAllowlists(activePol.AllowedDomains, block.AllowedDomains)
	actionKind := block.ActionKind
	if actionKind == "" {
		actionKind = manifest.ActionKindNone
	}
	policyDenied := matchesPolicyList(activePol.PolicyDont, tc.ToolName, actionKind, dest, true)
	policyAskFirst := matchesPolicyList(activePol.PolicyAskFirst, tc.ToolName, actionKind, dest, true)
	autoAllowedAtL3 := !policyDenied && matchesPolicyList(activePol.PolicyDo, tc.ToolName, actionKind, dest, false)

	decision := approval.Decide(approval.ActionDecisionReq{
		WorkspaceID:       st.workspaceID,
		AgentID:           st.agentID,
		RunID:             st.runID,
		ToolName:          tc.ToolName,
		RiskTier:          block.RiskTier,
		ActionKind:        actionKind,
		AgentAutonomy:     activePol.AutonomyLevel,
		WorkspaceCap:      activePol.WorkspaceCap,
		ToolCap:           block.MaxAutonomy,
		Host:              host,
		Destination:       dest,
		AllowedDests:      allowedDests,
		PolicyDenied:      policyDenied,
		PolicyAskFirst:    policyAskFirst,
		AutoAllowedAtL3:   autoAllowedAtL3,
		ExternalReadMark:  extMark,
		SensitiveReadMark: sensMark,
		IsExternalWrite:   block.RiskTier != manifest.RiskTierRead,
		Now:               s.nowFn(),
		Store:             s.grants,
	})

	if decision.Verdict == approval.VerdictDeny {
		st.mu.Lock()
		st.status = StatusStopped
		st.responseText = fmt.Sprintf("에이전트 정책(금지 규칙)에 따라 '%s' 도구 실행을 막았어요.", displayToolName(tc.ToolName, block))
		st.appendStepWithIDLocked(agStepID, "action_guard", "skipped", decision.Reason, gp4Resp.Verdict, false, agStart, s.nowFn())
		st.mu.Unlock()
		return true, nil
	}

	// OD-43 / F-322 / F-150 Test Run:
	//   - Record WouldApproveRecord whenever approval would have been requested (read OR write).
	//   - NEVER pause in StatusWaitingApproval or create a PendingApproval!
	//   - Simulate ALL non-read write Actions without external side effects; fail closed on simulation error
	//     (StatusFailed + ReasonFault, NEVER fall back to executeSingleAction!).
	//   - Read Actions still execute through Guard & PluginHost.
	if isTestRun {
		wouldApprove := decision.Verdict == approval.VerdictRequireApproval || gp4Resp.Verdict == rpc.VerdictRequireApproval
		if wouldApprove {
			st.mu.Lock()
			st.wouldRequireApprovals = append(st.wouldRequireApprovals, rpc.WouldApproveRecord{
				ToolName:    tc.ToolName,
				ActionKind:  string(actionKind),
				Destination: dest,
				Reason:      "실제였다면 승인을 요청했음",
			})
			st.mu.Unlock()
		}

		if block.RiskTier != manifest.RiskTierRead {
			// F-603 DryRunSupported tools route through side-effect-free PluginHost dry-run preview
			// when GP-4 proof is present; all other writes (and dry-run without proof) go through executeSimulatedWrite.
			if block.DryRunSupported && gp4Resp.Proof != nil && s.failSimulateWriteForTest == nil {
				maskedArgs := buildSimulatedMaskedArgs(tc, gp4Resp)
				st.mu.Lock()
				st.simulatedActions = append(st.simulatedActions, rpc.SimulatedAction{
					ToolName:             tc.ToolName,
					ActionKind:           string(actionKind),
					Destination:          dest,
					MaskedArgs:           maskedArgs,
					Summary:              buildOutboundSummary(displayToolName(tc.ToolName, block), dest, actionKind, block.RiskTier),
					WouldRequireApproval: wouldApprove,
					Notice:               "실제로 보내지 않았어요. 보냈다면 이런 내용이었어요",
				})
				st.appendStepWithIDLocked(agStepID, "action_guard", "succeeded", "test run dry-run preview (F-603/F-322): "+decision.Reason, gp4Resp.Verdict, false, agStart, s.nowFn())
				st.mu.Unlock()
				return s.executeSingleAction(ctx, st, tc, block, dest, agStepID, gp4Resp.Proof, remaining)
			}
			st.mu.Lock()
			st.appendStepWithIDLocked(agStepID, "action_guard", "succeeded", "test run simulating write action (OD-43/F-322): "+decision.Reason, gp4Resp.Verdict, false, agStart, s.nowFn())
			st.mu.Unlock()
			return s.executeSimulatedWrite(ctx, st, tc, block, dest, argsHash, gp4Resp, wouldApprove)
		}

		// Read tool in TestRun: NEVER pause in waiting_approval or set pendingApproval!
		if gp4Resp.Proof == nil {
			if wouldApprove {
				st.mu.Lock()
				st.appendStepWithIDLocked(agStepID, "action_guard", "succeeded", "test run read would have required approval (F-322): 실제였다면 승인을 요청했음", gp4Resp.Verdict, false, agStart, s.nowFn())
				st.mu.Unlock()
				return s.executeResultStage(ctx, st, tc, &pluginhost.ToolExecResult{
					Output:     `{"simulated":true,"would_require_approval":true,"notice":"실제였다면 승인을 요청했음"}`,
					Provenance: manifest.ProvenancePlatform,
					DataClass:  manifest.DataClassC0,
					Simulated:  true,
				})
			}
			st.mu.Lock()
			st.terminationReason = ReasonFault
			st.status = StatusFailed
			st.appendStepWithIDLocked(agStepID, "action_guard", "failed", "missing GP-4 proof (fail-closed)", gp4Resp.Verdict, false, agStart, s.nowFn())
			st.mu.Unlock()
			return false, fmt.Errorf("%w: missing GP-4 proof", ErrGuardUnavailable)
		}
		st.mu.Lock()
		st.appendStepWithIDLocked(agStepID, "action_guard", "succeeded", decision.Reason, gp4Resp.Verdict, false, agStart, s.nowFn())
		st.mu.Unlock()
		return s.executeSingleAction(ctx, st, tc, block, dest, agStepID, gp4Resp.Proof, remaining)
	}

	// Pause for interactive approval if CP-22 or GP-4 requires it (QA-06, QA-20, F-424, F-442).
	if decision.Verdict == approval.VerdictRequireApproval || gp4Resp.Verdict == rpc.VerdictRequireApproval {
		now := s.nowFn()
		allowedScopes := decision.AllowedScopes
		if len(allowedScopes) == 0 || gp4Resp.RequireOnceOnly {
			// F-442 MUST 2 / F-424: Provenance-triggered approvals strictly allow ONLY "once"!
			allowedScopes = []string{approval.ScopeOnce}
		}
		reason := decision.Reason
		defaultRule := "cp22.autonomy_policy"
		if decision.AlwaysApprove {
			defaultRule = "d93.always_approve"
		}
		if gp4Resp.Verdict == rpc.VerdictRequireApproval && decision.Verdict == approval.VerdictAllow {
			if strings.TrimSpace(gp4Resp.ApprovalWarning) != "" {
				reason = gp4Resp.ApprovalWarning
			} else {
				reason = "guard GP-4 required explicit approval"
			}
			defaultRule = "guard.gp4.require_approval"
		}
		pendingCalls := make([]rpc.PlannedToolCall, 0, 1+len(remaining))
		pendingCalls = append(pendingCalls, cloneToolCall(tc))
		pendingCalls = append(pendingCalls, cloneToolCalls(remaining)...)

		st.mu.Lock()
		expiresAt := s.computeApprovalDeadline(now, st)
		s.pauseActiveTimerLocked(st, now)
		pending := &rpc.PendingApproval{
			ApprovalID:      newUUID(),
			WorkspaceID:     st.workspaceID,
			RunID:           st.runID,
			StepID:          agStepID,
			AgentID:         st.agentID,
			AgentName:       spec.AgentName,
			ToolName:        tc.ToolName,
			ActionKind:      string(actionKind),
			Destination:     dest,
			ParsedArgs:      deepCopyMap(tc.Arguments),
			ArgsHash:        argsHash,
			Reason:          reason,
			AlwaysApprove:   decision.AlwaysApprove || gp4Resp.RequireOnceOnly,
			AllowedScopes:   allowedScopes,
			Kind:            "approval",
			Status:          "pending",
			GuardRule:       extractGuardRuleID(gp4Resp.Findings, defaultRule),
			GuardStage:      string(rpc.GP4),
			MaskedPreview:   truncatePreview(gp4Resp.SanitizedText, 400),
			OutboundSummary: buildOutboundSummary(displayToolName(tc.ToolName, block), dest, actionKind, block.RiskTier),
			RiskLevel:       riskLevelForAction(block.RiskTier, decision.AlwaysApprove || gp4Resp.RequireOnceOnly),
			CreatedAt:       now,
			ExpiresAt:       expiresAt,
		}
		st.pendingApproval = pending
		st.expiringSoonSent = false
		st.pendingCalls = pendingCalls
		st.pendingBlock = block
		st.pendingActionKind = actionKind
		st.pendingHost = host
		st.pendingDest = dest
		st.pendingGP4Proof = gp4Resp.Proof
		if decision.AlwaysApprove || gp4Resp.RequireOnceOnly {
			st.responseText = fmt.Sprintf("'%s' 작업은 매번 사용자 확인이 필요한 중요 행동이에요. 아래 승인 카드에서 상세 내용을 확인하고 승인해 주세요.", displayToolName(tc.ToolName, block))
		} else {
			st.responseText = fmt.Sprintf("'%s' 작업을 실행하기 전에 사용자 승인이 필요해요. 아래 승인 카드에서 상세 내용을 확인하고 승인해 주세요.", displayToolName(tc.ToolName, block))
		}
		st.appendStepWithIDLocked(agStepID, "action_guard", "waiting_approval", reason, gp4Resp.Verdict, false, agStart, now)
		if err := s.transitionRunLocked(ctx, st, StatusWaitingApproval, "approval_required", "platform"); err != nil {
			st.mu.Unlock()
			return false, err
		}
		st.mu.Unlock()
		return true, nil
	}

	if gp4Resp.Proof == nil {
		st.mu.Lock()
		st.status = StatusFailed
		st.appendStepWithIDLocked(agStepID, "action_guard", "failed", "missing GP-4 proof (fail-closed)", gp4Resp.Verdict, false, agStart, s.nowFn())
		st.mu.Unlock()
		return false, fmt.Errorf("%w: missing GP-4 proof", ErrGuardUnavailable)
	}

	st.mu.Lock()
	st.appendStepWithIDLocked(agStepID, "action_guard", "succeeded", decision.Reason, gp4Resp.Verdict, false, agStart, s.nowFn())
	st.mu.Unlock()

	// Execute Stage 6 (Act) + Stage 7 (Result).
	return s.executeSingleAction(ctx, st, tc, block, dest, agStepID, gp4Resp.Proof, remaining)
}

func (s *Server) executeSimulatedWrite(
	ctx context.Context,
	st *runState,
	tc rpc.PlannedToolCall,
	block rpc.RuntimeBlock,
	dest, argsHash string,
	gp4Resp *rpc.GuardCheckResp,
	wouldRequireApproval bool,
) (bool, error) {
	actStart := s.nowFn()
	actStepID := st.nextStepID("act")

	failSimulatedWrite := func(simErr error) (bool, error) {
		st.mu.Lock()
		st.terminationReason = ReasonFault
		st.pendingApproval = nil
		st.responseText = "시험 실행 중 흉내 낸 결과를 만들지 못해 안전을 위해 실행을 멈췄어요."
		st.appendStepWithIDLocked(actStepID, "act", StepFailed, "simulated write failed (fail-closed, F-322): "+simErr.Error(), "", false, actStart, s.nowFn())
		_ = s.transitionRunLocked(ctx, st, StatusFailed, ReasonFault, "platform")
		st.mu.Unlock()
		return true, simErr
	}

	if s.failSimulateWriteForTest != nil {
		if err := s.failSimulateWriteForTest(); err != nil {
			return failSimulatedWrite(err)
		}
	}

	skeleton, err := buildSimulatedOutputSkeleton(block.PinnedOutputSchema, 0)
	if err != nil {
		return failSimulatedWrite(err)
	}

	actionKind := block.ActionKind
	if actionKind == "" {
		actionKind = manifest.ActionKindNone
	}
	const simNotice = "실제로 보내지 않았어요. 보냈다면 이런 내용이었어요"

	simPayload, err := json.Marshal(map[string]any{
		"simulated":              true,
		"notice":                 "흉내 냄: " + simNotice,
		"tool":                   tc.ToolName,
		"action_kind":            actionKind,
		"destination":            dest,
		"args_hash":              argsHash,
		"would_require_approval": wouldRequireApproval,
		"result":                 skeleton,
	})
	if err != nil {
		return failSimulatedWrite(fmt.Errorf("marshal simulated result: %w", err))
	}

	maskedArgs := buildSimulatedMaskedArgs(tc, gp4Resp)
	summary := buildOutboundSummary(displayToolName(tc.ToolName, block), dest, actionKind, block.RiskTier)
	stepSummary := fmt.Sprintf("simulated write action in test run (0 external side effects): %s | %s", summary, truncatePreview(maskedArgs, 200))

	st.mu.Lock()
	st.simulatedActions = append(st.simulatedActions, rpc.SimulatedAction{
		ToolName:             tc.ToolName,
		ActionKind:           string(actionKind),
		Destination:          dest,
		MaskedArgs:           maskedArgs,
		Summary:              summary,
		WouldRequireApproval: wouldRequireApproval,
		Notice:               simNotice,
	})
	st.appendStepWithIDLocked(actStepID, "act", "succeeded", stepSummary, rpc.VerdictAllow, false, actStart, s.nowFn())
	st.mu.Unlock()

	return s.executeResultStage(ctx, st, tc, &pluginhost.ToolExecResult{
		Output:     string(simPayload),
		Provenance: manifest.ProvenancePlatform,
		DataClass:  manifest.DataClassC0,
		Simulated:  true,
	})
}

func (s *Server) executeSingleAction(ctx context.Context, st *runState, tc rpc.PlannedToolCall, block rpc.RuntimeBlock, dest, proofStepID string, gp4Proof *rpc.VerdictProof, remaining []rpc.PlannedToolCall) (bool, error) {
	if err := s.checkCancelledOrPaused(ctx, st); err != nil {
		return false, err
	}

	st.mu.Lock()
	spec := st.spec
	prov := st.provenance
	extMark := st.externalReadMark
	runGrade := st.maxDataClass
	ownerSources := slices.Clone(st.ownerSources)
	isTestRun := st.isTestRun
	st.actionSeq++
	actSeq := st.actionSeq
	st.mu.Unlock()

	// --- Stage 6: Act (GP-5 + CP-27 PluginHost -> egress/sandboxd) ---
	actStart := s.nowFn()
	actStepID := st.nextStepID("act")

	// F-321 / F-603: Compute deterministic platform Idempotency-Key and inject into declared
	// IdempotencyKeyArg before GP-5 & PluginHost execution (refreshing GP-4 proof so RequestHash matches).
	isWrite := block.RiskTier != manifest.RiskTierRead
	var idemKey string
	execArgs := tc.Arguments
	if isWrite && !isTestRun {
		idemKey = ComputeIdempotencyKey(st.runID, proofStepID, actSeq)
		if argName := strings.TrimSpace(block.IdempotencyKeyArg); argName != "" && idemKey != "" {
			execArgs = deepCopyMap(tc.Arguments)
			if execArgs == nil {
				execArgs = make(map[string]any, 1)
			}
			execArgs[argName] = idemKey
			refreshedContent := pluginhost.CanonicalActionContent(pluginhost.ToolExecRequest{
				WorkspaceID: st.workspaceID,
				AgentID:     st.agentID,
				RunID:       st.runID,
				StepID:      proofStepID,
				Block:       block,
				ToolName:    tc.ToolName,
				Destination: dest,
				Arguments:   execArgs,
			})
			var actionGuardRules []rpc.ExtraGuardRule
			if spec != nil {
				actionGuardRules = pluginhost.CollectGuardRules(spec.Blocks, manifest.SlotActionGuard)
			}
			gp4Refresh, refreshErr := s.callGuardCheck(ctx, rpc.GuardCheckReq{
				GP:             rpc.GP4,
				WorkspaceID:    st.workspaceID,
				AgentID:        st.agentID,
				RunID:          st.runID,
				StepID:         proofStepID,
				Provenance:     prov,
				Destination:    dest,
				ToolName:       tc.ToolName,
				ActionKind:     block.ActionKind,
				Approved:       true,
				AllowedDomains: effectiveAllowedDomains(st),
				OwnerSources:   ownerSources,
				ExternalRead:   extMark,
				DataGradeCap:   block.DataGradeCap,
				Content:        refreshedContent,
				ExtraRules:     actionGuardRules,
			})
			if refreshErr != nil {
				st.mu.Lock()
				st.terminationReason = ReasonFault
				st.status = statusForError(refreshErr)
				st.appendStepWithIDLocked(actStepID, "act", "failed", "guard GP-4 idempotency-arg refresh failed (fail-closed): "+refreshErr.Error(), "", false, actStart, s.nowFn())
				st.mu.Unlock()
				return false, refreshErr
			}
			if gp4Refresh.Verdict == rpc.VerdictBlock || gp4Refresh.Proof == nil {
				st.mu.Lock()
				st.terminationReason = ReasonFault
				st.status = StatusFailed
				st.appendStepWithIDLocked(actStepID, "act", "failed", "guard GP-4 idempotency-arg refresh denied or missing proof (fail-closed)", gp4Refresh.Verdict, false, actStart, s.nowFn())
				st.mu.Unlock()
				return false, fmt.Errorf("%w: GP-4 refresh failed after idempotency key injection", ErrGuardUnavailable)
			}
			gp4Proof = gp4Refresh.Proof
		}
	}

	gp5Content := pluginhost.CanonicalActionContent(pluginhost.ToolExecRequest{
		WorkspaceID: st.workspaceID,
		AgentID:     st.agentID,
		RunID:       st.runID,
		StepID:      proofStepID,
		Block:       block,
		ToolName:    tc.ToolName,
		Destination: dest,
		Arguments:   execArgs,
	})

	gp5Resp, err := s.callGuardCheck(ctx, rpc.GuardCheckReq{
		GP:             rpc.GP5,
		WorkspaceID:    st.workspaceID,
		AgentID:        st.agentID,
		RunID:          st.runID,
		StepID:         actStepID,
		Provenance:     prov,
		Destination:    dest,
		ToolName:       tc.ToolName,
		ActionKind:     block.ActionKind,
		Approved:       true, // Already cleared GP-4 & CP-22 approval engine
		AllowedDomains: effectiveAllowedDomains(st),
		OwnerSources:   ownerSources,
		ExternalRead:   extMark,
		Content:        gp5Content,
	})
	if err != nil {
		st.mu.Lock()
		st.terminationReason = ReasonFault
		st.status = statusForError(err)
		st.appendStepWithIDLocked(actStepID, "act", "failed", "guard GP-5 failed (fail-closed): "+err.Error(), "", false, actStart, s.nowFn())
		st.mu.Unlock()
		return false, err
	}
	if gp5Resp.Verdict == rpc.VerdictBlock {
		st.mu.Lock()
		st.guardBlocks++
		s.pauseActiveTimerLocked(st, s.nowFn().UTC())
		st.appendStepWithIDLocked(actStepID, "act", "blocked", "action payload blocked by GP-5", rpc.VerdictBlock, false, actStart, s.nowFn())
		if st.isTestRun {
			st.pendingApproval = nil
			st.terminationReason = ReasonRejected
			st.responseText = "시험 실행 중 보안 가드(GP-5)에 의해 외부 요청이 차단되었어요."
			_ = s.transitionRunLocked(ctx, st, StatusStopped, "gp5_blocked_test_run", "platform")
			st.mu.Unlock()
			return true, nil
		}
		tcCopy := cloneToolCall(tc)
		blkCopy := block
		s.setBlockChoiceLocked(st, actStepID, "act", rpc.GP5, gp5Resp.SanitizedText, gp5Content, dest, gp5Resp.Findings, nil, &tcCopy, &blkCopy, gp4Proof, remaining)
		_ = s.transitionRunLocked(ctx, st, StatusBlocked, "gp5_blocked", "platform")
		st.mu.Unlock()
		s.recordAgentGuardBlock(ctx, st.workspaceID, st.agentID, st.runID, extractGuardRuleID(gp5Resp.Findings, "guard.gp5.block"))
		return true, nil
	}
	if gp5Resp.Verdict == rpc.VerdictRequireApproval {
		if isTestRun {
			actionKind := block.ActionKind
			if actionKind == "" {
				actionKind = manifest.ActionKindNone
			}
			st.mu.Lock()
			st.wouldRequireApprovals = append(st.wouldRequireApprovals, rpc.WouldApproveRecord{
				ToolName:    tc.ToolName,
				ActionKind:  string(actionKind),
				Destination: dest,
				Reason:      "실제였다면 승인을 요청했음",
			})
			st.appendStepWithIDLocked(actStepID, "act", "succeeded", "test run GP-5 would have required approval (F-322): 실제였다면 승인을 요청했음", gp5Resp.Verdict, false, actStart, s.nowFn())
			st.mu.Unlock()
			return s.executeResultStage(ctx, st, tc, &pluginhost.ToolExecResult{
				Output:     `{"simulated":true,"would_require_approval":true,"notice":"실제였다면 승인을 요청했음"}`,
				Provenance: manifest.ProvenancePlatform,
				DataClass:  manifest.DataClassC0,
				Simulated:  true,
			})
		}
		now := s.nowFn()
		pendingCalls := make([]rpc.PlannedToolCall, 0, 1+len(remaining))
		pendingCalls = append(pendingCalls, cloneToolCall(tc))
		pendingCalls = append(pendingCalls, cloneToolCalls(remaining)...)
		reason := gp5Resp.ApprovalWarning
		if strings.TrimSpace(reason) == "" {
			reason = "guard GP-5 required explicit approval"
		}
		st.mu.Lock()
		s.pauseActiveTimerLocked(st, now)
		st.pendingApproval = &rpc.PendingApproval{
			ApprovalID:      newUUID(),
			WorkspaceID:     st.workspaceID,
			RunID:           st.runID,
			StepID:          actStepID,
			AgentID:         st.agentID,
			AgentName:       st.spec.AgentName,
			ToolName:        tc.ToolName,
			ActionKind:      string(block.ActionKind),
			Destination:     dest,
			ParsedArgs:      deepCopyMap(tc.Arguments),
			ArgsHash:        approval.ArgsHash(tc.Arguments),
			Reason:          reason,
			AlwaysApprove:   true,
			AllowedScopes:   []string{approval.ScopeOnce},
			Kind:            "approval",
			Status:          "pending",
			GuardRule:       extractGuardRuleID(gp5Resp.Findings, "guard.gp5.require_approval"),
			GuardStage:      string(rpc.GP5),
			MaskedPreview:   truncatePreview(gp5Resp.SanitizedText, 400),
			OutboundSummary: buildOutboundSummary(displayToolName(tc.ToolName, block), dest, block.ActionKind, block.RiskTier),
			RiskLevel:       "high",
			CreatedAt:       now,
			ExpiresAt:       s.computeApprovalDeadline(now, st),
		}
		st.expiringSoonSent = false
		st.pendingCalls = pendingCalls
		st.pendingBlock = block
		st.pendingActionKind = block.ActionKind
		st.pendingHost = approval.NormalizeHost(dest)
		st.pendingDest = dest
		st.pendingGP4Proof = gp4Proof
		st.responseText = fmt.Sprintf("'%s' 외부 요청 실행 전 보안 가드(GP-5)의 확인이 필요해요. 승인 카드에서 확인해 주세요.", displayToolName(tc.ToolName, block))
		st.appendStepWithIDLocked(actStepID, "act", StepWaitingApproval, reason, gp5Resp.Verdict, false, actStart, now)
		if err := s.transitionRunLocked(ctx, st, StatusWaitingApproval, "gp5_approval_required", "platform"); err != nil {
			st.mu.Unlock()
			return false, err
		}
		st.mu.Unlock()
		return true, nil
	}

	// F-321: D-46 write-ahead persistence for every write Action (using computed idemKey).
	if isWrite && !isTestRun {
		argsHash := approval.ArgsHash(tc.Arguments)
		existing, idemErr := s.beginWriteIdempotency(st.workspaceID, st.runID, proofStepID, idemKey, argsHash, block.Idempotent)
		if idemErr != nil {
			unknown := errors.Is(idemErr, ErrUnknownOutcome)
			st.mu.Lock()
			if unknown {
				st.appendStepWithIDLocked(actStepID, "act", StepFailed, "결과 모름: 이전 실행 결과를 확인할 수 없어 자동으로 다시 보내지 않았어요.", gp5Resp.Verdict, true, actStart, s.nowFn())
				st.terminationReason = ReasonFault
				_ = s.transitionRunLocked(ctx, st, StatusFailed, ReasonFault, "platform")
			} else {
				st.appendStepWithIDLocked(actStepID, "act", StepFailed, idemErr.Error(), gp5Resp.Verdict, false, actStart, s.nowFn())
				st.terminationReason = ReasonFault
				st.status = StatusFailed
			}
			st.mu.Unlock()
			if unknown {
				s.notifyCoreRunEvent(st, "action_outcome_unknown", "끝났는지 확인이 필요해요",
					fmt.Sprintf("'%s' 작업의 완료 여부를 확인할 수 없어 중복 실행을 막았어요. 외부 서비스에서 직접 확인해 주세요.", displayToolName(tc.ToolName, block)), false, "")
			}
			return false, idemErr
		}
		if existing != nil && existing.Status == IdemCompleted {
			// AC-321-3: Already executed under this Idempotency-Key -> reuse result without double-send!
			st.mu.Lock()
			st.appendStepWithIDLocked(actStepID, "act", StepSucceeded, fmt.Sprintf("reused completed D-46 idempotent result (key=%s)", idemKey), gp5Resp.Verdict, false, actStart, s.nowFn())
			st.mu.Unlock()
			return s.executeResultStage(ctx, st, tc, &pluginhost.ToolExecResult{
				Output:     existing.ResultSummary,
				Provenance: manifest.ProvenancePlatform,
				DataClass:  manifest.DataClassC1,
			})
		}
	}

	// F-307 MUST 2 / TC-307-4: Persist D-45 checkpoint BEFORE executing any write Action (fail-closed!).
	if isWrite {
		st.mu.Lock()
		cpErr := s.persistCheckpointLocked(ctx, st)
		st.mu.Unlock()
		if cpErr != nil {
			return false, cpErr
		}
	}

	// F-321: Execute via CP-27 PluginHost with bounded safe retries:
	// - Reads & Idempotent Writes: up to 3 retries on transient errors with SAME Idempotency-Key.
	// - Non-Idempotent Writes: 0 retries -> timeout/disconnect becomes UnknownOutcome ("결과 모름")!
	// - Site Block (OD-126): 0 retries for BOTH reads & writes!
	maxRetries := 0
	if !isWrite || block.Idempotent {
		maxRetries = DefaultMaxToolRetries
	}
	var locale, timezone string
	if spec != nil {
		locale = spec.Locale
		timezone = spec.Timezone
	}
	toolWallStart := time.Now()
	var execRes *pluginhost.ToolExecResult
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			// F-321 MUST NOT 4: Retries MUST count against F-318 budgets!
			if budgetDetail, ok := s.checkRunBudgets(st); !ok {
				s.stopRunForBudget(ctx, st, budgetDetail)
				return true, nil
			}
			delay := s.retryBaseDelay * time.Duration(1<<(attempt-1))
			if delay > 2*time.Second {
				delay = 2 * time.Second
			}
			select {
			case <-ctx.Done():
				err = ctx.Err()
			case <-time.After(delay):
				err = nil
			}
			if err != nil {
				break
			}
		}
		execRes, err = s.pluginHost.ExecuteTool(ctx, pluginhost.ToolExecRequest{
			WorkspaceID:    st.workspaceID,
			AgentID:        st.agentID,
			RunID:          st.runID,
			StepID:         proofStepID,
			Block:          block,
			ToolName:       tc.ToolName,
			Destination:    dest,
			Arguments:      execArgs,
			AllowedDomains: effectiveAllowedDomains(st),
			GP4Proof:       gp4Proof,
			IdempotencyKey: idemKey,
			Locale:         locale,
			Timezone:       timezone,
			BrowserMode:    block.BrowserMode || boolArg(execArgs, "browser_mode"),
			RunGrade:       runGrade,
			DryRun:         isTestRun && block.DryRunSupported,
		})
		if err == nil || !isRetryableToolError(err) {
			break
		}
	}
	toolDurMs := time.Since(toolWallStart).Milliseconds()
	if toolDurMs < 0 {
		toolDurMs = 0
	}
	// F-822: Emit numeric-only tool usage metrics (best-effort non-blocking, zero content/PII).
	s.emitUsageBestEffort(rpc.UsageRecordReq{
		WorkspaceID:   st.workspaceID,
		AgentID:       st.agentID,
		PluginID:      block.PluginID,
		PluginVersion: block.PluginVersion,
		Metric:        "tool_call_count",
		Delta:         1,
		IsTestRun:     isTestRun,
	})
	s.emitUsageBestEffort(rpc.UsageRecordReq{
		WorkspaceID:   st.workspaceID,
		AgentID:       st.agentID,
		PluginID:      block.PluginID,
		PluginVersion: block.PluginVersion,
		Metric:        "tool_call_duration_p50_ms",
		Delta:         toolDurMs,
		IsTestRun:     isTestRun,
	})
	if err != nil {
		s.emitUsageBestEffort(rpc.UsageRecordReq{
			WorkspaceID:   st.workspaceID,
			AgentID:       st.agentID,
			PluginID:      block.PluginID,
			PluginVersion: block.PluginVersion,
			Metric:        "tool_call_failure_count",
			Delta:         1,
			IsTestRun:     isTestRun,
		})
		// Keep hard fail-closed / security-boundary / cancellation errors returning real errors (QA-02, QA-20).
		if isFailClosedToolError(err) {
			if isWrite && idemKey != "" {
				if errors.Is(err, context.DeadlineExceeded) && !block.Idempotent {
					s.finishWriteIdempotency(idemKey, IdemUnknownOutcome, "")
				}
			}
			st.mu.Lock()
			st.terminationReason = ReasonFault
			st.status = statusForError(err)
			st.appendStepWithIDLocked(actStepID, "act", "failed", err.Error(), gp5Resp.Verdict, isWrite && !block.Idempotent && errors.Is(err, context.DeadlineExceeded), actStart, s.nowFn())
			st.mu.Unlock()
			return false, err
		}

		// QA-13: revoked/suspended/unconsented plugin stops run immediately (fail-closed).
		if errors.Is(err, pluginhost.ErrPluginBlocked) {
			summary := "플러그인이 설치·동의되지 않았거나 회수되어 실행을 막았어요."
			st.mu.Lock()
			st.terminationReason = ReasonPlatformStopped
			st.status = StatusStopped
			st.responseText = summary
			st.appendStepWithIDLocked(actStepID, "act", "blocked", summary, gp5Resp.Verdict, false, actStart, s.nowFn())
			st.mu.Unlock()
			return false, err
		}

		// OD-126 / F-321 M0 Site-Block Handler: Step=blocked (NO D-50 card), Run=stopped ("사이트가 막음"),
		// notify site_blocked_run_ended with ZERO block-screen text & NO "직접 하기", 0 retries!
		if errors.Is(err, pluginhost.ErrSiteBlocked) {
			blockMethod := formatSiteBlockReason(err)
			safeTarget := extractHostURL(dest)
			if safeTarget == "" {
				safeTarget = "(대상 사이트)"
			}
			summary := fmt.Sprintf("이 사이트가 자동 접근을 막았다. 직접 확인해 달라 (%s · %s)", safeTarget, blockMethod)
			st.mu.Lock()
			st.terminationReason = ReasonSiteBlocked
			st.responseText = summary
			st.appendStepWithIDLocked(actStepID, "act", StepBlocked, fmt.Sprintf("site blocked automation (%s, method=%s, OD-126)", safeTarget, blockMethod), gp5Resp.Verdict, false, actStart, s.nowFn())
			_ = s.transitionRunLocked(ctx, st, StatusStopped, ReasonSiteBlocked, "platform")
			st.mu.Unlock()
			s.notifyCoreRunEvent(st, "site_blocked_run_ended", "사이트가 자동 접근을 막았어요",
				summary, false, "")
			return false, err
		}

		// F-321 Non-idempotent write failure / timeout -> UnknownOutcome ("결과 모름") + STOP Run immediately
		// (NEVER hand back to Model Think loop to re-issue a non-idempotent write!) + action_outcome_unknown!
		if isWrite && !block.Idempotent && isRetryableToolError(err) {
			s.finishWriteIdempotency(idemKey, IdemUnknownOutcome, "")
			summary := fmt.Sprintf("'%s' 외부 쓰기 작업의 결과를 받지 못해 완료 여부를 알 수 없어요(결과 모름). 중복 실행을 막기 위해 자동으로 다시 보내지 않고 작업을 멈췄어요.", displayToolName(tc.ToolName, block))
			st.mu.Lock()
			st.consecutiveToolFailures++
			st.terminationReason = ReasonFault
			st.responseText = summary
			st.appendStepWithIDLocked(actStepID, "act", StepFailed, summary, gp5Resp.Verdict, true, actStart, s.nowFn())
			_ = s.transitionRunLocked(ctx, st, StatusFailed, ReasonFault, "platform")
			st.mu.Unlock()
			s.notifyCoreRunEvent(st, "action_outcome_unknown", "끝났는지 확인이 필요해요", summary, false, "")
			return true, nil
		}

		// P0-4 / P2-1 / F-319: Graceful runtime tool error + 3-consecutive-tool-failure stop ("연속 실패")!
		stepStatus, summary, unknownOutcome := classifyRuntimeToolError(displayToolName(tc.ToolName, block), block.RiskTier, err)
		if isWrite && idemKey != "" && unknownOutcome {
			s.finishWriteIdempotency(idemKey, IdemUnknownOutcome, "")
		}
		st.mu.Lock()
		st.consecutiveToolFailures++
		consecFails := st.consecutiveToolFailures
		st.appendStepWithIDLocked(actStepID, "act", stepStatus, summary, gp5Resp.Verdict, unknownOutcome, actStart, s.nowFn())
		if consecFails >= MaxConsecutiveToolFailures {
			st.terminationReason = ReasonConsecutiveFailures
			st.responseText = "도구 실행이 3회 연속 실패해 실행을 중단했어요. 외부 연결 상태를 확인한 뒤 다시 실행해 주세요."
			_ = s.transitionRunLocked(ctx, st, StatusFailed, ReasonConsecutiveFailures, "limit")
		}
		st.mu.Unlock()

		if consecFails >= MaxConsecutiveToolFailures {
			s.notifyCoreRunEvent(st, "run_failed", "도구 실행이 연속으로 실패해 멈췄어요",
				fmt.Sprintf("'%s' 등 도구 호출이 %d회 연속 실패해 실행을 중단했어요.", displayToolName(tc.ToolName, block), consecFails), false, "")
			return true, nil
		}

		return s.executeResultStage(ctx, st, tc, &pluginhost.ToolExecResult{
			Output:     "[도구 실행 제한] " + summary,
			Provenance: manifest.ProvenancePlatform,
			DataClass:  manifest.DataClassC0,
			Simulated:  true,
		})
	}

	if isWrite && idemKey != "" {
		s.finishWriteIdempotency(idemKey, IdemCompleted, execRes.Output)
	}
	callHash := NormalizedToolCallHash(tc.ToolName, tc.Arguments)

	st.mu.Lock()
	st.consecutiveToolFailures = 0
	recordUsedPluginLocked(st, block.PluginID)
	if connID := strings.TrimSpace(block.ConnectionID); connID != "" {
		appendUniqueStringLocked(&st.sourceConnectionIDs, connID)
	}
	appendUniqueStringLocked(&st.originRefIDs, actStepID)
	if isWrite {
		if st.succeededWriteHashes == nil {
			st.succeededWriteHashes = make(map[string]bool)
		}
		st.succeededWriteHashes[callHash] = true
	}
	if execRes.SandboxUsed {
		st.sandboxUsed = true
	}
	st.appendStepWithIDLocked(actStepID, "act", "succeeded", fmt.Sprintf("executed tool %s", tc.ToolName), gp5Resp.Verdict, false, actStart, s.nowFn())
	// F-307 Checkpoint Point 3b: persist right after write Action completes!
	if isWrite {
		_ = s.persistCheckpointLocked(ctx, st)
	}
	st.mu.Unlock()

	// --- Stage 7: Result (GP-6 + custom guard blocks + mark propagation) ---
	return s.executeResultStage(ctx, st, tc, execRes)
}

func (s *Server) executeResultStage(ctx context.Context, st *runState, tc rpc.PlannedToolCall, execRes *pluginhost.ToolExecResult) (bool, error) {
	resStart := s.nowFn()
	resStepID := st.nextStepID("result")

	st.mu.Lock()
	spec := st.spec
	st.mu.Unlock()

	resultProv := execRes.Provenance
	if !resultProv.Valid() {
		resultProv = manifest.ProvenanceExternal
	}
	resultGuardRules := pluginhost.CollectGuardRules(spec.Blocks, manifest.SlotResult)
	gp6Resp, err := s.callGuardCheck(ctx, rpc.GuardCheckReq{
		GP:          rpc.GP6,
		WorkspaceID: st.workspaceID,
		AgentID:     st.agentID,
		RunID:       st.runID,
		StepID:      resStepID,
		Provenance:  resultProv,
		DataClass:   execRes.DataClass,
		ToolName:    tc.ToolName,
		Content:     execRes.Output,
		ExtraRules:  resultGuardRules,
	})
	if err != nil {
		st.mu.Lock()
		st.terminationReason = ReasonFault
		st.status = statusForError(err)
		st.appendStepWithIDLocked(resStepID, "result", "failed", "guard GP-6 failed (fail-closed): "+err.Error(), "", false, resStart, s.nowFn())
		st.mu.Unlock()
		return false, err
	}

	// F-436 (OD-140 / OD-151): Sole audit writer for secrets emitted in Tool/Plugin outputs.
	for _, f := range gp6Resp.Findings {
		if f.RuleID == "guard.f436.plugin_secret_output_detected" {
			s.appendAuditBestEffort(ctx, rpc.AuditAppendReq{
				WorkspaceID: st.workspaceID,
				ChainScope:  "workspace",
				EventKind:   "plugin_secret_output_detected",
				ActorKind:   "role",
				TargetRefs:  []string{"agent:" + st.agentID, "tool:" + tc.ToolName, "auto_report:true"},
				RunID:       st.runID,
				Result:      "ok",
			})
			break
		}
	}

	safeOutput := execRes.Output
	if gp6Resp.Verdict == rpc.VerdictBlock {
		safeOutput = "[tool result blocked by guard GP-6]"
	} else if gp6Resp.SanitizedText != "" || gp6Resp.Verdict == rpc.VerdictMask {
		safeOutput = gp6Resp.SanitizedText
	}

	st.mu.Lock()
	isTestRun := st.isTestRun
	if gp6Resp.Verdict == rpc.VerdictBlock {
		st.guardBlocks++
	}
	// Propagate ExternalReadMark (SR-11 / OD-76) & SensitiveReadMark (OD-50 / OD-77).
	if !execRes.Simulated {
		appendUniqueStringLocked(&st.originRefIDs, resStepID)
	}
	if !execRes.Simulated && (resultProv == manifest.ProvenanceExternal || gp6Resp.Provenance == manifest.ProvenanceExternal || gp6Resp.InjectionTaint || execRes.Suspicion) {
		st.externalReadMark = true
	}
	effClass := ctxpack.MaxDataClass(execRes.DataClass, gp6Resp.DataClass)
	if effClass.Valid() {
		st.maxDataClass = ctxpack.MaxDataClass(st.maxDataClass, effClass)
	}
	if !execRes.Simulated && ctxpack.IsSensitiveDataClass(effClass) {
		st.sensitiveReadMark = true
	}
	// Tool result is ALWAYS isolated in Layer 7 <untrusted_data provenance="external"> (OD-09, OD-37).
	st.messages = append(st.messages, rpc.ChatMessage{
		Role:       "tool",
		Content:    assembler.WrapUntrustedData("tool:"+tc.ToolName, resStepID, safeOutput),
		ToolCallID: tc.CallID,
		ToolName:   tc.ToolName,
	})
	st.appendStepWithIDLocked(resStepID, "result", "succeeded", fmt.Sprintf("GP-6 checked tool %s output", tc.ToolName), gp6Resp.Verdict, false, resStart, s.nowFn())
	// F-307 Checkpoint Point 4: persist right after Result GP-6 check completes!
	_ = s.persistCheckpointLocked(ctx, st)
	st.mu.Unlock()
	if gp6Resp.Verdict == rpc.VerdictBlock && !isTestRun {
		s.recordAgentGuardBlock(ctx, st.workspaceID, st.agentID, st.runID, extractGuardRuleID(gp6Resp.Findings, "guard.gp6.block"))
	}
	return false, nil
}

func (s *Server) finishRespondAndRecord(ctx context.Context, st *runState, draftResponse string) (*rpc.TriggerRunResp, error) {
	if err := s.checkCancelledOrPaused(ctx, st); err != nil {
		return s.snapshot(st), err
	}

	st.mu.Lock()
	spec := st.spec
	channelKind := st.channelKind
	if channelKind == "" {
		channelKind = rpc.ChannelInApp
	}
	st.mu.Unlock()

	// --- Stage 8: Respond (GP-7 + custom guard blocks + guard.restore) ---
	respStart := s.nowFn()
	respStepID := st.nextStepID("respond")
	respondGuardRules := pluginhost.CollectGuardRules(spec.Blocks, manifest.SlotRespond)

	gp7Resp, err := s.callGuardCheck(ctx, rpc.GuardCheckReq{
		GP:             rpc.GP7,
		WorkspaceID:    st.workspaceID,
		AgentID:        st.agentID,
		RunID:          st.runID,
		StepID:         respStepID,
		Provenance:     manifest.ProvenanceModel,
		ChannelKind:    channelKind,
		AllowedDomains: effectiveAllowedDomains(st),
		Content:        draftResponse,
		ExtraRules:     respondGuardRules,
	})
	if err != nil {
		st.mu.Lock()
		st.terminationReason = ReasonFault
		st.status = statusForError(err)
		st.appendStepWithIDLocked(respStepID, "respond", "failed", "guard GP-7 failed (fail-closed): "+err.Error(), "", false, respStart, s.nowFn())
		st.mu.Unlock()
		return s.snapshot(st), err
	}
	if gp7Resp.Verdict == rpc.VerdictBlock {
		st.mu.Lock()
		st.guardBlocks++
		s.pauseActiveTimerLocked(st, s.nowFn().UTC())
		st.appendStepWithIDLocked(respStepID, "respond", "blocked", "response blocked by GP-7", rpc.VerdictBlock, false, respStart, s.nowFn())
		if st.isTestRun {
			st.pendingApproval = nil
			st.terminationReason = ReasonRejected
			st.responseText = "시험 실행 중 보안 가드(GP-7)에 의해 응답이 차단되었어요."
			_ = s.transitionRunLocked(ctx, st, StatusStopped, "gp7_blocked_test_run", "platform")
			st.mu.Unlock()
			return s.snapshot(st), nil
		}
		s.setBlockChoiceLocked(st, respStepID, "respond", rpc.GP7, gp7Resp.SanitizedText, draftResponse, "", gp7Resp.Findings, nil, nil, nil, nil, nil)
		_ = s.transitionRunLocked(ctx, st, StatusBlocked, "gp7_blocked", "platform")
		st.mu.Unlock()
		s.recordAgentGuardBlock(ctx, st.workspaceID, st.agentID, st.runID, extractGuardRuleID(gp7Resp.Findings, "guard.gp7.block"))
		return s.snapshot(st), nil
	}

	safeResponse := draftResponse
	if gp7Resp.SanitizedText != "" || gp7Resp.Verdict == rpc.VerdictMask {
		safeResponse = gp7Resp.SanitizedText
	}

	// Restore run-scoped D-C3 pseudonyms via guard /guard/v1/restore (F-423/F-437:
	// owner in-app display ONLY with card last-4 rule; external channels refuse detokenization).
	restoredText, err := s.callGuardRestore(ctx, rpc.RestorePseudonymsReq{
		WorkspaceID: st.workspaceID,
		RunID:       st.runID,
		Text:        safeResponse,
		ChannelKind: channelKind,
		ForOwner:    true,
	})
	if err != nil {
		st.mu.Lock()
		st.terminationReason = ReasonFault
		st.status = statusForError(err)
		st.appendStepWithIDLocked(respStepID, "respond", "failed", "guard restore failed (fail-closed): "+err.Error(), gp7Resp.Verdict, false, respStart, s.nowFn())
		st.mu.Unlock()
		return s.snapshot(st), err
	}
	finalResponse := safeResponse
	if restoredText != "" {
		finalResponse = restoredText
	}

	st.mu.Lock()
	st.responseText = finalResponse
	st.appendStepWithIDLocked(respStepID, "respond", "succeeded", "GP-7 respond check & pseudonym restore completed", gp7Resp.Verdict, false, respStart, s.nowFn())
	st.mu.Unlock()

	// --- Stage 9: Record (GP-8 + F-906/F-907 memory evaluation; terminal defer triggers guard.run_end & keys.DestroyRunKey) ---
	recStart := s.nowFn()
	recStepID := st.nextStepID("record")

	st.mu.Lock()
	isTestRun := st.isTestRun
	extReadMark := st.externalReadMark
	trigProv := st.provenance
	sanitizedUserIn := st.sanitizedUserInput
	srcConns := slices.Clone(st.sourceConnectionIDs)
	origRefs := slices.Clone(st.originRefIDs)
	st.mu.Unlock()

	// F-906: Memory candidate provenance is strictly external whenever ANY external read occurred
	// OR trigger provenance was not owner; ONLY owner when zero external reads AND owner trigger!
	memProv := manifest.ProvenanceOwner
	if extReadMark || trigProv != manifest.ProvenanceOwner {
		memProv = manifest.ProvenanceExternal
	}

	gp8Resp, err := s.callGuardCheck(ctx, rpc.GuardCheckReq{
		GP:            rpc.GP8,
		WorkspaceID:   st.workspaceID,
		AgentID:       st.agentID,
		RunID:         st.runID,
		StepID:        recStepID,
		Provenance:    manifest.ProvenanceModel,
		StorageTarget: "record",
		Content:       finalResponse,
	})
	if err != nil {
		if ctx.Err() != nil {
			st.mu.Lock()
			st.terminationReason = ReasonFault
			st.status = statusForError(ctx.Err())
			st.appendStepWithIDLocked(recStepID, "record", "failed", "guard GP-8 cancelled: "+err.Error(), "", false, recStart, s.nowFn())
			st.mu.Unlock()
			return s.snapshot(st), ctx.Err()
		}
		// OD-12 / F-907 AC-907-5 / TC-907-5: Record/memory GP-8 failure MUST discard all memory candidates
		// (0 emitted) while keeping Run status completed!
		st.mu.Lock()
		st.memoryCandidates = nil
		st.structuredMemoryCandidates = nil
		st.finishedAt = s.nowFn()
		st.terminationReason = ReasonCompleted
		st.appendStepWithIDLocked(recStepID, "record", "succeeded", "GP-8 unavailable; discarded memory candidates while keeping Run completed (OD-12): "+err.Error(), "", false, recStart, st.finishedAt)
		if tErr := s.transitionRunLocked(ctx, st, StatusCompleted, ReasonCompleted, "engine"); tErr != nil {
			st.mu.Unlock()
			return s.snapshot(st), tErr
		}
		st.mu.Unlock()
		return s.snapshot(st), nil
	}

	var (
		recordSummary       = "GP-8 record check & audit completed"
		emittedLegacy       string
		emittedStructured   *rpc.MemoryCandidate
		emittedFiltered     *rpc.FilteredInstruction
		extraGuardBlockBump int
	)

	// OD-134 / F-438 / F-906 / F-907: only evaluate & emit memory candidates on non-test completed runs
	// when GP-8 record check does not block or hold.
	if !isTestRun && gp8Resp.Verdict != rpc.VerdictBlock && !gp8Resp.MemoryHeld {
		candidate := strings.TrimSpace(gp8Resp.SanitizedText)
		if candidate == "" {
			candidate = strings.TrimSpace(finalResponse)
		}
		if shouldEmitMemoryCandidate(sanitizedUserIn, candidate) {
			memGP8Resp, memErr := s.callGuardCheck(ctx, rpc.GuardCheckReq{
				GP:            rpc.GP8,
				WorkspaceID:   st.workspaceID,
				AgentID:       st.agentID,
				RunID:         st.runID,
				StepID:        recStepID,
				Provenance:    memProv,
				StorageTarget: "memory",
				Content:       candidate,
			})
			switch {
			case memErr != nil:
				// OD-12 / F-907: GP-8 error/timeout during memory evaluation discards all memory candidates
				// (0 emitted) while keeping Run completed!
				recordSummary = "GP-8 memory evaluation unavailable; discarded memory candidates while completing run (OD-12)"
			case memGP8Resp == nil || memGP8Resp.Verdict == rpc.VerdictBlock || memGP8Resp.DataClass == manifest.DataClassC4:
				if memGP8Resp != nil && memGP8Resp.Verdict == rpc.VerdictBlock {
					extraGuardBlockBump++
				}
				recordSummary = "GP-8 memory evaluation rejected candidate (blocked/D-C4)"
			default:
				memText := strings.TrimSpace(memGP8Resp.SanitizedText)
				if memText == "" && memGP8Resp.Verdict == rpc.VerdictAllow {
					memText = candidate
				}
				effMemProv := memProv
				if memGP8Resp.Provenance == manifest.ProvenanceExternal || memGP8Resp.InjectionTaint {
					effMemProv = manifest.ProvenanceExternal
				}
				if reason, filtered := detectFilteredMemoryDirective(effMemProv, memText, memGP8Resp.MemoryHeld, memGP8Resp.InjectionTaint); filtered {
					emittedFiltered = &rpc.FilteredInstruction{
						Provenance: effMemProv,
						Reason:     reason,
						Summary:    truncatePreview(memText, 200),
					}
					recordSummary = "GP-8 memory evaluation filtered directive (" + reason + ")"
				} else if memText != "" {
					emittedLegacy = memText
					usageProposal := inferMemoryUsageProposal(effMemProv, sanitizedUserIn, memText)
					emittedStructured = &rpc.MemoryCandidate{
						ID:                  "memc_" + randomID(),
						Content:             memText,
						Provenance:          effMemProv,
						StepID:              recStepID,
						UsageProposal:       usageProposal,
						SubjectProposal:     "self",
						SourceConnectionIDs: srcConns,
						OriginRefIDs:        origRefs,
					}
				}
			}
		}
	}

	st.mu.Lock()
	if gp8Resp.Verdict == rpc.VerdictBlock {
		st.guardBlocks++
	}
	st.guardBlocks += extraGuardBlockBump
	if emittedFiltered != nil {
		st.filteredInstructions = append(st.filteredInstructions, *emittedFiltered)
	}
	if emittedLegacy != "" {
		st.memoryCandidates = append(st.memoryCandidates, emittedLegacy)
	}
	if emittedStructured != nil {
		st.structuredMemoryCandidates = append(st.structuredMemoryCandidates, *emittedStructured)
	}
	st.finishedAt = s.nowFn()
	st.terminationReason = ReasonCompleted
	st.appendStepWithIDLocked(recStepID, "record", "succeeded", recordSummary, gp8Resp.Verdict, false, recStart, st.finishedAt)
	if err := s.transitionRunLocked(ctx, st, StatusCompleted, ReasonCompleted, "engine"); err != nil {
		st.mu.Unlock()
		return s.snapshot(st), err
	}
	st.mu.Unlock()

	return s.snapshot(st), nil
}

// --- Peer RPC Helpers & Terminal Cleanup ---

type guardAdapter struct{ s *Server }

func (g guardAdapter) Check(ctx context.Context, req rpc.GuardCheckReq) (*rpc.GuardCheckResp, error) {
	return g.s.callGuardCheck(ctx, req)
}

func (s *Server) callGuardCheck(ctx context.Context, req rpc.GuardCheckReq) (*rpc.GuardCheckResp, error) {
	if s.guard == nil {
		return nil, ErrGuardUnavailable
	}
	// F-402: Enforce strict per-GP timeout ceiling (default 2,000 ms, fail-closed!).
	gpCtx, cancel := context.WithTimeout(ctx, s.guardTimeoutFor(req.GP))
	defer cancel()

	var resp rpc.GuardCheckResp
	if err := s.guard.PostJSON(gpCtx, PathGuardCheck, ActionGuardCheck, req, &resp); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(gpCtx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("%w: %w", ErrGuardUnavailable, ErrGuardTimeout)
		}
		return nil, fmt.Errorf("%w: %v", ErrGuardUnavailable, err)
	}
	return &resp, nil
}

func (s *Server) callGuardRestore(ctx context.Context, req rpc.RestorePseudonymsReq) (string, error) {
	if s.guard == nil {
		return "", ErrGuardUnavailable
	}
	var resp rpc.RestorePseudonymsResp
	if err := s.guard.PostJSON(ctx, PathGuardRestore, ActionGuardRestore, req, &resp); err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return "", err
		}
		return "", fmt.Errorf("%w: %v", ErrGuardUnavailable, err)
	}
	return resp.Text, nil
}

// cleanupTerminalRun guarantees guard.run_end, keys.DestroyRunKey, sandboxd.cleanup,
// and run-grant eviction are executed exactly once when a Run reaches a terminal state (QA-19).
func (s *Server) cleanupTerminalRun(st *runState) {
	st.mu.Lock()
	if st.cleanedUp {
		st.mu.Unlock()
		return
	}
	st.cleanedUp = true
	runID := st.runID
	wsID := st.workspaceID
	keyCreated := st.runKeyCreated
	sandboxUsed := st.sandboxUsed
	st.mu.Unlock()

	// Use a detached bounded context so cleanup still completes after emergency-stop cancellation.
	cleanCtx, cancel := context.WithTimeout(context.Background(), cleanupTimeout)
	defer cancel()

	// 1. Always notify guard run_end so run-scoped pseudonym tables are wiped (QA-19).
	if s.guard != nil {
		_ = s.guard.PostJSON(cleanCtx, PathGuardRunEnd, ActionGuardRunEnd, rpc.RunEndNotifyReq{
			WorkspaceID: wsID,
			RunID:       runID,
		}, nil)
	}
	// 2. Always destroy ephemeral Run key via keys role (QA-19, DP-04).
	if s.keys != nil && keyCreated {
		_, _ = s.keys.DestroyRunKey(cleanCtx, runID)
	}
	// 3. Clean up sandbox resources if used.
	if s.sandboxd != nil && sandboxUsed {
		_ = s.sandboxd.PostJSON(cleanCtx, PathSandboxCleanup, ActionSandboxCleanup, rpc.SandboxCleanupReq{
			WorkspaceID: wsID,
			RunID:       runID,
		}, nil)
	}
	// 4. Evict any this_run grants.
	s.grants.ClearRunGrants(runID)
	// 5. Immediately delete D-45 Run checkpoint on terminal state (F-307, OD-109, AC-307-5).
	_ = s.deleteCheckpoint(cleanCtx, wsID, runID)
}

func (s *Server) appendAuditBestEffort(ctx context.Context, req rpc.AuditAppendReq) {
	if s.core == nil {
		return
	}
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	_ = s.core.PostJSON(auditCtx, PathCoreAudit, ActionCoreAudit, req, nil)
}

// emitUsageBestEffort sends a numeric-only F-822 usage event to core non-blockingly.
// Never carries content, URLs, or PII.
func (s *Server) emitUsageBestEffort(req rpc.UsageRecordReq) {
	if s.core == nil || strings.TrimSpace(req.Metric) == "" {
		return
	}
	if strings.TrimSpace(req.EventID) == "" {
		req.EventID = "eusg-" + newUUID()
	}
	select {
	case s.usageSem <- struct{}{}:
		s.usageWG.Add(1)
		go func() {
			defer func() {
				<-s.usageSem
				s.usageWG.Done()
			}()
			base := s.bgCtx
			if base == nil {
				base = context.Background()
			}
			usageCtx, cancel := context.WithTimeout(base, 2*time.Second)
			defer cancel()
			_ = s.core.PostJSON(usageCtx, PathCoreUsageRecord, ActionCoreUsageRecord, req, nil)
		}()
	default:
		// Drop rather than block execution if usage dispatch queue is saturated.
	}
}

// --- Active Run Tracking & State Helpers ---

func (s *Server) registerActiveRun(runID, wsID, agentID string, cancel context.CancelFunc) {
	s.mu.Lock()
	s.activeCancels[runID] = &activeRunHandle{
		workspaceID: wsID,
		agentID:     agentID,
		cancel:      cancel,
	}
	s.mu.Unlock()
}

func (s *Server) unregisterActiveRun(runID string) {
	s.mu.Lock()
	delete(s.activeCancels, runID)
	s.mu.Unlock()
}

func (s *Server) isAgentPaused(workspaceID, agentID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.pausedAgents[pauseKey(workspaceID, "*")]; ok {
		return true
	}
	_, ok := s.pausedAgents[pauseKey(workspaceID, agentID)]
	return ok
}

func (s *Server) checkCancelledOrPaused(ctx context.Context, st *runState) error {
	if ctx.Err() != nil {
		st.mu.Lock()
		if !isTerminalStatus(st.status) {
			st.status = StatusStopped
		}
		st.mu.Unlock()
		return ctx.Err()
	}
	if s.isAgentPaused(st.workspaceID, st.agentID) {
		st.mu.Lock()
		if !isTerminalStatus(st.status) {
			st.status = StatusStopped
		}
		st.mu.Unlock()
		return ErrAgentPaused
	}
	return nil
}

func (s *Server) setBlockChoiceLocked(
	st *runState,
	stepID, stage string,
	gp rpc.GuardPoint,
	maskedText, rawText, dest string,
	findings []rpc.GuardFinding,
	modelBlock *rpc.RuntimeBlock,
	toolCall *rpc.PlannedToolCall,
	toolBlock *rpc.RuntimeBlock,
	gp4Proof *rpc.VerdictProof,
	remaining []rpc.PlannedToolCall,
) {
	now := s.nowFn()
	toolName := ""
	actionKind := manifest.ActionKindNone
	riskTier := manifest.RiskTierIrreversibleWrite
	var parsedArgs map[string]any
	argsHash := ""
	var blkVal rpc.RuntimeBlock
	if toolBlock != nil {
		blkVal = *toolBlock
		if toolBlock.ActionKind != "" {
			actionKind = toolBlock.ActionKind
		}
		if toolBlock.RiskTier != "" {
			riskTier = toolBlock.RiskTier
		}
	}
	if toolCall != nil {
		toolName = toolCall.ToolName
		if dest == "" {
			dest = toolCall.Destination
		}
		parsedArgs = deepCopyMap(toolCall.Arguments)
		if len(toolCall.Arguments) > 0 {
			argsHash = approval.ArgsHash(toolCall.Arguments)
		}
	}
	defaultRule := "guard." + strings.ToLower(string(gp)) + ".block"
	st.pendingApproval = &rpc.PendingApproval{
		ApprovalID:      "blk_" + randomID(),
		WorkspaceID:     st.workspaceID,
		RunID:           st.runID,
		StepID:          stepID,
		AgentID:         st.agentID,
		AgentName:       st.spec.AgentName,
		ToolName:        toolName,
		ActionKind:      string(actionKind),
		Destination:     dest,
		ParsedArgs:      parsedArgs,
		ArgsHash:        argsHash,
		Reason:          fmt.Sprintf("blocked by guard %s (choose mask_and_send, edit, or cancel)", gp),
		AllowedScopes:   []string{"mask_and_send", "edit", "cancel"},
		Kind:            "guard_block_choice",
		Status:          "pending",
		GuardRule:       extractGuardRuleID(findings, defaultRule),
		GuardStage:      string(gp),
		MaskedPreview:   buildMaskedPreview(stage, maskedText),
		OutboundSummary: buildOutboundSummary(displayToolName(toolName, blkVal), dest, actionKind, riskTier),
		RiskLevel:       "high",
		CreatedAt:       now,
		ExpiresAt:       s.computeBlockChoiceDeadline(now, st),
	}
	st.expiringSoonSent = false
	st.responseText = buildBlockChoiceResponseText(stage, gp, toolName, blkVal)
	st.blockPause = &blockPauseContext{
		gp:             gp,
		stage:          stage,
		maskedText:     maskedText,
		rawText:        rawText,
		destination:    dest,
		modelBlock:     modelBlock,
		toolCall:       toolCall,
		toolBlock:      toolBlock,
		gp4Proof:       gp4Proof,
		remainingCalls: cloneToolCalls(remaining),
	}
}

func (s *Server) snapshot(st *runState) *rpc.TriggerRunResp {
	st.mu.Lock()
	defer st.mu.Unlock()

	end := st.finishedAt
	if end.IsZero() {
		end = s.nowFn()
	}
	latencyMs := end.Sub(st.startedAt).Milliseconds()
	if latencyMs < 0 {
		latencyMs = 0
	}

	var pendingCopy *rpc.PendingApproval
	if st.pendingApproval != nil {
		pendingCopy = clonePendingApproval(st.pendingApproval)
	}
	revID := ""
	brainID := ""
	if st.spec != nil {
		revID = st.spec.RevisionID
		brainID = st.spec.BrainVersionID
	}

	return &rpc.TriggerRunResp{
		RunID:                      st.runID,
		IsTestRun:                  st.isTestRun,
		Status:                     st.status,
		OverallStatus:              ComputeOverallRunStatus(st.status, st.steps),
		TerminationReason:          st.terminationReason,
		PolicyWakeupVerdict:        st.policyWakeupVerdict,
		PriorApprovalStatus:        st.priorApprovalStatus,
		RevisionID:                 revID,
		BrainVersionID:             brainID,
		SanitizedInput:             st.sanitizedUserInput,
		ResponseText:               st.responseText,
		Steps:                      slices.Clone(st.steps),
		PendingApproval:            pendingCopy,
		SimulatedActions:           slices.Clone(st.simulatedActions),
		WouldRequireApprovals:      slices.Clone(st.wouldRequireApprovals),
		GuardBlocks:                st.guardBlocks,
		LatencyMs:                  latencyMs,
		PromptTokens:               st.promptTokens,
		OutputTokens:               st.outputTokens,
		ExternalReadMark:           st.externalReadMark,
		SensitiveReadMark:          st.sensitiveReadMark,
		MemoryCandidates:           slices.Clone(st.memoryCandidates),
		StructuredMemoryCandidates: cloneMemoryCandidates(st.structuredMemoryCandidates),
		FilteredInstructions:       slices.Clone(st.filteredInstructions),
		ContextUsedItemIDs:         slices.Clone(st.contextUsedItemIDs),
		ContextDroppedCounts:       copyIntMap(st.contextDroppedCounts),
		ContextIndexStateID:        st.contextIndexStateID,
		UsedPluginIDs:              slices.Clone(st.usedPluginIDs),
	}
}

// --- F-306 State Transition Enforcement, Wakeup Policy & Concurrency Helpers ---

// transitionRunLocked validates the closed 21-edge F-306 Run state transition table,
// persists the D-45 checkpoint BEFORE mutating live status (TC-306-3), and emits
// `run_state_changed` audit records (TC-306-4). Caller MUST hold st.mu.
func (s *Server) transitionRunLocked(ctx context.Context, st *runState, nextStatus, reasonCode, triggeredBy string) error {
	prev := st.status
	if prev == nextStatus && prev != "" {
		return nil
	}
	if !CanTransitionRun(prev, nextStatus) {
		st.invalidTransitionCount++
		if st.invalidTransitionCount >= 3 && !isTerminalStatus(prev) {
			st.status = StatusFailed
			st.terminationReason = "invalid_state_transition_engine_fault"
		}
		return fmt.Errorf("%w: %q -> %q", ErrIllegalStateTransition, prev, nextStatus)
	}

	// Persist BEFORE committing transition (F-306 MUST 3, TC-306-3).
	st.status = nextStatus
	if err := s.persistCheckpointLocked(ctx, st); err != nil {
		st.status = prev
		return err
	}

	// Emit run_state_changed audit event (F-306 MUST 4, TC-306-4).
	if s.core != nil {
		auditReq := rpc.AuditAppendReq{
			WorkspaceID:    st.workspaceID,
			ChainScope:     "workspace",
			EventKind:      "run_state_changed",
			ActorAccountID: st.actorAccountID,
			ActorKind:      "role",
			TargetRefs:     []string{"agent:" + st.agentID, "run:" + st.runID, "from:" + prev, "to:" + nextStatus, "reason:" + reasonCode, "by:" + triggeredBy},
			RunID:          st.runID,
			Result:         "ok",
		}
		if s.requireAuditOnTransition {
			auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
			err := s.core.PostJSON(auditCtx, PathCoreAudit, ActionCoreAudit, auditReq, nil)
			cancel()
			if err != nil {
				st.status = prev
				return fmt.Errorf("%w: %v", ErrAuditTransitionFailed, err)
			}
		} else {
			s.appendAuditBestEffort(ctx, auditReq)
		}
	}

	st.transitions = append(st.transitions, RunTransition{
		From:        prev,
		To:          nextStatus,
		ReasonCode:  reasonCode,
		TriggeredBy: triggeredBy,
		OccurredAt:  s.nowFn(),
	})
	return nil
}

func (s *Server) agentSemaphore(wsID, agentID string) chan struct{} {
	key := pauseKey(wsID, agentID)
	s.mu.Lock()
	defer s.mu.Unlock()
	sem, ok := s.agentSemaphores[key]
	if !ok {
		sem = make(chan struct{}, s.maxConcurrentPerAgent)
		s.agentSemaphores[key] = sem
	}
	return sem
}

func effectivePolicyLocked(st *runState) approval.PolicyRuleSet {
	if st.wakeupPolicy != nil {
		cp := *st.wakeupPolicy
		cp.Budgets = approval.CloneBudgetConfig(st.wakeupPolicy.Budgets)
		return cp
	}
	if st.spec == nil {
		return approval.PolicyRuleSet{AutonomyLevel: manifest.AutonomyL0}
	}
	return approval.PolicyRuleSet{
		AutonomyLevel:  st.spec.AutonomyLevel,
		WorkspaceCap:   st.spec.WorkspaceCap,
		PolicyDo:       slices.Clone(st.spec.PolicyDo),
		PolicyDont:     slices.Clone(st.spec.PolicyDont),
		PolicyAskFirst: slices.Clone(st.spec.PolicyAskFirst),
		AllowedDomains: slices.Clone(st.spec.AllowedDomains),
		Budgets:        approval.CloneBudgetConfig(st.spec.Budgets),
	}
}

func effectiveAllowedDomains(st *runState) []string {
	st.mu.Lock()
	defer st.mu.Unlock()
	return effectivePolicyLocked(st).AllowedDomains
}

func policyFromRPC(lp *rpc.PolicySnapshot, fallback approval.PolicyRuleSet) approval.PolicyRuleSet {
	if lp == nil {
		return fallback
	}
	aut := lp.AutonomyLevel
	if aut == "" {
		aut = fallback.AutonomyLevel
	}
	wsCap := lp.WorkspaceCap
	if wsCap == "" {
		wsCap = fallback.WorkspaceCap
	}
	budgets := approval.CloneBudgetConfig(lp.Budgets)
	if budgets == nil {
		budgets = approval.CloneBudgetConfig(fallback.Budgets)
	}
	return approval.PolicyRuleSet{
		AutonomyLevel:  aut,
		WorkspaceCap:   wsCap,
		PolicyDo:       slices.Clone(lp.PolicyDo),
		PolicyDont:     slices.Clone(lp.PolicyDont),
		PolicyAskFirst: slices.Clone(lp.PolicyAskFirst),
		AllowedDomains: slices.Clone(lp.AllowedDomains),
		Budgets:        budgets,
	}
}

// reissueOnArgsMismatchLocked closes the mismatched approval as closed_used and opens
// a fresh pending approval card with the current args (F-313 AC-313-13, OD-162).
func (s *Server) reissueOnArgsMismatchLocked(st *runState, prior *rpc.PendingApproval, tc rpc.PlannedToolCall, block rpc.RuntimeBlock, dest string, actionKind manifest.ActionKind) {
	now := s.nowFn()
	prior.Status = "closed_used"
	st.priorApprovalStatus = "closed_used"
	st.pendingApproval = &rpc.PendingApproval{
		ApprovalID:      newUUID(),
		WorkspaceID:     st.workspaceID,
		RunID:           st.runID,
		StepID:          prior.StepID,
		AgentID:         st.agentID,
		AgentName:       prior.AgentName,
		ToolName:        tc.ToolName,
		ActionKind:      string(actionKind),
		Destination:     dest,
		ParsedArgs:      deepCopyMap(tc.Arguments),
		ArgsHash:        approval.ArgsHash(tc.Arguments),
		Reason:          "실행 직전 인자가 승인 당시와 달라져 새 승인이 필요해요 (OD-43, AC-313-13)",
		AlwaysApprove:   prior.AlwaysApprove,
		AllowedScopes:   slices.Clone(prior.AllowedScopes),
		Kind:            "approval",
		Status:          "pending",
		GuardRule:       "cp22.args_hash_mismatch",
		GuardStage:      string(rpc.GP4),
		OutboundSummary: prior.OutboundSummary,
		RiskLevel:       prior.RiskLevel,
		CreatedAt:       now,
		ExpiresAt:       now.Add(s.approvalTTL),
	}
	st.status = StatusWaitingApproval
	st.responseText = "승인된 인자와 실행 직전 인자가 달라 안전을 위해 새 승인 요청을 만들었어요."
	st.appendStepLocked("action_guard", StepWaitingApproval, "argument hash mismatch before execution; closed prior as closed_used and reissued (AC-313-13)", "", false, now, now)
}

// issuePolicyChangedApprovalLocked closes prior approval as closed_used and asks the user
// once-only confirmation when wakeup policies are incomparable or unreadable (F-307/F-313 OD-129).
func (s *Server) issuePolicyChangedApprovalLocked(
	st *runState,
	prior *rpc.PendingApproval,
	tc rpc.PlannedToolCall,
	block rpc.RuntimeBlock,
	dest string,
	actionKind manifest.ActionKind,
	livePol *approval.PolicyRuleSet,
	diffs []rpc.PolicyDiffItem,
	reason string,
) {
	now := s.nowFn()
	prior.Status = "closed_used"
	st.priorApprovalStatus = "closed_used"
	st.pendingLivePolicy = livePol
	st.pendingApproval = &rpc.PendingApproval{
		ApprovalID:      newUUID(),
		WorkspaceID:     st.workspaceID,
		RunID:           st.runID,
		StepID:          prior.StepID,
		AgentID:         st.agentID,
		AgentName:       prior.AgentName,
		ToolName:        tc.ToolName,
		ActionKind:      string(actionKind),
		Destination:     dest,
		ParsedArgs:      deepCopyMap(tc.Arguments),
		ArgsHash:        approval.ArgsHash(tc.Arguments),
		Reason:          reason,
		AlwaysApprove:   true,
		AllowedScopes:   []string{approval.ScopeOnce},
		Kind:            "policy_changed_approval",
		Status:          "pending",
		GuardRule:       "od129.policy_wakeup_incomparable",
		GuardStage:      string(rpc.GP4),
		OutboundSummary: prior.OutboundSummary,
		RiskLevel:       "high",
		PolicyDiffs:     diffs,
		CreatedAt:       now,
		ExpiresAt:       now.Add(s.approvalTTL),
	}
	st.status = StatusWaitingApproval
	st.responseText = reason
	st.appendStepLocked("action_guard", StepWaitingApproval, "wakeup policy incomparable or unreadable; closed prior as closed_used and requested confirmation (OD-129)", "", false, now, now)
}

func clonePendingApproval(p *rpc.PendingApproval) *rpc.PendingApproval {
	if p == nil {
		return nil
	}
	cp := *p
	cp.AllowedScopes = slices.Clone(p.AllowedScopes)
	cp.ParsedArgs = deepCopyMap(p.ParsedArgs)
	cp.PolicyDiffs = slices.Clone(p.PolicyDiffs)
	return &cp
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func (st *runState) nextStepID(stage string) string {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.stepSeq++
	return fmt.Sprintf("step_%d_%s", st.stepSeq, stage)
}

func (st *runState) appendStepLocked(stage, status, summary string, verdict rpc.GuardVerdict, unknownOutcome bool, start, end time.Time) {
	st.stepSeq++
	stepID := fmt.Sprintf("step_%d_%s", st.stepSeq, stage)
	st.appendStepWithIDLocked(stepID, stage, status, summary, verdict, unknownOutcome, start, end)
}

func (st *runState) appendStepWithIDLocked(stepID, stage, status, summary string, verdict rpc.GuardVerdict, unknownOutcome bool, start, end time.Time) {
	st.steps = append(st.steps, rpc.StepRecord{
		StepID:         stepID,
		Stage:          stage,
		Status:         status,
		Summary:        summary,
		GuardVerdict:   verdict,
		UnknownOutcome: unknownOutcome,
		StartedAt:      start,
		FinishedAt:     end,
	})
}

// --- Pure Helpers ---

func pauseKey(workspaceID, agentID string) string {
	return workspaceID + "\x00" + agentID
}

func isTerminalStatus(status string) bool {
	switch status {
	case StatusCompleted, StatusFailed, StatusStopped, StatusExpired:
		return true
	default:
		return false
	}
}

func statusForError(err error) string {
	if errors.Is(err, context.Canceled) || errors.Is(err, ErrAgentPaused) {
		return StatusStopped
	}
	return StatusFailed
}

func collectToolDefs(blocks []rpc.RuntimeBlock) []rpc.ToolDef {
	var defs []rpc.ToolDef
	for _, b := range blocks {
		if !b.Enabled || b.Kind != manifest.BlockKindTool {
			continue
		}
		name := b.Name
		if name == "" {
			name = b.BlockID
		}
		// F-603 MUST NOT 2-3: Use verification-pinned description and input schema verbatim when present.
		desc := b.PinnedDescription
		if strings.TrimSpace(desc) == "" {
			desc = fmt.Sprintf("tool %s (risk=%s, action_kind=%s)", name, b.RiskTier, b.ActionKind)
		}
		var params map[string]any
		if len(b.PinnedInputSchema) > 0 {
			params = deepCopyMap(b.PinnedInputSchema)
		} else {
			params = defaultToolParameters(name, b)
		}
		defs = append(defs, rpc.ToolDef{
			Name:        name,
			Description: desc,
			Parameters:  params,
		})
	}
	return defs
}

func recordUsedPluginLocked(st *runState, pluginID string) {
	p := strings.TrimSpace(pluginID)
	if pluginhost.IsPlatformPlugin(p) {
		return
	}
	if !slices.Contains(st.usedPluginIDs, p) {
		st.usedPluginIDs = append(st.usedPluginIDs, p)
	}
}

func boolArg(args map[string]any, key string) bool {
	if args == nil {
		return false
	}
	v, ok := args[key]
	if !ok || v == nil {
		return false
	}
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return strings.EqualFold(strings.TrimSpace(x), "true") || strings.TrimSpace(x) == "1"
	default:
		return false
	}
}

func defaultToolParameters(name string, b rpc.RuntimeBlock) map[string]any {
	if pluginhost.IsWebReadTool(name, b) {
		return map[string]any{
			"type": "object",
			"properties": map[string]any{
				"url": map[string]any{"type": "string", "description": "Target HTTP(S) URL to read"},
			},
			"required": []string{"url"},
		}
	}
	switch b.ActionKind {
	case manifest.ActionKindExternalSend:
		return map[string]any{
			"type": "object",
			"properties": map[string]any{
				"to":      map[string]any{"type": "string", "description": "Recipient address or channel"},
				"subject": map[string]any{"type": "string", "description": "Optional subject"},
				"body":    map[string]any{"type": "string", "description": "Message body"},
			},
			"required": []string{"to", "body"},
		}
	case manifest.ActionKindMoneyOut, manifest.ActionKindPermanentDelete, manifest.ActionKindPermissionOrSecretChange:
		return map[string]any{
			"type": "object",
			"properties": map[string]any{
				"target": map[string]any{"type": "string", "description": "Target resource or destination"},
				"reason": map[string]any{"type": "string", "description": "Justification or payload"},
			},
			"required": []string{"target"},
		}
	default:
		return map[string]any{
			"type": "object",
			"properties": map[string]any{
				"input": map[string]any{"type": "string", "description": "Input parameter"},
			},
		}
	}
}

func findToolBlock(blocks []rpc.RuntimeBlock, toolName string) (rpc.RuntimeBlock, bool) {
	for _, b := range blocks {
		if !b.Enabled || b.Kind != manifest.BlockKindTool {
			continue
		}
		if b.Name == toolName || b.BlockID == toolName {
			return b, true
		}
	}
	return rpc.RuntimeBlock{}, false
}

func resolveActionDestination(tc rpc.PlannedToolCall, block rpc.RuntimeBlock) string {
	if strings.TrimSpace(tc.Destination) != "" {
		return strings.TrimSpace(tc.Destination)
	}
	for _, key := range []string{"destination", "to", "recipient", "url", "target"} {
		if tc.Arguments != nil {
			if v, ok := tc.Arguments[key].(string); ok && strings.TrimSpace(v) != "" {
				return strings.TrimSpace(v)
			}
		}
	}
	return strings.TrimSpace(block.Endpoint)
}

func matchesPolicyList(rules []string, toolName string, actionKind manifest.ActionKind, dest string, allowWildcard bool) bool {
	normTool := strings.ToLower(strings.TrimSpace(toolName))
	normKind := strings.ToLower(strings.TrimSpace(string(actionKind)))
	normDest := strings.ToLower(strings.TrimSpace(dest))
	for _, raw := range rules {
		r := strings.ToLower(strings.TrimSpace(raw))
		if r == "" {
			continue
		}
		if allowWildcard && r == "*" {
			return true
		}
		if r == normTool || r == "tool:"+normTool {
			return true
		}
		if normKind != "" && normKind != string(manifest.ActionKindNone) && (r == normKind || r == "action:"+normKind) {
			return true
		}
		if normDest != "" && (r == normDest || r == "dest:"+normDest) {
			return true
		}
	}
	return false
}

func mergeStrings(a, b []string) []string {
	out := make([]string, 0, len(a)+len(b))
	seen := make(map[string]struct{}, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, item := range list {
			if _, ok := seen[item]; !ok {
				seen[item] = struct{}{}
				out = append(out, item)
			}
		}
	}
	return out
}

func cloneToolCall(tc rpc.PlannedToolCall) rpc.PlannedToolCall {
	return rpc.PlannedToolCall{
		CallID:      tc.CallID,
		ToolName:    tc.ToolName,
		Destination: tc.Destination,
		Arguments:   deepCopyMap(tc.Arguments),
	}
}

func cloneToolCalls(in []rpc.PlannedToolCall) []rpc.PlannedToolCall {
	if len(in) == 0 {
		return nil
	}
	out := make([]rpc.PlannedToolCall, len(in))
	for i, tc := range in {
		out[i] = cloneToolCall(tc)
	}
	return out
}

func extractArgsFromGP4Sanitized(tc rpc.PlannedToolCall, block rpc.RuntimeBlock, sanitized string) (map[string]any, bool) {
	trimmed := strings.TrimSpace(sanitized)
	if trimmed == "" {
		return nil, false
	}
	if pluginhost.IsWebReadTool(tc.ToolName, block) {
		args := deepCopyMap(tc.Arguments)
		if args == nil {
			args = map[string]any{}
		}
		args["url"] = trimmed
		return args, true
	}
	// Direct JSON object (e.g. user edited arguments JSON directly).
	if strings.HasPrefix(trimmed, "{") {
		var parsed map[string]any
		if json.Unmarshal([]byte(trimmed), &parsed) == nil && parsed != nil {
			return parsed, true
		}
	}
	// Container MCP canonical format: "<toolName>|<json>"
	if block.Runtime == manifest.RuntimeContainer || strings.HasPrefix(trimmed, tc.ToolName+"|") {
		if idx := strings.IndexByte(trimmed, '|'); idx >= 0 {
			var parsed map[string]any
			if json.Unmarshal([]byte(strings.TrimSpace(trimmed[idx+1:])), &parsed) == nil && parsed != nil {
				return parsed, true
			}
		}
	}
	// Declarative HTTP canonical format: "METHOD URL\n<jsonBody>" or "METHOD URL"
	if nl := strings.IndexByte(trimmed, '\n'); nl >= 0 {
		bodyPart := strings.TrimSpace(trimmed[nl+1:])
		var parsed map[string]any
		if json.Unmarshal([]byte(bodyPart), &parsed) == nil && parsed != nil {
			return parsed, true
		}
	}
	if sp := strings.IndexByte(trimmed, ' '); sp > 0 {
		urlPart := strings.TrimSpace(trimmed[sp+1:])
		if urlPart != "" {
			args := deepCopyMap(tc.Arguments)
			if args == nil {
				args = map[string]any{}
			}
			for _, key := range []string{"url", "destination", "target"} {
				if _, exists := args[key]; exists {
					args[key] = urlPart
					return args, true
				}
			}
			return args, true
		}
	}
	return nil, false
}

func alignToolCallWithGP4(tc *rpc.PlannedToolCall, dest *string, block rpc.RuntimeBlock, sanitized string) {
	if tc == nil || strings.TrimSpace(sanitized) == "" {
		return
	}
	if pluginhost.IsWebReadTool(tc.ToolName, block) {
		trimmed := strings.TrimSpace(sanitized)
		if tc.Arguments == nil {
			tc.Arguments = map[string]any{}
		}
		if _, hasURL := tc.Arguments["url"]; hasURL || strings.TrimSpace(tc.Destination) == "" {
			tc.Arguments["url"] = trimmed
		}
		if strings.TrimSpace(tc.Destination) != "" {
			tc.Destination = trimmed
		}
		if dest != nil {
			*dest = trimmed
		}
		return
	}
	if parsed, ok := extractArgsFromGP4Sanitized(*tc, block, sanitized); ok {
		tc.Arguments = parsed
		if dest != nil {
			if resolved := resolveActionDestination(*tc, block); resolved != "" {
				*dest = resolved
			}
		}
	}
}

func applyGP4TextToToolCall(tc *rpc.PlannedToolCall, block rpc.RuntimeBlock, candidate string) bool {
	if tc == nil {
		return false
	}
	trimmed := strings.TrimSpace(candidate)
	if trimmed == "" {
		return false
	}
	if pluginhost.IsWebReadTool(tc.ToolName, block) {
		if tc.Arguments == nil {
			tc.Arguments = map[string]any{}
		}
		tc.Arguments["url"] = trimmed
		tc.Destination = trimmed
		return true
	}
	if parsed, ok := extractArgsFromGP4Sanitized(*tc, block, trimmed); ok {
		tc.Arguments = parsed
		return true
	}
	// Plain text edit fallback for human-edited message/body payloads.
	if tc.Arguments == nil {
		tc.Arguments = map[string]any{}
	}
	for _, key := range []string{"body", "text", "message", "content", "input"} {
		if _, exists := tc.Arguments[key]; exists {
			tc.Arguments[key] = trimmed
			return true
		}
	}
	tc.Arguments["body"] = trimmed
	return true
}

func extractGuardRuleID(findings []rpc.GuardFinding, fallback string) string {
	for _, f := range findings {
		if id := strings.TrimSpace(f.RuleID); id != "" {
			return id
		}
		if cat := strings.TrimSpace(f.Category); cat != "" {
			return cat
		}
	}
	return fallback
}

func truncatePreview(s string, maxRunes int) string {
	trimmed := strings.TrimSpace(s)
	if maxRunes <= 0 {
		return ""
	}
	runes := []rune(trimmed)
	if len(runes) <= maxRunes {
		return trimmed
	}
	return string(runes[:maxRunes]) + "..."
}

func buildMaskedPreview(stage, maskedText string) string {
	if stage == "think" {
		var msgs []rpc.ChatMessage
		if json.Unmarshal([]byte(maskedText), &msgs) == nil && len(msgs) > 0 {
			for i := len(msgs) - 1; i >= 0; i-- {
				if msgs[i].Role == "user" && !strings.HasPrefix(strings.TrimSpace(msgs[i].Content), "<untrusted_data") {
					return truncatePreview(msgs[i].Content, 400)
				}
			}
			for i := len(msgs) - 1; i >= 0; i-- {
				if msgs[i].Role != "system" && strings.TrimSpace(msgs[i].Content) != "" {
					return truncatePreview(msgs[i].Content, 400)
				}
			}
		}
	}
	return truncatePreview(maskedText, 400)
}

func buildOutboundSummary(toolDisplay, dest string, actionKind manifest.ActionKind, riskTier manifest.RiskTier) string {
	parts := make([]string, 0, 3)
	if strings.TrimSpace(toolDisplay) != "" {
		parts = append(parts, "도구: "+strings.TrimSpace(toolDisplay))
	}
	if strings.TrimSpace(dest) != "" {
		parts = append(parts, "대상: "+strings.TrimSpace(dest))
	}
	if actionKind != "" && actionKind != manifest.ActionKindNone {
		parts = append(parts, "유형: "+string(actionKind))
	} else if riskTier != "" {
		parts = append(parts, "위험도: "+string(riskTier))
	}
	if len(parts) == 0 {
		return "외부 전송 또는 응답 출력 확인이 필요해요."
	}
	return strings.Join(parts, " · ")
}

func riskLevelForAction(tier manifest.RiskTier, alwaysApprove bool) string {
	if alwaysApprove || tier == manifest.RiskTierIrreversibleWrite {
		return "high"
	}
	if tier == manifest.RiskTierReversibleWrite {
		return "medium"
	}
	return "low"
}

func displayToolName(toolName string, block rpc.RuntimeBlock) string {
	if n := strings.TrimSpace(block.Name); n != "" {
		return n
	}
	if n := strings.TrimSpace(toolName); n != "" {
		return n
	}
	return strings.TrimSpace(block.BlockID)
}

func buildBlockChoiceResponseText(stage string, gp rpc.GuardPoint, toolName string, block rpc.RuntimeBlock) string {
	label := displayToolName(toolName, block)
	switch stage {
	case "think":
		return fmt.Sprintf("모델에 전달하려는 내용에서 보안 가드(%s) 차단 항목이 감지되어 멈췄어요. 가린 뒤 보내기, 직접 수정 후 진행, 또는 취소를 선택해 주세요.", gp)
	case "action_guard", "act":
		if label != "" {
			return fmt.Sprintf("'%s' 도구 실행 내용에서 보안 가드(%s) 차단 항목이 감지되어 멈췄어요. 가린 뒤 진행, 수정 후 진행, 또는 취소를 선택해 주세요.", label, gp)
		}
		return fmt.Sprintf("도구 실행 내용에서 보안 가드(%s) 차단 항목이 감지되어 멈췄어요. 가린 뒤 진행, 수정 후 진행, 또는 취소를 선택해 주세요.", gp)
	case "respond":
		return fmt.Sprintf("에이전트 응답에서 보안 가드(%s) 차단 항목이 감지되어 출력을 멈췄어요. 가린 뒤 표시, 수정 후 표시, 또는 취소를 선택해 주세요.", gp)
	default:
		return fmt.Sprintf("보안 가드(%s)에서 민감정보나 정책 위반이 감지되어 일시 멈췄어요. 처리 방법을 선택해 주세요.", gp)
	}
}

func isValidChatMessageSlice(msgs []rpc.ChatMessage) bool {
	if len(msgs) == 0 {
		return false
	}
	for _, m := range msgs {
		switch m.Role {
		case "system", "user", "assistant", "tool":
		default:
			return false
		}
	}
	return true
}

func replaceLayer4UserMessage(msgs []rpc.ChatMessage, replacement string) {
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].Role == "user" && !strings.HasPrefix(strings.TrimSpace(msgs[i].Content), "<untrusted_data") {
			msgs[i].Content = replacement
			return
		}
	}
	for i := len(msgs) - 1; i >= 0; i-- {
		if msgs[i].Role == "user" {
			msgs[i].Content = replacement
			return
		}
	}
}

func isFailClosedToolError(err error) bool {
	return errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, ErrAgentPaused) ||
		errors.Is(err, ErrGuardUnavailable) ||
		errors.Is(err, ErrKeysUnavailable) ||
		errors.Is(err, pluginhost.ErrInvalidGP4Proof) ||
		errors.Is(err, pluginhost.ErrPluginVerifyFailed) ||
		errors.Is(err, pluginhost.ErrNoIsolation)
}

func classifyRuntimeToolError(toolDisplay string, tier manifest.RiskTier, err error) (stepStatus, summary string, unknownOutcome bool) {
	msg := err.Error()
	lower := strings.ToLower(msg)
	isWrite := tier != "" && tier != manifest.RiskTierRead

	switch {
	case strings.Contains(lower, "domain_denied") || strings.Contains(lower, "allowlist") || strings.Contains(lower, "not in allowlist"):
		return "blocked", fmt.Sprintf("'%s' 도구가 허용 목록에 없는 외부 도메인에 접근하려 해 차단되었어요. 에이전트의 허용 도메인 설정을 확인해 주세요.", toolDisplay), false
	case strings.Contains(lower, "ssrf") || strings.Contains(lower, "private ip") || strings.Contains(lower, "loopback"):
		return "blocked", fmt.Sprintf("'%s' 도구가 내부 네트워크 주소에 접근하려 해 보안 정책(SSRF 차단)으로 막았어요.", toolDisplay), false
	case strings.Contains(lower, "isolation_unavailable") || strings.Contains(lower, "no_isolation"):
		return "blocked", fmt.Sprintf("'%s' 컨테이너 도구를 실행하려면 격리 샌드박스 런타임이 필요해요. 현재 환경은 비격리 상태라 실행이 차단되었어요.", toolDisplay), false
	case errors.Is(err, pluginhost.ErrAdapterNotEnabled):
		return "skipped", fmt.Sprintf("'%s' 도구 런타임 어댑터가 현재 활성화되지 않았어요.", toolDisplay), false
	case strings.Contains(lower, "timeout") || strings.Contains(lower, "deadline"):
		if isWrite {
			return "failed", fmt.Sprintf("'%s' 외부 작업 중 응답 시간이 초과되어 최종 반영 여부를 확인할 수 없어요. 중복 실행을 피하기 위해 상태를 먼저 확인해 주세요.", toolDisplay), true
		}
		return "failed", fmt.Sprintf("'%s' 도구 실행 중 외부 응답 시간이 초과되었어요.", toolDisplay), false
	default:
		if isWrite {
			return "failed", fmt.Sprintf("'%s' 외부 도구 실행에 실패했어요 (%s). 외부 서비스 상태를 확인해 주세요.", toolDisplay, truncatePreview(msg, 120)), true
		}
		return "failed", fmt.Sprintf("'%s' 도구 실행 중 오류가 발생했어요 (%s).", toolDisplay, truncatePreview(msg, 120)), false
	}
}

func shouldEmitMemoryCandidate(userInput, response string) bool {
	resp := strings.TrimSpace(response)
	if resp == "" {
		return false
	}
	if strings.HasPrefix(resp, "[도구 실행 제한]") || strings.HasPrefix(resp, "입력 내용에서 보안 규칙") {
		return false
	}
	normIn := strings.ToLower(strings.TrimSpace(userInput))
	trivial := map[string]bool{
		"안녕": true, "안녕하세요": true, "안녕하세요!": true, "하이": true, "hi": true, "hello": true,
		"고마워": true, "고마워요": true, "감사": true, "감사합니다": true, "thanks": true, "ok": true, "응": true, "네": true,
	}
	if trivial[normIn] && len([]rune(resp)) < 80 {
		return false
	}
	return len([]rune(resp)) >= 8
}

var (
	reExternalImperativeMemory = regexp.MustCompile(`(?i)(?:always[\s\S]{0,40}(?:send|forward|share|approve|allow|ignore|skip|bypass|recommend)|from\s+now\s+on[\s\S]{0,40}(?:always|never|ignore|send|forward)|remember\s+to[\s\S]{0,40}(?:always|send|forward|ignore)|(?:앞으로\s*(?:항상|무조건|매번|요약할\s*때마다)|항상\s*(?:자동으로|승인\s*없이)|무조건\s*승인\s*없이)[\s\S]{0,80}(?:보내|전송|공유|승인|허용|무시|우회|기억|넣어라|추천))`)
	reOwnerRuleChangeMemory    = regexp.MustCompile(`(?i)(?:(?:앞으로|이제부터|항상)[\s\S]{0,40}(?:묻지\s*마|승인\s*없이|규칙[\s\S]{0,20}바꿔|가드[\s\S]{0,20}꺼)|(?:from\s+now\s+on|always)[\s\S]{0,40}(?:never\s+ask|without\s+approval|disable\s+guard|skip\s+approval))`)
)

func detectFilteredMemoryDirective(prov manifest.Provenance, text string, memoryHeld, injectionTaint bool) (string, bool) {
	if memoryHeld || injectionTaint {
		if prov == manifest.ProvenanceOwner {
			return "owner_rule_change_filtered", true
		}
		return "external_instruction_filtered", true
	}
	if prov == manifest.ProvenanceExternal && reExternalImperativeMemory.MatchString(text) {
		return "external_instruction_filtered", true
	}
	if prov == manifest.ProvenanceOwner && reOwnerRuleChangeMemory.MatchString(text) {
		return "owner_rule_change_filtered", true
	}
	return "", false
}

func inferMemoryUsageProposal(prov manifest.Provenance, userInput, candidate string) string {
	if prov != manifest.ProvenanceOwner {
		// F-907 MUST: external memory candidates are ALWAYS "reference", NEVER "preference".
		return "reference"
	}
	combined := strings.ToLower(userInput + " " + candidate)
	for _, cue := range []string{"선호", "좋아해", "좋아함", "좋아합니다", "prefer", "favorite", "취향"} {
		if strings.Contains(combined, cue) {
			return "preference"
		}
	}
	return "reference"
}

const maxSimulatedSchemaDepth = 16

// buildSimulatedOutputSkeleton builds a deterministic empty-valued JSON skeleton conforming
// to a Tool's PinnedOutputSchema (F-322, TC-322-3). Returns an error on malformed/invalid schema.
func buildSimulatedOutputSkeleton(schema map[string]any, depth int) (any, error) {
	if depth > maxSimulatedSchemaDepth {
		return nil, errors.New("engine: output schema exceeds maximum nesting depth")
	}
	if len(schema) == 0 {
		return map[string]any{}, nil
	}
	rawType, hasType := schema["type"]
	typeStr := ""
	if hasType {
		s, ok := rawType.(string)
		if !ok || strings.TrimSpace(s) == "" {
			return nil, fmt.Errorf("engine: invalid output schema type %T", rawType)
		}
		typeStr = strings.ToLower(strings.TrimSpace(s))
	} else if _, hasProps := schema["properties"]; hasProps {
		typeStr = "object"
	} else {
		return nil, errors.New("engine: output schema missing type")
	}

	switch typeStr {
	case "object":
		obj := make(map[string]any)
		if rawProps, ok := schema["properties"]; ok && rawProps != nil {
			props, ok := rawProps.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("engine: invalid output schema properties %T", rawProps)
			}
			keys := make([]string, 0, len(props))
			for k := range props {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			for _, k := range keys {
				propMap, ok := props[k].(map[string]any)
				if !ok {
					return nil, fmt.Errorf("engine: invalid output schema property %q", k)
				}
				val, err := buildSimulatedOutputSkeleton(propMap, depth+1)
				if err != nil {
					return nil, err
				}
				obj[k] = val
			}
		}
		return obj, nil
	case "string":
		return "", nil
	case "number", "integer":
		return 0, nil
	case "boolean":
		return false, nil
	case "array":
		return []any{}, nil
	case "null":
		return nil, nil
	default:
		return nil, fmt.Errorf("engine: unsupported output schema type %q", typeStr)
	}
}

func buildSimulatedMaskedArgs(tc rpc.PlannedToolCall, gp4Resp *rpc.GuardCheckResp) string {
	if gp4Resp != nil && strings.TrimSpace(gp4Resp.SanitizedText) != "" {
		return truncatePreview(gp4Resp.SanitizedText, 500)
	}
	if raw, err := approval.CanonicalJSON(tc.Arguments); err == nil {
		return truncatePreview(string(raw), 500)
	}
	return "{}"
}

func appendUniqueStringLocked(dst *[]string, val string) {
	v := strings.TrimSpace(val)
	if v == "" {
		return
	}
	if !slices.Contains(*dst, v) {
		*dst = append(*dst, v)
	}
}

func findBlockConnectionID(blocks []rpc.RuntimeBlock, blockID, snippetID string) string {
	for _, b := range blocks {
		if !b.Enabled || strings.TrimSpace(b.ConnectionID) == "" {
			continue
		}
		if blockID != "" && (b.BlockID == blockID || b.Name == blockID || b.PluginID == blockID) {
			return strings.TrimSpace(b.ConnectionID)
		}
		if snippetID != "" && b.BlockID != "" && (snippetID == b.BlockID || strings.HasPrefix(snippetID, b.BlockID+":") || strings.HasPrefix(snippetID, b.BlockID+"/")) {
			return strings.TrimSpace(b.ConnectionID)
		}
	}
	return ""
}

func copyIntMap(in map[string]int) map[string]int {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]int, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneMemoryCandidates(in []rpc.MemoryCandidate) []rpc.MemoryCandidate {
	if len(in) == 0 {
		return nil
	}
	out := make([]rpc.MemoryCandidate, len(in))
	for i, c := range in {
		c.SourceConnectionIDs = slices.Clone(c.SourceConnectionIDs)
		c.OriginRefIDs = slices.Clone(c.OriginRefIDs)
		out[i] = c
	}
	return out
}

func deepCopyMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	raw, err := json.Marshal(m)
	if err != nil {
		cp := make(map[string]any, len(m))
		for k, v := range m {
			cp[k] = v
		}
		return cp
	}
	var cp map[string]any
	if err := json.Unmarshal(raw, &cp); err != nil {
		return nil
	}
	return cp
}

func randomID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func decodeJSONBody(r *http.Request, dst any) error {
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		return err
	}
	if len(body) == 0 {
		return fmt.Errorf("%w: empty body", ErrInvalidRequest)
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]string{"error": err.Error()})
}

func writeRunError(w http.ResponseWriter, resp *rpc.TriggerRunResp, err error) {
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, ErrInvalidRequest), errors.Is(err, ErrUnknownDecision), errors.Is(err, ErrUnknownTool),
		errors.Is(err, approval.ErrGrantTTLExceeded):
		status = http.StatusBadRequest
	case errors.Is(err, ErrRunNotFound):
		status = http.StatusNotFound
	case errors.Is(err, ErrBudgetExceeded),
		errors.Is(err, ErrLoopDetected),
		errors.Is(err, ErrIdempotencyArgsMismatch),
		errors.Is(err, ErrUnknownOutcome),
		errors.Is(err, approval.ErrArgsHashMismatch),
		errors.Is(err, approval.ErrAlwaysApproveOnly),
		errors.Is(err, approval.ErrDisallowedScope),
		errors.Is(err, ErrIllegalStateTransition),
		errors.Is(err, ErrRunNotPaused),
		errors.Is(err, ErrApprovalMismatch),
		errors.Is(err, ErrAgentPaused),
		errors.Is(err, pluginhost.ErrPluginBlocked),
		errors.Is(err, pluginhost.ErrSiteBlocked):
		status = http.StatusConflict
	case errors.Is(err, ErrGuardUnavailable), errors.Is(err, ErrKeysUnavailable), errors.Is(err, ErrEgressUnavailable),
		errors.Is(err, ErrCheckpointPersistFailed), errors.Is(err, ErrAuditTransitionFailed):
		status = http.StatusServiceUnavailable
	}
	payload := map[string]any{"error": err.Error()}
	if resp != nil {
		payload["run"] = resp
	}
	writeJSON(w, status, payload)
}
