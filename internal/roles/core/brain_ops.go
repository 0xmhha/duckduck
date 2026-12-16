// SPDX-License-Identifier: AGPL-3.0-only
// Package core F-200 Brain Studio operations:
// - F-201 Server-side Brain Working Copy (D-34: 23d warn, 30d expiry, viewer read-only)
// - F-203 Bidirectional Form <-> Advanced Text boundary (ActionRules strictly read-only in text mode)
// - F-211 / F-222 Rich Brain GET (effective autonomy, D-93 locks, numeric-only metrics, label moves, hide/unhide)
// - F-212 Field + Assembled-Text Brain Diff (410 Gone on erased, 409 on integrity failure, numeric metrics)
// - F-215 / D-39 Structural security relaxation (F-805 bound reauth + team owner 72h approval & drift check)
// - F-217 Pre-save Brain Test Run (24h immutable TestSnapshot D-35, 365d TestResult D-37, zero side effects)
package core

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/audit"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/auth"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/brain"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

const (
	brainActionRulesReadOnlyMsg = "행동 규칙은 양식 편집에서만 바꿀 수 있어요"
	brainTestSimulatedNotice    = "실제로 보내지 않았어요. 보냈다면 이런 내용이었어요"
)

// BrainVersionMetrics holds strictly numeric per-BrainVersion telemetry (F-211 / F-212).
// Contains ZERO Run text content, prompts, tool arguments, or outputs.
type BrainVersionMetrics struct {
	RunCount            int `json:"run_count"`
	ApprovalRejectCount int `json:"approval_reject_count"`
	GuardBlockCount     int `json:"guard_block_count"`
}

// BrainAssemblyToolDTO summarizes a mounted Assembly tool block for Brain SkillTools selection (F-201).
type BrainAssemblyToolDTO struct {
	ID               string                 `json:"id"`
	BlockID          string                 `json:"block_id,omitempty"`
	Name             string                 `json:"name"`
	PluginID         string                 `json:"plugin_id,omitempty"`
	Enabled          bool                   `json:"enabled"`
	MaxAutonomy      manifest.AutonomyLevel `json:"max_autonomy"`
	RequiresApproval bool                   `json:"requires_approval,omitempty"`
}

// LockedAlwaysApproveAction describes one immutable D-93 always-approve action category (F-201 / F-216).
type LockedAlwaysApproveAction struct {
	ID          string `json:"id"`
	Category    string `json:"category"`
	Label       string `json:"label"`
	Description string `json:"description"`
}

// BrainTestSideResult summarizes one side (draft or live baseline) of an F-217 pre-save Brain test run.
type BrainTestSideResult struct {
	Status                string                   `json:"status"`
	Output                string                   `json:"output"`
	Error                 string                   `json:"error,omitempty"`
	LatencyMs             int64                    `json:"latency_ms"`
	PromptTokens          int                      `json:"prompt_tokens,omitempty"`
	OutputTokens          int                      `json:"output_tokens,omitempty"`
	GuardBlocks           int                      `json:"guard_blocks,omitempty"`
	GuardVerdict          string                   `json:"guard_verdict,omitempty"`
	SimulatedActions      []rpc.SimulatedAction    `json:"simulated_actions,omitempty"`
	WouldRequireApprovals []rpc.WouldApproveRecord `json:"would_require_approvals,omitempty"`
	Steps                 []RunStep                `json:"steps,omitempty"`
}

// brainRunLimitsInput accepts the web BrainRunLimits alias and maps it onto rpc.RunBudgetConfig.
type brainRunLimitsInput struct {
	MaxSteps              int     `json:"max_steps,omitempty"`
	MaxDurationSecs       int     `json:"max_duration_secs,omitempty"`
	MaxActiveSeconds      int     `json:"max_active_seconds,omitempty"`
	MaxWallClockSeconds   int     `json:"max_wall_clock_seconds,omitempty"`
	MaxTokens             int     `json:"max_tokens,omitempty"`
	MaxCostKRW            float64 `json:"max_cost_krw,omitempty"`
	DailyRunCap           int     `json:"daily_run_cap,omitempty"`
	AgentDailyRunCap      int     `json:"agent_daily_run_cap,omitempty"`
	AgentDailyCostKRW     float64 `json:"agent_daily_cost_krw,omitempty"`
	AgentActionRatePerMin int     `json:"agent_action_rate_per_min,omitempty"`
}

func (rl *brainRunLimitsInput) toBudgetConfig() *rpc.RunBudgetConfig {
	if rl == nil {
		return nil
	}
	activeSecs := rl.MaxActiveSeconds
	if activeSecs == 0 {
		activeSecs = rl.MaxDurationSecs
	}
	dailyCap := rl.AgentDailyRunCap
	if dailyCap == 0 {
		dailyCap = rl.DailyRunCap
	}
	return &rpc.RunBudgetConfig{
		MaxSteps:              rl.MaxSteps,
		MaxActiveSeconds:      activeSecs,
		MaxWallClockSeconds:   rl.MaxWallClockSeconds,
		MaxTokens:             rl.MaxTokens,
		MaxCostKRW:            rl.MaxCostKRW,
		AgentDailyRunCap:      dailyCap,
		AgentDailyCostKRW:     rl.AgentDailyCostKRW,
		AgentActionRatePerMin: rl.AgentActionRatePerMin,
	}
}

// brainPayloadReq decodes both flat F-201/F-222 Brain JSON payloads and web nested `{data: BrainData}` payloads.
type brainPayloadReq struct {
	BaseVersionNumber  int                    `json:"base_version_number"`
	EditMode           string                 `json:"edit_mode"`
	RawText            string                 `json:"raw_text"`
	Persona            string                 `json:"persona"`
	Skills             []string               `json:"skills"`
	PolicyDo           []string               `json:"policy_do"`
	PolicyDont         []string               `json:"policy_dont"`
	PolicyAskFirst     []string               `json:"policy_ask_first"`
	AllowedDomains     []string               `json:"allowed_domains"`
	AutonomyLevel      manifest.AutonomyLevel `json:"autonomy_level"`
	Budgets            *rpc.RunBudgetConfig   `json:"budgets"`
	RunLimits          *brainRunLimitsInput   `json:"run_limits"`
	DeniedActions      []string               `json:"denied_actions"`
	AutoAllowedActions []string               `json:"auto_allowed_actions"`
	SkillTools         map[string][]string    `json:"skill_tools"`
	UnparsedChunks     []string               `json:"unparsed_chunks"`
	SaveAsCandidate    bool                   `json:"save_as_candidate"`
	ReauthToken        string                 `json:"reauth_token"`
	Note               string                 `json:"note"`
	RequestID          string                 `json:"request_id"`
	Origin             string                 `json:"origin"`
	Data               *brainPayloadReq       `json:"data"`
}

func (p *brainPayloadReq) flattenNestedData() {
	if p == nil || p.Data == nil {
		return
	}
	d := p.Data
	if p.EditMode == "" {
		p.EditMode = d.EditMode
	}
	if p.RawText == "" {
		p.RawText = d.RawText
	}
	if p.Persona == "" {
		p.Persona = d.Persona
	}
	if p.Skills == nil {
		p.Skills = d.Skills
	}
	if p.PolicyDo == nil {
		p.PolicyDo = d.PolicyDo
	}
	if p.PolicyDont == nil {
		p.PolicyDont = d.PolicyDont
	}
	if p.PolicyAskFirst == nil {
		p.PolicyAskFirst = d.PolicyAskFirst
	}
	if p.AllowedDomains == nil {
		p.AllowedDomains = d.AllowedDomains
	}
	if p.AutonomyLevel == "" {
		p.AutonomyLevel = d.AutonomyLevel
	}
	if p.Budgets == nil {
		p.Budgets = d.Budgets
	}
	if p.RunLimits == nil {
		p.RunLimits = d.RunLimits
	}
	if p.DeniedActions == nil {
		p.DeniedActions = d.DeniedActions
	}
	if p.AutoAllowedActions == nil {
		p.AutoAllowedActions = d.AutoAllowedActions
	}
	if p.SkillTools == nil {
		p.SkillTools = d.SkillTools
	}
	if p.UnparsedChunks == nil {
		p.UnparsedChunks = d.UnparsedChunks
	}
	if p.Note == "" {
		p.Note = d.Note
	}
}

func (p *brainPayloadReq) effectiveBudgets() *rpc.RunBudgetConfig {
	if p == nil {
		return nil
	}
	if p.Budgets != nil {
		return p.Budgets
	}
	if p.RunLimits != nil {
		return p.RunLimits.toBudgetConfig()
	}
	return nil
}

// --- 1. F-201 Server-Side Brain Working Copy (D-34) ---

func (s *Server) handleGetBrainDraft(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermRead) {
		return
	}
	if _, ok := s.getWorkspaceAgent(ra.wsID, agentID); !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	if !Authorize(ra.role, PermAgentEdit) {
		writeJSON(w, http.StatusOK, map[string]any{
			"draft":     nil,
			"read_only": true,
		})
		return
	}

	wc, ok := s.brainStore.GetWorkingCopy(ra.wsID, agentID, ra.principal.AccountID)
	if !ok {
		wc = nil
	}
	baseErased := s.isBrainVersionErased(agentID, wc)
	writeJSON(w, http.StatusOK, map[string]any{
		"draft":       wc,
		"base_erased": baseErased,
		"read_only":   false,
	})
}

func (s *Server) handleSaveBrainDraft(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	ag, ok := s.getWorkspaceAgent(ra.wsID, agentID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}

	var req brainPayloadReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	req.flattenNestedData()

	liveBefore, _ := s.brainStore.GetLive(agentID)
	fallback := brain.Content{AutonomyLevel: ag.AutonomyLevel}
	if liveBefore != nil {
		fallback = liveBefore.ToContent()
	}

	content, editMode, status, errCode, errField, errMsg := resolveBrainPayloadContent(&req, fallback)
	if status != 0 {
		writeBrainFieldError(w, status, errCode, errField, errMsg)
		return
	}

	assemblyToolIDs := extractAssemblyToolBlockIDs(ag.Blocks)
	if field, valErr := brain.ValidateContent(content, assemblyToolIDs); valErr != nil {
		writeBrainFieldError(w, http.StatusBadRequest, brainValidationCode(valErr), field, valErr.Error())
		return
	}
	if domErr := validateAllowedDomainsF440(content.AllowedDomains); domErr != nil {
		writeBrainFieldError(w, http.StatusBadRequest, "invalid_domain", "allowed_domains", domErr.Error())
		return
	}

	if gpStatus, gpCode, gpField, gpMsg := s.checkBrainContentGP9(r.Context(), ra.wsID, content, req.RawText, req.Note); gpStatus != 0 {
		writeBrainFieldError(w, gpStatus, gpCode, gpField, gpMsg)
		return
	}

	baseVerNum := req.BaseVersionNumber
	baseVerID := ""
	if baseVerNum <= 0 && liveBefore != nil {
		baseVerNum = liveBefore.VersionNumber
		baseVerID = liveBefore.ID
	} else if baseVerNum > 0 {
		if bv, found := s.brainStore.GetVersion(agentID, strconv.Itoa(baseVerNum)); found && bv != nil {
			baseVerID = bv.ID
		}
	}

	norm := content.Normalized()
	rawText := req.RawText
	if strings.TrimSpace(rawText) == "" {
		rawText = brain.SerializeToText(norm)
	}

	now := s.clock().UTC()
	savedWC := s.brainStore.UpsertWorkingCopy(brain.WorkingCopy{
		WorkspaceID:       ra.wsID,
		AgentID:           agentID,
		EditorAccountID:   ra.principal.AccountID,
		BaseVersionNumber: baseVerNum,
		BaseVersionID:     baseVerID,
		Content:           norm,
		RawText:           rawText,
		EditMode:          editMode,
		LastTouchedAt:     now,
		DeleteAfter:       now.Add(brain.WorkingCopyTTL),
	})
	s.persistState()

	writeJSON(w, http.StatusOK, map[string]any{
		"draft":               savedWC,
		"id":                  savedWC.ID,
		"agent_id":            savedWC.AgentID,
		"base_version_number": savedWC.BaseVersionNumber,
		"edit_mode":           savedWC.EditMode,
		"content":             savedWC.Content,
		"data":                savedWC.Content,
		"last_touched_at":     savedWC.LastTouchedAt,
		"updated_at":          savedWC.LastTouchedAt.UTC().Format(time.RFC3339),
		"delete_after":        savedWC.DeleteAfter,
	})
}

func (s *Server) handleDiscardBrainDraft(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	if _, ok := s.getWorkspaceAgent(ra.wsID, agentID); !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	s.brainStore.DiscardWorkingCopy(ra.wsID, agentID, ra.principal.AccountID)
	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{"discarded": true})
}

// --- 2. F-211 / F-222 Rich Brain Get & Version Visibility ---

func (s *Server) handleGetBrainV2(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermRead) {
		return
	}
	ag, ok := s.getWorkspaceAgent(ra.wsID, agentID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}

	includeHidden := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("include_hidden")), "true")
	allVersions := s.brainStore.ListVersions(agentID)
	hiddenCount := 0
	visibleVersions := make([]*brain.Version, 0, len(allVersions))
	var candidate *brain.Version
	for _, v := range allVersions {
		if v == nil {
			continue
		}
		if v.Label == "candidate" && candidate == nil {
			candidate = v
		}
		if v.Hidden {
			hiddenCount++
			if !includeHidden {
				continue
			}
		}
		visibleVersions = append(visibleVersions, v)
	}

	live, _ := s.brainStore.GetLive(agentID)
	metrics := s.computeBrainVersionMetrics(ra.wsID, agentID)

	wsCap := s.resolveWorkspaceAutonomyCap(ra.wsID)
	agentAutonomy := ag.AutonomyLevel
	if live != nil && live.AutonomyLevel.Valid() {
		agentAutonomy = live.AutonomyLevel
	}
	if !agentAutonomy.Valid() {
		agentAutonomy = manifest.AutonomyL1
	}

	effectiveAutonomy, toolCaps, assemblyTools := s.computeBrainAutonomyAndTools(ra.wsID, agentID, ag.Blocks, agentAutonomy, wsCap)
	activeRunCount := s.countActiveAgentRuns(ra.wsID, agentID)
	canEdit := Authorize(ra.role, PermAgentEdit)
	labelMoves := s.brainStore.ListLabelMoves(agentID)
	lockedD93 := canonicalAlwaysApproveActions()

	var draft *brain.WorkingCopy
	baseErased := false
	if canEdit {
		if wc, found := s.brainStore.GetWorkingCopy(ra.wsID, agentID, ra.principal.AccountID); found {
			draft = wc
			baseErased = s.isBrainVersionErased(agentID, wc)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"current":                live,
		"candidate":              candidate,
		"versions":               visibleVersions,
		"brain_versions":         visibleVersions,
		"hidden_count":           hiddenCount,
		"include_hidden":         includeHidden,
		"version_metrics":        metrics,
		"effective_autonomy":     effectiveAutonomy,
		"workspace_autonomy_cap": wsCap,
		"tool_autonomy_caps":     toolCaps,
		"always_approve_actions": lockedD93,
		"locked_always_approve":  lockedD93,
		"active_run_count":       activeRunCount,
		"can_edit":               canEdit,
		"read_only":              !canEdit,
		"assembly_tools":         assemblyTools,
		"label_moves":            labelMoves,
		"draft":                  draft,
		"base_erased":            baseErased,
	})
}

func (s *Server) handleSetBrainVersionVisibility(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string, verNum int) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	if _, ok := s.getWorkspaceAgent(ra.wsID, agentID); !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	if verNum <= 0 {
		writeError(w, http.StatusBadRequest, "invalid_version", "올바른 뇌 버전 번호가 필요해요.")
		return
	}

	var req struct {
		Hidden bool `json:"hidden"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	if err := s.brainStore.SetVersionHidden(agentID, verNum, req.Hidden); err != nil {
		if errors.Is(err, brain.ErrVersionNotFound) {
			writeError(w, http.StatusNotFound, "version_not_found", "뇌 버전을 찾을 수 없어요.")
			return
		}
		if errors.Is(err, brain.ErrCannotEraseActive) {
			writeError(w, http.StatusConflict, "cannot_hide_active_version", "현재 적용 중이거나 후보인 버전은 숨길 수 없어요.")
			return
		}
		writeError(w, http.StatusBadRequest, "brain_visibility_failed", err.Error())
		return
	}

	s.persistState()
	writeJSON(w, http.StatusOK, map[string]any{
		"version_number": verNum,
		"hidden":         req.Hidden,
	})
}

// --- 3. F-212 Field + Assembled-Text Brain Diff ---

func (s *Server) handleDiffBrainV2(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermRead) {
		return
	}
	ag, ok := s.getWorkspaceAgent(ra.wsID, agentID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}

	fromRef := strings.TrimSpace(r.URL.Query().Get("from"))
	toRef := strings.TrimSpace(r.URL.Query().Get("to"))
	if fromRef == "" || toRef == "" {
		writeError(w, http.StatusBadRequest, "missing_params", "from과 to 버전을 지정해 주세요.")
		return
	}

	mode := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("mode")))
	if mode == "" {
		mode = "fields"
	}
	if mode != "fields" && mode != "assembled" {
		writeError(w, http.StatusBadRequest, "invalid_mode", "mode는 fields 또는 assembled만 지정할 수 있어요.")
		return
	}
	includeAssembled := mode == "assembled" || strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("include_assembled")), "true")

	fromNum, okFrom := s.resolveBrainVersionNum(agentID, fromRef)
	if !okFrom {
		writeError(w, http.StatusNotFound, "version_not_found", fmt.Sprintf("비교할 이전 버전(%s)을 찾을 수 없어요.", fromRef))
		return
	}
	toNum, okTo := s.resolveBrainVersionNum(agentID, toRef)
	if !okTo {
		writeError(w, http.StatusNotFound, "version_not_found", fmt.Sprintf("비교할 대상 버전(%s)을 찾을 수 없어요.", toRef))
		return
	}

	wsCap := s.resolveWorkspaceAutonomyCap(ra.wsID)
	res, err := s.brainStore.DiffWithOptions(agentID, fromNum, toNum, includeAssembled, ag.Name, wsCap)
	if err != nil {
		if errors.Is(err, brain.ErrVersionErased) {
			writeError(w, http.StatusGone, "version_erased", "내용을 지운 버전이라 비교할 수 없어요.")
			return
		}
		if errors.Is(err, brain.ErrIntegrityMismatch) {
			_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
				EventKind:   "brain_integrity_failed",
				WorkspaceID: ra.wsID,
				ActorKind:   "platform",
				TargetRefs:  []string{"agent:" + agentID},
				Result:      "error",
			})
			writeError(w, http.StatusConflict, "brain_integrity_failed", err.Error())
			return
		}
		if errors.Is(err, brain.ErrVersionNotFound) {
			writeError(w, http.StatusNotFound, "version_not_found", err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, "brain_diff_failed", err.Error())
		return
	}

	metrics := s.computeBrainVersionMetrics(ra.wsID, agentID)
	fromMetrics := metrics[fromNum]
	toMetrics := metrics[toNum]

	lines := res.Lines
	if lines == nil {
		lines = []brain.DiffLine{}
	}
	assembledLines := res.AssembledDiffLines
	if includeAssembled && assembledLines == nil {
		assembledLines = []brain.DiffLine{}
	}
	unchanged := res.UnchangedFields
	if unchanged == nil {
		unchanged = []string{}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"from_version":         res.FromVersion,
		"to_version":           res.ToVersion,
		"from_hash":            res.FromHash,
		"to_hash":              res.ToHash,
		"mode":                 mode,
		"lines":                lines,
		"assembled_lines":      assembledLines,
		"assembled_diff_lines": assembledLines,
		"assembler_edition":    res.AssemblerEdition,
		"unchanged_fields":     unchanged,
		"has_relaxation":       res.HasRelaxation,
		"relaxations":          res.Relaxations,
		"summary":              res.Summary,
		"from_metrics":         fromMetrics,
		"to_metrics":           toMetrics,
	})
}

// --- 4. F-201 / F-203 / F-215 / F-222 Save Brain V2 ---

func (s *Server) handleSaveBrainV2(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	ag, ok := s.getWorkspaceAgent(ra.wsID, agentID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}

	var req brainPayloadReq
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}
	req.flattenNestedData()

	// AC-222-5: Idempotency via Idempotency-Key header or request_id JSON field.
	reqID := strings.TrimSpace(r.Header.Get("Idempotency-Key"))
	if reqID == "" {
		reqID = strings.TrimSpace(req.RequestID)
	}
	idemKey := ""
	if reqID != "" {
		idemKey = ra.wsID + ":" + agentID + ":" + reqID
		s.mu.RLock()
		prevVerNum, seen := s.brainSaveIdem[idemKey]
		s.mu.RUnlock()
		if seen && prevVerNum > 0 {
			if existingVer, found := s.brainStore.GetVersion(agentID, strconv.Itoa(prevVerNum)); found && existingVer != nil {
				var matchedRev AgentRevision
				for _, rv := range ag.Revisions {
					if rv.BrainVersionID == existingVer.ID || rv.BrainVersion == existingVer.VersionNumber {
						matchedRev = rv
						break
					}
				}
				prevNum := 0
				if existingVer.VersionNumber > 1 {
					prevNum = existingVer.VersionNumber - 1
				}
				writeJSON(w, http.StatusOK, map[string]any{
					"version":                 existingVer,
					"revision":                matchedRev,
					"agent":                   ag,
					"active_run_count":        s.countActiveAgentRuns(ra.wsID, agentID),
					"previous_version_number": prevNum,
					"idempotent_replay":       true,
				})
				return
			}
		}
	}

	curLive, _ := s.brainStore.GetLive(agentID)
	if req.BaseVersionNumber > 0 && curLive != nil && req.BaseVersionNumber != curLive.VersionNumber {
		writeJSON(w, http.StatusConflict, map[string]any{
			"code":                 "brain_version_conflict",
			"error":                "brain_version_conflict",
			"reason":               fmt.Sprintf("다른 곳에서 새 뇌 버전(v%d)이 먼저 저장되었어요.", curLive.VersionNumber),
			"message":              fmt.Sprintf("다른 곳에서 새 뇌 버전(v%d)이 먼저 저장되었어요.", curLive.VersionNumber),
			"current_live_version": curLive.VersionNumber,
		})
		return
	}

	fallback := brain.Content{AutonomyLevel: ag.AutonomyLevel}
	if curLive != nil {
		fallback = curLive.ToContent()
	}

	content, _, status, errCode, errField, errMsg := resolveBrainPayloadContent(&req, fallback)
	if status != 0 {
		writeBrainFieldError(w, status, errCode, errField, errMsg)
		return
	}

	assemblyToolIDs := extractAssemblyToolBlockIDs(ag.Blocks)
	if field, valErr := brain.ValidateContent(content, assemblyToolIDs); valErr != nil {
		writeBrainFieldError(w, http.StatusBadRequest, brainValidationCode(valErr), field, valErr.Error())
		return
	}
	if domErr := validateAllowedDomainsF440(content.AllowedDomains); domErr != nil {
		writeBrainFieldError(w, http.StatusBadRequest, "invalid_domain", "allowed_domains", domErr.Error())
		return
	}

	if gpStatus, gpCode, gpField, gpMsg := s.checkBrainContentGP9(r.Context(), ra.wsID, content, req.RawText, req.Note); gpStatus != 0 {
		writeBrainFieldError(w, gpStatus, gpCode, gpField, gpMsg)
		return
	}

	s.mu.RLock()
	ws := s.workspaces[ra.wsID]
	var wsKind, wsOwnerID string
	if ws != nil {
		wsKind = ws.Kind
		wsOwnerID = ws.OwnerID
	}
	s.mu.RUnlock()

	authorDisplayName := s.resolveAccountDisplayName(ra.principal.AccountID, ra.principal.DisplayName)

	// F-215 / OD-164 / D-39: Structural security relaxation check (includes 5th budget condition + DeniedActions).
	var relax brain.RelaxationReport
	hasReauth := false
	if curLive != nil && !req.SaveAsCandidate {
		relax = brain.CheckStructuralRelaxation(curLive.ToContent(), content, nil, nil)
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "policy_relaxation_checked",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"agent:" + agentID},
			Result:         "ok",
		})
		if relax.RequiresReauth {
			paramsDigest := brain.ComputeRelaxParamsDigest(content)
			if wsKind == "team" && ra.role != RoleOwner {
				// D-39: Non-owner team member relaxing Policy -> 202 Pending Owner Approval (72h TTL) without touching live!
				now := s.clock().UTC()
				frozen := content.Normalized()
				relaxReq := &RelaxApprovalRequest{
					ID:              newCoreID("relax"),
					WorkspaceID:     ra.wsID,
					AgentID:         agentID,
					RequestedBy:     ra.principal.AccountID,
					Kind:            "brain_relax",
					Reason:          relax.Summary,
					BaseLiveVersion: curLive.VersionNumber,
					BaseRevisionID:  ag.LiveRevisionID,
					Findings:        append([]brain.RelaxationFinding(nil), relax.Findings...),
					FrozenBrain:     &frozen,
					Status:          "pending",
					CreatedAt:       now,
					ExpiresAt:       now.Add(72 * time.Hour),
				}
				s.mu.Lock()
				if s.relaxApprovals == nil {
					s.relaxApprovals = make(map[string]*RelaxApprovalRequest)
				}
				s.relaxApprovals[relaxReq.ID] = relaxReq
				_ = s.saveSnapshotLocked()
				s.mu.Unlock()

				_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
					EventKind:      "owner_approval_requested",
					WorkspaceID:    ra.wsID,
					ActorKind:      "person",
					ActorAccountID: ra.principal.AccountID,
					TargetRefs:     []string{"agent:" + agentID, "relax_approval:" + relaxReq.ID},
					Result:         "ok",
				})
				if wsOwnerID != "" {
					s.notifyRouter.Route(NotifyInput{
						Ctx:         r.Context(),
						WorkspaceID: ra.wsID,
						AccountID:   wsOwnerID,
						AgentID:     agentID,
						AgentName:   ag.Name,
						EventKind:   "change_by_non_owner",
						Title:       "에이전트 보호 완화 승인 요청이 왔어요",
						Body:        fmt.Sprintf("%s 구성원이 %s의 보안 규칙 완화를 요청했어요. 72시간 안에 확인해 주세요.", authorDisplayName, ag.Name),
						TargetRef:   relaxReq.ID,
						Settings:    s.getUserSettings(wsOwnerID),
					})
				}
				writeJSON(w, http.StatusAccepted, map[string]any{
					"pending_owner_approval": true,
					"relax_approval_id":      relaxReq.ID,
					"expires_at":             relaxReq.ExpiresAt.UTC().Format(time.RFC3339),
					"base_live_version":      relaxReq.BaseLiveVersion,
					"params_digest":          paramsDigest,
					"relaxations":            relax.Findings,
					"message":                "작업 공간 소유자 확인 후 적용돼요 (72시간 유효).",
				})
				return
			}

			tok := extractReauthToken(r, req.ReauthToken)
			if err := s.authSvc.ConsumeReauthToken(ra.principal.AccountID, ra.principal.SessionID, tok, &auth.BoundChange{
				Kind:         "policy_relax",
				WorkspaceID:  ra.wsID,
				TargetID:     agentID,
				ParamsDigest: paramsDigest,
			}); err != nil {
				writeJSON(w, http.StatusForbidden, map[string]any{
					"code":          "reauth_required",
					"error":         "reauth_required",
					"params_digest": paramsDigest,
					"relaxations":   relax.Findings,
					"reason":        relax.Summary,
					"message":       relax.Summary,
				})
				return
			}
			hasReauth = true
			_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
				EventKind:      "reauth_completed",
				WorkspaceID:    ra.wsID,
				ActorKind:      "person",
				ActorAccountID: ra.principal.AccountID,
				TargetRefs:     []string{"agent:" + agentID},
				Result:         "ok",
			})
		}
	}

	prevLiveNum := 0
	if curLive != nil {
		prevLiveNum = curLive.VersionNumber
	}
	prevCandNum := 0
	if req.SaveAsCandidate {
		for _, v := range s.brainStore.ListVersions(agentID) {
			if v != nil && v.Label == "candidate" {
				prevCandNum = v.VersionNumber
				break
			}
		}
	}
	prevRevID := ag.LiveRevisionID
	if req.SaveAsCandidate {
		prevRevID = ag.CandidateRevisionID
	}

	origin := strings.TrimSpace(req.Origin)
	if origin == "" {
		origin = brain.OriginSave
	}

	newVer, savedRelax, err := s.brainStore.Save(brain.SaveInput{
		AgentID:           agentID,
		Content:           content,
		RawText:           req.RawText,
		SaveAsCandidate:   req.SaveAsCandidate,
		Note:              req.Note,
		HasReauth:         hasReauth,
		AuthorAccountID:   ra.principal.AccountID,
		AuthorDisplayName: authorDisplayName,
		Origin:            origin,
		BaseVersionNumber: req.BaseVersionNumber,
		AssemblyToolIDs:   assemblyToolIDs,
	})
	if err != nil {
		if errors.Is(err, brain.ErrBrainVersionConflict) {
			writeError(w, http.StatusConflict, "brain_version_conflict", err.Error())
			return
		}
		if errors.Is(err, brain.ErrAlwaysApproveCannotAutoAllow) {
			writeBrainFieldError(w, http.StatusBadRequest, "always_approve_cannot_auto_allow", "auto_allowed_actions", err.Error())
			return
		}
		if errors.Is(err, brain.ErrReauthRequired) {
			paramsDigest := brain.ComputeRelaxParamsDigest(content)
			writeJSON(w, http.StatusForbidden, map[string]any{
				"code":          "reauth_required",
				"error":         "reauth_required",
				"params_digest": paramsDigest,
				"relaxations":   savedRelax.Findings,
				"reason":        savedRelax.Summary,
				"message":       savedRelax.Summary,
			})
			return
		}
		writeError(w, http.StatusBadRequest, "brain_save_failed", err.Error())
		return
	}

	rev, updatedAgent := s.recordBrainRevisionWithMeta(agentID, newVer, req.SaveAsCandidate, ra.principal.AccountID, authorDisplayName, "brain_save", req.Note)

	moveLabel := "live"
	fromVerNum := prevLiveNum
	moveReason := strings.TrimSpace(req.Note)
	if req.SaveAsCandidate {
		moveLabel = "candidate"
		fromVerNum = prevCandNum
		if moveReason == "" {
			moveReason = "후보 뇌 저장"
		}
	} else if moveReason == "" {
		moveReason = "뇌 저장"
	}
	labelMove := s.brainStore.RecordLabelMove(brain.LabelMove{
		AgentID:          agentID,
		Label:            moveLabel,
		FromVersion:      fromVerNum,
		ToVersion:        newVer.VersionNumber,
		FromRevisionID:   prevRevID,
		ToRevisionID:     rev.ID,
		ActorAccountID:   ra.principal.AccountID,
		ActorDisplayName: authorDisplayName,
		Reason:           moveReason,
	})

	// Discard caller's server-side Brain working copy after commit (D-34).
	s.brainStore.DiscardWorkingCopy(ra.wsID, agentID, ra.principal.AccountID)

	if idemKey != "" {
		s.mu.Lock()
		if s.brainSaveIdem == nil {
			s.brainSaveIdem = make(map[string]int)
		}
		s.brainSaveIdem[idemKey] = newVer.VersionNumber
		_ = s.saveSnapshotLocked()
		s.mu.Unlock()
	} else {
		s.persistState()
	}

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "brain_version_created",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + agentID, "brain:" + newVer.ID},
		Result:         "ok",
	})
	if curLive != nil && curLive.AutonomyLevel != newVer.AutonomyLevel && !req.SaveAsCandidate {
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "autonomy_level_changed",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"agent:" + agentID},
			Result:         "ok",
		})
	}

	if savedRelax.RequiresReauth && !req.SaveAsCandidate {
		ownerAcctID := wsOwnerID
		if ownerAcctID == "" {
			ownerAcctID = ra.principal.AccountID
		}
		s.notifyRouter.Route(NotifyInput{
			Ctx:          r.Context(),
			WorkspaceID:  ra.wsID,
			AccountID:    ownerAcctID,
			AgentID:      agentID,
			AgentName:    ag.Name,
			EventKind:    "policy_relaxed",
			Body:         fmt.Sprintf("뇌 v%d 저장으로 보호 규칙이 완화되었어요.", newVer.VersionNumber),
			TargetRef:    newVer.ID,
			SSEEventType: "brain_updated",
			Settings:     s.getUserSettings(ownerAcctID),
		})
	} else {
		s.notifyRouter.Route(NotifyInput{
			Ctx:          r.Context(),
			WorkspaceID:  ra.wsID,
			AccountID:    ra.principal.AccountID,
			AgentID:      agentID,
			AgentName:    ag.Name,
			EventKind:    "brain_changed",
			Body:         fmt.Sprintf("뇌 v%d 저장 완료", newVer.VersionNumber),
			TargetRef:    newVer.ID,
			SSEEventType: "brain_updated",
			Settings:     s.getUserSettings(ra.principal.AccountID),
		})
		if wsKind == "team" && wsOwnerID != "" && wsOwnerID != ra.principal.AccountID {
			s.notifyRouter.Route(NotifyInput{
				Ctx:         r.Context(),
				WorkspaceID: ra.wsID,
				AccountID:   wsOwnerID,
				AgentID:     agentID,
				AgentName:   ag.Name,
				EventKind:   "change_by_non_owner",
				Body:        fmt.Sprintf("%s 구성원이 %s 뇌 v%d를 저장했어요.", authorDisplayName, ag.Name, newVer.VersionNumber),
				TargetRef:   newVer.ID + ":owner",
				Settings:    s.getUserSettings(wsOwnerID),
			})
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"version":                 newVer,
		"revision":                rev,
		"agent":                   updatedAgent,
		"active_run_count":        s.countActiveAgentRuns(ra.wsID, agentID),
		"previous_version_number": prevLiveNum,
		"label_move":              labelMove,
		"has_relaxation":          savedRelax.RequiresReauth,
		"relaxations":             savedRelax.Findings,
	})
}

// --- 5. D-39 Owner Approval Execution Helper ---

// applyApprovedRelaxRequest commits a team owner-approved D-39 RelaxApprovalRequest
// (FrozenBrain or FrozenBlocks) after checking live drift since request creation (F-215 steps 8-9).
func (s *Server) applyApprovedRelaxRequest(ctx context.Context, ra reqAuth, item *RelaxApprovalRequest, ackDrift bool) (map[string]any, int, string, error) {
	if item == nil {
		return nil, http.StatusNotFound, "not_found", errors.New("완화 승인 요청을 찾을 수 없어요.")
	}

	// Backward compatibility for legacy D-39 relax requests created without frozen payload.
	if item.FrozenBrain == nil && len(item.FrozenBlocks) == 0 {
		s.mu.Lock()
		item.Status = "approved"
		_ = s.saveSnapshotLocked()
		s.mu.Unlock()
		return map[string]any{
			"applied":           true,
			"relax_approval_id": item.ID,
		}, http.StatusOK, "", nil
	}

	ownerDisplayName := s.resolveAccountDisplayName(ra.principal.AccountID, ra.principal.DisplayName)
	reqDisplayName := s.resolveAccountDisplayName(item.RequestedBy, "")

	s.mu.RLock()
	ws := s.workspaces[item.WorkspaceID]
	wsOwnerID := ""
	if ws != nil {
		wsOwnerID = ws.OwnerID
	}
	s.mu.RUnlock()
	if wsOwnerID == "" {
		wsOwnerID = ra.principal.AccountID
	}

	if item.FrozenBrain != nil {
		ag, ok := s.getWorkspaceAgent(item.WorkspaceID, item.AgentID)
		if !ok {
			return nil, http.StatusNotFound, "not_found", errors.New("에이전트를 찾을 수 없어요.")
		}
		curLive, _ := s.brainStore.GetLive(item.AgentID)
		frozenCopy := item.FrozenBrain.Normalized()

		// F-215 step 8: Detect live version drift since request creation unless explicitly acknowledged.
		if item.BaseLiveVersion > 0 && curLive != nil && curLive.VersionNumber != item.BaseLiveVersion && !ackDrift {
			refreshedDiff, diffErr := diffLiveWithContent(curLive, frozenCopy)
			if diffErr != nil && errors.Is(diffErr, brain.ErrIntegrityMismatch) {
				_, _ = s.auditSvc.Append(ctx, audit.AppendInput{
					EventKind:   "brain_integrity_failed",
					WorkspaceID: item.WorkspaceID,
					ActorKind:   "platform",
					TargetRefs:  []string{"agent:" + item.AgentID},
					Result:      "error",
				})
				return nil, http.StatusConflict, "brain_integrity_failed", diffErr
			}
			payload := map[string]any{
				"code":                 "live_changed",
				"error":                "live_changed",
				"reason":               fmt.Sprintf("승인 요청 이후 적용 버전이 v%d에서 v%d로 바뀌었어요. 변경 내용을 다시 확인한 뒤 승인해 주세요.", item.BaseLiveVersion, curLive.VersionNumber),
				"message":              fmt.Sprintf("승인 요청 이후 적용 버전이 v%d에서 v%d로 바뀌었어요. 변경 내용을 다시 확인한 뒤 승인해 주세요.", item.BaseLiveVersion, curLive.VersionNumber),
				"base_live_version":    item.BaseLiveVersion,
				"current_live_version": curLive.VersionNumber,
			}
			if refreshedDiff != nil {
				payload["refreshed_diff"] = refreshedDiff
				payload["refreshed_relaxations"] = refreshedDiff.Relaxations
			}
			return payload, http.StatusConflict, "live_changed", errors.New("현재 적용된 뇌 버전이 변경되어 다시 확인이 필요해요.")
		}

		prevLiveNum := 0
		if curLive != nil {
			prevLiveNum = curLive.VersionNumber
		}
		assemblyToolIDs := extractAssemblyToolBlockIDs(ag.Blocks)
		newVer, relax, err := s.brainStore.Save(brain.SaveInput{
			AgentID:           item.AgentID,
			Content:           frozenCopy,
			Note:              item.Reason,
			HasReauth:         true,
			AuthorAccountID:   item.RequestedBy,
			AuthorDisplayName: reqDisplayName,
			Origin:            brain.OriginSave,
			AssemblyToolIDs:   assemblyToolIDs,
		})
		if err != nil {
			if errors.Is(err, brain.ErrAlwaysApproveCannotAutoAllow) {
				return nil, http.StatusBadRequest, "always_approve_cannot_auto_allow", err
			}
			return nil, http.StatusBadRequest, "brain_save_failed", err
		}

		rev, updatedAgent := s.recordBrainRevisionWithMeta(item.AgentID, newVer, false, ra.principal.AccountID, ownerDisplayName, "brain_save", "소유자 완화 승인 적용")
		labelMove := s.brainStore.RecordLabelMove(brain.LabelMove{
			AgentID:          item.AgentID,
			Label:            "live",
			FromVersion:      prevLiveNum,
			ToVersion:        newVer.VersionNumber,
			FromRevisionID:   ag.LiveRevisionID,
			ToRevisionID:     rev.ID,
			ActorAccountID:   ra.principal.AccountID,
			ActorDisplayName: ownerDisplayName,
			Reason:           "owner_relax_approved",
		})
		s.brainStore.DiscardWorkingCopy(item.WorkspaceID, item.AgentID, item.RequestedBy)

		// F-215 step 9: Clear frozen payload immediately upon commit so it is never retained.
		s.mu.Lock()
		item.Status = "approved"
		item.FrozenBrain = nil
		item.FrozenBlocks = nil
		_ = s.saveSnapshotLocked()
		s.mu.Unlock()

		_, _ = s.auditSvc.Append(ctx, audit.AppendInput{
			EventKind:      "brain_version_created",
			WorkspaceID:    item.WorkspaceID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"agent:" + item.AgentID, "brain:" + newVer.ID, "relax_approval:" + item.ID},
			Result:         "ok",
		})
		if curLive != nil && curLive.AutonomyLevel != newVer.AutonomyLevel {
			_, _ = s.auditSvc.Append(ctx, audit.AppendInput{
				EventKind:      "autonomy_level_changed",
				WorkspaceID:    item.WorkspaceID,
				ActorKind:      "person",
				ActorAccountID: ra.principal.AccountID,
				TargetRefs:     []string{"agent:" + item.AgentID},
				Result:         "ok",
			})
		}

		// Notify both requester and workspace owner with distinct TargetRefs so dedupe does not drop either.
		if item.RequestedBy != "" {
			s.notifyRouter.Route(NotifyInput{
				Ctx:          ctx,
				WorkspaceID:  item.WorkspaceID,
				AccountID:    item.RequestedBy,
				AgentID:      item.AgentID,
				AgentName:    ag.Name,
				EventKind:    "policy_relaxed",
				Body:         fmt.Sprintf("요청하신 %s의 보안 규칙 완화가 소유자 승인으로 v%d에 적용되었어요.", ag.Name, newVer.VersionNumber),
				TargetRef:    item.ID + ":requester",
				SSEEventType: "brain_updated",
				Settings:     s.getUserSettings(item.RequestedBy),
			})
		}
		if wsOwnerID != "" && wsOwnerID != item.RequestedBy {
			s.notifyRouter.Route(NotifyInput{
				Ctx:          ctx,
				WorkspaceID:  item.WorkspaceID,
				AccountID:    wsOwnerID,
				AgentID:      item.AgentID,
				AgentName:    ag.Name,
				EventKind:    "policy_relaxed",
				Body:         fmt.Sprintf("%s의 보안 규칙 완화 승인이 v%d에 적용되었어요.", ag.Name, newVer.VersionNumber),
				TargetRef:    item.ID + ":owner",
				SSEEventType: "brain_updated",
				Settings:     s.getUserSettings(wsOwnerID),
			})
		}

		return map[string]any{
			"applied":     true,
			"kind":        "brain_relax",
			"version":     newVer,
			"revision":    rev,
			"agent":       updatedAgent,
			"label_move":  labelMove,
			"relaxations": relax.Findings,
		}, http.StatusOK, "", nil
	}

	// Assembly guard relaxation approval (item.FrozenBlocks).
	normBlocks, err := NormalizeAndValidateBlocks(item.FrozenBlocks)
	if err != nil {
		return nil, http.StatusBadRequest, "invalid_assembly", err
	}

	s.mu.Lock()
	ag, ok := s.agents[item.AgentID]
	if !ok || ag == nil || ag.WorkspaceID != item.WorkspaceID || ag.State == "deleting" {
		s.mu.Unlock()
		return nil, http.StatusNotFound, "not_found", errors.New("에이전트를 찾을 수 없어요.")
	}

	if item.BaseRevisionID != "" && ag.LiveRevisionID != "" && ag.LiveRevisionID != item.BaseRevisionID && !ackDrift {
		rel := brain.CheckStructuralRelaxation(
			brain.Content{AutonomyLevel: ag.AutonomyLevel},
			brain.Content{AutonomyLevel: ag.AutonomyLevel},
			blocksToGuardSummaries(ag.Blocks),
			blocksToGuardSummaries(normBlocks),
		)
		curRevID := ag.LiveRevisionID
		curRevNum := ag.LiveRevisionNumber
		s.mu.Unlock()
		payload := map[string]any{
			"code":                     "live_changed",
			"error":                    "live_changed",
			"reason":                   "승인 요청 이후 에이전트 조립 버전이 바뀌었어요. 최신 변경 내용을 다시 확인한 뒤 승인해 주세요.",
			"message":                  "승인 요청 이후 에이전트 조립 버전이 바뀌었어요. 최신 변경 내용을 다시 확인한 뒤 승인해 주세요.",
			"base_revision_id":         item.BaseRevisionID,
			"current_live_revision_id": curRevID,
			"current_live_revision":    curRevNum,
			"refreshed_relaxations":    rel.Findings,
		}
		return payload, http.StatusConflict, "live_changed", errors.New("현재 적용된 조립 버전이 변경되어 다시 확인이 필요해요.")
	}

	nextRevNum := nextRevisionNumber(ag.Revisions)
	revID := newCoreID("rev")
	liveBrain, _ := s.brainStore.GetLive(item.AgentID)
	brainVerNum := ag.LiveBrainVersion
	brainVerID := ""
	brainHash := ""
	if liveBrain != nil {
		brainVerNum = liveBrain.VersionNumber
		brainVerID = liveBrain.ID
		brainHash = liveBrain.SHA256
	}
	now := s.clock().UTC()
	nowStr := now.Format(time.RFC3339)
	prevRevID := ag.LiveRevisionID
	prevRevNum := ag.LiveRevisionNumber

	newRev := AgentRevision{
		ID:                   revID,
		WorkspaceID:          item.WorkspaceID,
		RevisionNumber:       nextRevNum,
		Label:                "live",
		Labels:               []string{"live", "latest"},
		BrainVersion:         brainVerNum,
		BrainVersionID:       brainVerID,
		BrainHash:            brainHash,
		ParentRevisionID:     prevRevID,
		ParentRevisionNumber: prevRevNum,
		Source:               "assembly_apply",
		CreatedBy:            ra.principal.AccountID,
		CreatedByDisplayName: ownerDisplayName,
		Reason:               "소유자 완화 승인 적용",
		ContentHash:          ComputeRevisionHash(nextRevNum, brainHash, normBlocks),
		Blocks:               normBlocks,
		CreatedAt:            nowStr,
		Summary:              "소유자 완화 승인 조립 적용",
	}
	for i := range ag.Revisions {
		if ag.Revisions[i].Label == "live" {
			ag.Revisions[i].Label = "archived"
		}
	}
	ag.Revisions = append([]AgentRevision{newRev}, ag.Revisions...)
	ag.Blocks = normBlocks
	ag.LiveRevisionID = revID
	ag.LiveRevisionNumber = nextRevNum
	ag.LatestRevisionID = revID
	ag.UpdatedAt = nowStr
	ag.LabelMoves = append([]RevisionLabelMove{{
		ID:               newCoreID("lmv"),
		AgentID:          item.AgentID,
		Label:            "live",
		FromRevisionID:   prevRevID,
		FromRevisionNum:  prevRevNum,
		ToRevisionID:     revID,
		ToRevisionNum:    nextRevNum,
		ActorAccountID:   ra.principal.AccountID,
		ActorDisplayName: ownerDisplayName,
		Reason:           "owner_relax_approved",
		MovedAt:          now,
	}}, ag.LabelMoves...)
	s.syncAssemblyScheduleTriggersLocked(item.WorkspaceID, item.AgentID, normBlocks, now)

	// F-215 step 9: Clear frozen payload immediately upon commit.
	item.Status = "approved"
	item.FrozenBrain = nil
	item.FrozenBlocks = nil
	agentName := ag.Name
	cp := cloneAgent(ag)
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	_, _ = s.auditSvc.Append(ctx, audit.AppendInput{
		EventKind:      "assembly_validated",
		WorkspaceID:    item.WorkspaceID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + item.AgentID, "revision:" + revID, "relax_approval:" + item.ID},
		Result:         "ok",
	})
	_, _ = s.auditSvc.Append(ctx, audit.AppendInput{
		EventKind:      "agent_revision_created",
		WorkspaceID:    item.WorkspaceID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + item.AgentID, "revision:" + revID},
		Result:         "ok",
	})

	if item.RequestedBy != "" {
		s.notifyRouter.Route(NotifyInput{
			Ctx:          ctx,
			WorkspaceID:  item.WorkspaceID,
			AccountID:    item.RequestedBy,
			AgentID:      item.AgentID,
			AgentName:    agentName,
			EventKind:    "policy_relaxed",
			Body:         fmt.Sprintf("요청하신 %s의 조립 보호 완화가 소유자 승인으로 r%d에 적용되었어요.", agentName, nextRevNum),
			TargetRef:    item.ID + ":requester",
			SSEEventType: "assembly_updated",
			Settings:     s.getUserSettings(item.RequestedBy),
		})
	}
	if wsOwnerID != "" && wsOwnerID != item.RequestedBy {
		s.notifyRouter.Route(NotifyInput{
			Ctx:          ctx,
			WorkspaceID:  item.WorkspaceID,
			AccountID:    wsOwnerID,
			AgentID:      item.AgentID,
			AgentName:    agentName,
			EventKind:    "policy_relaxed",
			Body:         fmt.Sprintf("%s의 조립 보호 완화 승인이 r%d에 적용되었어요.", agentName, nextRevNum),
			TargetRef:    item.ID + ":owner",
			SSEEventType: "assembly_updated",
			Settings:     s.getUserSettings(wsOwnerID),
		})
	}

	return map[string]any{
		"applied":  true,
		"kind":     "assembly_relax",
		"revision": newRev,
		"agent":    cp,
	}, http.StatusOK, "", nil
}

// --- 6. F-217 Pre-Save Brain Test Run (POST /api/v1/agents/{id}/brain/test-run) ---

func (s *Server) handleBrainTestRun(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermRunExecute) {
		return
	}
	ag, ok := s.getWorkspaceAgent(ra.wsID, agentID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}

	// OD-95: Reject draft / deleting / stopped agents; allow paused ("꺼짐") and active.
	if ag.State != "active" && ag.State != "paused" {
		writeError(w, http.StatusConflict, "agent_state_not_testable", "초안이거나 정지·삭제 중인 에이전트는 저장 전 시험 실행을 할 수 없어요.")
		return
	}

	var req struct {
		InputText       string           `json:"input_text"`
		Message         string           `json:"message"`
		SnapshotID      string           `json:"snapshot_id"`
		Baseline        string           `json:"baseline"` // "live" (default) | "candidate"
		BaselineVersion int              `json:"baseline_version"`
		Draft           *brainPayloadReq `json:"draft"`
		EditMode        string           `json:"edit_mode"`
		RawText         string           `json:"raw_text"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	inputText := strings.TrimSpace(req.InputText)
	if inputText == "" {
		inputText = strings.TrimSpace(req.Message)
	}
	if inputText == "" {
		writeError(w, http.StatusBadRequest, "empty_input", "시험 실행에 사용할 입력을 적어 주세요.")
		return
	}

	liveVer, _ := s.brainStore.GetLive(agentID)
	fallback := brain.Content{AutonomyLevel: ag.AutonomyLevel}
	if liveVer != nil {
		fallback = liveVer.ToContent()
	}

	var snap *brain.TestSnapshot
	var validatedDraft brain.Content
	needCreateSnap := false
	if snapID := strings.TrimSpace(req.SnapshotID); snapID != "" {
		loaded, err := s.brainStore.GetTestSnapshot(snapID)
		if err != nil {
			if errors.Is(err, brain.ErrSnapshotExpired) {
				writeError(w, http.StatusGone, "snapshot_expired", "저장 전 시험 스냅샷(24시간)이 만료되었어요. 초안으로 다시 시험해 주세요.")
				return
			}
			writeError(w, http.StatusNotFound, "snapshot_not_found", "시험 스냅샷을 찾을 수 없어요.")
			return
		}
		if loaded.WorkspaceID != ra.wsID || loaded.AgentID != agentID {
			writeError(w, http.StatusNotFound, "snapshot_not_found", "시험 스냅샷을 찾을 수 없어요.")
			return
		}
		snap = loaded
	} else {
		draftPayload := req.Draft
		if draftPayload == nil && strings.TrimSpace(req.RawText) != "" {
			draftPayload = &brainPayloadReq{EditMode: req.EditMode, RawText: req.RawText}
		}
		if draftPayload == nil {
			writeError(w, http.StatusBadRequest, "draft_required", "시험할 뇌 초안 내용이 필요해요.")
			return
		}
		draftPayload.flattenNestedData()
		if draftPayload.EditMode == "" && req.EditMode != "" {
			draftPayload.EditMode = req.EditMode
		}

		draftContent, _, status, errCode, errField, errMsg := resolveBrainPayloadContent(draftPayload, fallback)
		if status != 0 {
			writeBrainFieldError(w, status, errCode, errField, errMsg)
			return
		}
		assemblyToolIDs := extractAssemblyToolBlockIDs(ag.Blocks)
		if field, valErr := brain.ValidateContent(draftContent, assemblyToolIDs); valErr != nil {
			writeBrainFieldError(w, http.StatusBadRequest, brainValidationCode(valErr), field, valErr.Error())
			return
		}
		if domErr := validateAllowedDomainsF440(draftContent.AllowedDomains); domErr != nil {
			writeBrainFieldError(w, http.StatusBadRequest, "invalid_domain", "allowed_domains", domErr.Error())
			return
		}
		if gpStatus, gpCode, gpField, gpMsg := s.checkBrainContentGP9(r.Context(), ra.wsID, draftContent, draftPayload.RawText, draftPayload.Note); gpStatus != 0 {
			writeBrainFieldError(w, gpStatus, gpCode, gpField, gpMsg)
			return
		}
		validatedDraft = draftContent
		needCreateSnap = true
	}

	// Quota gate: requires >= 2 runs (draft + baseline); fail-closed on unavailable limit store.
	qVerdict, qErr := s.usageMeter.CheckQuotaErr(ra.wsID)
	if qErr != nil {
		writeError(w, http.StatusServiceUnavailable, "quota_check_unavailable", "한도를 확인하지 못해 시험 실행을 멈췄어요.")
		return
	}
	if !qVerdict.Allowed {
		writeError(w, http.StatusTooManyRequests, "quota_exceeded", "워크스페이스 실행 한도에 도달해 시험 실행을 할 수 없어요.")
		return
	}
	uSum := s.usageMeter.WorkspaceSummary(ra.wsID, 0)
	if (uSum.EffectiveLimits.MonthlyRunCap > 0 && uSum.RemainingMonthlyRuns < 2) ||
		(uSum.EffectiveLimits.DailyRunCap > 0 && uSum.RemainingDailyRuns < 2) {
		writeError(w, http.StatusTooManyRequests, "quota_exceeded", "저장 전 비교 시험(2회 실행)에 필요한 남은 실행 한도가 부족해요.")
		return
	}

	if needCreateSnap {
		createdSnap, err := s.brainStore.CreateTestSnapshot(ra.wsID, agentID, validatedDraft)
		if err != nil {
			writeError(w, http.StatusBadRequest, "snapshot_create_failed", err.Error())
			return
		}
		snap = createdSnap
	}

	// Resolve baseline Brain version (live or candidate or explicit version number).
	var baselineVer *brain.Version
	switch {
	case req.BaselineVersion > 0:
		v, found := s.brainStore.GetVersion(agentID, strconv.Itoa(req.BaselineVersion))
		if !found || v == nil {
			writeError(w, http.StatusNotFound, "version_not_found", "기준 뇌 버전을 찾을 수 없어요.")
			return
		}
		baselineVer = v
	case strings.EqualFold(strings.TrimSpace(req.Baseline), "candidate"):
		for _, v := range s.brainStore.ListVersions(agentID) {
			if v != nil && v.Label == "candidate" {
				baselineVer = v
				break
			}
		}
		if baselineVer == nil {
			writeError(w, http.StatusNotFound, "candidate_not_found", "비교할 후보 뇌 버전이 없어요.")
			return
		}
	default:
		baselineVer = liveVer
	}

	if baselineVer != nil {
		if err := baselineVer.VerifyIntegrity(); err != nil {
			if errors.Is(err, brain.ErrVersionErased) {
				writeError(w, http.StatusGone, "version_erased", "내용을 지운 버전은 기준 버전으로 사용할 수 없어요.")
				return
			}
			_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
				EventKind:   "brain_integrity_failed",
				WorkspaceID: ra.wsID,
				ActorKind:   "platform",
				TargetRefs:  []string{"agent:" + agentID, "brain:" + baselineVer.ID},
				Result:      "error",
			})
			writeError(w, http.StatusConflict, "brain_integrity_failed", "기준 뇌 버전의 무결성 검증에 실패했어요.")
			return
		}
	}

	// Build two identical AgentRuntimeSpecs (same Assembly, input, workspace policy, context)
	// differing ONLY in Brain content (snap.Content vs baselineVer).
	baseSpec, err := s.buildRuntimeSpec(r.Context(), ra.wsID, ag, ag.LiveRevisionID, inputText)
	if err != nil {
		writeError(w, http.StatusConflict, "brain_integrity_failed", "에이전트 뇌 무결성 검증에 실패해 시험 실행을 할 수 없어요.")
		return
	}

	liveSpec := cloneRuntimeSpec(baseSpec)
	baselineVerNum := 0
	if baselineVer != nil {
		baselineVerNum = baselineVer.VersionNumber
		applyBrainContentToSpec(liveSpec, baselineVer.ID, baselineVer.VersionNumber, baselineVer.SHA256, baselineVer.ToContent())
	}

	draftSpec := cloneRuntimeSpec(baseSpec)
	applyBrainContentToSpec(draftSpec, snap.ID, 0, snap.SourceHash, snap.Content)

	executeSide := func(spec *rpc.AgentRuntimeSpec) (BrainTestSideResult, *rpc.TriggerRunResp) {
		started := s.clock().UTC()
		var resp *rpc.TriggerRunResp
		if s.engineClient != nil {
			var callErr error
			resp, callErr = s.callEngineTrigger(r.Context(), rpc.TriggerRunReq{
				WorkspaceID:    ra.wsID,
				AgentID:        agentID,
				RevisionID:     spec.RevisionID,
				TriggerKind:    "user_request",
				InputText:      inputText,
				Provenance:     manifest.ProvenanceOwner,
				IsTestRun:      true, // ALWAYS sandboxed dry-run (F-217 / OD-43)
				ActorAccountID: ra.principal.AccountID,
				AgentSnapshot:  spec,
			})
			if callErr != nil {
				return BrainTestSideResult{
					Status:    "failed",
					Error:     callErr.Error(),
					LatencyMs: max(1, s.clock().UTC().Sub(started).Milliseconds()),
				}, nil
			}
			if resp == nil {
				return BrainTestSideResult{
					Status:    "failed",
					Error:     "engine returned empty response",
					LatencyMs: max(1, s.clock().UTC().Sub(started).Milliseconds()),
				}, nil
			}
		} else {
			resp = s.runLocalFallback(r.Context(), ra.wsID, spec, inputText, true)
		}

		lat := resp.LatencyMs
		if lat <= 0 {
			lat = max(1, s.clock().UTC().Sub(started).Milliseconds())
		}
		st := resp.Status
		if st == "" {
			st = "completed"
		}
		return BrainTestSideResult{
			Status:                st,
			Output:                resp.ResponseText,
			LatencyMs:             lat,
			PromptTokens:          resp.PromptTokens,
			OutputTokens:          resp.OutputTokens,
			GuardBlocks:           resp.GuardBlocks,
			GuardVerdict:          guardSummaryLabel(resp.GuardBlocks),
			SimulatedActions:      resp.SimulatedActions,
			WouldRequireApprovals: resp.WouldRequireApprovals,
			Steps:                 mapRPCSteps(resp.Steps),
		}, resp
	}

	// Execute both sides independently so partial failure still returns the succeeding side.
	draftRes, draftResp := executeSide(draftSpec)
	liveRes, liveResp := executeSide(liveSpec)

	now := s.clock().UTC()
	recordTestSideUsage := func(sideTag string, resp *rpc.TriggerRunResp) {
		runID := newCoreID("trun")
		if resp != nil && resp.RunID != "" {
			runID = resp.RunID
		}
		_, _, _ = s.usageMeter.RecordEvent(UsageEvent{
			EventID:     fmt.Sprintf("brain_test:%s:%s:%s", snap.ID, sideTag, runID),
			WorkspaceID: ra.wsID,
			AgentID:     agentID,
			Metric:      "run_count",
			Delta:       1,
			IsTestRun:   true,
			OccurredAt:  now,
		})
		if resp != nil {
			if tokens := int64(resp.PromptTokens + resp.OutputTokens); tokens > 0 {
				_, _, _ = s.usageMeter.RecordEvent(UsageEvent{
					EventID:     fmt.Sprintf("brain_test_tokens:%s:%s:%s", snap.ID, sideTag, runID),
					WorkspaceID: ra.wsID,
					AgentID:     agentID,
					Metric:      "model_token_count",
					Delta:       tokens,
					IsTestRun:   true,
					OccurredAt:  now,
				})
			}
		}
	}
	recordTestSideUsage("draft", draftResp)
	recordTestSideUsage("live", liveResp)

	diffLines := diffTextOutputs(liveRes.Output, draftRes.Output)

	inputPreview := inputText
	if runes := []rune(inputPreview); len(runes) > 200 {
		inputPreview = string(runes[:200])
	}
	savedResult := s.brainStore.RecordTestResult(brain.TestResult{
		WorkspaceID:     ra.wsID,
		AgentID:         agentID,
		SnapshotID:      snap.ID,
		SnapshotHash:    snap.SourceHash,
		BaselineVersion: baselineVerNum,
		InputPreview:    inputPreview,
		DraftOutput:     draftRes.Output,
		LiveOutput:      liveRes.Output,
		DiffLines:       diffLines,
		CreatedAt:       now,
		DeleteAfter:     now.Add(brain.TestResultTTL),
	})
	s.persistState()

	// ZERO approvals, ZERO memories, ZERO notifications, ZERO chatHistory, ZERO production runs emitted!
	writeJSON(w, http.StatusOK, map[string]any{
		"snapshot_id":            snap.ID,
		"snapshot_hash":          snap.SourceHash,
		"snapshot_expires_at":    snap.ExpiresAt.UTC().Format(time.RFC3339),
		"test_result_id":         savedResult.ID,
		"baseline_version":       baselineVerNum,
		"draft_result":           draftRes,
		"live_result":            liveRes,
		"diff_lines":             diffLines,
		"simulated_notice":       brainTestSimulatedNotice,
		"input_text":             inputText,
		"current_version_number": baselineVerNum,
		"current_output":         liveRes.Output,
		"draft_output":           draftRes.Output,
		"current_latency_ms":     liveRes.LatencyMs,
		"draft_latency_ms":       draftRes.LatencyMs,
		"current_guard_verdict":  liveRes.GuardVerdict,
		"draft_guard_verdict":    draftRes.GuardVerdict,
		"simulated_actions":      draftRes.SimulatedActions,
	})
}

// --- Internal Helpers ---

func writeBrainFieldError(w http.ResponseWriter, status int, code, field, reason string) {
	payload := map[string]any{
		"code":    code,
		"error":   code,
		"reason":  reason,
		"message": reason,
	}
	if field != "" {
		payload["field"] = field
	}
	writeJSON(w, status, payload)
}

func brainValidationCode(err error) string {
	switch {
	case errors.Is(err, brain.ErrAlwaysApproveCannotAutoAllow):
		return "always_approve_cannot_auto_allow"
	case errors.Is(err, brain.ErrInvalidAutonomy):
		return "invalid_autonomy"
	default:
		return "brain_validation_failed"
	}
}

func resolveBrainPayloadContent(req *brainPayloadReq, fallback brain.Content) (brain.Content, string, int, string, string, string) {
	fb := fallback.Normalized()
	editMode := strings.ToLower(strings.TrimSpace(req.EditMode))

	if editMode == "text" {
		if field, mutated := detectTextModeActionRuleMutation(req, fb); mutated {
			return brain.Content{}, "text", http.StatusBadRequest, "action_rules_read_only_in_text_mode", field, brainActionRulesReadOnlyMsg
		}
		parsed, err := brain.ParseFromTextStrict(req.RawText, fb)
		if err != nil {
			if errors.Is(err, brain.ErrActionRulesReadOnlyInTextMode) {
				return brain.Content{}, "text", http.StatusBadRequest, "action_rules_read_only_in_text_mode", "raw_text", brainActionRulesReadOnlyMsg
			}
			return brain.Content{}, "text", http.StatusBadRequest, "invalid_brain_text", "raw_text", err.Error()
		}
		return parsed, "text", 0, "", "", ""
	}

	// Legacy implicit text-only submission (no edit_mode, only raw_text populated).
	if editMode == "" &&
		strings.TrimSpace(req.RawText) != "" &&
		strings.TrimSpace(req.Persona) == "" &&
		len(req.Skills) == 0 && len(req.PolicyDo) == 0 && len(req.PolicyDont) == 0 &&
		len(req.PolicyAskFirst) == 0 && len(req.AllowedDomains) == 0 &&
		req.AutonomyLevel == "" && req.effectiveBudgets() == nil &&
		len(req.DeniedActions) == 0 && len(req.AutoAllowedActions) == 0 && len(req.SkillTools) == 0 {
		parsed, err := brain.ParseFromTextStrict(req.RawText, fb)
		if err != nil {
			if errors.Is(err, brain.ErrActionRulesReadOnlyInTextMode) {
				return brain.Content{}, "text", http.StatusBadRequest, "action_rules_read_only_in_text_mode", "raw_text", brainActionRulesReadOnlyMsg
			}
			return brain.Content{}, "text", http.StatusBadRequest, "invalid_brain_text", "raw_text", err.Error()
		}
		return parsed, "text", 0, "", "", ""
	}

	autonomy := req.AutonomyLevel
	if autonomy == "" {
		autonomy = fb.AutonomyLevel
	}
	content := brain.Content{
		Persona:            req.Persona,
		Skills:             req.Skills,
		PolicyDo:           req.PolicyDo,
		PolicyDont:         req.PolicyDont,
		PolicyAskFirst:     req.PolicyAskFirst,
		AllowedDomains:     req.AllowedDomains,
		AutonomyLevel:      autonomy,
		UnparsedChunks:     req.UnparsedChunks,
		Budgets:            req.effectiveBudgets(),
		DeniedActions:      req.DeniedActions,
		AutoAllowedActions: req.AutoAllowedActions,
		SkillTools:         req.SkillTools,
	}
	return content, "form", 0, "", "", ""
}

func detectTextModeActionRuleMutation(req *brainPayloadReq, fb brain.Content) (string, bool) {
	if req.AutonomyLevel != "" && req.AutonomyLevel != fb.AutonomyLevel {
		return "autonomy_level", true
	}
	if req.PolicyAskFirst != nil && !stringSlicesEqual(cleanTrimmedStrings(req.PolicyAskFirst), fb.PolicyAskFirst) {
		return "policy_ask_first", true
	}
	if req.AllowedDomains != nil && !stringSlicesEqual(cleanNormalizedDomains(req.AllowedDomains), fb.AllowedDomains) {
		return "allowed_domains", true
	}
	if reqBud := req.effectiveBudgets(); reqBud != nil {
		if hasNegativeBudgetField(reqBud) || brain.EffectiveBudgets(reqBud) != brain.EffectiveBudgets(fb.Budgets) {
			return "budgets", true
		}
	}
	if req.DeniedActions != nil && !stringSlicesEqual(cleanTrimmedStrings(req.DeniedActions), fb.DeniedActions) {
		return "denied_actions", true
	}
	if req.AutoAllowedActions != nil && !stringSlicesEqual(cleanTrimmedStrings(req.AutoAllowedActions), fb.AutoAllowedActions) {
		return "auto_allowed_actions", true
	}
	return "", false
}

func hasNegativeBudgetField(b *rpc.RunBudgetConfig) bool {
	if b == nil {
		return false
	}
	return b.MaxSteps < 0 || b.MaxActiveSeconds < 0 || b.MaxWallClockSeconds < 0 ||
		b.MaxTokens < 0 || b.MaxCostKRW < 0 || b.AgentDailyRunCap < 0 ||
		b.AgentDailyCostKRW < 0 || b.AgentActionRatePerMin < 0
}

func cleanTrimmedStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func cleanNormalizedDomains(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		d := strings.ToLower(strings.TrimSpace(s))
		if d == "" {
			continue
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (s *Server) checkBrainContentGP9(ctx context.Context, wsID string, content brain.Content, rawText, note string) (int, string, string, string) {
	if s.guardClient == nil {
		return 0, "", "", ""
	}
	type fieldCheck struct {
		name string
		text string
	}

	var skillToolsBuf strings.Builder
	if len(content.SkillTools) > 0 {
		keys := make([]string, 0, len(content.SkillTools))
		for k := range content.SkillTools {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			skillToolsBuf.WriteString(k)
			skillToolsBuf.WriteString(": ")
			skillToolsBuf.WriteString(strings.Join(content.SkillTools[k], ", "))
			skillToolsBuf.WriteByte('\n')
		}
	}

	checks := []fieldCheck{
		{"persona", content.Persona},
		{"skills", strings.Join(content.Skills, "\n")},
		{"policy_do", strings.Join(content.PolicyDo, "\n")},
		{"policy_dont", strings.Join(content.PolicyDont, "\n")},
		{"policy_ask_first", strings.Join(content.PolicyAskFirst, "\n")},
		{"allowed_domains", strings.Join(content.AllowedDomains, "\n")},
		{"denied_actions", strings.Join(content.DeniedActions, "\n")},
		{"auto_allowed_actions", strings.Join(content.AutoAllowedActions, "\n")},
		{"unparsed_chunks", strings.Join(content.UnparsedChunks, "\n")},
		{"skill_tools", skillToolsBuf.String()},
		{"raw_text", rawText},
		{"note", note},
	}

	checkedAny := false
	for _, fc := range checks {
		if strings.TrimSpace(fc.text) == "" {
			continue
		}
		checkedAny = true
		if st, code, msg := s.checkSaveTimeGP9(ctx, wsID, fc.text); st != 0 {
			return st, code, fc.name, msg
		}
	}
	if !checkedAny {
		if st, code, msg := s.checkSaveTimeGP9(ctx, wsID, brain.SerializeToText(content)); st != 0 {
			return st, code, "persona", msg
		}
	}
	return 0, "", "", ""
}

func extractAssemblyToolBlockIDs(blocks []RuntimeBlock) []string {
	ids := make([]string, 0)
	seen := make(map[string]struct{})
	for _, b := range blocks {
		if manifest.BlockKind(strings.TrimSpace(b.Kind)) != manifest.BlockKindTool {
			continue
		}
		for _, cand := range []string{strings.TrimSpace(b.ID), strings.TrimSpace(b.BlockID)} {
			if cand == "" {
				continue
			}
			if _, ok := seen[cand]; ok {
				continue
			}
			seen[cand] = struct{}{}
			ids = append(ids, cand)
		}
	}
	return ids
}

func (s *Server) isBrainVersionErased(agentID string, wc *brain.WorkingCopy) bool {
	if wc == nil || wc.BaseVersionNumber <= 0 {
		return false
	}
	ver, ok := s.brainStore.GetVersion(agentID, strconv.Itoa(wc.BaseVersionNumber))
	return ok && ver != nil && ver.ContentDeletedAt != nil
}

func (s *Server) computeBrainVersionMetrics(wsID, agentID string) map[int]BrainVersionMetrics {
	out := make(map[int]BrainVersionMetrics)
	runBrainVer := make(map[string]int)

	s.mu.RLock()
	defer s.mu.RUnlock()

	liveFallback := 0
	if ag := s.agents[agentID]; ag != nil && ag.WorkspaceID == wsID {
		liveFallback = ag.LiveBrainVersion
	}

	for _, run := range s.runs {
		if run == nil || run.WorkspaceID != wsID || run.AgentID != agentID || run.BrainVersion <= 0 {
			continue
		}
		runBrainVer[run.ID] = run.BrainVersion
		m := out[run.BrainVersion]
		m.RunCount++
		if run.GuardBlocks > 0 {
			m.GuardBlockCount += run.GuardBlocks
		} else {
			stepBlocks := 0
			for _, st := range run.Steps {
				if strings.EqualFold(st.GuardVerdict, string(rpc.VerdictBlock)) {
					stepBlocks++
				}
			}
			if stepBlocks > 0 {
				m.GuardBlockCount += stepBlocks
			} else if run.Status == "blocked" {
				m.GuardBlockCount++
			}
		}
		out[run.BrainVersion] = m
	}

	for _, appr := range s.approvals {
		if appr == nil || appr.WorkspaceID != wsID || appr.AgentID != agentID {
			continue
		}
		if appr.Status != "rejected" {
			continue
		}
		verNum := runBrainVer[appr.RunID]
		if verNum <= 0 && appr.RunID == "" && liveFallback > 0 {
			verNum = liveFallback
		}
		if verNum <= 0 {
			continue
		}
		m := out[verNum]
		m.ApprovalRejectCount++
		out[verNum] = m
	}

	return out
}

func (s *Server) resolveWorkspaceAutonomyCap(wsID string) manifest.AutonomyLevel {
	s.mu.RLock()
	ws := s.workspaces[wsID]
	s.mu.RUnlock()
	if ws != nil && ws.AutonomyCap.Valid() {
		return ws.AutonomyCap
	}
	return manifest.AutonomyL2
}

func minAutonomyLevel(a, b manifest.AutonomyLevel) manifest.AutonomyLevel {
	if !a.Valid() {
		return b
	}
	if !b.Valid() {
		return a
	}
	if autonomyRankCore(b) < autonomyRankCore(a) {
		return b
	}
	return a
}

func (s *Server) computeBrainAutonomyAndTools(
	wsID, agentID string,
	blocks []RuntimeBlock,
	agentAutonomy, wsCap manifest.AutonomyLevel,
) (manifest.AutonomyLevel, map[string]manifest.AutonomyLevel, []BrainAssemblyToolDTO) {
	s.mu.RLock()
	wsConns := s.copyWorkspaceConnectionsLocked(wsID)
	wsMPs := s.copyModelProvidersForWorkspaceLocked(wsID)
	s.mu.RUnlock()

	rpcBlocks := blocksToRPC(wsID, agentID, blocks, s.marketSvc, wsConns, wsMPs, s.clock().UTC())
	effective := minAutonomyLevel(agentAutonomy, wsCap)
	toolCaps := make(map[string]manifest.AutonomyLevel)
	assemblyTools := make([]BrainAssemblyToolDTO, 0)

	for i, blk := range blocks {
		if manifest.BlockKind(strings.TrimSpace(blk.Kind)) != manifest.BlockKindTool {
			continue
		}
		maxAuto := manifest.AutonomyL2
		reqAppr := blk.RequiresApproval
		if i < len(rpcBlocks) {
			if rpcBlocks[i].MaxAutonomy.Valid() {
				maxAuto = rpcBlocks[i].MaxAutonomy
			}
			if rpcBlocks[i].AlwaysApprove {
				reqAppr = true
			}
		}
		if blk.Config != nil {
			for _, key := range []string{"max_autonomy", "max_autonomy_level"} {
				if raw, ok := blk.Config[key].(string); ok {
					if lvl := manifest.AutonomyLevel(strings.TrimSpace(raw)); lvl.Valid() {
						maxAuto = minAutonomyLevel(maxAuto, lvl)
					}
				}
			}
		}
		assemblyTools = append(assemblyTools, BrainAssemblyToolDTO{
			ID:               blk.ID,
			BlockID:          blk.BlockID,
			Name:             blk.Name,
			PluginID:         blk.PluginID,
			Enabled:          blk.Enabled,
			MaxAutonomy:      maxAuto,
			RequiresApproval: reqAppr,
		})
		if blk.Enabled {
			toolCaps[blk.ID] = maxAuto
			effective = minAutonomyLevel(effective, maxAuto)
		}
	}

	return effective, toolCaps, assemblyTools
}

func canonicalAlwaysApproveActions() []LockedAlwaysApproveAction {
	return []LockedAlwaysApproveAction{
		{
			ID:          "d93-money-out",
			Category:    "money_out",
			Label:       "결제 · 송금 · 구매 확정 · 요금제 변경",
			Description: "돈이 나가거나 계약이 바뀌는 행동은 자율 수준과 상관없이 항상 먼저 물어봐요.",
		},
		{
			ID:          "d93-permanent-delete",
			Category:    "permanent_delete",
			Label:       "영구 삭제",
			Description: "되돌리기 어려운 데이터·계정 영구 삭제는 매번 승인을 받아요.",
		},
		{
			ID:          "d93-permission-secret",
			Category:    "permission_or_secret_change",
			Label:       "권한 · 시크릿 · 보안 설정 변경",
			Description: "권한을 넓히거나 비밀번호·시크릿을 바꾸는 작업은 항상 승인이 필요해요.",
		},
		{
			ID:          "d93-plugin-install",
			Category:    "plugin_install",
			Label:       "플러그인 설치",
			Description: "새 플러그인을 설치하거나 권한을 늘릴 때는 항상 먼저 물어봐요.",
		},
		{
			ID:          "d93-first-external-send",
			Category:    "first_time_external_send",
			Label:       "처음 보는 수신자에게 외부 발송",
			Description: "처음 연락하는 외부 수신자에게 메시지나 메일을 보낼 때는 매번 확인을 받아요.",
		},
		{
			ID:          "d93-unknown-write",
			Category:    "unknown_write",
			Label:       "위험도가 확인되지 않은 쓰기 행동",
			Description: "위험 등급이 확인되지 않은 외부 쓰기 작업은 자율 수준과 상관없이 먼저 물어봐요.",
		},
	}
}

func (s *Server) countActiveAgentRuns(wsID, agentID string) int {
	s.mu.RLock()
	defer s.mu.RUnlock()

	tracked := s.agentActiveRuns[wsID+":"+agentID]
	counted := 0
	for _, r := range s.runs {
		if r == nil || r.WorkspaceID != wsID || r.AgentID != agentID {
			continue
		}
		switch r.Status {
		case "running", "queued", "pending", "waiting_approval", "waiting_takeover":
			counted++
		}
	}
	if counted > tracked {
		return counted
	}
	return tracked
}

func (s *Server) resolveBrainVersionNum(agentID, ref string) (int, bool) {
	if v, ok := s.brainStore.GetVersion(agentID, ref); ok && v != nil {
		return v.VersionNumber, true
	}
	clean := strings.TrimSpace(ref)
	clean = strings.TrimPrefix(clean, "v")
	clean = strings.TrimPrefix(clean, "V")
	n, err := strconv.Atoi(clean)
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}

func (s *Server) resolveAccountDisplayName(accountID, fallback string) string {
	if strings.TrimSpace(fallback) != "" {
		return strings.TrimSpace(fallback)
	}
	if accountID != "" {
		if acct, ok := s.authSvc.GetAccount(accountID); ok && acct != nil {
			if strings.TrimSpace(acct.DisplayName) != "" {
				return strings.TrimSpace(acct.DisplayName)
			}
			if strings.TrimSpace(acct.Email) != "" {
				return strings.TrimSpace(acct.Email)
			}
		}
	}
	return accountID
}

func (s *Server) recordBrainRevisionWithMeta(
	agentID string,
	bVer *brain.Version,
	saveAsCandidate bool,
	actorAccountID, actorDisplayName, source, reason string,
) (AgentRevision, *Agent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ag := s.agents[agentID]
	nextRevNum := nextRevisionNumber(ag.Revisions)
	revID := newCoreID("rev")
	label := "live"
	labels := []string{"live", "latest"}
	summary := fmt.Sprintf("뇌 v%d 적용", bVer.VersionNumber)
	prevRevID := ag.LiveRevisionID
	prevRevNum := ag.LiveRevisionNumber
	if saveAsCandidate {
		label = "candidate"
		labels = []string{"candidate", "latest"}
		summary = fmt.Sprintf("뇌 v%d 후보 저장", bVer.VersionNumber)
		prevRevID = ag.CandidateRevisionID
		if prevCand, ok := findRevision(ag.Revisions, prevRevID); ok {
			prevRevNum = prevCand.RevisionNumber
		} else {
			prevRevNum = 0
		}
	}
	now := s.clock().UTC()
	nowStr := now.Format(time.RFC3339)
	rev := AgentRevision{
		ID:                   revID,
		WorkspaceID:          ag.WorkspaceID,
		RevisionNumber:       nextRevNum,
		Label:                label,
		Labels:               labels,
		BrainVersion:         bVer.VersionNumber,
		BrainVersionID:       bVer.ID,
		BrainHash:            bVer.SHA256,
		ParentRevisionID:     prevRevID,
		ParentRevisionNumber: prevRevNum,
		Source:               source,
		CreatedBy:            actorAccountID,
		CreatedByDisplayName: actorDisplayName,
		Reason:               strings.TrimSpace(reason),
		ContentHash:          ComputeRevisionHash(nextRevNum, bVer.SHA256, ag.Blocks),
		Blocks:               append([]RuntimeBlock(nil), ag.Blocks...),
		CreatedAt:            nowStr,
		Summary:              summary,
	}
	for i := range ag.Revisions {
		if saveAsCandidate && ag.Revisions[i].Label == "candidate" {
			ag.Revisions[i].Label = "archived"
		}
		if !saveAsCandidate && ag.Revisions[i].Label == "live" {
			ag.Revisions[i].Label = "archived"
		}
	}
	ag.Revisions = append([]AgentRevision{rev}, ag.Revisions...)
	ag.LatestRevisionID = revID
	if saveAsCandidate {
		ag.CandidateRevisionID = revID
	} else {
		ag.LiveRevisionID = revID
		ag.LiveRevisionNumber = nextRevNum
		ag.LiveBrainVersion = bVer.VersionNumber
		ag.AutonomyLevel = bVer.AutonomyLevel
	}
	ag.LabelMoves = append([]RevisionLabelMove{{
		ID:               newCoreID("lmv"),
		AgentID:          agentID,
		Label:            label,
		FromRevisionID:   prevRevID,
		FromRevisionNum:  prevRevNum,
		ToRevisionID:     revID,
		ToRevisionNum:    nextRevNum,
		ActorAccountID:   actorAccountID,
		ActorDisplayName: actorDisplayName,
		Reason:           strings.TrimSpace(reason),
		MovedAt:          now,
	}}, ag.LabelMoves...)
	ag.UpdatedAt = nowStr
	_ = s.saveSnapshotLocked()
	cp := cloneAgent(ag)
	cp.Brain = bVer
	return rev, cp
}

func diffLiveWithContent(liveVer *brain.Version, target brain.Content) (*brain.DiffResult, error) {
	if liveVer == nil {
		return nil, nil
	}
	norm := target.Normalized()
	digest, err := norm.Hash()
	if err != nil {
		return nil, err
	}
	synthetic := &brain.Version{
		ID:                 "pending-relax",
		AgentID:            liveVer.AgentID,
		VersionNumber:      liveVer.VersionNumber + 1,
		VersionLabel:       fmt.Sprintf("v%d(승인대기)", liveVer.VersionNumber+1),
		SHA256:             digest,
		Hash:               digest,
		Label:              "candidate",
		Persona:            norm.Persona,
		Skills:             append([]string(nil), norm.Skills...),
		PolicyDo:           append([]string(nil), norm.PolicyDo...),
		PolicyDont:         append([]string(nil), norm.PolicyDont...),
		PolicyAskFirst:     append([]string(nil), norm.PolicyAskFirst...),
		AllowedDomains:     append([]string(nil), norm.AllowedDomains...),
		AutonomyLevel:      norm.AutonomyLevel,
		UnparsedChunks:     append([]string(nil), norm.UnparsedChunks...),
		Budgets:            cloneRunBudgetConfig(norm.Budgets),
		DeniedActions:      append([]string(nil), norm.DeniedActions...),
		AutoAllowedActions: append([]string(nil), norm.AutoAllowedActions...),
		SkillTools:         cloneSkillToolsMap(norm.SkillTools),
	}
	return brain.Diff(liveVer, synthetic)
}

func cloneRunBudgetConfig(b *rpc.RunBudgetConfig) *rpc.RunBudgetConfig {
	if b == nil {
		return nil
	}
	cp := *b
	return &cp
}

func cloneSkillToolsMap(in map[string][]string) map[string][]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string][]string, len(in))
	for k, v := range in {
		out[k] = append([]string(nil), v...)
	}
	return out
}

func cloneRuntimeSpec(in *rpc.AgentRuntimeSpec) *rpc.AgentRuntimeSpec {
	if in == nil {
		return &rpc.AgentRuntimeSpec{}
	}
	cp := *in
	cp.UnparsedChunks = append([]string(nil), in.UnparsedChunks...)
	cp.Skills = append([]string(nil), in.Skills...)
	cp.PolicyDo = append([]string(nil), in.PolicyDo...)
	cp.PolicyDont = append([]string(nil), in.PolicyDont...)
	cp.PolicyAskFirst = append([]string(nil), in.PolicyAskFirst...)
	cp.AllowedDomains = append([]string(nil), in.AllowedDomains...)
	cp.Budgets = cloneRunBudgetConfig(in.Budgets)
	if len(in.Blocks) > 0 {
		cp.Blocks = make([]rpc.RuntimeBlock, len(in.Blocks))
		copy(cp.Blocks, in.Blocks)
	}
	if len(in.KnowledgeSnippets) > 0 {
		cp.KnowledgeSnippets = make([]rpc.ContextSnippet, len(in.KnowledgeSnippets))
		copy(cp.KnowledgeSnippets, in.KnowledgeSnippets)
	}
	if len(in.MemorySnippets) > 0 {
		cp.MemorySnippets = make([]rpc.ContextSnippet, len(in.MemorySnippets))
		copy(cp.MemorySnippets, in.MemorySnippets)
	}
	if in.PriorSummary != nil {
		ps := *in.PriorSummary
		cp.PriorSummary = &ps
	}
	if len(in.ChatHistory) > 0 {
		cp.ChatHistory = make([]rpc.ChatMessage, len(in.ChatHistory))
		copy(cp.ChatHistory, in.ChatHistory)
	}
	return &cp
}

func applyBrainContentToSpec(spec *rpc.AgentRuntimeSpec, verID string, verNum int, hash string, c brain.Content) {
	if spec == nil {
		return
	}
	norm := c.Normalized()
	spec.BrainVersionID = verID
	spec.BrainVersionNumber = verNum
	spec.BrainContentHash = hash
	spec.AutonomyLevel = norm.AutonomyLevel
	spec.Persona = norm.Persona
	spec.UnparsedChunks = append([]string(nil), norm.UnparsedChunks...)
	spec.Skills = append([]string(nil), norm.Skills...)
	spec.PolicyDo = append([]string(nil), norm.PolicyDo...)
	spec.PolicyDont = append([]string(nil), norm.PolicyDont...)
	spec.PolicyAskFirst = append([]string(nil), norm.PolicyAskFirst...)
	spec.AllowedDomains = append([]string(nil), norm.AllowedDomains...)
	spec.Budgets = cloneRunBudgetConfig(norm.Budgets)
}

func diffTextOutputs(liveOutput, draftOutput string) []brain.DiffLine {
	if liveOutput == draftOutput {
		return []brain.DiffLine{}
	}
	a := strings.Split(strings.ReplaceAll(liveOutput, "\r\n", "\n"), "\n")
	b := strings.Split(strings.ReplaceAll(draftOutput, "\r\n", "\n"), "\n")
	m, n := len(a), len(b)

	dp := make([][]int, m+1)
	for i := range dp {
		dp[i] = make([]int, n+1)
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	out := make([]brain.DiffLine, 0)
	i, j := 0, 0
	for i < m && j < n {
		if a[i] == b[j] {
			i++
			j++
		} else if dp[i+1][j] >= dp[i][j+1] {
			out = append(out, brain.DiffLine{Field: "output", Kind: "removed", Text: a[i]})
			i++
		} else {
			out = append(out, brain.DiffLine{Field: "output", Kind: "added", Text: b[j]})
			j++
		}
	}
	for i < m {
		out = append(out, brain.DiffLine{Field: "output", Kind: "removed", Text: a[i]})
		i++
	}
	for j < n {
		out = append(out, brain.DiffLine{Field: "output", Kind: "added", Text: b[j]})
		j++
	}
	return out
}
