// SPDX-License-Identifier: AGPL-3.0-only
// Package core revision_ops implements F-101/F-141/F-142 atomic AgentRevision creation,
// full canonical hash integrity & label move history, F-103 pre-delete impact / 30d grace
// deletion / fail-closed stop / restore, F-144 6-group masked revision diff, F-145 full &
// assembly-only rollback, F-150 isolated test-run estimation & execution, and F-151
// multi-input blind A/B comparison batches.
package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/lib/canonicaljson"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/audit"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/auth"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/brain"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/retention"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

const (
	// AgentDeletionGracePeriod is the F-103 30-day restore window before permanent erasure.
	AgentDeletionGracePeriod = 30 * 24 * time.Hour

	// AgentUndeletableNoticeKo is the mandatory F-103 external disclosure notice.
	AgentUndeletableNoticeKo = "이미 외부 LLM 제공자나 원격 플러그인에 전달된 내용은 회수할 수 없어요."

	// CompareVariabilityDisclaimerKo is the mandatory F-151 post-unblind variability disclaimer.
	CompareVariabilityDisclaimerKo = "같은 조합이라도 모델 특성상 실행마다 답변이 조금씩 달라질 수 있어요. 참고용으로 확인하고, 필요할 때 직접 버전을 적용해 주세요."
)

// --- F-141 Full Revision Hash & Integrity Verification ---

type fullRevisionHashBlock struct {
	ID               string         `json:"id"`
	BlockID          string         `json:"block_id,omitempty"`
	PluginID         string         `json:"plugin_id,omitempty"`
	MarketName       string         `json:"market_name,omitempty"`
	PluginVersion    string         `json:"plugin_version,omitempty"`
	PluginDigest     string         `json:"plugin_digest,omitempty"`
	Kind             string         `json:"kind"`
	Slot             string         `json:"slot"`
	Priority         int            `json:"priority"`
	Enabled          bool           `json:"enabled"`
	RequiresApproval bool           `json:"requires_approval,omitempty"`
	Permissions      []string       `json:"permissions,omitempty"`
	Config           map[string]any `json:"config,omitempty"`
}

// ComputeFullRevisionHash computes the canonicaljson SHA-256 digest over all immutable fields
// of an AgentRevision (RevisionNumber, BrainVersion, BrainHash, SlotTableEdition,
// TriggerEdition, and Blocks with MarketName, PluginVersion, PluginDigest, Slot, Priority,
// Enabled, Config).
func ComputeFullRevisionHash(rev AgentRevision) string {
	blocks := make([]fullRevisionHashBlock, len(rev.Blocks))
	for i, b := range rev.Blocks {
		blocks[i] = fullRevisionHashBlock{
			ID:               b.ID,
			BlockID:          b.BlockID,
			PluginID:         b.PluginID,
			MarketName:       b.MarketName,
			PluginVersion:    b.PluginVersion,
			PluginDigest:     b.PluginDigest,
			Kind:             b.Kind,
			Slot:             b.Slot,
			Priority:         b.Priority,
			Enabled:          b.Enabled,
			RequiresApproval: b.RequiresApproval,
			Permissions:      b.Permissions,
			Config:           b.Config,
		}
	}
	payload := struct {
		RevisionNumber   int                     `json:"revision_number"`
		BrainVersion     int                     `json:"brain_version"`
		BrainHash        string                  `json:"brain_hash"`
		SlotTableEdition int                     `json:"slot_table_edition"`
		TriggerEdition   int                     `json:"trigger_edition"`
		Blocks           []fullRevisionHashBlock `json:"blocks"`
	}{
		RevisionNumber:   rev.RevisionNumber,
		BrainVersion:     rev.BrainVersion,
		BrainHash:        rev.BrainHash,
		SlotTableEdition: rev.SlotTableEdition,
		TriggerEdition:   rev.TriggerEdition,
		Blocks:           blocks,
	}
	h, _, err := canonicaljson.HashV1(payload)
	if err != nil {
		return ""
	}
	return h
}

// verifyRevisionIntegrity recomputes the expected content hash and returns "valid" or "corrupted".
// Supports legacy v0 revisions (SlotTableEdition == 0) via ComputeRevisionHash.
func verifyRevisionIntegrity(rev AgentRevision) string {
	if strings.TrimSpace(rev.ContentHash) == "" {
		return "corrupted"
	}
	if full := ComputeFullRevisionHash(rev); full != "" && rev.ContentHash == full {
		return "valid"
	}
	if rev.SlotTableEdition == 0 {
		if legacy := ComputeRevisionHash(rev.RevisionNumber, rev.BrainHash, rev.Blocks); legacy != "" && rev.ContentHash == legacy {
			return "valid"
		}
	}
	return "corrupted"
}

func cloneRevision(rev AgentRevision) AgentRevision {
	cp := rev
	cp.Blocks = cloneBlocks(rev.Blocks)
	if rev.Labels != nil {
		cp.Labels = append([]string(nil), rev.Labels...)
	}
	return cp
}

// --- F-141/F-142 Unified Atomic Revision Funnel ---

// CreateRevisionInput configures atomic creation of a new immutable AgentRevision across all
// 5 canonical origins: initial, assembly_apply, brain_save, rollback, plugin_change.
type CreateRevisionInput struct {
	WorkspaceID      string
	AgentID          string
	Source           string // initial | assembly_apply | brain_save | rollback | plugin_change
	TargetLabel      string // live | candidate (defaults to "live")
	Blocks           []RuntimeBlock
	BrainVersion     int
	BrainVersionID   string
	BrainHash        string
	TriggerEdition   int
	ParentRevisionID string
	ActorKind        string // person | system | platform
	ActorAccountID   string
	ActorDisplayName string
	Reason           string
	Summary          string
	SyncTriggers     bool
}

func normalizeRevisionSource(src string) string {
	switch strings.TrimSpace(src) {
	case "initial", "assembly_apply", "brain_save", "rollback", "plugin_change":
		return strings.TrimSpace(src)
	default:
		return "assembly_apply"
	}
}

func removeStringFromSlice(items []string, target string) []string {
	if len(items) == 0 {
		return items
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		if it != target {
			out = append(out, it)
		}
	}
	return out
}

// createAgentRevision is the single atomic funnel for all 5 revision origins.
// It appends agent_revision_created audit FIRST (fail-closed), creates a monotonic AgentRevision,
// updates live/latest/candidate labels, appends RevisionLabelMove records, persists atomically
// (rolling back agent + trigger mutations if saveSnapshotLocked fails), and notifies the agent
// owner on non-owner changes (except plugin_change) without any importance override.
func (s *Server) createAgentRevision(ctx context.Context, in CreateRevisionInput) (*AgentRevision, error) {
	source := normalizeRevisionSource(in.Source)
	targetLabel := strings.TrimSpace(in.TargetLabel)
	if targetLabel == "" {
		targetLabel = "live"
	}
	if targetLabel != "live" && targetLabel != "candidate" {
		return nil, fmt.Errorf("core: invalid revision target_label %q", targetLabel)
	}

	s.mu.RLock()
	agCheck := s.agents[in.AgentID]
	validAgent := agCheck != nil && agCheck.WorkspaceID == in.WorkspaceID && agCheck.State != "deleting"
	s.mu.RUnlock()
	if !validAgent {
		return nil, errors.New("core: agent not found in workspace")
	}

	revID := newCoreID("rev")
	actorKind := strings.TrimSpace(in.ActorKind)
	if actorKind == "" {
		if strings.TrimSpace(in.ActorAccountID) != "" {
			actorKind = "person"
		} else {
			actorKind = "system"
		}
	}

	// 1. Append agent_revision_created audit FIRST (fail-closed -> aborts revision!).
	if _, err := s.auditSvc.Append(ctx, audit.AppendInput{
		EventKind:      "agent_revision_created",
		WorkspaceID:    in.WorkspaceID,
		ActorKind:      actorKind,
		ActorAccountID: in.ActorAccountID,
		TargetRefs:     []string{"agent:" + in.AgentID, "revision:" + revID, "source:" + source, "label:" + targetLabel},
		Result:         "ok",
	}); err != nil {
		return nil, fmt.Errorf("core: audit append failed (fail-closed): %w", err)
	}

	// Resolve actor display name outside s.mu lock if omitted.
	actorName := strings.TrimSpace(in.ActorDisplayName)
	if actorName == "" && in.ActorAccountID != "" {
		if acct, ok := s.authSvc.GetAccount(in.ActorAccountID); ok && acct != nil {
			actorName = acct.DisplayName
		}
	}

	// Resolve Brain metadata outside s.mu lock if omitted.
	bVerNum := in.BrainVersion
	bVerID := strings.TrimSpace(in.BrainVersionID)
	bHash := strings.TrimSpace(in.BrainHash)
	if bVerNum == 0 && bHash == "" {
		if liveB, ok := s.brainStore.GetLive(in.AgentID); ok && liveB != nil {
			bVerNum = liveB.VersionNumber
			bVerID = liveB.ID
			bHash = liveB.SHA256
		}
	}

	now := s.clock().UTC()
	nowStr := now.Format(time.RFC3339)

	s.mu.Lock()
	ag := s.agents[in.AgentID]
	if ag == nil || ag.WorkspaceID != in.WorkspaceID || ag.State == "deleting" {
		s.mu.Unlock()
		return nil, errors.New("core: agent not found in workspace")
	}

	// Deep backup for atomic rollback on saveSnapshotLocked error.
	backup := cloneAgent(ag)
	backupLabelMoves := append([]RevisionLabelMove(nil), ag.LabelMoves...)
	backupTriggers := make(map[string]*AgentTrigger)
	if in.SyncTriggers && targetLabel == "live" {
		for tid, tr := range s.triggers {
			if tr != nil && tr.WorkspaceID == in.WorkspaceID && tr.AgentID == in.AgentID {
				backupTriggers[tid] = cloneTrigger(tr)
			}
		}
	}

	nextNum := nextRevisionNumber(ag.Revisions)
	slotTableEd := s.slotTableEdition.Edition
	if slotTableEd <= 0 {
		slotTableEd = 1
	}
	trigEd := in.TriggerEdition
	if trigEd <= 0 {
		trigEd = ag.TriggerEdition
	}

	blocks := cloneBlocks(in.Blocks)
	if in.Blocks == nil {
		blocks = cloneBlocks(ag.Blocks)
	}
	if bVerNum == 0 {
		bVerNum = ag.LiveBrainVersion
	}

	parentID := strings.TrimSpace(in.ParentRevisionID)
	if parentID == "" {
		parentID = ag.LiveRevisionID
		if parentID == "" {
			parentID = ag.LatestRevisionID
		}
	}
	parentNum := 0
	if pr, found := findRevision(ag.Revisions, parentID); found {
		parentNum = pr.RevisionNumber
	}

	prevLatestID := ag.LatestRevisionID
	prevLatestNum := 0
	if lr, found := findRevision(ag.Revisions, prevLatestID); found {
		prevLatestNum = lr.RevisionNumber
	}
	prevLiveID := ag.LiveRevisionID
	prevLiveNum := ag.LiveRevisionNumber
	prevCandID := ag.CandidateRevisionID
	prevCandNum := 0
	if cr, found := findRevision(ag.Revisions, prevCandID); found {
		prevCandNum = cr.RevisionNumber
	}

	labels := []string{"live", "latest"}
	if targetLabel == "candidate" {
		labels = []string{"candidate", "latest"}
	}
	summary := strings.TrimSpace(in.Summary)
	if summary == "" {
		switch source {
		case "initial":
			summary = "초기 생성"
		case "brain_save":
			summary = fmt.Sprintf("뇌 v%d 저장", bVerNum)
		case "rollback":
			summary = "이전 버전으로 되돌림"
		case "plugin_change":
			summary = "플러그인 변경 반영"
		default:
			if targetLabel == "candidate" {
				summary = "후보 조립 버전 저장"
			} else {
				summary = "조립 변경 적용"
			}
		}
	}

	newRev := AgentRevision{
		ID:                   revID,
		WorkspaceID:          in.WorkspaceID,
		RevisionNumber:       nextNum,
		Label:                targetLabel,
		Labels:               labels,
		BrainVersion:         bVerNum,
		BrainVersionID:       bVerID,
		BrainHash:            bHash,
		SlotTableEdition:     slotTableEd,
		TriggerEdition:       trigEd,
		ParentRevisionID:     parentID,
		ParentRevisionNumber: parentNum,
		Source:               source,
		CreatedBy:            in.ActorAccountID,
		CreatedByDisplayName: actorName,
		Reason:               strings.TrimSpace(in.Reason),
		Blocks:               blocks,
		CreatedAt:            nowStr,
		Summary:              summary,
	}
	newRev.ContentHash = ComputeFullRevisionHash(newRev)
	newRev.IntegrityStatus = "valid"

	// Update mutable labels on existing revisions while keeping their immutable snapshots intact.
	for i := range ag.Revisions {
		ag.Revisions[i].Labels = removeStringFromSlice(ag.Revisions[i].Labels, "latest")
		if targetLabel == "live" && ag.Revisions[i].Label == "live" {
			ag.Revisions[i].Label = "archived"
			ag.Revisions[i].Labels = removeStringFromSlice(ag.Revisions[i].Labels, "live")
		}
		if targetLabel == "candidate" && ag.Revisions[i].Label == "candidate" {
			ag.Revisions[i].Label = "archived"
			ag.Revisions[i].Labels = removeStringFromSlice(ag.Revisions[i].Labels, "candidate")
		}
	}

	ag.Revisions = append([]AgentRevision{newRev}, ag.Revisions...)
	ag.LatestRevisionID = revID
	ag.TriggerEdition = trigEd
	ag.UpdatedAt = nowStr

	// Append immutable RevisionLabelMove entries (F-142).
	ag.LabelMoves = append(ag.LabelMoves, RevisionLabelMove{
		ID:               newCoreID("lm"),
		AgentID:          in.AgentID,
		Label:            "latest",
		FromRevisionID:   prevLatestID,
		FromRevisionNum:  prevLatestNum,
		ToRevisionID:     revID,
		ToRevisionNum:    nextNum,
		ActorAccountID:   in.ActorAccountID,
		ActorDisplayName: actorName,
		Reason:           strings.TrimSpace(in.Reason),
		MovedAt:          now,
	})

	if targetLabel == "live" {
		ag.Blocks = cloneBlocks(blocks)
		ag.LiveRevisionID = revID
		ag.LiveRevisionNumber = nextNum
		if bVerNum > 0 {
			ag.LiveBrainVersion = bVerNum
		}
		ag.LabelMoves = append(ag.LabelMoves, RevisionLabelMove{
			ID:               newCoreID("lm"),
			AgentID:          in.AgentID,
			Label:            "live",
			FromRevisionID:   prevLiveID,
			FromRevisionNum:  prevLiveNum,
			ToRevisionID:     revID,
			ToRevisionNum:    nextNum,
			ActorAccountID:   in.ActorAccountID,
			ActorDisplayName: actorName,
			Reason:           strings.TrimSpace(in.Reason),
			MovedAt:          now,
		})
		if in.SyncTriggers {
			s.syncAssemblyTriggerBlocksLocked(in.WorkspaceID, in.AgentID, blocks, now)
		}
	} else {
		ag.CandidateRevisionID = revID
		ag.LabelMoves = append(ag.LabelMoves, RevisionLabelMove{
			ID:               newCoreID("lm"),
			AgentID:          in.AgentID,
			Label:            "candidate",
			FromRevisionID:   prevCandID,
			FromRevisionNum:  prevCandNum,
			ToRevisionID:     revID,
			ToRevisionNum:    nextNum,
			ActorAccountID:   in.ActorAccountID,
			ActorDisplayName: actorName,
			Reason:           strings.TrimSpace(in.Reason),
			MovedAt:          now,
		})
	}

	if saveErr := s.saveSnapshotLocked(); saveErr != nil {
		// Atomic rollback of agent & triggers on persistence failure!
		*ag = *backup
		ag.LabelMoves = backupLabelMoves
		if in.SyncTriggers && targetLabel == "live" {
			for tid, tr := range s.triggers {
				if tr != nil && tr.WorkspaceID == in.WorkspaceID && tr.AgentID == in.AgentID {
					delete(s.triggers, tid)
				}
			}
			for tid, tr := range backupTriggers {
				s.triggers[tid] = tr
			}
		}
		s.mu.Unlock()
		return nil, fmt.Errorf("core: persist revision failed (rolled back): %w", saveErr)
	}

	ownerID := ag.OwnerID
	agentName := ag.Name
	revCopy := cloneRevision(newRev)
	s.mu.Unlock()

	// Notify owner on non-owner change (except automated plugin_change), strictly WITHOUT importance override.
	if ownerID != "" && in.ActorAccountID != "" && in.ActorAccountID != ownerID && source != "plugin_change" {
		who := actorName
		if who == "" {
			who = "다른 구성원"
		}
		s.notifyRouter.Route(NotifyInput{
			Ctx:         ctx,
			WorkspaceID: in.WorkspaceID,
			AccountID:   ownerID,
			AgentID:     in.AgentID,
			AgentName:   agentName,
			EventKind:   "change_by_non_owner",
			Title:       fmt.Sprintf("\"%s\" 구성을 다른 구성원이 바꿨어요", agentName),
			Body:        fmt.Sprintf("%s님이 새 버전 r%d(%s)를 만들었어요.", who, revCopy.RevisionNumber, targetLabel),
			TargetRef:   revCopy.ID,
			Settings:    s.getUserSettings(ownerID),
		})
	}

	return &revCopy, nil
}

// --- F-103 Pre-Delete Impact, 30-Day Soft Delete / Fail-Closed Stop, & Restore ---

type soloConnectionDTO struct {
	ID          string `json:"id"`
	ServiceName string `json:"service_name"`
	Host        string `json:"host,omitempty"`
	SoleUser    bool   `json:"sole_user"`
}

func agentUsesConnection(ag *Agent, connID string) bool {
	if ag == nil || connID == "" {
		return false
	}
	for _, b := range ag.Blocks {
		if b.Config != nil {
			if cid, ok := b.Config["connection_id"].(string); ok && strings.TrimSpace(cid) == connID {
				return true
			}
		}
	}
	return false
}

// handleGetAgentDeleteImpact returns the F-103 pre-delete impact summary including
// deleted_items, retained_items, solo_connections, undeletable_notice, and grace_days: 30.
func (s *Server) handleGetAgentDeleteImpact(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermRead) {
		return
	}

	s.mu.RLock()
	agRaw := s.agents[agentID]
	if agRaw == nil || agRaw.WorkspaceID != ra.wsID {
		s.mu.RUnlock()
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	ag := cloneAgent(agRaw)

	runCount := 0
	for _, run := range s.runs {
		if run != nil && run.WorkspaceID == ra.wsID && run.AgentID == agentID {
			runCount++
		}
	}
	trigCount := 0
	for _, tr := range s.triggers {
		if tr != nil && tr.WorkspaceID == ra.wsID && tr.AgentID == agentID {
			trigCount++
		}
	}
	chatCount := len(s.chatHistory[ra.wsID+":"+agentID])

	// Identify solo_connections: connections in wsID used ONLY by this agent.
	soloConns := make([]soloConnectionDTO, 0)
	allConns := make([]soloConnectionDTO, 0)
	for _, c := range s.connections {
		if c == nil || c.WorkspaceID != ra.wsID {
			continue
		}
		usedByThis := agentUsesConnection(ag, c.ID) || (len(c.AllowedAgentIDs) == 1 && c.AllowedAgentIDs[0] == agentID)
		if !usedByThis {
			continue
		}
		usedByOther := false
		for otherID, otherAg := range s.agents {
			if otherID == agentID || otherAg == nil || otherAg.WorkspaceID != ra.wsID || otherAg.State == "deleting" {
				continue
			}
			if agentUsesConnection(otherAg, c.ID) {
				usedByOther = true
				break
			}
		}
		entry := soloConnectionDTO{
			ID:          c.ID,
			ServiceName: c.ServiceName,
			Host:        c.Host,
			SoleUser:    !usedByOther,
		}
		allConns = append(allConns, entry)
		if !usedByOther {
			soloConns = append(soloConns, entry)
		}
	}
	s.mu.RUnlock()

	sort.Slice(soloConns, func(i, j int) bool { return soloConns[i].ID < soloConns[j].ID })
	sort.Slice(allConns, func(i, j int) bool { return allConns[i].ID < allConns[j].ID })

	brainVers := s.brainStore.ListVersions(agentID)
	mems, _ := s.knowledgeSvc.ListMemories(r.Context(), ra.wsID, agentID)
	docs := s.knowledgeSvc.ListDocuments(ra.wsID)

	deletedItems := []string{
		fmt.Sprintf("조립 버전 기록 (%d건)", len(ag.Revisions)),
		fmt.Sprintf("뇌 버전 기록 (%d건)", len(brainVers)),
		fmt.Sprintf("실행 기록 (%d건)", runCount),
		fmt.Sprintf("대화 기록 (%d건)", chatCount),
		fmt.Sprintf("에이전트 기억 (%d건)", len(mems)),
		fmt.Sprintf("예약·감시 트리거 (%d건)", trigCount),
		"작업 사본 및 블라인드 비교 기록",
		"플러그인 에이전트 저장소 및 동의 기록",
	}
	retainedItems := []string{
		fmt.Sprintf("작업 공간 자료 문서 (%d건 · 에이전트 연결만 해제됨)", len(docs)),
		"외부 연결 (작업 공간 소유로 유지)",
		"감사 기록 (최소 1년 보관 정책 유지)",
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"agent_id":           ag.ID,
		"agent_name":         ag.Name,
		"deleted_items":      deletedItems,
		"retained_items":     retainedItems,
		"solo_connections":   soloConns,
		"undeletable_notice": AgentUndeletableNoticeKo,
		"grace_days":         30,
		// UI-compatible aliases (web/src/lib/types.ts AgentDeleteImpact)
		"will_delete": map[string]any{
			"revisions":      len(ag.Revisions),
			"brain_versions": len(brainVers),
			"runs":           runCount,
			"memories":       len(mems),
			"triggers":       trigCount,
			"chat_messages":  chatCount,
			"items":          deletedItems,
		},
		"will_keep": map[string]any{
			"connections":    allConns,
			"knowledge_docs": len(docs),
			"audit_logs":     true,
			"items":          retainedItems,
		},
		"external_not_deleted": []string{AgentUndeletableNoticeKo},
		"restore_window_days":  30,
	})
}

func canDeleteOrRestoreAgent(ra reqAuth, ag *Agent) bool {
	if ra.role == RoleOwner || ra.role == RoleAdmin {
		return true
	}
	return ag != nil && ag.OwnerID != "" && ag.OwnerID == ra.principal.AccountID
}

// handleDeleteAgentV2 implements F-103 strict RBAC deletion, 30-day grace soft delete,
// fail-closed engine emergency stop (503 delete_stop_pending), and optional ?immediate=true purge.
func (s *Server) handleDeleteAgentV2(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	immediate := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("immediate")), "true") ||
		strings.TrimSpace(r.URL.Query().Get("immediate")) == "1"
	if !immediate && r.Body != nil {
		var body struct {
			Immediate bool `json:"immediate"`
		}
		if err := decodeJSON(r, &body); err == nil && body.Immediate {
			immediate = true
		}
	}

	now := s.clock().UTC()
	delAfter := now.Add(AgentDeletionGracePeriod)

	s.mu.Lock()
	ag := s.agents[agentID]
	if ag == nil || ag.WorkspaceID != ra.wsID {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	if !canDeleteOrRestoreAgent(ra, ag) {
		s.mu.Unlock()
		s.recordAccessDenied(r.Context(), ra.wsID, ra.principal.AccountID, "agent:delete:"+agentID)
		writeError(w, http.StatusForbidden, "forbidden", "에이전트 소유자 또는 작업 공간 관리자만 에이전트를 삭제할 수 있어요.")
		return
	}

	// Mark deleting FIRST & disable triggers / cancel pending approvals so zero new Runs start.
	ag.State = "deleting"
	if ag.DeleteRequestedAt == nil {
		t := now
		ag.DeleteRequestedAt = &t
	}
	if ag.DeleteAfter == nil {
		da := delAfter
		ag.DeleteAfter = &da
	} else {
		delAfter = *ag.DeleteAfter
	}
	ag.DeleteStopConfirmed = false
	ag.UpdatedAt = now.Format(time.RFC3339)

	for _, tr := range s.triggers {
		if tr != nil && tr.WorkspaceID == ra.wsID && tr.AgentID == agentID {
			tr.Enabled = false
			tr.StopReason = "agent_deleting"
		}
	}
	for _, appr := range s.approvals {
		if appr != nil && appr.WorkspaceID == ra.wsID && appr.AgentID == agentID && appr.Status == "pending" {
			appr.Status = "cancelled"
			appr.DecidedAt = now.Format(time.RFC3339)
		}
	}
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	// Fail-closed engine emergency stop BEFORE any physical deletion!
	if s.engineClient != nil {
		if _, err := s.callEngineEmergencyStop(r.Context(), rpc.EmergencyStopReq{
			WorkspaceID: ra.wsID,
			AgentID:     agentID,
			Reason:      "agent_deleted",
		}); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{
				"code":                  "delete_stop_pending",
				"error":                 "delete_stop_pending",
				"reason":                "실행 중인 작업을 완전히 멈추지 못해 즉시 삭제를 보류했어요. 중지가 확인된 뒤 정리돼요.",
				"message":               "실행 중인 작업을 완전히 멈추지 못해 즉시 삭제를 보류했어요. 중지가 확인된 뒤 정리돼요.",
				"state":                 "deleting",
				"delete_stop_confirmed": false,
				"agent_id":              agentID,
			})
			return
		}
	}

	// Mark stop confirmed.
	s.mu.Lock()
	if cur := s.agents[agentID]; cur != nil && cur.WorkspaceID == ra.wsID {
		cur.DeleteStopConfirmed = true
		_ = s.saveSnapshotLocked()
	}
	s.mu.Unlock()

	if immediate {
		_, _ = s.callEnginePurgeAgent(r.Context(), ra.wsID, agentID)
		if err := s.retentionSvc.DeleteItem(r.Context(), retention.DeleteTarget{
			WorkspaceID: ra.wsID,
			AssetKind:   "agent",
			Table:       "app.agent",
			RecordID:    agentID,
		}); err != nil {
			writeError(w, http.StatusInternalServerError, "delete_failed", err.Error())
			return
		}
		s.mu.Lock()
		for k, wc := range s.workingCopies {
			if wc != nil && wc.WorkspaceID == ra.wsID && wc.AgentID == agentID {
				delete(s.workingCopies, k)
			}
		}
		_ = s.saveSnapshotLocked()
		s.mu.Unlock()

		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "agent_deleted",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"agent:" + agentID, "mode:immediate"},
			Result:         "ok",
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"deleted":               true,
			"immediate":             true,
			"agent_id":              agentID,
			"delete_stop_confirmed": true,
		})
		return
	}

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "deletion_requested",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + agentID},
		Result:         "ok",
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted":               true,
		"state":                 "deleting",
		"agent_id":              agentID,
		"delete_requested_at":   now.Format(time.RFC3339),
		"delete_after":          delAfter.Format(time.RFC3339),
		"grace_days":            30,
		"delete_stop_confirmed": true,
	})
}

// handleRestoreAgent restores a deleting agent within the 30-day F-103 grace period into "paused" state.
func (s *Server) handleRestoreAgent(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	now := s.clock().UTC()

	s.mu.Lock()
	ag := s.agents[agentID]
	if ag == nil || ag.WorkspaceID != ra.wsID {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	if !canDeleteOrRestoreAgent(ra, ag) {
		s.mu.Unlock()
		s.recordAccessDenied(r.Context(), ra.wsID, ra.principal.AccountID, "agent:restore:"+agentID)
		writeError(w, http.StatusForbidden, "forbidden", "에이전트를 복구할 권한이 없어요.")
		return
	}
	if ag.State != "deleting" {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "agent_not_deleting", "삭제 대기 중인 에이전트만 복구할 수 있어요.")
		return
	}
	if ag.DeleteAfter != nil && !now.Before(*ag.DeleteAfter) {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "restore_window_expired", "복구 가능 기간(30일)이 지나 복구할 수 없어요.")
		return
	}

	ag.State = "paused"
	ag.DeleteRequestedAt = nil
	ag.DeleteAfter = nil
	ag.DeleteStopConfirmed = false
	ag.UpdatedAt = now.Format(time.RFC3339)
	cp := cloneAgent(ag)
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "deletion_cancelled",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + agentID},
		Result:         "ok",
	})

	if liveB, ok := s.brainStore.GetLive(agentID); ok {
		cp.Brain = liveB
	}
	cp.BrainVersions = s.brainStore.ListVersions(agentID)
	writeJSON(w, http.StatusOK, cp)
}

// --- F-141 Revision List, F-142 Candidate Discard / Label Moves / Trigger Pin ---

// RevisionRunCounts holds numeric-only per-revision Run aggregates (F-141).
type RevisionRunCounts struct {
	Total     int `json:"total"`
	Completed int `json:"completed"`
	Failed    int `json:"failed"`
	Blocked   int `json:"blocked"`
}

// RevisionListItemDTO enriches AgentRevision with computed integrity_status and run_counts.
type RevisionListItemDTO struct {
	AgentRevision
	RunCounts RevisionRunCounts `json:"run_counts"`
}

// handleListRevisions recomputes revision integrity on read (auditing & alerting on corruption)
// and aggregates numeric Run counts (total/completed/failed/blocked) per revision (F-141).
func (s *Server) handleListRevisions(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermRead) {
		return
	}
	ag, ok := s.getWorkspaceAgent(ra.wsID, agentID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}

	countsByRev := make(map[string]RevisionRunCounts)
	s.mu.RLock()
	for _, run := range s.runs {
		if run == nil || run.WorkspaceID != ra.wsID || run.AgentID != agentID || run.IsTestRun || run.RevisionID == "" {
			continue
		}
		c := countsByRev[run.RevisionID]
		c.Total++
		switch strings.ToLower(strings.TrimSpace(run.Status)) {
		case "completed":
			c.Completed++
		case "failed", "error":
			c.Failed++
		case "blocked":
			c.Blocked++
		}
		countsByRev[run.RevisionID] = c
	}
	s.mu.RUnlock()

	items := make([]RevisionListItemDTO, 0, len(ag.Revisions))
	for _, rev := range ag.Revisions {
		integrity := verifyRevisionIntegrity(rev)
		rev.IntegrityStatus = integrity
		if integrity == "corrupted" {
			_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
				EventKind:   "brain_integrity_failed",
				WorkspaceID: ra.wsID,
				ActorKind:   "platform",
				TargetRefs:  []string{"agent:" + agentID, "revision:" + rev.ID},
				Result:      "error",
			})
			s.notifyRouter.Route(NotifyInput{
				Ctx:         r.Context(),
				WorkspaceID: ra.wsID,
				AccountID:   ra.principal.AccountID,
				AgentID:     agentID,
				AgentName:   ag.Name,
				EventKind:   "agent_stopped_security_incident",
				Title:       "조립 버전 무결성 검증에 실패했어요",
				Body:        fmt.Sprintf("\"%s\"의 버전 r%d 해시가 일치하지 않아 안전을 위해 차단되었어요.", ag.Name, rev.RevisionNumber),
				TargetRef:   "revision-corrupted:" + rev.ID,
				Settings:    s.getUserSettings(ra.principal.AccountID),
			})
		}
		items = append(items, RevisionListItemDTO{
			AgentRevision: rev,
			RunCounts:     countsByRev[rev.ID],
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"revisions":             items,
		"live_revision_id":      ag.LiveRevisionID,
		"candidate_revision_id": ag.CandidateRevisionID,
		"latest_revision_id":    ag.LatestRevisionID,
	})
}

// handleDiscardCandidateRevision clears the agent's candidate label and records a RevisionLabelMove.
func (s *Server) handleDiscardCandidateRevision(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	now := s.clock().UTC()

	s.mu.Lock()
	ag := s.agents[agentID]
	if ag == nil || ag.WorkspaceID != ra.wsID || ag.State == "deleting" {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	if ag.CandidateRevisionID == "" {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "no_candidate_revision", "버릴 후보 버전이 없어요.")
		return
	}

	oldCandID := ag.CandidateRevisionID
	oldCandNum := 0
	for i := range ag.Revisions {
		if ag.Revisions[i].ID == oldCandID {
			oldCandNum = ag.Revisions[i].RevisionNumber
			if ag.Revisions[i].Label == "candidate" {
				ag.Revisions[i].Label = "archived"
			}
			ag.Revisions[i].Labels = removeStringFromSlice(ag.Revisions[i].Labels, "candidate")
		}
	}
	ag.CandidateRevisionID = ""
	ag.LabelMoves = append(ag.LabelMoves, RevisionLabelMove{
		ID:               newCoreID("lm"),
		AgentID:          agentID,
		Label:            "candidate",
		FromRevisionID:   oldCandID,
		FromRevisionNum:  oldCandNum,
		ToRevisionID:     "",
		ToRevisionNum:    0,
		ActorAccountID:   ra.principal.AccountID,
		ActorDisplayName: ra.principal.DisplayName,
		Reason:           "candidate_discarded",
		MovedAt:          now,
	})
	ag.UpdatedAt = now.Format(time.RFC3339)
	cp := cloneAgent(ag)
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "agent_settings_changed",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + agentID, "discarded_candidate:" + oldCandID},
		Result:         "ok",
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"discarded":                      true,
		"previous_candidate_revision_id": oldCandID,
		"agent":                          cp,
	})
}

// handleListLabelMoves returns the read-only append-only F-142 label movement history.
func (s *Server) handleListLabelMoves(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermRead) {
		return
	}
	s.mu.RLock()
	ag := s.agents[agentID]
	if ag == nil || ag.WorkspaceID != ra.wsID || ag.State == "deleting" {
		s.mu.RUnlock()
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	moves := make([]RevisionLabelMove, len(ag.LabelMoves))
	copy(moves, ag.LabelMoves)
	s.mu.RUnlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"label_moves": moves,
		"moves":       moves,
	})
}

// handlePinTrigger pins a trigger onto a specific integrity-verified AgentRevision (F-142).
func (s *Server) handlePinTrigger(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID, trigID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	var req struct {
		RevisionID string `json:"revision_id"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	s.mu.Lock()
	ag := s.agents[agentID]
	if ag == nil || ag.WorkspaceID != ra.wsID || ag.State == "deleting" {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	tr := s.triggers[trigID]
	if tr == nil || tr.WorkspaceID != ra.wsID || tr.AgentID != agentID {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "트리거를 찾을 수 없어요.")
		return
	}
	revID := resolveRevisionAlias(ag, req.RevisionID, ag.LiveRevisionID)
	rev, found := findRevision(ag.Revisions, revID)
	if !found {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "revision_not_found", "고정할 버전을 찾을 수 없어요.")
		return
	}
	if verifyRevisionIntegrity(rev) != "valid" {
		s.mu.Unlock()
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:   "brain_integrity_failed",
			WorkspaceID: ra.wsID,
			ActorKind:   "platform",
			TargetRefs:  []string{"agent:" + agentID, "revision:" + rev.ID},
			Result:      "denied",
		})
		writeError(w, http.StatusConflict, "revision_integrity_failed", "무결성 검증에 실패한 버전에는 트리거를 고정할 수 없어요.")
		return
	}
	// Also confirm referenced Brain version is intact and not erased.
	if rev.BrainVersionID != "" {
		if bv, ok := s.brainStore.GetVersion(agentID, rev.BrainVersionID); ok && bv != nil {
			if err := bv.VerifyIntegrity(); err != nil {
				s.mu.Unlock()
				if errors.Is(err, brain.ErrVersionErased) {
					writeError(w, http.StatusConflict, "brain_version_erased", "뇌 버전 내용이 지워진 리비전에는 고정할 수 없어요.")
					return
				}
				writeError(w, http.StatusConflict, "brain_integrity_failed", "뇌 무결성 검증에 실패한 리비전에는 고정할 수 없어요.")
				return
			}
		}
	}

	tr.PinnedRevisionID = rev.ID
	tr.PinnedRevisionHash = rev.ContentHash
	out := cloneTrigger(tr)
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "agent_settings_changed",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + agentID, "trigger:" + trigID, "pinned_revision:" + rev.ID},
		Result:         "ok",
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"trigger":              out,
		"pinned_revision_id":   out.PinnedRevisionID,
		"pinned_revision_hash": out.PinnedRevisionHash,
	})
}

// handleUnpinTrigger removes the pinned revision from a trigger so it follows live again (F-142).
func (s *Server) handleUnpinTrigger(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID, trigID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}

	s.mu.Lock()
	ag := s.agents[agentID]
	if ag == nil || ag.WorkspaceID != ra.wsID || ag.State == "deleting" {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	tr := s.triggers[trigID]
	if tr == nil || tr.WorkspaceID != ra.wsID || tr.AgentID != agentID {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "트리거를 찾을 수 없어요.")
		return
	}
	tr.PinnedRevisionID = ""
	tr.PinnedRevisionHash = ""
	out := cloneTrigger(tr)
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "agent_settings_changed",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + agentID, "trigger:" + trigID, "action:unpin"},
		Result:         "ok",
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"trigger": out,
		"pinned":  false,
	})
}

// --- F-144 6-Group Masked Revision Diff ---

type revisionDiffEntry struct {
	Kind      string `json:"kind"` // "added" | "removed" | "changed"
	Slot      string `json:"slot,omitempty"`
	BlockID   string `json:"block_id,omitempty"`
	BlockName string `json:"block_name,omitempty"`
	Key       string `json:"key,omitempty"`
	Before    string `json:"before,omitempty"`
	After     string `json:"after,omitempty"`
	Masked    bool   `json:"masked,omitempty"`
	Detail    string `json:"detail"`
}

type revisionBrainDiffSummary struct {
	FromVersion        int    `json:"from_version"`
	ToVersion          int    `json:"to_version"`
	FromHash           string `json:"from_hash,omitempty"`
	ToHash             string `json:"to_hash,omitempty"`
	Changed            bool   `json:"changed"`
	BrainDiffAvailable bool   `json:"brain_diff_available"`
}

func isSensitiveDiffKey(key string, sp *manifest.BlockSpec, beforeVal, afterVal any) bool {
	low := strings.ToLower(strings.TrimSpace(key))
	if sp != nil {
		for _, f := range sp.ConfigSchema {
			if strings.EqualFold(f.Key, key) && (f.Kind == "sensitive" || f.Kind == "connection") {
				return true
			}
		}
	}
	for _, needle := range []string{
		"secret", "token", "password", "passwd", "api_key", "apikey",
		"key", "credential", "auth", "connection", "private", "cookie", "cert", "bearer",
	} {
		if strings.Contains(low, needle) {
			return true
		}
	}
	checkVal := func(v any) bool {
		if v == nil {
			return false
		}
		raw, err := json.Marshal(v)
		if err != nil {
			return detectConfigSecretLiteral(fmt.Sprint(v)) || detectTemplateSecretOrPII(fmt.Sprint(v))
		}
		s := string(raw)
		return detectConfigSecretLiteral(s) || detectTemplateSecretOrPII(s)
	}
	return checkVal(beforeVal) || checkVal(afterVal)
}

func formatDiffValue(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(raw)
}

// isModelOnlyDiff reports whether two revisions have identical Brain & non-model blocks
// and differ strictly in the model (`think`) slot.
func isModelOnlyDiff(a, b AgentRevision) bool {
	if a.BrainHash != b.BrainHash || a.BrainVersion != b.BrainVersion {
		return false
	}
	filterByModel := func(blocks []RuntimeBlock, wantModel bool) []RuntimeBlock {
		var out []RuntimeBlock
		for _, blk := range blocks {
			isMod := manifest.BlockKind(strings.TrimSpace(blk.Kind)) == manifest.BlockKindModel
			if isMod == wantModel {
				out = append(out, blk)
			}
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].Slot != out[j].Slot {
				return out[i].Slot < out[j].Slot
			}
			if out[i].Priority != out[j].Priority {
				return out[i].Priority < out[j].Priority
			}
			return out[i].ID < out[j].ID
		})
		return out
	}
	nonModelA := filterByModel(a.Blocks, false)
	nonModelB := filterByModel(b.Blocks, false)
	if !blocksStructurallyEqual(nonModelA, nonModelB) {
		return false
	}
	modelA := filterByModel(a.Blocks, true)
	modelB := filterByModel(b.Blocks, true)
	return !blocksStructurallyEqual(modelA, modelB)
}

// handleDiffRevisions computes the 6-group F-144 revision diff (blocks, order, config,
// plugins, triggers, brain), rejecting corrupted revisions and strictly masking sensitive/
// connection/secret-looking config values to "바뀜" (zero secret leaks).
func (s *Server) handleDiffRevisions(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermRead) {
		return
	}
	ag, ok := s.getWorkspaceAgent(ra.wsID, agentID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}

	fromParam := strings.TrimSpace(r.URL.Query().Get("from"))
	toParam := strings.TrimSpace(r.URL.Query().Get("to"))
	if fromParam == "" || toParam == "" {
		writeError(w, http.StatusBadRequest, "missing_params", "비교할 from과 to 버전을 모두 지정해 주세요.")
		return
	}
	fromID := resolveRevisionAlias(ag, fromParam, "")
	toID := resolveRevisionAlias(ag, toParam, "")
	fromRev, ok1 := findRevision(ag.Revisions, fromID)
	toRev, ok2 := findRevision(ag.Revisions, toID)
	if !ok1 || !ok2 {
		writeError(w, http.StatusNotFound, "revision_not_found", "비교할 조립 버전을 찾을 수 없어요.")
		return
	}

	if verifyRevisionIntegrity(fromRev) != "valid" || verifyRevisionIntegrity(toRev) != "valid" {
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:   "brain_integrity_failed",
			WorkspaceID: ra.wsID,
			ActorKind:   "platform",
			TargetRefs:  []string{"agent:" + agentID, "from:" + fromRev.ID, "to:" + toRev.ID},
			Result:      "denied",
		})
		writeError(w, http.StatusConflict, "revision_integrity_failed", "무결성이 손상된 리비전은 비교할 수 없어요.")
		return
	}

	blocksDiff := make([]revisionDiffEntry, 0)
	orderDiff := make([]revisionDiffEntry, 0)
	configDiff := make([]revisionDiffEntry, 0)
	pluginsDiff := make([]revisionDiffEntry, 0)
	triggersDiff := make([]revisionDiffEntry, 0)

	fromByID := make(map[string]RuntimeBlock, len(fromRev.Blocks))
	for _, b := range fromRev.Blocks {
		fromByID[b.ID] = b
	}
	toByID := make(map[string]RuntimeBlock, len(toRev.Blocks))
	for _, b := range toRev.Blocks {
		toByID[b.ID] = b
	}

	// 1. Added, removed, enabled changes, config changes, plugin pin changes, trigger changes.
	for _, tb := range toRev.Blocks {
		fb, existed := fromByID[tb.ID]
		if !existed {
			entry := revisionDiffEntry{
				Kind:      "added",
				Slot:      tb.Slot,
				BlockID:   tb.ID,
				BlockName: tb.Name,
				After:     tb.Name,
				Detail:    fmt.Sprintf("%s 슬롯에 블록 %q 추가", tb.Slot, tb.Name),
			}
			blocksDiff = append(blocksDiff, entry)
			if manifest.BlockKind(strings.TrimSpace(tb.Kind)) == manifest.BlockKindTrigger {
				triggersDiff = append(triggersDiff, entry)
			}
			continue
		}

		if fb.Enabled != tb.Enabled {
			entry := revisionDiffEntry{
				Kind:      "changed",
				Slot:      tb.Slot,
				BlockID:   tb.ID,
				BlockName: tb.Name,
				Before:    strconv.FormatBool(fb.Enabled),
				After:     strconv.FormatBool(tb.Enabled),
				Detail:    fmt.Sprintf("블록 %q 활성 상태 변경 (%v -> %v)", tb.Name, fb.Enabled, tb.Enabled),
			}
			blocksDiff = append(blocksDiff, entry)
			if manifest.BlockKind(strings.TrimSpace(tb.Kind)) == manifest.BlockKindTrigger {
				triggersDiff = append(triggersDiff, entry)
			}
		}

		if fb.Priority != tb.Priority || fb.Slot != tb.Slot {
			orderDiff = append(orderDiff, revisionDiffEntry{
				Kind:      "changed",
				Slot:      tb.Slot,
				BlockID:   tb.ID,
				BlockName: tb.Name,
				Before:    fmt.Sprintf("%s#%d", fb.Slot, fb.Priority),
				After:     fmt.Sprintf("%s#%d", tb.Slot, tb.Priority),
				Detail:    fmt.Sprintf("블록 %q 순서 변경 (%s#%d -> %s#%d)", tb.Name, fb.Slot, fb.Priority, tb.Slot, tb.Priority),
			})
		}

		if fb.PluginID != tb.PluginID || fb.PluginVersion != tb.PluginVersion || fb.PluginDigest != tb.PluginDigest || fb.MarketName != tb.MarketName {
			pluginsDiff = append(pluginsDiff, revisionDiffEntry{
				Kind:      "changed",
				Slot:      tb.Slot,
				BlockID:   tb.ID,
				BlockName: tb.Name,
				Before:    fmt.Sprintf("%s@%s (%s)", fb.PluginID, fb.PluginVersion, fb.MarketName),
				After:     fmt.Sprintf("%s@%s (%s)", tb.PluginID, tb.PluginVersion, tb.MarketName),
				Detail:    fmt.Sprintf("블록 %q 플러그인 버전·출처 변경", tb.Name),
			})
		}

		// Config key-by-key diff with strict sensitive/connection/secret masking -> "바뀜".
		_, sp := lookupBlockSpec(tb, s.marketSvc)
		cfgKeysSet := make(map[string]bool)
		for k := range fb.Config {
			cfgKeysSet[k] = true
		}
		for k := range tb.Config {
			cfgKeysSet[k] = true
		}
		cfgKeys := make([]string, 0, len(cfgKeysSet))
		for k := range cfgKeysSet {
			cfgKeys = append(cfgKeys, k)
		}
		sort.Strings(cfgKeys)
		for _, k := range cfgKeys {
			bv, hasB := fb.Config[k]
			av, hasA := tb.Config[k]
			_, bRaw, _ := canonicaljson.HashV1(bv)
			_, aRaw, _ := canonicaljson.HashV1(av)
			if hasB == hasA && string(bRaw) == string(aRaw) {
				continue
			}
			diffKind := "changed"
			if !hasB {
				diffKind = "added"
			} else if !hasA {
				diffKind = "removed"
			}
			masked := isSensitiveDiffKey(k, sp, bv, av)
			beforeStr := formatDiffValue(bv)
			afterStr := formatDiffValue(av)
			detail := fmt.Sprintf("%s.%s 설정 변경", tb.Name, k)
			if masked {
				beforeStr = "바뀜"
				afterStr = "바뀜"
				detail = fmt.Sprintf("%s.%s: 바뀜", tb.Name, k)
			}
			entry := revisionDiffEntry{
				Kind:      diffKind,
				Slot:      tb.Slot,
				BlockID:   tb.ID,
				BlockName: tb.Name,
				Key:       k,
				Before:    beforeStr,
				After:     afterStr,
				Masked:    masked,
				Detail:    detail,
			}
			configDiff = append(configDiff, entry)
			if manifest.BlockKind(strings.TrimSpace(tb.Kind)) == manifest.BlockKindTrigger {
				triggersDiff = append(triggersDiff, entry)
			}
		}
	}
	for _, fb := range fromRev.Blocks {
		if _, kept := toByID[fb.ID]; !kept {
			entry := revisionDiffEntry{
				Kind:      "removed",
				Slot:      fb.Slot,
				BlockID:   fb.ID,
				BlockName: fb.Name,
				Before:    fb.Name,
				Detail:    fmt.Sprintf("%s 슬롯에서 블록 %q 제거", fb.Slot, fb.Name),
			}
			blocksDiff = append(blocksDiff, entry)
			if manifest.BlockKind(strings.TrimSpace(fb.Kind)) == manifest.BlockKindTrigger {
				triggersDiff = append(triggersDiff, entry)
			}
		}
	}

	// 6. Brain summary + availability check.
	brainAvail := false
	lookupBrain := func(rev AgentRevision) *brain.Version {
		if rev.BrainVersionID != "" {
			if bv, ok := s.brainStore.GetVersion(agentID, rev.BrainVersionID); ok {
				return bv
			}
		}
		if rev.BrainVersion > 0 {
			if bv, ok := s.brainStore.GetVersion(agentID, fmt.Sprintf("v%d", rev.BrainVersion)); ok {
				return bv
			}
		}
		return nil
	}
	bFrom := lookupBrain(fromRev)
	bTo := lookupBrain(toRev)
	if bFrom != nil && bTo != nil && bFrom.VerifyIntegrity() == nil && bTo.VerifyIntegrity() == nil {
		brainAvail = true
	}
	brainDiff := revisionBrainDiffSummary{
		FromVersion:        fromRev.BrainVersion,
		ToVersion:          toRev.BrainVersion,
		FromHash:           fromRev.BrainHash,
		ToHash:             toRev.BrainHash,
		Changed:            fromRev.BrainVersion != toRev.BrainVersion || fromRev.BrainHash != toRev.BrainHash,
		BrainDiffAvailable: brainAvail,
	}

	// Relaxation check between fromRev -> toRev.
	relaxFindings := checkAssemblyRelaxation(ag, fromRev.Blocks, toRev.Blocks, s.marketSvc)
	if bFrom != nil && bTo != nil && bFrom.VerifyIntegrity() == nil && bTo.VerifyIntegrity() == nil {
		bRel := brain.CheckStructuralRelaxation(bFrom.ToContent(), bTo.ToContent(), nil, nil)
		relaxFindings = append(relaxFindings, bRel.Findings...)
	}
	relaxReasons := make([]string, 0, len(relaxFindings))
	for _, f := range relaxFindings {
		relaxReasons = append(relaxReasons, f.Reason)
	}

	// UI-compatible grouped view matching web/src/lib/types.ts RevisionDiffResponse.
	uiGroups := []map[string]any{
		{"group": "blocks_added_removed", "title": "블록 추가·제거·상태", "items": blocksDiff},
		{"group": "priority_changed", "title": "실행 순서 변경", "items": orderDiff},
		{"group": "config_changed", "title": "설정 변경", "items": configDiff},
		{"group": "plugins_changed", "title": "플러그인 버전 변경", "items": pluginsDiff},
		{"group": "triggers_changed", "title": "시작 조건(트리거) 변경", "items": triggersDiff},
		{"group": "brain_changed", "title": "뇌 버전 변경", "items": func() []revisionDiffEntry {
			if !brainDiff.Changed {
				return []revisionDiffEntry{}
			}
			return []revisionDiffEntry{{
				Kind:   "changed",
				Before: fmt.Sprintf("v%d", brainDiff.FromVersion),
				After:  fmt.Sprintf("v%d", brainDiff.ToVersion),
				Detail: fmt.Sprintf("뇌 버전 변경 (v%d -> v%d)", brainDiff.FromVersion, brainDiff.ToVersion),
			}}
		}()},
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"from_revision_id": fromRev.ID,
		"to_revision_id":   toRev.ID,
		"from_number":      fromRev.RevisionNumber,
		"to_number":        toRev.RevisionNumber,
		"blocks":           blocksDiff,
		"order":            orderDiff,
		"config":           configDiff,
		"plugins":          pluginsDiff,
		"triggers":         triggersDiff,
		"brain":            brainDiff,
		"groups":           uiGroups,
		"model_only_diff":  isModelOnlyDiff(fromRev, toRev),
		"has_relaxation":   len(relaxFindings) > 0,
		"relaxations":      relaxReasons,
	})
}

// --- F-145 Full & Assembly-Only Revision Rollback ---

// handleRollbackRevisionV2 performs full F-145 rollback validation (revision integrity,
// plugin CanRollbackToVersion, consent, connection, Brain erasure with suggest_assembly_only,
// structural relaxation across BOTH Assembly and Brain with bound F-805 params_digest reauth),
// atomically rolls back Brain + creates a monotonic r(N+1) revision, and returns previous_live_revision_id.
func (s *Server) handleRollbackRevisionV2(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	var req struct {
		TargetRevisionID string `json:"target_revision_id"`
		AssemblyOnly     bool   `json:"assembly_only,omitempty"`
		Reason           string `json:"reason,omitempty"`
		ReauthToken      string `json:"reauth_token,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	s.mu.RLock()
	agRaw := s.agents[agentID]
	if agRaw == nil || agRaw.WorkspaceID != ra.wsID || agRaw.State == "deleting" {
		s.mu.RUnlock()
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	ag := cloneAgent(agRaw)
	wsConns := s.copyWorkspaceConnectionsLocked(ra.wsID)
	s.mu.RUnlock()

	prevLiveRevID := ag.LiveRevisionID
	targetID := resolveRevisionAlias(ag, req.TargetRevisionID, "")
	targetRev, found := findRevision(ag.Revisions, targetID)
	if !found {
		writeError(w, http.StatusNotFound, "revision_not_found", "되돌릴 조립 버전을 찾을 수 없어요.")
		return
	}

	// 1. Target revision integrity check (F-145).
	if verifyRevisionIntegrity(targetRev) != "valid" {
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:   "brain_integrity_failed",
			WorkspaceID: ra.wsID,
			ActorKind:   "platform",
			TargetRefs:  []string{"agent:" + agentID, "revision:" + targetRev.ID},
			Result:      "denied",
		})
		writeError(w, http.StatusConflict, "revision_integrity_failed", "되돌릴 조립 버전의 무결성 해시가 일치하지 않아 되돌릴 수 없어요.")
		return
	}

	// 2. Plugin revocation/version, per-agent consent, and connection checks.
	for _, blk := range targetRev.Blocks {
		pid := strings.TrimSpace(blk.PluginID)
		if pid != "" && !strings.HasPrefix(pid, "duckduck.platform/") && s.marketSvc != nil {
			if err := s.marketSvc.CanRollbackToVersion(blk.MarketName, pid, blk.PluginVersion); err != nil {
				writeError(w, http.StatusConflict, "plugin_rollback_blocked", "회수되었거나 삭제된 플러그인을 포함한 버전으로 되돌릴 수 없어요: "+err.Error())
				return
			}
			if blk.Enabled {
				chk := s.marketSvc.CheckPluginExecution(rpc.PluginCheckReq{
					WorkspaceID:  ra.wsID,
					AgentID:      agentID,
					PluginID:     pid,
					MarketName:   blk.MarketName,
					Version:      blk.PluginVersion,
					PluginDigest: blk.PluginDigest,
				})
				if !chk.Allowed {
					switch {
					case strings.Contains(chk.Reason, "consent"):
						writeError(w, http.StatusConflict, "plugin_consent_required", fmt.Sprintf("되돌릴 버전에 포함된 플러그인(%s)에 대한 동의가 필요해요.", pid))
					case strings.Contains(chk.Reason, "not installed"):
						writeError(w, http.StatusConflict, "plugin_not_installed", fmt.Sprintf("되돌릴 버전에 포함된 플러그인(%s)이 워크스페이스에 설치되어 있지 않아요.", pid))
					default:
						writeError(w, http.StatusConflict, "plugin_rollback_blocked", "되돌릴 버전의 플러그인 실행 조건을 만족하지 못해요: "+chk.Reason)
					}
					return
				}
			}
		}
		if blk.Enabled && blk.Config != nil {
			if connID, ok := blk.Config["connection_id"].(string); ok && strings.TrimSpace(connID) != "" {
				cid := strings.TrimSpace(connID)
				conn := wsConns[cid]
				if conn == nil || conn.Status != "connected" {
					writeError(w, http.StatusConflict, "connection_missing", fmt.Sprintf("되돌릴 버전의 블록 %q에 필요한 외부 연결이 없거나 끊겨 있어요.", blk.Name))
					return
				}
				if len(conn.AllowedAgentIDs) > 0 && !stringSliceContains(conn.AllowedAgentIDs, agentID) {
					writeError(w, http.StatusConflict, "connection_agent_not_allowed", "이 에이전트는 되돌릴 버전이 참조하는 외부 연결 사용 권한이 없어요.")
					return
				}
			}
		}
	}

	// 3. Brain erasure & integrity check (when not assembly_only).
	liveBrain, _ := s.brainStore.GetLive(agentID)
	var targetBrain *brain.Version
	if targetRev.BrainVersionID != "" {
		targetBrain, _ = s.brainStore.GetVersion(agentID, targetRev.BrainVersionID)
	}
	if targetBrain == nil && targetRev.BrainVersion > 0 {
		targetBrain, _ = s.brainStore.GetVersion(agentID, fmt.Sprintf("v%d", targetRev.BrainVersion))
	}

	if !req.AssemblyOnly {
		if targetBrain == nil {
			writeJSON(w, http.StatusConflict, map[string]any{
				"code":                  "brain_version_erased",
				"error":                 "brain_version_erased",
				"reason":                "되돌릴 리비전의 뇌 버전이 삭제되어 전체 되돌리기를 할 수 없어요. 조립만 되돌리기(assembly_only)를 선택해 주세요.",
				"message":               "되돌릴 리비전의 뇌 버전이 삭제되어 전체 되돌리기를 할 수 없어요. 조립만 되돌리기(assembly_only)를 선택해 주세요.",
				"suggest_assembly_only": true,
			})
			return
		}
		if err := targetBrain.VerifyIntegrity(); err != nil {
			if errors.Is(err, brain.ErrVersionErased) {
				writeJSON(w, http.StatusConflict, map[string]any{
					"code":                  "brain_version_erased",
					"error":                 "brain_version_erased",
					"reason":                "되돌릴 리비전의 뇌 버전 내용이 지워져 전체 되돌리기를 할 수 없어요. 조립만 되돌리기(assembly_only)를 선택해 주세요.",
					"message":               "되돌릴 리비전의 뇌 버전 내용이 지워져 전체 되돌리기를 할 수 없어요. 조립만 되돌리기(assembly_only)를 선택해 주세요.",
					"suggest_assembly_only": true,
				})
				return
			}
			_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
				EventKind:   "brain_integrity_failed",
				WorkspaceID: ra.wsID,
				ActorKind:   "platform",
				TargetRefs:  []string{"agent:" + agentID, "brain:" + targetBrain.ID},
				Result:      "denied",
			})
			writeError(w, http.StatusConflict, "brain_integrity_failed", "되돌릴 뇌 버전의 무결성 검증에 실패했어요.")
			return
		}
	}

	// 4. Structural relaxation check across BOTH Assembly AND Brain (OD-41 / F-145).
	prevContent := brain.Content{AutonomyLevel: ag.AutonomyLevel}
	if liveBrain != nil {
		prevContent = liveBrain.ToContent()
	}
	nextContent := prevContent
	if !req.AssemblyOnly && targetBrain != nil {
		nextContent = targetBrain.ToContent()
	}
	combinedRelax := brain.CheckStructuralRelaxation(
		prevContent,
		nextContent,
		blocksToGuardSummaries(ag.Blocks),
		blocksToGuardSummaries(targetRev.Blocks),
	)
	allFindings := append([]brain.RelaxationFinding(nil), combinedRelax.Findings...)
	allFindings = append(allFindings, diffAssemblyPermissionRelaxations(ag.Blocks, targetRev.Blocks, s.marketSvc)...)

	hasReauth := false
	if len(allFindings) > 0 {
		paramsDigest := brain.ComputeRelaxParamsDigest(map[string]any{
			"agent_id":           agentID,
			"target_revision_id": targetRev.ID,
			"assembly_only":      req.AssemblyOnly,
		})
		reasons := make([]string, 0, len(allFindings))
		for _, f := range allFindings {
			reasons = append(reasons, f.Reason)
		}
		summary := strings.Join(reasons, " ")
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
				"reason":        summary,
				"message":       summary,
				"params_digest": paramsDigest,
				"relaxations":   allFindings,
			})
			return
		}
		hasReauth = true
	}

	// 5. Atomic brainStore.Rollback + createAgentRevision(Source: "rollback").
	var brainBackup brain.Snapshot
	didBrainRollback := false
	nextBrainVer := liveBrain
	if !req.AssemblyOnly && targetBrain != nil {
		brainBackup = s.brainStore.ExportSnapshot()
		rolled, _, err := s.brainStore.RollbackWithMeta(agentID, targetBrain.VersionNumber, hasReauth, ra.principal.AccountID, ra.principal.DisplayName)
		if err != nil {
			writeError(w, http.StatusConflict, "brain_rollback_failed", err.Error())
			return
		}
		nextBrainVer = rolled
		didBrainRollback = true
	}

	bVerNum := targetRev.BrainVersion
	bVerID := targetRev.BrainVersionID
	bHash := targetRev.BrainHash
	if nextBrainVer != nil {
		bVerNum = nextBrainVer.VersionNumber
		bVerID = nextBrainVer.ID
		bHash = nextBrainVer.SHA256
	}

	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		if req.AssemblyOnly {
			reason = fmt.Sprintf("r%d 조립만 되돌림", targetRev.RevisionNumber)
		} else {
			reason = fmt.Sprintf("r%d 전체 되돌림", targetRev.RevisionNumber)
		}
	}

	newRev, err := s.createAgentRevision(r.Context(), CreateRevisionInput{
		WorkspaceID:      ra.wsID,
		AgentID:          agentID,
		Source:           "rollback",
		TargetLabel:      "live",
		Blocks:           targetRev.Blocks,
		BrainVersion:     bVerNum,
		BrainVersionID:   bVerID,
		BrainHash:        bHash,
		ParentRevisionID: prevLiveRevID,
		ActorKind:        "person",
		ActorAccountID:   ra.principal.AccountID,
		ActorDisplayName: ra.principal.DisplayName,
		Reason:           reason,
		Summary:          reason,
		SyncTriggers:     true,
	})
	if err != nil {
		if didBrainRollback {
			s.brainStore.ImportSnapshot(brainBackup)
		}
		writeError(w, http.StatusInternalServerError, "rollback_failed", err.Error())
		return
	}

	if didBrainRollback && nextBrainVer != nil {
		s.mu.Lock()
		if cur := s.agents[agentID]; cur != nil && cur.WorkspaceID == ra.wsID {
			cur.AutonomyLevel = nextBrainVer.AutonomyLevel
			cur.LiveBrainVersion = nextBrainVer.VersionNumber
			_ = s.saveSnapshotLocked()
		}
		s.mu.Unlock()

		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "brain_reverted",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"agent:" + agentID, "brain:" + nextBrainVer.ID, "revision:" + newRev.ID},
			Result:         "ok",
		})
	}

	updatedAg, _ := s.getWorkspaceAgent(ra.wsID, agentID)
	writeJSON(w, http.StatusOK, map[string]any{
		"agent":                     updatedAg,
		"revision":                  newRev,
		"previous_live_revision_id": prevLiveRevID,
		"assembly_only":             req.AssemblyOnly,
	})
}

// --- F-150 Isolated Test-Run Estimate & Execution ---

func (s *Server) resolveTestRunAgentAndRevision(wsID, agentID, target, revRef string) (*Agent, AgentRevision, int, string, string) {
	s.mu.RLock()
	agRaw := s.agents[agentID]
	if agRaw == nil || agRaw.WorkspaceID != wsID {
		s.mu.RUnlock()
		return nil, AgentRevision{}, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요."
	}
	ag := cloneAgent(agRaw)
	s.mu.RUnlock()

	// OD-95: allow paused & active; strictly reject draft, deleting, and emergency-stopped.
	switch ag.State {
	case "active", "paused":
		// permitted for test runs
	case "draft":
		return nil, AgentRevision{}, http.StatusConflict, "agent_draft", "초안 상태 에이전트는 먼저 저장해야 시험 실행할 수 있어요."
	case "deleting":
		return nil, AgentRevision{}, http.StatusConflict, "agent_deleting", "삭제 대기 중인 에이전트는 시험 실행할 수 없어요."
	case "stopped":
		return nil, AgentRevision{}, http.StatusConflict, "agent_paused", "비상 정지된 에이전트는 일시 정지를 푼 뒤 시험 실행할 수 있어요."
	default:
		return nil, AgentRevision{}, http.StatusConflict, "agent_paused", "현재 상태에서는 시험 실행할 수 없어요."
	}

	// Default to candidate if present, else live.
	defaultRevID := ag.LiveRevisionID
	if ag.CandidateRevisionID != "" {
		defaultRevID = ag.CandidateRevisionID
	}
	ref := strings.TrimSpace(revRef)
	if ref == "" {
		ref = strings.TrimSpace(target)
	}
	revID := resolveRevisionAlias(ag, ref, defaultRevID)
	rev, found := findRevision(ag.Revisions, revID)
	if !found {
		return nil, AgentRevision{}, http.StatusNotFound, "revision_not_found", "시험 실행할 조립 버전을 찾을 수 없어요."
	}
	return ag, rev, 0, "", ""
}

// handleEstimateTestRun returns pre-run token/cost/simulated-tool estimates for F-150 test runs.
func (s *Server) handleEstimateTestRun(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermRunExecute) {
		return
	}
	var req struct {
		Message           string `json:"message,omitempty"`
		InputText         string `json:"input_text,omitempty"`
		Target            string `json:"target,omitempty"`
		RevisionID        string `json:"revision_id,omitempty"`
		TriggerSimulation string `json:"trigger_simulation,omitempty"`
	}
	_ = decodeJSON(r, &req)

	ag, rev, errStatus, errCode, errMsg := s.resolveTestRunAgentAndRevision(ra.wsID, agentID, req.Target, req.RevisionID)
	if errStatus != 0 {
		writeError(w, errStatus, errCode, errMsg)
		return
	}
	if verifyRevisionIntegrity(rev) != "valid" {
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:   "brain_integrity_failed",
			WorkspaceID: ra.wsID,
			ActorKind:   "platform",
			TargetRefs:  []string{"agent:" + agentID, "revision:" + rev.ID},
			Result:      "denied",
		})
		writeError(w, http.StatusConflict, "revision_integrity_failed", "무결성 검증에 실패한 버전은 시험 실행할 수 없어요.")
		return
	}

	q, qErr := s.usageMeter.CheckQuotaErr(ra.wsID)
	if qErr != nil {
		writeError(w, http.StatusServiceUnavailable, "quota_unavailable", "사용량 한도를 확인할 수 없어 시험 실행을 진행할 수 없어요.")
		return
	}
	if !q.Allowed {
		writeError(w, http.StatusTooManyRequests, "quota_exceeded", "작업 공간 사용량 한도에 도달해 시험 실행을 할 수 없어요.")
		return
	}

	msg := strings.TrimSpace(req.Message)
	if msg == "" {
		msg = strings.TrimSpace(req.InputText)
	}
	estTokens := max(120, len(msg)*2+len(rev.Blocks)*80)
	estCost := float64(estTokens) * 0.003

	simTools := make([]string, 0)
	for _, b := range rev.Blocks {
		if !b.Enabled {
			continue
		}
		k := manifest.BlockKind(strings.TrimSpace(b.Kind))
		if k == manifest.BlockKindTool || k == manifest.BlockKindChannel {
			simTools = append(simTools, b.Name)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"agent_id":           ag.ID,
		"revision_id":        rev.ID,
		"revision_number":    rev.RevisionNumber,
		"estimated_tokens":   estTokens,
		"estimated_cost_krw": estCost,
		"simulated_tools":    simTools,
		"quota_allowed":      q.Allowed,
		"quota_percent_used": q.PercentUsed,
	})
}

// handleStartTestRun executes an isolated F-150 dry-run (IsTestRun: true) on candidate (default
// when present) or live, supporting trigger_simulation (user_request | schedule_due | condition_met),
// and NEVER writes memories, approvals, notifications, chat history, or ag.LastRunStatus.
func (s *Server) handleStartTestRun(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermRunExecute) {
		return
	}
	var req struct {
		Message           string `json:"message,omitempty"`
		InputText         string `json:"input_text,omitempty"`
		Target            string `json:"target,omitempty"`
		RevisionID        string `json:"revision_id,omitempty"`
		TriggerSimulation string `json:"trigger_simulation,omitempty"` // user_request | schedule_due | condition_met
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	trigSim := strings.TrimSpace(req.TriggerSimulation)
	if trigSim == "" {
		trigSim = "user_request"
	}
	msg := strings.TrimSpace(req.Message)
	if msg == "" {
		msg = strings.TrimSpace(req.InputText)
	}

	var trigKind string
	var prov manifest.Provenance
	switch trigSim {
	case "user_request":
		trigKind = "user_request"
		prov = manifest.ProvenanceOwner
	case "schedule_due":
		trigKind = "schedule"
		prov = manifest.ProvenanceOwner
		if msg == "" {
			msg = "예약 시각 도달 시뮬레이션 시험 실행"
		}
	case "condition_met":
		trigKind = "condition_watch"
		prov = manifest.ProvenanceExternal
		if msg == "" {
			msg = "감시 조건 충족 시뮬레이션 시험 실행"
		}
	default:
		writeError(w, http.StatusBadRequest, "invalid_trigger_simulation", "trigger_simulation은 user_request, schedule_due, condition_met 중 하나여야 해요.")
		return
	}
	if msg == "" {
		writeError(w, http.StatusBadRequest, "empty_message", "시험 실행할 입력 메시지를 적어 주세요.")
		return
	}

	ag, rev, errStatus, errCode, errMsg := s.resolveTestRunAgentAndRevision(ra.wsID, agentID, req.Target, req.RevisionID)
	if errStatus != 0 {
		writeError(w, errStatus, errCode, errMsg)
		return
	}
	if verifyRevisionIntegrity(rev) != "valid" {
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:   "brain_integrity_failed",
			WorkspaceID: ra.wsID,
			ActorKind:   "platform",
			TargetRefs:  []string{"agent:" + agentID, "revision:" + rev.ID},
			Result:      "denied",
		})
		writeError(w, http.StatusConflict, "revision_integrity_failed", "무결성 검증에 실패한 버전은 시험 실행할 수 없어요.")
		return
	}

	q, qErr := s.usageMeter.CheckQuotaErr(ra.wsID)
	if qErr != nil {
		writeError(w, http.StatusServiceUnavailable, "quota_unavailable", "사용량 한도를 확인할 수 없어 시험 실행을 진행할 수 없어요.")
		return
	}
	if !q.Allowed {
		writeError(w, http.StatusTooManyRequests, "quota_exceeded", "작업 공간 사용량 한도에 도달해 시험 실행을 할 수 없어요.")
		return
	}

	spec, specErr := s.buildRuntimeSpec(r.Context(), ra.wsID, ag, rev.ID, msg)
	if specErr != nil {
		if errors.Is(specErr, brain.ErrVersionErased) {
			writeError(w, http.StatusConflict, "brain_version_erased", "해당 버전의 뇌 내용이 삭제되어 시험 실행할 수 없어요.")
			return
		}
		writeError(w, http.StatusConflict, "brain_integrity_failed", "뇌 무결성 검증에 실패해 시험 실행할 수 없어요.")
		return
	}

	startTime := s.clock().UTC()
	var trigResp *rpc.TriggerRunResp
	var err error
	if s.engineClient != nil {
		trigResp, err = s.callEngineTrigger(r.Context(), rpc.TriggerRunReq{
			WorkspaceID:    ra.wsID,
			AgentID:        agentID,
			RevisionID:     rev.ID,
			TriggerKind:    trigKind,
			InputText:      msg,
			Provenance:     prov,
			IsTestRun:      true,
			ActorAccountID: ra.principal.AccountID,
			AgentSnapshot:  spec,
		})
		if err != nil {
			s.writeEngineError(w, err, "engine_test_run_failed")
			return
		}
		if trigResp == nil {
			writeError(w, http.StatusBadGateway, "engine_test_run_failed", "엔진 응답이 비어 있어요.")
			return
		}
	} else {
		trigResp = s.runLocalFallback(r.Context(), ra.wsID, spec, msg, true)
	}
	endTime := s.clock().UTC()

	// Count test run inside workspace usage quota (TC-822-8), strictly suppressing all notifications (OD-43).
	runID := trigResp.RunID
	if runID == "" {
		runID = newCoreID("run")
	}
	_, _, _ = s.usageMeter.RecordEvent(UsageEvent{
		EventID:     "testrun:" + runID,
		WorkspaceID: ra.wsID,
		AgentID:     agentID,
		Metric:      "run_count",
		Delta:       1,
		IsTestRun:   true,
		OccurredAt:  endTime,
	})
	if tokens := int64(trigResp.PromptTokens + trigResp.OutputTokens); tokens > 0 {
		_, _, _ = s.usageMeter.RecordEvent(UsageEvent{
			EventID:     "testrun-tokens:" + runID,
			WorkspaceID: ra.wsID,
			AgentID:     agentID,
			Metric:      "model_token_count",
			Delta:       tokens,
			IsTestRun:   true,
			OccurredAt:  endTime,
		})
	}

	runObj := mapTriggerRespToRun(ra.wsID, ag, msg, true, startTime, endTime, trigResp)
	runObj.ID = runID
	runObj.IsTestRun = true
	runObj.RevisionID = rev.ID
	runObj.RevisionNumber = rev.RevisionNumber
	runObj.BrainVersion = spec.BrainVersionNumber
	runObj.PromptTokens = trigResp.PromptTokens
	runObj.OutputTokens = trigResp.OutputTokens
	runObj.GuardBlocks = trigResp.GuardBlocks
	runObj.SimulatedActions = trigResp.SimulatedActions
	runObj.WouldRequireApprovals = trigResp.WouldRequireApprovals

	// Strictly NO memory write, NO approval record, NO notification, NO chat append, NO ag.LastRunStatus update!
	writeJSON(w, http.StatusOK, map[string]any{
		"reply":                   runObj.OutputText,
		"output_text":             runObj.OutputText,
		"revision_id":             rev.ID,
		"revision_number":         rev.RevisionNumber,
		"trigger_simulation":      trigSim,
		"is_test_run":             true,
		"simulated_actions":       runObj.SimulatedActions,
		"would_require_approvals": runObj.WouldRequireApprovals,
		"run":                     runObj,
	})
}

// --- F-151 Multi-Input Blind A/B Compare ---

// handleCompareV2 runs a 1..20 input blind A/B comparison batch with pre-checked 2*N quota,
// independent randomCoinFlip per item, partial failure resilience ("uncomparable"/"both_failed"),
// ModelOnlyDiff detection, and snapshot persistence while hiding all revision/metrics during judging.
func (s *Server) handleCompareV2(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermRunExecute) {
		return
	}

	var req struct {
		InputText    string   `json:"input_text,omitempty"`
		Inputs       []string `json:"inputs,omitempty"`
		RecentRunIDs []string `json:"recent_run_ids,omitempty"`
		RevisionAID  string   `json:"revision_a_id,omitempty"`
		RevisionBID  string   `json:"revision_b_id,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	s.mu.RLock()
	agRaw := s.agents[agentID]
	if agRaw == nil || agRaw.WorkspaceID != ra.wsID {
		s.mu.RUnlock()
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	ag := cloneAgent(agRaw)

	inputs := make([]string, 0, len(req.Inputs)+len(req.RecentRunIDs)+1)
	for _, raw := range req.Inputs {
		if trimmed := strings.TrimSpace(raw); trimmed != "" {
			inputs = append(inputs, trimmed)
		}
	}
	if len(inputs) == 0 && strings.TrimSpace(req.InputText) != "" {
		inputs = append(inputs, strings.TrimSpace(req.InputText))
	}
	for _, rid := range req.RecentRunIDs {
		if run := s.runs[strings.TrimSpace(rid)]; run != nil && run.WorkspaceID == ra.wsID && run.AgentID == agentID {
			if trimmed := strings.TrimSpace(run.InputText); trimmed != "" {
				inputs = append(inputs, trimmed)
			}
		}
	}
	s.mu.RUnlock()

	switch ag.State {
	case "active", "paused":
		// allowed
	case "draft":
		writeError(w, http.StatusConflict, "agent_draft", "초안 상태 에이전트는 비교 실행할 수 없어요.")
		return
	case "deleting":
		writeError(w, http.StatusConflict, "agent_deleting", "삭제 대기 중인 에이전트는 비교 실행할 수 없어요.")
		return
	case "stopped":
		writeError(w, http.StatusConflict, "agent_paused", "비상 정지된 에이전트는 비교 실행할 수 없어요.")
		return
	}

	if len(inputs) == 0 {
		writeError(w, http.StatusBadRequest, "empty_input", "비교할 시험 입력을 1개 이상 입력해 주세요.")
		return
	}
	if len(inputs) > 20 {
		writeError(w, http.StatusBadRequest, "too_many_inputs", "한 번에 비교할 수 있는 입력은 최대 20개예요.")
		return
	}

	revAID := resolveRevisionAlias(ag, req.RevisionAID, ag.LiveRevisionID)
	revBID := resolveRevisionAlias(ag, req.RevisionBID, ag.CandidateRevisionID)
	if revBID == "" {
		revBID = ag.LiveRevisionID
	}
	revA, okA := findRevision(ag.Revisions, revAID)
	revB, okB := findRevision(ag.Revisions, revBID)
	if !okA || !okB {
		writeError(w, http.StatusNotFound, "revision_not_found", "비교할 조립 버전을 찾을 수 없어요.")
		return
	}
	if verifyRevisionIntegrity(revA) != "valid" || verifyRevisionIntegrity(revB) != "valid" {
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:   "brain_integrity_failed",
			WorkspaceID: ra.wsID,
			ActorKind:   "platform",
			TargetRefs:  []string{"agent:" + agentID, "rev_a:" + revA.ID, "rev_b:" + revB.ID},
			Result:      "denied",
		})
		writeError(w, http.StatusConflict, "revision_integrity_failed", "무결성 검증에 실패한 버전은 비교할 수 없어요.")
		return
	}

	// Pre-check 2 * len(inputs) quota BEFORE running any item (F-151).
	q, qErr := s.usageMeter.CheckQuotaErr(ra.wsID)
	if qErr != nil {
		writeError(w, http.StatusServiceUnavailable, "quota_unavailable", "사용량 한도를 확인할 수 없어 비교를 시작할 수 없어요.")
		return
	}
	neededRuns := int64(2 * len(inputs))
	sum := s.usageMeter.WorkspaceSummary(ra.wsID, s.countWorkspaceAgents(ra.wsID))
	availRuns := int64(-1)
	if sum.EffectiveLimits.MonthlyRunCap > 0 {
		availRuns = sum.RemainingMonthlyRuns
	}
	if sum.EffectiveLimits.DailyRunCap > 0 {
		if availRuns < 0 || sum.RemainingDailyRuns < availRuns {
			availRuns = sum.RemainingDailyRuns
		}
	}
	if !q.Allowed || (availRuns >= 0 && availRuns < neededRuns) {
		maxAffordable := int64(0)
		if q.Allowed && availRuns > 0 {
			maxAffordable = availRuns / 2
		}
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"code":                  "quota_exceeded",
			"error":                 "quota_exceeded",
			"reason":                fmt.Sprintf("비교에 필요한 시험 실행(%d회)이 남은 한도를 초과해요.", neededRuns),
			"message":               fmt.Sprintf("비교에 필요한 시험 실행(%d회)이 남은 한도를 초과해요.", neededRuns),
			"required_runs":         neededRuns,
			"max_affordable_inputs": maxAffordable,
		})
		return
	}

	modelOnlyDiff := isModelOnlyDiff(revA, revB)
	revALabel := fmt.Sprintf("r%d (v%d)", revA.RevisionNumber, revA.BrainVersion)
	revBLabel := fmt.Sprintf("r%d (v%d)", revB.RevisionNumber, revB.BrainVersion)

	runSide := func(spec *rpc.AgentRuntimeSpec, inputText string) (*rpc.TriggerRunResp, error) {
		if s.engineClient != nil {
			resp, err := s.callEngineTrigger(r.Context(), rpc.TriggerRunReq{
				WorkspaceID:    ra.wsID,
				AgentID:        agentID,
				RevisionID:     spec.RevisionID,
				TriggerKind:    "user_request",
				InputText:      inputText,
				Provenance:     manifest.ProvenanceOwner,
				IsTestRun:      true,
				ActorAccountID: ra.principal.AccountID,
				AgentSnapshot:  spec,
			})
			if err != nil {
				return nil, err
			}
			if resp == nil {
				return nil, errors.New("empty engine response")
			}
			return resp, nil
		}
		return s.runLocalFallback(r.Context(), ra.wsID, spec, inputText, true), nil
	}

	items := make([]storedCompareItem, 0, len(inputs))
	now := s.clock().UTC()
	var firstEngineErr error
	allSidesEngineErrored := true

	for idx, inp := range inputs {
		specA, errSpecA := s.buildRuntimeSpec(r.Context(), ra.wsID, ag, revA.ID, inp)
		if errSpecA != nil {
			writeError(w, http.StatusConflict, "brain_integrity_failed", "비교 대상 A의 뇌 무결성 검증에 실패했어요.")
			return
		}
		specB, errSpecB := s.buildRuntimeSpec(r.Context(), ra.wsID, ag, revB.ID, inp)
		if errSpecB != nil {
			writeError(w, http.StatusConflict, "brain_integrity_failed", "비교 대상 B의 뇌 무결성 검증에 실패했어요.")
			return
		}

		resA, errA := runSide(specA, inp)
		resB, errB := runSide(specB, inp)
		if errA != nil && firstEngineErr == nil {
			firstEngineErr = errA
		}
		if errB != nil && firstEngineErr == nil {
			firstEngineErr = errB
		}
		if errA == nil || errB == nil {
			allSidesEngineErrored = false
		}

		// Record usage for both executed dry-runs (TC-822-8).
		for sideIdx, res := range []*rpc.TriggerRunResp{resA, resB} {
			evID := fmt.Sprintf("cmp:%s:%d:%d:%d", agentID, now.UnixNano(), idx, sideIdx)
			_, _, _ = s.usageMeter.RecordEvent(UsageEvent{
				EventID:     evID,
				WorkspaceID: ra.wsID,
				AgentID:     agentID,
				Metric:      "run_count",
				Delta:       1,
				IsTestRun:   true,
				OccurredAt:  now,
			})
			if res != nil {
				if toks := int64(res.PromptTokens + res.OutputTokens); toks > 0 {
					_, _, _ = s.usageMeter.RecordEvent(UsageEvent{
						EventID:     evID + ":tok",
						WorkspaceID: ra.wsID,
						AgentID:     agentID,
						Metric:      "model_token_count",
						Delta:       toks,
						IsTestRun:   true,
						OccurredAt:  now,
					})
				}
			}
		}

		aFailed := errA != nil || resA == nil || strings.EqualFold(resA.Status, "failed") || strings.EqualFold(resA.Status, "error")
		bFailed := errB != nil || resB == nil || strings.EqualFold(resB.Status, "failed") || strings.EqualFold(resB.Status, "error")

		itemStatus := "ready"
		if aFailed && bFailed {
			itemStatus = "both_failed"
		} else if aFailed || bFailed {
			itemStatus = "uncomparable"
		}

		buildSideMetrics := func(rev AgentRevision, spec *rpc.AgentRuntimeSpec, res *rpc.TriggerRunResp, failed bool) (string, []rpc.SimulatedAction, CompareSideMetrics) {
			lbl := fmt.Sprintf("r%d (v%d)", rev.RevisionNumber, spec.BrainVersionNumber)
			m := CompareSideMetrics{
				RevisionID:     rev.ID,
				RevisionNumber: rev.RevisionNumber,
				RevisionLabel:  lbl,
				Completed:      !failed,
			}
			if res == nil {
				m.GuardVerdict = "실패"
				return "실행에 실패했어요.", nil, m
			}
			m.LatencyMs = max(1, res.LatencyMs)
			m.Tokens = res.PromptTokens + res.OutputTokens
			m.CostKRW = float64(m.Tokens) * 0.003
			m.GuardBlocks = res.GuardBlocks
			m.GuardVerdict = guardSummaryLabel(res.GuardBlocks)
			m.ApprovalPrompts = len(res.WouldRequireApprovals)
			outText := res.ResponseText
			if failed && strings.TrimSpace(outText) == "" {
				outText = "실행에 실패했어요."
			}
			return outText, res.SimulatedActions, m
		}

		outA, simA, metA := buildSideMetrics(revA, specA, resA, aFailed)
		outB, simB, metB := buildSideMetrics(revB, specB, resB, bFailed)

		// Independent crypto-random coin flip per item (OD-75).
		leftIsA := !randomCoinFlip()
		leftOut, rightOut := outA, outB
		leftSim, rightSim := simA, simB
		leftMet, rightMet := metA, metB
		if !leftIsA {
			leftOut, rightOut = outB, outA
			leftSim, rightSim = simB, simA
			leftMet, rightMet = metB, metA
		}

		items = append(items, storedCompareItem{
			ItemID:         fmt.Sprintf("item-%d", idx+1),
			InputText:      inp,
			LeftIsA:        leftIsA,
			LeftOutput:     leftOut,
			RightOutput:    rightOut,
			LeftSimulated:  leftSim,
			RightSimulated: rightSim,
			Status:         itemStatus,
			LeftMetrics:    leftMet,
			RightMetrics:   rightMet,
		})
	}

	if allSidesEngineErrored && firstEngineErr != nil {
		// Fail closed when EVERY side across the batch failed due to engine/guard unavailability (TC-F151 / QA-09).
		s.writeEngineError(w, firstEngineErr, "engine_compare_failed")
		return
	}

	batchID := newCoreID("cmp")
	batch := &storedCompareBatch{
		WorkspaceID:   ra.wsID,
		AgentID:       agentID,
		BatchID:       batchID,
		Status:        "judging",
		RevAID:        revA.ID,
		RevBID:        revB.ID,
		RevALabel:     revALabel,
		RevBLabel:     revBLabel,
		ModelOnlyDiff: modelOnlyDiff,
		InputText:     items[0].InputText,
		OutputA:       items[0].LeftOutput,
		OutputB:       items[0].RightOutput,
		Revealed:      false,
		Items:         items,
		HiddenA:       items[0].LeftMetrics,
		HiddenB:       items[0].RightMetrics,
		CreatedAt:     now,
	}

	s.mu.Lock()
	if s.compareBatches == nil {
		s.compareBatches = make(map[string]*storedCompareBatch)
	}
	s.compareBatches[batchID] = batch
	_ = s.saveSnapshotLocked()
	pub := batch.PublicView()
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, pub)
}

// handleListCompareBatches lists F-151 compare batches for an agent (always through PublicView).
func (s *Server) handleListCompareBatches(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermRead) {
		return
	}
	if _, ok := s.getWorkspaceAgent(ra.wsID, agentID); !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}

	s.mu.RLock()
	var list []*storedCompareBatch
	for _, b := range s.compareBatches {
		if b != nil && b.WorkspaceID == ra.wsID && b.AgentID == agentID {
			list = append(list, b)
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if !list[i].CreatedAt.Equal(list[j].CreatedAt) {
			return list[i].CreatedAt.After(list[j].CreatedAt)
		}
		return list[i].BatchID > list[j].BatchID
	})
	out := make([]CompareBatch, 0, len(list))
	for _, b := range list {
		out = append(out, b.PublicView())
	}
	s.mu.RUnlock()

	writeJSON(w, http.StatusOK, map[string]any{"batches": out})
}

// handleGetCompareBatch returns a single F-151 compare batch strictly via PublicView (blind while judging).
func (s *Server) handleGetCompareBatch(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID, batchID string) {
	if !s.checkPermission(w, r, ra, PermRead) {
		return
	}
	if _, ok := s.getWorkspaceAgent(ra.wsID, agentID); !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}

	s.mu.RLock()
	b := s.compareBatches[batchID]
	if b == nil || b.WorkspaceID != ra.wsID || b.AgentID != agentID {
		s.mu.RUnlock()
		writeError(w, http.StatusNotFound, "not_found", "비교 배치를 찾을 수 없어요.")
		return
	}
	pub := b.PublicView()
	s.mu.RUnlock()

	writeJSON(w, http.StatusOK, pub)
}

type compareChoiceEntry struct {
	ItemID string `json:"item_id,omitempty"`
	Index  *int   `json:"index,omitempty"`
	Choice string `json:"choice"`
}

func isValidCompareChoice(c string) bool {
	switch c {
	case "left", "right", "tie", "both_bad":
		return true
	default:
		return false
	}
}

// handleSubmitCompareChoices records blind judgments (left|right|tie|both_bad) per item;
// once all ready items are judged, computes CompareUnblindedSummary with the variability
// disclaimer, reveals results, persists via saveSnapshotLocked, emits combination_comparison_done
// (NO importance override), and NEVER automatically moves live!
func (s *Server) handleSubmitCompareChoices(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID, batchID string) {
	if !s.checkPermission(w, r, ra, PermRunExecute) {
		return
	}
	ag, ok := s.getWorkspaceAgent(ra.wsID, agentID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}

	var rawBody struct {
		Choices json.RawMessage `json:"choices"`
		ItemID  string          `json:"item_id,omitempty"`
		Index   *int            `json:"index,omitempty"`
		Choice  string          `json:"choice,omitempty"`
	}
	if err := decodeJSON(r, &rawBody); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	var entries []compareChoiceEntry
	if len(rawBody.Choices) > 0 && string(rawBody.Choices) != "null" {
		if err := json.Unmarshal(rawBody.Choices, &entries); err != nil {
			var asMap map[string]string
			if err2 := json.Unmarshal(rawBody.Choices, &asMap); err2 != nil {
				writeError(w, http.StatusBadRequest, "invalid_choices", "choices 형식이 올바르지 않어요.")
				return
			}
			for k, v := range asMap {
				entry := compareChoiceEntry{ItemID: k, Choice: v}
				if idx, convErr := strconv.Atoi(k); convErr == nil {
					entry.Index = &idx
				}
				entries = append(entries, entry)
			}
		}
	} else if strings.TrimSpace(rawBody.Choice) != "" {
		entries = append(entries, compareChoiceEntry{
			ItemID: rawBody.ItemID,
			Index:  rawBody.Index,
			Choice: rawBody.Choice,
		})
	}

	for i := range entries {
		entries[i].Choice = strings.ToLower(strings.TrimSpace(entries[i].Choice))
		if !isValidCompareChoice(entries[i].Choice) {
			writeError(w, http.StatusBadRequest, "invalid_choice", "선택은 left, right, tie, both_bad 중 하나여야 해요.")
			return
		}
	}

	justCompleted := false

	s.mu.Lock()
	batch := s.compareBatches[batchID]
	if batch == nil || batch.WorkspaceID != ra.wsID || batch.AgentID != agentID {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "비교 배치를 찾을 수 없어요.")
		return
	}

	for _, e := range entries {
		matched := false
		if strings.TrimSpace(e.ItemID) != "" {
			for i := range batch.Items {
				if batch.Items[i].ItemID == strings.TrimSpace(e.ItemID) {
					if batch.Items[i].Status == "ready" {
						batch.Items[i].Choice = e.Choice
					}
					matched = true
					break
				}
			}
		}
		if !matched && e.Index != nil && *e.Index >= 0 && *e.Index < len(batch.Items) {
			if batch.Items[*e.Index].Status == "ready" {
				batch.Items[*e.Index].Choice = e.Choice
			}
		}
	}

	// Check whether every ready item now has a valid judgment.
	allReadyJudged := true
	for _, it := range batch.Items {
		if it.Status == "ready" && !isValidCompareChoice(it.Choice) {
			allReadyJudged = false
			break
		}
	}

	if allReadyJudged && !batch.Revealed {
		batch.Status = "completed"
		batch.Revealed = true

		summary := CompareUnblindedSummary{
			RevisionAID:           batch.RevAID,
			RevisionBID:           batch.RevBID,
			RevisionALabel:        batch.RevALabel,
			RevisionBLabel:        batch.RevBLabel,
			VariabilityDisclaimer: CompareVariabilityDisclaimerKo,
		}
		var compA, compB int
		var latA, latB int64
		n := len(batch.Items)
		for _, it := range batch.Items {
			metA := it.LeftMetrics
			metB := it.RightMetrics
			if !it.LeftIsA {
				metA = it.RightMetrics
				metB = it.LeftMetrics
			}
			if metA.Completed {
				compA++
			}
			if metB.Completed {
				compB++
			}
			latA += metA.LatencyMs
			latB += metB.LatencyMs
			summary.TotalTokensA += metA.Tokens
			summary.TotalTokensB += metB.Tokens
			summary.GuardBlocksA += metA.GuardBlocks
			summary.GuardBlocksB += metB.GuardBlocks
			summary.ApprovalPromptsA += metA.ApprovalPrompts
			summary.ApprovalPromptsB += metB.ApprovalPrompts

			if it.Status != "ready" {
				summary.Uncomparable++
				continue
			}
			switch it.Choice {
			case "left":
				if it.LeftIsA {
					summary.WinsA++
				} else {
					summary.WinsB++
				}
			case "right":
				if it.LeftIsA {
					summary.WinsB++
				} else {
					summary.WinsA++
				}
			case "tie":
				summary.Ties++
			case "both_bad":
				summary.BothBad++
			}
		}
		if n > 0 {
			summary.CompletionRateA = float64(compA) / float64(n)
			summary.CompletionRateB = float64(compB) / float64(n)
			summary.AvgLatencyMsA = latA / int64(n)
			summary.AvgLatencyMsB = latB / int64(n)
		}
		batch.Unblinded = &summary
		switch {
		case summary.WinsA > summary.WinsB:
			batch.Winner = "A"
		case summary.WinsB > summary.WinsA:
			batch.Winner = "B"
		default:
			batch.Winner = "tie"
		}
		justCompleted = true
	}

	_ = s.saveSnapshotLocked()
	pub := batch.PublicView()
	s.mu.Unlock()

	if justCompleted {
		// Emit combination_comparison_done strictly with NO importance override; NEVER move live!
		s.notifyRouter.Route(NotifyInput{
			Ctx:         r.Context(),
			WorkspaceID: ra.wsID,
			AccountID:   ra.principal.AccountID,
			AgentID:     agentID,
			AgentName:   ag.Name,
			EventKind:   "combination_comparison_done",
			TargetRef:   batchID,
			Settings:    s.getUserSettings(ra.principal.AccountID),
		})
	}

	writeJSON(w, http.StatusOK, pub)
}
