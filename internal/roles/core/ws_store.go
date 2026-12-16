// SPDX-License-Identifier: AGPL-3.0-only
// Package core per-workspace encrypted persistence and key rotation (F-810, SR-52, OD-156):
// Each workspace's data is sealed inside its own envelope (<DataDir>/workspaces/<wsID>.enc)
// under a fresh random 256-bit DEK wrapped by the isolated keys role with KeyScopeWorkspace
// bound via deterministic AAD to workspaceID. Crypto-shredding a workspace key immediately
// renders that workspace's envelope cryptographically unreadable without affecting any other workspace.
package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/lib/envelope"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/brain"
)

// workspaceEnvelopeFile is the on-disk format for <DataDir>/workspaces/<wsID>.enc.
type workspaceEnvelopeFile struct {
	FormatVersion int    `json:"format_version"`
	WorkspaceID   string `json:"workspace_id"`
	KeyVersion    int    `json:"key_version"`
	WrappedDEK    []byte `json:"wrapped_dek"`
	Ciphertext    []byte `json:"ciphertext"`
}

// workspacePersistedState contains ALL content assets strictly scoped to a single workspace (F-810).
type workspacePersistedState struct {
	Workspace              *Workspace                     `json:"workspace"`
	Memberships            []Membership                   `json:"memberships,omitempty"`
	Agents                 map[string]*Agent              `json:"agents,omitempty"`
	Runs                   map[string]*Run                `json:"runs,omitempty"`
	Approvals              map[string]*Approval           `json:"approvals,omitempty"`
	Connections              map[string]*Connection         `json:"connections,omitempty"`
	ConnectionSecrets        map[string]string              `json:"connection_secrets,omitempty"`
	ConnectionRefreshSecrets map[string]string              `json:"connection_refresh_secrets,omitempty"`
	ModelProviders         map[string]*ModelProvider      `json:"model_providers,omitempty"`
	ModelProviderSecrets   map[string]string              `json:"model_provider_secrets,omitempty"`
	Triggers               map[string]*AgentTrigger       `json:"triggers,omitempty"`
	TriggerSecretIDs       map[string]string              `json:"trigger_secret_ids,omitempty"`
	TriggerSecrets         map[string]string              `json:"trigger_secrets,omitempty"`
	ChatHistory            map[string][]ChatMessageRecord   `json:"chat_history,omitempty"`
	CompareBatches         map[string]*storedCompareBatch   `json:"compare_batches,omitempty"`
	WorkingCopies          map[string]*AssemblyWorkingCopy  `json:"working_copies,omitempty"`
	WorkspaceTemplates     map[string]*WorkspaceTemplate    `json:"workspace_templates,omitempty"`
	ForgetCards            map[string]*ForgetCard           `json:"forget_cards,omitempty"`
	RelaxApprovals         map[string]*RelaxApprovalRequest `json:"relax_approvals,omitempty"`
	Brain                  brain.Snapshot                   `json:"brain,omitempty"`
	IntakeRecords          []IntakeRecord                 `json:"intake_records,omitempty"`
	ProcessedWebhookEvents map[string]time.Time           `json:"processed_webhook_events,omitempty"`
	RequestIDToRun         map[string]string              `json:"request_id_to_run,omitempty"`
	C3SideValues           map[string]C3SideValue         `json:"c3_side_values,omitempty"`
}

func (s *Server) workspaceEnvelopePath(wsID string) string {
	if s.statePath == "" || strings.TrimSpace(wsID) == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(s.statePath), "workspaces", wsID+".enc")
}

func (s *Server) buildWorkspaceStateLocked(wsID string) *workspacePersistedState {
	ws := s.workspaces[wsID]
	if ws == nil {
		return nil
	}
	out := &workspacePersistedState{
		Workspace:              ws,
		Agents:                 make(map[string]*Agent),
		Runs:                   make(map[string]*Run),
		Approvals:              make(map[string]*Approval),
		Connections:              make(map[string]*Connection),
		ConnectionSecrets:        make(map[string]string),
		ConnectionRefreshSecrets: make(map[string]string),
		ModelProviders:         make(map[string]*ModelProvider),
		ModelProviderSecrets:   make(map[string]string),
		Triggers:               make(map[string]*AgentTrigger),
		TriggerSecretIDs:       make(map[string]string),
		TriggerSecrets:         make(map[string]string),
		ChatHistory:            make(map[string][]ChatMessageRecord),
		CompareBatches:         make(map[string]*storedCompareBatch),
		WorkingCopies:          make(map[string]*AssemblyWorkingCopy),
		WorkspaceTemplates:     make(map[string]*WorkspaceTemplate),
		ForgetCards:            make(map[string]*ForgetCard),
		RelaxApprovals:         make(map[string]*RelaxApprovalRequest),
		ProcessedWebhookEvents: make(map[string]time.Time),
		RequestIDToRun:         make(map[string]string),
		C3SideValues:           make(map[string]C3SideValue),
	}
	for _, m := range s.memberships {
		if m.WorkspaceID == wsID {
			out.Memberships = append(out.Memberships, m)
		}
	}
	agentIDs := make(map[string]struct{})
	for id, ag := range s.agents {
		if ag != nil && ag.WorkspaceID == wsID {
			out.Agents[id] = ag
			agentIDs[id] = struct{}{}
		}
	}
	for id, r := range s.runs {
		if r != nil && r.WorkspaceID == wsID {
			out.Runs[id] = r
		}
	}
	for id, a := range s.approvals {
		if a != nil && a.WorkspaceID == wsID {
			out.Approvals[id] = a
		}
	}
	for id, c := range s.connections {
		if c != nil && c.WorkspaceID == wsID {
			out.Connections[id] = c
			if c.SecretID != "" {
				out.ConnectionSecrets[id] = c.SecretID
			}
			if c.RefreshSecretID != "" {
				out.ConnectionRefreshSecrets[id] = c.RefreshSecretID
			}
		}
	}
	for id, mp := range s.modelProviders {
		if mp != nil && mp.WorkspaceID == wsID {
			out.ModelProviders[id] = mp
			if mp.SecretID != "" {
				out.ModelProviderSecrets[id] = mp.SecretID
			}
		}
	}
	for id, tr := range s.triggers {
		if tr != nil && tr.WorkspaceID == wsID {
			out.Triggers[id] = tr
			if tr.SecretID != "" {
				out.TriggerSecretIDs[id] = tr.SecretID
			}
			if sec, ok := s.triggerSecrets[id]; ok {
				out.TriggerSecrets[id] = sec
			}
		}
	}
	chatPrefix := wsID + ":"
	for k, hist := range s.chatHistory {
		if strings.HasPrefix(k, chatPrefix) {
			out.ChatHistory[k] = hist
		}
	}
	for id, cb := range s.compareBatches {
		if cb != nil && cb.WorkspaceID == wsID {
			out.CompareBatches[id] = cb
		}
	}
	for id, wc := range s.workingCopies {
		if wc != nil && wc.WorkspaceID == wsID {
			out.WorkingCopies[id] = wc
		}
	}
	for id, tpl := range s.workspaceTemplates {
		if tpl != nil && tpl.WorkspaceID == wsID {
			out.WorkspaceTemplates[id] = tpl
		}
	}
	for id, fc := range s.forgetCards {
		if fc != nil && fc.WorkspaceID == wsID {
			out.ForgetCards[id] = fc
		}
	}
	for id, ra := range s.relaxApprovals {
		if ra != nil && ra.WorkspaceID == wsID {
			out.RelaxApprovals[id] = ra
		}
	}
	fullBrain := s.brainStore.ExportSnapshot()
	wsBrain := brain.Snapshot{
		ByAgent:     make(map[string][]*brain.Version),
		LiveVer:     make(map[string]int),
		CandVer:     make(map[string]int),
		LabelMoves:  make(map[string][]brain.LabelMove),
		TestResults: make(map[string][]*brain.TestResult),
	}
	for agID, vers := range fullBrain.ByAgent {
		if _, belongs := agentIDs[agID]; belongs {
			wsBrain.ByAgent[agID] = vers
			if lv, ok := fullBrain.LiveVer[agID]; ok {
				wsBrain.LiveVer[agID] = lv
			}
			if cv, ok := fullBrain.CandVer[agID]; ok {
				wsBrain.CandVer[agID] = cv
			}
		}
	}
	for agID, moves := range fullBrain.LabelMoves {
		if _, belongs := agentIDs[agID]; belongs {
			wsBrain.LabelMoves[agID] = moves
		}
	}
	for agID, results := range fullBrain.TestResults {
		if _, belongs := agentIDs[agID]; belongs {
			wsBrain.TestResults[agID] = results
		}
	}
	for _, wc := range fullBrain.WorkingCopies {
		if wc != nil && (wc.WorkspaceID == wsID || agentIDs[wc.AgentID] == struct{}{}) {
			if wc.WorkspaceID == wsID {
				wsBrain.WorkingCopies = append(wsBrain.WorkingCopies, wc)
			} else if _, belongs := agentIDs[wc.AgentID]; belongs {
				wsBrain.WorkingCopies = append(wsBrain.WorkingCopies, wc)
			}
		}
	}
	for _, ts := range fullBrain.TestSnapshots {
		if ts != nil {
			if ts.WorkspaceID == wsID {
				wsBrain.TestSnapshots = append(wsBrain.TestSnapshots, ts)
			} else if _, belongs := agentIDs[ts.AgentID]; belongs {
				wsBrain.TestSnapshots = append(wsBrain.TestSnapshots, ts)
			}
		}
	}
	out.Brain = wsBrain
	for _, rec := range s.intakeRecords {
		if rec.WorkspaceID == wsID {
			out.IntakeRecords = append(out.IntakeRecords, rec)
		}
	}
	if evs := s.processedWebhooks[wsID]; evs != nil {
		for k, exp := range evs {
			out.ProcessedWebhookEvents[k] = exp
		}
	}
	if reqs := s.requestIDToRun[wsID]; reqs != nil {
		for k, runID := range reqs {
			out.RequestIDToRun[k] = runID
		}
	}
	for id, sv := range s.c3SideValues {
		if sv.WorkspaceID == wsID {
			out.C3SideValues[id] = sv
		}
	}
	return out
}

func (s *Server) mergeWorkspaceStateLocked(wsID string, wsSnap *workspacePersistedState) {
	if wsSnap == nil {
		return
	}
	if wsSnap.Workspace != nil {
		s.workspaces[wsID] = wsSnap.Workspace
	}
	// Replace memberships for wsID without duplicating.
	kept := s.memberships[:0]
	for _, m := range s.memberships {
		if m.WorkspaceID != wsID {
			kept = append(kept, m)
		}
	}
	s.memberships = append(kept, wsSnap.Memberships...)

	for id, ag := range wsSnap.Agents {
		if ag != nil {
			s.agents[id] = ag
		}
	}
	for id, r := range wsSnap.Runs {
		if r != nil {
			s.runs[id] = r
		}
	}
	for id, a := range wsSnap.Approvals {
		if a != nil {
			s.approvals[id] = a
		}
	}
	for id, c := range wsSnap.Connections {
		if c != nil {
			if secID := wsSnap.ConnectionSecrets[id]; secID != "" {
				c.SecretID = secID
			}
			if refSecID := wsSnap.ConnectionRefreshSecrets[id]; refSecID != "" {
				c.RefreshSecretID = refSecID
			}
			s.connections[id] = c
		}
	}
	for id, mp := range wsSnap.ModelProviders {
		if mp != nil {
			if secID := wsSnap.ModelProviderSecrets[id]; secID != "" {
				mp.SecretID = secID
				mp.HasAPIKey = true
			}
			s.modelProviders[id] = mp
		}
	}
	for id, tr := range wsSnap.Triggers {
		if tr != nil {
			if secID := wsSnap.TriggerSecretIDs[id]; secID != "" {
				tr.SecretID = secID
			}
			s.triggers[id] = tr
		}
	}
	for id, sec := range wsSnap.TriggerSecrets {
		s.triggerSecrets[id] = sec
	}
	for k, hist := range wsSnap.ChatHistory {
		s.chatHistory[k] = hist
	}
	for id, cb := range wsSnap.CompareBatches {
		if cb != nil {
			s.compareBatches[id] = cb
		}
	}
	for id, wc := range wsSnap.WorkingCopies {
		if wc != nil {
			s.workingCopies[id] = wc
		}
	}
	for id, tpl := range wsSnap.WorkspaceTemplates {
		if tpl != nil {
			s.workspaceTemplates[id] = tpl
		}
	}
	for id, fc := range wsSnap.ForgetCards {
		if fc != nil {
			s.forgetCards[id] = fc
		}
	}
	for id, ra := range wsSnap.RelaxApprovals {
		if ra != nil {
			s.relaxApprovals[id] = ra
		}
	}
	if len(wsSnap.Brain.ByAgent) > 0 || len(wsSnap.Brain.WorkingCopies) > 0 || len(wsSnap.Brain.LabelMoves) > 0 || len(wsSnap.Brain.TestSnapshots) > 0 || len(wsSnap.Brain.TestResults) > 0 {
		merged := s.brainStore.ExportSnapshot()
		if merged.ByAgent == nil {
			merged.ByAgent = make(map[string][]*brain.Version)
		}
		if merged.LiveVer == nil {
			merged.LiveVer = make(map[string]int)
		}
		if merged.CandVer == nil {
			merged.CandVer = make(map[string]int)
		}
		if merged.LabelMoves == nil {
			merged.LabelMoves = make(map[string][]brain.LabelMove)
		}
		if merged.TestResults == nil {
			merged.TestResults = make(map[string][]*brain.TestResult)
		}
		for agID, vers := range wsSnap.Brain.ByAgent {
			merged.ByAgent[agID] = vers
		}
		for agID, lv := range wsSnap.Brain.LiveVer {
			merged.LiveVer[agID] = lv
		}
		for agID, cv := range wsSnap.Brain.CandVer {
			merged.CandVer[agID] = cv
		}
		for agID, moves := range wsSnap.Brain.LabelMoves {
			merged.LabelMoves[agID] = moves
		}
		for agID, results := range wsSnap.Brain.TestResults {
			merged.TestResults[agID] = results
		}
		wcSeen := make(map[string]bool, len(merged.WorkingCopies))
		for _, wc := range merged.WorkingCopies {
			if wc != nil {
				wcSeen[wc.ID] = true
			}
		}
		for _, wc := range wsSnap.Brain.WorkingCopies {
			if wc != nil && !wcSeen[wc.ID] {
				wcSeen[wc.ID] = true
				merged.WorkingCopies = append(merged.WorkingCopies, wc)
			}
		}
		tsSeen := make(map[string]bool, len(merged.TestSnapshots))
		for _, ts := range merged.TestSnapshots {
			if ts != nil {
				tsSeen[ts.ID] = true
			}
		}
		for _, ts := range wsSnap.Brain.TestSnapshots {
			if ts != nil && !tsSeen[ts.ID] {
				tsSeen[ts.ID] = true
				merged.TestSnapshots = append(merged.TestSnapshots, ts)
			}
		}
		s.brainStore.ImportSnapshot(merged)
	}
	for _, rec := range wsSnap.IntakeRecords {
		s.intakeRecords = append(s.intakeRecords, rec)
	}
	if len(wsSnap.ProcessedWebhookEvents) > 0 {
		if s.processedWebhooks[wsID] == nil {
			s.processedWebhooks[wsID] = make(map[string]time.Time)
		}
		for k, exp := range wsSnap.ProcessedWebhookEvents {
			s.processedWebhooks[wsID][k] = exp
		}
	}
	if len(wsSnap.RequestIDToRun) > 0 {
		if s.requestIDToRun[wsID] == nil {
			s.requestIDToRun[wsID] = make(map[string]string)
		}
		for k, runID := range wsSnap.RequestIDToRun {
			s.requestIDToRun[wsID][k] = runID
		}
	}
	for id, sv := range wsSnap.C3SideValues {
		s.c3SideValues[id] = sv
	}
}

// saveWorkspaceLocked persists a single workspace under its OWN per-workspace key wrapped
// by keys (F-810, SR-52) and syncs to PostgreSQL 17+ FORCE RLS when DB is attached (F-809).
// Fails closed if keys is attached and fails to wrap the workspace DEK (AC-810-4).
func (s *Server) saveWorkspaceLocked(wsID string) error {
	wsSnap := s.buildWorkspaceStateLocked(wsID)
	if wsSnap == nil {
		return nil
	}
	ctx := context.Background()

	// Persist to PostgreSQL 17+ FORCE RLS if configured.
	if s.db != nil {
		if err := s.syncWorkspaceToPG(ctx, wsID, wsSnap); err != nil {
			return err
		}
	}

	// Persist to per-workspace keys-wrapped encrypted envelope file when keysClient & statePath are set.
	wsPath := s.workspaceEnvelopePath(wsID)
	if wsPath == "" || s.keysClient == nil {
		return nil
	}
	dek, err := envelope.GenerateDEK()
	if err != nil {
		return err
	}
	defer clear(dek)

	ct, err := envelope.EncryptBody("app.workspace", "workspace", wsID, wsID, dek, wsSnap)
	if err != nil {
		return err
	}
	wrapResp, err := s.keysClient.WrapDEK(ctx, rpc.WrapDEKReq{
		Scope:        rpc.KeyScopeWorkspace,
		ScopeID:      wsID,
		Table:        "app.workspace",
		RecordID:     wsID,
		PlaintextDEK: dek,
	})
	if err != nil {
		// Fail-closed (AC-810-4): NEVER write plaintext or fall back to shared installation key!
		return fmt.Errorf("core: wrap workspace %s DEK failed (fail-closed): %w", wsID, err)
	}

	envFile := workspaceEnvelopeFile{
		FormatVersion: 1,
		WorkspaceID:   wsID,
		KeyVersion:    wrapResp.KeyVersion,
		WrappedDEK:    wrapResp.WrappedDEK,
		Ciphertext:    ct,
	}
	raw, err := json.Marshal(envFile)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(wsPath), 0o700); err != nil {
		return err
	}
	tmp := wsPath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, wsPath)
}

func (s *Server) loadWorkspaceEnvelopeLocked(wsID string) error {
	wsPath := s.workspaceEnvelopePath(wsID)
	if wsPath == "" || s.keysClient == nil {
		return nil
	}
	raw, err := os.ReadFile(wsPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var envFile workspaceEnvelopeFile
	if err := json.Unmarshal(raw, &envFile); err != nil {
		return fmt.Errorf("core: parse workspace envelope %s: %w", wsID, err)
	}
	if envFile.WorkspaceID != wsID {
		return fmt.Errorf("core: workspace envelope ID mismatch: expected %s, got %s", wsID, envFile.WorkspaceID)
	}
	unwrapResp, err := s.keysClient.UnwrapDEK(context.Background(), rpc.UnwrapDEKReq{
		Scope:      rpc.KeyScopeWorkspace,
		ScopeID:    wsID,
		Table:      "app.workspace",
		RecordID:   wsID,
		WrappedDEK: envFile.WrappedDEK,
		KeyVersion: envFile.KeyVersion,
	})
	if err != nil {
		return fmt.Errorf("core: unwrap workspace %s DEK: %w", wsID, err)
	}
	defer clear(unwrapResp.PlaintextDEK)

	var wsSnap workspacePersistedState
	if err := envelope.DecryptBody("app.workspace", "workspace", wsID, wsID, unwrapResp.PlaintextDEK, envFile.Ciphertext, &wsSnap); err != nil {
		return fmt.Errorf("core: decrypt workspace %s envelope: %w", wsID, err)
	}
	s.mergeWorkspaceStateLocked(wsID, &wsSnap)
	return nil
}

// RewrapWorkspaceEnvelope re-wraps the workspace's stored DEK under the newly rotated key version
// without decrypting the workspace payload body (F-810 key rotation + rewrap).
func (s *Server) RewrapWorkspaceEnvelope(ctx context.Context, wsID string) (int, error) {
	if s.keysClient == nil {
		return 0, errors.New("core: keys client not configured")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	wsPath := s.workspaceEnvelopePath(wsID)
	if wsPath != "" {
		raw, err := os.ReadFile(wsPath)
		if err == nil {
			var envFile workspaceEnvelopeFile
			if err := json.Unmarshal(raw, &envFile); err != nil {
				return 0, err
			}
			rewrapResp, err := s.keysClient.RewrapDEK(ctx, rpc.RewrapDEKReq{
				Scope:      rpc.KeyScopeWorkspace,
				ScopeID:    wsID,
				Table:      "app.workspace",
				RecordID:   wsID,
				WrappedDEK: envFile.WrappedDEK,
				KeyVersion: envFile.KeyVersion,
			})
			if err != nil {
				return 0, err
			}
			envFile.WrappedDEK = rewrapResp.WrappedDEK
			envFile.KeyVersion = rewrapResp.KeyVersion
			updated, err := json.Marshal(envFile)
			if err != nil {
				return 0, err
			}
			tmp := wsPath + ".tmp"
			if err := os.WriteFile(tmp, updated, 0o600); err != nil {
				return 0, err
			}
			if err := os.Rename(tmp, wsPath); err != nil {
				_ = os.Remove(tmp)
				return 0, err
			}
			if s.db != nil {
				_ = s.saveWorkspaceLocked(wsID)
			}
			return rewrapResp.KeyVersion, nil
		}
	}
	// If no disk file yet, persist fresh under active key version.
	if err := s.saveWorkspaceLocked(wsID); err != nil {
		return 0, err
	}
	return 0, nil
}

func (s *Server) listWorkspaceIDsSortedLocked() []string {
	ids := make([]string, 0, len(s.workspaces))
	for id := range s.workspaces {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

func isKeyDestroyedError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "crypto-shredded") || strings.Contains(msg, "(410)") || strings.Contains(msg, "destroyed")
}
