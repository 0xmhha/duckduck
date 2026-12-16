// SPDX-License-Identifier: AGPL-3.0-only
// Package d21 implements DuckDuck's workspace-isolated D-21 Sandbox Records (E-77),
// Isolation Scan Records (E-78), and Export Artifacts (E-79) with encrypted persistence,
// F-439 URL redaction, and F-552 4-scope retention cleanup.
package d21

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/lib/envelope"
	"github.com/0xmhha/duckduck/internal/lib/obs"
)

// Canonical F-551 / F-552 constants.
const (
	VerdictSafe         = "safe"
	VerdictSuspicious   = "suspicious"
	VerdictDangerous    = "dangerous"
	VerdictInconclusive = "inconclusive"

	SourceRun             = "run"
	SourceKnowledgeUpload = "knowledge_upload"
	SourcePluginCheck     = "plugin_check"
	SourceEscapeTest      = "escape_test"
	SourceConnection      = "connection"

	RetentionRunArtifacts = 90 * 24 * time.Hour  // F-552: 90 days (matches D-08 Run detail)
	RetentionEscapeTest   = 365 * 24 * time.Hour // F-552: 1 year
)

// ExportArtifact tracks a D-21 / E-79 exported text/metadata artifact scoped to workspace & source.
type ExportArtifact struct {
	ArtifactID  string    `json:"artifact_id"`
	WorkspaceID string    `json:"workspace_id"`
	SandboxID   string    `json:"sandbox_id"`
	RunID       string    `json:"run_id,omitempty"`
	AgentID     string    `json:"agent_id,omitempty"` // F-103 agent cascade cleanup ownership
	SourceKind  string    `json:"source_kind"`
	TargetID    string    `json:"target_id,omitempty"`
	SizeBytes   int       `json:"size_bytes"`
	Published   bool      `json:"published,omitempty"` // F-552 AC-552-3: published plugin_check survives Run/Agent delete
	CreatedAt   time.Time `json:"created_at"`
}

type persistedState struct {
	Records       map[string]*rpc.SandboxRecordDTO `json:"records"`
	Scans         map[string]*rpc.IsolationScanDTO `json:"scans"`
	Artifacts     map[string]*ExportArtifact       `json:"artifacts"`
	Published     map[string]bool                  `json:"published_plugin_scans,omitempty"` // scanID -> published
	SandboxAgents map[string]string                `json:"sandbox_agents,omitempty"`         // sandboxID -> agentID (F-103)
	ScanAgents    map[string]string                `json:"scan_agents,omitempty"`            // scanID -> agentID (F-103)
	RunAgents     map[string]string                `json:"run_agents,omitempty"`             // wsID\x00runID -> agentID (F-103)
}

// Store persists workspace-scoped D-21 sandbox records, isolation scans, and artifact metadata.
type Store struct {
	mu            sync.RWMutex
	dataPath      string
	keyPath       string
	dek           []byte
	records       map[string]*rpc.SandboxRecordDTO
	scans         map[string]*rpc.IsolationScanDTO
	artifacts     map[string]*ExportArtifact
	published     map[string]bool
	sandboxAgents map[string]string
	scanAgents    map[string]string
	runAgents     map[string]string
}

// NewStore opens or initializes an encrypted D-21 store inside dataDir (or memory-only if empty).
func NewStore(dataDir string) (*Store, error) {
	s := &Store{
		records:       make(map[string]*rpc.SandboxRecordDTO),
		scans:         make(map[string]*rpc.IsolationScanDTO),
		artifacts:     make(map[string]*ExportArtifact),
		published:     make(map[string]bool),
		sandboxAgents: make(map[string]string),
		scanAgents:    make(map[string]string),
		runAgents:     make(map[string]string),
	}
	if strings.TrimSpace(dataDir) != "" {
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			return nil, err
		}
		s.dataPath = filepath.Join(dataDir, "d21_records.enc")
		s.keyPath = filepath.Join(dataDir, "d21_records.key")
		dek, err := loadOrCreateDEK(s.keyPath)
		if err != nil {
			return nil, err
		}
		s.dek = dek
		if err := s.loadLocked(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// NewID generates a random hex-suffixed D-21 identifier.
func NewID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return prefix + "-" + hex.EncodeToString(b[:])
}

// RedactTarget masks query strings and PII from URLs or filenames before writing to D-21 (F-551, F-439, UC-302 E2).
func RedactTarget(raw string) string {
	t := strings.TrimSpace(raw)
	if t == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(t), "http://") || strings.HasPrefix(strings.ToLower(t), "https://") {
		if u, err := url.Parse(t); err == nil && u.Hostname() != "" {
			u.User = nil
			u.RawQuery = ""
			u.Fragment = ""
			scrubbed, _ := obs.ScrubString(u.String())
			return scrubbed
		}
	}
	scrubbed, _ := obs.ScrubString(t)
	return scrubbed
}

// BindAgent associates a sandboxID and/or runID within workspaceID with agentID for F-103 cascade cleanup.
func (s *Store) BindAgent(workspaceID, agentID, sandboxID, runID string) {
	ag := strings.TrimSpace(agentID)
	if ag == "" {
		return
	}
	ws := strings.TrimSpace(workspaceID)
	sbx := strings.TrimSpace(sandboxID)
	rid := strings.TrimSpace(runID)
	if sbx == "" && (ws == "" || rid == "") {
		return
	}
	s.mu.Lock()
	if sbx != "" {
		s.sandboxAgents[sbx] = ag
	}
	if ws != "" && rid != "" {
		s.runAgents[runAgentKey(ws, rid)] = ag
	}
	_ = s.persistLocked()
	s.mu.Unlock()
}

// RecordSandbox upserts a Sandbox Record (E-77).
func (s *Store) RecordSandbox(rec rpc.SandboxRecordDTO) {
	if rec.SandboxID == "" {
		rec.SandboxID = NewID("sbx")
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	s.mu.Lock()
	cp := rec
	cp.BehaviorEvents = append([]rpc.BehaviorEventDTO(nil), rec.BehaviorEvents...)
	s.records[cp.SandboxID] = &cp
	_ = s.persistLocked()
	s.mu.Unlock()
}

// AppendBehaviorEvent appends a runtime/proxy behavior event (never containing bodies or secrets) to E-77.
func (s *Store) AppendBehaviorEvent(sandboxID string, ev rpc.BehaviorEventDTO) {
	if sandboxID == "" {
		return
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	ev.Target = RedactTarget(ev.Target)
	ev.Detail, _ = obs.ScrubString(ev.Detail)
	s.mu.Lock()
	if rec := s.records[sandboxID]; rec != nil {
		if len(rec.BehaviorEvents) < 500 {
			rec.BehaviorEvents = append(rec.BehaviorEvents, ev)
			_ = s.persistLocked()
		}
	}
	s.mu.Unlock()
}

// MarkDestroyed records Step 8 teardown completion (destroyed_at + end_reason + peak memory) on E-77.
func (s *Store) MarkDestroyed(sandboxID, endReason string, peakMem int64, destroyedAt time.Time) {
	if sandboxID == "" {
		return
	}
	if destroyedAt.IsZero() {
		destroyedAt = time.Now().UTC()
	}
	s.mu.Lock()
	if rec := s.records[sandboxID]; rec != nil {
		ts := destroyedAt.UTC()
		rec.DestroyedAt = &ts
		rec.EndReason = endReason
		if peakMem > rec.PeakMemoryBytes {
			rec.PeakMemoryBytes = peakMem
		}
		_ = s.persistLocked()
	}
	s.mu.Unlock()
}

// RecordScan persists an E-78 Isolation Scan Record, enforcing F-551 invariants:
//   - passed_to_agent MUST be false for dangerous & inconclusive verdicts (MUST NOT 2)
//   - Target URL/filename is redacted per F-439 (UC-302 E2)
func (s *Store) RecordScan(scan rpc.IsolationScanDTO, publishedPlugin bool) rpc.IsolationScanDTO {
	if scan.ScanID == "" {
		scan.ScanID = NewID("scan")
	}
	if scan.CreatedAt.IsZero() {
		scan.CreatedAt = time.Now().UTC()
	}
	scan.Target = RedactTarget(scan.Target)
	switch scan.Verdict {
	case VerdictSafe, VerdictSuspicious, VerdictDangerous, VerdictInconclusive:
	default:
		scan.Verdict = VerdictInconclusive
	}
	if scan.Verdict == VerdictDangerous || scan.Verdict == VerdictInconclusive {
		scan.PassedToAgent = false
	}
	s.mu.Lock()
	cp := scan
	cp.Checked = append([]string(nil), scan.Checked...)
	cp.Unchecked = append([]string(nil), scan.Unchecked...)
	s.scans[cp.ScanID] = &cp
	if publishedPlugin && cp.SourceKind == SourcePluginCheck {
		s.published[cp.ScanID] = true
	}
	if cp.SourceKind != SourcePluginCheck {
		if ag := s.sandboxAgents[cp.SandboxID]; ag != "" {
			s.scanAgents[cp.ScanID] = ag
		} else if cp.WorkspaceID != "" && cp.RunOrCheckID != "" {
			if ag := s.runAgents[runAgentKey(cp.WorkspaceID, cp.RunOrCheckID)]; ag != "" {
				s.scanAgents[cp.ScanID] = ag
			}
		}
	}
	_ = s.persistLocked()
	s.mu.Unlock()
	return cp
}

// RecordArtifact tracks an E-79 exported artifact for F-552 deletion/retention.
func (s *Store) RecordArtifact(art ExportArtifact) ExportArtifact {
	if art.ArtifactID == "" {
		art.ArtifactID = NewID("art")
	}
	if art.CreatedAt.IsZero() {
		art.CreatedAt = time.Now().UTC()
	}
	s.mu.Lock()
	cp := art
	if ag := strings.TrimSpace(cp.AgentID); ag != "" {
		cp.AgentID = ag
		if cp.SandboxID != "" && cp.SourceKind != SourcePluginCheck {
			s.sandboxAgents[cp.SandboxID] = ag
		}
		if cp.WorkspaceID != "" && cp.RunID != "" && cp.SourceKind != SourcePluginCheck {
			s.runAgents[runAgentKey(cp.WorkspaceID, cp.RunID)] = ag
		}
	} else if cp.SourceKind != SourcePluginCheck {
		if ag := s.sandboxAgents[cp.SandboxID]; ag != "" {
			cp.AgentID = ag
		} else if cp.WorkspaceID != "" && cp.RunID != "" {
			if ag := s.runAgents[runAgentKey(cp.WorkspaceID, cp.RunID)]; ag != "" {
				cp.AgentID = ag
			}
		}
	}
	s.artifacts[cp.ArtifactID] = &cp
	_ = s.persistLocked()
	s.mu.Unlock()
	return cp
}

// ListArtifactsByWorkspace returns strictly workspace-scoped E-79 export artifacts.
func (s *Store) ListArtifactsByWorkspace(workspaceID string) []ExportArtifact {
	if strings.TrimSpace(workspaceID) == "" {
		return nil
	}
	s.mu.RLock()
	var out []ExportArtifact
	for _, a := range s.artifacts {
		if a != nil && a.WorkspaceID == workspaceID {
			out = append(out, *a)
		}
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

// RunIDsForAgent returns sorted unique RunIDs associated with (workspaceID, agentID) inside D-21.
func (s *Store) RunIDsForAgent(workspaceID, agentID string) []string {
	s.mu.RLock()
	_, runIDs := s.collectAgentTargetsLocked(workspaceID, agentID)
	s.mu.RUnlock()
	if len(runIDs) == 0 {
		return nil
	}
	out := make([]string, 0, len(runIDs))
	for rid := range runIDs {
		out = append(out, rid)
	}
	sort.Strings(out)
	return out
}

// SandboxIDsForAgent returns sorted unique SandboxIDs associated with (workspaceID, agentID) inside D-21.
func (s *Store) SandboxIDsForAgent(workspaceID, agentID string) []string {
	s.mu.RLock()
	sbxIDs, _ := s.collectAgentTargetsLocked(workspaceID, agentID)
	s.mu.RUnlock()
	if len(sbxIDs) == 0 {
		return nil
	}
	out := make([]string, 0, len(sbxIDs))
	for sid := range sbxIDs {
		out = append(out, sid)
	}
	sort.Strings(out)
	return out
}

// DeleteByAgent deletes all D-21 records, scans, and artifacts belonging to (workspaceID, agentID),
// strictly preserving published plugin_check entries per AC-552-3 (F-103).
func (s *Store) DeleteByAgent(workspaceID, agentID string) int {
	return s.Cleanup("agent", workspaceID, "", agentID, time.Now().UTC())
}

// ListByWorkspace returns strictly workspace-scoped D-21 sandbox records and isolation scans (SR-51).
func (s *Store) ListByWorkspace(workspaceID string, limit int) (records []rpc.SandboxRecordDTO, scans []rpc.IsolationScanDTO) {
	if strings.TrimSpace(workspaceID) == "" {
		return nil, nil
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	s.mu.RLock()
	for _, r := range s.records {
		if r != nil && r.WorkspaceID == workspaceID {
			cp := *r
			cp.BehaviorEvents = append([]rpc.BehaviorEventDTO(nil), r.BehaviorEvents...)
			records = append(records, cp)
		}
	}
	for _, sc := range s.scans {
		if sc != nil && sc.WorkspaceID == workspaceID {
			cp := *sc
			cp.Checked = append([]string(nil), sc.Checked...)
			cp.Unchecked = append([]string(nil), sc.Unchecked...)
			scans = append(scans, cp)
		}
	}
	s.mu.RUnlock()

	sort.Slice(records, func(i, j int) bool { return records[i].CreatedAt.After(records[j].CreatedAt) })
	sort.Slice(scans, func(i, j int) bool { return scans[i].CreatedAt.After(scans[j].CreatedAt) })
	if len(records) > limit {
		records = records[:limit]
	}
	if len(scans) > limit {
		scans = scans[:limit]
	}
	return records, scans
}

// Cleanup deletes D-21 records matching the requested F-552 / F-103 scope:
//   - "run": delete Run's E-77/E-78/E-79 (strictly preserving published plugin_check scans, AC-552-3!)
//   - "agent": delete Agent's E-77/E-78/E-79 in workspaceID (by AgentID or RunID owned by that agent), strictly preserving public plugin_check (F-103 / AC-552-3)
//   - "data_item": immediately physically delete doc/URL scan & artifact records (OD-127, OD-131)
//   - "connection": delete connection-linked scan & sandbox records
//   - "workspace": delete ALL workspace records, scans, and artifacts
//   - "expired": apply F-552 TTL table (Run 90d, EscapeTest 1y; keep active docs & published plugin_check)
func (s *Store) Cleanup(scope, workspaceID, runID, targetID string, now time.Time) int {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	deleted := 0
	normScope := strings.ToLower(strings.TrimSpace(scope))
	if normScope == "" {
		if runID != "" {
			normScope = "run"
		} else if targetID != "" {
			normScope = "data_item"
		} else {
			normScope = "workspace"
		}
	}

	switch normScope {
	case "run":
		for id, r := range s.records {
			if r.WorkspaceID == workspaceID && r.RunID == runID && r.SourceKind != SourcePluginCheck {
				delete(s.records, id)
				delete(s.sandboxAgents, id)
				deleted++
			}
		}
		for id, sc := range s.scans {
			if sc.WorkspaceID == workspaceID && sc.RunOrCheckID == runID && !(sc.SourceKind == SourcePluginCheck && s.published[id]) {
				delete(s.scans, id)
				delete(s.scanAgents, id)
				deleted++
			}
		}
		for id, a := range s.artifacts {
			if a.WorkspaceID == workspaceID && a.RunID == runID && !(a.SourceKind == SourcePluginCheck && a.Published) {
				delete(s.artifacts, id)
				deleted++
			}
		}
		if workspaceID != "" && runID != "" {
			delete(s.runAgents, runAgentKey(workspaceID, runID))
		}

	case "agent":
		ws := strings.TrimSpace(workspaceID)
		ag := strings.TrimSpace(targetID)
		if ws != "" && ag != "" {
			sbxIDs, runIDs := s.collectAgentTargetsLocked(ws, ag)
			for id, r := range s.records {
				if r == nil || r.WorkspaceID != ws || r.SourceKind == SourcePluginCheck {
					continue
				}
				if hasKey(sbxIDs, r.SandboxID) ||
					(r.RunID != "" && hasKey(runIDs, r.RunID)) ||
					(r.SourceKind != SourceKnowledgeUpload && r.TargetID == ag) {
					delete(s.records, id)
					delete(s.sandboxAgents, id)
					deleted++
				}
			}
			for id, sc := range s.scans {
				if sc == nil || sc.WorkspaceID != ws {
					continue
				}
				// AC-552-3: preserve public/published plugin_check records & scans.
				if sc.SourceKind == SourcePluginCheck {
					continue
				}
				if s.scanAgents[id] == ag ||
					hasKey(sbxIDs, sc.SandboxID) ||
					(sc.RunOrCheckID != "" && hasKey(runIDs, sc.RunOrCheckID)) ||
					(sc.SourceKind != SourceKnowledgeUpload && sc.TargetID == ag) {
					delete(s.scans, id)
					delete(s.scanAgents, id)
					deleted++
				}
			}
			for id, a := range s.artifacts {
				if a == nil || a.WorkspaceID != ws {
					continue
				}
				// AC-552-3: preserve public/published plugin_check artifacts.
				if a.SourceKind == SourcePluginCheck {
					continue
				}
				if a.AgentID == ag ||
					hasKey(sbxIDs, a.SandboxID) ||
					(a.RunID != "" && hasKey(runIDs, a.RunID)) ||
					(a.SourceKind != SourceKnowledgeUpload && a.TargetID == ag) {
					delete(s.artifacts, id)
					deleted++
				}
			}
			for sid := range sbxIDs {
				if s.sandboxAgents[sid] == ag {
					delete(s.sandboxAgents, sid)
				}
			}
			for rid := range runIDs {
				k := runAgentKey(ws, rid)
				if s.runAgents[k] == ag {
					delete(s.runAgents, k)
				}
			}
		}

	case "data_item":
		for id, r := range s.records {
			if r.WorkspaceID == workspaceID && targetID != "" && r.TargetID == targetID {
				delete(s.records, id)
				deleted++
			}
		}
		for id, sc := range s.scans {
			if sc.WorkspaceID == workspaceID && targetID != "" && (sc.TargetID == targetID || sc.ScanID == targetID) {
				delete(s.scans, id)
				deleted++
			}
		}
		for id, a := range s.artifacts {
			if a.WorkspaceID == workspaceID && targetID != "" && (a.TargetID == targetID || a.ArtifactID == targetID) {
				delete(s.artifacts, id)
				deleted++
			}
		}

	case "connection":
		for id, r := range s.records {
			if r.WorkspaceID == workspaceID && r.SourceKind == SourceConnection && (targetID == "" || r.TargetID == targetID) {
				delete(s.records, id)
				deleted++
			}
		}
		for id, sc := range s.scans {
			if sc.WorkspaceID == workspaceID && sc.SourceKind == SourceConnection && (targetID == "" || sc.TargetID == targetID) {
				delete(s.scans, id)
				deleted++
			}
		}
		for id, a := range s.artifacts {
			if a.WorkspaceID == workspaceID && a.SourceKind == SourceConnection && (targetID == "" || a.TargetID == targetID) {
				delete(s.artifacts, id)
				deleted++
			}
		}

	case "workspace":
		for id, r := range s.records {
			if r.WorkspaceID == workspaceID {
				delete(s.records, id)
				delete(s.sandboxAgents, id)
				deleted++
			}
		}
		for id, sc := range s.scans {
			if sc.WorkspaceID == workspaceID {
				delete(s.scans, id)
				delete(s.published, id)
				delete(s.scanAgents, id)
				deleted++
			}
		}
		for id, a := range s.artifacts {
			if a.WorkspaceID == workspaceID {
				delete(s.artifacts, id)
				deleted++
			}
		}
		if workspaceID != "" {
			wsPrefix := workspaceID + "\x00"
			for k := range s.runAgents {
				if strings.HasPrefix(k, wsPrefix) {
					delete(s.runAgents, k)
				}
			}
		}

	case "expired":
		runCutoff := now.Add(-RetentionRunArtifacts)
		escCutoff := now.Add(-RetentionEscapeTest)
		for id, r := range s.records {
			if workspaceID != "" && r.WorkspaceID != workspaceID {
				continue
			}
			if (r.SourceKind == SourceRun || r.SourceKind == "") && r.CreatedAt.Before(runCutoff) {
				delete(s.records, id)
				deleted++
			} else if r.SourceKind == SourceEscapeTest && r.CreatedAt.Before(escCutoff) {
				delete(s.records, id)
				deleted++
			}
		}
		for id, sc := range s.scans {
			if workspaceID != "" && sc.WorkspaceID != workspaceID {
				continue
			}
			if sc.SourceKind == SourcePluginCheck && s.published[id] {
				continue // AC-552-3: published plugin dynamic verification scans survive!
			}
			if sc.SourceKind == SourceKnowledgeUpload {
				continue // Kept for lifetime of D-12 source document (deleted via data_item scope).
			}
			if (sc.SourceKind == SourceRun || sc.SourceKind == "") && sc.CreatedAt.Before(runCutoff) {
				delete(s.scans, id)
				deleted++
			} else if sc.SourceKind == SourceEscapeTest && sc.CreatedAt.Before(escCutoff) {
				delete(s.scans, id)
				deleted++
			}
		}
		for id, a := range s.artifacts {
			if workspaceID != "" && a.WorkspaceID != workspaceID {
				continue
			}
			if a.SourceKind == SourcePluginCheck && a.Published {
				continue
			}
			if a.SourceKind == SourceKnowledgeUpload {
				continue
			}
			if (a.SourceKind == SourceRun || a.SourceKind == "") && a.CreatedAt.Before(runCutoff) {
				delete(s.artifacts, id)
				deleted++
			} else if a.SourceKind == SourceEscapeTest && a.CreatedAt.Before(escCutoff) {
				delete(s.artifacts, id)
				deleted++
			}
		}
	}

	if deleted > 0 {
		_ = s.persistLocked()
	}
	return deleted
}

func (s *Store) collectAgentTargetsLocked(workspaceID, agentID string) (map[string]struct{}, map[string]struct{}) {
	sbxIDs := make(map[string]struct{})
	runIDs := make(map[string]struct{})
	ws := strings.TrimSpace(workspaceID)
	ag := strings.TrimSpace(agentID)
	if ws == "" || ag == "" {
		return sbxIDs, runIDs
	}

	wsPrefix := ws + "\x00"
	for k, owner := range s.runAgents {
		if owner == ag && strings.HasPrefix(k, wsPrefix) {
			if rid := strings.TrimPrefix(k, wsPrefix); rid != "" {
				runIDs[rid] = struct{}{}
			}
		}
	}

	for pass := 0; pass < 2; pass++ {
		for _, a := range s.artifacts {
			if a == nil || a.WorkspaceID != ws || a.SourceKind == SourcePluginCheck {
				continue
			}
			if a.AgentID == ag ||
				(a.SandboxID != "" && (s.sandboxAgents[a.SandboxID] == ag || hasKey(sbxIDs, a.SandboxID))) ||
				(a.RunID != "" && hasKey(runIDs, a.RunID)) ||
				(a.SourceKind != SourceKnowledgeUpload && a.TargetID == ag) {
				if a.SandboxID != "" {
					sbxIDs[a.SandboxID] = struct{}{}
				}
				if a.RunID != "" {
					runIDs[a.RunID] = struct{}{}
				}
			}
		}
		for _, r := range s.records {
			if r == nil || r.WorkspaceID != ws || r.SourceKind == SourcePluginCheck {
				continue
			}
			if (r.SandboxID != "" && (s.sandboxAgents[r.SandboxID] == ag || hasKey(sbxIDs, r.SandboxID))) ||
				(r.RunID != "" && hasKey(runIDs, r.RunID)) ||
				(r.SourceKind != SourceKnowledgeUpload && r.TargetID == ag) {
				if r.SandboxID != "" {
					sbxIDs[r.SandboxID] = struct{}{}
				}
				if r.RunID != "" {
					runIDs[r.RunID] = struct{}{}
				}
			}
		}
		for id, sc := range s.scans {
			if sc == nil || sc.WorkspaceID != ws || sc.SourceKind == SourcePluginCheck {
				continue
			}
			if s.scanAgents[id] == ag ||
				(sc.SandboxID != "" && (s.sandboxAgents[sc.SandboxID] == ag || hasKey(sbxIDs, sc.SandboxID))) ||
				(sc.RunOrCheckID != "" && hasKey(runIDs, sc.RunOrCheckID)) ||
				(sc.SourceKind != SourceKnowledgeUpload && sc.TargetID == ag) {
				if sc.SandboxID != "" {
					sbxIDs[sc.SandboxID] = struct{}{}
				}
				if sc.RunOrCheckID != "" {
					runIDs[sc.RunOrCheckID] = struct{}{}
				}
			}
		}
	}
	return sbxIDs, runIDs
}

func runAgentKey(workspaceID, runID string) string {
	return workspaceID + "\x00" + runID
}

func hasKey(m map[string]struct{}, k string) bool {
	if k == "" {
		return false
	}
	_, ok := m[k]
	return ok
}

func (s *Store) persistLocked() error {
	if s.dataPath == "" || len(s.dek) == 0 {
		return nil
	}
	ct, err := envelope.EncryptBody("sandbox.d21_store", "installation", "", "d21-v1", s.dek, persistedState{
		Records:       s.records,
		Scans:         s.scans,
		Artifacts:     s.artifacts,
		Published:     s.published,
		SandboxAgents: s.sandboxAgents,
		ScanAgents:    s.scanAgents,
		RunAgents:     s.runAgents,
	})
	if err != nil {
		return err
	}
	tmp := s.dataPath + ".tmp"
	if err := os.WriteFile(tmp, ct, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.dataPath)
}

func (s *Store) loadLocked() error {
	ct, err := os.ReadFile(s.dataPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var st persistedState
	if err := envelope.DecryptBody("sandbox.d21_store", "installation", "", "d21-v1", s.dek, ct, &st); err != nil {
		return err
	}
	if st.Records != nil {
		s.records = st.Records
	}
	if st.Scans != nil {
		s.scans = st.Scans
	}
	if st.Artifacts != nil {
		s.artifacts = st.Artifacts
	}
	if st.Published != nil {
		s.published = st.Published
	}
	if st.SandboxAgents != nil {
		s.sandboxAgents = st.SandboxAgents
	}
	if st.ScanAgents != nil {
		s.scanAgents = st.ScanAgents
	}
	if st.RunAgents != nil {
		s.runAgents = st.RunAgents
	}
	return nil
}

func loadOrCreateDEK(path string) ([]byte, error) {
	if raw, err := os.ReadFile(path); err == nil && len(raw) == envelope.DEKSize {
		return raw, nil
	}
	dek, err := envelope.GenerateDEK()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, dek, 0o600); err != nil {
		return nil, err
	}
	return dek, nil
}
