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
	SourceKind  string    `json:"source_kind"`
	TargetID    string    `json:"target_id,omitempty"`
	SizeBytes   int       `json:"size_bytes"`
	Published   bool      `json:"published,omitempty"` // F-552 AC-552-3: published plugin_check survives Run delete
	CreatedAt   time.Time `json:"created_at"`
}

type persistedState struct {
	Records   map[string]*rpc.SandboxRecordDTO `json:"records"`
	Scans     map[string]*rpc.IsolationScanDTO `json:"scans"`
	Artifacts map[string]*ExportArtifact       `json:"artifacts"`
	Published map[string]bool                  `json:"published_plugin_scans,omitempty"` // scanID -> published
}

// Store persists workspace-scoped D-21 sandbox records, isolation scans, and artifact metadata.
type Store struct {
	mu        sync.RWMutex
	dataPath  string
	keyPath   string
	dek       []byte
	records   map[string]*rpc.SandboxRecordDTO
	scans     map[string]*rpc.IsolationScanDTO
	artifacts map[string]*ExportArtifact
	published map[string]bool
}

// NewStore opens or initializes an encrypted D-21 store inside dataDir (or memory-only if empty).
func NewStore(dataDir string) (*Store, error) {
	s := &Store{
		records:   make(map[string]*rpc.SandboxRecordDTO),
		scans:     make(map[string]*rpc.IsolationScanDTO),
		artifacts: make(map[string]*ExportArtifact),
		published: make(map[string]bool),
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
	s.artifacts[cp.ArtifactID] = &cp
	_ = s.persistLocked()
	s.mu.Unlock()
	return cp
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

// Cleanup deletes D-21 records matching the requested F-552 scope:
//   - "run": delete Run's E-77/E-78/E-79 (strictly preserving published plugin_check scans, AC-552-3!)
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
				deleted++
			}
		}
		for id, sc := range s.scans {
			if sc.WorkspaceID == workspaceID && sc.RunOrCheckID == runID && !(sc.SourceKind == SourcePluginCheck && s.published[id]) {
				delete(s.scans, id)
				deleted++
			}
		}
		for id, a := range s.artifacts {
			if a.WorkspaceID == workspaceID && a.RunID == runID && !(a.SourceKind == SourcePluginCheck && a.Published) {
				delete(s.artifacts, id)
				deleted++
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
				deleted++
			}
		}
		for id, sc := range s.scans {
			if sc.WorkspaceID == workspaceID {
				delete(s.scans, id)
				delete(s.published, id)
				deleted++
			}
		}
		for id, a := range s.artifacts {
			if a.WorkspaceID == workspaceID {
				delete(s.artifacts, id)
				deleted++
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

func (s *Store) persistLocked() error {
	if s.dataPath == "" || len(s.dek) == 0 {
		return nil
	}
	ct, err := envelope.EncryptBody("sandbox.d21_store", "installation", "", "d21-v1", s.dek, persistedState{
		Records:   s.records,
		Scans:     s.scans,
		Artifacts: s.artifacts,
		Published: s.published,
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
