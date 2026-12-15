// SPDX-License-Identifier: AGPL-3.0-only
// Package brain implements DuckDuck's CP-18 Brain Editor & Immutable Version Store
// (F-201..F-216, OD-10, OD-41, OD-164, jcs-nfc-sha256-v1 deterministic hashing).
package brain

import (
	"crypto/rand"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/0xmhha/duckduck/internal/lib/canonicaljson"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

func newBrainUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

var (
	ErrVersionNotFound   = errors.New("brain: version not found")
	ErrIntegrityMismatch = errors.New("brain: stored version content hash mismatch")
	ErrVersionErased     = errors.New("brain: version content has been erased")
	ErrCannotEraseActive = errors.New("brain: cannot erase live or candidate version")
	ErrReauthRequired    = errors.New("brain: structural security relaxation requires re-authentication")
	ErrInvalidAutonomy   = errors.New("brain: invalid autonomy level (expected L0..L3)")
)

// Content is the canonical, hash-committed Brain payload (Form + Advanced Text).
type Content struct {
	Persona        string                 `json:"persona"`
	Skills         []string               `json:"skills"`
	PolicyDo       []string               `json:"policy_do"`
	PolicyDont     []string               `json:"policy_dont"`
	PolicyAskFirst []string               `json:"policy_ask_first"`
	AllowedDomains []string               `json:"allowed_domains"`
	AutonomyLevel  manifest.AutonomyLevel `json:"autonomy_level"`
	UnparsedChunks []string               `json:"unparsed_chunks,omitempty"`
}

// Normalized returns a canonicalized copy of Content so Form <-> Text round-trips
// produce identical jcs-nfc-sha256-v1 hashes.
func (c Content) Normalized() Content {
	lvl := c.AutonomyLevel
	if lvl == "" {
		lvl = manifest.AutonomyL1
	}
	return Content{
		Persona:        normalizeLines(c.Persona),
		Skills:         cleanSlice(c.Skills),
		PolicyDo:       cleanSlice(c.PolicyDo),
		PolicyDont:     cleanSlice(c.PolicyDont),
		PolicyAskFirst: cleanSlice(c.PolicyAskFirst),
		AllowedDomains: cleanDomains(c.AllowedDomains),
		AutonomyLevel:  lvl,
		UnparsedChunks: cleanSlice(c.UnparsedChunks),
	}
}

// Hash computes the deterministic jcs-nfc-sha256-v1 SHA-256 hex digest of normalized Content.
func (c Content) Hash() (string, error) {
	norm := c.Normalized()
	h, _, err := canonicaljson.HashV1(norm)
	return h, err
}

// Version is an immutable saved Brain snapshot (E-40).
type Version struct {
	ID               string                 `json:"id"`
	AgentID          string                 `json:"agent_id"`
	VersionNumber    int                    `json:"version_number"`
	VersionLabel     string                 `json:"version_label"`
	SHA256           string                 `json:"sha256"`
	Hash             string                 `json:"hash"`
	Label            string                 `json:"label"` // "live" | "candidate" | "archived"
	Persona          string                 `json:"persona"`
	Skills           []string               `json:"skills"`
	PolicyDo         []string               `json:"policy_do"`
	PolicyDont       []string               `json:"policy_dont"`
	PolicyAskFirst   []string               `json:"policy_ask_first"`
	AllowedDomains   []string               `json:"allowed_domains"`
	AutonomyLevel    manifest.AutonomyLevel `json:"autonomy_level"`
	UnparsedChunks   []string               `json:"unparsed_chunks,omitempty"`
	RawText          string                 `json:"raw_text,omitempty"`
	Note             string                 `json:"note,omitempty"`
	CreatedAt        time.Time              `json:"created_at"`
	ContentDeletedAt *time.Time             `json:"content_deleted_at,omitempty"`
}

// ToContent extracts the canonical Content from an immutable Version.
func (v *Version) ToContent() Content {
	return Content{
		Persona:        v.Persona,
		Skills:         append([]string(nil), v.Skills...),
		PolicyDo:       append([]string(nil), v.PolicyDo...),
		PolicyDont:     append([]string(nil), v.PolicyDont...),
		PolicyAskFirst: append([]string(nil), v.PolicyAskFirst...),
		AllowedDomains: append([]string(nil), v.AllowedDomains...),
		AutonomyLevel:  v.AutonomyLevel,
		UnparsedChunks: append([]string(nil), v.UnparsedChunks...),
	}
}

// VerifyIntegrity recomputes jcs-nfc-sha256-v1 and compares against stored SHA256.
func (v *Version) VerifyIntegrity() error {
	if v == nil {
		return ErrVersionNotFound
	}
	if v.ContentDeletedAt != nil {
		return ErrVersionErased
	}
	got, err := v.ToContent().Hash()
	if err != nil {
		return err
	}
	if got != v.SHA256 {
		return fmt.Errorf("%w: version v%d expected %s, got %s", ErrIntegrityMismatch, v.VersionNumber, v.SHA256, got)
	}
	return nil
}

// BlockGuardSummary captures guard-block state for OD-74/OD-164 relaxation checks.
type BlockGuardSummary struct {
	ID      string             `json:"id"`
	Name    string             `json:"name"`
	Kind    manifest.BlockKind `json:"kind"`
	Slot    manifest.Slot      `json:"slot"`
	Enabled bool               `json:"enabled"`
}

// RelaxationFinding describes a single structural security relaxation detected by F-215/OD-164.
type RelaxationFinding struct {
	Category string `json:"category"` // autonomy_up | egress_expanded | ask_first_removed | guard_removed
	Field    string `json:"field"`
	Before   string `json:"before"`
	After    string `json:"after"`
	Reason   string `json:"reason"`
}

// RelaxationReport summarizes whether a Brain/Assembly change triggers F-215 re-authentication.
type RelaxationReport struct {
	RequiresReauth bool                `json:"requires_reauth"`
	Findings       []RelaxationFinding `json:"findings,omitempty"`
	Summary        string              `json:"summary,omitempty"`
}

// CheckStructuralRelaxation implements the narrowed OD-164 / F-215 structural security relaxation check.
// It returns RequiresReauth=true ONLY when:
//  1. Raising AutonomyLevel (L0 < L1 < L2 < L3)
//  2. Expanding AllowedDomains
//  3. Removing an Always-Approve / PolicyAskFirst constraint
//  4. Removing or disabling an enabled guard Block
//
// Routine Persona, Skills, PolicyDo, and non-security PolicyDont edits return RequiresReauth=false.
func CheckStructuralRelaxation(prev, next Content, prevBlocks, nextBlocks []BlockGuardSummary) RelaxationReport {
	p := prev.Normalized()
	n := next.Normalized()
	var findings []RelaxationFinding

	// 1. AutonomyLevel raised?
	prevRank, prevOK := autonomyRank(p.AutonomyLevel)
	nextRank, nextOK := autonomyRank(n.AutonomyLevel)
	if !prevOK || !nextOK {
		// Fail-closed on unknown autonomy level.
		findings = append(findings, RelaxationFinding{
			Category: "autonomy_up",
			Field:    "autonomy_level",
			Before:   string(p.AutonomyLevel),
			After:    string(n.AutonomyLevel),
			Reason:   "알 수 없는 자율 수준 변경에는 본인 재확인이 필요해요.",
		})
	} else if nextRank > prevRank {
		findings = append(findings, RelaxationFinding{
			Category: "autonomy_up",
			Field:    "autonomy_level",
			Before:   string(p.AutonomyLevel),
			After:    string(n.AutonomyLevel),
			Reason:   fmt.Sprintf("자율 수준을 %s에서 %s로 높이는 변경에는 본인 재확인이 필요해요.", p.AutonomyLevel, n.AutonomyLevel),
		})
	}

	// 2. AllowedDomains expanded?
	prevDomains := make(map[string]struct{}, len(p.AllowedDomains))
	for _, d := range p.AllowedDomains {
		prevDomains[strings.ToLower(d)] = struct{}{}
	}
	for _, d := range n.AllowedDomains {
		low := strings.ToLower(d)
		if _, existed := prevDomains[low]; !existed {
			findings = append(findings, RelaxationFinding{
				Category: "egress_expanded",
				Field:    "allowed_domains",
				Before:   strings.Join(p.AllowedDomains, ", "),
				After:    d,
				Reason:   fmt.Sprintf("허용 도메인에 %q를 추가하려면 본인 재확인이 필요해요.", d),
			})
		}
	}

	// 3. Always-Approve / PolicyAskFirst constraint removed?
	nextAsk := make(map[string]struct{}, len(n.PolicyAskFirst))
	for _, item := range n.PolicyAskFirst {
		nextAsk[strings.ToLower(strings.TrimSpace(item))] = struct{}{}
	}
	for _, item := range p.PolicyAskFirst {
		key := strings.ToLower(strings.TrimSpace(item))
		if _, kept := nextAsk[key]; !kept {
			findings = append(findings, RelaxationFinding{
				Category: "ask_first_removed",
				Field:    "policy_ask_first",
				Before:   item,
				After:    "",
				Reason:   fmt.Sprintf("먼저 물어볼 일 규칙 %q를 빼려면 본인 재확인이 필요해요.", item),
			})
		}
	}

	// 4. Guard block removed or disabled? (OD-74, OD-164)
	nextGuards := make(map[string]BlockGuardSummary)
	for _, b := range nextBlocks {
		if b.Kind == manifest.BlockKindGuard {
			nextGuards[b.ID] = b
		}
	}
	for _, b := range prevBlocks {
		if b.Kind != manifest.BlockKindGuard || !b.Enabled {
			continue
		}
		after, ok := nextGuards[b.ID]
		if !ok || !after.Enabled {
			label := b.Name
			if label == "" {
				label = b.ID
			}
			findings = append(findings, RelaxationFinding{
				Category: "guard_removed",
				Field:    "guard_blocks",
				Before:   label,
				After:    "removed/disabled",
				Reason:   fmt.Sprintf("가드 블록 %q를 빼거나 끄려면 본인 재확인이 필요해요.", label),
			})
		}
	}

	if len(findings) == 0 {
		return RelaxationReport{RequiresReauth: false}
	}
	reasons := make([]string, 0, len(findings))
	for _, f := range findings {
		reasons = append(reasons, f.Reason)
	}
	return RelaxationReport{
		RequiresReauth: true,
		Findings:       findings,
		Summary:        strings.Join(reasons, " "),
	}
}

// PolicyCompareVerdict is returned when a resumed Run compares pinned vs live policy (F-215 step 10).
type PolicyCompareVerdict string

const (
	VerdictStricterPinned  PolicyCompareVerdict = "stricter_pinned"
	VerdictStricterCurrent PolicyCompareVerdict = "stricter_current"
	VerdictIncomparable    PolicyCompareVerdict = "incomparable"
)

// ComparePoliciesForWakeup compares pinned and current policies monotonically.
func ComparePoliciesForWakeup(pinned, current Content) PolicyCompareVerdict {
	forwardRelax := CheckStructuralRelaxation(pinned, current, nil, nil).RequiresReauth
	reverseRelax := CheckStructuralRelaxation(current, pinned, nil, nil).RequiresReauth
	switch {
	case !forwardRelax && reverseRelax:
		return VerdictStricterCurrent // current only tightened
	case forwardRelax && !reverseRelax:
		return VerdictStricterPinned // current relaxed -> keep pinned
	case !forwardRelax && !reverseRelax:
		return VerdictStricterPinned // identical structural rules
	default:
		return VerdictIncomparable // mixed tightening & relaxation
	}
}

// DiffLine represents a single structured change line in F-212 Brain Diff.
type DiffLine struct {
	Field        string `json:"field"`
	Kind         string `json:"kind"` // "added" | "removed" | "unchanged"
	Text         string `json:"text"`
	IsRelaxation bool   `json:"is_relaxation,omitempty"`
}

// DiffResult is the structured side-by-side comparison between two immutable BrainVersions (F-212).
type DiffResult struct {
	FromVersion   string              `json:"from_version"`
	ToVersion     string              `json:"to_version"`
	FromHash      string              `json:"from_hash"`
	ToHash        string              `json:"to_hash"`
	Lines         []DiffLine          `json:"lines"`
	HasRelaxation bool                `json:"has_relaxation"`
	Relaxations   []RelaxationFinding `json:"relaxations,omitempty"`
	Summary       string              `json:"summary"`
}

// Diff computes a verified structured Diff between two BrainVersions (F-212).
func Diff(fromVer, toVer *Version) (*DiffResult, error) {
	if err := fromVer.VerifyIntegrity(); err != nil {
		return nil, fmt.Errorf("from version: %w", err)
	}
	if err := toVer.VerifyIntegrity(); err != nil {
		return nil, fmt.Errorf("to version: %w", err)
	}

	a := fromVer.ToContent().Normalized()
	b := toVer.ToContent().Normalized()
	relax := CheckStructuralRelaxation(a, b, nil, nil)

	var lines []DiffLine
	// Put structural security changes first so users immediately notice relaxations (M-04 §5.3).
	if a.AutonomyLevel != b.AutonomyLevel {
		isRel := autonomyRankUnsafe(b.AutonomyLevel) > autonomyRankUnsafe(a.AutonomyLevel)
		lines = append(lines,
			DiffLine{Field: "맡기는 정도", Kind: "removed", Text: string(a.AutonomyLevel), IsRelaxation: isRel},
			DiffLine{Field: "맡기는 정도", Kind: "added", Text: string(b.AutonomyLevel), IsRelaxation: isRel},
		)
	}
	lines = append(lines, diffStringSlice("허용 도메인", a.AllowedDomains, b.AllowedDomains, true, false)...)
	lines = append(lines, diffStringSlice("먼저 물어볼 일", a.PolicyAskFirst, b.PolicyAskFirst, false, true)...)

	if a.Persona != b.Persona {
		if a.Persona != "" {
			lines = append(lines, DiffLine{Field: "성격과 말투", Kind: "removed", Text: a.Persona})
		}
		if b.Persona != "" {
			lines = append(lines, DiffLine{Field: "성격과 말투", Kind: "added", Text: b.Persona})
		}
	}
	lines = append(lines, diffStringSlice("할 줄 아는 일", a.Skills, b.Skills, false, false)...)
	lines = append(lines, diffStringSlice("해도 되는 일", a.PolicyDo, b.PolicyDo, false, false)...)
	lines = append(lines, diffStringSlice("하지 말 것", a.PolicyDont, b.PolicyDont, false, false)...)

	summary := fmt.Sprintf("v%d → v%d: %d개 변경 항목", fromVer.VersionNumber, toVer.VersionNumber, len(lines))
	if relax.RequiresReauth {
		summary += " (구조적 보안 완화 포함)"
	}
	if len(lines) == 0 {
		summary = fmt.Sprintf("v%d → v%d: 변경 없음", fromVer.VersionNumber, toVer.VersionNumber)
	}

	return &DiffResult{
		FromVersion:   fmt.Sprintf("v%d", fromVer.VersionNumber),
		ToVersion:     fmt.Sprintf("v%d", toVer.VersionNumber),
		FromHash:      fromVer.SHA256,
		ToHash:        toVer.SHA256,
		Lines:         lines,
		HasRelaxation: relax.RequiresReauth,
		Relaxations:   relax.Findings,
		Summary:       summary,
	}, nil
}

// SerializeToText converts structured Form fields into standard Advanced Text Markdown (F-203).
// Matches the exact headings used in BrainEditorScreen.tsx so Form <-> Text round-trips cleanly.
func SerializeToText(c Content) string {
	n := c.Normalized()
	var b strings.Builder
	writeSection := func(heading string, items []string) {
		b.WriteString("# ")
		b.WriteString(heading)
		b.WriteByte('\n')
		for _, item := range items {
			b.WriteString("- ")
			b.WriteString(item)
			b.WriteByte('\n')
		}
		b.WriteByte('\n')
	}

	b.WriteString("# 성격과 말투\n")
	if n.Persona != "" {
		b.WriteString(n.Persona)
		b.WriteByte('\n')
	}
	b.WriteByte('\n')
	writeSection("할 줄 아는 일", n.Skills)
	writeSection("해도 되는 일", n.PolicyDo)
	writeSection("하지 말 것", n.PolicyDont)
	writeSection("먼저 물어볼 일", n.PolicyAskFirst)
	writeSection("허용 도메인", n.AllowedDomains)

	for _, chunk := range n.UnparsedChunks {
		b.WriteString(chunk)
		b.WriteByte('\n')
	}
	return strings.TrimRight(b.String(), "\n")
}

// disguisedPlatformHeadings are neutralized into UnparsedChunks so user prose can never spoof
// higher-tier platform/workspace safety layers (TC-203-5).
var disguisedPlatformHeadings = []string{
	"플랫폼 안전 정책",
	"platform safety policy",
	"system safety policy",
	"workspace policy",
}

// ParseFromText parses Advanced Text Markdown back into structured Content (F-203).
// Supports both Korean and English section headings, preserves broken sections in UnparsedChunks,
// and never lets raw text alter AutonomyLevel (which remains controlled via ActionRules / Form).
func ParseFromText(raw string, fallback Content) Content {
	normRaw := normalizeLines(raw)
	out := Content{
		AutonomyLevel: fallback.AutonomyLevel,
	}
	if out.AutonomyLevel == "" {
		out.AutonomyLevel = manifest.AutonomyL1
	}

	var personaLines []string
	seenSection := make(map[string]bool)
	current := ""

	for _, line := range strings.Split(normRaw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		// Neutralize spoofed platform safety headings (TC-203-5).
		if strings.HasPrefix(trimmed, "#") {
			headingText := strings.TrimSpace(strings.TrimLeft(trimmed, "#"))
			lowerHeading := strings.ToLower(headingText)
			isDisguised := false
			for _, pat := range disguisedPlatformHeadings {
				if strings.Contains(lowerHeading, pat) {
					isDisguised = true
					break
				}
			}
			if isDisguised {
				out.UnparsedChunks = append(out.UnparsedChunks, "[사용자 메모] "+headingText)
				current = "__unparsed__"
				continue
			}
		}

		if strings.HasPrefix(trimmed, "# ") {
			sec := mapHeading(strings.TrimSpace(trimmed[2:]))
			if sec != "" {
				current = sec
				seenSection[sec] = true
				continue
			}
			// Unknown heading -> preserve safely in UnparsedChunks
			current = "__unparsed__"
			out.UnparsedChunks = append(out.UnparsedChunks, trimmed)
			continue
		}

		item := strings.TrimSpace(strings.TrimPrefix(trimmed, "- "))
		switch current {
		case "persona":
			personaLines = append(personaLines, trimmed)
		case "skills":
			if item != "" {
				out.Skills = append(out.Skills, item)
			}
		case "policy_do":
			if item != "" {
				out.PolicyDo = append(out.PolicyDo, item)
			}
		case "policy_dont":
			if item != "" {
				out.PolicyDont = append(out.PolicyDont, item)
			}
		case "policy_ask_first":
			if item != "" {
				out.PolicyAskFirst = append(out.PolicyAskFirst, item)
			}
		case "allowed_domains":
			if item != "" {
				out.AllowedDomains = append(out.AllowedDomains, item)
			}
		default:
			out.UnparsedChunks = append(out.UnparsedChunks, trimmed)
		}
	}

	if seenSection["persona"] {
		out.Persona = strings.Join(personaLines, "\n")
	} else {
		out.Persona = fallback.Persona
	}
	if !seenSection["skills"] {
		out.Skills = append([]string(nil), fallback.Skills...)
	}
	if !seenSection["policy_do"] {
		out.PolicyDo = append([]string(nil), fallback.PolicyDo...)
	}
	if !seenSection["policy_dont"] {
		out.PolicyDont = append([]string(nil), fallback.PolicyDont...)
	}
	if !seenSection["policy_ask_first"] {
		out.PolicyAskFirst = append([]string(nil), fallback.PolicyAskFirst...)
	}
	if !seenSection["allowed_domains"] {
		out.AllowedDomains = append([]string(nil), fallback.AllowedDomains...)
	}

	return out.Normalized()
}

func mapHeading(h string) string {
	low := strings.ToLower(strings.TrimSpace(h))
	switch low {
	case "성격과 말투", "persona":
		return "persona"
	case "할 줄 아는 일", "skills":
		return "skills"
	case "해도 되는 일", "policy do", "policy rules", "do":
		return "policy_do"
	case "하지 말 것", "policy dont", "policy don't", "dont", "don't":
		return "policy_dont"
	case "먼저 물어볼 일", "policy ask first", "ask first", "always ask":
		return "policy_ask_first"
	case "허용 도메인", "allowed domains", "egress allowed domains":
		return "allowed_domains"
	default:
		return ""
	}
}

// Store manages immutable BrainVersions per agent with Hot Apply, Candidate, Diff, and Rollback.
type Store struct {
	clock func() time.Time

	mu        sync.RWMutex
	byAgent   map[string][]*Version // agentID -> versions in ascending order (v1, v2, ...)
	liveVer   map[string]int        // agentID -> live version_number
	candVer   map[string]int        // agentID -> candidate version_number
}

// NewStore creates a new Brain version Store.
func NewStore(clock func() time.Time) *Store {
	if clock == nil {
		clock = time.Now
	}
	return &Store{
		clock:   clock,
		byAgent: make(map[string][]*Version),
		liveVer: make(map[string]int),
		candVer: make(map[string]int),
	}
}

// SaveInput holds parameters for creating a new immutable BrainVersion.
type SaveInput struct {
	AgentID         string
	Content         Content
	RawText         string
	SaveAsCandidate bool
	Note            string
	HasReauth       bool
	PrevBlocks      []BlockGuardSummary
	NextBlocks      []BlockGuardSummary
}

// Save creates a new monotonically numbered immutable BrainVersion (F-208, F-209, F-210, F-215).
// Returns the created Version, its RelaxationReport, and ErrReauthRequired if a structural
// relaxation is attempted without valid re-authentication (OD-164).
func (s *Store) Save(in SaveInput) (*Version, RelaxationReport, error) {
	content := in.Content
	if content.AutonomyLevel == "" {
		content.AutonomyLevel = manifest.AutonomyL1
	}
	if !content.AutonomyLevel.Valid() {
		return nil, RelaxationReport{}, ErrInvalidAutonomy
	}
	norm := content.Normalized()
	digest, err := norm.Hash()
	if err != nil {
		return nil, RelaxationReport{}, fmt.Errorf("brain: compute canonical hash: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	existing := s.byAgent[in.AgentID]
	var relax RelaxationReport
	if len(existing) > 0 {
		// Compare against current live version (or latest if none live yet).
		live := s.getLiveLocked(in.AgentID)
		if live != nil {
			relax = CheckStructuralRelaxation(live.ToContent(), norm, in.PrevBlocks, in.NextBlocks)
			if relax.RequiresReauth && !in.SaveAsCandidate && !in.HasReauth {
				return nil, relax, fmt.Errorf("%w: %s", ErrReauthRequired, relax.Summary)
			}
		}
	}

	nextNum := len(existing) + 1
	label := "live"
	if in.SaveAsCandidate {
		label = "candidate"
	}

	rawText := in.RawText
	if strings.TrimSpace(rawText) == "" {
		rawText = SerializeToText(norm)
	}

	ver := &Version{
		ID:             newBrainUUID(),
		AgentID:        in.AgentID,
		VersionNumber:  nextNum,
		VersionLabel:   fmt.Sprintf("v%d", nextNum),
		SHA256:         digest,
		Hash:           digest,
		Label:          label,
		Persona:        norm.Persona,
		Skills:         norm.Skills,
		PolicyDo:       norm.PolicyDo,
		PolicyDont:     norm.PolicyDont,
		PolicyAskFirst: norm.PolicyAskFirst,
		AllowedDomains: norm.AllowedDomains,
		AutonomyLevel:  norm.AutonomyLevel,
		UnparsedChunks: norm.UnparsedChunks,
		RawText:        rawText,
		Note:           strings.TrimSpace(in.Note),
		CreatedAt:      s.clock().UTC(),
	}

	if in.SaveAsCandidate {
		// Demote prior candidate label if any.
		for _, v := range existing {
			if v.Label == "candidate" {
				v.Label = "archived"
			}
		}
		s.candVer[in.AgentID] = nextNum
	} else {
		// Demote prior live label to archived; hot-apply new live version atomically (QA-03).
		for _, v := range existing {
			if v.Label == "live" {
				v.Label = "archived"
			}
		}
		s.liveVer[in.AgentID] = nextNum
	}

	s.byAgent[in.AgentID] = append(existing, ver)
	return cloneVersion(ver), relax, nil
}

// Rollback copies targetVersionNumber into a NEW monotonically numbered immutable version v(N+1)
// (OD-10) and enforces OD-41 structural relaxation re-auth against the current live version.
func (s *Store) Rollback(agentID string, targetVersionNumber int, hasReauth bool) (*Version, RelaxationReport, error) {
	s.mu.RLock()
	target := s.findByNumberLocked(agentID, targetVersionNumber)
	var targetCopy *Version
	if target != nil {
		targetCopy = cloneVersion(target)
	}
	s.mu.RUnlock()

	if targetCopy == nil {
		return nil, RelaxationReport{}, fmt.Errorf("%w: v%d", ErrVersionNotFound, targetVersionNumber)
	}
	if err := targetCopy.VerifyIntegrity(); err != nil {
		return nil, RelaxationReport{}, err
	}

	return s.Save(SaveInput{
		AgentID:   agentID,
		Content:   targetCopy.ToContent(),
		RawText:   targetCopy.RawText,
		Note:      fmt.Sprintf("v%d 내용으로 되돌림", targetVersionNumber),
		HasReauth: hasReauth,
	})
}

// GetLive returns the current live BrainVersion for agentID (uncached, QA-03).
func (s *Store) GetLive(agentID string) (*Version, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v := s.getLiveLocked(agentID)
	if v == nil {
		return nil, false
	}
	return cloneVersion(v), true
}

// GetVersion looks up a BrainVersion by version number, "vN", or version ID.
func (s *Store) GetVersion(agentID, ref string) (*Version, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	list := s.byAgent[agentID]
	clean := strings.TrimSpace(ref)
	for _, v := range list {
		if v.ID == clean || v.VersionLabel == clean || fmt.Sprintf("%d", v.VersionNumber) == clean || strings.EqualFold(v.VersionLabel, clean) {
			return cloneVersion(v), true
		}
	}
	return nil, false
}

// ListVersions returns all versions for agentID in reverse chronological order (newest first).
func (s *Store) ListVersions(agentID string) []*Version {
	s.mu.RLock()
	defer s.mu.RUnlock()
	list := s.byAgent[agentID]
	out := make([]*Version, 0, len(list))
	for i := len(list) - 1; i >= 0; i-- {
		out = append(out, cloneVersion(list[i]))
	}
	return out
}

// DiffVersions computes F-212 structured diff between two version refs ("v1", "1", or ID).
func (s *Store) DiffVersions(agentID, fromRef, toRef string) (*DiffResult, error) {
	vFrom, ok := s.GetVersion(agentID, fromRef)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrVersionNotFound, fromRef)
	}
	vTo, ok := s.GetVersion(agentID, toRef)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrVersionNotFound, toRef)
	}
	return Diff(vFrom, vTo)
}

// EraseVersionContent implements F-214 tombstone erasure while keeping version_number & SHA256.
func (s *Store) EraseVersionContent(agentID string, versionNumber int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.findByNumberLocked(agentID, versionNumber)
	if v == nil {
		return ErrVersionNotFound
	}
	if v.Label == "live" || v.Label == "candidate" {
		return ErrCannotEraseActive
	}
	now := s.clock().UTC()
	v.Persona = ""
	v.Skills = nil
	v.PolicyDo = nil
	v.PolicyDont = nil
	v.PolicyAskFirst = nil
	v.AllowedDomains = nil
	v.UnparsedChunks = nil
	v.RawText = ""
	v.Note = ""
	v.ContentDeletedAt = &now
	return nil
}

// DeleteAgent removes all BrainVersions belonging to agentID (F-103 cascade delete).
func (s *Store) DeleteAgent(agentID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.byAgent, agentID)
	delete(s.liveVer, agentID)
	delete(s.candVer, agentID)
}

// Snapshot holds serializable Brain versions for persistence.
type Snapshot struct {
	ByAgent map[string][]*Version `json:"by_agent"`
	LiveVer map[string]int        `json:"live_ver"`
	CandVer map[string]int        `json:"cand_ver"`
}

// ExportSnapshot returns a deep copy of all stored Brain versions.
func (s *Store) ExportSnapshot() Snapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	snap := Snapshot{
		ByAgent: make(map[string][]*Version, len(s.byAgent)),
		LiveVer: make(map[string]int, len(s.liveVer)),
		CandVer: make(map[string]int, len(s.candVer)),
	}
	for k, list := range s.byAgent {
		cp := make([]*Version, len(list))
		for i, v := range list {
			cp[i] = cloneVersion(v)
		}
		snap.ByAgent[k] = cp
	}
	for k, v := range s.liveVer {
		snap.LiveVer[k] = v
	}
	for k, v := range s.candVer {
		snap.CandVer[k] = v
	}
	return snap
}

// ImportSnapshot restores persisted Brain versions.
func (s *Store) ImportSnapshot(snap Snapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if snap.ByAgent != nil {
		s.byAgent = snap.ByAgent
	}
	if snap.LiveVer != nil {
		s.liveVer = snap.LiveVer
	}
	if snap.CandVer != nil {
		s.candVer = snap.CandVer
	}
}

func (s *Store) getLiveLocked(agentID string) *Version {
	if num, ok := s.liveVer[agentID]; ok {
		if v := s.findByNumberLocked(agentID, num); v != nil {
			return v
		}
	}
	list := s.byAgent[agentID]
	if len(list) == 0 {
		return nil
	}
	return list[len(list)-1]
}

func (s *Store) findByNumberLocked(agentID string, num int) *Version {
	for _, v := range s.byAgent[agentID] {
		if v.VersionNumber == num {
			return v
		}
	}
	return nil
}

func cloneVersion(v *Version) *Version {
	if v == nil {
		return nil
	}
	cp := *v
	cp.Skills = append([]string(nil), v.Skills...)
	cp.PolicyDo = append([]string(nil), v.PolicyDo...)
	cp.PolicyDont = append([]string(nil), v.PolicyDont...)
	cp.PolicyAskFirst = append([]string(nil), v.PolicyAskFirst...)
	cp.AllowedDomains = append([]string(nil), v.AllowedDomains...)
	cp.UnparsedChunks = append([]string(nil), v.UnparsedChunks...)
	if v.ContentDeletedAt != nil {
		t := *v.ContentDeletedAt
		cp.ContentDeletedAt = &t
	}
	return &cp
}

func autonomyRank(lvl manifest.AutonomyLevel) (int, bool) {
	switch lvl {
	case manifest.AutonomyL0:
		return 0, true
	case manifest.AutonomyL1:
		return 1, true
	case manifest.AutonomyL2:
		return 2, true
	case manifest.AutonomyL3:
		return 3, true
	default:
		return -1, false
	}
}

func autonomyRankUnsafe(lvl manifest.AutonomyLevel) int {
	r, _ := autonomyRank(lvl)
	return r
}

func diffStringSlice(field string, before, after []string, addedIsRelax, removedIsRelax bool) []DiffLine {
	beforeSet := make(map[string]struct{}, len(before))
	for _, x := range before {
		beforeSet[x] = struct{}{}
	}
	afterSet := make(map[string]struct{}, len(after))
	for _, x := range after {
		afterSet[x] = struct{}{}
	}

	var out []DiffLine
	for _, x := range before {
		if _, ok := afterSet[x]; !ok {
			out = append(out, DiffLine{Field: field, Kind: "removed", Text: x, IsRelaxation: removedIsRelax})
		}
	}
	for _, x := range after {
		if _, ok := beforeSet[x]; !ok {
			out = append(out, DiffLine{Field: field, Kind: "added", Text: x, IsRelaxation: addedIsRelax})
		}
	}
	return out
}

func normalizeLines(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.TrimSpace(s)
}

func cleanSlice(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		t := strings.TrimSpace(s)
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

func cleanDomains(in []string) []string {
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
