// SPDX-License-Identifier: AGPL-3.0-only
// Package core assembly_ops implements F-121 block attachment & priority pinning,
// F-123 block config schema & GP-9 secret validation, F-124 platform guard immutability,
// F-125 full multi-error assembly validation + structural relaxation detection, and
// F-140 per-editor server-side working copies with 3-way rebase & atomic apply.
package core

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/lib/canonicaljson"
	"github.com/0xmhha/duckduck/internal/lib/queue"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/audit"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/auth"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/brain"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/marketplace"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

// ValidationIssue describes one error or warning discovered during F-125 validation.
type ValidationIssue struct {
	Code      string `json:"code"`
	Severity  string `json:"severity"` // "error" | "warning"
	BlockID   string `json:"block_id,omitempty"`
	Slot      string `json:"slot,omitempty"`
	Message   string `json:"message"`
	FixTarget string `json:"fix_target,omitempty"`
}

// AssemblyValidationReport holds ALL F-125 issues collected in one pass plus structural relaxation findings.
type AssemblyValidationReport struct {
	Valid         bool                      `json:"valid"`
	Issues        []ValidationIssue         `json:"issues"`
	Relaxed       bool                      `json:"relaxed"`
	RelaxFindings []brain.RelaxationFinding `json:"relax_findings,omitempty"`
	CheckedRules  int                       `json:"checked_rules,omitempty"`
}

// ProvidesConflict reports overlapping capability declarations between two blocks in the same slot (F-121).
type ProvidesConflict struct {
	Capability        string `json:"capability"`
	ExistingBlockID   string `json:"existing_block_id"`
	ExistingBlockName string `json:"existing_block_name"`
	Slot              string `json:"slot"`
}

// RebaseConflict describes a single overlapping edit or same-slot reorder conflict during F-140 3-way rebase.
type RebaseConflict struct {
	Kind    string `json:"kind"` // "block_edit" | "slot_reorder" | "duplicate_block_add" | "missing_base"
	BlockID string `json:"block_id,omitempty"`
	Slot    string `json:"slot,omitempty"`
	Reason  string `json:"reason"`
}

var sensitiveConfigKeys = map[string]bool{
	"api_key":        true,
	"apikey":         true,
	"password":       true,
	"passwd":         true,
	"secret":         true,
	"secret_value":   true,
	"client_secret":  true,
	"access_token":   true,
	"refresh_token":  true,
	"private_key":    true,
	"auth_token":     true,
	"bearer_token":   true,
	"webhook_secret": true,
	"token":          true,
}

func isPlatformGuardBlock(b RuntimeBlock) bool {
	if b.IsDefaultGuard {
		return true
	}
	check := func(raw string) bool {
		low := strings.ToLower(strings.TrimSpace(raw))
		if low == "" {
			return false
		}
		if low == "default-guard" || low == "default_guard" || low == "platform-guard" || low == "platform_guard" {
			return true
		}
		if strings.HasPrefix(low, "duckduck.platform/guard") || strings.HasPrefix(low, "platform-gp") {
			return true
		}
		for i := 1; i <= 8; i++ {
			gpDash := fmt.Sprintf("gp-%d", i)
			gpPlain := fmt.Sprintf("gp%d", i)
			if low == gpDash || low == gpPlain ||
				strings.HasPrefix(low, gpDash+":") || strings.HasPrefix(low, gpDash+"-") || strings.HasPrefix(low, gpDash+"_") ||
				strings.HasPrefix(low, "default-"+gpDash) {
				return true
			}
		}
		return false
	}
	return check(b.ID) || check(b.BlockID) || check(b.PluginID)
}

func isGuardSlot(rawSlot string) bool {
	switch manifest.Slot(strings.TrimSpace(rawSlot)) {
	case manifest.SlotIntakeGuard, manifest.SlotActionGuard, manifest.SlotResult, manifest.SlotRespond:
		return true
	}
	return strings.TrimSpace(rawSlot) == "respond_guard"
}

func isConditionWatchBlock(b RuntimeBlock) bool {
	if manifest.BlockKind(strings.TrimSpace(b.Kind)) != manifest.BlockKindTrigger {
		return false
	}
	if b.Config != nil {
		if tk, _ := b.Config["trigger_kind"].(string); strings.EqualFold(strings.TrimSpace(tk), "condition_watch") {
			return true
		}
		if k, _ := b.Config["kind"].(string); strings.EqualFold(strings.TrimSpace(k), "condition_watch") {
			return true
		}
		for _, watchKey := range []string{"watch_target", "condition_expr", "check_interval_secs", "max_duration_secs", "max_cost_krw", "unlimited"} {
			if _, has := b.Config[watchKey]; has {
				return true
			}
		}
	}
	low := strings.ToLower(b.BlockID + " " + b.ID)
	return strings.Contains(low, "condition-watch") || strings.Contains(low, "condition_watch") || strings.Contains(low, "price-watch-trigger")
}

func configInt(cfg map[string]any, key string) int {
	if cfg == nil {
		return 0
	}
	v, ok := cfg[key]
	if !ok || v == nil {
		return 0
	}
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case json.Number:
		n, _ := x.Int64()
		return int(n)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}

func configFloat(cfg map[string]any, key string) float64 {
	if cfg == nil {
		return 0
	}
	v, ok := cfg[key]
	if !ok || v == nil {
		return 0
	}
	switch x := v.(type) {
	case float64:
		return x
	case float32:
		return float64(x)
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case json.Number:
		f, _ := x.Float64()
		return f
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f
	default:
		return 0
	}
}

func configBool(cfg map[string]any, key string) bool {
	if cfg == nil {
		return false
	}
	v, ok := cfg[key]
	if !ok || v == nil {
		return false
	}
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return strings.EqualFold(strings.TrimSpace(x), "true")
	default:
		return false
	}
}

func stringSliceContains(items []string, needle string) bool {
	for _, it := range items {
		if strings.TrimSpace(it) == needle {
			return true
		}
	}
	return false
}

// scanBlockConfigSecrets inspects all string entries in b.Config via GP-9 (fail-closed if guard down)
// and local secret literal detection. Never returns or logs raw secret values.
func (s *Server) scanBlockConfigSecrets(ctx context.Context, wsID string, b RuntimeBlock) (status int, code string, msg string) {
	var allStrings []string
	if strings.TrimSpace(b.Name) != "" {
		allStrings = append(allStrings, b.Name)
	}
	if strings.TrimSpace(b.Description) != "" {
		allStrings = append(allStrings, b.Description)
	}

	localSecretHit := false
	var walk func(key string, v any)
	walk = func(key string, v any) {
		switch x := v.(type) {
		case string:
			trimmed := strings.TrimSpace(x)
			if trimmed == "" {
				return
			}
			allStrings = append(allStrings, trimmed)
			if detectConfigSecretLiteral(trimmed) {
				localSecretHit = true
			}
			lowKey := strings.ToLower(strings.TrimSpace(key))
			if sensitiveConfigKeys[lowKey] && !strings.HasPrefix(trimmed, "secret:") && !strings.HasPrefix(trimmed, "conn:") {
				localSecretHit = true
			}
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(k, x[k])
			}
		case []any:
			for _, elem := range x {
				walk(key, elem)
			}
		case []string:
			for _, elem := range x {
				walk(key, elem)
			}
		}
	}
	if len(b.Config) > 0 {
		walk("", b.Config)
	}

	if s.guardClient != nil && len(allStrings) > 0 {
		gpStatus, gpCode, gpMsg := s.checkSaveTimeGP9(ctx, wsID, strings.Join(allStrings, "\n"))
		if gpStatus != 0 {
			if gpCode == "guard_blocked" {
				return http.StatusBadRequest, "secret_in_config", "블록 설정에 민감정보 또는 비밀키가 포함되어 저장할 수 없어요."
			}
			return gpStatus, gpCode, gpMsg
		}
	}
	if localSecretHit {
		return http.StatusBadRequest, "secret_in_config", "블록 설정에 비밀키·토큰 등 민감정보를 직접 넣을 수 없어요. 외부 연결을 사용해 주세요."
	}
	return 0, "", ""
}

// lookupBlockSpec finds the matching manifest.BlockSpec for b in s.marketSvc (if any).
func lookupBlockSpec(b RuntimeBlock, mkt *marketplace.Service) (*marketplace.CatalogPlugin, *manifest.BlockSpec) {
	if mkt == nil || strings.TrimSpace(b.PluginID) == "" {
		return nil, nil
	}
	var (
		p  *marketplace.CatalogPlugin
		ok bool
	)
	if b.PluginVersion != "" {
		p, ok = mkt.GetPluginVersion(b.MarketName, b.PluginID, b.PluginVersion)
	}
	if !ok {
		p, ok = mkt.GetPlugin(b.PluginID)
	}
	if !ok || p == nil {
		return nil, nil
	}
	var matched *manifest.BlockSpec
	for i := range p.Manifest.Blocks {
		sp := &p.Manifest.Blocks[i]
		if (b.BlockID != "" && sp.ID == b.BlockID) || sp.ID == b.ID {
			matched = sp
			break
		}
		if matched == nil && string(sp.Kind) == strings.TrimSpace(b.Kind) {
			matched = sp
		}
	}
	return p, matched
}

// collectBlockPermissions gathers the normalized permission descriptors required by an enabled block.
func collectBlockPermissions(b RuntimeBlock, mkt *marketplace.Service) map[string]struct{} {
	perms := make(map[string]struct{})
	if !b.Enabled {
		return perms
	}
	for _, perm := range b.Permissions {
		if trimmed := strings.TrimSpace(perm); trimmed != "" {
			perms[trimmed] = struct{}{}
		}
	}
	if b.RequiresApproval {
		perms["requires_approval:"+b.ID] = struct{}{}
	}
	if b.Config != nil {
		if connID, ok := b.Config["connection_id"].(string); ok && strings.TrimSpace(connID) != "" {
			perms["connection:"+strings.TrimSpace(connID)] = struct{}{}
		}
		for _, dom := range extractStringSlice(b.Config["allowed_domains"]) {
			perms["network:"+strings.ToLower(dom)] = struct{}{}
		}
	}
	if p, sp := lookupBlockSpec(b, mkt); p != nil {
		for _, host := range p.Manifest.Permissions.NetworkDestinations {
			if h := strings.ToLower(strings.TrimSpace(host)); h != "" {
				perms["network:"+h] = struct{}{}
			}
		}
		for _, nr := range p.Manifest.Permissions.NetworkRules {
			if h := strings.ToLower(strings.TrimSpace(nr.Host)); h != "" {
				perms["network:"+h] = struct{}{}
			}
		}
		for _, sec := range p.Manifest.Permissions.Secrets {
			if sc := strings.TrimSpace(sec); sc != "" {
				perms["secret:"+sc] = struct{}{}
			}
		}
		for _, dc := range p.Manifest.Permissions.DataClasses {
			if dc == manifest.DataClassC2 || dc == manifest.DataClassC3 || dc == manifest.DataClassC4 {
				perms["data:"+string(dc)] = struct{}{}
			}
		}
		if sp != nil {
			for _, u := range sp.Uses {
				if trimmed := strings.TrimSpace(u); trimmed != "" {
					perms["use:"+trimmed] = struct{}{}
				}
			}
			for _, sd := range sp.ServiceDomains {
				if h := strings.ToLower(strings.TrimSpace(sd)); h != "" {
					perms["network:"+h] = struct{}{}
				}
			}
			if sp.ActionKind != "" && sp.ActionKind != manifest.ActionKindNone {
				perms["action:"+string(sp.ActionKind)] = struct{}{}
			}
			if sp.RiskTier == manifest.RiskTierReversibleWrite || sp.RiskTier == manifest.RiskTierIrreversibleWrite {
				perms["risk:"+string(sp.RiskTier)] = struct{}{}
			}
		}
	}
	return perms
}

func collectAssemblyPermissions(blocks []RuntimeBlock, mkt *marketplace.Service) map[string]struct{} {
	out := make(map[string]struct{})
	for _, b := range blocks {
		for k := range collectBlockPermissions(b, mkt) {
			out[k] = struct{}{}
		}
	}
	return out
}

func diffAssemblyPermissionRelaxations(prevBlocks, nextBlocks []RuntimeBlock, mkt *marketplace.Service) []brain.RelaxationFinding {
	prevPerms := collectAssemblyPermissions(prevBlocks, mkt)
	nextPerms := collectAssemblyPermissions(nextBlocks, mkt)

	var added []string
	for p := range nextPerms {
		if _, existed := prevPerms[p]; !existed {
			added = append(added, p)
		}
	}
	sort.Strings(added)

	findings := make([]brain.RelaxationFinding, 0, len(added))
	for _, perm := range added {
		findings = append(findings, brain.RelaxationFinding{
			Category: "permission_expanded",
			Field:    "blocks.permissions",
			Before:   "",
			After:    perm,
			Reason:   fmt.Sprintf("새 권한(%s)이 필요한 블록이 추가되거나 켜져 본인 재확인이 필요해요.", perm),
		})
	}
	return findings
}

func checkAssemblyRelaxation(ag *Agent, prevBlocks, nextBlocks []RuntimeBlock, mkt *marketplace.Service) []brain.RelaxationFinding {
	var findings []brain.RelaxationFinding
	autonomy := manifest.AutonomyL1
	if ag != nil && ag.AutonomyLevel.Valid() {
		autonomy = ag.AutonomyLevel
	}
	guardRel := brain.CheckStructuralRelaxation(
		brain.Content{AutonomyLevel: autonomy},
		brain.Content{AutonomyLevel: autonomy},
		blocksToGuardSummaries(prevBlocks),
		blocksToGuardSummaries(nextBlocks),
	)
	findings = append(findings, guardRel.Findings...)
	findings = append(findings, diffAssemblyPermissionRelaxations(prevBlocks, nextBlocks, mkt)...)
	return findings
}

// ValidateAssembly runs ALL F-125 validation rules in one pass (never stopping at the first error,
// AC-125-2) and computes structural relaxation findings vs the agent's current live blocks.
func (s *Server) ValidateAssembly(ctx context.Context, wsID string, ag *Agent, blocks []RuntimeBlock, baseRevID, targetLabel string) AssemblyValidationReport {
	issues := make([]ValidationIssue, 0)
	addIssue := func(iss ValidationIssue) {
		issues = append(issues, iss)
	}

	s.mu.RLock()
	slotUnavailable := s.slotTableUnavailable
	ed := s.slotTableEdition
	guardUnavailable := s.guardRulesUnavailable
	disableUserGuards := s.disableUserGuardBlocks
	wsConns := s.copyWorkspaceConnectionsLocked(wsID)
	var agentWebhookPaths []string
	var agentTriggerIDs []string
	if ag != nil {
		for _, tr := range s.triggers {
			if tr != nil && tr.WorkspaceID == wsID && tr.AgentID == ag.ID {
				agentTriggerIDs = append(agentTriggerIDs, tr.ID)
				if tr.WebhookPath != "" {
					agentWebhookPaths = append(agentWebhookPaths, tr.WebhookPath)
				}
			}
		}
	}
	s.mu.RUnlock()

	if len(ed.Slots) == 0 {
		ed = manifest.DefaultSlotTableEdition()
	}

	// Rule 1: Slot table availability (fail-closed, F-120).
	if slotUnavailable {
		addIssue(ValidationIssue{
			Code:      "slot_table_unavailable",
			Severity:  "error",
			Message:   "슬롯 호환 표를 불러올 수 없어 조립을 검증할 수 없어요.",
			FixTarget: "slot_table",
		})
	}

	// Rule 2a: Guard rules availability (fail-closed, F-124).
	if guardUnavailable {
		addIssue(ValidationIssue{
			Code:      "guard_rules_unavailable",
			Severity:  "error",
			Message:   "플랫폼 기본 가드 규칙을 확인할 수 없어 조립을 검증할 수 없어요.",
			FixTarget: "guard",
		})
	}

	agentID := ""
	if ag != nil {
		agentID = ag.ID
	}

	enabledModels := 0
	enabledChannels := 0
	seenSlotPluginBlock := make(map[string]bool)

	for _, b := range blocks {
		kind := manifest.BlockKind(strings.TrimSpace(b.Kind))
		normSlot := normalizeBlockSlot(b.Slot, kind)

		// Rule 1b: Slot-Kind table compatibility (reject record slot & invalid pairs).
		if !slotUnavailable {
			if err := validateBlockAgainstSlotTable(b, ed); err != nil {
				code := "invalid_slot_kind"
				if strings.TrimSpace(b.Slot) == string(manifest.SlotRecord) {
					code = "platform_only_slot"
				}
				addIssue(ValidationIssue{
					Code:      code,
					Severity:  "error",
					BlockID:   b.ID,
					Slot:      b.Slot,
					Message:   err.Error(),
					FixTarget: "block:" + b.ID,
				})
			}
		}

		// Rule 2b: Platform guard immutability & user guard rules (F-124, OD-112).
		if isPlatformGuardBlock(b) {
			addIssue(ValidationIssue{
				Code:      "platform_guard_immutable",
				Severity:  "error",
				BlockID:   b.ID,
				Slot:      b.Slot,
				Message:   "플랫폼 기본 가드(GP-1~GP-8)는 수정하거나 빼거나 바꿀 수 없어요.",
				FixTarget: "block:" + b.ID,
			})
		}
		if kind == manifest.BlockKindGuard {
			if !isGuardSlot(b.Slot) {
				addIssue(ValidationIssue{
					Code:      "guard_invalid_slot",
					Severity:  "error",
					BlockID:   b.ID,
					Slot:      b.Slot,
					Message:   "가드 블록은 입력·행동·결과·응답 가드 슬롯에만 꽂을 수 있어요.",
					FixTarget: "block:" + b.ID,
				})
			}
			if disableUserGuards {
				addIssue(ValidationIssue{
					Code:      "user_guard_blocks_disabled",
					Severity:  "error",
					BlockID:   b.ID,
					Slot:      b.Slot,
					Message:   "현재 설치본 설정(OD-112)에서는 사용자 가드 블록을 추가할 수 없어요.",
					FixTarget: "block:" + b.ID,
				})
			}
		}

		// Rule 3 counters: required enabled model & channel blocks.
		if b.Enabled {
			if kind == manifest.BlockKindModel {
				enabledModels++
			}
			if kind == manifest.BlockKindChannel {
				enabledChannels++
			}
		}

		// Rule 4: Duplicate (plugin_id, block_id) in the same slot (F-121 MUST NOT 1).
		effBlockID := strings.TrimSpace(b.BlockID)
		if effBlockID == "" {
			effBlockID = strings.TrimSpace(b.ID)
		}
		dupKey := string(normSlot) + "|" + strings.TrimSpace(b.PluginID) + "|" + effBlockID
		if effBlockID != "" {
			if seenSlotPluginBlock[dupKey] {
				addIssue(ValidationIssue{
					Code:      "duplicate_block_in_slot",
					Severity:  "error",
					BlockID:   b.ID,
					Slot:      b.Slot,
					Message:   fmt.Sprintf("같은 슬롯(%s)에 동일한 블록(%s/%s)을 중복으로 꽂을 수 없어요.", b.Slot, b.PluginID, effBlockID),
					FixTarget: "block:" + b.ID,
				})
			}
			seenSlotPluginBlock[dupKey] = true
		}

		// Rule 5: Plugin install, revocation, digest & per-agent consent check.
		pid := strings.TrimSpace(b.PluginID)
		if pid != "" && s.marketSvc != nil {
			if !strings.HasPrefix(pid, "duckduck.platform/") {
				if err := s.marketSvc.CanRollbackToVersion(b.MarketName, pid, b.PluginVersion); err != nil {
					addIssue(ValidationIssue{
						Code:      "plugin_revoked",
						Severity:  "error",
						BlockID:   b.ID,
						Slot:      b.Slot,
						Message:   fmt.Sprintf("플러그인 %q가 회수되었거나 일시 정지되어 사용할 수 없어요.", pid),
						FixTarget: "block:" + b.ID,
					})
				} else {
					chk := s.marketSvc.CheckPluginExecution(rpc.PluginCheckReq{
						WorkspaceID:  wsID,
						AgentID:      agentID,
						PluginID:     pid,
						MarketName:   b.MarketName,
						Version:      b.PluginVersion,
						PluginDigest: b.PluginDigest,
					})
					if !chk.Allowed {
						code := "plugin_check_failed"
						sev := "error"
						switch {
						case strings.Contains(chk.Reason, "revocation_list_stale"):
							code = "revocation_list_stale"
						case strings.Contains(chk.Reason, "digest_mismatch"):
							code = "plugin_digest_mismatch"
						case chk.Status == string(manifest.StatusRevoked) || chk.Status == string(manifest.StatusSuspended):
							code = "plugin_revoked"
						case strings.Contains(chk.Reason, "not installed"):
							code = "plugin_not_installed"
							if !b.Enabled {
								sev = "warning"
							}
						case strings.Contains(chk.Reason, "consent"):
							code = "plugin_consent_required"
							if !b.Enabled {
								sev = "warning"
							}
						}
						addIssue(ValidationIssue{
							Code:      code,
							Severity:  sev,
							BlockID:   b.ID,
							Slot:      b.Slot,
							Message:   fmt.Sprintf("플러그인 %q 실행 조건 확인 실패: %s", pid, chk.Reason),
							FixTarget: "block:" + b.ID,
						})
					}
				}
			} else if err := s.marketSvc.CanRollbackToVersion(b.MarketName, pid, b.PluginVersion); err != nil {
				addIssue(ValidationIssue{
					Code:      "plugin_revoked",
					Severity:  "error",
					BlockID:   b.ID,
					Slot:      b.Slot,
					Message:   fmt.Sprintf("플랫폼 플러그인 %q가 회수되어 사용할 수 없어요.", pid),
					FixTarget: "block:" + b.ID,
				})
			}
		}

		// Rule 6a: Config GP-9 & secret literal check (F-123).
		if gpStatus, gpCode, gpMsg := s.scanBlockConfigSecrets(ctx, wsID, b); gpStatus != 0 {
			addIssue(ValidationIssue{
				Code:      gpCode,
				Severity:  "error",
				BlockID:   b.ID,
				Slot:      b.Slot,
				Message:   gpMsg,
				FixTarget: "block:" + b.ID,
			})
		}

		// Rule 6b: Manifest ConfigSchema checks (required/options/min/max/sensitive).
		if _, sp := lookupBlockSpec(b, s.marketSvc); sp != nil && len(sp.ConfigSchema) > 0 {
			for _, field := range sp.ConfigSchema {
				val, has := b.Config[field.Key]
				if b.Enabled && field.Required && (!has || val == nil || strings.TrimSpace(fmt.Sprint(val)) == "") {
					addIssue(ValidationIssue{
						Code:      "config_required_missing",
						Severity:  "error",
						BlockID:   b.ID,
						Slot:      b.Slot,
						Message:   fmt.Sprintf("필수 설정 항목(%s)을 입력해 주세요.", field.Label),
						FixTarget: "block:" + b.ID + ":config:" + field.Key,
					})
					continue
				}
				if !has || val == nil {
					continue
				}
				if field.Kind == "sensitive" {
					if strVal, ok := val.(string); ok && strings.TrimSpace(strVal) != "" &&
						!strings.HasPrefix(strings.TrimSpace(strVal), "secret:") &&
						!strings.HasPrefix(strings.TrimSpace(strVal), "conn:") {
						addIssue(ValidationIssue{
							Code:      "secret_in_config",
							Severity:  "error",
							BlockID:   b.ID,
							Slot:      b.Slot,
							Message:   fmt.Sprintf("민감 설정 항목(%s)에는 비밀 값을 직접 저장할 수 없어요.", field.Label),
							FixTarget: "block:" + b.ID + ":config:" + field.Key,
						})
					}
				}
				if len(field.Options) > 0 {
					strVal := strings.TrimSpace(fmt.Sprint(val))
					if strVal != "" && !stringSliceContains(field.Options, strVal) {
						addIssue(ValidationIssue{
							Code:      "config_invalid_option",
							Severity:  "error",
							BlockID:   b.ID,
							Slot:      b.Slot,
							Message:   fmt.Sprintf("설정 항목(%s)의 값이 허용 목록에 없어요.", field.Label),
							FixTarget: "block:" + b.ID + ":config:" + field.Key,
						})
					}
				}
				if field.Min != nil || field.Max != nil {
					num := configFloat(b.Config, field.Key)
					if field.Min != nil && num < *field.Min {
						addIssue(ValidationIssue{
							Code:      "config_out_of_range",
							Severity:  "error",
							BlockID:   b.ID,
							Slot:      b.Slot,
							Message:   fmt.Sprintf("설정 항목(%s)은 최소 %.0f 이상이어야 해요.", field.Label, *field.Min),
							FixTarget: "block:" + b.ID + ":config:" + field.Key,
						})
					}
					if field.Max != nil && num > *field.Max {
						addIssue(ValidationIssue{
							Code:      "config_out_of_range",
							Severity:  "error",
							BlockID:   b.ID,
							Slot:      b.Slot,
							Message:   fmt.Sprintf("설정 항목(%s)은 최대 %.0f 이하여야 해요.", field.Label, *field.Max),
							FixTarget: "block:" + b.ID + ":config:" + field.Key,
						})
					}
				}
			}
		}

		// Rule 6c: External connection_id workspace ownership & OD-28 AllowedAgentIDs check.
		if b.Config != nil {
			if connID, ok := b.Config["connection_id"].(string); ok && strings.TrimSpace(connID) != "" {
				cid := strings.TrimSpace(connID)
				conn := wsConns[cid]
				if conn == nil {
					addIssue(ValidationIssue{
						Code:      "connection_not_found",
						Severity:  "error",
						BlockID:   b.ID,
						Slot:      b.Slot,
						Message:   "지정한 외부 연결을 이 작업 공간에서 찾을 수 없어요.",
						FixTarget: "block:" + b.ID + ":config:connection_id",
					})
				} else {
					if b.Enabled && conn.Status != "connected" {
						addIssue(ValidationIssue{
							Code:      "connection_not_connected",
							Severity:  "error",
							BlockID:   b.ID,
							Slot:      b.Slot,
							Message:   "지정한 외부 연결이 활성 상태가 아니에요.",
							FixTarget: "block:" + b.ID + ":config:connection_id",
						})
					}
					if len(conn.AllowedAgentIDs) > 0 && agentID != "" && !stringSliceContains(conn.AllowedAgentIDs, agentID) {
						addIssue(ValidationIssue{
							Code:      "connection_agent_not_allowed",
							Severity:  "error",
							BlockID:   b.ID,
							Slot:      b.Slot,
							Message:   "이 에이전트는 지정한 외부 연결을 사용할 수 있도록 허용되지 않았어요 (OD-28).",
							FixTarget: "block:" + b.ID + ":config:connection_id",
						})
					}
				}
			}
		}

		// Rule 6d: Schedule block cron_expr validation (F-302 >= 5m interval).
		if kind == manifest.BlockKindTrigger && b.Config != nil {
			if rawCron, ok := b.Config["cron_expr"].(string); ok && strings.TrimSpace(rawCron) != "" {
				tz, _ := b.Config["timezone"].(string)
				loc, tzErr := ResolveTriggerLocation(tz)
				if tzErr != nil {
					addIssue(ValidationIssue{
						Code:      "invalid_schedule_timezone",
						Severity:  "error",
						BlockID:   b.ID,
						Slot:      b.Slot,
						Message:   tzErr.Error(),
						FixTarget: "block:" + b.ID + ":config:timezone",
					})
				} else {
					sched, pErr := queue.ParseCron(strings.TrimSpace(rawCron))
					if pErr != nil {
						addIssue(ValidationIssue{
							Code:      "invalid_cron_expr",
							Severity:  "error",
							BlockID:   b.ID,
							Slot:      b.Slot,
							Message:   fmt.Sprintf("예약 표현식이 올바르지 않아요: %v", pErr),
							FixTarget: "block:" + b.ID + ":config:cron_expr",
						})
					} else if iErr := ValidateScheduleInterval(sched, loc); iErr != nil {
						addIssue(ValidationIssue{
							Code:      "schedule_interval_too_short",
							Severity:  "error",
							BlockID:   b.ID,
							Slot:      b.Slot,
							Message:   iErr.Error(),
							FixTarget: "block:" + b.ID + ":config:cron_expr",
						})
					}
				}
			}
		}

		// Rule 6e: Condition-watch block 3 mandatory caps (F-304, C-04, no unlimited).
		if isConditionWatchBlock(b) && (b.Enabled || len(b.Config) > 0) {
			if configBool(b.Config, "unlimited") {
				addIssue(ValidationIssue{
					Code:      "condition_watch_unlimited_forbidden",
					Severity:  "error",
					BlockID:   b.ID,
					Slot:      b.Slot,
					Message:   "조건 감시는 무제한 설정을 허용하지 않아요. 감시 기간·확인 주기·비용 상한을 모두 지정해 주세요.",
					FixTarget: "block:" + b.ID,
				})
			} else {
				checkInterval := configInt(b.Config, "check_interval_secs")
				maxDur := configInt(b.Config, "max_duration_secs")
				maxCost := configFloat(b.Config, "max_cost_krw")
				reqBrowser := configBool(b.Config, "require_logged_in_browser") || configBool(b.Config, "browser_mode")
				if err := ValidateConditionWatchCaps(checkInterval, maxDur, maxCost, reqBrowser); err != nil {
					addIssue(ValidationIssue{
						Code:      "invalid_condition_watch_caps",
						Severity:  "error",
						BlockID:   b.ID,
						Slot:      b.Slot,
						Message:   err.Error(),
						FixTarget: "block:" + b.ID,
					})
				}
			}
		}

		// Rule 7: Self-trigger loop check (SR-29).
		if b.Enabled && agentID != "" && b.Config != nil {
			selfLoop := false
			for _, k := range []string{"target_agent_id", "source_agent_id", "trigger_agent_id", "webhook_target_agent_id"} {
				if v, ok := b.Config[k].(string); ok && strings.TrimSpace(v) == agentID {
					selfLoop = true
					break
				}
			}
			if !selfLoop && configBool(b.Config, "self_trigger") {
				selfLoop = true
			}
			if !selfLoop {
				if tid, ok := b.Config["webhook_trigger_id"].(string); ok && strings.TrimSpace(tid) != "" && stringSliceContains(agentTriggerIDs, strings.TrimSpace(tid)) {
					selfLoop = true
				}
			}
			if !selfLoop {
				for _, uk := range []string{"webhook_url", "target_url", "endpoint", "url"} {
					rawURL, _ := b.Config[uk].(string)
					if rawURL == "" {
						continue
					}
					for _, wp := range agentWebhookPaths {
						if wp != "" && strings.Contains(rawURL, wp) {
							selfLoop = true
							break
						}
					}
					for _, tid := range agentTriggerIDs {
						if tid != "" && strings.Contains(rawURL, "/webhooks/"+tid) {
							selfLoop = true
							break
						}
					}
					if selfLoop {
						break
					}
				}
			}
			if selfLoop {
				addIssue(ValidationIssue{
					Code:      "self_trigger_loop",
					Severity:  "error",
					BlockID:   b.ID,
					Slot:      b.Slot,
					Message:   "에이전트가 자기 자신을 다시 깨우는 순환 트리거 구성은 허용되지 않어요.",
					FixTarget: "block:" + b.ID,
				})
			}
		}
	}

	// Rule 3: Required enabled model & channel blocks (when len(blocks) > 0).
	if len(blocks) > 0 {
		if enabledModels == 0 {
			addIssue(ValidationIssue{
				Code:      "missing_model_block",
				Severity:  "error",
				Slot:      string(manifest.SlotThink),
				Message:   "켜진 언어 모델(model) 블록이 최소 1개 필요해요.",
				FixTarget: "slot:think",
			})
		}
		if enabledChannels == 0 {
			addIssue(ValidationIssue{
				Code:      "missing_channel_block",
				Severity:  "error",
				Slot:      string(manifest.SlotRespond),
				Message:   "켜진 응답 채널(channel) 블록이 최소 1개 필요해요.",
				FixTarget: "slot:respond",
			})
		}
	}

	// Rule 8: Base revision match check.
	if baseRevID != "" && ag != nil && ag.LatestRevisionID != "" && baseRevID != ag.LatestRevisionID {
		addIssue(ValidationIssue{
			Code:      "base_revision_mismatch",
			Severity:  "error",
			Message:   "최신 조립 버전이 바뀌었어요. 변경 내용을 확인하고 다시 맞춰 주세요.",
			FixTarget: "revision:" + ag.LatestRevisionID,
		})
	}

	// Rule 9: Structural relaxation check vs live blocks (F-125 #12).
	var relaxFindings []brain.RelaxationFinding
	if ag != nil {
		relaxFindings = checkAssemblyRelaxation(ag, ag.Blocks, blocks, s.marketSvc)
	}

	valid := true
	for _, iss := range issues {
		if iss.Severity == "error" {
			valid = false
			break
		}
	}

	return AssemblyValidationReport{
		Valid:         valid,
		Issues:        issues,
		Relaxed:       len(relaxFindings) > 0,
		RelaxFindings: relaxFindings,
		CheckedRules:  9,
	}
}

// handleValidateAssembly validates a proposed or working-copy assembly (F-125) and records
// an assembly_validated audit event containing ZERO config values.
func (s *Server) handleValidateAssembly(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermRead) {
		return
	}
	ag, ok := s.getWorkspaceAgent(ra.wsID, agentID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}

	var req struct {
		Blocks         []RuntimeBlock `json:"blocks,omitempty"`
		BaseRevisionID string         `json:"base_revision_id,omitempty"`
		TargetLabel    string         `json:"target_label,omitempty"`
	}
	_ = decodeJSON(r, &req)

	blocks := req.Blocks
	baseRevID := strings.TrimSpace(req.BaseRevisionID)
	if blocks == nil {
		s.mu.RLock()
		wc := s.workingCopies[workingCopyKey(ra.wsID, agentID, ra.principal.AccountID)]
		if wc != nil {
			blocks = cloneBlocks(wc.Blocks)
			if baseRevID == "" {
				baseRevID = wc.BaseRevisionID
			}
		} else {
			blocks = cloneBlocks(ag.Blocks)
		}
		s.mu.RUnlock()
	}

	rep := s.ValidateAssembly(r.Context(), ra.wsID, ag, blocks, baseRevID, strings.TrimSpace(req.TargetLabel))

	resLabel := "ok"
	if !rep.Valid {
		resLabel = "denied"
	}
	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "assembly_validated",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + agentID, fmt.Sprintf("issues:%d", len(rep.Issues))},
		Result:         resLabel,
	})

	writeJSON(w, http.StatusOK, rep)
}

// workingCopyKey uniquely scopes an F-140 D-28 assembly working copy to (workspace, agent, editor).
func workingCopyKey(wsID, agentID, editorID string) string {
	return wsID + ":" + agentID + ":" + editorID
}

func (s *Server) hasOtherActiveEditorsLocked(wsID, agentID, editorID string) bool {
	for _, wc := range s.workingCopies {
		if wc != nil && wc.WorkspaceID == wsID && wc.AgentID == agentID && wc.EditorAccountID != editorID {
			return true
		}
	}
	return false
}

func countBlockDiffs(baseBlocks, nextBlocks []RuntimeBlock) int {
	baseByID := make(map[string]RuntimeBlock, len(baseBlocks))
	for _, b := range baseBlocks {
		baseByID[b.ID] = b
	}
	nextByID := make(map[string]RuntimeBlock, len(nextBlocks))
	diffs := 0
	for _, b := range nextBlocks {
		nextByID[b.ID] = b
		prev, existed := baseByID[b.ID]
		if !existed {
			diffs++
			continue
		}
		if !blockContentEqual(prev, b) || prev.Priority != b.Priority {
			diffs++
		}
	}
	for id := range baseByID {
		if _, kept := nextByID[id]; !kept {
			diffs++
		}
	}
	return diffs
}

func cloneWorkingCopy(wc *AssemblyWorkingCopy) *AssemblyWorkingCopy {
	if wc == nil {
		return nil
	}
	cp := *wc
	cp.Blocks = cloneBlocks(wc.Blocks)
	if wc.ExpiryWarnedAt != nil {
		t := *wc.ExpiryWarnedAt
		cp.ExpiryWarnedAt = &t
	}
	return &cp
}

func workingCopyResponsePayload(wc *AssemblyWorkingCopy, ag *Agent, otherEditorsActive bool) map[string]any {
	latestRevNum := ag.LiveRevisionNumber
	if lr, ok := findRevision(ag.Revisions, ag.LatestRevisionID); ok {
		latestRevNum = lr.RevisionNumber
	}
	if wc == nil {
		return map[string]any{
			"exists":                 false,
			"working_copy":           nil,
			"agent_id":               ag.ID,
			"base_revision_id":       ag.LatestRevisionID,
			"base_revision_number":   latestRevNum,
			"blocks":                 cloneBlocks(ag.Blocks),
			"change_count":           0,
			"conflict":               false,
			"latest_revision_id":     ag.LatestRevisionID,
			"latest_revision_number": latestRevNum,
			"other_editors_active":   otherEditorsActive,
		}
	}
	conflict := wc.BaseRevisionID != "" && ag.LatestRevisionID != "" && wc.BaseRevisionID != ag.LatestRevisionID
	return map[string]any{
		"exists":                 true,
		"working_copy":           wc,
		"id":                     wc.ID,
		"workspace_id":           wc.WorkspaceID,
		"agent_id":               wc.AgentID,
		"editor_account_id":      wc.EditorAccountID,
		"base_revision_id":       wc.BaseRevisionID,
		"base_revision_number":   wc.BaseRevisionNum,
		"blocks":                 wc.Blocks,
		"change_count":           wc.ChangeCount,
		"last_touched_at":        wc.LastTouchedAt.UTC().Format(time.RFC3339),
		"updated_at":             wc.LastTouchedAt.UTC().Format(time.RFC3339),
		"delete_after":           wc.DeleteAfter.UTC().Format(time.RFC3339),
		"conflict":               conflict,
		"latest_revision_id":     ag.LatestRevisionID,
		"latest_revision_number": latestRevNum,
		"other_editors_active":   otherEditorsActive,
	}
}

// handleGetWorkingCopy returns the caller's own F-140 D-28 assembly working copy plus other_editors_active.
func (s *Server) handleGetWorkingCopy(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermRead) {
		return
	}
	ag, ok := s.getWorkspaceAgent(ra.wsID, agentID)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}

	s.mu.RLock()
	wc := cloneWorkingCopy(s.workingCopies[workingCopyKey(ra.wsID, agentID, ra.principal.AccountID)])
	otherEditors := s.hasOtherActiveEditorsLocked(ra.wsID, agentID, ra.principal.AccountID)
	s.mu.RUnlock()

	writeJSON(w, http.StatusOK, workingCopyResponsePayload(wc, ag, otherEditors))
}

// handleSaveWorkingCopy persists the editor's D-28 assembly draft after scanning all config strings via GP-9.
func (s *Server) handleSaveWorkingCopy(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	var req struct {
		Blocks         []RuntimeBlock `json:"blocks"`
		BaseRevisionID string         `json:"base_revision_id,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	// Verify agent exists before scanning.
	if _, ok := s.getWorkspaceAgent(ra.wsID, agentID); !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}

	// F-123 / GP-9: Zero secrets may enter server-side working copies.
	for _, blk := range req.Blocks {
		if gpStatus, gpCode, gpMsg := s.scanBlockConfigSecrets(r.Context(), ra.wsID, blk); gpStatus != 0 {
			writeError(w, gpStatus, gpCode, gpMsg)
			return
		}
	}

	now := s.clock().UTC()
	s.mu.Lock()
	ag, ok := s.agents[agentID]
	if !ok || ag == nil || ag.WorkspaceID != ra.wsID || ag.State == "deleting" {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	if s.workingCopies == nil {
		s.workingCopies = make(map[string]*AssemblyWorkingCopy)
	}
	key := workingCopyKey(ra.wsID, agentID, ra.principal.AccountID)
	existing := s.workingCopies[key]

	baseRevID := strings.TrimSpace(req.BaseRevisionID)
	if baseRevID == "" && existing != nil && existing.BaseRevisionID != "" {
		baseRevID = existing.BaseRevisionID
	}
	if baseRevID == "" {
		baseRevID = ag.LatestRevisionID
		if baseRevID == "" {
			baseRevID = ag.LiveRevisionID
		}
	}
	baseRevNum := ag.LiveRevisionNumber
	baseBlocks := ag.Blocks
	if br, found := findRevision(ag.Revisions, baseRevID); found {
		baseRevNum = br.RevisionNumber
		baseBlocks = br.Blocks
	}

	wcID := newCoreID("awc")
	if existing != nil && existing.ID != "" {
		wcID = existing.ID
	}
	blocksCopy := cloneBlocks(req.Blocks)
	wc := &AssemblyWorkingCopy{
		ID:              wcID,
		WorkspaceID:     ra.wsID,
		AgentID:         agentID,
		EditorAccountID: ra.principal.AccountID,
		BaseRevisionID:  baseRevID,
		BaseRevisionNum: baseRevNum,
		Blocks:          blocksCopy,
		ChangeCount:     countBlockDiffs(baseBlocks, blocksCopy),
		LastTouchedAt:   now,
		ExpiryWarnedAt:  nil,
		DeleteAfter:     now.Add(30 * 24 * time.Hour),
	}
	s.workingCopies[key] = wc
	_ = s.saveSnapshotLocked()
	wcCopy := cloneWorkingCopy(wc)
	agCopy := cloneAgent(ag)
	otherEditors := s.hasOtherActiveEditorsLocked(ra.wsID, agentID, ra.principal.AccountID)
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, workingCopyResponsePayload(wcCopy, agCopy, otherEditors))
}

// handleDiscardWorkingCopy removes the caller's D-28 assembly draft.
func (s *Server) handleDiscardWorkingCopy(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	if _, ok := s.getWorkspaceAgent(ra.wsID, agentID); !ok {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}

	s.mu.Lock()
	key := workingCopyKey(ra.wsID, agentID, ra.principal.AccountID)
	_, existed := s.workingCopies[key]
	delete(s.workingCopies, key)
	_ = s.saveSnapshotLocked()
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"discarded": true,
		"existed":   existed,
		"agent_id":  agentID,
	})
}

func blockProvidesSet(b RuntimeBlock, mkt *marketplace.Service) map[string]struct{} {
	out := make(map[string]struct{})
	if _, sp := lookupBlockSpec(b, mkt); sp != nil {
		for _, capName := range sp.Provides {
			if c := strings.ToLower(strings.TrimSpace(capName)); c != "" {
				out[c] = struct{}{}
			}
		}
	}
	if b.Config != nil {
		for _, capName := range extractStringSlice(b.Config["provides"]) {
			if c := strings.ToLower(strings.TrimSpace(capName)); c != "" {
				out[c] = struct{}{}
			}
		}
	}
	return out
}

// handleAddWorkingCopyBlock implements F-121 block attachment onto the caller's working copy:
// validates against SlotTableEdition, rejects duplicate (plugin_id, block_id) in the same slot,
// fails closed on revoked/uninstalled plugins, pins plugin version/digest/market, assigns
// Priority = max(slot)+1 ignoring priority hints (logging plugin_order_request_ignored),
// and reports provides_conflicts, needs_consent, and introduces_new_permissions.
func (s *Server) handleAddWorkingCopyBlock(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	var req struct {
		PluginID      string         `json:"plugin_id,omitempty"`
		MarketName    string         `json:"market_name,omitempty"`
		PluginVersion string         `json:"plugin_version,omitempty"`
		BlockID       string         `json:"block_id,omitempty"`
		ID            string         `json:"id,omitempty"`
		Name          string         `json:"name,omitempty"`
		Description   string         `json:"description,omitempty"`
		Kind          string         `json:"kind,omitempty"`
		Slot          string         `json:"slot,omitempty"`
		Priority      int            `json:"priority,omitempty"`
		PriorityHint  int            `json:"priority_hint,omitempty"`
		OrderHint     int            `json:"order_hint,omitempty"`
		Enabled       *bool          `json:"enabled,omitempty"`
		IsDefault     bool           `json:"is_default_guard,omitempty"`
		Permissions   []string       `json:"permissions,omitempty"`
		Config        map[string]any `json:"config,omitempty"`
		Block         *RuntimeBlock  `json:"block,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", err.Error())
		return
	}

	var blk RuntimeBlock
	passedPriorityHint := req.Priority != 0 || req.PriorityHint != 0 || req.OrderHint != 0
	if req.Block != nil {
		blk = *req.Block
		if blk.Priority != 0 {
			passedPriorityHint = true
		}
		if blk.Config != nil {
			blk.Config = cloneAnyMap(blk.Config)
		}
		if blk.Permissions != nil {
			blk.Permissions = append([]string(nil), blk.Permissions...)
		}
	} else {
		enabled := true
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		blk = RuntimeBlock{
			ID:             strings.TrimSpace(req.ID),
			BlockID:        strings.TrimSpace(req.BlockID),
			PluginID:       strings.TrimSpace(req.PluginID),
			MarketName:     strings.TrimSpace(req.MarketName),
			PluginVersion:  strings.TrimSpace(req.PluginVersion),
			Name:           strings.TrimSpace(req.Name),
			Description:    strings.TrimSpace(req.Description),
			Kind:           strings.TrimSpace(req.Kind),
			Slot:           strings.TrimSpace(req.Slot),
			Enabled:        enabled,
			IsDefaultGuard: req.IsDefault,
			Permissions:    append([]string(nil), req.Permissions...),
			Config:         cloneAnyMap(req.Config),
		}
	}
	if blk.Config != nil {
		for _, hintKey := range []string{"priority", "priority_hint", "order_hint"} {
			if v, ok := blk.Config[hintKey]; ok && v != nil && fmt.Sprint(v) != "0" && fmt.Sprint(v) != "" {
				passedPriorityHint = true
			}
		}
	}

	s.mu.RLock()
	slotUnavailable := s.slotTableUnavailable
	ed := s.slotTableEdition
	guardUnavailable := s.guardRulesUnavailable
	disableUserGuards := s.disableUserGuardBlocks
	agCheck := s.agents[agentID]
	agExists := agCheck != nil && agCheck.WorkspaceID == ra.wsID && agCheck.State != "deleting"
	s.mu.RUnlock()

	if !agExists {
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	if slotUnavailable {
		writeError(w, http.StatusServiceUnavailable, "slot_table_unavailable", "슬롯 호환 표를 불러올 수 없어 블록을 추가할 수 없어요.")
		return
	}
	if len(ed.Slots) == 0 {
		ed = manifest.DefaultSlotTableEdition()
	}

	// Check plugin availability, revocation, installation, and pin version/digest/market (fail-closed).
	needsConsent := false
	pid := strings.TrimSpace(blk.PluginID)
	if pid != "" && s.marketSvc != nil {
		if err := s.marketSvc.CanRollbackToVersion(blk.MarketName, pid, blk.PluginVersion); err != nil {
			writeError(w, http.StatusConflict, "plugin_revoked", "회수되었거나 일시 정지된 플러그인 블록은 꽂을 수 없어요.")
			return
		}
		var (
			p  *marketplace.CatalogPlugin
			ok bool
		)
		if blk.PluginVersion != "" {
			p, ok = s.marketSvc.GetPluginVersion(blk.MarketName, pid, blk.PluginVersion)
		}
		if !ok {
			p, ok = s.marketSvc.GetPlugin(pid)
		}
		if p != nil && (p.Status == manifest.StatusRevoked || p.Status == manifest.StatusSuspended) {
			writeError(w, http.StatusConflict, "plugin_revoked", "회수되었거나 일시 정지된 플러그인 블록은 꽂을 수 없어요.")
			return
		}

		if !strings.HasPrefix(pid, "duckduck.platform/") {
			if !ok || p == nil {
				writeError(w, http.StatusNotFound, "plugin_not_found", "플러그인 정보를 찾을 수 없어요.")
				return
			}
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
				case strings.Contains(chk.Reason, "revocation_list_stale"):
					writeError(w, http.StatusServiceUnavailable, "revocation_list_stale", "회수 목록이 최신 상태가 아니어서 플러그인 블록을 추가할 수 없어요.")
					return
				case chk.Status == string(manifest.StatusRevoked) || chk.Status == string(manifest.StatusSuspended) || strings.Contains(chk.Reason, "digest_mismatch"):
					writeError(w, http.StatusConflict, "plugin_revoked", "플러그인 검증에 실패해 블록을 추가할 수 없어요: "+chk.Reason)
					return
				case strings.Contains(chk.Reason, "not installed"):
					writeError(w, http.StatusConflict, "plugin_not_installed", "워크스페이스에 설치되지 않은 플러그인은 꽂을 수 없어요.")
					return
				case strings.Contains(chk.Reason, "consent"):
					needsConsent = true
				default:
					writeError(w, http.StatusConflict, "plugin_check_failed", chk.Reason)
					return
				}
			}
			// Pin installed version, digest, and market from workspace install / catalog.
			for _, inst := range s.marketSvc.InstalledPlugins(ra.wsID) {
				if inst != nil && inst.PluginID == pid && (blk.PluginVersion == "" || inst.Version == blk.PluginVersion) {
					blk.PluginVersion = inst.Version
					blk.PluginDigest = inst.DigestSHA256
					blk.MarketName = inst.MarketName
					break
				}
			}
		}

		if p != nil {
			if blk.MarketName == "" {
				blk.MarketName = p.MarketName
			}
			if blk.PluginVersion == "" {
				blk.PluginVersion = p.Manifest.Version
			}
			if blk.PluginDigest == "" {
				blk.PluginDigest = p.DigestSHA256
			}
			// Populate missing metadata from matching manifest.BlockSpec.
			var matched *manifest.BlockSpec
			for i := range p.Manifest.Blocks {
				sp := &p.Manifest.Blocks[i]
				if blk.BlockID != "" && sp.ID == blk.BlockID {
					matched = sp
					break
				}
			}
			if matched == nil && len(p.Manifest.Blocks) == 1 {
				matched = &p.Manifest.Blocks[0]
			}
			if matched != nil {
				if blk.BlockID == "" {
					blk.BlockID = matched.ID
				}
				if blk.Name == "" {
					blk.Name = matched.Name
				}
				if blk.Description == "" {
					blk.Description = matched.Description
				}
				if blk.Kind == "" {
					blk.Kind = string(matched.Kind)
				}
				if blk.Slot == "" {
					blk.Slot = string(matched.Slot)
				}
				if matched.ActionKind != "" && matched.ActionKind != manifest.ActionKindNone {
					blk.RequiresApproval = true
				}
			}
		}
	}

	if blk.ID == "" {
		blk.ID = newCoreID("blk")
	}
	if blk.BlockID == "" {
		blk.BlockID = blk.ID
	}
	if blk.Name == "" {
		blk.Name = blk.BlockID
	}

	// Guard immutability & OD-112 checks.
	if isPlatformGuardBlock(blk) {
		writeError(w, http.StatusBadRequest, "platform_guard_immutable", "플랫폼 기본 가드는 추가하거나 수정할 수 없어요.")
		return
	}
	if manifest.BlockKind(strings.TrimSpace(blk.Kind)) == manifest.BlockKindGuard {
		if guardUnavailable {
			writeError(w, http.StatusServiceUnavailable, "guard_rules_unavailable", "기본 가드 규칙을 확인할 수 없어 가드 블록을 추가할 수 없어요.")
			return
		}
		if disableUserGuards {
			writeError(w, http.StatusBadRequest, "user_guard_blocks_disabled", "현재 설치본 설정(OD-112)에서는 사용자 가드 블록을 추가할 수 없어요.")
			return
		}
	}

	// Validate against versioned F-120 SlotTableEdition.
	if err := validateBlockAgainstSlotTable(blk, ed); err != nil {
		code := "invalid_slot_kind"
		if strings.TrimSpace(blk.Slot) == string(manifest.SlotRecord) {
			code = "platform_only_slot"
		}
		writeError(w, http.StatusBadRequest, code, err.Error())
		return
	}

	// Scan config strings via GP-9 + secret literal detector before storing into working copy.
	if gpStatus, gpCode, gpMsg := s.scanBlockConfigSecrets(r.Context(), ra.wsID, blk); gpStatus != 0 {
		writeError(w, gpStatus, gpCode, gpMsg)
		return
	}

	now := s.clock().UTC()
	newNormSlot := normalizeBlockSlot(blk.Slot, manifest.BlockKind(strings.TrimSpace(blk.Kind)))
	newProvides := blockProvidesSet(blk, s.marketSvc)

	s.mu.Lock()
	ag := s.agents[agentID]
	if ag == nil || ag.WorkspaceID != ra.wsID || ag.State == "deleting" {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	if s.workingCopies == nil {
		s.workingCopies = make(map[string]*AssemblyWorkingCopy)
	}
	key := workingCopyKey(ra.wsID, agentID, ra.principal.AccountID)
	wc := s.workingCopies[key]
	var curBlocks []RuntimeBlock
	baseRevID := ag.LatestRevisionID
	if baseRevID == "" {
		baseRevID = ag.LiveRevisionID
	}
	baseRevNum := ag.LiveRevisionNumber
	wcID := newCoreID("awc")
	if wc != nil {
		curBlocks = cloneBlocks(wc.Blocks)
		if wc.BaseRevisionID != "" {
			baseRevID = wc.BaseRevisionID
			baseRevNum = wc.BaseRevisionNum
		}
		if wc.ID != "" {
			wcID = wc.ID
		}
	} else {
		curBlocks = cloneBlocks(ag.Blocks)
	}

	// Reject duplicate (plugin_id, block_id) in the same normalized slot (F-121 MUST NOT 1)
	// and compute max(slot)+1 priority plus provides_conflicts.
	maxPrio := 0
	providesConflicts := make([]ProvidesConflict, 0)
	for _, ex := range curBlocks {
		exSlot := normalizeBlockSlot(ex.Slot, manifest.BlockKind(strings.TrimSpace(ex.Kind)))
		if exSlot != newNormSlot {
			continue
		}
		exBlockID := strings.TrimSpace(ex.BlockID)
		if exBlockID == "" {
			exBlockID = strings.TrimSpace(ex.ID)
		}
		if strings.TrimSpace(ex.PluginID) == strings.TrimSpace(blk.PluginID) && exBlockID == strings.TrimSpace(blk.BlockID) {
			s.mu.Unlock()
			writeError(w, http.StatusConflict, "duplicate_block_in_slot", "같은 슬롯에 동일한 블록이 이미 꽂혀 있어요.")
			return
		}
		if ex.Priority > maxPrio {
			maxPrio = ex.Priority
		}
		if len(newProvides) > 0 {
			exProvides := blockProvidesSet(ex, s.marketSvc)
			for capName := range newProvides {
				if _, overlap := exProvides[capName]; overlap {
					providesConflicts = append(providesConflicts, ProvidesConflict{
						Capability:        capName,
						ExistingBlockID:   ex.ID,
						ExistingBlockName: ex.Name,
						Slot:              ex.Slot,
					})
				}
			}
		}
	}

	// Strictly assign Priority = max(slot) + 1 (ignoring any caller/manifest priority hint).
	blk.Priority = maxPrio + 1

	// Detect whether this newly attached block introduces any new permissions vs live agent blocks.
	nextBlocks := append(curBlocks, blk)
	permDiffs := diffAssemblyPermissionRelaxations(ag.Blocks, nextBlocks, s.marketSvc)
	newPerms := make([]string, 0, len(permDiffs))
	for _, f := range permDiffs {
		newPerms = append(newPerms, f.After)
	}
	introducesNewPerms := len(newPerms) > 0

	baseBlocks := ag.Blocks
	if br, found := findRevision(ag.Revisions, baseRevID); found {
		baseBlocks = br.Blocks
	}
	nextWC := &AssemblyWorkingCopy{
		ID:              wcID,
		WorkspaceID:     ra.wsID,
		AgentID:         agentID,
		EditorAccountID: ra.principal.AccountID,
		BaseRevisionID:  baseRevID,
		BaseRevisionNum: baseRevNum,
		Blocks:          nextBlocks,
		ChangeCount:     countBlockDiffs(baseBlocks, nextBlocks),
		LastTouchedAt:   now,
		ExpiryWarnedAt:  nil,
		DeleteAfter:     now.Add(30 * 24 * time.Hour),
	}
	s.workingCopies[key] = nextWC
	_ = s.saveSnapshotLocked()
	wcCopy := cloneWorkingCopy(nextWC)
	s.mu.Unlock()

	if passedPriorityHint {
		_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
			EventKind:      "plugin_order_request_ignored",
			WorkspaceID:    ra.wsID,
			ActorKind:      "person",
			ActorAccountID: ra.principal.AccountID,
			TargetRefs:     []string{"agent:" + agentID, "block:" + blk.ID},
			Result:         "ok",
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"block":                      blk,
		"working_copy":               wcCopy,
		"provides_conflicts":         providesConflicts,
		"needs_consent":              needsConsent,
		"introduces_new_permissions": introducesNewPerms,
		"new_permissions":            newPerms,
		"priority_hint_ignored":      passedPriorityHint,
	})
}

// --- 3-Way Assembly Rebase Engine (F-140) ---

func blockContentHash(b RuntimeBlock) string {
	payload := struct {
		ID               string         `json:"id"`
		BlockID          string         `json:"block_id,omitempty"`
		PluginID         string         `json:"plugin_id,omitempty"`
		MarketName       string         `json:"market_name,omitempty"`
		PluginVersion    string         `json:"plugin_version,omitempty"`
		PluginDigest     string         `json:"plugin_digest,omitempty"`
		Name             string         `json:"name"`
		Description      string         `json:"description,omitempty"`
		Kind             string         `json:"kind"`
		Slot             string         `json:"slot"`
		Enabled          bool           `json:"enabled"`
		IsDefaultGuard   bool           `json:"is_default_guard,omitempty"`
		RequiresApproval bool           `json:"requires_approval,omitempty"`
		Permissions      []string       `json:"permissions,omitempty"`
		Config           map[string]any `json:"config,omitempty"`
	}{
		ID:               b.ID,
		BlockID:          b.BlockID,
		PluginID:         b.PluginID,
		MarketName:       b.MarketName,
		PluginVersion:    b.PluginVersion,
		PluginDigest:     b.PluginDigest,
		Name:             b.Name,
		Description:      b.Description,
		Kind:             b.Kind,
		Slot:             b.Slot,
		Enabled:          b.Enabled,
		IsDefaultGuard:   b.IsDefaultGuard,
		RequiresApproval: b.RequiresApproval,
		Permissions:      b.Permissions,
		Config:           b.Config,
	}
	h, _, err := canonicaljson.HashV1(payload)
	if err != nil {
		return ""
	}
	return h
}

func blockContentEqual(a, b RuntimeBlock) bool {
	return blockContentHash(a) == blockContentHash(b)
}

func blocksStructurallyEqual(a, b []RuntimeBlock) bool {
	if len(a) != len(b) {
		return false
	}
	ha, _, errA := canonicaljson.HashV1(a)
	hb, _, errB := canonicaljson.HashV1(b)
	return errA == nil && errB == nil && ha == hb
}

func slotOrderOf(blocks []RuntimeBlock, slot string) []string {
	type pair struct {
		id   string
		prio int
		idx  int
	}
	var list []pair
	for idx, b := range blocks {
		ns := string(normalizeBlockSlot(b.Slot, manifest.BlockKind(strings.TrimSpace(b.Kind))))
		if ns == slot {
			p := b.Priority
			if p <= 0 {
				p = 999999
			}
			list = append(list, pair{id: b.ID, prio: p, idx: idx})
		}
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].prio != list[j].prio {
			return list[i].prio < list[j].prio
		}
		return list[i].idx < list[j].idx
	})
	ids := make([]string, len(list))
	for i, p := range list {
		ids[i] = p.id
	}
	return ids
}

func relativeOrderChanged(baseOrder, curOrder []string) bool {
	basePos := make(map[string]int, len(baseOrder))
	for i, id := range baseOrder {
		basePos[id] = i
	}
	var commonCur []string
	curSet := make(map[string]bool, len(curOrder))
	for _, id := range curOrder {
		curSet[id] = true
		if _, inBase := basePos[id]; inBase {
			commonCur = append(commonCur, id)
		}
	}
	var commonBase []string
	for _, id := range baseOrder {
		if curSet[id] {
			commonBase = append(commonBase, id)
		}
	}
	if len(commonBase) != len(commonCur) {
		return true
	}
	for i := range commonBase {
		if commonBase[i] != commonCur[i] {
			return true
		}
	}
	return false
}

func assemblyStringSlicesEqual(a, b []string) bool {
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

// threeWayRebaseBlocks merges base -> latest and base -> mine:
// - Brain-only changes (base == latest) auto-rebase directly to mine.
// - Disjoint slot or block changes auto-merge cleanly.
// - Overlapping block edits/deletions or concurrent same-slot reorders return conflicts.
func threeWayRebaseBlocks(base, latest, mine []RuntimeBlock) (merged []RuntimeBlock, conflicts []RebaseConflict, rebased bool) {
	if blocksStructurallyEqual(base, latest) {
		return cloneBlocks(mine), nil, true
	}
	if blocksStructurallyEqual(base, mine) {
		return cloneBlocks(latest), nil, true
	}

	baseByID := make(map[string]RuntimeBlock, len(base))
	latestByID := make(map[string]RuntimeBlock, len(latest))
	mineByID := make(map[string]RuntimeBlock, len(mine))
	allIDs := make([]string, 0, len(base)+len(latest)+len(mine))
	seenID := make(map[string]bool)
	allSlots := make(map[string]bool)

	record := func(list []RuntimeBlock, target map[string]RuntimeBlock) {
		for _, b := range list {
			target[b.ID] = b
			if !seenID[b.ID] {
				seenID[b.ID] = true
				allIDs = append(allIDs, b.ID)
			}
			ns := string(normalizeBlockSlot(b.Slot, manifest.BlockKind(strings.TrimSpace(b.Kind))))
			allSlots[ns] = true
		}
	}
	record(base, baseByID)
	record(latest, latestByID)
	record(mine, mineByID)

	// 1. Check same-slot reorder conflicts.
	slotOrderWinner := make(map[string]string) // slot -> "mine" | "latest"
	sortedSlots := make([]string, 0, len(allSlots))
	for sl := range allSlots {
		sortedSlots = append(sortedSlots, sl)
	}
	sort.Strings(sortedSlots)
	for _, sl := range sortedSlots {
		bo := slotOrderOf(base, sl)
		lo := slotOrderOf(latest, sl)
		mo := slotOrderOf(mine, sl)
		latestReordered := relativeOrderChanged(bo, lo)
		mineReordered := relativeOrderChanged(bo, mo)
		if latestReordered && mineReordered && !assemblyStringSlicesEqual(lo, mo) {
			conflicts = append(conflicts, RebaseConflict{
				Kind:   "slot_reorder",
				Slot:   sl,
				Reason: fmt.Sprintf("슬롯(%s)의 블록 순서가 동시에 바뀌어 자동으로 합칠 수 없어요.", sl),
			})
		} else if mineReordered {
			slotOrderWinner[sl] = "mine"
		} else {
			slotOrderWinner[sl] = "latest"
		}
	}

	// 2. Check per-block edit / delete conflicts.
	mergedByID := make(map[string]RuntimeBlock)
	for _, id := range allIDs {
		bBase, inBase := baseByID[id]
		bLat, inLat := latestByID[id]
		bMine, inMine := mineByID[id]

		switch {
		case inBase && inLat && inMine:
			latChanged := !blockContentEqual(bBase, bLat)
			mineChanged := !blockContentEqual(bBase, bMine)
			switch {
			case latChanged && mineChanged:
				if blockContentEqual(bLat, bMine) {
					mergedByID[id] = cloneBlocks([]RuntimeBlock{bMine})[0]
				} else {
					conflicts = append(conflicts, RebaseConflict{
						Kind:    "block_edit",
						BlockID: id,
						Slot:    bMine.Slot,
						Reason:  fmt.Sprintf("블록 %q가 동시에 수정되어 충돌이 발생했어요.", bMine.Name),
					})
				}
			case mineChanged:
				mergedByID[id] = cloneBlocks([]RuntimeBlock{bMine})[0]
			default:
				mergedByID[id] = cloneBlocks([]RuntimeBlock{bLat})[0]
			}
		case inBase && !inLat && inMine:
			if blockContentEqual(bBase, bMine) {
				// Deleted in latest, untouched in mine -> accept deletion.
			} else {
				conflicts = append(conflicts, RebaseConflict{
					Kind:    "block_edit",
					BlockID: id,
					Slot:    bMine.Slot,
					Reason:  fmt.Sprintf("블록 %q가 최신 버전에서 삭제되었지만 작업 사본에서 수정되었어요.", bMine.Name),
				})
			}
		case inBase && inLat && !inMine:
			if blockContentEqual(bBase, bLat) {
				// Deleted in mine, untouched in latest -> accept deletion.
			} else {
				conflicts = append(conflicts, RebaseConflict{
					Kind:    "block_edit",
					BlockID: id,
					Slot:    bLat.Slot,
					Reason:  fmt.Sprintf("블록 %q가 작업 사본에서 삭제되었지만 최신 버전에서 수정되었어요.", bLat.Name),
				})
			}
		case !inBase && inLat && !inMine:
			mergedByID[id] = cloneBlocks([]RuntimeBlock{bLat})[0]
		case !inBase && !inLat && inMine:
			mergedByID[id] = cloneBlocks([]RuntimeBlock{bMine})[0]
		case !inBase && inLat && inMine:
			if blockContentEqual(bLat, bMine) {
				mergedByID[id] = cloneBlocks([]RuntimeBlock{bMine})[0]
			} else {
				conflicts = append(conflicts, RebaseConflict{
					Kind:    "block_edit",
					BlockID: id,
					Slot:    bMine.Slot,
					Reason:  fmt.Sprintf("동일한 ID의 블록 %q가 양쪽에서 다르게 추가되었어요.", bMine.Name),
				})
			}
		}
	}

	// 3. Detect duplicate (slot, plugin_id, block_id) additions from opposite sides.
	seenSlotPB := make(map[string]string)
	for id, b := range mergedByID {
		ns := string(normalizeBlockSlot(b.Slot, manifest.BlockKind(strings.TrimSpace(b.Kind))))
		ebid := strings.TrimSpace(b.BlockID)
		if ebid == "" {
			ebid = id
		}
		k := ns + "|" + strings.TrimSpace(b.PluginID) + "|" + ebid
		if prevID, dup := seenSlotPB[k]; dup && prevID != id {
			conflicts = append(conflicts, RebaseConflict{
				Kind:    "duplicate_block_add",
				BlockID: id,
				Slot:    b.Slot,
				Reason:  fmt.Sprintf("같은 슬롯(%s)에 동일한 플러그인 블록(%s/%s)이 양쪽에서 추가되었어요.", b.Slot, b.PluginID, ebid),
			})
		}
		seenSlotPB[k] = id
	}

	if len(conflicts) > 0 {
		return nil, conflicts, false
	}

	// 4. Reassemble ordered block list honoring winning slot order and sequential 1..N priorities.
	var out []RuntimeBlock
	placed := make(map[string]bool)
	for _, sl := range sortedSlots {
		var primary, secondary []string
		if slotOrderWinner[sl] == "mine" {
			primary = slotOrderOf(mine, sl)
			secondary = slotOrderOf(latest, sl)
		} else {
			primary = slotOrderOf(latest, sl)
			secondary = slotOrderOf(mine, sl)
		}
		prio := 1
		appendIfPresent := func(ids []string) {
			for _, id := range ids {
				if placed[id] {
					continue
				}
				b, ok := mergedByID[id]
				if !ok {
					continue
				}
				if string(normalizeBlockSlot(b.Slot, manifest.BlockKind(strings.TrimSpace(b.Kind)))) != sl {
					continue
				}
				b.Priority = prio
				prio++
				placed[id] = true
				out = append(out, b)
			}
		}
		appendIfPresent(primary)
		appendIfPresent(secondary)
	}
	for _, id := range allIDs {
		if placed[id] {
			continue
		}
		if b, ok := mergedByID[id]; ok {
			out = append(out, b)
		}
	}
	return out, nil, true
}

// syncAssemblyTriggerBlocksLocked synchronizes BOTH schedule AND condition_watch trigger blocks
// from an agent's live assembly with s.triggers while preserving existing cap counters.
// Caller MUST hold s.mu.
func (s *Server) syncAssemblyTriggerBlocksLocked(wsID, agentID string, blocks []RuntimeBlock, now time.Time) {
	seenBlockIDs := make(map[string]bool)
	nowStr := now.UTC().Format(time.RFC3339)

	for _, blk := range blocks {
		if manifest.BlockKind(strings.TrimSpace(blk.Kind)) != manifest.BlockKindTrigger || len(blk.Config) == 0 {
			continue
		}

		// 1. Schedule trigger block (cron_expr).
		if rawCron, _ := blk.Config["cron_expr"].(string); strings.TrimSpace(rawCron) != "" {
			cronExpr := strings.TrimSpace(rawCron)
			tz, _ := blk.Config["timezone"].(string)
			loc, err := ResolveTriggerLocation(tz)
			if err != nil {
				continue
			}
			sched, err := queue.ParseCron(cronExpr)
			if err != nil || ValidateScheduleInterval(sched, loc) != nil {
				continue
			}
			prompt, _ := blk.Config["prompt"].(string)
			seenBlockIDs[blk.ID] = true

			var existing *AgentTrigger
			for _, tr := range s.triggers {
				if tr != nil && tr.WorkspaceID == wsID && tr.AgentID == agentID && tr.SourceBlockID == blk.ID {
					existing = tr
					break
				}
			}
			if existing != nil {
				existing.Kind = "schedule"
				existing.CronExpr = cronExpr
				existing.Timezone = strings.TrimSpace(tz)
				existing.Prompt = strings.TrimSpace(prompt)
				existing.Enabled = blk.Enabled
				existing.Name = blk.Name
				existing.NextFireTimes = ComputeNextFireTimes(cronExpr, existing.Timezone, now, 3)
			} else {
				tid := newCoreID("trg")
				s.triggers[tid] = &AgentTrigger{
					ID:            tid,
					WorkspaceID:   wsID,
					AgentID:       agentID,
					Kind:          "schedule",
					Name:          blk.Name,
					CronExpr:      cronExpr,
					Timezone:      strings.TrimSpace(tz),
					SourceBlockID: blk.ID,
					Prompt:        strings.TrimSpace(prompt),
					Enabled:       blk.Enabled,
					NextFireTimes: ComputeNextFireTimes(cronExpr, tz, now, 3),
					CreatedAt:     nowStr,
				}
			}
			continue
		}

		// 2. Condition-watch trigger block (F-304).
		if isConditionWatchBlock(blk) {
			checkInterval := configInt(blk.Config, "check_interval_secs")
			maxDur := configInt(blk.Config, "max_duration_secs")
			maxCost := configFloat(blk.Config, "max_cost_krw")
			reqBrowser := configBool(blk.Config, "require_logged_in_browser") || configBool(blk.Config, "browser_mode")
			if ValidateConditionWatchCaps(checkInterval, maxDur, maxCost, reqBrowser) != nil {
				continue
			}
			watchTarget, _ := blk.Config["watch_target"].(string)
			condExpr, _ := blk.Config["condition_expr"].(string)
			prompt, _ := blk.Config["prompt"].(string)
			stopOnceMet := configBool(blk.Config, "stop_once_met")
			seenBlockIDs[blk.ID] = true

			var existing *AgentTrigger
			for _, tr := range s.triggers {
				if tr != nil && tr.WorkspaceID == wsID && tr.AgentID == agentID && tr.SourceBlockID == blk.ID {
					existing = tr
					break
				}
			}
			if existing != nil {
				existing.Kind = "condition_watch"
				existing.Name = blk.Name
				existing.WatchTarget = strings.TrimSpace(watchTarget)
				existing.ConditionExpr = strings.TrimSpace(condExpr)
				existing.Prompt = strings.TrimSpace(prompt)
				existing.CheckIntervalSecs = checkInterval
				existing.MaxDurationSecs = maxDur
				existing.MaxCostKRW = maxCost
				existing.StopOnceMet = stopOnceMet
				existing.Enabled = blk.Enabled
				if blk.Enabled && existing.WatchStartedAt == "" {
					remDur := int64(maxDur) - existing.UsedDurationSecs
					if remDur > 0 {
						existing.WatchStartedAt = nowStr
						existing.WatchExpiresAt = now.Add(time.Duration(remDur) * time.Second).Format(time.RFC3339)
					}
				}
			} else {
				tid := newCoreID("trg")
				tr := &AgentTrigger{
					ID:                tid,
					WorkspaceID:       wsID,
					AgentID:           agentID,
					Kind:              "condition_watch",
					Name:              blk.Name,
					SourceBlockID:     blk.ID,
					Prompt:            strings.TrimSpace(prompt),
					Enabled:           blk.Enabled,
					WatchTarget:       strings.TrimSpace(watchTarget),
					ConditionExpr:     strings.TrimSpace(condExpr),
					CheckIntervalSecs: checkInterval,
					MaxDurationSecs:   maxDur,
					MaxCostKRW:        maxCost,
					StopOnceMet:       stopOnceMet,
					CreatedAt:         nowStr,
				}
				if blk.Enabled {
					tr.WatchStartedAt = nowStr
					tr.WatchExpiresAt = now.Add(time.Duration(maxDur) * time.Second).Format(time.RFC3339)
					tr.NextCheckAt = now.Add(time.Duration(checkInterval) * time.Second).Format(time.RFC3339)
				}
				s.triggers[tid] = tr
			}
		}
	}

	// Remove orphaned block-synced triggers whose source block was deleted from the assembly.
	for tid, tr := range s.triggers {
		if tr != nil && tr.WorkspaceID == wsID && tr.AgentID == agentID && tr.SourceBlockID != "" && !seenBlockIDs[tr.SourceBlockID] {
			delete(s.triggers, tid)
		}
	}
}

// handleApplyWorkingCopy validates, 3-way rebases, enforces structural relaxation gates
// (team non-owner D-39 candidate + RelaxApprovalRequest vs owner/personal bound F-805 reauth),
// commits an immutable revision via createAgentRevision, syncs triggers, and clears the editor's working copy.
func (s *Server) handleApplyWorkingCopy(w http.ResponseWriter, r *http.Request, ra reqAuth, agentID string) {
	if !s.checkPermission(w, r, ra, PermAgentEdit) {
		return
	}
	var req struct {
		Blocks          []RuntimeBlock `json:"blocks,omitempty"`
		BaseRevisionID  string         `json:"base_revision_id,omitempty"`
		TargetLabel     string         `json:"target_label,omitempty"` // "live" | "candidate"
		SaveAsCandidate bool           `json:"save_as_candidate,omitempty"`
		Reason          string         `json:"reason,omitempty"`
		ChangeReason    string         `json:"change_reason,omitempty"`
		ReauthToken     string         `json:"reauth_token,omitempty"`
	}
	_ = decodeJSON(r, &req)

	targetLabel := strings.TrimSpace(req.TargetLabel)
	if req.SaveAsCandidate {
		targetLabel = "candidate"
	}
	if targetLabel == "" {
		targetLabel = "live"
	}
	if targetLabel != "live" && targetLabel != "candidate" {
		writeError(w, http.StatusBadRequest, "invalid_target_label", "target_label은 live 또는 candidate여야 해요.")
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = strings.TrimSpace(req.ChangeReason)
	}

	s.mu.RLock()
	agRaw := s.agents[agentID]
	if agRaw == nil || agRaw.WorkspaceID != ra.wsID || agRaw.State == "deleting" {
		s.mu.RUnlock()
		writeError(w, http.StatusNotFound, "not_found", "에이전트를 찾을 수 없어요.")
		return
	}
	ag := cloneAgent(agRaw)
	wc := cloneWorkingCopy(s.workingCopies[workingCopyKey(ra.wsID, agentID, ra.principal.AccountID)])
	wsKind := "personal"
	if ws := s.workspaces[ra.wsID]; ws != nil && ws.Kind != "" {
		wsKind = ws.Kind
	}
	s.mu.RUnlock()

	var mineBlocks []RuntimeBlock
	baseRevID := strings.TrimSpace(req.BaseRevisionID)
	if req.Blocks != nil {
		mineBlocks = cloneBlocks(req.Blocks)
		if baseRevID == "" && wc != nil {
			baseRevID = wc.BaseRevisionID
		}
	} else if wc != nil {
		mineBlocks = cloneBlocks(wc.Blocks)
		if baseRevID == "" {
			baseRevID = wc.BaseRevisionID
		}
	} else {
		writeError(w, http.StatusBadRequest, "no_working_copy", "적용할 작업 사본이나 블록 목록이 없어요.")
		return
	}

	// 1. 3-way rebase whenever base_revision_id lags behind ag.LatestRevisionID.
	rebased := false
	effectiveBaseRevID := baseRevID
	if baseRevID != "" && ag.LatestRevisionID != "" && baseRevID != ag.LatestRevisionID {
		baseRev, baseOK := findRevision(ag.Revisions, baseRevID)
		latestRev, latestOK := findRevision(ag.Revisions, ag.LatestRevisionID)
		if !baseOK || !latestOK {
			writeJSON(w, http.StatusConflict, map[string]any{
				"code":    "assembly_rebase_conflict",
				"error":   "assembly_rebase_conflict",
				"message": "기준 버전을 찾을 수 없어 자동으로 합칠 수 없어요.",
				"reason":  "기준 버전을 찾을 수 없어 자동으로 합칠 수 없어요.",
				"base":    baseRev.Blocks,
				"latest":  latestRev.Blocks,
				"mine":    mineBlocks,
				"conflicts": []RebaseConflict{{
					Kind:   "missing_base",
					Reason: "기준 리비전을 찾을 수 없어요.",
				}},
			})
			return
		}
		merged, conflicts, didRebase := threeWayRebaseBlocks(baseRev.Blocks, latestRev.Blocks, mineBlocks)
		if len(conflicts) > 0 {
			writeJSON(w, http.StatusConflict, map[string]any{
				"code":      "assembly_rebase_conflict",
				"error":     "assembly_rebase_conflict",
				"message":   "다른 변경과 겹치는 조립 충돌이 있어 자동으로 합칠 수 없어요.",
				"reason":    "다른 변경과 겹치는 조립 충돌이 있어 자동으로 합칠 수 없어요.",
				"base":      baseRev.Blocks,
				"latest":    latestRev.Blocks,
				"mine":      mineBlocks,
				"conflicts": conflicts,
			})
			return
		}
		mineBlocks = merged
		rebased = didRebase
		effectiveBaseRevID = ag.LatestRevisionID
	}

	// 2. Full F-125 validation (collects ALL issues).
	valRep := s.ValidateAssembly(r.Context(), ra.wsID, ag, mineBlocks, effectiveBaseRevID, targetLabel)
	if !valRep.Valid {
		status := http.StatusBadRequest
		code := "assembly_validation_failed"
		firstMsg := "조립 검증을 통과하지 못했어요."
		if len(valRep.Issues) > 0 {
			firstMsg = valRep.Issues[0].Message
		}
		for _, iss := range valRep.Issues {
			if iss.Code == "slot_table_unavailable" || iss.Code == "guard_rules_unavailable" || iss.Code == "guard_unavailable" {
				status = http.StatusServiceUnavailable
				code = iss.Code
				firstMsg = iss.Message
				break
			}
		}
		writeJSON(w, status, map[string]any{
			"code":    code,
			"error":   code,
			"message": firstMsg,
			"reason":  firstMsg,
			"valid":   false,
			"issues":  valRep.Issues,
			"report":  valRep,
		})
		return
	}

	// Normalize priorities 1..N per slot while preserving validated blocks.
	normBlocks, normErr := NormalizeAndValidateBlocks(mineBlocks)
	if normErr != nil {
		// Fallback to preserving blocks as-is if a custom slot table edition allows extra slot pairings.
		normBlocks = cloneBlocks(mineBlocks)
	}

	// 3. Structural relaxation gate when applying directly to "live".
	if valRep.Relaxed && targetLabel == "live" {
		reasons := make([]string, 0, len(valRep.RelaxFindings))
		for _, f := range valRep.RelaxFindings {
			reasons = append(reasons, f.Reason)
		}
		relaxSummary := strings.Join(reasons, " ")

		// Team non-owner: save as candidate + create D-39 RelaxApprovalRequest (202 Accepted).
		if wsKind == "team" && ra.role != RoleOwner {
			candRev, revErr := s.createAgentRevision(r.Context(), CreateRevisionInput{
				WorkspaceID:      ra.wsID,
				AgentID:          agentID,
				Source:           "assembly_apply",
				TargetLabel:      "candidate",
				Blocks:           normBlocks,
				ActorKind:        "person",
				ActorAccountID:   ra.principal.AccountID,
				ActorDisplayName: ra.principal.DisplayName,
				Reason:           reason,
				Summary:          "소유자 승인 대기 후보 버전",
			})
			if revErr != nil {
				writeError(w, http.StatusInternalServerError, "revision_create_failed", revErr.Error())
				return
			}

			now := s.clock().UTC()
			relaxReq := &RelaxApprovalRequest{
				ID:             newCoreID("relax"),
				WorkspaceID:    ra.wsID,
				AgentID:        agentID,
				RequestedBy:    ra.principal.AccountID,
				Kind:           "assembly_relax",
				Reason:         relaxSummary,
				BaseRevisionID: ag.LiveRevisionID,
				Findings:       append([]brain.RelaxationFinding(nil), valRep.RelaxFindings...),
				FrozenBlocks:   cloneBlocks(normBlocks),
				Status:         "pending",
				CreatedAt:      now,
				ExpiresAt:      now.Add(72 * time.Hour),
			}
			s.mu.Lock()
			if s.relaxApprovals == nil {
				s.relaxApprovals = make(map[string]*RelaxApprovalRequest)
			}
			s.relaxApprovals[relaxReq.ID] = relaxReq
			delete(s.workingCopies, workingCopyKey(ra.wsID, agentID, ra.principal.AccountID))
			_ = s.saveSnapshotLocked()
			updatedAg := cloneAgent(s.agents[agentID])
			s.mu.Unlock()

			_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
				EventKind:      "owner_approval_requested",
				WorkspaceID:    ra.wsID,
				ActorKind:      "person",
				ActorAccountID: ra.principal.AccountID,
				TargetRefs:     []string{"agent:" + agentID, "relax_approval:" + relaxReq.ID, "revision:" + candRev.ID},
				Result:         "ok",
			})
			writeJSON(w, http.StatusAccepted, map[string]any{
				"status":         "owner_approval_required",
				"relax_approval": relaxReq,
				"revision":       candRev,
				"agent":          updatedAg,
				"relaxations":    valRep.RelaxFindings,
				"rebased":        rebased,
			})
			return
		}

		// Personal workspace or Team owner: require bound F-805 re-authentication token.
		paramsDigest := brain.ComputeRelaxParamsDigest(map[string]any{
			"agent_id":     agentID,
			"blocks":       normBlocks,
			"target_label": targetLabel,
		})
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
				"reason":        relaxSummary,
				"message":       relaxSummary,
				"params_digest": paramsDigest,
				"relaxations":   valRep.RelaxFindings,
			})
			return
		}
	}

	// 4. Commit immutable revision atomically via unified funnel & sync triggers when live.
	summary := "조립 변경 적용"
	if targetLabel == "candidate" {
		summary = "후보 조립 버전 저장"
	}
	rev, revErr := s.createAgentRevision(r.Context(), CreateRevisionInput{
		WorkspaceID:      ra.wsID,
		AgentID:          agentID,
		Source:           "assembly_apply",
		TargetLabel:      targetLabel,
		Blocks:           normBlocks,
		ActorKind:        "person",
		ActorAccountID:   ra.principal.AccountID,
		ActorDisplayName: ra.principal.DisplayName,
		Reason:           reason,
		Summary:          summary,
		SyncTriggers:     targetLabel == "live",
	})
	if revErr != nil {
		writeError(w, http.StatusInternalServerError, "revision_create_failed", revErr.Error())
		return
	}

	// 5. Delete editor's working copy & persist.
	s.mu.Lock()
	delete(s.workingCopies, workingCopyKey(ra.wsID, agentID, ra.principal.AccountID))
	_ = s.saveSnapshotLocked()
	updatedAg := cloneAgent(s.agents[agentID])
	s.mu.Unlock()

	if liveB, ok := s.brainStore.GetLive(agentID); ok && updatedAg != nil {
		updatedAg.Brain = liveB
	}
	if updatedAg != nil {
		updatedAg.BrainVersions = s.brainStore.ListVersions(agentID)
	}

	_, _ = s.auditSvc.Append(r.Context(), audit.AppendInput{
		EventKind:      "assembly_validated",
		WorkspaceID:    ra.wsID,
		ActorKind:      "person",
		ActorAccountID: ra.principal.AccountID,
		TargetRefs:     []string{"agent:" + agentID, "revision:" + rev.ID},
		Result:         "ok",
	})
	s.notifyRouter.PublishSSE("assembly_updated", ra.wsID, "", map[string]any{
		"agent_id":        agentID,
		"revision_id":     rev.ID,
		"revision_number": rev.RevisionNumber,
		"label":           rev.Label,
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"agent":    updatedAg,
		"revision": rev,
		"rebased":  rebased,
	})
}
