// SPDX-License-Identifier: AGPL-3.0-only
// Package audit implements DuckDuck's CP-10 tamper-evident hash-chained audit log
// (ADR-034, QA-17, N-10 person pseudonymization, N-12 scoped multi-chain routing).
package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

// EventMeta describes a registered audit event code from spec/registries/audit_events.json.
type EventMeta struct {
	Code           string `json:"code"`
	WorkspaceScope string `json:"workspace_scope"` // "workspace" | "platform" | "scoped"
	ChainRouting   string `json:"chain_routing"`   // "workspace_only" | "platform_only" | "conditional" | "both" | "fanout_scoped"
	Domain         string `json:"domain"`
}

// Registry holds the closed allowlist of valid audit event codes (166 codes in v1.0.0).
type Registry struct {
	events map[string]EventMeta
}

// ErrUnknownAuditEvent is returned when an event code is not in the closed 166-code allowlist.
var ErrUnknownAuditEvent = errors.New("audit: event code not in closed allowlist")

type registryFile struct {
	Events []EventMeta `json:"events"`
}

// LoadRegistryFile loads an audit event registry JSON file (spec/registries/audit_events.json).
func LoadRegistryFile(path string) (*Registry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("audit: read registry %s: %w", path, err)
	}
	return ParseRegistry(raw)
}

// ParseRegistry parses audit_events.json bytes into a closed Registry.
func ParseRegistry(raw []byte) (*Registry, error) {
	var rf registryFile
	if err := json.Unmarshal(raw, &rf); err != nil {
		return nil, fmt.Errorf("audit: parse registry json: %w", err)
	}
	if len(rf.Events) == 0 {
		return nil, errors.New("audit: registry contains no events")
	}
	m := make(map[string]EventMeta, len(rf.Events))
	for _, ev := range rf.Events {
		code := strings.TrimSpace(ev.Code)
		if code == "" {
			continue
		}
		ev.Code = code
		m[code] = ev
	}
	return &Registry{events: m}, nil
}

// DefaultRegistry returns the compiled-in 166-code audit event registry matching
// spec/registries/audit_events.json (F-815, OD-168).
func DefaultRegistry() *Registry {
	m := make(map[string]EventMeta, len(compiledAuditEvents))
	for _, ev := range compiledAuditEvents {
		m[ev.Code] = ev
	}
	return &Registry{events: m}
}

// Lookup returns metadata for code if it exists in the closed allowlist.
func (r *Registry) Lookup(code string) (EventMeta, bool) {
	if r == nil {
		return EventMeta{}, false
	}
	ev, ok := r.events[code]
	return ev, ok
}

// Count returns the number of registered event codes.
func (r *Registry) Count() int {
	if r == nil {
		return 0
	}
	return len(r.events)
}

// compiledAuditEvents mirrors all 166 canonical entries of spec/registries/audit_events.json.
var compiledAuditEvents = []EventMeta{
	{Code: "account_created", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "auth"},
	{Code: "profile_changed", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "auth"},
	{Code: "email_changed", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "auth"},
	{Code: "signup_invite_created", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "auth"},
	{Code: "signup_invite_used", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "auth"},
	{Code: "sign_in", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "auth"},
	{Code: "mfa_changed", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "auth"},
	{Code: "connection_paused", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "connection"},
	{Code: "preview_notice_acknowledged", WorkspaceScope: "scoped", ChainRouting: "conditional", Domain: "platform"},
	{Code: "admin_account_reset", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "auth"},
	{Code: "session_revoked", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "auth"},
	{Code: "refresh_token_reused", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "auth"},
	{Code: "reauth_completed", WorkspaceScope: "scoped", ChainRouting: "conditional", Domain: "auth"},
	{Code: "owner_approval_requested", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "workspace"},
	{Code: "owner_approval_decided", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "workspace"},
	{Code: "owner_approval_expired", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "workspace"},
	{Code: "site_grant_created", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "run"},
	{Code: "workspace_created", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "workspace"},
	{Code: "member_invited", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "workspace"},
	{Code: "invite_accepted", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "workspace"},
	{Code: "member_removed", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "workspace"},
	{Code: "role_changed", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "workspace"},
	{Code: "ownership_transferred", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "workspace"},
	{Code: "access_denied", WorkspaceScope: "scoped", ChainRouting: "conditional", Domain: "workspace"},
	{Code: "screen_relay_viewed", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "sandbox"},
	{Code: "workspace_boundary_violation", WorkspaceScope: "scoped", ChainRouting: "conditional", Domain: "workspace"},
	{Code: "key_created", WorkspaceScope: "scoped", ChainRouting: "conditional", Domain: "platform"},
	{Code: "key_rotated", WorkspaceScope: "scoped", ChainRouting: "conditional", Domain: "platform"},
	{Code: "key_destroyed", WorkspaceScope: "scoped", ChainRouting: "conditional", Domain: "platform"},
	{Code: "admin_limit_changed", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "workspace"},
	{Code: "secret_stored", WorkspaceScope: "scoped", ChainRouting: "conditional", Domain: "platform"},
	{Code: "secret_released", WorkspaceScope: "scoped", ChainRouting: "conditional", Domain: "platform"},
	{Code: "secret_destroyed", WorkspaceScope: "scoped", ChainRouting: "conditional", Domain: "platform"},
	{Code: "connection_created", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "connection"},
	{Code: "connection_scope_changed", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "connection"},
	{Code: "connection_removed", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "connection"},
	{Code: "connection_expired", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "connection"},
	{Code: "model_provider_changed", WorkspaceScope: "scoped", ChainRouting: "conditional", Domain: "platform"},
	{Code: "model_provider_removed", WorkspaceScope: "scoped", ChainRouting: "conditional", Domain: "platform"},
	{Code: "retention_cut", WorkspaceScope: "scoped", ChainRouting: "conditional", Domain: "retention"},
	{Code: "audit_log_downloaded", WorkspaceScope: "scoped", ChainRouting: "conditional", Domain: "audit"},
	{Code: "operator_access_requested", WorkspaceScope: "scoped", ChainRouting: "both", Domain: "platform"},
	{Code: "operator_access_granted", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "platform"},
	{Code: "operator_content_viewed", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "platform"},
	{Code: "operator_access_revoked", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "platform"},
	{Code: "export_requested", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "platform"},
	{Code: "export_ready", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "platform"},
	{Code: "export_downloaded", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "platform"},
	{Code: "export_expired", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "platform"},
	{Code: "deletion_requested", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "retention"},
	{Code: "deletion_started", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "retention"},
	{Code: "deletion_cancelled", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "retention"},
	{Code: "deletion_completed", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "retention"},
	{Code: "withdrawal_started", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "auth"},
	{Code: "withdrawal_cancelled", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "auth"},
	{Code: "withdrawal_completed", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "auth"},
	{Code: "usage_limit_changed", WorkspaceScope: "scoped", ChainRouting: "conditional", Domain: "platform"},
	{Code: "usage_limit_reached", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "platform"},
	{Code: "workspace_throttled", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "workspace"},
	{Code: "workspace_stopped", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "workspace"},
	{Code: "account_suspended", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "auth"},
	{Code: "operator_action_lifted", WorkspaceScope: "scoped", ChainRouting: "conditional", Domain: "platform"},
	{Code: "false_positive_report_status_changed", WorkspaceScope: "scoped", ChainRouting: "conditional", Domain: "guard"},
	{Code: "installation_setup_completed", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "platform"},
	{Code: "isolation_check_run", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "sandbox"},
	{Code: "payment_method_connected", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "payment"},
	{Code: "payment_token_issued", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "payment"},
	{Code: "payment_token_used", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "payment"},
	{Code: "payment_token_discarded", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "payment"},
	{Code: "payment_method_disconnected", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "payment"},
	{Code: "work_environment_created", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "sandbox"},
	{Code: "work_environment_used", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "sandbox"},
	{Code: "work_environment_deleted", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "sandbox"},
	{Code: "customer_key_enabled", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "platform"},
	{Code: "customer_key_disabled", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "platform"},
	{Code: "customer_key_unlocked", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "platform"},
	{Code: "customer_key_locked", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "platform"},
	{Code: "service_identity_revoked", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "platform"},
	{Code: "service_key_rotated", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "platform"},
	{Code: "service_auth_rejections_spiked", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "platform"},
	{Code: "agent_deleted", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "assembly"},
	{Code: "agent_status_changed", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "assembly"},
	{Code: "agent_settings_changed", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "assembly"},
	{Code: "assembly_validated", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "assembly"},
	{Code: "plugin_order_request_ignored", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "assembly"},
	{Code: "agent_revision_created", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "assembly"},
	{Code: "brain_integrity_failed", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "brain"},
	{Code: "brain_version_created", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "brain"},
	{Code: "brain_reverted", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "brain"},
	{Code: "brain_version_content_erased", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "brain"},
	{Code: "policy_relaxation_checked", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "brain"},
	{Code: "autonomy_level_changed", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "brain"},
	{Code: "eval_case_imported", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "brain"},
	{Code: "regression_not_blocked", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "brain"},
	{Code: "brain_proposal_created", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "brain"},
	{Code: "brain_proposal_accepted", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "brain"},
	{Code: "brain_proposal_discarded", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "brain"},
	{Code: "brain_copied", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "brain"},
	{Code: "workspace_policy_saved", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "brain"},
	{Code: "workspace_policy_relaxed", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "brain"},
	{Code: "workspace_policy_reverted", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "brain"},
	{Code: "trigger_forgery_detected", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "run"},
	{Code: "run_state_changed", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "run"},
	{Code: "guard_block_choice_made", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "run"},
	{Code: "approval_requested", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "run"},
	{Code: "approval_decided", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "run"},
	{Code: "approval_scope_rejected", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "run"},
	{Code: "approval_expired", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "run"},
	{Code: "takeover_started", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "run"},
	{Code: "run_stopped_externally", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "run"},
	{Code: "action_undone", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "run"},
	{Code: "emergency_stop", WorkspaceScope: "scoped", ChainRouting: "fanout_scoped", Domain: "run"},
	{Code: "pause_lifted", WorkspaceScope: "scoped", ChainRouting: "fanout_scoped", Domain: "run"},
	{Code: "canary_detected", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "guard"},
	{Code: "guard_blocked", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "guard"},
	{Code: "plugin_secret_output_detected", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "guard"},
	{Code: "allowed_destination_added", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "guard"},
	{Code: "allowed_destination_removed", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "guard"},
	{Code: "guard_release_granted", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "guard"},
	{Code: "false_positive_report_deleted", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "guard"},
	{Code: "sensitive_rule_relaxed", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "guard"},
	{Code: "blocked_detail_choice_made", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "guard"},
	{Code: "sandbox_limit_changed", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "sandbox"},
	{Code: "isolation_runtime_changed", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "sandbox"},
	{Code: "sandbox_force_killed", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "sandbox"},
	{Code: "profile_version_changed", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "sandbox"},
	{Code: "browser_login_captured", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "sandbox"},
	{Code: "browser_login_injected", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "sandbox"},
	{Code: "browser_login_destroyed", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "sandbox"},
	{Code: "sandbox_artifacts_deleted", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "sandbox"},
	{Code: "plugin_permission_expanded", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "plugin"},
	{Code: "plugin_tool_called", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "plugin"},
	{Code: "plugin_integrity_failed", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "plugin"},
	{Code: "plugin_undeclared_domain_blocked", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "plugin"},
	{Code: "plugin_storage_item_withheld", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "plugin"},
	{Code: "namespace_registered", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "marketplace"},
	{Code: "namespace_transferred", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "marketplace"},
	{Code: "publisher_rights_transferred", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "marketplace"},
	{Code: "plugin_version_state_changed", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "marketplace"},
	{Code: "human_review_decided", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "marketplace"},
	{Code: "quarantine_shortened", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "marketplace"},
	{Code: "plugin_auto_suspended", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "marketplace"},
	{Code: "plugin_report_received", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "marketplace"},
	{Code: "plugin_report_handled", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "marketplace"},
	{Code: "plugin_report_closed", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "marketplace"},
	{Code: "plugin_installed", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "plugin"},
	{Code: "plugin_removed", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "plugin"},
	{Code: "install_policy_relaxed", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "plugin"},
	{Code: "developer_mode_enabled", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "plugin"},
	{Code: "publisher_takeover_action_taken", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "marketplace"},
	{Code: "takeover_signal_threshold_changed", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "marketplace"},
	{Code: "custom_market_added", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "marketplace"},
	{Code: "custom_market_removed", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "marketplace"},
	{Code: "market_key_change_confirmed", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "marketplace"},
	{Code: "install_check_completed", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "marketplace"},
	{Code: "recall_list_disabled", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "marketplace"},
	{Code: "recall_list_enabled", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "marketplace"},
	{Code: "rating_manipulation_decided", WorkspaceScope: "platform", ChainRouting: "platform_only", Domain: "marketplace"},
	{Code: "knowledge_added", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "knowledge"},
	{Code: "knowledge_deleted", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "knowledge"},
	{Code: "knowledge_permission_changed", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "knowledge"},
	{Code: "memory_confirmed", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "memory"},
	{Code: "memory_deleted", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "memory"},
	{Code: "memory_held", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "memory"},
	{Code: "memory_contamination_remediated", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "memory"},
	{Code: "memory_moved", WorkspaceScope: "workspace", ChainRouting: "workspace_only", Domain: "memory"},
}
