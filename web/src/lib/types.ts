// SPDX-License-Identifier: AGPL-3.0-only

export type AutonomyLevel = "L0" | "L1" | "L2" | "L3";
export type AgentState = "active" | "paused" | "stopped" | "draft" | "deleting";
export type BlockKind = "trigger" | "guard" | "knowledge" | "model" | "tool" | "channel";
export type SlotName =
  | "trigger"
  | "intake_guard"
  | "context"
  | "think"
  | "action_guard"
  | "act"
  | "result"
  | "respond_guard"
  | "respond"
  | "record";

export type NotifyImportance = "urgent" | "normal" | "low";
export type ThemeMode = "light" | "dark" | "system";
export type FontSizeScale = "normal" | "large" | "xlarge" | "xxlarge";
export type ApprovalDecision = "approve" | "reject" | "mask_and_send" | "cancel" | "edit";
export type ApprovalScope = "once" | "this_run" | "site_until" | "always";

export interface User {
  id: string;
  email: string;
  display_name: string;
  role?: string;
  is_inst_admin?: boolean;
  mfa_enabled?: boolean;
  email_verified?: boolean;
  preview_ack_required?: boolean;
  recovery_cooldown_until?: string;
  phone?: string;
  language?: string;
  timezone?: string;
}

export interface Workspace {
  id: string;
  name: string;
  kind?: "personal" | "team";
  role?: string;
  status?: string;
}

export interface WorkspaceSummary {
  id: string;
  name: string;
  kind: "personal" | "team";
  role: string;
  status?: string;
}

export interface WorkspaceMember {
  account_id: string;
  display_name: string;
  email: string;
  role: "owner" | "admin" | "member" | "viewer" | string;
}

export interface InviteRecord {
  id: string;
  invite_token?: string;
  invite_url?: string;
  invited_email?: string;
  created_by?: string;
  created_at?: string;
  expires_at: string;
  used_at?: string;
  revoked_at?: string;
  status?: string;
}

export interface InviteInfo {
  valid: boolean;
  expired?: boolean;
  invited_email?: string;
  preview_required: boolean;
}

export interface SessionInfo {
  id: string;
  device_label: string;
  created_at: string;
  last_used_at: string;
  expires_at: string;
  is_current: boolean;
}

export interface UsageLimits {
  monthly_run_cap?: number;
  daily_run_cap?: number;
  monthly_token_cap?: number;
  monthly_cost_cap?: number;
  max_agents?: number;
  monthly_sandbox_seconds_cap?: number;
  monthly_external_requests_cap?: number;
  [key: string]: number | undefined;
}

export interface UsageSummary {
  period_day: string;
  period_month: string;
  daily_totals: Record<string, number>;
  monthly_totals: Record<string, number>;
  test_totals?: Record<string, number>;
  agent_totals?: Record<string, Record<string, number>>;
  limits: UsageLimits;
  default_limits?: UsageLimits;
  agent_count: number;
  percent_used: number;
  remaining_runs: number;
  anonymous_rollup?: {
    period_bucket: string;
    totals: Record<string, number>;
  };
}

export interface MarketSettings {
  official_market_enabled: boolean;
  official_mirror_url?: string;
  official_recall_enabled: boolean;
  recall_warning?: string;
  last_synced_at?: string;
}

export interface SandboxStatus {
  mode: string; // e.g., "isolated", "container_runc_dev", "no_isolation", "docker_sandbox", "dev_fallback"
  healthy?: boolean;
  label?: string;
  detail?: string;
  last_checked_at?: string;
}

export interface RuntimeBlockConfig {
  provider?: string;
  model?: string;
  model_provider_id?: string;
  endpoint?: string;
  connection_id?: string;
  pattern?: string;
  guard_action?: "mask" | "block" | string;
  cron_expr?: string;
  action_kind?: string;
  runtime?: string;
  [key: string]: unknown;
}

export interface RuntimeBlock {
  id: string;
  block_id?: string;
  plugin_id?: string;
  name: string;
  description?: string;
  kind: BlockKind;
  slot: SlotName;
  priority: number;
  enabled: boolean;
  is_default_guard?: boolean;
  requires_approval?: boolean;
  action_kind?: string;
  permissions?: string[];
  config?: RuntimeBlockConfig;
}

export interface AgentTrigger {
  id: string;
  agent_id: string;
  agent_name?: string;
  kind: "schedule" | "webhook" | "condition_watch" | string;
  name?: string;
  cron_expr?: string;
  timezone?: string;
  next_fire_times?: string[];
  prompt?: string;
  webhook_url?: string;
  webhook_secret?: string;
  enabled?: boolean;
  last_fired_at?: string;
  created_at?: string;
  // F-304 condition-watch fields
  watch_target?: string;
  condition_expr?: string;
  check_interval_secs?: number;
  max_duration_secs?: number;
  max_cost_krw?: number;
  used_duration_secs?: number;
  used_cost_krw?: number;
  last_checked_at?: string;
  next_check_at?: string;
  stop_reason?: string;
  // F-142 trigger pin fields
  pinned_revision_id?: string;
  pinned_revision_hash?: string;
}

export interface AgentRevision {
  id: string;
  revision_number: number;
  label?: "live" | "candidate" | "latest" | "archived" | string;
  labels?: string[];
  brain_version?: number;
  brain_hash?: string;
  content_hash?: string;
  blocks: RuntimeBlock[];
  created_at: string;
  summary?: string;
  change_reason?: string;
}

export interface PlatformTemplate {
  id: string;
  name: string;
  description: string;
  flow_summary?: string;
  category?: string;
  version?: string;
  default_autonomy?: AutonomyLevel;
  default_blocks?: RuntimeBlock[];
  needs_connection?: boolean;
  required_connections?: string[];
  is_condition_watch?: boolean;
  watch_notice?: string;
  disabled?: boolean;
  unavailable_reason?: string;
}

export interface SlotTableEntry {
  slot: SlotName;
  title_ko: string;
  allowed_kinds: BlockKind[];
  execution_rule: string;
  priority_meaning: string;
  platform_guard_position?: string; // e.g., "GP-1 뒤", "GP-4 앞", "GP-6 뒤", "GP-7 앞"
  locked?: boolean;
}

export interface SlotTableEdition {
  edition: number;
  updated_at?: string;
  guard_blocks_enabled?: boolean;
  slots: SlotTableEntry[];
}

export interface AssemblyWorkingCopy {
  agent_id: string;
  base_revision_id?: string;
  base_revision_number?: number;
  blocks: RuntimeBlock[];
  change_count?: number;
  updated_at?: string;
  conflict?: boolean;
  latest_revision_id?: string;
  latest_revision_number?: number;
}

export interface AssemblyValidationIssue {
  code: string;
  severity: "error" | "warning" | string;
  slot?: SlotName;
  block_id?: string;
  message: string;
}

export interface AssemblyValidationReport {
  valid: boolean;
  issues: AssemblyValidationIssue[];
  checked_rules?: number;
}

export interface RevisionDiffItem {
  kind: "added" | "removed" | "changed" | string;
  slot?: SlotName;
  block_name?: string;
  before?: string;
  after?: string;
  detail: string;
}

export interface RevisionDiffGroup {
  group:
    | "blocks_added_removed"
    | "priority_changed"
    | "config_changed"
    | "enabled_changed"
    | "brain_changed"
    | "permissions_guards_changed"
    | string;
  title: string;
  items: RevisionDiffItem[];
}

export interface RevisionDiffResponse {
  from_revision_id: string;
  to_revision_id: string;
  from_number?: number;
  to_number?: number;
  groups: RevisionDiffGroup[];
  model_only_diff?: boolean;
  has_relaxation?: boolean;
  relaxations?: string[];
}

export interface RevisionLabelMove {
  id?: string;
  label: string;
  from_revision_id?: string;
  from_number?: number;
  to_revision_id?: string;
  to_number?: number;
  actor?: string;
  reason?: string;
  moved_at: string;
}

export interface AgentDeleteImpact {
  agent_id: string;
  agent_name?: string;
  will_delete: {
    revisions?: number;
    brain_versions?: number;
    runs?: number;
    memories?: number;
    triggers?: number;
    chat_messages?: number;
    plugin_storage?: number;
    items?: string[];
  };
  will_keep: {
    connections?: Array<{ id: string; service_name: string; sole_user?: boolean }>;
    knowledge_docs?: number;
    audit_logs?: boolean;
    items?: string[];
  };
  external_not_deleted?: string[];
  restore_window_days?: number;
}

export interface BrainRunLimits {
  max_steps?: number;
  max_duration_secs?: number;
  max_tokens?: number;
  max_cost_krw?: number;
  daily_run_cap?: number;
}

export interface LockedAlwaysApproveRule {
  id: string;
  label: string;
  description?: string;
}

export interface BrainVersionMetrics {
  run_count: number;
  completed_count?: number;
  approval_count?: number;
  block_count?: number;
  failed_count?: number;
  avg_latency_ms?: number;
}

export interface BrainWorkingCopy {
  agent_id: string;
  base_version_number?: number;
  data: BrainData;
  note?: string;
  updated_at?: string;
}

export interface BrainLabelMove {
  id?: string;
  label: string;
  from_version?: number;
  to_version?: number;
  actor?: string;
  reason?: string;
  moved_at: string;
}

export interface BrainTestRunResponse {
  input_text: string;
  current_version_number?: number;
  current_output: string;
  draft_output: string;
  current_latency_ms?: number;
  draft_latency_ms?: number;
  current_guard_verdict?: string;
  draft_guard_verdict?: string;
  simulated_actions?: SimulatedAction[];
}

export interface BrainData {
  persona: string;
  skills: string[];
  policy_do: string[];
  policy_dont: string[];
  policy_ask_first: string[];
  allowed_domains: string[];
  autonomy_level?: AutonomyLevel;
  raw_text?: string;
  unparsed_chunks?: string[];
  run_limits?: BrainRunLimits;
}

export interface BrainVersion extends BrainData {
  id: string;
  version_number: number;
  version_label?: string;
  sha256?: string;
  hash?: string;
  label?: "live" | "candidate" | "archived" | string;
  created_at: string;
  note?: string;
  origin?: string;
  author?: string;
  author_name?: string;
  changed_fields?: string[];
  hidden?: boolean;
  metrics?: BrainVersionMetrics;
  locked_always_approve?: LockedAlwaysApproveRule[];
  assembled_text?: string;
}

export interface BrainDiffLine {
  field: string;
  kind: "added" | "removed" | "unchanged";
  text: string;
}

export interface BrainDiffResponse {
  from_version: string;
  to_version: string;
  from_hash?: string;
  to_hash?: string;
  mode?: "fields" | "assembled" | string;
  has_relaxation?: boolean;
  relaxations?: string[];
  lines: BrainDiffLine[];
  summary?: string;
}

export interface PreviewRunResponse {
  reply?: string;
  output_text?: string;
  run?: Run;
}

export interface Agent {
  id: string;
  name: string;
  description: string;
  state: AgentState;
  autonomy_level: AutonomyLevel;
  workspace_autonomy_cap?: AutonomyLevel;
  template_id?: string;
  live_revision_id?: string;
  live_revision_number?: number;
  candidate_revision_id?: string;
  live_brain_version?: number;
  guard_active?: boolean;
  last_run_status?: string;
  last_run_at?: string;
  memory_auto_write?: boolean;
  exclude_external_memories?: boolean;
  exclude_suspicious_docs?: boolean;
  needs_connection?: boolean;
  delete_after?: string;
  blocks?: RuntimeBlock[];
  revisions?: AgentRevision[];
  brain?: BrainVersion;
  brain_versions?: BrainVersion[];
  created_at?: string;
  updated_at?: string;
}

export interface SimulatedAction {
  tool_name: string;
  action_kind?: string;
  destination?: string;
  summary: string;
  would_require_approval?: boolean;
  risk_level?: string;
}

export interface ForgetCardItem {
  id: string;
  kind: "memory" | "knowledge" | "chat_message" | string;
  label?: string;
  title?: string;
  preview: string;
  created_at?: string;
}

export interface ForgetCard {
  id: string;
  agent_id?: string;
  query?: string;
  query_text?: string;
  items?: ForgetCardItem[];
  memories?: ForgetCardItem[];
  documents?: ForgetCardItem[];
  messages?: ForgetCardItem[];
  confirmed?: boolean;
  cancelled?: boolean;
  receipt?: ForgetReceipt;
}

export interface ForgetReceipt {
  deleted_count: number;
  deleted_memories?: number;
  deleted_docs?: number;
  deleted_messages?: number;
  retained_notice: string;
}

export interface RunStep {
  id?: string;
  stage: string;
  title?: string;
  status: string; // completed, blocked, waiting_approval, waiting_takeover, unknown_outcome, stopping, failed, stopped, running, skipped
  guard_verdict?: "allow" | "mask" | "block" | "approve" | string;
  sandbox_used?: boolean;
  summary: string;
  duration_ms?: number;
  timestamp?: string;
  detail?: string;
}

export interface Run {
  id: string;
  agent_id: string;
  agent_name?: string;
  trigger_label?: string;
  input_text?: string;
  output_text?: string;
  status: string; // completed, waiting_approval, waiting_takeover, unknown_outcome, stopping, blocked, failed, stopped, running, cancelled, pending
  overall_status?: string;
  termination_reason?: string;
  external_read_mark?: boolean;
  simulated_actions?: SimulatedAction[];
  would_require_approvals?: SimulatedAction[];
  forget_card?: ForgetCard;
  saved_memory_count?: number;
  saved_memory_notice?: string;
  filtered_instructions?: string[];
  site_blocked_host?: string;
  site_blocked_url?: string;
  is_test_run?: boolean;
  revision_number?: number;
  brain_version?: number;
  duration_ms?: number;
  started_at: string;
  finished_at?: string;
  steps: RunStep[];
  pending_approval_id?: string;
  forget_receipt?: ForgetReceipt;
}

export interface Approval {
  id: string;
  run_id?: string;
  agent_id: string;
  agent_name?: string;
  kind?: "action" | "guard_block" | "guard_block_choice" | string;
  action_name: string;
  destination?: string;
  reason?: string;
  parsed_args?: Record<string, unknown>;
  outbound_summary?: string;
  risk_level?: "low" | "medium" | "high" | "critical";
  always_approve_required?: boolean;
  allowed_scopes?: ApprovalScope[];
  guard_rule?: string;
  guard_stage?: string;
  masked_preview?: string;
  status:
    | "pending"
    | "approved"
    | "rejected"
    | "masked_and_sent"
    | "edited_and_sent"
    | "cancelled"
    | "expired"
    | string;
  decided_scope?: ApprovalScope;
  expires_at?: string;
  created_at: string;
  decided_at?: string;
}

export interface ApprovalDecideResponse {
  approval?: Approval;
  run?: Run;
  pending_approval?: Approval;
}

export interface MarketPluginPermission {
  id?: string;
  name: string;
  description: string;
  reason?: string;
  required: boolean;
  risk_level?: "critical" | "high" | "medium" | "low" | string;
  category?: string;
  connection_service?: string;
  scopes?: string[];
}

export interface MarketPluginReview {
  id?: string;
  account_id?: string;
  author: string;
  score: number;
  review: string;
  version?: string;
  is_own?: boolean;
  created_at: string;
}

export interface MarketPluginVerificationReport {
  status?: string;
  passed?: boolean;
  verified_at?: string;
  summary?: string;
  report_digest?: string;
  sections?: Array<{
    title: string;
    status: string;
    detail: string;
  }>;
  stages?: Array<{
    stage: string;
    status: string;
    findings?: Array<{
      code: string;
      severity: string;
      field: string;
      message: string;
    }>;
  }>;
  not_checked?: string[];
  signature_info?: string;
  runtime_info?: string;
  network_targets?: string[];
  permission_summary?: string;
  static_scan?: string;
  text_scan?: string;
  dynamic_scan?: string;
  limitations?: string;
}

export interface MarketPluginUpdateInfo {
  target_version: string;
  published_at?: string;
  publisher_changelog?: string;
  expands_permissions?: boolean;
  permission_diff?: Array<{
    kind: "added" | "removed" | "changed" | string;
    name: string;
    description?: string;
    risk_level?: string;
  }>;
  text_diff?: Array<{
    field: string;
    before?: string;
    after?: string;
  }>;
  permission_summary_digest?: string;
  major_change?: boolean;
}

export interface MarketPlugin {
  id: string;
  canonical_id?: string;
  name: string;
  version: string;
  publisher: string;
  license?: string;
  published_at?: string;
  verified_at?: string;
  market_name?: string;
  is_official?: boolean;
  is_preview?: boolean;
  runtime?: "wasm" | "container" | "builtin" | string;
  requires_isolation?: boolean;
  has_network?: boolean;
  has_payment?: boolean;
  has_external_operator?: boolean;
  external_operator_name?: string;
  unofficial_service_notice?: boolean | string;
  connections?: Array<{
    service_name: string;
    scopes?: string[];
    required?: boolean;
    unofficial?: boolean;
  }>;
  data_handling?: string;
  privacy_policy_url?: string;
  custom_market_notice?: string;
  similar_installed_conflict?:
    | {
        conflicting_plugin_id: string;
        conflicting_name: string;
        reason?: string;
      }
    | string;
  dependencies?: Array<{
    plugin_id: string;
    name?: string;
    version?: string;
    installed?: boolean;
  }>;
  description: string;
  flow_summary?: string;
  blocks: Array<{
    id?: string;
    name: string;
    kind: BlockKind;
    slot: SlotName;
    description?: string;
    requires_approval?: boolean;
  }>;
  permissions: MarketPluginPermission[];
  permission_summary_digest?: string;
  signature_verified: boolean;
  ed25519_key_id?: string;
  verification_status: "passed" | "caution" | "pending" | "failed" | string;
  verification_summary?: string;
  verification_report?: MarketPluginVerificationReport;
  rating_average: number;
  rating_count: number;
  rating_distribution?: Record<string, number>;
  current_version_rating_average?: number;
  current_version_rating_count?: number;
  major_change_in_version?: boolean;
  major_change_version?: string;
  active_install_count?: number;
  reviews?: MarketPluginReview[];
  installed?: boolean;
  installed_agent_ids?: string[];
  consents_by_agent?: Record<
    string,
    {
      granted_optional_perms: string[];
      granted_connection_scopes?: Record<string, string[]> | string[];
      consented_at?: string;
      version?: string;
    }
  >;
  version_history?: Array<{
    version: string;
    published_at?: string;
    summary?: string;
    major_change?: boolean;
  }>;
  available_update?: MarketPluginUpdateInfo;
  deprecated?: boolean;
  deprecation_notice?: string;
  revoked?: boolean;
  suspended?: boolean;
  status?: "active" | "deprecated" | "revoked" | "suspended" | string;
  revocation_reason?: string;
}

export interface UninstallImpact {
  plugin_id: string;
  market_name?: string;
  affected_agents: Array<{
    agent_id: string;
    agent_name: string;
    has_active_run?: boolean;
    block_names?: string[];
  }>;
  active_runs_count: number;
  storage_items_count?: number;
  storage_notice?: string;
  cannot_delete_notice?: string;
}

export interface UninstallPluginResult {
  uninstalled: boolean;
  mode?: string;
  affected_agents?: number;
  deleted_storage?: boolean;
  cannot_delete_items?: string[];
  summary?: string;
}

export interface RatingEligibility {
  eligible: boolean;
  reason?: string;
  installed?: boolean;
  has_executed?: boolean;
  min_usage_met?: boolean;
  existing_review?: MarketPluginReview;
}

export interface CustomMarket {
  id: string;
  name: string;
  url: string;
  public_key_hex: string;
  fingerprint_hex?: string;
  is_official?: boolean;
  last_edition?: number;
  last_synced_at?: string;
  verified?: boolean;
  status?: string;
  created_at?: string;
}

export interface GuardEvent {
  id: string;
  agent_id?: string;
  agent_name?: string;
  run_id?: string;
  stage: string;
  verdict: "block" | "mask" | "warn" | "allow" | string;
  rule: string;
  destination?: string;
  summary: string;
  created_at: string;
}

export interface Connection {
  id: string;
  service_name: string;
  host: string;
  auth_method?: "api_key" | "delegated_auth";
  scope: string;
  selected_scopes?: string[];
  status?:
    | "connected"
    | "unverified"
    | "reconnect_required"
    | "paused"
    | "disconnecting"
    | "expired"
    | "revoked"
    | string;
  last_tested_at?: string;
  last_test_error?: string;
  token_expires_at?: string;
  created_at?: string;
}

export interface ConnectionTestResult {
  ok: boolean;
  status_code: number;
  tls_verified: boolean;
  latency_ms: number;
  error_summary?: string;
  connection_status: string;
}

export interface ConnectionDeleteResult {
  deleted: boolean;
  status?: string;
  deleted_docs: number;
  deleted_memories: number;
  retained_notice: string;
  manual_revoke_notice?: string;
}

export interface ConnectionDisconnectPreview {
  connection_id: string;
  service_name?: string;
  doc_count?: number;
  memory_count?: number;
  affected_agents?: Array<{ id: string; name: string }>;
}

export interface SandboxRecord {
  id: string;
  profile: string;
  verdict: string;
  passed_to_agent: boolean;
  summary: string;
  target_hint?: string;
  duration_ms?: number;
  created_at: string;
}

export interface ModelProvider {
  id: string;
  scope: "platform" | "workspace" | string;
  workspace_id?: string;
  kind: "llm" | "embedding" | string;
  display_name: string;
  provider: "openai_compat" | "anthropic_compat" | "local_mock" | string;
  default_model: string;
  endpoint_url?: string;
  has_api_key: boolean;
  zero_data_retention: boolean;
  no_training: boolean;
  retention_policy: string;
  region: string;
  evidence_url: string;
  allowed_max_grade: string;
  confirmed_at: string;
  confirmed_by: string;
  expires_at?: string;
  is_default: boolean;
  active: boolean;
  last_tested_at?: string;
  last_test_ok?: boolean;
  last_test_error?: string;
  created_at: string;
  updated_at: string;
}

export interface CreateModelProviderInput {
  scope?: "platform" | "workspace";
  kind?: "llm" | "embedding";
  display_name?: string;
  provider: "openai_compat" | "anthropic_compat" | "local_mock" | string;
  default_model?: string;
  endpoint_url?: string;
  api_key?: string;
  zero_data_retention: boolean;
  no_training: boolean;
  retention_policy: string;
  region: string;
  evidence_url: string;
  allowed_max_grade?: string;
  is_default?: boolean;
  active?: boolean;
  test_connection?: boolean;
}

export interface ModelProviderTestResult {
  ok: boolean;
  tls_verified: boolean;
  status_code: number;
  latency_ms: number;
  error_summary?: string;
  provider?: ModelProvider;
}

export interface KnowledgeDoc {
  id: string;
  filename: string;
  size_bytes?: number;
  chunk_count?: number;
  provenance?: string; // always "external" (OD-68)
  data_class?: string;
  version?: number;
  status?: "active" | "held" | "quarantined" | string;
  agent_ids?: string[];
  temporary?: boolean;
  expires_at?: string;
  conversation_id?: string;
  hidden_segments?: string[];
  inspection_summary?: string;
  derived_memory_count?: number;
  content?: string;
  created_at: string;
}

export interface MemoryItem {
  id: string;
  agent_id?: string;
  agent_name?: string;
  content: string;
  provenance?: "owner" | "external" | "model" | string;
  subject?: "self" | "third_party" | string;
  subject_label?: string;
  data_class?: string;
  usage?: string;
  status?: "active" | "held" | "expired" | string;
  expiring_soon?: boolean;
  pinned?: boolean;
  source_detail?: string;
  connection_disconnected?: boolean;
  replaces_id?: string;
  expires_at?: string;
  created_at: string;
}

export interface Notification {
  id: string;
  agent_id?: string;
  agent_name?: string;
  event_kind?: string;
  importance: NotifyImportance;
  title: string;
  body: string;
  read: boolean;
  target_ref?: string;
  approval_id?: string;
  run_id?: string;
  dedupe_count?: number;
  site_blocked_host?: string;
  site_blocked_url?: string;
  detail?: string;
  created_at: string;
}

export interface AuditStatus {
  valid: boolean;
  total_entries: number;
  head_hash?: string;
  platform_valid?: boolean;
  platform_entries?: number;
  last_verified_at?: string;
  error?: string;
}

export interface UserSettings {
  theme: ThemeMode;
  font_size_scale?: FontSizeScale;
  timezone?: string;
  sound_enabled: boolean;
  quiet_hours_enabled: boolean;
  quiet_start: string;
  quiet_end: string;
  allow_urgent_in_quiet_hours?: boolean;
  edge_glow_enabled?: boolean;
  reduced_motion?: boolean;
}

export interface CompareSideMetrics {
  revision_id: string;
  revision_label?: string;
  latency_ms: number;
  tokens?: number;
  guard_verdict?: string;
  cost_krw?: number;
}

export type CompareChoice = "left" | "right" | "tie" | "both_bad";

export interface CompareBatch {
  batch_id: string;
  input_text: string;
  output_a: string;
  output_b: string;
  winner?: "A" | "B" | CompareChoice;
  revealed?: boolean;
  model_only_diff?: boolean;
  metrics_a?: CompareSideMetrics;
  metrics_b?: CompareSideMetrics;
}

export interface CompareItemV2 {
  index: number;
  input_text: string;
  output_left: string;
  output_right: string;
  choice?: CompareChoice;
  metrics_left?: CompareSideMetrics;
  metrics_right?: CompareSideMetrics;
}

export interface CompareBatchV2 {
  batch_id: string;
  revision_a_id?: string;
  revision_b_id?: string;
  model_only_diff?: boolean;
  revealed: boolean;
  items: CompareItemV2[];
  summary?: {
    left_wins: number;
    right_wins: number;
    ties: number;
    both_bad: number;
    recommended_revision_id?: string;
    recommended_label?: string;
  };
  metrics_a?: CompareSideMetrics;
  metrics_b?: CompareSideMetrics;
  created_at?: string;
}

export interface BootstrapResponse {
  initialized: boolean;
  authenticated?: boolean;
  preview_mode: boolean;
  setup_code_required?: boolean;
  guard_blocks_enabled?: boolean;
  user?: User;
  workspace?: Workspace;
  workspaces?: WorkspaceSummary[];
  usage?: UsageSummary;
  market_settings?: MarketSettings;
  sandbox_status: SandboxStatus;
  agents: Agent[];
  triggers?: AgentTrigger[];
  notifications: Notification[];
  pending_approvals: Approval[];
  approvals?: Approval[];
  marketplace: MarketPlugin[];
  installed_marketplace?: MarketPlugin[];
  custom_markets: CustomMarket[];
  guard_events: GuardEvent[];
  connections: Connection[];
  model_providers?: ModelProvider[];
  knowledge: KnowledgeDoc[];
  memories: MemoryItem[];
  audit_status: AuditStatus;
  settings?: UserSettings;
  runs?: Run[];
}

export interface SetupResponse extends Partial<BootstrapResponse> {
  user?: User;
  workspace?: Workspace;
  access_token?: string;
  refresh_token?: string;
  recovery_codes?: string[];
  official_recall_warning?: string;
}

export interface ChatAttachmentRef {
  id?: string;
  doc_id?: string;
  filename?: string;
  temporary?: boolean;
  expired?: boolean;
  expires_at?: string;
  promoted?: boolean;
}

export interface ChatMessage {
  id: string;
  role: "user" | "assistant" | "system";
  content: string;
  provenance: "owner" | "model" | "platform" | "external";
  timestamp: string;
  run_id?: string;
  run?: Run;
  is_test_run?: boolean;
  approval_id?: string;
  attachments?: ChatAttachmentRef[];
  input_masked?: boolean;
  forget_card?: ForgetCard;
  forget_receipt?: ForgetReceipt;
}
