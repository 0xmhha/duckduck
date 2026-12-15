// SPDX-License-Identifier: AGPL-3.0-only

export type AutonomyLevel = "L0" | "L1" | "L2" | "L3";
export type AgentState = "active" | "paused" | "stopped" | "draft";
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
export type ThemeMode = "light" | "dark";
export type ApprovalDecision = "approve" | "reject" | "mask_and_send" | "cancel" | "edit";
export type ApprovalScope = "once" | "this_run" | "site_until" | "always";

export interface User {
  id: string;
  email: string;
  display_name: string;
  role?: string;
}

export interface Workspace {
  id: string;
  name: string;
  kind?: "personal" | "team";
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
  kind: "schedule" | "webhook" | string;
  name?: string;
  cron_expr?: string;
  prompt?: string;
  webhook_url?: string;
  webhook_secret?: string;
  enabled?: boolean;
  last_fired_at?: string;
  created_at?: string;
}

export interface AgentRevision {
  id: string;
  revision_number: number;
  label?: "live" | "candidate" | "latest" | string;
  brain_version?: number;
  blocks: RuntimeBlock[];
  created_at: string;
  summary?: string;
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
}

export interface BrainVersion extends BrainData {
  id: string;
  version_number: number;
  version_label?: string;
  sha256?: string;
  hash?: string;
  label?: "live" | "candidate" | string;
  created_at: string;
  note?: string;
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
  template_id?: string;
  live_revision_id?: string;
  live_revision_number?: number;
  candidate_revision_id?: string;
  live_brain_version?: number;
  guard_active?: boolean;
  last_run_status?: string;
  last_run_at?: string;
  blocks?: RuntimeBlock[];
  revisions?: AgentRevision[];
  brain?: BrainVersion;
  brain_versions?: BrainVersion[];
  created_at?: string;
  updated_at?: string;
}

export interface RunStep {
  id?: string;
  stage: string;
  title?: string;
  status: string; // completed, blocked, waiting_approval, failed, stopped, running, skipped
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
  status: string; // completed, waiting_approval, blocked, failed, stopped, running, cancelled
  is_test_run?: boolean;
  revision_number?: number;
  brain_version?: number;
  duration_ms?: number;
  started_at: string;
  finished_at?: string;
  steps: RunStep[];
  pending_approval_id?: string;
  forget_receipt?: {
    deleted_count: number;
    retained_notice: string;
  };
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

export interface MarketPlugin {
  id: string;
  name: string;
  version: string;
  publisher: string;
  market_name?: string;
  is_official?: boolean;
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
  permissions: Array<{
    name: string;
    description: string;
    required: boolean;
  }>;
  signature_verified: boolean;
  ed25519_key_id?: string;
  verification_status: "passed" | "caution" | "pending" | "failed" | string;
  verification_summary?: string;
  rating_average: number;
  rating_count: number;
  reviews?: Array<{
    author: string;
    score: number;
    review: string;
    created_at: string;
  }>;
  installed?: boolean;
  installed_agent_ids?: string[];
  revoked?: boolean;
  suspended?: boolean;
  status?: "active" | "revoked" | "suspended" | string;
  revocation_reason?: string;
}

export interface CustomMarket {
  id: string;
  name: string;
  url: string;
  public_key_hex: string;
  verified?: boolean;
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
  scope: string;
  status?: "connected" | "expired" | "revoked" | string;
  created_at?: string;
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
  created_at: string;
}

export interface MemoryItem {
  id: string;
  agent_id?: string;
  agent_name?: string;
  content: string;
  provenance?: "owner" | "external" | "model" | string;
  subject?: "self" | "third_party" | string;
  data_class?: string;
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
}

export interface CompareBatch {
  batch_id: string;
  input_text: string;
  output_a: string;
  output_b: string;
  winner?: "A" | "B";
  revealed?: boolean;
  metrics_a?: CompareSideMetrics;
  metrics_b?: CompareSideMetrics;
}

export interface BootstrapResponse {
  initialized: boolean;
  authenticated?: boolean;
  preview_mode: boolean;
  user?: User;
  workspace?: Workspace;
  sandbox_status: SandboxStatus;
  agents: Agent[];
  notifications: Notification[];
  pending_approvals: Approval[];
  approvals?: Approval[];
  marketplace: MarketPlugin[];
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

export interface ChatMessage {
  id: string;
  role: "user" | "assistant" | "system";
  content: string;
  provenance: "owner" | "model" | "platform" | "external";
  timestamp: string;
  run?: Run;
  is_test_run?: boolean;
  approval_id?: string;
}
