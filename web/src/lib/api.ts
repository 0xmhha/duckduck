// SPDX-License-Identifier: AGPL-3.0-only
import type {
  Agent,
  AgentTrigger,
  Approval,
  ApprovalDecideResponse,
  ApprovalDecision,
  ApprovalScope,
  AuditStatus,
  AutonomyLevel,
  BootstrapResponse,
  BrainData,
  BrainDiffLine,
  BrainDiffResponse,
  BrainVersion,
  ChatMessage,
  CompareBatch,
  Connection,
  ConnectionDeleteResult,
  ConnectionTestResult,
  CreateModelProviderInput,
  CustomMarket,
  GuardEvent,
  InviteInfo,
  InviteRecord,
  KnowledgeDoc,
  MarketPlugin,
  MarketSettings,
  MemoryItem,
  ModelProvider,
  ModelProviderTestResult,
  Notification,
  PreviewRunResponse,
  RatingEligibility,
  Run,
  RuntimeBlock,
  SandboxStatus,
  SessionInfo,
  SetupResponse,
  UninstallImpact,
  UninstallPluginResult,
  UsageLimits,
  UsageSummary,
  User,
  UserSettings,
  Workspace,
  WorkspaceMember,
  WorkspaceSummary,
} from "./types";

const API_BASE = "/api/v1";

// Active workspace context attached via X-Workspace-ID header & SSE query param (F-806)
let activeWorkspaceId: string | null = null;

export function setActiveWorkspaceId(workspaceId: string | null): void {
  activeWorkspaceId = workspaceId && workspaceId.trim() ? workspaceId.trim() : null;
}

export function getActiveWorkspaceId(): string | null {
  return activeWorkspaceId;
}

export class ApiError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly reason?: string;
  public readonly data?: Record<string, unknown>;

  constructor(
    status: number,
    code: string,
    message: string,
    reason?: string,
    data?: Record<string, unknown>
  ) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.reason = reason;
    this.data = data;
  }
}

export function isMfaRequiredError(err: unknown): boolean {
  if (!(err instanceof ApiError)) return false;
  return (
    err.code === "mfa_required" ||
    err.data?.error === "mfa_required" ||
    err.data?.mfa_required === true
  );
}

export class ReauthRequiredError extends ApiError {
  constructor(reason: string) {
    super(403, "reauth_required", reason || "보안을 완화하는 변경에는 본인 재확인이 필요해요.", reason);
    this.name = "ReauthRequiredError";
  }
}

export class ReauthCancelledError extends Error {
  constructor(message = "본인 확인을 취소했어요.") {
    super(message);
    this.name = "ReauthCancelledError";
  }
}

export class BackendUnreachableError extends Error {
  constructor(message = "서버에 연결할 수 없어요.") {
    super(message);
    this.name = "BackendUnreachableError";
  }
}

// Deduplicated 15m access cookie refresh promise (P0-7)
let inFlightRefresh: Promise<boolean> | null = null;

async function tryRefreshAccessToken(): Promise<boolean> {
  if (inFlightRefresh) return inFlightRefresh;
  inFlightRefresh = (async () => {
    try {
      const res = await fetch(`${API_BASE}/auth/refresh`, {
        method: "POST",
        credentials: "include",
        headers: { Accept: "application/json" },
      });
      return res.ok;
    } catch {
      return false;
    } finally {
      inFlightRefresh = null;
    }
  })();
  return inFlightRefresh;
}

const NO_REFRESH_PATHS = new Set([
  "/auth/login",
  "/auth/signup",
  "/auth/setup",
  "/setup",
  "/setup/sandbox-recheck",
  "/auth/refresh",
]);

function shouldSkipRefresh(path: string): boolean {
  if (NO_REFRESH_PATHS.has(path)) return true;
  if (path.startsWith("/auth/invites/")) return true;
  return false;
}

async function request<T>(
  path: string,
  options?: {
    method?: string;
    body?: unknown;
    reauthToken?: string;
    workspaceId?: string | null;
    _retriedAfterRefresh?: boolean;
  }
): Promise<T> {
  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  if (options?.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  if (options?.reauthToken) {
    headers["X-Reauth-Token"] = options.reauthToken;
  }
  const resolvedWsId = options?.workspaceId !== undefined ? options.workspaceId : activeWorkspaceId;
  if (resolvedWsId) {
    headers["X-Workspace-ID"] = resolvedWsId;
  }

  let res: Response;
  try {
    res = await fetch(`${API_BASE}${path}`, {
      method: options?.method ?? "GET",
      credentials: "include",
      headers,
      body: options?.body !== undefined ? JSON.stringify(options.body) : undefined,
    });
  } catch {
    throw new BackendUnreachableError();
  }

  // P0-7: Automatic 15m access token refresh on 401
  if (res.status === 401 && !options?._retriedAfterRefresh && !shouldSkipRefresh(path)) {
    const refreshed = await tryRefreshAccessToken();
    if (refreshed) {
      return request<T>(path, { ...options, _retriedAfterRefresh: true });
    }
  }

  const contentType = res.headers.get("content-type") ?? "";
  const isJson = contentType.includes("application/json");

  // P0-4: ONLY treat non-JSON 502/503/504 (proxy/gateway HTML) as BackendUnreachableError.
  // Real Go backend JSON errors (e.g. engine_resume_failed 502) MUST throw ApiError!
  if ((res.status === 502 || res.status === 503 || res.status === 504) && !isJson) {
    throw new BackendUnreachableError(`서버 응답 오류 (${res.status})`);
  }

  const payload = isJson ? await res.json().catch(() => ({})) : await res.text().catch(() => "");

  if (!res.ok) {
    const obj = (typeof payload === "object" && payload !== null ? payload : {}) as Record<string, unknown>;
    const code = String(obj.code ?? obj.error ?? `http_${res.status}`);
    const reason = String(obj.reason ?? obj.message ?? obj.detail ?? "");
    if (res.status === 403 && code === "reauth_required") {
      throw new ReauthRequiredError(reason || "보호를 줄이는 변경에는 본인 재확인이 필요해요.");
    }
    throw new ApiError(res.status, code, reason || `요청 처리에 실패했어요 (${res.status})`, reason, obj);
  }

  if (res.status === 204) {
    return {} as T;
  }

  return payload as T;
}

function asStringArray(val: unknown): string[] {
  if (Array.isArray(val)) return val.map((x) => String(x)).filter(Boolean);
  if (typeof val === "string") {
    return val
      .split(/\r?\n|,/)
      .map((s) => s.trim())
      .filter(Boolean);
  }
  return [];
}

export function normalizeBrainVersion(raw: Record<string, unknown>): BrainVersion {
  return {
    id: String(raw.id ?? `brain-v${raw.version_number ?? 1}`),
    version_number: Number(raw.version_number ?? raw.version ?? 1),
    version_label: raw.version_label ? String(raw.version_label) : undefined,
    sha256: raw.sha256 ? String(raw.sha256) : raw.hash ? String(raw.hash) : undefined,
    hash: raw.hash ? String(raw.hash) : raw.sha256 ? String(raw.sha256) : undefined,
    label: raw.label ? String(raw.label) : undefined,
    persona: String(raw.persona ?? ""),
    skills: asStringArray(raw.skills),
    policy_do: asStringArray(raw.policy_do),
    policy_dont: asStringArray(raw.policy_dont),
    policy_ask_first: asStringArray(raw.policy_ask_first),
    allowed_domains: asStringArray(raw.allowed_domains),
    autonomy_level: (raw.autonomy_level as AutonomyLevel | undefined) ?? undefined,
    raw_text: raw.raw_text !== undefined ? String(raw.raw_text) : undefined,
    created_at: String(raw.created_at ?? new Date().toISOString()),
    note: raw.note ? String(raw.note) : undefined,
  };
}

export const api = {
  getBootstrap(): Promise<BootstrapResponse> {
    return request<BootstrapResponse>("/bootstrap");
  },

  setup(input: {
    email: string;
    password: string;
    display_name: string;
    workspace_name: string;
    preview_ack: true;
    setup_code?: string;
    official_market_enabled?: boolean;
    official_mirror_url?: string;
    signup_mode?: string;
    model_provider?: CreateModelProviderInput;
  }): Promise<SetupResponse> {
    return request<SetupResponse>("/setup", { method: "POST", body: input });
  },

  setupSandboxRecheck(): Promise<SandboxStatus> {
    return request<SandboxStatus>("/setup/sandbox-recheck", { method: "POST" });
  },

  // Invites, Signup & Account Profile (F-801)
  createInvite(input?: { invited_email?: string }): Promise<{
    id: string;
    invite_token: string;
    invite_url: string;
    invited_email?: string;
    expires_at: string;
  }> {
    return request("/admin/invites", { method: "POST", body: input ?? {} });
  },

  async listInvites(): Promise<InviteRecord[]> {
    const raw = await request<InviteRecord[] | { invites?: InviteRecord[] }>("/admin/invites");
    return Array.isArray(raw) ? raw : raw.invites ?? [];
  },

  revokeInvite(id: string): Promise<{ revoked: boolean }> {
    return request(`/admin/invites/${encodeURIComponent(id)}`, { method: "DELETE" });
  },

  getInvite(token: string): Promise<InviteInfo> {
    return request<InviteInfo>(`/auth/invites/${encodeURIComponent(token)}`);
  },

  signup(input: {
    invite_token: string;
    email: string;
    password: string;
    display_name: string;
    preview_ack: true;
  }): Promise<{
    user: User;
    workspace: Workspace;
    access_token?: string;
    refresh_token?: string;
    recovery_codes: string[];
  }> {
    return request("/auth/signup", { method: "POST", body: input });
  },

  getProfile(): Promise<User> {
    return request<User>("/account/profile");
  },

  updateProfile(input: {
    display_name?: string;
    phone?: string;
    language?: string;
    timezone?: string;
  }): Promise<User> {
    return request<User>("/account/profile", { method: "PATCH", body: input });
  },

  changeEmail(input: { new_email: string; reauth_token: string }): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>("/account/email", {
      method: "POST",
      body: input,
      reauthToken: input.reauth_token,
    });
  },

  changePassword(input: { current_password: string; new_password: string }): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>("/account/password", {
      method: "POST",
      body: input,
    });
  },

  ackPreview(): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>("/auth/preview-ack", {
      method: "POST",
      body: { accepted: true },
    });
  },

  // Login, MFA & Reauth (F-803, F-805)
  login(input: {
    email: string;
    password: string;
    totp_code?: string;
    recovery_code?: string;
    device_label?: string;
  }): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>("/auth/login", { method: "POST", body: input });
  },

  enrollMfa(): Promise<{ secret: string; otpauth_uri: string }> {
    return request<{ secret: string; otpauth_uri: string }>("/auth/mfa/enroll", { method: "POST" });
  },

  verifyMfa(totpCode: string): Promise<{ mfa_enabled: true; recovery_codes: string[] }> {
    return request<{ mfa_enabled: true; recovery_codes: string[] }>("/auth/mfa/verify", {
      method: "POST",
      body: { totp_code: totpCode },
    });
  },

  disableMfa(reauthToken: string): Promise<{ mfa_enabled: false; paused_connections: number }> {
    return request<{ mfa_enabled: false; paused_connections: number }>("/auth/mfa/disable", {
      method: "POST",
      body: { reauth_token: reauthToken },
      reauthToken,
    });
  },

  regenerateRecoveryCodes(reauthToken: string): Promise<{ recovery_codes: string[] }> {
    return request<{ recovery_codes: string[] }>("/auth/mfa/recovery-codes", {
      method: "POST",
      body: { reauth_token: reauthToken },
      reauthToken,
    });
  },

  logout(): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>("/auth/logout", { method: "POST" });
  },

  refresh(): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>("/auth/refresh", { method: "POST" });
  },

  reauth(
    password: string,
    boundKind?: string,
    targetId?: string,
    totpCode?: string,
    paramsDigest?: string
  ): Promise<{ reauth_token: string; expires_at: string }> {
    const body: Record<string, unknown> = { password };
    if (totpCode) body.totp_code = totpCode;
    if (boundKind) body.bound_kind = boundKind;
    if (targetId) body.target_id = targetId;
    if (paramsDigest) body.params_digest = paramsDigest;
    return request<{ reauth_token: string; expires_at: string }>("/auth/reauth", {
      method: "POST",
      body,
    });
  },

  // Active Sessions (F-804)
  async listSessions(): Promise<SessionInfo[]> {
    const raw = await request<SessionInfo[] | { sessions?: SessionInfo[] }>("/auth/sessions");
    return Array.isArray(raw) ? raw : raw.sessions ?? [];
  },

  revokeSession(id: string): Promise<{ revoked: boolean; is_current: boolean }> {
    return request<{ revoked: boolean; is_current: boolean }>(
      `/auth/sessions/${encodeURIComponent(id)}`,
      { method: "DELETE" }
    );
  },

  revokeAllSessions(): Promise<{ revoked_all: boolean }> {
    return request<{ revoked_all: boolean }>("/auth/sessions/revoke-all", { method: "POST" });
  },

  // Workspaces & Members (F-806, F-808)
  async listWorkspaces(): Promise<WorkspaceSummary[]> {
    const raw = await request<WorkspaceSummary[] | { workspaces?: WorkspaceSummary[] }>("/workspaces");
    return Array.isArray(raw) ? raw : raw.workspaces ?? [];
  },

  createWorkspace(input: { name: string; kind: "personal" | "team" }): Promise<Workspace> {
    return request<Workspace>("/workspaces", { method: "POST", body: input });
  },

  async listWorkspaceMembers(workspaceId: string): Promise<WorkspaceMember[]> {
    const raw = await request<WorkspaceMember[] | { members?: WorkspaceMember[] }>(
      `/workspaces/${encodeURIComponent(workspaceId)}/members`
    );
    return Array.isArray(raw) ? raw : raw.members ?? [];
  },

  upsertWorkspaceMember(
    workspaceId: string,
    input: { account_id?: string; email?: string; role: string; reauth_token?: string }
  ): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>(
      `/workspaces/${encodeURIComponent(workspaceId)}/members`,
      {
        method: "POST",
        body: input,
        reauthToken: input.reauth_token,
      }
    );
  },

  removeWorkspaceMember(workspaceId: string, accountId: string): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>(
      `/workspaces/${encodeURIComponent(workspaceId)}/members/${encodeURIComponent(accountId)}`,
      { method: "DELETE" }
    );
  },

  transferWorkspaceOwnership(
    workspaceId: string,
    input: { target_account_id: string; reauth_token: string }
  ): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>(
      `/workspaces/${encodeURIComponent(workspaceId)}/transfer-ownership`,
      {
        method: "POST",
        body: input,
        reauthToken: input.reauth_token,
      }
    );
  },

  // Usage & Workspace Limits (F-822)
  getUsage(): Promise<UsageSummary> {
    return request<UsageSummary>("/usage");
  },

  updateUsageLimits(input: {
    scope?: "workspace" | "default";
    limits: UsageLimits;
  }): Promise<UsageSummary> {
    return request<UsageSummary>("/usage/limits", {
      method: "PUT",
      body: input,
    });
  },

  listAgents(): Promise<{ agents?: Agent[] } | Agent[]> {
    return request<{ agents?: Agent[] } | Agent[]>("/agents");
  },

  createAgent(input: {
    name: string;
    description: string;
    template_id?: string;
    autonomy_level: AutonomyLevel;
  }): Promise<Agent> {
    return request<Agent>("/agents", { method: "POST", body: input });
  },

  previewRun(input: {
    template_id: string;
    name: string;
    description: string;
    autonomy_level: AutonomyLevel;
    message: string;
  }): Promise<PreviewRunResponse> {
    return request<PreviewRunResponse>("/agents/preview-run", { method: "POST", body: input });
  },

  updateAgent(
    agentId: string,
    input: {
      name?: string;
      description?: string;
      state?: string;
      autonomy_level?: AutonomyLevel;
      reauth_token?: string;
    }
  ): Promise<Agent> {
    return request<Agent>(`/agents/${encodeURIComponent(agentId)}`, {
      method: "PATCH",
      body: input,
      reauthToken: input.reauth_token,
    });
  },

  deleteAgent(agentId: string): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>(`/agents/${encodeURIComponent(agentId)}`, {
      method: "DELETE",
    });
  },

  updateAssembly(
    agentId: string,
    input: { blocks: RuntimeBlock[]; save_as_candidate?: boolean; reauth_token?: string }
  ): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>(`/agents/${encodeURIComponent(agentId)}/assembly`, {
      method: "PUT",
      body: input,
      reauthToken: input.reauth_token,
    });
  },

  promoteRevision(
    agentId: string,
    targetRevisionId?: string,
    reauthToken?: string
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = {};
    if (targetRevisionId) body.target_revision_id = targetRevisionId;
    if (reauthToken) body.reauth_token = reauthToken;
    return request<Record<string, unknown>>(`/agents/${encodeURIComponent(agentId)}/revisions/promote`, {
      method: "POST",
      body,
      reauthToken,
    });
  },

  rollbackRevision(
    agentId: string,
    targetRevisionId: string,
    reauthToken?: string
  ): Promise<Record<string, unknown>> {
    const body: Record<string, unknown> = { target_revision_id: targetRevisionId };
    if (reauthToken) body.reauth_token = reauthToken;
    return request<Record<string, unknown>>(`/agents/${encodeURIComponent(agentId)}/revisions/rollback`, {
      method: "POST",
      body,
      reauthToken,
    });
  },

  async listTriggers(agentId: string): Promise<AgentTrigger[]> {
    const raw = await request<AgentTrigger[] | { triggers?: AgentTrigger[] }>(
      `/agents/${encodeURIComponent(agentId)}/triggers`
    );
    return Array.isArray(raw) ? raw : raw.triggers ?? [];
  },

  createTrigger(
    agentId: string,
    input: { kind: "schedule" | "webhook"; name?: string; cron_expr?: string; prompt?: string }
  ): Promise<{ trigger: AgentTrigger; webhook_url?: string; webhook_secret?: string }> {
    return request<{ trigger: AgentTrigger; webhook_url?: string; webhook_secret?: string }>(
      `/agents/${encodeURIComponent(agentId)}/triggers`,
      { method: "POST", body: input }
    );
  },

  deleteTrigger(agentId: string, triggerId: string): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>(
      `/agents/${encodeURIComponent(agentId)}/triggers/${encodeURIComponent(triggerId)}`,
      { method: "DELETE" }
    );
  },

  async getBrain(agentId: string): Promise<{ current?: BrainVersion; versions: BrainVersion[] }> {
    const raw = await request<Record<string, unknown>>(`/agents/${encodeURIComponent(agentId)}/brain`);
    const rawVersions = Array.isArray(raw.versions)
      ? raw.versions
      : Array.isArray(raw.brain_versions)
        ? raw.brain_versions
        : [];
    const versions = rawVersions.map((v) => normalizeBrainVersion(v as Record<string, unknown>));
    const currentRaw = (raw.current ?? raw.brain ?? raw.live ?? (raw.persona !== undefined ? raw : undefined)) as
      | Record<string, unknown>
      | undefined;
    const current = currentRaw ? normalizeBrainVersion(currentRaw) : versions[0];
    return { current, versions };
  },

  saveBrain(
    agentId: string,
    input: BrainData & {
      save_as_candidate?: boolean;
      reauth_token?: string;
      note?: string;
    }
  ): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>(`/agents/${encodeURIComponent(agentId)}/brain`, {
      method: "POST",
      body: input,
      reauthToken: input.reauth_token,
    });
  },

  async diffBrain(agentId: string, fromVer: string, toVer: string): Promise<BrainDiffResponse> {
    const raw = await request<Record<string, unknown>>(
      `/agents/${encodeURIComponent(agentId)}/brain/diff?from=${encodeURIComponent(fromVer)}&to=${encodeURIComponent(toVer)}`
    );
    const lines: BrainDiffLine[] = [];
    if (Array.isArray(raw.lines)) {
      for (const item of raw.lines as Array<Record<string, unknown>>) {
        lines.push({
          field: String(item.field ?? "뇌"),
          kind:
            item.kind === "added" || item.kind === "add" || item.type === "added"
              ? "added"
              : item.kind === "removed" || item.kind === "remove" || item.type === "removed"
                ? "removed"
                : "unchanged",
          text: String(item.text ?? item.value ?? item.line ?? ""),
        });
      }
    } else if (Array.isArray(raw.changes)) {
      for (const item of raw.changes as Array<Record<string, unknown>>) {
        const field = String(item.field ?? "변경");
        if (item.before !== undefined && item.before !== "") {
          lines.push({ field, kind: "removed", text: String(item.before) });
        }
        if (item.after !== undefined && item.after !== "") {
          lines.push({ field, kind: "added", text: String(item.after) });
        }
      }
    } else if (typeof raw.diff === "string") {
      for (const line of raw.diff.split("\n")) {
        if (line.startsWith("+")) {
          lines.push({ field: "뇌", kind: "added", text: line.slice(1).trim() });
        } else if (line.startsWith("-")) {
          lines.push({ field: "뇌", kind: "removed", text: line.slice(1).trim() });
        } else if (line.trim()) {
          lines.push({ field: "뇌", kind: "unchanged", text: line.trim() });
        }
      }
    }
    const formattedRelaxations = Array.isArray(raw.relaxations)
      ? raw.relaxations.map((item) => {
          if (typeof item === "string") return item;
          if (item && typeof item === "object") {
            const r = item as Record<string, unknown>;
            if (typeof r.reason === "string" && r.reason.trim()) return r.reason.trim();
            const field = r.field ? String(r.field) : String(r.category ?? "보안 완화");
            const before = r.before !== undefined ? String(r.before) : "";
            const after = r.after !== undefined ? String(r.after) : "";
            return before || after ? `${field}: ${before} → ${after}` : field;
          }
          return String(item);
        })
      : undefined;

    return {
      from_version: String(raw.from ?? raw.from_version ?? fromVer),
      to_version: String(raw.to ?? raw.to_version ?? toVer),
      from_hash: raw.from_hash ? String(raw.from_hash) : undefined,
      to_hash: raw.to_hash ? String(raw.to_hash) : undefined,
      has_relaxation: Boolean(raw.has_relaxation),
      relaxations: formattedRelaxations,
      lines,
      summary: raw.summary ? String(raw.summary) : undefined,
    };
  },

  rollbackBrain(
    agentId: string,
    input: { version_number: number; reauth_token?: string }
  ): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>(`/agents/${encodeURIComponent(agentId)}/brain/rollback`, {
      method: "POST",
      body: input,
      reauthToken: input.reauth_token,
    });
  },

  async getChatHistory(agentId: string): Promise<ChatMessage[]> {
    const raw = await request<ChatMessage[] | { messages?: ChatMessage[] }>(
      `/agents/${encodeURIComponent(agentId)}/chat`
    );
    return Array.isArray(raw) ? raw : raw.messages ?? [];
  },

  chat(agentId: string, input: { message: string; is_test_run?: boolean }): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>(`/agents/${encodeURIComponent(agentId)}/chat`, {
      method: "POST",
      body: input,
    });
  },

  compare(
    agentId: string,
    input: { input_text: string; revision_a_id: string; revision_b_id: string }
  ): Promise<CompareBatch> {
    return request<CompareBatch>(`/agents/${encodeURIComponent(agentId)}/compare`, {
      method: "POST",
      body: input,
    });
  },

  pickCompareWinner(
    agentId: string,
    batchId: string,
    winner: "A" | "B"
  ): Promise<CompareBatch> {
    return request<CompareBatch>(
      `/agents/${encodeURIComponent(agentId)}/compare/${encodeURIComponent(batchId)}/pick`,
      {
        method: "POST",
        body: { winner },
      }
    );
  },

  emergencyStop(agentId: string): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>(`/agents/${encodeURIComponent(agentId)}/emergency-stop`, {
      method: "POST",
    });
  },

  unpauseAgent(agentId: string): Promise<{ unpaused: boolean; agent?: Agent }> {
    return request<{ unpaused: boolean; agent?: Agent }>(`/agents/${encodeURIComponent(agentId)}/unpause`, {
      method: "POST",
    });
  },

  async listRuns(): Promise<Run[]> {
    const raw = await request<Run[] | { runs?: Run[] }>("/runs");
    return Array.isArray(raw) ? raw : raw.runs ?? [];
  },

  getRun(runId: string): Promise<Run> {
    return request<Run>(`/runs/${encodeURIComponent(runId)}`);
  },

  async listApprovals(): Promise<Approval[]> {
    const raw = await request<Approval[] | { approvals?: Approval[] }>("/approvals");
    return Array.isArray(raw) ? raw : raw.approvals ?? [];
  },

  decideApproval(
    approvalId: string,
    input: { decision: ApprovalDecision; scope: ApprovalScope; edited_text?: string; reauth_token?: string }
  ): Promise<ApprovalDecideResponse> {
    return request<ApprovalDecideResponse>(`/approvals/${encodeURIComponent(approvalId)}/decide`, {
      method: "POST",
      body: input,
      reauthToken: input.reauth_token,
    });
  },

  async getMarketplace(params?: {
    q?: string;
    slot?: string;
    kind?: string;
    market?: string;
    no_network?: boolean;
    no_payment?: boolean;
    no_external_operator?: boolean;
    min_ratings?: number;
    sort?: string;
    include_deprecated?: boolean;
  }): Promise<{ plugins: MarketPlugin[]; custom_markets: CustomMarket[]; market_settings?: MarketSettings }> {
    const qs = new URLSearchParams();
    if (params) {
      if (params.q) qs.set("q", params.q);
      if (params.slot) qs.set("slot", params.slot);
      if (params.kind) qs.set("kind", params.kind);
      if (params.market) qs.set("market", params.market);
      if (params.no_network) qs.set("no_network", "true");
      if (params.no_payment) qs.set("no_payment", "true");
      if (params.no_external_operator) qs.set("no_external_operator", "true");
      if (params.min_ratings) qs.set("min_ratings", String(params.min_ratings));
      if (params.sort) qs.set("sort", params.sort);
      if (params.include_deprecated) qs.set("include_deprecated", "true");
    }
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    const raw = await request<
      | MarketPlugin[]
      | {
          plugins?: MarketPlugin[];
          marketplace?: MarketPlugin[];
          custom_markets?: CustomMarket[];
          market_settings?: MarketSettings;
        }
    >(`/marketplace${suffix}`);
    if (Array.isArray(raw)) {
      return { plugins: raw, custom_markets: [] };
    }
    return {
      plugins: raw.plugins ?? raw.marketplace ?? [],
      custom_markets: raw.custom_markets ?? [],
      market_settings: raw.market_settings,
    };
  },

  addCustomMarket(input: {
    name: string;
    url: string;
    public_key_hex: string;
    fingerprint_hex: string;
    reauth_token: string;
  }): Promise<CustomMarket> {
    return request<CustomMarket>("/marketplace/custom", {
      method: "POST",
      body: input,
      reauthToken: input.reauth_token,
    });
  },

  syncCustomMarket(name: string): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>(
      `/marketplace/custom/${encodeURIComponent(name)}/sync`,
      { method: "POST" }
    );
  },

  removeCustomMarket(nameOrId: string, reauthToken: string): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>(`/marketplace/custom/${encodeURIComponent(nameOrId)}`, {
      method: "DELETE",
      reauthToken,
    });
  },

  getMarketSettings(): Promise<MarketSettings> {
    return request<MarketSettings>("/marketplace/settings");
  },

  updateMarketSettings(input: {
    official_market_enabled?: boolean;
    official_mirror_url?: string;
    official_recall_enabled?: boolean;
    reauth_token?: string;
  }): Promise<MarketSettings> {
    return request<MarketSettings>("/marketplace/settings", {
      method: "PATCH",
      body: input,
      reauthToken: input.reauth_token,
    });
  },

  installPlugin(input: {
    plugin_id: string;
    market_name?: string;
    version?: string;
    agent_id?: string;
    consented?: boolean;
    granted_optional_perms?: string[];
    granted_connection_scopes?: Record<string, string[]> | string[];
    permission_summary_digest?: string;
  }): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>("/marketplace/install", {
      method: "POST",
      body: input,
    });
  },

  getUninstallImpact(pluginId: string, marketName?: string): Promise<UninstallImpact> {
    const qs = new URLSearchParams({ plugin_id: pluginId });
    if (marketName) qs.set("market_name", marketName);
    return request<UninstallImpact>(`/marketplace/uninstall-impact?${qs.toString()}`);
  },

  uninstallPlugin(input: {
    plugin_id: string;
    market_name?: string;
    active_run_mode?: "after_finish" | "stop_now" | string;
    keep_storage?: boolean;
  }): Promise<UninstallPluginResult> {
    return request<UninstallPluginResult>("/marketplace/uninstall", {
      method: "POST",
      body: input,
    });
  },

  savePluginConsent(input: {
    agent_id: string;
    plugin_id: string;
    market_name?: string;
    version?: string;
    granted_optional_perms: string[];
    granted_connection_scopes?: Record<string, string[]> | string[];
    permission_summary_digest?: string;
    reauth_token?: string;
  }): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>("/marketplace/consents", {
      method: "POST",
      body: input,
      reauthToken: input.reauth_token,
    });
  },

  revokePluginConsent(agentId: string, pluginId: string): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>(
      `/marketplace/consents/${encodeURIComponent(agentId)}/${encodeURIComponent(pluginId)}`,
      { method: "DELETE" }
    );
  },

  updatePlugin(input: {
    plugin_id: string;
    market_name?: string;
    target_version: string;
    agent_ids?: string[];
    defer?: boolean;
    permission_summary_digest?: string;
    reauth_token?: string;
  }): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>("/marketplace/update", {
      method: "POST",
      body: input,
      reauthToken: input.reauth_token,
    });
  },

  getRatingEligibility(pluginId: string): Promise<RatingEligibility> {
    return request<RatingEligibility>(
      `/marketplace/rate/eligibility?plugin_id=${encodeURIComponent(pluginId)}`
    );
  },

  ratePlugin(input: {
    plugin_id: string;
    market_name?: string;
    version?: string;
    score: number;
    review: string;
  }): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>("/marketplace/rate", {
      method: "POST",
      body: input,
    });
  },

  deletePluginRating(pluginId: string, version?: string): Promise<Record<string, unknown>> {
    const qs = new URLSearchParams({ plugin_id: pluginId });
    if (version) qs.set("version", version);
    return request<Record<string, unknown>>(`/marketplace/rate?${qs.toString()}`, {
      method: "DELETE",
    });
  },

  revokePlugin(input: {
    plugin_id: string;
    status?: "revoked" | "suspended";
    reason_category?: string;
    reauth_token: string;
  }): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>("/marketplace/revoke", {
      method: "POST",
      body: input,
      reauthToken: input.reauth_token,
    });
  },

  async listModelProviders(): Promise<ModelProvider[]> {
    const raw = await request<ModelProvider[] | { providers?: ModelProvider[] }>("/model-providers");
    return Array.isArray(raw) ? raw : raw.providers ?? [];
  },

  createModelProvider(input: CreateModelProviderInput): Promise<ModelProvider> {
    return request<ModelProvider>("/model-providers", { method: "POST", body: input });
  },

  testModelProvider(providerId: string, activateOnSuccess = false): Promise<ModelProviderTestResult> {
    return request<ModelProviderTestResult>(`/model-providers/${encodeURIComponent(providerId)}/test`, {
      method: "POST",
      body: { activate_on_success: activateOnSuccess },
    });
  },

  updateModelProvider(
    providerId: string,
    patch: Partial<CreateModelProviderInput> & { reconfirm_terms?: boolean }
  ): Promise<ModelProvider> {
    return request<ModelProvider>(`/model-providers/${encodeURIComponent(providerId)}`, {
      method: "PATCH",
      body: patch,
    });
  },

  deleteModelProvider(providerId: string): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>(`/model-providers/${encodeURIComponent(providerId)}`, {
      method: "DELETE",
    });
  },

  getSecurityOverview(): Promise<{
    guard_events?: GuardEvent[];
    audit_status?: AuditStatus;
    sandbox_status?: BootstrapResponse["sandbox_status"];
  }> {
    return request("/security/overview");
  },

  verifyAuditChain(): Promise<AuditStatus> {
    return request<AuditStatus>("/security/audit/verify", { method: "POST" });
  },

  async listConnections(): Promise<Connection[]> {
    const raw = await request<Connection[] | { connections?: Connection[] }>("/connections");
    return Array.isArray(raw) ? raw : raw.connections ?? [];
  },

  addConnection(input: {
    service_name: string;
    host: string;
    auth_method?: "api_key" | "delegated_auth";
    scope?: string;
    selected_scopes?: string[];
    secret_value: string;
    test_url?: string;
    preview_ack?: boolean;
    reauth_token?: string;
  }): Promise<Connection> {
    return request<Connection>("/connections", {
      method: "POST",
      body: input,
      reauthToken: input.reauth_token,
    });
  },

  testConnection(connectionId: string): Promise<ConnectionTestResult> {
    return request<ConnectionTestResult>(
      `/connections/${encodeURIComponent(connectionId)}/test`,
      { method: "POST" }
    );
  },

  updateConnection(
    connectionId: string,
    input: { selected_scopes?: string[]; resume?: boolean; reauth_token?: string }
  ): Promise<Connection> {
    return request<Connection>(`/connections/${encodeURIComponent(connectionId)}`, {
      method: "PATCH",
      body: input,
      reauthToken: input.reauth_token,
    });
  },

  deleteConnection(connectionId: string, deleteMemories: boolean): Promise<ConnectionDeleteResult> {
    return request<ConnectionDeleteResult>(
      `/connections/${encodeURIComponent(connectionId)}?delete_memories=${deleteMemories ? "true" : "false"}`,
      { method: "DELETE" }
    );
  },

  async listKnowledge(): Promise<KnowledgeDoc[]> {
    const raw = await request<KnowledgeDoc[] | { knowledge?: KnowledgeDoc[]; documents?: KnowledgeDoc[] }>("/knowledge");
    return Array.isArray(raw) ? raw : raw.knowledge ?? raw.documents ?? [];
  },

  uploadKnowledge(input: { filename: string; content: string }): Promise<KnowledgeDoc> {
    return request<KnowledgeDoc>("/knowledge", { method: "POST", body: input });
  },

  deleteKnowledge(docId: string): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>(`/knowledge/${encodeURIComponent(docId)}`, {
      method: "DELETE",
    });
  },

  async listMemories(): Promise<MemoryItem[]> {
    const raw = await request<MemoryItem[] | { memories?: MemoryItem[] }>("/memories");
    return Array.isArray(raw) ? raw : raw.memories ?? [];
  },

  updateMemory(memoryId: string, content: string): Promise<MemoryItem> {
    return request<MemoryItem>(`/memories/${encodeURIComponent(memoryId)}`, {
      method: "PATCH",
      body: { content },
    });
  },

  deleteMemory(memoryId: string): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>(`/memories/${encodeURIComponent(memoryId)}`, {
      method: "DELETE",
    });
  },

  async listNotifications(): Promise<Notification[]> {
    const raw = await request<Notification[] | { notifications?: Notification[] }>("/notifications");
    return Array.isArray(raw) ? raw : raw.notifications ?? [];
  },

  markAllNotificationsRead(): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>("/notifications/read-all", { method: "POST" });
  },

  updateSettings(input: UserSettings): Promise<UserSettings> {
    return request<UserSettings>("/settings", {
      method: "PUT",
      body: {
        theme: input.theme,
        sound_enabled: input.sound_enabled,
        quiet_hours_enabled: input.quiet_hours_enabled,
        quiet_start: input.quiet_start,
        quiet_end: input.quiet_end,
        allow_urgent_in_quiet_hours: Boolean(input.allow_urgent_in_quiet_hours),
        edge_glow_enabled: Boolean(input.edge_glow_enabled),
        reduced_motion: Boolean(input.reduced_motion),
      },
    });
  },

  subscribeEvents(
    onEvent: (eventType: string, data: Record<string, unknown>) => void,
    workspaceId?: string | null
  ): () => void {
    if (typeof window === "undefined" || typeof EventSource === "undefined") {
      return () => undefined;
    }

    const wsId = workspaceId !== undefined ? workspaceId : activeWorkspaceId;
    const streamUrl = wsId
      ? `${API_BASE}/events/stream?workspace_id=${encodeURIComponent(wsId)}`
      : `${API_BASE}/events/stream`;
    const source = new EventSource(streamUrl, { withCredentials: true });
    const parseAndEmit = (type: string) => (ev: MessageEvent) => {
      try {
        const parsed = JSON.parse(String(ev.data)) as Record<string, unknown>;
        onEvent(String(parsed.type ?? type), parsed);
      } catch {
        onEvent(type, { raw: String(ev.data) });
      }
    };

    source.onmessage = parseAndEmit("message");
    const knownEvents = [
      "notification",
      "approval_created",
      "approval_updated",
      "run_updated",
      "guard_event",
      "brain_updated",
      "assembly_updated",
      "agent_updated",
      "resync_required",
    ];
    for (const evName of knownEvents) {
      source.addEventListener(evName, parseAndEmit(evName) as EventListener);
    }

    source.onerror = () => {
      // Browser EventSource automatically retries with backoff; keep silent on disconnect.
    };

    return () => {
      source.close();
    };
  },
};
