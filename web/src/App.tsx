// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useEffect, useRef, useState } from "react";
import { LoginScreen } from "./components/LoginScreen";
import { ReauthModal } from "./components/ReauthModal";
import { RecoveryCodesModal } from "./components/RecoveryCodesModal";
import { OD121_PREVIEW_ACK_COPY, SetupWizard } from "./components/SetupWizard";
import { ToastBanner, type ToastItem } from "./components/ToastBanner";
import { TopNav, type TopTab } from "./components/TopNav";
import {
  api,
  ApiError,
  BackendUnreachableError,
  normalizeBrainVersion,
  ReauthCancelledError,
  ReauthRequiredError,
  setActiveWorkspaceId,
} from "./lib/api";
import { AGENT_TEMPLATES, createOfflineDemoBootstrap, DEFAULT_SLOT_TABLE, templatesFromDefault } from "./lib/demoData";
import { duckSound } from "./lib/duckSound";
import { parseRoute, serializeRoute, type RouteView } from "./lib/router";
import type {
  Agent,
  AgentDeleteImpact,
  AgentTrigger,
  Approval,
  ApprovalDecision,
  ApprovalScope,
  AssemblyValidationReport,
  AssemblyWorkingCopy,
  AuditStatus,
  AutonomyLevel,
  BootstrapResponse,
  BrainData,
  BrainDiffLine,
  BrainDiffResponse,
  BrainLabelMove,
  BrainTestRunResponse,
  BrainVersion,
  BrainWorkingCopy,
  ChatMessage,
  CompareBatch,
  CompareBatchV2,
  CompareChoice,
  Connection,
  ConnectionDeleteResult,
  ConnectionDisconnectPreview,
  ConnectionTestResult,
  CreateModelProviderInput,
  CustomMarket,
  ForgetReceipt,
  GuardEvent,
  InviteRecord,
  KnowledgeDoc,
  LockedAlwaysApproveRule,
  MarketPlugin,
  MarketSettings,
  MemoryItem,
  ModelProvider,
  ModelProviderTestResult,
  Notification,
  NotifyImportance,
  PlatformTemplate,
  PreviewRunResponse,
  RatingEligibility,
  RevisionDiffResponse,
  RevisionLabelMove,
  Run,
  RuntimeBlock,
  SandboxRecord,
  SandboxStatus,
  SessionInfo,
  SlotTableEdition,
  UninstallImpact,
  UninstallPluginResult,
  UsageLimits,
  UsageSummary,
  User,
  UserSettings,
  Workspace,
  WorkspaceMember,
  WorkspaceSummary,
} from "./lib/types";
import { ActivityScreen } from "./screens/ActivityScreen";
import { ApprovalsScreen } from "./screens/ApprovalsScreen";
import { AssemblyScreen, type AssemblyTestRunResult } from "./screens/AssemblyScreen";
import { BrainEditorScreen } from "./screens/BrainEditorScreen";
import { ChatScreen } from "./screens/ChatScreen";
import { CreateAgentWizard } from "./screens/CreateAgentWizard";
import { HomeScreen } from "./screens/HomeScreen";
import {
  MarketScreen,
  type InstallPluginInput,
  type SaveConsentInput,
} from "./screens/MarketScreen";
import { NotificationsScreen } from "./screens/NotificationsScreen";
import {
  SecurityCenterScreen,
  type AddConnectionInput,
  type UploadKnowledgeInput,
} from "./screens/SecurityCenterScreen";
import { SettingsScreen } from "./screens/SettingsScreen";

interface ReauthPromptState {
  reason: string;
  boundKind?: string;
  targetId?: string;
  onVerifyPassword: (password: string, totpCode?: string) => Promise<void>;
  onCancel: () => void;
}

const DEFAULT_SETTINGS: UserSettings = {
  theme: "system",
  font_size_scale: "normal",
  sound_enabled: true,
  quiet_hours_enabled: true,
  quiet_start: "22:00",
  quiet_end: "07:00",
  allow_urgent_in_quiet_hours: false,
  edge_glow_enabled: false,
  reduced_motion: false,
};

function computeLocalBrainDiff(fromB?: BrainVersion, toB?: BrainVersion): BrainDiffLine[] {
  if (!fromB || !toB) return [];
  const lines: BrainDiffLine[] = [];

  if (fromB.persona !== toB.persona) {
    if (fromB.persona) lines.push({ field: "성격과 말투", kind: "removed", text: fromB.persona });
    if (toB.persona) lines.push({ field: "성격과 말투", kind: "added", text: toB.persona });
  }

  const listFields: Array<{ key: keyof BrainData; label: string }> = [
    { key: "skills", label: "할 줄 아는 일" },
    { key: "policy_do", label: "해도 되는 일" },
    { key: "policy_dont", label: "하지 말 것" },
    { key: "policy_ask_first", label: "먼저 물어볼 일" },
    { key: "allowed_domains", label: "허용 도메인" },
  ];

  for (const { key, label } of listFields) {
    const before = (fromB[key] as string[] | undefined) ?? [];
    const after = (toB[key] as string[] | undefined) ?? [];
    for (const item of before) {
      if (!after.includes(item)) {
        lines.push({ field: label, kind: "removed", text: item });
      }
    }
    for (const item of after) {
      if (!before.includes(item)) {
        lines.push({ field: label, kind: "added", text: item });
      }
    }
  }

  if (fromB.autonomy_level !== toB.autonomy_level) {
    if (fromB.autonomy_level) lines.push({ field: "맡기는 정도", kind: "removed", text: fromB.autonomy_level });
    if (toB.autonomy_level) lines.push({ field: "맡기는 정도", kind: "added", text: toB.autonomy_level });
  }

  return lines;
}

export function App() {
  const [loading, setLoading] = useState(true);
  const [initialized, setInitialized] = useState(true);
  const [authenticated, setAuthenticated] = useState(true);
  const [previewMode, setPreviewMode] = useState(true);
  const [setupCodeRequired, setSetupCodeRequired] = useState(false);
  const [offlineDemo, setOfflineDemo] = useState(false);

  const [user, setUser] = useState<User | undefined>(undefined);
  const [workspace, setWorkspace] = useState<Workspace | undefined>(undefined);
  const [workspaces, setWorkspaces] = useState<WorkspaceSummary[]>([]);
  const [workspaceMembers, setWorkspaceMembers] = useState<WorkspaceMember[]>([]);
  const [sessions, setSessions] = useState<SessionInfo[]>([]);
  const [invites, setInvites] = useState<InviteRecord[]>([]);
  const [usage, setUsage] = useState<UsageSummary | undefined>(undefined);
  const [marketSettings, setMarketSettings] = useState<MarketSettings | undefined>(undefined);
  const [sandboxStatus, setSandboxStatus] = useState<SandboxStatus>({ mode: "container_runc_dev" });
  const [agents, setAgents] = useState<Agent[]>([]);
  const [notifications, setNotifications] = useState<Notification[]>([]);
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const [marketplace, setMarketplace] = useState<MarketPlugin[]>([]);
  const [installedMarketplace, setInstalledMarketplace] = useState<MarketPlugin[]>([]);
  const [customMarkets, setCustomMarkets] = useState<CustomMarket[]>([]);
  const [guardEvents, setGuardEvents] = useState<GuardEvent[]>([]);
  const [connections, setConnections] = useState<Connection[]>([]);
  const [modelProviders, setModelProviders] = useState<ModelProvider[]>([]);
  const [knowledge, setKnowledge] = useState<KnowledgeDoc[]>([]);
  const [memories, setMemories] = useState<MemoryItem[]>([]);
  const [runs, setRuns] = useState<Run[]>([]);
  const [auditStatus, setAuditStatus] = useState<AuditStatus>({ valid: true, total_entries: 0 });
  const [settings, setSettings] = useState<UserSettings>(DEFAULT_SETTINGS);

  // PR-F Aux state: templates, slot table, guard blocks flag, all triggers, sandbox records, working copies, label moves
  const [templates, setTemplates] = useState<PlatformTemplate[]>(() => templatesFromDefault());
  const [slotTable, setSlotTable] = useState<SlotTableEdition>(DEFAULT_SLOT_TABLE);
  const [guardBlocksEnabled, setGuardBlocksEnabled] = useState<boolean>(true);
  const [allTriggers, setAllTriggers] = useState<AgentTrigger[]>([]);
  const [triggersLoadError, setTriggersLoadError] = useState<string | null>(null);
  const [sandboxRecords, setSandboxRecords] = useState<SandboxRecord[]>([]);

  // Per-agent brain cache, chat history, triggers, working copies & label moves
  const [brainCache, setBrainCache] = useState<
    Record<
      string,
      {
        current?: BrainVersion;
        versions: BrainVersion[];
        labelMoves?: BrainLabelMove[];
        lockedAlwaysApprove?: LockedAlwaysApproveRule[];
      }
    >
  >({});
  const [brainDraftByAgent, setBrainDraftByAgent] = useState<Record<string, BrainWorkingCopy | null>>({});
  const [workingCopyByAgent, setWorkingCopyByAgent] = useState<Record<string, AssemblyWorkingCopy | null>>({});
  const [labelMovesByAgent, setLabelMovesByAgent] = useState<Record<string, RevisionLabelMove[]>>({});
  const [chatByAgent, setChatByAgent] = useState<Record<string, ChatMessage[]>>({});
  const [triggersByAgent, setTriggersByAgent] = useState<Record<string, AgentTrigger[]>>({});

  // URL-synced Navigation (F-730)
  const [route, setRouteState] = useState<RouteView>(() =>
    typeof window !== "undefined" ? parseRoute(window.location.pathname, window.location.search) : { screen: "home" }
  );

  const setRoute = useCallback((next: RouteView) => {
    setRouteState(next);
    if (typeof window !== "undefined") {
      const targetUrl = serializeRoute(next);
      const currentUrl = `${window.location.pathname}${window.location.search}`;
      if (currentUrl !== targetUrl) {
        try {
          window.history.pushState({}, "", targetUrl);
        } catch {
          // ignore history errors in restricted test sandboxes
        }
      }
    }
  }, []);

  useEffect(() => {
    if (typeof window === "undefined") return;
    function handlePopState() {
      setRouteState(parseRoute(window.location.pathname, window.location.search));
    }
    window.addEventListener("popstate", handlePopState);
    return () => window.removeEventListener("popstate", handlePopState);
  }, []);

  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [edgeGlowActive, setEdgeGlowActive] = useState(false);
  const [reauthPrompt, setReauthPrompt] = useState<ReauthPromptState | null>(null);
  const [recoveryCodesModal, setRecoveryCodesModal] = useState<string[] | null>(null);
  const [previewAckChecked, setPreviewAckChecked] = useState(false);
  const [previewAckSubmitting, setPreviewAckSubmitting] = useState(false);

  const settingsRef = useRef(settings);
  settingsRef.current = settings;
  const userRef = useRef(user);
  userRef.current = user;
  const routeRef = useRef(route);
  routeRef.current = route;
  const runsRef = useRef(runs);
  runsRef.current = runs;
  const sseRefreshTimerRef = useRef<number | null>(null);

  // Apply resolved theme (light | dark | system via matchMedia), font scale & reduced motion to document root (F-731)
  useEffect(() => {
    const applyTheme = () => {
      let resolved: "light" | "dark" = "light";
      if (settings.theme === "dark") {
        resolved = "dark";
      } else if (settings.theme === "system") {
        const prefersDark =
          typeof window !== "undefined" &&
          typeof window.matchMedia === "function" &&
          window.matchMedia("(prefers-color-scheme: dark)").matches;
        resolved = prefersDark ? "dark" : "light";
      }
      document.documentElement.setAttribute("data-theme", resolved);
      document.documentElement.setAttribute("data-theme-mode", settings.theme);
    };

    applyTheme();
    document.documentElement.setAttribute("data-font-scale", settings.font_size_scale ?? "normal");
    document.documentElement.setAttribute("data-reduced-motion", settings.reduced_motion ? "true" : "false");

    if (
      settings.theme === "system" &&
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function"
    ) {
      const mql = window.matchMedia("(prefers-color-scheme: dark)");
      const listener = () => applyTheme();
      if (typeof mql.addEventListener === "function") {
        mql.addEventListener("change", listener);
        return () => mql.removeEventListener("change", listener);
      }
    }
    return undefined;
  }, [settings.theme, settings.font_size_scale, settings.reduced_motion]);

  // Auto-fallback to "home" when on an agent route and all agents are gone
  useEffect(() => {
    if (route.screen === "agent" && agents.length === 0) {
      setRoute({ screen: "home" });
    }
  }, [route.screen, agents.length, setRoute]);

  // Register non-flashing 1s warm orange edge glow handler
  const triggerEdgeGlow = useCallback(() => {
    setEdgeGlowActive(true);
    window.setTimeout(() => setEdgeGlowActive(false), 1000);
  }, []);

  useEffect(() => {
    duckSound.setEdgeGlowHandler(triggerEdgeGlow);
    return () => duckSound.setEdgeGlowHandler(undefined);
  }, [triggerEdgeGlow]);

  const pushToast = useCallback((toast: Omit<ToastItem, "id">) => {
    const id = `t-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setToasts((prev) => [{ ...toast, id }, ...prev].slice(0, 4));
    if (toast.importance !== "urgent") {
      window.setTimeout(() => {
        setToasts((prev) => prev.filter((item) => item.id !== id));
      }, 8000);
    }
  }, []);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const runWithErrorToast = useCallback(
    async <T,>(fn: () => Promise<T>, fallbackMessage = "요청을 완료하지 못했어요. 잠시 후 다시 시도해 주세요."): Promise<T> => {
      try {
        return await fn();
      } catch (err) {
        if (err instanceof ReauthCancelledError) {
          throw err;
        }
        pushToast({
          title: "요청을 완료하지 못했어요",
          body: err instanceof Error ? err.message : fallbackMessage,
          importance: "normal",
        });
        throw err;
      }
    },
    [pushToast]
  );

  const hydrateFromBootstrap = useCallback((data: BootstrapResponse) => {
    setInitialized(Boolean(data.initialized));
    const hasAuth = data.authenticated !== undefined ? data.authenticated : Boolean(data.user);
    setAuthenticated(data.initialized ? hasAuth : false);
    setPreviewMode(data.preview_mode !== false);
    setSetupCodeRequired(Boolean(data.setup_code_required));
    setUser(data.user);
    setWorkspace(data.workspace);
    setActiveWorkspaceId(data.workspace?.id ?? null);
    if (Array.isArray(data.workspaces)) {
      setWorkspaces(data.workspaces);
    } else if (data.workspace) {
      setWorkspaces([
        {
          id: data.workspace.id,
          name: data.workspace.name,
          kind: data.workspace.kind ?? "personal",
          role: data.workspace.role ?? data.user?.role ?? "owner",
          status: data.workspace.status,
        },
      ]);
    }
    if (data.usage) {
      setUsage(data.usage);
    }
    if (data.market_settings) {
      setMarketSettings(data.market_settings);
    }
    if (data.guard_blocks_enabled !== undefined) {
      setGuardBlocksEnabled(Boolean(data.guard_blocks_enabled));
    }
    if (Array.isArray(data.triggers)) {
      setAllTriggers(data.triggers);
    }
    setSandboxStatus(data.sandbox_status ?? { mode: "container_runc_dev" });
    setAgents(data.agents ?? []);
    setNotifications(data.notifications ?? []);
    setApprovals(data.approvals ?? data.pending_approvals ?? []);
    setMarketplace(data.marketplace ?? []);
    if (Array.isArray(data.installed_marketplace)) {
      setInstalledMarketplace(data.installed_marketplace);
    } else {
      setInstalledMarketplace((data.marketplace ?? []).filter((p) => p.installed));
    }
    setCustomMarkets(data.custom_markets ?? []);
    setGuardEvents(data.guard_events ?? []);
    setConnections(data.connections ?? []);
    setModelProviders(data.model_providers ?? []);
    setKnowledge(data.knowledge ?? []);
    setMemories(data.memories ?? []);
    setAuditStatus(data.audit_status ?? { valid: true, total_entries: 0 });
    if (data.settings) {
      setSettings((prev) => ({ ...prev, ...data.settings }));
    }
    if (Array.isArray(data.runs)) {
      setRuns(data.runs);
    }

    // Seed brain cache from bootstrap agent objects if present
    const nextCache: Record<string, { current?: BrainVersion; versions: BrainVersion[] }> = {};
    for (const ag of data.agents ?? []) {
      if (ag.brain || ag.brain_versions) {
        nextCache[ag.id] = {
          current: ag.brain,
          versions: ag.brain_versions ?? (ag.brain ? [ag.brain] : []),
        };
      }
    }
    setBrainCache((prev) => ({ ...prev, ...nextCache }));
  }, []);

  const refreshAll = useCallback(async () => {
    try {
      const data = await api.getBootstrap();
      setOfflineDemo(false);
      hydrateFromBootstrap(data);
      // Avoid redundant /runs and /approvals calls when /bootstrap already returned them
      if (data.initialized && data.user) {
        const needRuns = !Array.isArray(data.runs);
        const needApprovals = !Array.isArray(data.approvals) && !Array.isArray(data.pending_approvals);
        if (needRuns || needApprovals) {
          const [runsRes, approvalsRes] = await Promise.allSettled([
            needRuns ? api.listRuns() : Promise.resolve(data.runs ?? []),
            needApprovals ? api.listApprovals() : Promise.resolve(data.approvals ?? data.pending_approvals ?? []),
          ]);
          if (needRuns && runsRes.status === "fulfilled") setRuns(runsRes.value);
          if (needApprovals && approvalsRes.status === "fulfilled") setApprovals(approvalsRes.value);
        }
      }
    } catch (err) {
      if (err instanceof BackendUnreachableError) {
        setOfflineDemo(true);
        hydrateFromBootstrap(createOfflineDemoBootstrap());
      } else {
        setAuthenticated(false);
      }
    } finally {
      setLoading(false);
    }
  }, [hydrateFromBootstrap]);

  const scheduleDebouncedRefresh = useCallback(() => {
    if (sseRefreshTimerRef.current !== null) {
      window.clearTimeout(sseRefreshTimerRef.current);
    }
    sseRefreshTimerRef.current = window.setTimeout(() => {
      sseRefreshTimerRef.current = null;
      void refreshAll();
    }, 400);
  }, [refreshAll]);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  // Load latest Brain versions & server draft when navigating to Brain Studio (F-201, F-211)
  useEffect(() => {
    if (route.screen !== "agent" || route.subTab !== "brain" || offlineDemo || !authenticated) return;
    const aid = route.agentId;
    api
      .getBrain(aid)
      .then((res) => {
        setBrainCache((prev) => ({
          ...prev,
          [aid]: {
            current: res.current,
            versions: res.versions,
            labelMoves: res.label_moves,
            lockedAlwaysApprove: res.locked_always_approve,
          },
        }));
      })
      .catch(() => undefined);
    api
      .getBrainDraft(aid)
      .then((draft) => {
        setBrainDraftByAgent((prev) => ({ ...prev, [aid]: draft && draft.data ? draft : null }));
      })
      .catch(() => undefined);
  }, [route, offlineDemo, authenticated]);

  // Load persisted Chat History when navigating to agent Chat tab
  useEffect(() => {
    if (route.screen !== "agent" || route.subTab !== "chat" || offlineDemo || !authenticated) return;
    const aid = route.agentId;
    api
      .getChatHistory(aid)
      .then((msgs) => {
        const runMap = new Map(runsRef.current.map((r) => [r.id, r]));
        const hydrated: ChatMessage[] = msgs.map((m) => {
          const raw = m as ChatMessage & { run_id?: string };
          const linkedRun = raw.run ?? (raw.run_id ? runMap.get(raw.run_id) : undefined);
          return {
            ...raw,
            provenance: raw.provenance ?? (raw.role === "user" ? "owner" : "model"),
            run: linkedRun,
          };
        });
        setChatByAgent((prev) => ({ ...prev, [aid]: hydrated }));
      })
      .catch(() => undefined);
  }, [route, offlineDemo, authenticated]);

  // Load Triggers, Slot Table, Working Copy & Label Moves when navigating to Assembly Studio
  useEffect(() => {
    if (route.screen !== "agent" || route.subTab !== "assembly" || offlineDemo || !authenticated) return;
    const aid = route.agentId;
    api
      .listTriggers(aid)
      .then((list) => setTriggersByAgent((prev) => ({ ...prev, [aid]: list })))
      .catch(() => undefined);
    api
      .getSlotTable()
      .then((tbl) => {
        if (tbl && Array.isArray(tbl.slots) && tbl.slots.length > 0) {
          setSlotTable(tbl);
          if (tbl.guard_blocks_enabled !== undefined) {
            setGuardBlocksEnabled(tbl.guard_blocks_enabled);
          }
        }
      })
      .catch(() => undefined);
    api
      .getWorkingCopy(aid)
      .then((wc) => setWorkingCopyByAgent((prev) => ({ ...prev, [aid]: wc && Array.isArray(wc.blocks) ? wc : null })))
      .catch(() => undefined);
    api
      .listLabelMoves(aid)
      .then((moves) => setLabelMovesByAgent((prev) => ({ ...prev, [aid]: moves })))
      .catch(() => undefined);
  }, [route, offlineDemo, authenticated]);

  // Load platform templates when opening CreateAgentWizard (F-110)
  useEffect(() => {
    if (route.screen !== "create" || offlineDemo || !authenticated) return;
    api
      .getTemplates()
      .then((list) => {
        if (Array.isArray(list) && list.length > 0) {
          setTemplates(list);
        }
      })
      .catch(() => undefined);
  }, [route.screen, offlineDemo, authenticated]);

  // Load all workspace triggers when opening Activity screen (F-727)
  useEffect(() => {
    if (route.screen !== "activity" || offlineDemo || !authenticated) return;
    setTriggersLoadError(null);
    api
      .listAllTriggers()
      .then((list) => setAllTriggers(list))
      .catch((err) => {
        // Fallback: aggregate per-agent triggers if /triggers isn't ready yet
        if (err instanceof ApiError && err.status === 404) {
          Promise.allSettled(agents.map((a) => api.listTriggers(a.id))).then((results) => {
            const combined: AgentTrigger[] = [];
            for (const r of results) {
              if (r.status === "fulfilled") combined.push(...r.value);
            }
            setAllTriggers(combined);
          });
        } else {
          setTriggersLoadError(err instanceof Error ? err.message : "트리거 목록 조회 실패");
        }
      });
  }, [route.screen, offlineDemo, authenticated, agents]);

  // Load F-551 Sandbox records when opening Security Center
  useEffect(() => {
    if (route.screen !== "security" || offlineDemo || !authenticated) return;
    api
      .getSandboxRecords(50)
      .then((list) => setSandboxRecords(list))
      .catch(() => undefined);
  }, [route.screen, offlineDemo, authenticated]);

  // Load F-804 Sessions, F-808 Workspace Members, F-801 Admin Invites & F-822 Usage when navigating to Settings
  const loadSettingsAuxData = useCallback(async () => {
    if (offlineDemo || !authenticated) return;
    const tasks: Array<Promise<unknown>> = [
      api
        .listSessions()
        .then((list) => setSessions(list))
        .catch(() => undefined),
      api
        .getUsage()
        .then((u) => {
          if (u && typeof u === "object" && !Array.isArray(u) && ("monthly_totals" in u || "daily_totals" in u)) {
            setUsage(u);
          }
        })
        .catch(() => undefined),
    ];
    if (workspace?.id) {
      tasks.push(
        api
          .listWorkspaceMembers(workspace.id)
          .then((list) => setWorkspaceMembers(list))
          .catch(() => undefined)
      );
    }
    if (user?.is_inst_admin) {
      tasks.push(
        api
          .listInvites()
          .then((list) => setInvites(list))
          .catch(() => undefined)
      );
    }
    await Promise.allSettled(tasks);
  }, [offlineDemo, authenticated, workspace?.id, user?.is_inst_admin]);

  useEffect(() => {
    if (route.screen !== "settings") return;
    void loadSettingsAuxData();
  }, [route.screen, loadSettingsAuxData]);

  const clearClientAuthState = useCallback(() => {
    if (sseRefreshTimerRef.current !== null) {
      window.clearTimeout(sseRefreshTimerRef.current);
      sseRefreshTimerRef.current = null;
    }
    setActiveWorkspaceId(null);
    setAuthenticated(false);
    setUser(undefined);
    setWorkspace(undefined);
    setWorkspaces([]);
    setWorkspaceMembers([]);
    setSessions([]);
    setInvites([]);
    setUsage(undefined);
    setMarketSettings(undefined);
    setAgents([]);
    setAllTriggers([]);
    setSandboxRecords([]);
    setNotifications([]);
    setApprovals([]);
    setMarketplace([]);
    setInstalledMarketplace([]);
    setCustomMarkets([]);
    setGuardEvents([]);
    setConnections([]);
    setModelProviders([]);
    setKnowledge([]);
    setMemories([]);
    setRuns([]);
    setAuditStatus({ valid: true, total_entries: 0 });
    setSettings(DEFAULT_SETTINGS);
    setBrainCache({});
    setBrainDraftByAgent({});
    setWorkingCopyByAgent({});
    setLabelMovesByAgent({});
    setChatByAgent({});
    setTriggersByAgent({});
    setReauthPrompt(null);
    setRecoveryCodesModal(null);
    setToasts([]);
    setRoute({ screen: "home" });
  }, [setRoute]);

  // Real-time SSE subscription (GET /api/v1/events/stream?workspace_id=...) with 400ms debounced refresh & session_ended (F-702)
  useEffect(() => {
    if (!initialized || !authenticated || offlineDemo) return;
    const unsub = api.subscribeEvents(
      (eventType, data) => {
        if (eventType === "session_ended") {
          clearClientAuthState();
          return;
        }
        if (eventType === "resync_required") {
          scheduleDebouncedRefresh();
          return;
        }

        const importance = ((data.importance as NotifyImportance) ??
          (eventType === "guard_event" ? "urgent" : "normal")) as NotifyImportance;
        const title = String(data.title ?? data.summary ?? "새 알림이 도착했어요");
        const body = data.body ? String(data.body) : undefined;
        const currentSettings = settingsRef.current;
        const currentRoute = routeRef.current;

        // Narrow viewingSame so urgent guard_event sounds are NEVER muted while editing Brain or Assembly!
        const isUrgentGuard = eventType === "guard_event" || importance === "urgent";
        const viewingSame =
          !isUrgentGuard &&
          ((eventType === "approval_created" && currentRoute.screen === "approvals") ||
            (currentRoute.screen === "agent" &&
              currentRoute.subTab === "chat" &&
              Boolean(data.agent_id) &&
              currentRoute.agentId === String(data.agent_id)));

        if (eventType === "notification" || eventType === "approval_created" || eventType === "guard_event") {
          const res = duckSound.notify({
            importance,
            soundEnabled: currentSettings.sound_enabled,
            quietHoursEnabled: currentSettings.quiet_hours_enabled,
            quietStart: currentSettings.quiet_start,
            quietEnd: currentSettings.quiet_end,
            timezone: currentSettings.timezone || userRef.current?.timezone,
            allowUrgentInQuietHours: currentSettings.allow_urgent_in_quiet_hours,
            dedupeKey: `${data.agent_id ?? ""}:${eventType}:${data.target_ref ?? title}`,
            viewingSameContext: viewingSame,
            edgeGlowEnabled: currentSettings.edge_glow_enabled,
            hapticEnabled: true,
          });

          pushToast({
            title,
            body,
            importance,
            sounded: res.sounded,
            actionLabel: eventType === "approval_created" ? "승인하러 가기" : undefined,
            onAction: eventType === "approval_created" ? () => setRoute({ screen: "approvals" }) : undefined,
          });
        }

        scheduleDebouncedRefresh();
      },
      workspace?.id
    );

    return () => {
      unsub();
      if (sseRefreshTimerRef.current !== null) {
        window.clearTimeout(sseRefreshTimerRef.current);
        sseRefreshTimerRef.current = null;
      }
    };
  }, [
    initialized,
    authenticated,
    offlineDemo,
    workspace?.id,
    pushToast,
    scheduleDebouncedRefresh,
    clearClientAuthState,
    setRoute,
  ]);

  // Helper: execute protected action with automatic ReauthModal retry on 403 reauth_required.
  // Automatically passes params_digest from ReauthRequiredError to api.reauth() (F-215 / F-805).
  async function withReauthRetry<T>(
    action: (reauthToken?: string) => Promise<T>,
    opts?: {
      explicitReason?: string;
      boundKind?: string;
      targetId?: string;
      paramsDigest?: string;
    }
  ): Promise<T> {
    const promptForReauth = (reason: string, dynamicParamsDigest?: string): Promise<T> =>
      new Promise<T>((resolve, reject) => {
        setReauthPrompt({
          reason,
          boundKind: opts?.boundKind,
          targetId: opts?.targetId,
          onCancel: () => {
            setReauthPrompt(null);
            reject(new ReauthCancelledError());
          },
          onVerifyPassword: async (password: string, totpCode?: string) => {
            const { reauth_token } = await api.reauth(
              password,
              opts?.boundKind,
              opts?.targetId,
              totpCode,
              dynamicParamsDigest ?? opts?.paramsDigest
            );
            try {
              const result = await action(reauth_token);
              setReauthPrompt(null);
              resolve(result);
            } catch (actionErr) {
              if (actionErr instanceof ReauthRequiredError) {
                throw actionErr;
              }
              setReauthPrompt(null);
              pushToast({
                title: "요청을 완료하지 못했어요",
                body: actionErr instanceof Error ? actionErr.message : "잠시 후 다시 시도해 주세요.",
                importance: "normal",
              });
              reject(actionErr);
            }
          },
        });
      });

    if (opts?.explicitReason) {
      return promptForReauth(opts.explicitReason, opts.paramsDigest);
    }

    try {
      return await action();
    } catch (err) {
      if (err instanceof ReauthRequiredError) {
        const extra =
          err.relaxations && err.relaxations.length > 0
            ? `${err.reason || err.message} (${err.relaxations.join(", ")})`
            : err.reason || err.message;
        return promptForReauth(extra, err.params_digest);
      }
      pushToast({
        title: "요청을 완료하지 못했어요",
        body: err instanceof Error ? err.message : "잠시 후 다시 시도해 주세요.",
        importance: "normal",
      });
      throw err;
    }
  }

  // ---- Handlers ----
  async function handleSetupSandboxRecheck(): Promise<SandboxStatus> {
    const next = await api.setupSandboxRecheck();
    setSandboxStatus(next);
    return next;
  }

  async function handleSetup(input: {
    email: string;
    password: string;
    display_name: string;
    workspace_name: string;
    preview_ack: true;
    setup_code?: string;
    official_market_enabled?: boolean;
    official_mirror_url?: string;
    signup_mode?: "invite_only";
    model_provider?: CreateModelProviderInput;
  }) {
    const res = await api.setup(input);
    if (res.workspace?.id) {
      setActiveWorkspaceId(res.workspace.id);
    }
    if (Array.isArray(res.recovery_codes) && res.recovery_codes.length > 0) {
      setRecoveryCodesModal(res.recovery_codes);
    }
    if (res.official_recall_warning) {
      pushToast({
        title: "공식 회수 목록 안내",
        body: res.official_recall_warning,
        importance: "urgent",
      });
    }
    await refreshAll();
    pushToast({
      title: "DuckDuck 작업 공간이 준비됐어요!",
      body: input.model_provider
        ? "AI 모델 제공자와 기본 가드가 켜진 상태로 시작해요."
        : "기본 가드가 켜진 상태로 안전하게 시작해요.",
      importance: "normal",
    });
  }

  async function handleLogin(input: {
    email: string;
    password: string;
    totp_code?: string;
    recovery_code?: string;
    device_label?: string;
  }) {
    await api.login(input);
    await refreshAll();
  }

  async function handleInviteSignup(input: {
    invite_token: string;
    email: string;
    password: string;
    display_name: string;
    preview_ack: true;
  }): Promise<{ recovery_codes?: string[] }> {
    const res = await api.signup(input);
    if (res.workspace?.id) {
      setActiveWorkspaceId(res.workspace.id);
    }
    return { recovery_codes: res.recovery_codes };
  }

  async function handleFinishInviteSignup() {
    if (typeof window !== "undefined" && window.location.search.includes("invite=")) {
      window.history.replaceState({}, "", window.location.pathname);
    }
    await refreshAll();
  }

  async function handleAckPreviewGate() {
    setPreviewAckSubmitting(true);
    try {
      await api.ackPreview();
      setPreviewAckChecked(false);
      await refreshAll();
    } catch (err) {
      pushToast({
        title: "미리보기 확인을 저장하지 못했어요",
        body: err instanceof Error ? err.message : "잠시 후 다시 시도해 주세요.",
        importance: "normal",
      });
    } finally {
      setPreviewAckSubmitting(false);
    }
  }

  async function handleSwitchWorkspace(workspaceId: string) {
    if (!workspaceId || workspaceId === workspace?.id) return;
    setActiveWorkspaceId(workspaceId);
    setBrainCache({});
    setChatByAgent({});
    setTriggersByAgent({});
    if (route.screen === "agent") {
      setRoute({ screen: "home" });
    }
    if (offlineDemo) {
      const picked = workspaces.find((w) => w.id === workspaceId);
      if (picked) {
        setWorkspace({ id: picked.id, name: picked.name, kind: picked.kind, role: picked.role });
      }
      return;
    }
    await refreshAll();
    if (route.screen === "settings") {
      void loadSettingsAuxData();
    }
  }

  async function handleCreateWorkspace(input: { name: string; kind: "personal" | "team" }) {
    if (offlineDemo) {
      const created: WorkspaceSummary = {
        id: `ws-${Date.now()}`,
        name: input.name,
        kind: input.kind,
        role: "owner",
        status: "active",
      };
      setWorkspaces((prev) => [...prev, created]);
      setWorkspace(created);
      setActiveWorkspaceId(created.id);
      pushToast({ title: `"${input.name}" 작업 공간을 만들었어요.`, importance: "normal" });
      return;
    }
    await runWithErrorToast(async () => {
      const created = await api.createWorkspace(input);
      if (created?.id) {
        setActiveWorkspaceId(created.id);
      }
      await refreshAll();
      pushToast({ title: `"${input.name}" 작업 공간을 만들었어요.`, importance: "normal" });
    });
  }

  async function handleLogout() {
    if (!offlineDemo) {
      await api.logout().catch(() => undefined);
    }
    clearClientAuthState();
  }

  // ---- F-801 / F-803 / F-804 / F-808 / F-822 Account, MFA, Sessions, Members & Usage Handlers ----
  async function handleUpdateProfile(input: {
    display_name?: string;
    phone?: string;
    language?: string;
    timezone?: string;
  }) {
    if (offlineDemo) {
      setUser((prev) => (prev ? { ...prev, ...input } : prev));
      return;
    }
    await runWithErrorToast(async () => {
      const updated = await api.updateProfile(input);
      setUser((prev) => (prev ? { ...prev, ...updated } : updated));
      await refreshAll();
    });
  }

  async function handleChangeEmail(newEmail: string) {
    if (offlineDemo) {
      setUser((prev) => (prev ? { ...prev, email: newEmail } : prev));
      return;
    }
    await withReauthRetry(
      async (token) => {
        await api.changeEmail({ new_email: newEmail, reauth_token: token || "" });
      },
      {
        explicitReason: `계정 이메일을 "${newEmail}"로 변경하려면 본인 재확인이 필요해요.`,
        boundKind: "email_change",
        targetId: newEmail,
      }
    );
    await refreshAll();
    pushToast({ title: "이메일 주소를 변경했어요.", importance: "normal" });
  }

  async function handleChangePassword(input: { current_password: string; new_password: string }) {
    if (offlineDemo) {
      pushToast({ title: "비밀번호를 변경했어요.", importance: "normal" });
      return;
    }
    await runWithErrorToast(async () => {
      await api.changePassword(input);
      pushToast({
        title: "비밀번호를 변경했어요.",
        body: "모든 활성 세션이 안전하게 해제됐어요. 새 비밀번호로 다시 로그인해 주세요.",
        importance: "normal",
      });
      await handleLogout();
    });
  }

  async function handleEnrollMfa(): Promise<{ secret: string; otpauth_uri: string }> {
    if (offlineDemo) {
      return {
        secret: "JBSWY3DPEHPK3PXP",
        otpauth_uri: `otpauth://totp/DuckDuck:${encodeURIComponent(user?.email || "owner@example.com")}?secret=JBSWY3DPEHPK3PXP&issuer=DuckDuck`,
      };
    }
    return runWithErrorToast(() => api.enrollMfa());
  }

  async function handleVerifyMfa(totpCode: string): Promise<{ mfa_enabled: true; recovery_codes: string[] }> {
    if (offlineDemo) {
      setUser((prev) => (prev ? { ...prev, mfa_enabled: true } : prev));
      return { mfa_enabled: true, recovery_codes: ["DEMO-1111", "DEMO-2222", "DEMO-3333", "DEMO-4444"] };
    }
    return runWithErrorToast(async () => {
      const res = await api.verifyMfa(totpCode);
      await refreshAll();
      return res;
    });
  }

  async function handleDisableMfa(): Promise<{ mfa_enabled: false; paused_connections: number }> {
    if (offlineDemo) {
      setUser((prev) => (prev ? { ...prev, mfa_enabled: false } : prev));
      return { mfa_enabled: false, paused_connections: connections.length };
    }
    const res = await withReauthRetry(
      async (token) => api.disableMfa(token || ""),
      {
        explicitReason: "다중 인증(TOTP)을 끄면 연결된 외부 계정이 일시 중지돼요. 본인 재확인이 필요해요.",
        boundKind: "mfa_change",
        targetId: user?.id,
      }
    );
    await refreshAll();
    return res;
  }

  async function handleRegenerateRecoveryCodes(): Promise<{ recovery_codes: string[] }> {
    if (offlineDemo) {
      return { recovery_codes: ["NEW-1111", "NEW-2222", "NEW-3333", "NEW-4444"] };
    }
    return withReauthRetry(
      async (token) => api.regenerateRecoveryCodes(token || ""),
      {
        explicitReason: "1회용 복구 코드를 새로 발급하면 기존 코드는 즉시 폐기돼요. 본인 재확인이 필요해요.",
        boundKind: "mfa_change",
        targetId: user?.id,
      }
    );
  }

  async function handleRevokeSession(sessionId: string) {
    if (offlineDemo) {
      setSessions((prev) => prev.filter((s) => s.id !== sessionId));
      return;
    }
    await runWithErrorToast(async () => {
      const res = await api.revokeSession(sessionId);
      if (res.is_current) {
        await handleLogout();
        return;
      }
      await loadSettingsAuxData();
      pushToast({ title: "선택한 기기의 세션을 끊었어요.", importance: "normal" });
    });
  }

  async function handleRevokeAllSessions() {
    if (offlineDemo) {
      await handleLogout();
      return;
    }
    await runWithErrorToast(async () => {
      await api.revokeAllSessions();
      await handleLogout();
    });
  }

  async function handleUpsertWorkspaceMember(input: { account_id?: string; email?: string; role: string }) {
    if (!workspace?.id) return;
    if (offlineDemo) {
      setWorkspaceMembers((prev) => {
        const idx = prev.findIndex(
          (m) => (input.account_id && m.account_id === input.account_id) || (input.email && m.email === input.email)
        );
        if (idx >= 0) {
          return prev.map((m, i) => (i === idx ? { ...m, role: input.role } : m));
        }
        return [
          ...prev,
          {
            account_id: input.account_id || `acct-${Date.now()}`,
            display_name: input.email?.split("@")[0] || "새 구성원",
            email: input.email || "member@example.com",
            role: input.role,
          },
        ];
      });
      return;
    }
    const needsExplicit = input.role === "admin" || input.role === "owner";
    await withReauthRetry(
      async (token) => {
        await api.upsertWorkspaceMember(workspace.id, { ...input, reauth_token: token });
      },
      {
        explicitReason: needsExplicit
          ? `작업 공간 구성원에게 "${input.role}" 권한을 부여하려면 본인 재확인이 필요해요.`
          : undefined,
        boundKind: "role_change",
        targetId: input.account_id || input.email || workspace.id,
      }
    );
    await loadSettingsAuxData();
    pushToast({ title: "작업 공간 구성원 권한을 반영했어요.", importance: "normal" });
  }

  async function handleRemoveWorkspaceMember(accountId: string) {
    if (!workspace?.id) return;
    if (offlineDemo) {
      setWorkspaceMembers((prev) => prev.filter((m) => m.account_id !== accountId));
      return;
    }
    await runWithErrorToast(async () => {
      await api.removeWorkspaceMember(workspace.id, accountId);
      await loadSettingsAuxData();
      pushToast({ title: "작업 공간에서 구성원을 내보냈어요.", importance: "normal" });
    });
  }

  async function handleTransferOwnership(targetAccountId: string) {
    if (!workspace?.id) return;
    if (offlineDemo) {
      pushToast({ title: "소유권을 이전했어요.", importance: "normal" });
      return;
    }
    await withReauthRetry(
      async (token) => {
        await api.transferWorkspaceOwnership(workspace.id, {
          target_account_id: targetAccountId,
          reauth_token: token || "",
        });
      },
      {
        explicitReason: "작업 공간 소유권을 다른 구성원에게 넘기려면 본인 재확인이 필요해요.",
        boundKind: "ownership_transfer",
        targetId: targetAccountId,
      }
    );
    await refreshAll();
    await loadSettingsAuxData();
    pushToast({ title: "작업 공간 소유권을 안전하게 넘겼어요.", importance: "normal" });
  }

  async function handleCreateInvite(invitedEmail?: string) {
    if (offlineDemo) {
      const token = `inv_${Math.random().toString(36).slice(2, 12)}`;
      const rec = {
        id: `invite-${Date.now()}`,
        invite_token: token,
        invite_url: `${window.location.origin}/?invite=${token}`,
        invited_email: invitedEmail,
        expires_at: new Date(Date.now() + 72 * 3600 * 1000).toISOString(),
        status: "pending",
      };
      setInvites((prev) => [rec, ...prev]);
      return rec;
    }
    return runWithErrorToast(async () => {
      const res = await api.createInvite(invitedEmail ? { invited_email: invitedEmail } : undefined);
      await loadSettingsAuxData();
      return res;
    });
  }

  async function handleRevokeInvite(inviteId: string) {
    if (offlineDemo) {
      setInvites((prev) => prev.filter((i) => i.id !== inviteId));
      return;
    }
    await runWithErrorToast(async () => {
      await api.revokeInvite(inviteId);
      await loadSettingsAuxData();
      pushToast({ title: "초대 링크를 취소했어요.", importance: "normal" });
    });
  }

  async function handleUpdateUsageLimits(input: { scope: "workspace" | "default"; limits: UsageLimits }) {
    if (offlineDemo) {
      setUsage((prev) =>
        prev
          ? {
              ...prev,
              limits: input.scope === "workspace" ? { ...prev.limits, ...input.limits } : prev.limits,
              default_limits:
                input.scope === "default" ? { ...(prev.default_limits ?? {}), ...input.limits } : prev.default_limits,
            }
          : prev
      );
      return;
    }
    await runWithErrorToast(async () => {
      const next = await api.updateUsageLimits(input);
      setUsage(next);
      pushToast({ title: "사용 한도 설정을 저장했어요.", importance: "normal" });
    });
  }

  async function handlePreviewRun(input: {
    template_id: string;
    name: string;
    description: string;
    autonomy_level: AutonomyLevel;
    message: string;
  }): Promise<PreviewRunResponse> {
    if (offlineDemo) {
      const now = new Date().toISOString();
      const reply = `[시험 실행 미리보기] "${input.name}" 에이전트가 "${input.message}" 요청을 기본 가드 3종 안에서 안전하게 시뮬레이션했어요. 바깥으로 아무것도 보내지 않았어요.`;
      return {
        reply,
        output_text: reply,
        run: {
          id: `preview-${Date.now()}`,
          agent_id: "preview",
          agent_name: input.name,
          trigger_label: "시험 실행 미리보기",
          input_text: input.message,
          output_text: reply,
          status: "completed",
          is_test_run: true,
          started_at: now,
          steps: [
            { stage: "intake_guard", title: "들어오는 내용 검사", status: "completed", guard_verdict: "allow", summary: "숨은 지시 없음" },
            { stage: "think", title: "생각", status: "completed", summary: `${input.autonomy_level} 기준으로 판단 완료` },
            { stage: "respond_guard", title: "답하기 전 검사", status: "completed", guard_verdict: "allow", summary: "민감정보 없음 확인" },
          ],
        },
      };
    }
    return api.previewRun(input);
  }

  async function handleCreateAgent(input: {
    name: string;
    description: string;
    template_id: string;
    autonomy_level: AutonomyLevel;
    state?: "paused" | "active";
    needs_connection?: boolean;
    connect_later?: boolean;
  }): Promise<Agent | void> {
    const initialState = input.state ?? "paused";
    if (offlineDemo) {
      const tpl = AGENT_TEMPLATES.find((t) => t.id === input.template_id) ?? AGENT_TEMPLATES[0];
      const newId = `agent-${Date.now()}`;
      const now = new Date().toISOString();
      const newAgent: Agent = {
        id: newId,
        name: input.name,
        description: input.description,
        state: initialState,
        autonomy_level: input.autonomy_level,
        needs_connection: input.needs_connection,
        live_revision_id: `rev-${newId}-1`,
        live_revision_number: 1,
        live_brain_version: 1,
        guard_active: true,
        blocks: tpl.defaultBlocks,
        revisions: [
          { id: `rev-${newId}-1`, revision_number: 1, label: "live", brain_version: 1, blocks: tpl.defaultBlocks, created_at: now, summary: "초기 생성" },
        ],
        brain: {
          id: `brain-${newId}-1`,
          version_number: 1,
          sha256: "e1044b9a87c3219f",
          label: "live",
          persona: "따뜻하고 명확하게 도와주는 도우미예요.",
          skills: [input.name],
          policy_do: ["출처와 근거를 밝힌다"],
          policy_dont: ["민감정보를 밖으로 보내지 않는다"],
          policy_ask_first: ["외부에 메시지나 메일을 보낼 때"],
          allowed_domains: [],
          autonomy_level: input.autonomy_level,
          created_at: now,
        },
      };
      setAgents((prev) => [newAgent, ...prev]);
      setBrainCache((prev) => ({
        ...prev,
        [newId]: { current: newAgent.brain, versions: newAgent.brain ? [newAgent.brain] : [] },
      }));
      if (initialState === "active") {
        setRoute(
          input.template_id === "blank"
            ? { screen: "agent", agentId: newId, subTab: "assembly" }
            : { screen: "home" }
        );
        pushToast({ title: `"${input.name}" 에이전트를 만들고 켰어요.`, importance: "normal" });
      } else {
        pushToast({ title: `"${input.name}" 에이전트를 꺼짐 상태(r1)로 저장했어요.`, importance: "normal" });
      }
      return newAgent;
    }

    return runWithErrorToast(async () => {
      const created = await api.createAgent({ ...input, state: initialState });
      await refreshAll();
      if (initialState === "active") {
        const targetId = created?.id;
        if (input.template_id === "blank" && targetId) {
          setRoute({ screen: "agent", agentId: targetId, subTab: "assembly" });
        } else {
          setRoute({ screen: "home" });
        }
        pushToast({ title: `"${input.name}" 에이전트를 만들고 켰어요.`, importance: "normal" });
      } else {
        pushToast({ title: `"${input.name}" 에이전트를 꺼짐 상태(r1)로 저장했어요.`, importance: "normal" });
      }
      return created;
    });
  }

  async function handleActivateNewAgent(agentId: string) {
    if (offlineDemo) {
      setAgents((prev) => prev.map((a) => (a.id === agentId ? { ...a, state: "active" } : a)));
      setRoute({ screen: "home" });
      pushToast({ title: "에이전트를 켰어요!", importance: "normal" });
      return;
    }
    await runWithErrorToast(async () => {
      await api.updateAgent(agentId, { state: "active" });
      await refreshAll();
      setRoute({ screen: "home" });
      pushToast({ title: "에이전트를 켰어요!", importance: "normal" });
    });
  }

  async function handleTestSavedAgent(agentId: string, message: string): Promise<PreviewRunResponse> {
    if (offlineDemo) {
      const reply = `[시험 실행 결과] "${message}" 요청을 꺼짐 상태 r1으로 안전하게 점검했어요. 바깥으로 아무것도 보내지 않았어요.`;
      return { reply, output_text: reply };
    }
    try {
      return await api.runTestRun(agentId, { message, target: "live" });
    } catch {
      const res = await api.chat(agentId, { message, is_test_run: true });
      const text = String(res.reply ?? res.response ?? res.output_text ?? "시험 실행을 마쳤어요.");
      return { reply: text, output_text: text, run: res.run as Run | undefined };
    }
  }

  async function handleToggleAgentState(agent: Agent) {
    const nextState = agent.state === "active" ? "paused" : "active";
    if (offlineDemo) {
      setAgents((prev) => prev.map((a) => (a.id === agent.id ? { ...a, state: nextState } : a)));
      return;
    }
    try {
      await api.updateAgent(agent.id, { state: nextState });
      await refreshAll();
    } catch (err) {
      pushToast({
        title: "에이전트 상태를 바꾸지 못했어요",
        body: err instanceof Error ? err.message : "잠시 후 다시 시도해 주세요.",
        importance: "normal",
      });
    }
  }

  async function handleResumeAgent(agent: Agent) {
    if (offlineDemo) {
      setAgents((prev) => prev.map((a) => (a.id === agent.id ? { ...a, state: "active" } : a)));
      pushToast({ title: `"${agent.name}" 에이전트를 다시 켰어요.`, importance: "normal" });
      return;
    }
    await runWithErrorToast(async () => {
      await api.updateAgent(agent.id, { state: "active" });
      await refreshAll();
      pushToast({ title: `"${agent.name}" 에이전트를 다시 켰어요.`, importance: "normal" });
    });
  }

  async function handleUnpauseAgent(agent: Agent) {
    if (offlineDemo) {
      setAgents((prev) => prev.map((a) => (a.id === agent.id ? { ...a, state: "active" } : a)));
      pushToast({ title: `"${agent.name}" 일시 정지를 풀었어요.`, importance: "normal" });
      return;
    }
    await runWithErrorToast(async () => {
      await api.unpauseAgent(agent.id);
      await refreshAll();
      pushToast({ title: `"${agent.name}" 일시 정지를 풀었어요.`, importance: "normal" });
    });
  }

  async function handleEmergencyStop(agent: Agent) {
    if (offlineDemo) {
      setAgents((prev) => prev.map((a) => (a.id === agent.id ? { ...a, state: "stopped" } : a)));
      pushToast({
        title: `"${agent.name}" 실행을 즉시 멈췄어요.`,
        body: "진행 중인 작업이 안전하게 중단되었어요.",
        importance: "urgent",
      });
      return;
    }
    try {
      await api.emergencyStop(agent.id);
      await refreshAll();
      pushToast({
        title: `"${agent.name}" 실행을 즉시 멈췄어요.`,
        body: "진행 중인 작업이 안전하게 중단되었어요.",
        importance: "urgent",
      });
    } catch (err) {
      pushToast({
        title: "즉시 멈춤을 실행하지 못했어요",
        body: err instanceof Error ? err.message : "잠시 후 다시 시도해 주세요.",
        importance: "urgent",
      });
    }
  }

  async function handleGetAgentDeleteImpact(agentId: string): Promise<AgentDeleteImpact> {
    const ag = agents.find((a) => a.id === agentId);
    if (offlineDemo) {
      return {
        agent_id: agentId,
        agent_name: ag?.name,
        will_delete: {
          revisions: ag?.revisions?.length ?? 1,
          brain_versions: ag?.brain_versions?.length ?? 1,
          runs: runs.filter((r) => r.agent_id === agentId).length,
          memories: memories.filter((m) => m.agent_id === agentId).length,
          triggers: (triggersByAgent[agentId] ?? []).length,
          chat_messages: (chatByAgent[agentId] ?? []).length,
        },
        will_keep: {
          connections: connections.map((c) => ({ id: c.id, service_name: c.service_name, sole_user: agents.length <= 1 })),
          knowledge_docs: knowledge.length,
          audit_logs: true,
        },
        external_not_deleted: ["이미 외부 서비스로 보낸 메일·메시지는 바깥에서 지워지지 않아요."],
        restore_window_days: 30,
      };
    }
    return api.getAgentDeleteImpact(agentId);
  }

  async function handleDeleteAgent(agentId: string) {
    if (offlineDemo) {
      const deleteAfter = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString();
      setAgents((prev) =>
        prev.map((a) => (a.id === agentId ? { ...a, state: "deleting", delete_after: deleteAfter } : a))
      );
      pushToast({ title: "에이전트 삭제를 예약했어요. 30일 안에 복원할 수 있어요.", importance: "normal" });
      return;
    }
    await runWithErrorToast(async () => {
      await api.deleteAgent(agentId);
      await refreshAll();
      pushToast({ title: "에이전트를 삭제했어요.", importance: "normal" });
    });
  }

  async function handleRestoreAgent(agentId: string) {
    if (offlineDemo) {
      setAgents((prev) =>
        prev.map((a) => (a.id === agentId ? { ...a, state: "paused", delete_after: undefined } : a))
      );
      pushToast({ title: "에이전트를 꺼짐 상태로 복원했어요.", importance: "normal" });
      return;
    }
    await runWithErrorToast(async () => {
      await api.restoreAgent(agentId);
      await refreshAll();
      pushToast({ title: "에이전트를 꺼짐 상태로 복원했어요.", importance: "normal" });
    });
  }

  async function handleSaveAssembly(
    agentId: string,
    blocks: RuntimeBlock[],
    saveAsCandidate: boolean,
    changeReason?: string
  ) {
    if (offlineDemo) {
      setAgents((prev) =>
        prev.map((a) => {
          if (a.id !== agentId) return a;
          const maxNum = Math.max(
            a.live_revision_number ?? 1,
            ...(a.revisions ?? []).map((r) => r.revision_number)
          );
          const nextRevNum = maxNum + 1;
          const nextRevId = `rev-${agentId}-${nextRevNum}`;
          const newRev = {
            id: nextRevId,
            revision_number: nextRevNum,
            label: saveAsCandidate ? "candidate" : "live",
            brain_version: a.live_brain_version ?? 1,
            blocks,
            created_at: new Date().toISOString(),
            summary: changeReason || (saveAsCandidate ? "후보 조립 저장" : "조립 변경 적용"),
            change_reason: changeReason,
          };
          const updatedRevs = (a.revisions ?? []).map((r) => {
            if (!saveAsCandidate && r.label === "live") return { ...r, label: "archived" };
            if (saveAsCandidate && r.label === "candidate") return { ...r, label: "archived" };
            return r;
          });
          return {
            ...a,
            blocks: saveAsCandidate ? a.blocks : blocks,
            live_revision_id: saveAsCandidate ? a.live_revision_id : nextRevId,
            live_revision_number: saveAsCandidate ? a.live_revision_number : nextRevNum,
            candidate_revision_id: saveAsCandidate ? nextRevId : a.candidate_revision_id,
            revisions: [newRev, ...updatedRevs],
          };
        })
      );
      pushToast({
        title: saveAsCandidate ? "후보 조립 버전을 저장했어요." : "새 조립 버전을 바로 적용했어요.",
        importance: "normal",
      });
      return;
    }

    await withReauthRetry(
      async (reauthToken) => {
        await api.updateAssembly(agentId, {
          blocks,
          save_as_candidate: saveAsCandidate,
          change_reason: changeReason,
          reauth_token: reauthToken,
        });
      },
      { boundKind: "policy_relax", targetId: agentId }
    );
    await refreshAll();
    pushToast({
      title: saveAsCandidate ? "후보 조립 버전을 저장했어요." : "새 조립 버전을 생성하고 적용했어요.",
      importance: "normal",
    });
  }

  async function handleSaveWorkingCopy(agentId: string, blocks: RuntimeBlock[], baseRevId?: string) {
    if (offlineDemo) {
      setWorkingCopyByAgent((prev) => ({
        ...prev,
        [agentId]: { agent_id: agentId, base_revision_id: baseRevId, blocks, updated_at: new Date().toISOString() },
      }));
      return;
    }
    const wc = await api.saveWorkingCopy(agentId, { blocks, base_revision_id: baseRevId });
    setWorkingCopyByAgent((prev) => ({ ...prev, [agentId]: wc }));
    return wc;
  }

  async function handleDiscardWorkingCopy(agentId: string) {
    setWorkingCopyByAgent((prev) => ({ ...prev, [agentId]: null }));
    if (!offlineDemo) {
      await api.discardWorkingCopy(agentId).catch(() => undefined);
    }
  }

  async function handleValidateAssembly(agentId: string, blocks: RuntimeBlock[]): Promise<AssemblyValidationReport> {
    if (offlineDemo) {
      return { valid: true, issues: [], checked_rules: 12 };
    }
    return api.validateAssembly(agentId, { blocks });
  }

  async function handleDiffRevisions(
    agentId: string,
    fromId: string,
    toId: string
  ): Promise<RevisionDiffResponse> {
    return api.diffRevisions(agentId, fromId, toId);
  }

  async function handleDiscardCandidateRevision(agentId: string) {
    if (offlineDemo) {
      setAgents((prev) =>
        prev.map((a) => (a.id === agentId ? { ...a, candidate_revision_id: undefined } : a))
      );
      return;
    }
    await runWithErrorToast(async () => {
      await api.discardCandidateRevision(agentId);
      await refreshAll();
      pushToast({ title: "시험 중인 버전(candidate)을 버렸어요.", importance: "normal" });
    });
  }

  async function handlePinTrigger(agentId: string, triggerId: string, revisionId: string) {
    if (offlineDemo) {
      setTriggersByAgent((prev) => ({
        ...prev,
        [agentId]: (prev[agentId] ?? []).map((t) =>
          t.id === triggerId ? { ...t, pinned_revision_id: revisionId } : t
        ),
      }));
      return;
    }
    await runWithErrorToast(async () => {
      await api.pinTrigger(agentId, triggerId, revisionId);
      const list = await api.listTriggers(agentId).catch(() => null);
      if (list) setTriggersByAgent((prev) => ({ ...prev, [agentId]: list }));
      pushToast({ title: "트리거 실행 버전을 고정했어요.", importance: "normal" });
    });
  }

  async function handleUnpinTrigger(agentId: string, triggerId: string) {
    if (offlineDemo) {
      setTriggersByAgent((prev) => ({
        ...prev,
        [agentId]: (prev[agentId] ?? []).map((t) =>
          t.id === triggerId ? { ...t, pinned_revision_id: undefined } : t
        ),
      }));
      return;
    }
    await runWithErrorToast(async () => {
      await api.unpinTrigger(agentId, triggerId);
      const list = await api.listTriggers(agentId).catch(() => null);
      if (list) setTriggersByAgent((prev) => ({ ...prev, [agentId]: list }));
      pushToast({ title: "트리거 버전 고정을 풀었어요.", importance: "normal" });
    });
  }

  async function handlePauseTrigger(agentId: string, triggerId: string) {
    if (offlineDemo) {
      setAllTriggers((prev) =>
        prev.map((t) => (t.id === triggerId ? { ...t, enabled: false, stop_reason: "user_stopped" } : t))
      );
      return;
    }
    await runWithErrorToast(async () => {
      await api.pauseTrigger(agentId, triggerId);
      const list = await api.listAllTriggers().catch(() => null);
      if (list) setAllTriggers(list);
      pushToast({ title: "트리거 감시를 멈췄어요.", importance: "normal" });
    });
  }

  async function handleResumeTrigger(agentId: string, triggerId: string) {
    if (offlineDemo) {
      setAllTriggers((prev) =>
        prev.map((t) => (t.id === triggerId ? { ...t, enabled: true, stop_reason: undefined } : t))
      );
      return;
    }
    await runWithErrorToast(async () => {
      await api.resumeTrigger(agentId, triggerId);
      const list = await api.listAllTriggers().catch(() => null);
      if (list) setAllTriggers(list);
      pushToast({ title: "트리거 감시를 다시 켰어요.", importance: "normal" });
    });
  }

  async function handleUpdateAgentMemorySettings(agentId: string, patch: { memory_auto_write: boolean }) {
    if (offlineDemo) {
      setAgents((prev) => prev.map((a) => (a.id === agentId ? { ...a, ...patch } : a)));
      pushToast({
        title: patch.memory_auto_write ? "자동 기억 쓰기를 켰어요." : "자동 기억 쓰기를 껐어요.",
        importance: "normal",
      });
      return;
    }
    await runWithErrorToast(async () => {
      await api.updateAgent(agentId, patch);
      await refreshAll();
      pushToast({
        title: patch.memory_auto_write ? "자동 기억 쓰기를 켰어요." : "자동 기억 쓰기를 껐어요.",
        importance: "normal",
      });
    });
  }

  async function handlePromoteRevision(agentId: string, targetRevisionId?: string) {
    if (offlineDemo) {
      setAgents((prev) =>
        prev.map((a) => {
          if (a.id !== agentId) return a;
          const revs = a.revisions ?? [];
          const target = targetRevisionId
            ? revs.find((r) => r.id === targetRevisionId)
            : revs.find((r) => r.id === a.candidate_revision_id || r.label === "candidate");
          if (!target) return a;
          const nextRevs = revs.map((r) => {
            if (r.id === target.id) return { ...r, label: "live" };
            if (r.label === "live") return { ...r, label: "archived" };
            return r;
          });
          return {
            ...a,
            blocks: target.blocks,
            live_revision_id: target.id,
            live_revision_number: target.revision_number,
            candidate_revision_id: a.candidate_revision_id === target.id ? undefined : a.candidate_revision_id,
            revisions: nextRevs,
          };
        })
      );
      pushToast({ title: "선택한 조립 버전을 적용 중으로 승격했어요.", importance: "normal" });
      return;
    }

    await withReauthRetry(
      async (reauthToken) => {
        await api.promoteRevision(agentId, targetRevisionId, reauthToken);
      },
      { boundKind: "policy_relax", targetId: agentId }
    );
    await refreshAll();
    pushToast({ title: "후보 조립을 적용 중으로 승격했어요.", importance: "normal" });
  }

  async function handleRollbackRevision(agentId: string, targetRevisionId: string, assemblyOnly?: boolean) {
    if (offlineDemo) {
      setAgents((prev) =>
        prev.map((a) => {
          if (a.id !== agentId) return a;
          const revs = a.revisions ?? [];
          const target = revs.find((r) => r.id === targetRevisionId);
          if (!target) return a;
          const maxNum = Math.max(a.live_revision_number ?? 1, ...revs.map((r) => r.revision_number));
          const nextNum = maxNum + 1;
          const nextId = `rev-${agentId}-${nextNum}`;
          const newRev = {
            id: nextId,
            revision_number: nextNum,
            label: "live",
            brain_version: assemblyOnly ? a.live_brain_version ?? 1 : target.brain_version ?? 1,
            blocks: target.blocks,
            created_at: new Date().toISOString(),
            summary: assemblyOnly ? `r${target.revision_number} 조립만 되돌림` : `r${target.revision_number}로 되돌림`,
          };
          const archivedRevs = revs.map((r) => (r.label === "live" ? { ...r, label: "archived" } : r));
          return {
            ...a,
            blocks: target.blocks,
            live_revision_id: nextId,
            live_revision_number: nextNum,
            revisions: [newRev, ...archivedRevs],
          };
        })
      );
      pushToast({ title: "선택한 조립 버전으로 새 버전을 만들어 되돌렸어요.", importance: "normal" });
      return;
    }

    await withReauthRetry(
      async (reauthToken) => {
        await api.rollbackRevision(agentId, targetRevisionId, reauthToken, assemblyOnly);
      },
      { boundKind: "policy_relax", targetId: agentId }
    );
    await refreshAll();
    pushToast({ title: "선택한 조립 버전으로 새 버전을 만들어 되돌렸어요.", importance: "normal" });
  }

  async function handleCreateTrigger(
    agentId: string,
    input: { kind: "schedule" | "webhook"; name?: string; cron_expr?: string; prompt?: string }
  ): Promise<{ trigger: AgentTrigger; webhook_url?: string; webhook_secret?: string }> {
    if (offlineDemo) {
      const id = `trig-${Date.now()}`;
      const isWebhook = input.kind === "webhook";
      const webhookUrl = isWebhook ? `https://localhost:8080/api/v1/webhooks/${id}` : undefined;
      const webhookSecret = isWebhook ? `ddwh_${Math.random().toString(16).slice(2)}8f4a21c9` : undefined;
      const trigger: AgentTrigger = {
        id,
        agent_id: agentId,
        kind: input.kind,
        name: input.name || (isWebhook ? "인바운드 웹훅" : `예약 (${input.cron_expr ?? ""})`),
        cron_expr: input.cron_expr,
        prompt: input.prompt,
        webhook_url: webhookUrl,
        enabled: true,
        created_at: new Date().toISOString(),
      };
      setTriggersByAgent((prev) => ({
        ...prev,
        [agentId]: [trigger, ...(prev[agentId] ?? [])],
      }));
      pushToast({
        title: isWebhook ? "웹훅 트리거를 생성했어요." : "예약 트리거를 추가했어요.",
        importance: "normal",
      });
      return { trigger, webhook_url: webhookUrl, webhook_secret: webhookSecret };
    }

    return runWithErrorToast(async () => {
      const res = await api.createTrigger(agentId, input);
      const list = await api.listTriggers(agentId).catch(() => null);
      if (list) {
        setTriggersByAgent((prev) => ({ ...prev, [agentId]: list }));
      } else if (res.trigger) {
        setTriggersByAgent((prev) => ({
          ...prev,
          [agentId]: [res.trigger, ...(prev[agentId] ?? [])],
        }));
      }
      pushToast({
        title: input.kind === "webhook" ? "웹훅 트리거를 생성했어요." : "예약 트리거를 추가했어요.",
        importance: "normal",
      });
      return res;
    });
  }

  async function handleDeleteTrigger(agentId: string, triggerId: string) {
    if (offlineDemo) {
      setTriggersByAgent((prev) => ({
        ...prev,
        [agentId]: (prev[agentId] ?? []).filter((t) => t.id !== triggerId),
      }));
      pushToast({ title: "트리거를 삭제했어요.", importance: "normal" });
      return;
    }

    await runWithErrorToast(async () => {
      await api.deleteTrigger(agentId, triggerId);
      setTriggersByAgent((prev) => ({
        ...prev,
        [agentId]: (prev[agentId] ?? []).filter((t) => t.id !== triggerId),
      }));
      pushToast({ title: "트리거를 삭제했어요.", importance: "normal" });
    });
  }

  async function handleSaveBrain(agentId: string, input: BrainData & { save_as_candidate?: boolean; note?: string }) {
    if (offlineDemo) {
      const existing = brainCache[agentId]?.versions ?? [];
      const nextNum = (existing[0]?.version_number ?? 1) + 1;
      const newVer: BrainVersion = {
        ...input,
        id: `brain-${agentId}-${nextNum}`,
        version_number: nextNum,
        sha256: Math.random().toString(16).slice(2) + "9a4f02c8",
        label: input.save_as_candidate ? "candidate" : "live",
        created_at: new Date().toISOString(),
      };
      setBrainCache((prev) => ({
        ...prev,
        [agentId]: {
          current: input.save_as_candidate ? prev[agentId]?.current ?? newVer : newVer,
          versions: [newVer, ...existing],
        },
      }));
      setAgents((prev) =>
        prev.map((a) =>
          a.id === agentId && !input.save_as_candidate
            ? { ...a, live_brain_version: nextNum, brain: newVer, autonomy_level: input.autonomy_level ?? a.autonomy_level }
            : a
        )
      );
      pushToast({
        title: input.save_as_candidate
          ? `뇌 v${nextNum}을 후보로 저장했어요.`
          : `뇌 v${nextNum}을 저장하고 바로 적용했어요. 다음 실행부터 쓰여요.`,
        importance: "normal",
      });
      return;
    }

    await withReauthRetry(
      async (reauthToken) => {
        await api.saveBrain(agentId, { ...input, reauth_token: reauthToken });
      },
      { boundKind: "policy_relax", targetId: agentId }
    );
    const refreshedBrain = await api.getBrain(agentId).catch(() => null);
    if (refreshedBrain) {
      setBrainCache((prev) => ({ ...prev, [agentId]: refreshedBrain }));
    }
    await refreshAll();
    pushToast({
      title: input.save_as_candidate ? "새 뇌 후보 버전을 저장했어요." : "새 뇌 버전을 저장하고 바로 적용했어요.",
      importance: "normal",
    });
  }

  async function handleRollbackBrain(agentId: string, versionNumber: number) {
    if (offlineDemo) {
      const list = brainCache[agentId]?.versions ?? [];
      const target = list.find((v) => v.version_number === versionNumber);
      if (target) {
        await handleSaveBrain(agentId, {
          persona: target.persona,
          skills: target.skills,
          policy_do: target.policy_do,
          policy_dont: target.policy_dont,
          policy_ask_first: target.policy_ask_first,
          allowed_domains: target.allowed_domains,
          autonomy_level: target.autonomy_level,
          note: `v${versionNumber}로 되돌림`,
        });
      }
      return;
    }

    await withReauthRetry(
      async (reauthToken) => {
        await api.rollbackBrain(agentId, { version_number: versionNumber, reauth_token: reauthToken });
      },
      { boundKind: "policy_relax", targetId: agentId }
    );
    const refreshedBrain = await api.getBrain(agentId).catch(() => null);
    if (refreshedBrain) {
      setBrainCache((prev) => ({ ...prev, [agentId]: refreshedBrain }));
    }
    await refreshAll();
    pushToast({ title: `v${versionNumber} 내용으로 새 뇌 버전을 만들어 적용했어요.`, importance: "normal" });
  }

  async function handleSaveBrainDraft(
    agentId: string,
    input: { data: BrainData; base_version_number?: number; note?: string }
  ) {
    if (offlineDemo) {
      setBrainDraftByAgent((prev) => ({
        ...prev,
        [agentId]: { agent_id: agentId, ...input, updated_at: new Date().toISOString() },
      }));
      pushToast({ title: "뇌 작업 사본을 저장했어요.", importance: "low" });
      return;
    }
    await runWithErrorToast(async () => {
      const saved = await api.saveBrainDraft(agentId, input);
      setBrainDraftByAgent((prev) => ({ ...prev, [agentId]: saved }));
      pushToast({ title: "뇌 작업 사본을 저장했어요.", importance: "low" });
    });
  }

  async function handleDiscardBrainDraft(agentId: string) {
    setBrainDraftByAgent((prev) => ({ ...prev, [agentId]: null }));
    if (!offlineDemo) {
      await api.discardBrainDraft(agentId).catch(() => undefined);
    }
    pushToast({ title: "뇌 작업 사본을 버렸어요.", importance: "low" });
  }

  async function handleTestBrain(
    agentId: string,
    inputText: string,
    draft: BrainData
  ): Promise<BrainTestRunResponse> {
    if (offlineDemo) {
      return {
        input_text: inputText,
        current_version_number: brainCache[agentId]?.current?.version_number ?? 1,
        current_output: `[현재 뇌 응답] "${inputText}" 요청을 기존 규칙으로 정리했어요.`,
        draft_output: `[고친 내용 응답] "${inputText}" 요청을 새 성격("${draft.persona.slice(0, 30)}")으로 정리했어요. (알림 발송 안 함)`,
        current_latency_ms: 320,
        draft_latency_ms: 295,
        current_guard_verdict: "allow",
        draft_guard_verdict: "allow",
      };
    }
    return runWithErrorToast(() => api.testBrain(agentId, { input_text: inputText, draft }));
  }

  async function handleSetBrainVersionHidden(agentId: string, versionNumber: number, hidden: boolean) {
    if (offlineDemo) {
      setBrainCache((prev) => {
        const entry = prev[agentId];
        if (!entry) return prev;
        return {
          ...prev,
          [agentId]: {
            ...entry,
            versions: entry.versions.map((v) =>
              v.version_number === versionNumber ? { ...v, hidden } : v
            ),
          },
        };
      });
      return;
    }
    await runWithErrorToast(async () => {
      await api.setBrainVersionHidden(agentId, versionNumber, hidden);
      const refreshed = await api.getBrain(agentId).catch(() => null);
      if (refreshed) {
        setBrainCache((prev) => ({
          ...prev,
          [agentId]: {
            current: refreshed.current,
            versions: refreshed.versions,
            labelMoves: refreshed.label_moves,
            lockedAlwaysApprove: refreshed.locked_always_approve,
          },
        }));
      }
    });
  }

  async function handleDiffBrain(
    agentId: string,
    fromVer: string,
    toVer: string,
    mode?: "fields" | "assembled"
  ): Promise<BrainDiffResponse> {
    const versions = brainCache[agentId]?.versions ?? [];
    const fromNum = Number(fromVer.replace(/^v/i, ""));
    const toNum = Number(toVer.replace(/^v/i, ""));

    if (!offlineDemo) {
      try {
        return await api.diffBrain(agentId, fromVer, toVer, mode);
      } catch (err) {
        if (err instanceof ApiError && (err.status === 409 || err.code === "brain_integrity_failed")) {
          throw err;
        }
        if (!(err instanceof BackendUnreachableError)) {
          throw err;
        }
      }
    }

    const vFrom = versions.find((v) => v.version_number === fromNum);
    const vTo = versions.find((v) => v.version_number === toNum);
    return {
      from_version: fromVer,
      to_version: toVer,
      mode: mode ?? "fields",
      from_hash: vFrom?.sha256 ?? vFrom?.hash,
      to_hash: vTo?.sha256 ?? vTo?.hash,
      lines: computeLocalBrainDiff(vFrom, vTo),
    };
  }

  async function handleSendChat(agentId: string, message: string, isTestRun: boolean) {
    const now = new Date().toISOString();
    const userMsg: ChatMessage = {
      id: `m-u-${Date.now()}`,
      role: "user",
      content: message,
      provenance: "owner",
      timestamp: now,
      is_test_run: isTestRun,
    };
    setChatByAgent((prev) => ({ ...prev, [agentId]: [...(prev[agentId] ?? []), userMsg] }));

    if (offlineDemo) {
      const isForget = message.includes("잊어줘");
      const demoRun: Run = {
        id: `run-${Date.now()}`,
        agent_id: agentId,
        agent_name: agents.find((a) => a.id === agentId)?.name,
        trigger_label: isTestRun ? "시험 실행" : "직접 대화",
        input_text: message,
        output_text: isForget
          ? "요청하신 최근 기억을 안전하게 잊었어요."
          : `요청하신 **${message}** 내용을 정리했어요.\n\n- 기본 가드 검사를 모두 통과했어요.\n- 필요한 경우 승인함에서 확인 후 외부 행동을 실행해요.`,
        status: "completed",
        is_test_run: isTestRun,
        revision_number: agents.find((a) => a.id === agentId)?.live_revision_number ?? 1,
        brain_version: agents.find((a) => a.id === agentId)?.live_brain_version ?? 1,
        duration_ms: 480,
        started_at: now,
        steps: [
          { stage: "trigger", title: "시작", status: "completed", summary: "사용자 메시지 접수", duration_ms: 20 },
          { stage: "intake_guard", title: "들어오는 내용 검사", status: "completed", guard_verdict: "allow", summary: "숨은 지시 없음", duration_ms: 45 },
          { stage: "act", title: "행동", status: "completed", summary: isTestRun ? "쓰기 흉내 시험 실행" : "안전한 조회 완료", duration_ms: 240 },
          { stage: "respond", title: "답하기", status: "completed", guard_verdict: "allow", summary: "답변 가드 검사 통과", duration_ms: 175 },
        ],
        forget_receipt: isForget
          ? { deleted_count: 1, retained_notice: "실행 기록과 감사 로그는 보안 보관 규칙에 따라 남아요." }
          : undefined,
      };
      if (isForget) {
        setMemories((prev) => prev.filter((m) => m.agent_id !== agentId));
      }
      setRuns((prev) => [demoRun, ...prev]);
      const replyMsg: ChatMessage = {
        id: `m-a-${Date.now()}`,
        role: "assistant",
        content: demoRun.output_text ?? "",
        provenance: "model",
        timestamp: new Date().toISOString(),
        run: demoRun,
        is_test_run: isTestRun,
      };
      setChatByAgent((prev) => ({ ...prev, [agentId]: [...(prev[agentId] ?? []), replyMsg] }));
      return;
    }

    try {
      const res = await api.chat(agentId, { message, is_test_run: isTestRun });
      const runObj = (res.run ?? res) as unknown as Run;
      const replyText = String(
        res.reply ?? res.response ?? res.output_text ?? runObj.output_text ?? "실행을 마쳤어요."
      );
      const replyMsg: ChatMessage = {
        id: `m-a-${Date.now()}`,
        role: "assistant",
        content: replyText,
        provenance: res.forget_card ? "platform" : "model",
        timestamp: new Date().toISOString(),
        run: runObj && Array.isArray(runObj.steps) ? runObj : undefined,
        forget_card: res.forget_card as ChatMessage["forget_card"],
        forget_receipt: res.forget_receipt as ChatMessage["forget_receipt"],
        is_test_run: isTestRun,
      };
      setChatByAgent((prev) => ({ ...prev, [agentId]: [...(prev[agentId] ?? []), replyMsg] }));
      await refreshAll();
    } catch (err) {
      // Remove optimistic message on send failure so user can cleanly retry without duplicates
      setChatByAgent((prev) => ({
        ...prev,
        [agentId]: (prev[agentId] ?? []).filter((m) => m.id !== userMsg.id),
      }));
      pushToast({
        title: "메시지를 보내지 못했어요",
        body: err instanceof Error ? err.message : "잠시 후 다시 시도해 주세요.",
        importance: "normal",
      });
      throw err;
    }
  }

  async function handleDeleteChatMessage(agentId: string, messageId: string) {
    if (offlineDemo) {
      setChatByAgent((prev) => ({
        ...prev,
        [agentId]: (prev[agentId] ?? []).filter((m) => m.id !== messageId),
      }));
      pushToast({
        title: "대화 메시지를 지웠어요.",
        body: "실행 기록과 감사 로그는 보안 보관 규칙에 따라 남아요.",
        importance: "low",
      });
      return;
    }
    await runWithErrorToast(async () => {
      await api.deleteChatMessage(agentId, messageId);
      setChatByAgent((prev) => ({
        ...prev,
        [agentId]: (prev[agentId] ?? []).filter((m) => m.id !== messageId),
      }));
      pushToast({
        title: "대화 메시지를 지웠어요.",
        body: "실행 기록과 감사 로그는 보안 보관 규칙에 따라 남아요.",
        importance: "low",
      });
    });
  }

  async function handleConfirmForgetCard(
    agentId: string,
    cardId: string,
    selectedIds: string[],
    cancel?: boolean
  ): Promise<ForgetReceipt | void> {
    if (offlineDemo) {
      if (!cancel) {
        setMemories((prev) => prev.filter((m) => !selectedIds.includes(m.id)));
      }
      return {
        deleted_count: cancel ? 0 : selectedIds.length,
        retained_notice: "실행 기록과 감사 로그는 보안 보관 규칙에 따라 남아요.",
      };
    }
    return runWithErrorToast(async () => {
      const receipt = await api.confirmForgetCard(agentId, cardId, {
        selected_ids: selectedIds,
        cancel,
      });
      await refreshAll();
      return receipt;
    });
  }

  async function handleTestRunFromAssembly(
    agentId: string,
    message: string,
    target?: "candidate" | "live"
  ): Promise<AssemblyTestRunResult> {
    if (offlineDemo) {
      return {
        output: `**[시험 실행 결과 (${target === "candidate" ? "시험 중인 버전" : "지금 쓰는 버전"})]** "${message}" 요청을 바깥 영향 없이 점검했어요. 기본 가드 모두 통과했어요.`,
        simulated_actions: [
          {
            tool_name: "답장 보내기",
            destination: "partner@example.com",
            summary: "초안 발송 흉내",
            would_require_approval: true,
          },
        ],
      };
    }
    return runWithErrorToast(async () => {
      try {
        const res = await api.runTestRun(agentId, { message, target: target ?? "candidate" });
        return {
          output: String(res.reply ?? res.output_text ?? res.run?.output_text ?? "시험 실행을 마쳤어요."),
          simulated_actions: res.run?.simulated_actions,
          would_require_approvals: res.run?.would_require_approvals,
        };
      } catch (err) {
        if (err instanceof ApiError && err.status === 404) {
          const res = await api.chat(agentId, { message, is_test_run: true });
          const runObj = res.run as Run | undefined;
          return {
            output: String(res.reply ?? res.response ?? res.output_text ?? "시험 실행을 마쳤어요."),
            simulated_actions: runObj?.simulated_actions,
            would_require_approvals: runObj?.would_require_approvals,
          };
        }
        throw err;
      }
    });
  }

  async function handleCompare(
    agentId: string,
    inputText: string,
    revA: string,
    revB: string,
    inputs?: string[]
  ): Promise<CompareBatch & Partial<CompareBatchV2>> {
    if (offlineDemo) {
      const list = inputs && inputs.length > 0 ? inputs : [inputText];
      return {
        batch_id: `cmp-${Date.now()}`,
        input_text: list[0],
        output_a: `핵심만 짧게 정리했어요:\n1. 계약서 확인 요청 (오후 6시 마감)\n2. 주간 회의 3시로 변경`,
        output_b: `오늘 도착한 메일을 분석해 본 결과, 거래처 계약 확인 요청과 주간 회의 시간 변경 안내 두 건이 가장 중요해 보여요.`,
        revealed: false,
        items:
          list.length > 1
            ? list.map((txt, idx) => ({
                index: idx,
                input_text: txt,
                output_left: `왼쪽 응답 #${idx + 1}: ${txt}`,
                output_right: `오른쪽 응답 #${idx + 1}: ${txt}`,
              }))
            : undefined,
      };
    }
    return runWithErrorToast(() =>
      api.compare(agentId, {
        input_text: inputText,
        inputs,
        revision_a_id: revA,
        revision_b_id: revB,
      })
    );
  }

  async function handlePickCompareWinner(
    agentId: string,
    batchId: string,
    winner: "A" | "B" | CompareChoice,
    choices?: Array<{ index: number; choice: CompareChoice }>
  ): Promise<CompareBatch & Partial<CompareBatchV2>> {
    if (offlineDemo) {
      const targetAgent = agents.find((a) => a.id === agentId);
      const rev0 = targetAgent?.revisions?.[0];
      const rev1 = targetAgent?.revisions?.[1];
      return {
        batch_id: batchId,
        input_text: "",
        output_a: `핵심만 짧게 정리했어요:\n1. 계약서 확인 요청 (오후 6시 마감)\n2. 주간 회의 3시로 변경`,
        output_b: `오늘 도착한 메일을 분석해 본 결과, 거래처 계약 확인 요청과 주간 회의 시간 변경 안내 두 건이 가장 중요해 보여요.`,
        winner,
        revealed: true,
        metrics_a: {
          revision_id: rev0?.id ?? "live",
          revision_label: rev0 ? `r${rev0.revision_number} (${rev0.label ?? "live"})` : "현재 적용 조립",
          latency_ms: 410,
          tokens: 86,
          guard_verdict: "통과",
        },
        metrics_b: {
          revision_id: rev1?.id ?? "candidate",
          revision_label: rev1 ? `r${rev1.revision_number} (${rev1.label ?? "이전"})` : "비교 조립",
          latency_ms: 540,
          tokens: 124,
          guard_verdict: "통과",
        },
      };
    }
    return runWithErrorToast(async () => {
      if (choices && choices.length > 1) {
        const res = await api.submitCompareChoices(agentId, batchId, choices);
        return {
          ...res,
          input_text: res.items[0]?.input_text ?? "",
          output_a: res.items[0]?.output_left ?? "",
          output_b: res.items[0]?.output_right ?? "",
          revealed: true,
        };
      }
      return api.pickCompareWinner(agentId, batchId, winner);
    });
  }

  async function handleDecideApproval(
    approvalId: string,
    decision: ApprovalDecision,
    scope: ApprovalScope,
    editedText?: string
  ) {
    const existingAppr = approvals.find((a) => a.id === approvalId);
    if (offlineDemo) {
      const nextStatus =
        decision === "approve"
          ? "approved"
          : decision === "mask_and_send"
            ? "masked_and_sent"
            : decision === "edit"
              ? "edited_and_sent"
              : decision === "cancel"
                ? "cancelled"
                : "rejected";
      const decidedAt = new Date().toISOString();
      setApprovals((prev) =>
        prev.map((a) =>
          a.id === approvalId
            ? { ...a, status: nextStatus, decided_scope: scope, decided_at: decidedAt }
            : a
        )
      );
      const resumedOutput =
        decision === "approve"
          ? "승인하신 작업을 안전하게 마쳤어요."
          : decision === "mask_and_send"
            ? "민감정보를 가린 내용으로 안전하게 보냈어요."
            : decision === "edit"
              ? `직접 고쳐 주신 내용으로 안전하게 보냈어요:\n\n${editedText ?? ""}`
              : decision === "cancel"
                ? "요청에 따라 바깥으로 보내지 않고 멈췄어요."
                : "요청에 따라 해당 행동을 거절했어요.";
      if (existingAppr?.run_id) {
        setRuns((prev) =>
          prev.map((r) =>
            r.id === existingAppr.run_id
              ? {
                  ...r,
                  status:
                    decision === "approve" || decision === "mask_and_send" || decision === "edit"
                      ? "completed"
                      : "cancelled",
                  output_text: resumedOutput,
                  pending_approval_id: undefined,
                  finished_at: decidedAt,
                }
              : r
          )
        );
      }
      if (existingAppr?.agent_id) {
        setChatByAgent((prev) => ({
          ...prev,
          [existingAppr.agent_id]: [
            ...(prev[existingAppr.agent_id] ?? []),
            {
              id: `m-appr-${Date.now()}`,
              role: "assistant",
              content: resumedOutput,
              provenance: "model",
              timestamp: decidedAt,
              approval_id: approvalId,
            },
          ],
        }));
      }
      pushToast({ title: "승인 결정을 안전하게 반영했어요.", importance: "normal" });
      return;
    }

    const res = await withReauthRetry(
      async (reauthToken) =>
        api.decideApproval(approvalId, {
          decision,
          scope,
          edited_text: editedText,
          reauth_token: reauthToken,
        }),
      { boundKind: "site_grant", targetId: approvalId }
    );

    // Update chat thread with resumed run.output_text after inline approval
    let resumedRun = res?.run;
    const targetAgentId = resumedRun?.agent_id ?? res?.approval?.agent_id ?? existingAppr?.agent_id;
    const targetRunId = resumedRun?.id ?? res?.approval?.run_id ?? existingAppr?.run_id;

    if (!resumedRun && targetRunId) {
      resumedRun = await api.getRun(targetRunId).catch(() => undefined);
    }
    if (targetAgentId && resumedRun?.output_text) {
      const resumedMsg: ChatMessage = {
        id: `m-resumed-${resumedRun.id}-${Date.now()}`,
        role: "assistant",
        content: resumedRun.output_text,
        provenance: "model",
        timestamp: resumedRun.finished_at ?? new Date().toISOString(),
        run: resumedRun,
        approval_id: approvalId,
      };
      setChatByAgent((prev) => ({
        ...prev,
        [targetAgentId]: [...(prev[targetAgentId] ?? []), resumedMsg],
      }));
    }

    await refreshAll();
    pushToast({ title: "승인 결정을 안전하게 반영했어요.", importance: "normal" });
  }

  async function handleQueryMarketplace(params: {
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
  }) {
    if (offlineDemo) return;
    const res = await api.getMarketplace(params);
    setMarketplace(res.plugins);
    if (res.custom_markets) setCustomMarkets(res.custom_markets);
    if (res.market_settings) setMarketSettings(res.market_settings);
  }

  async function handleInstallPlugin(input: InstallPluginInput) {
    if (offlineDemo) {
      setMarketplace((prev) =>
        prev.map((p) => {
          if (p.id !== input.plugin_id) return p;
          const existing = p.installed_agent_ids ?? [];
          const nextIds =
            input.agent_id && !existing.includes(input.agent_id) ? [...existing, input.agent_id] : existing;
          const nextConsents = { ...(p.consents_by_agent ?? {}) };
          if (input.agent_id) {
            nextConsents[input.agent_id] = {
              granted_optional_perms: input.granted_optional_perms ?? [],
              granted_connection_scopes: input.granted_connection_scopes,
              consented_at: new Date().toISOString(),
              version: p.version,
            };
          }
          return {
            ...p,
            installed: true,
            installed_agent_ids: nextIds,
            consents_by_agent: nextConsents,
          };
        })
      );
      pushToast({ title: "Plugin을 설치했어요. 조립 화면 블록 서랍에서 꽂을 수 있어요.", importance: "normal" });
      return;
    }
    await runWithErrorToast(async () => {
      await api.installPlugin(input);
      await refreshAll();
      pushToast({ title: "Plugin을 설치했어요.", importance: "normal" });
    });
  }

  async function handleGetUninstallImpact(pluginId: string, marketName?: string): Promise<UninstallImpact> {
    if (offlineDemo) {
      const target = marketplace.find((p) => p.id === pluginId);
      const affected = agents
        .filter((ag) => (target?.installed_agent_ids ?? []).includes(ag.id))
        .map((ag) => ({ agent_id: ag.id, agent_name: ag.name, has_active_run: false }));
      return {
        plugin_id: pluginId,
        market_name: marketName,
        affected_agents: affected,
        active_runs_count: 0,
        storage_items_count: 1,
        storage_notice: "작업 공간에 저장된 Plugin 설정과 캐시가 삭제돼요.",
        cannot_delete_notice: "이미 외부 서비스로 보낸 데이터와 감사 기록은 삭제되지 않아요.",
      };
    }
    return api.getUninstallImpact(pluginId, marketName);
  }

  async function handleUninstallPlugin(input: {
    plugin_id: string;
    market_name?: string;
    active_run_mode?: "after_finish" | "stop_now";
    keep_storage?: boolean;
  }): Promise<UninstallPluginResult | void> {
    if (offlineDemo) {
      setMarketplace((prev) =>
        prev.map((p) =>
          p.id === input.plugin_id
            ? { ...p, installed: false, installed_agent_ids: [], consents_by_agent: {} }
            : p
        )
      );
      setInstalledMarketplace((prev) => prev.filter((p) => p.id !== input.plugin_id));
      pushToast({ title: "Plugin을 제거했어요.", importance: "normal" });
      return {
        uninstalled: true,
        mode: input.active_run_mode ?? "after_finish",
        deleted_storage: !input.keep_storage,
        cannot_delete_items: ["이미 외부 서비스로 보낸 데이터", "보안 감사 기록"],
      };
    }
    return runWithErrorToast(async () => {
      const res = await api.uninstallPlugin(input);
      await refreshAll();
      pushToast({ title: "Plugin을 제거했어요.", importance: "normal" });
      return res;
    });
  }

  async function handleSavePluginConsent(input: SaveConsentInput) {
    if (offlineDemo) {
      setMarketplace((prev) =>
        prev.map((p) => {
          if (p.id !== input.plugin_id) return p;
          return {
            ...p,
            consents_by_agent: {
              ...(p.consents_by_agent ?? {}),
              [input.agent_id]: {
                granted_optional_perms: input.granted_optional_perms,
                granted_connection_scopes: input.granted_connection_scopes,
                consented_at: new Date().toISOString(),
                version: p.version,
              },
            },
          };
        })
      );
      pushToast({ title: "에이전트 Plugin 권한을 저장했어요.", importance: "normal" });
      return;
    }
    await withReauthRetry(
      async (token) => {
        await api.savePluginConsent({
          agent_id: input.agent_id,
          plugin_id: input.plugin_id,
          market_name: input.market_name,
          version: input.version,
          granted_optional_perms: input.granted_optional_perms,
          granted_connection_scopes: input.granted_connection_scopes,
          permission_summary_digest: input.permission_summary_digest,
          reauth_token: token,
        });
      },
      {
        explicitReason: input.isWidening
          ? "Plugin의 선택 권한을 넓히려면 본인 재확인이 필요해요."
          : undefined,
        boundKind: "plugin_consent_widen",
        targetId: `${input.agent_id}:${input.plugin_id}`,
      }
    );
    await refreshAll();
    pushToast({ title: "에이전트 Plugin 권한을 저장했어요.", importance: "normal" });
  }

  async function handleRevokePluginConsent(agentId: string, pluginId: string) {
    if (offlineDemo) {
      setMarketplace((prev) =>
        prev.map((p) => {
          if (p.id !== pluginId) return p;
          const nextConsents = { ...(p.consents_by_agent ?? {}) };
          delete nextConsents[agentId];
          return {
            ...p,
            installed_agent_ids: (p.installed_agent_ids ?? []).filter((id) => id !== agentId),
            consents_by_agent: nextConsents,
          };
        })
      );
      pushToast({ title: "Plugin을 제거하지 않고 선택한 에이전트의 권한만 철회했어요.", importance: "normal" });
      return;
    }
    await runWithErrorToast(async () => {
      await api.revokePluginConsent(agentId, pluginId);
      await refreshAll();
      pushToast({ title: "Plugin을 제거하지 않고 선택한 에이전트의 권한만 철회했어요.", importance: "normal" });
    });
  }

  async function handleUpdatePlugin(input: {
    plugin_id: string;
    market_name?: string;
    target_version: string;
    agent_ids?: string[];
    defer?: boolean;
    expands_permissions?: boolean;
    permission_summary_digest?: string;
  }) {
    if (offlineDemo) {
      if (!input.defer) {
        setMarketplace((prev) =>
          prev.map((p) =>
            p.id === input.plugin_id
              ? { ...p, version: input.target_version, available_update: undefined }
              : p
          )
        );
      }
      pushToast({
        title: input.defer ? "업데이트를 나중으로 미뤘어요." : `v${input.target_version}로 업데이트했어요.`,
        importance: "normal",
      });
      return;
    }
    await withReauthRetry(
      async (token) => {
        await api.updatePlugin({
          plugin_id: input.plugin_id,
          market_name: input.market_name,
          target_version: input.target_version,
          agent_ids: input.agent_ids,
          defer: input.defer,
          permission_summary_digest: input.permission_summary_digest,
          reauth_token: token,
        });
      },
      {
        explicitReason:
          !input.defer && input.expands_permissions
            ? `v${input.target_version} 업데이트에 권한 확장이 포함되어 있어 본인 재확인이 필요해요.`
            : undefined,
        boundKind: "plugin_update_reconsent",
        targetId: input.plugin_id,
      }
    );
    await refreshAll();
    pushToast({
      title: input.defer ? "업데이트를 나중으로 미뤘어요." : `v${input.target_version}로 업데이트했어요.`,
      importance: "normal",
    });
  }

  async function handleGetRatingEligibility(pluginId: string): Promise<RatingEligibility> {
    if (offlineDemo) {
      return { eligible: true, installed: true, has_executed: true, min_usage_met: true };
    }
    return api.getRatingEligibility(pluginId);
  }

  async function handleRatePlugin(input: {
    plugin_id: string;
    market_name?: string;
    version?: string;
    score: number;
    review: string;
  }) {
    if (offlineDemo) {
      setMarketplace((prev) =>
        prev.map((p) =>
          p.id === input.plugin_id
            ? {
                ...p,
                rating_count: p.rating_count + 1,
                reviews: [
                  {
                    id: `rev-${Date.now()}`,
                    account_id: user?.id,
                    is_own: true,
                    author: user?.display_name || "나",
                    score: input.score,
                    review: input.review,
                    version: input.version || p.version,
                    created_at: new Date().toISOString(),
                  },
                  ...(p.reviews ?? []),
                ],
              }
            : p
        )
      );
      pushToast({ title: "평가를 남겼어요.", importance: "normal" });
      return;
    }
    await runWithErrorToast(async () => {
      await api.ratePlugin(input);
      await refreshAll();
      pushToast({ title: "평가를 남겼어요.", importance: "normal" });
    });
  }

  async function handleDeleteRating(pluginId: string, version?: string) {
    if (offlineDemo) {
      setMarketplace((prev) =>
        prev.map((p) =>
          p.id === pluginId
            ? {
                ...p,
                reviews: (p.reviews ?? []).filter((r) => !r.is_own && r.account_id !== user?.id),
              }
            : p
        )
      );
      pushToast({ title: "내 평가를 삭제했어요.", importance: "normal" });
      return;
    }
    await runWithErrorToast(async () => {
      await api.deletePluginRating(pluginId, version);
      await refreshAll();
      pushToast({ title: "내 평가를 삭제했어요.", importance: "normal" });
    });
  }

  async function handleAddCustomMarket(input: {
    name: string;
    url: string;
    public_key_hex: string;
    fingerprint_hex: string;
  }) {
    if (offlineDemo) {
      setCustomMarkets((prev) => [
        ...prev,
        { id: `cm-${Date.now()}`, ...input, verified: true, created_at: new Date().toISOString() },
      ]);
      pushToast({ title: `"${input.name}" 사용자 지정 마켓을 추가했어요.`, importance: "normal" });
      return;
    }
    await withReauthRetry(
      async (token) => {
        await api.addCustomMarket({ ...input, reauth_token: token || "" });
      },
      {
        explicitReason: `사용자 지정 마켓 "${input.name}"의 공개키와 지문을 신뢰 목록에 등록하려면 본인 재확인이 필요해요.`,
        boundKind: "custom_market_add",
        targetId: input.name,
      }
    );
    await refreshAll();
    pushToast({ title: `"${input.name}" 사용자 지정 마켓을 추가했어요.`, importance: "normal" });
  }

  async function handleSyncCustomMarket(name: string) {
    if (offlineDemo) {
      setCustomMarkets((prev) =>
        prev.map((cm) => (cm.name === name ? { ...cm, last_synced_at: new Date().toISOString() } : cm))
      );
      pushToast({ title: `"${name}" 마켓 목록을 동기화했어요.`, importance: "normal" });
      return;
    }
    await runWithErrorToast(async () => {
      await api.syncCustomMarket(name);
      await refreshAll();
      pushToast({ title: `"${name}" 마켓 목록을 동기화했어요.`, importance: "normal" });
    });
  }

  async function handleDeleteCustomMarket(market: CustomMarket) {
    if (offlineDemo) {
      setCustomMarkets((prev) => prev.filter((cm) => cm.id !== market.id && cm.name !== market.name));
      pushToast({ title: `"${market.name}" 사용자 지정 마켓을 제거했어요.`, importance: "normal" });
      return;
    }
    const target = market.id || market.name;
    await withReauthRetry(
      async (token) => {
        await api.removeCustomMarket(target, token || "");
      },
      {
        explicitReason: `사용자 지정 마켓 "${market.name}"을 신뢰 목록에서 제거하려면 본인 재확인이 필요해요.`,
        boundKind: "custom_market_remove",
        targetId: target,
      }
    );
    await refreshAll();
    pushToast({ title: `"${market.name}" 사용자 지정 마켓을 제거했어요.`, importance: "normal" });
  }

  async function handleUpdateMarketSettings(input: {
    official_market_enabled?: boolean;
    official_mirror_url?: string;
    official_recall_enabled?: boolean;
  }) {
    const disablingRecall =
      input.official_recall_enabled === false && marketSettings?.official_recall_enabled !== false;
    if (offlineDemo) {
      setMarketSettings((prev) => ({
        official_market_enabled: input.official_market_enabled ?? prev?.official_market_enabled ?? false,
        official_mirror_url: input.official_mirror_url ?? prev?.official_mirror_url,
        official_recall_enabled: input.official_recall_enabled ?? prev?.official_recall_enabled ?? true,
      }));
      pushToast({ title: "마켓 설정을 저장했어요.", importance: "normal" });
      return;
    }
    const next = await withReauthRetry(
      async (token) =>
        api.updateMarketSettings({
          ...input,
          reauth_token: token,
        }),
      {
        explicitReason: disablingRecall
          ? "공식 회수 목록 받기를 끄면 보안 회수 소식이 닿지 않아요. 계속하려면 본인 재확인이 필요해요."
          : undefined,
        boundKind: disablingRecall ? "recall_list_disable" : undefined,
      }
    );
    setMarketSettings(next);
    await refreshAll();
    pushToast({ title: "마켓 설정을 저장했어요.", importance: "normal" });
  }

  async function handleVerifyAudit(): Promise<AuditStatus> {
    if (offlineDemo) {
      const next: AuditStatus = {
        ...auditStatus,
        valid: true,
        last_verified_at: new Date().toISOString(),
      };
      setAuditStatus(next);
      pushToast({ title: `감사 해시 사슬 ${next.total_entries}건 무결성 검증을 통과했어요.`, importance: "normal" });
      return next;
    }
    return runWithErrorToast(async () => {
      const res = await api.verifyAuditChain();
      setAuditStatus(res);
      pushToast({
        title: res.valid ? "감사 해시 사슬 무결성 검증을 통과했어요." : "감사 해시 사슬 검증에서 이상이 발견됐어요!",
        importance: res.valid ? "normal" : "urgent",
      });
      return res;
    });
  }

  async function handleAddConnection(input: AddConnectionInput) {
    if (offlineDemo) {
      setConnections((prev) => [
        {
          id: `conn-${Date.now()}`,
          service_name: input.service_name,
          host: input.host,
          auth_method: input.auth_method ?? "api_key",
          scope: input.scope,
          selected_scopes: input.selected_scopes ?? ["read_only"],
          status: "connected",
          created_at: new Date().toISOString(),
        },
        ...prev,
      ]);
      pushToast({ title: `"${input.service_name}" 연결을 안전하게 저장했어요.`, importance: "normal" });
      return;
    }
    await withReauthRetry(
      async (token) => {
        await api.addConnection({
          service_name: input.service_name,
          host: input.host,
          auth_method: input.auth_method,
          scope: input.scope,
          selected_scopes: input.selected_scopes,
          secret_value: input.secret_value,
          test_url: input.test_url,
          preview_ack: input.preview_ack,
          reauth_token: token || "",
        });
      },
      {
        explicitReason: `외부 계정 "${input.service_name}" (${input.host})을 금고에 연결하려면 본인 재확인이 필요해요.`,
        boundKind: "connection_add",
        targetId: input.host,
      }
    );
    await refreshAll();
    pushToast({ title: `"${input.service_name}" 연결을 안전하게 저장했어요.`, importance: "normal" });
  }

  async function handleTestConnection(connectionId: string): Promise<ConnectionTestResult> {
    if (offlineDemo) {
      return { ok: true, status_code: 200, tls_verified: true, latency_ms: 38, connection_status: "connected" };
    }
    return runWithErrorToast(async () => {
      const res = await api.testConnection(connectionId);
      await refreshAll();
      return res;
    });
  }

  async function handleUpdateConnection(
    connectionId: string,
    input: { selected_scopes?: string[]; resume?: boolean; isWidening?: boolean }
  ): Promise<Connection | void> {
    if (offlineDemo) {
      setConnections((prev) =>
        prev.map((c) =>
          c.id === connectionId
            ? {
                ...c,
                selected_scopes: input.selected_scopes ?? c.selected_scopes,
                scope: input.selected_scopes ? input.selected_scopes.join(", ") : c.scope,
                status: input.resume ? "connected" : c.status,
              }
            : c
        )
      );
      pushToast({
        title: input.resume ? "외부 계정 연결을 다시 켰어요." : "외부 계정 허용 범위를 변경했어요.",
        importance: "normal",
      });
      return;
    }
    const boundKind = input.resume
      ? "connection_resume"
      : input.isWidening
        ? "connection_scope_expand"
        : undefined;
    const explicitReason = input.resume
      ? "일시 중지된 외부 계정 연결을 다시 켜려면 본인 재확인이 필요해요."
      : input.isWidening
        ? "외부 계정 연결의 허용 범위를 넓히려면 본인 재확인이 필요해요."
        : undefined;
    const updated = await withReauthRetry(
      async (token) =>
        api.updateConnection(connectionId, {
          selected_scopes: input.selected_scopes,
          resume: input.resume,
          reauth_token: token,
        }),
      { explicitReason, boundKind, targetId: connectionId }
    );
    await refreshAll();
    pushToast({
      title: input.resume ? "외부 계정 연결을 다시 켰어요." : "외부 계정 허용 범위를 변경했어요.",
      importance: "normal",
    });
    return updated;
  }

  async function handleDeleteConnection(
    connectionId: string,
    deleteMemories: boolean
  ): Promise<ConnectionDeleteResult | void> {
    if (offlineDemo) {
      setConnections((prev) => prev.filter((c) => c.id !== connectionId));
      pushToast({ title: "외부 계정 연결을 끊었어요.", importance: "normal" });
      return {
        deleted: true,
        deleted_docs: 0,
        deleted_memories: deleteMemories ? 1 : 0,
        retained_notice: "실행 기록과 보안 감사 로그는 보안 정책에 따라 보존돼요.",
        manual_revoke_notice: "외부 서비스 설정에서 발급한 API 키나 OAuth 앱 권한도 직접 폐기해 주세요.",
      };
    }
    return runWithErrorToast(async () => {
      const res = await api.deleteConnection(connectionId, deleteMemories);
      await refreshAll();
      pushToast({ title: "외부 계정 연결을 끊었어요.", importance: "normal" });
      return res;
    });
  }

  // ---- F-814 Model Provider Handlers ----
  async function handleCreateModelProvider(input: CreateModelProviderInput): Promise<ModelProvider> {
    if (offlineDemo) {
      const now = new Date().toISOString();
      const created: ModelProvider = {
        id: `mp-${Date.now()}`,
        scope: input.scope ?? "workspace",
        kind: input.kind ?? "llm",
        display_name: input.display_name || `${input.provider} (${input.default_model || "gpt-4o-mini"})`,
        provider: input.provider,
        default_model: input.default_model || "gpt-4o-mini",
        endpoint_url: input.endpoint_url,
        has_api_key: Boolean(input.api_key),
        zero_data_retention: input.zero_data_retention,
        no_training: input.no_training,
        retention_policy: input.retention_policy,
        region: input.region,
        evidence_url: input.evidence_url,
        allowed_max_grade: input.allowed_max_grade || "D-C3",
        confirmed_at: now,
        confirmed_by: user?.id || "demo-owner",
        is_default: input.is_default !== false,
        active: input.active !== false,
        created_at: now,
        updated_at: now,
      };
      setModelProviders((prev) => [created, ...prev.map((m) => (created.is_default ? { ...m, is_default: false } : m))]);
      pushToast({ title: `"${created.display_name}" 모델 제공자를 등록했어요.`, importance: "normal" });
      return created;
    }
    return runWithErrorToast(async () => {
      const created = await api.createModelProvider(input);
      await refreshAll();
      pushToast({
        title: created.active
          ? `"${created.display_name}" 모델 제공자를 등록하고 켰어요.`
          : `"${created.display_name}" 모델 제공자를 비활성 상태로 보관했어요.`,
        body: created.last_test_error || undefined,
        importance: "normal",
      });
      return created;
    });
  }

  async function handleTestModelProvider(
    providerId: string,
    activateOnSuccess = false
  ): Promise<ModelProviderTestResult> {
    if (offlineDemo) {
      return { ok: true, tls_verified: true, status_code: 200, latency_ms: 42 };
    }
    return runWithErrorToast(async () => {
      const res = await api.testModelProvider(providerId, activateOnSuccess);
      await refreshAll();
      pushToast({
        title: res.ok ? "모델 제공자 HTTPS 연결 시험을 통과했어요." : "모델 제공자 연결 시험에 실패했어요.",
        body: res.ok ? `TLS 검증 통과 · ${res.latency_ms}ms` : res.error_summary,
        importance: res.ok ? "normal" : "urgent",
      });
      return res;
    });
  }

  async function handleUpdateModelProvider(
    providerId: string,
    patch: Partial<CreateModelProviderInput> & { reconfirm_terms?: boolean }
  ): Promise<ModelProvider> {
    if (offlineDemo) {
      let updated: ModelProvider | undefined;
      setModelProviders((prev) =>
        prev.map((m) => {
          if (m.id === providerId) {
            updated = { ...m, ...patch, updated_at: new Date().toISOString() };
            return updated;
          }
          return patch.is_default ? { ...m, is_default: false } : m;
        })
      );
      pushToast({ title: "모델 제공자 설정을 바꿨어요.", importance: "normal" });
      return updated!;
    }
    return runWithErrorToast(async () => {
      const updated = await api.updateModelProvider(providerId, patch);
      await refreshAll();
      pushToast({ title: `"${updated.display_name}" 설정을 반영했어요.`, importance: "normal" });
      return updated;
    });
  }

  async function handleDeleteModelProvider(providerId: string) {
    if (offlineDemo) {
      setModelProviders((prev) => prev.filter((m) => m.id !== providerId));
      pushToast({ title: "모델 제공자와 시크릿 키를 삭제했어요.", importance: "normal" });
      return;
    }
    await runWithErrorToast(async () => {
      await api.deleteModelProvider(providerId);
      await refreshAll();
      pushToast({ title: "모델 제공자와 시크릿 키를 삭제했어요.", importance: "normal" });
    });
  }

  async function handleUploadKnowledge(
    input: UploadKnowledgeInput & { temporary?: boolean; conversation_id?: string }
  ) {
    if (offlineDemo) {
      const len = input.content?.length ?? input.content_base64?.length ?? 0;
      setKnowledge((prev) => [
        {
          id: `doc-${Date.now()}`,
          filename: input.filename,
          size_bytes: len,
          chunk_count: Math.max(1, Math.ceil(len / 400)),
          provenance: "external",
          agent_ids: input.agent_ids,
          temporary: input.temporary,
          content: input.content,
          created_at: new Date().toISOString(),
        },
        ...prev,
      ]);
      pushToast({ title: `"${input.filename}" 자료를 올렸어요 (출처: external).`, importance: "normal" });
      return;
    }
    await runWithErrorToast(async () => {
      await api.uploadKnowledge(input);
      await refreshAll();
      pushToast({ title: `"${input.filename}" 자료를 올렸어요.`, importance: "normal" });
    });
  }

  async function handleGetKnowledgeDoc(docId: string): Promise<KnowledgeDoc> {
    if (offlineDemo) {
      return (
        knowledge.find((d) => d.id === docId) ?? {
          id: docId,
          filename: "문서",
          created_at: new Date().toISOString(),
        }
      );
    }
    return api.getKnowledgeDoc(docId);
  }

  async function handleReplaceKnowledgeDoc(
    docId: string,
    req: { filename?: string; content?: string; content_base64?: string; confirm_dc3?: boolean }
  ): Promise<KnowledgeDoc | void> {
    if (offlineDemo) {
      let updated: KnowledgeDoc | undefined;
      setKnowledge((prev) =>
        prev.map((d) => {
          if (d.id !== docId) return d;
          updated = { ...d, filename: req.filename || d.filename, content: req.content ?? d.content, version: (d.version ?? 1) + 1 };
          return updated;
        })
      );
      return updated;
    }
    return runWithErrorToast(async () => {
      const res = await api.replaceKnowledgeDoc(docId, req);
      await refreshAll();
      return res;
    });
  }

  async function handleUpdateKnowledgeDoc(
    docId: string,
    req: { agent_ids?: string[]; status?: string }
  ): Promise<KnowledgeDoc | void> {
    if (offlineDemo) {
      let updated: KnowledgeDoc | undefined;
      setKnowledge((prev) =>
        prev.map((d) => {
          if (d.id !== docId) return d;
          updated = { ...d, ...req };
          return updated;
        })
      );
      return updated;
    }
    return runWithErrorToast(async () => {
      const res = await api.updateKnowledgeDoc(docId, req);
      await refreshAll();
      return res;
    });
  }

  async function handleDeleteKnowledge(docId: string, deleteDerived = true) {
    if (offlineDemo) {
      setKnowledge((prev) => prev.filter((d) => d.id !== docId));
      pushToast({ title: "자료와 색인을 즉시 완전히 삭제했어요.", importance: "normal" });
      return;
    }
    await runWithErrorToast(async () => {
      await api.deleteKnowledgeDoc(docId, deleteDerived);
      await refreshAll();
      pushToast({ title: "자료와 색인을 즉시 완전히 삭제했어요.", importance: "normal" });
    });
  }

  async function handlePromoteTempDoc(docId: string) {
    if (offlineDemo) {
      setKnowledge((prev) => prev.map((d) => (d.id === docId ? { ...d, temporary: false, expires_at: undefined } : d)));
      pushToast({ title: "임시 자료를 자료실에 영구 저장했어요.", importance: "normal" });
      return;
    }
    await runWithErrorToast(async () => {
      await api.promoteTempDoc(docId);
      await refreshAll();
      pushToast({ title: "임시 자료를 자료실에 영구 저장했어요.", importance: "normal" });
    });
  }

  async function handleReindexKnowledge() {
    if (offlineDemo) {
      pushToast({ title: "자료실 색인을 다시 만들었어요.", importance: "normal" });
      return;
    }
    await runWithErrorToast(async () => {
      await api.reindexKnowledge();
      await refreshAll();
      pushToast({ title: "자료실 색인을 다시 만들었어요.", importance: "normal" });
    });
  }

  async function handleAddMemory(req: {
    agent_id?: string;
    content: string;
    subject?: "self" | "third_party";
    subject_label?: string;
    usage?: string;
  }) {
    if (offlineDemo) {
      const ag = agents.find((a) => a.id === req.agent_id);
      setMemories((prev) => [
        {
          id: `mem-${Date.now()}`,
          agent_id: req.agent_id,
          agent_name: ag?.name,
          content: req.content,
          provenance: "owner",
          subject: req.subject ?? "self",
          subject_label: req.subject_label,
          created_at: new Date().toISOString(),
        },
        ...prev,
      ]);
      pushToast({ title: "새 기억을 저장했어요.", importance: "normal" });
      return;
    }
    await runWithErrorToast(async () => {
      await api.addMemory(req);
      await refreshAll();
      pushToast({ title: "새 기억을 저장했어요.", importance: "normal" });
    });
  }

  async function handleConfirmMemory(memoryId: string) {
    if (offlineDemo) {
      setMemories((prev) => prev.map((m) => (m.id === memoryId ? { ...m, provenance: "owner" } : m)));
      pushToast({ title: "내 기억(owner)으로 확인했어요.", importance: "normal" });
      return;
    }
    await runWithErrorToast(async () => {
      await api.confirmMemory(memoryId);
      await refreshAll();
      pushToast({ title: "내 기억(owner)으로 확인했어요.", importance: "normal" });
    });
  }

  async function handleExtendMemory(memoryId: string, pin = true) {
    if (offlineDemo) {
      setMemories((prev) => prev.map((m) => (m.id === memoryId ? { ...m, pinned: pin, expiring_soon: false } : m)));
      pushToast({ title: "기억 보존 기간을 연장했어요.", importance: "normal" });
      return;
    }
    await runWithErrorToast(async () => {
      await api.extendMemory(memoryId, pin);
      await refreshAll();
      pushToast({ title: "기억 보존 기간을 연장했어요.", importance: "normal" });
    });
  }

  async function handleHoldMemory(memoryId: string, hold: boolean) {
    if (offlineDemo) {
      setMemories((prev) => prev.map((m) => (m.id === memoryId ? { ...m, status: hold ? "held" : "active" } : m)));
      pushToast({ title: hold ? "기억을 보류했어요." : "기억을 다시 사용해요.", importance: "normal" });
      return;
    }
    await runWithErrorToast(async () => {
      await api.holdMemory(memoryId, hold);
      await refreshAll();
      pushToast({ title: hold ? "기억을 보류했어요." : "기억을 다시 사용해요.", importance: "normal" });
    });
  }

  async function handlePromoteMemoryToBrain(memoryId: string) {
    if (offlineDemo) {
      pushToast({ title: "선택한 기억을 에이전트 뇌 규칙으로 옮겼어요.", importance: "normal" });
      return;
    }
    await runWithErrorToast(async () => {
      await api.promoteMemoryToBrain(memoryId);
      await refreshAll();
      pushToast({ title: "선택한 기억을 에이전트 뇌 규칙으로 옮겼어요.", importance: "normal" });
    });
  }

  async function handleDeleteMemoriesBySubject(subjectLabel: string) {
    if (offlineDemo) {
      setMemories((prev) => prev.filter((m) => m.subject_label !== subjectLabel));
      pushToast({ title: `"${subjectLabel}"에 대한 기억을 모두 지웠어요.`, importance: "normal" });
      return;
    }
    await runWithErrorToast(async () => {
      await api.deleteMemoriesBySubject(subjectLabel);
      await refreshAll();
      pushToast({ title: `"${subjectLabel}"에 대한 기억을 모두 지웠어요.`, importance: "normal" });
    });
  }

  async function handleDeleteAgentMemories(agentId: string, confirmText: string) {
    if (offlineDemo) {
      setMemories((prev) => prev.filter((m) => m.agent_id !== agentId));
      pushToast({ title: "선택한 에이전트의 기억을 모두 지웠어요.", importance: "normal" });
      return;
    }
    await withReauthRetry(
      async (token) => {
        await api.deleteAgentMemories(agentId, confirmText, token || "");
      },
      {
        explicitReason: "에이전트의 기억을 모두 지우려면 본인 재확인이 필요해요.",
        boundKind: "memory_wipe",
        targetId: agentId,
      }
    );
    await refreshAll();
    pushToast({ title: "선택한 에이전트의 기억을 모두 지웠어요.", importance: "normal" });
  }

  async function handleRecheckSandbox(): Promise<SandboxStatus> {
    if (offlineDemo) {
      const next: SandboxStatus = { ...sandboxStatus, last_checked_at: new Date().toISOString() };
      setSandboxStatus(next);
      return next;
    }
    const next = await api.recheckSandbox();
    setSandboxStatus(next);
    return next;
  }

  async function handleLoadSandboxRecords(): Promise<SandboxRecord[]> {
    if (offlineDemo) return sandboxRecords;
    const list = await api.getSandboxRecords(50);
    setSandboxRecords(list);
    return list;
  }

  async function handleGetConnectionDisconnectPreview(connId: string): Promise<ConnectionDisconnectPreview> {
    if (offlineDemo) {
      return { connection_id: connId, doc_count: 0, memory_count: 0, affected_agents: [] };
    }
    return api.getConnectionDisconnectPreview(connId);
  }

  async function handleDeleteNotification(id: string) {
    const prevList = notifications;
    setNotifications((prev) => prev.filter((n) => n.id !== id));
    if (!offlineDemo) {
      try {
        await api.deleteNotification(id);
      } catch (err) {
        setNotifications(prevList);
        pushToast({
          title: "알림을 삭제하지 못했어요",
          body: err instanceof Error ? err.message : "잠시 후 다시 시도해 주세요.",
          importance: "normal",
        });
      }
    }
  }

  async function handleUpdateMemory(memoryId: string, content: string) {
    if (offlineDemo) {
      setMemories((prev) => prev.map((m) => (m.id === memoryId ? { ...m, content } : m)));
      pushToast({ title: "기억 내용을 수정했어요.", importance: "normal" });
      return;
    }
    await runWithErrorToast(async () => {
      await api.updateMemory(memoryId, content);
      await refreshAll();
      pushToast({ title: "기억 내용을 수정했어요.", importance: "normal" });
    });
  }

  async function handleDeleteMemory(memoryId: string) {
    if (offlineDemo) {
      setMemories((prev) => prev.filter((m) => m.id !== memoryId));
      pushToast({ title: "선택한 기억을 즉시 잊었어요.", importance: "normal" });
      return;
    }
    await runWithErrorToast(async () => {
      await api.deleteMemory(memoryId);
      await refreshAll();
      pushToast({ title: "선택한 기억을 즉시 잊었어요.", importance: "normal" });
    });
  }

  async function handleMarkAllRead() {
    const prevNotifications = notifications;
    setNotifications((prev) => prev.map((n) => ({ ...n, read: true })));
    if (!offlineDemo) {
      try {
        await api.markAllNotificationsRead();
      } catch (err) {
        setNotifications(prevNotifications);
        pushToast({
          title: "알림 읽음 처리를 완료하지 못했어요",
          body: err instanceof Error ? err.message : "잠시 후 다시 시도해 주세요.",
          importance: "normal",
        });
      }
    }
  }

  async function handleUpdateSettings(next: UserSettings) {
    const prevSettings = settings;
    setSettings(next);
    if (!offlineDemo) {
      try {
        await api.updateSettings({
          theme: next.theme,
          font_size_scale: next.font_size_scale ?? "normal",
          timezone: next.timezone ?? user?.timezone,
          sound_enabled: next.sound_enabled,
          quiet_hours_enabled: next.quiet_hours_enabled,
          quiet_start: next.quiet_start,
          quiet_end: next.quiet_end,
          allow_urgent_in_quiet_hours: Boolean(next.allow_urgent_in_quiet_hours),
          edge_glow_enabled: Boolean(next.edge_glow_enabled),
          reduced_motion: Boolean(next.reduced_motion),
        });
      } catch (err) {
        setSettings(prevSettings);
        pushToast({
          title: "설정을 저장하지 못했어요",
          body: err instanceof Error ? err.message : "잠시 후 다시 시도해 주세요.",
          importance: "normal",
        });
        throw err;
      }
    }
    pushToast({ title: "설정을 저장했어요.", importance: "low" });
  }

  function handleToggleThemeQuick() {
    const nextTheme = settings.theme === "dark" ? "light" : "dark";
    const next: UserSettings = { ...settings, theme: nextTheme };
    void handleUpdateSettings(next).catch(() => undefined);
  }

  function handleOpenInbox() {
    setRoute({ screen: "notifications" });
  }

  // ---- Render Gates ----
  if (loading) {
    return (
      <main className="dd-auth-shell">
        <div className="dd-card">DuckDuck 작업 공간을 불러오고 있어요...</div>
      </main>
    );
  }

  if (!initialized) {
    return (
      <SetupWizard
        sandboxStatus={sandboxStatus}
        setupCodeRequired={setupCodeRequired}
        onRecheckSandbox={handleSetupSandboxRecheck}
        onComplete={handleSetup}
      />
    );
  }

  if (!authenticated) {
    return (
      <LoginScreen
        onLogin={handleLogin}
        onValidateInvite={(token) => api.getInvite(token)}
        onInviteSignup={handleInviteSignup}
        onFinishInviteSignup={handleFinishInviteSignup}
      />
    );
  }

  const activeTopTab: TopTab =
    route.screen === "activity"
      ? "activity"
      : route.screen === "approvals"
        ? "approvals"
        : route.screen === "notifications"
          ? "notifications"
          : route.screen === "market"
            ? "market"
            : route.screen === "security"
              ? "security"
              : route.screen === "settings"
                ? "settings"
                : "home";

  const currentWsRole = (
    workspaces.find((w) => w.id === workspace?.id)?.role ??
    workspace?.role ??
    user?.role ??
    "owner"
  ).toLowerCase();
  const isViewerRole = currentWsRole === "viewer";

  const pendingApprovalCount = approvals.filter((a) => a.status === "pending").length;
  const unreadNotificationCount = notifications.filter((n) => !n.read).length;

  const activeAgent =
    route.screen === "agent"
      ? agents.find((a) => a.id === route.agentId) ?? agents[0]
      : undefined;

  return (
    <>
      <div className={`dd-edge-glow ${edgeGlowActive ? "is-active" : ""}`} aria-hidden="true" />

      <TopNav
        activeTab={activeTopTab}
        onNavigate={(tab) => setRoute({ screen: tab })}
        onOpenInbox={handleOpenInbox}
        pendingApprovalCount={pendingApprovalCount}
        unreadNotificationCount={unreadNotificationCount}
        theme={settings.theme}
        onToggleTheme={handleToggleThemeQuick}
        previewMode={previewMode}
        offlineDemo={offlineDemo}
        sandboxStatus={sandboxStatus}
        user={user}
        workspace={workspace}
        workspaces={workspaces}
        onSwitchWorkspace={handleSwitchWorkspace}
        onCreateWorkspace={handleCreateWorkspace}
      />

      <ToastBanner toasts={toasts} onDismiss={dismissToast} />

      <main className="dd-main">
        {route.screen === "home" && (
          <HomeScreen
            agents={agents}
            notifications={notifications}
            pendingApprovals={approvals}
            onCreateNew={() => setRoute({ screen: "create" })}
            onOpenAgent={(agentId, subTab) =>
              subTab === "activity"
                ? setRoute({ screen: "activity", agentFilter: agentId })
                : setRoute({ screen: "agent", agentId, subTab })
            }
            onToggleAgentState={handleToggleAgentState}
            onUnpauseAgent={handleUnpauseAgent}
            onEmergencyStop={handleEmergencyStop}
            onGetAgentDeleteImpact={handleGetAgentDeleteImpact}
            onDeleteAgent={handleDeleteAgent}
            onRestoreAgent={handleRestoreAgent}
            onGoApprovals={() => setRoute({ screen: "approvals" })}
            onGoNotifications={() => setRoute({ screen: "notifications" })}
            onMarkAllRead={handleMarkAllRead}
          />
        )}

        {route.screen === "create" && (
          <CreateAgentWizard
            templates={templates}
            onCancel={() => setRoute({ screen: "home" })}
            onCreate={handleCreateAgent}
            onActivateAgent={handleActivateNewAgent}
            onPreviewRun={handlePreviewRun}
            onTestSavedAgent={handleTestSavedAgent}
          />
        )}

        {route.screen === "agent" && activeAgent && route.subTab === "assembly" && (
          <AssemblyScreen
            agent={activeAgent}
            marketplace={marketplace}
            connections={connections}
            modelProviders={modelProviders}
            triggers={triggersByAgent[activeAgent.id] ?? []}
            slotTable={slotTable}
            guardBlocksEnabled={guardBlocksEnabled}
            workingCopy={workingCopyByAgent[activeAgent.id] ?? null}
            labelMoves={labelMovesByAgent[activeAgent.id] ?? []}
            onSwitchSubTab={(subTab) =>
              subTab === "activity"
                ? setRoute({ screen: "activity", agentFilter: activeAgent.id })
                : setRoute({ screen: "agent", agentId: activeAgent.id, subTab })
            }
            onGoMarket={(slot) => setRoute({ screen: "market", slotFilter: slot })}
            onGoSettings={() => setRoute({ screen: "settings" })}
            onSaveAssembly={(blocks, saveAsCandidate, reason) =>
              handleSaveAssembly(activeAgent.id, blocks, saveAsCandidate, reason)
            }
            onSaveWorkingCopy={(blocks, baseRevId) =>
              handleSaveWorkingCopy(activeAgent.id, blocks, baseRevId)
            }
            onDiscardWorkingCopy={() => handleDiscardWorkingCopy(activeAgent.id)}
            onValidateAssembly={(blocks) => handleValidateAssembly(activeAgent.id, blocks)}
            onDiffRevisions={(fromId, toId) => handleDiffRevisions(activeAgent.id, fromId, toId)}
            onDiscardCandidateRevision={() => handleDiscardCandidateRevision(activeAgent.id)}
            onPromoteRevision={(revId) => handlePromoteRevision(activeAgent.id, revId)}
            onRollbackRevision={(revId, assemblyOnly) =>
              handleRollbackRevision(activeAgent.id, revId, assemblyOnly)
            }
            onTestRun={(msg, target) => handleTestRunFromAssembly(activeAgent.id, msg, target)}
            onCompare={(inputText, revA, revB, inputs) =>
              handleCompare(activeAgent.id, inputText, revA, revB, inputs)
            }
            onPickCompareWinner={(batchId, winner, choices) =>
              handlePickCompareWinner(activeAgent.id, batchId, winner, choices)
            }
            onCreateTrigger={(input) => handleCreateTrigger(activeAgent.id, input)}
            onDeleteTrigger={(triggerId) => handleDeleteTrigger(activeAgent.id, triggerId)}
            onPinTrigger={(triggerId, revisionId) =>
              handlePinTrigger(activeAgent.id, triggerId, revisionId)
            }
            onUnpinTrigger={(triggerId) => handleUnpinTrigger(activeAgent.id, triggerId)}
            onUpdateAgentMemorySettings={(patch) =>
              handleUpdateAgentMemorySettings(activeAgent.id, patch)
            }
          />
        )}

        {route.screen === "agent" && activeAgent && route.subTab === "brain" && (
          <BrainEditorScreen
            agent={activeAgent}
            currentBrain={
              brainCache[activeAgent.id]?.current ??
              (activeAgent.brain
                ? normalizeBrainVersion(activeAgent.brain as unknown as Record<string, unknown>)
                : undefined)
            }
            versions={
              brainCache[activeAgent.id]?.versions ??
              activeAgent.brain_versions ??
              (activeAgent.brain ? [activeAgent.brain] : [])
            }
            serverDraft={brainDraftByAgent[activeAgent.id] ?? null}
            labelMoves={brainCache[activeAgent.id]?.labelMoves ?? []}
            lockedAlwaysApprove={brainCache[activeAgent.id]?.lockedAlwaysApprove}
            workspaceAutonomyCap={activeAgent.workspace_autonomy_cap}
            isViewer={isViewerRole}
            onSwitchSubTab={(subTab) =>
              subTab === "activity"
                ? setRoute({ screen: "activity", agentFilter: activeAgent.id })
                : setRoute({ screen: "agent", agentId: activeAgent.id, subTab })
            }
            onSaveBrain={(input) => handleSaveBrain(activeAgent.id, input)}
            onSaveBrainDraft={(input) => handleSaveBrainDraft(activeAgent.id, input)}
            onDiscardBrainDraft={() => handleDiscardBrainDraft(activeAgent.id)}
            onTestBrain={(inputText, draft) => handleTestBrain(activeAgent.id, inputText, draft)}
            onSetBrainVersionHidden={(verNum, hidden) =>
              handleSetBrainVersionHidden(activeAgent.id, verNum, hidden)
            }
            onRollbackBrain={(verNum) => handleRollbackBrain(activeAgent.id, verNum)}
            onDiffBrain={(fromV, toV, mode) => handleDiffBrain(activeAgent.id, fromV, toV, mode)}
          />
        )}

        {route.screen === "agent" && activeAgent && route.subTab === "chat" && (
          <ChatScreen
            agent={activeAgent}
            messages={chatByAgent[activeAgent.id] ?? []}
            pendingApprovals={approvals}
            modelProviders={modelProviders}
            onSwitchSubTab={(subTab) =>
              subTab === "activity"
                ? setRoute({ screen: "activity", agentFilter: activeAgent.id })
                : setRoute({ screen: "agent", agentId: activeAgent.id, subTab })
            }
            onOpenRunTimeline={(runId) =>
              setRoute({ screen: "activity", agentFilter: activeAgent.id, runId })
            }
            onGoSettings={() => setRoute({ screen: "settings" })}
            onSendMessage={(msg, isTest) => handleSendChat(activeAgent.id, msg, isTest)}
            onDeleteMessage={(msgId) => handleDeleteChatMessage(activeAgent.id, msgId)}
            onUploadAttachment={(filename, content, opts) =>
              handleUploadKnowledge({
                filename,
                content: opts?.content_base64 ? undefined : content,
                content_base64: opts?.content_base64,
                temporary: opts?.temporary ?? true,
                agent_ids: opts?.agent_ids ?? [activeAgent.id],
                conversation_id: opts?.conversation_id,
              })
            }
            onPromoteTempDoc={handlePromoteTempDoc}
            onConfirmForgetCard={(cardId, selectedIds, cancel) =>
              handleConfirmForgetCard(activeAgent.id, cardId, selectedIds, cancel)
            }
            onDecideApproval={handleDecideApproval}
            onResumeAgent={handleResumeAgent}
            onUnpauseAgent={handleUnpauseAgent}
          />
        )}

        {route.screen === "activity" && (
          <ActivityScreen
            agents={agents}
            runs={runs}
            pendingApprovals={approvals}
            triggers={allTriggers}
            triggersError={triggersLoadError}
            connections={connections}
            initialAgentFilter={route.agentFilter}
            initialRunId={route.runId}
            onEmergencyStop={handleEmergencyStop}
            onPauseTrigger={handlePauseTrigger}
            onResumeTrigger={handleResumeTrigger}
            onGoApprovals={() => setRoute({ screen: "approvals" })}
            onGoSecurity={() => setRoute({ screen: "security" })}
            onRefreshRuns={refreshAll}
          />
        )}

        {route.screen === "approvals" && (
          <ApprovalsScreen approvals={approvals} onDecide={handleDecideApproval} />
        )}

        {route.screen === "notifications" && (
          <NotificationsScreen
            notifications={notifications}
            agents={agents}
            approvals={approvals}
            onMarkAllRead={handleMarkAllRead}
            onDeleteNotification={handleDeleteNotification}
            onEmergencyStop={handleEmergencyStop}
            onGoApprovals={() => setRoute({ screen: "approvals" })}
            onGoSecurity={() => setRoute({ screen: "security" })}
            onOpenRunTimeline={(agentId, runId) =>
              setRoute({ screen: "activity", agentFilter: agentId, runId })
            }
            onOpenAgentChat={(agentId) => setRoute({ screen: "agent", agentId, subTab: "chat" })}
          />
        )}

        {route.screen === "market" && (
          <MarketScreen
            plugins={marketplace}
            installedPlugins={installedMarketplace}
            customMarkets={customMarkets}
            agents={agents}
            user={user}
            sandboxStatus={sandboxStatus}
            marketSettings={marketSettings}
            initialSlotFilter={route.slotFilter}
            onClearSlotFilter={() => setRoute({ screen: "market" })}
            onGoAssembly={(agentId) => {
              const targetId = agentId || agents[0]?.id;
              if (targetId) {
                setRoute({ screen: "agent", agentId: targetId, subTab: "assembly" });
              } else {
                setRoute({ screen: "home" });
              }
            }}
            onQueryMarketplace={handleQueryMarketplace}
            onInstallPlugin={handleInstallPlugin}
            onGetUninstallImpact={handleGetUninstallImpact}
            onUninstallPlugin={handleUninstallPlugin}
            onSavePluginConsent={handleSavePluginConsent}
            onRevokePluginConsent={handleRevokePluginConsent}
            onUpdatePlugin={handleUpdatePlugin}
            onGetRatingEligibility={handleGetRatingEligibility}
            onRatePlugin={handleRatePlugin}
            onDeleteRating={handleDeleteRating}
            onAddCustomMarket={handleAddCustomMarket}
            onSyncCustomMarket={handleSyncCustomMarket}
            onRemoveCustomMarket={handleDeleteCustomMarket}
            onUpdateMarketSettings={handleUpdateMarketSettings}
          />
        )}

        {route.screen === "security" && (
          <SecurityCenterScreen
            user={user}
            agents={agents}
            pendingApprovals={approvals}
            installedPlugins={installedMarketplace.length > 0 ? installedMarketplace : marketplace.filter((p) => p.installed)}
            sandboxStatus={sandboxStatus}
            sandboxRecords={sandboxRecords}
            auditStatus={auditStatus}
            guardEvents={guardEvents}
            connections={connections}
            knowledge={knowledge}
            memories={memories}
            onGoSettings={() => setRoute({ screen: "settings" })}
            onGoApprovals={() => setRoute({ screen: "approvals" })}
            onOpenRunTimeline={(agentId, runId) =>
              setRoute({ screen: "activity", agentFilter: agentId, runId })
            }
            onVerifyAudit={handleVerifyAudit}
            onRecheckSandbox={handleRecheckSandbox}
            onLoadSandboxRecords={handleLoadSandboxRecords}
            onRevokePluginConsent={handleRevokePluginConsent}
            onAddConnection={handleAddConnection}
            onTestConnection={handleTestConnection}
            onUpdateConnection={handleUpdateConnection}
            onGetConnectionDisconnectPreview={handleGetConnectionDisconnectPreview}
            onDeleteConnection={handleDeleteConnection}
            onUploadKnowledge={handleUploadKnowledge}
            onGetKnowledgeDoc={handleGetKnowledgeDoc}
            onReplaceKnowledgeDoc={handleReplaceKnowledgeDoc}
            onUpdateKnowledgeDoc={handleUpdateKnowledgeDoc}
            onDeleteKnowledge={handleDeleteKnowledge}
            onReindexKnowledge={handleReindexKnowledge}
            onAddMemory={handleAddMemory}
            onUpdateMemory={handleUpdateMemory}
            onConfirmMemory={handleConfirmMemory}
            onExtendMemory={handleExtendMemory}
            onHoldMemory={handleHoldMemory}
            onPromoteMemoryToBrain={handlePromoteMemoryToBrain}
            onDeleteMemory={handleDeleteMemory}
            onDeleteMemoriesBySubject={handleDeleteMemoriesBySubject}
            onDeleteAgentMemories={handleDeleteAgentMemories}
          />
        )}

        {route.screen === "settings" && (
          <SettingsScreen
            settings={settings}
            user={user}
            workspace={workspace}
            workspaces={workspaces}
            workspaceMembers={workspaceMembers}
            sessions={sessions}
            invites={invites}
            usage={usage}
            previewMode={previewMode}
            modelProviders={modelProviders}
            onCreateModelProvider={handleCreateModelProvider}
            onTestModelProvider={handleTestModelProvider}
            onUpdateModelProvider={handleUpdateModelProvider}
            onDeleteModelProvider={handleDeleteModelProvider}
            onUpdateSettings={handleUpdateSettings}
            onPreviewSound={() => duckSound.previewDuckDuck()}
            onLogout={handleLogout}
            onUpdateProfile={handleUpdateProfile}
            onChangeEmail={handleChangeEmail}
            onChangePassword={handleChangePassword}
            onCreateInvite={handleCreateInvite}
            onRevokeInvite={handleRevokeInvite}
            onEnrollMfa={handleEnrollMfa}
            onVerifyMfa={handleVerifyMfa}
            onDisableMfa={handleDisableMfa}
            onRegenerateRecoveryCodes={handleRegenerateRecoveryCodes}
            onRefreshSessions={loadSettingsAuxData}
            onRevokeSession={handleRevokeSession}
            onRevokeAllSessions={handleRevokeAllSessions}
            onCreateWorkspace={handleCreateWorkspace}
            onUpsertWorkspaceMember={handleUpsertWorkspaceMember}
            onRemoveWorkspaceMember={handleRemoveWorkspaceMember}
            onTransferOwnership={handleTransferOwnership}
            onUpdateUsageLimits={handleUpdateUsageLimits}
          />
        )}
      </main>

      {/* First-Login Preview Ack Modal Gate (F-801 / OD-121 / OD-162) */}
      {authenticated && user?.preview_ack_required && (
        <div className="dd-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="preview-ack-gate-title">
          <div className="dd-modal dd-stack" data-testid="preview-ack-gate-modal">
            <h2 id="preview-ack-gate-title" style={{ margin: 0, fontSize: 21 }}>
              개발자 미리보기 확인이 필요해요
            </h2>
            <p className="dd-help" style={{ margin: 0 }}>
              시작하기 전에 아래 개발자 미리보기 안내를 확인해 주세요.
            </p>
            <label style={{ display: "flex", alignItems: "flex-start", gap: 10, fontSize: 14, cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={previewAckChecked}
                onChange={(e) => setPreviewAckChecked(e.target.checked)}
                style={{ width: 20, height: 20, marginTop: 2, accentColor: "var(--color-primary-600)" }}
              />
              <span>{OD121_PREVIEW_ACK_COPY}</span>
            </label>
            <div className="dd-row" style={{ justifyContent: "flex-end" }}>
              <button
                type="button"
                className="dd-btn dd-btn--primary"
                disabled={!previewAckChecked || previewAckSubmitting}
                onClick={() => void handleAckPreviewGate()}
              >
                {previewAckSubmitting ? "확인 중..." : "확인하고 계속하기"}
              </button>
            </div>
          </div>
        </div>
      )}

      <RecoveryCodesModal
        open={Boolean(recoveryCodesModal && recoveryCodesModal.length > 0)}
        codes={recoveryCodesModal ?? []}
        onClose={() => setRecoveryCodesModal(null)}
      />

      <ReauthModal
        open={Boolean(reauthPrompt)}
        reason={reauthPrompt?.reason ?? ""}
        mfaEnabled={Boolean(user?.mfa_enabled)}
        onCancel={() => reauthPrompt?.onCancel()}
        onVerifyPassword={async (password, totpCode) => {
          if (!reauthPrompt) return;
          await reauthPrompt.onVerifyPassword(password, totpCode);
        }}
      />
    </>
  );
}
export default App;
