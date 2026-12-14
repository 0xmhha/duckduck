// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useEffect, useRef, useState } from "react";
import { LoginScreen } from "./components/LoginScreen";
import { ReauthModal } from "./components/ReauthModal";
import { SetupWizard } from "./components/SetupWizard";
import { ToastBanner, type ToastItem } from "./components/ToastBanner";
import { TopNav, type TopTab } from "./components/TopNav";
import {
  api,
  BackendUnreachableError,
  normalizeBrainVersion,
  ReauthRequiredError,
} from "./lib/api";
import { AGENT_TEMPLATES, createOfflineDemoBootstrap } from "./lib/demoData";
import { duckSound } from "./lib/duckSound";
import type {
  Agent,
  Approval,
  ApprovalDecision,
  ApprovalScope,
  AuditStatus,
  AutonomyLevel,
  BootstrapResponse,
  BrainData,
  BrainDiffLine,
  BrainVersion,
  ChatMessage,
  CompareBatch,
  Connection,
  CustomMarket,
  GuardEvent,
  KnowledgeDoc,
  MarketPlugin,
  MemoryItem,
  Notification,
  NotifyImportance,
  Run,
  RuntimeBlock,
  SandboxStatus,
  User,
  UserSettings,
  Workspace,
} from "./lib/types";
import { ActivityScreen } from "./screens/ActivityScreen";
import { ApprovalsScreen } from "./screens/ApprovalsScreen";
import { AssemblyScreen } from "./screens/AssemblyScreen";
import { BrainEditorScreen } from "./screens/BrainEditorScreen";
import { ChatScreen } from "./screens/ChatScreen";
import { CreateAgentWizard } from "./screens/CreateAgentWizard";
import { HomeScreen } from "./screens/HomeScreen";
import { MarketScreen } from "./screens/MarketScreen";
import { SecurityCenterScreen } from "./screens/SecurityCenterScreen";
import { SettingsScreen } from "./screens/SettingsScreen";

type RouteView =
  | { screen: "home" }
  | { screen: "create" }
  | { screen: "agent"; agentId: string; subTab: "chat" | "assembly" | "brain" | "activity" }
  | { screen: "activity"; agentFilter?: string }
  | { screen: "approvals" }
  | { screen: "market" }
  | { screen: "security" }
  | { screen: "settings" };

const DEFAULT_SETTINGS: UserSettings = {
  theme: "light",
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
  const [offlineDemo, setOfflineDemo] = useState(false);

  const [user, setUser] = useState<User | undefined>(undefined);
  const [workspace, setWorkspace] = useState<Workspace | undefined>(undefined);
  const [sandboxStatus, setSandboxStatus] = useState<SandboxStatus>({ mode: "container_runc_dev" });
  const [agents, setAgents] = useState<Agent[]>([]);
  const [notifications, setNotifications] = useState<Notification[]>([]);
  const [approvals, setApprovals] = useState<Approval[]>([]);
  const [marketplace, setMarketplace] = useState<MarketPlugin[]>([]);
  const [customMarkets, setCustomMarkets] = useState<CustomMarket[]>([]);
  const [guardEvents, setGuardEvents] = useState<GuardEvent[]>([]);
  const [connections, setConnections] = useState<Connection[]>([]);
  const [knowledge, setKnowledge] = useState<KnowledgeDoc[]>([]);
  const [memories, setMemories] = useState<MemoryItem[]>([]);
  const [runs, setRuns] = useState<Run[]>([]);
  const [auditStatus, setAuditStatus] = useState<AuditStatus>({ valid: true, total_entries: 0 });
  const [settings, setSettings] = useState<UserSettings>(DEFAULT_SETTINGS);

  // Per-agent brain cache & chat history
  const [brainCache, setBrainCache] = useState<Record<string, { current?: BrainVersion; versions: BrainVersion[] }>>({});
  const [chatByAgent, setChatByAgent] = useState<Record<string, ChatMessage[]>>({});

  // Navigation, Toasts, Edge Glow & Step-up Re-auth Modal
  const [route, setRoute] = useState<RouteView>({ screen: "home" });
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const [edgeGlowActive, setEdgeGlowActive] = useState(false);
  const [reauthPrompt, setReauthPrompt] = useState<{
    reason: string;
    onToken: (token: string) => Promise<void>;
  } | null>(null);

  const settingsRef = useRef(settings);
  settingsRef.current = settings;
  const routeRef = useRef(route);
  routeRef.current = route;

  // Apply theme & reduced motion to document root
  useEffect(() => {
    document.documentElement.setAttribute("data-theme", settings.theme);
    document.documentElement.setAttribute("data-reduced-motion", settings.reduced_motion ? "true" : "false");
  }, [settings.theme, settings.reduced_motion]);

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

  const hydrateFromBootstrap = useCallback((data: BootstrapResponse) => {
    setInitialized(Boolean(data.initialized));
    const hasAuth = data.authenticated !== undefined ? data.authenticated : Boolean(data.user);
    setAuthenticated(data.initialized ? hasAuth : false);
    setPreviewMode(data.preview_mode !== false);
    setUser(data.user);
    setWorkspace(data.workspace);
    setSandboxStatus(data.sandbox_status ?? { mode: "container_runc_dev" });
    setAgents(data.agents ?? []);
    setNotifications(data.notifications ?? []);
    setApprovals(data.pending_approvals ?? []);
    setMarketplace(data.marketplace ?? []);
    setCustomMarkets(data.custom_markets ?? []);
    setGuardEvents(data.guard_events ?? []);
    setConnections(data.connections ?? []);
    setKnowledge(data.knowledge ?? []);
    setMemories(data.memories ?? []);
    setAuditStatus(data.audit_status ?? { valid: true, total_entries: 0 });
    if (data.settings) {
      setSettings((prev) => ({ ...prev, ...data.settings }));
    }
    if (data.runs) {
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
      if (data.initialized && data.user) {
        const [runsRes, approvalsRes] = await Promise.allSettled([api.listRuns(), api.listApprovals()]);
        if (runsRes.status === "fulfilled") setRuns(runsRes.value);
        if (approvalsRes.status === "fulfilled" && approvalsRes.value.length >= (data.pending_approvals?.length ?? 0)) {
          setApprovals(approvalsRes.value);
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

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  // Load latest Brain versions when navigating to Brain Studio
  useEffect(() => {
    if (route.screen !== "agent" || route.subTab !== "brain" || offlineDemo) return;
    const aid = route.agentId;
    api
      .getBrain(aid)
      .then((res) => {
        setBrainCache((prev) => ({ ...prev, [aid]: res }));
      })
      .catch(() => undefined);
  }, [route, offlineDemo]);

  // Real-time SSE subscription (GET /api/v1/events/stream)
  useEffect(() => {
    if (!initialized || !authenticated || offlineDemo) return;
    return api.subscribeEvents((eventType, data) => {
      const importance = ((data.importance as NotifyImportance) ??
        (eventType === "guard_event" ? "urgent" : "normal")) as NotifyImportance;
      const title = String(data.title ?? data.summary ?? "새 알림이 도착했어요");
      const body = data.body ? String(data.body) : undefined;
      const currentSettings = settingsRef.current;
      const currentRoute = routeRef.current;

      const viewingSame =
        (eventType === "approval_created" && currentRoute.screen === "approvals") ||
        (currentRoute.screen === "agent" && currentRoute.agentId === String(data.agent_id ?? ""));

      if (eventType === "notification" || eventType === "approval_created" || eventType === "guard_event") {
        const res = duckSound.notify({
          importance,
          soundEnabled: currentSettings.sound_enabled,
          quietHoursEnabled: currentSettings.quiet_hours_enabled,
          quietStart: currentSettings.quiet_start,
          quietEnd: currentSettings.quiet_end,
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

      void refreshAll();
    });
  }, [initialized, authenticated, offlineDemo, pushToast, refreshAll]);

  // Helper: execute protected action with automatic ReauthModal retry on 403 reauth_required
  async function withReauthRetry<T>(
    action: (reauthToken?: string) => Promise<T>,
    explicitReason?: string
  ): Promise<T | undefined> {
    if (explicitReason) {
      return new Promise<T | undefined>((resolve) => {
        setReauthPrompt({
          reason: explicitReason,
          onToken: async (token) => {
            const result = await action(token);
            setReauthPrompt(null);
            resolve(result);
          },
        });
      });
    }

    try {
      return await action();
    } catch (err) {
      if (err instanceof ReauthRequiredError) {
        return new Promise<T | undefined>((resolve) => {
          setReauthPrompt({
            reason: err.reason || err.message,
            onToken: async (token) => {
              const result = await action(token);
              setReauthPrompt(null);
              resolve(result);
            },
          });
        });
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
  async function handleSetup(input: {
    email: string;
    password: string;
    display_name: string;
    workspace_name: string;
    preview_ack: true;
  }) {
    const res = await api.setup(input);
    hydrateFromBootstrap({ ...res, initialized: true, authenticated: true });
    await refreshAll();
    pushToast({
      title: "DuckDuck 작업 공간이 준비됐어요!",
      body: "기본 가드가 켜진 상태로 안전하게 시작해요.",
      importance: "normal",
    });
  }

  async function handleLogin(input: { email: string; password: string }) {
    await api.login(input);
    await refreshAll();
  }

  async function handleLogout() {
    if (!offlineDemo) {
      await api.logout().catch(() => undefined);
    }
    setAuthenticated(false);
    setUser(undefined);
  }

  async function handleCreateAgent(input: {
    name: string;
    description: string;
    template_id: string;
    autonomy_level: AutonomyLevel;
  }) {
    if (offlineDemo) {
      const tpl = AGENT_TEMPLATES.find((t) => t.id === input.template_id) ?? AGENT_TEMPLATES[0];
      const newId = `agent-${Date.now()}`;
      const now = new Date().toISOString();
      const newAgent: Agent = {
        id: newId,
        name: input.name,
        description: input.description,
        state: "active",
        autonomy_level: input.autonomy_level,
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
      setBrainCache((prev) => ({ ...prev, [newId]: { current: newAgent.brain, versions: newAgent.brain ? [newAgent.brain] : [] } }));
      setRoute(
        input.template_id === "blank"
          ? { screen: "agent", agentId: newId, subTab: "assembly" }
          : { screen: "home" }
      );
      pushToast({ title: `"${input.name}" 에이전트를 만들고 켰어요.`, importance: "normal" });
      return;
    }

    const created = await api.createAgent(input);
    await refreshAll();
    const targetId = created?.id;
    if (input.template_id === "blank" && targetId) {
      setRoute({ screen: "agent", agentId: targetId, subTab: "assembly" });
    } else {
      setRoute({ screen: "home" });
    }
    pushToast({ title: `"${input.name}" 에이전트를 만들고 켰어요.`, importance: "normal" });
  }

  async function handleToggleAgentState(agent: Agent) {
    const nextState = agent.state === "active" ? "paused" : "active";
    if (offlineDemo) {
      setAgents((prev) => prev.map((a) => (a.id === agent.id ? { ...a, state: nextState } : a)));
      return;
    }
    await api.updateAgent(agent.id, { state: nextState });
    await refreshAll();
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
    await api.emergencyStop(agent.id);
    await refreshAll();
    pushToast({
      title: `"${agent.name}" 실행을 즉시 멈췄어요.`,
      body: "진행 중인 작업이 안전하게 중단되었어요.",
      importance: "urgent",
    });
  }

  async function handleDeleteAgent(agentId: string) {
    if (offlineDemo) {
      setAgents((prev) => prev.filter((a) => a.id !== agentId));
      pushToast({ title: "에이전트를 삭제했어요.", importance: "normal" });
      return;
    }
    await api.deleteAgent(agentId);
    await refreshAll();
    pushToast({ title: "에이전트를 삭제했어요.", importance: "normal" });
  }

  async function handleSaveAssembly(agentId: string, blocks: RuntimeBlock[], saveAsCandidate: boolean) {
    if (offlineDemo) {
      setAgents((prev) =>
        prev.map((a) => {
          if (a.id !== agentId) return a;
          const nextRevNum = (a.live_revision_number ?? 1) + 1;
          const nextRevId = `rev-${agentId}-${nextRevNum}`;
          const newRev = {
            id: nextRevId,
            revision_number: nextRevNum,
            label: saveAsCandidate ? "candidate" : "live",
            brain_version: a.live_brain_version ?? 1,
            blocks,
            created_at: new Date().toISOString(),
            summary: saveAsCandidate ? "후보 조립 저장" : "조립 변경 적용",
          };
          return {
            ...a,
            blocks: saveAsCandidate ? a.blocks : blocks,
            live_revision_id: saveAsCandidate ? a.live_revision_id : nextRevId,
            live_revision_number: saveAsCandidate ? a.live_revision_number : nextRevNum,
            candidate_revision_id: saveAsCandidate ? nextRevId : a.candidate_revision_id,
            revisions: [newRev, ...(a.revisions ?? [])],
          };
        })
      );
      pushToast({
        title: saveAsCandidate ? "후보 조립 버전을 저장했어요." : "새 조립 버전을 바로 적용했어요.",
        importance: "normal",
      });
      return;
    }

    await withReauthRetry(async (reauthToken) => {
      await api.updateAssembly(agentId, { blocks, save_as_candidate: saveAsCandidate, reauth_token: reauthToken });
    });
    await refreshAll();
    pushToast({
      title: saveAsCandidate ? "후보 조립 버전을 저장했어요." : "새 조립 버전을 생성하고 적용했어요.",
      importance: "normal",
    });
  }

  async function handlePromoteRevision(agentId: string, targetRevisionId?: string) {
    if (!offlineDemo) {
      await api.promoteRevision(agentId, targetRevisionId);
      await refreshAll();
    }
    pushToast({ title: "후보 조립을 적용 중으로 승격했어요.", importance: "normal" });
  }

  async function handleRollbackRevision(agentId: string, targetRevisionId: string) {
    if (!offlineDemo) {
      await api.rollbackRevision(agentId, targetRevisionId);
      await refreshAll();
    }
    pushToast({ title: "선택한 조립 버전으로 새 버전을 만들어 되돌렸어요.", importance: "normal" });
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

    await withReauthRetry(async (reauthToken) => {
      await api.saveBrain(agentId, { ...input, reauth_token: reauthToken });
    });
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

    await withReauthRetry(async (reauthToken) => {
      await api.rollbackBrain(agentId, { version_number: versionNumber, reauth_token: reauthToken });
    });
    const refreshedBrain = await api.getBrain(agentId).catch(() => null);
    if (refreshedBrain) {
      setBrainCache((prev) => ({ ...prev, [agentId]: refreshedBrain }));
    }
    await refreshAll();
    pushToast({ title: `v${versionNumber} 내용으로 새 뇌 버전을 만들어 적용했어요.`, importance: "normal" });
  }

  async function handleDiffBrain(agentId: string, fromVer: string, toVer: string): Promise<BrainDiffLine[]> {
    const versions = brainCache[agentId]?.versions ?? [];
    const fromNum = Number(fromVer.replace(/^v/i, ""));
    const toNum = Number(toVer.replace(/^v/i, ""));

    if (!offlineDemo) {
      try {
        const res = await api.diffBrain(agentId, fromVer, toVer);
        if (res.lines.length > 0) return res.lines;
      } catch {
        // fall through to local diff
      }
    }
    const vFrom = versions.find((v) => v.version_number === fromNum);
    const vTo = versions.find((v) => v.version_number === toNum);
    return computeLocalBrainDiff(vFrom, vTo);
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
          { stage: "respond", title: "답하기", status: "completed", guard_verdict: "allow", summary: "답변 안전 검사 통과", duration_ms: 175 },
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

    const res = await api.chat(agentId, { message, is_test_run: isTestRun });
    const runObj = (res.run ?? res) as unknown as Run;
    const replyText = String(
      res.reply ?? res.response ?? res.output_text ?? runObj.output_text ?? "실행을 마쳤어요."
    );
    const replyMsg: ChatMessage = {
      id: `m-a-${Date.now()}`,
      role: "assistant",
      content: replyText,
      provenance: "model",
      timestamp: new Date().toISOString(),
      run: runObj && Array.isArray(runObj.steps) ? runObj : undefined,
      is_test_run: isTestRun,
    };
    setChatByAgent((prev) => ({ ...prev, [agentId]: [...(prev[agentId] ?? []), replyMsg] }));
    await refreshAll();
  }

  async function handleTestRunFromAssembly(agentId: string, message: string): Promise<{ output: string }> {
    if (offlineDemo) {
      return {
        output: `**[시험 실행 결과]** "${message}" 요청에 대해 9단계 파이프라인을 바깥 영향 없이 점검했어요. 기본 가드 3종 모두 통과했어요.`,
      };
    }
    const res = await api.chat(agentId, { message, is_test_run: true });
    return {
      output: String(res.reply ?? res.response ?? res.output_text ?? "시험 실행을 마쳤어요."),
    };
  }

  async function handleCompare(
    agentId: string,
    inputText: string,
    revA: string,
    revB: string
  ): Promise<CompareBatch> {
    if (offlineDemo) {
      return {
        batch_id: `cmp-${Date.now()}`,
        input_text: inputText,
        output_a: `핵심만 짧게 정리했어요:\n1. 계약서 확인 요청 (오후 6시 마감)\n2. 주간 회의 3시로 변경`,
        output_b: `오늘 도착한 메일을 분석해 본 결과, 거래처 계약 확인 요청과 주간 회의 시간 변경 안내 두 건이 가장 중요해 보여요.`,
        revealed: false,
      };
    }
    return api.compare(agentId, { input_text: inputText, revision_a_id: revA, revision_b_id: revB });
  }

  async function handlePickCompareWinner(
    agentId: string,
    batchId: string,
    winner: "A" | "B"
  ): Promise<CompareBatch> {
    if (offlineDemo) {
      return {
        batch_id: batchId,
        input_text: "",
        output_a: `핵심만 짧게 정리했어요:\n1. 계약서 확인 요청 (오후 6시 마감)\n2. 주간 회의 3시로 변경`,
        output_b: `오늘 도착한 메일을 분석해 본 결과, 거래처 계약 확인 요청과 주간 회의 시간 변경 안내 두 건이 가장 중요해 보여요.`,
        winner,
        revealed: true,
        metrics_a: { revision_id: "live", revision_label: "현재 적용 조립", latency_ms: 410, tokens: 86, guard_verdict: "통과" },
        metrics_b: { revision_id: "candidate", revision_label: "비교 조립", latency_ms: 540, tokens: 124, guard_verdict: "통과" },
      };
    }
    return api.pickCompareWinner(agentId, batchId, winner);
  }

  async function handleDecideApproval(
    approvalId: string,
    decision: ApprovalDecision,
    scope: ApprovalScope
  ) {
    if (offlineDemo) {
      const nextStatus =
        decision === "approve"
          ? "approved"
          : decision === "mask_and_send"
            ? "masked_and_sent"
            : decision === "cancel"
              ? "cancelled"
              : "rejected";
      setApprovals((prev) =>
        prev.map((a) =>
          a.id === approvalId
            ? { ...a, status: nextStatus, decided_scope: scope, decided_at: new Date().toISOString() }
            : a
        )
      );
      pushToast({ title: "승인 결정을 안전하게 반영했어요.", importance: "normal" });
      return;
    }

    await withReauthRetry(async (reauthToken) => {
      await api.decideApproval(approvalId, { decision, scope, reauth_token: reauthToken });
    });
    await refreshAll();
    pushToast({ title: "승인 결정을 안전하게 반영했어요.", importance: "normal" });
  }

  async function handleInstallPlugin(pluginId: string, agentId: string) {
    if (offlineDemo) {
      setMarketplace((prev) =>
        prev.map((p) => (p.id === pluginId ? { ...p, installed: true } : p))
      );
      pushToast({ title: "플러그인을 설치했어요. 조립 화면 블록 서랍에서 꽂을 수 있어요.", importance: "normal" });
      return;
    }
    await api.installPlugin({ plugin_id: pluginId, agent_id: agentId, consented: true });
    await refreshAll();
    pushToast({ title: "플러그인을 설치했어요.", importance: "normal" });
  }

  async function handleUninstallPlugin(pluginId: string) {
    if (offlineDemo) {
      setMarketplace((prev) =>
        prev.map((p) => (p.id === pluginId ? { ...p, installed: false } : p))
      );
      pushToast({ title: "플러그인을 제거했어요.", importance: "normal" });
      return;
    }
    await api.uninstallPlugin({ plugin_id: pluginId });
    await refreshAll();
    pushToast({ title: "플러그인을 제거했어요.", importance: "normal" });
  }

  async function handleRatePlugin(pluginId: string, score: number, review: string) {
    if (offlineDemo) {
      setMarketplace((prev) =>
        prev.map((p) =>
          p.id === pluginId
            ? {
                ...p,
                rating_count: p.rating_count + 1,
                reviews: [{ author: user?.display_name || "나", score, review, created_at: new Date().toISOString() }, ...(p.reviews ?? [])],
              }
            : p
        )
      );
      pushToast({ title: "평가를 남겼어요.", importance: "normal" });
      return;
    }
    await api.ratePlugin({ plugin_id: pluginId, score, review });
    await refreshAll();
    pushToast({ title: "평가를 남겼어요.", importance: "normal" });
  }

  async function handleAddCustomMarket(input: { name: string; url: string; public_key_hex: string }) {
    if (offlineDemo) {
      setCustomMarkets((prev) => [
        ...prev,
        { id: `cm-${Date.now()}`, ...input, verified: true, created_at: new Date().toISOString() },
      ]);
      pushToast({ title: `"${input.name}" 커스텀 마켓을 추가했어요.`, importance: "normal" });
      return;
    }
    await withReauthRetry(async (token) => {
      await api.addCustomMarket({ ...input, reauth_token: token || "" });
    }, `커스텀 마켓 "${input.name}"의 공개키를 신뢰 목록에 등록하려면 본인 재확인이 필요해요.`);
    await refreshAll();
    pushToast({ title: `"${input.name}" 커스텀 마켓을 추가했어요.`, importance: "normal" });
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
    const res = await api.verifyAuditChain();
    setAuditStatus(res);
    pushToast({
      title: res.valid ? "감사 해시 사슬 무결성 검증을 통과했어요." : "감사 해시 사슬 검증에서 이상이 발견됐어요!",
      importance: res.valid ? "normal" : "urgent",
    });
    return res;
  }

  async function handleAddConnection(input: {
    service_name: string;
    host: string;
    scope: string;
    secret_value: string;
  }) {
    if (offlineDemo) {
      setConnections((prev) => [
        { id: `conn-${Date.now()}`, service_name: input.service_name, host: input.host, scope: input.scope, status: "connected", created_at: new Date().toISOString() },
        ...prev,
      ]);
      pushToast({ title: `"${input.service_name}" 연결을 안전하게 저장했어요.`, importance: "normal" });
      return;
    }
    await api.addConnection(input);
    await refreshAll();
    pushToast({ title: `"${input.service_name}" 연결을 안전하게 저장했어요.`, importance: "normal" });
  }

  async function handleDeleteConnection(connectionId: string, deleteMemories: boolean) {
    if (offlineDemo) {
      setConnections((prev) => prev.filter((c) => c.id !== connectionId));
      pushToast({ title: "외부 계정 연결을 끊었어요.", importance: "normal" });
      return;
    }
    await api.deleteConnection(connectionId, deleteMemories);
    await refreshAll();
    pushToast({ title: "외부 계정 연결을 끊었어요.", importance: "normal" });
  }

  async function handleUploadKnowledge(input: { filename: string; content: string }) {
    if (offlineDemo) {
      setKnowledge((prev) => [
        {
          id: `doc-${Date.now()}`,
          filename: input.filename,
          size_bytes: input.content.length,
          chunk_count: Math.max(1, Math.ceil(input.content.length / 400)),
          provenance: "external",
          created_at: new Date().toISOString(),
        },
        ...prev,
      ]);
      pushToast({ title: `"${input.filename}" 자료를 올렸어요 (출처: external).`, importance: "normal" });
      return;
    }
    await api.uploadKnowledge(input);
    await refreshAll();
    pushToast({ title: `"${input.filename}" 자료를 올렸어요.`, importance: "normal" });
  }

  async function handleDeleteKnowledge(docId: string) {
    if (offlineDemo) {
      setKnowledge((prev) => prev.filter((d) => d.id !== docId));
      pushToast({ title: "자료와 색인을 즉시 완전히 삭제했어요.", importance: "normal" });
      return;
    }
    await api.deleteKnowledge(docId);
    await refreshAll();
    pushToast({ title: "자료와 색인을 즉시 완전히 삭제했어요.", importance: "normal" });
  }

  async function handleDeleteMemory(memoryId: string) {
    if (offlineDemo) {
      setMemories((prev) => prev.filter((m) => m.id !== memoryId));
      pushToast({ title: "선택한 기억을 즉시 잊었어요.", importance: "normal" });
      return;
    }
    await api.deleteMemory(memoryId);
    await refreshAll();
    pushToast({ title: "선택한 기억을 즉시 잊었어요.", importance: "normal" });
  }

  async function handleMarkAllRead() {
    setNotifications((prev) => prev.map((n) => ({ ...n, read: true })));
    if (!offlineDemo) {
      await api.markAllNotificationsRead().catch(() => undefined);
    }
  }

  async function handleUpdateSettings(next: UserSettings) {
    setSettings(next);
    if (!offlineDemo) {
      await api.updateSettings({
        theme: next.theme,
        sound_enabled: next.sound_enabled,
        quiet_hours_enabled: next.quiet_hours_enabled,
        quiet_start: next.quiet_start,
        quiet_end: next.quiet_end,
      });
    }
    pushToast({ title: "설정을 저장했어요.", importance: "low" });
  }

  function handleToggleThemeQuick() {
    const next: UserSettings = { ...settings, theme: settings.theme === "light" ? "dark" : "light" };
    void handleUpdateSettings(next);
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
    return <SetupWizard sandboxStatus={sandboxStatus} onComplete={handleSetup} />;
  }

  if (!authenticated) {
    return <LoginScreen onLogin={handleLogin} />;
  }

  const activeTopTab: TopTab =
    route.screen === "activity"
      ? "activity"
      : route.screen === "approvals"
        ? "approvals"
        : route.screen === "market"
          ? "market"
          : route.screen === "security"
            ? "security"
            : route.screen === "settings"
              ? "settings"
              : "home";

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
        pendingApprovalCount={pendingApprovalCount}
        unreadNotificationCount={unreadNotificationCount}
        theme={settings.theme}
        onToggleTheme={handleToggleThemeQuick}
        previewMode={previewMode}
        offlineDemo={offlineDemo}
        sandboxStatus={sandboxStatus}
        user={user}
        workspace={workspace}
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
            onEmergencyStop={handleEmergencyStop}
            onDeleteAgent={handleDeleteAgent}
            onGoApprovals={() => setRoute({ screen: "approvals" })}
            onMarkAllRead={handleMarkAllRead}
          />
        )}

        {route.screen === "create" && (
          <CreateAgentWizard
            onCancel={() => setRoute({ screen: "home" })}
            onCreate={handleCreateAgent}
          />
        )}

        {route.screen === "agent" && activeAgent && route.subTab === "assembly" && (
          <AssemblyScreen
            agent={activeAgent}
            marketplace={marketplace}
            onSwitchSubTab={(subTab) =>
              subTab === "activity"
                ? setRoute({ screen: "activity", agentFilter: activeAgent.id })
                : setRoute({ screen: "agent", agentId: activeAgent.id, subTab })
            }
            onGoMarket={() => setRoute({ screen: "market" })}
            onSaveAssembly={(blocks, saveAsCandidate) =>
              handleSaveAssembly(activeAgent.id, blocks, saveAsCandidate)
            }
            onPromoteRevision={(revId) => handlePromoteRevision(activeAgent.id, revId)}
            onRollbackRevision={(revId) => handleRollbackRevision(activeAgent.id, revId)}
            onTestRun={(msg) => handleTestRunFromAssembly(activeAgent.id, msg)}
            onCompare={(inputText, revA, revB) => handleCompare(activeAgent.id, inputText, revA, revB)}
            onPickCompareWinner={(batchId, winner) =>
              handlePickCompareWinner(activeAgent.id, batchId, winner)
            }
          />
        )}

        {route.screen === "agent" && activeAgent && route.subTab === "brain" && (
          <BrainEditorScreen
            agent={activeAgent}
            currentBrain={
              brainCache[activeAgent.id]?.current ??
              (activeAgent.brain ? normalizeBrainVersion(activeAgent.brain as unknown as Record<string, unknown>) : undefined)
            }
            versions={
              brainCache[activeAgent.id]?.versions ??
              activeAgent.brain_versions ??
              (activeAgent.brain ? [activeAgent.brain] : [])
            }
            onSwitchSubTab={(subTab) =>
              subTab === "activity"
                ? setRoute({ screen: "activity", agentFilter: activeAgent.id })
                : setRoute({ screen: "agent", agentId: activeAgent.id, subTab })
            }
            onSaveBrain={(input) => handleSaveBrain(activeAgent.id, input)}
            onRollbackBrain={(verNum) => handleRollbackBrain(activeAgent.id, verNum)}
            onDiffBrain={(fromV, toV) => handleDiffBrain(activeAgent.id, fromV, toV)}
          />
        )}

        {route.screen === "agent" && activeAgent && route.subTab === "chat" && (
          <ChatScreen
            agent={activeAgent}
            messages={chatByAgent[activeAgent.id] ?? []}
            pendingApprovals={approvals}
            onSwitchSubTab={(subTab) =>
              subTab === "activity"
                ? setRoute({ screen: "activity", agentFilter: activeAgent.id })
                : setRoute({ screen: "agent", agentId: activeAgent.id, subTab })
            }
            onSendMessage={(msg, isTest) => handleSendChat(activeAgent.id, msg, isTest)}
            onUploadAttachment={(filename, content) => handleUploadKnowledge({ filename, content })}
            onDecideApproval={handleDecideApproval}
          />
        )}

        {route.screen === "activity" && (
          <ActivityScreen
            agents={agents}
            runs={runs}
            pendingApprovals={approvals}
            initialAgentFilter={route.agentFilter}
            onEmergencyStop={handleEmergencyStop}
            onGoApprovals={() => setRoute({ screen: "approvals" })}
            onRefreshRuns={refreshAll}
          />
        )}

        {route.screen === "approvals" && (
          <ApprovalsScreen approvals={approvals} onDecide={handleDecideApproval} />
        )}

        {route.screen === "market" && (
          <MarketScreen
            plugins={marketplace}
            customMarkets={customMarkets}
            agents={agents}
            onInstallPlugin={handleInstallPlugin}
            onUninstallPlugin={handleUninstallPlugin}
            onRatePlugin={handleRatePlugin}
            onAddCustomMarket={handleAddCustomMarket}
          />
        )}

        {route.screen === "security" && (
          <SecurityCenterScreen
            sandboxStatus={sandboxStatus}
            auditStatus={auditStatus}
            guardEvents={guardEvents}
            connections={connections}
            knowledge={knowledge}
            memories={memories}
            onVerifyAudit={handleVerifyAudit}
            onAddConnection={handleAddConnection}
            onDeleteConnection={handleDeleteConnection}
            onUploadKnowledge={handleUploadKnowledge}
            onDeleteKnowledge={handleDeleteKnowledge}
            onDeleteMemory={handleDeleteMemory}
          />
        )}

        {route.screen === "settings" && (
          <SettingsScreen
            settings={settings}
            user={user}
            workspace={workspace}
            previewMode={previewMode}
            onUpdateSettings={handleUpdateSettings}
            onPreviewSound={() => duckSound.previewDuckDuck()}
            onLogout={handleLogout}
          />
        )}
      </main>

      <ReauthModal
        open={Boolean(reauthPrompt)}
        reason={reauthPrompt?.reason ?? ""}
        onCancel={() => setReauthPrompt(null)}
        onVerifyPassword={async (password) => {
          const { reauth_token } = await api.reauth(password);
          await reauthPrompt?.onToken(reauth_token);
        }}
      />
    </>
  );
}
export default App;
