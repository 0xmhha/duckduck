// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useMemo, useState, type FormEvent } from "react";
import { AlertTriangleIcon, LockIcon, PlusIcon, ShieldIcon, StarIcon, TrashIcon } from "../components/Icons";
import { StatusBadge } from "../components/StatusBadge";
import { ReauthCancelledError } from "../lib/api";
import { KIND_LABELS, SLOT_LABELS } from "../lib/format";
import type {
  Agent,
  BlockKind,
  CustomMarket,
  MarketPlugin,
  MarketPluginPermission,
  MarketSettings,
  RatingEligibility,
  SandboxStatus,
  SlotName,
  UninstallImpact,
  UninstallPluginResult,
  User,
} from "../lib/types";

export interface InstallPluginInput {
  plugin_id: string;
  market_name?: string;
  version?: string;
  agent_id?: string;
  consented: boolean;
  granted_optional_perms?: string[];
  granted_connection_scopes?: string[];
  permission_summary_digest?: string;
}

export interface SaveConsentInput {
  agent_id: string;
  plugin_id: string;
  market_name?: string;
  version?: string;
  granted_optional_perms: string[];
  granted_connection_scopes?: string[];
  permission_summary_digest?: string;
  isWidening?: boolean;
}

export interface MarketScreenProps {
  plugins: MarketPlugin[];
  installedPlugins?: MarketPlugin[];
  customMarkets: CustomMarket[];
  agents: Agent[];
  user?: User;
  sandboxStatus?: SandboxStatus;
  marketSettings?: MarketSettings;
  initialSlotFilter?: SlotName;
  onClearSlotFilter?: () => void;
  onGoAssembly?: (agentId?: string) => void;
  onQueryMarketplace?: (params: {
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
  }) => Promise<void>;
  onInstallPlugin: (input: InstallPluginInput) => Promise<void>;
  onGetUninstallImpact?: (pluginId: string, marketName?: string) => Promise<UninstallImpact>;
  onUninstallPlugin: (input: {
    plugin_id: string;
    market_name?: string;
    active_run_mode?: "after_finish" | "stop_now";
    keep_storage?: boolean;
  }) => Promise<UninstallPluginResult | void>;
  onSavePluginConsent?: (input: SaveConsentInput) => Promise<void>;
  onRevokePluginConsent?: (agentId: string, pluginId: string) => Promise<void>;
  onUpdatePlugin?: (input: {
    plugin_id: string;
    market_name?: string;
    target_version: string;
    agent_ids?: string[];
    defer?: boolean;
    expands_permissions?: boolean;
    permission_summary_digest?: string;
  }) => Promise<void>;
  onGetRatingEligibility?: (pluginId: string) => Promise<RatingEligibility>;
  onRatePlugin: (input: {
    plugin_id: string;
    market_name?: string;
    version?: string;
    score: number;
    review: string;
  }) => Promise<void>;
  onDeleteRating?: (pluginId: string, version?: string) => Promise<void>;
  onAddCustomMarket: (input: {
    name: string;
    url: string;
    public_key_hex: string;
    fingerprint_hex: string;
  }) => Promise<void>;
  onSyncCustomMarket?: (name: string) => Promise<void>;
  onRemoveCustomMarket?: (market: CustomMarket) => Promise<void>;
  onUpdateMarketSettings?: (input: {
    official_market_enabled?: boolean;
    official_mirror_url?: string;
    official_recall_enabled?: boolean;
  }) => Promise<void>;
}

const ED25519_HEX_RE = /^[0-9a-fA-F]{64}$/;
const FINGERPRINT_HEX_RE = /^[0-9a-fA-F]{16,64}$/;

const RISK_ORDER: Record<string, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

function compatibleKindsForSlot(slot: SlotName): BlockKind[] {
  switch (slot) {
    case "trigger":
      return ["trigger"];
    case "intake_guard":
    case "action_guard":
    case "result":
    case "respond_guard":
      return ["guard"];
    case "context":
      return ["knowledge"];
    case "think":
      return ["model", "knowledge"];
    case "act":
      return ["tool"];
    case "respond":
      return ["channel", "guard"];
    default:
      return [];
  }
}

function getPluginStatusFlags(plugin: MarketPlugin): {
  revoked: boolean;
  suspended: boolean;
  deprecated: boolean;
} {
  const st = (plugin.status || "").toLowerCase();
  return {
    revoked: Boolean(plugin.revoked || st === "revoked"),
    suspended: Boolean(plugin.suspended || st === "suspended"),
    deprecated: Boolean(plugin.deprecated || st === "deprecated"),
  };
}

function formatCanonicalId(plugin: MarketPlugin): string {
  if (plugin.canonical_id) return plugin.canonical_id;
  const marketSlug = plugin.market_name || (plugin.is_official === false ? "custom" : "official");
  return `${plugin.id}@${marketSlug}`;
}

function formatDateYmd(iso?: string): string | null {
  if (!iso) return null;
  if (/^\d{4}-\d{2}-\d{2}/.test(iso)) return iso.slice(0, 10);
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return null;
  return d.toISOString().slice(0, 10);
}

function inferRiskLevel(perm: MarketPluginPermission): "critical" | "high" | "medium" | "low" {
  if (perm.risk_level) {
    const r = perm.risk_level.toLowerCase();
    if (r === "critical" || r === "high" || r === "medium" || r === "low") return r;
  }
  const txt = `${perm.name} ${perm.description}`.toLowerCase();
  if (txt.includes("결제") || txt.includes("삭제") || txt.includes("payment")) return "critical";
  if (txt.includes("쓰기") || txt.includes("발송") || txt.includes("전송") || txt.includes("write")) return "high";
  if (txt.includes("인터넷") || txt.includes("접속") || txt.includes("network") || txt.includes("읽기")) return "medium";
  return "low";
}

function riskLabelKo(level: string): string {
  switch (level) {
    case "critical":
      return "매우 높은 권한";
    case "high":
      return "높은 권한";
    case "medium":
      return "보통 권한";
    default:
      return "낮은 권한";
  }
}

function sortPermissionsByRisk(perms: MarketPluginPermission[]): MarketPluginPermission[] {
  return [...perms].sort((a, b) => {
    const ra = RISK_ORDER[inferRiskLevel(a)] ?? 1;
    const rb = RISK_ORDER[inferRiskLevel(b)] ?? 1;
    if (rb !== ra) return rb - ra;
    if (a.required !== b.required) return a.required ? -1 : 1;
    return a.name.localeCompare(b.name);
  });
}

function isNoIsolationSandbox(sandbox?: SandboxStatus): boolean {
  const m = (sandbox?.mode || "").toLowerCase();
  return m === "no_isolation" || m.includes("no_isolation") || m.includes("none") || m.includes("disabled");
}

function pluginBlockedByNoIsolation(plugin: MarketPlugin, noIsolation: boolean): boolean {
  if (!noIsolation) return false;
  if (plugin.requires_isolation) return true;
  if (plugin.is_official === false) return true;
  if ((plugin.runtime || "").toLowerCase() === "container") return true;
  return false;
}

function buildRatingDistribution(plugin: MarketPlugin): Record<number, number> {
  const dist: Record<number, number> = { 5: 0, 4: 0, 3: 0, 2: 0, 1: 0 };
  if (plugin.rating_distribution) {
    for (const star of [5, 4, 3, 2, 1]) {
      dist[star] = Number(plugin.rating_distribution[String(star)] ?? 0);
    }
    return dist;
  }
  for (const rev of plugin.reviews ?? []) {
    const s = Math.min(5, Math.max(1, Math.round(rev.score)));
    dist[s] = (dist[s] ?? 0) + 1;
  }
  return dist;
}

function buildVerificationSections(plugin: MarketPlugin): Array<{ title: string; status: string; detail: string }> {
  const report = plugin.verification_report;
  if (report?.sections && report.sections.length > 0) {
    return report.sections;
  }
  const stages = report?.stages ?? [];
  const staticStage = stages.find((s) => s.stage === "static");
  const textStage = stages.find((s) => s.stage === "text_gp9");
  const dynStage = stages.find((s) => s.stage === "dynamic_sandbox");

  return [
    {
      title: "1. Ed25519 서명 검증",
      status: plugin.signature_verified ? "통과" : "미확인",
      detail:
        report?.signature_info ||
        (plugin.signature_verified
          ? `배포 키 ${plugin.ed25519_key_id || "확인됨"}로 카탈로그 서명이 일치해요.`
          : "서명 정보가 확인되지 않았어요."),
    },
    {
      title: "2. 실행 환경(런타임)",
      status: "확인됨",
      detail:
        report?.runtime_info ||
        `런타임: ${plugin.runtime || "wasm"} · 권한 범위 안에서만 실행돼요.`,
    },
    {
      title: "3. 정적 코드 검사",
      status: staticStage?.status === "fail" ? "주의" : "통과",
      detail: report?.static_scan || "매니페스트 형식, 선언 권한, 금지 호출 패턴을 자동 검사했어요.",
    },
    {
      title: "4. 문구·지시 검사 (GP-9)",
      status: textStage?.status === "fail" ? "주의" : "통과",
      detail: report?.text_scan || "설명과 프롬프트에 숨은 지시(프롬프트 주입)가 없는지 자동 검사했어요.",
    },
    {
      title: "5. 격리 동적 실행 검사",
      status: dynStage?.status === "skipped" ? "건너뜀" : dynStage?.status === "fail" ? "주의" : "통과",
      detail: report?.dynamic_scan || "격리 환경에서 비정상 외부 호출 여부를 자동 확인했어요.",
    },
    {
      title: "6. 선언 권한 요약",
      status: "확인됨",
      detail:
        report?.permission_summary ||
        `필수 권한 ${plugin.permissions.filter((p) => p.required).length}개, 선택 권한 ${
          plugin.permissions.filter((p) => !p.required).length
        }개가 선언돼 있어요.`,
    },
    {
      title: "7. 외부 접속 대상",
      status: plugin.has_network ? "접속 있음" : "없음",
      detail:
        report?.network_targets && report.network_targets.length > 0
          ? report.network_targets.join(", ")
          : plugin.has_network
            ? "허용된 외부 도메인으로만 요청이 나가요."
            : "선언된 외부 네트워크 접속 대상이 없어요.",
    },
    {
      title: "8. 검사하지 못한 것",
      status: "한계 안내",
      detail:
        report?.limitations ||
        (report?.not_checked && report.not_checked.length > 0
          ? report.not_checked.join(" · ")
          : "외부 서버의 실시간 응답 변화, 운영자의 내부 데이터 처리 방식, 사람에 의한 전수 코드 감사는 자동 검사로 확인할 수 없어요."),
    },
  ];
}

/**
 * UX-S-07 — Plugin Marketplace (PR-E: F-640, F-641, F-650, F-651, F-652, F-660, F-663, F-670, F-671)
 */
export function MarketScreen({
  plugins,
  installedPlugins,
  customMarkets,
  agents,
  user,
  sandboxStatus,
  marketSettings,
  initialSlotFilter,
  onClearSlotFilter,
  onGoAssembly,
  onQueryMarketplace,
  onInstallPlugin,
  onGetUninstallImpact,
  onUninstallPlugin,
  onSavePluginConsent,
  onRevokePluginConsent,
  onUpdatePlugin,
  onGetRatingEligibility,
  onRatePlugin,
  onDeleteRating,
  onAddCustomMarket,
  onSyncCustomMarket,
  onRemoveCustomMarket,
  onUpdateMarketSettings,
}: MarketScreenProps) {
  const [activeTab, setActiveTab] = useState<"browse" | "installed">("browse");
  const [query, setQuery] = useState("");
  const [slotFilter, setSlotFilter] = useState<SlotName | undefined>(initialSlotFilter);
  const [kindFilter, setKindFilter] = useState<"all" | BlockKind>("all");
  const [marketScope, setMarketScope] = useState<"all" | "official" | "custom">("all");
  const [sortBy, setSortBy] = useState<"rating" | "popular" | "recent">("rating");
  const [noNetwork, setNoNetwork] = useState(false);
  const [noPayment, setNoPayment] = useState(false);
  const [noExternalOperator, setNoExternalOperator] = useState(false);
  const [minRatings10, setMinRatings10] = useState(false);
  const [includeDeprecated, setIncludeDeprecated] = useState(false);

  // Selected plugin modal state
  const [selectedPluginId, setSelectedPluginId] = useState<string | null>(null);
  const [targetAgentId, setTargetAgentId] = useState<string>(""); // "" = workspace-only install allowed (F-650)
  const [requiredConsented, setRequiredConsented] = useState(false);
  // Granular optional permissions: UNCHECKED BY DEFAULT (F-651)
  const [grantedOptionalPerms, setGrantedOptionalPerms] = useState<string[]>([]);
  const [selectedConnScopes, setSelectedConnScopes] = useState<string[]>(["read_only"]);
  const [postInstallPluginName, setPostInstallPluginName] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [modalError, setModalError] = useState<string | null>(null);

  // Per-agent consent editing state (F-651)
  const [editingConsentAgentId, setEditingConsentAgentId] = useState<string | null>(null);
  const [draftAgentOptionalPerms, setDraftAgentOptionalPerms] = useState<string[]>([]);

  // Rating & Review state (F-670 / F-671)
  const [rateScore, setRateScore] = useState(5);
  const [rateReview, setRateReview] = useState("");
  const [reviewSort, setReviewSort] = useState<"recent" | "high" | "low">("recent");
  const [reviewScoreFilter, setReviewScoreFilter] = useState<number>(0);
  const [reviewVersionOnly, setReviewVersionOnly] = useState(false);
  const [eligibility, setEligibility] = useState<RatingEligibility | null>(null);

  // Uninstall Impact Modal state (F-652)
  const [uninstallTarget, setUninstallTarget] = useState<MarketPlugin | null>(null);
  const [uninstallImpact, setUninstallImpact] = useState<UninstallImpact | null>(null);
  const [uninstallLoadingImpact, setUninstallLoadingImpact] = useState(false);
  const [uninstallRunMode, setUninstallRunMode] = useState<"after_finish" | "stop_now">("after_finish");
  const [uninstallKeepStorage, setUninstallKeepStorage] = useState(false);
  const [uninstallResultBanner, setUninstallResultBanner] = useState<{
    pluginName: string;
    result: UninstallPluginResult;
  } | null>(null);

  // Custom Marketplace Modal & Settings (F-663 — inst_admin only)
  const [customOpen, setCustomOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [cmName, setCmName] = useState("");
  const [cmUrl, setCmUrl] = useState("https://market.example.com/index.json");
  const [cmPubKey, setCmPubKey] = useState("");
  const [cmFingerprint, setCmFingerprint] = useState("");
  const [cmError, setCmError] = useState<string | null>(null);
  const [syncingMarketName, setSyncingMarketName] = useState<string | null>(null);
  const [removingMarketId, setRemovingMarketId] = useState<string | null>(null);

  // Market Settings draft (F-663)
  const [msOfficialEnabled, setMsOfficialEnabled] = useState(marketSettings?.official_market_enabled ?? false);
  const [msMirrorUrl, setMsMirrorUrl] = useState(marketSettings?.official_mirror_url ?? "");
  const [msRecallEnabled, setMsRecallEnabled] = useState(marketSettings?.official_recall_enabled ?? true);
  const [msBusy, setMsBusy] = useState(false);
  const [msError, setMsError] = useState<string | null>(null);

  const isInstAdmin = Boolean(user?.is_inst_admin);
  const noIsolation = isNoIsolationSandbox(sandboxStatus);

  useEffect(() => {
    setSlotFilter(initialSlotFilter);
  }, [initialSlotFilter]);

  useEffect(() => {
    if (marketSettings) {
      setMsOfficialEnabled(marketSettings.official_market_enabled);
      setMsMirrorUrl(marketSettings.official_mirror_url ?? "");
      setMsRecallEnabled(marketSettings.official_recall_enabled);
    }
  }, [marketSettings]);

  // Merge catalog & installed plugins so Installed tab always shows revoked/suspended installed items
  const allInstalledPlugins = useMemo(() => {
    const map = new Map<string, MarketPlugin>();
    for (const p of plugins) {
      if (p.installed) map.set(formatCanonicalId(p), p);
    }
    for (const p of installedPlugins ?? []) {
      map.set(formatCanonicalId(p), { ...p, installed: true });
    }
    return Array.from(map.values());
  }, [plugins, installedPlugins]);

  const selectedPlugin = useMemo(() => {
    if (!selectedPluginId) return null;
    return (
      plugins.find((p) => p.id === selectedPluginId) ??
      allInstalledPlugins.find((p) => p.id === selectedPluginId) ??
      null
    );
  }, [plugins, allInstalledPlugins, selectedPluginId]);

  // Fetch rating eligibility when opening detail modal
  useEffect(() => {
    if (!selectedPlugin || !onGetRatingEligibility) {
      setEligibility(null);
      return;
    }
    let alive = true;
    onGetRatingEligibility(selectedPlugin.id)
      .then((res) => {
        if (alive) setEligibility(res);
      })
      .catch(() => {
        if (alive) setEligibility(null);
      });
    return () => {
      alive = false;
    };
  }, [selectedPlugin?.id, onGetRatingEligibility]);

  // Optional backend query sync when search/filter controls change
  useEffect(() => {
    if (!onQueryMarketplace || activeTab !== "browse") return;
    const t = window.setTimeout(() => {
      void onQueryMarketplace({
        q: query.trim() || undefined,
        slot: slotFilter,
        kind: kindFilter === "all" ? undefined : kindFilter,
        market: marketScope === "all" ? undefined : marketScope,
        no_network: noNetwork || undefined,
        no_payment: noPayment || undefined,
        no_external_operator: noExternalOperator || undefined,
        min_ratings: minRatings10 ? 10 : undefined,
        sort: sortBy,
        include_deprecated: includeDeprecated || undefined,
      }).catch(() => undefined);
    }, 150);
    return () => window.clearTimeout(t);
  }, [
    activeTab,
    query,
    slotFilter,
    kindFilter,
    marketScope,
    noNetwork,
    noPayment,
    noExternalOperator,
    minRatings10,
    sortBy,
    includeDeprecated,
    onQueryMarketplace,
  ]);

  // Escape closes modals
  useEffect(() => {
    if (!selectedPluginId && !customOpen && !uninstallTarget) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape" && !busy) {
        e.preventDefault();
        if (uninstallTarget) {
          setUninstallTarget(null);
          setUninstallImpact(null);
        } else if (customOpen) {
          setCustomOpen(false);
          setCmError(null);
        } else if (selectedPluginId) {
          setSelectedPluginId(null);
          setModalError(null);
        }
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [selectedPluginId, customOpen, uninstallTarget, busy]);

  const displayedPlugins = useMemo(() => {
    const source = activeTab === "installed" ? allInstalledPlugins : plugins;
    const slotKinds = slotFilter ? compatibleKindsForSlot(slotFilter) : null;

    const list = source.filter((p) => {
      const { revoked, suspended, deprecated } = getPluginStatusFlags(p);
      // F-641: Browse strictly hides revoked & suspended, and default-hides deprecated
      if (activeTab === "browse") {
        if (revoked || suspended) return false;
        if (deprecated && !includeDeprecated) return false;
      }

      if (marketScope === "official" && p.is_official === false) return false;
      if (marketScope === "custom" && p.is_official !== false) return false;
      if (kindFilter !== "all" && !p.blocks.some((b) => b.kind === kindFilter)) return false;
      if (slotKinds && slotKinds.length > 0 && !p.blocks.some((b) => slotKinds.includes(b.kind))) {
        return false;
      }
      if (noNetwork && p.has_network) return false;
      if (noPayment && p.has_payment) return false;
      if (noExternalOperator && p.has_external_operator) return false;
      if (minRatings10 && p.rating_count < 10) return false;

      if (query.trim()) {
        const q = query.trim().toLowerCase();
        const hit =
          p.name.toLowerCase().includes(q) ||
          p.id.toLowerCase().includes(q) ||
          formatCanonicalId(p).toLowerCase().includes(q) ||
          p.description.toLowerCase().includes(q) ||
          p.blocks.some((b) => b.name.toLowerCase().includes(q));
        if (!hit) return false;
      }
      return true;
    });

    return [...list].sort((a, b) => {
      if (sortBy === "popular") {
        return (b.active_install_count ?? b.rating_count) - (a.active_install_count ?? a.rating_count);
      }
      if (sortBy === "recent") {
        const da = a.published_at ? new Date(a.published_at).getTime() : 0;
        const db = b.published_at ? new Date(b.published_at).getTime() : 0;
        return db - da;
      }
      // Default: rating high-to-low (plugins with 0 ratings sink below rated ones)
      const ra = a.rating_count > 0 ? a.rating_average : -1;
      const rb = b.rating_count > 0 ? b.rating_average : -1;
      if (rb !== ra) return rb - ra;
      return b.rating_count - a.rating_count;
    });
  }, [
    activeTab,
    allInstalledPlugins,
    plugins,
    slotFilter,
    includeDeprecated,
    marketScope,
    kindFilter,
    noNetwork,
    noPayment,
    noExternalOperator,
    minRatings10,
    query,
    sortBy,
  ]);

  function openPluginDetail(plugin: MarketPlugin) {
    const bound = new Set(plugin.installed_agent_ids ?? []);
    const nextAgent = agents.find((ag) => !bound.has(ag.id));
    setSelectedPluginId(plugin.id);
    setTargetAgentId(nextAgent?.id ?? "");
    setRequiredConsented(false);
    setGrantedOptionalPerms([]); // Always unchecked by default (F-651)
    setSelectedConnScopes(["read_only"]); // Narrowest default
    setPostInstallPluginName(null);
    setEditingConsentAgentId(null);
    setModalError(null);
  }

  async function handleConfirmInstall() {
    if (!selectedPlugin || !requiredConsented) return;
    const { revoked, suspended } = getPluginStatusFlags(selectedPlugin);
    if (revoked || suspended) return;
    if (selectedPlugin.similar_installed_conflict) return;
    if (pluginBlockedByNoIsolation(selectedPlugin, noIsolation)) return;

    setBusy(true);
    setModalError(null);
    try {
      await onInstallPlugin({
        plugin_id: selectedPlugin.id,
        market_name: selectedPlugin.market_name,
        version: selectedPlugin.version,
        agent_id: targetAgentId || undefined,
        consented: true,
        granted_optional_perms: grantedOptionalPerms,
        granted_connection_scopes:
          selectedPlugin.connections && selectedPlugin.connections.length > 0 ? selectedConnScopes : undefined,
        permission_summary_digest: selectedPlugin.permission_summary_digest,
      });
      setRequiredConsented(false);
      setPostInstallPluginName(selectedPlugin.name);
    } catch (err) {
      if (!(err instanceof ReauthCancelledError)) {
        setModalError(err instanceof Error ? err.message : "Plugin 설치에 실패했어요.");
      }
    } finally {
      setBusy(false);
    }
  }

  async function openUninstallImpactModal(plugin: MarketPlugin) {
    setUninstallTarget(plugin);
    setUninstallRunMode("after_finish");
    setUninstallKeepStorage(false);
    setUninstallImpact(null);
    setUninstallLoadingImpact(true);
    try {
      if (onGetUninstallImpact) {
        const impact = await onGetUninstallImpact(plugin.id, plugin.market_name);
        setUninstallImpact(impact);
      } else {
        const affected = agents
          .filter((ag) => (plugin.installed_agent_ids ?? []).includes(ag.id))
          .map((ag) => ({ agent_id: ag.id, agent_name: ag.name, has_active_run: false }));
        setUninstallImpact({
          plugin_id: plugin.id,
          market_name: plugin.market_name,
          affected_agents: affected,
          active_runs_count: 0,
          storage_items_count: 0,
          storage_notice: "이 Plugin이 저장한 설정과 작업 공간 내부 캐시가 삭제돼요.",
          cannot_delete_notice: "이미 외부 서비스로 보낸 데이터와 감사 기록은 지워지지 않아요.",
        });
      }
    } catch (err) {
      setModalError(err instanceof Error ? err.message : "제거 영향 분석을 불러오지 못했어요.");
    } finally {
      setUninstallLoadingImpact(false);
    }
  }

  async function handleConfirmUninstall() {
    if (!uninstallTarget) return;
    setBusy(true);
    try {
      const res = await onUninstallPlugin({
        plugin_id: uninstallTarget.id,
        market_name: uninstallTarget.market_name,
        active_run_mode: uninstallRunMode,
        keep_storage: uninstallKeepStorage,
      });
      const resultObj: UninstallPluginResult =
        res && typeof res === "object"
          ? res
          : {
              uninstalled: true,
              mode: uninstallRunMode,
              deleted_storage: !uninstallKeepStorage,
              cannot_delete_items: [
                uninstallImpact?.cannot_delete_notice || "이미 외부 서비스로 보낸 데이터와 보안 감사 로그는 남아요.",
              ],
            };
      setUninstallResultBanner({ pluginName: uninstallTarget.name, result: resultObj });
      setUninstallTarget(null);
      setUninstallImpact(null);
    } catch (err) {
      setModalError(err instanceof Error ? err.message : "Plugin 제거에 실패했어요.");
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveAgentConsent(agentId: string) {
    if (!selectedPlugin || !onSavePluginConsent) return;
    const prev = selectedPlugin.consents_by_agent?.[agentId]?.granted_optional_perms ?? [];
    const prevSet = new Set(prev);
    const isWidening = draftAgentOptionalPerms.some((p) => !prevSet.has(p));
    setBusy(true);
    setModalError(null);
    try {
      await onSavePluginConsent({
        agent_id: agentId,
        plugin_id: selectedPlugin.id,
        market_name: selectedPlugin.market_name,
        version: selectedPlugin.version,
        granted_optional_perms: draftAgentOptionalPerms,
        permission_summary_digest: selectedPlugin.permission_summary_digest,
        isWidening,
      });
      setEditingConsentAgentId(null);
    } catch (err) {
      if (!(err instanceof ReauthCancelledError)) {
        setModalError(err instanceof Error ? err.message : "권한 변경에 실패했어요.");
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleRevokeAgentConsent(agentId: string) {
    if (!selectedPlugin || !onRevokePluginConsent) return;
    setBusy(true);
    setModalError(null);
    try {
      await onRevokePluginConsent(agentId, selectedPlugin.id);
    } catch (err) {
      setModalError(err instanceof Error ? err.message : "권한 철회에 실패했어요.");
    } finally {
      setBusy(false);
    }
  }

  async function handleUpdatePluginAction(defer: boolean) {
    if (!selectedPlugin?.available_update || !onUpdatePlugin) return;
    setBusy(true);
    setModalError(null);
    try {
      await onUpdatePlugin({
        plugin_id: selectedPlugin.id,
        market_name: selectedPlugin.market_name,
        target_version: selectedPlugin.available_update.target_version,
        agent_ids: selectedPlugin.installed_agent_ids,
        defer,
        expands_permissions: Boolean(selectedPlugin.available_update.expands_permissions),
        permission_summary_digest: selectedPlugin.available_update.permission_summary_digest,
      });
    } catch (err) {
      if (!(err instanceof ReauthCancelledError)) {
        setModalError(err instanceof Error ? err.message : "업데이트 처리에 실패했어요.");
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleSubmitRate(e: FormEvent) {
    e.preventDefault();
    if (!selectedPlugin) return;
    setBusy(true);
    setModalError(null);
    try {
      await onRatePlugin({
        plugin_id: selectedPlugin.id,
        market_name: selectedPlugin.market_name,
        version: selectedPlugin.version,
        score: rateScore,
        review: rateReview.trim(),
      });
      setRateReview("");
    } catch (err) {
      setModalError(err instanceof Error ? err.message : "평가를 남기지 못했어요.");
    } finally {
      setBusy(false);
    }
  }

  async function handleAddCustom(e: FormEvent) {
    e.preventDefault();
    const trimmedName = cmName.trim();
    const trimmedUrl = cmUrl.trim();
    const trimmedKey = cmPubKey.trim();
    const trimmedFp = cmFingerprint.trim();

    if (!trimmedName) {
      setCmError("마켓 이름을 입력해 주세요.");
      return;
    }
    if (trimmedName.toLowerCase() === "official" || trimmedName === "공식") {
      setCmError('마켓 이름에 "official"은 사용할 수 없어요.');
      return;
    }
    try {
      const parsed = new URL(trimmedUrl);
      if (parsed.protocol !== "https:") {
        setCmError("카탈로그 URL은 https://로 시작해야 해요.");
        return;
      }
    } catch {
      setCmError("올바른 https:// URL을 입력해 주세요.");
      return;
    }
    if (!ED25519_HEX_RE.test(trimmedKey)) {
      setCmError("Ed25519 공개키는 정확히 64자리 16진수(0-9, a-f)여야 해요.");
      return;
    }
    if (!FINGERPRINT_HEX_RE.test(trimmedFp)) {
      setCmError("공개키 지문(fingerprint_hex)을 16진수로 입력해 주세요.");
      return;
    }

    setBusy(true);
    setCmError(null);
    try {
      await onAddCustomMarket({
        name: trimmedName,
        url: trimmedUrl,
        public_key_hex: trimmedKey,
        fingerprint_hex: trimmedFp,
      });
      setCmName("");
      setCmPubKey("");
      setCmFingerprint("");
      setCustomOpen(false);
    } catch (err) {
      if (!(err instanceof ReauthCancelledError)) {
        setCmError(err instanceof Error ? err.message : "사용자 지정 마켓 추가에 실패했어요.");
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleSaveMarketSettings(e: FormEvent) {
    e.preventDefault();
    if (!onUpdateMarketSettings) return;
    if (msMirrorUrl.trim()) {
      try {
        const parsed = new URL(msMirrorUrl.trim());
        if (parsed.protocol !== "https:") {
          setMsError("미러 URL은 https://로 시작해야 해요.");
          return;
        }
      } catch {
        setMsError("올바른 https:// 미러 URL을 입력해 주세요.");
        return;
      }
    }
    setMsBusy(true);
    setMsError(null);
    try {
      await onUpdateMarketSettings({
        official_market_enabled: msOfficialEnabled,
        official_mirror_url: msMirrorUrl.trim() || undefined,
        official_recall_enabled: msRecallEnabled,
      });
    } catch (err) {
      if (!(err instanceof ReauthCancelledError)) {
        setMsError(err instanceof Error ? err.message : "마켓 설정을 저장하지 못했어요.");
      }
    } finally {
      setMsBusy(false);
    }
  }

  return (
    <div className="dd-stack dd-stack--lg">
      {/* Page Header */}
      <div className="dd-page-head" style={{ marginBottom: 0 }}>
        <div>
          <h1 className="dd-page-title">마켓</h1>
          <p className="dd-page-subtitle">
            Ed25519 서명과 자동 검사를 통과한 Plugin을 찾아 필요한 권한만 골라 동의하고 작업 공간에 설치해 보세요.
          </p>
        </div>
        {isInstAdmin && (
          <div className="dd-row" style={{ gap: 8 }}>
            {onUpdateMarketSettings && (
              <button
                type="button"
                className="dd-btn dd-btn--secondary dd-btn--sm"
                onClick={() => setSettingsOpen((v) => !v)}
              >
                {settingsOpen ? "마켓 설정 닫기" : "마켓 설정"}
              </button>
            )}
            <button
              type="button"
              className="dd-btn dd-btn--primary dd-btn--sm"
              disabled={noIsolation}
              title={
                noIsolation
                  ? "이 설치본에는 격리 공간이 없어 사용자 지정 마켓을 추가할 수 없다"
                  : undefined
              }
              onClick={() => {
                setCmError(null);
                setCustomOpen(true);
              }}
            >
              <PlusIcon size={16} /> 커스텀 마켓 추가
            </button>
          </div>
        )}
      </div>

      {/* Persistent Recall-List Disabled Warning Banner (F-663 / OD-145) */}
      {marketSettings && marketSettings.official_recall_enabled === false && (
        <div
          role="alert"
          data-testid="recall-disabled-banner"
          className="dd-card"
          style={{
            padding: "var(--space-3) var(--space-4)",
            background: "var(--status-danger-bg-subtle)",
            borderColor: "var(--status-danger-text)",
            color: "var(--status-danger-text)",
            fontWeight: 600,
          }}
        >
          <div className="dd-row" style={{ gap: 8 }}>
            <AlertTriangleIcon size={18} />
            <span>
              주의: 공식 회수 목록 받기가 꺼져 있어 보안 회수 소식이 닿지 않는다. 위험한 Plugin의 자동 차단이 작동하지 않을 수 있어요.
            </span>
          </div>
        </div>
      )}

      {/* No-Isolation Notice for Custom Market / Container Plugins */}
      {noIsolation && (
        <div
          className="dd-card"
          style={{
            padding: "var(--space-3) var(--space-4)",
            background: "var(--status-warning-bg-subtle)",
            color: "var(--status-warning-text)",
            fontSize: 14,
            fontWeight: 600,
          }}
        >
          이 설치본에는 격리 공간이 없어 컨테이너·사용자 지정 마켓 Plugin 설치와 사용자 지정 마켓 추가가 비활성화돼 있어요.
        </div>
      )}

      {/* Post-Uninstall Summary Banner (F-652) */}
      {uninstallResultBanner && (
        <div
          data-testid="uninstall-summary-banner"
          className="dd-card dd-card--sunken dd-stack dd-stack--sm"
          style={{ padding: "var(--space-4)" }}
        >
          <div className="dd-row dd-row--between">
            <strong>&quot;{uninstallResultBanner.pluginName}&quot; Plugin을 제거했어요.</strong>
            <button
              type="button"
              className="dd-btn dd-btn--ghost dd-btn--sm"
              onClick={() => setUninstallResultBanner(null)}
            >
              닫기
            </button>
          </div>
          {uninstallResultBanner.result.summary && (
            <div className="dd-help">{uninstallResultBanner.result.summary}</div>
          )}
          <div className="dd-help">
            <strong>지우지 못한 것:</strong>{" "}
            {uninstallResultBanner.result.cannot_delete_items &&
            uninstallResultBanner.result.cannot_delete_items.length > 0
              ? uninstallResultBanner.result.cannot_delete_items.join(" · ")
              : "이미 외부 서비스로 보낸 데이터와 감사 기록은 삭제되지 않아요."}
          </div>
        </div>
      )}

      {/* Admin Market Settings Panel (F-663) */}
      {isInstAdmin && settingsOpen && onUpdateMarketSettings && (
        <section
          className="dd-card dd-stack"
          data-testid="market-settings-panel"
          aria-labelledby="market-settings-heading"
        >
          <h2 id="market-settings-heading" style={{ margin: 0, fontSize: 18 }}>
            마켓 배포 및 회수 목록 설정 (관리자 전용)
          </h2>
          <form onSubmit={handleSaveMarketSettings} className="dd-stack dd-stack--sm">
            <div className="dd-card dd-card--sunken dd-stack dd-stack--sm" style={{ padding: "var(--space-4)" }}>
              <label style={{ display: "flex", alignItems: "flex-start", gap: 10, fontSize: 14, cursor: "pointer" }}>
                <input
                  id="ms-official-enabled"
                  type="checkbox"
                  checked={msOfficialEnabled}
                  onChange={(e) => setMsOfficialEnabled(e.target.checked)}
                  style={{ width: 18, height: 18, marginTop: 2, accentColor: "var(--color-primary-600)" }}
                />
                <span>
                  <strong>공식 마켓 목록 받기</strong>
                  <div className="dd-help">
                    켜면 배포 주소로 DuckDuck 버전, 목록 식별자, 접속 IP만 전송되며 계정·작업 공간 정보는 보내지 않아요.
                  </div>
                </span>
              </label>
              <div className="dd-field">
                <label htmlFor="ms-mirror-url" className="dd-label">
                  공식 마켓 미러 URL (선택 · HTTPS)
                </label>
                <input
                  id="ms-mirror-url"
                  type="url"
                  className="dd-input"
                  placeholder="https://mirror.example.com/official/index.json"
                  value={msMirrorUrl}
                  onChange={(e) => setMsMirrorUrl(e.target.value)}
                />
              </div>
            </div>

            <div className="dd-card dd-card--sunken dd-stack dd-stack--sm" style={{ padding: "var(--space-4)" }}>
              <label style={{ display: "flex", alignItems: "flex-start", gap: 10, fontSize: 14, cursor: "pointer" }}>
                <input
                  id="ms-recall-enabled"
                  type="checkbox"
                  checked={msRecallEnabled}
                  onChange={(e) => setMsRecallEnabled(e.target.checked)}
                  style={{ width: 18, height: 18, marginTop: 2, accentColor: "var(--color-primary-600)" }}
                />
                <span>
                  <strong>공식 회수 목록 받기 (보안 회수 알림)</strong>
                  <div className="dd-help">
                    이 항목을 끄면 본인 재확인이 필요하며, 끄는 동안 보안 회수 소식이 닿지 않는다.
                  </div>
                </span>
              </label>
            </div>

            {msError && (
              <p role="alert" style={{ margin: 0, color: "var(--status-danger-text)", fontSize: 14, fontWeight: 600 }}>
                {msError}
              </p>
            )}

            <div className="dd-row" style={{ justifyContent: "flex-end" }}>
              <button type="submit" className="dd-btn dd-btn--primary dd-btn--sm" disabled={msBusy}>
                {msBusy ? "저장 중..." : "마켓 설정 저장"}
              </button>
            </div>
          </form>
        </section>
      )}

      {/* Browse vs Installed Tabs (F-641) */}
      <div className="dd-row dd-row--between">
        <div className="dd-row" role="tablist" aria-label="마켓 보기 전환">
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "browse"}
            className={`dd-subtab ${activeTab === "browse" ? "is-active" : ""}`}
            onClick={() => setActiveTab("browse")}
          >
            둘러보기
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "installed"}
            className={`dd-subtab ${activeTab === "installed" ? "is-active" : ""}`}
            onClick={() => setActiveTab("installed")}
          >
            설치한 Plugin ({allInstalledPlugins.length})
          </button>
        </div>

        <div aria-live="polite" role="status" className="dd-help" data-testid="market-result-count">
          검색 결과 <strong>{displayedPlugins.length}개</strong>
        </div>
      </div>

      {/* Search, Sort & Filter Bar (F-641) */}
      <section className="dd-card dd-stack dd-stack--sm">
        <div className="dd-row">
          <input
            type="search"
            className="dd-input"
            style={{ flex: 1, minWidth: 220 }}
            placeholder="Plugin이나 블록 검색 (예: 달력, 환율, 메일)"
            aria-label="Plugin 검색"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />

          <select
            className="dd-select"
            style={{ width: "auto" }}
            aria-label="정렬 기준"
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value as "rating" | "popular" | "recent")}
          >
            <option value="rating">평가 높은 순</option>
            <option value="popular">많이 쓰는 순</option>
            <option value="recent">최근 공개 순</option>
          </select>

          <select
            className="dd-select"
            style={{ width: "auto" }}
            aria-label="블록 종류 필터"
            value={kindFilter}
            onChange={(e) => setKindFilter(e.target.value as "all" | BlockKind)}
          >
            <option value="all">모든 블록 종류</option>
            {(["trigger", "model", "tool", "knowledge", "guard", "channel"] as BlockKind[]).map((k) => (
              <option key={k} value={k}>
                {KIND_LABELS[k]}
              </option>
            ))}
          </select>

          <select
            className="dd-select"
            style={{ width: "auto" }}
            aria-label="마켓 출처 필터"
            value={marketScope}
            onChange={(e) => setMarketScope(e.target.value as "all" | "official" | "custom")}
          >
            <option value="all">전체 마켓</option>
            <option value="official">공식 마켓</option>
            <option value="custom">사용자 지정 마켓 ({customMarkets.length})</option>
          </select>
        </div>

        {/* Filter Chips & Clearable Slot Chip */}
        <div className="dd-row" style={{ gap: 8 }}>
          {slotFilter && (
            <span
              data-testid="market-slot-chip"
              className="dd-badge dd-badge--attention"
              style={{ gap: 6 }}
            >
              <span>자리 필터: {SLOT_LABELS[slotFilter]?.title || slotFilter}</span>
              <button
                type="button"
                aria-label="자리 필터 해제"
                onClick={() => {
                  setSlotFilter(undefined);
                  onClearSlotFilter?.();
                }}
                style={{
                  background: "none",
                  border: "none",
                  cursor: "pointer",
                  color: "inherit",
                  fontWeight: 700,
                  padding: "0 4px",
                }}
              >
                ×
              </button>
            </span>
          )}

          {[
            { active: noNetwork, toggle: () => setNoNetwork((v) => !v), label: "인터넷 접속 없음" },
            { active: noPayment, toggle: () => setNoPayment((v) => !v), label: "결제 다루지 않음" },
            {
              active: noExternalOperator,
              toggle: () => setNoExternalOperator((v) => !v),
              label: "바깥 운영자 없음",
            },
            { active: minRatings10, toggle: () => setMinRatings10((v) => !v), label: "평가 10건 이상" },
          ].map((chip) => (
            <button
              key={chip.label}
              type="button"
              aria-pressed={chip.active}
              className={`dd-btn ${chip.active ? "dd-btn--secondary" : "dd-btn--ghost"} dd-btn--sm`}
              style={{
                borderColor: chip.active ? "var(--border-focus)" : "var(--border-default)",
              }}
              onClick={chip.toggle}
            >
              {chip.label}
            </button>
          ))}

          {activeTab === "browse" && (
            <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 13, marginLeft: "auto" }}>
              <input
                type="checkbox"
                checked={includeDeprecated}
                onChange={(e) => setIncludeDeprecated(e.target.checked)}
              />
              <span>더 이상 지원 안 함 포함</span>
            </label>
          )}
        </div>
      </section>

      {/* Custom Marketplaces List */}
      {customMarkets.length > 0 && (
        <section className="dd-card dd-stack dd-stack--sm">
          <h2 style={{ margin: 0, fontSize: 17 }}>연결된 사용자 지정 마켓</h2>
          {customMarkets.map((cm) => {
            const cmKey = cm.id || cm.name;
            return (
              <div key={cmKey} className="dd-row dd-row--between">
                <div>
                  <strong>{cm.name}</strong> <span className="dd-help">{cm.url}</span>
                  <div className="dd-help dd-mono">
                    Ed25519: {cm.public_key_hex.slice(0, 12)}...
                    {cm.fingerprint_hex ? ` · 지문: ${cm.fingerprint_hex.slice(0, 12)}...` : ""}
                    {cm.last_synced_at ? ` · 최근 동기화: ${formatDateYmd(cm.last_synced_at) || cm.last_synced_at}` : ""}
                  </div>
                </div>
                {isInstAdmin && (
                  <div className="dd-row" style={{ gap: 8 }}>
                    {onSyncCustomMarket && (
                      <button
                        type="button"
                        className="dd-btn dd-btn--secondary dd-btn--sm"
                        disabled={syncingMarketName === cm.name}
                        onClick={async () => {
                          setSyncingMarketName(cm.name);
                          try {
                            await onSyncCustomMarket(cm.name);
                          } finally {
                            setSyncingMarketName(null);
                          }
                        }}
                      >
                        {syncingMarketName === cm.name ? "동기화 중..." : "지금 동기화"}
                      </button>
                    )}
                    {onRemoveCustomMarket && (
                      <button
                        type="button"
                        className="dd-btn dd-btn--danger-outline dd-btn--sm"
                        onClick={async () => {
                          setRemovingMarketId(cmKey);
                          try {
                            await onRemoveCustomMarket(cm);
                          } catch (err) {
                            if (!(err instanceof ReauthCancelledError)) {
                              // Toast handled by App
                            }
                          } finally {
                            setRemovingMarketId(null);
                          }
                        }}
                        disabled={removingMarketId === cmKey}
                        aria-label={`${cm.name} 사용자 지정 마켓 삭제`}
                      >
                        <TrashIcon size={14} />
                        <span>{removingMarketId === cmKey ? "삭제 중..." : "삭제"}</span>
                      </button>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </section>
      )}

      {/* Plugin Cards */}
      {displayedPlugins.length === 0 ? (
        <section className="dd-card">
          <p className="dd-card__desc">
            {activeTab === "installed"
              ? "설치된 Plugin이 없어요. 둘러보기 탭에서 필요한 Plugin을 찾아보세요."
              : "조건에 맞는 Plugin이 없어요. 검색어나 필터를 바꿔 보세요."}
          </p>
        </section>
      ) : (
        <section className="dd-grid dd-grid--2" aria-label="Plugin 목록">
          {displayedPlugins.map((plugin) => {
            const { revoked, suspended, deprecated } = getPluginStatusFlags(plugin);
            const canonical = formatCanonicalId(plugin);
            const verifiedYmd = formatDateYmd(plugin.verified_at || plugin.verification_report?.verified_at);
            const topRiskPerms = sortPermissionsByRisk(plugin.permissions).slice(0, 2);

            return (
              <article key={canonical} className="dd-card dd-stack">
                {/* Action banner for revoked/suspended inside Installed tab */}
                {activeTab === "installed" && (revoked || suspended) && (
                  <div
                    role="alert"
                    style={{
                      padding: "var(--space-2) var(--space-3)",
                      borderRadius: "var(--radius-sm)",
                      background: revoked ? "var(--status-danger-bg-subtle)" : "var(--status-warning-bg-subtle)",
                      color: revoked ? "var(--status-danger-text)" : "var(--status-warning-text)",
                      fontSize: 13,
                      fontWeight: 600,
                    }}
                  >
                    {revoked
                      ? "회수됨 — 즉시 제거하거나 대체 Plugin으로 교체해 주세요."
                      : "잠시 사용 중지 — 문제가 해결될 때까지 이 Plugin의 실행이 멈춰 있어요."}
                    {plugin.revocation_reason ? ` (${plugin.revocation_reason})` : ""}
                  </div>
                )}

                <div className="dd-row dd-row--between" style={{ alignItems: "flex-start" }}>
                  <div>
                    <h2 className="dd-card__title" style={{ marginBottom: 2 }}>
                      {plugin.name}{" "}
                      <span className="dd-help" style={{ fontWeight: 500 }}>
                        v{plugin.version}
                      </span>
                    </h2>
                    <div className="dd-help dd-mono" style={{ fontSize: 12 }}>
                      {canonical}
                    </div>
                    <div className="dd-help">
                      {plugin.publisher}
                    </div>
                  </div>
                  <div className="dd-row" style={{ gap: 6 }}>
                    <StatusBadge
                      variant={plugin.is_official === false ? "warning" : "info"}
                      label={plugin.is_official === false ? `사용자 지정: ${plugin.market_name || "커스텀"}` : "공식 마켓"}
                    />
                    {revoked && <StatusBadge variant="danger" label="회수됨" icon="danger" />}
                    {!revoked && suspended && <StatusBadge variant="warning" label="잠시 사용 중지" icon="warn" />}
                    {!revoked && !suspended && deprecated && (
                      <StatusBadge variant="neutral" label="더 이상 지원 안 함" icon="info" />
                    )}
                    {plugin.installed && <StatusBadge variant="success" label="설치됨" icon="check" />}
                  </div>
                </div>

                <p className="dd-card__desc">{plugin.description}</p>

                {/* Verification & Risk Badges */}
                <div className="dd-row" style={{ gap: 6 }}>
                  <StatusBadge
                    variant={plugin.verification_status === "passed" ? "success" : "warning"}
                    label={
                      plugin.verification_status === "passed"
                        ? verifiedYmd
                          ? `검사 통과 · ${verifiedYmd}`
                          : "검사 통과"
                        : "주의 필요"
                    }
                    icon="shield"
                  />
                  {plugin.has_external_operator && (
                    <StatusBadge variant="warning" label="바깥 운영자 있음" icon="warn" />
                  )}
                  {plugin.has_payment && <StatusBadge variant="danger" label="결제 다룸" icon="warn" />}
                  {plugin.available_update && (
                    <StatusBadge variant="attention" label={`업데이트 v${plugin.available_update.target_version}`} />
                  )}
                </div>

                {/* Top 1-2 Highest-Risk Permissions */}
                {topRiskPerms.length > 0 && (
                  <div className="dd-stack" style={{ gap: 4 }}>
                    <span className="dd-help" style={{ fontWeight: 600 }}>주요 요청 권한:</span>
                    <div className="dd-row" style={{ gap: 6 }}>
                      {topRiskPerms.map((perm, idx) => (
                        <span key={idx} className="dd-pill-mini">
                          {perm.name} ({riskLabelKo(inferRiskLevel(perm))})
                        </span>
                      ))}
                    </div>
                  </div>
                )}

                {/* Ratings & Actions */}
                <div className="dd-row dd-row--between">
                  <div className="dd-row" style={{ gap: 6 }}>
                    <StarIcon size={16} style={{ color: "var(--color-primary-600)" }} />
                    {plugin.rating_count === 0 ? (
                      <span className="dd-help" style={{ fontWeight: 600 }}>
                        아직 평가 없음
                      </span>
                    ) : (
                      <>
                        <strong>{plugin.rating_average.toFixed(1)}</strong>
                        <span className="dd-help">({plugin.rating_count}건)</span>
                        {plugin.rating_count < 10 && <span className="dd-help">· 평가가 아직 적어요</span>}
                      </>
                    )}
                  </div>

                  <div className="dd-row" style={{ gap: 6 }}>
                    {plugin.installed && (
                      <button
                        type="button"
                        className="dd-btn dd-btn--ghost dd-btn--sm"
                        onClick={() => void openUninstallImpactModal(plugin)}
                      >
                        제거
                      </button>
                    )}
                    <button
                      type="button"
                      className="dd-btn dd-btn--secondary dd-btn--sm"
                      onClick={() => openPluginDetail(plugin)}
                    >
                      {revoked || suspended
                        ? "상세 보기"
                        : plugin.installed
                          ? "관리·권한·평가"
                          : "권한 보고 설치"}
                    </button>
                  </div>
                </div>
              </article>
            );
          })}
        </section>
      )}

      {/* =====================================================================
          Plugin Detail Modal — Fixed 8-Section Platform Order (F-640 / F-627)
          ===================================================================== */}
      {selectedPlugin && (() => {
        const { revoked, suspended, deprecated } = getPluginStatusFlags(selectedPlugin);
        const canonical = formatCanonicalId(selectedPlugin);
        const publishedYmd = formatDateYmd(selectedPlugin.published_at);
        const verifiedYmd = formatDateYmd(
          selectedPlugin.verified_at || selectedPlugin.verification_report?.verified_at
        );
        const sortedPerms = sortPermissionsByRisk(selectedPlugin.permissions);
        const requiredPerms = sortedPerms.filter((p) => p.required);
        const optionalPerms = sortedPerms.filter((p) => !p.required);
        const verificationSections = buildVerificationSections(selectedPlugin);
        const dist = buildRatingDistribution(selectedPlugin);
        const totalDistCount = Math.max(
          selectedPlugin.rating_count,
          Object.values(dist).reduce((a, b) => a + b, 0)
        );
        const blockedNoIso = pluginBlockedByNoIsolation(selectedPlugin, noIsolation);
        const conflict = selectedPlugin.similar_installed_conflict;
        const installDisabledReason = revoked
          ? "회수됨 상태의 Plugin은 설치할 수 없어요."
          : suspended
            ? "잠시 사용 중지 상태의 Plugin은 설치할 수 없어요."
            : conflict
              ? "이미 설치된 비슷한 Plugin과 충돌 위험이 있어 설치를 막았어요."
              : blockedNoIso
                ? "이 설치본에는 격리 공간이 없어 이 Plugin을 쓸 수 없다"
                : null;

        const boundIds = selectedPlugin.installed_agent_ids ?? [];
        const boundAgents = agents.filter((ag) => boundIds.includes(ag.id));

        const filteredReviews = [...(selectedPlugin.reviews ?? [])]
          .filter((r) => (reviewScoreFilter > 0 ? r.score === reviewScoreFilter : true))
          .filter((r) => (reviewVersionOnly ? !r.version || r.version === selectedPlugin.version : true))
          .sort((a, b) => {
            if (reviewSort === "high") return b.score - a.score;
            if (reviewSort === "low") return a.score - b.score;
            return new Date(b.created_at).getTime() - new Date(a.created_at).getTime();
          });

        return (
          <div className="dd-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="plugin-modal-title">
            <div className="dd-modal dd-modal--wide dd-stack" data-testid="plugin-detail-modal">
              {/* SECTION 1: HEAD */}
              <section data-testid="plugin-section-head" className="dd-stack dd-stack--sm">
                <div className="dd-row dd-row--between" style={{ alignItems: "flex-start" }}>
                  <div>
                    <div className="dd-row" style={{ gap: 8, flexWrap: "wrap" }}>
                      <h2 id="plugin-modal-title" style={{ margin: 0, fontSize: 22 }}>
                        {selectedPlugin.name} v{selectedPlugin.version}
                      </h2>
                      {selectedPlugin.is_preview && <StatusBadge variant="attention" label="미리보기" />}
                      {revoked && <StatusBadge variant="danger" label="회수됨" icon="danger" />}
                      {!revoked && suspended && <StatusBadge variant="warning" label="잠시 사용 중지" icon="warn" />}
                      {!revoked && !suspended && deprecated && (
                        <StatusBadge variant="neutral" label="더 이상 지원 안 함" icon="info" />
                      )}
                    </div>
                    <div className="dd-help dd-mono" style={{ marginTop: 4 }}>
                      {canonical} · 라이선스: {selectedPlugin.license || "명시 없음"}
                      {publishedYmd ? ` · 공개일: ${publishedYmd}` : ""}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="dd-btn dd-btn--ghost"
                    onClick={() => {
                      setSelectedPluginId(null);
                      setModalError(null);
                    }}
                  >
                    닫기
                  </button>
                </div>

                {/* Custom Market Platform Notice (F-663) */}
                {selectedPlugin.is_official === false && (
                  <div
                    className="dd-card"
                    style={{
                      padding: "var(--space-3) var(--space-4)",
                      background: "var(--status-warning-bg-subtle)",
                      color: "var(--status-warning-text)",
                      fontSize: 13,
                      fontWeight: 600,
                    }}
                  >
                    {selectedPlugin.custom_market_notice ||
                      `사용자 지정 마켓(${selectedPlugin.market_name || "custom"}): Ed25519 서명과 자동 검사만 확인하며 DuckDuck의 사람 검토는 없다.`}
                  </div>
                )}

                {/* OD-153 Name/ID Collision Banner */}
                {conflict && (
                  <div
                    role="alert"
                    data-testid="plugin-collision-banner"
                    className="dd-card"
                    style={{
                      padding: "var(--space-3) var(--space-4)",
                      background: "var(--status-danger-bg-subtle)",
                      color: "var(--status-danger-text)",
                      fontSize: 14,
                      fontWeight: 600,
                    }}
                  >
                    이름·식별자 충돌 경고 (OD-153):{" "}
                    {typeof conflict === "string"
                      ? conflict
                      : `이미 설치된 "${conflict.conflicting_name}" (${conflict.conflicting_plugin_id})과 혼동 위험이 있어 설치가 비활성화됐어요.`}
                  </div>
                )}

                {/* No-isolation block banner */}
                {blockedNoIso && (
                  <div
                    role="alert"
                    data-testid="plugin-no-isolation-block"
                    className="dd-card"
                    style={{
                      padding: "var(--space-3) var(--space-4)",
                      background: "var(--status-danger-bg-subtle)",
                      color: "var(--status-danger-text)",
                      fontSize: 14,
                      fontWeight: 600,
                    }}
                  >
                    이 설치본에는 격리 공간이 없어 이 Plugin을 쓸 수 없다
                  </div>
                )}
              </section>

              {/* SECTION 2: WHAT IT DOES (Publisher Description Clearly Separated) */}
              <section
                data-testid="plugin-section-what-it-does"
                className="dd-card dd-card--sunken dd-stack dd-stack--sm"
                style={{ padding: "var(--space-4)" }}
              >
                <div className="dd-row dd-row--between">
                  <strong style={{ fontSize: 15 }}>무엇을 하는 Plugin인가요</strong>
                  <StatusBadge variant="neutral" label="만든 사람의 설명" icon="info" />
                </div>
                <p style={{ margin: 0, fontSize: 15 }}>{selectedPlugin.description}</p>
                {selectedPlugin.flow_summary && (
                  <div className="dd-help">흐름: {selectedPlugin.flow_summary}</div>
                )}
                <div className="dd-row" style={{ gap: 6 }}>
                  {selectedPlugin.blocks.map((blk, i) => (
                    <span key={i} className="dd-pill-mini">
                      {KIND_LABELS[blk.kind]} ({SLOT_LABELS[blk.slot]?.title || blk.slot}): {blk.name}
                    </span>
                  ))}
                </div>
              </section>

              {/* SECTION 3: PLATFORM PERMISSION SUMMARY (Risk-Sorted, Never Collapsed) */}
              <section
                data-testid="plugin-section-permissions"
                className="dd-card dd-stack dd-stack--sm"
                style={{ padding: "var(--space-4)" }}
              >
                <div className="dd-row dd-row--between">
                  <strong style={{ fontSize: 15 }}>플랫폼 권한 요약 (위험도 순 · 펼침 고정)</strong>
                  <StatusBadge variant="info" label="DuckDuck 플랫폼 분석" icon="shield" />
                </div>

                {sortedPerms.length === 0 ? (
                  <p className="dd-help" style={{ margin: 0 }}>
                    별도의 민감 권한을 요청하지 않아요.
                  </p>
                ) : (
                  sortedPerms.map((perm, idx) => {
                    const risk = inferRiskLevel(perm);
                    return (
                      <div
                        key={perm.id || `${perm.name}-${idx}`}
                        className="dd-card dd-card--sunken dd-stack"
                        style={{ padding: "var(--space-3)", gap: 4 }}
                      >
                        <div className="dd-row dd-row--between">
                          <strong>{perm.name}</strong>
                          <div className="dd-row" style={{ gap: 6 }}>
                            <StatusBadge
                              variant={risk === "critical" || risk === "high" ? "danger" : risk === "medium" ? "warning" : "neutral"}
                              label={riskLabelKo(risk)}
                            />
                            <StatusBadge
                              variant={perm.required ? "attention" : "neutral"}
                              label={perm.required ? "꼭 필요해요" : "선택 권한"}
                              icon="shield"
                            />
                          </div>
                        </div>
                        <div className="dd-help">{perm.description}</div>
                        {perm.reason && (
                          <div className="dd-help" style={{ fontStyle: "italic" }}>
                            [만든 사람의 설명] {perm.reason}
                          </div>
                        )}
                      </div>
                    );
                  })
                )}
              </section>

              {/* SECTION 4: CONNECTIONS & SCOPES */}
              <section
                data-testid="plugin-section-connections"
                className="dd-card dd-card--sunken dd-stack dd-stack--sm"
                style={{ padding: "var(--space-4)" }}
              >
                <strong style={{ fontSize: 15 }}>외부 서비스 연결 및 허용 범위</strong>
                {selectedPlugin.unofficial_service_notice && (
                  <div
                    style={{
                      padding: "var(--space-2) var(--space-3)",
                      borderRadius: "var(--radius-sm)",
                      background: "var(--status-warning-bg-subtle)",
                      color: "var(--status-warning-text)",
                      fontSize: 13,
                      fontWeight: 600,
                    }}
                  >
                    {typeof selectedPlugin.unofficial_service_notice === "string"
                      ? selectedPlugin.unofficial_service_notice
                      : "이 Plugin은 그 서비스가 만든 것이 아니다."}
                  </div>
                )}
                {selectedPlugin.connections && selectedPlugin.connections.length > 0 ? (
                  selectedPlugin.connections.map((c, idx) => (
                    <div key={idx} className="dd-help">
                      • <strong>{c.service_name}</strong> ({c.required ? "필수" : "선택"}) — 요청 범위:{" "}
                      {(c.scopes ?? ["read_only"]).join(", ")}
                    </div>
                  ))
                ) : (
                  <p className="dd-help" style={{ margin: 0 }}>
                    추가 외부 계정 연결이 필요하지 않아요.
                  </p>
                )}
              </section>

              {/* SECTION 5: DATA HANDLING */}
              <section
                data-testid="plugin-section-data-handling"
                className="dd-card dd-card--sunken dd-stack dd-stack--sm"
                style={{ padding: "var(--space-4)" }}
              >
                <strong style={{ fontSize: 15 }}>데이터 처리 안내</strong>
                <p style={{ margin: 0, fontSize: 14 }}>
                  {selectedPlugin.data_handling || "선언된 범위 밖으로 개인 데이터를 보내지 않아요."}
                </p>
                {selectedPlugin.privacy_policy_url && (
                  <div className="dd-help">
                    개인정보 처리방침 주소:{" "}
                    <code className="dd-mono" style={{ wordBreak: "break-all" }}>
                      {selectedPlugin.privacy_policy_url}
                    </code>
                  </div>
                )}
                <div style={{ fontSize: 13, fontWeight: 600, color: "var(--status-warning-text)" }}>
                  보낸 데이터는 DuckDuck이 지울 수 없다.
                </div>
              </section>

              {/* SECTION 6: VERIFICATION REPORT (Strictly ABOVE Ratings!) */}
              <section
                data-testid="plugin-section-verification"
                className="dd-card dd-stack dd-stack--sm"
                style={{ padding: "var(--space-4)" }}
              >
                <div className="dd-row dd-row--between">
                  <strong style={{ fontSize: 15 }}>
                    자동 검사 완료{verifiedYmd ? ` · ${verifiedYmd}` : ""}
                  </strong>
                  <StatusBadge
                    variant={selectedPlugin.verification_status === "passed" ? "success" : "warning"}
                    label={
                      selectedPlugin.verification_status === "passed"
                        ? verifiedYmd
                          ? `검사 통과 · ${verifiedYmd}`
                          : "검사 통과"
                        : "주의 필요"
                    }
                    icon="shield"
                  />
                </div>
                {selectedPlugin.verification_summary && (
                  <div className="dd-help">{selectedPlugin.verification_summary}</div>
                )}

                <div className="dd-stack dd-stack--sm">
                  <div className="dd-help" style={{ fontWeight: 700 }}>검사한 것 (자동 검사 8항목 요약)</div>
                  <div className="dd-grid dd-grid--2" style={{ gap: 8 }}>
                    {verificationSections.map((sec, idx) => (
                      <div
                        key={idx}
                        className="dd-card dd-card--sunken"
                        style={{ padding: "var(--space-2) var(--space-3)" }}
                      >
                        <div className="dd-row dd-row--between" style={{ fontSize: 13 }}>
                          <strong>{sec.title}</strong>
                          <span className="dd-pill-mini">{sec.status}</span>
                        </div>
                        <div className="dd-help" style={{ marginTop: 4 }}>
                          {sec.detail}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </section>

              {/* GRANULAR CONSENT & INSTALL / PER-AGENT CONSENT MANAGEMENT (F-650, F-651) */}
              <section
                data-testid="plugin-section-install-consent"
                className="dd-card dd-stack dd-stack--sm"
                style={{ padding: "var(--space-4)", borderColor: "var(--color-primary-500)" }}
              >
                <strong style={{ fontSize: 16 }}>설치 및 권한 동의 관리</strong>

                {/* Dependencies list */}
                {selectedPlugin.dependencies && selectedPlugin.dependencies.length > 0 && (
                  <div className="dd-card dd-card--sunken" style={{ padding: "var(--space-3)" }}>
                    <strong style={{ fontSize: 13 }}>함께 필요한 Plugin (의존성)</strong>
                    <div className="dd-stack" style={{ gap: 4, marginTop: 4 }}>
                      {selectedPlugin.dependencies.map((dep, i) => (
                        <div key={i} className="dd-help">
                          • {dep.name || dep.plugin_id} {dep.version ? `v${dep.version}` : ""}{" "}
                          {dep.installed ? "(이미 설치됨)" : "(설치 시 함께 확인 필요)"}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Post-install CTA */}
                {postInstallPluginName && (
                  <div
                    data-testid="post-install-cta"
                    className="dd-card dd-row dd-row--between"
                    style={{
                      padding: "var(--space-3) var(--space-4)",
                      background: "var(--status-success-bg-subtle)",
                      color: "var(--status-success-text)",
                    }}
                  >
                    <span style={{ fontWeight: 600 }}>
                      &quot;{postInstallPluginName}&quot; 설치가 끝났어요!
                    </span>
                    {onGoAssembly && (
                      <button
                        type="button"
                        className="dd-btn dd-btn--primary dd-btn--sm"
                        onClick={() => onGoAssembly(targetAgentId || agents[0]?.id)}
                      >
                        조립 화면에서 꽂기
                      </button>
                    )}
                  </div>
                )}

                {/* Existing per-agent consents with Revoke without Uninstall (F-651) */}
                {selectedPlugin.installed && boundAgents.length > 0 && (
                  <div className="dd-stack dd-stack--sm">
                    <span className="dd-help" style={{ fontWeight: 700 }}>
                      현재 연결된 에이전트별 권한 (제거하지 않고 권한만 철회할 수 있어요)
                    </span>
                    {boundAgents.map((ag) => {
                      const existingOpt =
                        selectedPlugin.consents_by_agent?.[ag.id]?.granted_optional_perms ?? [];
                      const isEditing = editingConsentAgentId === ag.id;
                      return (
                        <div
                          key={ag.id}
                          className="dd-card dd-card--sunken dd-stack dd-stack--sm"
                          style={{ padding: "var(--space-3)" }}
                        >
                          <div className="dd-row dd-row--between">
                            <div>
                              <strong>{ag.name}</strong>
                              <div className="dd-help">
                                허용된 선택 권한:{" "}
                                {existingOpt.length > 0 ? existingOpt.join(", ") : "없음 (필수 권한만 허용)"}
                              </div>
                            </div>
                            <div className="dd-row" style={{ gap: 6 }}>
                              {onSavePluginConsent && optionalPerms.length > 0 && (
                                <button
                                  type="button"
                                  className="dd-btn dd-btn--secondary dd-btn--sm"
                                  onClick={() => {
                                    if (isEditing) {
                                      setEditingConsentAgentId(null);
                                    } else {
                                      setEditingConsentAgentId(ag.id);
                                      setDraftAgentOptionalPerms(existingOpt);
                                    }
                                  }}
                                >
                                  {isEditing ? "닫기" : "선택 권한 조정"}
                                </button>
                              )}
                              {onRevokePluginConsent && (
                                <button
                                  type="button"
                                  className="dd-btn dd-btn--danger-outline dd-btn--sm"
                                  disabled={busy}
                                  onClick={() => void handleRevokeAgentConsent(ag.id)}
                                >
                                  권한 철회
                                </button>
                              )}
                            </div>
                          </div>

                          {isEditing && (
                            <div className="dd-stack dd-stack--sm" style={{ paddingTop: 6 }}>
                              {optionalPerms.map((perm, idx) => {
                                const permKey = perm.id || perm.name;
                                const checked = draftAgentOptionalPerms.includes(permKey);
                                return (
                                  <label
                                    key={idx}
                                    style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 14, cursor: "pointer" }}
                                  >
                                    <input
                                      type="checkbox"
                                      checked={checked}
                                      onChange={(e) => {
                                        if (e.target.checked) {
                                          setDraftAgentOptionalPerms((prev) => [...prev, permKey]);
                                        } else {
                                          setDraftAgentOptionalPerms((prev) => prev.filter((x) => x !== permKey));
                                        }
                                      }}
                                    />
                                    <span>{perm.name}</span>
                                  </label>
                                );
                              })}
                              <div className="dd-row" style={{ justifyContent: "flex-end" }}>
                                <button
                                  type="button"
                                  className="dd-btn dd-btn--primary dd-btn--sm"
                                  disabled={busy}
                                  onClick={() => void handleSaveAgentConsent(ag.id)}
                                >
                                  권한 변경 저장
                                </button>
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}

                {/* Install / Bind Form (Allowed even with 0 agents!) */}
                {!installDisabledReason ? (
                  <div className="dd-stack dd-stack--sm">
                    <div className="dd-field">
                      <label htmlFor="install-agent-select" className="dd-label">
                        어느 에이전트에 연결할까요? (에이전트가 없어도 작업 공간에 먼저 설치할 수 있어요)
                      </label>
                      <select
                        id="install-agent-select"
                        className="dd-select"
                        value={targetAgentId}
                        onChange={(e) => setTargetAgentId(e.target.value)}
                      >
                        <option value="">작업 공간에만 설치 (에이전트는 나중에 연결)</option>
                        {agents.map((ag) => (
                          <option key={ag.id} value={ag.id}>
                            {ag.name}
                            {boundIds.includes(ag.id) ? " (이미 연결됨)" : ""}
                          </option>
                        ))}
                      </select>
                    </div>

                    {/* Optional Permissions — Individually selectable, UNCHECKED by default, no bulk-consent button */}
                    {optionalPerms.length > 0 && (
                      <fieldset
                        className="dd-card dd-card--sunken dd-stack dd-stack--sm"
                        style={{ padding: "var(--space-3)", border: "1px solid var(--border-default)", margin: 0 }}
                      >
                        <legend style={{ fontWeight: 700, fontSize: 14, padding: "0 4px" }}>
                          선택 권한 (기본 꺼짐 · 필요한 것만 골라 켜세요)
                        </legend>
                        {optionalPerms.map((perm, idx) => {
                          const permKey = perm.id || perm.name;
                          const checked = grantedOptionalPerms.includes(permKey);
                          return (
                            <label
                              key={permKey + idx}
                              style={{ display: "flex", alignItems: "flex-start", gap: 8, fontSize: 14, cursor: "pointer" }}
                            >
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={(e) => {
                                  if (e.target.checked) {
                                    setGrantedOptionalPerms((prev) => [...prev, permKey]);
                                  } else {
                                    setGrantedOptionalPerms((prev) => prev.filter((x) => x !== permKey));
                                  }
                                }}
                                style={{ width: 18, height: 18, marginTop: 2, accentColor: "var(--color-primary-600)" }}
                              />
                              <span>
                                <strong>{perm.name}</strong> — <span className="dd-help">{perm.description}</span>
                              </span>
                            </label>
                          );
                        })}
                      </fieldset>
                    )}

                    {/* Narrowest-default connection scope picker */}
                    {selectedPlugin.connections && selectedPlugin.connections.length > 0 && (
                      <fieldset
                        className="dd-card dd-card--sunken dd-stack dd-stack--sm"
                        style={{ padding: "var(--space-3)", border: "1px solid var(--border-default)", margin: 0 }}
                      >
                        <legend style={{ fontWeight: 700, fontSize: 14, padding: "0 4px" }}>
                          외부 연결 허용 범위 (가장 좁은 읽기 전용이 기본)
                        </legend>
                        {(["read_only", "write", "act_on_behalf"] as const).map((sc) => (
                          <label key={sc} style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 14 }}>
                            <input
                              type="checkbox"
                              checked={selectedConnScopes.includes(sc)}
                              onChange={(e) => {
                                if (e.target.checked) {
                                  setSelectedConnScopes((prev) => [...prev, sc]);
                                } else {
                                  const next = selectedConnScopes.filter((x) => x !== sc);
                                  setSelectedConnScopes(next.length > 0 ? next : ["read_only"]);
                                }
                              }}
                            />
                            <span>
                              {sc === "read_only"
                                ? "읽기 전용 (read_only)"
                                : sc === "write"
                                  ? "쓰기 (write)"
                                  : "대신 행동하기 (act_on_behalf)"}
                            </span>
                          </label>
                        ))}
                      </fieldset>
                    )}

                    <label style={{ display: "flex", alignItems: "flex-start", gap: 10, cursor: "pointer", minHeight: 44 }}>
                      <input
                        id="plugin-required-consent"
                        type="checkbox"
                        checked={requiredConsented}
                        onChange={(e) => setRequiredConsented(e.target.checked)}
                        style={{ width: 20, height: 20, marginTop: 2, accentColor: "var(--color-primary-600)" }}
                      />
                      <span>
                        위 필수 권한({requiredPerms.length}개)과 자동 검사 결과를 확인했고 설치에 동의해요. 권한은 설치한
                        Plugin 관리 화면에서 언제든 끌 수 있어요.
                      </span>
                    </label>

                    <div className="dd-row" style={{ justifyContent: "flex-end" }}>
                      <button
                        type="button"
                        className="dd-btn dd-btn--primary"
                        disabled={!requiredConsented || busy}
                        onClick={() => void handleConfirmInstall()}
                      >
                        <ShieldIcon size={16} />
                        <span>
                          {busy
                            ? "설치 중..."
                            : selectedPlugin.installed
                              ? "동의하고 연결/업데이트하기"
                              : "동의하고 설치하기"}
                        </span>
                      </button>
                    </div>
                  </div>
                ) : (
                  <p className="dd-help" style={{ margin: 0, color: "var(--status-danger-text)", fontWeight: 600 }}>
                    {installDisabledReason}
                  </p>
                )}
              </section>

              {modalError && (
                <p role="alert" style={{ margin: 0, color: "var(--status-danger-text)", fontSize: 14, fontWeight: 600 }}>
                  {modalError}
                </p>
              )}

              {/* SECTION 7: RATINGS & REVIEWS (Always BELOW Verification Report!) */}
              <section
                data-testid="plugin-section-ratings"
                className="dd-card dd-stack dd-stack--sm"
                style={{ padding: "var(--space-4)" }}
              >
                <div className="dd-row dd-row--between">
                  <h3 style={{ margin: 0, fontSize: 17 }}>
                    평가와 후기{" "}
                    {selectedPlugin.rating_count === 0
                      ? "(아직 평가 없음)"
                      : `(${selectedPlugin.rating_average.toFixed(1)} · ${selectedPlugin.rating_count}건)`}
                  </h3>
                  {selectedPlugin.rating_count > 0 && selectedPlugin.rating_count < 10 && (
                    <StatusBadge variant="neutral" label="평가가 아직 적어요" icon="info" />
                  )}
                </div>

                {selectedPlugin.major_change_in_version && (
                  <div
                    className="dd-card"
                    style={{
                      padding: "var(--space-2) var(--space-3)",
                      background: "var(--status-warning-bg-subtle)",
                      color: "var(--status-warning-text)",
                      fontSize: 13,
                      fontWeight: 600,
                    }}
                  >
                    이 버전부터 크게 바뀌었다 (v{selectedPlugin.major_change_version || selectedPlugin.version}). 이전
                    버전의 평가와 현재 버전의 평가를 구분해 확인해 주세요.
                  </div>
                )}

                {selectedPlugin.rating_count === 0 ? (
                  <p className="dd-help" style={{ margin: 0 }} data-testid="plugin-no-ratings-label">
                    아직 평가 없음 — 이 Plugin을 설치하고 실행해 본 뒤 첫 번째 평가를 남길 수 있어요.
                  </p>
                ) : (
                  <div className="dd-grid dd-grid--2">
                    {/* 1-5 Star Distribution Bars with WCAG aria-label */}
                    <div className="dd-stack" style={{ gap: 6 }} aria-label="별점 분포">
                      {[5, 4, 3, 2, 1].map((star) => {
                        const count = dist[star] ?? 0;
                        const pct = totalDistCount > 0 ? Math.round((count / totalDistCount) * 100) : 0;
                        return (
                          <div
                            key={star}
                            className="dd-row"
                            style={{ gap: 8, fontSize: 13 }}
                            role="meter"
                            aria-label={`${star}점 ${count}건 (${pct}%)`}
                            aria-valuenow={pct}
                            aria-valuemin={0}
                            aria-valuemax={100}
                          >
                            <span style={{ minWidth: 34 }}>{star}점</span>
                            <div
                              style={{
                                flex: 1,
                                height: 10,
                                borderRadius: "var(--radius-full)",
                                background: "var(--bg-sunken)",
                                overflow: "hidden",
                              }}
                            >
                              <div
                                style={{
                                  width: `${pct}%`,
                                  height: "100%",
                                  background: "var(--color-primary-500)",
                                }}
                              />
                            </div>
                            <span className="dd-help" style={{ minWidth: 46, textAlign: "right" }}>
                              {count}건
                            </span>
                          </div>
                        );
                      })}
                    </div>

                    {/* Current Version vs Overall Breakdown */}
                    <div className="dd-card dd-card--sunken dd-stack dd-stack--sm" style={{ padding: "var(--space-3)" }}>
                      <div style={{ fontSize: 14 }}>
                        <strong>전체 버전 평균:</strong> {selectedPlugin.rating_average.toFixed(1)} ({selectedPlugin.rating_count}건)
                      </div>
                      <div style={{ fontSize: 14 }}>
                        <strong>현재 버전(v{selectedPlugin.version}):</strong>{" "}
                        {selectedPlugin.current_version_rating_count && selectedPlugin.current_version_rating_count > 0
                          ? `${(selectedPlugin.current_version_rating_average ?? selectedPlugin.rating_average).toFixed(1)} (${selectedPlugin.current_version_rating_count}건)`
                          : "아직 평가 없음"}
                      </div>
                    </div>
                  </div>
                )}

                {/* Rating Submit Form + Eligibility Hint */}
                <form onSubmit={handleSubmitRate} className="dd-stack dd-stack--sm" style={{ paddingTop: 6 }}>
                  {eligibility && !eligibility.eligible && (
                    <div className="dd-help" style={{ fontWeight: 600 }}>
                      평가 작성 안내: {eligibility.reason || "이 Plugin을 설치하고 실행해 본 뒤 평가를 남길 수 있어요."}
                    </div>
                  )}
                  <div className="dd-row">
                    <label htmlFor="rate-score-select" className="dd-label">
                      별점
                    </label>
                    <select
                      id="rate-score-select"
                      className="dd-select"
                      style={{ width: "auto" }}
                      value={rateScore}
                      onChange={(e) => setRateScore(Number(e.target.value))}
                    >
                      {[5, 4, 3, 2, 1].map((s) => (
                        <option key={s} value={s}>
                          ★ {s}점
                        </option>
                      ))}
                    </select>
                    <input
                      type="text"
                      className="dd-input"
                      style={{ flex: 1 }}
                      placeholder="써 보신 소감을 짧게 남겨 주세요"
                      value={rateReview}
                      onChange={(e) => setRateReview(e.target.value)}
                    />
                    <button
                      type="submit"
                      className="dd-btn dd-btn--secondary"
                      disabled={busy || eligibility?.eligible === false}
                    >
                      평가 남기기
                    </button>
                  </div>
                </form>

                {/* Review Filters & List */}
                {(selectedPlugin.reviews?.length ?? 0) > 0 && (
                  <div className="dd-stack dd-stack--sm" style={{ paddingTop: 6 }}>
                    <div className="dd-row" style={{ gap: 8 }}>
                      <select
                        aria-label="후기 정렬"
                        className="dd-select"
                        style={{ width: "auto", minHeight: 36, padding: "4px 10px", fontSize: 13 }}
                        value={reviewSort}
                        onChange={(e) => setReviewSort(e.target.value as "recent" | "high" | "low")}
                      >
                        <option value="recent">최신순</option>
                        <option value="high">별점 높은 순</option>
                        <option value="low">별점 낮은 순</option>
                      </select>
                      <select
                        aria-label="별점 필터"
                        className="dd-select"
                        style={{ width: "auto", minHeight: 36, padding: "4px 10px", fontSize: 13 }}
                        value={reviewScoreFilter}
                        onChange={(e) => setReviewScoreFilter(Number(e.target.value))}
                      >
                        <option value={0}>모든 별점</option>
                        {[5, 4, 3, 2, 1].map((s) => (
                          <option key={s} value={s}>
                            {s}점만
                          </option>
                        ))}
                      </select>
                      <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 13 }}>
                        <input
                          type="checkbox"
                          checked={reviewVersionOnly}
                          onChange={(e) => setReviewVersionOnly(e.target.checked)}
                        />
                        <span>현재 버전(v{selectedPlugin.version})만</span>
                      </label>
                    </div>

                    {filteredReviews.map((rev, i) => {
                      const isOwn = Boolean(rev.is_own || (user?.id && rev.account_id === user.id));
                      return (
                        <div
                          key={rev.id || i}
                          className="dd-row dd-row--between"
                          style={{
                            padding: "var(--space-2) var(--space-3)",
                            borderRadius: "var(--radius-sm)",
                            background: "var(--bg-sunken)",
                          }}
                        >
                          <div className="dd-help">
                            ★ {rev.score} · <strong>{rev.author}</strong>
                            {rev.version ? ` (v${rev.version})` : ""}: &quot;{rev.review}&quot;
                          </div>
                          {isOwn && onDeleteRating && (
                            <button
                              type="button"
                              className="dd-btn dd-btn--ghost dd-btn--sm"
                              onClick={() => void onDeleteRating(selectedPlugin.id, rev.version || selectedPlugin.version)}
                            >
                              내 평가 삭제
                            </button>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </section>

              {/* SECTION 8: VERSION HISTORY & UPDATE DIFF (F-660) */}
              <section
                data-testid="plugin-section-versions"
                className="dd-card dd-card--sunken dd-stack dd-stack--sm"
                style={{ padding: "var(--space-4)" }}
              >
                <strong style={{ fontSize: 15 }}>버전 기록 및 업데이트 비교</strong>

                {selectedPlugin.available_update && (
                  <div
                    className="dd-card dd-stack dd-stack--sm"
                    style={{ padding: "var(--space-4)", borderColor: "var(--color-primary-500)" }}
                  >
                    <div className="dd-row dd-row--between">
                      <strong>
                        새 버전 v{selectedPlugin.available_update.target_version} 업데이트 가능
                      </strong>
                      {selectedPlugin.available_update.expands_permissions && (
                        <StatusBadge variant="warning" label="권한 확장 · 재동의 필요" icon="shield" />
                      )}
                    </div>

                    {/* Platform-Generated Permission & Text Diff */}
                    {selectedPlugin.available_update.permission_diff &&
                      selectedPlugin.available_update.permission_diff.length > 0 && (
                        <div className="dd-stack" style={{ gap: 4 }}>
                          <span className="dd-help" style={{ fontWeight: 700 }}>
                            플랫폼 권한 변경 비교 (DuckDuck 생성)
                          </span>
                          {selectedPlugin.available_update.permission_diff.map((d, idx) => (
                            <div
                              key={idx}
                              className={`dd-diff-line ${
                                d.kind === "added"
                                  ? "dd-diff-line--add"
                                  : d.kind === "removed"
                                    ? "dd-diff-line--remove"
                                    : "dd-diff-line--same"
                              }`}
                            >
                              <span>{d.kind === "added" ? "+" : d.kind === "removed" ? "-" : "~"}</span>
                              <span>
                                <strong>{d.name}</strong> {d.description ? `— ${d.description}` : ""}
                              </span>
                            </div>
                          ))}
                        </div>
                      )}

                    {selectedPlugin.available_update.text_diff &&
                      selectedPlugin.available_update.text_diff.length > 0 && (
                        <div className="dd-stack" style={{ gap: 4 }}>
                          <span className="dd-help" style={{ fontWeight: 700 }}>설명·항목 변경 비교</span>
                          {selectedPlugin.available_update.text_diff.map((td, idx) => (
                            <div key={idx} className="dd-help">
                              <strong>{td.field}:</strong> {td.before ?? "(없음)"} → {td.after ?? "(없음)"}
                            </div>
                          ))}
                        </div>
                      )}

                    {/* Separate Publisher Changelog */}
                    {selectedPlugin.available_update.publisher_changelog && (
                      <div className="dd-card dd-card--sunken" style={{ padding: "var(--space-3)" }}>
                        <span className="dd-help" style={{ fontWeight: 700 }}>
                          만든 사람의 변경 안내
                        </span>
                        <p style={{ margin: "4px 0 0", fontSize: 14 }}>
                          {selectedPlugin.available_update.publisher_changelog}
                        </p>
                      </div>
                    )}

                    {onUpdatePlugin && (
                      <div className="dd-row" style={{ justifyContent: "flex-end", gap: 8 }}>
                        <button
                          type="button"
                          className="dd-btn dd-btn--ghost dd-btn--sm"
                          disabled={busy}
                          onClick={() => void handleUpdatePluginAction(true)}
                        >
                          나중에 하기
                        </button>
                        <button
                          type="button"
                          className="dd-btn dd-btn--primary dd-btn--sm"
                          disabled={busy}
                          onClick={() => void handleUpdatePluginAction(false)}
                        >
                          {selectedPlugin.available_update.expands_permissions
                            ? "업데이트하고 재동의"
                            : "지금 업데이트"}
                        </button>
                      </div>
                    )}
                  </div>
                )}

                {selectedPlugin.version_history && selectedPlugin.version_history.length > 0 ? (
                  <div className="dd-stack" style={{ gap: 6 }}>
                    {selectedPlugin.version_history.map((vh, idx) => (
                      <div key={idx} className="dd-row dd-row--between dd-help">
                        <span>
                          <strong>v{vh.version}</strong>
                          {vh.summary ? ` · ${vh.summary}` : ""}
                          {vh.major_change ? " · 크게 바뀜" : ""}
                        </span>
                        <span>{formatDateYmd(vh.published_at) || ""}</span>
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="dd-help">현재 버전 v{selectedPlugin.version}</div>
                )}
              </section>
            </div>
          </div>
        );
      })()}

      {/* =====================================================================
          Uninstall Impact Modal (F-652)
          ===================================================================== */}
      {uninstallTarget && (
        <div className="dd-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="uninstall-impact-title">
          <div className="dd-modal dd-stack" data-testid="uninstall-impact-modal">
            <h2 id="uninstall-impact-title" style={{ margin: 0, fontSize: 20 }}>
              &quot;{uninstallTarget.name}&quot; 제거 영향 확인
            </h2>

            {uninstallLoadingImpact ? (
              <p className="dd-help">영향받는 에이전트와 실행 상태를 확인하고 있어요...</p>
            ) : (
              <div className="dd-stack dd-stack--sm">
                <div className="dd-card dd-card--sunken dd-stack dd-stack--sm" style={{ padding: "var(--space-4)" }}>
                  <strong>영향받는 에이전트 ({uninstallImpact?.affected_agents.length ?? 0}개)</strong>
                  {!uninstallImpact || uninstallImpact.affected_agents.length === 0 ? (
                    <div className="dd-help">현재 이 Plugin을 사용 중인 에이전트가 없어요.</div>
                  ) : (
                    uninstallImpact.affected_agents.map((ag) => (
                      <div key={ag.agent_id} className="dd-row dd-row--between" style={{ fontSize: 14 }}>
                        <span>
                          • <strong>{ag.agent_name}</strong>
                          {ag.block_names && ag.block_names.length > 0 ? ` (${ag.block_names.join(", ")})` : ""}
                        </span>
                        {ag.has_active_run && <StatusBadge variant="warning" label="실행 중" />}
                      </div>
                    ))
                  )}
                </div>

                {/* Active-run choice */}
                <fieldset
                  className="dd-card dd-card--sunken dd-stack dd-stack--sm"
                  style={{ padding: "var(--space-3)", border: "1px solid var(--border-default)", margin: 0 }}
                >
                  <legend style={{ fontWeight: 700, fontSize: 14, padding: "0 4px" }}>
                    실행 중인 작업 처리 ({uninstallImpact?.active_runs_count ?? 0}건 진행 중)
                  </legend>
                  <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 14 }}>
                    <input
                      type="radio"
                      name="uninstall-run-mode"
                      value="after_finish"
                      checked={uninstallRunMode === "after_finish"}
                      onChange={() => setUninstallRunMode("after_finish")}
                    />
                    <span>끝나면 제거 (진행 중인 실행을 안전하게 마무리한 뒤 제거)</span>
                  </label>
                  <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 14 }}>
                    <input
                      type="radio"
                      name="uninstall-run-mode"
                      value="stop_now"
                      checked={uninstallRunMode === "stop_now"}
                      onChange={() => setUninstallRunMode("stop_now")}
                    />
                    <span>지금 멈추고 제거 (진행 중인 실행을 즉시 중단하고 제거)</span>
                  </label>
                </fieldset>

                {/* Storage delete notice */}
                <div className="dd-card dd-card--sunken dd-stack dd-stack--sm" style={{ padding: "var(--space-3)" }}>
                  <div style={{ fontSize: 14 }}>
                    <strong>저장 데이터 안내:</strong>{" "}
                    {uninstallImpact?.storage_notice || "제거 시 이 Plugin이 작업 공간에 저장한 데이터가 삭제돼요."}
                  </div>
                  <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13 }}>
                    <input
                      type="checkbox"
                      checked={uninstallKeepStorage}
                      onChange={(e) => setUninstallKeepStorage(e.target.checked)}
                    />
                    <span>저장된 Plugin 데이터는 남기고 코드·연결만 제거하기</span>
                  </label>
                  {uninstallImpact?.cannot_delete_notice && (
                    <div className="dd-help">
                      <strong>지우지 못한 것 안내:</strong> {uninstallImpact.cannot_delete_notice}
                    </div>
                  )}
                </div>
              </div>
            )}

            <div className="dd-row" style={{ justifyContent: "flex-end" }}>
              <button
                type="button"
                className="dd-btn dd-btn--secondary"
                onClick={() => {
                  setUninstallTarget(null);
                  setUninstallImpact(null);
                }}
                disabled={busy}
              >
                취소
              </button>
              <button
                type="button"
                className="dd-btn dd-btn--danger"
                onClick={() => void handleConfirmUninstall()}
                disabled={busy || uninstallLoadingImpact}
              >
                {busy ? "제거 중..." : "제거 확인"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* =====================================================================
          Add Custom Marketplace Modal (F-663 — inst_admin + fingerprint_hex)
          ===================================================================== */}
      {customOpen && isInstAdmin && (
        <div className="dd-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="custom-mkt-title">
          <div className="dd-modal dd-stack">
            <h2 id="custom-mkt-title" style={{ margin: 0, fontSize: 20 }}>
              사용자 지정 마켓 추가하기
            </h2>
            <p className="dd-help" style={{ margin: 0 }}>
              <LockIcon size={14} style={{ verticalAlign: "middle" }} /> 신뢰할 수 있는 외부 마켓의 Ed25519 공개키와
              공개키 지문(SHA-256)을 등록해요. 추가할 때 본인 재확인을 거치며, 사용자 지정 마켓의 Plugin에는 DuckDuck의
              사람 검토가 없어요.
            </p>
            <form onSubmit={handleAddCustom} className="dd-stack">
              <div className="dd-field">
                <label htmlFor="cm-name" className="dd-label">
                  마켓 이름
                </label>
                <input
                  id="cm-name"
                  type="text"
                  className="dd-input"
                  value={cmName}
                  onChange={(e) => {
                    setCmName(e.target.value);
                    setCmError(null);
                  }}
                  placeholder="예: 우리 팀 내부 마켓"
                  required
                />
              </div>
              <div className="dd-field">
                <label htmlFor="cm-url" className="dd-label">
                  카탈로그 URL (HTTPS)
                </label>
                <input
                  id="cm-url"
                  type="url"
                  className="dd-input"
                  value={cmUrl}
                  onChange={(e) => {
                    setCmUrl(e.target.value);
                    setCmError(null);
                  }}
                  required
                />
              </div>
              <div className="dd-field">
                <label htmlFor="cm-key" className="dd-label">
                  Ed25519 공개키 (64자리 Hex)
                </label>
                <input
                  id="cm-key"
                  type="text"
                  className="dd-input dd-mono"
                  value={cmPubKey}
                  onChange={(e) => {
                    setCmPubKey(e.target.value);
                    setCmError(null);
                  }}
                  placeholder="64자리 16진수 공개키"
                  required
                />
              </div>
              <div className="dd-field">
                <label htmlFor="cm-fingerprint" className="dd-label">
                  공개키 지문 (fingerprint_hex · SHA-256 Hex)
                </label>
                <input
                  id="cm-fingerprint"
                  type="text"
                  className="dd-input dd-mono"
                  value={cmFingerprint}
                  onChange={(e) => {
                    setCmFingerprint(e.target.value);
                    setCmError(null);
                  }}
                  placeholder="공개키 지문(16진수)을 입력해 대조하세요"
                  required
                />
              </div>
              {cmError && (
                <p role="alert" style={{ margin: 0, color: "var(--status-danger-text)", fontSize: 14, fontWeight: 600 }}>
                  {cmError}
                </p>
              )}
              <div className="dd-row" style={{ justifyContent: "flex-end" }}>
                <button
                  type="button"
                  className="dd-btn dd-btn--secondary"
                  onClick={() => {
                    setCustomOpen(false);
                    setCmError(null);
                  }}
                >
                  취소
                </button>
                <button type="submit" className="dd-btn dd-btn--primary" disabled={busy}>
                  본인 확인하고 마켓 추가
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
