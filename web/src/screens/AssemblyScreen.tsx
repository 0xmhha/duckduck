// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useMemo, useRef, useState, type FormEvent, type KeyboardEvent } from "react";
import {
  ArrowDownIcon,
  ArrowUpIcon,
  BlocksIcon,
  BrainIcon,
  CheckCircleIcon,
  ClockIcon,
  HandIcon,
  LockIcon,
  MessageIcon,
  PlusIcon,
  ShieldIcon,
  TrashIcon,
} from "../components/Icons";
import { SafeMarkdown } from "../components/SafeMarkdown";
import { StatusBadge } from "../components/StatusBadge";
import { ReauthCancelledError } from "../lib/api";
import { BUILTIN_DRAWER_BLOCKS } from "../lib/demoData";
import { formatGuardVerdict, formatTime, KIND_LABELS, SLOT_LABELS } from "../lib/format";
import type {
  Agent,
  AgentTrigger,
  CompareBatch,
  Connection,
  MarketPlugin,
  ModelProvider,
  RuntimeBlock,
  RuntimeBlockConfig,
  SlotName,
} from "../lib/types";

export interface AssemblyScreenProps {
  agent: Agent;
  marketplace: MarketPlugin[];
  connections?: Connection[];
  modelProviders?: ModelProvider[];
  triggers?: AgentTrigger[];
  onSwitchSubTab: (tab: "chat" | "assembly" | "brain" | "activity") => void;
  onGoMarket: (slot?: SlotName) => void;
  onGoSettings?: () => void;
  onSaveAssembly: (blocks: RuntimeBlock[], saveAsCandidate: boolean) => Promise<void>;
  onPromoteRevision: (targetRevisionId?: string) => Promise<void>;
  onRollbackRevision: (targetRevisionId: string) => Promise<void>;
  onTestRun: (message: string) => Promise<{ output: string; summary?: string }>;
  onCompare: (inputText: string, revA: string, revB: string) => Promise<CompareBatch>;
  onPickCompareWinner: (batchId: string, winner: "A" | "B") => Promise<CompareBatch>;
  onCreateTrigger?: (input: {
    kind: "schedule" | "webhook";
    name?: string;
    cron_expr?: string;
    prompt?: string;
  }) => Promise<{ trigger: AgentTrigger; webhook_url?: string; webhook_secret?: string }>;
  onDeleteTrigger?: (triggerId: string) => Promise<void>;
}

const SIMPLE_SLOTS: SlotName[] = ["trigger", "think", "act", "result", "respond"];
const ADVANCED_SLOTS: SlotName[] = [
  "trigger",
  "intake_guard",
  "context",
  "think",
  "action_guard",
  "act",
  "result",
  "respond_guard",
  "respond",
];

function getEffectiveSlot(block: RuntimeBlock): SlotName {
  if (block.kind === "guard" && (block.slot === "respond" || block.slot === "respond_guard")) {
    return "respond_guard";
  }
  return block.slot;
}

function isBlockCompatibleWithSlot(block: RuntimeBlock, slot: SlotName): boolean {
  switch (slot) {
    case "trigger":
      return block.kind === "trigger";
    case "intake_guard":
    case "action_guard":
    case "result":
    case "respond_guard":
      return block.kind === "guard";
    case "context":
      return block.kind === "knowledge";
    case "think":
      return block.kind === "model" || block.kind === "knowledge";
    case "act":
      return block.kind === "tool";
    case "respond":
      return block.kind === "channel" || block.kind === "guard";
    default:
      return false;
  }
}

function summarizeBlockConfig(
  blk: RuntimeBlock,
  connections: Connection[],
  modelProviders: ModelProvider[]
): string | null {
  const cfg = blk.config;
  if (!cfg) return null;
  const parts: string[] = [];
  if (blk.kind === "model") {
    if (cfg.model_provider_id) {
      const mp = modelProviders.find((m) => m.id === cfg.model_provider_id);
      parts.push(mp ? `제공자: ${mp.display_name}` : `제공자: ${cfg.model_provider_id}`);
    } else if (cfg.provider) {
      parts.push(cfg.provider);
    }
    if (cfg.model) parts.push(cfg.model);
    if (cfg.connection_id) {
      const conn = connections.find((c) => c.id === cfg.connection_id);
      parts.push(`금고 키: ${conn?.service_name ?? cfg.connection_id}`);
    }
  } else if (blk.kind === "guard") {
    if (cfg.guard_action) parts.push(cfg.guard_action === "block" ? "차단" : "가리기");
    if (cfg.pattern) parts.push(`패턴: ${cfg.pattern}`);
  } else if (blk.kind === "tool" || blk.kind === "channel") {
    if (cfg.endpoint) parts.push(cfg.endpoint);
    if (cfg.connection_id) {
      const conn = connections.find((c) => c.id === cfg.connection_id);
      parts.push(`연결: ${conn?.service_name ?? cfg.connection_id}`);
    }
  } else if (blk.kind === "trigger" && cfg.cron_expr) {
    parts.push(`Cron: ${cfg.cron_expr}`);
  }
  return parts.length > 0 ? parts.join(" · ") : null;
}

/**
 * UX-S-03 — LEGO Block Assembly Studio
 * - Simple 5-stage & Advanced 9-stage toggle (UX-P-03)
 * - Unremovable default platform guards with lock icon (UX-P-04)
 * - Priority Up/Down buttons + Space/Arrow keyboard reordering (WCAG 2.2 2.5.7, R-08)
 * - Inline Block Config Panel (Model provider/model/endpoint/vault connection, Guard pattern/action, Tool endpoint/connection)
 * - F-302 Schedule & F-303 Inbound Webhook Trigger Management
 * - Immutable AgentRevision apply/candidate/promote/rollback + Test Run (F-150) + Blind A/B Compare (F-151)
 */
export function AssemblyScreen({
  agent,
  marketplace,
  connections = [],
  modelProviders = [],
  triggers = [],
  onSwitchSubTab,
  onGoMarket,
  onGoSettings,
  onSaveAssembly,
  onPromoteRevision,
  onRollbackRevision,
  onTestRun,
  onCompare,
  onPickCompareWinner,
  onCreateTrigger,
  onDeleteTrigger,
}: AssemblyScreenProps) {
  const initialBlocks = useMemo(() => {
    const liveRev = agent.revisions?.find((r) => r.id === agent.live_revision_id) ?? agent.revisions?.[0];
    return (agent.blocks && agent.blocks.length > 0 ? agent.blocks : liveRev?.blocks ?? []).map((b, idx) => ({
      ...b,
      priority: b.priority || idx + 1,
      config: b.config ? { ...b.config } : undefined,
    }));
  }, [agent]);

  const [blocks, setBlocks] = useState<RuntimeBlock[]>(initialBlocks);
  const [dirty, setDirty] = useState(false);
  const [viewMode, setViewMode] = useState<"simple" | "advanced">("simple");
  const [drawerQuery, setDrawerQuery] = useState("");
  const [draggingBlock, setDraggingBlock] = useState<RuntimeBlock | null>(null);
  const [grabbedBlockId, setGrabbedBlockId] = useState<string | null>(null);
  const [expandedConfigIds, setExpandedConfigIds] = useState<Record<string, boolean>>({});
  const [liveAnnouncement, setLiveAnnouncement] = useState("");
  const [feedbackNotice, setFeedbackNotice] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [revBusyId, setRevBusyId] = useState<string | null>(null);

  // Test Run (F-150)
  const [testInput, setTestInput] = useState("오늘 중요한 일정을 정리해 줘");
  const [testRunning, setTestRunning] = useState(false);
  const [testResult, setTestResult] = useState<{ output: string; summary?: string } | null>(null);

  // Blind A/B Compare (F-151, R-04)
  const [compareOpen, setCompareOpen] = useState(false);
  const [compareInput, setCompareInput] = useState("오늘 메일 중 긴급한 건만 3줄로 요약해 줘");
  const [revAId, setRevAId] = useState(agent.revisions?.[0]?.id ?? agent.live_revision_id ?? "r1");
  const [revBId, setRevBId] = useState(
    agent.revisions?.[1]?.id ?? agent.candidate_revision_id ?? agent.revisions?.[0]?.id ?? "r2"
  );
  const [compareBatch, setCompareBatch] = useState<CompareBatch | null>(null);
  const [compareBusy, setCompareBusy] = useState(false);
  const [comparePromoting, setComparePromoting] = useState(false);

  // F-302 Schedule & F-303 Webhook Triggers
  const [triggerKind, setTriggerKind] = useState<"schedule" | "webhook">("schedule");
  const [triggerName, setTriggerName] = useState("");
  const [triggerCron, setTriggerCron] = useState("0 8 * * *");
  const [triggerPrompt, setTriggerPrompt] = useState("오늘 중요한 일정을 3줄로 정리해 줘");
  const [triggerBusy, setTriggerBusy] = useState(false);
  const [triggerError, setTriggerError] = useState<string | null>(null);
  const [deletingTriggerId, setDeletingTriggerId] = useState<string | null>(null);
  const [createdWebhookInfo, setCreatedWebhookInfo] = useState<{
    name?: string;
    webhook_url?: string;
    webhook_secret?: string;
  } | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const prevAgentIdRef = useRef(agent.id);
  const prevRevisionsKeyRef = useRef("");

  // Preserve unsaved edits during SSE refreshAll(); reset ONLY when agent.id changes or !dirty
  useEffect(() => {
    const agentChanged = prevAgentIdRef.current !== agent.id;
    if (agentChanged) {
      prevAgentIdRef.current = agent.id;
      setBlocks(initialBlocks);
      setDirty(false);
      setExpandedConfigIds({});
      setFeedbackNotice(null);
      setActionError(null);
      setGrabbedBlockId(null);
      setTestResult(null);
      setCompareBatch(null);
      setCreatedWebhookInfo(null);
      setTriggerError(null);
    } else if (!dirty) {
      setBlocks(initialBlocks);
    }
  }, [agent.id, initialBlocks, dirty]);

  // Sync revAId/revBId and clear stale compareBatch/testResult whenever agent.id or agent.revisions changes
  useEffect(() => {
    const revs = agent.revisions ?? [];
    const revsKey = `${agent.id}:${revs.map((r) => `${r.id}:${r.label ?? ""}`).join(",")}`;
    const prevKey = prevRevisionsKeyRef.current;
    const prevAgent = prevKey ? prevKey.split(":")[0] : agent.id;
    const agentChanged = prevAgent !== agent.id;

    if (prevKey && prevKey !== revsKey) {
      setCompareBatch(null);
      setTestResult(null);
    }
    prevRevisionsKeyRef.current = revsKey;

    if (revs.length > 0) {
      const validA = revs.some((r) => r.id === revAId);
      const validB = revs.some((r) => r.id === revBId);
      if (agentChanged || !validA) {
        setRevAId(revs[0].id);
      }
      if (agentChanged || !validB) {
        setRevBId(revs[1]?.id ?? agent.candidate_revision_id ?? revs[0].id);
      }
    } else if (agentChanged) {
      setRevAId(agent.live_revision_id ?? "r1");
      setRevBId(agent.candidate_revision_id ?? agent.live_revision_id ?? "r2");
    }
  }, [agent.id, agent.revisions, agent.live_revision_id, agent.candidate_revision_id, revAId, revBId]);

  // Close Compare modal on Escape key
  useEffect(() => {
    if (!compareOpen) return;
    function onKeyDown(e: globalThis.KeyboardEvent) {
      if (e.key === "Escape" && !compareBusy && !comparePromoting) {
        e.preventDefault();
        setCompareOpen(false);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [compareOpen, compareBusy, comparePromoting]);

  // Combine built-in blocks + installed marketplace plugin blocks for drawer
  const drawerBlocks = useMemo(() => {
    const fromPlugins: RuntimeBlock[] = [];
    for (const plugin of marketplace) {
      if (plugin.installed) {
        for (const pb of plugin.blocks) {
          fromPlugins.push({
            id: pb.id ?? `${plugin.id}-${pb.name}`,
            block_id: pb.id,
            plugin_id: plugin.id,
            name: `${pb.name}`,
            description: `${plugin.name} · ${pb.description ?? ""}`,
            kind: pb.kind,
            slot: pb.slot,
            priority: 99,
            enabled: true,
            requires_approval: pb.requires_approval,
          });
        }
      }
    }
    const all = [...fromPlugins, ...BUILTIN_DRAWER_BLOCKS];
    if (!drawerQuery.trim()) return all;
    const q = drawerQuery.trim().toLowerCase();
    return all.filter(
      (b) =>
        b.name.toLowerCase().includes(q) ||
        (b.description ?? "").toLowerCase().includes(q) ||
        KIND_LABELS[b.kind].includes(q)
    );
  }, [marketplace, drawerQuery]);

  // Count non-default custom guard blocks hidden in Simple 5-stage view
  const hiddenAdvancedGuardCount = useMemo(
    () =>
      blocks.filter((b) => {
        if (b.is_default_guard) return false;
        const eff = getEffectiveSlot(b);
        return eff === "intake_guard" || eff === "action_guard" || eff === "respond_guard";
      }).length,
    [blocks]
  );

  function getSlotBlocks(slot: SlotName): RuntimeBlock[] {
    if (viewMode === "simple" && slot === "think") {
      return blocks
        .filter((b) => {
          const eff = getEffectiveSlot(b);
          return eff === "think" || eff === "context";
        })
        .sort((a, b) => {
          const effA = getEffectiveSlot(a);
          const effB = getEffectiveSlot(b);
          if (effA !== effB) {
            return effA === "think" ? -1 : 1;
          }
          return a.priority - b.priority;
        });
    }
    return blocks
      .filter((b) => getEffectiveSlot(b) === slot)
      .sort((a, b) => a.priority - b.priority);
  }

  function normalizePriorities(list: RuntimeBlock[]): RuntimeBlock[] {
    const bySlot = new Map<string, RuntimeBlock[]>();
    for (const item of list) {
      const key = getEffectiveSlot(item);
      const arr = bySlot.get(key) ?? [];
      arr.push(item);
      bySlot.set(key, arr);
    }
    const result: RuntimeBlock[] = [];
    for (const arr of bySlot.values()) {
      arr.forEach((blk, idx) => {
        result.push({ ...blk, priority: idx + 1 });
      });
    }
    return result;
  }

  function announceAndShow(msg: string) {
    setLiveAnnouncement(msg);
    setFeedbackNotice(msg);
  }

  function attachBlock(template: RuntimeBlock, targetSlot?: SlotName) {
    let resolvedSlot: SlotName;
    if (targetSlot && isBlockCompatibleWithSlot(template, targetSlot)) {
      if (targetSlot === "think" && template.kind === "knowledge") {
        resolvedSlot = "context";
      } else if (targetSlot === "respond" && template.kind === "guard") {
        resolvedSlot = "respond_guard";
      } else {
        resolvedSlot = targetSlot;
      }
    } else {
      resolvedSlot = getEffectiveSlot(template);
    }

    const slotBlocks = blocks.filter((b) => getEffectiveSlot(b) === resolvedSlot);
    const alreadySame = slotBlocks.some((b) => b.name === template.name);

    let blockName = template.name;
    let autoExpandConfig = false;

    if (alreadySame) {
      if (template.kind === "model" || template.kind === "guard") {
        // Allow attaching a 2nd+ fallback model or additional guard with a distinct name
        const countSameBase = slotBlocks.filter(
          (b) => b.name === template.name || b.name.startsWith(`${template.name} (`)
        ).length;
        const suffix = template.kind === "model" ? `예비 ${countSameBase + 1}` : `${countSameBase + 1}`;
        blockName = `${template.name} (${suffix})`;
        autoExpandConfig = true;
      } else {
        announceAndShow(`"${template.name}" 블록은 이미 ${SLOT_LABELS[resolvedSlot].title} 자리에 꽂혀 있어요.`);
        return;
      }
    }

    const newId = `${template.id}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
    const nextBlock: RuntimeBlock = {
      ...template,
      id: newId,
      name: blockName,
      slot: resolvedSlot,
      priority: slotBlocks.length + 1,
      enabled: true,
      config: template.config ? { ...template.config } : undefined,
    };
    setBlocks((prev) => normalizePriorities([...prev, nextBlock]));
    setDirty(true);
    if (autoExpandConfig) {
      setExpandedConfigIds((prev) => ({ ...prev, [newId]: true }));
    }
    const hiddenHint =
      viewMode === "simple" &&
      (resolvedSlot === "intake_guard" || resolvedSlot === "action_guard" || resolvedSlot === "respond_guard")
        ? " (고급 9단계 보기에서 확인할 수 있어요.)"
        : "";
    announceAndShow(`"${blockName}" 블록을 ${SLOT_LABELS[resolvedSlot].title} 자리에 꽂았어요.${hiddenHint}`);
  }

  function removeBlock(block: RuntimeBlock) {
    if (block.is_default_guard) {
      announceAndShow("기본 가드는 뺄 수 없어요. 더 엄격한 가드를 추가할 수는 있어요.");
      return;
    }
    setBlocks((prev) => normalizePriorities(prev.filter((b) => b.id !== block.id)));
    setExpandedConfigIds((prev) => {
      const next = { ...prev };
      delete next[block.id];
      return next;
    });
    setDirty(true);
    announceAndShow(`"${block.name}" 블록을 뺐어요.`);
  }

  function toggleBlockEnabled(block: RuntimeBlock) {
    if (block.is_default_guard) {
      announceAndShow("기본 가드는 끌 수 없어요.");
      return;
    }
    setBlocks((prev) =>
      prev.map((b) => (b.id === block.id ? { ...b, enabled: !b.enabled } : b))
    );
    setDirty(true);
    announceAndShow(`"${block.name}" 블록을 ${block.enabled ? "껐어요" : "켰어요"}.`);
  }

  function updateBlockConfig(blockId: string, patch: Partial<RuntimeBlockConfig>) {
    setBlocks((prev) =>
      prev.map((b) =>
        b.id === blockId
          ? {
              ...b,
              config: {
                ...(b.config ?? {}),
                ...patch,
              },
            }
          : b
      )
    );
    setDirty(true);
  }

  function moveBlockPriority(block: RuntimeBlock, direction: "up" | "down") {
    if (block.is_default_guard) {
      announceAndShow("기본 가드는 순서를 바꿀 수 없어요.");
      return;
    }
    const effSlot = getEffectiveSlot(block);
    const slotGroup = blocks
      .filter((b) => getEffectiveSlot(b) === effSlot)
      .sort((a, b) => a.priority - b.priority);
    const idx = slotGroup.findIndex((b) => b.id === block.id);
    if (idx === -1) return;
    const targetIdx = direction === "up" ? idx - 1 : idx + 1;
    if (targetIdx < 0 || targetIdx >= slotGroup.length) return;
    if (slotGroup[targetIdx]?.is_default_guard) {
      announceAndShow("기본 가드 위로는 옮길 수 없어요.");
      return;
    }

    const reordered = [...slotGroup];
    const [moved] = reordered.splice(idx, 1);
    reordered.splice(targetIdx, 0, moved);

    const updatedSlotGroup = reordered.map((item, i) => ({ ...item, priority: i + 1 }));
    const updatedMap = new Map(updatedSlotGroup.map((item) => [item.id, item]));

    setBlocks((prev) => prev.map((item) => updatedMap.get(item.id) ?? item));
    setDirty(true);
    setLiveAnnouncement(
      `${block.name} 순서를 ${SLOT_LABELS[effSlot].title} ${targetIdx + 1}번으로 옮겼어요.`
    );
  }

  function handleBlockKeyDown(e: KeyboardEvent<HTMLDivElement>, block: RuntimeBlock) {
    if (block.is_default_guard) {
      if (e.key === " " || e.key === "ArrowUp" || e.key === "ArrowDown") {
        e.preventDefault();
        announceAndShow("기본 가드는 옮기거나 뺄 수 없어요.");
      }
      return;
    }
    if (e.key === " " && e.target === e.currentTarget) {
      e.preventDefault();
      if (grabbedBlockId === block.id) {
        setGrabbedBlockId(null);
        setLiveAnnouncement(`${block.name} 블록을 ${block.priority}번 자리에 놓았어요.`);
      } else {
        setGrabbedBlockId(block.id);
        setLiveAnnouncement(
          `${block.name} 블록을 들었어요. 위아래 화살표로 순서를 바꾸고 스페이스로 놓아 주세요.`
        );
      }
    } else if (grabbedBlockId === block.id && e.key === "ArrowUp") {
      e.preventDefault();
      moveBlockPriority(block, "up");
    } else if (grabbedBlockId === block.id && e.key === "ArrowDown") {
      e.preventDefault();
      moveBlockPriority(block, "down");
    } else if (grabbedBlockId === block.id && e.key === "Escape") {
      e.preventDefault();
      setGrabbedBlockId(null);
      setLiveAnnouncement("순서 이동을 마쳤어요.");
    }
  }

  async function handleApply(saveAsCandidate: boolean) {
    setSaving(true);
    setActionError(null);
    try {
      await onSaveAssembly(blocks, saveAsCandidate);
      setDirty(false);
    } catch (err) {
      if (!(err instanceof ReauthCancelledError)) {
        setActionError(err instanceof Error ? err.message : "조립을 저장하지 못했어요.");
      }
    } finally {
      setSaving(false);
    }
  }

  async function handlePromote(revId?: string) {
    setRevBusyId(revId ?? "promote");
    setActionError(null);
    try {
      await onPromoteRevision(revId);
      setDirty(false);
    } catch (err) {
      if (!(err instanceof ReauthCancelledError)) {
        setActionError(err instanceof Error ? err.message : "조립 버전을 승격하지 못했어요.");
      }
    } finally {
      setRevBusyId(null);
    }
  }

  async function handleRollback(revId: string) {
    setRevBusyId(revId);
    setActionError(null);
    try {
      await onRollbackRevision(revId);
      setDirty(false);
    } catch (err) {
      if (!(err instanceof ReauthCancelledError)) {
        setActionError(err instanceof Error ? err.message : "조립 버전을 되돌리지 못했어요.");
      }
    } finally {
      setRevBusyId(null);
    }
  }

  async function handleRunTest() {
    if (!testInput.trim()) return;
    setTestRunning(true);
    setActionError(null);
    try {
      const res = await onTestRun(testInput.trim());
      setTestResult(res);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "시험 실행에 실패했어요.");
    } finally {
      setTestRunning(false);
    }
  }

  async function handleStartCompare() {
    if (!compareInput.trim()) return;
    setCompareBusy(true);
    setActionError(null);
    try {
      const batch = await onCompare(compareInput.trim(), revAId, revBId);
      setCompareBatch(batch);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "블라인드 A/B 비교를 실행하지 못했어요.");
    } finally {
      setCompareBusy(false);
    }
  }

  async function handlePickWinner(winner: "A" | "B") {
    if (!compareBatch) return;
    setCompareBusy(true);
    setActionError(null);
    try {
      const revealed = await onPickCompareWinner(compareBatch.batch_id, winner);
      setCompareBatch({ ...revealed, winner, revealed: true });
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "승자 선택을 처리하지 못했어요.");
    } finally {
      setCompareBusy(false);
    }
  }

  async function handlePromoteWinner(winningRevisionId: string) {
    setComparePromoting(true);
    setActionError(null);
    try {
      await onPromoteRevision(winningRevisionId);
      setCompareOpen(false);
      setCompareBatch(null);
    } catch (err) {
      if (!(err instanceof ReauthCancelledError)) {
        setActionError(err instanceof Error ? err.message : "이긴 버전을 적용하지 못했어요.");
      }
    } finally {
      setComparePromoting(false);
    }
  }

  async function handleAddTrigger(e: FormEvent) {
    e.preventDefault();
    if (!onCreateTrigger) return;
    setTriggerError(null);

    if (triggerKind === "schedule" && !triggerCron.trim()) {
      setTriggerError("Cron 예약 표현식을 입력해 주세요. (예: 0 8 * * *)");
      return;
    }
    if (triggerKind === "webhook" && !triggerName.trim()) {
      setTriggerError("웹훅 트리거 이름을 입력해 주세요.");
      return;
    }
    if (!triggerPrompt.trim()) {
      setTriggerError("트리거가 실행될 때 에이전트에게 전달할 요청을 입력해 주세요.");
      return;
    }

    setTriggerBusy(true);
    try {
      const res = await onCreateTrigger(
        triggerKind === "schedule"
          ? {
              kind: "schedule",
              name: triggerName.trim() || `예약 (${triggerCron.trim()})`,
              cron_expr: triggerCron.trim(),
              prompt: triggerPrompt.trim(),
            }
          : {
              kind: "webhook",
              name: triggerName.trim(),
              prompt: triggerPrompt.trim(),
            }
      );
      const webhookUrl = res.webhook_url ?? res.trigger?.webhook_url;
      const webhookSecret = res.webhook_secret ?? res.trigger?.webhook_secret;
      if (triggerKind === "webhook" && (webhookUrl || webhookSecret)) {
        setCreatedWebhookInfo({
          name: res.trigger?.name ?? triggerName.trim(),
          webhook_url: webhookUrl,
          webhook_secret: webhookSecret,
        });
      }
      setTriggerName("");
    } catch (err) {
      setTriggerError(err instanceof Error ? err.message : "트리거를 추가하지 못했어요.");
    } finally {
      setTriggerBusy(false);
    }
  }

  async function handleRemoveTrigger(triggerId: string) {
    if (!onDeleteTrigger) return;
    setDeletingTriggerId(triggerId);
    setTriggerError(null);
    try {
      await onDeleteTrigger(triggerId);
    } catch (err) {
      setTriggerError(err instanceof Error ? err.message : "트리거를 삭제하지 못했어요.");
    } finally {
      setDeletingTriggerId(null);
    }
  }

  async function copyToClipboard(key: string, value: string) {
    try {
      await navigator.clipboard?.writeText(value);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey((cur) => (cur === key ? null : cur)), 1800);
    } catch {
      // Clipboard API unavailable in non-HTTPS/jsdom
    }
  }

  const slotsToShow = viewMode === "simple" ? SIMPLE_SLOTS : ADVANCED_SLOTS;
  const revisions = agent.revisions ?? [];

  const winningRevisionId =
    compareBatch?.revealed && compareBatch.winner
      ? compareBatch.winner === "A"
        ? compareBatch.metrics_a?.revision_id
        : compareBatch.metrics_b?.revision_id
      : undefined;

  return (
    <div className="dd-stack">
      {/* Screen-reader live announcements for WCAG 2.2 2.5.7 / 4.1.3 */}
      <div className="sr-only" aria-live="polite" role="status">
        {liveAnnouncement}
      </div>

      {/* Header + Sub-tabs */}
      <div className="dd-page-head" style={{ marginBottom: 12 }}>
        <div>
          <h1 className="dd-page-title">{agent.name} · 조립 스튜디오</h1>
          <p className="dd-page-subtitle">
            레고 블록처럼 기능을 꽂고 순서를 정해요. 기본 가드는 자물쇠로 안전하게 고정돼 있어요.
          </p>
        </div>
        <div className="dd-row">
          <button
            type="button"
            className="dd-btn dd-btn--secondary dd-btn--sm"
            onClick={() => setViewMode((v) => (v === "simple" ? "advanced" : "simple"))}
          >
            보기: {viewMode === "simple" ? "단순 5단계 (고급 9단계 열기)" : "고급 9단계 (단순 보기로)"}
          </button>
          <button
            type="button"
            className="dd-btn dd-btn--secondary dd-btn--sm"
            onClick={() => setCompareOpen(true)}
          >
            블라인드 A/B 비교
          </button>
        </div>
      </div>

      <nav className="dd-subtabs" aria-label="에이전트 메뉴">
        <button type="button" className="dd-subtab" onClick={() => onSwitchSubTab("chat")}>
          <MessageIcon size={16} /> 대화
        </button>
        <button type="button" className="dd-subtab is-active" aria-current="page" onClick={() => onSwitchSubTab("assembly")}>
          <BlocksIcon size={16} /> 조립
        </button>
        <button type="button" className="dd-subtab" onClick={() => onSwitchSubTab("brain")}>
          <BrainIcon size={16} /> 뇌
        </button>
        <button type="button" className="dd-subtab" onClick={() => onSwitchSubTab("activity")}>
          활동 기록
        </button>
      </nav>

      {/* Hidden advanced guard blocks notice in Simple View */}
      {viewMode === "simple" && hiddenAdvancedGuardCount > 0 && (
        <div
          className="dd-card dd-row dd-row--between"
          style={{
            padding: "var(--space-3) var(--space-4)",
            background: "var(--status-info-bg-subtle, var(--bg-selected))",
          }}
        >
          <span className="dd-row" style={{ gap: 8, fontSize: 14, fontWeight: 600 }}>
            <ShieldIcon size={16} />
            <span>추가 가드 {hiddenAdvancedGuardCount}개 설정됨 — 고급 9단계에서 보기</span>
          </span>
          <button
            type="button"
            className="dd-btn dd-btn--secondary dd-btn--sm"
            onClick={() => setViewMode("advanced")}
          >
            고급 9단계 열기
          </button>
        </div>
      )}

      {feedbackNotice && (
        <div
          role="status"
          className="dd-card dd-row dd-row--between"
          style={{
            padding: "var(--space-3) var(--space-4)",
            background: "var(--bg-selected)",
            fontSize: 14,
            fontWeight: 600,
          }}
        >
          <span>{feedbackNotice}</span>
          <button
            type="button"
            className="dd-btn dd-btn--ghost dd-btn--sm"
            onClick={() => setFeedbackNotice(null)}
          >
            닫기
          </button>
        </div>
      )}

      {actionError && (
        <div
          role="alert"
          className="dd-card dd-row dd-row--between"
          style={{
            padding: "var(--space-3) var(--space-4)",
            background: "var(--status-danger-bg-subtle)",
            color: "var(--status-danger-text)",
            fontSize: 14,
            fontWeight: 600,
          }}
        >
          <span>{actionError}</span>
          <button
            type="button"
            className="dd-btn dd-btn--ghost dd-btn--sm"
            onClick={() => setActionError(null)}
          >
            닫기
          </button>
        </div>
      )}

      {/* Main 2-column LEGO Assembly Studio */}
      <div className="dd-assembly-layout">
        {/* Left: Block Drawer */}
        <aside className="dd-card dd-stack" aria-label="블록 서랍">
          <div className="dd-row dd-row--between">
            <h2 style={{ margin: 0, fontSize: 18 }}>블록 서랍</h2>
            <button type="button" className="dd-btn dd-btn--ghost dd-btn--sm" onClick={() => onGoMarket()}>
              마켓에서 더 찾기
            </button>
          </div>
          <input
            type="search"
            className="dd-input"
            placeholder="블록 검색 (예: 메일, 달력, 알림)"
            aria-label="블록 검색"
            value={drawerQuery}
            onChange={(e) => setDrawerQuery(e.target.value)}
          />

          <div className="dd-stack dd-stack--sm" style={{ maxHeight: 580, overflowY: "auto" }}>
            {drawerBlocks.map((blk) => (
              <div
                key={blk.id}
                draggable
                onDragStart={() => setDraggingBlock(blk)}
                onDragEnd={() => setDraggingBlock(null)}
                className="dd-block-card"
                style={{ cursor: "grab" }}
              >
                <div style={{ flex: 1, minWidth: 140 }}>
                  <div className="dd-row" style={{ gap: 6 }}>
                    <span className="dd-pill-mini">{KIND_LABELS[blk.kind]}</span>
                    <strong style={{ fontSize: 14 }}>{blk.name}</strong>
                  </div>
                  {blk.description && (
                    <div className="dd-help" style={{ marginTop: 2 }}>
                      {blk.description}
                    </div>
                  )}
                </div>
                <button
                  type="button"
                  className="dd-btn dd-btn--secondary dd-btn--sm"
                  onClick={() => attachBlock(blk)}
                  aria-label={`${blk.name} 꽂기`}
                >
                  <PlusIcon size={14} /> 꽂기
                </button>
              </div>
            ))}
          </div>
        </aside>

        {/* Right: Visual Flow Pipeline */}
        <div className="dd-stack">
          {slotsToShow.map((slot, idx) => {
            const slotMeta = SLOT_LABELS[slot];
            const slotBlocks = getSlotBlocks(slot);
            const isDropHighlight = draggingBlock ? isBlockCompatibleWithSlot(draggingBlock, slot) : false;

            return (
              <div key={slot}>
                <section
                  className={`dd-slot ${isDropHighlight ? "dd-slot--drop-target" : ""}`}
                  aria-label={`${slotMeta.title} 자리`}
                  onDragOver={(e) => {
                    if (draggingBlock && isBlockCompatibleWithSlot(draggingBlock, slot)) {
                      e.preventDefault();
                    }
                  }}
                  onDrop={(e) => {
                    e.preventDefault();
                    if (draggingBlock && isBlockCompatibleWithSlot(draggingBlock, slot)) {
                      attachBlock(draggingBlock, slot);
                    }
                    setDraggingBlock(null);
                  }}
                >
                  <div className="dd-row dd-row--between" style={{ marginBottom: 10 }}>
                    <div>
                      <h3 style={{ margin: 0, fontSize: 17 }}>
                        {idx + 1}. {slotMeta.title}
                      </h3>
                      <p className="dd-help" style={{ margin: "2px 0 0" }}>
                        {slotMeta.subtitle} · {slotMeta.priorityRule}
                      </p>
                    </div>
                    {isDropHighlight && <StatusBadge variant="attention" label="여기에 놓기" icon="check" />}
                  </div>

                  {/* Brain Card inside Think stage */}
                  {slot === "think" && (
                    <div
                      className="dd-block-card"
                      style={{
                        marginBottom: 10,
                        background: "var(--bg-selected)",
                        borderColor: "var(--border-default)",
                      }}
                    >
                      <div className="dd-row">
                        <BrainIcon size={20} style={{ color: "var(--color-primary-700)" }} />
                        <div>
                          <div style={{ fontWeight: 700 }}>
                            뇌 v{agent.live_brain_version ?? 1} (적용 중)
                          </div>
                          <div className="dd-help">
                            성격과 말투, 할 줄 아는 일, 규칙이 여기서 판단해요.
                          </div>
                        </div>
                      </div>
                      <button
                        type="button"
                        className="dd-btn dd-btn--secondary dd-btn--sm"
                        onClick={() => onSwitchSubTab("brain")}
                      >
                        뇌 고치기
                      </button>
                    </div>
                  )}

                  {/* Platform Default Guard indicator inside advanced guard slots */}
                  {(slot === "intake_guard" || slot === "action_guard" || slot === "respond_guard") && (
                    <div className="dd-guard-rail" style={{ margin: "0 0 10px" }}>
                      <span className="dd-row" style={{ gap: 8 }}>
                        <ShieldIcon size={16} />
                        <strong>플랫폼 기본 가드</strong>
                        <span>({slotMeta.title})</span>
                      </span>
                      <StatusBadge variant="success" label="빼기 불가" icon="lock" />
                    </div>
                  )}

                  {slotBlocks.length === 0 ? (
                    <div
                      className="dd-row dd-row--between"
                      style={{
                        padding: "var(--space-3)",
                        borderRadius: "var(--radius-md)",
                        background: "var(--bg-sunken)",
                      }}
                    >
                      <span className="dd-help">
                        꽂힌 블록이 없어요. 왼쪽 서랍에서 블록을 끌어다 놓거나 마켓에서 맞는 Plugin을 찾아보세요.
                      </span>
                      <button
                        type="button"
                        className="dd-btn dd-btn--secondary dd-btn--sm"
                        onClick={() => onGoMarket(slot)}
                        aria-label={`${slotMeta.title} 자리에 맞는 Plugin 마켓에서 찾기`}
                      >
                        <PlusIcon size={14} /> 마켓에서 찾기
                      </button>
                    </div>
                  ) : (
                    <div className="dd-stack dd-stack--sm">
                      {slotBlocks.map((blk) => {
                        const ownEffSlot = getEffectiveSlot(blk);
                        const ownSlotBlocks = blocks
                          .filter((b) => getEffectiveSlot(b) === ownEffSlot)
                          .sort((a, b) => a.priority - b.priority);
                        const ownIdx = ownSlotBlocks.findIndex((b) => b.id === blk.id);
                        const canMoveUp =
                          !blk.is_default_guard &&
                          ownIdx > 0 &&
                          !ownSlotBlocks[ownIdx - 1]?.is_default_guard;
                        const canMoveDown =
                          !blk.is_default_guard &&
                          ownIdx !== -1 &&
                          ownIdx < ownSlotBlocks.length - 1 &&
                          !ownSlotBlocks[ownIdx + 1]?.is_default_guard;
                        const configOpen = Boolean(expandedConfigIds[blk.id]);
                        const configSummary = summarizeBlockConfig(blk, connections, modelProviders);

                        return (
                          <div
                            key={blk.id}
                            tabIndex={0}
                            onKeyDown={(e) => handleBlockKeyDown(e, blk)}
                            className={`dd-block-card ${!blk.enabled ? "dd-block-card--disabled" : ""} ${
                              grabbedBlockId === blk.id ? "dd-block-card--grabbed" : ""
                            }`}
                            style={{ flexDirection: "column", alignItems: "stretch", gap: 10 }}
                            data-testid={`assembly-block-${blk.slot}-${ownIdx}`}
                          >
                            <div className="dd-row dd-row--between" style={{ gap: 10, width: "100%" }}>
                              <div className="dd-row" style={{ gap: 10 }}>
                                <span className="dd-priority-num" title={`우선순위 ${blk.priority}번`}>
                                  {blk.priority}
                                </span>
                                <div>
                                  <div className="dd-row" style={{ gap: 6 }}>
                                    {viewMode === "simple" && slot === "think" && (
                                      <span className="dd-pill-mini">
                                        {blk.slot === "context" ? "기억·자료" : "생각"}
                                      </span>
                                    )}
                                    <strong>{blk.name}</strong>
                                    {blk.requires_approval && (
                                      <StatusBadge variant="attention" label="승인 필요" icon="hand" />
                                    )}
                                    {blk.is_default_guard && (
                                      <StatusBadge variant="success" label="기본 가드" icon="lock" />
                                    )}
                                    {!blk.enabled && <StatusBadge variant="neutral" label="꺼짐" />}
                                  </div>
                                  {blk.description && <div className="dd-help">{blk.description}</div>}
                                  {configSummary && (
                                    <div className="dd-help dd-mono" style={{ fontSize: 12, marginTop: 2 }}>
                                      {configSummary}
                                    </div>
                                  )}
                                </div>
                              </div>

                              <div className="dd-row" style={{ gap: 4 }}>
                                {!blk.is_default_guard && (
                                  <button
                                    type="button"
                                    className={`dd-btn ${configOpen ? "dd-btn--secondary" : "dd-btn--ghost"} dd-btn--sm`}
                                    onClick={() =>
                                      setExpandedConfigIds((prev) => ({ ...prev, [blk.id]: !prev[blk.id] }))
                                    }
                                    aria-expanded={configOpen}
                                    aria-label={`${blk.name} 설정`}
                                  >
                                    설정
                                  </button>
                                )}
                                <button
                                  type="button"
                                  className="dd-btn dd-btn--secondary dd-btn--sm"
                                  onClick={() => moveBlockPriority(blk, "up")}
                                  disabled={!canMoveUp}
                                  aria-label={`${blk.name} 위로 옮기기`}
                                >
                                  <ArrowUpIcon size={15} /> 위로
                                </button>
                                <button
                                  type="button"
                                  className="dd-btn dd-btn--secondary dd-btn--sm"
                                  onClick={() => moveBlockPriority(blk, "down")}
                                  disabled={!canMoveDown}
                                  aria-label={`${blk.name} 아래로 옮기기`}
                                >
                                  <ArrowDownIcon size={15} /> 아래로
                                </button>
                                <button
                                  type="button"
                                  className="dd-btn dd-btn--ghost dd-btn--sm"
                                  onClick={() => toggleBlockEnabled(blk)}
                                  disabled={blk.is_default_guard}
                                >
                                  {blk.enabled ? "끄기" : "켜기"}
                                </button>
                                <button
                                  type="button"
                                  className="dd-btn dd-btn--ghost dd-btn--sm"
                                  onClick={() => removeBlock(blk)}
                                  disabled={blk.is_default_guard}
                                  aria-label={`${blk.name} 빼기`}
                                >
                                  <TrashIcon size={15} /> 빼기
                                </button>
                              </div>
                            </div>

                            {/* Inline Block Config Panel */}
                            {configOpen && !blk.is_default_guard && (
                              <div
                                className="dd-card dd-card--sunken dd-stack dd-stack--sm"
                                style={{ padding: "var(--space-3) var(--space-4)" }}
                                data-testid={`block-config-${blk.id}`}
                              >
                                {blk.kind === "model" && (
                                  <>
                                    <div className="dd-field">
                                      <label htmlFor={`cfg-mp-${blk.id}`} className="dd-label">
                                        등록된 AI 모델 제공자 (F-814 · 권장)
                                      </label>
                                      <div className="dd-row">
                                        <select
                                          id={`cfg-mp-${blk.id}`}
                                          className="dd-select"
                                          style={{ flex: 1 }}
                                          value={blk.config?.model_provider_id ?? ""}
                                          onChange={(e) => {
                                            const mpId = e.target.value || undefined;
                                            const picked = modelProviders.find((m) => m.id === mpId);
                                            updateBlockConfig(blk.id, {
                                              model_provider_id: mpId,
                                              provider: picked ? picked.provider : undefined,
                                              model: picked ? picked.default_model : blk.config?.model,
                                              endpoint: picked ? picked.endpoint_url : undefined,
                                            });
                                          }}
                                        >
                                          <option value="">
                                            워크스페이스 기본 제공자 자동 사용
                                            {(() => {
                                              const def = modelProviders.find(
                                                (m) => m.active && m.provider !== "local_mock" && m.kind !== "embedding"
                                              );
                                              return def ? ` (${def.display_name} · ${def.default_model})` : " (현재 local_mock)";
                                            })()}
                                          </option>
                                          {modelProviders
                                            .filter((m) => m.kind !== "embedding")
                                            .map((mp) => (
                                              <option key={mp.id} value={mp.id}>
                                                {mp.display_name} ({mp.provider} · {mp.default_model}
                                                {mp.active ? "" : " · 꺼짐"})
                                              </option>
                                            ))}
                                        </select>
                                        {onGoSettings && (
                                          <button
                                            type="button"
                                            className="dd-btn dd-btn--secondary dd-btn--sm"
                                            onClick={onGoSettings}
                                          >
                                            제공자 관리
                                          </button>
                                        )}
                                      </div>
                                    </div>

                                    <div className="dd-grid dd-grid--2">
                                      <div className="dd-field">
                                        <label htmlFor={`cfg-prov-${blk.id}`} className="dd-label">
                                          모델 제공자 직접 지정 (선택)
                                        </label>
                                        <select
                                          id={`cfg-prov-${blk.id}`}
                                          className="dd-select"
                                          value={blk.config?.provider ?? "local_mock"}
                                          onChange={(e) => {
                                            const nextProv = e.target.value;
                                            const curModel = blk.config?.model ?? "";
                                            const isPlaceholder =
                                              !curModel ||
                                              curModel === "duckduck-local-v1" ||
                                              curModel === "gpt-4o-mini" ||
                                              curModel === "claude-sonnet-4-20250514";
                                            const nextModel = isPlaceholder
                                              ? nextProv === "openai_compat"
                                                ? "gpt-4o-mini"
                                                : nextProv === "anthropic_compat"
                                                  ? "claude-sonnet-4-20250514"
                                                  : "duckduck-local-v1"
                                              : curModel;
                                            updateBlockConfig(blk.id, {
                                              provider: nextProv,
                                              model: nextModel,
                                            });
                                          }}
                                        >
                                          <option value="local_mock">기본 로컬 모델 (local_mock)</option>
                                          <option value="openai_compat">OpenAI 호환 (openai_compat)</option>
                                          <option value="anthropic_compat">Anthropic 호환 (anthropic_compat)</option>
                                        </select>
                                      </div>

                                      <div className="dd-field">
                                        <label htmlFor={`cfg-model-${blk.id}`} className="dd-label">
                                          모델 이름
                                        </label>
                                        <input
                                          id={`cfg-model-${blk.id}`}
                                          type="text"
                                          className="dd-input"
                                          placeholder="예: gpt-4o-mini, claude-sonnet-4-20250514"
                                          value={blk.config?.model ?? ""}
                                          onChange={(e) =>
                                            updateBlockConfig(blk.id, { model: e.target.value })
                                          }
                                        />
                                      </div>
                                    </div>

                                    <div className="dd-grid dd-grid--2">
                                      <div className="dd-field">
                                        <label htmlFor={`cfg-endpoint-${blk.id}`} className="dd-label">
                                          엔드포인트 URL (선택)
                                        </label>
                                        <input
                                          id={`cfg-endpoint-${blk.id}`}
                                          type="url"
                                          className="dd-input"
                                          placeholder="예: https://api.openai.com/v1"
                                          value={blk.config?.endpoint ?? ""}
                                          onChange={(e) =>
                                            updateBlockConfig(blk.id, { endpoint: e.target.value })
                                          }
                                        />
                                      </div>

                                      <div className="dd-field">
                                        <label htmlFor={`cfg-conn-${blk.id}`} className="dd-label">
                                          금고 연결 계정 (API 키 주입)
                                        </label>
                                        <select
                                          id={`cfg-conn-${blk.id}`}
                                          className="dd-select"
                                          value={blk.config?.connection_id ?? ""}
                                          onChange={(e) =>
                                            updateBlockConfig(blk.id, {
                                              connection_id: e.target.value || undefined,
                                            })
                                          }
                                        >
                                          <option value="">선택 안 함 (로컬/기본값)</option>
                                          {connections.map((conn) => (
                                            <option key={conn.id} value={conn.id}>
                                              {conn.service_name} ({conn.host})
                                            </option>
                                          ))}
                                        </select>
                                        <span className="dd-help">
                                          보안 센터 암호화 금고의 API 키를 외부 호출 시점에 안전하게 주입해요.
                                        </span>
                                      </div>
                                    </div>
                                  </>
                                )}

                                {blk.kind === "guard" && (
                                  <div className="dd-grid dd-grid--2">
                                    <div className="dd-field">
                                      <label htmlFor={`cfg-pattern-${blk.id}`} className="dd-label">
                                        검사 패턴 (정규식 / 금칙어)
                                      </label>
                                      <input
                                        id={`cfg-pattern-${blk.id}`}
                                        type="text"
                                        className="dd-input dd-mono"
                                        placeholder="예: 기밀|비밀번호|주민번호"
                                        value={blk.config?.pattern ?? ""}
                                        onChange={(e) =>
                                          updateBlockConfig(blk.id, { pattern: e.target.value })
                                        }
                                      />
                                    </div>

                                    <div className="dd-field">
                                      <label htmlFor={`cfg-gaction-${blk.id}`} className="dd-label">
                                        탐지 시 동작
                                      </label>
                                      <select
                                        id={`cfg-gaction-${blk.id}`}
                                        className="dd-select"
                                        value={blk.config?.guard_action ?? "mask"}
                                        onChange={(e) =>
                                          updateBlockConfig(blk.id, { guard_action: e.target.value })
                                        }
                                      >
                                        <option value="mask">가리기 (mask)</option>
                                        <option value="block">차단 (block)</option>
                                      </select>
                                    </div>
                                  </div>
                                )}

                                {(blk.kind === "tool" || blk.kind === "channel") && (
                                  <div className="dd-grid dd-grid--2">
                                    <div className="dd-field">
                                      <label htmlFor={`cfg-tool-ep-${blk.id}`} className="dd-label">
                                        엔드포인트 URL (선택)
                                      </label>
                                      <input
                                        id={`cfg-tool-ep-${blk.id}`}
                                        type="url"
                                        className="dd-input"
                                        placeholder="예: https://api.example.com/hook"
                                        value={blk.config?.endpoint ?? ""}
                                        onChange={(e) =>
                                          updateBlockConfig(blk.id, { endpoint: e.target.value })
                                        }
                                      />
                                    </div>

                                    <div className="dd-field">
                                      <label htmlFor={`cfg-tool-conn-${blk.id}`} className="dd-label">
                                        외부 계정 연결 (선택)
                                      </label>
                                      <select
                                        id={`cfg-tool-conn-${blk.id}`}
                                        className="dd-select"
                                        value={blk.config?.connection_id ?? ""}
                                        onChange={(e) =>
                                          updateBlockConfig(blk.id, {
                                            connection_id: e.target.value || undefined,
                                          })
                                        }
                                      >
                                        <option value="">선택 안 함</option>
                                        {connections.map((conn) => (
                                          <option key={conn.id} value={conn.id}>
                                            {conn.service_name} ({conn.host})
                                          </option>
                                        ))}
                                      </select>
                                    </div>
                                  </div>
                                )}

                                {blk.kind === "trigger" && (
                                  <div className="dd-field">
                                    <label htmlFor={`cfg-cron-${blk.id}`} className="dd-label">
                                      예약 Cron 표현식 (선택)
                                    </label>
                                    <input
                                      id={`cfg-cron-${blk.id}`}
                                      type="text"
                                      className="dd-input dd-mono"
                                      placeholder="예: 0 8 * * *"
                                      value={blk.config?.cron_expr ?? ""}
                                      onChange={(e) =>
                                        updateBlockConfig(blk.id, { cron_expr: e.target.value })
                                      }
                                    />
                                  </div>
                                )}

                                {blk.kind === "knowledge" && (
                                  <p className="dd-help" style={{ margin: 0 }}>
                                    보안 센터 자료실에 업로드한 외부 자료(출처: external)와 에이전트 기억을 참고해요.
                                  </p>
                                )}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </section>

                {/* Default Platform Guards shown between stages in Simple 5-Stage View (UX-S-03) */}
                {viewMode === "simple" && slot === "trigger" && (
                  <div className="dd-guard-rail" aria-label="기본 가드: 들어오는 내용 검사 (빼기 불가)">
                    <span className="dd-row" style={{ gap: 8 }}>
                      <ShieldIcon size={16} />
                      <span>들어오는 내용 검사 · 기본 가드</span>
                    </span>
                    <span className="dd-row" style={{ gap: 4, fontSize: 13 }}>
                      <LockIcon size={14} /> 빼기 불가
                    </span>
                  </div>
                )}
                {viewMode === "simple" && slot === "think" && (
                  <div className="dd-guard-rail" aria-label="기본 가드: 행동 전 검사 (빼기 불가)">
                    <span className="dd-row" style={{ gap: 8 }}>
                      <ShieldIcon size={16} />
                      <span>행동 전 검사 · 기본 가드</span>
                    </span>
                    <span className="dd-row" style={{ gap: 4, fontSize: 13 }}>
                      <LockIcon size={14} /> 빼기 불가
                    </span>
                  </div>
                )}
                {viewMode === "simple" && slot === "result" && (
                  <div className="dd-guard-rail" aria-label="기본 가드: 답하기 전 검사 (빼기 불가)">
                    <span className="dd-row" style={{ gap: 8 }}>
                      <ShieldIcon size={16} />
                      <span>답하기 전 검사 · 기본 가드</span>
                    </span>
                    <span className="dd-row" style={{ gap: 4, fontSize: 13 }}>
                      <LockIcon size={14} /> 빼기 불가
                    </span>
                  </div>
                )}
              </div>
            );
          })}

          {/* Locked Platform Record Stage */}
          <div className="dd-slot dd-slot--locked dd-row dd-row--between">
            <span className="dd-row" style={{ gap: 8, fontWeight: 600 }}>
              <LockIcon size={16} />
              <span>기록 · 모든 실행과 가드 판정을 안전하게 남겨요</span>
            </span>
            <StatusBadge variant="neutral" label="플랫폼 고정" icon="lock" />
          </div>

          {/* Sticky Apply / Save Candidate Bar */}
          <div className="dd-sticky-bar">
            <div>
              <strong>
                {dirty
                  ? "바뀐 조립이 있어요. 적용하면 새 조립 버전이 생겨요."
                  : `조립 버전 r${agent.live_revision_number ?? 1} 적용 중`}
              </strong>
              <div className="dd-help">진행 중인 실행은 이전 조립으로 끝나요.</div>
            </div>
            <div className="dd-row">
              <button
                type="button"
                className="dd-btn dd-btn--secondary"
                onClick={() => void handleApply(true)}
                disabled={saving}
              >
                후보로 저장
              </button>
              <button
                type="button"
                className="dd-btn dd-btn--primary"
                onClick={() => void handleApply(false)}
                disabled={saving}
              >
                {saving ? "적용 중..." : "적용 (새 조립 버전 생성)"}
              </button>
            </div>
          </div>

          {/* Inline Side-Effect-Free Test Run (F-150) */}
          <section className="dd-card dd-stack">
            <h3 style={{ margin: 0, fontSize: 18 }}>시험 실행 (F-150)</h3>
            <p className="dd-help" style={{ margin: 0 }}>
              실제 메일을 보내거나 바깥을 바꾸지 않고 현재 조립으로 안전하게 시험해요.
            </p>
            {dirty && (
              <div
                role="status"
                style={{
                  padding: "var(--space-2) var(--space-3)",
                  borderRadius: "var(--radius-md)",
                  background: "var(--status-warning-bg-subtle)",
                  color: "var(--status-warning-text)",
                  fontSize: 13,
                  fontWeight: 600,
                }}
              >
                아직 저장하지 않은 조립 변경이 있어요. 시험 실행은 저장된 적용 버전으로 실행되므로, 바뀐 구성을 시험하려면 먼저 &quot;적용&quot;을 눌러 주세요.
              </div>
            )}
            <div className="dd-row">
              <input
                type="text"
                className="dd-input"
                style={{ flex: 1 }}
                value={testInput}
                onChange={(e) => setTestInput(e.target.value)}
                aria-label="시험할 말 입력"
              />
              <button
                type="button"
                className="dd-btn dd-btn--secondary"
                onClick={() => void handleRunTest()}
                disabled={testRunning}
              >
                {testRunning ? "시험 중..." : "시험 실행하기"}
              </button>
            </div>
            {testResult && (
              <div className="dd-card dd-card--sunken" style={{ padding: "var(--space-4)" }}>
                <div className="dd-row" style={{ marginBottom: 8 }}>
                  <CheckCircleIcon size={16} style={{ color: "var(--status-success-icon)" }} />
                  <strong>시험 실행 결과 (쓰기 흉내)</strong>
                </div>
                <SafeMarkdown source={testResult.output} provenance="model" />
              </div>
            )}
          </section>

          {/* F-302 Schedule & F-303 Webhook Trigger Management */}
          <section className="dd-card dd-stack" aria-labelledby="triggers-heading">
            <div className="dd-row dd-row--between">
              <div>
                <h3 id="triggers-heading" style={{ margin: 0, fontSize: 18 }}>
                  예약(Cron) · 인바운드 웹훅 트리거 (F-302 / F-303)
                </h3>
                <p className="dd-help" style={{ margin: "2px 0 0" }}>
                  정한 시각마다 자동으로 깨우거나 외부 서비스의 HMAC 서명 웹훅으로 에이전트를 실행해요.
                </p>
              </div>
              <StatusBadge variant="info" label={`${triggers.length}개 등록`} icon="info" />
            </div>

            {createdWebhookInfo && (
              <div
                className="dd-card dd-card--attention dd-stack dd-stack--sm"
                style={{ padding: "var(--space-4)" }}
                data-testid="webhook-created-notice"
              >
                <div className="dd-row dd-row--between">
                  <strong>
                    웹훅 &quot;{createdWebhookInfo.name || "새 웹훅"}&quot;이 생성됐어요!
                  </strong>
                  <button
                    type="button"
                    className="dd-btn dd-btn--ghost dd-btn--sm"
                    onClick={() => setCreatedWebhookInfo(null)}
                  >
                    확인했어요
                  </button>
                </div>
                <p className="dd-help" style={{ margin: 0, color: "var(--status-warning-text)", fontWeight: 600 }}>
                  이 웹훅 시크릿은 지금 한 번만 표시돼요. 안전한 곳에 꼭 복사해 보관해 주세요.
                </p>
                {createdWebhookInfo.webhook_url && (
                  <div className="dd-row dd-row--between" style={{ gap: 8 }}>
                    <span className="dd-mono" style={{ fontSize: 13, wordBreak: "break-all" }}>
                      URL: {createdWebhookInfo.webhook_url}
                    </span>
                    <button
                      type="button"
                      className="dd-btn dd-btn--secondary dd-btn--sm"
                      onClick={() => void copyToClipboard("url", createdWebhookInfo.webhook_url ?? "")}
                    >
                      {copiedKey === "url" ? "복사됨" : "URL 복사"}
                    </button>
                  </div>
                )}
                {createdWebhookInfo.webhook_secret && (
                  <div className="dd-row dd-row--between" style={{ gap: 8 }}>
                    <span className="dd-mono" style={{ fontSize: 13, wordBreak: "break-all" }}>
                      Secret: {createdWebhookInfo.webhook_secret}
                    </span>
                    <button
                      type="button"
                      className="dd-btn dd-btn--secondary dd-btn--sm"
                      onClick={() => void copyToClipboard("secret", createdWebhookInfo.webhook_secret ?? "")}
                    >
                      {copiedKey === "secret" ? "복사됨" : "시크릿 복사"}
                    </button>
                  </div>
                )}
              </div>
            )}

            {triggers.length === 0 ? (
              <p className="dd-help" style={{ margin: 0 }}>
                아직 등록된 예약·웹훅 트리거가 없어요. 아래에서 바로 추가해 보세요.
              </p>
            ) : (
              <div className="dd-stack dd-stack--sm">
                {triggers.map((tr) => (
                  <div
                    key={tr.id}
                    className="dd-row dd-row--between"
                    style={{
                      padding: "var(--space-3) var(--space-4)",
                      borderRadius: "var(--radius-md)",
                      background: "var(--bg-sunken)",
                      border: "1px solid var(--border-default)",
                    }}
                  >
                    <div className="dd-stack" style={{ gap: 2 }}>
                      <div className="dd-row" style={{ gap: 8 }}>
                        <ClockIcon size={15} />
                        <StatusBadge
                          variant={tr.kind === "webhook" ? "attention" : "info"}
                          label={tr.kind === "webhook" ? "웹훅" : "예약 (Cron)"}
                        />
                        <strong>{tr.name || (tr.kind === "webhook" ? "인바운드 웹훅" : tr.cron_expr)}</strong>
                        {tr.cron_expr && <span className="dd-mono dd-help">{tr.cron_expr}</span>}
                      </div>
                      {tr.prompt && <div style={{ fontSize: 14 }}>{tr.prompt}</div>}
                      {tr.webhook_url && (
                        <div className="dd-help dd-mono" style={{ fontSize: 12 }}>
                          {tr.webhook_url}
                        </div>
                      )}
                      {tr.last_fired_at && (
                        <div className="dd-help">마지막 실행: {formatTime(tr.last_fired_at)}</div>
                      )}
                    </div>
                    {onDeleteTrigger && (
                      <button
                        type="button"
                        className="dd-btn dd-btn--danger-outline dd-btn--sm"
                        onClick={() => void handleRemoveTrigger(tr.id)}
                        disabled={deletingTriggerId === tr.id}
                      >
                        <TrashIcon size={14} /> {deletingTriggerId === tr.id ? "삭제 중..." : "삭제"}
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}

            {onCreateTrigger && (
              <form
                onSubmit={handleAddTrigger}
                className="dd-card dd-card--sunken dd-stack dd-stack--sm"
                style={{ padding: "var(--space-4)" }}
              >
                <div className="dd-row">
                  <button
                    type="button"
                    className={`dd-btn ${triggerKind === "schedule" ? "dd-btn--secondary" : "dd-btn--ghost"} dd-btn--sm`}
                    onClick={() => {
                      setTriggerKind("schedule");
                      setTriggerError(null);
                    }}
                  >
                    예약 (Cron) 추가
                  </button>
                  <button
                    type="button"
                    className={`dd-btn ${triggerKind === "webhook" ? "dd-btn--secondary" : "dd-btn--ghost"} dd-btn--sm`}
                    onClick={() => {
                      setTriggerKind("webhook");
                      setTriggerError(null);
                    }}
                  >
                    인바운드 웹훅 추가
                  </button>
                </div>

                {triggerKind === "schedule" ? (
                  <div className="dd-grid dd-grid--2">
                    <div className="dd-field">
                      <label htmlFor="trigger-cron-input" className="dd-label">
                        Cron 표현식
                      </label>
                      <input
                        id="trigger-cron-input"
                        type="text"
                        className="dd-input dd-mono"
                        placeholder="예: 0 8 * * * (매일 오전 8시)"
                        value={triggerCron}
                        onChange={(e) => setTriggerCron(e.target.value)}
                      />
                    </div>
                    <div className="dd-field">
                      <label htmlFor="trigger-sched-name" className="dd-label">
                        이름 (선택)
                      </label>
                      <input
                        id="trigger-sched-name"
                        type="text"
                        className="dd-input"
                        placeholder="예: 매일 아침 브리핑"
                        value={triggerName}
                        onChange={(e) => setTriggerName(e.target.value)}
                      />
                    </div>
                  </div>
                ) : (
                  <div className="dd-field">
                    <label htmlFor="trigger-hook-name" className="dd-label">
                      웹훅 이름
                    </label>
                    <input
                      id="trigger-hook-name"
                      type="text"
                      className="dd-input"
                      placeholder="예: GitHub 릴리스 알림"
                      value={triggerName}
                      onChange={(e) => setTriggerName(e.target.value)}
                    />
                  </div>
                )}

                <div className="dd-field">
                  <label htmlFor="trigger-prompt-input" className="dd-label">
                    실행 시 전달할 요청 (프롬프트)
                  </label>
                  <input
                    id="trigger-prompt-input"
                    type="text"
                    className="dd-input"
                    placeholder="예: 오늘 중요한 일정을 요약해 줘"
                    value={triggerPrompt}
                    onChange={(e) => setTriggerPrompt(e.target.value)}
                  />
                </div>

                {triggerError && (
                  <p role="alert" style={{ margin: 0, color: "var(--status-danger-text)", fontSize: 14, fontWeight: 600 }}>
                    {triggerError}
                  </p>
                )}

                <div className="dd-row" style={{ justifyContent: "flex-end" }}>
                  <button type="submit" className="dd-btn dd-btn--secondary" disabled={triggerBusy}>
                    <PlusIcon size={15} />{" "}
                    {triggerBusy
                      ? "등록 중..."
                      : triggerKind === "schedule"
                        ? "예약 트리거 추가"
                        : "웹훅 트리거 생성"}
                  </button>
                </div>
              </form>
            )}
          </section>

          {/* Revision History + Promote / Rollback */}
          {revisions.length > 0 && (
            <section className="dd-card dd-stack">
              <h3 style={{ margin: 0, fontSize: 18 }}>조립 버전 기록</h3>
              <div className="dd-stack dd-stack--sm">
                {revisions.map((rev) => {
                  const isLive = rev.id === agent.live_revision_id || rev.label === "live";
                  const isCandidate = rev.id === agent.candidate_revision_id || rev.label === "candidate";
                  return (
                    <div
                      key={rev.id}
                      className="dd-row dd-row--between"
                      style={{
                        padding: "var(--space-3) var(--space-4)",
                        borderRadius: "var(--radius-md)",
                        background: "var(--bg-sunken)",
                      }}
                    >
                      <div className="dd-row" style={{ gap: 8 }}>
                        <strong>r{rev.revision_number}</strong>
                        {isLive && <StatusBadge variant="success" label="적용 중" icon="check" />}
                        {isCandidate && <StatusBadge variant="attention" label="후보" icon="info" />}
                        <span className="dd-help">
                          {rev.summary ?? `블록 ${rev.blocks?.length ?? 0}개`}
                        </span>
                      </div>
                      <div className="dd-row">
                        {isCandidate && (
                          <button
                            type="button"
                            className="dd-btn dd-btn--secondary dd-btn--sm"
                            onClick={() => void handlePromote(rev.id)}
                            disabled={revBusyId !== null}
                          >
                            {revBusyId === rev.id ? "승격 중..." : "적용 중으로 승격"}
                          </button>
                        )}
                        {!isLive && (
                          <button
                            type="button"
                            className="dd-btn dd-btn--ghost dd-btn--sm"
                            onClick={() => void handleRollback(rev.id)}
                            disabled={revBusyId !== null}
                          >
                            {revBusyId === rev.id ? "되돌리는 중..." : "이 버전으로 되돌리기"}
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </section>
          )}
        </div>
      </div>

      {/* Blind A/B Compare Modal (F-151, R-04) */}
      {compareOpen && (
        <div className="dd-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="compare-modal-title">
          <div className="dd-modal dd-modal--wide dd-stack">
            <div className="dd-row dd-row--between">
              <div>
                <h2 id="compare-modal-title" style={{ margin: 0, fontSize: 21 }}>
                  블라인드 A/B 성능 비교
                </h2>
                <p className="dd-help" style={{ margin: "2px 0 0" }}>
                  편견 없이 답의 품질만 먼저 골라 주세요. 승자를 고르면 버전 정보와 속도·가드 결과가 공개돼요.
                </p>
              </div>
              <button
                type="button"
                className="dd-btn dd-btn--ghost"
                onClick={() => setCompareOpen(false)}
                disabled={compareBusy || comparePromoting}
              >
                닫기
              </button>
            </div>

            <div className="dd-grid dd-grid--2">
              <div className="dd-field">
                <label htmlFor="cmp-rev-a" className="dd-label">
                  비교 대상 1
                </label>
                <select
                  id="cmp-rev-a"
                  className="dd-select"
                  value={revAId}
                  onChange={(e) => setRevAId(e.target.value)}
                >
                  {revisions.length > 0 ? (
                    revisions.map((r) => (
                      <option key={r.id} value={r.id}>
                        r{r.revision_number} ({r.label ?? "이전"})
                      </option>
                    ))
                  ) : (
                    <option value={revAId}>현재 적용 버전</option>
                  )}
                </select>
              </div>

              <div className="dd-field">
                <label htmlFor="cmp-rev-b" className="dd-label">
                  비교 대상 2
                </label>
                <select
                  id="cmp-rev-b"
                  className="dd-select"
                  value={revBId}
                  onChange={(e) => setRevBId(e.target.value)}
                >
                  {revisions.length > 0 ? (
                    revisions.map((r) => (
                      <option key={r.id} value={r.id}>
                        r{r.revision_number} ({r.label ?? "이전"})
                      </option>
                    ))
                  ) : (
                    <option value={revBId}>후보 버전</option>
                  )}
                </select>
              </div>
            </div>

            <div className="dd-row">
              <input
                type="text"
                className="dd-input"
                style={{ flex: 1 }}
                value={compareInput}
                onChange={(e) => setCompareInput(e.target.value)}
                placeholder="두 버전에 똑같이 물어볼 말을 입력하세요"
              />
              <button
                type="button"
                className="dd-btn dd-btn--primary"
                onClick={() => void handleStartCompare()}
                disabled={compareBusy}
              >
                {compareBusy ? "비교 실행 중..." : "블라인드 비교 시작"}
              </button>
            </div>

            {compareBatch && (
              <div className="dd-stack">
                <div className="dd-grid dd-grid--2">
                  {(["A", "B"] as const).map((side) => {
                    const output = side === "A" ? compareBatch.output_a : compareBatch.output_b;
                    const metrics = side === "A" ? compareBatch.metrics_a : compareBatch.metrics_b;
                    const isWinner = compareBatch.winner === side;
                    return (
                      <div
                        key={side}
                        className={`dd-card dd-stack ${isWinner ? "dd-card--attention" : ""}`}
                      >
                        <div className="dd-row dd-row--between">
                          <strong style={{ fontSize: 17 }}>답변 {side}</strong>
                          {compareBatch.revealed ? (
                            <StatusBadge
                              variant={isWinner ? "success" : "neutral"}
                              label={isWinner ? "내가 고른 승자" : "비교 대상"}
                            />
                          ) : (
                            <StatusBadge variant="neutral" label="버전·지표 숨김" icon="lock" />
                          )}
                        </div>

                        <div className="dd-card dd-card--sunken" style={{ padding: "var(--space-3)" }}>
                          <SafeMarkdown source={output} provenance="model" />
                        </div>

                        {!compareBatch.revealed ? (
                          <button
                            type="button"
                            className="dd-btn dd-btn--secondary"
                            onClick={() => void handlePickWinner(side)}
                            disabled={compareBusy}
                          >
                            <HandIcon size={16} /> 답변 {side}가 더 좋아요
                          </button>
                        ) : (
                          <div className="dd-help">
                            <div>
                              버전:{" "}
                              {metrics?.revision_label ??
                                metrics?.revision_id ??
                                "버전 정보 없음"}
                            </div>
                            <div>
                              응답 속도:{" "}
                              {metrics?.latency_ms !== undefined ? `${metrics.latency_ms}ms` : "측정 없음"} ·
                              토큰: {metrics?.tokens !== undefined ? metrics.tokens : "측정 없음"} ·
                              가드:{" "}
                              {metrics?.guard_verdict
                                ? formatGuardVerdict(metrics.guard_verdict).label
                                : "기록 없음"}
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>

                {compareBatch.revealed && winningRevisionId && (
                  <div className="dd-row dd-row--between" style={{ paddingTop: 4 }}>
                    <span className="dd-help">
                      {winningRevisionId === agent.live_revision_id
                        ? "고르신 버전이 이미 현재 적용 중인 조립 버전이에요."
                        : "고르신 이긴 버전을 바로 현재 적용 버전으로 승격할 수 있어요."}
                    </span>
                    {winningRevisionId !== agent.live_revision_id && (
                      <button
                        type="button"
                        className="dd-btn dd-btn--primary"
                        onClick={() => void handlePromoteWinner(winningRevisionId)}
                        disabled={comparePromoting}
                      >
                        {comparePromoting ? "적용 중..." : "이긴 버전 적용하기"}
                      </button>
                    )}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
