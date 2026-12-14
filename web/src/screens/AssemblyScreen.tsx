// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useMemo, useState, type KeyboardEvent } from "react";
import {
  ArrowDownIcon,
  ArrowUpIcon,
  BlocksIcon,
  BrainIcon,
  CheckCircleIcon,
  HandIcon,
  LockIcon,
  MessageIcon,
  PlusIcon,
  ShieldIcon,
  TrashIcon,
} from "../components/Icons";
import { SafeMarkdown } from "../components/SafeMarkdown";
import { StatusBadge } from "../components/StatusBadge";
import { BUILTIN_DRAWER_BLOCKS } from "../lib/demoData";
import { KIND_LABELS, SLOT_LABELS } from "../lib/format";
import type { Agent, CompareBatch, MarketPlugin, RuntimeBlock, SlotName } from "../lib/types";

export interface AssemblyScreenProps {
  agent: Agent;
  marketplace: MarketPlugin[];
  onSwitchSubTab: (tab: "chat" | "assembly" | "brain" | "activity") => void;
  onGoMarket: () => void;
  onSaveAssembly: (blocks: RuntimeBlock[], saveAsCandidate: boolean) => Promise<void>;
  onPromoteRevision: (targetRevisionId?: string) => Promise<void>;
  onRollbackRevision: (targetRevisionId: string) => Promise<void>;
  onTestRun: (message: string) => Promise<{ output: string; summary?: string }>;
  onCompare: (inputText: string, revA: string, revB: string) => Promise<CompareBatch>;
  onPickCompareWinner: (batchId: string, winner: "A" | "B") => Promise<CompareBatch>;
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
      return block.kind === "channel";
    default:
      return false;
  }
}

/**
 * UX-S-03 — LEGO Block Assembly Studio
 * - Simple 5-stage & Advanced 9-stage toggle (UX-P-03)
 * - Unremovable default platform guards with lock icon (UX-P-04)
 * - Priority Up/Down buttons + Space/Arrow keyboard reordering (WCAG 2.2 2.5.7, R-08)
 * - Immutable AgentRevision apply/candidate/promote/rollback + Test Run (F-150) + Blind A/B Compare (F-151)
 */
export function AssemblyScreen({
  agent,
  marketplace,
  onSwitchSubTab,
  onGoMarket,
  onSaveAssembly,
  onPromoteRevision,
  onRollbackRevision,
  onTestRun,
  onCompare,
  onPickCompareWinner,
}: AssemblyScreenProps) {
  const initialBlocks = useMemo(() => {
    const liveRev = agent.revisions?.find((r) => r.id === agent.live_revision_id) ?? agent.revisions?.[0];
    return (agent.blocks && agent.blocks.length > 0 ? agent.blocks : liveRev?.blocks ?? []).map((b, idx) => ({
      ...b,
      priority: b.priority || idx + 1,
    }));
  }, [agent]);

  const [blocks, setBlocks] = useState<RuntimeBlock[]>(initialBlocks);
  const [dirty, setDirty] = useState(false);
  const [viewMode, setViewMode] = useState<"simple" | "advanced">("simple");
  const [drawerQuery, setDrawerQuery] = useState("");
  const [draggingBlock, setDraggingBlock] = useState<RuntimeBlock | null>(null);
  const [grabbedBlockId, setGrabbedBlockId] = useState<string | null>(null);
  const [liveAnnouncement, setLiveAnnouncement] = useState("");
  const [saving, setSaving] = useState(false);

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

  useEffect(() => {
    setBlocks(initialBlocks);
    setDirty(false);
  }, [agent.id, initialBlocks]);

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

  function getSlotBlocks(slot: SlotName): RuntimeBlock[] {
    if (viewMode === "simple" && slot === "think") {
      return blocks
        .filter((b) => b.slot === "think" || b.slot === "context")
        .sort((a, b) => a.priority - b.priority);
    }
    return blocks.filter((b) => b.slot === slot).sort((a, b) => a.priority - b.priority);
  }

  function normalizePriorities(list: RuntimeBlock[]): RuntimeBlock[] {
    const bySlot = new Map<string, RuntimeBlock[]>();
    for (const item of list) {
      const key = item.slot;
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

  function attachBlock(template: RuntimeBlock, targetSlot?: SlotName) {
    const resolvedSlot =
      targetSlot && isBlockCompatibleWithSlot(template, targetSlot)
        ? targetSlot === "think" && template.kind === "knowledge"
          ? "context"
          : targetSlot
        : template.slot;

    const alreadySame = blocks.some((b) => b.slot === resolvedSlot && b.name === template.name);
    if (alreadySame) {
      setLiveAnnouncement(`"${template.name}" 블록은 이미 ${SLOT_LABELS[resolvedSlot].title} 자리에 꽂혀 있어요.`);
      return;
    }

    const nextBlock: RuntimeBlock = {
      ...template,
      id: `${template.id}-${Date.now()}`,
      slot: resolvedSlot,
      priority: blocks.filter((b) => b.slot === resolvedSlot).length + 1,
      enabled: true,
    };
    setBlocks((prev) => normalizePriorities([...prev, nextBlock]));
    setDirty(true);
    setLiveAnnouncement(`"${template.name}" 블록을 ${SLOT_LABELS[resolvedSlot].title} 자리에 꽂았어요.`);
  }

  function removeBlock(block: RuntimeBlock) {
    if (block.is_default_guard) {
      setLiveAnnouncement("기본 가드는 뺄 수 없어요. 더 엄격한 가드를 추가할 수는 있어요.");
      return;
    }
    setBlocks((prev) => normalizePriorities(prev.filter((b) => b.id !== block.id)));
    setDirty(true);
    setLiveAnnouncement(`"${block.name}" 블록을 뺐어요.`);
  }

  function toggleBlockEnabled(block: RuntimeBlock) {
    if (block.is_default_guard) {
      setLiveAnnouncement("기본 가드는 끌 수 없어요.");
      return;
    }
    setBlocks((prev) =>
      prev.map((b) => (b.id === block.id ? { ...b, enabled: !b.enabled } : b))
    );
    setDirty(true);
    setLiveAnnouncement(`"${block.name}" 블록을 ${block.enabled ? "껐어요" : "켰어요"}.`);
  }

  function moveBlockPriority(block: RuntimeBlock, direction: "up" | "down") {
    const slotGroup = blocks
      .filter((b) => b.slot === block.slot)
      .sort((a, b) => a.priority - b.priority);
    const idx = slotGroup.findIndex((b) => b.id === block.id);
    if (idx === -1) return;
    const targetIdx = direction === "up" ? idx - 1 : idx + 1;
    if (targetIdx < 0 || targetIdx >= slotGroup.length) return;

    const reordered = [...slotGroup];
    const [moved] = reordered.splice(idx, 1);
    reordered.splice(targetIdx, 0, moved);

    const updatedSlotGroup = reordered.map((item, i) => ({ ...item, priority: i + 1 }));
    const updatedMap = new Map(updatedSlotGroup.map((item) => [item.id, item]));

    setBlocks((prev) => prev.map((item) => updatedMap.get(item.id) ?? item));
    setDirty(true);
    setLiveAnnouncement(
      `${block.name} 순서를 ${SLOT_LABELS[block.slot].title} ${targetIdx + 1}번으로 옮겼어요.`
    );
  }

  function handleBlockKeyDown(e: KeyboardEvent<HTMLDivElement>, block: RuntimeBlock) {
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
    try {
      await onSaveAssembly(blocks, saveAsCandidate);
      setDirty(false);
    } finally {
      setSaving(false);
    }
  }

  async function handleRunTest() {
    if (!testInput.trim()) return;
    setTestRunning(true);
    try {
      const res = await onTestRun(testInput.trim());
      setTestResult(res);
    } finally {
      setTestRunning(false);
    }
  }

  async function handleStartCompare() {
    if (!compareInput.trim()) return;
    setCompareBusy(true);
    try {
      const batch = await onCompare(compareInput.trim(), revAId, revBId);
      setCompareBatch(batch);
    } finally {
      setCompareBusy(false);
    }
  }

  async function handlePickWinner(winner: "A" | "B") {
    if (!compareBatch) return;
    setCompareBusy(true);
    try {
      const revealed = await onPickCompareWinner(compareBatch.batch_id, winner);
      setCompareBatch({ ...revealed, winner, revealed: true });
    } finally {
      setCompareBusy(false);
    }
  }

  const slotsToShow = viewMode === "simple" ? SIMPLE_SLOTS : ADVANCED_SLOTS;
  const revisions = agent.revisions ?? [];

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

      {/* Main 2-column LEGO Assembly Studio */}
      <div className="dd-assembly-layout">
        {/* Left: Block Drawer */}
        <aside className="dd-card dd-stack" aria-label="블록 서랍">
          <div className="dd-row dd-row--between">
            <h2 style={{ margin: 0, fontSize: 18 }}>블록 서랍</h2>
            <button type="button" className="dd-btn dd-btn--ghost dd-btn--sm" onClick={onGoMarket}>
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
                      className="dd-help"
                      style={{
                        padding: "var(--space-3)",
                        borderRadius: "var(--radius-md)",
                        background: "var(--bg-sunken)",
                      }}
                    >
                      꽂힌 블록이 없어요. 왼쪽 서랍에서 블록을 끌어다 놓거나 &quot;꽂기&quot; 버튼을 눌러 보세요.
                    </div>
                  ) : (
                    <div className="dd-stack dd-stack--sm">
                      {slotBlocks.map((blk, bIdx) => (
                        <div
                          key={blk.id}
                          tabIndex={0}
                          onKeyDown={(e) => handleBlockKeyDown(e, blk)}
                          className={`dd-block-card ${!blk.enabled ? "dd-block-card--disabled" : ""} ${
                            grabbedBlockId === blk.id ? "dd-block-card--grabbed" : ""
                          }`}
                          data-testid={`assembly-block-${blk.slot}-${bIdx}`}
                        >
                          <div className="dd-row" style={{ gap: 10 }}>
                            <span className="dd-priority-num" title={`우선순위 ${blk.priority}번`}>
                              {blk.priority}
                            </span>
                            <div>
                              <div className="dd-row" style={{ gap: 6 }}>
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
                            </div>
                          </div>

                          <div className="dd-row" style={{ gap: 4 }}>
                            <button
                              type="button"
                              className="dd-btn dd-btn--secondary dd-btn--sm"
                              onClick={() => moveBlockPriority(blk, "up")}
                              disabled={bIdx === 0 || blk.is_default_guard}
                              aria-label={`${blk.name} 위로 옮기기`}
                            >
                              <ArrowUpIcon size={15} /> 위로
                            </button>
                            <button
                              type="button"
                              className="dd-btn dd-btn--secondary dd-btn--sm"
                              onClick={() => moveBlockPriority(blk, "down")}
                              disabled={bIdx === slotBlocks.length - 1 || blk.is_default_guard}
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
                      ))}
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
                            onClick={() => void onPromoteRevision(rev.id)}
                          >
                            적용 중으로 승격
                          </button>
                        )}
                        {!isLive && (
                          <button
                            type="button"
                            className="dd-btn dd-btn--ghost dd-btn--sm"
                            onClick={() => void onRollbackRevision(rev.id)}
                          >
                            이 버전으로 되돌리기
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
              <button type="button" className="dd-btn dd-btn--ghost" onClick={() => setCompareOpen(false)}>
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
                          <div>버전: {metrics?.revision_label ?? metrics?.revision_id ?? (side === "A" ? revAId : revBId)}</div>
                          <div>응답 속도: {metrics?.latency_ms ?? 420}ms · 토큰: {metrics?.tokens ?? 128} · 가드: {metrics?.guard_verdict ?? "통과"}</div>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
