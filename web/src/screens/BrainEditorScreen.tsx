// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangleIcon,
  BlocksIcon,
  BrainIcon,
  LockIcon,
  MessageIcon,
  PlusIcon,
  ShieldIcon,
  TrashIcon,
} from "../components/Icons";
import { SafeMarkdown } from "../components/SafeMarkdown";
import { StatusBadge } from "../components/StatusBadge";
import { ApiError, ReauthCancelledError } from "../lib/api";
import { DEFAULT_LOCKED_D93_RULES } from "../lib/demoData";
import { AUTONOMY_META, formatGuardVerdict, formatTime } from "../lib/format";
import type {
  Agent,
  AutonomyLevel,
  BrainData,
  BrainDiffLine,
  BrainDiffResponse,
  BrainLabelMove,
  BrainRunLimits,
  BrainTestRunResponse,
  BrainVersion,
  BrainWorkingCopy,
  LockedAlwaysApproveRule,
} from "../lib/types";

export interface BrainEditorScreenProps {
  agent: Agent;
  currentBrain?: BrainVersion;
  versions: BrainVersion[];
  serverDraft?: BrainWorkingCopy | null;
  labelMoves?: BrainLabelMove[];
  lockedAlwaysApprove?: LockedAlwaysApproveRule[];
  workspaceAutonomyCap?: AutonomyLevel;
  isViewer?: boolean;
  onSwitchSubTab: (tab: "chat" | "assembly" | "brain" | "activity") => void;
  onSaveBrain: (input: BrainData & { save_as_candidate?: boolean; note?: string }) => Promise<void>;
  onSaveBrainDraft?: (input: { data: BrainData; base_version_number?: number; note?: string }) => Promise<void>;
  onDiscardBrainDraft?: () => Promise<void>;
  onTestBrain?: (inputText: string, draft: BrainData) => Promise<BrainTestRunResponse>;
  onSetBrainVersionHidden?: (versionNumber: number, hidden: boolean) => Promise<void>;
  onRollbackBrain: (versionNumber: number) => Promise<void>;
  onDiffBrain: (
    fromVer: string,
    toVer: string,
    mode?: "fields" | "assembled"
  ) => Promise<BrainDiffResponse | BrainDiffLine[]>;
}

type EditableTextSectionKey = "persona" | "skills" | "policy_do" | "policy_dont";

const EDITABLE_TEXT_HEADING_MAP: Record<string, EditableTextSectionKey> = {
  "성격과 말투": "persona",
  persona: "persona",
  "성격과 말투 (persona)": "persona",
  "할 줄 아는 일": "skills",
  skill: "skills",
  skills: "skills",
  "할 줄 아는 일 (skill)": "skills",
  "해도 되는 일": "policy_do",
  "policy do": "policy_do",
  policy_do: "policy_do",
  do: "policy_do",
  "하지 말 것": "policy_dont",
  "policy don't": "policy_dont",
  "policy dont": "policy_dont",
  policy_dont: "policy_dont",
  "don't": "policy_dont",
  dont: "policy_dont",
};

// ActionRules headings MUST NEVER be editable from Text Mode (F-203)
const IGNORED_ACTION_RULE_HEADINGS = new Set([
  "먼저 물어볼 일",
  "ask first",
  "policy ask first",
  "policy_ask_first",
  "ask_first",
  "허용 도메인",
  "allowed domains",
  "allowed_domains",
  "domains",
]);

/**
 * F-203: Text Mode serializes ONLY guidance sections (Persona, Skills, Policy Do, Policy Don't).
 * ActionRules (# 먼저 물어볼 일, # 허용 도메인) are STRICTLY stripped from editable text!
 */
export function serializeBrainEditableText(data: BrainData): string {
  return [
    "# 성격과 말투",
    data.persona,
    "",
    "# 할 줄 아는 일",
    ...data.skills.map((s) => `- ${s}`),
    "",
    "# 해도 되는 일",
    ...data.policy_do.map((s) => `- ${s}`),
    "",
    "# 하지 말 것",
    ...data.policy_dont.map((s) => `- ${s}`),
  ].join("\n");
}

/**
 * F-203: Parse Text Mode back to BrainData while STRICTLY preserving ActionRules
 * (`policy_ask_first`, `allowed_domains`, `autonomy_level`, `run_limits`) from `fallback`.
 */
export function parseBrainEditableText(raw: string, fallback: BrainData): BrainData {
  const sections: Partial<Record<EditableTextSectionKey, string[]>> = {};
  const unparsed: string[] = [];
  let current: EditableTextSectionKey | "ignored" | null = null;

  for (const line of raw.split(/\r?\n/)) {
    const headingMatch = /^#{1,3}\s+(.+)$/.exec(line.trim());
    if (headingMatch) {
      const heading = headingMatch[1].trim().toLowerCase();
      if (IGNORED_ACTION_RULE_HEADINGS.has(heading)) {
        current = "ignored";
        continue;
      }
      const mapped = EDITABLE_TEXT_HEADING_MAP[heading];
      if (mapped) {
        current = mapped;
        sections[current] = [];
        continue;
      }
      current = null;
      unparsed.push(line);
      continue;
    }
    if (current === "ignored") continue;
    if (!current) {
      if (line.trim()) unparsed.push(line);
      continue;
    }
    if (current === "persona") {
      const trimmedRight = line.replace(/\s+$/, "");
      if (trimmedRight !== "" || (sections.persona && sections.persona.length > 0)) {
        sections.persona!.push(trimmedRight);
      }
    } else {
      const trimmed = line.trim();
      if (trimmed) {
        sections[current]!.push(trimmed.replace(/^[-*]\s+/, ""));
      }
    }
  }

  const personaLines = sections.persona ? [...sections.persona] : undefined;
  while (personaLines && personaLines.length > 0 && personaLines[personaLines.length - 1] === "") {
    personaLines.pop();
  }

  return {
    persona: personaLines !== undefined ? personaLines.join("\n") : fallback.persona,
    skills: sections.skills ?? fallback.skills,
    policy_do: sections.policy_do ?? fallback.policy_do,
    policy_dont: sections.policy_dont ?? fallback.policy_dont,
    // ActionRules ALWAYS preserved verbatim from Form state (F-203)
    policy_ask_first: fallback.policy_ask_first,
    allowed_domains: fallback.allowed_domains,
    autonomy_level: fallback.autonomy_level,
    run_limits: fallback.run_limits,
    unparsed_chunks: unparsed.length > 0 ? unparsed : fallback.unparsed_chunks,
    raw_text: raw,
  };
}

const AUTONOMY_RANK: Record<AutonomyLevel, number> = { L0: 0, L1: 1, L2: 2, L3: 3 };

function computeEffectiveAutonomy(requested: AutonomyLevel, cap?: AutonomyLevel): {
  effective: AutonomyLevel;
  capped: boolean;
} {
  if (!cap) return { effective: requested, capped: false };
  if (AUTONOMY_RANK[requested] > AUTONOMY_RANK[cap]) {
    return { effective: cap, capped: true };
  }
  return { effective: requested, capped: false };
}

function formatOriginKo(origin?: string): string {
  switch ((origin || "").toLowerCase()) {
    case "rollback":
      return "되돌리기";
    case "memory_promote":
      return "기억에서 승격";
    case "initial":
    case "template":
      return "초기 생성";
    case "edit":
    default:
      return origin || "직접 편집";
  }
}

interface ListEditorProps {
  id: string;
  fieldKey: string;
  label: string;
  help: string;
  badgeText: string;
  badgeVariant: "info" | "success";
  items: string[];
  placeholder: string;
  disabled?: boolean;
  draftsRef: React.MutableRefObject<Record<string, string>>;
  onChange: (next: string[]) => void;
}

function StringListEditor({
  id,
  fieldKey,
  label,
  help,
  badgeText,
  badgeVariant,
  items,
  placeholder,
  disabled,
  draftsRef,
  onChange,
}: ListEditorProps) {
  const [draft, setDraft] = useState("");

  function commitDraft() {
    if (disabled) return;
    const val = draft.trim();
    if (!val) return;
    onChange([...items, val]);
    setDraft("");
    draftsRef.current[fieldKey] = "";
  }

  return (
    <div className="dd-field">
      <div className="dd-row" style={{ gap: 8 }}>
        <label htmlFor={id} className="dd-label">
          {label}
        </label>
        <StatusBadge
          variant={badgeVariant}
          label={badgeText}
          icon={badgeVariant === "success" ? "lock" : "info"}
        />
      </div>
      <span className="dd-help">{help}</span>
      <div className="dd-stack dd-stack--sm">
        {items.map((item, idx) => (
          <div
            key={`${id}-${idx}`}
            className="dd-row dd-row--between"
            style={{
              padding: "8px 12px",
              borderRadius: "var(--radius-md)",
              background: "var(--bg-sunken)",
              border: "1px solid var(--border-default)",
            }}
          >
            <span style={{ fontSize: 15 }}>{item}</span>
            <button
              type="button"
              className="dd-btn dd-btn--ghost dd-btn--sm"
              disabled={disabled}
              onClick={() => onChange(items.filter((_, i) => i !== idx))}
              aria-label={`${item} 지우기`}
            >
              <TrashIcon size={15} /> 빼기
            </button>
          </div>
        ))}
      </div>
      <div className="dd-row">
        <input
          id={id}
          type="text"
          className="dd-input"
          style={{ flex: 1 }}
          placeholder={placeholder}
          value={draft}
          disabled={disabled}
          onChange={(e) => {
            setDraft(e.target.value);
            draftsRef.current[fieldKey] = e.target.value;
          }}
          onBlur={() => commitDraft()}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault();
              commitDraft();
            }
          }}
        />
        <button type="button" className="dd-btn dd-btn--secondary" onClick={commitDraft} disabled={disabled}>
          <PlusIcon size={16} /> 더하기
        </button>
      </div>
    </div>
  );
}

/**
 * UX-S-04 / F-201 / F-203 / F-211 / F-212 / F-215 / F-217 / F-222 — Brain Studio
 */
export function BrainEditorScreen({
  agent,
  currentBrain,
  versions,
  serverDraft,
  labelMoves = [],
  lockedAlwaysApprove,
  workspaceAutonomyCap,
  isViewer = false,
  onSwitchSubTab,
  onSaveBrain,
  onSaveBrainDraft,
  onDiscardBrainDraft,
  onTestBrain,
  onSetBrainVersionHidden,
  onRollbackBrain,
  onDiffBrain,
}: BrainEditorScreenProps) {
  const baseBrain: BrainData = {
    persona: currentBrain?.persona ?? "",
    skills: currentBrain?.skills ?? [],
    policy_do: currentBrain?.policy_do ?? [],
    policy_dont: currentBrain?.policy_dont ?? [],
    policy_ask_first: currentBrain?.policy_ask_first ?? [],
    allowed_domains: currentBrain?.allowed_domains ?? [],
    autonomy_level: currentBrain?.autonomy_level ?? agent.autonomy_level,
    unparsed_chunks: currentBrain?.unparsed_chunks,
    run_limits: currentBrain?.run_limits,
    raw_text: currentBrain?.raw_text,
  };

  const [mode, setMode] = useState<"form" | "text">("form");
  const [form, setForm] = useState<BrainData>(baseBrain);
  const [rawText, setRawText] = useState(serializeBrainEditableText(baseBrain));
  const [dirty, setDirty] = useState(false);
  const [note, setNote] = useState("");
  const [saving, setSaving] = useState(false);
  const [draftSaving, setDraftSaving] = useState(false);
  const [draftBannerDismissed, setDraftBannerDismissed] = useState(false);
  const [rollingBackVer, setRollingBackVer] = useState<number | null>(null);
  const [justSavedPrevVer, setJustSavedPrevVer] = useState<number | null>(null);
  const [showHiddenVersions, setShowHiddenVersions] = useState(false);
  const [labelMovesOpen, setLabelMovesOpen] = useState(false);

  // Pre-save Brain Test Run (F-217)
  const [testPrompt, setTestPrompt] = useState("오늘 중요한 일정을 3줄로 정리해 줘");
  const [testBusy, setTestBusy] = useState(false);
  const [testResult, setTestResult] = useState<BrainTestRunResponse | null>(null);
  const [testError, setTestError] = useState<string | null>(null);

  const prevAgentIdRef = useRef(agent.id);
  const draftsRef = useRef<Record<string, string>>({});

  // Diff viewer state (F-212)
  const [fromVer, setFromVer] = useState(
    versions.length > 1 ? `v${versions[1].version_number}` : `v${versions[0]?.version_number ?? 1}`
  );
  const [toVer, setToVer] = useState(`v${versions[0]?.version_number ?? 1}`);
  const [diffMode, setDiffMode] = useState<"fields" | "assembled">("fields");
  const [diffResult, setDiffResult] = useState<BrainDiffResponse | null>(null);
  const [diffError, setDiffError] = useState<string | null>(null);
  const [diffIntegrityFailed, setDiffIntegrityFailed] = useState(false);
  const [diffBusy, setDiffBusy] = useState(false);
  const [showUnchangedDiff, setShowUnchangedDiff] = useState(false);

  useEffect(() => {
    const agentChanged = prevAgentIdRef.current !== agent.id;
    const nextBase: BrainData = {
      persona: currentBrain?.persona ?? "",
      skills: currentBrain?.skills ?? [],
      policy_do: currentBrain?.policy_do ?? [],
      policy_dont: currentBrain?.policy_dont ?? [],
      policy_ask_first: currentBrain?.policy_ask_first ?? [],
      allowed_domains: currentBrain?.allowed_domains ?? [],
      autonomy_level: currentBrain?.autonomy_level ?? agent.autonomy_level,
      unparsed_chunks: currentBrain?.unparsed_chunks,
      run_limits: currentBrain?.run_limits,
      raw_text: currentBrain?.raw_text,
    };

    if (agentChanged) {
      prevAgentIdRef.current = agent.id;
      setForm(nextBase);
      setRawText(serializeBrainEditableText(nextBase));
      setDirty(false);
      setNote("");
      setDiffResult(null);
      setDiffError(null);
      setDiffIntegrityFailed(false);
      setTestResult(null);
      setTestError(null);
      setJustSavedPrevVer(null);
      setDraftBannerDismissed(false);
      draftsRef.current = {};
    } else if (!dirty) {
      setForm(nextBase);
      setRawText(serializeBrainEditableText(nextBase));
    }

    if (
      agentChanged ||
      !versions.some((v) => `v${v.version_number}` === fromVer) ||
      !versions.some((v) => `v${v.version_number}` === toVer)
    ) {
      if (versions.length > 1) {
        setFromVer(`v${versions[1].version_number}`);
        setToVer(`v${versions[0].version_number}`);
      } else if (versions.length === 1) {
        setFromVer(`v${versions[0].version_number}`);
        setToVer(`v${versions[0].version_number}`);
      }
    }
  }, [agent.id, agent.autonomy_level, currentBrain, versions, dirty, fromVer, toVer]);

  function updateForm(updater: (prev: BrainData) => BrainData) {
    if (isViewer) return;
    setForm((prev) => updater(prev));
    setDirty(true);
  }

  function updateRunLimit(key: keyof BrainRunLimits, rawVal: string) {
    const num = rawVal.trim() === "" ? undefined : Number(rawVal);
    updateForm((prev) => ({
      ...prev,
      run_limits: {
        ...(prev.run_limits ?? {}),
        [key]: Number.isFinite(num) ? num : undefined,
      },
    }));
  }

  function flushUncommittedDrafts(source: BrainData): BrainData {
    const merged: BrainData = {
      ...source,
      skills: [...source.skills],
      policy_do: [...source.policy_do],
      policy_dont: [...source.policy_dont],
      policy_ask_first: [...source.policy_ask_first],
      allowed_domains: [...source.allowed_domains],
    };
    const keys: Array<"skills" | "policy_do" | "policy_dont" | "policy_ask_first" | "allowed_domains"> = [
      "skills",
      "policy_do",
      "policy_dont",
      "policy_ask_first",
      "allowed_domains",
    ];
    for (const key of keys) {
      const val = (draftsRef.current[key] ?? "").trim();
      if (val) {
        merged[key] = [...merged[key], val];
        draftsRef.current[key] = "";
      }
    }
    return merged;
  }

  function buildCurrentPayload(): BrainData {
    if (mode === "text") {
      return parseBrainEditableText(rawText, form);
    }
    const flushed = flushUncommittedDrafts(form);
    return { ...flushed, raw_text: serializeBrainEditableText(flushed) };
  }

  function switchMode(target: "form" | "text") {
    if (target === mode) return;
    if (target === "text") {
      const flushed = flushUncommittedDrafts(form);
      setForm(flushed);
      setRawText(serializeBrainEditableText(flushed));
    } else {
      setForm(parseBrainEditableText(rawText, form));
    }
    setMode(target);
  }

  function handleJumpToActionRulesInForm() {
    setForm(parseBrainEditableText(rawText, form));
    setMode("form");
    window.setTimeout(() => {
      const el = document.getElementById("brain-policy-ask");
      if (el) {
        el.focus();
        if (typeof el.scrollIntoView === "function") {
          el.scrollIntoView({ behavior: "smooth", block: "center" });
        }
      }
    }, 30);
  }

  async function handleResumeServerDraft() {
    if (!serverDraft) return;
    setForm(serverDraft.data);
    setRawText(serializeBrainEditableText(serverDraft.data));
    if (serverDraft.note) setNote(serverDraft.note);
    setDirty(true);
    setDraftBannerDismissed(true);
  }

  async function handleDiscardServerDraft() {
    if (onDiscardBrainDraft) {
      await onDiscardBrainDraft();
    }
    setDraftBannerDismissed(true);
  }

  async function handleSaveDraft() {
    if (!onSaveBrainDraft || isViewer) return;
    setDraftSaving(true);
    try {
      const payload = buildCurrentPayload();
      await onSaveBrainDraft({
        data: payload,
        base_version_number: currentBrain?.version_number ?? agent.live_brain_version,
        note: note.trim() || undefined,
      });
    } finally {
      setDraftSaving(false);
    }
  }

  async function handleRunBrainTest() {
    if (!onTestBrain || !testPrompt.trim()) return;
    setTestBusy(true);
    setTestError(null);
    try {
      const payload = buildCurrentPayload();
      const res = await onTestBrain(testPrompt.trim(), payload);
      setTestResult(res);
    } catch (err) {
      setTestResult(null);
      setTestError(err instanceof Error ? err.message : "저장 전 시험 실행에 실패했어요.");
    } finally {
      setTestBusy(false);
    }
  }

  async function handleSave(saveAsCandidate: boolean) {
    if (isViewer) return;
    setSaving(true);
    const prevLiveVer = currentBrain?.version_number ?? agent.live_brain_version ?? 1;
    try {
      const payload = buildCurrentPayload();
      setForm(payload);
      await onSaveBrain({ ...payload, save_as_candidate: saveAsCandidate, note: note.trim() || undefined });
      setNote("");
      setDirty(false);
      if (!saveAsCandidate) {
        setJustSavedPrevVer(prevLiveVer);
      }
    } catch (err) {
      if (!(err instanceof ReauthCancelledError)) {
        // Error toast is surfaced by App
      }
    } finally {
      setSaving(false);
    }
  }

  async function handleRollback(verNum: number) {
    if (isViewer) return;
    setRollingBackVer(verNum);
    try {
      await onRollbackBrain(verNum);
      setDirty(false);
      setJustSavedPrevVer(null);
    } catch (err) {
      if (!(err instanceof ReauthCancelledError)) {
        // Error toast is surfaced by App
      }
    } finally {
      setRollingBackVer(null);
    }
  }

  async function handleRunDiff(explicitMode?: "fields" | "assembled") {
    const activeMode = explicitMode ?? diffMode;
    setDiffBusy(true);
    setDiffError(null);
    setDiffIntegrityFailed(false);
    try {
      const res = await onDiffBrain(fromVer, toVer, activeMode);
      if (Array.isArray(res)) {
        setDiffResult({
          from_version: fromVer,
          to_version: toVer,
          mode: activeMode,
          lines: res,
        });
      } else {
        setDiffResult(res);
      }
    } catch (err) {
      setDiffResult(null);
      if (err instanceof ApiError && (err.status === 409 || err.code === "brain_integrity_failed")) {
        setDiffIntegrityFailed(true);
        setDiffError(err.message || "뇌 버전 해시 무결성 검증에 실패했어요. 파일이 위변조되었을 수 있어요!");
      } else {
        setDiffError(err instanceof Error ? err.message : "버전 비교를 불러오지 못했어요.");
      }
    } finally {
      setDiffBusy(false);
    }
  }

  const effectiveCap = workspaceAutonomyCap ?? agent.workspace_autonomy_cap;
  const requestedAutonomy = form.autonomy_level ?? agent.autonomy_level;
  const autonomyEval = computeEffectiveAutonomy(requestedAutonomy, effectiveCap);

  const d93List =
    lockedAlwaysApprove && lockedAlwaysApprove.length > 0
      ? lockedAlwaysApprove
      : currentBrain?.locked_always_approve && currentBrain.locked_always_approve.length > 0
        ? currentBrain.locked_always_approve
        : DEFAULT_LOCKED_D93_RULES;

  const visibleVersions = useMemo(
    () => (showHiddenVersions ? versions : versions.filter((v) => !v.hidden)),
    [versions, showHiddenVersions]
  );

  // Group diff lines by field so unchanged sections can be collapsed by default (F-212)
  const diffSections = useMemo(() => {
    if (!diffResult) return { changed: [], unchanged: [] };
    const map = new Map<string, BrainDiffLine[]>();
    for (const line of diffResult.lines) {
      const arr = map.get(line.field) ?? [];
      arr.push(line);
      map.set(line.field, arr);
    }
    const changed: Array<{ field: string; lines: BrainDiffLine[] }> = [];
    const unchanged: Array<{ field: string; lines: BrainDiffLine[] }> = [];
    for (const [field, lines] of map.entries()) {
      if (lines.some((l) => l.kind !== "unchanged")) {
        changed.push({ field, lines });
      } else {
        unchanged.push({ field, lines });
      }
    }
    return { changed, unchanged };
  }, [diffResult]);

  return (
    <div className="dd-stack">
      <div className="dd-page-head" style={{ marginBottom: 12 }}>
        <div>
          <h1 className="dd-page-title">{agent.name} · 뇌 편집기</h1>
          <p className="dd-page-subtitle">
            v{currentBrain?.version_number ?? agent.live_brain_version ?? 1} 적용 중 · 저장하면 재시작 없이 다음 실행부터 바로 적용돼요.
          </p>
        </div>
        <div className="dd-row">
          <button
            type="button"
            className={`dd-btn ${mode === "form" ? "dd-btn--secondary" : "dd-btn--ghost"} dd-btn--sm`}
            onClick={() => switchMode("form")}
          >
            양식 편집 (기본)
          </button>
          <button
            type="button"
            className={`dd-btn ${mode === "text" ? "dd-btn--secondary" : "dd-btn--ghost"} dd-btn--sm`}
            onClick={() => switchMode("text")}
          >
            글로 편집 (고급)
          </button>
        </div>
      </div>

      <nav className="dd-subtabs" aria-label="에이전트 메뉴">
        <button type="button" className="dd-subtab" onClick={() => onSwitchSubTab("chat")}>
          <MessageIcon size={16} /> 대화
        </button>
        <button type="button" className="dd-subtab" onClick={() => onSwitchSubTab("assembly")}>
          <BlocksIcon size={16} /> 조립
        </button>
        <button type="button" className="dd-subtab is-active" aria-current="page" onClick={() => onSwitchSubTab("brain")}>
          <BrainIcon size={16} /> 뇌
        </button>
        <button type="button" className="dd-subtab" onClick={() => onSwitchSubTab("activity")}>
          활동 기록
        </button>
      </nav>

      {/* Viewer Read-Only Notice */}
      {isViewer && (
        <div
          role="note"
          data-testid="brain-viewer-readonly"
          className="dd-card dd-row"
          style={{
            padding: "var(--space-3) var(--space-4)",
            background: "var(--status-info-bg-subtle)",
            color: "var(--status-info-text)",
            fontWeight: 600,
          }}
        >
          <LockIcon size={16} />
          <span>보기 전용 권한이라 내용을 고칠 수 없어요.</span>
        </div>
      )}

      {/* Server Draft Resume Banner (F-201) */}
      {serverDraft && !draftBannerDismissed && !isViewer && (
        <div
          role="status"
          data-testid="brain-server-draft-banner"
          className="dd-card dd-card--attention dd-row dd-row--between"
          style={{ padding: "var(--space-3) var(--space-4)" }}
        >
          <span style={{ fontWeight: 600 }}>
            고친 내용이 남아 있어요.
            {serverDraft.updated_at ? ` (${formatTime(serverDraft.updated_at)})` : ""}
          </span>
          <div className="dd-row" style={{ gap: 6 }}>
            <button
              type="button"
              className="dd-btn dd-btn--primary dd-btn--sm"
              onClick={() => void handleResumeServerDraft()}
            >
              이어서 고치기
            </button>
            <button
              type="button"
              className="dd-btn dd-btn--ghost dd-btn--sm"
              onClick={() => void handleDiscardServerDraft()}
            >
              버리기
            </button>
          </div>
        </div>
      )}

      {/* Post-save 1-Click Rollback ("취소") Banner (F-222) */}
      {justSavedPrevVer !== null && !isViewer && (
        <div
          role="status"
          data-testid="brain-post-save-undo"
          className="dd-card dd-row dd-row--between"
          style={{ padding: "var(--space-3) var(--space-4)", background: "var(--status-success-bg-subtle)" }}
        >
          <span style={{ fontWeight: 600, color: "var(--status-success-text)" }}>
            방금 새 뇌 버전을 적용했어요. 이전 v{justSavedPrevVer}로 바로 되돌릴 수 있어요.
          </span>
          <div className="dd-row" style={{ gap: 6 }}>
            <button
              type="button"
              className="dd-btn dd-btn--secondary dd-btn--sm"
              onClick={() => void handleRollback(justSavedPrevVer)}
              disabled={rollingBackVer !== null}
            >
              취소
            </button>
            <button
              type="button"
              className="dd-btn dd-btn--ghost dd-btn--sm"
              onClick={() => setJustSavedPrevVer(null)}
            >
              닫기
            </button>
          </div>
        </div>
      )}

      {/* Main Brain Editor Card */}
      <section className="dd-card dd-stack">
        {mode === "form" ? (
          <div className="dd-stack">
            <div className="dd-field">
              <div className="dd-row" style={{ gap: 8 }}>
                <label htmlFor="brain-persona" className="dd-label">
                  성격과 말투 (Persona)
                </label>
                <StatusBadge variant="info" label="에이전트가 따르도록 안내한다" icon="info" />
              </div>
              <span className="dd-help">에이전트가 누구이고 어떤 말투로 답할지 적어 주세요.</span>
              <textarea
                id="brain-persona"
                className="dd-textarea"
                disabled={isViewer}
                value={form.persona}
                onChange={(e) => updateForm((prev) => ({ ...prev, persona: e.target.value }))}
                placeholder="예: 따뜻하고 담백하게 세 줄 안으로 정리해 줘요."
              />
            </div>

            <StringListEditor
              id="brain-skills"
              fieldKey="skills"
              label="할 줄 아는 일 (Skill)"
              help="특정 작업을 어떤 방법으로 처리할지 적어 주세요."
              badgeText="에이전트가 따르도록 안내한다"
              badgeVariant="info"
              items={form.skills}
              placeholder="예: 중요한 메일 3줄 요약"
              disabled={isViewer}
              draftsRef={draftsRef}
              onChange={(skills) => updateForm((prev) => ({ ...prev, skills }))}
            />

            <StringListEditor
              id="brain-policy-do"
              fieldKey="policy_do"
              label="해도 되는 일 (Policy Do)"
              help="에이전트가 꼭 지켜서 수행할 기준이에요."
              badgeText="에이전트가 따르도록 안내한다"
              badgeVariant="info"
              items={form.policy_do}
              placeholder="예: 거래처 메일은 꼭 알려 준다"
              disabled={isViewer}
              draftsRef={draftsRef}
              onChange={(policy_do) => updateForm((prev) => ({ ...prev, policy_do }))}
            />

            <StringListEditor
              id="brain-policy-dont"
              fieldKey="policy_dont"
              label="하지 말 것 (Policy Don't)"
              help="에이전트가 피해야 할 행동 기준이에요."
              badgeText="에이전트가 따르도록 안내한다"
              badgeVariant="info"
              items={form.policy_dont}
              placeholder="예: 첨부 파일을 바깥으로 보내지 않는다"
              disabled={isViewer}
              draftsRef={draftsRef}
              onChange={(policy_dont) => updateForm((prev) => ({ ...prev, policy_dont }))}
            />

            <StringListEditor
              id="brain-policy-ask"
              fieldKey="policy_ask_first"
              label="먼저 물어볼 일 (Ask First)"
              help="실행 전에 반드시 승인을 받을 행동이에요. 여기서 항목을 빼면 보호가 줄어들어 본인 재확인을 거쳐요."
              badgeText="코드가 지킨다"
              badgeVariant="success"
              items={form.policy_ask_first}
              placeholder="예: 다른 사람에게 메일을 보낼 때"
              disabled={isViewer}
              draftsRef={draftsRef}
              onChange={(policy_ask_first) => updateForm((prev) => ({ ...prev, policy_ask_first }))}
            />

            <StringListEditor
              id="brain-domains"
              fieldKey="allowed_domains"
              label="허용 도메인 (Allowed Domains)"
              help="에이전트가 접속할 수 있는 외부 도메인 목록이에요. 새 도메인을 추가하거나 허용 범위를 넓히면 본인 재확인을 거쳐요."
              badgeText="코드가 지킨다"
              badgeVariant="success"
              items={form.allowed_domains}
              placeholder="예: mail.example.com"
              disabled={isViewer}
              draftsRef={draftsRef}
              onChange={(allowed_domains) => updateForm((prev) => ({ ...prev, allowed_domains }))}
            />

            {/* Run Limits (F-215 / F-318 — code-enforced, raising triggers reauth) */}
            <div className="dd-card dd-card--sunken dd-stack dd-stack--sm" style={{ padding: "var(--space-4)" }}>
              <div className="dd-row" style={{ gap: 8 }}>
                <strong style={{ fontSize: 15 }}>실행 한도 (Run Limits)</strong>
                <StatusBadge variant="success" label="코드가 지킨다" icon="lock" />
              </div>
              <span className="dd-help">
                실행 한도를 높이는 변경은 보안 완화로 판단되어 본인 재확인을 거쳐요 (F-215).
              </span>
              <div className="dd-grid dd-grid--3">
                <div className="dd-field">
                  <label htmlFor="limit-max-steps" className="dd-label">
                    최대 단계 (Step)
                  </label>
                  <input
                    id="limit-max-steps"
                    type="number"
                    min={5}
                    max={500}
                    className="dd-input"
                    disabled={isViewer}
                    placeholder="예: 30"
                    value={form.run_limits?.max_steps ?? ""}
                    onChange={(e) => updateRunLimit("max_steps", e.target.value)}
                  />
                </div>
                <div className="dd-field">
                  <label htmlFor="limit-max-tokens" className="dd-label">
                    최대 토큰
                  </label>
                  <input
                    id="limit-max-tokens"
                    type="number"
                    min={10000}
                    max={2000000}
                    className="dd-input"
                    disabled={isViewer}
                    placeholder="예: 100000"
                    value={form.run_limits?.max_tokens ?? ""}
                    onChange={(e) => updateRunLimit("max_tokens", e.target.value)}
                  />
                </div>
                <div className="dd-field">
                  <label htmlFor="limit-max-cost" className="dd-label">
                    최대 비용 (원)
                  </label>
                  <input
                    id="limit-max-cost"
                    type="number"
                    min={100}
                    max={50000}
                    className="dd-input"
                    disabled={isViewer}
                    placeholder="예: 2000"
                    value={form.run_limits?.max_cost_krw ?? ""}
                    onChange={(e) => updateRunLimit("max_cost_krw", e.target.value)}
                  />
                </div>
              </div>
            </div>

            {/* Form Mode Read-Only Unparsed Chunks Card (F-203) */}
            {form.unparsed_chunks && form.unparsed_chunks.length > 0 && (
              <div
                data-testid="brain-unparsed-chunks"
                className="dd-card dd-card--sunken dd-stack dd-stack--sm"
                style={{ padding: "var(--space-4)" }}
              >
                <div className="dd-row" style={{ gap: 8 }}>
                  <LockIcon size={16} />
                  <strong>해석하지 않은 글 조각 (읽기 전용 · 글 편집에서 보관됨)</strong>
                </div>
                <pre style={{ margin: 0, whiteSpace: "pre-wrap", fontSize: 13 }}>
                  {form.unparsed_chunks.join("\n")}
                </pre>
              </div>
            )}
          </div>
        ) : (
          <div className="dd-stack">
            <div className="dd-field">
              <div className="dd-row" style={{ gap: 8 }}>
                <label htmlFor="brain-raw-text" className="dd-label">
                  뇌 글로 편집 (본문 글꼴 · 안내 문구 전용)
                </label>
                <StatusBadge variant="info" label="에이전트가 따르도록 안내한다" icon="info" />
              </div>
              <span className="dd-help">
                성격과 말투, 할 줄 아는 일, 해도 되는 일, 하지 말 것만 글로 고칠 수 있어요. 행동 규칙(먼저 물어볼 일·허용 도메인)은 코드가 지키는 영역이라 양식 편집에서만 고칠 수 있어요 (F-203).
              </span>
              <textarea
                id="brain-raw-text"
                className="dd-textarea"
                style={{ minHeight: 300, fontFamily: "var(--font-family-sans)" }}
                disabled={isViewer}
                value={rawText}
                onChange={(e) => {
                  setRawText(e.target.value);
                  setDirty(true);
                }}
              />
            </div>

            {/* Read-Only ActionRules Panel in Text Mode (F-203) */}
            <div
              data-testid="brain-text-readonly-action-rules"
              className="dd-card dd-card--sunken dd-stack dd-stack--sm"
              style={{ padding: "var(--space-4)" }}
            >
              <div className="dd-row dd-row--between">
                <div className="dd-row" style={{ gap: 8 }}>
                  <LockIcon size={16} />
                  <strong>행동 규칙 (글 편집에서는 읽기 전용)</strong>
                  <StatusBadge variant="success" label="코드가 지킨다" icon="lock" />
                </div>
                <button
                  type="button"
                  className="dd-btn dd-btn--secondary dd-btn--sm"
                  onClick={handleJumpToActionRulesInForm}
                >
                  양식에서 행동 규칙 고치기
                </button>
              </div>
              <div className="dd-help">
                <strong>먼저 물어볼 일:</strong>{" "}
                {form.policy_ask_first.length > 0 ? form.policy_ask_first.join(", ") : "(지정 없음)"}
              </div>
              <div className="dd-help">
                <strong>허용 도메인:</strong>{" "}
                {form.allowed_domains.length > 0 ? form.allowed_domains.join(", ") : "(지정 없음)"}
              </div>
            </div>
          </div>
        )}

        {/* Autonomy Level + Effective Autonomy Explanation (F-216 / F-222) */}
        <div className="dd-field">
          <div className="dd-row" style={{ gap: 8 }}>
            <label htmlFor="brain-autonomy" className="dd-label">
              맡기는 정도 (Autonomy Level)
            </label>
            <StatusBadge variant="success" label="코드가 지킨다" icon="lock" />
          </div>
          <span className="dd-help">
            에이전트가 묻지 않고 움직일 수 있는 범위예요. 단계를 높이면(예: L1 → L2/L3) 본인 재확인을 거쳐요.
          </span>
          <select
            id="brain-autonomy"
            className="dd-select"
            disabled={isViewer}
            value={requestedAutonomy}
            onChange={(e) =>
              updateForm((prev) => ({ ...prev, autonomy_level: e.target.value as AutonomyLevel }))
            }
          >
            {(["L0", "L1", "L2", "L3"] as AutonomyLevel[]).map((lvl) => (
              <option key={lvl} value={lvl}>
                {AUTONOMY_META[lvl].label} — {AUTONOMY_META[lvl].description}
              </option>
            ))}
          </select>
          <div className="dd-help" data-testid="brain-effective-autonomy">
            실제 적용되는 맡기는 정도: <strong>{AUTONOMY_META[autonomyEval.effective].label}</strong>
            {autonomyEval.capped && effectiveCap
              ? ` (작업 공간 상한 ${effectiveCap}에 따라 자동으로 낮춰져 적용돼요)`
              : " (작업 공간 상한 안에서 그대로 적용돼요)"}
          </div>
        </div>

        {/* Locked D-93 Always-Approve List (F-222) */}
        <div
          data-testid="brain-locked-d93"
          className="dd-card dd-card--sunken dd-stack dd-stack--sm"
          style={{ padding: "var(--space-4)" }}
        >
          <div className="dd-row" style={{ gap: 8 }}>
            <LockIcon size={16} />
            <strong>매번 묻는 행동 (D-93 · 바꿀 수 없음)</strong>
            <StatusBadge variant="success" label="코드가 지킨다" icon="lock" />
          </div>
          <div className="dd-help">
            보안 센터의 기본 가드와 아래 D-93 고위험 행동은 맡기는 정도와 관계없이 뇌에서 끌 수 없어요.
          </div>
          <ul style={{ margin: 0, paddingLeft: 18, fontSize: 14 }}>
            {d93List.map((rule) => (
              <li key={rule.id}>
                <strong>{rule.label}</strong>
                {rule.description ? ` — ${rule.description}` : ""}
              </li>
            ))}
          </ul>
        </div>

        {/* Save Bar */}
        <div className="dd-row dd-row--between" style={{ paddingTop: 8, borderTop: "1px solid var(--border-default)" }}>
          <input
            type="text"
            className="dd-input"
            style={{ flex: 1, minWidth: 220 }}
            placeholder="바꾼 내용 메모 (선택)"
            aria-label="바꾼 내용 메모"
            disabled={isViewer}
            value={note}
            onChange={(e) => setNote(e.target.value)}
          />
          <div className="dd-row">
            {onSaveBrainDraft && (
              <button
                type="button"
                className="dd-btn dd-btn--ghost"
                onClick={() => void handleSaveDraft()}
                disabled={isViewer || draftSaving || saving}
              >
                {draftSaving ? "임시 저장 중..." : "작업 사본 저장"}
              </button>
            )}
            <button
              type="button"
              className="dd-btn dd-btn--secondary"
              onClick={() => void handleSave(true)}
              disabled={isViewer || saving}
            >
              후보로 저장
            </button>
            <button
              type="button"
              className="dd-btn dd-btn--primary"
              onClick={() => void handleSave(false)}
              disabled={isViewer || saving}
            >
              {saving ? "저장 중..." : "저장하고 바로 적용"}
            </button>
          </div>
        </div>
      </section>

      {/* Pre-Save Brain Test Run ("시험하기", F-217) */}
      <section className="dd-card dd-stack" aria-labelledby="brain-test-heading">
        <div>
          <h2 id="brain-test-heading" style={{ margin: 0, fontSize: 19 }}>
            저장 전 시험해 보기 (F-217)
          </h2>
          <p className="dd-help" style={{ margin: "2px 0 0" }}>
            새 버전을 저장하기 전에 현재 적용 중인 뇌와 고친 내용을 나란히 시험해 볼 수 있어요. 알림은 울리지 않고 바깥으로 보내지 않아요.
          </p>
        </div>

        <div className="dd-row">
          <input
            type="text"
            className="dd-input"
            style={{ flex: 1 }}
            aria-label="뇌 시험 입력"
            value={testPrompt}
            onChange={(e) => setTestPrompt(e.target.value)}
            placeholder="시험해 볼 질문을 입력하세요"
          />
          <button
            type="button"
            className="dd-btn dd-btn--secondary"
            onClick={() => void handleRunBrainTest()}
            disabled={testBusy || !onTestBrain || !testPrompt.trim()}
          >
            <ShieldIcon size={16} />
            <span>{testBusy ? "시험 중..." : "시험하기"}</span>
          </button>
        </div>

        {testError && (
          <p role="alert" style={{ margin: 0, color: "var(--status-danger-text)", fontSize: 14, fontWeight: 600 }}>
            {testError}
          </p>
        )}

        {testResult && (
          <div className="dd-grid dd-grid--2" data-testid="brain-test-result">
            <div className="dd-card dd-card--sunken dd-stack dd-stack--sm" style={{ padding: "var(--space-4)" }}>
              <div className="dd-row dd-row--between">
                <strong>현재 적용 중 (v{testResult.current_version_number ?? currentBrain?.version_number ?? 1})</strong>
                {testResult.current_guard_verdict && (
                  <StatusBadge
                    variant={formatGuardVerdict(testResult.current_guard_verdict).variant}
                    label={`가드 ${formatGuardVerdict(testResult.current_guard_verdict).label}`}
                    icon="shield"
                  />
                )}
              </div>
              <SafeMarkdown source={testResult.current_output} provenance="model" />
              {testResult.current_latency_ms !== undefined && (
                <div className="dd-help">응답 속도: {testResult.current_latency_ms}ms</div>
              )}
            </div>

            <div className="dd-card dd-card--attention dd-stack dd-stack--sm" style={{ padding: "var(--space-4)" }}>
              <div className="dd-row dd-row--between">
                <strong>고친 내용 (저장 전)</strong>
                {testResult.draft_guard_verdict && (
                  <StatusBadge
                    variant={formatGuardVerdict(testResult.draft_guard_verdict).variant}
                    label={`가드 ${formatGuardVerdict(testResult.draft_guard_verdict).label}`}
                    icon="shield"
                  />
                )}
              </div>
              <SafeMarkdown source={testResult.draft_output} provenance="model" />
              {testResult.draft_latency_ms !== undefined && (
                <div className="dd-help">응답 속도: {testResult.draft_latency_ms}ms</div>
              )}
            </div>
          </div>
        )}
      </section>

      {/* Side-by-Side / Structured & Assembled Version Diff (F-212) */}
      <section className="dd-card dd-stack" aria-labelledby="brain-diff-heading">
        <div className="dd-row dd-row--between">
          <div>
            <h2 id="brain-diff-heading" style={{ margin: 0, fontSize: 19 }}>
              버전 비교 (Diff)
            </h2>
            <p className="dd-help" style={{ margin: "2px 0 0" }}>
              두 뇌 버전을 골라 더한 줄(+)과 뺀 줄(-, 취소선)을 비교해요.
            </p>
          </div>
          <div className="dd-row" style={{ gap: 6 }}>
            <button
              type="button"
              className={`dd-btn ${diffMode === "fields" ? "dd-btn--secondary" : "dd-btn--ghost"} dd-btn--sm`}
              onClick={() => {
                setDiffMode("fields");
                if (diffResult) void handleRunDiff("fields");
              }}
            >
              칸 비교 (기본)
            </button>
            <button
              type="button"
              className={`dd-btn ${diffMode === "assembled" ? "dd-btn--secondary" : "dd-btn--ghost"} dd-btn--sm`}
              onClick={() => {
                setDiffMode("assembled");
                if (diffResult) void handleRunDiff("assembled");
              }}
            >
              조립된 글 비교 (고급)
            </button>
          </div>
        </div>

        <div className="dd-row">
          <select
            className="dd-select"
            style={{ width: "auto" }}
            aria-label="이전 버전 선택"
            value={fromVer}
            onChange={(e) => setFromVer(e.target.value)}
          >
            {versions.map((v) => (
              <option key={`from-${v.version_number}`} value={`v${v.version_number}`}>
                v{v.version_number}
              </option>
            ))}
          </select>
          <span>→</span>
          <select
            className="dd-select"
            style={{ width: "auto" }}
            aria-label="비교 버전 선택"
            value={toVer}
            onChange={(e) => setToVer(e.target.value)}
          >
            {versions.map((v) => (
              <option key={`to-${v.version_number}`} value={`v${v.version_number}`}>
                v{v.version_number}
              </option>
            ))}
          </select>
          <button
            type="button"
            className="dd-btn dd-btn--secondary"
            onClick={() => void handleRunDiff()}
            disabled={diffBusy || versions.length === 0}
          >
            {diffBusy ? "비교 중..." : "버전 비교하기"}
          </button>
        </div>

        {diffError && (
          <div
            role="alert"
            className="dd-card dd-row"
            style={{
              padding: "var(--space-3) var(--space-4)",
              background: "var(--status-danger-bg-subtle)",
              color: "var(--status-danger-text)",
              borderColor: "var(--status-danger-text)",
              fontWeight: 600,
            }}
          >
            <AlertTriangleIcon size={18} />
            <span>
              {diffIntegrityFailed ? "뇌 버전 무결성 검증 실패 (위변조 의심): " : ""}
              {diffError}
            </span>
          </div>
        )}

        {diffResult && (
          <div className="dd-stack dd-stack--sm" data-testid="brain-diff-output">
            {(diffResult.from_hash || diffResult.to_hash) && (
              <div className="dd-help dd-mono">
                {diffResult.from_version} ({(diffResult.from_hash ?? "").slice(0, 12)}) → {diffResult.to_version} (
                {(diffResult.to_hash ?? "").slice(0, 12)})
                {diffResult.mode === "assembled" ? " · 조립된 글 비교" : " · 칸 비교"}
              </div>
            )}
            {(diffResult.has_relaxation || (diffResult.relaxations && diffResult.relaxations.length > 0)) && (
              <div
                className="dd-card dd-stack dd-stack--sm"
                style={{
                  padding: "var(--space-3) var(--space-4)",
                  background: "var(--status-warning-bg-subtle)",
                  color: "var(--status-warning-text)",
                }}
              >
                <div className="dd-row" style={{ gap: 8 }}>
                  <StatusBadge variant="warning" label="보호 완화 감지됨" icon="warn" />
                  <strong style={{ fontSize: 14 }}>
                    이 변경에는 보안을 완화하는 항목이 포함되어 있어요.
                  </strong>
                </div>
                {diffResult.relaxations && diffResult.relaxations.length > 0 && (
                  <div className="dd-row" style={{ gap: 6 }}>
                    {diffResult.relaxations.map((rel, idx) => (
                      <StatusBadge key={idx} variant="danger" label={rel} icon="warn" />
                    ))}
                  </div>
                )}
              </div>
            )}
            {diffResult.lines.length === 0 ? (
              <p className="dd-help" style={{ margin: 0 }}>
                두 버전 사이에 바뀐 내용이 없어요.
              </p>
            ) : (
              <>
                {diffSections.changed.map((sec) =>
                  sec.lines.map((line, idx) => (
                    <div
                      key={`${sec.field}-${idx}`}
                      className={`dd-diff-line ${
                        line.kind === "added"
                          ? "dd-diff-line--add"
                          : line.kind === "removed"
                            ? "dd-diff-line--remove"
                            : "dd-diff-line--same"
                      }`}
                    >
                      <strong style={{ minWidth: 18 }}>
                        {line.kind === "added" ? "+" : line.kind === "removed" ? "-" : "·"}
                      </strong>
                      <span style={{ fontWeight: 600, minWidth: 110 }}>[{line.field}]</span>
                      <span>{line.text}</span>
                    </div>
                  ))
                )}

                {diffSections.unchanged.length > 0 && (
                  <div>
                    <button
                      type="button"
                      className="dd-btn dd-btn--ghost dd-btn--sm"
                      onClick={() => setShowUnchangedDiff((v) => !v)}
                    >
                      {showUnchangedDiff
                        ? "바뀌지 않은 섹션 접기"
                        : `바뀌지 않은 섹션 ${diffSections.unchanged.length}개 펼치기`}
                    </button>
                    {showUnchangedDiff &&
                      diffSections.unchanged.map((sec) =>
                        sec.lines.map((line, idx) => (
                          <div key={`same-${sec.field}-${idx}`} className="dd-diff-line dd-diff-line--same">
                            <strong style={{ minWidth: 18 }}>·</strong>
                            <span style={{ fontWeight: 600, minWidth: 110 }}>[{line.field}]</span>
                            <span>{line.text}</span>
                          </div>
                        ))
                      )}
                  </div>
                )}
              </>
            )}
          </div>
        )}
      </section>

      {/* Immutable Version History + Metrics + Hide + Label Moves (F-211) */}
      <section className="dd-card dd-stack" aria-labelledby="brain-versions-heading">
        <div className="dd-row dd-row--between">
          <div>
            <h2 id="brain-versions-heading" style={{ margin: 0, fontSize: 19 }}>
              불변 뇌 버전 기록
            </h2>
            <p className="dd-help" style={{ margin: 0 }}>
              저장할 때마다 지워지지 않는 새 버전이 생겨요. 되돌리기를 누르면 예전 내용으로 새 버전을 만들어 바로 적용해요.
            </p>
          </div>
          <div className="dd-row" style={{ gap: 10 }}>
            <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 13, cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={showHiddenVersions}
                onChange={(e) => setShowHiddenVersions(e.target.checked)}
              />
              <span>숨긴 것 보기</span>
            </label>
            <button
              type="button"
              className="dd-btn dd-btn--ghost dd-btn--sm"
              onClick={() => setLabelMovesOpen((v) => !v)}
              aria-expanded={labelMovesOpen}
            >
              이름표 이동 기록 ({labelMoves.length})
            </button>
          </div>
        </div>

        {labelMovesOpen && (
          <div
            data-testid="brain-label-moves"
            className="dd-card dd-card--sunken dd-stack dd-stack--sm"
            style={{ padding: "var(--space-3) var(--space-4)" }}
          >
            <strong style={{ fontSize: 14 }}>이름표 이동 기록</strong>
            {labelMoves.length === 0 ? (
              <div className="dd-help">아직 이름표 이동 기록이 없어요.</div>
            ) : (
              labelMoves.map((mv, idx) => (
                <div key={mv.id ?? idx} className="dd-help">
                  <strong>{mv.label}</strong>: v{mv.from_version ?? "-"} → v{mv.to_version ?? "-"}
                  {mv.actor ? ` · ${mv.actor}` : ""}
                  {mv.reason ? ` · "${mv.reason}"` : ""} · {formatTime(mv.moved_at)}
                </div>
              ))
            )}
          </div>
        )}

        <div className="dd-stack dd-stack--sm">
          {visibleVersions.map((ver) => {
            const isLive = ver.version_number === (currentBrain?.version_number ?? agent.live_brain_version);
            const hashPrefix = (ver.sha256 ?? ver.hash ?? "").slice(0, 12);
            return (
              <div
                key={ver.id}
                className="dd-row dd-row--between"
                style={{
                  padding: "var(--space-3) var(--space-4)",
                  borderRadius: "var(--radius-md)",
                  background: isLive ? "var(--bg-selected)" : "var(--bg-sunken)",
                  border: "1px solid var(--border-default)",
                  opacity: ver.hidden ? 0.65 : 1,
                }}
              >
                <div className="dd-stack" style={{ gap: 2 }}>
                  <div className="dd-row" style={{ gap: 8 }}>
                    <strong>v{ver.version_number}</strong>
                    {isLive && <StatusBadge variant="success" label="적용 중" icon="check" />}
                    {ver.label === "candidate" && <StatusBadge variant="attention" label="후보" icon="info" />}
                    {ver.hidden && <StatusBadge variant="neutral" label="숨김" />}
                    <span className="dd-pill-mini">{formatOriginKo(ver.origin)}</span>
                    {hashPrefix && <span className="dd-mono dd-help">sha256:{hashPrefix}</span>}
                  </div>
                  <div className="dd-help">
                    {formatTime(ver.created_at)}
                    {ver.author_name || ver.author ? ` · 작성: ${ver.author_name || ver.author}` : ""}
                    {ver.changed_fields && ver.changed_fields.length > 0
                      ? ` · 바뀐 칸: ${ver.changed_fields.join(", ")}`
                      : ""}
                    {ver.note ? ` · "${ver.note}"` : ""}
                  </div>
                  {ver.metrics && (
                    <div className="dd-help">
                      실행 {ver.metrics.run_count}회 · 승인 {ver.metrics.approval_count ?? 0}건 · 차단{" "}
                      {ver.metrics.block_count ?? 0}건
                      {ver.metrics.avg_latency_ms !== undefined ? ` · 평균 ${ver.metrics.avg_latency_ms}ms` : ""}
                    </div>
                  )}
                </div>

                <div className="dd-row" style={{ gap: 6 }}>
                  {!isLive && onSetBrainVersionHidden && !isViewer && (
                    <button
                      type="button"
                      className="dd-btn dd-btn--ghost dd-btn--sm"
                      onClick={() => void onSetBrainVersionHidden(ver.version_number, !ver.hidden)}
                    >
                      {ver.hidden ? "다시 보이기" : "숨기기"}
                    </button>
                  )}
                  {!isLive && !isViewer && (
                    <button
                      type="button"
                      className="dd-btn dd-btn--secondary dd-btn--sm"
                      onClick={() => void handleRollback(ver.version_number)}
                      disabled={rollingBackVer === ver.version_number}
                    >
                      {rollingBackVer === ver.version_number ? "되돌리는 중..." : `v${ver.version_number}로 되돌리기`}
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
}
