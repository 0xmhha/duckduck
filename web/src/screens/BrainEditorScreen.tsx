// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState } from "react";
import { BlocksIcon, BrainIcon, LockIcon, MessageIcon, PlusIcon, TrashIcon } from "../components/Icons";
import { StatusBadge } from "../components/StatusBadge";
import { AUTONOMY_META, formatTime } from "../lib/format";
import type { Agent, AutonomyLevel, BrainData, BrainDiffLine, BrainVersion } from "../lib/types";

export interface BrainEditorScreenProps {
  agent: Agent;
  currentBrain?: BrainVersion;
  versions: BrainVersion[];
  onSwitchSubTab: (tab: "chat" | "assembly" | "brain" | "activity") => void;
  onSaveBrain: (input: BrainData & { save_as_candidate?: boolean; note?: string }) => Promise<void>;
  onRollbackBrain: (versionNumber: number) => Promise<void>;
  onDiffBrain: (fromVer: string, toVer: string) => Promise<BrainDiffLine[]>;
}

function serializeToRawText(data: BrainData): string {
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
    "",
    "# 먼저 물어볼 일",
    ...data.policy_ask_first.map((s) => `- ${s}`),
    "",
    "# 허용 도메인",
    ...data.allowed_domains.map((s) => `- ${s}`),
  ].join("\n");
}

function parseFromRawText(raw: string, fallback: BrainData): BrainData {
  const sections: Record<string, string[]> = {};
  let current = "";
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (trimmed.startsWith("# ")) {
      current = trimmed.slice(2).trim();
      sections[current] = [];
    } else if (current && trimmed) {
      sections[current].push(trimmed.replace(/^-\s*/, ""));
    }
  }
  return {
    persona: sections["성격과 말투"]?.join("\n") ?? fallback.persona,
    skills: sections["할 줄 아는 일"] ?? fallback.skills,
    policy_do: sections["해도 되는 일"] ?? fallback.policy_do,
    policy_dont: sections["하지 말 것"] ?? fallback.policy_dont,
    policy_ask_first: sections["먼저 물어볼 일"] ?? fallback.policy_ask_first,
    allowed_domains: sections["허용 도메인"] ?? fallback.allowed_domains,
    autonomy_level: fallback.autonomy_level,
    raw_text: raw,
  };
}

interface ListEditorProps {
  id: string;
  label: string;
  help: string;
  items: string[];
  placeholder: string;
  onChange: (next: string[]) => void;
}

function StringListEditor({ id, label, help, items, placeholder, onChange }: ListEditorProps) {
  const [draft, setDraft] = useState("");

  function addItem() {
    if (!draft.trim()) return;
    onChange([...items, draft.trim()]);
    setDraft("");
  }

  return (
    <div className="dd-field">
      <label htmlFor={id} className="dd-label">
        {label}
      </label>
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
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter") {
              e.preventDefault();
              addItem();
            }
          }}
        />
        <button type="button" className="dd-btn dd-btn--secondary" onClick={addItem}>
          <PlusIcon size={16} /> 더하기
        </button>
      </div>
    </div>
  );
}

/**
 * UX-S-04 — Brain Studio
 * - Form Mode & Advanced Text Mode (F-203, sans-serif body font)
 * - Hot Apply ("저장하고 바로 적용", R-09) + Save Candidate
 * - Structural Relaxation Re-Auth handled via App -> ReauthModal (F-215, OD-164)
 * - Immutable Version History (SHA-256 prefix), Side-by-Side Diff (F-212), 1-click Rollback (R-10)
 */
export function BrainEditorScreen({
  agent,
  currentBrain,
  versions,
  onSwitchSubTab,
  onSaveBrain,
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
    raw_text: currentBrain?.raw_text,
  };

  const [mode, setMode] = useState<"form" | "text">("form");
  const [form, setForm] = useState<BrainData>(baseBrain);
  const [rawText, setRawText] = useState(baseBrain.raw_text || serializeToRawText(baseBrain));
  const [note, setNote] = useState("");
  const [saving, setSaving] = useState(false);

  // Diff viewer state (F-212)
  const [fromVer, setFromVer] = useState(
    versions.length > 1 ? `v${versions[1].version_number}` : `v${versions[0]?.version_number ?? 1}`
  );
  const [toVer, setToVer] = useState(`v${versions[0]?.version_number ?? 1}`);
  const [diffLines, setDiffLines] = useState<BrainDiffLine[] | null>(null);
  const [diffBusy, setDiffBusy] = useState(false);

  useEffect(() => {
    const nextBase: BrainData = {
      persona: currentBrain?.persona ?? "",
      skills: currentBrain?.skills ?? [],
      policy_do: currentBrain?.policy_do ?? [],
      policy_dont: currentBrain?.policy_dont ?? [],
      policy_ask_first: currentBrain?.policy_ask_first ?? [],
      allowed_domains: currentBrain?.allowed_domains ?? [],
      autonomy_level: currentBrain?.autonomy_level ?? agent.autonomy_level,
      raw_text: currentBrain?.raw_text,
    };
    setForm(nextBase);
    setRawText(nextBase.raw_text || serializeToRawText(nextBase));
    if (versions.length > 1) {
      setFromVer(`v${versions[1].version_number}`);
      setToVer(`v${versions[0].version_number}`);
    } else if (versions.length === 1) {
      setFromVer(`v${versions[0].version_number}`);
      setToVer(`v${versions[0].version_number}`);
    }
  }, [agent.id, currentBrain?.version_number, versions.length]);

  function switchMode(target: "form" | "text") {
    if (target === mode) return;
    if (target === "text") {
      setRawText(serializeToRawText(form));
    } else {
      setForm(parseFromRawText(rawText, form));
    }
    setMode(target);
  }

  async function handleSave(saveAsCandidate: boolean) {
    setSaving(true);
    try {
      const payload = mode === "text" ? parseFromRawText(rawText, form) : { ...form, raw_text: serializeToRawText(form) };
      await onSaveBrain({ ...payload, save_as_candidate: saveAsCandidate, note: note.trim() || undefined });
      setNote("");
    } finally {
      setSaving(false);
    }
  }

  async function handleRunDiff() {
    setDiffBusy(true);
    try {
      const lines = await onDiffBrain(fromVer, toVer);
      setDiffLines(lines);
    } finally {
      setDiffBusy(false);
    }
  }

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

      {/* Main Brain Editor Card */}
      <section className="dd-card dd-stack">
        {mode === "form" ? (
          <div className="dd-stack">
            <div className="dd-field">
              <label htmlFor="brain-persona" className="dd-label">
                성격과 말투 (Persona)
              </label>
              <span className="dd-help">에이전트가 누구이고 어떤 말투로 답할지 적어 주세요.</span>
              <textarea
                id="brain-persona"
                className="dd-textarea"
                value={form.persona}
                onChange={(e) => setForm({ ...form, persona: e.target.value })}
                placeholder="예: 따뜻하고 담백하게 세 줄 안으로 정리해 줘요."
              />
            </div>

            <StringListEditor
              id="brain-skills"
              label="할 줄 아는 일 (Skill)"
              help="특정 작업을 어떤 방법으로 처리할지 적어 주세요."
              items={form.skills}
              placeholder="예: 중요한 메일 3줄 요약"
              onChange={(skills) => setForm({ ...form, skills })}
            />

            <StringListEditor
              id="brain-policy-do"
              label="해도 되는 일 (Policy Do)"
              help="에이전트가 꼭 지켜서 수행할 기준이에요."
              items={form.policy_do}
              placeholder="예: 거래처 메일은 꼭 알려 준다"
              onChange={(policy_do) => setForm({ ...form, policy_do })}
            />

            <StringListEditor
              id="brain-policy-dont"
              label="하지 말 것 (Policy Don't)"
              help="절대 해서는 안 되는 일이에요. 여기서 항목을 빼면 본인 재확인을 거쳐요."
              items={form.policy_dont}
              placeholder="예: 첨부 파일을 바깥으로 보내지 않는다"
              onChange={(policy_dont) => setForm({ ...form, policy_dont })}
            />

            <StringListEditor
              id="brain-policy-ask"
              label="먼저 물어볼 일 (Ask First)"
              help="실행 전에 반드시 승인을 받을 행동이에요."
              items={form.policy_ask_first}
              placeholder="예: 다른 사람에게 메일을 보낼 때"
              onChange={(policy_ask_first) => setForm({ ...form, policy_ask_first })}
            />

            <StringListEditor
              id="brain-domains"
              label="허용 도메인 (Allowed Domains)"
              help="에이전트가 접속할 수 있는 외부 도메인 목록이에요."
              items={form.allowed_domains}
              placeholder="예: mail.example.com"
              onChange={(allowed_domains) => setForm({ ...form, allowed_domains })}
            />

            <div className="dd-field">
              <label htmlFor="brain-autonomy" className="dd-label">
                맡기는 정도 (Autonomy Level)
              </label>
              <select
                id="brain-autonomy"
                className="dd-select"
                value={form.autonomy_level ?? agent.autonomy_level}
                onChange={(e) => setForm({ ...form, autonomy_level: e.target.value as AutonomyLevel })}
              >
                {(["L0", "L1", "L2", "L3"] as AutonomyLevel[]).map((lvl) => (
                  <option key={lvl} value={lvl}>
                    {AUTONOMY_META[lvl].label} — {AUTONOMY_META[lvl].description}
                  </option>
                ))}
              </select>
            </div>
          </div>
        ) : (
          <div className="dd-field">
            <label htmlFor="brain-raw-text" className="dd-label">
              뇌 전체 글 편집 (본문 글꼴)
            </label>
            <span className="dd-help">
              양식과 같은 내용을 한 장의 글로 편집해요. 제목(# 성격과 말투 등)을 유지하면 양식과 그대로 이어져요.
            </span>
            <textarea
              id="brain-raw-text"
              className="dd-textarea"
              style={{ minHeight: 340, fontFamily: "var(--font-family-sans)" }}
              value={rawText}
              onChange={(e) => setRawText(e.target.value)}
            />
          </div>
        )}

        {/* Security Center Rule Override Notice (UX-P-04) */}
        <div
          className="dd-row"
          style={{
            padding: "var(--space-3) var(--space-4)",
            borderRadius: "var(--radius-md)",
            background: "var(--bg-sunken)",
            fontSize: 14,
            color: "var(--text-secondary)",
          }}
        >
          <LockIcon size={16} />
          <span>보안 센터의 기본 가드와 민감정보 규칙은 뇌에서 바꿀 수 없어요.</span>
        </div>

        {/* Save Bar */}
        <div className="dd-row dd-row--between" style={{ paddingTop: 8, borderTop: "1px solid var(--border-default)" }}>
          <input
            type="text"
            className="dd-input"
            style={{ flex: 1, minWidth: 220 }}
            placeholder="바꾼 내용 메모 (선택)"
            aria-label="바꾼 내용 메모"
            value={note}
            onChange={(e) => setNote(e.target.value)}
          />
          <div className="dd-row">
            <button
              type="button"
              className="dd-btn dd-btn--secondary"
              onClick={() => void handleSave(true)}
              disabled={saving}
            >
              후보로 저장
            </button>
            <button
              type="button"
              className="dd-btn dd-btn--primary"
              onClick={() => void handleSave(false)}
              disabled={saving}
            >
              {saving ? "저장 중..." : "저장하고 바로 적용"}
            </button>
          </div>
        </div>
      </section>

      {/* Side-by-Side / Structured Version Diff (F-212) */}
      <section className="dd-card dd-stack" aria-labelledby="brain-diff-heading">
        <div className="dd-row dd-row--between">
          <div>
            <h2 id="brain-diff-heading" style={{ margin: 0, fontSize: 19 }}>
              버전 비교 (Diff)
            </h2>
            <p className="dd-help" style={{ margin: "2px 0 0" }}>
              두 뇌 버전을 골라 더한 줄(+)과 뺀 줄(-)을 한눈에 비교해요.
            </p>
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
        </div>

        {diffLines && (
          <div className="dd-stack dd-stack--sm" data-testid="brain-diff-output">
            {diffLines.length === 0 ? (
              <p className="dd-help" style={{ margin: 0 }}>
                두 버전 사이에 바뀐 내용이 없어요.
              </p>
            ) : (
              diffLines.map((line, idx) => (
                <div
                  key={idx}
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
          </div>
        )}
      </section>

      {/* Immutable Version History + 1-Click Rollback (R-10) */}
      <section className="dd-card dd-stack" aria-labelledby="brain-versions-heading">
        <h2 id="brain-versions-heading" style={{ margin: 0, fontSize: 19 }}>
          불변 뇌 버전 기록
        </h2>
        <p className="dd-help" style={{ margin: 0 }}>
          저장할 때마다 지워지지 않는 새 버전이 생겨요. 되돌리기를 누르면 예전 내용으로 새 버전을 만들어 바로 적용해요.
        </p>

        <div className="dd-stack dd-stack--sm">
          {versions.map((ver) => {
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
                }}
              >
                <div className="dd-stack" style={{ gap: 2 }}>
                  <div className="dd-row" style={{ gap: 8 }}>
                    <strong>v{ver.version_number}</strong>
                    {isLive && <StatusBadge variant="success" label="적용 중" icon="check" />}
                    {ver.label === "candidate" && <StatusBadge variant="attention" label="후보" icon="info" />}
                    {hashPrefix && <span className="dd-mono dd-help">sha256:{hashPrefix}</span>}
                  </div>
                  <div className="dd-help">
                    {formatTime(ver.created_at)}
                    {ver.note ? ` · "${ver.note}"` : ""}
                  </div>
                </div>

                {!isLive && (
                  <button
                    type="button"
                    className="dd-btn dd-btn--secondary dd-btn--sm"
                    onClick={() => void onRollbackBrain(ver.version_number)}
                  >
                    v{ver.version_number}로 되돌리기
                  </button>
                )}
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
}
