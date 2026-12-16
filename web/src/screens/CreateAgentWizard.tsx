// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState } from "react";
import { CheckCircleIcon, DuckIcon, ShieldIcon } from "../components/Icons";
import { SafeMarkdown } from "../components/SafeMarkdown";
import { StatusBadge } from "../components/StatusBadge";
import { templatesFromDefault } from "../lib/demoData";
import { AUTONOMY_META, formatGuardVerdict, formatRunStatus } from "../lib/format";
import type { Agent, AutonomyLevel, PlatformTemplate, PreviewRunResponse } from "../lib/types";

export interface CreateAgentWizardProps {
  templates?: PlatformTemplate[];
  onCancel: () => void;
  onCreate: (input: {
    name: string;
    description: string;
    template_id: string;
    autonomy_level: AutonomyLevel;
    state?: "paused" | "active";
    needs_connection?: boolean;
    connect_later?: boolean;
  }) => Promise<Agent | void>;
  onActivateAgent?: (agentId: string) => Promise<void>;
  onPreviewRun?: (input: {
    template_id: string;
    name: string;
    description: string;
    autonomy_level: AutonomyLevel;
    message: string;
  }) => Promise<PreviewRunResponse>;
  onTestSavedAgent?: (agentId: string, message: string) => Promise<PreviewRunResponse>;
}

/**
 * UX-S-02 / F-101 / F-110 — 4-Step Non-Developer Agent Creation Wizard
 * - Loads templates from GET /api/v1/templates (<= 6 shown + "더 보기" toggle)
 * - Shows R-19 condition-watch notices & disabled unavailable templates
 * - "나중에 연결" option for templates needing external connections
 * - Step 4: "저장하기" (paused r1) -> "시험 실행" -> primary "켜기" enabled ONLY after test succeeds!
 */
export function CreateAgentWizard({
  templates: templatesProp,
  onCancel,
  onCreate,
  onActivateAgent,
  onPreviewRun,
  onTestSavedAgent,
}: CreateAgentWizardProps) {
  const allTemplates =
    templatesProp && templatesProp.length > 0 ? templatesProp : templatesFromDefault();
  const firstEnabled = allTemplates.find((t) => !t.disabled) ?? allTemplates[0];

  const [step, setStep] = useState<1 | 2 | 3 | 4>(1);
  const [showAllTemplates, setShowAllTemplates] = useState(false);
  const [selectedTemplate, setSelectedTemplate] = useState<PlatformTemplate>(firstEnabled);
  const [name, setName] = useState(firstEnabled.name);
  const [description, setDescription] = useState(firstEnabled.description);
  const [autonomy, setAutonomy] = useState<AutonomyLevel>(firstEnabled.default_autonomy ?? "L1");
  const [connectLater, setConnectLater] = useState(Boolean(firstEnabled.needs_connection));

  const [savedAgent, setSavedAgent] = useState<Agent | null>(null);
  const [savingDraft, setSavingDraft] = useState(false);
  const [previewPrompt, setPreviewPrompt] = useState("오늘 중요한 일을 안전하게 점검해 줘");
  const [previewBusy, setPreviewBusy] = useState(false);
  const [previewResult, setPreviewResult] = useState<PreviewRunResponse | null>(null);
  const [testSucceeded, setTestSucceeded] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Sync if server templates arrive asynchronously and user is still on step 1 untouched
  useEffect(() => {
    if (!templatesProp || templatesProp.length === 0) return;
    if (!allTemplates.some((t) => t.id === selectedTemplate.id)) {
      const next = allTemplates.find((t) => !t.disabled) ?? allTemplates[0];
      setSelectedTemplate(next);
      setName(next.id === "blank" ? "새 도우미" : next.name);
      setDescription(next.description);
      setAutonomy(next.default_autonomy ?? "L1");
      setConnectLater(Boolean(next.needs_connection));
    }
  }, [templatesProp, allTemplates, selectedTemplate.id]);

  function resetPreview() {
    setPreviewResult(null);
    setPreviewError(null);
    setTestSucceeded(false);
  }

  function chooseTemplate(tpl: PlatformTemplate) {
    if (tpl.disabled) return;
    setSelectedTemplate(tpl);
    setName(tpl.id === "blank" ? "새 도우미" : tpl.name);
    setDescription(tpl.description);
    setAutonomy(tpl.default_autonomy ?? "L1");
    setConnectLater(Boolean(tpl.needs_connection));
    setSavedAgent(null);
    resetPreview();
  }

  async function handleSavePaused() {
    if (!name.trim()) {
      setError("에이전트 이름을 입력해 주세요.");
      return;
    }
    setSavingDraft(true);
    setError(null);
    try {
      const created = await onCreate({
        name: name.trim(),
        description: description.trim(),
        template_id: selectedTemplate.id,
        autonomy_level: autonomy,
        state: "paused",
        needs_connection: selectedTemplate.needs_connection && connectLater,
        connect_later: connectLater,
      });
      if (created && typeof created === "object" && "id" in created) {
        setSavedAgent(created);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "에이전트 저장에 실패했어요.");
    } finally {
      setSavingDraft(false);
    }
  }

  async function handlePreviewRun() {
    setPreviewBusy(true);
    setPreviewError(null);
    try {
      const msg = previewPrompt.trim() || "오늘 중요한 일을 안전하게 점검해 줘";
      let res: PreviewRunResponse | null = null;
      if (savedAgent && onTestSavedAgent) {
        res = await onTestSavedAgent(savedAgent.id, msg);
      } else if (onPreviewRun) {
        res = await onPreviewRun({
          template_id: selectedTemplate.id,
          name: name.trim() || selectedTemplate.name,
          description: description.trim(),
          autonomy_level: autonomy,
          message: msg,
        });
      }
      if (res) {
        setPreviewResult(res);
        const runStatus = (res.run?.status ?? "completed").toLowerCase();
        const ok = runStatus !== "failed" && runStatus !== "error" && runStatus !== "blocked";
        setTestSucceeded(ok);
      }
    } catch (err) {
      setPreviewResult(null);
      setTestSucceeded(false);
      setPreviewError(err instanceof Error ? err.message : "시험 실행에 실패했어요. 다시 시도해 주세요.");
    } finally {
      setPreviewBusy(false);
    }
  }

  async function handleActivateOrLaunch() {
    if (!name.trim()) {
      setError("에이전트 이름을 입력해 주세요.");
      return;
    }
    if (!testSucceeded) {
      setError("먼저 시험 실행을 통과해야 에이전트를 켤 수 있어요.");
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      if (savedAgent && onActivateAgent) {
        await onActivateAgent(savedAgent.id);
      } else {
        const created = await onCreate({
          name: name.trim(),
          description: description.trim(),
          template_id: selectedTemplate.id,
          autonomy_level: autonomy,
          state: "active",
          needs_connection: selectedTemplate.needs_connection && connectLater,
          connect_later: connectLater,
        });
        if (created && typeof created === "object" && "id" in created && onActivateAgent) {
          await onActivateAgent(created.id);
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "에이전트를 켜지 못했어요.");
    } finally {
      setSubmitting(false);
    }
  }

  const visibleTemplates = showAllTemplates ? allTemplates : allTemplates.slice(0, 6);

  return (
    <div className="dd-stack dd-stack--lg" style={{ maxWidth: 820, margin: "0 auto" }}>
      <div className="dd-page-head">
        <div>
          <span className="dd-help" style={{ fontWeight: 600 }}>
            단계 {step} / 4
          </span>
          <h1 className="dd-page-title">새 에이전트 만들기</h1>
        </div>
        <button type="button" className="dd-btn dd-btn--secondary" onClick={onCancel}>
          홈으로 돌아가기
        </button>
      </div>

      {/* Step Indicator */}
      <ol
        style={{
          display: "grid",
          gridTemplateColumns: "repeat(4, 1fr)",
          gap: 8,
          listStyle: "none",
          margin: 0,
          padding: 0,
        }}
        aria-label="만들기 진행 단계"
      >
        {[
          { n: 1, label: "1. 템플릿 고르기" },
          { n: 2, label: "2. 이름과 할 일" },
          { n: 3, label: "3. 맡기는 정도" },
          { n: 4, label: "4. 저장·시험·켜기" },
        ].map((item) => (
          <li
            key={item.n}
            style={{
              padding: "10px 12px",
              borderRadius: "var(--radius-md)",
              border: "1px solid var(--border-default)",
              background: step === item.n ? "var(--bg-selected)" : "var(--bg-surface)",
              fontWeight: step === item.n ? 700 : 500,
              fontSize: 14,
              color: step >= item.n ? "var(--text-default)" : "var(--text-secondary)",
            }}
          >
            {item.label}
          </li>
        ))}
      </ol>

      {/* Step 1: Choose Template (<=6 + "더 보기", R-19 watch notice, disabled states) */}
      {step === 1 && (
        <section className="dd-card dd-stack">
          <h2 style={{ margin: 0, fontSize: 21 }}>무엇을 맡겨 볼까요?</h2>
          <p className="dd-card__desc">
            템플릿을 고르면 안전한 기본 블록이 미리 조립돼요. 나중에 조립 화면에서 자유롭게 바꿀 수 있어요.
          </p>

          <div className="dd-grid dd-grid--2">
            {visibleTemplates.map((tpl) => {
              const active = selectedTemplate.id === tpl.id;
              return (
                <button
                  key={tpl.id}
                  type="button"
                  disabled={Boolean(tpl.disabled)}
                  onClick={() => chooseTemplate(tpl)}
                  className="dd-card"
                  style={{
                    textAlign: "left",
                    cursor: tpl.disabled ? "not-allowed" : "pointer",
                    opacity: tpl.disabled ? 0.55 : 1,
                    borderColor: active ? "var(--border-focus)" : "var(--border-default)",
                    borderWidth: active ? 2 : 1,
                    background: active ? "var(--bg-selected)" : "var(--bg-surface)",
                  }}
                >
                  <div className="dd-stack dd-stack--sm">
                    <div className="dd-row dd-row--between">
                      <span style={{ fontWeight: 700, fontSize: 17 }}>{tpl.name}</span>
                      <div className="dd-row" style={{ gap: 6 }}>
                        {tpl.version && <span className="dd-pill-mini">v{tpl.version}</span>}
                        {tpl.disabled && <StatusBadge variant="neutral" label="사용 불가" />}
                        {active && !tpl.disabled && <StatusBadge variant="attention" label="선택됨" icon="check" />}
                      </div>
                    </div>
                    <p className="dd-card__desc">{tpl.description}</p>
                    {tpl.flow_summary && (
                      <p className="dd-help" style={{ margin: 0 }}>
                        흐름: {tpl.flow_summary}
                      </p>
                    )}
                    {(tpl.is_condition_watch || tpl.watch_notice) && (
                      <div
                        className="dd-help"
                        style={{
                          padding: "6px 8px",
                          borderRadius: "var(--radius-sm)",
                          background: "var(--status-warning-bg-subtle)",
                          color: "var(--status-warning-text)",
                          fontWeight: 600,
                        }}
                      >
                        {tpl.watch_notice ||
                          "조건 감시 템플릿이에요. 감시 기간·확인 간격·비용 상한 3가지를 정해야 해요 (R-19)."}
                      </div>
                    )}
                    {tpl.disabled && tpl.unavailable_reason && (
                      <div className="dd-help" style={{ color: "var(--status-danger-text)", fontWeight: 600 }}>
                        {tpl.unavailable_reason}
                      </div>
                    )}
                  </div>
                </button>
              );
            })}
          </div>

          {allTemplates.length > 6 && (
            <div className="dd-row" style={{ justifyContent: "center" }}>
              <button
                type="button"
                className="dd-btn dd-btn--ghost dd-btn--sm"
                onClick={() => setShowAllTemplates((v) => !v)}
              >
                {showAllTemplates ? "접기" : `더 보기 (${allTemplates.length - 6}개 더 있음)`}
              </button>
            </div>
          )}

          <div className="dd-row" style={{ justifyContent: "flex-end" }}>
            <button
              type="button"
              className="dd-btn dd-btn--primary"
              onClick={() => setStep(2)}
              disabled={Boolean(selectedTemplate.disabled)}
            >
              다음: 이름과 할 일 정하기
            </button>
          </div>
        </section>
      )}

      {/* Step 2: Name, Purpose & Optional "나중에 연결" */}
      {step === 2 && (
        <section className="dd-card dd-stack">
          <h2 style={{ margin: 0, fontSize: 21 }}>이름과 할 일을 정해 주세요</h2>
          <p className="dd-card__desc">미리 채워 둔 값을 그대로 쓰셔도 괜찮아요.</p>

          <div className="dd-field">
            <label htmlFor="wizard-agent-name" className="dd-label">
              에이전트 이름
            </label>
            <input
              id="wizard-agent-name"
              type="text"
              className="dd-input"
              value={name}
              onChange={(e) => {
                setName(e.target.value);
                resetPreview();
              }}
              placeholder="예: 아침 브리핑"
            />
          </div>

          <div className="dd-field">
            <label htmlFor="wizard-agent-desc" className="dd-label">
              하는 일 한 줄 설명
            </label>
            <textarea
              id="wizard-agent-desc"
              className="dd-textarea"
              value={description}
              onChange={(e) => {
                setDescription(e.target.value);
                resetPreview();
              }}
              placeholder="이 에이전트가 무엇을 도와주는지 편하게 적어 주세요"
            />
          </div>

          {selectedTemplate.needs_connection && (
            <div className="dd-card dd-card--sunken dd-stack dd-stack--sm" style={{ padding: "var(--space-4)" }}>
              <strong style={{ fontSize: 15 }}>
                외부 서비스 연결 ({(selectedTemplate.required_connections ?? ["외부 계정"]).join(", ")})
              </strong>
              <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 14, cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={connectLater}
                  onChange={(e) => setConnectLater(e.target.checked)}
                  style={{ width: 18, height: 18, accentColor: "var(--color-primary-600)" }}
                />
                <span>나중에 연결하기 (지금은 연결 없이 꺼짐 상태로 저장하고 시험 실행만 먼저 해 볼게요)</span>
              </label>
            </div>
          )}

          <div className="dd-row dd-row--between">
            <button type="button" className="dd-btn dd-btn--secondary" onClick={() => setStep(1)}>
              이전
            </button>
            <button
              type="button"
              className="dd-btn dd-btn--primary"
              onClick={() => setStep(3)}
              disabled={!name.trim()}
            >
              다음: 맡기는 정도 고르기
            </button>
          </div>
        </section>
      )}

      {/* Step 3: Autonomy Level */}
      {step === 3 && (
        <section className="dd-card dd-stack">
          <h2 style={{ margin: 0, fontSize: 21 }}>어디까지 알아서 하게 할까요?</h2>
          <p className="dd-card__desc">
            처음에는 바깥에 영향을 주는 일마다 먼저 물어보는 <strong>실행 전에 물어봄 (L1)</strong>을 추천해요.
          </p>

          <div className="dd-stack dd-stack--sm" role="radiogroup" aria-label="맡기는 정도 선택">
            {(["L0", "L1", "L2", "L3"] as AutonomyLevel[]).map((lvl) => {
              const meta = AUTONOMY_META[lvl];
              const checked = autonomy === lvl;
              return (
                <label
                  key={lvl}
                  className="dd-card"
                  style={{
                    cursor: "pointer",
                    padding: "var(--space-4)",
                    borderColor: checked ? "var(--border-focus)" : "var(--border-default)",
                    borderWidth: checked ? 2 : 1,
                    background: checked ? "var(--bg-selected)" : "var(--bg-surface)",
                    display: "flex",
                    alignItems: "flex-start",
                    gap: 12,
                  }}
                >
                  <input
                    type="radio"
                    name="autonomy"
                    value={lvl}
                    checked={checked}
                    onChange={() => {
                      setAutonomy(lvl);
                      resetPreview();
                    }}
                    style={{ width: 20, height: 20, marginTop: 3, accentColor: "var(--color-primary-600)" }}
                  />
                  <div>
                    <div className="dd-row" style={{ gap: 8 }}>
                      <span style={{ fontWeight: 700 }}>{meta.label}</span>
                      {lvl === "L1" && <StatusBadge variant="info" label="안전한 기본값" icon="shield" />}
                      {lvl === "L3" && <StatusBadge variant="warning" label="고급" icon="warn" />}
                    </div>
                    <p className="dd-help" style={{ margin: "4px 0 0" }}>
                      {meta.description}
                    </p>
                  </div>
                </label>
              );
            })}
          </div>

          <div className="dd-row dd-row--between">
            <button type="button" className="dd-btn dd-btn--secondary" onClick={() => setStep(2)}>
              이전
            </button>
            <button type="button" className="dd-btn dd-btn--primary" onClick={() => setStep(4)}>
              다음: 저장하고 시험하기
            </button>
          </div>
        </section>
      )}

      {/* Step 4: Save Paused r1 -> Test Run -> Enable Primary "켜기" ONLY after test succeeds */}
      {step === 4 && (
        <section className="dd-card dd-stack">
          <div className="dd-row">
            <DuckIcon size={24} style={{ color: "var(--color-primary-700)" }} />
            <h2 style={{ margin: 0, fontSize: 21 }}>저장하고 시험한 뒤 켜 볼까요?</h2>
          </div>

          <div className="dd-card dd-card--sunken dd-stack dd-stack--sm" style={{ padding: "var(--space-4)" }}>
            <div>
              <strong>이름:</strong> {name}
            </div>
            <div>
              <strong>템플릿:</strong> {selectedTemplate.name}
            </div>
            <div>
              <strong>하는 일:</strong> {description || "(설명 없음)"}
            </div>
            <div>
              <strong>맡기는 정도:</strong> {AUTONOMY_META[autonomy].label}
            </div>
            <div className="dd-row" style={{ marginTop: 4 }}>
              <StatusBadge variant="success" label="기본 가드 자동 장착 (빼기 불가)" icon="shield" />
              {savedAgent && (
                <StatusBadge variant="info" label="꺼짐 상태 r1 저장됨" icon="check" />
              )}
              {selectedTemplate.needs_connection && connectLater && (
                <StatusBadge variant="warning" label="나중에 연결" icon="warn" />
              )}
            </div>
          </div>

          <div className="dd-card dd-stack dd-stack--sm" style={{ padding: "var(--space-4)" }}>
            <div className="dd-row dd-row--between">
              <span style={{ fontWeight: 600 }}>1단계 · 꺼짐 상태로 저장하기 (r1)</span>
              <button
                type="button"
                className="dd-btn dd-btn--secondary dd-btn--sm"
                onClick={() => void handleSavePaused()}
                disabled={savingDraft || Boolean(savedAgent)}
              >
                {savedAgent ? "저장 완료 (꺼짐 r1)" : savingDraft ? "저장 중..." : "저장하기"}
              </button>
            </div>
            <p className="dd-help" style={{ margin: 0 }}>
              처음 만들 때는 안전하게 꺼짐 상태(r1)로 저장돼요. 시험 실행을 통과한 뒤 켤 수 있어요.
            </p>
          </div>

          <div className="dd-card dd-stack dd-stack--sm" style={{ padding: "var(--space-4)" }}>
            <div className="dd-row dd-row--between">
              <span style={{ fontWeight: 600 }}>2단계 · 바깥에 영향을 주지 않는 시험 실행</span>
              <button
                type="button"
                className="dd-btn dd-btn--secondary dd-btn--sm"
                onClick={() => void handlePreviewRun()}
                disabled={previewBusy || (!onPreviewRun && !onTestSavedAgent)}
              >
                {previewBusy ? "시험 실행 중..." : "시험 실행"}
              </button>
            </div>
            <div className="dd-field">
              <label htmlFor="wizard-preview-msg" className="dd-help">
                시험해 볼 요청
              </label>
              <input
                id="wizard-preview-msg"
                type="text"
                className="dd-input"
                value={previewPrompt}
                onChange={(e) => {
                  setPreviewPrompt(e.target.value);
                  resetPreview();
                }}
                placeholder="예: 오늘 중요한 일을 안전하게 점검해 줘"
                disabled={previewBusy}
              />
            </div>

            {previewError && (
              <p role="alert" style={{ margin: 0, color: "var(--status-danger-text)", fontSize: 14, fontWeight: 600 }}>
                {previewError}
              </p>
            )}

            {previewResult ? (
              <div
                className="dd-card dd-card--sunken dd-stack dd-stack--sm"
                style={{ padding: "var(--space-3)" }}
                data-testid="wizard-preview-result"
              >
                <div className="dd-row" style={{ color: "var(--status-success-text)", fontSize: 14, fontWeight: 600 }}>
                  <CheckCircleIcon size={18} />
                  <span>시험 실행을 통과했어요. 이제 에이전트를 켤 수 있어요.</span>
                </div>
                <SafeMarkdown
                  source={
                    previewResult.reply ||
                    previewResult.output_text ||
                    previewResult.run?.output_text ||
                    "시험 실행을 완료했어요."
                  }
                  provenance="model"
                />
                {previewResult.run && previewResult.run.steps && previewResult.run.steps.length > 0 && (
                  <div className="dd-row" style={{ gap: 6 }}>
                    {previewResult.run.steps.map((st, idx) => {
                      const runSt = formatRunStatus(st.status);
                      const guardSt = st.guard_verdict ? formatGuardVerdict(st.guard_verdict) : null;
                      return (
                        <StatusBadge
                          key={idx}
                          variant={guardSt ? guardSt.variant : runSt.variant}
                          label={`${st.title || st.stage}: ${guardSt ? guardSt.label : runSt.label}`}
                          icon={guardSt ? "shield" : runSt.icon ?? "auto"}
                        />
                      );
                    })}
                  </div>
                )}
              </div>
            ) : (
              <p className="dd-help" style={{ margin: 0 }}>
                <ShieldIcon size={14} style={{ verticalAlign: "middle" }} /> 시험 실행이 성공하면 아래 &quot;켜기&quot; 버튼이 활성화돼요.
              </p>
            )}
          </div>

          {error && (
            <p role="alert" style={{ margin: 0, color: "var(--status-danger-text)", fontWeight: 600 }}>
              {error}
            </p>
          )}

          <div className="dd-row dd-row--between">
            <button type="button" className="dd-btn dd-btn--secondary" onClick={() => setStep(3)} disabled={submitting}>
              이전
            </button>
            <div className="dd-row">
              {savedAgent && (
                <button type="button" className="dd-btn dd-btn--ghost" onClick={onCancel} disabled={submitting}>
                  꺼짐 상태로 홈으로
                </button>
              )}
              <button
                type="button"
                className="dd-btn dd-btn--primary"
                onClick={() => void handleActivateOrLaunch()}
                disabled={submitting || !testSucceeded}
                title={!testSucceeded ? "시험 실행이 성공한 뒤 켤 수 있어요." : undefined}
              >
                {submitting ? "켜는 중..." : "켜기"}
              </button>
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
