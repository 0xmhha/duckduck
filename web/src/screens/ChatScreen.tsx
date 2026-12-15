// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState, type ChangeEvent, type FormEvent } from "react";
import { BlocksIcon, BrainIcon, DuckIcon, HandIcon, MessageIcon, ShieldIcon } from "../components/Icons";
import { SafeMarkdown } from "../components/SafeMarkdown";
import { StatusBadge } from "../components/StatusBadge";
import { ReauthCancelledError } from "../lib/api";
import { formatGuardVerdict, formatRiskLevel, formatRunStatus, formatTime } from "../lib/format";
import type { Agent, Approval, ApprovalDecision, ApprovalScope, ChatMessage, ModelProvider } from "../lib/types";

const MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024; // 10 MiB

export interface ChatScreenProps {
  agent: Agent;
  messages: ChatMessage[];
  pendingApprovals: Approval[];
  modelProviders?: ModelProvider[];
  onSwitchSubTab: (tab: "chat" | "assembly" | "brain" | "activity") => void;
  onGoSettings?: () => void;
  onSendMessage: (message: string, isTestRun: boolean) => Promise<void>;
  onUploadAttachment: (filename: string, content: string) => Promise<void>;
  onDecideApproval: (
    approvalId: string,
    decision: ApprovalDecision,
    scope: ApprovalScope,
    editedText?: string
  ) => Promise<void>;
  onResumeAgent?: (agent: Agent) => Promise<void>;
  onUnpauseAgent?: (agent: Agent) => Promise<void>;
}

/**
 * UX-S-10 — Chat & Live 4-Stage Flow Trace ("이렇게 했어요")
 * - SafeMarkdown rendering (TH-04, TH-12)
 * - Test Run toggle (`is_test_run`)
 * - Quick "이거 잊어줘" memory deletion (F-913, OD-69)
 * - Document attachment upload
 * - Synchronized inline Approval Card
 */
export function ChatScreen({
  agent,
  messages,
  pendingApprovals,
  modelProviders = [],
  onSwitchSubTab,
  onGoSettings,
  onSendMessage,
  onUploadAttachment,
  onDecideApproval,
  onResumeAgent,
  onUnpauseAgent,
}: ChatScreenProps) {
  const [input, setInput] = useState("");
  const [isTestRun, setIsTestRun] = useState(false);
  const [sending, setSending] = useState(false);
  const [sendError, setSendError] = useState<string | null>(null);
  const [expandedTraces, setExpandedTraces] = useState<Record<string, boolean>>({});
  const [uploadNotice, setUploadNotice] = useState<string | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [resuming, setResuming] = useState(false);
  const [decidingId, setDecidingId] = useState<string | null>(null);
  const [editingApprovalId, setEditingApprovalId] = useState<string | null>(null);
  const [editedDrafts, setEditedDrafts] = useState<Record<string, string>>({});

  // Reset local state whenever switching between agents (P0-6)
  useEffect(() => {
    setInput("");
    setSendError(null);
    setUploadNotice(null);
    setUploadError(null);
    setExpandedTraces({});
    setEditingApprovalId(null);
    setEditedDrafts({});
  }, [agent.id]);

  // F-104 (OD-73 / OD-95):
  // - stopped (emergency paused): blocks BOTH normal and test runs -> must use dedicated unpause!
  // - paused ("꺼짐"): blocks normal runs, allows isTestRun=true!
  const isEmergencyStopped = agent.state === "stopped";
  const isTurnedOff = agent.state === "paused";
  const isSendBlocked = isEmergencyStopped || (isTurnedOff && !isTestRun);

  // Determine effective model provider for this agent (F-814 UX visibility)
  const modelBlock = (agent.blocks ?? []).find((b) => b.kind === "model" && b.enabled);
  const pinnedProviderId = modelBlock?.config?.model_provider_id;
  const pinnedProvider = pinnedProviderId
    ? modelProviders.find((mp) => mp.id === pinnedProviderId && mp.active)
    : undefined;
  const defaultRealProvider = modelProviders.find(
    (mp) => mp.active && mp.provider !== "local_mock" && mp.kind !== "embedding"
  );
  const explicitBlockProv = modelBlock?.config?.provider;
  const activeRealLabel = pinnedProvider
    ? `${pinnedProvider.display_name} · ${modelBlock?.config?.model || pinnedProvider.default_model}`
    : explicitBlockProv && explicitBlockProv !== "local_mock"
      ? `${explicitBlockProv} · ${modelBlock?.config?.model || (explicitBlockProv === "anthropic_compat" ? "claude-sonnet-4-20250514" : "gpt-4o-mini")}`
      : !explicitBlockProv && defaultRealProvider
        ? `${defaultRealProvider.display_name} · ${modelBlock?.config?.model || defaultRealProvider.default_model}`
        : null;

  const agentApprovals = pendingApprovals.filter(
    (a) => a.agent_id === agent.id && a.status === "pending"
  );

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!input.trim() || sending || isSendBlocked) return;
    const text = input.trim();
    setSendError(null);
    setSending(true);
    try {
      await onSendMessage(text, isTestRun);
      setInput("");
    } catch (err) {
      setInput(text);
      setSendError(err instanceof Error ? err.message : "메시지를 보내지 못했어요. 다시 시도해 주세요.");
    } finally {
      setSending(false);
    }
  }

  async function handleQuickForget() {
    if (sending || isSendBlocked) return;
    setSendError(null);
    setSending(true);
    try {
      await onSendMessage("이거 잊어줘", false);
    } catch (err) {
      setSendError(err instanceof Error ? err.message : "기억 삭제 요청을 보내지 못했어요.");
    } finally {
      setSending(false);
    }
  }

  async function handleResume() {
    const fn = isEmergencyStopped ? onUnpauseAgent ?? onResumeAgent : onResumeAgent;
    if (!fn || resuming) return;
    setResuming(true);
    setSendError(null);
    try {
      await fn(agent);
    } catch (err) {
      setSendError(
        err instanceof Error
          ? err.message
          : isEmergencyStopped
            ? "일시 정지를 풀지 못했어요."
            : "에이전트를 다시 켜지 못했어요."
      );
    } finally {
      setResuming(false);
    }
  }

  async function handleFileSelect(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setUploadNotice(null);
    setUploadError(null);
    try {
      if (file.size > MAX_ATTACHMENT_BYTES) {
        setUploadError("첨부 파일은 10 MiB 이하만 올릴 수 있어요.");
        return;
      }
      const text = await file.text();
      await onUploadAttachment(file.name, text);
      setUploadNotice(`"${file.name}" 자료를 안전하게 올렸어요 (출처: 외부 자료).`);
    } catch (err) {
      setUploadError(err instanceof Error ? err.message : "자료 첨부에 실패했어요. 다시 시도해 주세요.");
    } finally {
      e.target.value = "";
    }
  }

  async function handleInlineDecide(appr: Approval, decision: ApprovalDecision, editedText?: string) {
    setDecidingId(appr.id);
    setSendError(null);
    try {
      if (decision === "edit") {
        await onDecideApproval(appr.id, decision, "once", editedText ?? "");
        setEditingApprovalId(null);
      } else {
        await onDecideApproval(appr.id, decision, "once");
      }
    } catch (err) {
      if (!(err instanceof ReauthCancelledError)) {
        setSendError(err instanceof Error ? err.message : "승인 결정을 처리하지 못했어요.");
      }
    } finally {
      setDecidingId(null);
    }
  }

  function toggleTrace(msgId: string) {
    setExpandedTraces((prev) => ({ ...prev, [msgId]: !prev[msgId] }));
  }

  return (
    <div className="dd-stack">
      <div className="dd-page-head" style={{ marginBottom: 12 }}>
        <div>
          <h1 className="dd-page-title">{agent.name} · 대화</h1>
          <p className="dd-page-subtitle">
            말을 걸면 시작 → 행동 → 결과 → 답하기 순서를 투명하게 보여 드려요.
          </p>
        </div>

        <button
          type="button"
          role="switch"
          aria-checked={isTestRun}
          className="dd-switch"
          onClick={() => setIsTestRun((v) => !v)}
        >
          <span className="dd-switch__track">
            <span className="dd-switch__thumb" />
          </span>
          <span>시험 실행</span>
        </button>
      </div>

      <nav className="dd-subtabs" aria-label="에이전트 메뉴">
        <button type="button" className="dd-subtab is-active" aria-current="page" onClick={() => onSwitchSubTab("chat")}>
          <MessageIcon size={16} /> 대화
        </button>
        <button type="button" className="dd-subtab" onClick={() => onSwitchSubTab("assembly")}>
          <BlocksIcon size={16} /> 조립
        </button>
        <button type="button" className="dd-subtab" onClick={() => onSwitchSubTab("brain")}>
          <BrainIcon size={16} /> 뇌
        </button>
        <button type="button" className="dd-subtab" onClick={() => onSwitchSubTab("activity")}>
          활동 기록
        </button>
      </nav>

      {/* Active LLM Provider Indicator (F-814) */}
      <div
        className="dd-card dd-row dd-row--between"
        style={{
          padding: "var(--space-2) var(--space-4)",
          background: activeRealLabel ? "var(--status-success-bg-subtle, var(--bg-sunken))" : "var(--status-warning-bg-subtle)",
          fontSize: 13,
        }}
      >
        <span className="dd-row" style={{ gap: 8, fontWeight: 600 }}>
          <StatusBadge
            variant={activeRealLabel ? "success" : "warning"}
            label={activeRealLabel ? "실제 LLM 연결됨" : "모의 응답 모드 (local_mock)"}
            icon={activeRealLabel ? "shield" : "info"}
          />
          <span>
            {activeRealLabel
              ? activeRealLabel
              : "실제 AI 모델(OpenAI·Anthropic)이 아직 연결되지 않아 로컬 모의 응답으로 답하고 있어요."}
          </span>
        </span>
        {onGoSettings && !activeRealLabel && (
          <button type="button" className="dd-btn dd-btn--secondary dd-btn--sm" onClick={onGoSettings}>
            실제 LLM 연결하기
          </button>
        )}
      </div>

      {(isEmergencyStopped || isTurnedOff) && (
        <div
          role="alert"
          className="dd-row dd-row--between"
          style={{
            padding: "var(--space-3) var(--space-4)",
            borderRadius: "var(--radius-md)",
            background: isEmergencyStopped ? "var(--status-danger-bg-subtle)" : "var(--status-warning-bg-subtle)",
            color: isEmergencyStopped ? "var(--status-danger-text)" : "var(--status-warning-text)",
            fontWeight: 600,
            fontSize: 14,
          }}
        >
          <span>
            {isEmergencyStopped
              ? "현재 에이전트가 즉시 멈춤(일시 정지) 상태예요. 운영 실행과 시험 실행 모두 멈춰 있어요."
              : "현재 에이전트가 꺼짐 상태예요. 시험 실행은 가능하며, 일반 대화를 하려면 다시 켜 주세요."}
          </span>
          {(isEmergencyStopped ? onUnpauseAgent ?? onResumeAgent : onResumeAgent) && (
            <button
              type="button"
              className="dd-btn dd-btn--primary dd-btn--sm"
              onClick={() => void handleResume()}
              disabled={resuming}
            >
              {resuming
                ? "처리 중..."
                : isEmergencyStopped
                  ? "일시 정지 풀기"
                  : "에이전트 다시 켜기"}
            </button>
          )}
        </div>
      )}

      {isTestRun && (
        <div
          className="dd-row"
          style={{
            padding: "var(--space-3) var(--space-4)",
            borderRadius: "var(--radius-md)",
            background: "var(--status-warning-bg-subtle)",
            color: "var(--status-warning-text)",
            fontWeight: 600,
            fontSize: 14,
          }}
        >
          <ShieldIcon size={18} />
          <span>시험 실행 모드예요. 바깥에 영향을 주는 행동은 실제로 실행하지 않고 알림 소리도 울리지 않아요.</span>
        </div>
      )}

      {/* Message Stream */}
      <section className="dd-card dd-chat-box" aria-label="대화 내용">
        {messages.length === 0 ? (
          <div className="dd-stack" style={{ alignItems: "center", padding: "var(--space-8) 0", textAlign: "center" }}>
            <DuckIcon size={32} style={{ color: "var(--color-primary-600)" }} />
            <p style={{ margin: 0, fontWeight: 600 }}>
              {agent.name}에게 무엇이든 물어보세요.
            </p>
            <p className="dd-help" style={{ margin: 0 }}>
              예: &quot;오늘 중요한 일정 정리해 줘&quot; 또는 &quot;이거 잊어줘&quot;
            </p>
          </div>
        ) : (
          messages.map((msg) => {
            const traceOpen = Boolean(expandedTraces[msg.id]);
            const steps = msg.run?.steps ?? [];

            return (
              <div
                key={msg.id}
                className={`dd-chat-bubble dd-chat-bubble--${msg.role}`}
              >
                <div className="dd-row dd-row--between" style={{ marginBottom: 6 }}>
                  <span style={{ fontWeight: 700, fontSize: 13 }}>
                    {msg.role === "user" ? "나" : msg.role === "assistant" ? agent.name : "플랫폼 안내"}
                  </span>
                  <div className="dd-row" style={{ gap: 6 }}>
                    {msg.is_test_run && <StatusBadge variant="warning" label="시험 실행" />}
                    <span className="dd-help">{formatTime(msg.timestamp)}</span>
                  </div>
                </div>

                <SafeMarkdown source={msg.content} provenance={msg.provenance} />

                {/* Forget Receipt Notice (F-913, OD-69) */}
                {msg.run?.forget_receipt && (
                  <div
                    className="dd-card dd-card--sunken"
                    style={{ marginTop: 10, padding: "var(--space-3)" }}
                  >
                    <div style={{ fontWeight: 600, fontSize: 14 }}>
                      기억 {msg.run.forget_receipt.deleted_count}건을 잊었어요.
                    </div>
                    <div className="dd-help">{msg.run.forget_receipt.retained_notice}</div>
                  </div>
                )}

                {/* Collapsible "이렇게 했어요" 4-Stage Flow Trace (UX-S-10, R-06) */}
                {msg.run && (
                  <div style={{ marginTop: 10, paddingTop: 10, borderTop: "1px solid var(--border-default)" }}>
                    <div className="dd-row dd-row--between">
                      <button
                        type="button"
                        className="dd-btn dd-btn--ghost dd-btn--sm"
                        onClick={() => toggleTrace(msg.id)}
                        aria-expanded={traceOpen}
                      >
                        이렇게 했어요: 시작 → 행동 → 결과 → 답하기 ({steps.length}단계){" "}
                        {traceOpen ? "접기" : "펼치기"}
                      </button>
                      <button
                        type="button"
                        className="dd-btn dd-btn--ghost dd-btn--sm"
                        onClick={() => onSwitchSubTab("activity")}
                      >
                        활동 기록에서 보기
                      </button>
                    </div>

                    {traceOpen && (
                      <ol
                        style={{
                          margin: "8px 0 0",
                          padding: "0 0 0 18px",
                          display: "flex",
                          flexDirection: "column",
                          gap: 6,
                        }}
                      >
                        {steps.map((step, idx) => {
                          const status = formatRunStatus(step.status);
                          return (
                            <li key={idx} style={{ fontSize: 14 }}>
                              <div className="dd-row" style={{ gap: 8 }}>
                                <strong>{step.title || step.stage}</strong>
                                <StatusBadge variant={status.variant} label={status.label} />
                                {step.guard_verdict && (() => {
                                  const gv = formatGuardVerdict(step.guard_verdict);
                                  return (
                                    <StatusBadge
                                      variant={gv.variant}
                                      label={`가드: ${gv.label}`}
                                      icon="shield"
                                    />
                                  );
                                })()}
                                <span>{step.summary}</span>
                              </div>
                            </li>
                          );
                        })}
                      </ol>
                    )}
                  </div>
                )}
              </div>
            );
          })
        )}

        {/* Inline Synchronized Approval & Guard-Block Choice Cards */}
        {agentApprovals.map((appr) => {
          const isGuardBlock = appr.kind === "guard_block" || appr.kind === "guard_block_choice";
          const riskMeta = formatRiskLevel(appr.risk_level);
          const isEditing = editingApprovalId === appr.id;
          const draftEdit = editedDrafts[appr.id] ?? appr.masked_preview ?? "";

          return (
            <div key={appr.id} className="dd-card dd-card--attention dd-stack dd-stack--sm">
              <div className="dd-row dd-row--between">
                <div className="dd-row" style={{ gap: 8 }}>
                  {isGuardBlock ? (
                    <ShieldIcon size={18} style={{ color: "var(--status-warning-icon)" }} />
                  ) : (
                    <HandIcon size={18} style={{ color: "var(--status-attention-icon)" }} />
                  )}
                  <strong>
                    {isGuardBlock ? "가드가 보류를 요청했어요" : "승인이 필요해요"} · {appr.action_name}
                  </strong>
                </div>
                <StatusBadge
                  variant={riskMeta.variant}
                  label={`위험도: ${riskMeta.label}`}
                  icon={isGuardBlock ? "shield" : "warn"}
                />
              </div>

              <div className="dd-help">
                받는 곳: {appr.destination || "지정 없음"} · 이유: {appr.reason || (isGuardBlock ? `가드 규칙 (${appr.guard_rule || "민감정보 보호"})` : "외부 행동 확인")}
              </div>

              {appr.masked_preview && (
                <div
                  style={{
                    padding: "8px 10px",
                    borderRadius: "var(--radius-md)",
                    background: "var(--bg-sunken)",
                    border: "1px solid var(--border-default)",
                    fontSize: 13,
                    whiteSpace: "pre-wrap",
                  }}
                >
                  <strong>가림 미리보기:</strong> {appr.masked_preview}
                </div>
              )}

              {isGuardBlock ? (
                <div className="dd-stack dd-stack--sm">
                  {isEditing && (
                    <textarea
                      className="dd-textarea"
                      aria-label="직접 고쳐서 보낼 내용"
                      value={draftEdit}
                      onChange={(e) =>
                        setEditedDrafts((prev) => ({ ...prev, [appr.id]: e.target.value }))
                      }
                      placeholder="민감정보를 뺀 안전한 내용을 입력하세요"
                    />
                  )}
                  <div className="dd-row">
                    <button
                      type="button"
                      className="dd-btn dd-btn--secondary dd-btn--sm"
                      onClick={() => void handleInlineDecide(appr, "cancel")}
                      disabled={decidingId === appr.id}
                    >
                      보내지 않기
                    </button>
                    {isEditing ? (
                      <>
                        <button
                          type="button"
                          className="dd-btn dd-btn--ghost dd-btn--sm"
                          onClick={() => setEditingApprovalId(null)}
                          disabled={decidingId === appr.id}
                        >
                          편집 취소
                        </button>
                        <button
                          type="button"
                          className="dd-btn dd-btn--primary dd-btn--sm"
                          onClick={() => void handleInlineDecide(appr, "edit", draftEdit)}
                          disabled={decidingId === appr.id || !draftEdit.trim()}
                        >
                          {decidingId === appr.id ? "보내는 중..." : "고친 내용으로 보내기"}
                        </button>
                      </>
                    ) : (
                      <>
                        <button
                          type="button"
                          className="dd-btn dd-btn--secondary dd-btn--sm"
                          onClick={() => {
                            setEditedDrafts((prev) => ({
                              ...prev,
                              [appr.id]: prev[appr.id] ?? appr.masked_preview ?? "",
                            }));
                            setEditingApprovalId(appr.id);
                          }}
                          disabled={decidingId === appr.id}
                        >
                          직접 고쳐서 보내기
                        </button>
                        <button
                          type="button"
                          className="dd-btn dd-btn--primary dd-btn--sm"
                          onClick={() => void handleInlineDecide(appr, "mask_and_send")}
                          disabled={decidingId === appr.id}
                        >
                          가려서 보내기
                        </button>
                      </>
                    )}
                  </div>
                </div>
              ) : (
                <div className="dd-row">
                  <button
                    type="button"
                    className="dd-btn dd-btn--secondary dd-btn--sm"
                    onClick={() => void handleInlineDecide(appr, "reject")}
                    disabled={decidingId === appr.id}
                  >
                    거절
                  </button>
                  <button
                    type="button"
                    className="dd-btn dd-btn--primary dd-btn--sm"
                    onClick={() => void handleInlineDecide(appr, "approve")}
                    disabled={decidingId === appr.id}
                  >
                    {decidingId === appr.id ? "처리 중..." : "이번 한 번 승인"}
                  </button>
                </div>
              )}
            </div>
          );
        })}
      </section>

      {sendError && (
        <div
          role="alert"
          style={{
            padding: "var(--space-3) var(--space-4)",
            borderRadius: "var(--radius-md)",
            background: "var(--status-danger-bg-subtle)",
            color: "var(--status-danger-text)",
            fontSize: 14,
            fontWeight: 600,
          }}
        >
          {sendError}
        </div>
      )}

      {uploadError && (
        <div
          role="alert"
          style={{
            padding: "var(--space-3) var(--space-4)",
            borderRadius: "var(--radius-md)",
            background: "var(--status-danger-bg-subtle)",
            color: "var(--status-danger-text)",
            fontSize: 14,
            fontWeight: 600,
          }}
        >
          {uploadError}
        </div>
      )}

      {uploadNotice && (
        <div className="dd-help" role="status">
          {uploadNotice}
        </div>
      )}

      {/* Composer */}
      <form onSubmit={handleSubmit} className="dd-card dd-stack dd-stack--sm">
        <div className="dd-row">
          <input
            type="text"
            className="dd-input"
            style={{ flex: 1 }}
            placeholder={
              isSendBlocked
                ? isEmergencyStopped
                  ? "일시 정지를 풀면 메시지를 보낼 수 있어요"
                  : "에이전트를 켜거나 시험 실행을 켜면 메시지를 보낼 수 있어요"
                : "메시지를 입력하세요 (예: 오늘 일정 알려 줘 / 이거 잊어줘)"
            }
            aria-label="대화 메시지 입력"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            disabled={sending || isSendBlocked}
          />
          <button
            type="submit"
            className="dd-btn dd-btn--primary"
            disabled={sending || isSendBlocked || !input.trim()}
          >
            {sending ? "실행 중..." : "보내기"}
          </button>
        </div>
        <div className="dd-row dd-row--between">
          <div className="dd-row">
            <label className="dd-btn dd-btn--secondary dd-btn--sm" style={{ cursor: "pointer" }}>
              자료 첨부
              <input
                type="file"
                accept=".txt,.md,.csv,.json"
                onChange={(e) => void handleFileSelect(e)}
                style={{ display: "none" }}
              />
            </label>
            <button
              type="button"
              className="dd-btn dd-btn--ghost dd-btn--sm"
              onClick={() => void handleQuickForget()}
              disabled={sending || isSendBlocked}
            >
              이거 잊어줘
            </button>
          </div>
          <span className="dd-help">외부 이미지·스크립트는 자동으로 차단돼요. (첨부 최대 10 MiB)</span>
        </div>
      </form>
    </div>
  );
}
