// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useRef, useState, type ChangeEvent, type FormEvent } from "react";
import {
  BlocksIcon,
  BrainIcon,
  DuckIcon,
  HandIcon,
  MessageIcon,
  ShieldIcon,
  TrashIcon,
} from "../components/Icons";
import { SafeMarkdown } from "../components/SafeMarkdown";
import { StatusBadge } from "../components/StatusBadge";
import { ReauthCancelledError } from "../lib/api";
import { formatGuardVerdict, formatRiskLevel, formatRunStatus, formatTime } from "../lib/format";
import type {
  Agent,
  Approval,
  ApprovalDecision,
  ApprovalScope,
  ChatMessage,
  ForgetCard,
  ForgetReceipt,
  ModelProvider,
} from "../lib/types";

const MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024; // 25 MiB (F-530/F-901)
const BINARY_EXTENSIONS = [".pdf", ".docx", ".xlsx"];

function arrayBufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export interface ChatScreenProps {
  agent: Agent;
  messages: ChatMessage[];
  pendingApprovals: Approval[];
  modelProviders?: ModelProvider[];
  onSwitchSubTab: (tab: "chat" | "assembly" | "brain" | "activity") => void;
  onOpenRunTimeline?: (runId: string) => void;
  onGoSettings?: () => void;
  onSendMessage: (message: string, isTestRun: boolean) => Promise<void>;
  onDeleteMessage?: (messageId: string) => Promise<void>;
  onUploadAttachment: (
    filename: string,
    content: string,
    opts?: { content_base64?: string; temporary?: boolean; agent_ids?: string[]; conversation_id?: string }
  ) => Promise<void>;
  onPromoteTempDoc?: (docId: string) => Promise<void>;
  onConfirmForgetCard?: (
    cardId: string,
    selectedIds: string[],
    cancel?: boolean
  ) => Promise<ForgetReceipt | void>;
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
 * UX-S-10 / F-722 / F-726 / F-901 / F-906 / F-913 — Chat & Live 4-Stage Flow Trace
 * - SafeMarkdown rendering with provenance & externalRead propagation
 * - Per-message "이 메시지 지우기" + OD-69 notice
 * - GP-1 "가드가 민감정보를 가렸어요" badge on masked user input
 * - 24h temporary attachment badges ("임시 자료 · 24시간 후 만료", "자료로 저장") & expired state ("지워진 임시 자료", ZERO filename, "다시 올리기")
 * - Interactive ForgetCard 2-step checkbox confirmation + ForgetReceipt
 * - "기억한 것 N개" footer + exact run.id timeline deep-link
 */
export function ChatScreen({
  agent,
  messages,
  pendingApprovals,
  modelProviders = [],
  onSwitchSubTab,
  onOpenRunTimeline,
  onGoSettings,
  onSendMessage,
  onDeleteMessage,
  onUploadAttachment,
  onPromoteTempDoc,
  onConfirmForgetCard,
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
  const [deleteNotice, setDeleteNotice] = useState<string | null>(null);
  const [deletingMsgId, setDeletingMsgId] = useState<string | null>(null);
  const [promotingDocId, setPromotingDocId] = useState<string | null>(null);
  const [resuming, setResuming] = useState(false);
  const [decidingId, setDecidingId] = useState<string | null>(null);
  const [editingApprovalId, setEditingApprovalId] = useState<string | null>(null);
  const [editedDrafts, setEditedDrafts] = useState<Record<string, string>>({});

  // F-913 ForgetCard interactive checkbox selection & local receipt state
  const [forgetSelections, setForgetSelections] = useState<Record<string, Record<string, boolean>>>({});
  const [forgetBusyCardId, setForgetBusyCardId] = useState<string | null>(null);
  const [forgetReceipts, setForgetReceipts] = useState<Record<string, ForgetReceipt>>({});
  const [forgetCancelled, setForgetCancelled] = useState<Record<string, boolean>>({});

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Reset local state whenever switching between agents (P0-6)
  useEffect(() => {
    setInput("");
    setSendError(null);
    setUploadNotice(null);
    setUploadError(null);
    setDeleteNotice(null);
    setExpandedTraces({});
    setEditingApprovalId(null);
    setEditedDrafts({});
    setForgetSelections({});
    setForgetReceipts({});
    setForgetCancelled({});
  }, [agent.id]);

  const isEmergencyStopped = agent.state === "stopped";
  const isTurnedOff = agent.state === "paused";
  const isSendBlocked = isEmergencyStopped || (isTurnedOff && !isTestRun);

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

  function getForgetCardChecked(card: ForgetCard, itemId: string): boolean {
    const map = forgetSelections[card.id];
    if (map && itemId in map) return map[itemId];
    return true; // pre-selected by default so user can uncheck items to keep
  }

  function toggleForgetItem(card: ForgetCard, itemId: string) {
    setForgetSelections((prev) => {
      const current = prev[card.id] ?? {};
      const nextVal = !(itemId in current ? current[itemId] : true);
      return {
        ...prev,
        [card.id]: { ...current, [itemId]: nextVal },
      };
    });
  }

  function resolveForgetItems(card: ForgetCard) {
    if (Array.isArray(card.items) && card.items.length > 0) return card.items;
    return [
      ...(card.memories ?? []).map((it) => ({ ...it, kind: it.kind || "memory" })),
      ...(card.documents ?? []).map((it) => ({ ...it, kind: it.kind || "knowledge" })),
      ...(card.messages ?? []).map((it) => ({ ...it, kind: it.kind || "chat_message" })),
    ];
  }

  async function handleConfirmForget(card: ForgetCard, cancel: boolean) {
    if (!onConfirmForgetCard) return;
    setForgetBusyCardId(card.id);
    setSendError(null);
    try {
      const cardItems = resolveForgetItems(card);
      const selectedIds = cancel
        ? []
        : cardItems.filter((it) => getForgetCardChecked(card, it.id)).map((it) => it.id);
      const receipt = await onConfirmForgetCard(card.id, selectedIds, cancel);
      if (cancel) {
        setForgetCancelled((prev) => ({ ...prev, [card.id]: true }));
      } else if (receipt) {
        setForgetReceipts((prev) => ({ ...prev, [card.id]: receipt }));
      } else {
        setForgetReceipts((prev) => ({
          ...prev,
          [card.id]: {
            deleted_count: selectedIds.length,
            retained_notice: "실행 기록과 감사 로그는 보안 보관 규칙에 따라 남아요.",
          },
        }));
      }
    } catch (err) {
      setSendError(err instanceof Error ? err.message : "잊기 요청을 처리하지 못했어요.");
    } finally {
      setForgetBusyCardId(null);
    }
  }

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

  async function handleDeleteMsg(msgId: string) {
    if (!onDeleteMessage) return;
    setDeletingMsgId(msgId);
    setSendError(null);
    try {
      await onDeleteMessage(msgId);
      setDeleteNotice("대화 메시지를 지웠어요. 실행 기록과 감사 로그는 보안 보관 규칙에 따라 남아요 (OD-69).");
    } catch (err) {
      setSendError(err instanceof Error ? err.message : "메시지를 지우지 못했어요.");
    } finally {
      setDeletingMsgId(null);
    }
  }

  async function handlePromoteDoc(docId: string) {
    if (!onPromoteTempDoc) return;
    setPromotingDocId(docId);
    setSendError(null);
    try {
      await onPromoteTempDoc(docId);
      setUploadNotice("임시 자료를 자료실에 영구 저장했어요.");
    } catch (err) {
      setSendError(err instanceof Error ? err.message : "자료로 저장하지 못했어요.");
    } finally {
      setPromotingDocId(null);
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
        setUploadError("첨부 파일은 25 MiB 이하만 올릴 수 있어요.");
        return;
      }
      const lowerName = file.name.toLowerCase();
      const isBinary = BINARY_EXTENSIONS.some((ext) => lowerName.endsWith(ext));
      if (isBinary) {
        const buf = await file.arrayBuffer();
        const b64 = arrayBufferToBase64(buf);
        await onUploadAttachment(file.name, "", {
          content_base64: b64,
          temporary: true,
          agent_ids: [agent.id],
          conversation_id: `conv-${agent.id}`,
        });
      } else {
        const text = await file.text();
        await onUploadAttachment(file.name, text, {
          temporary: true,
          agent_ids: [agent.id],
          conversation_id: `conv-${agent.id}`,
        });
      }
      setUploadNotice(`"${file.name}" 임시 자료를 올렸어요 (임시 자료 · 24시간 후 만료, 출처: 외부 자료).`);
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

      {deleteNotice && (
        <div role="status" className="dd-card dd-row dd-row--between" style={{ padding: "var(--space-3) var(--space-4)" }}>
          <span className="dd-help" style={{ fontWeight: 600, color: "var(--text-default)" }}>
            {deleteNotice}
          </span>
          <button type="button" className="dd-btn dd-btn--ghost dd-btn--sm" onClick={() => setDeleteNotice(null)}>
            닫기
          </button>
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
            const forgetCard = msg.forget_card ?? msg.run?.forget_card;
            const resolvedReceipt =
              (forgetCard ? forgetReceipts[forgetCard.id] ?? forgetCard.receipt : undefined) ??
              msg.forget_receipt ??
              msg.run?.forget_receipt;
            const isCardCancelled = forgetCard ? Boolean(forgetCancelled[forgetCard.id] || forgetCard.cancelled) : false;

            return (
              <div
                key={msg.id}
                data-testid={`chat-bubble-${msg.id}`}
                className={`dd-chat-bubble dd-chat-bubble--${msg.role}`}
              >
                <div className="dd-row dd-row--between" style={{ marginBottom: 6 }}>
                  <div className="dd-row" style={{ gap: 6 }}>
                    <span style={{ fontWeight: 700, fontSize: 13 }}>
                      {msg.role === "user" ? "나" : msg.role === "assistant" ? agent.name : "플랫폼 안내"}
                    </span>
                    {msg.role === "user" && msg.input_masked && (
                      <StatusBadge
                        variant="warning"
                        label="가드가 민감정보를 가렸어요"
                        icon="shield"
                      />
                    )}
                  </div>
                  <div className="dd-row" style={{ gap: 6 }}>
                    {msg.is_test_run && <StatusBadge variant="warning" label="시험 실행" />}
                    <span className="dd-help">{formatTime(msg.timestamp)}</span>
                    {onDeleteMessage && (
                      <button
                        type="button"
                        className="dd-btn dd-btn--ghost dd-btn--sm"
                        style={{ minHeight: 32, padding: "0 8px", fontSize: 12 }}
                        onClick={() => void handleDeleteMsg(msg.id)}
                        disabled={deletingMsgId === msg.id}
                        aria-label="이 메시지 지우기"
                      >
                        <TrashIcon size={13} />
                        <span>{deletingMsgId === msg.id ? "지우는 중..." : "이 메시지 지우기"}</span>
                      </button>
                    )}
                  </div>
                </div>

                {/* Attachments on message (F-722 / F-901 24h temp lifetime & expired zero-filename state) */}
                {Array.isArray(msg.attachments) && msg.attachments.length > 0 && (
                  <div className="dd-stack dd-stack--sm" style={{ marginBottom: 8 }}>
                    {msg.attachments.map((att, idx) => {
                      const docId = att.doc_id || att.id || `att-${idx}`;
                      if (att.expired) {
                        return (
                          <div
                            key={docId}
                            data-testid={`expired-attachment-${docId}`}
                            className="dd-row dd-row--between"
                            style={{
                              padding: "6px 10px",
                              borderRadius: "var(--radius-sm)",
                              background: "var(--bg-sunken)",
                              border: "1px solid var(--border-default)",
                            }}
                          >
                            <StatusBadge variant="neutral" label="지워진 임시 자료" icon="clock" />
                            <button
                              type="button"
                              className="dd-btn dd-btn--secondary dd-btn--sm"
                              style={{ minHeight: 32, fontSize: 12 }}
                              onClick={() => fileInputRef.current?.click()}
                            >
                              다시 올리기
                            </button>
                          </div>
                        );
                      }
                      return (
                        <div
                          key={docId}
                          data-testid={`active-attachment-${docId}`}
                          className="dd-row dd-row--between"
                          style={{
                            padding: "6px 10px",
                            borderRadius: "var(--radius-sm)",
                            background: "var(--bg-sunken)",
                            border: "1px solid var(--border-default)",
                          }}
                        >
                          <div className="dd-row" style={{ gap: 6 }}>
                            <strong style={{ fontSize: 13 }}>{att.filename || "첨부 자료"}</strong>
                            {att.temporary && !att.promoted && (
                              <StatusBadge variant="info" label="임시 자료 · 24시간 후 만료" icon="clock" />
                            )}
                            {att.promoted && (
                              <StatusBadge variant="success" label="자료실에 저장됨" icon="check" />
                            )}
                          </div>
                          {att.temporary && !att.promoted && onPromoteTempDoc && (att.doc_id || att.id) && (
                            <button
                              type="button"
                              className="dd-btn dd-btn--secondary dd-btn--sm"
                              style={{ minHeight: 32, fontSize: 12 }}
                              disabled={promotingDocId === (att.doc_id || att.id)}
                              onClick={() => void handlePromoteDoc((att.doc_id || att.id)!)}
                            >
                              {promotingDocId === (att.doc_id || att.id) ? "저장 중..." : "자료로 저장"}
                            </button>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}

                <SafeMarkdown
                  source={msg.content}
                  provenance={msg.provenance}
                  externalRead={msg.run?.external_read_mark}
                />

                {/* F-913 Interactive 2-Step ForgetCard */}
                {forgetCard && !resolvedReceipt && !isCardCancelled && (() => {
                  const cardItems = resolveForgetItems(forgetCard);
                  return (
                  <div
                    data-testid={`forget-card-${forgetCard.id}`}
                    className="dd-card dd-card--attention dd-stack dd-stack--sm"
                    style={{ marginTop: 10, padding: "var(--space-4)" }}
                  >
                    <div className="dd-row dd-row--between">
                      <strong>지울 항목을 확인해 주세요 (F-913)</strong>
                      <StatusBadge variant="warning" label={`후보 ${cardItems.length}건`} icon="shield" />
                    </div>
                    <p className="dd-help" style={{ margin: 0 }}>
                      선택한 기억·자료·대화만 바로 잊어요. 원하지 않는 항목은 체크를 풀어 주세요.
                    </p>
                    <div className="dd-stack dd-stack--sm">
                      {cardItems.map((item) => (
                        <label
                          key={item.id}
                          style={{
                            display: "flex",
                            alignItems: "flex-start",
                            gap: 8,
                            padding: "6px 8px",
                            borderRadius: "var(--radius-sm)",
                            background: "var(--bg-sunken)",
                            cursor: "pointer",
                            fontSize: 14,
                          }}
                        >
                          <input
                            type="checkbox"
                            checked={getForgetCardChecked(forgetCard, item.id)}
                            onChange={() => toggleForgetItem(forgetCard, item.id)}
                            style={{ width: 18, height: 18, marginTop: 2, accentColor: "var(--color-primary-600)" }}
                          />
                          <div>
                            <div className="dd-row" style={{ gap: 6 }}>
                              <span className="dd-pill-mini">
                                {item.kind === "knowledge"
                                  ? "자료"
                                  : item.kind === "chat_message"
                                    ? "대화"
                                    : "기억"}
                              </span>
                              <strong>{item.label || item.title || "항목"}</strong>
                            </div>
                            <div className="dd-help">{item.preview}</div>
                          </div>
                        </label>
                      ))}
                    </div>
                    <div className="dd-row" style={{ justifyContent: "flex-end" }}>
                      <button
                        type="button"
                        className="dd-btn dd-btn--secondary dd-btn--sm"
                        disabled={forgetBusyCardId === forgetCard.id}
                        onClick={() => void handleConfirmForget(forgetCard, true)}
                      >
                        취소
                      </button>
                      <button
                        type="button"
                        className="dd-btn dd-btn--danger dd-btn--sm"
                        disabled={
                          forgetBusyCardId === forgetCard.id ||
                          cardItems.every((it) => !getForgetCardChecked(forgetCard, it.id))
                        }
                        onClick={() => void handleConfirmForget(forgetCard, false)}
                      >
                        {forgetBusyCardId === forgetCard.id ? "지우는 중..." : "선택 항목 지우기"}
                      </button>
                    </div>
                  </div>
                  );
                })()}

                {forgetCard && isCardCancelled && !resolvedReceipt && (
                  <div className="dd-help" style={{ marginTop: 8 }}>
                    잊기 요청을 취소해 아무것도 지우지 않았어요.
                  </div>
                )}

                {/* Forget Receipt Notice (F-913, OD-69) */}
                {resolvedReceipt && (
                  <div
                    data-testid="forget-receipt-card"
                    className="dd-card dd-card--sunken"
                    style={{ marginTop: 10, padding: "var(--space-3)" }}
                  >
                    <div style={{ fontWeight: 600, fontSize: 14 }}>
                      기억 {resolvedReceipt.deleted_count}건을 잊었어요.
                    </div>
                    <div className="dd-help">{resolvedReceipt.retained_notice}</div>
                  </div>
                )}

                {/* Saved Memory Footer (F-906) */}
                {msg.run?.saved_memory_count !== undefined && msg.run.saved_memory_count > 0 && (
                  <div
                    data-testid={`saved-memory-footer-${msg.id}`}
                    className="dd-help"
                    style={{ marginTop: 8, fontWeight: 600 }}
                  >
                    기억한 것 {msg.run.saved_memory_count}개
                    {msg.run.saved_memory_notice ? ` · ${msg.run.saved_memory_notice}` : ""}
                  </div>
                )}

                {/* Collapsible "이렇게 했어요" 4-Stage Flow Trace (UX-S-10, R-06, F-726 deep-link) */}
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
                        onClick={() => {
                          if (onOpenRunTimeline && msg.run?.id) {
                            onOpenRunTimeline(msg.run.id);
                          } else {
                            onSwitchSubTab("activity");
                          }
                        }}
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
                                <StatusBadge variant={status.variant} label={status.label} icon={status.icon} />
                                {step.guard_verdict &&
                                  (() => {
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
                받는 곳: {appr.destination || "지정 없음"} · 이유:{" "}
                {appr.reason || (isGuardBlock ? `가드 규칙 (${appr.guard_rule || "민감정보 보호"})` : "외부 행동 확인")}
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
                ref={fileInputRef}
                type="file"
                accept=".pdf,.docx,.xlsx,.txt,.md,.csv,.json"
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
          <span className="dd-help">
            임시 첨부 자료는 24시간 뒤 자동 만료되며, 외부 이미지·스크립트는 차단돼요. (최대 25 MiB)
          </span>
        </div>
      </form>
    </div>
  );
}
