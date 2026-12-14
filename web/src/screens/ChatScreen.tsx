// SPDX-License-Identifier: AGPL-3.0-only
import { useState, type ChangeEvent, type FormEvent } from "react";
import { BlocksIcon, BrainIcon, DuckIcon, HandIcon, MessageIcon, ShieldIcon } from "../components/Icons";
import { SafeMarkdown } from "../components/SafeMarkdown";
import { StatusBadge } from "../components/StatusBadge";
import { formatRunStatus, formatTime } from "../lib/format";
import type { Agent, Approval, ApprovalDecision, ApprovalScope, ChatMessage } from "../lib/types";

export interface ChatScreenProps {
  agent: Agent;
  messages: ChatMessage[];
  pendingApprovals: Approval[];
  onSwitchSubTab: (tab: "chat" | "assembly" | "brain" | "activity") => void;
  onSendMessage: (message: string, isTestRun: boolean) => Promise<void>;
  onUploadAttachment: (filename: string, content: string) => Promise<void>;
  onDecideApproval: (approvalId: string, decision: ApprovalDecision, scope: ApprovalScope) => Promise<void>;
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
  onSwitchSubTab,
  onSendMessage,
  onUploadAttachment,
  onDecideApproval,
}: ChatScreenProps) {
  const [input, setInput] = useState("");
  const [isTestRun, setIsTestRun] = useState(false);
  const [sending, setSending] = useState(false);
  const [expandedTraces, setExpandedTraces] = useState<Record<string, boolean>>({});
  const [uploadNotice, setUploadNotice] = useState<string | null>(null);

  const agentApprovals = pendingApprovals.filter(
    (a) => a.agent_id === agent.id && a.status === "pending"
  );

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!input.trim() || sending) return;
    const text = input.trim();
    setInput("");
    setSending(true);
    try {
      await onSendMessage(text, isTestRun);
    } finally {
      setSending(false);
    }
  }

  async function handleQuickForget() {
    if (sending) return;
    setSending(true);
    try {
      await onSendMessage("이거 잊어줘", false);
    } finally {
      setSending(false);
    }
  }

  async function handleFileSelect(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    await onUploadAttachment(file.name, text);
    setUploadNotice(`"${file.name}" 자료를 안전하게 올렸어요 (출처: 외부 자료).`);
    e.target.value = "";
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
                                {step.guard_verdict && (
                                  <StatusBadge
                                    variant={step.guard_verdict === "block" ? "warning" : "success"}
                                    label={`가드: ${step.guard_verdict === "allow" ? "통과" : step.guard_verdict}`}
                                    icon="shield"
                                  />
                                )}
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

        {/* Inline Synchronized Approval Cards */}
        {agentApprovals.map((appr) => (
          <div key={appr.id} className="dd-card dd-card--attention dd-stack dd-stack--sm">
            <div className="dd-row">
              <HandIcon size={18} style={{ color: "var(--status-attention-icon)" }} />
              <strong>승인이 필요해요 · {appr.action_name}</strong>
            </div>
            <div className="dd-help">
              받는 곳: {appr.destination || "지정 없음"} · 이유: {appr.reason || "외부 행동 확인"}
            </div>
            <div className="dd-row">
              <button
                type="button"
                className="dd-btn dd-btn--secondary dd-btn--sm"
                onClick={() => void onDecideApproval(appr.id, "reject", "once")}
              >
                거절
              </button>
              <button
                type="button"
                className="dd-btn dd-btn--primary dd-btn--sm"
                onClick={() => void onDecideApproval(appr.id, "approve", "once")}
              >
                이번 한 번 승인
              </button>
            </div>
          </div>
        ))}
      </section>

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
            placeholder="메시지를 입력하세요 (예: 오늘 일정 알려 줘 / 이거 잊어줘)"
            aria-label="대화 메시지 입력"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            disabled={sending}
          />
          <button type="submit" className="dd-btn dd-btn--primary" disabled={sending || !input.trim()}>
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
              disabled={sending}
            >
              이거 잊어줘
            </button>
          </div>
          <span className="dd-help">외부 이미지·스크립트는 자동으로 차단돼요.</span>
        </div>
      </form>
    </div>
  );
}
