// SPDX-License-Identifier: AGPL-3.0-only
import { useState } from "react";
import { HandIcon, LockIcon, ShieldIcon } from "../components/Icons";
import { StatusBadge } from "../components/StatusBadge";
import { ReauthCancelledError } from "../lib/api";
import { formatRiskLevel, formatTime } from "../lib/format";
import type { Approval, ApprovalDecision, ApprovalScope } from "../lib/types";

export interface ApprovalsScreenProps {
  approvals: Approval[];
  onDecide: (
    approvalId: string,
    decision: ApprovalDecision,
    scope: ApprovalScope,
    editedText?: string
  ) => Promise<void>;
}

const SCOPE_OPTIONS: Array<{ value: ApprovalScope; label: string; hint: string }> = [
  { value: "once", label: "이번 한 번", hint: "이 행동 한 건만 허락해요. (안전한 기본값)" },
  { value: "this_run", label: "이 실행 동안", hint: "지금 진행 중인 실행 안에서 같은 행동만 허락해요." },
  { value: "site_until", label: "이 사이트에서 기한까지", hint: "같은 호스트에 최대 7일 동안 허락해요. (본인 재확인 필요)" },
  { value: "always", label: "항상", hint: "에이전트 규칙이 바뀌어 새 뇌 버전이 생겨요. (본인 재확인 필요)" },
];

/**
 * UX-S-06 — Approval Inbox
 * - Executor-parsed actual arguments (SR-13)
 * - 4-level scope selector (locked to `once` for Always-Approve actions, OD-45)
 * - Guard-block decision options: "가려서 보내기" (mask_and_send) / "보내지 않기" (cancel) (OD-152)
 */
export function ApprovalsScreen({ approvals, onDecide }: ApprovalsScreenProps) {
  const [tab, setTab] = useState<"pending" | "resolved">("pending");
  const [selectedScopes, setSelectedScopes] = useState<Record<string, ApprovalScope>>({});
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editedTexts, setEditedTexts] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const pending = approvals.filter((a) => a.status === "pending");
  const resolved = approvals.filter((a) => a.status !== "pending");

  function getScope(appr: Approval): ApprovalScope {
    if (appr.always_approve_required) return "once";
    const allowed = appr.allowed_scopes;
    const chosen = selectedScopes[appr.id] ?? "once";
    if (allowed && allowed.length > 0 && !allowed.includes(chosen)) {
      return allowed[0];
    }
    return chosen;
  }

  async function handleAction(appr: Approval, decision: ApprovalDecision, editedText?: string) {
    setBusyId(appr.id);
    setActionError(null);
    try {
      if (decision === "edit") {
        await onDecide(appr.id, decision, "once", editedText ?? "");
        setEditingId(null);
      } else {
        await onDecide(appr.id, decision, getScope(appr));
      }
    } catch (err) {
      if (!(err instanceof ReauthCancelledError)) {
        setActionError(err instanceof Error ? err.message : "승인 결정을 처리하지 못했어요.");
      }
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="dd-stack dd-stack--lg">
      <div className="dd-page-head" style={{ marginBottom: 0 }}>
        <div>
          <h1 className="dd-page-title">승인함</h1>
          <p className="dd-page-subtitle">
            바깥에 영향을 주는 행동이나 가드가 막은 내용을 한 건씩 직접 확인하고 결정해요.
          </p>
        </div>
      </div>

      <div className="dd-subtabs" role="tablist" aria-label="승인함 구분">
        <button
          type="button"
          role="tab"
          aria-selected={tab === "pending"}
          className={`dd-subtab ${tab === "pending" ? "is-active" : ""}`}
          onClick={() => setTab("pending")}
        >
          기다리는 승인 ({pending.length})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "resolved"}
          className={`dd-subtab ${tab === "resolved" ? "is-active" : ""}`}
          onClick={() => setTab("resolved")}
        >
          처리한 승인 ({resolved.length})
        </button>
      </div>

      {actionError && (
        <div
          role="alert"
          className="dd-card"
          style={{
            padding: "var(--space-3) var(--space-4)",
            background: "var(--status-danger-bg-subtle)",
            color: "var(--status-danger-text)",
            fontWeight: 600,
          }}
        >
          {actionError}
        </div>
      )}

      {tab === "pending" ? (
        pending.length === 0 ? (
          <section className="dd-card">
            <p className="dd-card__desc">지금 기다리는 승인이 없어요. 새로 요청이 오면 &quot;duck duck&quot; 알림으로 알려 드려요.</p>
          </section>
        ) : (
          <div className="dd-stack">
            {pending.map((appr) => {
              const isGuardBlock = appr.kind === "guard_block" || appr.kind === "guard_block_choice";
              const scope = getScope(appr);
              const riskMeta = formatRiskLevel(appr.risk_level);
              const allowedScopeOptions =
                appr.allowed_scopes && appr.allowed_scopes.length > 0
                  ? SCOPE_OPTIONS.filter((opt) => appr.allowed_scopes?.includes(opt.value))
                  : SCOPE_OPTIONS;
              const isEditing = editingId === appr.id;
              const draftEdit = editedTexts[appr.id] ?? appr.masked_preview ?? "";

              return (
                <article
                  key={appr.id}
                  className="dd-card dd-card--attention dd-stack"
                  aria-label={`승인 요청: ${appr.action_name}`}
                >
                  <div className="dd-row dd-row--between">
                    <div className="dd-row" style={{ gap: 8 }}>
                      {isGuardBlock ? (
                        <ShieldIcon size={20} style={{ color: "var(--status-warning-icon)" }} />
                      ) : (
                        <HandIcon size={20} style={{ color: "var(--status-attention-icon)" }} />
                      )}
                      <h2 style={{ margin: 0, fontSize: 19 }}>
                        {appr.agent_name || "에이전트"} · {appr.action_name}
                      </h2>
                    </div>
                    <div className="dd-row" style={{ gap: 6 }}>
                      <StatusBadge
                        variant={riskMeta.variant}
                        label={`위험도: ${riskMeta.label}`}
                        icon={isGuardBlock ? "shield" : "warn"}
                      />
                      {appr.always_approve_required && (
                        <StatusBadge variant="danger" label="이 행동은 매번 물어요" icon="lock" />
                      )}
                    </div>
                  </div>

                  {/* Executor-parsed actual arguments & destination (SR-13) */}
                  <div className="dd-card dd-card--sunken dd-stack dd-stack--sm" style={{ padding: "var(--space-4)" }}>
                    {appr.destination && (
                      <div>
                        <strong>받는 곳:</strong> {appr.destination}
                      </div>
                    )}
                    {appr.reason && (
                      <div>
                        <strong>이유:</strong> {appr.reason}
                      </div>
                    )}
                    {appr.outbound_summary && (
                      <div>
                        <strong>밖으로 나가는 정보:</strong> {appr.outbound_summary}
                      </div>
                    )}
                    {isGuardBlock && (
                      <div style={{ color: "var(--status-warning-text)", fontWeight: 600 }}>
                        가드 규칙 ({appr.guard_rule || "민감정보 보호"}
                        {appr.guard_stage ? ` · ${appr.guard_stage}` : ""})에 걸려 아무것도 보내지 않았어요. 민감 값은 [가려 둠]으로 보호돼요.
                      </div>
                    )}
                    {appr.masked_preview && (
                      <div>
                        <strong style={{ display: "block", marginBottom: 4 }}>민감정보를 가린 미리보기:</strong>
                        <div
                          style={{
                            padding: "10px 12px",
                            borderRadius: "var(--radius-md)",
                            background: "var(--bg-surface)",
                            border: "1px solid var(--border-default)",
                            whiteSpace: "pre-wrap",
                            fontSize: 14,
                          }}
                        >
                          {appr.masked_preview}
                        </div>
                      </div>
                    )}
                    {appr.parsed_args && Object.keys(appr.parsed_args).length > 0 && (
                      <div>
                        <strong style={{ display: "block", marginBottom: 4 }}>실제 실행 인자 (실행기 파싱 기준):</strong>
                        <pre
                          className="dd-mono"
                          style={{
                            margin: 0,
                            padding: "10px 12px",
                            borderRadius: "var(--radius-md)",
                            background: "var(--bg-surface)",
                            border: "1px solid var(--border-default)",
                            overflowX: "auto",
                          }}
                        >
                          {JSON.stringify(appr.parsed_args, null, 2)}
                        </pre>
                      </div>
                    )}
                    <div className="dd-help">
                      요청 시각: {formatTime(appr.created_at)}
                      {appr.expires_at ? ` · 만료: ${formatTime(appr.expires_at)}` : ""}
                    </div>
                  </div>

                  {/* Guard Block Choice (OD-152: mask_and_send / edit / cancel) vs Standard Approval */}
                  {isGuardBlock ? (
                    <div className="dd-stack dd-stack--sm">
                      {isEditing && (
                        <div className="dd-field">
                          <label htmlFor={`appr-edit-${appr.id}`} className="dd-label">
                            직접 고쳐서 보낼 내용
                          </label>
                          <textarea
                            id={`appr-edit-${appr.id}`}
                            className="dd-textarea"
                            value={draftEdit}
                            onChange={(e) =>
                              setEditedTexts((prev) => ({ ...prev, [appr.id]: e.target.value }))
                            }
                            placeholder="민감정보를 뺀 안전한 내용을 입력하세요"
                          />
                        </div>
                      )}
                      <div className="dd-row" style={{ justifyContent: "flex-end" }}>
                        <button
                          type="button"
                          className="dd-btn dd-btn--secondary"
                          onClick={() => void handleAction(appr, "cancel")}
                          disabled={busyId === appr.id}
                        >
                          보내지 않기
                        </button>
                        {isEditing ? (
                          <>
                            <button
                              type="button"
                              className="dd-btn dd-btn--ghost"
                              onClick={() => setEditingId(null)}
                              disabled={busyId === appr.id}
                            >
                              편집 취소
                            </button>
                            <button
                              type="button"
                              className="dd-btn dd-btn--primary"
                              onClick={() => void handleAction(appr, "edit", draftEdit)}
                              disabled={busyId === appr.id || !draftEdit.trim()}
                            >
                              {busyId === appr.id ? "보내는 중..." : "고친 내용으로 보내기"}
                            </button>
                          </>
                        ) : (
                          <>
                            <button
                              type="button"
                              className="dd-btn dd-btn--secondary"
                              onClick={() => {
                                setEditedTexts((prev) => ({
                                  ...prev,
                                  [appr.id]: prev[appr.id] ?? appr.masked_preview ?? "",
                                }));
                                setEditingId(appr.id);
                              }}
                              disabled={busyId === appr.id}
                            >
                              직접 고쳐서 보내기
                            </button>
                            <button
                              type="button"
                              className="dd-btn dd-btn--primary"
                              onClick={() => void handleAction(appr, "mask_and_send")}
                              disabled={busyId === appr.id}
                            >
                              가려서 보내기
                            </button>
                          </>
                        )}
                      </div>
                    </div>
                  ) : (
                    <>
                      <fieldset
                        style={{
                          border: "1px solid var(--border-default)",
                          borderRadius: "var(--radius-md)",
                          padding: "var(--space-4)",
                          margin: 0,
                        }}
                      >
                        <legend style={{ fontWeight: 700, fontSize: 14, padding: "0 6px" }}>승인 범위</legend>
                        {appr.always_approve_required ? (
                          <div className="dd-row" style={{ fontSize: 14 }}>
                            <LockIcon size={16} />
                            <span>
                              <strong>이번 한 번</strong>으로 고정돼요. 결제·구매·처음 보내는 수신자 등 매번 묻는 행동은 범위를 넓힐 수 없어요.
                            </span>
                          </div>
                        ) : (
                          <div className="dd-stack dd-stack--sm">
                            {allowedScopeOptions.map((opt) => (
                              <label
                                key={opt.value}
                                style={{
                                  display: "flex",
                                  alignItems: "flex-start",
                                  gap: 10,
                                  cursor: "pointer",
                                  fontSize: 14,
                                }}
                              >
                                <input
                                  type="radio"
                                  name={`scope-${appr.id}`}
                                  value={opt.value}
                                  checked={scope === opt.value}
                                  onChange={() =>
                                    setSelectedScopes((prev) => ({ ...prev, [appr.id]: opt.value }))
                                  }
                                  style={{ width: 18, height: 18, marginTop: 2, accentColor: "var(--color-primary-600)" }}
                                />
                                <span>
                                  <strong>{opt.label}</strong> — <span className="dd-help">{opt.hint}</span>
                                </span>
                              </label>
                            ))}
                          </div>
                        )}
                      </fieldset>

                      <div className="dd-row" style={{ justifyContent: "flex-end" }}>
                        <button
                          type="button"
                          className="dd-btn dd-btn--secondary"
                          onClick={() => void handleAction(appr, "reject")}
                          disabled={busyId === appr.id}
                        >
                          거절
                        </button>
                        <button
                          type="button"
                          className="dd-btn dd-btn--primary"
                          onClick={() => void handleAction(appr, "approve")}
                          disabled={busyId === appr.id}
                        >
                          {busyId === appr.id ? "처리 중..." : "승인하기"}
                        </button>
                      </div>
                    </>
                  )}
                </article>
              );
            })}
          </div>
        )
      ) : (
        <div className="dd-stack dd-stack--sm">
          {resolved.length === 0 ? (
            <div className="dd-card">
              <p className="dd-card__desc">아직 처리한 승인이 없어요.</p>
            </div>
          ) : (
            resolved.map((appr) => (
              <div key={appr.id} className="dd-card dd-row dd-row--between" style={{ padding: "var(--space-4)" }}>
                <div>
                  <strong>
                    {appr.agent_name || "에이전트"} · {appr.action_name}
                  </strong>
                  <div className="dd-help">
                    받는 곳: {appr.destination || "-"} · 처리 시각: {formatTime(appr.decided_at || appr.created_at)}
                  </div>
                </div>
                <StatusBadge
                  variant={
                    appr.status === "approved" || appr.status === "masked_and_sent" || appr.status === "edited_and_sent"
                      ? "success"
                      : appr.status === "rejected" || appr.status === "cancelled"
                        ? "neutral"
                        : "warning"
                  }
                  label={
                    appr.status === "approved"
                      ? "승인함"
                      : appr.status === "masked_and_sent"
                        ? "가려서 보냄"
                        : appr.status === "edited_and_sent"
                          ? "고쳐서 보냄"
                          : appr.status === "rejected"
                            ? "거절함"
                            : appr.status === "cancelled"
                              ? "보내지 않음"
                              : appr.status
                  }
                />
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
}
