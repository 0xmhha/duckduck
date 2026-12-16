// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState } from "react";
import {
  BlocksIcon,
  BrainIcon,
  DuckIcon,
  HandIcon,
  MessageIcon,
  PlusIcon,
  ShieldIcon,
  StopCircleIcon,
  TrashIcon,
} from "../components/Icons";
import { StatusBadge } from "../components/StatusBadge";
import { AUTONOMY_META, formatRunStatus, formatTime, IMPORTANCE_LABELS } from "../lib/format";
import type { Agent, AgentDeleteImpact, Approval, Notification } from "../lib/types";

export interface HomeScreenProps {
  agents: Agent[];
  notifications: Notification[];
  pendingApprovals: Approval[];
  onCreateNew: () => void;
  onOpenAgent: (agentId: string, subTab: "chat" | "assembly" | "brain" | "activity") => void;
  onToggleAgentState: (agent: Agent) => Promise<void>;
  onUnpauseAgent?: (agent: Agent) => Promise<void>;
  onEmergencyStop: (agent: Agent) => Promise<void>;
  onGetAgentDeleteImpact?: (agentId: string) => Promise<AgentDeleteImpact>;
  onDeleteAgent: (agentId: string) => Promise<void>;
  onRestoreAgent?: (agentId: string) => Promise<void>;
  onGoApprovals: () => void;
  onGoNotifications?: () => void;
  onMarkAllRead: () => Promise<void>;
}

export function HomeScreen({
  agents,
  notifications,
  pendingApprovals,
  onCreateNew,
  onOpenAgent,
  onToggleAgentState,
  onUnpauseAgent,
  onEmergencyStop,
  onGetAgentDeleteImpact,
  onDeleteAgent,
  onRestoreAgent,
  onGoApprovals,
  onGoNotifications,
  onMarkAllRead,
}: HomeScreenProps) {
  const [deleteTarget, setDeleteTarget] = useState<Agent | null>(null);
  const [deleteImpact, setDeleteImpact] = useState<AgentDeleteImpact | null>(null);
  const [impactLoading, setImpactLoading] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);

  const activeAgents = agents.filter((a) => a.state !== "deleting" && !a.delete_after);
  const deletingAgents = agents.filter((a) => a.state === "deleting" || Boolean(a.delete_after));
  const unreadCount = notifications.filter((n) => !n.read).length;

  useEffect(() => {
    if (!deleteTarget) {
      setDeleteImpact(null);
      return;
    }
    let cancelled = false;
    if (onGetAgentDeleteImpact) {
      setImpactLoading(true);
      onGetAgentDeleteImpact(deleteTarget.id)
        .then((res) => {
          if (!cancelled) setDeleteImpact(res);
        })
        .catch(() => {
          if (!cancelled) setDeleteImpact(null);
        })
        .finally(() => {
          if (!cancelled) setImpactLoading(false);
        });
    }
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape" && busyId !== deleteTarget?.id) {
        e.preventDefault();
        setDeleteTarget(null);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => {
      cancelled = true;
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [deleteTarget, busyId, onGetAgentDeleteImpact]);

  async function handleConfirmDelete() {
    if (!deleteTarget) return;
    setBusyId(deleteTarget.id);
    try {
      await onDeleteAgent(deleteTarget.id);
      setDeleteTarget(null);
    } catch {
      // Error toast is already displayed by App handler
    } finally {
      setBusyId(null);
    }
  }

  async function handleRestore(agentId: string) {
    if (!onRestoreAgent) return;
    setBusyId(`restore:${agentId}`);
    try {
      await onRestoreAgent(agentId);
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="dd-stack dd-stack--lg">
      {/* Header with single Primary Orange CTA (UX-P-01, UX-P-07) */}
      <div className="dd-page-head">
        <div>
          <h1 className="dd-page-title">내 에이전트</h1>
          <p className="dd-page-subtitle">
            나 대신 정해 둔 일을 해 주는 도우미들이 기본 가드 안에서 안전하게 일하고 있어요.
          </p>
        </div>
        {activeAgents.length > 0 && (
          <button type="button" className="dd-btn dd-btn--primary" onClick={onCreateNew}>
            <PlusIcon size={18} />
            <span>새 에이전트</span>
          </button>
        )}
      </div>

      {/* Empty State — Single Large CTA (UX-S-01) */}
      {activeAgents.length === 0 ? (
        <section className="dd-card" style={{ textAlign: "center", padding: "var(--space-12) var(--space-6)" }}>
          <div className="dd-stack" style={{ alignItems: "center", maxWidth: 460, margin: "0 auto" }}>
            <span className="dd-brand__mark" style={{ width: 56, height: 56, borderRadius: "var(--radius-lg)" }}>
              <DuckIcon size={32} />
            </span>
            <h2 style={{ margin: 0, fontSize: 22 }}>반가워요. 첫 에이전트를 만들어 볼까요?</h2>
            <p className="dd-card__desc">
              템플릿을 고르면 5분 안에 첫 에이전트를 시험해 보고 바로 켤 수 있어요.
            </p>
            <button type="button" className="dd-btn dd-btn--primary" onClick={onCreateNew}>
              <PlusIcon size={18} />
              <span>첫 에이전트 만들기</span>
            </button>
          </div>
        </section>
      ) : (
        <section aria-label="에이전트 목록" className="dd-grid dd-grid--2">
          {activeAgents.map((agent) => {
            const isActive = agent.state === "active";
            const isEmergencyPaused = agent.state === "stopped";
            const autonomy = AUTONOMY_META[agent.autonomy_level] ?? AUTONOMY_META.L1;
            const agentApprovals = pendingApprovals.filter(
              (a) => a.agent_id === agent.id && a.status === "pending"
            );
            const runMeta = agent.last_run_status ? formatRunStatus(agent.last_run_status) : null;

            return (
              <article
                key={agent.id}
                className={`dd-card dd-stack ${agentApprovals.length > 0 ? "dd-card--attention" : ""}`}
                aria-label={`에이전트 ${agent.name}`}
              >
                <div className="dd-row dd-row--between" style={{ alignItems: "flex-start" }}>
                  <div className="dd-row" style={{ gap: 12 }}>
                    <span
                      style={{
                        width: 40,
                        height: 40,
                        borderRadius: "var(--radius-md)",
                        background: "var(--bg-sunken)",
                        border: "1px solid var(--border-default)",
                        display: "inline-flex",
                        alignItems: "center",
                        justifyContent: "center",
                        color: "var(--color-primary-700)",
                        flexShrink: 0,
                      }}
                    >
                      <DuckIcon size={22} />
                    </span>
                    <div>
                      <h2 className="dd-card__title" style={{ marginBottom: 2 }}>
                        {agent.name}
                      </h2>
                      <div className="dd-help">
                        조립 버전 r{agent.live_revision_number ?? 1} · 뇌 v{agent.live_brain_version ?? 1}
                      </div>
                    </div>
                  </div>

                  {isEmergencyPaused ? (
                    <div className="dd-row" style={{ gap: 8 }}>
                      <StatusBadge variant="danger" label="일시 정지" icon="danger" />
                      {onUnpauseAgent && (
                        <button
                          type="button"
                          className="dd-btn dd-btn--primary dd-btn--sm"
                          onClick={() => void onUnpauseAgent(agent)}
                        >
                          일시 정지 풀기
                        </button>
                      )}
                    </div>
                  ) : (
                    <button
                      type="button"
                      role="switch"
                      aria-checked={isActive}
                      className="dd-switch"
                      onClick={() => void onToggleAgentState(agent)}
                      aria-label={`${agent.name} ${isActive ? "켜짐, 클릭해서 끄기" : "꺼짐, 클릭해서 켜기"}`}
                    >
                      <span className="dd-switch__track">
                        <span className="dd-switch__thumb" />
                      </span>
                      <span>{isActive ? "켜짐" : "꺼짐"}</span>
                    </button>
                  )}
                </div>

                <p className="dd-card__desc">{agent.description || "설명이 아직 없어요."}</p>

                <div className="dd-row">
                  <StatusBadge variant={autonomy.badgeVariant} label={`맡기는 정도: ${autonomy.short}`} icon="info" />
                  <StatusBadge
                    variant={agent.guard_active === false ? "danger" : "success"}
                    label={agent.guard_active === false ? "가드 점검 필요" : "보호 중"}
                    icon={agent.guard_active === false ? "danger" : "shield"}
                  />
                  {agent.needs_connection && (
                    <StatusBadge variant="warning" label="외부 연결 필요" icon="warn" />
                  )}
                  {runMeta && (
                    <StatusBadge
                      variant={runMeta.variant}
                      label={`마지막 실행: ${runMeta.label}`}
                      icon={runMeta.icon}
                    />
                  )}
                </div>

                {agentApprovals.length > 0 && (
                  <div
                    className="dd-row dd-row--between"
                    style={{
                      padding: "var(--space-3) var(--space-4)",
                      borderRadius: "var(--radius-md)",
                      background: "var(--status-attention-bg-subtle)",
                    }}
                  >
                    <span
                      style={{
                        display: "inline-flex",
                        alignItems: "center",
                        gap: 6,
                        fontWeight: 600,
                        fontSize: 14,
                        color: "var(--status-attention-text)",
                      }}
                    >
                      <HandIcon size={16} /> 승인 대기 {agentApprovals.length}건
                    </span>
                    <button type="button" className="dd-btn dd-btn--secondary dd-btn--sm" onClick={onGoApprovals}>
                      승인하러 가기
                    </button>
                  </div>
                )}

                <div className="dd-row" style={{ paddingTop: 4, borderTop: "1px solid var(--border-default)" }}>
                  <button
                    type="button"
                    className="dd-btn dd-btn--secondary dd-btn--sm"
                    onClick={() => onOpenAgent(agent.id, "chat")}
                  >
                    <MessageIcon size={16} />
                    <span>대화</span>
                  </button>
                  <button
                    type="button"
                    className="dd-btn dd-btn--secondary dd-btn--sm"
                    onClick={() => onOpenAgent(agent.id, "assembly")}
                  >
                    <BlocksIcon size={16} />
                    <span>조립</span>
                  </button>
                  <button
                    type="button"
                    className="dd-btn dd-btn--secondary dd-btn--sm"
                    onClick={() => onOpenAgent(agent.id, "brain")}
                  >
                    <BrainIcon size={16} />
                    <span>뇌</span>
                  </button>
                  <button
                    type="button"
                    className="dd-btn dd-btn--danger-outline dd-btn--sm"
                    onClick={() => void onEmergencyStop(agent)}
                  >
                    <StopCircleIcon size={16} />
                    <span>즉시 멈춤</span>
                  </button>
                  <button
                    type="button"
                    className="dd-btn dd-btn--ghost dd-btn--sm"
                    onClick={() => setDeleteTarget(agent)}
                    aria-label={`${agent.name} 삭제`}
                  >
                    <TrashIcon size={16} />
                    <span>삭제</span>
                  </button>
                </div>
              </article>
            );
          })}
        </section>
      )}

      {/* Scheduled-for-Deletion Agents Restore Section (F-103 30-day restore window) */}
      {deletingAgents.length > 0 && (
        <section className="dd-card dd-stack" aria-labelledby="restore-agents-heading" data-testid="deleting-agents-restore">
          <div className="dd-row dd-row--between">
            <div>
              <h2 id="restore-agents-heading" style={{ margin: 0, fontSize: 18 }}>
                삭제 예정 에이전트 복원 ({deletingAgents.length})
              </h2>
              <p className="dd-help" style={{ margin: "2px 0 0" }}>
                삭제 요청 후 30일 안에는 꺼짐 상태로 안전하게 복원할 수 있어요.
              </p>
            </div>
          </div>
          <div className="dd-stack dd-stack--sm">
            {deletingAgents.map((ag) => (
              <div
                key={ag.id}
                className="dd-row dd-row--between"
                style={{
                  padding: "var(--space-3) var(--space-4)",
                  borderRadius: "var(--radius-md)",
                  background: "var(--bg-sunken)",
                }}
              >
                <div>
                  <strong>{ag.name}</strong>
                  <div className="dd-help">
                    {ag.delete_after ? `영구 삭제 예정: ${formatTime(ag.delete_after)}` : "30일 복원 대기 중"}
                  </div>
                </div>
                {onRestoreAgent && (
                  <button
                    type="button"
                    className="dd-btn dd-btn--secondary dd-btn--sm"
                    onClick={() => void handleRestore(ag.id)}
                    disabled={busyId === `restore:${ag.id}`}
                  >
                    {busyId === `restore:${ag.id}` ? "복원 중..." : "에이전트 복원하기"}
                  </button>
                )}
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Notification Inbox Summary (UX-S-01, F-723) */}
      <section className="dd-card dd-stack" aria-labelledby="inbox-heading">
        <div className="dd-row dd-row--between">
          <div className="dd-row">
            <h2 id="inbox-heading" style={{ margin: 0, fontSize: 20 }}>
              알림함
            </h2>
            {unreadCount > 0 && <StatusBadge variant="attention" label={`읽지 않음 ${unreadCount}건`} icon="info" />}
          </div>
          <div className="dd-row" style={{ gap: 8 }}>
            {onGoNotifications && (
              <button
                type="button"
                className="dd-btn dd-btn--ghost dd-btn--sm"
                onClick={onGoNotifications}
              >
                알림함 전체 보기
              </button>
            )}
            {notifications.length > 0 && (
              <button
                type="button"
                className="dd-btn dd-btn--secondary dd-btn--sm"
                onClick={() => void onMarkAllRead()}
                disabled={unreadCount === 0}
              >
                모두 읽음으로
              </button>
            )}
          </div>
        </div>

        {notifications.length === 0 ? (
          <p className="dd-card__desc">아직 도착한 알림이 없어요. 에이전트가 소식을 전하면 여기에 차곡차곡 쌓여요.</p>
        ) : (
          <div className="dd-stack dd-stack--sm">
            {notifications.map((notif) => (
              <div
                key={notif.id}
                className="dd-row dd-row--between"
                style={{
                  padding: "var(--space-3) var(--space-4)",
                  borderRadius: "var(--radius-md)",
                  background: notif.read ? "var(--bg-sunken)" : "var(--bg-selected)",
                  border: "1px solid var(--border-default)",
                }}
              >
                <div className="dd-stack" style={{ gap: 4 }}>
                  <div className="dd-row" style={{ gap: 8 }}>
                    {!notif.read && (
                      <span
                        aria-label="읽지 않음"
                        style={{
                          width: 8,
                          height: 8,
                          borderRadius: "var(--radius-full)",
                          background: "var(--color-primary-500)",
                          display: "inline-block",
                        }}
                      />
                    )}
                    <StatusBadge
                      variant={
                        notif.importance === "urgent"
                          ? "danger"
                          : notif.importance === "normal"
                            ? "attention"
                            : "neutral"
                      }
                      label={IMPORTANCE_LABELS[notif.importance] ?? "보통"}
                      icon={notif.importance === "urgent" ? "shield" : notif.approval_id ? "hand" : "info"}
                    />
                    {notif.agent_name && <span style={{ fontWeight: 600, fontSize: 14 }}>{notif.agent_name}</span>}
                    <span className="dd-help">{formatTime(notif.created_at)}</span>
                  </div>
                  <div style={{ fontWeight: 600, fontSize: 15 }}>{notif.title}</div>
                  {notif.body && <div className="dd-help">{notif.body}</div>}
                </div>
                {notif.approval_id && (
                  <button type="button" className="dd-btn dd-btn--secondary dd-btn--sm" onClick={onGoApprovals}>
                    승인 살펴보기
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Delete Confirmation Modal with 3-Section Impact Summary + 30-day Restore Notice (F-103) */}
      {deleteTarget && (
        <div className="dd-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="delete-agent-title">
          <div className="dd-modal dd-stack" data-testid="agent-delete-impact-modal">
            <h2 id="delete-agent-title" style={{ margin: 0, fontSize: 20 }}>
              &quot;{deleteTarget.name}&quot; 에이전트를 삭제할까요?
            </h2>

            {impactLoading ? (
              <p className="dd-help">삭제 영향을 확인하고 있어요...</p>
            ) : (
              <div className="dd-stack dd-stack--sm">
                {/* 1. 함께 지워지는 것 */}
                <div className="dd-card dd-card--sunken dd-stack dd-stack--sm" style={{ padding: "var(--space-3) var(--space-4)" }}>
                  <strong style={{ fontSize: 14 }}>1. 삭제되는 항목</strong>
                  <div className="dd-help">
                    조립 버전 {deleteImpact?.will_delete?.revisions ?? deleteTarget.revisions?.length ?? 1}개 ·
                    뇌 버전 {deleteImpact?.will_delete?.brain_versions ?? deleteTarget.brain_versions?.length ?? 1}개 ·
                    실행 기록 {deleteImpact?.will_delete?.runs ?? 0}건 ·
                    기억 {deleteImpact?.will_delete?.memories ?? 0}건 ·
                    트리거 {deleteImpact?.will_delete?.triggers ?? 0}개 ·
                    대화 기록 {deleteImpact?.will_delete?.chat_messages ?? 0}건
                  </div>
                  {deleteImpact?.will_delete?.items?.map((item, idx) => (
                    <div key={idx} className="dd-help">· {item}</div>
                  ))}
                </div>

                {/* 2. 유지되는 것 + 단독 연결 */}
                <div className="dd-card dd-card--sunken dd-stack dd-stack--sm" style={{ padding: "var(--space-3) var(--space-4)" }}>
                  <strong style={{ fontSize: 14 }}>2. 유지되는 항목</strong>
                  <div className="dd-help">
                    보안 감사 기록과 작업 공간 공유 자료({deleteImpact?.will_keep?.knowledge_docs ?? 0}건)는 그대로 유지돼요.
                  </div>
                  {(deleteImpact?.will_keep?.connections ?? []).length > 0 && (
                    <div className="dd-stack dd-stack--sm">
                      {deleteImpact!.will_keep.connections!.map((conn) => (
                        <div key={conn.id} className="dd-row" style={{ gap: 6, fontSize: 13 }}>
                          <span>외부 연결: <strong>{conn.service_name}</strong></span>
                          {conn.sole_user && (
                            <StatusBadge variant="warning" label="이 에이전트만 쓰던 단독 연결" icon="warn" />
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* 3. 외부 미삭제 + 30일 복원 안내 */}
                <div className="dd-card dd-card--sunken dd-stack dd-stack--sm" style={{ padding: "var(--space-3) var(--space-4)" }}>
                  <strong style={{ fontSize: 14 }}>3. 바깥에 남아 지워지지 않는 항목 · 30일 복원 안내</strong>
                  <div className="dd-help">
                    {(deleteImpact?.external_not_deleted && deleteImpact.external_not_deleted.length > 0)
                      ? deleteImpact.external_not_deleted.join(" / ")
                      : "이미 외부 서비스로 발송한 메일·메시지·수정 기록은 바깥 서비스에서 지워지지 않아요."}
                  </div>
                  <div className="dd-help" style={{ fontWeight: 600, color: "var(--status-info-text)" }}>
                    삭제 요청 후 {deleteImpact?.restore_window_days ?? 30}일 동안 홈 화면에서 복원할 수 있어요.
                  </div>
                </div>
              </div>
            )}

            <div className="dd-row" style={{ justifyContent: "flex-end" }}>
              <button
                type="button"
                className="dd-btn dd-btn--secondary"
                onClick={() => setDeleteTarget(null)}
                disabled={busyId === deleteTarget.id}
              >
                취소
              </button>
              <button
                type="button"
                className="dd-btn dd-btn--danger"
                onClick={() => void handleConfirmDelete()}
                disabled={busyId === deleteTarget.id}
              >
                <ShieldIcon size={16} />
                <span>{busyId === deleteTarget.id ? "삭제 중..." : "에이전트 삭제하기"}</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
