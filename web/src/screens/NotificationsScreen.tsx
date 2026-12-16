// SPDX-License-Identifier: AGPL-3.0-only
import { useMemo, useState } from "react";
import { BellIcon, ShieldIcon, StopCircleIcon, TrashIcon } from "../components/Icons";
import { StatusBadge } from "../components/StatusBadge";
import { formatTime, IMPORTANCE_LABELS } from "../lib/format";
import type { Agent, Approval, Notification, NotifyImportance } from "../lib/types";

export interface NotificationsScreenProps {
  notifications: Notification[];
  agents: Agent[];
  approvals: Approval[];
  onMarkAllRead: () => Promise<void>;
  onDeleteNotification: (id: string) => Promise<void>;
  onEmergencyStop: (agent: Agent) => Promise<void>;
  onGoApprovals: () => void;
  onGoSecurity: () => void;
  onOpenRunTimeline: (agentId?: string, runId?: string) => void;
  onOpenAgentChat: (agentId: string) => void;
}

function isSameLocalDay(iso: string, refDate: Date): boolean {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return false;
  return (
    d.getFullYear() === refDate.getFullYear() &&
    d.getMonth() === refDate.getMonth() &&
    d.getDate() === refDate.getDate()
  );
}

function isSafeExternalUrl(raw?: string): string | null {
  if (!raw) return null;
  try {
    const u = new URL(raw);
    if (u.protocol === "https:" || u.protocol === "http:") {
      return u.toString();
    }
    return null;
  } catch {
    return null;
  }
}

const SECURITY_BLOCK_KINDS = new Set([
  "guard_blocked",
  "guard_event",
  "sandbox_unavailable_features_disabled",
  "agent_stopped_plugin_revoked",
  "revoked_plugin_secret_rotation",
  "audit_integrity_failed",
  "action_outcome_unknown",
]);

/**
 * UX-S-11 / F-723 — Full Notification Inbox
 * - Agent & importance filters
 * - "모두 읽음으로"
 * - Pinned unprocessed approvals & urgent security blocks
 * - "오늘" / "그 전" date grouping
 * - Dedupe "N건" pill
 * - Non-approval deep-links including OD-126 site-blocked detail (ZERO "다시 시도" button)
 * - Quick "이 에이전트 멈추기" button
 * - Delete button disabled ("처리하면 사라져요") on pending approvals
 */
export function NotificationsScreen({
  notifications,
  agents,
  approvals,
  onMarkAllRead,
  onDeleteNotification,
  onEmergencyStop,
  onGoApprovals,
  onGoSecurity,
  onOpenRunTimeline,
  onOpenAgentChat,
}: NotificationsScreenProps) {
  const [agentFilter, setAgentFilter] = useState<string>("all");
  const [importanceFilter, setImportanceFilter] = useState<"all" | NotifyImportance>("all");
  const [expandedSiteBlockedId, setExpandedSiteBlockedId] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const pendingApprovalIds = useMemo(
    () => new Set(approvals.filter((a) => a.status === "pending").map((a) => a.id)),
    [approvals]
  );

  const agentById = useMemo(() => new Map(agents.map((a) => [a.id, a])), [agents]);

  const filtered = useMemo(() => {
    return notifications.filter((n) => {
      if (agentFilter !== "all" && n.agent_id !== agentFilter) return false;
      if (importanceFilter !== "all" && n.importance !== importanceFilter) return false;
      return true;
    });
  }, [notifications, agentFilter, importanceFilter]);

  const { pinned, todayItems, earlierItems } = useMemo(() => {
    const now = new Date();
    const pinnedList: Notification[] = [];
    const todayList: Notification[] = [];
    const earlierList: Notification[] = [];

    for (const n of filtered) {
      const hasPendingApproval = Boolean(n.approval_id && pendingApprovalIds.has(n.approval_id));
      const isUrgentSecurityBlock =
        !n.read &&
        (n.importance === "urgent" || (n.event_kind ? SECURITY_BLOCK_KINDS.has(n.event_kind) : false));
      if (hasPendingApproval || isUrgentSecurityBlock) {
        pinnedList.push(n);
      } else if (isSameLocalDay(n.created_at, now)) {
        todayList.push(n);
      } else {
        earlierList.push(n);
      }
    }
    return { pinned: pinnedList, todayItems: todayList, earlierItems: earlierList };
  }, [filtered, pendingApprovalIds]);

  const unreadCount = notifications.filter((n) => !n.read).length;

  async function handleDelete(id: string) {
    setBusyId(`del:${id}`);
    try {
      await onDeleteNotification(id);
    } finally {
      setBusyId(null);
    }
  }

  async function handleStopAgent(agentId: string) {
    const target = agentById.get(agentId);
    if (!target) return;
    setBusyId(`stop:${agentId}`);
    try {
      await onEmergencyStop(target);
    } finally {
      setBusyId(null);
    }
  }

  function renderCard(notif: Notification) {
    const isPendingApproval = Boolean(notif.approval_id && pendingApprovalIds.has(notif.approval_id));
    const isSiteBlocked =
      notif.event_kind === "site_blocked" ||
      notif.title.includes("사이트가 막") ||
      Boolean(notif.site_blocked_host);
    const isSecurityKind =
      notif.event_kind === "guard_blocked" ||
      notif.event_kind === "guard_event" ||
      notif.event_kind === "connection_expired" ||
      notif.event_kind === "sandbox_unavailable_features_disabled";
    const resolvedAgent = notif.agent_id ? agentById.get(notif.agent_id) : undefined;
    const agentLabel = notif.agent_name || resolvedAgent?.name;
    const siteDetailOpen = expandedSiteBlockedId === notif.id;
    const safeSiteUrl = isSafeExternalUrl(
      notif.site_blocked_url || (notif.site_blocked_host ? `https://${notif.site_blocked_host}` : undefined)
    );

    return (
      <article
        key={notif.id}
        data-testid={`notification-item-${notif.id}`}
        className="dd-card dd-stack dd-stack--sm"
        style={{
          padding: "var(--space-4)",
          background: notif.read ? "var(--bg-surface)" : "var(--bg-selected)",
          borderColor:
            notif.importance === "urgent" || isPendingApproval
              ? "var(--color-primary-500)"
              : "var(--border-default)",
        }}
      >
        <div className="dd-row dd-row--between" style={{ alignItems: "flex-start" }}>
          <div className="dd-stack" style={{ gap: 4, flex: 1 }}>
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
              {notif.dedupe_count !== undefined && notif.dedupe_count > 1 && (
                <span className="dd-pill-mini dd-pill-mini--warn" data-testid={`dedupe-pill-${notif.id}`}>
                  {notif.dedupe_count}건
                </span>
              )}
              {agentLabel && <strong style={{ fontSize: 14 }}>{agentLabel}</strong>}
              <span className="dd-help">{formatTime(notif.created_at)}</span>
            </div>

            <div style={{ fontWeight: 700, fontSize: 15 }}>{notif.title}</div>
            {notif.body && <div className="dd-help">{notif.body}</div>}
          </div>

          <div className="dd-row" style={{ gap: 6 }}>
            {notif.approval_id && (
              <button
                type="button"
                className="dd-btn dd-btn--primary dd-btn--sm"
                onClick={onGoApprovals}
              >
                승인하러 가기
              </button>
            )}

            {!notif.approval_id && isSiteBlocked && (
              <button
                type="button"
                className="dd-btn dd-btn--secondary dd-btn--sm"
                aria-expanded={siteDetailOpen}
                onClick={() => setExpandedSiteBlockedId(siteDetailOpen ? null : notif.id)}
              >
                {siteDetailOpen ? "차단 안내 접기" : "차단 상세 보기"}
              </button>
            )}

            {!notif.approval_id && isSecurityKind && (
              <button
                type="button"
                className="dd-btn dd-btn--secondary dd-btn--sm"
                onClick={onGoSecurity}
              >
                보안 센터에서 보기
              </button>
            )}

            {!notif.approval_id && notif.run_id && (
              <button
                type="button"
                className="dd-btn dd-btn--secondary dd-btn--sm"
                onClick={() => onOpenRunTimeline(notif.agent_id, notif.run_id)}
              >
                타임라인 보기
              </button>
            )}

            {!notif.approval_id && !notif.run_id && !isSecurityKind && !isSiteBlocked && notif.agent_id && (
              <button
                type="button"
                className="dd-btn dd-btn--secondary dd-btn--sm"
                onClick={() => onOpenAgentChat(notif.agent_id!)}
              >
                대화 열기
              </button>
            )}

            {notif.agent_id && resolvedAgent && (
              <button
                type="button"
                className="dd-btn dd-btn--danger-outline dd-btn--sm"
                onClick={() => void handleStopAgent(notif.agent_id!)}
                disabled={busyId === `stop:${notif.agent_id}`}
              >
                <StopCircleIcon size={14} /> 이 에이전트 멈추기
              </button>
            )}

            <button
              type="button"
              className="dd-btn dd-btn--ghost dd-btn--sm"
              disabled={isPendingApproval || busyId === `del:${notif.id}`}
              title={isPendingApproval ? "처리하면 사라져요" : "알림 삭제"}
              aria-label={isPendingApproval ? "처리하면 사라져요" : `${notif.title} 삭제`}
              onClick={() => void handleDelete(notif.id)}
            >
              <TrashIcon size={14} />
              <span>{isPendingApproval ? "처리하면 사라져요" : "삭제"}</span>
            </button>
          </div>
        </div>

        {/* OD-126 Site-blocked detail drawer (ZERO "다시 시도" button!) */}
        {isSiteBlocked && siteDetailOpen && (
          <div
            data-testid={`site-blocked-detail-${notif.id}`}
            className="dd-card dd-card--sunken dd-stack dd-stack--sm"
            style={{ padding: "var(--space-3) var(--space-4)" }}
          >
            <div className="dd-row" style={{ gap: 8 }}>
              <ShieldIcon size={16} />
              <strong>사이트가 막음 (OD-126 · 자동 재시도 안 함)</strong>
            </div>
            <p className="dd-help" style={{ margin: 0 }}>
              {notif.detail ||
                "대상 웹사이트가 자동 접근을 차단해 즉시 멈췄어요. 차단 화면 내용은 보안을 위해 가져오지 않았으며 자동으로 다시 시도하지 않아요."}
            </p>
            {notif.site_blocked_host && (
              <div className="dd-help dd-mono">대상 호스트: {notif.site_blocked_host}</div>
            )}
            <div className="dd-row">
              {safeSiteUrl && (
                <a
                  href={safeSiteUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="dd-btn dd-btn--secondary dd-btn--sm"
                >
                  직접 확인하기
                </a>
              )}
              {notif.run_id && (
                <button
                  type="button"
                  className="dd-btn dd-btn--ghost dd-btn--sm"
                  onClick={() => onOpenRunTimeline(notif.agent_id, notif.run_id)}
                >
                  실행 기록 보기
                </button>
              )}
            </div>
          </div>
        )}
      </article>
    );
  }

  return (
    <div className="dd-stack dd-stack--lg">
      <div className="dd-page-head" style={{ marginBottom: 0 }}>
        <div>
          <h1 className="dd-page-title">알림함</h1>
          <p className="dd-page-subtitle">
            승인 요청, 보안 차단, 실행 소식을 한곳에 모아 보고 바로 조치할 수 있어요.
          </p>
        </div>
        <div className="dd-row">
          {unreadCount > 0 && <StatusBadge variant="attention" label={`읽지 않음 ${unreadCount}건`} icon="info" />}
          <button
            type="button"
            className="dd-btn dd-btn--secondary"
            onClick={() => void onMarkAllRead()}
            disabled={unreadCount === 0}
          >
            모두 읽음으로
          </button>
        </div>
      </div>

      {/* Filters */}
      <div className="dd-card dd-row">
        <div className="dd-field" style={{ minWidth: 180 }}>
          <label htmlFor="notif-agent-filter" className="dd-label">
            에이전트
          </label>
          <select
            id="notif-agent-filter"
            className="dd-select"
            value={agentFilter}
            onChange={(e) => setAgentFilter(e.target.value)}
          >
            <option value="all">전체 에이전트</option>
            {agents.map((ag) => (
              <option key={ag.id} value={ag.id}>
                {ag.name}
              </option>
            ))}
          </select>
        </div>

        <div className="dd-field" style={{ minWidth: 160 }}>
          <label htmlFor="notif-importance-filter" className="dd-label">
            중요도
          </label>
          <select
            id="notif-importance-filter"
            className="dd-select"
            value={importanceFilter}
            onChange={(e) => setImportanceFilter(e.target.value as "all" | NotifyImportance)}
          >
            <option value="all">전체 중요도</option>
            <option value="urgent">긴급</option>
            <option value="normal">보통</option>
            <option value="low">낮음</option>
          </select>
        </div>
      </div>

      {filtered.length === 0 ? (
        <section className="dd-card dd-stack" style={{ alignItems: "center", padding: "var(--space-10)" }}>
          <BellIcon size={28} />
          <p className="dd-card__desc">조건에 맞는 알림이 없어요.</p>
        </section>
      ) : (
        <div className="dd-stack dd-stack--lg">
          {pinned.length > 0 && (
            <section className="dd-stack dd-stack--sm" aria-labelledby="notif-pinned-heading" data-testid="notifications-pinned">
              <h2 id="notif-pinned-heading" style={{ margin: 0, fontSize: 18 }}>
                처리가 필요한 알림 ({pinned.length})
              </h2>
              {pinned.map(renderCard)}
            </section>
          )}

          {todayItems.length > 0 && (
            <section className="dd-stack dd-stack--sm" aria-labelledby="notif-today-heading" data-testid="notifications-today">
              <h2 id="notif-today-heading" style={{ margin: 0, fontSize: 18 }}>
                오늘 ({todayItems.length})
              </h2>
              {todayItems.map(renderCard)}
            </section>
          )}

          {earlierItems.length > 0 && (
            <section className="dd-stack dd-stack--sm" aria-labelledby="notif-earlier-heading" data-testid="notifications-earlier">
              <h2 id="notif-earlier-heading" style={{ margin: 0, fontSize: 18 }}>
                그 전 ({earlierItems.length})
              </h2>
              {earlierItems.map(renderCard)}
            </section>
          )}
        </div>
      )}
    </div>
  );
}
