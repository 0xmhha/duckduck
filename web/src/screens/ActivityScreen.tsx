// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useMemo, useState } from "react";
import { AlertTriangleIcon, ClockIcon, HandIcon, ShieldIcon, StopCircleIcon } from "../components/Icons";
import { SafeMarkdown } from "../components/SafeMarkdown";
import { StatusBadge } from "../components/StatusBadge";
import {
  formatGuardVerdict,
  formatRunStatus,
  formatTerminationReason,
  formatTime,
} from "../lib/format";
import type { Agent, AgentTrigger, Approval, Connection, Run } from "../lib/types";

export interface ActivityScreenProps {
  agents: Agent[];
  runs: Run[];
  pendingApprovals: Approval[];
  triggers?: AgentTrigger[];
  triggersError?: string | null;
  connections?: Connection[];
  initialAgentFilter?: string;
  initialRunId?: string;
  onEmergencyStop: (agent: Agent) => Promise<void>;
  onPauseTrigger?: (agentId: string, triggerId: string) => Promise<void>;
  onResumeTrigger?: (agentId: string, triggerId: string) => Promise<void>;
  onGoApprovals: () => void;
  onGoSecurity?: () => void;
  onRefreshRuns: () => Promise<void>;
}

type PeriodFilter = "all" | "today" | "7d" | "30d";

function matchesPeriod(iso: string, period: PeriodFilter, nowMs: number): boolean {
  if (period === "all") return true;
  const ts = new Date(iso).getTime();
  if (Number.isNaN(ts)) return true;
  if (period === "today") {
    const now = new Date(nowMs);
    const d = new Date(ts);
    return (
      d.getFullYear() === now.getFullYear() &&
      d.getMonth() === now.getMonth() &&
      d.getDate() === now.getDate()
    );
  }
  const days = period === "7d" ? 7 : 30;
  return nowMs - ts <= days * 24 * 60 * 60 * 1000;
}

function formatDurationCompact(secs: number): string {
  const s = Math.max(0, Math.floor(secs));
  if (s >= 86400) return `${Math.floor(s / 86400)}일 ${Math.floor((s % 86400) / 3600)}시간`;
  if (s >= 3600) return `${Math.floor(s / 3600)}시간 ${Math.floor((s % 3600) / 60)}분`;
  if (s >= 60) return `${Math.floor(s / 60)}분`;
  return `${s}초`;
}

function isSafeHttpLink(raw?: string): string | null {
  if (!raw) return null;
  try {
    const u = new URL(raw);
    return u.protocol === "https:" || u.protocol === "http:" ? u.toString() : null;
  } catch {
    return null;
  }
}

/**
 * UX-S-05 / F-726 / F-727 — Activity Log ("한 일" + "앞으로 할 일" + Step-by-Step Timeline + Emergency Stop)
 */
export function ActivityScreen({
  agents,
  runs,
  pendingApprovals,
  triggers = [],
  triggersError,
  connections = [],
  initialAgentFilter = "all",
  initialRunId,
  onEmergencyStop,
  onPauseTrigger,
  onResumeTrigger,
  onGoApprovals,
  onGoSecurity,
  onRefreshRuns,
}: ActivityScreenProps) {
  const [tab, setTab] = useState<"past" | "upcoming">("past");
  const [agentFilter, setAgentFilter] = useState<string>(initialAgentFilter);
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [periodFilter, setPeriodFilter] = useState<PeriodFilter>("all");
  const [selectedRunId, setSelectedRunId] = useState<string | null>(initialRunId ?? runs[0]?.id ?? null);
  const [triggerBusyId, setTriggerBusyId] = useState<string | null>(null);

  useEffect(() => {
    setAgentFilter(initialAgentFilter ?? "all");
  }, [initialAgentFilter]);

  useEffect(() => {
    if (initialRunId) {
      setSelectedRunId(initialRunId);
      setTab("past");
    }
  }, [initialRunId]);

  const filteredRuns = useMemo(() => {
    const nowMs = Date.now();
    return runs.filter((r) => {
      const effectiveStatus = (r.overall_status || r.status || "").toLowerCase();
      if (agentFilter !== "all" && r.agent_id !== agentFilter) return false;
      if (statusFilter !== "all" && effectiveStatus !== statusFilter && r.status !== statusFilter) return false;
      if (!matchesPeriod(r.started_at, periodFilter, nowMs)) return false;
      return true;
    });
  }, [runs, agentFilter, statusFilter, periodFilter]);

  const selectedRun = filteredRuns.find((r) => r.id === selectedRunId) ?? filteredRuns[0] ?? null;

  const agentById = useMemo(() => new Map(agents.map((a) => [a.id, a])), [agents]);

  const pendingApprovalsOnly = useMemo(
    () => pendingApprovals.filter((a) => a.status === "pending"),
    [pendingApprovals]
  );

  const reconnectConns = useMemo(
    () => connections.filter((c) => c.status === "reconnect_required" || c.status === "expired"),
    [connections]
  );

  // Real triggers first; if none provided, keep fallback empty so real triggers are authoritative (F-727)
  const activeBackgroundCount = useMemo(
    () => triggers.filter((t) => t.enabled !== false && !t.stop_reason).length,
    [triggers]
  );

  const scheduleTriggers = useMemo(() => triggers.filter((t) => t.kind === "schedule"), [triggers]);
  const watchTriggers = useMemo(() => triggers.filter((t) => t.kind === "condition_watch"), [triggers]);
  const webhookTriggers = useMemo(() => triggers.filter((t) => t.kind === "webhook"), [triggers]);

  async function handlePauseWatch(tr: AgentTrigger) {
    if (!onPauseTrigger) return;
    setTriggerBusyId(tr.id);
    try {
      await onPauseTrigger(tr.agent_id, tr.id);
    } finally {
      setTriggerBusyId(null);
    }
  }

  async function handleResumeWatch(tr: AgentTrigger) {
    if (!onResumeTrigger) return;
    setTriggerBusyId(tr.id);
    try {
      await onResumeTrigger(tr.agent_id, tr.id);
    } finally {
      setTriggerBusyId(null);
    }
  }

  const selectedEffectiveStatus = selectedRun
    ? (selectedRun.overall_status || selectedRun.status || "").toLowerCase()
    : "";
  const isSelectedUnknown = selectedEffectiveStatus === "unknown_outcome";
  const isSelectedStopping = selectedEffectiveStatus === "stopping";
  const isSelectedSiteBlocked =
    selectedRun?.termination_reason?.toLowerCase() === "site_blocked" ||
    selectedEffectiveStatus === "site_blocked";
  const selectedSiteUrl = isSafeHttpLink(
    selectedRun?.site_blocked_url ||
      (selectedRun?.site_blocked_host ? `https://${selectedRun.site_blocked_host}` : undefined)
  );

  return (
    <div className="dd-stack dd-stack--lg">
      <div className="dd-page-head" style={{ marginBottom: 0 }}>
        <div>
          <h1 className="dd-page-title">활동 기록</h1>
          <p className="dd-page-subtitle">
            에이전트가 한 일을 시작 → 행동 → 결과 → 답하기 순서로 확인하고, 예정된 감시와 예약을 관리할 수 있어요.
          </p>
        </div>
        <button type="button" className="dd-btn dd-btn--secondary" onClick={() => void onRefreshRuns()}>
          새로고침
        </button>
      </div>

      <div className="dd-subtabs" role="tablist" aria-label="활동 기록 구분">
        <button
          type="button"
          role="tab"
          aria-selected={tab === "past"}
          className={`dd-subtab ${tab === "past" ? "is-active" : ""}`}
          onClick={() => setTab("past")}
        >
          한 일 ({runs.length})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "upcoming"}
          className={`dd-subtab ${tab === "upcoming" ? "is-active" : ""}`}
          onClick={() => setTab("upcoming")}
        >
          앞으로 할 일 ({triggers.length + pendingApprovalsOnly.length + reconnectConns.length})
        </button>
      </div>

      {tab === "past" ? (
        <div className="dd-stack">
          {/* Filters: Agent + Status + Period (F-727) */}
          <div className="dd-card dd-row">
            <div className="dd-field" style={{ minWidth: 180 }}>
              <label htmlFor="act-agent-filter" className="dd-label">
                에이전트
              </label>
              <select
                id="act-agent-filter"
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
              <label htmlFor="act-status-filter" className="dd-label">
                상태
              </label>
              <select
                id="act-status-filter"
                className="dd-select"
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
              >
                <option value="all">전체 상태</option>
                <option value="pending">대기</option>
                <option value="running">실행 중</option>
                <option value="completed">완료</option>
                <option value="waiting_approval">승인 대기</option>
                <option value="waiting_takeover">직접 입력 대기</option>
                <option value="stopping">멈추는 중</option>
                <option value="unknown_outcome">결과 모름</option>
                <option value="blocked">차단됨</option>
                <option value="stopped">멈춤</option>
                <option value="cancelled">취소됨</option>
                <option value="failed">실패</option>
              </select>
            </div>

            <div className="dd-field" style={{ minWidth: 150 }}>
              <label htmlFor="act-period-filter" className="dd-label">
                기간
              </label>
              <select
                id="act-period-filter"
                className="dd-select"
                value={periodFilter}
                onChange={(e) => setPeriodFilter(e.target.value as PeriodFilter)}
              >
                <option value="all">전체 기간</option>
                <option value="today">오늘</option>
                <option value="7d">최근 7일</option>
                <option value="30d">최근 30일</option>
              </select>
            </div>
          </div>

          {filteredRuns.length === 0 ? (
            <div className="dd-card">
              <p className="dd-card__desc">조건에 맞는 실행 기록이 아직 없어요.</p>
            </div>
          ) : (
            <div className="dd-grid dd-grid--2" style={{ alignItems: "start" }}>
              {/* Run List */}
              <div className="dd-stack dd-stack--sm">
                {filteredRuns.map((run) => {
                  const status = formatRunStatus(run.overall_status || run.status);
                  const active = selectedRun?.id === run.id;
                  const agentObj = agentById.get(run.agent_id);
                  const termLabel = formatTerminationReason(run.termination_reason);
                  return (
                    <div
                      key={run.id}
                      data-testid={`activity-run-${run.id}`}
                      className="dd-card"
                      onClick={() => setSelectedRunId(run.id)}
                      style={{
                        padding: "var(--space-4)",
                        cursor: "pointer",
                        borderColor: active ? "var(--border-focus)" : "var(--border-default)",
                        borderWidth: active ? 2 : 1,
                        background: active ? "var(--bg-selected)" : "var(--bg-surface)",
                      }}
                    >
                      <div className="dd-row dd-row--between" style={{ marginBottom: 6 }}>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedRunId(run.id);
                          }}
                          style={{
                            background: "none",
                            border: "none",
                            padding: 0,
                            cursor: "pointer",
                            textAlign: "left",
                            color: "inherit",
                            fontWeight: 700,
                            fontSize: 16,
                          }}
                        >
                          {run.agent_name || agentObj?.name || "에이전트"} · {run.trigger_label || "대화 요청"}
                        </button>
                        <StatusBadge variant={status.variant} label={status.label} icon={status.icon} />
                      </div>
                      <div className="dd-help">
                        {formatTime(run.started_at)} · 조립 r{run.revision_number ?? 1} · 뇌 v{run.brain_version ?? 1}
                        {run.duration_ms ? ` · ${(run.duration_ms / 1000).toFixed(2)}초` : ""}
                        {run.is_test_run ? " · 시험 실행" : ""}
                        {termLabel ? ` · 종료 이유: ${termLabel}` : ""}
                      </div>
                      {run.input_text && (
                        <p className="dd-help" style={{ margin: "6px 0 0", color: "var(--text-default)" }}>
                          &quot;{run.input_text}&quot;
                        </p>
                      )}
                    </div>
                  );
                })}
              </div>

              {/* Selected Run Step Timeline (F-726) */}
              {selectedRun && (
                <section className="dd-card dd-stack" aria-label="실행 상세 흐름" data-testid="activity-run-detail">
                  <div className="dd-row dd-row--between">
                    <div>
                      <div className="dd-row" style={{ gap: 8 }}>
                        <h2 style={{ margin: 0, fontSize: 19 }}>실행 상세 ({selectedRun.id})</h2>
                        {(() => {
                          const st = formatRunStatus(selectedRun.overall_status || selectedRun.status);
                          return <StatusBadge variant={st.variant} label={st.label} icon={st.icon} />;
                        })()}
                      </div>
                      <div className="dd-help">
                        {formatTime(selectedRun.started_at)} · 조립 r{selectedRun.revision_number ?? 1} · 뇌 v
                        {selectedRun.brain_version ?? 1}
                        {selectedRun.termination_reason
                          ? ` · 종료 이유: ${formatTerminationReason(selectedRun.termination_reason)}`
                          : ""}
                      </div>
                    </div>
                    {(() => {
                      const targetAgent = agentById.get(selectedRun.agent_id);
                      if (!targetAgent) return null;
                      return (
                        <button
                          type="button"
                          className="dd-btn dd-btn--danger dd-btn--sm"
                          onClick={() => void onEmergencyStop(targetAgent)}
                        >
                          <StopCircleIcon size={16} />
                          <span>즉시 멈춤</span>
                        </button>
                      );
                    })()}
                  </div>

                  {/* F-726 UnknownOutcome ("결과 모름") verification banner — ZERO "다시 시도" button! */}
                  {isSelectedUnknown && (
                    <div
                      role="alert"
                      data-testid="run-unknown-outcome-banner"
                      className="dd-card dd-stack dd-stack--sm"
                      style={{
                        padding: "var(--space-3) var(--space-4)",
                        background: "var(--status-warning-bg-subtle)",
                        color: "var(--status-warning-text)",
                        borderColor: "var(--status-warning-icon)",
                      }}
                    >
                      <div className="dd-row" style={{ gap: 8 }}>
                        <AlertTriangleIcon size={18} />
                        <strong>결과 모름 — 바깥 서비스에서 실제 반영 여부를 직접 확인해 주세요</strong>
                      </div>
                      <p style={{ margin: 0, fontSize: 14 }}>
                        되돌릴 수 없는 외부 쓰기 요청 뒤 응답을 받지 못해 중복 실행을 막으려고 즉시 중단했어요. 자동으로 재시도하지 않으니 해당 서비스에서 처리 여부를 직접 확인해 주세요.
                      </p>
                    </div>
                  )}

                  {/* F-726 Stopping ("멈추는 중") banner */}
                  {isSelectedStopping && (
                    <div
                      role="status"
                      data-testid="run-stopping-banner"
                      className="dd-card dd-row"
                      style={{
                        padding: "var(--space-3) var(--space-4)",
                        background: "var(--status-warning-bg-subtle)",
                        color: "var(--status-warning-text)",
                        fontWeight: 600,
                        fontSize: 14,
                      }}
                    >
                      <ClockIcon size={18} />
                      <span>멈추는 중이에요. 진행 중인 단계를 안전하게 정리하고 곧 멈춰요.</span>
                    </div>
                  )}

                  {/* F-726 / OD-126 Site Blocked ("사이트가 막음") banner — "직접 확인하기", ZERO "다시 시도"! */}
                  {isSelectedSiteBlocked && (
                    <div
                      role="note"
                      data-testid="run-site-blocked-banner"
                      className="dd-card dd-row dd-row--between"
                      style={{
                        padding: "var(--space-3) var(--space-4)",
                        background: "var(--status-warning-bg-subtle)",
                        color: "var(--status-warning-text)",
                      }}
                    >
                      <div className="dd-stack" style={{ gap: 2 }}>
                        <strong>사이트가 막음 (자동 재시도 안 함)</strong>
                        <span style={{ fontSize: 13 }}>
                          외부 사이트가 자동 요청을 차단해 즉시 멈췄어요. 차단 화면 문구는 가져오지 않았어요.
                        </span>
                      </div>
                      {selectedSiteUrl ? (
                        <a
                          href={selectedSiteUrl}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="dd-btn dd-btn--secondary dd-btn--sm"
                        >
                          직접 확인하기
                        </a>
                      ) : (
                        <span className="dd-help">브라우저에서 직접 확인하기</span>
                      )}
                    </div>
                  )}

                  {selectedRun.pending_approval_id && (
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
                        <HandIcon size={16} /> 대기 중인 승인 요청이 있어요 ({selectedRun.pending_approval_id})
                      </span>
                      <button type="button" className="dd-btn dd-btn--primary dd-btn--sm" onClick={onGoApprovals}>
                        승인하러 가기
                      </button>
                    </div>
                  )}

                  {(selectedRun.input_text || selectedRun.output_text) && (
                    <div className="dd-card dd-card--sunken dd-stack dd-stack--sm" style={{ padding: "var(--space-4)" }}>
                      {selectedRun.input_text && (
                        <div>
                          <strong style={{ fontSize: 13, display: "block", marginBottom: 2 }}>요청 내용</strong>
                          <div style={{ fontSize: 14 }}>{selectedRun.input_text}</div>
                        </div>
                      )}
                      {selectedRun.output_text && (
                        <div>
                          <strong style={{ fontSize: 13, display: "block", marginBottom: 2 }}>실행 결과</strong>
                          <SafeMarkdown
                            source={selectedRun.output_text}
                            provenance="model"
                            externalRead={selectedRun.external_read_mark}
                          />
                        </div>
                      )}
                    </div>
                  )}

                  <ol
                    style={{
                      listStyle: "none",
                      margin: 0,
                      padding: 0,
                      display: "flex",
                      flexDirection: "column",
                      gap: 10,
                    }}
                  >
                    {(selectedRun.steps ?? []).map((step, idx) => {
                      const st = formatRunStatus(step.status);
                      return (
                        <li
                          key={idx}
                          style={{
                            padding: "var(--space-3) var(--space-4)",
                            borderRadius: "var(--radius-md)",
                            background: "var(--bg-sunken)",
                            border: "1px solid var(--border-default)",
                          }}
                        >
                          <div className="dd-row dd-row--between" style={{ marginBottom: 4 }}>
                            <div className="dd-row" style={{ gap: 8 }}>
                              <strong>
                                {idx + 1}. {step.title || step.stage}
                              </strong>
                              <StatusBadge variant={st.variant} label={st.label} icon={st.icon} />
                              {step.guard_verdict &&
                                (() => {
                                  const gv = formatGuardVerdict(step.guard_verdict);
                                  return (
                                    <StatusBadge
                                      variant={gv.variant}
                                      label={`가드 ${gv.label}`}
                                      icon="shield"
                                    />
                                  );
                                })()}
                              {step.sandbox_used && (
                                <StatusBadge variant="info" label="격리 검사" icon="shield" />
                              )}
                            </div>
                            {step.duration_ms !== undefined && (
                              <span className="dd-help">{step.duration_ms}ms</span>
                            )}
                          </div>
                          <div style={{ fontSize: 14 }}>{step.summary}</div>
                          {step.detail && <div className="dd-help">{step.detail}</div>}
                        </li>
                      );
                    })}
                  </ol>
                </section>
              )}
            </div>
          )}
        </div>
      ) : (
        <div className="dd-stack" data-testid="activity-upcoming-tab">
          {/* Background work counter banner (F-727) */}
          <div className="dd-card dd-row dd-row--between" style={{ padding: "var(--space-4)" }}>
            <div className="dd-row" style={{ gap: 8 }}>
              <ClockIcon size={20} />
              <strong>앱을 닫아도 계속하는 일 {activeBackgroundCount}개</strong>
            </div>
            <span className="dd-help">
              예약 {scheduleTriggers.length}개 · 조건 감시 {watchTriggers.length}개 · 웹훅 {webhookTriggers.length}개
            </span>
          </div>

          {triggersError && (
            <div
              role="alert"
              data-testid="triggers-load-error"
              className="dd-card"
              style={{
                padding: "var(--space-3) var(--space-4)",
                background: "var(--status-danger-bg-subtle)",
                color: "var(--status-danger-text)",
                fontWeight: 600,
              }}
            >
              예정된 일을 불러오지 못했어요 ({triggersError})
            </div>
          )}

          {/* Pending Human Actions: Approvals + Reconnects */}
          <section className="dd-card dd-stack">
            <div className="dd-row dd-row--between">
              <h2 style={{ margin: 0, fontSize: 19 }}>사람 확인을 기다리는 일</h2>
              <button type="button" className="dd-btn dd-btn--secondary dd-btn--sm" onClick={onGoApprovals}>
                승인함 열기
              </button>
            </div>
            {pendingApprovalsOnly.length === 0 && reconnectConns.length === 0 ? (
              <p className="dd-card__desc">지금 기다리는 승인이나 다시 연결할 계정이 없어요.</p>
            ) : (
              <div className="dd-stack dd-stack--sm">
                {pendingApprovalsOnly.map((appr) => (
                  <div
                    key={appr.id}
                    className="dd-row dd-row--between"
                    style={{
                      padding: "var(--space-3) var(--space-4)",
                      borderRadius: "var(--radius-md)",
                      background: "var(--status-attention-bg-subtle)",
                    }}
                  >
                    <div>
                      <strong>
                        {appr.agent_name || "에이전트"} · {appr.action_name}
                      </strong>
                      <div className="dd-help">{appr.reason || appr.destination}</div>
                    </div>
                    <button type="button" className="dd-btn dd-btn--primary dd-btn--sm" onClick={onGoApprovals}>
                      살펴보기
                    </button>
                  </div>
                ))}
                {reconnectConns.map((conn) => (
                  <div
                    key={conn.id}
                    className="dd-row dd-row--between"
                    style={{
                      padding: "var(--space-3) var(--space-4)",
                      borderRadius: "var(--radius-md)",
                      background: "var(--status-warning-bg-subtle)",
                    }}
                  >
                    <div>
                      <strong>외부 계정 다시 연결 필요 · {conn.service_name}</strong>
                      <div className="dd-help">{conn.host}</div>
                    </div>
                    {onGoSecurity && (
                      <button type="button" className="dd-btn dd-btn--secondary dd-btn--sm" onClick={onGoSecurity}>
                        보안 센터에서 다시 연결
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}
          </section>

          {/* Real Scheduled Triggers (F-302 / F-727) */}
          <section className="dd-card dd-stack">
            <h2 style={{ margin: 0, fontSize: 19 }}>예약 실행 ({scheduleTriggers.length})</h2>
            {scheduleTriggers.length === 0 ? (
              <p className="dd-card__desc">등록된 예약 실행이 없어요.</p>
            ) : (
              <div className="dd-stack dd-stack--sm">
                {scheduleTriggers.map((tr) => {
                  const ag = agentById.get(tr.agent_id);
                  const nextThree = (tr.next_fire_times ?? []).slice(0, 3);
                  return (
                    <div
                      key={tr.id}
                      data-testid={`upcoming-trigger-${tr.id}`}
                      className="dd-card dd-card--sunken dd-stack dd-stack--sm"
                      style={{ padding: "var(--space-3) var(--space-4)" }}
                    >
                      <div className="dd-row dd-row--between">
                        <div className="dd-row" style={{ gap: 8 }}>
                          <ClockIcon size={16} />
                          <strong>
                            {tr.agent_name || ag?.name || "에이전트"} · {tr.name || tr.cron_expr}
                          </strong>
                          {tr.cron_expr && <span className="dd-mono dd-pill-mini">{tr.cron_expr}</span>}
                          {tr.timezone && <span className="dd-pill-mini">{tr.timezone}</span>}
                          <StatusBadge
                            variant={tr.enabled !== false ? "success" : "neutral"}
                            label={tr.enabled !== false ? "예약 켜짐" : "멈춤"}
                          />
                          {tr.pinned_revision_id && (
                            <StatusBadge variant="info" label={`고정: ${tr.pinned_revision_id}`} icon="lock" />
                          )}
                        </div>
                        <div className="dd-row" style={{ gap: 6 }}>
                          {tr.enabled !== false && onPauseTrigger && (
                            <button
                              type="button"
                              className="dd-btn dd-btn--secondary dd-btn--sm"
                              onClick={() => void handlePauseWatch(tr)}
                              disabled={triggerBusyId === tr.id}
                            >
                              예약 멈추기
                            </button>
                          )}
                          {tr.enabled === false && onResumeTrigger && (
                            <button
                              type="button"
                              className="dd-btn dd-btn--primary dd-btn--sm"
                              onClick={() => void handleResumeWatch(tr)}
                              disabled={triggerBusyId === tr.id}
                            >
                              예약 다시 켜기
                            </button>
                          )}
                        </div>
                      </div>
                      {nextThree.length > 0 && (
                        <div className="dd-help">
                          다음 3회 실행 예정: {nextThree.map((t) => formatTime(t)).join(" · ")}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          {/* Condition-Watch Triggers (F-304 / F-727) */}
          <section className="dd-card dd-stack">
            <h2 style={{ margin: 0, fontSize: 19 }}>조건 감시 ({watchTriggers.length})</h2>
            {watchTriggers.length === 0 ? (
              <p className="dd-card__desc">현재 실행 중인 조건 감시가 없어요.</p>
            ) : (
              <div className="dd-stack dd-stack--sm">
                {watchTriggers.map((tr) => {
                  const ag = agentById.get(tr.agent_id);
                  const maxDur = tr.max_duration_secs ?? 0;
                  const usedDur = tr.used_duration_secs ?? 0;
                  const remDur = Math.max(0, maxDur - usedDur);
                  const durLow = maxDur > 0 && remDur / maxDur <= 0.1;

                  const maxCost = tr.max_cost_krw ?? 0;
                  const usedCost = tr.used_cost_krw ?? 0;
                  const remCost = Math.max(0, maxCost - usedCost);
                  const costLow = maxCost > 0 && remCost / maxCost <= 0.1;

                  const isLow10 = durLow || costLow;
                  const isRunning = tr.enabled !== false && !tr.stop_reason;

                  return (
                    <div
                      key={tr.id}
                      data-testid={`upcoming-watch-${tr.id}`}
                      className="dd-card dd-card--sunken dd-stack dd-stack--sm"
                      style={{ padding: "var(--space-3) var(--space-4)" }}
                    >
                      <div className="dd-row dd-row--between">
                        <div className="dd-row" style={{ gap: 8 }}>
                          <ShieldIcon size={16} />
                          <strong>
                            {tr.agent_name || ag?.name || "에이전트"} · {tr.name || tr.watch_target || "조건 감시"}
                          </strong>
                          <StatusBadge
                            variant={isRunning ? "info" : "neutral"}
                            label={isRunning ? "감시 중" : "감시 멈춤"}
                          />
                          {isLow10 && (
                            <StatusBadge variant="warning" label="한도 10% 이하 남음" icon="warn" />
                          )}
                        </div>
                        <div className="dd-row" style={{ gap: 6 }}>
                          {isRunning && onPauseTrigger && (
                            <button
                              type="button"
                              className="dd-btn dd-btn--danger-outline dd-btn--sm"
                              onClick={() => void handlePauseWatch(tr)}
                              disabled={triggerBusyId === tr.id}
                            >
                              <StopCircleIcon size={14} /> 감시 멈추기
                            </button>
                          )}
                          {!isRunning && onResumeTrigger && (
                            <button
                              type="button"
                              className="dd-btn dd-btn--primary dd-btn--sm"
                              onClick={() => void handleResumeWatch(tr)}
                              disabled={triggerBusyId === tr.id}
                            >
                              감시 다시 켜기
                            </button>
                          )}
                        </div>
                      </div>
                      <div className="dd-help">
                        {tr.watch_target ? `대상: ${tr.watch_target}` : ""}
                        {tr.condition_expr ? ` · 조건: ${tr.condition_expr}` : ""}
                      </div>
                      <div className="dd-help">
                        {maxDur > 0 && <>남은 기간: <strong>{formatDurationCompact(remDur)}</strong> / {formatDurationCompact(maxDur)}</>}
                        {maxDur > 0 && maxCost > 0 && " · "}
                        {maxCost > 0 && <>남은 비용: <strong>{Math.round(remCost).toLocaleString()}원</strong> / {Math.round(maxCost).toLocaleString()}원</>}
                        {tr.next_check_at ? ` · 다음 확인: ${formatTime(tr.next_check_at)}` : ""}
                      </div>
                      {tr.stop_reason && (
                        <div className="dd-help" style={{ color: "var(--status-warning-text)", fontWeight: 600 }}>
                          중지 사유: {formatTerminationReason(tr.stop_reason)}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          {/* Inbound Webhooks */}
          <section className="dd-card dd-stack">
            <h2 style={{ margin: 0, fontSize: 19 }}>대기 중인 웹훅 ({webhookTriggers.length})</h2>
            {webhookTriggers.length === 0 ? (
              <p className="dd-card__desc">등록된 인바운드 웹훅이 없어요.</p>
            ) : (
              <div className="dd-stack dd-stack--sm">
                {webhookTriggers.map((tr) => {
                  const ag = agentById.get(tr.agent_id);
                  return (
                    <div
                      key={tr.id}
                      className="dd-row dd-row--between"
                      style={{
                        padding: "var(--space-3) var(--space-4)",
                        borderRadius: "var(--radius-md)",
                        background: "var(--bg-sunken)",
                      }}
                    >
                      <div>
                        <strong>
                          {tr.agent_name || ag?.name || "에이전트"} · {tr.name || "인바운드 웹훅"}
                        </strong>
                        {tr.webhook_url && <div className="dd-help dd-mono">{tr.webhook_url}</div>}
                      </div>
                      <StatusBadge variant={tr.enabled !== false ? "success" : "neutral"} label={tr.enabled !== false ? "수신 대기" : "꺼짐"} />
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        </div>
      )}
    </div>
  );
}
