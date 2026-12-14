// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useMemo, useState } from "react";
import { ClockIcon, HandIcon, ShieldIcon, StopCircleIcon } from "../components/Icons";
import { SafeMarkdown } from "../components/SafeMarkdown";
import { StatusBadge } from "../components/StatusBadge";
import { formatGuardVerdict, formatRunStatus, formatTime } from "../lib/format";
import type { Agent, Approval, Run } from "../lib/types";

export interface ActivityScreenProps {
  agents: Agent[];
  runs: Run[];
  pendingApprovals: Approval[];
  initialAgentFilter?: string;
  onEmergencyStop: (agent: Agent) => Promise<void>;
  onGoApprovals: () => void;
  onRefreshRuns: () => Promise<void>;
}

/**
 * UX-S-05 — Activity Log ("한 일" + "앞으로 할 일" + Step-by-Step Timeline + Emergency Stop QA-07)
 */
export function ActivityScreen({
  agents,
  runs,
  pendingApprovals,
  initialAgentFilter = "all",
  onEmergencyStop,
  onGoApprovals,
  onRefreshRuns,
}: ActivityScreenProps) {
  const [tab, setTab] = useState<"past" | "upcoming">("past");
  const [agentFilter, setAgentFilter] = useState<string>(initialAgentFilter);
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [selectedRunId, setSelectedRunId] = useState<string | null>(runs[0]?.id ?? null);

  useEffect(() => {
    setAgentFilter(initialAgentFilter ?? "all");
  }, [initialAgentFilter]);

  const filteredRuns = useMemo(() => {
    return runs.filter((r) => {
      if (agentFilter !== "all" && r.agent_id !== agentFilter) return false;
      if (statusFilter !== "all" && r.status !== statusFilter) return false;
      return true;
    });
  }, [runs, agentFilter, statusFilter]);

  const selectedRun = filteredRuns.find((r) => r.id === selectedRunId) ?? filteredRuns[0] ?? null;

  const activeWatchers = useMemo(() => {
    const list: Array<{ agent: Agent; triggerName: string }> = [];
    for (const ag of agents) {
      if (ag.state !== "active") continue;
      const triggers = (ag.blocks ?? []).filter((b) => b.slot === "trigger" && b.enabled);
      for (const tr of triggers) {
        list.push({ agent: ag, triggerName: tr.name });
      }
    }
    return list;
  }, [agents]);

  return (
    <div className="dd-stack dd-stack--lg">
      <div className="dd-page-head" style={{ marginBottom: 0 }}>
        <div>
          <h1 className="dd-page-title">활동 기록</h1>
          <p className="dd-page-subtitle">
            에이전트가 한 일을 시작 → 행동 → 결과 → 답하기 순서로 확인하고, 필요하면 즉시 멈출 수 있어요.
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
          앞으로 할 일 ({activeWatchers.length + pendingApprovals.filter((a) => a.status === "pending").length})
        </button>
      </div>

      {tab === "past" ? (
        <div className="dd-stack">
          {/* Filters */}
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
                <option value="running">실행 중</option>
                <option value="completed">완료</option>
                <option value="waiting_approval">승인 기다림</option>
                <option value="blocked">차단됨</option>
                <option value="stopped">멈춤</option>
                <option value="cancelled">취소됨</option>
                <option value="failed">실패</option>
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
                  const status = formatRunStatus(run.status);
                  const active = selectedRun?.id === run.id;
                  const agentObj = agents.find((a) => a.id === run.agent_id);
                  return (
                    <div
                      key={run.id}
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
                        <StatusBadge variant={status.variant} label={status.label} />
                      </div>
                      <div className="dd-help">
                        {formatTime(run.started_at)} · 조립 r{run.revision_number ?? 1} · 뇌 v{run.brain_version ?? 1}
                        {run.duration_ms ? ` · ${(run.duration_ms / 1000).toFixed(2)}초` : ""}
                        {run.is_test_run ? " · 시험 실행" : ""}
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

              {/* Selected Run Step Timeline */}
              {selectedRun && (
                <section className="dd-card dd-stack" aria-label="실행 상세 흐름">
                  <div className="dd-row dd-row--between">
                    <div>
                      <h2 style={{ margin: 0, fontSize: 19 }}>
                        실행 상세 ({selectedRun.id})
                      </h2>
                      <div className="dd-help">
                        {formatTime(selectedRun.started_at)} · 조립 r{selectedRun.revision_number ?? 1} · 뇌 v
                        {selectedRun.brain_version ?? 1}
                      </div>
                    </div>
                    {(() => {
                      const targetAgent = agents.find((a) => a.id === selectedRun.agent_id);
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
                          <SafeMarkdown source={selectedRun.output_text} provenance="model" />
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
                              <StatusBadge variant={st.variant} label={st.label} />
                              {step.guard_verdict && (() => {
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
        <div className="dd-stack">
          {/* Pending Human Actions */}
          <section className="dd-card dd-stack">
            <div className="dd-row dd-row--between">
              <h2 style={{ margin: 0, fontSize: 19 }}>사람 확인을 기다리는 일</h2>
              <button type="button" className="dd-btn dd-btn--secondary dd-btn--sm" onClick={onGoApprovals}>
                승인함 열기
              </button>
            </div>
            {pendingApprovals.filter((a) => a.status === "pending").length === 0 ? (
              <p className="dd-card__desc">지금 기다리는 승인이 없어요.</p>
            ) : (
              pendingApprovals
                .filter((a) => a.status === "pending")
                .map((appr) => (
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
                ))
            )}
          </section>

          {/* Active Triggers & Watchers */}
          <section className="dd-card dd-stack">
            <h2 style={{ margin: 0, fontSize: 19 }}>예정·감시 중인 시작 블록</h2>
            {activeWatchers.length === 0 ? (
              <p className="dd-card__desc">현재 감시 중인 예약·트리거가 없어요.</p>
            ) : (
              activeWatchers.map((w, idx) => (
                <div
                  key={`${w.agent.id}-${idx}`}
                  className="dd-row dd-row--between"
                  style={{
                    padding: "var(--space-3) var(--space-4)",
                    borderRadius: "var(--radius-md)",
                    background: "var(--bg-sunken)",
                  }}
                >
                  <div className="dd-row">
                    <ClockIcon size={18} />
                    <div>
                      <strong>
                        {w.agent.name} · {w.triggerName}
                      </strong>
                      <div className="dd-help">
                        <ShieldIcon size={13} style={{ verticalAlign: "middle" }} /> 기본 가드 보호 중
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    className="dd-btn dd-btn--danger-outline dd-btn--sm"
                    onClick={() => void onEmergencyStop(w.agent)}
                  >
                    <StopCircleIcon size={15} /> 감시 즉시 멈춤
                  </button>
                </div>
              ))
            )}
          </section>
        </div>
      )}
    </div>
  );
}
