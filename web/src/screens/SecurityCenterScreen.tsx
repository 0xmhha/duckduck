// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState, type ChangeEvent, type FormEvent } from "react";
import {
  AlertTriangleIcon,
  CheckCircleIcon,
  LockIcon,
  PlusIcon,
  ShieldIcon,
  TrashIcon,
  XCircleIcon,
} from "../components/Icons";
import { OD121_PREVIEW_ACK_COPY } from "../components/SetupWizard";
import { StatusBadge, type BadgeVariant } from "../components/StatusBadge";
import { ReauthCancelledError } from "../lib/api";
import { formatGuardVerdict, formatSandboxMode, formatTime } from "../lib/format";
import type {
  AuditStatus,
  Connection,
  ConnectionDeleteResult,
  ConnectionTestResult,
  GuardEvent,
  KnowledgeDoc,
  MemoryItem,
  SandboxStatus,
  User,
} from "../lib/types";

const MAX_DOC_BYTES = 10 * 1024 * 1024; // 10 MiB

const CONNECTION_SCOPE_OPTIONS: Array<{
  id: "read_only" | "write" | "act_on_behalf";
  label: string;
  desc: string;
}> = [
  { id: "read_only", label: "읽기 전용 (read_only · 기본)", desc: "외부 서비스 데이터를 조회만 해요." },
  { id: "write", label: "쓰기 (write)", desc: "초안 작성·항목 기록 등 쓰기 작업을 허용해요." },
  { id: "act_on_behalf", label: "대신 행동하기 (act_on_behalf)", desc: "외부 발송·전송 등 대리 행동을 허용해요 (승인 필수)." },
];

const SCOPE_ORDER: Record<string, number> = {
  read_only: 1,
  write: 2,
  act_on_behalf: 3,
};

function formatConnectionStatus(status?: string): { label: string; variant: BadgeVariant } {
  switch ((status || "connected").toLowerCase()) {
    case "connected":
      return { label: "연결됨", variant: "success" };
    case "unverified":
      return { label: "미확인", variant: "info" };
    case "reconnect_required":
    case "expired":
      return { label: "다시 연결 필요", variant: "warning" };
    case "paused":
      return { label: "일시 중지됨", variant: "warning" };
    case "disconnecting":
      return { label: "연결 끊는 중", variant: "neutral" };
    case "revoked":
      return { label: "해제됨", variant: "danger" };
    default:
      return { label: status || "연결됨", variant: "neutral" };
  }
}

function formatScopeLabel(scope: string): string {
  switch (scope) {
    case "read_only":
      return "읽기 전용";
    case "write":
      return "쓰기";
    case "act_on_behalf":
      return "대신 행동하기";
    default:
      return scope;
  }
}

function parseConnScopes(conn: Connection): string[] {
  if (Array.isArray(conn.selected_scopes) && conn.selected_scopes.length > 0) {
    return conn.selected_scopes;
  }
  if (!conn.scope) return ["read_only"];
  const known = conn.scope
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s === "read_only" || s === "write" || s === "act_on_behalf");
  return known.length > 0 ? known : ["read_only"];
}

function isScopeWidened(before: string[], after: string[]): boolean {
  const prevSet = new Set(before);
  for (const s of after) {
    if (!prevSet.has(s)) return true;
  }
  const prevMax = Math.max(0, ...before.map((s) => SCOPE_ORDER[s] ?? 1));
  const nextMax = Math.max(0, ...after.map((s) => SCOPE_ORDER[s] ?? 1));
  return nextMax > prevMax;
}

export interface AddConnectionInput {
  service_name: string;
  host: string;
  auth_method?: "api_key" | "delegated_auth";
  scope: string;
  selected_scopes?: string[];
  secret_value: string;
  test_url?: string;
  preview_ack?: boolean;
}

export interface SecurityCenterScreenProps {
  user?: User;
  sandboxStatus: SandboxStatus;
  auditStatus: AuditStatus;
  guardEvents: GuardEvent[];
  connections: Connection[];
  knowledge: KnowledgeDoc[];
  memories: MemoryItem[];
  onGoSettings?: () => void;
  onVerifyAudit: () => Promise<AuditStatus>;
  onAddConnection: (input: AddConnectionInput) => Promise<void>;
  onTestConnection?: (connectionId: string) => Promise<ConnectionTestResult>;
  onUpdateConnection?: (
    connectionId: string,
    input: { selected_scopes?: string[]; resume?: boolean; isWidening?: boolean }
  ) => Promise<Connection | void>;
  onDeleteConnection: (connectionId: string, deleteMemories: boolean) => Promise<ConnectionDeleteResult | void>;
  onUploadKnowledge: (input: { filename: string; content: string }) => Promise<void>;
  onDeleteKnowledge: (docId: string) => Promise<void>;
  onUpdateMemory?: (memoryId: string, content: string) => Promise<void>;
  onDeleteMemory: (memoryId: string) => Promise<void>;
}

/**
 * UX-S-08 — Security Center (F-813, F-502, QA-17, QA-18, F-913/F-914)
 */
export function SecurityCenterScreen({
  user,
  sandboxStatus,
  auditStatus,
  guardEvents,
  connections,
  knowledge,
  memories,
  onGoSettings,
  onVerifyAudit,
  onAddConnection,
  onTestConnection,
  onUpdateConnection,
  onDeleteConnection,
  onUploadKnowledge,
  onDeleteKnowledge,
  onUpdateMemory,
  onDeleteMemory,
}: SecurityCenterScreenProps) {
  const [verifyingAudit, setVerifyingAudit] = useState(false);
  const [sectionError, setSectionError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [confirmDeleteKey, setConfirmDeleteKey] = useState<string | null>(null);

  // F-813 New Connection modal state
  const [connOpen, setConnOpen] = useState(false);
  const [connBusy, setConnBusy] = useState(false);
  const [connError, setConnError] = useState<string | null>(null);
  const [svcName, setSvcName] = useState("");
  const [host, setHost] = useState("");
  const [authMethod, setAuthMethod] = useState<"api_key" | "delegated_auth">("api_key");
  const [selectedScopes, setSelectedScopes] = useState<string[]>(["read_only"]);
  const [secretVal, setSecretVal] = useState("");
  const [testUrl, setTestUrl] = useState("");
  const [firstConnPreviewAck, setFirstConnPreviewAck] = useState(false);

  // F-813 Per-connection test feedback, scope editor, & disconnect dialog/summary
  const [connTestFeedback, setConnTestFeedback] = useState<Record<string, ConnectionTestResult>>({});
  const [editingScopeConnId, setEditingScopeConnId] = useState<string | null>(null);
  const [draftScopes, setDraftScopes] = useState<string[]>(["read_only"]);
  const [disconnectModalConn, setDisconnectModalConn] = useState<Connection | null>(null);
  const [cascadeDeleteMem, setCascadeDeleteMem] = useState(false);
  const [disconnectSummary, setDisconnectSummary] = useState<{
    serviceName: string;
    result: ConnectionDeleteResult;
  } | null>(null);

  // Knowledge upload state
  const [docFilename, setDocFilename] = useState("");
  const [docContent, setDocContent] = useState("");
  const [uploadingDoc, setUploadingDoc] = useState(false);

  // Memory filter & inline edit state (F-913 / F-914 / P1-15)
  const [memoryFilter, setMemoryFilter] = useState<"all" | "third_party">("all");
  const [editingMemoryId, setEditingMemoryId] = useState<string | null>(null);
  const [editMemoryContent, setEditMemoryContent] = useState("");

  const sandbox = formatSandboxMode(sandboxStatus.mode);
  const isNoIsolation =
    sandboxStatus.mode.toLowerCase().includes("no_isolation") ||
    sandboxStatus.mode.toLowerCase().includes("none") ||
    sandboxStatus.mode.toLowerCase().includes("disabled");

  const mfaMissing = Boolean(user && !user.mfa_enabled);
  const inRecoveryCooldown = Boolean(
    user?.recovery_cooldown_until && new Date(user.recovery_cooldown_until).getTime() > Date.now()
  );

  useEffect(() => {
    if (!connOpen && !disconnectModalConn) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape" && !connBusy && busyId === null) {
        e.preventDefault();
        setConnOpen(false);
        setConnError(null);
        setDisconnectModalConn(null);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [connOpen, disconnectModalConn, connBusy, busyId]);

  function toggleScopeInList(list: string[], scopeId: string): string[] {
    if (list.includes(scopeId)) {
      const next = list.filter((s) => s !== scopeId);
      return next.length > 0 ? next : ["read_only"];
    }
    return [...list, scopeId];
  }

  async function handleVerifyAudit() {
    setVerifyingAudit(true);
    setSectionError(null);
    try {
      await onVerifyAudit();
    } catch (err) {
      setSectionError(err instanceof Error ? err.message : "감사 해시 사슬 검증에 실패했어요.");
    } finally {
      setVerifyingAudit(false);
    }
  }

  async function handleAddConnection(e: FormEvent) {
    e.preventDefault();
    setConnError(null);
    if (!svcName.trim() || !host.trim()) {
      setConnError("서비스 이름과 호스트 도메인을 모두 입력해 주세요.");
      return;
    }
    if (!secretVal.trim()) {
      setConnError("비어 있지 않은 연결 키 또는 토큰을 입력해 주세요.");
      return;
    }
    if (connections.length === 0 && !firstConnPreviewAck) {
      setConnError("첫 외부 계정 연결 전 개발자 미리보기 안내 확인에 체크해 주세요.");
      return;
    }
    const scopes = selectedScopes.length > 0 ? selectedScopes : ["read_only"];
    setConnBusy(true);
    try {
      await onAddConnection({
        service_name: svcName.trim(),
        host: host.trim(),
        auth_method: authMethod,
        scope: scopes.join(", "),
        selected_scopes: scopes,
        secret_value: secretVal.trim(),
        test_url: testUrl.trim() || undefined,
        preview_ack: connections.length === 0 ? true : undefined,
      });
      setSvcName("");
      setHost("");
      setSecretVal("");
      setTestUrl("");
      setAuthMethod("api_key");
      setSelectedScopes(["read_only"]);
      setFirstConnPreviewAck(false);
      setConnOpen(false);
    } catch (err) {
      if (!(err instanceof ReauthCancelledError)) {
        setConnError(err instanceof Error ? err.message : "외부 계정 연결에 실패했어요.");
      }
    } finally {
      setConnBusy(false);
    }
  }

  async function handleTestConn(connId: string) {
    if (!onTestConnection) return;
    setBusyId(`test:${connId}`);
    setSectionError(null);
    try {
      const res = await onTestConnection(connId);
      setConnTestFeedback((prev) => ({ ...prev, [connId]: res }));
    } catch (err) {
      setSectionError(err instanceof Error ? err.message : "연결 시험을 실행하지 못했어요.");
    } finally {
      setBusyId(null);
    }
  }

  async function handleSaveScopes(conn: Connection) {
    if (!onUpdateConnection) return;
    const before = parseConnScopes(conn);
    const next = draftScopes.length > 0 ? draftScopes : ["read_only"];
    const widening = isScopeWidened(before, next);
    setBusyId(`scope:${conn.id}`);
    setSectionError(null);
    try {
      await onUpdateConnection(conn.id, { selected_scopes: next, isWidening: widening });
      setEditingScopeConnId(null);
    } catch (err) {
      if (!(err instanceof ReauthCancelledError)) {
        setSectionError(err instanceof Error ? err.message : "허용 범위를 변경하지 못했어요.");
      }
    } finally {
      setBusyId(null);
    }
  }

  async function handleResumeConn(conn: Connection) {
    if (!onUpdateConnection) return;
    setBusyId(`resume:${conn.id}`);
    setSectionError(null);
    try {
      await onUpdateConnection(conn.id, { resume: true });
    } catch (err) {
      if (!(err instanceof ReauthCancelledError)) {
        setSectionError(err instanceof Error ? err.message : "연결을 다시 켜지 못했어요.");
      }
    } finally {
      setBusyId(null);
    }
  }

  async function handleConfirmDisconnect() {
    if (!disconnectModalConn) return;
    const target = disconnectModalConn;
    setBusyId(`conn:${target.id}`);
    setSectionError(null);
    try {
      const res = await onDeleteConnection(target.id, cascadeDeleteMem);
      setDisconnectModalConn(null);
      if (res && typeof res === "object") {
        setDisconnectSummary({ serviceName: target.service_name, result: res });
      }
    } catch (err) {
      setSectionError(err instanceof Error ? err.message : "연결을 끊지 못했어요.");
    } finally {
      setBusyId(null);
    }
  }

  async function handleDocFilePick(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setSectionError(null);
    try {
      if (file.size > MAX_DOC_BYTES) {
        setSectionError("자료 파일은 10 MiB 이하만 올릴 수 있어요.");
        return;
      }
      const text = await file.text();
      setDocFilename(file.name);
      setDocContent(text);
    } catch (err) {
      setSectionError(err instanceof Error ? err.message : "파일을 읽지 못했어요.");
    } finally {
      e.target.value = "";
    }
  }

  async function handleUploadDoc(e: FormEvent) {
    e.preventDefault();
    if (!docFilename.trim() || !docContent.trim()) return;
    setUploadingDoc(true);
    setSectionError(null);
    try {
      await onUploadKnowledge({ filename: docFilename.trim(), content: docContent });
      setDocFilename("");
      setDocContent("");
    } catch (err) {
      setSectionError(err instanceof Error ? err.message : "자료를 올리지 못했어요.");
    } finally {
      setUploadingDoc(false);
    }
  }

  async function handleConfirmDeleteDoc(docId: string) {
    setBusyId(`doc:${docId}`);
    setSectionError(null);
    try {
      await onDeleteKnowledge(docId);
      setConfirmDeleteKey(null);
    } catch (err) {
      setSectionError(err instanceof Error ? err.message : "자료를 삭제하지 못했어요.");
    } finally {
      setBusyId(null);
    }
  }

  async function handleSaveMemoryEdit(memoryId: string) {
    if (!onUpdateMemory || !editMemoryContent.trim()) return;
    setBusyId(`mem-edit:${memoryId}`);
    setSectionError(null);
    try {
      await onUpdateMemory(memoryId, editMemoryContent.trim());
      setEditingMemoryId(null);
      setEditMemoryContent("");
    } catch (err) {
      setSectionError(err instanceof Error ? err.message : "기억을 수정하지 못했어요.");
    } finally {
      setBusyId(null);
    }
  }

  async function handleConfirmDeleteMemory(memoryId: string) {
    setBusyId(`mem:${memoryId}`);
    setSectionError(null);
    try {
      await onDeleteMemory(memoryId);
      setConfirmDeleteKey(null);
    } catch (err) {
      setSectionError(err instanceof Error ? err.message : "기억을 삭제하지 못했어요.");
    } finally {
      setBusyId(null);
    }
  }

  const visibleMemories =
    memoryFilter === "third_party" ? memories.filter((m) => m.subject === "third_party") : memories;

  return (
    <div className="dd-stack dd-stack--lg">
      <div className="dd-page-head" style={{ marginBottom: 0 }}>
        <div>
          <h1 className="dd-page-title">보안 센터</h1>
          <p className="dd-page-subtitle">
            가드가 막은 일, 격리 상태, 감사 기록 무결성, 연결된 계정, 자료와 기억을 한눈에 관리해요.
          </p>
        </div>
        <button
          type="button"
          className="dd-btn dd-btn--primary"
          onClick={() => void handleVerifyAudit()}
          disabled={verifyingAudit}
        >
          <ShieldIcon size={18} />
          <span>{verifyingAudit ? "해시 사슬 검증 중..." : "감사 해시 사슬 무결성 검증"}</span>
        </button>
      </div>

      {sectionError && (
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
          {sectionError}
        </div>
      )}

      {/* Top Protection Banner */}
      <section
        className="dd-card dd-row dd-row--between"
        style={{
          background: !auditStatus.valid
            ? "var(--status-danger-bg-subtle)"
            : isNoIsolation
              ? "var(--status-warning-bg-subtle)"
              : "var(--status-success-bg-subtle)",
          borderColor: !auditStatus.valid ? "var(--status-danger-text)" : "var(--border-default)",
        }}
      >
        <div className="dd-row">
          {!auditStatus.valid ? (
            <XCircleIcon size={24} style={{ color: "var(--status-danger-icon)" }} />
          ) : isNoIsolation ? (
            <AlertTriangleIcon size={24} style={{ color: "var(--status-warning-icon)" }} />
          ) : (
            <ShieldIcon size={24} style={{ color: "var(--status-success-icon)" }} />
          )}
          <div>
            <strong
              style={{
                color: !auditStatus.valid
                  ? "var(--status-danger-text)"
                  : isNoIsolation
                    ? "var(--status-warning-text)"
                    : "var(--status-success-text)",
                fontSize: 17,
              }}
            >
              {!auditStatus.valid
                ? "위험: 감사 로그 해시 사슬 무결성에 이상이 감지됐어요"
                : isNoIsolation
                  ? "주의: 샌드박스 격리가 꺼져 있어요 (격리 미활성)"
                  : "보호 중: 모든 에이전트에 기본 가드가 켜져 있어요"}
            </strong>
            <div className="dd-help">
              {!auditStatus.valid
                ? auditStatus.error || "감사 기록이 변경되었을 수 있어요. 즉시 시스템과 실행 기록을 점검해 주세요."
                : isNoIsolation
                  ? "기본 가드는 동작 중이지만 외부 플러그인·파일 격리가 꺼져 있어요. 신뢰된 작업에만 사용해 주세요."
                  : "연결 정보(비밀번호·키) 원문과 가려진 민감정보는 화면에 다시 보이지 않아요."}
            </div>
          </div>
        </div>
        <StatusBadge variant={sandbox.variant} label={`샌드박스: ${sandbox.label}`} icon="shield" />
      </section>

      {/* Sandbox + Hash-Chain Audit Cards */}
      <div className="dd-grid dd-grid--2">
        <section className="dd-card dd-stack dd-stack--sm">
          <div className="dd-row dd-row--between">
            <h2 style={{ margin: 0, fontSize: 18 }}>격리 실행 상태 (Sandbox)</h2>
            <StatusBadge variant={sandbox.variant} label={sandbox.label} icon="shield" />
          </div>
          <p className="dd-card__desc">{sandboxStatus.detail || sandbox.description}</p>
          <div className="dd-help dd-mono">mode: {sandboxStatus.mode}</div>
        </section>

        <section className="dd-card dd-stack dd-stack--sm">
          <div className="dd-row dd-row--between">
            <h2 style={{ margin: 0, fontSize: 18 }}>감사 로그 해시 사슬 (QA-17)</h2>
            <StatusBadge
              variant={auditStatus.valid ? "success" : "danger"}
              label={auditStatus.valid ? "무결성 통과" : "위변조 의심"}
              icon={auditStatus.valid ? "check" : "danger"}
            />
          </div>
          <div className="dd-help">
            누적 보안 기록: <strong>{auditStatus.total_entries}건</strong>
            {auditStatus.head_hash ? ` · 최신 해시 ${auditStatus.head_hash.slice(0, 14)}...` : ""}
          </div>
          {!auditStatus.valid && auditStatus.error && (
            <div role="alert" style={{ color: "var(--status-danger-text)", fontSize: 13, fontWeight: 600 }}>
              오류 상세: {auditStatus.error}
            </div>
          )}
          {auditStatus.last_verified_at && (
            <div className="dd-help">
              <CheckCircleIcon size={14} style={{ verticalAlign: "middle" }} /> 마지막 검증:{" "}
              {formatTime(auditStatus.last_verified_at)}
            </div>
          )}
        </section>
      </div>

      {/* Guard Block / Mask Events */}
      <section className="dd-card dd-stack">
        <h2 style={{ margin: 0, fontSize: 19 }}>가드가 막거나 가린 일 ({guardEvents.length}건)</h2>
        {guardEvents.length === 0 ? (
          <p className="dd-card__desc">최근 차단된 이벤트가 없어요.</p>
        ) : (
          <div className="dd-stack dd-stack--sm">
            {guardEvents.map((ev) => {
              const gv = formatGuardVerdict(ev.verdict);
              return (
                <div
                  key={ev.id}
                  className="dd-row dd-row--between"
                  style={{
                    padding: "var(--space-3) var(--space-4)",
                    borderRadius: "var(--radius-md)",
                    background: "var(--bg-sunken)",
                  }}
                >
                  <div className="dd-stack" style={{ gap: 2 }}>
                    <div className="dd-row" style={{ gap: 8 }}>
                      <StatusBadge
                        variant={gv.variant}
                        label={ev.verdict === "block" ? "차단됨" : ev.verdict === "mask" ? "가림 처리" : gv.label}
                        icon="shield"
                      />
                      <strong>{ev.agent_name || "에이전트"}</strong>
                      <span className="dd-help">
                        {ev.stage} · {ev.rule}
                      </span>
                    </div>
                    <div style={{ fontSize: 14 }}>{ev.summary}</div>
                    {ev.destination && <div className="dd-help">대상: {ev.destination}</div>}
                  </div>
                  <span className="dd-help">{formatTime(ev.created_at)}</span>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* External Connections (F-813 / OD-28) */}
      <section className="dd-card dd-stack" aria-labelledby="connections-heading">
        <div className="dd-row dd-row--between">
          <div>
            <h2 id="connections-heading" style={{ margin: 0, fontSize: 19 }}>
              연결된 외부 계정 ({connections.length})
            </h2>
            <p className="dd-help" style={{ margin: "2px 0 0" }}>
              연결 정보(API 키·위임 토큰)는 암호화 금고에 저장되며 화면에 다시 표시되지 않아요. 브라우저 세션 방식은 지원하지 않아요.
            </p>
          </div>
          <button
            type="button"
            className="dd-btn dd-btn--secondary dd-btn--sm"
            disabled={mfaMissing || inRecoveryCooldown}
            onClick={() => {
              setConnError(null);
              setSelectedScopes(["read_only"]);
              setAuthMethod("api_key");
              setFirstConnPreviewAck(false);
              setConnOpen(true);
            }}
          >
            <PlusIcon size={16} /> 외부 계정 연결
          </button>
        </div>

        {/* MFA Prerequisite Warning (F-813) */}
        {mfaMissing && (
          <div
            data-testid="connections-mfa-warning"
            className="dd-card dd-row dd-row--between"
            style={{
              padding: "var(--space-3) var(--space-4)",
              background: "var(--status-warning-bg-subtle)",
              color: "var(--status-warning-text)",
            }}
          >
            <div className="dd-row" style={{ gap: 8 }}>
              <AlertTriangleIcon size={18} />
              <span style={{ fontSize: 14, fontWeight: 600 }}>
                외부 계정을 연결하거나 일시 중지된 연결을 다시 켜려면 먼저 다중 인증(TOTP)을 켜야 해요.
              </span>
            </div>
            {onGoSettings && (
              <button type="button" className="dd-btn dd-btn--secondary dd-btn--sm" onClick={onGoSettings}>
                설정에서 다중 인증 켜기
              </button>
            )}
          </div>
        )}

        {/* Recovery Code 24h Cooldown Warning */}
        {inRecoveryCooldown && user?.recovery_cooldown_until && (
          <div
            className="dd-card"
            style={{
              padding: "var(--space-3) var(--space-4)",
              background: "var(--status-warning-bg-subtle)",
              color: "var(--status-warning-text)",
              fontSize: 14,
              fontWeight: 600,
            }}
          >
            복구 코드 로그인 보호 기간 중이에요 ({formatTime(user.recovery_cooldown_until)}까지 외부 계정 연결 추가·재개가 제한돼요).
          </div>
        )}

        {/* Post-disconnect summary (F-813) */}
        {disconnectSummary && (
          <div
            data-testid="connection-disconnect-summary"
            className="dd-card dd-card--sunken dd-stack dd-stack--sm"
            style={{ padding: "var(--space-4)" }}
          >
            <div className="dd-row dd-row--between">
              <strong>&quot;{disconnectSummary.serviceName}&quot; 연결을 끊었어요</strong>
              <button
                type="button"
                className="dd-btn dd-btn--ghost dd-btn--sm"
                onClick={() => setDisconnectSummary(null)}
              >
                닫기
              </button>
            </div>
            <div className="dd-help">
              동기화된 자료 삭제: <strong>{disconnectSummary.result.deleted_docs}건</strong> · 기억 삭제:{" "}
              <strong>{disconnectSummary.result.deleted_memories}건</strong>
            </div>
            {disconnectSummary.result.retained_notice && (
              <div className="dd-help">{disconnectSummary.result.retained_notice}</div>
            )}
            {disconnectSummary.result.manual_revoke_notice && (
              <div
                style={{
                  padding: "var(--space-2) var(--space-3)",
                  borderRadius: "var(--radius-sm)",
                  background: "var(--status-warning-bg-subtle)",
                  color: "var(--status-warning-text)",
                  fontSize: 13,
                  fontWeight: 600,
                }}
              >
                직접 해제 안내: {disconnectSummary.result.manual_revoke_notice}
              </div>
            )}
          </div>
        )}

        {connections.length === 0 ? (
          <p className="dd-card__desc">아직 연결된 외부 계정이 없어요.</p>
        ) : (
          <div className="dd-stack dd-stack--sm">
            {connections.map((conn) => {
              const st = formatConnectionStatus(conn.status);
              const scopes = parseConnScopes(conn);
              const testRes = connTestFeedback[conn.id];
              const isEditingScopes = editingScopeConnId === conn.id;
              const isPaused = (conn.status || "").toLowerCase() === "paused";
              const willWiden = isEditingScopes && isScopeWidened(scopes, draftScopes);

              return (
                <div
                  key={conn.id}
                  className="dd-card dd-card--sunken dd-stack dd-stack--sm"
                  style={{ padding: "var(--space-3) var(--space-4)" }}
                >
                  <div className="dd-row dd-row--between" style={{ alignItems: "flex-start" }}>
                    <div className="dd-stack" style={{ gap: 4 }}>
                      <div className="dd-row" style={{ gap: 8, flexWrap: "wrap" }}>
                        <strong>{conn.service_name}</strong>
                        <StatusBadge variant={st.variant} label={st.label} icon="lock" />
                        <StatusBadge
                          variant="neutral"
                          label={conn.auth_method === "delegated_auth" ? "위임 인증 (OAuth)" : "API 키"}
                        />
                      </div>
                      <div className="dd-help">
                        호스트: <code className="dd-mono">{conn.host}</code> · 허용 범위:{" "}
                        {scopes.map(formatScopeLabel).join(", ")} · 비밀번호/키: [보이지 않음]
                      </div>
                      {(conn.last_tested_at || conn.token_expires_at) && (
                        <div className="dd-help">
                          {conn.last_tested_at ? `최근 시험: ${formatTime(conn.last_tested_at)}` : ""}
                          {conn.last_tested_at && conn.token_expires_at ? " · " : ""}
                          {conn.token_expires_at ? `토큰 만료: ${formatTime(conn.token_expires_at)}` : ""}
                        </div>
                      )}
                      {conn.last_test_error && !testRes && (
                        <div style={{ color: "var(--status-danger-text)", fontSize: 13, fontWeight: 600 }}>
                          최근 시험 오류: {conn.last_test_error}
                        </div>
                      )}
                      {testRes && (
                        <div
                          role="status"
                          style={{
                            fontSize: 13,
                            fontWeight: 600,
                            color: testRes.ok ? "var(--status-success-text)" : "var(--status-danger-text)",
                          }}
                        >
                          {testRes.ok
                            ? `연결 시험 통과 (HTTP ${testRes.status_code} · TLS ${testRes.tls_verified ? "검증됨" : "미검증"} · ${testRes.latency_ms}ms)`
                            : testRes.error_summary || `연결 시험 실패 (HTTP ${testRes.status_code || "오류"})`}
                        </div>
                      )}
                    </div>

                    <div className="dd-row" style={{ gap: 6, flexWrap: "wrap" }}>
                      {onTestConnection && (
                        <button
                          type="button"
                          className="dd-btn dd-btn--secondary dd-btn--sm"
                          onClick={() => void handleTestConn(conn.id)}
                          disabled={busyId !== null}
                        >
                          {busyId === `test:${conn.id}` ? "시험 중..." : "연결 시험"}
                        </button>
                      )}
                      {onUpdateConnection && isPaused && (
                        <button
                          type="button"
                          className="dd-btn dd-btn--primary dd-btn--sm"
                          onClick={() => void handleResumeConn(conn)}
                          disabled={busyId !== null || mfaMissing || inRecoveryCooldown}
                        >
                          {busyId === `resume:${conn.id}` ? "켜는 중..." : "다시 켜기"}
                        </button>
                      )}
                      {onUpdateConnection && (
                        <button
                          type="button"
                          className="dd-btn dd-btn--secondary dd-btn--sm"
                          onClick={() => {
                            if (isEditingScopes) {
                              setEditingScopeConnId(null);
                            } else {
                              setEditingScopeConnId(conn.id);
                              setDraftScopes(scopes);
                            }
                          }}
                          disabled={busyId !== null}
                        >
                          {isEditingScopes ? "범위 닫기" : "범위 변경"}
                        </button>
                      )}
                      <button
                        type="button"
                        className="dd-btn dd-btn--danger-outline dd-btn--sm"
                        onClick={() => {
                          setCascadeDeleteMem(false);
                          setDisconnectModalConn(conn);
                        }}
                        disabled={busyId !== null}
                      >
                        <TrashIcon size={15} /> 연결 끊기
                      </button>
                    </div>
                  </div>

                  {/* Scope Narrow/Widen Editor */}
                  {isEditingScopes && (
                    <div
                      className="dd-card dd-stack dd-stack--sm"
                      style={{ padding: "var(--space-3) var(--space-4)", background: "var(--bg-surface)" }}
                    >
                      <strong style={{ fontSize: 14 }}>허용 범위 조정</strong>
                      {CONNECTION_SCOPE_OPTIONS.map((opt) => (
                        <label
                          key={opt.id}
                          style={{ display: "flex", alignItems: "flex-start", gap: 8, fontSize: 14, cursor: "pointer" }}
                        >
                          <input
                            type="checkbox"
                            checked={draftScopes.includes(opt.id)}
                            onChange={() => setDraftScopes((prev) => toggleScopeInList(prev, opt.id))}
                            style={{ width: 18, height: 18, marginTop: 2, accentColor: "var(--color-primary-600)" }}
                          />
                          <span>
                            <strong>{opt.label}</strong> — <span className="dd-help">{opt.desc}</span>
                          </span>
                        </label>
                      ))}
                      <div className="dd-row dd-row--between">
                        <span className="dd-help">
                          {willWiden
                            ? "범위를 넓히려면 본인 재확인이 필요해요."
                            : "범위를 좁히는 변경은 재확인 없이 바로 적용돼요."}
                        </span>
                        <div className="dd-row" style={{ gap: 6 }}>
                          <button
                            type="button"
                            className="dd-btn dd-btn--ghost dd-btn--sm"
                            onClick={() => setEditingScopeConnId(null)}
                          >
                            취소
                          </button>
                          <button
                            type="button"
                            className="dd-btn dd-btn--primary dd-btn--sm"
                            onClick={() => void handleSaveScopes(conn)}
                            disabled={busyId === `scope:${conn.id}`}
                          >
                            {busyId === `scope:${conn.id}` ? "적용 중..." : "범위 저장"}
                          </button>
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Knowledge Documents (QA-18 Immediate Physical Delete) */}
      <section className="dd-card dd-stack">
        <div>
          <h2 style={{ margin: 0, fontSize: 19 }}>자료실 ({knowledge.length})</h2>
          <p className="dd-help" style={{ margin: "2px 0 0" }}>
            올린 자료는 항상 &quot;외부 자료(external)&quot;로 표시되어 지시 권한을 갖지 않아요. 삭제하면 색인까지 즉시 완전히 지워져요.
          </p>
        </div>

        <form onSubmit={handleUploadDoc} className="dd-stack dd-stack--sm">
          <div className="dd-row">
            <input
              type="text"
              className="dd-input"
              style={{ flex: 1 }}
              placeholder="자료 파일 이름 (예: 프로젝트_규칙.md)"
              aria-label="자료 파일 이름"
              value={docFilename}
              onChange={(e) => setDocFilename(e.target.value)}
            />
            <label className="dd-btn dd-btn--secondary dd-btn--sm" style={{ cursor: "pointer" }}>
              파일에서 불러오기
              <input
                type="file"
                accept=".txt,.md,.csv,.json"
                onChange={(e) => void handleDocFilePick(e)}
                style={{ display: "none" }}
              />
            </label>
            <button
              type="submit"
              className="dd-btn dd-btn--secondary"
              disabled={uploadingDoc || !docFilename.trim() || !docContent.trim()}
            >
              {uploadingDoc ? "올리는 중..." : "자료 올리기"}
            </button>
          </div>
          <textarea
            className="dd-textarea"
            style={{ minHeight: 80 }}
            placeholder="에이전트가 참고할 자료 본문을 붙여 넣거나 위에서 파일을 선택하세요"
            aria-label="자료 내용"
            value={docContent}
            onChange={(e) => setDocContent(e.target.value)}
          />
        </form>

        {knowledge.length > 0 && (
          <div className="dd-stack dd-stack--sm">
            {knowledge.map((doc) => {
              const delKey = `doc:${doc.id}`;
              const confirming = confirmDeleteKey === delKey;
              return (
                <div
                  key={doc.id}
                  className="dd-row dd-row--between"
                  style={{
                    padding: "var(--space-3) var(--space-4)",
                    borderRadius: "var(--radius-md)",
                    background: "var(--bg-sunken)",
                  }}
                >
                  <div>
                    <div className="dd-row" style={{ gap: 8 }}>
                      <strong>{doc.filename}</strong>
                      <StatusBadge variant="neutral" label={`출처: ${doc.provenance || "external"}`} icon="lock" />
                    </div>
                    <div className="dd-help">
                      올린 시각: {formatTime(doc.created_at)}
                      {doc.chunk_count ? ` · 색인 조각 ${doc.chunk_count}개` : ""}
                    </div>
                  </div>
                  {confirming ? (
                    <div className="dd-row" style={{ gap: 6 }}>
                      <button
                        type="button"
                        className="dd-btn dd-btn--ghost dd-btn--sm"
                        onClick={() => setConfirmDeleteKey(null)}
                        disabled={busyId === delKey}
                      >
                        취소
                      </button>
                      <button
                        type="button"
                        className="dd-btn dd-btn--danger dd-btn--sm"
                        onClick={() => void handleConfirmDeleteDoc(doc.id)}
                        disabled={busyId === delKey}
                      >
                        {busyId === delKey ? "삭제 중..." : "완전 삭제 확인"}
                      </button>
                    </div>
                  ) : (
                    <button
                      type="button"
                      className="dd-btn dd-btn--danger-outline dd-btn--sm"
                      onClick={() => setConfirmDeleteKey(delKey)}
                      disabled={busyId !== null}
                    >
                      <TrashIcon size={15} /> 즉시 삭제
                    </button>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Agent Memories (F-913, F-914 + Inline Memory Edit P1-15) */}
      <section className="dd-card dd-stack">
        <div className="dd-row dd-row--between">
          <div>
            <h2 style={{ margin: 0, fontSize: 19 }}>에이전트 기억 ({memories.length})</h2>
            <p className="dd-help" style={{ margin: "2px 0 0" }}>
              대화에서 &quot;이거 잊어줘&quot;라고 말하거나 여기서 직접 고치고 바로 잊게 할 수 있어요.
            </p>
          </div>
          <div className="dd-row">
            <button
              type="button"
              className={`dd-btn ${memoryFilter === "all" ? "dd-btn--secondary" : "dd-btn--ghost"} dd-btn--sm`}
              onClick={() => setMemoryFilter("all")}
            >
              전체
            </button>
            <button
              type="button"
              className={`dd-btn ${memoryFilter === "third_party" ? "dd-btn--secondary" : "dd-btn--ghost"} dd-btn--sm`}
              onClick={() => setMemoryFilter("third_party")}
            >
              제3자 개인정보만
            </button>
          </div>
        </div>

        {visibleMemories.length === 0 ? (
          <p className="dd-card__desc">저장된 기억이 없어요.</p>
        ) : (
          <div className="dd-stack dd-stack--sm">
            {visibleMemories.map((mem) => {
              const delKey = `mem:${mem.id}`;
              const editKey = `mem-edit:${mem.id}`;
              const isEditing = editingMemoryId === mem.id;
              const confirming = confirmDeleteKey === delKey;

              return (
                <div
                  key={mem.id}
                  className="dd-row dd-row--between"
                  style={{
                    padding: "var(--space-3) var(--space-4)",
                    borderRadius: "var(--radius-md)",
                    background: "var(--bg-sunken)",
                    alignItems: "flex-start",
                  }}
                >
                  <div className="dd-stack" style={{ gap: 6, flex: 1 }}>
                    <div className="dd-row" style={{ gap: 6 }}>
                      {mem.agent_name && <strong>{mem.agent_name}</strong>}
                      {mem.subject === "third_party" && (
                        <StatusBadge variant="warning" label="제3자 개인정보" icon="shield" />
                      )}
                      <StatusBadge variant="neutral" label={`출처: ${mem.provenance || "owner"}`} />
                    </div>
                    {isEditing ? (
                      <div className="dd-row" style={{ gap: 8 }}>
                        <input
                          type="text"
                          className="dd-input"
                          style={{ flex: 1 }}
                          aria-label="기억 내용 수정"
                          value={editMemoryContent}
                          onChange={(e) => setEditMemoryContent(e.target.value)}
                        />
                        <button
                          type="button"
                          className="dd-btn dd-btn--primary dd-btn--sm"
                          onClick={() => void handleSaveMemoryEdit(mem.id)}
                          disabled={busyId === editKey || !editMemoryContent.trim()}
                        >
                          {busyId === editKey ? "저장 중..." : "저장"}
                        </button>
                        <button
                          type="button"
                          className="dd-btn dd-btn--ghost dd-btn--sm"
                          onClick={() => {
                            setEditingMemoryId(null);
                            setEditMemoryContent("");
                          }}
                          disabled={busyId === editKey}
                        >
                          취소
                        </button>
                      </div>
                    ) : (
                      <div style={{ fontSize: 15 }}>{mem.content}</div>
                    )}
                    <div className="dd-help">
                      기록 시각: {formatTime(mem.created_at)}
                      {mem.expires_at ? ` · 만료 예정: ${formatTime(mem.expires_at)}` : ""}
                    </div>
                  </div>
                  {!isEditing && (
                    <div className="dd-row" style={{ gap: 6 }}>
                      {onUpdateMemory && (
                        <button
                          type="button"
                          className="dd-btn dd-btn--secondary dd-btn--sm"
                          onClick={() => {
                            setEditingMemoryId(mem.id);
                            setEditMemoryContent(mem.content);
                            setConfirmDeleteKey(null);
                          }}
                          disabled={busyId !== null}
                        >
                          수정
                        </button>
                      )}
                      {confirming ? (
                        <>
                          <button
                            type="button"
                            className="dd-btn dd-btn--ghost dd-btn--sm"
                            onClick={() => setConfirmDeleteKey(null)}
                            disabled={busyId === delKey}
                          >
                            취소
                          </button>
                          <button
                            type="button"
                            className="dd-btn dd-btn--danger dd-btn--sm"
                            onClick={() => void handleConfirmDeleteMemory(mem.id)}
                            disabled={busyId === delKey}
                          >
                            {busyId === delKey ? "잊는 중..." : "잊기 확인"}
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          className="dd-btn dd-btn--danger-outline dd-btn--sm"
                          onClick={() => setConfirmDeleteKey(delKey)}
                          disabled={busyId !== null}
                        >
                          <TrashIcon size={15} /> 잊기
                        </button>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Add External Connection Modal (F-813) */}
      {connOpen && (
        <div className="dd-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="add-conn-title">
          <div className="dd-modal dd-stack">
            <h2 id="add-conn-title" style={{ margin: 0, fontSize: 20 }}>
              외부 계정 연결 추가
            </h2>
            <p className="dd-help" style={{ margin: 0 }}>
              <LockIcon size={14} style={{ verticalAlign: "middle" }} /> 입력한 비밀 값은 암호화 금고에 저장되고 이후
              화면에는 보이지 않아요. 연결 추가 시 본인 재확인을 거쳐요.
            </p>
            <form onSubmit={handleAddConnection} className="dd-stack">
              <div className="dd-field">
                <label htmlFor="conn-service" className="dd-label">
                  서비스 이름
                </label>
                <input
                  id="conn-service"
                  type="text"
                  className="dd-input"
                  placeholder="예: 업무 메일"
                  value={svcName}
                  onChange={(e) => setSvcName(e.target.value)}
                  required
                />
              </div>

              <div className="dd-field">
                <label htmlFor="conn-host" className="dd-label">
                  호스트 도메인
                </label>
                <input
                  id="conn-host"
                  type="text"
                  className="dd-input"
                  placeholder="예: api.example.com"
                  value={host}
                  onChange={(e) => setHost(e.target.value)}
                  required
                />
              </div>

              <div className="dd-field">
                <label htmlFor="conn-auth-method" className="dd-label">
                  인증 방식
                </label>
                <select
                  id="conn-auth-method"
                  className="dd-select"
                  value={authMethod}
                  onChange={(e) => setAuthMethod(e.target.value as "api_key" | "delegated_auth")}
                >
                  <option value="api_key">API 키 (api_key)</option>
                  <option value="delegated_auth">위임 인증 (OAuth · delegated_auth)</option>
                </select>
                <span className="dd-help">
                  브라우저 세션(쿠키·대리 로그인) 방식은 보안 정책상 지원하지 않아요.
                </span>
              </div>

              <fieldset
                className="dd-card dd-card--sunken dd-stack dd-stack--sm"
                style={{ padding: "var(--space-3) var(--space-4)", border: "1px solid var(--border-default)", margin: 0 }}
              >
                <legend style={{ fontWeight: 700, fontSize: 14, padding: "0 4px" }}>
                  허용 범위 (가장 좁은 읽기 전용이 기본이에요)
                </legend>
                {CONNECTION_SCOPE_OPTIONS.map((opt) => (
                  <label
                    key={opt.id}
                    style={{ display: "flex", alignItems: "flex-start", gap: 8, fontSize: 14, cursor: "pointer" }}
                  >
                    <input
                      type="checkbox"
                      checked={selectedScopes.includes(opt.id)}
                      onChange={() => setSelectedScopes((prev) => toggleScopeInList(prev, opt.id))}
                      style={{ width: 18, height: 18, marginTop: 2, accentColor: "var(--color-primary-600)" }}
                    />
                    <span>
                      <strong>{opt.label}</strong>
                      <div className="dd-help">{opt.desc}</div>
                    </span>
                  </label>
                ))}
              </fieldset>

              <div className="dd-field">
                <label htmlFor="conn-secret" className="dd-label">
                  {authMethod === "delegated_auth" ? "위임 인증 토큰 (OAuth Access Token)" : "연결 키 / API 토큰"}
                </label>
                <input
                  id="conn-secret"
                  type="password"
                  className="dd-input"
                  placeholder="비어 있지 않은 비밀 토큰을 입력하세요"
                  value={secretVal}
                  onChange={(e) => setSecretVal(e.target.value)}
                  autoComplete="off"
                  required
                />
              </div>

              <div className="dd-field">
                <label htmlFor="conn-test-url" className="dd-label">
                  연결 시험 URL (선택 · HTTPS)
                </label>
                <input
                  id="conn-test-url"
                  type="url"
                  className="dd-input"
                  placeholder="https://api.example.com/health"
                  value={testUrl}
                  onChange={(e) => setTestUrl(e.target.value)}
                />
              </div>

              {connections.length === 0 && (
                <label style={{ display: "flex", alignItems: "flex-start", gap: 10, fontSize: 14, cursor: "pointer" }}>
                  <input
                    id="conn-first-preview-ack"
                    type="checkbox"
                    checked={firstConnPreviewAck}
                    onChange={(e) => setFirstConnPreviewAck(e.target.checked)}
                    style={{ width: 18, height: 18, marginTop: 2, accentColor: "var(--color-primary-600)" }}
                  />
                  <span>{OD121_PREVIEW_ACK_COPY}</span>
                </label>
              )}

              {connError && (
                <p role="alert" style={{ margin: 0, color: "var(--status-danger-text)", fontSize: 14, fontWeight: 600 }}>
                  {connError}
                </p>
              )}

              <div className="dd-row" style={{ justifyContent: "flex-end" }}>
                <button
                  type="button"
                  className="dd-btn dd-btn--secondary"
                  onClick={() => {
                    setConnOpen(false);
                    setConnError(null);
                  }}
                  disabled={connBusy}
                >
                  취소
                </button>
                <button type="submit" className="dd-btn dd-btn--primary" disabled={connBusy}>
                  {connBusy ? "연결 중..." : "본인 확인하고 안전하게 연결하기"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Upgraded Disconnect Dialog (F-813 / OD-28) */}
      {disconnectModalConn && (
        <div className="dd-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="disconnect-conn-title">
          <div className="dd-modal dd-stack">
            <h2 id="disconnect-conn-title" style={{ margin: 0, fontSize: 20 }}>
              &quot;{disconnectModalConn.service_name}&quot; 연결을 끊을까요?
            </h2>

            <div className="dd-card dd-card--sunken dd-stack dd-stack--sm" style={{ padding: "var(--space-4)" }}>
              <div style={{ fontSize: 14 }}>
                <strong>자동으로 지워지는 항목</strong>
                <div className="dd-help" style={{ marginTop: 2 }}>
                  저장된 API 키·토큰과 이 연결에서 동기화된 외부 자료는 즉시 자동으로 삭제돼요.
                </div>
              </div>
              <label style={{ display: "flex", alignItems: "flex-start", gap: 8, fontSize: 14, cursor: "pointer" }}>
                <input
                  id="disconnect-delete-memories"
                  type="checkbox"
                  checked={cascadeDeleteMem}
                  onChange={(e) => setCascadeDeleteMem(e.target.checked)}
                  style={{ width: 18, height: 18, marginTop: 2, accentColor: "var(--color-primary-600)" }}
                />
                <span>이 외부 계정에서 쌓인 에이전트 기억도 함께 지우기 (OD-28)</span>
              </label>
              <div className="dd-help">
                연결을 끊은 뒤에도 외부 서비스({disconnectModalConn.host}) 쪽에서 직접 토큰·앱 권한을 폐기해야 완전히
                해제되는 경우가 있어요.
              </div>
            </div>

            <div className="dd-row" style={{ justifyContent: "flex-end" }}>
              <button
                type="button"
                className="dd-btn dd-btn--secondary"
                onClick={() => setDisconnectModalConn(null)}
                disabled={busyId === `conn:${disconnectModalConn.id}`}
              >
                취소
              </button>
              <button
                type="button"
                className="dd-btn dd-btn--danger"
                onClick={() => void handleConfirmDisconnect()}
                disabled={busyId === `conn:${disconnectModalConn.id}`}
              >
                {busyId === `conn:${disconnectModalConn.id}` ? "끊는 중..." : "연결 끊기 확인"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
