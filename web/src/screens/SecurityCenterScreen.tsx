// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState, type ChangeEvent, type FormEvent } from "react";
import { AlertTriangleIcon, CheckCircleIcon, LockIcon, PlusIcon, ShieldIcon, TrashIcon, XCircleIcon } from "../components/Icons";
import { StatusBadge } from "../components/StatusBadge";
import { formatGuardVerdict, formatSandboxMode, formatTime } from "../lib/format";
import type {
  AuditStatus,
  Connection,
  GuardEvent,
  KnowledgeDoc,
  MemoryItem,
  SandboxStatus,
} from "../lib/types";

const MAX_DOC_BYTES = 10 * 1024 * 1024; // 10 MiB

export interface SecurityCenterScreenProps {
  sandboxStatus: SandboxStatus;
  auditStatus: AuditStatus;
  guardEvents: GuardEvent[];
  connections: Connection[];
  knowledge: KnowledgeDoc[];
  memories: MemoryItem[];
  onVerifyAudit: () => Promise<AuditStatus>;
  onAddConnection: (input: {
    service_name: string;
    host: string;
    scope: string;
    secret_value: string;
  }) => Promise<void>;
  onDeleteConnection: (connectionId: string, deleteMemories: boolean) => Promise<void>;
  onUploadKnowledge: (input: { filename: string; content: string }) => Promise<void>;
  onDeleteKnowledge: (docId: string) => Promise<void>;
  onUpdateMemory?: (memoryId: string, content: string) => Promise<void>;
  onDeleteMemory: (memoryId: string) => Promise<void>;
}

/**
 * UX-S-08 — Security Center (restored for M0 per OD-164)
 * - Guard Block/Mask Event Log
 * - Sandbox Isolation Status (F-502, OD-166)
 * - 1-Click Hash-Chain Audit Integrity Verifier (QA-17)
 * - External Connections & Scope Control (OD-28)
 * - Knowledge Documents (external provenance + immediate physical delete QA-18)
 * - Agent Memories (incl. third_party filter & instant forget F-913/F-914)
 */
export function SecurityCenterScreen({
  sandboxStatus,
  auditStatus,
  guardEvents,
  connections,
  knowledge,
  memories,
  onVerifyAudit,
  onAddConnection,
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

  // New Connection modal state
  const [connOpen, setConnOpen] = useState(false);
  const [connBusy, setConnBusy] = useState(false);
  const [connError, setConnError] = useState<string | null>(null);
  const [svcName, setSvcName] = useState("");
  const [host, setHost] = useState("");
  const [scope, setScope] = useState("읽기 전용");
  const [secretVal, setSecretVal] = useState("");
  const [cascadeDeleteMem, setCascadeDeleteMem] = useState(true);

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

  useEffect(() => {
    if (!connOpen) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape" && !connBusy) {
        e.preventDefault();
        setConnOpen(false);
        setConnError(null);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [connOpen, connBusy]);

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
    if (!svcName.trim() || !host.trim() || !secretVal.trim()) return;
    setConnBusy(true);
    setConnError(null);
    try {
      await onAddConnection({
        service_name: svcName.trim(),
        host: host.trim(),
        scope: scope.trim() || "읽기 전용",
        secret_value: secretVal,
      });
      setSvcName("");
      setHost("");
      setSecretVal("");
      setConnOpen(false);
    } catch (err) {
      setConnError(err instanceof Error ? err.message : "외부 계정 연결에 실패했어요.");
    } finally {
      setConnBusy(false);
    }
  }

  async function handleConfirmDeleteConnection(connId: string) {
    setBusyId(`conn:${connId}`);
    setSectionError(null);
    try {
      await onDeleteConnection(connId, cascadeDeleteMem);
      setConfirmDeleteKey(null);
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
    memoryFilter === "third_party"
      ? memories.filter((m) => m.subject === "third_party")
      : memories;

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

      {/* Top Protection Banner — honestly reflects audit tamper or no_isolation (P1-15) */}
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

      {/* External Connections (OD-28) */}
      <section className="dd-card dd-stack">
        <div className="dd-row dd-row--between">
          <div>
            <h2 style={{ margin: 0, fontSize: 19 }}>연결된 외부 계정 ({connections.length})</h2>
            <p className="dd-help" style={{ margin: "2px 0 0" }}>
              연결 정보(API 키·토큰)는 금고에 암호화 저장되며 화면에 다시 표시되지 않아요.
            </p>
          </div>
          <button
            type="button"
            className="dd-btn dd-btn--secondary dd-btn--sm"
            onClick={() => {
              setConnError(null);
              setConnOpen(true);
            }}
          >
            <PlusIcon size={16} /> 외부 계정 연결
          </button>
        </div>

        <label style={{ display: "inline-flex", alignItems: "center", gap: 8, fontSize: 14 }}>
          <input
            type="checkbox"
            checked={cascadeDeleteMem}
            onChange={(e) => setCascadeDeleteMem(e.target.checked)}
            style={{ width: 18, height: 18, accentColor: "var(--color-primary-600)" }}
          />
          <span>연결을 끊을 때 이 계정에서 쌓인 기억도 함께 지우기 (OD-28)</span>
        </label>

        {connections.length === 0 ? (
          <p className="dd-card__desc">아직 연결된 외부 계정이 없어요.</p>
        ) : (
          <div className="dd-stack dd-stack--sm">
            {connections.map((conn) => {
              const delKey = `conn:${conn.id}`;
              const confirming = confirmDeleteKey === delKey;
              return (
                <div
                  key={conn.id}
                  className="dd-row dd-row--between"
                  style={{
                    padding: "var(--space-3) var(--space-4)",
                    borderRadius: "var(--radius-md)",
                    background: "var(--bg-sunken)",
                  }}
                >
                  <div>
                    <div className="dd-row" style={{ gap: 8 }}>
                      <strong>{conn.service_name}</strong>
                      <StatusBadge variant="success" label="연결됨" icon="lock" />
                    </div>
                    <div className="dd-help">
                      호스트: {conn.host} · 허용 범위: {conn.scope} · 비밀번호/키: [보이지 않음]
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
                        onClick={() => void handleConfirmDeleteConnection(conn.id)}
                        disabled={busyId === delKey}
                      >
                        {busyId === delKey ? "끊는 중..." : "연결 끊기 확인"}
                      </button>
                    </div>
                  ) : (
                    <button
                      type="button"
                      className="dd-btn dd-btn--danger-outline dd-btn--sm"
                      onClick={() => setConfirmDeleteKey(delKey)}
                      disabled={busyId !== null}
                    >
                      <TrashIcon size={15} /> 연결 끊기
                    </button>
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

      {/* Add External Connection Modal */}
      {connOpen && (
        <div className="dd-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="add-conn-title">
          <div className="dd-modal dd-stack">
            <h2 id="add-conn-title" style={{ margin: 0, fontSize: 20 }}>
              외부 계정 연결 추가
            </h2>
            <p className="dd-help" style={{ margin: 0 }}>
              <LockIcon size={14} style={{ verticalAlign: "middle" }} /> 입력한 비밀 값은 암호화 금고에 저장되고 이후 화면에는 보이지 않아요.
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
                <label htmlFor="conn-scope" className="dd-label">
                  허용 범위
                </label>
                <input
                  id="conn-scope"
                  type="text"
                  className="dd-input"
                  value={scope}
                  onChange={(e) => setScope(e.target.value)}
                />
              </div>
              <div className="dd-field">
                <label htmlFor="conn-secret" className="dd-label">
                  연결 키 / 토큰
                </label>
                <input
                  id="conn-secret"
                  type="password"
                  className="dd-input"
                  placeholder="비밀 토큰을 입력하세요"
                  value={secretVal}
                  onChange={(e) => setSecretVal(e.target.value)}
                  required
                />
              </div>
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
                  {connBusy ? "연결 중..." : "안전하게 연결하기"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
