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
import { ApiError, ReauthCancelledError } from "../lib/api";
import { formatGuardVerdict, formatSandboxMode, formatTime } from "../lib/format";
import type {
  Agent,
  Approval,
  AuditStatus,
  Connection,
  ConnectionDeleteResult,
  ConnectionDisconnectPreview,
  ConnectionTestResult,
  GuardEvent,
  KnowledgeDoc,
  MarketPlugin,
  MemoryItem,
  SandboxRecord,
  SandboxStatus,
  User,
} from "../lib/types";

const MAX_DOC_BYTES = 25 * 1024 * 1024; // 25 MiB (F-901)
const BINARY_DOC_EXTS = [".pdf", ".docx", ".xlsx"];

function bufferToBase64(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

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

export interface UploadKnowledgeInput {
  filename: string;
  content?: string;
  content_base64?: string;
  agent_ids?: string[];
  confirm_dc3?: boolean;
}

export interface SecurityCenterScreenProps {
  user?: User;
  agents?: Agent[];
  pendingApprovals?: Approval[];
  installedPlugins?: MarketPlugin[];
  sandboxStatus: SandboxStatus;
  sandboxRecords?: SandboxRecord[];
  auditStatus: AuditStatus;
  guardEvents: GuardEvent[];
  connections: Connection[];
  knowledge: KnowledgeDoc[];
  memories: MemoryItem[];
  onGoSettings?: () => void;
  onGoApprovals?: () => void;
  onOpenRunTimeline?: (agentId?: string, runId?: string) => void;
  onVerifyAudit: () => Promise<AuditStatus>;
  onRecheckSandbox?: () => Promise<SandboxStatus>;
  onLoadSandboxRecords?: () => Promise<SandboxRecord[]>;
  onRevokePluginConsent?: (agentId: string, pluginId: string) => Promise<void>;
  onAddConnection: (input: AddConnectionInput) => Promise<void>;
  onTestConnection?: (connectionId: string) => Promise<ConnectionTestResult>;
  onUpdateConnection?: (
    connectionId: string,
    input: { selected_scopes?: string[]; resume?: boolean; isWidening?: boolean }
  ) => Promise<Connection | void>;
  onGetConnectionDisconnectPreview?: (connectionId: string) => Promise<ConnectionDisconnectPreview>;
  onDeleteConnection: (connectionId: string, deleteMemories: boolean) => Promise<ConnectionDeleteResult | void>;
  onUploadKnowledge: (input: UploadKnowledgeInput) => Promise<void>;
  onGetKnowledgeDoc?: (docId: string) => Promise<KnowledgeDoc>;
  onReplaceKnowledgeDoc?: (
    docId: string,
    req: { filename?: string; content?: string; content_base64?: string; confirm_dc3?: boolean }
  ) => Promise<KnowledgeDoc | void>;
  onUpdateKnowledgeDoc?: (
    docId: string,
    req: { agent_ids?: string[]; status?: string }
  ) => Promise<KnowledgeDoc | void>;
  onDeleteKnowledge: (docId: string, deleteDerived?: boolean) => Promise<void>;
  onReindexKnowledge?: () => Promise<void>;
  onAddMemory?: (req: {
    agent_id?: string;
    content: string;
    subject?: "self" | "third_party";
    subject_label?: string;
    usage?: string;
  }) => Promise<void>;
  onUpdateMemory?: (memoryId: string, content: string) => Promise<void>;
  onConfirmMemory?: (memoryId: string) => Promise<void>;
  onExtendMemory?: (memoryId: string, pin?: boolean) => Promise<void>;
  onHoldMemory?: (memoryId: string, hold: boolean) => Promise<void>;
  onPromoteMemoryToBrain?: (memoryId: string) => Promise<void>;
  onDeleteMemory: (memoryId: string) => Promise<void>;
  onDeleteMemoriesBySubject?: (subjectLabel: string) => Promise<void>;
  onDeleteAgentMemories?: (agentId: string, confirmText: string) => Promise<void>;
}

/**
 * UX-S-08 / F-470 / F-813 / F-502 / F-551 / F-901..F-914 — Security Center
 */
const EMPTY_SANDBOX_RECORDS: SandboxRecord[] = [];

export function SecurityCenterScreen({
  user,
  agents = [],
  pendingApprovals = [],
  installedPlugins = [],
  sandboxStatus,
  sandboxRecords: sandboxRecordsProp = EMPTY_SANDBOX_RECORDS,
  auditStatus,
  guardEvents,
  connections,
  knowledge,
  memories,
  onGoSettings,
  onGoApprovals,
  onOpenRunTimeline,
  onVerifyAudit,
  onRecheckSandbox,
  onLoadSandboxRecords,
  onRevokePluginConsent,
  onAddConnection,
  onTestConnection,
  onUpdateConnection,
  onGetConnectionDisconnectPreview,
  onDeleteConnection,
  onUploadKnowledge,
  onGetKnowledgeDoc,
  onReplaceKnowledgeDoc,
  onUpdateKnowledgeDoc,
  onDeleteKnowledge,
  onReindexKnowledge,
  onAddMemory,
  onUpdateMemory,
  onConfirmMemory,
  onExtendMemory,
  onHoldMemory,
  onPromoteMemoryToBrain,
  onDeleteMemory,
  onDeleteMemoriesBySubject,
  onDeleteAgentMemories,
}: SecurityCenterScreenProps) {
  const [verifyingAudit, setVerifyingAudit] = useState(false);
  const [recheckingSandbox, setRecheckingSandbox] = useState(false);
  const [localSandboxRecords, setLocalSandboxRecords] = useState<SandboxRecord[]>(sandboxRecordsProp);
  const [sectionError, setSectionError] = useState<string | null>(null);
  const [sectionNotice, setSectionNotice] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [confirmDeleteKey, setConfirmDeleteKey] = useState<string | null>(null);
  const [deleteDerivedMemories, setDeleteDerivedMemories] = useState(true);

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
  const [disconnectPreview, setDisconnectPreview] = useState<ConnectionDisconnectPreview | null>(null);
  const [cascadeDeleteMem, setCascadeDeleteMem] = useState(false);
  const [disconnectSummary, setDisconnectSummary] = useState<{
    serviceName: string;
    result: ConnectionDeleteResult;
  } | null>(null);

  // F-901 / F-903 / F-905 / F-912 Knowledge state
  const [docFilename, setDocFilename] = useState("");
  const [docContent, setDocContent] = useState("");
  const [docBase64, setDocBase64] = useState<string | undefined>(undefined);
  const [docAgentIds, setDocAgentIds] = useState<string[]>([]);
  const [dc3ConfirmPending, setDc3ConfirmPending] = useState(false);
  const [uploadingDoc, setUploadingDoc] = useState(false);
  const [reindexing, setReindexing] = useState(false);
  const [detailDoc, setDetailDoc] = useState<KnowledgeDoc | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [replaceContent, setReplaceContent] = useState("");
  const [replaceFilename, setReplaceFilename] = useState("");
  const [replaceBase64, setReplaceBase64] = useState<string | undefined>(undefined);
  const [detailAgentIds, setDetailAgentIds] = useState<string[]>([]);

  // F-909 / F-912 / F-914 Memory state
  type MemoryFilterTab = "all" | "external" | "third_party" | "expiring" | "held" | "disconnected";
  const [memoryFilter, setMemoryFilter] = useState<MemoryFilterTab>("all");
  const [subjectLabelFilter, setSubjectLabelFilter] = useState("");
  const [editingMemoryId, setEditingMemoryId] = useState<string | null>(null);
  const [editMemoryContent, setEditMemoryContent] = useState("");

  // Manual Add Memory form state
  const [addMemOpen, setAddMemOpen] = useState(false);
  const [newMemAgentId, setNewMemAgentId] = useState(agents[0]?.id ?? "");
  const [newMemContent, setNewMemContent] = useState("");
  const [newMemSubject, setNewMemSubject] = useState<"self" | "third_party">("self");
  const [newMemSubjectLabel, setNewMemSubjectLabel] = useState("");

  // Wipe Agent Memories modal state
  const [wipeOpen, setWipeOpen] = useState(false);
  const [wipeAgentId, setWipeAgentId] = useState(agents[0]?.id ?? "");
  const [wipeConfirmText, setWipeConfirmText] = useState("");

  useEffect(() => {
    setLocalSandboxRecords(sandboxRecordsProp);
  }, [sandboxRecordsProp]);

  useEffect(() => {
    if (!disconnectModalConn || !onGetConnectionDisconnectPreview) {
      setDisconnectPreview(null);
      return;
    }
    let cancelled = false;
    onGetConnectionDisconnectPreview(disconnectModalConn.id)
      .then((res) => {
        if (!cancelled) setDisconnectPreview(res);
      })
      .catch(() => {
        if (!cancelled) setDisconnectPreview(null);
      });
    return () => {
      cancelled = true;
    };
  }, [disconnectModalConn, onGetConnectionDisconnectPreview]);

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

  async function handleRecheckSandbox() {
    if (!onRecheckSandbox) return;
    setRecheckingSandbox(true);
    setSectionError(null);
    try {
      await onRecheckSandbox();
      setSectionNotice("격리 환경 재검사를 완료했어요.");
    } catch (err) {
      setSectionError(err instanceof Error ? err.message : "격리 환경 재검사에 실패했어요.");
    } finally {
      setRecheckingSandbox(false);
    }
  }

  async function handleRefreshSandboxRecords() {
    if (!onLoadSandboxRecords) return;
    setBusyId("sandbox-records");
    setSectionError(null);
    try {
      const list = await onLoadSandboxRecords();
      setLocalSandboxRecords(list);
    } catch (err) {
      setSectionError(err instanceof Error ? err.message : "격리 검사 기록을 불러오지 못했어요.");
    } finally {
      setBusyId(null);
    }
  }

  async function handleDocFilePick(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setSectionError(null);
    setDc3ConfirmPending(false);
    try {
      if (file.size > MAX_DOC_BYTES) {
        setSectionError("자료 파일은 25 MiB 이하만 올릴 수 있어요.");
        return;
      }
      const lower = file.name.toLowerCase();
      const isBinary = BINARY_DOC_EXTS.some((ext) => lower.endsWith(ext));
      if (isBinary) {
        const buf = await file.arrayBuffer();
        setDocFilename(file.name);
        setDocBase64(bufferToBase64(buf));
        setDocContent(`[바이너리 파일 준비됨: ${file.name} (${file.size} bytes)]`);
      } else {
        const text = await file.text();
        setDocFilename(file.name);
        setDocBase64(undefined);
        setDocContent(text);
      }
    } catch (err) {
      setSectionError(err instanceof Error ? err.message : "파일을 읽지 못했어요.");
    } finally {
      e.target.value = "";
    }
  }

  async function handleUploadDoc(e: FormEvent, confirmDc3 = false) {
    e.preventDefault();
    if (!docFilename.trim() || (!docContent.trim() && !docBase64)) return;
    setUploadingDoc(true);
    setSectionError(null);
    try {
      await onUploadKnowledge({
        filename: docFilename.trim(),
        content: docBase64 ? undefined : docContent,
        content_base64: docBase64,
        agent_ids: docAgentIds.length > 0 ? docAgentIds : undefined,
        confirm_dc3: confirmDc3 || undefined,
      });
      setDocFilename("");
      setDocContent("");
      setDocBase64(undefined);
      setDocAgentIds([]);
      setDc3ConfirmPending(false);
    } catch (err) {
      if (err instanceof ApiError && (err.code === "dc3_confirmation_required" || err.status === 428)) {
        setDc3ConfirmPending(true);
      } else {
        setSectionError(err instanceof Error ? err.message : "자료를 올리지 못했어요.");
      }
    } finally {
      setUploadingDoc(false);
    }
  }

  async function handleOpenDocDetail(doc: KnowledgeDoc) {
    setDetailDoc(doc);
    setDetailAgentIds(doc.agent_ids ?? []);
    setReplaceFilename(doc.filename);
    setReplaceContent(doc.content ?? "");
    setReplaceBase64(undefined);
    if (!onGetKnowledgeDoc) return;
    setDetailLoading(true);
    try {
      const full = await onGetKnowledgeDoc(doc.id);
      setDetailDoc(full);
      setDetailAgentIds(full.agent_ids ?? []);
      setReplaceFilename(full.filename);
      setReplaceContent(full.content ?? "");
    } catch (err) {
      setSectionError(err instanceof Error ? err.message : "문서 상세를 불러오지 못했어요.");
    } finally {
      setDetailLoading(false);
    }
  }

  async function handleToggleDocHold(doc: KnowledgeDoc) {
    if (!onUpdateKnowledgeDoc) return;
    const nextStatus = doc.status === "held" || doc.status === "quarantined" ? "active" : "held";
    setBusyId(`doc-hold:${doc.id}`);
    try {
      const updated = await onUpdateKnowledgeDoc(doc.id, { status: nextStatus });
      if (updated && detailDoc?.id === doc.id) {
        setDetailDoc(updated);
      } else if (detailDoc?.id === doc.id) {
        setDetailDoc({ ...detailDoc, status: nextStatus });
      }
    } catch (err) {
      setSectionError(err instanceof Error ? err.message : "자료 격리 상태를 바꾸지 못했어요.");
    } finally {
      setBusyId(null);
    }
  }

  async function handleSaveDocAgents(doc: KnowledgeDoc) {
    if (!onUpdateKnowledgeDoc) return;
    setBusyId(`doc-agents:${doc.id}`);
    try {
      const updated = await onUpdateKnowledgeDoc(doc.id, { agent_ids: detailAgentIds });
      if (updated) setDetailDoc(updated);
      setSectionNotice("자료를 읽을 수 있는 에이전트 범위를 저장했어요.");
    } catch (err) {
      setSectionError(err instanceof Error ? err.message : "에이전트 연결을 저장하지 못했어요.");
    } finally {
      setBusyId(null);
    }
  }

  async function handleReplaceDocFilePick(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    const lower = file.name.toLowerCase();
    if (BINARY_DOC_EXTS.some((ext) => lower.endsWith(ext))) {
      const buf = await file.arrayBuffer();
      setReplaceFilename(file.name);
      setReplaceBase64(bufferToBase64(buf));
      setReplaceContent(`[바이너리 교체 준비: ${file.name}]`);
    } else {
      const text = await file.text();
      setReplaceFilename(file.name);
      setReplaceBase64(undefined);
      setReplaceContent(text);
    }
    e.target.value = "";
  }

  async function handleReplaceDocSubmit(doc: KnowledgeDoc) {
    if (!onReplaceKnowledgeDoc) return;
    setBusyId(`doc-replace:${doc.id}`);
    try {
      const updated = await onReplaceKnowledgeDoc(doc.id, {
        filename: replaceFilename.trim() || doc.filename,
        content: replaceBase64 ? undefined : replaceContent,
        content_base64: replaceBase64,
      });
      if (updated) setDetailDoc(updated);
      setSectionNotice("자료 내용을 새 버전으로 교체했어요.");
    } catch (err) {
      setSectionError(err instanceof Error ? err.message : "자료를 교체하지 못했어요.");
    } finally {
      setBusyId(null);
    }
  }

  async function handleConfirmDeleteDoc(docId: string) {
    setBusyId(`doc:${docId}`);
    setSectionError(null);
    try {
      await onDeleteKnowledge(docId, deleteDerivedMemories);
      setConfirmDeleteKey(null);
      if (detailDoc?.id === docId) setDetailDoc(null);
    } catch (err) {
      setSectionError(err instanceof Error ? err.message : "자료를 삭제하지 못했어요.");
    } finally {
      setBusyId(null);
    }
  }

  async function handleReindexDocs() {
    if (!onReindexKnowledge) return;
    setReindexing(true);
    setSectionError(null);
    try {
      await onReindexKnowledge();
      setSectionNotice("자료실 색인을 다시 만들었어요.");
    } catch (err) {
      setSectionError(err instanceof Error ? err.message : "색인을 다시 만들지 못했어요.");
    } finally {
      setReindexing(false);
    }
  }

  async function handleAddMemorySubmit(e: FormEvent) {
    e.preventDefault();
    if (!onAddMemory || !newMemContent.trim()) return;
    setBusyId("add-memory");
    setSectionError(null);
    try {
      await onAddMemory({
        agent_id: newMemAgentId || agents[0]?.id,
        content: newMemContent.trim(),
        subject: newMemSubject,
        subject_label: newMemSubject === "third_party" ? newMemSubjectLabel.trim() || undefined : undefined,
      });
      setNewMemContent("");
      setNewMemSubjectLabel("");
      setAddMemOpen(false);
    } catch (err) {
      setSectionError(err instanceof Error ? err.message : "기억을 추가하지 못했어요.");
    } finally {
      setBusyId(null);
    }
  }

  async function handleWipeAgentMemories(e: FormEvent) {
    e.preventDefault();
    if (!onDeleteAgentMemories || !wipeAgentId || !wipeConfirmText.trim()) return;
    setBusyId("wipe-agent-memories");
    setSectionError(null);
    try {
      await onDeleteAgentMemories(wipeAgentId, wipeConfirmText.trim());
      setWipeConfirmText("");
      setWipeOpen(false);
    } catch (err) {
      if (!(err instanceof ReauthCancelledError)) {
        setSectionError(err instanceof Error ? err.message : "에이전트 기억을 모두 지우지 못했어요.");
      }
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

  const agentNameById = new Map(agents.map((a) => [a.id, a.name]));

  const activePluginConsents = installedPlugins.flatMap((plugin) => {
    const map = plugin.consents_by_agent ?? {};
    return Object.entries(map).map(([agentId, consent]) => ({
      pluginId: plugin.id,
      pluginName: plugin.name,
      version: consent.version || plugin.version,
      agentId,
      agentName: agentNameById.get(agentId) || agentId,
      grantedOptionalPerms: consent.granted_optional_perms ?? [],
      consentedAt: consent.consented_at,
    }));
  });

  const pendingApprovalCount = pendingApprovals.filter((a) => a.status === "pending").length;

  const uniqueSubjectLabels = Array.from(
    new Set(memories.map((m) => m.subject_label).filter((s): s is string => Boolean(s && s.trim())))
  );

  const visibleMemories = memories.filter((m) => {
    if (subjectLabelFilter.trim() && (m.subject_label ?? "") !== subjectLabelFilter.trim()) {
      return false;
    }
    switch (memoryFilter) {
      case "external":
        return m.provenance === "external";
      case "third_party":
        return m.subject === "third_party";
      case "expiring": {
        if (m.expiring_soon) return true;
        if (!m.expires_at) return false;
        const diffMs = new Date(m.expires_at).getTime() - Date.now();
        return diffMs > 0 && diffMs <= 7 * 24 * 60 * 60 * 1000;
      }
      case "held":
        return m.status === "held";
      case "disconnected":
        return Boolean(m.connection_disconnected);
      default:
        return true;
    }
  });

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

      {sectionNotice && (
        <div
          role="status"
          className="dd-card dd-row dd-row--between"
          style={{ padding: "var(--space-3) var(--space-4)", background: "var(--bg-selected)", fontWeight: 600 }}
        >
          <span>{sectionNotice}</span>
          <button type="button" className="dd-btn dd-btn--ghost dd-btn--sm" onClick={() => setSectionNotice(null)}>
            닫기
          </button>
        </div>
      )}

      {/* Pending Approvals Summary Card (F-470) */}
      {pendingApprovalCount > 0 && (
        <section
          data-testid="security-pending-approvals-summary"
          className="dd-card dd-card--attention dd-row dd-row--between"
          style={{ padding: "var(--space-4)" }}
        >
          <div className="dd-row" style={{ gap: 8 }}>
            <StatusBadge variant="attention" label={`승인 대기 ${pendingApprovalCount}건`} icon="hand" />
            <strong>지금 확인을 기다리는 승인 요청이 {pendingApprovalCount}건 있어요.</strong>
          </div>
          {onGoApprovals && (
            <button type="button" className="dd-btn dd-btn--primary dd-btn--sm" onClick={onGoApprovals}>
              승인함 열기
            </button>
          )}
        </section>
      )}

      {/* Sandbox + Hash-Chain Audit Cards */}
      <div className="dd-grid dd-grid--2">
        <section className="dd-card dd-stack dd-stack--sm">
          <div className="dd-row dd-row--between">
            <h2 style={{ margin: 0, fontSize: 18 }}>격리 실행 상태 (Sandbox)</h2>
            <StatusBadge variant={sandbox.variant} label={sandbox.label} icon="shield" />
          </div>
          <p className="dd-card__desc">{sandboxStatus.detail || sandbox.description}</p>
          <div className="dd-help dd-mono">mode: {sandboxStatus.mode}</div>
          {user?.is_inst_admin && onRecheckSandbox && (
            <div className="dd-row" style={{ marginTop: 4 }}>
              <button
                type="button"
                className="dd-btn dd-btn--secondary dd-btn--sm"
                onClick={() => void handleRecheckSandbox()}
                disabled={recheckingSandbox}
              >
                {recheckingSandbox ? "격리 환경 검사 중..." : "격리 환경 재검사"}
              </button>
            </div>
          )}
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

      {/* F-551 Sandbox Inspection Records List */}
      <section className="dd-card dd-stack" aria-labelledby="sandbox-records-heading">
        <div className="dd-row dd-row--between">
          <div>
            <h2 id="sandbox-records-heading" style={{ margin: 0, fontSize: 19 }}>
              격리 검사 기록 (F-551 · {localSandboxRecords.length}건)
            </h2>
            <p className="dd-help" style={{ margin: "2px 0 0" }}>
              웹 읽기, 파일 검사, 플러그인 격리 실행의 판정과 에이전트 전달 여부를 기록해요.
            </p>
          </div>
          {onLoadSandboxRecords && (
            <button
              type="button"
              className="dd-btn dd-btn--secondary dd-btn--sm"
              onClick={() => void handleRefreshSandboxRecords()}
              disabled={busyId === "sandbox-records"}
            >
              {busyId === "sandbox-records" ? "불러오는 중..." : "기록 새로고침"}
            </button>
          )}
        </div>
        {localSandboxRecords.length === 0 ? (
          <p className="dd-card__desc">최근 격리 검사 기록이 없어요.</p>
        ) : (
          <div className="dd-stack dd-stack--sm">
            {localSandboxRecords.map((rec) => (
              <div
                key={rec.id}
                data-testid={`sandbox-record-${rec.id}`}
                className="dd-row dd-row--between"
                style={{
                  padding: "var(--space-3) var(--space-4)",
                  borderRadius: "var(--radius-md)",
                  background: "var(--bg-sunken)",
                }}
              >
                <div className="dd-stack" style={{ gap: 2 }}>
                  <div className="dd-row" style={{ gap: 8 }}>
                    <span className="dd-pill-mini">{rec.profile}</span>
                    <StatusBadge
                      variant={
                        rec.verdict === "dangerous" || rec.verdict === "blocked"
                          ? "danger"
                          : rec.verdict === "inconclusive"
                            ? "warning"
                            : "success"
                      }
                      label={rec.verdict}
                      icon="shield"
                    />
                    <StatusBadge
                      variant={rec.passed_to_agent ? "info" : "neutral"}
                      label={rec.passed_to_agent ? "에이전트 전달됨" : "전달 차단"}
                    />
                  </div>
                  <div style={{ fontSize: 14 }}>{rec.summary}</div>
                </div>
                <span className="dd-help">{formatTime(rec.created_at)}</span>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Active Plugin Consents (F-470 / F-651) */}
      <section className="dd-card dd-stack" aria-labelledby="active-consents-heading">
        <div>
          <h2 id="active-consents-heading" style={{ margin: 0, fontSize: 19 }}>
            활성 Plugin 권한 동의 ({activePluginConsents.length}건)
          </h2>
          <p className="dd-help" style={{ margin: "2px 0 0" }}>
            에이전트별로 허용한 Plugin 권한을 확인하고, 제거하지 않고도 권한만 즉시 철회할 수 있어요.
          </p>
        </div>
        {activePluginConsents.length === 0 ? (
          <p className="dd-card__desc">현재 에이전트에 부여된 Plugin 권한 동의가 없어요.</p>
        ) : (
          <div className="dd-stack dd-stack--sm">
            {activePluginConsents.map((item) => (
              <div
                key={`${item.agentId}:${item.pluginId}`}
                data-testid={`security-consent-${item.agentId}-${item.pluginId}`}
                className="dd-row dd-row--between"
                style={{
                  padding: "var(--space-3) var(--space-4)",
                  borderRadius: "var(--radius-md)",
                  background: "var(--bg-sunken)",
                }}
              >
                <div className="dd-stack" style={{ gap: 2 }}>
                  <div className="dd-row" style={{ gap: 8 }}>
                    <strong>{item.pluginName}</strong>
                    <span className="dd-pill-mini">v{item.version}</span>
                    <span>에이전트: <strong>{item.agentName}</strong></span>
                  </div>
                  <div className="dd-help">
                    선택 권한:{" "}
                    {item.grantedOptionalPerms.length > 0
                      ? item.grantedOptionalPerms.join(", ")
                      : "필수 권한만 허용"}
                  </div>
                </div>
                {onRevokePluginConsent && (
                  <button
                    type="button"
                    className="dd-btn dd-btn--danger-outline dd-btn--sm"
                    disabled={busyId === `revoke:${item.agentId}:${item.pluginId}`}
                    onClick={async () => {
                      setBusyId(`revoke:${item.agentId}:${item.pluginId}`);
                      try {
                        await onRevokePluginConsent(item.agentId, item.pluginId);
                      } finally {
                        setBusyId(null);
                      }
                    }}
                  >
                    권한 철회
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Guard Block / Mask Events (F-470 resolved agent_name + timeline deep-link) */}
      <section className="dd-card dd-stack">
        <h2 style={{ margin: 0, fontSize: 19 }}>가드가 막거나 가린 일 ({guardEvents.length}건)</h2>
        {guardEvents.length === 0 ? (
          <p className="dd-card__desc">최근 차단된 이벤트가 없어요.</p>
        ) : (
          <div className="dd-stack dd-stack--sm">
            {guardEvents.map((ev) => {
              const gv = formatGuardVerdict(ev.verdict);
              const resolvedAgentName =
                ev.agent_name || (ev.agent_id ? agentNameById.get(ev.agent_id) : undefined) || "에이전트";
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
                      <strong>{resolvedAgentName}</strong>
                      <span className="dd-help">
                        {ev.stage} · {ev.rule}
                      </span>
                    </div>
                    <div style={{ fontSize: 14 }}>{ev.summary}</div>
                    {ev.destination && <div className="dd-help">대상: {ev.destination}</div>}
                  </div>
                  <div className="dd-row" style={{ gap: 8 }}>
                    <span className="dd-help">{formatTime(ev.created_at)}</span>
                    {ev.run_id && onOpenRunTimeline && (
                      <button
                        type="button"
                        className="dd-btn dd-btn--secondary dd-btn--sm"
                        onClick={() => onOpenRunTimeline(ev.agent_id, ev.run_id)}
                      >
                        타임라인 보기
                      </button>
                    )}
                  </div>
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

      {/* Knowledge Documents (F-901, F-903, F-905, F-912, QA-18) */}
      <section className="dd-card dd-stack">
        <div className="dd-row dd-row--between">
          <div>
            <h2 style={{ margin: 0, fontSize: 19 }}>자료실 ({knowledge.length})</h2>
            <p className="dd-help" style={{ margin: "2px 0 0" }}>
              올린 자료는 항상 &quot;외부 자료(external)&quot;로 표시되어 지시 권한을 갖지 않아요. PDF·DOCX·XLSX·텍스트를 지원해요.
            </p>
          </div>
          {onReindexKnowledge && (
            <button
              type="button"
              className="dd-btn dd-btn--secondary dd-btn--sm"
              onClick={() => void handleReindexDocs()}
              disabled={reindexing}
            >
              {reindexing ? "색인 생성 중..." : "색인 다시 만들기"}
            </button>
          )}
        </div>

        <form onSubmit={(e) => void handleUploadDoc(e, false)} className="dd-stack dd-stack--sm">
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
                accept=".pdf,.docx,.xlsx,.txt,.md,.csv,.json"
                onChange={(e) => void handleDocFilePick(e)}
                style={{ display: "none" }}
              />
            </label>
            <button
              type="submit"
              className="dd-btn dd-btn--secondary"
              disabled={uploadingDoc || !docFilename.trim() || (!docContent.trim() && !docBase64)}
            >
              {uploadingDoc ? "올리는 중..." : "자료 올리기"}
            </button>
          </div>
          <textarea
            className="dd-textarea"
            style={{ minHeight: 80 }}
            placeholder="에이전트가 참고할 자료 본문을 붙여 넣거나 위에서 파일(.pdf, .docx, .xlsx, .txt, .md, .csv, .json)을 선택하세요"
            aria-label="자료 내용"
            value={docContent}
            onChange={(e) => {
              setDocBase64(undefined);
              setDocContent(e.target.value);
            }}
          />
          {agents.length > 0 && (
            <div className="dd-row" style={{ gap: 10 }}>
              <span className="dd-help" style={{ fontWeight: 600 }}>읽을 에이전트 제한 (선택):</span>
              {agents.map((ag) => {
                const checked = docAgentIds.includes(ag.id);
                return (
                  <label key={ag.id} style={{ display: "inline-flex", alignItems: "center", gap: 4, fontSize: 13 }}>
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() =>
                        setDocAgentIds((prev) =>
                          prev.includes(ag.id) ? prev.filter((id) => id !== ag.id) : [...prev, ag.id]
                        )
                      }
                    />
                    <span>{ag.name}</span>
                  </label>
                );
              })}
            </div>
          )}
          {dc3ConfirmPending && (
            <div
              role="alert"
              data-testid="dc3-confirm-prompt"
              className="dd-card dd-row dd-row--between"
              style={{
                padding: "var(--space-3) var(--space-4)",
                background: "var(--status-warning-bg-subtle)",
                color: "var(--status-warning-text)",
              }}
            >
              <span style={{ fontSize: 14, fontWeight: 600 }}>
                민감정보(D-C3)로 보이는 내용이 감지됐어요. 정말로 자료실에 올릴까요?
              </span>
              <div className="dd-row" style={{ gap: 6 }}>
                <button
                  type="button"
                  className="dd-btn dd-btn--ghost dd-btn--sm"
                  onClick={() => setDc3ConfirmPending(false)}
                >
                  취소
                </button>
                <button
                  type="button"
                  className="dd-btn dd-btn--primary dd-btn--sm"
                  onClick={(ev) => void handleUploadDoc(ev as unknown as FormEvent, true)}
                >
                  확인하고 올리기
                </button>
              </div>
            </div>
          )}
        </form>

        {knowledge.length > 0 && (
          <div className="dd-stack dd-stack--sm">
            {knowledge.map((doc) => {
              const delKey = `doc:${doc.id}`;
              const confirming = confirmDeleteKey === delKey;
              const isHeld = doc.status === "held" || doc.status === "quarantined";
              return (
                <div
                  key={doc.id}
                  className="dd-card dd-card--sunken dd-stack dd-stack--sm"
                  style={{ padding: "var(--space-3) var(--space-4)" }}
                >
                  <div className="dd-row dd-row--between">
                    <div>
                      <div className="dd-row" style={{ gap: 8 }}>
                        <strong>{doc.filename}</strong>
                        {doc.version && <span className="dd-pill-mini">v{doc.version}</span>}
                        <StatusBadge variant="neutral" label={`출처: ${doc.provenance || "external"}`} icon="lock" />
                        {isHeld && <StatusBadge variant="warning" label="격리 보관 중" icon="shield" />}
                        {doc.hidden_segments && doc.hidden_segments.length > 0 && (
                          <StatusBadge variant="warning" label="에이전트가 읽지 않는 숨긴 글" icon="warn" />
                        )}
                      </div>
                      <div className="dd-help">
                        올린 시각: {formatTime(doc.created_at)}
                        {doc.chunk_count ? ` · 색인 조각 ${doc.chunk_count}개` : ""}
                        {doc.agent_ids && doc.agent_ids.length > 0
                          ? ` · 연결 에이전트: ${doc.agent_ids.map((id) => agentNameById.get(id) ?? id).join(", ")}`
                          : ""}
                      </div>
                    </div>
                    <div className="dd-row" style={{ gap: 6 }}>
                      <button
                        type="button"
                        className="dd-btn dd-btn--secondary dd-btn--sm"
                        onClick={() => void handleOpenDocDetail(doc)}
                      >
                        자세히 보기
                      </button>
                      {!confirming && (
                        <button
                          type="button"
                          className="dd-btn dd-btn--danger-outline dd-btn--sm"
                          onClick={() => {
                            setDeleteDerivedMemories(true);
                            setConfirmDeleteKey(delKey);
                          }}
                          disabled={busyId !== null}
                        >
                          <TrashIcon size={15} /> 즉시 삭제
                        </button>
                      )}
                    </div>
                  </div>
                  {confirming && (
                    <div
                      className="dd-card dd-stack dd-stack--sm"
                      style={{ padding: "var(--space-3)", background: "var(--bg-surface)" }}
                    >
                      <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13, cursor: "pointer" }}>
                        <input
                          type="checkbox"
                          checked={deleteDerivedMemories}
                          onChange={(e) => setDeleteDerivedMemories(e.target.checked)}
                        />
                        <span>이 문서에서 나온 기억도 함께 지우기</span>
                      </label>
                      <div className="dd-help">
                        삭제하면 원문과 색인이 즉시 지워지지만, 이미 모델에 전달된 응답은 바꿀 수 없어요.
                      </div>
                      <div className="dd-row" style={{ justifyContent: "flex-end", gap: 6 }}>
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
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Agent Memories (F-909, F-912, F-913, F-914 — ZERO bulk confirm!) */}
      <section className="dd-card dd-stack">
        <div className="dd-row dd-row--between">
          <div>
            <h2 style={{ margin: 0, fontSize: 19 }}>에이전트 기억 ({memories.length})</h2>
            <p className="dd-help" style={{ margin: "2px 0 0" }}>
              대화에서 &quot;이거 잊어줘&quot;라고 말하거나 여기서 직접 추가·확인·연장·보류·뇌로 승격할 수 있어요.
            </p>
          </div>
          <div className="dd-row" style={{ gap: 6 }}>
            {onAddMemory && (
              <button
                type="button"
                className="dd-btn dd-btn--secondary dd-btn--sm"
                onClick={() => setAddMemOpen((v) => !v)}
              >
                <PlusIcon size={15} /> 기억 직접 추가
              </button>
            )}
            {onDeleteAgentMemories && agents.length > 0 && (
              <button
                type="button"
                className="dd-btn dd-btn--danger-outline dd-btn--sm"
                onClick={() => {
                  setWipeAgentId(agents[0]?.id ?? "");
                  setWipeConfirmText("");
                  setWipeOpen(true);
                }}
              >
                에이전트 기억 모두 지우기
              </button>
            )}
          </div>
        </div>

        {/* Manual Add Memory Form */}
        {addMemOpen && onAddMemory && (
          <form
            onSubmit={handleAddMemorySubmit}
            className="dd-card dd-card--sunken dd-stack dd-stack--sm"
            style={{ padding: "var(--space-4)" }}
          >
            <strong style={{ fontSize: 15 }}>새 기억 직접 추가 (출처: owner)</strong>
            <div className="dd-grid dd-grid--2">
              {agents.length > 0 && (
                <div className="dd-field">
                  <label htmlFor="add-mem-agent" className="dd-label">
                    에이전트
                  </label>
                  <select
                    id="add-mem-agent"
                    className="dd-select"
                    value={newMemAgentId || agents[0]?.id || ""}
                    onChange={(e) => setNewMemAgentId(e.target.value)}
                  >
                    {agents.map((ag) => (
                      <option key={ag.id} value={ag.id}>
                        {ag.name}
                      </option>
                    ))}
                  </select>
                </div>
              )}
              <div className="dd-field">
                <label htmlFor="add-mem-subject" className="dd-label">
                  대상 구분
                </label>
                <select
                  id="add-mem-subject"
                  className="dd-select"
                  value={newMemSubject}
                  onChange={(e) => setNewMemSubject(e.target.value as "self" | "third_party")}
                >
                  <option value="self">내 정보·취향 (self)</option>
                  <option value="third_party">제3자 개인정보 (third_party)</option>
                </select>
              </div>
            </div>
            {newMemSubject === "third_party" && (
              <div className="dd-field">
                <label htmlFor="add-mem-subject-label" className="dd-label">
                  인물 이름표 (subject_label)
                </label>
                <input
                  id="add-mem-subject-label"
                  type="text"
                  className="dd-input"
                  placeholder="예: 김거래처"
                  value={newMemSubjectLabel}
                  onChange={(e) => setNewMemSubjectLabel(e.target.value)}
                />
              </div>
            )}
            <div className="dd-field">
              <label htmlFor="add-mem-content" className="dd-label">
                기억 내용
              </label>
              <input
                id="add-mem-content"
                type="text"
                className="dd-input"
                placeholder="예: 매주 월요일 보고서는 오전 9시 전에 정리해 줘"
                value={newMemContent}
                onChange={(e) => setNewMemContent(e.target.value)}
                required
              />
            </div>
            <div className="dd-row" style={{ justifyContent: "flex-end" }}>
              <button type="button" className="dd-btn dd-btn--ghost dd-btn--sm" onClick={() => setAddMemOpen(false)}>
                취소
              </button>
              <button type="submit" className="dd-btn dd-btn--primary dd-btn--sm" disabled={busyId === "add-memory"}>
                {busyId === "add-memory" ? "저장 중..." : "기억 저장"}
              </button>
            </div>
          </form>
        )}

        {/* Memory Filter Tabs (6 filters + person subject_label filter) */}
        <div className="dd-row dd-row--between" style={{ gap: 8 }}>
          <div className="dd-row" style={{ gap: 6 }} role="tablist" aria-label="기억 필터">
            {(
              [
                { id: "all", label: "전체" },
                { id: "external", label: "외부 출처" },
                { id: "third_party", label: "제3자 개인정보" },
                { id: "expiring", label: "곧 잊어요" },
                { id: "held", label: "보류됨" },
                { id: "disconnected", label: "끊은 연결" },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                className={`dd-btn ${memoryFilter === tab.id ? "dd-btn--secondary" : "dd-btn--ghost"} dd-btn--sm`}
                onClick={() => setMemoryFilter(tab.id)}
              >
                {tab.label}
              </button>
            ))}
          </div>

          {uniqueSubjectLabels.length > 0 && (
            <div className="dd-row" style={{ gap: 6 }}>
              <select
                aria-label="인물별 필터"
                className="dd-select"
                style={{ width: "auto" }}
                value={subjectLabelFilter}
                onChange={(e) => setSubjectLabelFilter(e.target.value)}
              >
                <option value="">전체 인물</option>
                {uniqueSubjectLabels.map((lbl) => (
                  <option key={lbl} value={lbl}>
                    {lbl}
                  </option>
                ))}
              </select>
              {subjectLabelFilter && onDeleteMemoriesBySubject && (
                <button
                  type="button"
                  className="dd-btn dd-btn--danger-outline dd-btn--sm"
                  onClick={async () => {
                    setBusyId(`del-subj:${subjectLabelFilter}`);
                    try {
                      await onDeleteMemoriesBySubject(subjectLabelFilter);
                      setSubjectLabelFilter("");
                    } finally {
                      setBusyId(null);
                    }
                  }}
                >
                  이 사람에 대한 기억 모두 지우기
                </button>
              )}
            </div>
          )}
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
              const isHeld = mem.status === "held";

              return (
                <div
                  key={mem.id}
                  data-testid={`memory-item-${mem.id}`}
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
                        <StatusBadge
                          variant="warning"
                          label={`제3자 개인정보${mem.subject_label ? ` · ${mem.subject_label}` : ""}`}
                          icon="shield"
                        />
                      )}
                      <StatusBadge variant="neutral" label={`출처: ${mem.provenance || "owner"}`} />
                      {mem.pinned && <StatusBadge variant="info" label="계속 기억" icon="lock" />}
                      {isHeld && <StatusBadge variant="warning" label="보류됨" icon="warn" />}
                      {mem.expiring_soon && <StatusBadge variant="attention" label="곧 잊어요" icon="clock" />}
                      {mem.connection_disconnected && (
                        <StatusBadge variant="neutral" label="끊은 연결" icon="info" />
                      )}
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
                      {mem.source_detail ? ` · 출처 상세: ${mem.source_detail}` : ""}
                    </div>
                  </div>
                  {!isEditing && (
                    <div className="dd-row" style={{ gap: 6 }}>
                      {mem.provenance !== "owner" && onConfirmMemory && (
                        <button
                          type="button"
                          className="dd-btn dd-btn--secondary dd-btn--sm"
                          onClick={() => void onConfirmMemory(mem.id)}
                          disabled={busyId !== null}
                        >
                          맞아요(내 기억으로 확인)
                        </button>
                      )}
                      {onExtendMemory && (
                        <button
                          type="button"
                          className="dd-btn dd-btn--ghost dd-btn--sm"
                          onClick={() => void onExtendMemory(mem.id, true)}
                          disabled={busyId !== null}
                        >
                          계속 기억
                        </button>
                      )}
                      {onHoldMemory && (
                        <button
                          type="button"
                          className="dd-btn dd-btn--ghost dd-btn--sm"
                          onClick={() => void onHoldMemory(mem.id, !isHeld)}
                          disabled={busyId !== null}
                        >
                          {isHeld ? "재개" : "보류"}
                        </button>
                      )}
                      {onPromoteMemoryToBrain && (
                        <button
                          type="button"
                          className="dd-btn dd-btn--ghost dd-btn--sm"
                          onClick={() => void onPromoteMemoryToBrain(mem.id)}
                          disabled={busyId !== null}
                        >
                          뇌에 적기
                        </button>
                      )}
                      {mem.subject_label && onDeleteMemoriesBySubject && (
                        <button
                          type="button"
                          className="dd-btn dd-btn--ghost dd-btn--sm"
                          onClick={() => void onDeleteMemoriesBySubject(mem.subject_label!)}
                          disabled={busyId !== null}
                        >
                          이 사람에 대한 기억 모두 지우기
                        </button>
                      )}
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

      {/* Knowledge Document Detail Drawer / Modal (F-905) */}
      {detailDoc && (
        <div className="dd-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="doc-detail-title">
          <div className="dd-modal dd-modal--wide dd-stack" data-testid="knowledge-detail-modal">
            <div className="dd-row dd-row--between">
              <div className="dd-row" style={{ gap: 8 }}>
                <h2 id="doc-detail-title" style={{ margin: 0, fontSize: 20 }}>
                  {detailDoc.filename}
                </h2>
                {detailDoc.version && <span className="dd-pill-mini">v{detailDoc.version}</span>}
                <StatusBadge
                  variant={detailDoc.status === "held" || detailDoc.status === "quarantined" ? "warning" : "success"}
                  label={detailDoc.status === "held" || detailDoc.status === "quarantined" ? "격리 보관 중" : "활성"}
                />
              </div>
              <button type="button" className="dd-btn dd-btn--ghost" onClick={() => setDetailDoc(null)}>
                닫기
              </button>
            </div>

            {detailLoading ? (
              <p className="dd-help">문서 본문을 불러오고 있어요...</p>
            ) : (
              <>
                {detailDoc.inspection_summary && (
                  <div className="dd-help">격리 파일 검사 요약: {detailDoc.inspection_summary}</div>
                )}

                {detailDoc.hidden_segments && detailDoc.hidden_segments.length > 0 && (
                  <div
                    data-testid="doc-hidden-segments"
                    className="dd-card dd-stack dd-stack--sm"
                    style={{
                      padding: "var(--space-3) var(--space-4)",
                      background: "var(--status-warning-bg-subtle)",
                      color: "var(--status-warning-text)",
                    }}
                  >
                    <div className="dd-row" style={{ gap: 6 }}>
                      <StatusBadge variant="warning" label="에이전트가 읽지 않는 숨긴 글" icon="shield" />
                      <strong>문서에서 분리된 숨은 글 ({detailDoc.hidden_segments.length}건)</strong>
                    </div>
                    {detailDoc.hidden_segments.map((seg, idx) => (
                      <pre key={idx} style={{ margin: 0, whiteSpace: "pre-wrap", fontSize: 13 }}>
                        {seg}
                      </pre>
                    ))}
                  </div>
                )}

                <div className="dd-field">
                  <label className="dd-label">문서 본문 (외부 출처 · 지시로 쓰이지 않음)</label>
                  <pre
                    className="dd-card dd-card--sunken"
                    style={{
                      margin: 0,
                      padding: "var(--space-3)",
                      maxHeight: 220,
                      overflowY: "auto",
                      whiteSpace: "pre-wrap",
                      fontSize: 13,
                    }}
                  >
                    {detailDoc.content || "(본문 미리보기 없음)"}
                  </pre>
                </div>

                {/* Agent Bindings & Hold/Quarantine Controls */}
                <div className="dd-row dd-row--between">
                  {onUpdateKnowledgeDoc && (
                    <button
                      type="button"
                      className="dd-btn dd-btn--secondary dd-btn--sm"
                      onClick={() => void handleToggleDocHold(detailDoc)}
                      disabled={busyId === `doc-hold:${detailDoc.id}`}
                    >
                      {detailDoc.status === "held" || detailDoc.status === "quarantined"
                        ? "격리 해제(다시 사용)"
                        : "격리 보관(보류)"}
                    </button>
                  )}
                  {agents.length > 0 && onUpdateKnowledgeDoc && (
                    <div className="dd-row" style={{ gap: 8 }}>
                      {agents.map((ag) => (
                        <label key={ag.id} style={{ display: "inline-flex", alignItems: "center", gap: 4, fontSize: 13 }}>
                          <input
                            type="checkbox"
                            checked={detailAgentIds.includes(ag.id)}
                            onChange={() =>
                              setDetailAgentIds((prev) =>
                                prev.includes(ag.id) ? prev.filter((id) => id !== ag.id) : [...prev, ag.id]
                              )
                            }
                          />
                          <span>{ag.name}</span>
                        </label>
                      ))}
                      <button
                        type="button"
                        className="dd-btn dd-btn--secondary dd-btn--sm"
                        onClick={() => void handleSaveDocAgents(detailDoc)}
                      >
                        에이전트 범위 저장
                      </button>
                    </div>
                  )}
                </div>

                {/* Replace Document File (PUT /knowledge/{id}) */}
                {onReplaceKnowledgeDoc && (
                  <div className="dd-card dd-card--sunken dd-stack dd-stack--sm" style={{ padding: "var(--space-3)" }}>
                    <div className="dd-row dd-row--between">
                      <strong style={{ fontSize: 14 }}>파일 바꾸기 (새 버전으로 교체)</strong>
                      <label className="dd-btn dd-btn--secondary dd-btn--sm" style={{ cursor: "pointer" }}>
                        새 파일 고르기
                        <input
                          type="file"
                          accept=".pdf,.docx,.xlsx,.txt,.md,.csv,.json"
                          onChange={(e) => void handleReplaceDocFilePick(e)}
                          style={{ display: "none" }}
                        />
                      </label>
                    </div>
                    <textarea
                      className="dd-textarea"
                      style={{ minHeight: 72 }}
                      value={replaceContent}
                      onChange={(e) => {
                        setReplaceBase64(undefined);
                        setReplaceContent(e.target.value);
                      }}
                    />
                    <div className="dd-row" style={{ justifyContent: "flex-end" }}>
                      <button
                        type="button"
                        className="dd-btn dd-btn--primary dd-btn--sm"
                        onClick={() => void handleReplaceDocSubmit(detailDoc)}
                        disabled={busyId === `doc-replace:${detailDoc.id}`}
                      >
                        {busyId === `doc-replace:${detailDoc.id}` ? "교체 중..." : "문서 교체 저장"}
                      </button>
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      )}

      {/* Wipe Agent Memories Confirmation Modal (F-909) */}
      {wipeOpen && onDeleteAgentMemories && (
        <div className="dd-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="wipe-mem-title">
          <div className="dd-modal dd-stack">
            <h2 id="wipe-mem-title" style={{ margin: 0, fontSize: 20 }}>
              에이전트 기억 모두 지우기
            </h2>
            <p className="dd-help" style={{ margin: 0 }}>
              선택한 에이전트의 모든 기억이 즉시 삭제되며 본인 재확인을 거쳐요. 실행 기록과 감사 로그는 보안 보관 규칙에 따라 남아요.
            </p>
            <form onSubmit={handleWipeAgentMemories} className="dd-stack">
              <div className="dd-field">
                <label htmlFor="wipe-agent-select" className="dd-label">
                  대상 에이전트
                </label>
                <select
                  id="wipe-agent-select"
                  className="dd-select"
                  value={wipeAgentId}
                  onChange={(e) => setWipeAgentId(e.target.value)}
                >
                  {agents.map((ag) => (
                    <option key={ag.id} value={ag.id}>
                      {ag.name}
                    </option>
                  ))}
                </select>
              </div>
              <div className="dd-field">
                <label htmlFor="wipe-confirm-input" className="dd-label">
                  확인 문구 입력 (&quot;모두 지우기&quot;)
                </label>
                <input
                  id="wipe-confirm-input"
                  type="text"
                  className="dd-input"
                  placeholder="모두 지우기"
                  value={wipeConfirmText}
                  onChange={(e) => setWipeConfirmText(e.target.value)}
                  required
                />
              </div>
              <div className="dd-row" style={{ justifyContent: "flex-end" }}>
                <button type="button" className="dd-btn dd-btn--secondary" onClick={() => setWipeOpen(false)}>
                  취소
                </button>
                <button
                  type="submit"
                  className="dd-btn dd-btn--danger"
                  disabled={busyId === "wipe-agent-memories" || wipeConfirmText.trim() !== "모두 지우기"}
                >
                  {busyId === "wipe-agent-memories" ? "지우는 중..." : "본인 확인하고 모두 지우기"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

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
              {disconnectPreview && (
                <div className="dd-help" data-testid="connection-disconnect-preview" style={{ fontWeight: 600 }}>
                  영향 미리보기: 동기화된 자료 {disconnectPreview.doc_count ?? 0}건 · 연결 기억{" "}
                  {disconnectPreview.memory_count ?? 0}건
                  {disconnectPreview.affected_agents && disconnectPreview.affected_agents.length > 0
                    ? ` · 사용 에이전트: ${disconnectPreview.affected_agents.map((a) => a.name).join(", ")}`
                    : ""}
                </div>
              )}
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
