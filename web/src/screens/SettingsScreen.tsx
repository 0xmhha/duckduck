// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState, type FormEvent } from "react";
import { DuckIcon, LockIcon, MoonIcon, PlusIcon, ShieldIcon, SunIcon, TrashIcon, VolumeIcon } from "../components/Icons";
import { RecoveryCodesModal } from "../components/RecoveryCodesModal";
import { StatusBadge } from "../components/StatusBadge";
import { ReauthCancelledError } from "../lib/api";
import { formatTime } from "../lib/format";
import type {
  CreateModelProviderInput,
  FontSizeScale,
  InviteRecord,
  ModelProvider,
  ModelProviderTestResult,
  SessionInfo,
  ThemeMode,
  UsageLimits,
  UsageSummary,
  User,
  UserSettings,
  Workspace,
  WorkspaceMember,
  WorkspaceSummary,
} from "../lib/types";

export interface SettingsScreenProps {
  settings: UserSettings;
  user?: User;
  workspace?: Workspace;
  workspaces?: WorkspaceSummary[];
  workspaceMembers?: WorkspaceMember[];
  sessions?: SessionInfo[];
  invites?: InviteRecord[];
  usage?: UsageSummary;
  previewMode: boolean;
  modelProviders?: ModelProvider[];
  onCreateModelProvider?: (input: CreateModelProviderInput) => Promise<ModelProvider>;
  onTestModelProvider?: (providerId: string, activateOnSuccess?: boolean) => Promise<ModelProviderTestResult>;
  onUpdateModelProvider?: (
    providerId: string,
    patch: Partial<CreateModelProviderInput> & { reconfirm_terms?: boolean }
  ) => Promise<ModelProvider>;
  onDeleteModelProvider?: (providerId: string) => Promise<void>;
  onUpdateSettings: (next: UserSettings) => Promise<void>;
  onPreviewSound: () => void;
  onLogout: () => Promise<void>;
  // F-801 Account Profile, Email, Password & Invites
  onUpdateProfile?: (input: {
    display_name?: string;
    phone?: string;
    language?: string;
    timezone?: string;
  }) => Promise<void>;
  onChangeEmail?: (newEmail: string) => Promise<void>;
  onChangePassword?: (input: { current_password: string; new_password: string }) => Promise<void>;
  onCreateInvite?: (invitedEmail?: string) => Promise<{
    id: string;
    invite_token: string;
    invite_url: string;
    invited_email?: string;
    expires_at: string;
  }>;
  onRevokeInvite?: (inviteId: string) => Promise<void>;
  // F-803 MFA
  onEnrollMfa?: () => Promise<{ secret: string; otpauth_uri: string }>;
  onVerifyMfa?: (totpCode: string) => Promise<{ mfa_enabled: true; recovery_codes: string[] }>;
  onDisableMfa?: () => Promise<{ mfa_enabled: false; paused_connections: number }>;
  onRegenerateRecoveryCodes?: () => Promise<{ recovery_codes: string[] }>;
  // F-804 Sessions
  onRefreshSessions?: () => Promise<void>;
  onRevokeSession?: (sessionId: string) => Promise<void>;
  onRevokeAllSessions?: () => Promise<void>;
  // F-806 / F-808 Workspaces & Members
  onCreateWorkspace?: (input: { name: string; kind: "personal" | "team" }) => Promise<void>;
  onUpsertWorkspaceMember?: (input: { account_id?: string; email?: string; role: string }) => Promise<void>;
  onRemoveWorkspaceMember?: (accountId: string) => Promise<void>;
  onTransferOwnership?: (targetAccountId: string) => Promise<void>;
  // F-822 Usage & Limits
  onUpdateUsageLimits?: (input: { scope: "workspace" | "default"; limits: UsageLimits }) => Promise<void>;
}

const MODEL_PROVIDER_PRESETS: Record<
  string,
  { displayName: string; model: string; endpoint: string; evidence: string; region: string; retention: string }
> = {
  openai_compat: {
    displayName: "OpenAI 기본",
    model: "gpt-4o-mini",
    endpoint: "https://api.openai.com/v1/chat/completions",
    evidence: "https://openai.com/enterprise-privacy",
    region: "us",
    retention: "0일 (API 학습 미사용 · Zero Data Retention)",
  },
  anthropic_compat: {
    displayName: "Anthropic Claude",
    model: "claude-sonnet-4-20250514",
    endpoint: "https://api.anthropic.com/v1/messages",
    evidence: "https://www.anthropic.com/legal/commercial-terms",
    region: "us",
    retention: "0일 (API 학습 미사용 · Zero Data Retention)",
  },
};

function formatRoleLabel(role?: string): string {
  switch ((role || "").toLowerCase()) {
    case "owner":
      return "소유자 (owner)";
    case "admin":
      return "관리자 (admin)";
    case "member":
      return "구성원 (member)";
    case "viewer":
      return "보기 전용 (viewer)";
    default:
      return role || "구성원";
  }
}

export function SettingsScreen({
  settings,
  user,
  workspace,
  workspaces = [],
  workspaceMembers = [],
  sessions = [],
  invites = [],
  usage,
  previewMode,
  modelProviders = [],
  onCreateModelProvider,
  onTestModelProvider,
  onUpdateModelProvider,
  onDeleteModelProvider,
  onUpdateSettings,
  onPreviewSound,
  onLogout,
  onUpdateProfile,
  onChangeEmail,
  onChangePassword,
  onCreateInvite,
  onRevokeInvite,
  onEnrollMfa,
  onVerifyMfa,
  onDisableMfa,
  onRegenerateRecoveryCodes,
  onRefreshSessions,
  onRevokeSession,
  onRevokeAllSessions,
  onCreateWorkspace,
  onUpsertWorkspaceMember,
  onRemoveWorkspaceMember,
  onTransferOwnership,
  onUpdateUsageLimits,
}: SettingsScreenProps) {
  const [draft, setDraft] = useState<UserSettings>(settings);
  const [saving, setSaving] = useState(false);
  const [playedHint, setPlayedHint] = useState(false);

  // F-814 Model Provider Registration State
  const [mpProvider, setMpProvider] = useState<"openai_compat" | "anthropic_compat">("openai_compat");
  const [mpKind, setMpKind] = useState<"llm" | "embedding">("llm");
  const [mpDisplayName, setMpDisplayName] = useState("OpenAI 기본");
  const [mpModel, setMpModel] = useState("gpt-4o-mini");
  const [mpEndpoint, setMpEndpoint] = useState("https://api.openai.com/v1/chat/completions");
  const [mpApiKey, setMpApiKey] = useState("");
  const [mpRegion, setMpRegion] = useState("us");
  const [mpRetention, setMpRetention] = useState("0일 (API 학습 미사용 · Zero Data Retention)");
  const [mpEvidenceUrl, setMpEvidenceUrl] = useState("https://openai.com/enterprise-privacy");
  const [mpNoTraining, setMpNoTraining] = useState(false);
  const [mpZeroRetention, setMpZeroRetention] = useState(false);
  const [mpTestOnSave, setMpTestOnSave] = useState(false);
  const [mpSubmitting, setMpSubmitting] = useState(false);
  const [mpError, setMpError] = useState<string | null>(null);
  const [mpBusyId, setMpBusyId] = useState<string | null>(null);
  const [mpTestFeedback, setMpTestFeedback] = useState<Record<string, { ok: boolean; text: string }>>({});

  // F-801 Profile, Email & Password State
  const [profileDisplayName, setProfileDisplayName] = useState(user?.display_name ?? "");
  const [profilePhone, setProfilePhone] = useState(user?.phone ?? "");
  const [profileLanguage, setProfileLanguage] = useState(user?.language ?? "ko");
  const [profileTimezone, setProfileTimezone] = useState(user?.timezone ?? "Asia/Seoul");
  const [profileSaving, setProfileSaving] = useState(false);
  const [profileFeedback, setProfileFeedback] = useState<string | null>(null);
  const [newEmail, setNewEmail] = useState("");
  const [emailBusy, setEmailBusy] = useState(false);
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [passwordBusy, setPasswordBusy] = useState(false);
  const [accountError, setAccountError] = useState<string | null>(null);

  // F-803 MFA State
  const [mfaEnrollment, setMfaEnrollment] = useState<{ secret: string; otpauth_uri: string } | null>(null);
  const [mfaTotpInput, setMfaTotpInput] = useState("");
  const [mfaBusy, setMfaBusy] = useState(false);
  const [mfaConfirmDisable, setMfaConfirmDisable] = useState(false);
  const [mfaFeedback, setMfaFeedback] = useState<string | null>(null);
  const [mfaError, setMfaError] = useState<string | null>(null);
  const [recoveryModalCodes, setRecoveryModalCodes] = useState<string[] | null>(null);

  // F-804 Sessions State
  const [sessionsBusy, setSessionsBusy] = useState(false);

  // F-806 / F-808 Workspaces & Members State
  const [newWsName, setNewWsName] = useState("");
  const [newWsKind, setNewWsKind] = useState<"personal" | "team">("team");
  const [wsBusy, setWsBusy] = useState(false);
  const [memberEmail, setMemberEmail] = useState("");
  const [memberRole, setMemberRole] = useState<"admin" | "member" | "viewer">("member");
  const [memberBusy, setMemberBusy] = useState(false);
  const [memberError, setMemberError] = useState<string | null>(null);

  // F-801 Admin Invite Links State
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteBusy, setInviteBusy] = useState(false);
  const [createdInvite, setCreatedInvite] = useState<{
    invite_url: string;
    invite_token: string;
    invited_email?: string;
    expires_at: string;
  } | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // F-822 Usage Limits Editor State
  const [limitScope, setLimitScope] = useState<"workspace" | "default">("workspace");
  const [limitMonthlyRuns, setLimitMonthlyRuns] = useState(String(usage?.limits?.monthly_run_cap ?? 1000));
  const [limitDailyRuns, setLimitDailyRuns] = useState(String(usage?.limits?.daily_run_cap ?? 100));
  const [limitMonthlyTokens, setLimitMonthlyTokens] = useState(String(usage?.limits?.monthly_token_cap ?? 1000000));
  const [limitMaxAgents, setLimitMaxAgents] = useState(String(usage?.limits?.max_agents ?? 10));
  const [limitBusy, setLimitBusy] = useState(false);
  const [limitFeedback, setLimitFeedback] = useState<string | null>(null);
  const [limitError, setLimitError] = useState<string | null>(null);

  useEffect(() => {
    setDraft(settings);
  }, [settings]);

  useEffect(() => {
    setProfileDisplayName(user?.display_name ?? "");
    setProfilePhone(user?.phone ?? "");
    setProfileLanguage(user?.language ?? "ko");
    setProfileTimezone(user?.timezone ?? "Asia/Seoul");
  }, [user?.display_name, user?.phone, user?.language, user?.timezone]);

  useEffect(() => {
    const src = limitScope === "default" ? usage?.default_limits ?? usage?.limits : usage?.limits;
    if (!src) return;
    if (src.monthly_run_cap !== undefined) setLimitMonthlyRuns(String(src.monthly_run_cap));
    if (src.daily_run_cap !== undefined) setLimitDailyRuns(String(src.daily_run_cap));
    if (src.monthly_token_cap !== undefined) setLimitMonthlyTokens(String(src.monthly_token_cap));
    if (src.max_agents !== undefined) setLimitMaxAgents(String(src.max_agents));
  }, [usage, limitScope]);

  const currentWsSummary = workspaces.find((w) => w.id === workspace?.id);
  const currentWsRole = (currentWsSummary?.role ?? workspace?.role ?? user?.role ?? "owner").toLowerCase();
  const canManageMembers = currentWsRole === "owner" || currentWsRole === "admin";
  const isWorkspaceOwner = currentWsRole === "owner";

  async function copyText(key: string, text: string) {
    try {
      await navigator.clipboard?.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey((c) => (c === key ? null : c)), 1800);
    } catch {
      // Clipboard API unavailable in jsdom
    }
  }

  function handleSelectProviderPreset(next: "openai_compat" | "anthropic_compat") {
    setMpProvider(next);
    const preset = MODEL_PROVIDER_PRESETS[next];
    if (preset) {
      setMpDisplayName(preset.displayName);
      setMpModel(preset.model);
      setMpEndpoint(preset.endpoint);
      setMpEvidenceUrl(preset.evidence);
      setMpRegion(preset.region);
      setMpRetention(preset.retention);
    }
  }

  async function handleAddModelProvider(e: FormEvent) {
    e.preventDefault();
    if (!onCreateModelProvider) return;
    setMpError(null);
    if (!mpApiKey.trim()) {
      setMpError("API 키를 입력해 주세요. 키는 시크릿 저장소에 암호화되어 쓰기 전용으로 보관돼요.");
      return;
    }
    if (!mpNoTraining || !mpZeroRetention) {
      setMpError("학습 미사용(SR-25)과 무보존(D-85) 조건을 모두 확인해야 켤 수 있어요.");
      return;
    }
    if (!mpEvidenceUrl.trim() || !mpRegion.trim() || !mpRetention.trim()) {
      setMpError("보존 정책, 처리 지역, 약관 근거 문서 주소(D-85)를 모두 입력해 주세요.");
      return;
    }

    setMpSubmitting(true);
    try {
      await onCreateModelProvider({
        scope: "workspace",
        kind: mpKind,
        display_name: mpDisplayName.trim() || `${mpProvider} (${mpModel.trim()})`,
        provider: mpProvider,
        default_model: mpModel.trim(),
        endpoint_url: mpEndpoint.trim(),
        api_key: mpApiKey.trim(),
        zero_data_retention: true,
        no_training: true,
        retention_policy: mpRetention.trim(),
        region: mpRegion.trim(),
        evidence_url: mpEvidenceUrl.trim(),
        is_default: mpKind === "llm",
        active: true,
        test_connection: mpTestOnSave,
      });
      setMpApiKey("");
    } catch (err) {
      setMpError(err instanceof Error ? err.message : "모델 제공자를 등록하지 못했어요.");
    } finally {
      setMpSubmitting(false);
    }
  }

  async function handleTestProvider(mp: ModelProvider) {
    if (!onTestModelProvider) return;
    setMpBusyId(mp.id);
    try {
      const res = await onTestModelProvider(mp.id, true);
      setMpTestFeedback((prev) => ({
        ...prev,
        [mp.id]: {
          ok: res.ok,
          text: res.ok
            ? `TLS 인증서 검증 및 연결 통과 (${res.latency_ms}ms, HTTP ${res.status_code})`
            : res.error_summary || `연결 시험 실패 (HTTP ${res.status_code || "오류"})`,
        },
      }));
    } catch (err) {
      setMpTestFeedback((prev) => ({
        ...prev,
        [mp.id]: { ok: false, text: err instanceof Error ? err.message : "연결 시험에 실패했어요." },
      }));
    } finally {
      setMpBusyId(null);
    }
  }

  async function handleToggleProviderActive(mp: ModelProvider) {
    if (!onUpdateModelProvider) return;
    setMpBusyId(mp.id);
    try {
      await onUpdateModelProvider(mp.id, { active: !mp.active });
    } finally {
      setMpBusyId(null);
    }
  }

  async function handleSetDefaultProvider(mp: ModelProvider) {
    if (!onUpdateModelProvider) return;
    setMpBusyId(mp.id);
    try {
      await onUpdateModelProvider(mp.id, { is_default: true, active: true });
    } finally {
      setMpBusyId(null);
    }
  }

  async function handleDeleteProvider(mp: ModelProvider) {
    if (!onDeleteModelProvider) return;
    setMpBusyId(mp.id);
    try {
      await onDeleteModelProvider(mp.id);
    } finally {
      setMpBusyId(null);
    }
  }

  async function handleSave() {
    setSaving(true);
    try {
      await onUpdateSettings(draft);
    } catch {
      // Error toast is shown by App
    } finally {
      setSaving(false);
    }
  }

  function handleSoundPreview() {
    onPreviewSound();
    setPlayedHint(true);
    window.setTimeout(() => setPlayedHint(false), 1800);
  }

  // F-801 Profile / Email / Password handlers
  async function handleSaveProfile(e: FormEvent) {
    e.preventDefault();
    if (!onUpdateProfile) return;
    setProfileSaving(true);
    setAccountError(null);
    setProfileFeedback(null);
    try {
      await onUpdateProfile({
        display_name: profileDisplayName.trim(),
        phone: profilePhone.trim() || undefined,
        language: profileLanguage,
        timezone: profileTimezone.trim() || undefined,
      });
      setProfileFeedback("계정 프로필을 저장했어요.");
    } catch (err) {
      setAccountError(err instanceof Error ? err.message : "프로필을 저장하지 못했어요.");
    } finally {
      setProfileSaving(false);
    }
  }

  async function handleEmailChangeSubmit(e: FormEvent) {
    e.preventDefault();
    if (!onChangeEmail || !newEmail.trim()) return;
    setEmailBusy(true);
    setAccountError(null);
    try {
      await onChangeEmail(newEmail.trim());
      setNewEmail("");
      setProfileFeedback("이메일 주소를 변경했어요.");
    } catch (err) {
      if (!(err instanceof ReauthCancelledError)) {
        setAccountError(err instanceof Error ? err.message : "이메일 변경에 실패했어요.");
      }
    } finally {
      setEmailBusy(false);
    }
  }

  async function handlePasswordChangeSubmit(e: FormEvent) {
    e.preventDefault();
    if (!onChangePassword) return;
    if (newPassword.length < 8) {
      setAccountError("새 비밀번호는 8자 이상으로 입력해 주세요.");
      return;
    }
    setPasswordBusy(true);
    setAccountError(null);
    try {
      await onChangePassword({ current_password: currentPassword, new_password: newPassword });
      setCurrentPassword("");
      setNewPassword("");
      setProfileFeedback("비밀번호를 변경했고 모든 기기의 세션이 안전하게 해제됐어요.");
    } catch (err) {
      setAccountError(err instanceof Error ? err.message : "비밀번호를 변경하지 못했어요.");
    } finally {
      setPasswordBusy(false);
    }
  }

  // F-803 MFA handlers
  async function handleStartEnrollMfa() {
    if (!onEnrollMfa) return;
    setMfaBusy(true);
    setMfaError(null);
    setMfaFeedback(null);
    try {
      const res = await onEnrollMfa();
      setMfaEnrollment(res);
      setMfaTotpInput("");
    } catch (err) {
      setMfaError(err instanceof Error ? err.message : "다중 인증 등록을 시작하지 못했어요.");
    } finally {
      setMfaBusy(false);
    }
  }

  async function handleVerifyEnrollMfa(e: FormEvent) {
    e.preventDefault();
    if (!onVerifyMfa) return;
    if (!/^\d{6}$/.test(mfaTotpInput.trim())) {
      setMfaError("인증 앱에 표시된 6자리 숫자를 입력해 주세요.");
      return;
    }
    setMfaBusy(true);
    setMfaError(null);
    try {
      const res = await onVerifyMfa(mfaTotpInput.trim());
      setMfaEnrollment(null);
      setMfaTotpInput("");
      setMfaFeedback("다중 인증(TOTP)이 켜졌어요.");
      if (Array.isArray(res.recovery_codes) && res.recovery_codes.length > 0) {
        setRecoveryModalCodes(res.recovery_codes);
      }
    } catch (err) {
      setMfaError(err instanceof Error ? err.message : "인증 코드 확인에 실패했어요.");
    } finally {
      setMfaBusy(false);
    }
  }

  async function handleRegenerateCodes() {
    if (!onRegenerateRecoveryCodes) return;
    setMfaBusy(true);
    setMfaError(null);
    try {
      const res = await onRegenerateRecoveryCodes();
      if (Array.isArray(res.recovery_codes) && res.recovery_codes.length > 0) {
        setRecoveryModalCodes(res.recovery_codes);
      }
    } catch (err) {
      if (!(err instanceof ReauthCancelledError)) {
        setMfaError(err instanceof Error ? err.message : "복구 코드를 다시 만들지 못했어요.");
      }
    } finally {
      setMfaBusy(false);
    }
  }

  async function handleConfirmDisableMfa() {
    if (!onDisableMfa) return;
    setMfaBusy(true);
    setMfaError(null);
    try {
      const res = await onDisableMfa();
      setMfaConfirmDisable(false);
      setMfaFeedback(
        res.paused_connections > 0
          ? `다중 인증을 껐어요. 외부 계정 연결 ${res.paused_connections}개가 안전을 위해 일시 중지됐어요.`
          : "다중 인증을 껐어요."
      );
    } catch (err) {
      if (!(err instanceof ReauthCancelledError)) {
        setMfaError(err instanceof Error ? err.message : "다중 인증을 끄지 못했어요.");
      }
    } finally {
      setMfaBusy(false);
    }
  }

  // F-806 / F-808 Workspaces & Members handlers
  async function handleCreateWorkspaceSubmit(e: FormEvent) {
    e.preventDefault();
    if (!onCreateWorkspace || !newWsName.trim()) return;
    setWsBusy(true);
    setMemberError(null);
    try {
      await onCreateWorkspace({ name: newWsName.trim(), kind: newWsKind });
      setNewWsName("");
    } catch (err) {
      setMemberError(err instanceof Error ? err.message : "작업 공간을 만들지 못했어요.");
    } finally {
      setWsBusy(false);
    }
  }

  async function handleAddMemberSubmit(e: FormEvent) {
    e.preventDefault();
    if (!onUpsertWorkspaceMember || !memberEmail.trim()) return;
    setMemberBusy(true);
    setMemberError(null);
    try {
      await onUpsertWorkspaceMember({ email: memberEmail.trim(), role: memberRole });
      setMemberEmail("");
    } catch (err) {
      if (!(err instanceof ReauthCancelledError)) {
        setMemberError(err instanceof Error ? err.message : "구성원을 추가하지 못했어요.");
      }
    } finally {
      setMemberBusy(false);
    }
  }

  // F-801 Admin Invite submit
  async function handleGenerateInvite(e: FormEvent) {
    e.preventDefault();
    if (!onCreateInvite) return;
    setInviteBusy(true);
    try {
      const res = await onCreateInvite(inviteEmail.trim() || undefined);
      setCreatedInvite({
        invite_url: res.invite_url,
        invite_token: res.invite_token,
        invited_email: res.invited_email,
        expires_at: res.expires_at,
      });
      setInviteEmail("");
    } finally {
      setInviteBusy(false);
    }
  }

  // F-822 Usage Limits submit
  async function handleSaveLimits(e: FormEvent) {
    e.preventDefault();
    if (!onUpdateUsageLimits) return;
    setLimitBusy(true);
    setLimitError(null);
    setLimitFeedback(null);
    try {
      await onUpdateUsageLimits({
        scope: limitScope,
        limits: {
          monthly_run_cap: Number(limitMonthlyRuns) || undefined,
          daily_run_cap: Number(limitDailyRuns) || undefined,
          monthly_token_cap: Number(limitMonthlyTokens) || undefined,
          max_agents: Number(limitMaxAgents) || undefined,
        },
      });
      setLimitFeedback(
        limitScope === "default" ? "설치본 기본 상한을 저장했어요." : "현재 작업 공간 한도를 저장했어요."
      );
    } catch (err) {
      setLimitError(err instanceof Error ? err.message : "사용 한도를 저장하지 못했어요.");
    } finally {
      setLimitBusy(false);
    }
  }

  const activeRealProviders = modelProviders.filter(
    (m) => m.active && m.provider !== "local_mock" && m.kind !== "embedding"
  );
  const usagePct = Math.max(0, Math.min(100, usage?.percent_used ?? 0));

  return (
    <div className="dd-stack dd-stack--lg" style={{ maxWidth: 920 }}>
      <div className="dd-page-head" style={{ marginBottom: 0 }}>
        <div>
          <h1 className="dd-page-title">설정</h1>
          <p className="dd-page-subtitle">
            계정 프로필, 다중 인증, 활성 세션, 작업 공간 구성원, 사용량 한도, AI 모델, 알림과 테마를 관리해요.
          </p>
        </div>
        <button type="button" className="dd-btn dd-btn--primary" onClick={() => void handleSave()} disabled={saving}>
          {saving ? "저장 중..." : "설정 저장하기"}
        </button>
      </div>

      {/* 1. Usage & Workspace Limits Dashboard (F-822) */}
      {usage && typeof usage === "object" && !Array.isArray(usage) && (
        <section className="dd-card dd-stack" id="usage-dashboard-section" aria-labelledby="usage-dashboard-heading">
          <div className="dd-row dd-row--between">
            <div>
              <h2 id="usage-dashboard-heading" style={{ margin: 0, fontSize: 19 }}>
                사용량 및 작업 공간 한도 (F-822)
              </h2>
              <p className="dd-help" style={{ margin: "2px 0 0" }}>
                일별 ({usage.period_day || "-"}) · 월별 ({usage.period_month || "-"}) 실행·토큰·비용·보안 지표를 확인해요.
              </p>
            </div>
            <div className="dd-row" style={{ gap: 6 }}>
              {(usage.percent_used ?? 0) >= 100 && <StatusBadge variant="danger" label="100% 한도 도달" icon="danger" />}
              {(usage.percent_used ?? 0) >= 80 && (usage.percent_used ?? 0) < 100 && (
                <StatusBadge variant="warning" label="80% 도달 주의" icon="warn" />
              )}
              <StatusBadge
                variant="info"
                label={`에이전트 ${usage.agent_count ?? 0} / ${usage.limits?.max_agents ?? "무제한"}`}
              />
            </div>
          </div>

          {/* Quota Progress Bar */}
          <div className="dd-stack dd-stack--sm">
            <div className="dd-row dd-row--between" style={{ fontSize: 14 }}>
              <span>
                월간 실행 한도 사용률: <strong>{usage.percent_used ?? 0}%</strong> (남은 실행:{" "}
                <strong>{(usage.remaining_runs ?? 0).toLocaleString()}회</strong>)
              </span>
              <span className="dd-help">
                {(usage.monthly_totals?.run_count ?? 0).toLocaleString()} /{" "}
                {(usage.limits?.monthly_run_cap ?? 0).toLocaleString()}회
              </span>
            </div>
            <div
              role="progressbar"
              aria-label="월간 실행 한도 사용률"
              aria-valuenow={usage.percent_used ?? 0}
              aria-valuemin={0}
              aria-valuemax={100}
              style={{
                width: "100%",
                height: 12,
                borderRadius: "var(--radius-full)",
                background: "var(--bg-sunken)",
                border: "1px solid var(--border-default)",
                overflow: "hidden",
              }}
            >
              <div
                style={{
                  width: `${usagePct}%`,
                  height: "100%",
                  background:
                    (usage.percent_used ?? 0) >= 100
                      ? "var(--action-danger-bg-default)"
                      : (usage.percent_used ?? 0) >= 80
                        ? "var(--color-primary-500)"
                        : "var(--status-success-icon)",
                }}
              />
            </div>
          </div>

          {/* Daily & Monthly Metrics Grid */}
          <div className="dd-grid dd-grid--3">
            {[
              { key: "run_count", label: "실행 수", unit: "회" },
              { key: "model_token_count", label: "모델 토큰", unit: "토큰" },
              { key: "model_cost", label: "모델 비용", unit: "단위" },
              { key: "sandbox_seconds", label: "샌드박스 시간", unit: "초" },
              { key: "external_request_count", label: "외부 요청", unit: "건" },
              { key: "tool_call_count", label: "도구 호출", unit: "회" },
            ].map((m) => (
              <div key={m.key} className="dd-card dd-card--sunken" style={{ padding: "var(--space-3) var(--space-4)" }}>
                <div className="dd-help">{m.label}</div>
                <div style={{ fontSize: 18, fontWeight: 700, marginTop: 2 }}>
                  {(usage.monthly_totals?.[m.key] ?? 0).toLocaleString()} {m.unit}
                </div>
                <div className="dd-help">
                  오늘: {(usage.daily_totals?.[m.key] ?? 0).toLocaleString()} {m.unit}
                </div>
              </div>
            ))}
          </div>

          <div className="dd-card dd-card--sunken dd-row dd-row--between" style={{ padding: "var(--space-3) var(--space-4)" }}>
            <span style={{ fontSize: 14 }}>
              <strong>가드 판정 / 차단 (월간):</strong> {(usage.monthly_totals?.guard_verdict_count ?? 0).toLocaleString()}건 판정 ·{" "}
              {(usage.monthly_totals?.guard_block_count ?? 0).toLocaleString()}건 차단
            </span>
            <span className="dd-help">
              오늘: {(usage.daily_totals?.guard_verdict_count ?? 0).toLocaleString()}건 판정 ·{" "}
              {(usage.daily_totals?.guard_block_count ?? 0).toLocaleString()}건 차단
            </span>
          </div>

          {/* Limit Editor */}
          {onUpdateUsageLimits && (
            <form
              onSubmit={handleSaveLimits}
              className="dd-card dd-card--sunken dd-stack dd-stack--sm"
              style={{ padding: "var(--space-4)" }}
            >
              <div className="dd-row dd-row--between">
                <strong style={{ fontSize: 15 }}>한도 설정</strong>
                {user?.is_inst_admin && (
                  <div className="dd-row" style={{ gap: 6 }}>
                    <button
                      type="button"
                      className={`dd-btn ${limitScope === "workspace" ? "dd-btn--secondary" : "dd-btn--ghost"} dd-btn--sm`}
                      onClick={() => setLimitScope("workspace")}
                    >
                      현재 작업 공간 한도
                    </button>
                    <button
                      type="button"
                      className={`dd-btn ${limitScope === "default" ? "dd-btn--secondary" : "dd-btn--ghost"} dd-btn--sm`}
                      onClick={() => setLimitScope("default")}
                    >
                      설치본 기본 상한 (관리자)
                    </button>
                  </div>
                )}
              </div>
              <p className="dd-help" style={{ margin: 0 }}>
                {limitScope === "default"
                  ? "모든 작업 공간에 적용되는 설치본 기본 최대 상한을 정해요."
                  : "작업 공간 한도는 설치본 기본 상한 이하로 더 좁힐 수 있어요."}
              </p>

              <div className="dd-grid dd-grid--2">
                <div className="dd-field">
                  <label htmlFor="limit-monthly-runs" className="dd-label">
                    월간 최대 실행 수
                  </label>
                  <input
                    id="limit-monthly-runs"
                    type="number"
                    min={1}
                    className="dd-input"
                    value={limitMonthlyRuns}
                    onChange={(e) => setLimitMonthlyRuns(e.target.value)}
                  />
                </div>
                <div className="dd-field">
                  <label htmlFor="limit-daily-runs" className="dd-label">
                    일간 최대 실행 수
                  </label>
                  <input
                    id="limit-daily-runs"
                    type="number"
                    min={1}
                    className="dd-input"
                    value={limitDailyRuns}
                    onChange={(e) => setLimitDailyRuns(e.target.value)}
                  />
                </div>
                <div className="dd-field">
                  <label htmlFor="limit-monthly-tokens" className="dd-label">
                    월간 최대 토큰 수
                  </label>
                  <input
                    id="limit-monthly-tokens"
                    type="number"
                    min={1}
                    className="dd-input"
                    value={limitMonthlyTokens}
                    onChange={(e) => setLimitMonthlyTokens(e.target.value)}
                  />
                </div>
                <div className="dd-field">
                  <label htmlFor="limit-max-agents" className="dd-label">
                    최대 에이전트 수
                  </label>
                  <input
                    id="limit-max-agents"
                    type="number"
                    min={1}
                    className="dd-input"
                    value={limitMaxAgents}
                    onChange={(e) => setLimitMaxAgents(e.target.value)}
                  />
                </div>
              </div>

              {limitFeedback && (
                <div role="status" className="dd-help" style={{ color: "var(--status-success-text)", fontWeight: 600 }}>
                  {limitFeedback}
                </div>
              )}
              {limitError && (
                <p role="alert" style={{ margin: 0, color: "var(--status-danger-text)", fontSize: 14, fontWeight: 600 }}>
                  {limitError}
                </p>
              )}

              <div className="dd-row" style={{ justifyContent: "flex-end" }}>
                <button type="submit" className="dd-btn dd-btn--secondary dd-btn--sm" disabled={limitBusy}>
                  {limitBusy ? "저장 중..." : limitScope === "default" ? "기본 상한 저장" : "작업 공간 한도 저장"}
                </button>
              </div>
            </form>
          )}
        </section>
      )}

      {/* 2. Account Profile, Email & Password Card (F-801) */}
      <section className="dd-card dd-stack" id="account-profile-section" aria-labelledby="account-profile-heading">
        <div className="dd-row dd-row--between">
          <div className="dd-row">
            <DuckIcon size={22} style={{ color: "var(--color-primary-700)" }} />
            <div>
              <h2 id="account-profile-heading" style={{ margin: 0, fontSize: 19 }}>
                계정 프로필 및 비밀번호 (F-801)
              </h2>
              <p className="dd-help" style={{ margin: "2px 0 0" }}>
                표시 이름, 언어, 시간대, 이메일, 비밀번호를 관리해요.
              </p>
            </div>
          </div>
          {user?.is_inst_admin && <StatusBadge variant="attention" label="설치 관리자" icon="shield" />}
        </div>

        {onUpdateProfile && (
          <form onSubmit={handleSaveProfile} className="dd-stack dd-stack--sm">
            <div className="dd-grid dd-grid--2">
              <div className="dd-field">
                <label htmlFor="profile-display-name" className="dd-label">
                  표시 이름
                </label>
                <input
                  id="profile-display-name"
                  type="text"
                  className="dd-input"
                  value={profileDisplayName}
                  onChange={(e) => setProfileDisplayName(e.target.value)}
                  required
                />
              </div>
              <div className="dd-field">
                <label htmlFor="profile-phone" className="dd-label">
                  연락처 (선택)
                </label>
                <input
                  id="profile-phone"
                  type="tel"
                  className="dd-input"
                  placeholder="선택 입력"
                  value={profilePhone}
                  onChange={(e) => setProfilePhone(e.target.value)}
                />
              </div>
              <div className="dd-field">
                <label htmlFor="profile-language" className="dd-label">
                  언어
                </label>
                <select
                  id="profile-language"
                  className="dd-select"
                  value={profileLanguage}
                  onChange={(e) => setProfileLanguage(e.target.value)}
                >
                  <option value="ko">한국어 (ko)</option>
                  <option value="en">English (en)</option>
                </select>
              </div>
              <div className="dd-field">
                <label htmlFor="profile-timezone" className="dd-label">
                  시간대
                </label>
                <input
                  id="profile-timezone"
                  type="text"
                  className="dd-input"
                  placeholder="Asia/Seoul"
                  value={profileTimezone}
                  onChange={(e) => setProfileTimezone(e.target.value)}
                />
              </div>
            </div>
            <div className="dd-row" style={{ justifyContent: "flex-end" }}>
              <button type="submit" className="dd-btn dd-btn--secondary dd-btn--sm" disabled={profileSaving}>
                {profileSaving ? "저장 중..." : "프로필 저장"}
              </button>
            </div>
          </form>
        )}

        {onChangeEmail && (
          <>
            <hr className="dd-divider" />
            <form onSubmit={handleEmailChangeSubmit} className="dd-stack dd-stack--sm">
              <strong style={{ fontSize: 15 }}>이메일 변경 (현재: {user?.email || "owner@example.com"})</strong>
              <div className="dd-row">
                <input
                  id="account-new-email"
                  type="email"
                  className="dd-input"
                  style={{ flex: 1 }}
                  aria-label="새 이메일 주소"
                  placeholder="새 이메일 주소를 입력하세요"
                  value={newEmail}
                  onChange={(e) => setNewEmail(e.target.value)}
                  required
                />
                <button type="submit" className="dd-btn dd-btn--secondary dd-btn--sm" disabled={emailBusy || !newEmail.trim()}>
                  {emailBusy ? "변경 중..." : "본인 확인 후 이메일 변경"}
                </button>
              </div>
            </form>
          </>
        )}

        {onChangePassword && (
          <>
            <hr className="dd-divider" />
            <form onSubmit={handlePasswordChangeSubmit} className="dd-stack dd-stack--sm">
              <strong style={{ fontSize: 15 }}>비밀번호 변경</strong>
              <p className="dd-help" style={{ margin: 0 }}>
                비밀번호를 바꾸면 보안을 위해 현재 기기를 포함한 모든 활성 세션이 로그아웃돼요.
              </p>
              <div className="dd-grid dd-grid--2">
                <div className="dd-field">
                  <label htmlFor="account-current-pw" className="dd-label">
                    현재 비밀번호
                  </label>
                  <input
                    id="account-current-pw"
                    type="password"
                    className="dd-input"
                    value={currentPassword}
                    onChange={(e) => setCurrentPassword(e.target.value)}
                    required
                  />
                </div>
                <div className="dd-field">
                  <label htmlFor="account-new-pw" className="dd-label">
                    새 비밀번호 (8자 이상)
                  </label>
                  <input
                    id="account-new-pw"
                    type="password"
                    className="dd-input"
                    minLength={8}
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    required
                  />
                </div>
              </div>
              <div className="dd-row" style={{ justifyContent: "flex-end" }}>
                <button type="submit" className="dd-btn dd-btn--secondary dd-btn--sm" disabled={passwordBusy}>
                  {passwordBusy ? "변경 중..." : "비밀번호 변경"}
                </button>
              </div>
            </form>
          </>
        )}

        {profileFeedback && (
          <div role="status" className="dd-help" style={{ color: "var(--status-success-text)", fontWeight: 600 }}>
            {profileFeedback}
          </div>
        )}
        {accountError && (
          <p role="alert" style={{ margin: 0, color: "var(--status-danger-text)", fontSize: 14, fontWeight: 600 }}>
            {accountError}
          </p>
        )}
      </section>

      {/* 3. MFA (TOTP) Card (F-803) */}
      <section className="dd-card dd-stack" id="mfa-section" aria-labelledby="mfa-heading">
        <div className="dd-row dd-row--between">
          <div>
            <h2 id="mfa-heading" style={{ margin: 0, fontSize: 19, display: "inline-flex", alignItems: "center", gap: 8 }}>
              <LockIcon size={18} /> 다중 인증 (MFA · TOTP)
            </h2>
            <p className="dd-help" style={{ margin: "2px 0 0" }}>
              외부 계정 연결과 민감한 보안 변경을 안전하게 보호해요.
            </p>
          </div>
          <StatusBadge
            variant={user?.mfa_enabled ? "success" : "warning"}
            label={user?.mfa_enabled ? "다중 인증 켜짐" : "다중 인증 꺼짐"}
            icon={user?.mfa_enabled ? "shield" : "warn"}
          />
        </div>

        {user?.recovery_cooldown_until && new Date(user.recovery_cooldown_until).getTime() > Date.now() && (
          <div
            className="dd-card"
            style={{
              padding: "var(--space-3)",
              background: "var(--status-warning-bg-subtle)",
              color: "var(--status-warning-text)",
              fontSize: 13,
              fontWeight: 600,
            }}
          >
            복구 코드 로그인 보호 쿨다운 중이에요 ({formatTime(user.recovery_cooldown_until)}까지 외부 계정 연결 추가·재개 제한).
          </div>
        )}

        {!user?.mfa_enabled ? (
          <div className="dd-stack dd-stack--sm">
            {!mfaEnrollment ? (
              <div className="dd-row">
                {onEnrollMfa && (
                  <button
                    type="button"
                    className="dd-btn dd-btn--primary dd-btn--sm"
                    onClick={() => void handleStartEnrollMfa()}
                    disabled={mfaBusy}
                  >
                    {mfaBusy ? "준비 중..." : "다중 인증(TOTP) 켜기"}
                  </button>
                )}
              </div>
            ) : (
              <form
                onSubmit={handleVerifyEnrollMfa}
                className="dd-card dd-card--sunken dd-stack dd-stack--sm"
                style={{ padding: "var(--space-4)" }}
                data-testid="mfa-enroll-panel"
              >
                <strong>인증 앱(Authenticator)에 아래 키를 등록한 뒤 6자리 코드를 입력해 주세요</strong>
                <div className="dd-stack dd-stack--sm">
                  <div className="dd-row dd-row--between">
                    <span className="dd-mono" style={{ wordBreak: "break-all" }}>
                      수동 시크릿: <strong>{mfaEnrollment.secret}</strong>
                    </span>
                    <button
                      type="button"
                      className="dd-btn dd-btn--secondary dd-btn--sm"
                      onClick={() => void copyText("mfa-secret", mfaEnrollment.secret)}
                    >
                      {copiedKey === "mfa-secret" ? "복사됨" : "시크릿 복사"}
                    </button>
                  </div>
                  <div className="dd-row dd-row--between">
                    <span className="dd-mono dd-help" style={{ wordBreak: "break-all" }}>
                      URI: {mfaEnrollment.otpauth_uri}
                    </span>
                    <button
                      type="button"
                      className="dd-btn dd-btn--ghost dd-btn--sm"
                      onClick={() => void copyText("mfa-uri", mfaEnrollment.otpauth_uri)}
                    >
                      {copiedKey === "mfa-uri" ? "복사됨" : "URI 복사"}
                    </button>
                  </div>
                </div>
                <div className="dd-row">
                  <input
                    id="mfa-verify-code"
                    type="text"
                    inputMode="numeric"
                    maxLength={6}
                    className="dd-input dd-mono"
                    style={{ maxWidth: 180 }}
                    aria-label="TOTP 6자리 인증 코드"
                    placeholder="6자리 숫자"
                    value={mfaTotpInput}
                    onChange={(e) => setMfaTotpInput(e.target.value.replace(/\D/g, "").slice(0, 6))}
                    required
                  />
                  <button type="submit" className="dd-btn dd-btn--primary dd-btn--sm" disabled={mfaBusy}>
                    {mfaBusy ? "확인 중..." : "코드 확인하고 켜기"}
                  </button>
                  <button
                    type="button"
                    className="dd-btn dd-btn--ghost dd-btn--sm"
                    onClick={() => setMfaEnrollment(null)}
                    disabled={mfaBusy}
                  >
                    취소
                  </button>
                </div>
              </form>
            )}
          </div>
        ) : (
          <div className="dd-stack dd-stack--sm">
            <div className="dd-row">
              {onRegenerateRecoveryCodes && (
                <button
                  type="button"
                  className="dd-btn dd-btn--secondary dd-btn--sm"
                  onClick={() => void handleRegenerateCodes()}
                  disabled={mfaBusy}
                >
                  복구 코드 다시 만들기
                </button>
              )}
              {onDisableMfa && !mfaConfirmDisable && (
                <button
                  type="button"
                  className="dd-btn dd-btn--danger-outline dd-btn--sm"
                  onClick={() => setMfaConfirmDisable(true)}
                  disabled={mfaBusy}
                >
                  다중 인증 끄기
                </button>
              )}
            </div>

            {mfaConfirmDisable && (
              <div
                className="dd-card dd-stack dd-stack--sm"
                style={{
                  padding: "var(--space-4)",
                  background: "var(--status-warning-bg-subtle)",
                  color: "var(--status-warning-text)",
                }}
              >
                <strong>주의: 다중 인증을 끄면 연결된 외부 계정이 모두 일시 중지(paused)돼요.</strong>
                <div className="dd-help" style={{ color: "inherit" }}>
                  계속하려면 본인 재확인을 거쳐야 해요.
                </div>
                <div className="dd-row">
                  <button
                    type="button"
                    className="dd-btn dd-btn--danger dd-btn--sm"
                    onClick={() => void handleConfirmDisableMfa()}
                    disabled={mfaBusy}
                  >
                    {mfaBusy ? "끄는 중..." : "본인 확인 후 다중 인증 끄기"}
                  </button>
                  <button
                    type="button"
                    className="dd-btn dd-btn--ghost dd-btn--sm"
                    onClick={() => setMfaConfirmDisable(false)}
                    disabled={mfaBusy}
                  >
                    취소
                  </button>
                </div>
              </div>
            )}
          </div>
        )}

        {mfaFeedback && (
          <div role="status" className="dd-help" style={{ color: "var(--status-success-text)", fontWeight: 600 }}>
            {mfaFeedback}
          </div>
        )}
        {mfaError && (
          <p role="alert" style={{ margin: 0, color: "var(--status-danger-text)", fontSize: 14, fontWeight: 600 }}>
            {mfaError}
          </p>
        )}
      </section>

      {/* 4. Active Sessions Card (F-804) */}
      {(sessions.length > 0 || onRevokeAllSessions || onRefreshSessions) && (
        <section className="dd-card dd-stack" id="sessions-section" aria-labelledby="sessions-heading">
          <div className="dd-row dd-row--between">
            <div>
              <h2 id="sessions-heading" style={{ margin: 0, fontSize: 19 }}>
                활성 세션 ({sessions.length})
              </h2>
              <p className="dd-help" style={{ margin: "2px 0 0" }}>
                로그인되어 있는 기기를 확인하고 원격으로 세션을 끊을 수 있어요.
              </p>
            </div>
            <div className="dd-row" style={{ gap: 6 }}>
              {onRefreshSessions && (
                <button
                  type="button"
                  className="dd-btn dd-btn--ghost dd-btn--sm"
                  onClick={() => void onRefreshSessions()}
                  disabled={sessionsBusy}
                >
                  새로고침
                </button>
              )}
              {onRevokeAllSessions && (
                <button
                  type="button"
                  className="dd-btn dd-btn--danger-outline dd-btn--sm"
                  disabled={sessionsBusy}
                  onClick={async () => {
                    setSessionsBusy(true);
                    try {
                      await onRevokeAllSessions();
                    } finally {
                      setSessionsBusy(false);
                    }
                  }}
                >
                  모든 기기에서 로그아웃
                </button>
              )}
            </div>
          </div>

          {sessions.length === 0 ? (
            <p className="dd-help" style={{ margin: 0 }}>
              표시할 활성 세션이 없어요.
            </p>
          ) : (
            <div className="dd-stack dd-stack--sm">
              {sessions.map((sess) => (
                <div
                  key={sess.id}
                  className="dd-row dd-row--between"
                  style={{
                    padding: "var(--space-3) var(--space-4)",
                    borderRadius: "var(--radius-md)",
                    background: "var(--bg-sunken)",
                  }}
                >
                  <div>
                    <div className="dd-row" style={{ gap: 8 }}>
                      <strong>{sess.device_label || "웹 브라우저"}</strong>
                      {sess.is_current && <StatusBadge variant="success" label="현재 기기" icon="check" />}
                    </div>
                    <div className="dd-help">
                      시작: {formatTime(sess.created_at)} · 최근 활동: {formatTime(sess.last_used_at)} · 만료:{" "}
                      {formatTime(sess.expires_at)}
                    </div>
                  </div>
                  {onRevokeSession && (
                    <button
                      type="button"
                      className="dd-btn dd-btn--danger-outline dd-btn--sm"
                      disabled={sessionsBusy}
                      onClick={async () => {
                        setSessionsBusy(true);
                        try {
                          await onRevokeSession(sess.id);
                        } finally {
                          setSessionsBusy(false);
                        }
                      }}
                    >
                      끊기
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {/* 5. Workspaces & Members Card (F-806, F-808) */}
      <section className="dd-card dd-stack" id="workspaces-members-section" aria-labelledby="workspaces-members-heading">
        <div className="dd-row dd-row--between">
          <div>
            <h2 id="workspaces-members-heading" style={{ margin: 0, fontSize: 19 }}>
              작업 공간 및 구성원 (F-806 · F-808)
            </h2>
            <p className="dd-help" style={{ margin: "2px 0 0" }}>
              현재 공간: <strong>{workspace?.name || "내 개인 작업 공간"}</strong> (
              {workspace?.kind === "team" ? "팀 공간" : "개인 공간"})
            </p>
          </div>
          <StatusBadge variant="info" label={`내 역할: ${formatRoleLabel(currentWsRole)}`} />
        </div>

        {/* Create new workspace form */}
        {onCreateWorkspace && (
          <form onSubmit={handleCreateWorkspaceSubmit} className="dd-row">
            <input
              type="text"
              className="dd-input"
              style={{ flex: 1, minWidth: 180 }}
              aria-label="새 작업 공간 이름"
              placeholder="새 작업 공간 이름"
              value={newWsName}
              onChange={(e) => setNewWsName(e.target.value)}
              required
            />
            <select
              className="dd-select"
              style={{ width: "auto" }}
              aria-label="새 작업 공간 종류"
              value={newWsKind}
              onChange={(e) => setNewWsKind(e.target.value as "personal" | "team")}
            >
              <option value="personal">개인 공간</option>
              <option value="team">팀 공간</option>
            </select>
            <button type="submit" className="dd-btn dd-btn--secondary dd-btn--sm" disabled={wsBusy || !newWsName.trim()}>
              <PlusIcon size={15} /> {wsBusy ? "만드는 중..." : "작업 공간 만들기"}
            </button>
          </form>
        )}

        {/* Team Workspace Members (ONLY display_name, email, role) */}
        {(workspace?.kind === "team" || workspaceMembers.length > 0) && (
          <div className="dd-stack dd-stack--sm" style={{ paddingTop: 8, borderTop: "1px solid var(--border-default)" }}>
            <strong style={{ fontSize: 15 }}>작업 공간 구성원 ({workspaceMembers.length}명)</strong>

            {workspaceMembers.length === 0 ? (
              <p className="dd-help" style={{ margin: 0 }}>
                아직 추가된 팀 구성원이 없어요.
              </p>
            ) : (
              <div className="dd-stack dd-stack--sm">
                {workspaceMembers.map((m) => (
                  <div
                    key={m.account_id}
                    className="dd-row dd-row--between"
                    style={{
                      padding: "var(--space-3) var(--space-4)",
                      borderRadius: "var(--radius-md)",
                      background: "var(--bg-sunken)",
                    }}
                  >
                    <div>
                      <strong>{m.display_name}</strong>{" "}
                      <span className="dd-help">({m.email})</span>
                      <div className="dd-help">역할: {formatRoleLabel(m.role)}</div>
                    </div>
                    <div className="dd-row" style={{ gap: 6 }}>
                      {canManageMembers && onUpsertWorkspaceMember && m.account_id !== user?.id && m.role !== "owner" && (
                        <select
                          aria-label={`${m.display_name} 역할 변경`}
                          className="dd-select"
                          style={{ width: "auto", minHeight: 36, padding: "4px 8px", fontSize: 13 }}
                          value={m.role}
                          disabled={memberBusy}
                          onChange={async (e) => {
                            setMemberBusy(true);
                            setMemberError(null);
                            try {
                              await onUpsertWorkspaceMember({ account_id: m.account_id, role: e.target.value });
                            } catch (err) {
                              if (!(err instanceof ReauthCancelledError)) {
                                setMemberError(err instanceof Error ? err.message : "역할을 변경하지 못했어요.");
                              }
                            } finally {
                              setMemberBusy(false);
                            }
                          }}
                        >
                          <option value="admin">관리자</option>
                          <option value="member">구성원</option>
                          <option value="viewer">보기 전용</option>
                        </select>
                      )}
                      {isWorkspaceOwner && onTransferOwnership && m.account_id !== user?.id && (
                        <button
                          type="button"
                          className="dd-btn dd-btn--ghost dd-btn--sm"
                          disabled={memberBusy}
                          onClick={async () => {
                            setMemberBusy(true);
                            setMemberError(null);
                            try {
                              await onTransferOwnership(m.account_id);
                            } catch (err) {
                              if (!(err instanceof ReauthCancelledError)) {
                                setMemberError(err instanceof Error ? err.message : "소유권을 넘기지 못했어요.");
                              }
                            } finally {
                              setMemberBusy(false);
                            }
                          }}
                        >
                          소유권 넘기기
                        </button>
                      )}
                      {canManageMembers && onRemoveWorkspaceMember && m.account_id !== user?.id && m.role !== "owner" && (
                        <button
                          type="button"
                          className="dd-btn dd-btn--danger-outline dd-btn--sm"
                          disabled={memberBusy}
                          onClick={async () => {
                            setMemberBusy(true);
                            setMemberError(null);
                            try {
                              await onRemoveWorkspaceMember(m.account_id);
                            } catch (err) {
                              setMemberError(err instanceof Error ? err.message : "구성원을 내보내지 못했어요.");
                            } finally {
                              setMemberBusy(false);
                            }
                          }}
                        >
                          제거
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}

            {canManageMembers && onUpsertWorkspaceMember && (
              <form onSubmit={handleAddMemberSubmit} className="dd-row">
                <input
                  type="email"
                  className="dd-input"
                  style={{ flex: 1, minWidth: 180 }}
                  aria-label="추가할 구성원 이메일"
                  placeholder="가입된 구성원 이메일"
                  value={memberEmail}
                  onChange={(e) => setMemberEmail(e.target.value)}
                  required
                />
                <select
                  className="dd-select"
                  style={{ width: "auto" }}
                  aria-label="추가할 구성원 역할"
                  value={memberRole}
                  onChange={(e) => setMemberRole(e.target.value as "admin" | "member" | "viewer")}
                >
                  <option value="member">구성원</option>
                  <option value="admin">관리자</option>
                  <option value="viewer">보기 전용</option>
                </select>
                <button type="submit" className="dd-btn dd-btn--secondary dd-btn--sm" disabled={memberBusy}>
                  구성원 추가
                </button>
              </form>
            )}
          </div>
        )}

        {memberError && (
          <p role="alert" style={{ margin: 0, color: "var(--status-danger-text)", fontSize: 14, fontWeight: 600 }}>
            {memberError}
          </p>
        )}
      </section>

      {/* 6. Admin Invite Links Card (F-801 — visible ONLY when user?.is_inst_admin) */}
      {user?.is_inst_admin && (
        <section className="dd-card dd-stack" id="admin-invites-section" aria-labelledby="admin-invites-heading">
          <div className="dd-row dd-row--between">
            <div>
              <h2 id="admin-invites-heading" style={{ margin: 0, fontSize: 19 }}>
                설치 관리자 초대 링크 관리 (F-801)
              </h2>
              <p className="dd-help" style={{ margin: "2px 0 0" }}>
                72시간 동안 유효한 1회용 초대 링크를 만들어 새 구성원을 초대할 수 있어요.
              </p>
            </div>
            <StatusBadge variant="attention" label="관리자 전용" icon="shield" />
          </div>

          {onCreateInvite && (
            <form onSubmit={handleGenerateInvite} className="dd-row">
              <input
                type="email"
                className="dd-input"
                style={{ flex: 1 }}
                aria-label="초대 대상 이메일 (선택)"
                placeholder="특정 이메일 제한 시 입력 (비우면 누구나 1회 사용)"
                value={inviteEmail}
                onChange={(e) => setInviteEmail(e.target.value)}
              />
              <button type="submit" className="dd-btn dd-btn--primary dd-btn--sm" disabled={inviteBusy}>
                {inviteBusy ? "생성 중..." : "72시간 1회용 초대 링크 만들기"}
              </button>
            </form>
          )}

          {createdInvite && (
            <div
              data-testid="created-invite-box"
              className="dd-card dd-card--attention dd-stack dd-stack--sm"
              style={{ padding: "var(--space-4)" }}
            >
              <div className="dd-row dd-row--between">
                <strong>새 초대 링크가 생성됐어요 (지금 한 번만 전체 주소가 표시돼요)</strong>
                <button
                  type="button"
                  className="dd-btn dd-btn--ghost dd-btn--sm"
                  onClick={() => setCreatedInvite(null)}
                >
                  닫기
                </button>
              </div>
              <div className="dd-row dd-row--between" style={{ gap: 8 }}>
                <code className="dd-mono" style={{ wordBreak: "break-all" }}>
                  {createdInvite.invite_url || `?invite=${createdInvite.invite_token}`}
                </code>
                <button
                  type="button"
                  className="dd-btn dd-btn--secondary dd-btn--sm"
                  onClick={() =>
                    void copyText("invite-url", createdInvite.invite_url || createdInvite.invite_token)
                  }
                >
                  {copiedKey === "invite-url" ? "복사됨" : "링크 복사"}
                </button>
              </div>
              <div className="dd-help">
                만료 시각: {formatTime(createdInvite.expires_at)}
                {createdInvite.invited_email ? ` · 지정 이메일: ${createdInvite.invited_email}` : ""}
              </div>
            </div>
          )}

          {invites.length > 0 && (
            <div className="dd-stack dd-stack--sm">
              {invites.map((inv) => (
                <div
                  key={inv.id}
                  className="dd-row dd-row--between"
                  style={{
                    padding: "var(--space-3) var(--space-4)",
                    borderRadius: "var(--radius-md)",
                    background: "var(--bg-sunken)",
                  }}
                >
                  <div>
                    <strong>{inv.invited_email || "이메일 제한 없음"}</strong>
                    <div className="dd-help">
                      만료: {formatTime(inv.expires_at)} · 상태: {inv.status || (inv.used_at ? "사용됨" : inv.revoked_at ? "취소됨" : "대기 중")}
                    </div>
                  </div>
                  {onRevokeInvite && !inv.used_at && !inv.revoked_at && (
                    <button
                      type="button"
                      className="dd-btn dd-btn--danger-outline dd-btn--sm"
                      onClick={() => void onRevokeInvite(inv.id)}
                    >
                      초대 취소
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {/* F-814 Model Provider Connection & D-85 Terms Management */}
      <section className="dd-card dd-stack" id="model-providers-section" aria-labelledby="model-providers-heading">
        <div className="dd-row dd-row--between">
          <div>
            <h2
              id="model-providers-heading"
              style={{ margin: 0, fontSize: 19, display: "inline-flex", alignItems: "center", gap: 8 }}
            >
              <ShieldIcon size={18} /> AI 모델 제공자 연결 (F-814 · D-85)
            </h2>
            <p className="dd-help" style={{ margin: "4px 0 0" }}>
              OpenAI, Anthropic 또는 OpenAI 호환 HTTPS 엔드포인트를 등록하면 모든 에이전트가 실제 LLM으로 응답해요. API 키는 시크릿 저장소에 암호화되어 GP-3 검사 후 Egress에서만 주입돼요.
            </p>
          </div>
          <StatusBadge
            variant={activeRealProviders.length > 0 ? "success" : "warning"}
            label={activeRealProviders.length > 0 ? `실제 LLM ${activeRealProviders.length}개 연결됨` : "모의 응답 모드 (local_mock)"}
            icon={activeRealProviders.length > 0 ? "shield" : "info"}
          />
        </div>

        {/* Registered Providers List */}
        {modelProviders.length === 0 ? (
          <div className="dd-card dd-card--sunken" style={{ padding: "var(--space-4)" }}>
            <p className="dd-help" style={{ margin: 0 }}>
              아직 등록된 외부 AI 모델 제공자가 없어요. 아래에서 OpenAI 또는 Anthropic API 키와 D-85 약관 조건을 등록해 보세요.
            </p>
          </div>
        ) : (
          <div className="dd-stack dd-stack--sm">
            {modelProviders.map((mp) => {
              const fb = mpTestFeedback[mp.id];
              const expired = mp.expires_at ? new Date(mp.expires_at).getTime() < Date.now() : false;
              const isBusy = mpBusyId === mp.id;
              return (
                <div
                  key={mp.id}
                  className="dd-card dd-card--sunken dd-stack dd-stack--sm"
                  style={{ padding: "var(--space-4)" }}
                >
                  <div className="dd-row dd-row--between" style={{ alignItems: "flex-start" }}>
                    <div className="dd-stack" style={{ gap: 4 }}>
                      <div className="dd-row" style={{ gap: 8, flexWrap: "wrap" }}>
                        <strong>{mp.display_name}</strong>
                        <StatusBadge
                          variant={mp.active && !expired ? "success" : "neutral"}
                          label={expired ? "재확인 필요" : mp.active ? "활성" : "꺼짐"}
                        />
                        {mp.is_default && mp.active && <StatusBadge variant="attention" label="기본 LLM" />}
                        <StatusBadge variant="neutral" label={mp.kind === "embedding" ? "임베딩" : "LLM"} />
                      </div>
                      <div className="dd-help">
                        {mp.provider} · 모델 <code className="dd-mono">{mp.default_model}</code>
                        {mp.endpoint_url ? ` · ${mp.endpoint_url}` : ""}
                      </div>
                      <div className="dd-help">
                        D-85 조건: 처리 지역 <strong>{mp.region}</strong> · 보존 정책 <strong>{mp.retention_policy}</strong>
                        {mp.expires_at ? ` · 재확인 기한 ${mp.expires_at.slice(0, 10)}` : ""}
                      </div>
                      {mp.last_test_ok !== undefined && !fb && (
                        <div
                          className="dd-help"
                          style={{ color: mp.last_test_ok ? "var(--status-success-text)" : "var(--status-danger-text)" }}
                        >
                          최근 TLS 시험: {mp.last_test_ok ? "통과" : mp.last_test_error || "실패"}
                        </div>
                      )}
                      {fb && (
                        <div
                          role="status"
                          style={{
                            fontSize: 13,
                            fontWeight: 600,
                            color: fb.ok ? "var(--status-success-text)" : "var(--status-danger-text)",
                          }}
                        >
                          {fb.text}
                        </div>
                      )}
                    </div>

                    <div className="dd-row" style={{ gap: 6, flexWrap: "wrap" }}>
                      {onTestModelProvider && (
                        <button
                          type="button"
                          className="dd-btn dd-btn--secondary dd-btn--sm"
                          onClick={() => void handleTestProvider(mp)}
                          disabled={isBusy}
                        >
                          연결 시험 (TLS)
                        </button>
                      )}
                      {onUpdateModelProvider && mp.kind !== "embedding" && !mp.is_default && (
                        <button
                          type="button"
                          className="dd-btn dd-btn--secondary dd-btn--sm"
                          onClick={() => void handleSetDefaultProvider(mp)}
                          disabled={isBusy}
                        >
                          기본으로 설정
                        </button>
                      )}
                      {onUpdateModelProvider && (
                        <button
                          type="button"
                          className="dd-btn dd-btn--ghost dd-btn--sm"
                          onClick={() => void handleToggleProviderActive(mp)}
                          disabled={isBusy}
                        >
                          {mp.active ? "끄기" : "켜기"}
                        </button>
                      )}
                      {onDeleteModelProvider && (
                        <button
                          type="button"
                          className="dd-btn dd-btn--ghost dd-btn--sm"
                          onClick={() => void handleDeleteProvider(mp)}
                          disabled={isBusy}
                          aria-label={`${mp.display_name} 삭제`}
                        >
                          <TrashIcon size={15} /> 삭제
                        </button>
                      )}
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}

        {/* Register New Model Provider Form */}
        {onCreateModelProvider && (
          <form
            onSubmit={handleAddModelProvider}
            className="dd-stack dd-stack--sm"
            style={{ paddingTop: 8, borderTop: "1px solid var(--border-default)" }}
          >
            <strong style={{ fontSize: 15 }}>새 AI 모델 제공자 등록</strong>

            <div className="dd-grid dd-grid--2">
              <div className="dd-field">
                <label htmlFor="mp-provider" className="dd-label">
                  제공자 종류
                </label>
                <select
                  id="mp-provider"
                  className="dd-select"
                  value={mpProvider}
                  onChange={(e) => handleSelectProviderPreset(e.target.value as "openai_compat" | "anthropic_compat")}
                >
                  <option value="openai_compat">OpenAI / OpenAI 호환 (openai_compat)</option>
                  <option value="anthropic_compat">Anthropic Claude (anthropic_compat)</option>
                </select>
              </div>

              <div className="dd-field">
                <label htmlFor="mp-kind" className="dd-label">
                  용도 (OD-38)
                </label>
                <select
                  id="mp-kind"
                  className="dd-select"
                  value={mpKind}
                  onChange={(e) => setMpKind(e.target.value as "llm" | "embedding")}
                >
                  <option value="llm">대화·추론 모델 (LLM)</option>
                  <option value="embedding">임베딩 모델 (Embedding)</option>
                </select>
              </div>
            </div>

            <div className="dd-grid dd-grid--2">
              <div className="dd-field">
                <label htmlFor="mp-display-name" className="dd-label">
                  제공자 이름
                </label>
                <input
                  id="mp-display-name"
                  type="text"
                  className="dd-input"
                  value={mpDisplayName}
                  onChange={(e) => setMpDisplayName(e.target.value)}
                  required
                />
              </div>

              <div className="dd-field">
                <label htmlFor="mp-model" className="dd-label">
                  기본 모델 이름
                </label>
                <input
                  id="mp-model"
                  type="text"
                  className="dd-input"
                  placeholder="예: gpt-4o-mini, claude-sonnet-4-20250514"
                  value={mpModel}
                  onChange={(e) => setMpModel(e.target.value)}
                  required
                />
              </div>
            </div>

            <div className="dd-grid dd-grid--2">
              <div className="dd-field">
                <label htmlFor="mp-endpoint" className="dd-label">
                  HTTPS 엔드포인트 URL (SR-27)
                </label>
                <input
                  id="mp-endpoint"
                  type="url"
                  className="dd-input"
                  value={mpEndpoint}
                  onChange={(e) => setMpEndpoint(e.target.value)}
                  required
                />
              </div>

              <div className="dd-field">
                <label htmlFor="mp-api-key" className="dd-label">
                  API 키 (쓰기 전용 · 저장 후 다시 표시 안 함)
                </label>
                <input
                  id="mp-api-key"
                  type="password"
                  className="dd-input"
                  placeholder="sk-..."
                  value={mpApiKey}
                  onChange={(e) => setMpApiKey(e.target.value)}
                  autoComplete="off"
                  required
                />
              </div>
            </div>

            <div className="dd-grid dd-grid--2">
              <div className="dd-field">
                <label htmlFor="mp-region" className="dd-label">
                  데이터 처리 지역 (D-85 필수)
                </label>
                <input
                  id="mp-region"
                  type="text"
                  className="dd-input"
                  placeholder="예: us, eu, 설치한 곳"
                  value={mpRegion}
                  onChange={(e) => setMpRegion(e.target.value)}
                  required
                />
              </div>

              <div className="dd-field">
                <label htmlFor="mp-retention" className="dd-label">
                  보존 기간 정책 (D-85 필수)
                </label>
                <input
                  id="mp-retention"
                  type="text"
                  className="dd-input"
                  placeholder="예: 0일 (Zero Data Retention)"
                  value={mpRetention}
                  onChange={(e) => setMpRetention(e.target.value)}
                  required
                />
              </div>
            </div>

            <div className="dd-field">
              <label htmlFor="mp-evidence" className="dd-label">
                약관·정책 근거 문서 URL (D-85 필수)
              </label>
              <input
                id="mp-evidence"
                type="url"
                className="dd-input"
                value={mpEvidenceUrl}
                onChange={(e) => setMpEvidenceUrl(e.target.value)}
                required
              />
            </div>

            <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13, cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={mpNoTraining}
                onChange={(e) => setMpNoTraining(e.target.checked)}
                style={{ width: 18, height: 18, accentColor: "var(--color-primary-600)" }}
              />
              <span>제공자가 API 입력 데이터를 모델 학습에 사용하지 않음을 근거 문서로 확인했어요 (SR-25).</span>
            </label>
            <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13, cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={mpZeroRetention}
                onChange={(e) => setMpZeroRetention(e.target.checked)}
                style={{ width: 18, height: 18, accentColor: "var(--color-primary-600)" }}
              />
              <span>무보존(Zero Data Retention) 또는 명시된 보존 기간 조건을 확인했어요 (6개월마다 재확인).</span>
            </label>
            <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13, cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={mpTestOnSave}
                onChange={(e) => setMpTestOnSave(e.target.checked)}
                style={{ width: 18, height: 18, accentColor: "var(--color-primary-600)" }}
              />
              <span>저장 직전 HTTPS 서버 인증서·연결 시험을 함께 실행해요 (실패 시 비활성 보관).</span>
            </label>

            {mpError && (
              <p role="alert" style={{ margin: 0, color: "var(--status-danger-text)", fontSize: 14, fontWeight: 600 }}>
                {mpError}
              </p>
            )}

            <div className="dd-row" style={{ justifyContent: "flex-end" }}>
              <button type="submit" className="dd-btn dd-btn--primary" disabled={mpSubmitting}>
                {mpSubmitting ? "제공자 등록 중..." : "모델 제공자 등록하고 켜기"}
              </button>
            </div>
          </form>
        )}
      </section>

      {/* Sound & Notification Preferences (R-18) */}
      <section className="dd-card dd-stack">
        <div className="dd-row dd-row--between">
          <div>
            <h2 style={{ margin: 0, fontSize: 19 }}>알림과 &quot;duck duck&quot; 소리</h2>
            <p className="dd-help" style={{ margin: "2px 0 0" }}>
              승인 요청이나 보안 차단처럼 사람이 알아야 할 때만 약 0.7초 길이로 짧고 부드럽게 울려요.
            </p>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={draft.sound_enabled}
            className="dd-switch"
            onClick={() => setDraft({ ...draft, sound_enabled: !draft.sound_enabled })}
          >
            <span className="dd-switch__track">
              <span className="dd-switch__thumb" />
            </span>
            <span>{draft.sound_enabled ? "켜짐" : "꺼짐"}</span>
          </button>
        </div>

        <div className="dd-row">
          <button type="button" className="dd-btn dd-btn--secondary" onClick={handleSoundPreview}>
            <VolumeIcon size={18} />
            <span>소리 미리 듣기 (duck duck)</span>
          </button>
          {playedHint && <StatusBadge variant="attention" label="duck duck 소리가 울렸어요!" icon="info" />}
        </div>

        <hr className="dd-divider" />

        {/* Quiet Hours + Active IANA Timezone Indicator (F-711) */}
        <div className="dd-row dd-row--between">
          <div>
            <strong style={{ fontSize: 16 }}>방해 금지 시간</strong>
            <div className="dd-help">정한 시간 동안 알림 소리를 쉬고 화면 알림함에만 차곡차곡 모아 둬요.</div>
            <div className="dd-help" data-testid="quiet-hours-timezone">
              적용 시간대:{" "}
              <strong>
                {draft.timezone ||
                  user?.timezone ||
                  Intl.DateTimeFormat().resolvedOptions().timeZone ||
                  "Asia/Seoul"}
              </strong>{" "}
              (프로필 시간대를 기준으로 계산해요)
            </div>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={draft.quiet_hours_enabled}
            className="dd-switch"
            onClick={() => setDraft({ ...draft, quiet_hours_enabled: !draft.quiet_hours_enabled })}
          >
            <span className="dd-switch__track">
              <span className="dd-switch__thumb" />
            </span>
            <span>{draft.quiet_hours_enabled ? "켜짐" : "꺼짐"}</span>
          </button>
        </div>

        <div className="dd-row">
          <div className="dd-field" style={{ minWidth: 160 }}>
            <label htmlFor="quiet-start" className="dd-label">
              시작 시각
            </label>
            <input
              id="quiet-start"
              type="time"
              className="dd-input"
              value={draft.quiet_start}
              onChange={(e) => setDraft({ ...draft, quiet_start: e.target.value })}
              disabled={!draft.quiet_hours_enabled}
            />
          </div>
          <div className="dd-field" style={{ minWidth: 160 }}>
            <label htmlFor="quiet-end" className="dd-label">
              종료 시각
            </label>
            <input
              id="quiet-end"
              type="time"
              className="dd-input"
              value={draft.quiet_end}
              onChange={(e) => setDraft({ ...draft, quiet_end: e.target.value })}
              disabled={!draft.quiet_hours_enabled}
            />
          </div>
        </div>

        <div className="dd-row dd-row--between">
          <div>
            <strong>방해 금지 중에도 긴급 보안 알림 울리기</strong>
            <div className="dd-help">가드 차단이나 무결성 이상처럼 긴급한 보안 알림은 방해 금지 시간에도 소리로 알려요.</div>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={Boolean(draft.allow_urgent_in_quiet_hours)}
            className="dd-switch"
            disabled={!draft.quiet_hours_enabled}
            onClick={() =>
              setDraft({
                ...draft,
                allow_urgent_in_quiet_hours: !draft.allow_urgent_in_quiet_hours,
              })
            }
          >
            <span className="dd-switch__track">
              <span className="dd-switch__thumb" />
            </span>
            <span>{draft.allow_urgent_in_quiet_hours ? "켜짐" : "꺼짐"}</span>
          </button>
        </div>

        <div className="dd-row dd-row--between">
          <div>
            <strong>화면 가장자리 오렌지 빛내기</strong>
            <div className="dd-help">소리를 듣기 어려울 때 깜빡임 없이 1초 동안 화면 가장자리를 부드럽게 밝혀요.</div>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={Boolean(draft.edge_glow_enabled)}
            className="dd-switch"
            onClick={() => setDraft({ ...draft, edge_glow_enabled: !draft.edge_glow_enabled })}
          >
            <span className="dd-switch__track">
              <span className="dd-switch__thumb" />
            </span>
            <span>{draft.edge_glow_enabled ? "켜짐" : "꺼짐"}</span>
          </button>
        </div>
      </section>

      {/* Theme, Font Size Scale & Motion Accessibility (F-731) */}
      <section className="dd-card dd-stack">
        <h2 style={{ margin: 0, fontSize: 19 }}>화면과 접근성</h2>

        <div className="dd-field">
          <span className="dd-label">테마</span>
          <div className="dd-row" role="radiogroup" aria-label="화면 테마 선택">
            {(
              [
                { id: "light", label: "밝은 테마" },
                { id: "dark", label: "어두운 테마" },
                { id: "system", label: "기기 설정 따름" },
              ] as Array<{ id: ThemeMode; label: string }>
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                role="radio"
                aria-checked={draft.theme === opt.id}
                className={`dd-btn ${draft.theme === opt.id ? "dd-btn--secondary" : "dd-btn--ghost"}`}
                style={{
                  borderColor: draft.theme === opt.id ? "var(--border-focus)" : "var(--border-default)",
                  borderWidth: draft.theme === opt.id ? 2 : 1,
                }}
                onClick={() => setDraft({ ...draft, theme: opt.id })}
              >
                {opt.id === "light" ? (
                  <SunIcon size={18} />
                ) : opt.id === "dark" ? (
                  <MoonIcon size={18} />
                ) : (
                  <ShieldIcon size={18} />
                )}
                <span>{opt.label}</span>
              </button>
            ))}
          </div>
        </div>

        <div className="dd-field">
          <span className="dd-label">글자 크기 조절</span>
          <span className="dd-help">글자 크기를 최대 200%까지 키워도 화면이 잘리지 않고 읽을 수 있어요.</span>
          <div className="dd-row" role="radiogroup" aria-label="글자 크기 조절">
            {(
              [
                { id: "normal", label: "보통 (100%)" },
                { id: "large", label: "크게 (125%)" },
                { id: "xlarge", label: "아주 크게 (150%)" },
                { id: "xxlarge", label: "최대 (200%)" },
              ] as Array<{ id: FontSizeScale; label: string }>
            ).map((scale) => {
              const active = (draft.font_size_scale ?? "normal") === scale.id;
              return (
                <button
                  key={scale.id}
                  type="button"
                  role="radio"
                  aria-checked={active}
                  className={`dd-btn ${active ? "dd-btn--secondary" : "dd-btn--ghost"} dd-btn--sm`}
                  style={{
                    borderColor: active ? "var(--border-focus)" : "var(--border-default)",
                    borderWidth: active ? 2 : 1,
                  }}
                  onClick={() => setDraft({ ...draft, font_size_scale: scale.id })}
                >
                  {scale.label}
                </button>
              );
            })}
          </div>
        </div>

        <div className="dd-row dd-row--between">
          <div>
            <strong>움직임 줄이기</strong>
            <div className="dd-help">전환 애니메이션과 아이콘 튐 움직임을 꺼요. (WCAG 2.2)</div>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={Boolean(draft.reduced_motion)}
            className="dd-switch"
            onClick={() => setDraft({ ...draft, reduced_motion: !draft.reduced_motion })}
          >
            <span className="dd-switch__track">
              <span className="dd-switch__thumb" />
            </span>
            <span>{draft.reduced_motion ? "켜짐" : "꺼짐"}</span>
          </button>
        </div>
      </section>

      {/* Account, Workspace & Developer Preview Info (OD-121) */}
      <section className="dd-card dd-stack">
        <div className="dd-row">
          <DuckIcon size={22} style={{ color: "var(--color-primary-700)" }} />
          <h2 style={{ margin: 0, fontSize: 19 }}>계정 및 작업 공간 정보</h2>
        </div>

        <div className="dd-stack dd-stack--sm">
          <div>
            <strong>계정:</strong> {user?.display_name || "덕덕 사용자"} ({user?.email || "owner@example.com"})
          </div>
          <div>
            <strong>작업 공간:</strong> {workspace?.name || "내 개인 작업 공간"}
          </div>
          <div>
            <strong>배포 단계:</strong>{" "}
            {previewMode ? "개발자 미리보기 (Developer Preview, OD-121)" : "정식 운영"}
          </div>
        </div>

        <div className="dd-row" style={{ justifyContent: "flex-end" }}>
          <button type="button" className="dd-btn dd-btn--secondary" onClick={() => void onLogout()}>
            로그아웃
          </button>
        </div>
      </section>

      <RecoveryCodesModal
        open={Boolean(recoveryModalCodes && recoveryModalCodes.length > 0)}
        codes={recoveryModalCodes ?? []}
        onClose={() => setRecoveryModalCodes(null)}
      />
    </div>
  );
}
