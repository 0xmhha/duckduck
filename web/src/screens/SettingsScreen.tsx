// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState, type FormEvent } from "react";
import { DuckIcon, MoonIcon, ShieldIcon, SunIcon, TrashIcon, VolumeIcon } from "../components/Icons";
import { StatusBadge } from "../components/StatusBadge";
import type {
  CreateModelProviderInput,
  ModelProvider,
  ModelProviderTestResult,
  ThemeMode,
  User,
  UserSettings,
  Workspace,
} from "../lib/types";

export interface SettingsScreenProps {
  settings: UserSettings;
  user?: User;
  workspace?: Workspace;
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

/**
 * UX-S-09 — Settings
 * - F-814 Model Provider Connection & D-85 Terms Management (LLM / Embedding, SR-25/SR-27)
 * - "duck duck" Notification Sound toggle + "소리 미리 듣기" preview button (Web Audio)
 * - Quiet Hours (방해 금지, default 22:00 - 07:00)
 * - Visual Edge Glow & Reduced Motion
 * - Light / Dark Theme
 * - Account, Workspace & Developer Preview info (OD-121)
 */
export function SettingsScreen({
  settings,
  user,
  workspace,
  previewMode,
  modelProviders = [],
  onCreateModelProvider,
  onTestModelProvider,
  onUpdateModelProvider,
  onDeleteModelProvider,
  onUpdateSettings,
  onPreviewSound,
  onLogout,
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

  // Keep draft synced when settings update externally (e.g. TopNav theme toggle or bootstrap refresh)
  useEffect(() => {
    setDraft(settings);
  }, [settings]);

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

  const activeRealProviders = modelProviders.filter((m) => m.active && m.provider !== "local_mock" && m.kind !== "embedding");

  return (
    <div className="dd-stack dd-stack--lg" style={{ maxWidth: 860 }}>
      <div className="dd-page-head" style={{ marginBottom: 0 }}>
        <div>
          <h1 className="dd-page-title">설정</h1>
          <p className="dd-page-subtitle">
            AI 모델 제공자 연결, 알림 소리, 방해 금지 시간, 화면 테마, 계정 정보를 관리해요.
          </p>
        </div>
        <button type="button" className="dd-btn dd-btn--primary" onClick={() => void handleSave()} disabled={saving}>
          {saving ? "저장 중..." : "설정 저장하기"}
        </button>
      </div>

      {/* F-814 Model Provider Connection & D-85 Terms Management */}
      <section className="dd-card dd-stack" id="model-providers-section" aria-labelledby="model-providers-heading">
        <div className="dd-row dd-row--between">
          <div>
            <h2 id="model-providers-heading" style={{ margin: 0, fontSize: 19, display: "inline-flex", alignItems: "center", gap: 8 }}>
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
                        <div className="dd-help" style={{ color: mp.last_test_ok ? "var(--status-success-text)" : "var(--status-danger-text)" }}>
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
          <form onSubmit={handleAddModelProvider} className="dd-stack dd-stack--sm" style={{ paddingTop: 8, borderTop: "1px solid var(--border-default)" }}>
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
                  표시 이름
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
          {playedHint && (
            <StatusBadge variant="attention" label="duck duck 소리가 울렸어요!" icon="info" />
          )}
        </div>

        <hr className="dd-divider" />

        {/* Quiet Hours */}
        <div className="dd-row dd-row--between">
          <div>
            <strong style={{ fontSize: 16 }}>방해 금지 시간</strong>
            <div className="dd-help">정한 시간 동안 알림 소리를 쉬고 화면 알림함에만 차곡차곡 모아 둬요.</div>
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

      {/* Theme & Motion Accessibility */}
      <section className="dd-card dd-stack">
        <h2 style={{ margin: 0, fontSize: 19 }}>화면과 접근성</h2>

        <div className="dd-row" role="radiogroup" aria-label="화면 테마 선택">
          {(["light", "dark"] as ThemeMode[]).map((mode) => (
            <button
              key={mode}
              type="button"
              className={`dd-btn ${draft.theme === mode ? "dd-btn--secondary" : "dd-btn--ghost"}`}
              style={{
                borderColor: draft.theme === mode ? "var(--border-focus)" : "var(--border-default)",
                borderWidth: draft.theme === mode ? 2 : 1,
              }}
              onClick={() => setDraft({ ...draft, theme: mode })}
            >
              {mode === "light" ? <SunIcon size={18} /> : <MoonIcon size={18} />}
              <span>{mode === "light" ? "밝은 테마" : "어두운 테마"}</span>
            </button>
          ))}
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
    </div>
  );
}
