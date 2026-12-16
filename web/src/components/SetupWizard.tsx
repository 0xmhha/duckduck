// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState, type FormEvent } from "react";
import { AlertTriangleIcon, DuckIcon, LockIcon, ShieldIcon } from "./Icons";
import { StatusBadge } from "./StatusBadge";
import { formatSandboxMode } from "../lib/format";
import type { CreateModelProviderInput, SandboxStatus } from "../lib/types";

export const OD121_PREVIEW_ACK_COPY =
  "개발자 미리보기다. 실제 개인정보와 실제 계정을 연결하지 않는다";

export interface SetupWizardProps {
  sandboxStatus: SandboxStatus;
  setupCodeRequired?: boolean;
  onRecheckSandbox?: () => Promise<SandboxStatus>;
  onComplete: (input: {
    email: string;
    password: string;
    display_name: string;
    workspace_name: string;
    preview_ack: true;
    setup_code?: string;
    official_market_enabled?: boolean;
    official_mirror_url?: string;
    signup_mode?: "invite_only";
    model_provider?: CreateModelProviderInput;
  }) => Promise<void>;
}

const PROVIDER_DEFAULTS: Record<
  string,
  { model: string; endpoint: string; evidence: string; region: string; retention: string }
> = {
  openai_compat: {
    model: "gpt-4o-mini",
    endpoint: "https://api.openai.com/v1/chat/completions",
    evidence: "https://openai.com/enterprise-privacy",
    region: "us",
    retention: "0일 (API 학습 미사용 · Zero Data Retention)",
  },
  anthropic_compat: {
    model: "claude-sonnet-4-20250514",
    endpoint: "https://api.anthropic.com/v1/messages",
    evidence: "https://www.anthropic.com/legal/commercial-terms",
    region: "us",
    retention: "0일 (API 학습 미사용 · Zero Data Retention)",
  },
};

function isNoIsolationMode(mode: string): boolean {
  const m = (mode || "").toLowerCase();
  return m === "no_isolation" || m.includes("no_isolation") || m.includes("none") || m.includes("disabled");
}

export function SetupWizard({
  sandboxStatus,
  setupCodeRequired = false,
  onRecheckSandbox,
  onComplete,
}: SetupWizardProps) {
  const [currentSandbox, setCurrentSandbox] = useState<SandboxStatus>(sandboxStatus);
  const [recheckingSandbox, setRecheckingSandbox] = useState(false);
  const [recheckNotice, setRecheckNotice] = useState<string | null>(null);

  // D-79 1-time setup code
  const [setupCode, setSetupCode] = useState("");
  const [showOptionalSetupCode, setShowOptionalSetupCode] = useState(false);

  const [email, setEmail] = useState("owner@example.com");
  const [password, setPassword] = useState("");
  const [displayName, setDisplayName] = useState("덕덕 소유자");
  const [workspaceName, setWorkspaceName] = useState("내 개인 작업 공간");
  const [previewAck, setPreviewAck] = useState(false);

  // F-824 / OD-145: Official Market opt-in (default OFF) + read-only recall list ON
  const [officialMarketEnabled, setOfficialMarketEnabled] = useState(false);
  const [officialMirrorUrl, setOfficialMirrorUrl] = useState("");

  // F-824 #4: Optional initial real LLM provider setup
  const [providerKind, setProviderKind] = useState<"local_mock" | "openai_compat" | "anthropic_compat">("local_mock");
  const [modelName, setModelName] = useState("gpt-4o-mini");
  const [endpointUrl, setEndpointUrl] = useState("https://api.openai.com/v1/chat/completions");
  const [apiKey, setApiKey] = useState("");
  const [zeroRetention, setZeroRetention] = useState(false);
  const [noTraining, setNoTraining] = useState(false);
  const [retentionPolicy, setRetentionPolicy] = useState("0일 (API 학습 미사용 · Zero Data Retention)");
  const [region, setRegion] = useState("us");
  const [evidenceUrl, setEvidenceUrl] = useState("https://openai.com/enterprise-privacy");

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setCurrentSandbox(sandboxStatus);
  }, [sandboxStatus]);

  const sandbox = formatSandboxMode(currentSandbox.mode);
  const noIsolation = isNoIsolationMode(currentSandbox.mode);

  function handleProviderChange(next: "local_mock" | "openai_compat" | "anthropic_compat") {
    setProviderKind(next);
    const defs = PROVIDER_DEFAULTS[next];
    if (defs) {
      setModelName(defs.model);
      setEndpointUrl(defs.endpoint);
      setEvidenceUrl(defs.evidence);
      setRegion(defs.region);
      setRetentionPolicy(defs.retention);
    }
  }

  async function handleRecheckSandbox() {
    if (!onRecheckSandbox) return;
    setRecheckingSandbox(true);
    setRecheckNotice(null);
    setError(null);
    try {
      const next = await onRecheckSandbox();
      setCurrentSandbox(next);
      setRecheckNotice(`격리 환경을 다시 확인했어요: ${formatSandboxMode(next.mode).label} (${next.mode})`);
    } catch (err) {
      setRecheckNotice(err instanceof Error ? err.message : "격리 환경 재확인을 완료하지 못했어요.");
    } finally {
      setRecheckingSandbox(false);
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (setupCodeRequired && !setupCode.trim()) {
      setError("서버의 0600 권한 로컬 파일에 기록된 1회용 설정 코드(setup_code)를 입력해 주세요.");
      return;
    }
    if (!email.trim() || !password.trim() || !displayName.trim() || !workspaceName.trim()) {
      setError("모든 항목을 입력해 주세요.");
      return;
    }
    if (password.length < 8) {
      setError("비밀번호는 8자 이상으로 설정해 주세요.");
      return;
    }
    if (officialMarketEnabled && officialMirrorUrl.trim()) {
      try {
        const parsed = new URL(officialMirrorUrl.trim());
        if (parsed.protocol !== "https:") {
          setError("공식 마켓 미러 주소는 https://로 시작해야 해요.");
          return;
        }
      } catch {
        setError("올바른 공식 마켓 미러 https:// 주소를 입력해 주세요.");
        return;
      }
    }
    if (!previewAck) {
      setError("개발자 미리보기 안내 확인에 체크해 주세요.");
      return;
    }

    let modelProvider: CreateModelProviderInput | undefined;
    if (providerKind !== "local_mock") {
      if (!apiKey.trim()) {
        setError("선택한 모델 제공자의 API 키를 입력해 주세요. (나중에 연결하려면 로컬 모의 모드를 고르세요.)");
        return;
      }
      if (!zeroRetention || !noTraining) {
        setError("외부 AI 모델 연결에는 학습 미사용 및 무보존(D-85) 조건 확인이 필요해요.");
        return;
      }
      if (!evidenceUrl.trim() || !region.trim() || !retentionPolicy.trim()) {
        setError("보존 정책, 처리 지역, 약관 근거 문서 주소(D-85)를 모두 입력해 주세요.");
        return;
      }
      modelProvider = {
        scope: "platform",
        kind: "llm",
        display_name:
          providerKind === "openai_compat"
            ? `OpenAI (${modelName.trim() || "gpt-4o-mini"})`
            : `Anthropic (${modelName.trim() || "claude-sonnet-4-20250514"})`,
        provider: providerKind,
        default_model: modelName.trim(),
        endpoint_url: endpointUrl.trim(),
        api_key: apiKey.trim(),
        zero_data_retention: true,
        no_training: true,
        retention_policy: retentionPolicy.trim(),
        region: region.trim(),
        evidence_url: evidenceUrl.trim(),
        is_default: true,
        active: true,
      };
    }

    setSubmitting(true);
    setError(null);
    try {
      await onComplete({
        email: email.trim(),
        password,
        display_name: displayName.trim(),
        workspace_name: workspaceName.trim(),
        preview_ack: true,
        setup_code: setupCode.trim() || undefined,
        official_market_enabled: officialMarketEnabled,
        official_mirror_url: officialMirrorUrl.trim() || undefined,
        signup_mode: "invite_only",
        model_provider: modelProvider,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "초기 설정에 실패했어요. 다시 시도해 주세요.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="dd-auth-shell">
      <section className="dd-auth-card" aria-labelledby="setup-heading" style={{ maxWidth: 620 }}>
        <div className="dd-stack">
          <div className="dd-row">
            <span className="dd-brand__mark" style={{ width: 44, height: 44 }}>
              <DuckIcon size={26} />
            </span>
            <div>
              <h1 id="setup-heading" style={{ margin: 0, fontSize: 24 }}>
                DuckDuck 처음 시작하기
              </h1>
              <p className="dd-help" style={{ margin: "2px 0 0" }}>
                내 에이전트와 기본 보안 가드, 마켓 설정, AI 모델 연결을 한 번에 준비해요.
              </p>
            </div>
          </div>

          {/* Sandbox Isolation Check & Prominent no_isolation Banner (F-824) */}
          <div className="dd-card dd-card--sunken dd-stack dd-stack--sm" style={{ padding: "var(--space-4)" }}>
            <div className="dd-row dd-row--between">
              <span style={{ fontWeight: 600, fontSize: 14, display: "inline-flex", alignItems: "center", gap: 6 }}>
                <ShieldIcon size={16} /> 현재 격리 환경
              </span>
              <div className="dd-row" style={{ gap: 8 }}>
                <StatusBadge variant={sandbox.variant} label={sandbox.label} icon="shield" />
                {onRecheckSandbox && (
                  <button
                    type="button"
                    className="dd-btn dd-btn--secondary dd-btn--sm"
                    onClick={() => void handleRecheckSandbox()}
                    disabled={recheckingSandbox}
                  >
                    {recheckingSandbox ? "확인 중..." : "격리 확인 다시 돌리기"}
                  </button>
                )}
              </div>
            </div>
            <p className="dd-help" style={{ margin: 0 }}>
              {currentSandbox.detail || sandbox.description}
            </p>
            {recheckNotice && (
              <div role="status" className="dd-help" style={{ fontWeight: 600 }}>
                {recheckNotice}
              </div>
            )}
            {noIsolation && (
              <div
                role="alert"
                data-testid="setup-no-isolation-banner"
                className="dd-card"
                style={{
                  padding: "var(--space-3) var(--space-4)",
                  background: "var(--status-danger-bg-subtle)",
                  borderColor: "var(--status-danger-text)",
                  color: "var(--status-danger-text)",
                }}
              >
                <div className="dd-row" style={{ gap: 8, alignItems: "flex-start" }}>
                  <AlertTriangleIcon size={18} style={{ flexShrink: 0, marginTop: 2 }} />
                  <div style={{ fontSize: 14 }}>
                    <strong>격리 실행 환경이 비활성화(no_isolation) 상태예요.</strong>
                    <div style={{ marginTop: 4 }}>
                      격리 공간이 준비될 때까지 <strong>외부 웹 검색</strong>과{" "}
                      <strong>컨테이너·사용자 지정 마켓 Plugin</strong>은 비활성 상태로 유지돼요. 격리 환경을 켠 뒤
                      &quot;격리 확인 다시 돌리기&quot;를 눌러 다시 점검할 수 있어요.
                    </div>
                  </div>
                </div>
              </div>
            )}
          </div>

          <form onSubmit={handleSubmit} className="dd-stack">
            {/* D-79 1-time Setup Code */}
            {setupCodeRequired ? (
              <div className="dd-card dd-card--sunken dd-stack dd-stack--sm" style={{ padding: "var(--space-4)" }}>
                <div className="dd-field">
                  <label htmlFor="setup-code" className="dd-label">
                    1회용 초기 설정 코드 (D-79 필수)
                  </label>
                  <input
                    id="setup-code"
                    type="text"
                    className="dd-input dd-mono"
                    placeholder="서버 로컬 파일에 기록된 1회용 설정 코드를 입력하세요"
                    value={setupCode}
                    onChange={(e) => setSetupCode(e.target.value)}
                    autoComplete="off"
                    required
                  />
                  <span className="dd-help">
                    <LockIcon size={13} style={{ verticalAlign: "middle" }} /> 최초 실행 시 서버의 권한{" "}
                    <code className="dd-mono">0600</code> 로컬 파일에 생성된 1회용 설정 코드를 입력해 주세요.
                  </span>
                </div>
              </div>
            ) : (
              <div>
                <button
                  type="button"
                  className="dd-btn dd-btn--ghost dd-btn--sm"
                  onClick={() => setShowOptionalSetupCode((v) => !v)}
                  style={{ paddingLeft: 0 }}
                >
                  {showOptionalSetupCode ? "초기 설정 코드 입력 닫기" : "1회용 설정 코드(D-79) 직접 입력하기 (선택)"}
                </button>
                {showOptionalSetupCode && (
                  <div className="dd-field" style={{ marginTop: 6 }}>
                    <label htmlFor="setup-code" className="dd-label">
                      1회용 초기 설정 코드 (선택)
                    </label>
                    <input
                      id="setup-code"
                      type="text"
                      className="dd-input dd-mono"
                      placeholder="서버의 0600 로컬 파일에 설정 코드가 있는 경우 입력"
                      value={setupCode}
                      onChange={(e) => setSetupCode(e.target.value)}
                      autoComplete="off"
                    />
                  </div>
                )}
              </div>
            )}

            <div className="dd-field">
              <label htmlFor="setup-email" className="dd-label">
                소유자 이메일
              </label>
              <input
                id="setup-email"
                type="email"
                className="dd-input"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
              />
            </div>

            <div className="dd-field">
              <label htmlFor="setup-password" className="dd-label">
                비밀번호 (8자 이상)
              </label>
              <input
                id="setup-password"
                type="password"
                className="dd-input"
                placeholder="안전한 비밀번호를 입력하세요 (8자 이상)"
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
            </div>

            <div className="dd-grid dd-grid--2">
              <div className="dd-field">
                <label htmlFor="setup-display-name" className="dd-label">
                  표시 이름
                </label>
                <input
                  id="setup-display-name"
                  type="text"
                  className="dd-input"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  required
                />
              </div>

              <div className="dd-field">
                <label htmlFor="setup-workspace" className="dd-label">
                  작업 공간 이름
                </label>
                <input
                  id="setup-workspace"
                  type="text"
                  className="dd-input"
                  value={workspaceName}
                  onChange={(e) => setWorkspaceName(e.target.value)}
                  required
                />
              </div>
            </div>

            {/* Signup Mode Card (F-824) */}
            <fieldset
              className="dd-card dd-card--sunken dd-stack dd-stack--sm"
              style={{ padding: "var(--space-4)", border: "1px solid var(--border-default)", margin: 0 }}
            >
              <legend style={{ fontWeight: 700, fontSize: 15, padding: "0 4px" }}>가입 방식</legend>
              <label style={{ display: "flex", alignItems: "center", gap: 10, fontSize: 14 }}>
                <input
                  type="radio"
                  name="setup-signup-mode"
                  value="invite_only"
                  checked
                  readOnly
                  style={{ width: 18, height: 18, accentColor: "var(--color-primary-600)" }}
                />
                <span>
                  <strong>초대 링크 가입 (기본)</strong> — 설치 관리자가 만든 72시간 1회용 초대 링크로만 새 계정을 만들어요.
                </span>
              </label>
              <label
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: 10,
                  fontSize: 14,
                  opacity: 0.65,
                  cursor: "not-allowed",
                }}
              >
                <input
                  type="radio"
                  name="setup-signup-mode"
                  value="open"
                  disabled
                  style={{ width: 18, height: 18 }}
                />
                <span>
                  <strong>열린 가입</strong> —{" "}
                  <span style={{ color: "var(--text-secondary)" }}>메일 채널이 없어 켤 수 없어요</span>
                </span>
              </label>
            </fieldset>

            {/* Official Market Opt-in & Recall List Notice (F-824 / OD-145) */}
            <fieldset
              className="dd-card dd-card--sunken dd-stack dd-stack--sm"
              style={{ padding: "var(--space-4)", border: "1px solid var(--border-default)", margin: 0 }}
            >
              <legend style={{ fontWeight: 700, fontSize: 15, padding: "0 4px" }}>
                공식 마켓 및 보안 회수 목록 (OD-145)
              </legend>

              <label style={{ display: "flex", alignItems: "flex-start", gap: 10, fontSize: 14, cursor: "pointer" }}>
                <input
                  id="setup-official-market"
                  type="checkbox"
                  checked={officialMarketEnabled}
                  onChange={(e) => setOfficialMarketEnabled(e.target.checked)}
                  style={{ width: 18, height: 18, marginTop: 2, accentColor: "var(--color-primary-600)" }}
                />
                <span>
                  <strong>공식 마켓 목록 받기 (선택 · 기본 꺼짐)</strong>
                  <div className="dd-help" style={{ marginTop: 2 }}>
                    켜면 공식 배포 주소로 DuckDuck 버전, 요청 목록 식별자, 접속 IP만 전달돼요. 계정·작업 공간·에이전트
                    정보나 사용 내역은 전송하지 않아요.
                  </div>
                </span>
              </label>

              {officialMarketEnabled && (
                <div className="dd-field">
                  <label htmlFor="setup-mirror-url" className="dd-label">
                    공식 마켓 미러 URL (선택 · 비우면 기본 공식 주소 사용)
                  </label>
                  <input
                    id="setup-mirror-url"
                    type="url"
                    className="dd-input"
                    placeholder="https://mirror.example.com/official/index.json"
                    value={officialMirrorUrl}
                    onChange={(e) => setOfficialMirrorUrl(e.target.value)}
                  />
                </div>
              )}

              <div
                className="dd-row dd-row--between"
                style={{
                  padding: "var(--space-2) var(--space-3)",
                  borderRadius: "var(--radius-sm)",
                  background: "var(--bg-surface)",
                  border: "1px solid var(--border-default)",
                }}
              >
                <span style={{ fontSize: 14, fontWeight: 600, display: "inline-flex", alignItems: "center", gap: 6 }}>
                  <LockIcon size={14} /> 공식 회수 목록 받기 (기본 켜짐)
                </span>
                <StatusBadge variant="success" label="초기 마법사에서 변경 불가" icon="lock" />
              </div>
              <p className="dd-help" style={{ margin: 0 }}>
                위험하거나 서명이 폐기된 Plugin의 회수 소식을 받기 위해 기본으로 켜져 있어요. 초기 설정 마법사에서는 끌
                수 없으며, 설치 후 관리자 마켓 설정에서만 본인 재확인을 거쳐 끌 수 있어요.
              </p>
            </fieldset>

            {/* F-824 #4: Model Provider Connection */}
            <fieldset
              className="dd-card dd-card--sunken dd-stack dd-stack--sm"
              style={{ padding: "var(--space-4)", border: "1px solid var(--border-default)", margin: 0 }}
            >
              <legend style={{ fontWeight: 700, fontSize: 15, padding: "0 4px" }}>
                AI 모델 연결 (F-814 · 나중에 설정에서 변경 가능)
              </legend>

              <div className="dd-field">
                <label htmlFor="setup-provider" className="dd-label">
                  기본 모델 제공자
                </label>
                <select
                  id="setup-provider"
                  className="dd-select"
                  value={providerKind}
                  onChange={(e) =>
                    handleProviderChange(e.target.value as "local_mock" | "openai_compat" | "anthropic_compat")
                  }
                >
                  <option value="local_mock">로컬 모의 모드로 먼저 시작 (API 키 없이 둘러보기)</option>
                  <option value="openai_compat">OpenAI 또는 OpenAI 호환 API 연결</option>
                  <option value="anthropic_compat">Anthropic Claude API 연결</option>
                </select>
              </div>

              {providerKind !== "local_mock" && (
                <>
                  <div className="dd-grid dd-grid--2">
                    <div className="dd-field">
                      <label htmlFor="setup-model" className="dd-label">
                        기본 모델 이름
                      </label>
                      <input
                        id="setup-model"
                        type="text"
                        className="dd-input"
                        value={modelName}
                        onChange={(e) => setModelName(e.target.value)}
                        required
                      />
                    </div>
                    <div className="dd-field">
                      <label htmlFor="setup-api-key" className="dd-label">
                        API 키 (암호화 금고에 쓰기 전용 보관)
                      </label>
                      <input
                        id="setup-api-key"
                        type="password"
                        className="dd-input"
                        placeholder="sk-..."
                        value={apiKey}
                        onChange={(e) => setApiKey(e.target.value)}
                        autoComplete="off"
                        required
                      />
                    </div>
                  </div>

                  <div className="dd-field">
                    <label htmlFor="setup-endpoint" className="dd-label">
                      HTTPS 엔드포인트 URL
                    </label>
                    <input
                      id="setup-endpoint"
                      type="url"
                      className="dd-input"
                      value={endpointUrl}
                      onChange={(e) => setEndpointUrl(e.target.value)}
                      required
                    />
                  </div>

                  <div className="dd-grid dd-grid--2">
                    <div className="dd-field">
                      <label htmlFor="setup-region" className="dd-label">
                        처리 지역 (D-85)
                      </label>
                      <input
                        id="setup-region"
                        type="text"
                        className="dd-input"
                        value={region}
                        onChange={(e) => setRegion(e.target.value)}
                        required
                      />
                    </div>
                    <div className="dd-field">
                      <label htmlFor="setup-retention" className="dd-label">
                        보존 기간 정책 (D-85)
                      </label>
                      <input
                        id="setup-retention"
                        type="text"
                        className="dd-input"
                        value={retentionPolicy}
                        onChange={(e) => setRetentionPolicy(e.target.value)}
                        required
                      />
                    </div>
                  </div>

                  <div className="dd-field">
                    <label htmlFor="setup-evidence" className="dd-label">
                      학습 미사용 약관 근거 문서 URL (D-85)
                    </label>
                    <input
                      id="setup-evidence"
                      type="url"
                      className="dd-input"
                      value={evidenceUrl}
                      onChange={(e) => setEvidenceUrl(e.target.value)}
                      required
                    />
                  </div>

                  <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13, cursor: "pointer" }}>
                    <input
                      type="checkbox"
                      checked={noTraining}
                      onChange={(e) => setNoTraining(e.target.checked)}
                      style={{ width: 18, height: 18, accentColor: "var(--color-primary-600)" }}
                    />
                    <span>API 입력 데이터가 모델 학습에 사용되지 않음을 확인했어요 (SR-25).</span>
                  </label>
                  <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 13, cursor: "pointer" }}>
                    <input
                      type="checkbox"
                      checked={zeroRetention}
                      onChange={(e) => setZeroRetention(e.target.checked)}
                      style={{ width: 18, height: 18, accentColor: "var(--color-primary-600)" }}
                    />
                    <span>무보존(Zero Data Retention) 또는 명시된 보존 기간 조건을 확인했어요 (D-85).</span>
                  </label>
                </>
              )}
            </fieldset>

            {/* Exact OD-121 / OD-162 Developer Preview Ack */}
            <label
              style={{
                display: "flex",
                alignItems: "flex-start",
                gap: 10,
                fontSize: 14,
                cursor: "pointer",
                minHeight: 44,
              }}
            >
              <input
                id="setup-preview-ack"
                type="checkbox"
                checked={previewAck}
                onChange={(e) => setPreviewAck(e.target.checked)}
                style={{ width: 20, height: 20, marginTop: 2, accentColor: "var(--color-primary-600)" }}
              />
              <span>{OD121_PREVIEW_ACK_COPY}</span>
            </label>

            {error && (
              <p role="alert" style={{ margin: 0, color: "var(--status-danger-text)", fontSize: 14, fontWeight: 600 }}>
                {error}
              </p>
            )}

            <button type="submit" className="dd-btn dd-btn--primary" disabled={submitting}>
              {submitting ? "작업 공간 준비 중..." : "작업 공간 만들고 시작하기"}
            </button>
          </form>
        </div>
      </section>
    </main>
  );
}
