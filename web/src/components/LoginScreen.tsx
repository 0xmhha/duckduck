// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState, type FormEvent } from "react";
import { isMfaRequiredError } from "../lib/api";
import type { InviteInfo } from "../lib/types";
import { DuckIcon, ShieldIcon } from "./Icons";
import { RecoveryCodesModal } from "./RecoveryCodesModal";
import { OD121_PREVIEW_ACK_COPY } from "./SetupWizard";

export interface LoginScreenProps {
  onLogin: (input: {
    email: string;
    password: string;
    totp_code?: string;
    recovery_code?: string;
    device_label?: string;
  }) => Promise<void>;
  onValidateInvite?: (token: string) => Promise<InviteInfo>;
  onInviteSignup?: (input: {
    invite_token: string;
    email: string;
    password: string;
    display_name: string;
    preview_ack: true;
  }) => Promise<{ recovery_codes?: string[] }>;
  onFinishInviteSignup?: () => Promise<void> | void;
}

function readInviteTokenFromLocation(): string {
  if (typeof window === "undefined") return "";
  try {
    const params = new URLSearchParams(window.location.search);
    return (params.get("invite") ?? "").trim();
  } catch {
    return "";
  }
}

function defaultDeviceLabel(): string {
  if (typeof navigator === "undefined") return "웹 브라우저";
  const ua = navigator.userAgent || "";
  if (ua.includes("Mac")) return "macOS 웹 브라우저";
  if (ua.includes("Windows")) return "Windows 웹 브라우저";
  if (ua.includes("Linux")) return "Linux 웹 브라우저";
  return "웹 브라우저";
}

export function LoginScreen({
  onLogin,
  onValidateInvite,
  onInviteSignup,
  onFinishInviteSignup,
}: LoginScreenProps) {
  const initialInviteToken = readInviteTokenFromLocation();

  const [mode, setMode] = useState<"login" | "invite">(initialInviteToken ? "invite" : "login");

  // Login & 2-step MFA state (F-803)
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [deviceLabel, setDeviceLabel] = useState(defaultDeviceLabel);
  const [mfaStep, setMfaStep] = useState(false);
  const [useRecoveryCode, setUseRecoveryCode] = useState(false);
  const [totpCode, setTotpCode] = useState("");
  const [recoveryCode, setRecoveryCode] = useState("");

  // Invite Signup state (F-801)
  const [inviteToken, setInviteToken] = useState(initialInviteToken);
  const [inviteInfo, setInviteInfo] = useState<InviteInfo | null>(null);
  const [checkingInvite, setCheckingInvite] = useState(false);
  const [signupEmail, setSignupEmail] = useState("");
  const [signupPassword, setSignupPassword] = useState("");
  const [signupDisplayName, setSignupDisplayName] = useState("");
  const [signupPreviewAck, setSignupPreviewAck] = useState(false);
  const [issuedRecoveryCodes, setIssuedRecoveryCodes] = useState<string[] | null>(null);

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Auto-validate ?invite=<token> on mount if present
  useEffect(() => {
    if (!initialInviteToken || !onValidateInvite) return;
    let active = true;
    setCheckingInvite(true);
    onValidateInvite(initialInviteToken)
      .then((info) => {
        if (!active) return;
        setInviteInfo(info);
        if (info.invited_email) {
          setSignupEmail(info.invited_email);
        }
        if (!info.valid) {
          setError(info.expired ? "만료된 초대 링크예요. 관리자에게 새 초대를 요청해 주세요." : "유효하지 않은 초대 링크예요.");
        }
      })
      .catch((err) => {
        if (!active) return;
        setError(err instanceof Error ? err.message : "초대 링크를 확인하지 못했어요.");
      })
      .finally(() => {
        if (active) setCheckingInvite(false);
      });
    return () => {
      active = false;
    };
  }, [initialInviteToken, onValidateInvite]);

  async function handleCheckInvite() {
    if (!onValidateInvite || !inviteToken.trim()) return;
    setCheckingInvite(true);
    setError(null);
    try {
      const info = await onValidateInvite(inviteToken.trim());
      setInviteInfo(info);
      if (info.invited_email) {
        setSignupEmail(info.invited_email);
      }
      if (!info.valid) {
        setError(info.expired ? "만료된 초대 링크예요." : "유효하지 않은 초대 토큰이에요.");
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "초대 링크를 확인하지 못했어요.");
    } finally {
      setCheckingInvite(false);
    }
  }

  async function handleLoginSubmit(e: FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      if (mfaStep) {
        if (useRecoveryCode) {
          if (!recoveryCode.trim()) {
            setError("1회용 복구 코드를 입력해 주세요.");
            setSubmitting(false);
            return;
          }
          await onLogin({
            email: email.trim(),
            password,
            recovery_code: recoveryCode.trim(),
            device_label: deviceLabel.trim() || undefined,
          });
        } else {
          const digits = totpCode.trim();
          if (!/^\d{6}$/.test(digits)) {
            setError("인증 앱의 6자리 숫자 코드를 입력해 주세요.");
            setSubmitting(false);
            return;
          }
          await onLogin({
            email: email.trim(),
            password,
            totp_code: digits,
            device_label: deviceLabel.trim() || undefined,
          });
        }
      } else {
        await onLogin({
          email: email.trim(),
          password,
          device_label: deviceLabel.trim() || undefined,
        });
      }
    } catch (err) {
      if (isMfaRequiredError(err)) {
        setMfaStep(true);
        setUseRecoveryCode(false);
        setTotpCode("");
        setRecoveryCode("");
        setError(null);
      } else {
        setError(err instanceof Error ? err.message : "로그인에 실패했어요. 이메일과 비밀번호를 확인해 주세요.");
      }
    } finally {
      setSubmitting(false);
    }
  }

  async function handleInviteSignupSubmit(e: FormEvent) {
    e.preventDefault();
    if (!onInviteSignup) {
      setError("초대 가입 기능을 사용할 수 없어요.");
      return;
    }
    if (!inviteToken.trim() || !signupEmail.trim() || !signupPassword.trim() || !signupDisplayName.trim()) {
      setError("초대 토큰, 이메일, 비밀번호, 표시 이름을 모두 입력해 주세요.");
      return;
    }
    if (signupPassword.length < 8) {
      setError("비밀번호는 8자 이상으로 입력해 주세요.");
      return;
    }
    if (!signupPreviewAck) {
      setError("개발자 미리보기 안내 확인에 체크해 주세요.");
      return;
    }

    setSubmitting(true);
    setError(null);
    try {
      const res = await onInviteSignup({
        invite_token: inviteToken.trim(),
        email: signupEmail.trim(),
        password: signupPassword,
        display_name: signupDisplayName.trim(),
        preview_ack: true,
      });
      if (Array.isArray(res?.recovery_codes) && res.recovery_codes.length > 0) {
        setIssuedRecoveryCodes(res.recovery_codes);
      } else {
        await onFinishInviteSignup?.();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "초대 가입에 실패했어요. 초대 토큰과 입력 값을 확인해 주세요.");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleCloseRecoveryModal() {
    setIssuedRecoveryCodes(null);
    await onFinishInviteSignup?.();
  }

  return (
    <main className="dd-auth-shell">
      <section className="dd-auth-card" aria-labelledby="login-heading" style={{ maxWidth: 480 }}>
        <div className="dd-stack">
          <div className="dd-row">
            <span className="dd-brand__mark" style={{ width: 44, height: 44 }}>
              <DuckIcon size={26} />
            </span>
            <div>
              <h1 id="login-heading" style={{ margin: 0, fontSize: 24 }}>
                {mode === "login" ? "DuckDuck 로그인" : "초대 링크로 가입"}
              </h1>
              <p className="dd-help" style={{ margin: "2px 0 0" }}>
                {mode === "login"
                  ? "내 작업 공간과 에이전트로 돌아가요."
                  : "관리자에게 받은 72시간 1회용 초대 링크로 계정을 만들어요."}
              </p>
            </div>
          </div>

          {/* Login / Invite Signup Mode Switcher */}
          <div className="dd-row" role="tablist" aria-label="인증 방식 전환">
            <button
              type="button"
              role="tab"
              aria-selected={mode === "login"}
              className={`dd-btn ${mode === "login" ? "dd-btn--secondary" : "dd-btn--ghost"} dd-btn--sm`}
              style={{ flex: 1 }}
              onClick={() => {
                setMode("login");
                setError(null);
              }}
            >
              로그인
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === "invite"}
              className={`dd-btn ${mode === "invite" ? "dd-btn--secondary" : "dd-btn--ghost"} dd-btn--sm`}
              style={{ flex: 1 }}
              onClick={() => {
                setMode("invite");
                setError(null);
              }}
            >
              초대 링크로 가입
            </button>
          </div>

          {mode === "login" ? (
            <form onSubmit={handleLoginSubmit} className="dd-stack">
              {!mfaStep ? (
                <>
                  <div className="dd-field">
                    <label htmlFor="login-email" className="dd-label">
                      이메일
                    </label>
                    <input
                      id="login-email"
                      type="email"
                      className="dd-input"
                      autoComplete="email"
                      placeholder="owner@example.com"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                      required
                    />
                  </div>

                  <div className="dd-field">
                    <label htmlFor="login-password" className="dd-label">
                      비밀번호
                    </label>
                    <input
                      id="login-password"
                      type="password"
                      className="dd-input"
                      autoComplete="current-password"
                      placeholder="비밀번호를 입력하세요"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      required
                    />
                  </div>

                  <div className="dd-field">
                    <label htmlFor="login-device-label" className="dd-label">
                      기기 이름 (선택 · 세션 목록에 표시)
                    </label>
                    <input
                      id="login-device-label"
                      type="text"
                      className="dd-input"
                      value={deviceLabel}
                      onChange={(e) => setDeviceLabel(e.target.value)}
                    />
                  </div>
                </>
              ) : (
                <div className="dd-stack" data-testid="login-mfa-step">
                  <div
                    className="dd-card dd-card--sunken dd-row"
                    style={{ padding: "var(--space-3) var(--space-4)", gap: 10 }}
                  >
                    <ShieldIcon size={20} style={{ color: "var(--color-primary-600)", flexShrink: 0 }} />
                    <div style={{ fontSize: 14 }}>
                      <strong>다중 인증(MFA) 확인이 필요해요</strong>
                      <div className="dd-help">{email} 계정의 2단계 인증을 완료해 주세요.</div>
                    </div>
                  </div>

                  {!useRecoveryCode ? (
                    <div className="dd-field">
                      <label htmlFor="login-totp" className="dd-label">
                        6자리 인증 코드 (TOTP)
                      </label>
                      <input
                        id="login-totp"
                        type="text"
                        inputMode="numeric"
                        autoComplete="one-time-code"
                        maxLength={6}
                        className="dd-input dd-mono"
                        placeholder="000000"
                        value={totpCode}
                        onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                        autoFocus
                        required
                      />
                    </div>
                  ) : (
                    <div className="dd-stack dd-stack--sm">
                      <div className="dd-field">
                        <label htmlFor="login-recovery-code" className="dd-label">
                          1회용 복구 코드
                        </label>
                        <input
                          id="login-recovery-code"
                          type="text"
                          className="dd-input dd-mono"
                          placeholder="발급받은 복구 코드를 입력하세요"
                          value={recoveryCode}
                          onChange={(e) => setRecoveryCode(e.target.value)}
                          autoFocus
                          required
                        />
                      </div>
                      <div
                        className="dd-card"
                        style={{
                          padding: "var(--space-3)",
                          background: "var(--status-warning-bg-subtle)",
                          color: "var(--status-warning-text)",
                          fontSize: 13,
                        }}
                      >
                        복구 코드로 로그인하면 계정 보호를 위해 <strong>24시간 동안 외부 계정 연결 추가·재개가 제한(쿨다운)</strong>돼요.
                      </div>
                    </div>
                  )}

                  <div className="dd-row dd-row--between">
                    <button
                      type="button"
                      className="dd-btn dd-btn--ghost dd-btn--sm"
                      onClick={() => {
                        setUseRecoveryCode((v) => !v);
                        setError(null);
                      }}
                    >
                      {useRecoveryCode ? "인증 앱 6자리 코드로 로그인" : "복구 코드로 로그인"}
                    </button>
                    <button
                      type="button"
                      className="dd-btn dd-btn--ghost dd-btn--sm"
                      onClick={() => {
                        setMfaStep(false);
                        setUseRecoveryCode(false);
                        setTotpCode("");
                        setRecoveryCode("");
                        setError(null);
                      }}
                    >
                      이메일 다시 입력
                    </button>
                  </div>
                </div>
              )}

              {error && (
                <p role="alert" style={{ margin: 0, color: "var(--status-danger-text)", fontSize: 14, fontWeight: 600 }}>
                  {error}
                </p>
              )}

              <button type="submit" className="dd-btn dd-btn--primary" disabled={submitting}>
                {submitting ? "로그인 중..." : mfaStep ? "인증하고 로그인하기" : "로그인하기"}
              </button>
            </form>
          ) : (
            <form onSubmit={handleInviteSignupSubmit} className="dd-stack">
              <div className="dd-field">
                <label htmlFor="signup-invite-token" className="dd-label">
                  초대 토큰
                </label>
                <div className="dd-row">
                  <input
                    id="signup-invite-token"
                    type="text"
                    className="dd-input dd-mono"
                    style={{ flex: 1 }}
                    placeholder="초대 링크의 토큰을 붙여 넣으세요"
                    value={inviteToken}
                    onChange={(e) => {
                      setInviteToken(e.target.value);
                      setInviteInfo(null);
                    }}
                    required
                  />
                  {onValidateInvite && (
                    <button
                      type="button"
                      className="dd-btn dd-btn--secondary dd-btn--sm"
                      onClick={() => void handleCheckInvite()}
                      disabled={checkingInvite || !inviteToken.trim()}
                    >
                      {checkingInvite ? "확인 중..." : "초대 확인"}
                    </button>
                  )}
                </div>
                {inviteInfo?.valid && (
                  <span className="dd-help" style={{ color: "var(--status-success-text)", fontWeight: 600 }}>
                    유효한 초대 링크예요.
                    {inviteInfo.invited_email ? ` (${inviteInfo.invited_email} 전용)` : ""}
                  </span>
                )}
              </div>

              <div className="dd-field">
                <label htmlFor="signup-email" className="dd-label">
                  이메일
                </label>
                <input
                  id="signup-email"
                  type="email"
                  className="dd-input"
                  placeholder="member@example.com"
                  value={signupEmail}
                  onChange={(e) => setSignupEmail(e.target.value)}
                  readOnly={Boolean(inviteInfo?.invited_email)}
                  required
                />
              </div>

              <div className="dd-field">
                <label htmlFor="signup-password" className="dd-label">
                  비밀번호 (8자 이상)
                </label>
                <input
                  id="signup-password"
                  type="password"
                  className="dd-input"
                  minLength={8}
                  placeholder="8자 이상의 안전한 비밀번호"
                  value={signupPassword}
                  onChange={(e) => setSignupPassword(e.target.value)}
                  required
                />
              </div>

              <div className="dd-field">
                <label htmlFor="signup-display-name" className="dd-label">
                  표시 이름
                </label>
                <input
                  id="signup-display-name"
                  type="text"
                  className="dd-input"
                  placeholder="예: 김민수"
                  value={signupDisplayName}
                  onChange={(e) => setSignupDisplayName(e.target.value)}
                  required
                />
              </div>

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
                  id="signup-preview-ack"
                  type="checkbox"
                  checked={signupPreviewAck}
                  onChange={(e) => setSignupPreviewAck(e.target.checked)}
                  style={{ width: 20, height: 20, marginTop: 2, accentColor: "var(--color-primary-600)" }}
                />
                <span>{OD121_PREVIEW_ACK_COPY}</span>
              </label>

              {error && (
                <p role="alert" style={{ margin: 0, color: "var(--status-danger-text)", fontSize: 14, fontWeight: 600 }}>
                  {error}
                </p>
              )}

              <button
                type="submit"
                className="dd-btn dd-btn--primary"
                disabled={submitting || inviteInfo?.valid === false}
              >
                {submitting ? "계정 만드는 중..." : "초대 링크로 가입하기"}
              </button>
            </form>
          )}
        </div>
      </section>

      <RecoveryCodesModal
        open={Boolean(issuedRecoveryCodes && issuedRecoveryCodes.length > 0)}
        codes={issuedRecoveryCodes ?? []}
        title="가입 완료 — 1회용 복구 코드를 저장해 두세요"
        onClose={() => void handleCloseRecoveryModal()}
      />
    </main>
  );
}
