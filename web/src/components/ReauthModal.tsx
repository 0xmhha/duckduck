// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState, type FormEvent } from "react";
import { ShieldIcon } from "./Icons";

export interface ReauthModalProps {
  open: boolean;
  title?: string;
  reason: string;
  confirmLabel?: string;
  mfaEnabled?: boolean;
  onCancel: () => void;
  onVerifyPassword: (password: string, totpCode?: string) => Promise<void>;
}

/**
 * Step-up Re-authentication Modal (F-215 / F-805 / OD-164)
 * Triggered ONLY when an action structurally relaxes security protection, changes MFA/email/role/ownership,
 * registers a custom marketplace, or connects/expands external connections.
 */
export function ReauthModal({
  open,
  title = "이 변경은 보호를 줄여요",
  reason,
  confirmLabel = "본인 확인하고 계속하기",
  mfaEnabled = false,
  onCancel,
  onVerifyPassword,
}: ReauthModalProps) {
  const [password, setPassword] = useState("");
  const [totpCode, setTotpCode] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Clear password, TOTP code, and error whenever modal opens or closes (P0-1)
  useEffect(() => {
    setPassword("");
    setTotpCode("");
    setError(null);
    setSubmitting(false);
  }, [open]);

  // Close modal cleanly on Escape key (P0-1)
  useEffect(() => {
    if (!open) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape" && !submitting) {
        e.preventDefault();
        onCancel();
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, submitting, onCancel]);

  if (!open) return null;

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!password.trim()) {
      setError("비밀번호를 입력해 주세요.");
      return;
    }
    const cleanTotp = totpCode.trim();
    if (mfaEnabled && !/^\d{6}$/.test(cleanTotp)) {
      setError("인증 앱의 6자리 숫자 코드(TOTP)를 입력해 주세요.");
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      await onVerifyPassword(password, mfaEnabled ? cleanTotp : undefined);
      setPassword("");
      setTotpCode("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "본인 확인에 실패했어요. 비밀번호와 인증 코드를 다시 확인해 주세요.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="dd-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="reauth-modal-title">
      <div className="dd-modal">
        <div className="dd-stack">
          <div className="dd-row">
            <ShieldIcon size={24} style={{ color: "var(--status-warning-icon)" }} />
            <h2 id="reauth-modal-title" style={{ margin: 0, fontSize: 21 }}>
              {title}
            </h2>
          </div>

          <div
            className="dd-card dd-card--sunken"
            style={{ padding: "var(--space-4)", borderColor: "var(--border-input)" }}
          >
            <p style={{ margin: 0, fontWeight: 600 }}>{reason}</p>
            <p className="dd-help" style={{ margin: "6px 0 0" }}>
              본인 확인을 한 번 더 해 주세요. 이 변경은 보안 감사 기록에 남아요.
            </p>
          </div>

          <form onSubmit={handleSubmit} className="dd-stack">
            <div className="dd-field">
              <label htmlFor="reauth-password" className="dd-label">
                계정 비밀번호
              </label>
              <input
                id="reauth-password"
                type="password"
                className="dd-input"
                autoComplete="current-password"
                placeholder="비밀번호를 입력하세요"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoFocus
              />
            </div>

            {mfaEnabled && (
              <div className="dd-field">
                <label htmlFor="reauth-totp" className="dd-label">
                  6자리 인증 코드 (TOTP)
                </label>
                <input
                  id="reauth-totp"
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  maxLength={6}
                  className="dd-input dd-mono"
                  placeholder="000000"
                  value={totpCode}
                  onChange={(e) => setTotpCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                  required
                />
              </div>
            )}

            {error && (
              <p role="alert" style={{ margin: 0, color: "var(--status-danger-text)", fontSize: 14, fontWeight: 600 }}>
                {error}
              </p>
            )}

            <div className="dd-row" style={{ justifyContent: "flex-end" }}>
              <button type="button" className="dd-btn dd-btn--secondary" onClick={onCancel} disabled={submitting}>
                취소
              </button>
              <button type="submit" className="dd-btn dd-btn--primary" disabled={submitting}>
                {submitting ? "확인 중..." : confirmLabel}
              </button>
            </div>
          </form>
        </div>
      </div>
    </div>
  );
}
