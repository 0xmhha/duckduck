// SPDX-License-Identifier: AGPL-3.0-only
import { useState } from "react";
import { ShieldIcon } from "./Icons";

export interface RecoveryCodesModalProps {
  open: boolean;
  codes: string[];
  title?: string;
  onClose: () => void;
}

/**
 * One-time Recovery Codes Modal (F-801 / F-803)
 * Displays generated recovery codes once with explicit copy + acknowledgement action.
 */
export function RecoveryCodesModal({
  open,
  codes,
  title = "1회용 복구 코드를 꼭 저장해 두세요",
  onClose,
}: RecoveryCodesModalProps) {
  const [copied, setCopied] = useState(false);

  if (!open || codes.length === 0) return null;

  async function handleCopyAll() {
    try {
      await navigator.clipboard?.writeText(codes.join("\n"));
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard API unavailable in jsdom / non-HTTPS contexts
    }
  }

  return (
    <div className="dd-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="recovery-codes-title">
      <div className="dd-modal dd-stack">
        <div className="dd-row">
          <ShieldIcon size={24} style={{ color: "var(--status-warning-icon)" }} />
          <h2 id="recovery-codes-title" style={{ margin: 0, fontSize: 21 }}>
            {title}
          </h2>
        </div>

        <div
          className="dd-card dd-card--sunken"
          style={{
            padding: "var(--space-4)",
            background: "var(--status-warning-bg-subtle)",
            color: "var(--status-warning-text)",
          }}
        >
          <strong>이 코드는 다시 볼 수 없어요.</strong>
          <div style={{ fontSize: 14, marginTop: 4 }}>
            인증 앱을 잃어버렸을 때 로그인하는 데 쓰여요. 각 코드는 한 번만 사용할 수 있고, 복구 코드로 로그인하면
            24시간 동안 외부 계정 연결 변경이 제한돼요.
          </div>
        </div>

        <div
          className="dd-card dd-card--sunken dd-grid dd-grid--2"
          style={{ padding: "var(--space-4)", gap: 8 }}
          data-testid="recovery-codes-list"
        >
          {codes.map((code, idx) => (
            <code
              key={`${code}-${idx}`}
              className="dd-mono"
              style={{
                padding: "6px 10px",
                borderRadius: "var(--radius-sm)",
                background: "var(--bg-surface)",
                border: "1px solid var(--border-default)",
                textAlign: "center",
                fontWeight: 700,
              }}
            >
              {code}
            </code>
          ))}
        </div>

        <div className="dd-row dd-row--between">
          <button type="button" className="dd-btn dd-btn--secondary" onClick={() => void handleCopyAll()}>
            {copied ? "복사됨" : "복구 코드 모두 복사"}
          </button>
          <button type="button" className="dd-btn dd-btn--primary" onClick={onClose}>
            안전하게 보관했어요
          </button>
        </div>
      </div>
    </div>
  );
}
