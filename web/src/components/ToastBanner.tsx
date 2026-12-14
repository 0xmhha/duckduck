// SPDX-License-Identifier: AGPL-3.0-only
import { DuckIcon, VolumeIcon } from "./Icons";
import { StatusBadge } from "./StatusBadge";
import type { NotifyImportance } from "../lib/types";
import { IMPORTANCE_LABELS } from "../lib/format";

export interface ToastItem {
  id: string;
  title: string;
  body?: string;
  importance: NotifyImportance;
  sounded?: boolean;
  actionLabel?: string;
  onAction?: () => void;
}

export interface ToastBannerProps {
  toasts: ToastItem[];
  onDismiss: (id: string) => void;
}

export function ToastBanner({ toasts, onDismiss }: ToastBannerProps) {
  if (toasts.length === 0) return null;

  return (
    <div className="dd-toast-stack" aria-label="실시간 알림">
      {toasts.map((toast) => (
        <div
          key={toast.id}
          className={`dd-toast ${toast.importance === "urgent" ? "dd-toast--urgent" : ""}`}
          role={toast.importance === "urgent" ? "alert" : "status"}
          aria-live={toast.importance === "urgent" ? "assertive" : "polite"}
        >
          <div className="dd-row dd-row--between">
            <div className="dd-row" style={{ gap: 8 }}>
              <span className="dd-duck-bounce" style={{ display: "inline-flex", color: "var(--color-primary-600)" }}>
                <DuckIcon size={20} />
              </span>
              <StatusBadge
                variant={toast.importance === "urgent" ? "danger" : toast.importance === "normal" ? "attention" : "neutral"}
                label={IMPORTANCE_LABELS[toast.importance]}
              />
              {toast.sounded && (
                <span className="dd-help" style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                  <VolumeIcon size={14} /> 소리: duck duck
                </span>
              )}
            </div>
            <button
              type="button"
              className="dd-btn dd-btn--ghost dd-btn--sm"
              onClick={() => onDismiss(toast.id)}
              aria-label="알림 닫기"
            >
              닫기
            </button>
          </div>
          <div style={{ fontWeight: 600, fontSize: 15 }}>{toast.title}</div>
          {toast.body && <div className="dd-help">{toast.body}</div>}
          {toast.actionLabel && toast.onAction && (
            <div className="dd-row" style={{ justifyContent: "flex-end" }}>
              <button
                type="button"
                className="dd-btn dd-btn--primary dd-btn--sm"
                onClick={() => {
                  toast.onAction?.();
                  onDismiss(toast.id);
                }}
              >
                {toast.actionLabel}
              </button>
            </div>
          )}
        </div>
      ))}
    </div>
  );
}
