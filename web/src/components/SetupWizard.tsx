// SPDX-License-Identifier: AGPL-3.0-only
import { useState, type FormEvent } from "react";
import { DuckIcon, ShieldIcon } from "./Icons";
import { StatusBadge } from "./StatusBadge";
import { formatSandboxMode } from "../lib/format";
import type { SandboxStatus } from "../lib/types";

export interface SetupWizardProps {
  sandboxStatus: SandboxStatus;
  onComplete: (input: {
    email: string;
    password: string;
    display_name: string;
    workspace_name: string;
    preview_ack: true;
  }) => Promise<void>;
}

export function SetupWizard({ sandboxStatus, onComplete }: SetupWizardProps) {
  const [email, setEmail] = useState("owner@example.com");
  const [password, setPassword] = useState("");
  const [displayName, setDisplayName] = useState("덕덕 소유자");
  const [workspaceName, setWorkspaceName] = useState("내 개인 작업 공간");
  const [previewAck, setPreviewAck] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const sandbox = formatSandboxMode(sandboxStatus.mode);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    if (!email.trim() || !password.trim() || !displayName.trim() || !workspaceName.trim()) {
      setError("모든 항목을 입력해 주세요.");
      return;
    }
    if (password.length < 8) {
      setError("비밀번호는 8자 이상으로 설정해 주세요.");
      return;
    }
    if (!previewAck) {
      setError("개발자 미리보기 안내 확인에 체크해 주세요.");
      return;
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
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "초기 설정에 실패했어요. 다시 시도해 주세요.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="dd-auth-shell">
      <section className="dd-auth-card" aria-labelledby="setup-heading">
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
                내 에이전트와 기본 보안 가드를 1분 만에 준비해요.
              </p>
            </div>
          </div>

          <div className="dd-card dd-card--sunken" style={{ padding: "var(--space-4)" }}>
            <div className="dd-row dd-row--between">
              <span style={{ fontWeight: 600, fontSize: 14, display: "inline-flex", alignItems: "center", gap: 6 }}>
                <ShieldIcon size={16} /> 현재 격리 환경
              </span>
              <StatusBadge variant={sandbox.variant} label={sandbox.label} icon="shield" />
            </div>
            <p className="dd-help" style={{ margin: "6px 0 0" }}>
              {sandboxStatus.detail || sandbox.description}
            </p>
          </div>

          <form onSubmit={handleSubmit} className="dd-stack">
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
                type="checkbox"
                checked={previewAck}
                onChange={(e) => setPreviewAck(e.target.checked)}
                style={{ width: 20, height: 20, marginTop: 2, accentColor: "var(--color-primary-600)" }}
              />
              <span>
                개발자 미리보기(Developer Preview) 버전임을 확인했어요. 모든 기본 가드와 L1 승인 안전장치가 켜진 상태로 시작해요.
              </span>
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
