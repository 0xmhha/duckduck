// SPDX-License-Identifier: AGPL-3.0-only
import { useState, type FormEvent } from "react";
import { DuckIcon } from "./Icons";

export interface LoginScreenProps {
  onLogin: (input: { email: string; password: string }) => Promise<void>;
}

export function LoginScreen({ onLogin }: LoginScreenProps) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      await onLogin({ email: email.trim(), password });
    } catch (err) {
      setError(err instanceof Error ? err.message : "로그인에 실패했어요. 이메일과 비밀번호를 확인해 주세요.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="dd-auth-shell">
      <section className="dd-auth-card" aria-labelledby="login-heading">
        <div className="dd-stack">
          <div className="dd-row">
            <span className="dd-brand__mark" style={{ width: 44, height: 44 }}>
              <DuckIcon size={26} />
            </span>
            <div>
              <h1 id="login-heading" style={{ margin: 0, fontSize: 24 }}>
                DuckDuck 로그인
              </h1>
              <p className="dd-help" style={{ margin: "2px 0 0" }}>
                내 작업 공간과 에이전트로 돌아가요.
              </p>
            </div>
          </div>

          <form onSubmit={handleSubmit} className="dd-stack">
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

            {error && (
              <p role="alert" style={{ margin: 0, color: "var(--status-danger-text)", fontSize: 14, fontWeight: 600 }}>
                {error}
              </p>
            )}

            <button type="submit" className="dd-btn dd-btn--primary" disabled={submitting}>
              {submitting ? "로그인 중..." : "로그인하기"}
            </button>
          </form>
        </div>
      </section>
    </main>
  );
}
