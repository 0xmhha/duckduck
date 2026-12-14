// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState } from "react";
import { DuckIcon, MoonIcon, SunIcon, VolumeIcon } from "../components/Icons";
import { StatusBadge } from "../components/StatusBadge";
import type { ThemeMode, User, UserSettings, Workspace } from "../lib/types";

export interface SettingsScreenProps {
  settings: UserSettings;
  user?: User;
  workspace?: Workspace;
  previewMode: boolean;
  onUpdateSettings: (next: UserSettings) => Promise<void>;
  onPreviewSound: () => void;
  onLogout: () => Promise<void>;
}

/**
 * UX-S-09 — Settings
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
  onUpdateSettings,
  onPreviewSound,
  onLogout,
}: SettingsScreenProps) {
  const [draft, setDraft] = useState<UserSettings>(settings);
  const [saving, setSaving] = useState(false);
  const [playedHint, setPlayedHint] = useState(false);

  // Keep draft synced when settings update externally (e.g. TopNav theme toggle or bootstrap refresh)
  useEffect(() => {
    setDraft(settings);
  }, [settings]);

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

  return (
    <div className="dd-stack dd-stack--lg" style={{ maxWidth: 820 }}>
      <div className="dd-page-head" style={{ marginBottom: 0 }}>
        <div>
          <h1 className="dd-page-title">설정</h1>
          <p className="dd-page-subtitle">
            알림 소리, 방해 금지 시간, 화면 테마, 계정 정보를 편하게 맞출 수 있어요.
          </p>
        </div>
        <button type="button" className="dd-btn dd-btn--primary" onClick={() => void handleSave()} disabled={saving}>
          {saving ? "저장 중..." : "설정 저장하기"}
        </button>
      </div>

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
