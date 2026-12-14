// SPDX-License-Identifier: AGPL-3.0-only
import { BellIcon, DuckIcon, MoonIcon, ShieldIcon, SunIcon } from "./Icons";
import { formatSandboxMode } from "../lib/format";
import type { SandboxStatus, ThemeMode, User, Workspace } from "../lib/types";

export type TopTab = "home" | "activity" | "approvals" | "market" | "security" | "settings";

export interface TopNavProps {
  activeTab: TopTab;
  onNavigate: (tab: TopTab) => void;
  onOpenInbox?: () => void;
  pendingApprovalCount: number;
  unreadNotificationCount: number;
  theme: ThemeMode;
  onToggleTheme: () => void;
  previewMode: boolean;
  offlineDemo: boolean;
  sandboxStatus: SandboxStatus;
  user?: User;
  workspace?: Workspace;
}

export function TopNav({
  activeTab,
  onNavigate,
  onOpenInbox,
  pendingApprovalCount,
  unreadNotificationCount,
  theme,
  onToggleTheme,
  previewMode,
  offlineDemo,
  sandboxStatus,
  user,
  workspace,
}: TopNavProps) {
  const sandbox = formatSandboxMode(sandboxStatus.mode);

  const navItems: Array<{ id: TopTab; label: string; count?: number }> = [
    { id: "home", label: "홈" },
    { id: "activity", label: "활동 기록" },
    { id: "approvals", label: "승인함", count: pendingApprovalCount },
    { id: "market", label: "마켓" },
    { id: "security", label: "보안 센터" },
    { id: "settings", label: "설정" },
  ];

  return (
    <>
      {/* Subtle Developer Preview & Sandbox Isolation Bar (OD-121, OD-166) */}
      <div className="dd-preview-strip" role="region" aria-label="실행 환경 안내">
        <div className="dd-preview-strip__group">
          {previewMode && (
            <span className="dd-pill-mini">개발자 미리보기 (Developer Preview)</span>
          )}
          <span
            className={`dd-pill-mini ${
              sandbox.variant === "success"
                ? "dd-pill-mini--ok"
                : sandbox.variant === "danger"
                  ? "dd-pill-mini--danger"
                  : "dd-pill-mini--warn"
            }`}
            title={sandbox.description}
          >
            <ShieldIcon size={13} />
            샌드박스: {sandbox.label}
          </span>
          {offlineDemo && (
            <span className="dd-pill-mini dd-pill-mini--warn">오프라인 미리보기 모드 (로컬 백엔드 미연결)</span>
          )}
        </div>
        <div className="dd-preview-strip__group">
          {workspace && <span>작업 공간: {workspace.name}</span>}
          {user && <span>{user.display_name || user.email}</span>}
        </div>
      </div>

      {/* Main Navigation Header */}
      <header className="dd-topnav">
        <div className="dd-topnav__inner">
          <button
            type="button"
            className="dd-brand"
            onClick={() => onNavigate("home")}
            aria-label="DuckDuck 홈으로 이동"
          >
            <span className="dd-brand__mark">
              <DuckIcon size={22} />
            </span>
            <span className="dd-brand__name">DuckDuck</span>
          </button>

          <nav className="dd-nav-links" aria-label="주요 메뉴">
            {navItems.map((item) => (
              <button
                key={item.id}
                type="button"
                className={`dd-nav-btn ${activeTab === item.id ? "is-active" : ""}`}
                aria-current={activeTab === item.id ? "page" : undefined}
                onClick={() => onNavigate(item.id)}
              >
                <span>{item.label}</span>
                {item.count !== undefined && item.count > 0 && (
                  <span className="dd-nav-count" aria-label={`대기 ${item.count}건`}>
                    {item.count}
                  </span>
                )}
              </button>
            ))}
          </nav>

          <div className="dd-nav-utilities">
            <button
              type="button"
              className="dd-btn dd-btn--ghost dd-btn--sm"
              onClick={() => (onOpenInbox ? onOpenInbox() : onNavigate("home"))}
              aria-label={`알림함, 읽지 않은 알림 ${unreadNotificationCount}건`}
            >
              <BellIcon size={18} />
              {unreadNotificationCount > 0 && (
                <span className="dd-nav-count">{unreadNotificationCount}</span>
              )}
            </button>

            <button
              type="button"
              className="dd-btn dd-btn--ghost dd-btn--icon"
              onClick={onToggleTheme}
              aria-label={theme === "light" ? "어두운 테마로 전환" : "밝은 테마로 전환"}
              title={theme === "light" ? "어두운 테마로 전환" : "밝은 테마로 전환"}
            >
              {theme === "light" ? <MoonIcon size={18} /> : <SunIcon size={18} />}
            </button>
          </div>
        </div>
      </header>
    </>
  );
}
