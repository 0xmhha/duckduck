// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useState, type FormEvent } from "react";
import { BellIcon, DuckIcon, MoonIcon, PlusIcon, ShieldIcon, SunIcon } from "./Icons";
import { formatSandboxMode } from "../lib/format";
import type { SandboxStatus, ThemeMode, User, Workspace, WorkspaceSummary } from "../lib/types";

export type TopTab = "home" | "activity" | "approvals" | "notifications" | "market" | "security" | "settings";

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
  workspaces?: WorkspaceSummary[];
  onSwitchWorkspace?: (workspaceId: string) => Promise<void> | void;
  onCreateWorkspace?: (input: { name: string; kind: "personal" | "team" }) => Promise<void>;
}

function formatRoleKo(role?: string): string {
  switch ((role || "").toLowerCase()) {
    case "owner":
      return "소유자";
    case "admin":
      return "관리자";
    case "member":
      return "구성원";
    case "viewer":
      return "보기 전용";
    default:
      return role || "";
  }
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
  workspaces = [],
  onSwitchWorkspace,
  onCreateWorkspace,
}: TopNavProps) {
  const [createOpen, setCreateOpen] = useState(false);
  const [wsName, setWsName] = useState("");
  const [wsKind, setWsKind] = useState<"personal" | "team">("team");
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);
  const [moreOpen, setMoreOpen] = useState(false);

  const sandbox = formatSandboxMode(sandboxStatus.mode);

  const workspaceOptions: WorkspaceSummary[] =
    workspaces.length > 0
      ? workspaces
      : workspace
        ? [
            {
              id: workspace.id,
              name: workspace.name,
              kind: workspace.kind ?? "personal",
              role: workspace.role ?? user?.role ?? "owner",
              status: workspace.status,
            },
          ]
        : [];

  useEffect(() => {
    if (!createOpen && !moreOpen) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") {
        if (moreOpen) {
          setMoreOpen(false);
        }
        if (createOpen && !creating) {
          e.preventDefault();
          setCreateOpen(false);
          setCreateError(null);
        }
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [createOpen, creating, moreOpen]);

  async function handleCreateSubmit(e: FormEvent) {
    e.preventDefault();
    if (!onCreateWorkspace || !wsName.trim()) return;
    setCreating(true);
    setCreateError(null);
    try {
      await onCreateWorkspace({ name: wsName.trim(), kind: wsKind });
      setWsName("");
      setCreateOpen(false);
    } catch (err) {
      setCreateError(err instanceof Error ? err.message : "새 작업 공간을 만들지 못했어요.");
    } finally {
      setCreating(false);
    }
  }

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
      {/* Subtle Developer Preview & Sandbox Isolation Bar (OD-121, OD-166) + Workspace Switcher (F-806) */}
      <div className="dd-preview-strip" role="region" aria-label="실행 환경 안내">
        <div className="dd-preview-strip__group">
          {previewMode && <span className="dd-pill-mini">개발자 미리보기 (Developer Preview)</span>}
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
          {workspaceOptions.length > 0 && (
            <div style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <select
                aria-label="작업 공간 전환"
                className="dd-select"
                style={{
                  width: "auto",
                  minHeight: 32,
                  padding: "4px 10px",
                  fontSize: 13,
                }}
                value={workspace?.id ?? workspaceOptions[0]?.id ?? ""}
                onChange={(e) => {
                  if (e.target.value && onSwitchWorkspace) {
                    void onSwitchWorkspace(e.target.value);
                  }
                }}
              >
                {workspaceOptions.map((ws) => (
                  <option key={ws.id} value={ws.id}>
                    {ws.name} ({ws.kind === "team" ? "팀" : "개인"}
                    {ws.role ? ` · ${formatRoleKo(ws.role)}` : ""})
                  </option>
                ))}
              </select>
              {onCreateWorkspace && (
                <button
                  type="button"
                  className="dd-btn dd-btn--secondary"
                  style={{ minHeight: 32, padding: "0 10px", fontSize: 12 }}
                  onClick={() => {
                    setCreateError(null);
                    setCreateOpen(true);
                  }}
                >
                  <PlusIcon size={13} /> + 새 공간
                </button>
              )}
            </div>
          )}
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
              {unreadNotificationCount > 0 && <span className="dd-nav-count">{unreadNotificationCount}</span>}
            </button>

            <button
              type="button"
              className="dd-btn dd-btn--ghost dd-btn--icon"
              onClick={onToggleTheme}
              aria-label={
                theme === "dark"
                  ? "밝은 테마로 전환"
                  : theme === "system"
                    ? "테마 전환 (현재 기기 설정 따름)"
                    : "어두운 테마로 전환"
              }
              title={
                theme === "dark"
                  ? "밝은 테마로 전환"
                  : theme === "system"
                    ? "테마 전환 (기기 설정 따름)"
                    : "어두운 테마로 전환"
              }
            >
              {theme === "dark" ? <SunIcon size={18} /> : <MoonIcon size={18} />}
            </button>
          </div>
        </div>
      </header>

      {/* Mobile Bottom Navigation Bar (<= 768px, F-730, >=44px tap targets) */}
      <nav className="dd-bottom-nav" aria-label="모바일 하단 메뉴" data-testid="mobile-bottom-nav">
        <button
          type="button"
          className={`dd-bottom-nav__btn ${activeTab === "home" ? "is-active" : ""}`}
          aria-current={activeTab === "home" ? "page" : undefined}
          onClick={() => {
            setMoreOpen(false);
            onNavigate("home");
          }}
        >
          <span>홈</span>
        </button>
        <button
          type="button"
          className={`dd-bottom-nav__btn ${activeTab === "activity" ? "is-active" : ""}`}
          aria-current={activeTab === "activity" ? "page" : undefined}
          onClick={() => {
            setMoreOpen(false);
            onNavigate("activity");
          }}
        >
          <span>활동 기록</span>
        </button>
        <button
          type="button"
          className={`dd-bottom-nav__btn ${activeTab === "approvals" ? "is-active" : ""}`}
          aria-current={activeTab === "approvals" ? "page" : undefined}
          onClick={() => {
            setMoreOpen(false);
            onNavigate("approvals");
          }}
        >
          <span>승인함</span>
          {pendingApprovalCount > 0 && <span className="dd-nav-count">{pendingApprovalCount}</span>}
        </button>
        <button
          type="button"
          className={`dd-bottom-nav__btn ${activeTab === "market" ? "is-active" : ""}`}
          aria-current={activeTab === "market" ? "page" : undefined}
          onClick={() => {
            setMoreOpen(false);
            onNavigate("market");
          }}
        >
          <span>마켓</span>
        </button>
        <div className="dd-bottom-nav__more-wrap">
          <button
            type="button"
            className={`dd-bottom-nav__btn ${
              moreOpen || activeTab === "security" || activeTab === "settings" || activeTab === "notifications"
                ? "is-active"
                : ""
            }`}
            aria-expanded={moreOpen}
            aria-haspopup="menu"
            onClick={() => setMoreOpen((v) => !v)}
          >
            <span>더 보기</span>
          </button>
          {moreOpen && (
            <div
              className="dd-bottom-nav__popover"
              role="menu"
              aria-label="추가 메뉴"
              data-testid="mobile-more-popover"
            >
              <button
                type="button"
                role="menuitem"
                className={`dd-bottom-nav__popover-item ${activeTab === "security" ? "is-active" : ""}`}
                onClick={() => {
                  setMoreOpen(false);
                  onNavigate("security");
                }}
              >
                보안 센터
              </button>
              <button
                type="button"
                role="menuitem"
                className={`dd-bottom-nav__popover-item ${activeTab === "settings" ? "is-active" : ""}`}
                onClick={() => {
                  setMoreOpen(false);
                  onNavigate("settings");
                }}
              >
                설정
              </button>
              <button
                type="button"
                role="menuitem"
                className={`dd-bottom-nav__popover-item ${activeTab === "notifications" ? "is-active" : ""}`}
                onClick={() => {
                  setMoreOpen(false);
                  if (onOpenInbox) {
                    onOpenInbox();
                  } else {
                    onNavigate("notifications");
                  }
                }}
              >
                <span>알림함</span>
                {unreadNotificationCount > 0 && <span className="dd-nav-count">{unreadNotificationCount}</span>}
              </button>
            </div>
          )}
        </div>
      </nav>

      {/* Quick Create Workspace Modal (F-806) */}
      {createOpen && (
        <div className="dd-modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="create-ws-modal-title">
          <div className="dd-modal dd-stack">
            <h2 id="create-ws-modal-title" style={{ margin: 0, fontSize: 20 }}>
              새 작업 공간 만들기
            </h2>
            <p className="dd-help" style={{ margin: 0 }}>
              개인 또는 팀 단위로 에이전트, 자료, 기억, 외부 계정 연결을 완전히 분리해 관리할 수 있어요.
            </p>
            <form onSubmit={handleCreateSubmit} className="dd-stack">
              <div className="dd-field">
                <label htmlFor="topnav-new-ws-name" className="dd-label">
                  작업 공간 이름
                </label>
                <input
                  id="topnav-new-ws-name"
                  type="text"
                  className="dd-input"
                  placeholder="예: 디자인 팀 공간"
                  value={wsName}
                  onChange={(e) => setWsName(e.target.value)}
                  autoFocus
                  required
                />
              </div>

              <div className="dd-field">
                <label htmlFor="topnav-new-ws-kind" className="dd-label">
                  공간 종류
                </label>
                <select
                  id="topnav-new-ws-kind"
                  className="dd-select"
                  value={wsKind}
                  onChange={(e) => setWsKind(e.target.value as "personal" | "team")}
                >
                  <option value="personal">개인 작업 공간 (personal)</option>
                  <option value="team">팀 작업 공간 (team · 구성원 초대 가능)</option>
                </select>
              </div>

              {createError && (
                <p role="alert" style={{ margin: 0, color: "var(--status-danger-text)", fontSize: 14, fontWeight: 600 }}>
                  {createError}
                </p>
              )}

              <div className="dd-row" style={{ justifyContent: "flex-end" }}>
                <button
                  type="button"
                  className="dd-btn dd-btn--secondary"
                  onClick={() => {
                    setCreateOpen(false);
                    setCreateError(null);
                  }}
                  disabled={creating}
                >
                  취소
                </button>
                <button type="submit" className="dd-btn dd-btn--primary" disabled={creating || !wsName.trim()}>
                  {creating ? "만드는 중..." : "작업 공간 만들기"}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </>
  );
}
