// SPDX-License-Identifier: AGPL-3.0-only
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { LoginScreen } from "../components/LoginScreen";
import { ReauthModal } from "../components/ReauthModal";
import { SetupWizard } from "../components/SetupWizard";
import { api, ApiError, getActiveWorkspaceId, setActiveWorkspaceId } from "../lib/api";
import { createOfflineDemoBootstrap } from "../lib/demoData";
import type { MarketPlugin } from "../lib/types";
import { AssemblyScreen } from "../screens/AssemblyScreen";
import { MarketScreen } from "../screens/MarketScreen";
import { SecurityCenterScreen } from "../screens/SecurityCenterScreen";
import { SettingsScreen } from "../screens/SettingsScreen";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  setActiveWorkspaceId(null);
  if (typeof window !== "undefined" && window.location.search) {
    window.history.replaceState({}, "", window.location.pathname);
  }
});

function makeTestPlugins(): MarketPlugin[] {
  return [
    {
      id: "plug-zero-rated",
      canonical_id: "plug-zero-rated@official",
      name: "신규 요약 도구",
      version: "1.0.0",
      publisher: "DuckDuck 공식",
      license: "MIT",
      published_at: "2026-12-10T00:00:00Z",
      verified_at: "2026-12-11T00:00:00Z",
      market_name: "official",
      is_official: true,
      is_preview: true,
      runtime: "wasm",
      has_network: false,
      has_payment: false,
      has_external_operator: false,
      description: "긴 문서를 세 줄로 요약해요.",
      blocks: [{ id: "b-sum", name: "요약기", kind: "tool", slot: "act" }],
      permissions: [
        { id: "p-read", name: "문서 읽기", description: "선택한 문서만 읽어요.", required: true, risk_level: "medium" },
        {
          id: "p-opt-write",
          name: "요약 메모 저장",
          description: "요약 결과를 노트에 저장해요.",
          required: false,
          risk_level: "high",
        },
      ],
      signature_verified: true,
      verification_status: "passed",
      verification_summary: "자동 검사 완료",
      data_handling: "로컬 작업 공간 안에서만 처리해요.",
      privacy_policy_url: "https://example.com/privacy-summary",
      rating_average: 0,
      rating_count: 0,
      installed: false,
    },
    {
      id: "plug-popular-cal",
      canonical_id: "plug-popular-cal@official",
      name: "달력 일정 도우미",
      version: "2.1.0",
      publisher: "DuckDuck 공식",
      license: "AGPL-3.0-only",
      published_at: "2026-11-01T00:00:00Z",
      verified_at: "2026-12-01T00:00:00Z",
      market_name: "official",
      is_official: true,
      runtime: "wasm",
      has_network: true,
      has_payment: false,
      has_external_operator: true,
      unofficial_service_notice: true,
      connections: [{ service_name: "외부 달력", scopes: ["read_only"], required: true, unofficial: true }],
      description: "일정을 확인하고 정리해요.",
      blocks: [{ id: "b-cal", name: "달력 감시", kind: "trigger", slot: "trigger" }],
      permissions: [
        { id: "p-cal-read", name: "달력 읽기", description: "일정을 읽어요.", required: true, risk_level: "medium" },
        { id: "p-cal-edit", name: "달력 쓰기", description: "일정을 고쳐요.", required: false, risk_level: "high" },
      ],
      signature_verified: true,
      verification_status: "passed",
      rating_average: 4.7,
      rating_count: 25,
      rating_distribution: { "5": 18, "4": 5, "3": 1, "2": 1, "1": 0 },
      current_version_rating_average: 4.8,
      current_version_rating_count: 10,
      major_change_in_version: true,
      major_change_version: "2.1.0",
      installed: true,
      installed_agent_ids: ["agent-1"],
      consents_by_agent: {
        "agent-1": { granted_optional_perms: [] },
      },
    },
    {
      id: "plug-revoked-bad",
      canonical_id: "plug-revoked-bad@official",
      name: "회수된 위험 도구",
      version: "0.9.0",
      publisher: "외부 제작자",
      market_name: "official",
      is_official: true,
      description: "보안 이슈로 회수된 도구예요.",
      blocks: [{ id: "b-rev", name: "위험 도구", kind: "tool", slot: "act" }],
      permissions: [],
      signature_verified: false,
      verification_status: "failed",
      rating_average: 2.0,
      rating_count: 3,
      installed: true,
      revoked: true,
      status: "revoked",
      revocation_reason: "서명 키 폐기",
    },
    {
      id: "plug-suspended-temp",
      canonical_id: "plug-suspended-temp@official",
      name: "일시 중지된 도구",
      version: "1.1.0",
      publisher: "외부 제작자",
      market_name: "official",
      is_official: true,
      description: "점검을 위해 중지됐어요.",
      blocks: [{ id: "b-sus", name: "중지 도구", kind: "tool", slot: "act" }],
      permissions: [],
      signature_verified: true,
      verification_status: "caution",
      rating_average: 3.5,
      rating_count: 2,
      installed: true,
      suspended: true,
      status: "suspended",
    },
    {
      id: "plug-deprecated-old",
      canonical_id: "plug-deprecated-old@official",
      name: "구버전 메일 도구",
      version: "0.5.0",
      publisher: "DuckDuck 공식",
      market_name: "official",
      is_official: true,
      description: "더 이상 유지보수되지 않아요.",
      blocks: [{ id: "b-dep", name: "구버전 메일", kind: "channel", slot: "respond" }],
      permissions: [],
      signature_verified: true,
      verification_status: "passed",
      rating_average: 4.0,
      rating_count: 12,
      installed: false,
      deprecated: true,
      status: "deprecated",
    },
    {
      id: "plug-container-custom",
      canonical_id: "plug-container-custom@team-mkt",
      name: "팀 컨테이너 도구",
      version: "1.0.0",
      publisher: "팀 마켓",
      market_name: "team-mkt",
      is_official: false,
      runtime: "container",
      requires_isolation: true,
      description: "컨테이너에서 실행돼요.",
      blocks: [{ id: "b-cont", name: "컨테이너 실행", kind: "tool", slot: "act" }],
      permissions: [],
      signature_verified: true,
      verification_status: "passed",
      rating_average: 0,
      rating_count: 0,
      installed: false,
    },
  ];
}

describe("PR-E Marketplace UI (F-640, F-641, F-650, F-651, F-652, F-660, F-663, F-670, F-671)", () => {
  it("contains ZERO forbidden '안전 검사'/'안전 점검'/'안전함' copy and renders 0 ratings as '아직 평가 없음' (never 0.0) with Verification Report above Ratings", async () => {
    const demo = createOfflineDemoBootstrap();
    const plugins = makeTestPlugins();

    const { container } = render(
      <MarketScreen
        plugins={plugins}
        installedPlugins={plugins.filter((p) => p.installed)}
        customMarkets={[]}
        agents={demo.agents}
        user={demo.user}
        sandboxStatus={demo.sandbox_status}
        marketSettings={{ official_market_enabled: true, official_recall_enabled: true }}
        onInstallPlugin={vi.fn().mockResolvedValue(undefined)}
        onUninstallPlugin={vi.fn().mockResolvedValue(undefined)}
        onRatePlugin={vi.fn().mockResolvedValue(undefined)}
        onAddCustomMarket={vi.fn().mockResolvedValue(undefined)}
      />
    );

    // Zero forbidden copy on catalog view
    expect(container.textContent).not.toContain("안전 검사");
    expect(container.textContent).not.toContain("안전 점검");
    expect(container.textContent).not.toContain("안전함");

    // 0-rated plugin shows "아직 평가 없음" and NEVER "0.0" as a rating
    expect(screen.getAllByText("아직 평가 없음").length).toBeGreaterThanOrEqual(1);
    const zeroCard = screen.getByText("신규 요약 도구").closest("article")!;
    expect(within(zeroCard).getByText("아직 평가 없음")).toBeInTheDocument();
    expect(zeroCard.textContent?.replace(/v\d+\.\d+\.\d+/g, "")).not.toContain("0.0");

    // Open detail modal of 0-rated plugin
    fireEvent.click(within(zeroCard).getByRole("button", { name: "권한 보고 설치" }));

    const modal = screen.getByTestId("plugin-detail-modal");
    expect(modal.textContent).not.toContain("안전 검사");
    expect(modal.textContent).not.toContain("안전 점검");
    expect(modal.textContent).not.toContain("안전함");
    expect(screen.getByTestId("plugin-section-ratings").textContent).not.toContain("0.0");
    expect(screen.getByTestId("plugin-no-ratings-label")).toHaveTextContent("아직 평가 없음");

    // Verification report section MUST be placed ABOVE Ratings section in DOM order
    const verSec = screen.getByTestId("plugin-section-verification");
    const rateSec = screen.getByTestId("plugin-section-ratings");
    expect(verSec.compareDocumentPosition(rateSec) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();

    // Open rated plugin and verify 1-5 star distribution bars with WCAG aria-label
    fireEvent.click(within(modal).getByRole("button", { name: "닫기" }));
    const ratedCard = screen.getByText("달력 일정 도우미").closest("article")!;
    fireEvent.click(within(ratedCard).getByRole("button", { name: "관리·권한·평가" }));

    expect(screen.getByRole("meter", { name: /5점 18건/ })).toBeInTheDocument();
    expect(screen.getByRole("meter", { name: /1점 0건/ })).toBeInTheDocument();
    expect(screen.getByText(/이 버전부터 크게 바뀌었다/)).toBeInTheDocument();
    expect(screen.getByText(/이 Plugin은 그 서비스가 만든 것이 아니다/)).toBeInTheDocument();
  });

  it("hides revoked/suspended/deprecated from Browse tab, shows revoked/suspended in Installed tab with exact glossary labels", () => {
    const demo = createOfflineDemoBootstrap();
    const plugins = makeTestPlugins();

    render(
      <MarketScreen
        plugins={plugins}
        installedPlugins={plugins.filter((p) => p.installed)}
        customMarkets={[]}
        agents={demo.agents}
        user={demo.user}
        sandboxStatus={demo.sandbox_status}
        onInstallPlugin={vi.fn().mockResolvedValue(undefined)}
        onUninstallPlugin={vi.fn().mockResolvedValue(undefined)}
        onRatePlugin={vi.fn().mockResolvedValue(undefined)}
        onAddCustomMarket={vi.fn().mockResolvedValue(undefined)}
      />
    );

    // Browse hides revoked, suspended, and default-hides deprecated
    expect(screen.queryByText("회수된 위험 도구")).toBeNull();
    expect(screen.queryByText("일시 중지된 도구")).toBeNull();
    expect(screen.queryByText("구버전 메일 도구")).toBeNull();
    expect(screen.getByText("신규 요약 도구")).toBeInTheDocument();

    // Toggling "더 이상 지원 안 함 포함" shows deprecated with exact label
    fireEvent.click(screen.getByLabelText("더 이상 지원 안 함 포함"));
    expect(screen.getByText("구버전 메일 도구")).toBeInTheDocument();
    expect(screen.getByText("더 이상 지원 안 함")).toBeInTheDocument();

    // Switching to Installed tab shows revoked & suspended installed plugins with action banners
    fireEvent.click(screen.getByRole("tab", { name: /설치한 Plugin/ }));
    expect(screen.getByText("회수된 위험 도구")).toBeInTheDocument();
    expect(screen.getByText("일시 중지된 도구")).toBeInTheDocument();
    expect(screen.getAllByText("회수됨").length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText("잠시 사용 중지").length).toBeGreaterThanOrEqual(1);
  });

  it("passes slot filter from AssemblyScreen empty slot -> MarketScreen and allows clearing slot chip", () => {
    const demo = createOfflineDemoBootstrap();
    const blankAgent = {
      ...demo.agents[0],
      blocks: demo.agents[0].blocks?.filter((b) => b.slot !== "act"),
    };
    const onGoMarket = vi.fn();

    render(
      <AssemblyScreen
        agent={blankAgent}
        marketplace={demo.marketplace}
        onSwitchSubTab={vi.fn()}
        onGoMarket={onGoMarket}
        onSaveAssembly={vi.fn().mockResolvedValue(undefined)}
        onPromoteRevision={vi.fn().mockResolvedValue(undefined)}
        onRollbackRevision={vi.fn().mockResolvedValue(undefined)}
        onTestRun={vi.fn().mockResolvedValue({ output: "ok" })}
        onCompare={vi.fn().mockResolvedValue({ batch_id: "b", input_text: "", output_a: "", output_b: "" })}
        onPickCompareWinner={vi.fn().mockResolvedValue({ batch_id: "b", input_text: "", output_a: "", output_b: "" })}
      />
    );

    // Click empty "행동" slot's market button -> invokes onGoMarket("act")
    fireEvent.click(screen.getByRole("button", { name: "행동 자리에 맞는 Plugin 마켓에서 찾기" }));
    expect(onGoMarket).toHaveBeenCalledWith("act");

    cleanup();

    // Render MarketScreen with initialSlotFilter="act" -> only tool plugins shown
    const onClear = vi.fn();
    render(
      <MarketScreen
        plugins={makeTestPlugins()}
        customMarkets={[]}
        agents={demo.agents}
        user={demo.user}
        initialSlotFilter="act"
        onClearSlotFilter={onClear}
        onInstallPlugin={vi.fn().mockResolvedValue(undefined)}
        onUninstallPlugin={vi.fn().mockResolvedValue(undefined)}
        onRatePlugin={vi.fn().mockResolvedValue(undefined)}
        onAddCustomMarket={vi.fn().mockResolvedValue(undefined)}
      />
    );

    expect(screen.getByTestId("market-slot-chip")).toHaveTextContent("자리 필터: 행동");
    expect(screen.getByText("신규 요약 도구")).toBeInTheDocument();
    expect(screen.queryByText("달력 일정 도우미")).toBeNull(); // trigger kind, filtered out

    // Clear slot chip -> trigger plugin reappears
    fireEvent.click(screen.getByRole("button", { name: "자리 필터 해제" }));
    expect(onClear).toHaveBeenCalledTimes(1);
    expect(screen.getByText("달력 일정 도우미")).toBeInTheDocument();
  });

  it("enforces granular optional consent (unchecked by default, NO '모두 동의'), workspace-level install with 0 agents, and per-agent revoke without uninstall", async () => {
    const onInstall = vi.fn().mockResolvedValue(undefined);
    const onRevokeConsent = vi.fn().mockResolvedValue(undefined);
    const demo = createOfflineDemoBootstrap();
    const plugins = makeTestPlugins();

    const { rerender } = render(
      <MarketScreen
        plugins={plugins}
        customMarkets={[]}
        agents={[]} // 0 agents -> workspace-level install MUST still work!
        user={demo.user}
        sandboxStatus={demo.sandbox_status}
        onInstallPlugin={onInstall}
        onUninstallPlugin={vi.fn().mockResolvedValue(undefined)}
        onRevokePluginConsent={onRevokeConsent}
        onRatePlugin={vi.fn().mockResolvedValue(undefined)}
        onAddCustomMarket={vi.fn().mockResolvedValue(undefined)}
      />
    );

    const card = screen.getByText("신규 요약 도구").closest("article")!;
    fireEvent.click(within(card).getByRole("button", { name: "권한 보고 설치" }));

    const modal = screen.getByTestId("plugin-detail-modal");
    // STRICTLY NO "모두 동의" button
    expect(modal.textContent).not.toContain("모두 동의");

    // Optional permission checkbox starts UNCHECKED by default
    const optCheckbox = within(modal).getByLabelText(/요약 메모 저장/) as HTMLInputElement;
    expect(optCheckbox.checked).toBe(false);

    // Check required consent ONLY and install at workspace level (0 agents)
    fireEvent.click(within(modal).getByLabelText(/위 필수 권한/));
    fireEvent.click(within(modal).getByRole("button", { name: "동의하고 설치하기" }));

    await waitFor(() => expect(onInstall).toHaveBeenCalledTimes(1));
    expect(onInstall).toHaveBeenCalledWith(
      expect.objectContaining({
        plugin_id: "plug-zero-rated",
        agent_id: undefined,
        consented: true,
        granted_optional_perms: [],
      })
    );
    expect(screen.getByTestId("post-install-cta")).toBeInTheDocument();

    // Rerender with agents & test per-agent "권한 철회" without uninstalling
    fireEvent.click(within(modal).getByRole("button", { name: "닫기" }));
    rerender(
      <MarketScreen
        plugins={plugins}
        customMarkets={[]}
        agents={demo.agents}
        user={demo.user}
        sandboxStatus={demo.sandbox_status}
        onInstallPlugin={onInstall}
        onUninstallPlugin={vi.fn().mockResolvedValue(undefined)}
        onRevokePluginConsent={onRevokeConsent}
        onRatePlugin={vi.fn().mockResolvedValue(undefined)}
        onAddCustomMarket={vi.fn().mockResolvedValue(undefined)}
      />
    );
    const calCard = screen.getByText("달력 일정 도우미").closest("article")!;
    fireEvent.click(within(calCard).getByRole("button", { name: "관리·권한·평가" }));
    fireEvent.click(screen.getByRole("button", { name: "권한 철회" }));
    await waitFor(() => expect(onRevokeConsent).toHaveBeenCalledWith("agent-1", "plug-popular-cal"));
  });

  it("opens Uninstall Impact Modal before confirming uninstall and displays post-uninstall '지우지 못한 것' summary (F-652)", async () => {
    const demo = createOfflineDemoBootstrap();
    const plugins = makeTestPlugins();
    const onGetImpact = vi.fn().mockResolvedValue({
      plugin_id: "plug-popular-cal",
      affected_agents: [{ agent_id: "agent-1", agent_name: "아침 브리핑", has_active_run: true }],
      active_runs_count: 1,
      storage_items_count: 3,
      storage_notice: "달력 동기화 캐시 3건이 삭제돼요.",
      cannot_delete_notice: "이미 외부 달력으로 보낸 변경 이력은 지울 수 없어요.",
    });
    const onUninstall = vi.fn().mockResolvedValue({
      uninstalled: true,
      mode: "stop_now",
      deleted_storage: true,
      cannot_delete_items: ["외부 달력 서버로 전송된 이벤트"],
    });

    render(
      <MarketScreen
        plugins={plugins}
        customMarkets={[]}
        agents={demo.agents}
        user={demo.user}
        sandboxStatus={demo.sandbox_status}
        onInstallPlugin={vi.fn().mockResolvedValue(undefined)}
        onGetUninstallImpact={onGetImpact}
        onUninstallPlugin={onUninstall}
        onRatePlugin={vi.fn().mockResolvedValue(undefined)}
        onAddCustomMarket={vi.fn().mockResolvedValue(undefined)}
      />
    );

    const calCard = screen.getByText("달력 일정 도우미").closest("article")!;
    fireEvent.click(within(calCard).getByRole("button", { name: "제거" }));

    await waitFor(() => expect(onGetImpact).toHaveBeenCalledWith("plug-popular-cal", "official"));
    const impactModal = screen.getByTestId("uninstall-impact-modal");
    expect(impactModal).toHaveTextContent("아침 브리핑");
    expect(impactModal).toHaveTextContent("1건 진행 중");

    fireEvent.click(within(impactModal).getByLabelText(/지금 멈추고 제거/));
    fireEvent.click(within(impactModal).getByRole("button", { name: "제거 확인" }));

    await waitFor(() =>
      expect(onUninstall).toHaveBeenCalledWith({
        plugin_id: "plug-popular-cal",
        market_name: "official",
        active_run_mode: "stop_now",
        keep_storage: false,
      })
    );
    expect(screen.getByTestId("uninstall-summary-banner")).toHaveTextContent("지우지 못한 것");
    expect(screen.getByTestId("uninstall-summary-banner")).toHaveTextContent("외부 달력 서버로 전송된 이벤트");
  });

  it("blocks container/custom install under no_isolation and shows persistent recall-disabled warning banner (F-663)", () => {
    const demo = createOfflineDemoBootstrap();
    const plugins = makeTestPlugins();

    render(
      <MarketScreen
        plugins={plugins}
        customMarkets={[]}
        agents={demo.agents}
        user={{ ...demo.user!, is_inst_admin: true }}
        sandboxStatus={{ mode: "no_isolation" }}
        marketSettings={{ official_market_enabled: true, official_recall_enabled: false }}
        onInstallPlugin={vi.fn().mockResolvedValue(undefined)}
        onUninstallPlugin={vi.fn().mockResolvedValue(undefined)}
        onRatePlugin={vi.fn().mockResolvedValue(undefined)}
        onAddCustomMarket={vi.fn().mockResolvedValue(undefined)}
      />
    );

    // Persistent recall-list disabled warning banner
    expect(screen.getByTestId("recall-disabled-banner")).toHaveTextContent("회수 소식이 닿지 않는다");

    // Add custom market button disabled under no_isolation
    expect(screen.getByRole("button", { name: /커스텀 마켓 추가/ })).toBeDisabled();

    // Opening container/custom plugin shows exact no_isolation block copy
    const customCard = screen.getByText("팀 컨테이너 도구").closest("article")!;
    fireEvent.click(within(customCard).getByRole("button", { name: "권한 보고 설치" }));
    expect(screen.getByTestId("plugin-no-isolation-block")).toHaveTextContent(
      "이 설치본에는 격리 공간이 없어 이 Plugin을 쓸 수 없다"
    );
  });
});

describe("PR-E SetupWizard (F-824), Login 2-Step MFA & Invite Signup (F-801, F-803)", () => {
  it("renders D-79 setup_code, prominent no_isolation danger banner + recheck, official market opt-in, disabled open signup, and exact OD-121/162 copy", async () => {
    const onRecheck = vi.fn().mockResolvedValue({ mode: "isolated", healthy: true });
    const onComplete = vi.fn().mockResolvedValue(undefined);

    const { container } = render(
      <SetupWizard
        sandboxStatus={{ mode: "no_isolation" }}
        setupCodeRequired={true}
        onRecheckSandbox={onRecheck}
        onComplete={onComplete}
      />
    );

    // D-79 setup code required field + 0600 hint
    expect(screen.getByLabelText(/1회용 초기 설정 코드/)).toBeRequired();
    expect(container.textContent).toContain("0600");

    // Prominent no_isolation danger banner + recheck button
    const dangerBanner = screen.getByTestId("setup-no-isolation-banner");
    expect(dangerBanner).toHaveTextContent("외부 웹 검색");
    expect(dangerBanner).toHaveTextContent("사용자 지정 마켓 Plugin");
    fireEvent.click(screen.getByRole("button", { name: "격리 확인 다시 돌리기" }));
    await waitFor(() => expect(onRecheck).toHaveBeenCalledTimes(1));

    // Read-only recall notice & disabled open signup
    expect(screen.getByText("공식 회수 목록 받기 (기본 켜짐)")).toBeInTheDocument();
    expect(screen.getByText("메일 채널이 없어 켤 수 없어요")).toBeInTheDocument();

    // Exact OD-121/162 copy and ZERO "보존 기한 정리 없음"
    expect(
      screen.getByLabelText("개발자 미리보기다. 실제 개인정보와 실제 계정을 연결하지 않는다")
    ).toBeInTheDocument();
    expect(container.textContent).not.toContain("보존 기한 정리 없음");

    // Fill form & submit
    fireEvent.change(screen.getByLabelText(/1회용 초기 설정 코드/), { target: { value: "SETUP-CODE-1234" } });
    fireEvent.change(screen.getByLabelText("비밀번호 (8자 이상)"), { target: { value: "StrongPass123!" } });
    fireEvent.click(screen.getByLabelText(/공식 마켓 목록 받기/));
    fireEvent.click(screen.getByLabelText("개발자 미리보기다. 실제 개인정보와 실제 계정을 연결하지 않는다"));
    fireEvent.click(screen.getByRole("button", { name: "작업 공간 만들고 시작하기" }));

    await waitFor(() => expect(onComplete).toHaveBeenCalledTimes(1));
    expect(onComplete).toHaveBeenCalledWith(
      expect.objectContaining({
        setup_code: "SETUP-CODE-1234",
        official_market_enabled: true,
        signup_mode: "invite_only",
        preview_ack: true,
      })
    );
  });

  it("handles 2-step MFA login with TOTP + recovery code cooldown note, and Invite Signup showing one-time recovery codes modal", async () => {
    const onLogin = vi
      .fn()
      .mockRejectedValueOnce(new ApiError(401, "mfa_required", "MFA 필요", "MFA 필요", { mfa_required: true }))
      .mockResolvedValueOnce(undefined);
    const onInviteSignup = vi.fn().mockResolvedValue({
      recovery_codes: ["REC-AAAA-1111", "REC-BBBB-2222"],
    });
    const onFinish = vi.fn();

    render(
      <LoginScreen
        onLogin={onLogin}
        onInviteSignup={onInviteSignup}
        onFinishInviteSignup={onFinish}
      />
    );

    // Step 1 login -> triggers mfa_required -> Step 2 TOTP
    fireEvent.change(screen.getByLabelText("이메일"), { target: { value: "owner@example.com" } });
    fireEvent.change(screen.getByLabelText("비밀번호"), { target: { value: "MySecretPass1!" } });
    fireEvent.click(screen.getByRole("button", { name: "로그인하기" }));

    await waitFor(() => expect(screen.getByTestId("login-mfa-step")).toBeInTheDocument());
    expect(screen.getByLabelText("6자리 인증 코드 (TOTP)")).toBeInTheDocument();

    // Toggle recovery code mode -> displays 24h cooldown warning
    fireEvent.click(screen.getByRole("button", { name: "복구 코드로 로그인" }));
    expect(screen.getByText(/24시간 동안 외부 계정 연결 추가·재개가 제한/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "인증 앱 6자리 코드로 로그인" }));

    // Submit 6-digit TOTP
    fireEvent.change(screen.getByLabelText("6자리 인증 코드 (TOTP)"), { target: { value: "123456" } });
    fireEvent.click(screen.getByRole("button", { name: "인증하고 로그인하기" }));
    await waitFor(() =>
      expect(onLogin).toHaveBeenLastCalledWith(
        expect.objectContaining({
          email: "owner@example.com",
          totp_code: "123456",
        })
      )
    );

    // Switch to Invite Signup tab & complete signup -> one-time recovery codes modal
    fireEvent.click(screen.getByRole("tab", { name: "초대 링크로 가입" }));
    fireEvent.change(screen.getByLabelText("초대 토큰"), { target: { value: "inv_tok_72h" } });
    fireEvent.change(screen.getByLabelText("이메일"), { target: { value: "invited@example.com" } });
    fireEvent.change(screen.getByLabelText("비밀번호 (8자 이상)"), { target: { value: "NewPass1234!" } });
    fireEvent.change(screen.getByLabelText("표시 이름"), { target: { value: "김초대" } });
    fireEvent.click(screen.getByLabelText("개발자 미리보기다. 실제 개인정보와 실제 계정을 연결하지 않는다"));
    fireEvent.click(screen.getByRole("button", { name: "초대 링크로 가입하기" }));

    await waitFor(() => expect(screen.getByTestId("recovery-codes-list")).toBeInTheDocument());
    expect(screen.getByText("이 코드는 다시 볼 수 없어요.")).toBeInTheDocument();
    expect(screen.getByText("REC-AAAA-1111")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "안전하게 보관했어요" }));
    await waitFor(() => expect(onFinish).toHaveBeenCalledTimes(1));
  });
});

describe("PR-E Workspace Switcher (F-806), Sessions (F-804), Usage (F-822) & Connections (F-813)", () => {
  it("switches workspaces via TopNav switcher and sends X-Workspace-ID header on subsequent API calls", async () => {
    const demo = createOfflineDemoBootstrap();
    const seenWorkspaceHeaders: Array<string | null> = [];

    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = String(input);
      const headers = new Headers(init?.headers);
      seenWorkspaceHeaders.push(headers.get("X-Workspace-ID"));
      const wsId = headers.get("X-Workspace-ID");
      if (url.includes("/bootstrap")) {
        const activeWs =
          wsId === "ws-team-demo"
            ? { id: "ws-team-demo", name: "우리 팀 협업 공간", kind: "team" as const, role: "owner" }
            : demo.workspace;
        return Promise.resolve(
          new Response(JSON.stringify({ ...demo, workspace: activeWs }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          })
        );
      }
      return Promise.resolve(
        new Response(JSON.stringify([]), { status: 200, headers: { "Content-Type": "application/json" } })
      );
    });

    render(<App />);
    await waitFor(() => expect(screen.getByLabelText("작업 공간 전환")).toBeInTheDocument());

    fireEvent.change(screen.getByLabelText("작업 공간 전환"), { target: { value: "ws-team-demo" } });
    await waitFor(() => expect(getActiveWorkspaceId()).toBe("ws-team-demo"));
    await waitFor(() => expect(seenWorkspaceHeaders).toContain("ws-team-demo"));

    // Direct API request also sends X-Workspace-ID header
    await api.listAgents();
    expect(seenWorkspaceHeaders[seenWorkspaceHeaders.length - 1]).toBe("ws-team-demo");
  });

  it("renders Active Sessions + Revoke-All (F-804) and Usage Dashboard with limits, totals & 80% warning badge (F-822) in SettingsScreen", async () => {
    const demo = createOfflineDemoBootstrap();
    const onRevokeSession = vi.fn().mockResolvedValue(undefined);
    const onRevokeAll = vi.fn().mockResolvedValue(undefined);
    const onUpdateLimits = vi.fn().mockResolvedValue(undefined);

    render(
      <SettingsScreen
        settings={demo.settings!}
        user={demo.user}
        workspace={demo.workspace}
        workspaces={demo.workspaces}
        sessions={[
          {
            id: "sess-cur",
            device_label: "macOS Chrome",
            created_at: "2026-12-15T01:00:00Z",
            last_used_at: "2026-12-15T02:00:00Z",
            expires_at: "2026-12-22T01:00:00Z",
            is_current: true,
          },
          {
            id: "sess-other",
            device_label: "iPad Safari",
            created_at: "2026-12-14T01:00:00Z",
            last_used_at: "2026-12-14T12:00:00Z",
            expires_at: "2026-12-21T01:00:00Z",
            is_current: false,
          },
        ]}
        usage={{
          ...demo.usage!,
          percent_used: 85,
          remaining_runs: 150,
          monthly_totals: { ...demo.usage!.monthly_totals, run_count: 850 },
        }}
        previewMode={true}
        onUpdateSettings={vi.fn().mockResolvedValue(undefined)}
        onPreviewSound={vi.fn()}
        onLogout={vi.fn().mockResolvedValue(undefined)}
        onRevokeSession={onRevokeSession}
        onRevokeAllSessions={onRevokeAll}
        onUpdateUsageLimits={onUpdateLimits}
      />
    );

    // Usage dashboard renders 80% warning badge, totals, and progressbar
    expect(screen.getByText("80% 도달 주의")).toBeInTheDocument();
    expect(screen.getByRole("progressbar", { name: "월간 실행 한도 사용률" })).toHaveAttribute("aria-valuenow", "85");
    expect(screen.getByText(/850 회/)).toBeInTheDocument();

    // Update limits
    fireEvent.click(screen.getByRole("button", { name: "작업 공간 한도 저장" }));
    await waitFor(() => expect(onUpdateLimits).toHaveBeenCalledTimes(1));

    // Active sessions list + revoke single + revoke all
    expect(screen.getByText("macOS Chrome")).toBeInTheDocument();
    expect(screen.getByText("현재 기기")).toBeInTheDocument();
    expect(screen.getByText("iPad Safari")).toBeInTheDocument();

    fireEvent.click(screen.getAllByRole("button", { name: "끊기" })[1]);
    await waitFor(() => expect(onRevokeSession).toHaveBeenCalledWith("sess-other"));

    fireEvent.click(screen.getByRole("button", { name: "모든 기기에서 로그아웃" }));
    await waitFor(() => expect(onRevokeAll).toHaveBeenCalledTimes(1));
  });

  it("shows MFA warning CTA when !mfa_enabled in SecurityCenterScreen, validates first-connection preview ack + ReauthModal TOTP flow (F-805 / F-813)", async () => {
    const demo = createOfflineDemoBootstrap();
    const onGoSettings = vi.fn();
    const onAddConn = vi.fn().mockResolvedValue(undefined);
    const onTestConn = vi.fn().mockResolvedValue({
      ok: true,
      status_code: 200,
      tls_verified: true,
      latency_ms: 41,
      connection_status: "connected",
    });

    const { rerender } = render(
      <SecurityCenterScreen
        user={{ ...demo.user!, mfa_enabled: false }}
        sandboxStatus={demo.sandbox_status}
        auditStatus={demo.audit_status}
        guardEvents={[]}
        connections={[]}
        knowledge={[]}
        memories={[]}
        onGoSettings={onGoSettings}
        onVerifyAudit={vi.fn().mockResolvedValue(demo.audit_status)}
        onAddConnection={onAddConn}
        onTestConnection={onTestConn}
        onDeleteConnection={vi.fn().mockResolvedValue(undefined)}
        onUploadKnowledge={vi.fn().mockResolvedValue(undefined)}
        onDeleteKnowledge={vi.fn().mockResolvedValue(undefined)}
        onDeleteMemory={vi.fn().mockResolvedValue(undefined)}
      />
    );

    // MFA missing warning + CTA
    expect(screen.getByTestId("connections-mfa-warning")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /외부 계정 연결/ })).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: "설정에서 다중 인증 켜기" }));
    expect(onGoSettings).toHaveBeenCalledTimes(1);

    // Enable MFA -> open Add Connection modal with narrowest default scope & first-connection preview ack
    rerender(
      <SecurityCenterScreen
        user={{ ...demo.user!, mfa_enabled: true }}
        sandboxStatus={demo.sandbox_status}
        auditStatus={demo.audit_status}
        guardEvents={[]}
        connections={[]}
        knowledge={[]}
        memories={[]}
        onGoSettings={onGoSettings}
        onVerifyAudit={vi.fn().mockResolvedValue(demo.audit_status)}
        onAddConnection={onAddConn}
        onTestConnection={onTestConn}
        onDeleteConnection={vi.fn().mockResolvedValue(undefined)}
        onUploadKnowledge={vi.fn().mockResolvedValue(undefined)}
        onDeleteKnowledge={vi.fn().mockResolvedValue(undefined)}
        onDeleteMemory={vi.fn().mockResolvedValue(undefined)}
      />
    );

    fireEvent.click(screen.getByRole("button", { name: /외부 계정 연결/ }));
    fireEvent.change(screen.getByLabelText("서비스 이름"), { target: { value: "GitHub API" } });
    fireEvent.change(screen.getByLabelText("호스트 도메인"), { target: { value: "api.github.com" } });
    fireEvent.change(screen.getByLabelText(/연결 키/), { target: { value: "ghp_secret_token_test" } });
    fireEvent.click(screen.getByLabelText("개발자 미리보기다. 실제 개인정보와 실제 계정을 연결하지 않는다"));
    fireEvent.click(screen.getByRole("button", { name: "본인 확인하고 안전하게 연결하기" }));

    await waitFor(() => expect(onAddConn).toHaveBeenCalledTimes(1));
    expect(onAddConn).toHaveBeenCalledWith(
      expect.objectContaining({
        service_name: "GitHub API",
        host: "api.github.com",
        auth_method: "api_key",
        selected_scopes: ["read_only"],
        preview_ack: true,
      })
    );

    // Verify ReauthModal supports mfaEnabled=true 6-digit TOTP field (F-805)
    const onVerify = vi.fn().mockResolvedValue(undefined);
    render(
      <ReauthModal
        open={true}
        reason="외부 계정 연결 추가"
        mfaEnabled={true}
        onCancel={vi.fn()}
        onVerifyPassword={onVerify}
      />
    );
    fireEvent.change(screen.getByLabelText("계정 비밀번호"), { target: { value: "MyPassword123!" } });
    fireEvent.change(screen.getByLabelText("6자리 인증 코드 (TOTP)"), { target: { value: "654321" } });
    fireEvent.click(screen.getByRole("button", { name: "본인 확인하고 계속하기" }));

    await waitFor(() => expect(onVerify).toHaveBeenCalledWith("MyPassword123!", "654321"));
  });
});
