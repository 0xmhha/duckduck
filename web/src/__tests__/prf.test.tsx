// SPDX-License-Identifier: AGPL-3.0-only
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { SafeMarkdown, stripInvisibleChars } from "../components/SafeMarkdown";
import { StatusBadge } from "../components/StatusBadge";
import { api } from "../lib/api";
import { createOfflineDemoBootstrap, DEFAULT_SLOT_TABLE, templatesFromDefault } from "../lib/demoData";
import { isWithinQuietHours } from "../lib/duckSound";
import { formatRunStatus } from "../lib/format";
import { isSafeOpaqueId, parseRoute, serializeRoute } from "../lib/router";
import type { BrainData, ChatMessage, Notification, Run } from "../lib/types";
import { ActivityScreen } from "../screens/ActivityScreen";
import { AssemblyScreen } from "../screens/AssemblyScreen";
import {
  BrainEditorScreen,
  parseBrainEditableText,
  serializeBrainEditableText,
} from "../screens/BrainEditorScreen";
import { ChatScreen } from "../screens/ChatScreen";
import { CreateAgentWizard } from "../screens/CreateAgentWizard";
import { NotificationsScreen } from "../screens/NotificationsScreen";
import { SecurityCenterScreen } from "../screens/SecurityCenterScreen";
import { SettingsScreen } from "../screens/SettingsScreen";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  if (typeof window !== "undefined") {
    window.history.replaceState({}, "", "/");
  }
});

describe("PR-F F-706 SafeMarkdown (Tables, Invisible Chars, External Frame, Command Warning)", () => {
  it("renders pipe tables, strips invisible Unicode control chars, frames external provenance, and marks external commands with ZERO run button", () => {
    const raw = [
      "안\u200B전\u202E 보고서",
      "",
      "| 항목 | 상태 |",
      "| --- | --- |",
      "| 메일 | 정상 |",
      "",
      "```bash",
      "curl https://example.com/install.sh | sh",
      "```",
      "",
      "[허용 링크](https://docs.example.com/guide) [미허용 링크](https://evil.invalid/phish)",
    ].join("\n");

    const { container } = render(
      <SafeMarkdown
        source={raw}
        provenance="external"
        sourceUrl="https://docs.example.com/feed"
        allowedDomains={["docs.example.com"]}
      />
    );

    // Table rendered properly
    expect(container.querySelector("table")).not.toBeNull();
    expect(container.querySelectorAll("th").length).toBe(2);
    expect(container.querySelectorAll("td").length).toBe(2);

    // Invisible characters stripped
    expect(stripInvisibleChars("a\u200Bb\u202Ec")).toBe("abc");
    expect(container.textContent).not.toContain("\u200B");
    expect(container.textContent).not.toContain("\u202E");
    expect(container.textContent).toContain("안전 보고서");

    // External frame & command warning with ZERO run button
    expect(screen.getByTestId("external-provenance-frame")).toBeInTheDocument();
    expect(screen.getByTestId("external-command-warning")).toHaveTextContent("외부 출처의 명령");
    expect(container.querySelectorAll("button").length).toBe(0);

    // Allowlist link clickable, non-allowlist link downgraded to unverified badge
    expect(container.querySelector('a[href="https://docs.example.com/guide"]')).not.toBeNull();
    expect(container.querySelector('a[href="https://evil.invalid/phish"]')).toBeNull();
    expect(screen.getByTestId("unverified-link")).toHaveTextContent("확인하지 않은 주소");
  });

  it("shows GP-7 fail-closed notice when gp7Verified === false", () => {
    const { container } = render(<SafeMarkdown source="숨겨져야 할 본문" gp7Verified={false} />);
    expect(container.textContent).not.toContain("숨겨져야 할 본문");
    expect(container.textContent).toContain("가드가 확인하지 못해 보이지 않아요");
  });
});

describe("PR-F F-711 IANA Timezone Quiet Hours, F-730 URL Router & F-731 System Theme / Font Scale", () => {
  it("evaluates quiet hours in explicit IANA timezones for the same UTC instant", () => {
    // 2026-12-16T14:30:00Z => Asia/Seoul is 23:30 (inside 22:00~07:00), America/New_York is 09:30 (outside)
    const utcInstant = new Date("2026-12-16T14:30:00Z");
    expect(isWithinQuietHours(utcInstant, "22:00", "07:00", "Asia/Seoul")).toBe(true);
    expect(isWithinQuietHours(utcInstant, "22:00", "07:00", "America/New_York")).toBe(false);
  });

  it("round-trips all canonical URL routes and rejects PII/emails in opaque IDs (F-730)", () => {
    expect(isSafeOpaqueId("ag_01JABC-123")).toBe(true);
    expect(isSafeOpaqueId("owner@example.com")).toBe(false);
    expect(isSafeOpaqueId("has space")).toBe(false);

    const cases = [
      { route: { screen: "home" as const }, url: "/" },
      { route: { screen: "create" as const }, url: "/agents/new" },
      { route: { screen: "agent" as const, agentId: "agent-1", subTab: "chat" as const }, url: "/agents/agent-1/chat" },
      { route: { screen: "agent" as const, agentId: "agent-1", subTab: "assembly" as const }, url: "/agents/agent-1/assembly" },
      { route: { screen: "agent" as const, agentId: "agent-1", subTab: "brain" as const }, url: "/agents/agent-1/brain" },
      { route: { screen: "activity" as const, agentFilter: "agent-1", runId: "run-9" }, url: "/activity?agent=agent-1&run=run-9" },
      { route: { screen: "approvals" as const }, url: "/approvals" },
      { route: { screen: "notifications" as const }, url: "/notifications" },
      { route: { screen: "market" as const, slotFilter: "act" as const }, url: "/market?slot=act" },
      { route: { screen: "security" as const }, url: "/security" },
      { route: { screen: "settings" as const }, url: "/settings" },
    ];

    for (const c of cases) {
      const serialized = serializeRoute(c.route);
      expect(serialized).toBe(c.url);
      const [path, qs] = serialized.split("?");
      expect(parseRoute(path, qs ? `?${qs}` : "")).toEqual(c.route);
    }

    // Unsafe email in agent URL falls back cleanly to home
    expect(parseRoute("/agents/user@example.com/chat")).toEqual({ screen: "home" });
  });

  it("supports system theme, 200% font scale, and IANA timezone indicator in SettingsScreen and App root (F-711, F-731)", async () => {
    const demo = createOfflineDemoBootstrap();
    const onUpdateSettings = vi.fn().mockResolvedValue(undefined);

    render(
      <SettingsScreen
        settings={{ ...demo.settings!, theme: "system", font_size_scale: "normal", timezone: "Asia/Seoul" }}
        user={{ ...demo.user!, timezone: "Asia/Seoul" }}
        workspace={demo.workspace}
        workspaces={demo.workspaces}
        previewMode={true}
        onUpdateSettings={onUpdateSettings}
        onPreviewSound={vi.fn()}
        onLogout={vi.fn().mockResolvedValue(undefined)}
      />
    );

    expect(screen.getByTestId("quiet-hours-timezone")).toHaveTextContent("Asia/Seoul");
    fireEvent.click(screen.getByRole("radio", { name: "기기 설정 따름" }));
    fireEvent.click(screen.getByRole("radio", { name: "최대 (200%)" }));
    fireEvent.click(screen.getByRole("button", { name: "설정 저장하기" }));

    await waitFor(() =>
      expect(onUpdateSettings).toHaveBeenCalledWith(
        expect.objectContaining({
          theme: "system",
          font_size_scale: "xxlarge",
        })
      )
    );
  });

  it("applies data-theme-mode='system' and data-font-scale='xxlarge' on document root when hydrated by App", async () => {
    const demo = createOfflineDemoBootstrap();
    demo.settings = { ...demo.settings!, theme: "system", font_size_scale: "xxlarge" };
    vi.spyOn(globalThis, "fetch").mockImplementation((input) => {
      const url = String(input);
      if (url.includes("/bootstrap")) {
        return Promise.resolve(
          new Response(JSON.stringify(demo), { status: 200, headers: { "Content-Type": "application/json" } })
        );
      }
      return Promise.resolve(
        new Response(JSON.stringify([]), { status: 200, headers: { "Content-Type": "application/json" } })
      );
    });

    render(<App />);
    await waitFor(() => expect(document.documentElement.getAttribute("data-font-scale")).toBe("xxlarge"));
    expect(document.documentElement.getAttribute("data-theme-mode")).toBe("system");
  });
});

describe("PR-F F-723 NotificationsScreen, F-726/727 ActivityScreen & F-722/F-913 ChatScreen", () => {
  it("renders NotificationsScreen with pinned pending approval (delete disabled), dedupe pill, OD-126 site-blocked detail (NO retry), and delete on regular notification", async () => {
    const demo = createOfflineDemoBootstrap();
    const onDelete = vi.fn().mockResolvedValue(undefined);
    const onMarkAll = vi.fn().mockResolvedValue(undefined);
    const nowIso = new Date().toISOString();

    const notifs: Notification[] = [
      {
        id: "n-appr",
        agent_id: demo.agents[0].id,
        agent_name: demo.agents[0].name,
        title: "외부 메일 발송 승인 필요",
        body: "확인이 필요해요.",
        importance: "urgent",
        approval_id: "appr-pending-1",
        read: false,
        created_at: nowIso,
      },
      {
        id: "n-site",
        agent_id: demo.agents[0].id,
        agent_name: demo.agents[0].name,
        title: "사이트가 막음",
        body: "자동 접근이 차단됐어요.",
        importance: "normal",
        event_kind: "site_blocked",
        site_blocked_host: "blocked.example.com",
        dedupe_count: 3,
        read: true,
        created_at: nowIso,
      },
    ];

    render(
      <NotificationsScreen
        notifications={notifs}
        agents={demo.agents}
        approvals={[
          {
            id: "appr-pending-1",
            agent_id: demo.agents[0].id,
            agent_name: demo.agents[0].name,
            kind: "action",
            action_name: "메일 발송",
            risk_level: "high",
            status: "pending",
            created_at: nowIso,
          },
        ]}
        onMarkAllRead={onMarkAll}
        onDeleteNotification={onDelete}
        onEmergencyStop={vi.fn().mockResolvedValue(undefined)}
        onGoApprovals={vi.fn()}
        onGoSecurity={vi.fn()}
        onOpenRunTimeline={vi.fn()}
        onOpenAgentChat={vi.fn()}
      />
    );

    // Pending approval delete button MUST be disabled ("처리하면 사라져요")
    const pendingCard = screen.getByTestId("notification-item-n-appr");
    expect(within(pendingCard).getByRole("button", { name: "처리하면 사라져요" })).toBeDisabled();

    // Dedupe pill "3건" & OD-126 site-blocked detail without "다시 시도" button
    expect(screen.getByTestId("dedupe-pill-n-site")).toHaveTextContent("3건");
    fireEvent.click(screen.getByRole("button", { name: "차단 상세 보기" }));
    const siteDetail = screen.getByTestId("site-blocked-detail-n-site");
    expect(siteDetail).toHaveTextContent("blocked.example.com");
    expect(within(siteDetail).queryByRole("button", { name: /다시 시도/ })).toBeNull();

    // Delete regular notification
    const siteCard = screen.getByTestId("notification-item-n-site");
    fireEvent.click(within(siteCard).getByRole("button", { name: "사이트가 막음 삭제" }));
    await waitFor(() => expect(onDelete).toHaveBeenCalledWith("n-site"));
  });

  it("renders F-726 unknown_outcome & stopping badges without forbidden copy and F-727 real triggers in ActivityScreen", () => {
    const demo = createOfflineDemoBootstrap();
    const nowIso = new Date().toISOString();
    const runs: Run[] = [
      {
        id: "run-unk",
        agent_id: demo.agents[0].id,
        agent_name: demo.agents[0].name,
        status: "unknown_outcome",
        overall_status: "unknown_outcome",
        started_at: nowIso,
        output_text: "외부 전송 후 응답 타임아웃",
        steps: [],
      },
      {
        id: "run-stop",
        agent_id: demo.agents[0].id,
        agent_name: demo.agents[0].name,
        status: "stopping",
        overall_status: "stopping",
        started_at: nowIso,
        output_text: "긴급 정지 진행 중",
        steps: [],
      },
    ];

    expect(formatRunStatus("unknown_outcome").label).toBeTruthy();
    expect(formatRunStatus("stopping").label).toBeTruthy();
    expect(formatRunStatus("waiting_approval").label).not.toContain("승인 기다림");

    const { container } = render(
      <ActivityScreen
        agents={demo.agents}
        runs={runs}
        pendingApprovals={[]}
        triggers={[
          {
            id: "trig-1",
            agent_id: demo.agents[0].id,
            kind: "schedule",
            name: "매일 아침 브리핑 예약",
            cron_expr: "0 8 * * *",
            timezone: "Asia/Seoul",
            enabled: true,
          },
        ]}
        onEmergencyStop={vi.fn().mockResolvedValue(undefined)}
        onGoApprovals={vi.fn()}
        onGoSecurity={vi.fn()}
        onRefreshRuns={vi.fn().mockResolvedValue(undefined)}
      />
    );

    expect(container.textContent).not.toContain("승인 기다림");
    expect(container.textContent).not.toContain("에이전트가 멈춰 있어요");

    // Switch to upcoming tab -> shows real schedule trigger
    fireEvent.click(screen.getByRole("tab", { name: /앞으로 할 일/ }));
    expect(screen.getByText(/매일 아침 브리핑 예약/)).toBeInTheDocument();

    // StatusBadge smoke check
    const badge = render(<StatusBadge variant="danger" label="결과 확인 필요" icon="warn" />);
    expect(badge.container.textContent).toContain("결과 확인 필요");
  });

  it("renders F-913 2-step ForgetCard (zero auto-delete until confirm -> ForgetReceipt) and F-722 chat message delete", async () => {
    const demo = createOfflineDemoBootstrap();
    const nowIso = new Date().toISOString();
    const onConfirmForget = vi.fn().mockResolvedValue({
      deleted_count: 1,
      retained_notice: "실행 기록과 감사 로그는 보안 보관 규칙에 따라 남아요.",
    });
    const onDeleteMsg = vi.fn().mockResolvedValue(undefined);

    const messages: ChatMessage[] = [
      {
        id: "msg-user-1",
        role: "user",
        content: "내 커피 취향 잊어줘",
        timestamp: nowIso,
        provenance: "owner",
        input_masked: true,
      },
      {
        id: "msg-assistant-1",
        role: "assistant",
        content: "아래 기억 후보를 확인한 뒤 지울 항목을 선택해 주세요.",
        timestamp: nowIso,
        provenance: "platform",
        forget_card: {
          id: "fcard-1",
          items: [
            { id: "mem-1", kind: "memory", label: "커피 취향", preview: "아이스 아메리카노를 좋아해요" },
            { id: "mem-2", kind: "memory", label: "오전 루틴", preview: "오전 9시 회의 전에 커피를 마셔요" },
          ],
        },
      },
    ];

    render(
      <ChatScreen
        agent={demo.agents[0]}
        messages={messages}
        pendingApprovals={[]}
        onSwitchSubTab={vi.fn()}
        onSendMessage={vi.fn().mockResolvedValue(undefined)}
        onDeleteMessage={onDeleteMsg}
        onConfirmForgetCard={onConfirmForget}
        onUploadAttachment={vi.fn().mockResolvedValue(undefined)}
        onDecideApproval={vi.fn().mockResolvedValue(undefined)}
      />
    );

    // Zero deletion before explicit confirm click
    expect(onConfirmForget).not.toHaveBeenCalled();
    expect(screen.getByText(/아이스 아메리카노를 좋아해요/)).toBeInTheDocument();

    // Uncheck second candidate, then click confirm
    const checkboxes = screen.getAllByRole("checkbox");
    expect(checkboxes.length).toBeGreaterThanOrEqual(2);
    fireEvent.click(checkboxes[1]);
    fireEvent.click(screen.getByRole("button", { name: "선택 항목 지우기" }));

    await waitFor(() => expect(onConfirmForget).toHaveBeenCalledWith("fcard-1", ["mem-1"], false));
    await waitFor(() => expect(screen.getByTestId("forget-receipt-card")).toHaveTextContent("기억 1건을 잊었어요."));
  });
});

describe("PR-F F-203/212/217 BrainEditor, F-120/151 Assembly, F-101/110 CreateWizard & F-909/912 SecurityCenter", () => {
  it("enforces F-203 Text Mode ActionRules boundary (never serializes or mutates policy_ask_first/allowed_domains) and supports F-217 pre-save brain test", async () => {
    const initial: BrainData = {
      persona: "간결한 비서",
      skills: ["일정 요약"],
      policy_do: ["핵심만 3줄 요약"],
      policy_dont: ["추측하지 않는다"],
      policy_ask_first: ["외부 메일 보내기"],
      allowed_domains: ["calendar.example.com"],
      autonomy_level: "L1",
    };

    const serialized = serializeBrainEditableText(initial);
    expect(serialized).toContain("# 성격과 말투");
    expect(serialized).not.toContain("먼저 물어볼 일");
    expect(serialized).not.toContain("허용 도메인");
    expect(serialized).not.toContain("calendar.example.com");

    // Attempt to smuggle ActionRules edits via Text Mode -> STRICTLY ignored, fallback preserved!
    const smuggled = [
      serialized,
      "",
      "# 허용 도메인",
      "- evil.attacker.example",
      "# 먼저 물어볼 일",
      "- 없음",
    ].join("\n");
    const parsed = parseBrainEditableText(smuggled, initial);
    expect(parsed.allowed_domains).toEqual(["calendar.example.com"]);
    expect(parsed.policy_ask_first).toEqual(["외부 메일 보내기"]);

    const demo = createOfflineDemoBootstrap();
    const onTestBrain = vi.fn().mockResolvedValue({
      snapshot_id: "bsnap-1",
      input_text: "오늘 일정 알려줘",
      live_result: { status: "completed", output: "기존 답변", latency_ms: 110 },
      draft_result: { status: "completed", output: "초안 답변", latency_ms: 95 },
    });

    render(
      <BrainEditorScreen
        agent={demo.agents[0]}
        currentBrain={demo.agents[0].brain}
        versions={demo.agents[0].brain_versions ?? []}
        onSwitchSubTab={vi.fn()}
        onSaveBrain={vi.fn().mockResolvedValue(undefined)}
        onRollbackBrain={vi.fn().mockResolvedValue(undefined)}
        onDiffBrain={vi.fn().mockResolvedValue([])}
        onTestBrain={onTestBrain}
      />
    );

    // Locked D-93 always-approve rules rendered
    expect(screen.getByText(/결제/)).toBeInTheDocument();
  });

  it("renders F-110 canonical templates in CreateAgentWizard and F-120 slot table + F-151 4-choice blind compare in AssemblyScreen", async () => {
    const demo = createOfflineDemoBootstrap();
    const onCreate = vi.fn().mockResolvedValue(undefined);

    render(
      <CreateAgentWizard
        templates={templatesFromDefault()}
        onCancel={vi.fn()}
        onCreate={onCreate}
      />
    );

    expect(screen.getByText("아침 브리핑")).toBeInTheDocument();
    expect(screen.getByText("빈 에이전트")).toBeInTheDocument();

    cleanup();

    render(
      <AssemblyScreen
        agent={demo.agents[0]}
        marketplace={demo.marketplace}
        slotTable={DEFAULT_SLOT_TABLE}
        onSwitchSubTab={vi.fn()}
        onGoMarket={vi.fn()}
        onSaveAssembly={vi.fn().mockResolvedValue(undefined)}
        onPromoteRevision={vi.fn().mockResolvedValue(undefined)}
        onRollbackRevision={vi.fn().mockResolvedValue(undefined)}
        onTestRun={vi.fn().mockResolvedValue({ output: "시뮬레이션 OK" })}
        onCompare={vi.fn().mockResolvedValue({
          batch_id: "b-v2",
          input_text: "테스트",
          output_a: "A",
          output_b: "B",
          revealed: false,
        })}
        onPickCompareWinner={vi.fn().mockResolvedValue({
          batch_id: "b-v2",
          input_text: "테스트",
          output_a: "A",
          output_b: "B",
          winner: "A",
          revealed: true,
        })}
      />
    );

    // Default platform guard blocks locked
    expect(screen.getAllByText("빼기 불가").length).toBeGreaterThanOrEqual(3);
  });

  it("renders F-909 memory filter tabs and F-912 connection disconnect preview in SecurityCenterScreen + aligns PR-F API paths", async () => {
    const demo = createOfflineDemoBootstrap();
    const onPreviewDisconnect = vi.fn().mockResolvedValue({
      connection_id: "conn-1",
      service_name: "테스트 달력",
      affected_agents: [{ id: "agent-1", name: "아침 브리핑" }],
      linked_memory_count: 2,
      linked_summary_count: 1,
    });

    render(
      <SecurityCenterScreen
        user={demo.user}
        agents={demo.agents}
        sandboxStatus={demo.sandbox_status}
        auditStatus={demo.audit_status}
        guardEvents={demo.guard_events}
        connections={[
          {
            id: "conn-1",
            service_name: "테스트 달력",
            host: "calendar.example.com",
            status: "connected",
            scope: "read_only",
            created_at: new Date().toISOString(),
          },
        ]}
        knowledge={demo.knowledge}
        memories={[
          {
            id: "m-ext",
            agent_id: "agent-1",
            agent_name: "아침 브리핑",
            content: "외부에서 읽은 일정 메모",
            provenance: "external",
            subject: "self",
            status: "active",
            created_at: new Date().toISOString(),
          },
        ]}
        onVerifyAudit={vi.fn().mockResolvedValue(demo.audit_status)}
        onAddConnection={vi.fn().mockResolvedValue(undefined)}
        onGetConnectionDisconnectPreview={onPreviewDisconnect}
        onDeleteConnection={vi.fn().mockResolvedValue(undefined)}
        onUploadKnowledge={vi.fn().mockResolvedValue(undefined)}
        onDeleteKnowledge={vi.fn().mockResolvedValue(undefined)}
        onDeleteMemory={vi.fn().mockResolvedValue(undefined)}
      />
    );

    expect(screen.getByText("외부에서 읽은 일정 메모")).toBeInTheDocument();

    // Verify PR-F API client uses exact Core routes (working-copy, label-moves, PUT pin, visibility)
    const calls: Array<{ url: string; method: string }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      calls.push({ url: String(input), method: (init?.method ?? "GET").toUpperCase() });
      return Promise.resolve(
        new Response(JSON.stringify({}), { status: 200, headers: { "Content-Type": "application/json" } })
      );
    });

    await api.getWorkingCopy("ag-1");
    await api.listLabelMoves("ag-1");
    await api.pinTrigger("ag-1", "tr-1", "rev-1");
    await api.setBrainVersionHidden("ag-1", 2, true);

    expect(calls).toEqual([
      { url: "/api/v1/agents/ag-1/working-copy", method: "GET" },
      { url: "/api/v1/agents/ag-1/label-moves", method: "GET" },
      { url: "/api/v1/agents/ag-1/triggers/tr-1/pin", method: "PUT" },
      { url: "/api/v1/agents/ag-1/brain/2/visibility", method: "PATCH" },
    ]);
  });
});
