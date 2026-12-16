// SPDX-License-Identifier: AGPL-3.0-only
package core_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/roles/core"
)

// syncSSERecorder is a goroutine-safe ResponseWriter + Flusher for deterministic SSE tests under -race.
type syncSSERecorder struct {
	mu      sync.Mutex
	header  http.Header
	code    int
	buf     bytes.Buffer
	flushed chan struct{}
}

func newSyncSSERecorder() *syncSSERecorder {
	return &syncSSERecorder{
		header:  make(http.Header),
		code:    http.StatusOK,
		flushed: make(chan struct{}, 32),
	}
}

func (r *syncSSERecorder) Header() http.Header {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.header
}

func (r *syncSSERecorder) WriteHeader(statusCode int) {
	r.mu.Lock()
	r.code = statusCode
	r.mu.Unlock()
}

func (r *syncSSERecorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.Write(p)
}

func (r *syncSSERecorder) Flush() {
	select {
	case r.flushed <- struct{}{}:
	default:
	}
}

func (r *syncSSERecorder) BodyString() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.String()
}

func waitForFlush(t *testing.T, rec *syncSSERecorder) {
	t.Helper()
	select {
	case <-rec.flushed:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SSE flush")
	}
}

func TestPRF_Notifications_F701_GP7AndRespondChannels(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	clk := func() time.Time { return now }

	t.Run("TestRunSuppressesAllNotifications", func(t *testing.T) {
		nr := core.NewNotificationRouter(clk)
		var gp7Calls atomic.Int32
		nr.SetGP7Checker(func(ctx context.Context, req rpc.GuardCheckReq) (*rpc.GuardCheckResp, error) {
			gp7Calls.Add(1)
			return &rpc.GuardCheckResp{Verdict: rpc.VerdictAllow}, nil
		})

		n, emitted := nr.Route(core.NotifyInput{
			WorkspaceID:     "ws-test",
			AccountID:       "acct-1",
			AgentID:         "ag-1",
			EventKind:       "approval_request",
			Title:           "시험 실행 알림",
			Body:            "시험 실행 본문",
			RespondChannels: []string{"push", "email"},
			IsTestRun:       true,
		})
		if emitted || n != nil {
			t.Fatalf("F-322/OD-43 expected test run notification suppressed, got emitted=%v n=%+v", emitted, n)
		}
		if gp7Calls.Load() != 0 {
			t.Fatalf("expected 0 GP-7 calls on test run, got %d", gp7Calls.Load())
		}
		if got := nr.List("ws-test"); len(got) != 0 {
			t.Fatalf("expected 0 persisted notifications on test run, got %d", len(got))
		}
	})

	t.Run("GP7ErrorFailClosed", func(t *testing.T) {
		nr := core.NewNotificationRouter(clk)
		var seenChannels []string
		nr.SetGP7Checker(func(ctx context.Context, req rpc.GuardCheckReq) (*rpc.GuardCheckResp, error) {
			if req.GP != rpc.GP7 {
				t.Errorf("expected GP=%s, got %s", rpc.GP7, req.GP)
			}
			seenChannels = append(seenChannels, req.ChannelKind)
			return nil, errors.New("guard unreachable")
		})

		n, emitted := nr.Route(core.NotifyInput{
			WorkspaceID:     "ws-1",
			AccountID:       "acct-1",
			AgentID:         "ag-1",
			EventKind:       "approval_request",
			Title:           "민감한 제목",
			Body:            "주민번호 900101-1234567",
			RespondChannels: []string{"push", "email"},
		})
		if !emitted || n == nil {
			t.Fatal("expected fail-closed failure notification persisted")
		}
		if n.Title != "알림을 보내지 못했어요" {
			t.Fatalf("AC-701-2 expected fixed fail-closed title, got %q", n.Title)
		}
		if n.Body != "" {
			t.Fatalf("AC-701-2 expected empty body on GP-7 error, got %q", n.Body)
		}
		if len(n.Channels) != 1 || n.Channels[0].Channel != rpc.ChannelInApp || n.Channels[0].Status != "failed" {
			t.Fatalf("AC-701-2 expected only [{in_app failed}], got %+v", n.Channels)
		}
		if len(seenChannels) != 1 || seenChannels[0] != rpc.ChannelInApp {
			t.Fatalf("expected ZERO external channel checks on in_app GP-7 error, saw %v", seenChannels)
		}
		stored, ok := nr.Get("ws-1", n.ID)
		if !ok || stored.Title != "알림을 보내지 못했어요" || stored.Body != "" {
			t.Fatalf("persisted record mismatch: ok=%v stored=%+v", ok, stored)
		}
	})

	t.Run("GP7VerdictBlock", func(t *testing.T) {
		nr := core.NewNotificationRouter(clk)
		var seenChannels []string
		nr.SetGP7Checker(func(ctx context.Context, req rpc.GuardCheckReq) (*rpc.GuardCheckResp, error) {
			seenChannels = append(seenChannels, req.ChannelKind)
			return &rpc.GuardCheckResp{Verdict: rpc.VerdictBlock}, nil
		})

		n, emitted := nr.Route(core.NotifyInput{
			WorkspaceID:     "ws-1",
			AccountID:       "acct-1",
			EventKind:       "approval_request",
			Title:           "위험한 제목",
			Body:            "secret_token_xyz",
			RespondChannels: []string{"push", "messenger"},
		})
		if !emitted || n == nil {
			t.Fatal("expected blocked safe-template notification persisted")
		}
		if n.Title != "승인을 기다려요" {
			t.Fatalf("expected safe rule.TemplateKo title, got %q", n.Title)
		}
		if n.Body != "" {
			t.Fatalf("expected empty body on VerdictBlock, got %q", n.Body)
		}
		if len(n.Channels) != 1 || n.Channels[0].Channel != rpc.ChannelInApp || n.Channels[0].Status != "blocked" {
			t.Fatalf("expected only [{in_app blocked}], got %+v", n.Channels)
		}
		if len(seenChannels) != 1 || seenChannels[0] != rpc.ChannelInApp {
			t.Fatalf("expected ZERO external channel calls on VerdictBlock, saw %v", seenChannels)
		}
	})

	t.Run("GP7VerdictMask", func(t *testing.T) {
		nr := core.NewNotificationRouter(clk)
		nr.SetGP7Checker(func(ctx context.Context, req rpc.GuardCheckReq) (*rpc.GuardCheckResp, error) {
			if req.ChannelKind == rpc.ChannelInApp {
				return &rpc.GuardCheckResp{
					Verdict:       rpc.VerdictMask,
					SanitizedText: "안전 제목\n전화번호 [휴대전화 가림]",
				}, nil
			}
			return &rpc.GuardCheckResp{Verdict: rpc.VerdictAllow}, nil
		})

		n, emitted := nr.Route(core.NotifyInput{
			WorkspaceID: "ws-1",
			AccountID:   "acct-1",
			EventKind:   "agent_notice",
			Title:       "원본 제목",
			Body:        "전화번호 010-1234-5678",
			TargetRef:   "mask-1",
		})
		if !emitted || n == nil {
			t.Fatal("expected masked notification emitted")
		}
		if n.Title != "안전 제목" || n.Body != "전화번호 [휴대전화 가림]" {
			t.Fatalf("expected masked title/body, got title=%q body=%q", n.Title, n.Body)
		}
		if len(n.Channels) != 1 || n.Channels[0].Status != "sent" {
			t.Fatalf("expected in_app sent, got %+v", n.Channels)
		}

		// Single-line SanitizedText fallback
		nr.SetGP7Checker(func(ctx context.Context, req rpc.GuardCheckReq) (*rpc.GuardCheckResp, error) {
			return &rpc.GuardCheckResp{
				Verdict:       rpc.VerdictMask,
				SanitizedText: "가려진 한 줄 본문",
			}, nil
		})
		n2, emitted2 := nr.Route(core.NotifyInput{
			WorkspaceID: "ws-1",
			AccountID:   "acct-1",
			EventKind:   "agent_notice",
			Title:       "제목 유지",
			Body:        "민감 본문",
			TargetRef:   "mask-2",
		})
		if !emitted2 || n2.Body != "가려진 한 줄 본문" {
			t.Fatalf("expected single-line SanitizedText applied to body, got %+v", n2)
		}
	})

	t.Run("RespondChannelOrderDedupeF707AndPersistFirst", func(t *testing.T) {
		nr := core.NewNotificationRouter(clk)
		var calls []rpc.GuardCheckReq
		persistedBeforeExternal := false

		nr.SetGP7Checker(func(ctx context.Context, req rpc.GuardCheckReq) (*rpc.GuardCheckResp, error) {
			calls = append(calls, req)
			if req.ChannelKind == rpc.ChannelPush {
				// F-701 MUST: in-app inbox record must already be persisted before external dispatch!
				if len(nr.List("ws-1")) == 1 {
					persistedBeforeExternal = true
				}
				return &rpc.GuardCheckResp{Verdict: rpc.VerdictAllow}, nil
			}
			if req.ChannelKind == rpc.ChannelEmail {
				return &rpc.GuardCheckResp{Verdict: rpc.VerdictBlock}, nil
			}
			if req.ChannelKind == rpc.ChannelMessenger {
				return nil, errors.New("gp7 timeout")
			}
			return &rpc.GuardCheckResp{Verdict: rpc.VerdictAllow}, nil
		})

		n, emitted := nr.Route(core.NotifyInput{
			WorkspaceID:     "ws-1",
			AccountID:       "acct-1",
			AgentID:         "ag-1",
			EventKind:       "approval_request",
			Title:           "송금 승인 요청",
			Body:            "계좌 110-123-456789 금액 500만원",
			RespondChannels: []string{"in_app", "push", "email", "push", "messenger", " "},
		})
		if !emitted || n == nil {
			t.Fatal("expected notification emitted")
		}
		if !persistedBeforeExternal {
			t.Fatal("F-701 violated: notification was not saved to workspace store before external channel dispatch")
		}
		if len(calls) != 4 {
			t.Fatalf("expected 4 GP-7 calls (in_app, push, email, messenger), got %d: %+v", len(calls), calls)
		}
		// Check F-707 reduction on every external channel
		for _, c := range calls[1:] {
			if c.Content != "승인을 기다려요" {
				t.Fatalf("F-707 violated on channel %s: expected template-only content, got %q", c.ChannelKind, c.Content)
			}
			if strings.Contains(c.Content, "110-123-456789") || strings.Contains(c.Content, "500만원") {
				t.Fatalf("F-707 D-C3 leak on channel %s: %q", c.ChannelKind, c.Content)
			}
		}
		want := []core.ChannelDelivery{
			{Channel: rpc.ChannelInApp, Status: "sent"},
			{Channel: rpc.ChannelPush, Status: "sent"},
			{Channel: rpc.ChannelEmail, Status: "blocked"},
			{Channel: rpc.ChannelMessenger, Status: "failed"},
		}
		if len(n.Channels) != len(want) {
			t.Fatalf("expected channels %+v, got %+v", want, n.Channels)
		}
		for i := range want {
			if n.Channels[i] != want[i] {
				t.Fatalf("channel[%d] = %+v, want %+v", i, n.Channels[i], want[i])
			}
		}
	})

	t.Run("LowImportanceSkipsExternalRespondChannels", func(t *testing.T) {
		nr := core.NewNotificationRouter(clk)
		var channelsChecked []string
		nr.SetGP7Checker(func(ctx context.Context, req rpc.GuardCheckReq) (*rpc.GuardCheckResp, error) {
			channelsChecked = append(channelsChecked, req.ChannelKind)
			return &rpc.GuardCheckResp{Verdict: rpc.VerdictAllow}, nil
		})

		n, emitted := nr.Route(core.NotifyInput{
			WorkspaceID:     "ws-1",
			AccountID:       "acct-1",
			EventKind:       "approved_task_done", // ImportanceLow
			Body:            "완료되었어요",
			RespondChannels: []string{"push", "email"},
		})
		if !emitted || n == nil || n.Importance != core.ImportanceLow {
			t.Fatalf("expected low importance notification, got emitted=%v n=%+v", emitted, n)
		}
		if len(n.Channels) != 1 || n.Channels[0].Channel != rpc.ChannelInApp {
			t.Fatalf("expected low importance to only route in_app, got %+v", n.Channels)
		}
		if len(channelsChecked) != 1 || channelsChecked[0] != rpc.ChannelInApp {
			t.Fatalf("expected GP-7 called only for in_app on low importance, got %v", channelsChecked)
		}
	})

	t.Run("SecurityBlockFallbackDoesNotRecurse", func(t *testing.T) {
		nr := core.NewNotificationRouter(clk)
		var calls atomic.Int32
		nr.SetGP7Checker(func(ctx context.Context, req rpc.GuardCheckReq) (*rpc.GuardCheckResp, error) {
			if calls.Add(1) == 1 {
				// Simulate a checker emitting a security_block fallback with propagated ctx.
				nr.Route(core.NotifyInput{
					Ctx:         ctx,
					WorkspaceID: req.WorkspaceID,
					EventKind:   "security_block",
				})
				return &rpc.GuardCheckResp{Verdict: rpc.VerdictBlock}, nil
			}
			return &rpc.GuardCheckResp{Verdict: rpc.VerdictAllow}, nil
		})

		n, emitted := nr.Route(core.NotifyInput{
			WorkspaceID: "ws-rec",
			EventKind:   "agent_notice",
			Body:        "blocked content",
		})
		if !emitted || n == nil {
			t.Fatal("expected blocked notification returned")
		}
		if calls.Load() != 1 {
			t.Fatalf("expected security_block fallback to skip recursive GP-7 call, got %d calls", calls.Load())
		}
	})
}

func TestPRF_Notifications_F702_SSESessionRevocationAndValidation(t *testing.T) {
	t.Run("DisconnectSessionAndAccount", func(t *testing.T) {
		nr := core.NewNotificationRouter(time.Now)

		ctx1, cancel1 := context.WithCancel(context.Background())
		defer cancel1()
		req1 := httptest.NewRequest(http.MethodGet, "/api/v1/events/stream", nil).WithContext(ctx1)
		rec1 := newSyncSSERecorder()
		done1 := make(chan struct{})
		go func() {
			nr.ServeStreamWithAuth(rec1, req1, "acct-1", "sess-1", "ws-1", nil, 0)
			close(done1)
		}()
		waitForFlush(t, rec1)

		ctx2, cancel2 := context.WithCancel(context.Background())
		defer cancel2()
		req2 := httptest.NewRequest(http.MethodGet, "/api/v1/events/stream", nil).WithContext(ctx2)
		rec2 := newSyncSSERecorder()
		done2 := make(chan struct{})
		go func() {
			nr.ServeStreamWithAuth(rec2, req2, "acct-1", "sess-2", "ws-1", nil, 0)
			close(done2)
		}()
		waitForFlush(t, rec2)

		// Revoke only sess-1.
		nr.DisconnectSession("sess-1")
		select {
		case <-done1:
		case <-time.After(2 * time.Second):
			t.Fatal("sess-1 did not exit after DisconnectSession")
		}
		if body := rec1.BodyString(); !strings.Contains(body, "event: session_ended\ndata: {\"reason\":\"session_revoked\"}\n\n") {
			t.Fatalf("expected session_revoked event on sess-1, got:\n%s", body)
		}

		// sess-2 must still receive live events.
		nr.PublishSSE("notification", "ws-1", "acct-1", map[string]any{"msg": "still_alive"})
		waitForFlush(t, rec2)
		if body := rec2.BodyString(); !strings.Contains(body, "still_alive") {
			t.Fatalf("expected sess-2 to remain active and receive event, got:\n%s", body)
		}

		// DisconnectAccount revokes remaining sess-2.
		nr.DisconnectAccount("acct-1")
		select {
		case <-done2:
		case <-time.After(2 * time.Second):
			t.Fatal("sess-2 did not exit after DisconnectAccount")
		}
		if body := rec2.BodyString(); !strings.Contains(body, "event: session_ended\ndata: {\"reason\":\"session_revoked\"}\n\n") {
			t.Fatalf("expected session_revoked event on sess-2, got:\n%s", body)
		}
	})

	t.Run("DisconnectWorkspaceMember", func(t *testing.T) {
		nr := core.NewNotificationRouter(time.Now)

		ctx1, cancel1 := context.WithCancel(context.Background())
		defer cancel1()
		rec1 := newSyncSSERecorder()
		done1 := make(chan struct{})
		go func() {
			nr.ServeStreamWithAuth(rec1, httptest.NewRequest(http.MethodGet, "/api/v1/events/stream", nil).WithContext(ctx1), "acct-1", "sess-a", "ws-1", nil, 0)
			close(done1)
		}()
		waitForFlush(t, rec1)

		ctx2, cancel2 := context.WithCancel(context.Background())
		defer cancel2()
		rec2 := newSyncSSERecorder()
		done2 := make(chan struct{})
		go func() {
			nr.ServeStreamWithAuth(rec2, httptest.NewRequest(http.MethodGet, "/api/v1/events/stream", nil).WithContext(ctx2), "acct-1", "sess-b", "ws-2", nil, 0)
			close(done2)
		}()
		waitForFlush(t, rec2)

		nr.DisconnectWorkspaceMember("ws-1", "acct-1")
		select {
		case <-done1:
		case <-time.After(2 * time.Second):
			t.Fatal("ws-1 stream did not exit after DisconnectWorkspaceMember")
		}
		if body := rec1.BodyString(); !strings.Contains(body, "event: session_ended\ndata: {\"reason\":\"session_revoked\"}\n\n") {
			t.Fatalf("expected session_revoked on ws-1 stream, got:\n%s", body)
		}

		// ws-2 stream for same account remains unaffected.
		nr.PublishSSE("notification", "ws-2", "acct-1", map[string]any{"msg": "ws2_ok"})
		waitForFlush(t, rec2)
		if body := rec2.BodyString(); !strings.Contains(body, "ws2_ok") {
			t.Fatalf("expected ws-2 stream to remain active, got:\n%s", body)
		}
		cancel2()
		<-done2
	})

	t.Run("PeriodicValidatorEmitsUnauthorized", func(t *testing.T) {
		nr := core.NewNotificationRouter(time.Now)
		var valid atomic.Bool
		valid.Store(true)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		rec := newSyncSSERecorder()
		done := make(chan struct{})
		go func() {
			nr.ServeStreamWithAuth(
				rec,
				httptest.NewRequest(http.MethodGet, "/api/v1/events/stream", nil).WithContext(ctx),
				"acct-1", "sess-1", "ws-1",
				func(acctID, sessID, wsID string) bool { return valid.Load() },
				20*time.Millisecond,
			)
			close(done)
		}()
		waitForFlush(t, rec)

		valid.Store(false)
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("SSE stream did not terminate after periodic validator returned false")
		}
		if body := rec.BodyString(); !strings.Contains(body, "event: session_ended\ndata: {\"reason\":\"unauthorized\"}\n\n") {
			t.Fatalf("expected unauthorized session_ended event, got:\n%s", body)
		}
	})

	t.Run("PerEventValidatorPreventsLeakingEvent", func(t *testing.T) {
		nr := core.NewNotificationRouter(time.Now)
		var valid atomic.Bool
		valid.Store(true)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		rec := newSyncSSERecorder()
		done := make(chan struct{})
		go func() {
			nr.ServeStreamWithAuth(
				rec,
				httptest.NewRequest(http.MethodGet, "/api/v1/events/stream", nil).WithContext(ctx),
				"acct-1", "sess-1", "ws-1",
				func(acctID, sessID, wsID string) bool { return valid.Load() },
				10*time.Second,
			)
			close(done)
		}()
		waitForFlush(t, rec)

		valid.Store(false)
		nr.PublishSSE("notification", "ws-1", "acct-1", map[string]any{"secret": "never_deliver_this"})
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("SSE stream did not terminate on per-event validator failure")
		}
		body := rec.BodyString()
		if !strings.Contains(body, "event: session_ended\ndata: {\"reason\":\"unauthorized\"}\n\n") {
			t.Fatalf("expected unauthorized session_ended event, got:\n%s", body)
		}
		if strings.Contains(body, "never_deliver_this") {
			t.Fatalf("F-702 violated: event leaked after authorization became false:\n%s", body)
		}
	})
}

func TestPRF_Notifications_F710_AliasesAndRuleCount(t *testing.T) {
	nr := core.NewNotificationRouter(time.Now)
	if nr.RuleCount() != 69 {
		t.Fatalf("F-710 requires exactly 69 canonical rules, got %d", nr.RuleCount())
	}

	cases := []struct {
		alias      string
		canonical  string
		importance core.NotificationImportance
		templateKo string
	}{
		{"site_blocked", "site_blocked_run_ended", core.ImportanceNormal, "사이트가 자동 접근을 막았어요"},
		{"connection_expired", "reconnect_required", core.ImportanceNormal, "다시 연결이 필요해요"},
		{"new_device_login", "account_security_notice", core.ImportanceNormal, "계정에 새 보안 소식이 있어요"},
	}

	for _, tc := range cases {
		rule := nr.ResolveImportance(tc.alias, "")
		if rule.Code != tc.canonical || rule.Importance != tc.importance || rule.TemplateKo != tc.templateKo {
			t.Fatalf("ResolveImportance(%q) = %+v, want code=%q imp=%q tpl=%q", tc.alias, rule, tc.canonical, tc.importance, tc.templateKo)
		}
		n, emitted := nr.Route(core.NotifyInput{
			WorkspaceID: "ws-alias",
			AccountID:   "acct-1",
			EventKind:   tc.alias,
		})
		if !emitted || n == nil {
			t.Fatalf("Route(%q) expected emitted notification", tc.alias)
		}
		if n.EventKind != tc.canonical || n.Title != tc.templateKo || n.Importance != tc.importance {
			t.Fatalf("Route(%q) = %+v, want event_kind=%q title=%q imp=%q", tc.alias, n, tc.canonical, tc.templateKo, tc.importance)
		}
	}
}

func TestPRF_Notifications_F711_F713_QuietHoursTZSummaryDedupeAndCap(t *testing.T) {
	t.Run("QuietHoursKSTvsUTCAndFailClosedTZ", func(t *testing.T) {
		// 14:30 UTC == 23:30 KST (Asia/Seoul, UTC+9) -> inside 22:00-07:00 in KST, outside in UTC.
		curTime := time.Date(2026, 12, 16, 14, 30, 0, 0, time.UTC)
		nr := core.NewNotificationRouter(func() time.Time { return curTime })

		kstSettings := &core.UserSettings{
			QuietHoursEnabled: true,
			QuietStart:        "22:00",
			QuietEnd:          "07:00",
			Timezone:          "Asia/Seoul",
		}
		utcSettings := &core.UserSettings{
			QuietHoursEnabled: true,
			QuietStart:        "22:00",
			QuietEnd:          "07:00",
			Timezone:          "UTC",
		}

		nKST, ok := nr.Route(core.NotifyInput{
			WorkspaceID:     "ws-tz",
			AccountID:       "acct-kst",
			EventKind:       "approval_request",
			RespondChannels: []string{"push"},
			Settings:        kstSettings,
		})
		if !ok || !nKST.Held || nKST.PlaySound {
			t.Fatalf("expected 14:30 UTC (23:30 KST) to be held in Asia/Seoul, got %+v", nKST)
		}
		if len(nKST.Channels) != 2 || nKST.Channels[1].Channel != rpc.ChannelPush || nKST.Channels[1].Status != "skipped" {
			t.Fatalf("expected push skipped during quiet hours, got %+v", nKST.Channels)
		}

		nUTC, ok := nr.Route(core.NotifyInput{
			WorkspaceID: "ws-tz",
			AccountID:   "acct-utc",
			EventKind:   "approval_request",
			Settings:    utcSettings,
		})
		if !ok || nUTC.Held || !nUTC.PlaySound {
			t.Fatalf("expected 14:30 UTC to NOT be held in UTC, got %+v", nUTC)
		}

		// Empty timezone -> fail-closed quiet (F-713 TC-713-3).
		nEmptyTZ, ok := nr.Route(core.NotifyInput{
			WorkspaceID: "ws-tz",
			AccountID:   "acct-empty",
			EventKind:   "approval_request",
			Settings: &core.UserSettings{
				QuietHoursEnabled: true,
				QuietStart:        "22:00",
				QuietEnd:          "07:00",
				Timezone:          "",
			},
		})
		if !ok || !nEmptyTZ.Held || nEmptyTZ.PlaySound {
			t.Fatalf("TC-713-3 expected empty timezone to fail-closed to quiet, got %+v", nEmptyTZ)
		}

		// Invalid timezone -> fail-closed quiet.
		nBadTZ, ok := nr.Route(core.NotifyInput{
			WorkspaceID: "ws-tz",
			AccountID:   "acct-bad",
			EventKind:   "approval_request",
			Settings: &core.UserSettings{
				QuietHoursEnabled: true,
				QuietStart:        "22:00",
				QuietEnd:          "07:00",
				Timezone:          "Mars/Olympus_Mons",
			},
		})
		if !ok || !nBadTZ.Held || nBadTZ.PlaySound {
			t.Fatalf("expected invalid timezone to fail-closed to quiet, got %+v", nBadTZ)
		}

		// Advance to 22:00 UTC == 07:00 KST -> outside 22:00-07:00 in KST, inside in UTC.
		curTime = time.Date(2026, 12, 16, 22, 0, 0, 0, time.UTC)
		nKSTEnd, ok := nr.Route(core.NotifyInput{
			WorkspaceID: "ws-tz",
			AccountID:   "acct-kst",
			EventKind:   "long_request_completed",
			Settings:    kstSettings,
		})
		if !ok || nKSTEnd.Held || !nKSTEnd.PlaySound {
			t.Fatalf("expected 22:00 UTC (07:00 KST) outside quiet hours in Asia/Seoul, got %+v", nKSTEnd)
		}
		nUTCStart, ok := nr.Route(core.NotifyInput{
			WorkspaceID: "ws-tz",
			AccountID:   "acct-utc",
			EventKind:   "long_request_completed",
			Settings:    utcSettings,
		})
		if !ok || !nUTCStart.Held || nUTCStart.PlaySound {
			t.Fatalf("expected 22:00 UTC inside quiet hours in UTC, got %+v", nUTCStart)
		}
	})

	t.Run("FlushQuietHoursSummary", func(t *testing.T) {
		// Start at 15:00 UTC == 00:00 KST (inside quiet hours 22:00-07:00 KST).
		curTime := time.Date(2026, 12, 16, 15, 0, 0, 0, time.UTC)
		nr := core.NewNotificationRouter(func() time.Time { return curTime })
		kstSettings := &core.UserSettings{
			QuietHoursEnabled: true,
			QuietStart:        "22:00",
			QuietEnd:          "07:00",
			Timezone:          "Asia/Seoul",
		}

		for i := 0; i < 3; i++ {
			n, ok := nr.Route(core.NotifyInput{
				WorkspaceID: "ws-qh",
				AccountID:   "acct-1",
				EventKind:   "approval_request",
				Settings:    kstSettings,
			})
			if !ok || !n.Held {
				t.Fatalf("expected notification %d held during quiet hours, got ok=%v n=%+v", i, ok, n)
			}
		}

		// Still inside quiet hours -> must not flush yet.
		if sum := nr.FlushQuietHoursSummary("ws-qh", "acct-1", kstSettings); sum != nil {
			t.Fatalf("expected nil summary while still inside quiet hours, got %+v", sum)
		}

		// Advance past 07:00 KST (22:05 UTC).
		curTime = time.Date(2026, 12, 16, 22, 5, 0, 0, time.UTC)
		sum := nr.FlushQuietHoursSummary("ws-qh", "acct-1", kstSettings)
		if sum == nil {
			t.Fatal("expected held_notifications_summary once outside quiet hours")
		}
		if sum.EventKind != "held_notifications_summary" || sum.Title != "그동안 알림 3건이 있었어요" || sum.Count != 3 || !sum.PlaySound || sum.Held {
			t.Fatalf("unexpected summary notification: %+v", sum)
		}
		if stored, ok := nr.Get("ws-qh", sum.ID); !ok || stored.Title != "그동안 알림 3건이 있었어요" {
			t.Fatalf("summary not persisted in workspace store: ok=%v stored=%+v", ok, stored)
		}

		// Second flush returns nil because held count was reset.
		if again := nr.FlushQuietHoursSummary("ws-qh", "acct-1", kstSettings); again != nil {
			t.Fatalf("expected nil on second flush after reset, got %+v", again)
		}
	})

	t.Run("DedupeIncrementsCountAndUpdatesCreatedAt", func(t *testing.T) {
		curTime := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
		nr := core.NewNotificationRouter(func() time.Time { return curTime })

		n1, emitted := nr.Route(core.NotifyInput{
			WorkspaceID: "ws-dedupe",
			AccountID:   "acct-1",
			AgentID:     "ag-1",
			EventKind:   "agent_notice",
			TargetRef:   "item-42",
			Title:       "새 항목 알림",
		})
		if !emitted || n1 == nil || n1.Count != 1 {
			t.Fatalf("expected first notification with Count=1, got emitted=%v n=%+v", emitted, n1)
		}

		curTime = curTime.Add(3 * time.Minute)
		if n2, dup := nr.Route(core.NotifyInput{
			WorkspaceID: "ws-dedupe",
			AccountID:   "acct-1",
			AgentID:     "ag-1",
			EventKind:   "agent_notice",
			TargetRef:   "item-42",
		}); dup || n2 != nil {
			t.Fatalf("expected dedupe suppression, got dup=%v n=%+v", dup, n2)
		}

		stored, ok := nr.Get("ws-dedupe", n1.ID)
		if !ok || stored.Count != 2 || stored.CreatedAt != curTime.Format(time.RFC3339) {
			t.Fatalf("expected Count=2 and updated CreatedAt=%s, got %+v", curTime.Format(time.RFC3339), stored)
		}

		curTime = curTime.Add(2 * time.Minute)
		nr.Route(core.NotifyInput{
			WorkspaceID: "ws-dedupe",
			AccountID:   "acct-1",
			AgentID:     "ag-1",
			EventKind:   "agent_notice",
			TargetRef:   "item-42",
		})
		stored, _ = nr.Get("ws-dedupe", n1.ID)
		if stored.Count != 3 || stored.CreatedAt != curTime.Format(time.RFC3339) {
			t.Fatalf("expected Count=3 and updated CreatedAt, got %+v", stored)
		}

		// After 10-minute window passes, emits fresh notification with Count=1.
		curTime = curTime.Add(10 * time.Minute)
		nFresh, emittedFresh := nr.Route(core.NotifyInput{
			WorkspaceID: "ws-dedupe",
			AccountID:   "acct-1",
			AgentID:     "ag-1",
			EventKind:   "agent_notice",
			TargetRef:   "item-42",
		})
		if !emittedFresh || nFresh == nil || nFresh.ID == n1.ID || nFresh.Count != 1 {
			t.Fatalf("expected fresh notification after 10m window, got emitted=%v n=%+v", emittedFresh, nFresh)
		}
	})

	t.Run("HourlyCapIsSixAndUrgentBypasses", func(t *testing.T) {
		curTime := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
		nr := core.NewNotificationRouter(func() time.Time { return curTime })

		for i := 0; i < 6; i++ {
			n, ok := nr.Route(core.NotifyInput{
				WorkspaceID: "ws-cap",
				AccountID:   "acct-1",
				EventKind:   "approval_request",
			})
			if !ok || n.Held || !n.PlaySound {
				t.Fatalf("notification #%d should NOT be capped (cap=6), got %+v", i+1, n)
			}
		}

		n7, ok := nr.Route(core.NotifyInput{
			WorkspaceID: "ws-cap",
			AccountID:   "acct-1",
			EventKind:   "approval_request",
		})
		if !ok || !n7.Held || n7.PlaySound {
			t.Fatalf("7th normal notification should be held by hourly cap=6, got %+v", n7)
		}

		nUrgent, ok := nr.Route(core.NotifyInput{
			WorkspaceID: "ws-cap",
			AccountID:   "acct-1",
			EventKind:   "security_block",
		})
		if !ok || nUrgent.Held || !nUrgent.PlaySound {
			t.Fatalf("urgent notification must bypass hourly cap, got %+v", nUrgent)
		}
	})
}

func TestPRF_Notifications_F723_GetAndDelete(t *testing.T) {
	nr := core.NewNotificationRouter(time.Now)

	n1, _ := nr.Route(core.NotifyInput{
		WorkspaceID: "ws-1",
		AccountID:   "acct-1",
		AgentID:     "ag-1",
		EventKind:   "agent_notice",
		TargetRef:   "ref-del",
		Title:       "첫 번째 알림",
	})
	n2, _ := nr.Route(core.NotifyInput{
		WorkspaceID: "ws-1",
		AccountID:   "acct-1",
		EventKind:   "approval_request",
		Title:       "두 번째 알림",
	})
	nOther, _ := nr.Route(core.NotifyInput{
		WorkspaceID: "ws-2",
		AccountID:   "acct-2",
		EventKind:   "approval_request",
		Title:       "다른 워크스페이스 알림",
	})

	// Get within workspace succeeds.
	got, ok := nr.Get("ws-1", n1.ID)
	if !ok || got == nil || got.ID != n1.ID || got.Title != "첫 번째 알림" {
		t.Fatalf("Get(ws-1, n1) failed: ok=%v got=%+v", ok, got)
	}

	// Cross-workspace Get and Delete must fail (SR-03 / TC-723-2).
	if cross, ok := nr.Get("ws-2", n1.ID); ok || cross != nil {
		t.Fatalf("cross-workspace Get must return false, got %+v", cross)
	}
	if crossDel, ok := nr.Delete("ws-2", n1.ID); ok || crossDel != nil {
		t.Fatalf("cross-workspace Delete must return false, got %+v", crossDel)
	}

	// Delete within workspace succeeds and returns removed copy.
	del, ok := nr.Delete("ws-1", n1.ID)
	if !ok || del == nil || del.ID != n1.ID {
		t.Fatalf("Delete(ws-1, n1) failed: ok=%v del=%+v", ok, del)
	}
	if _, ok := nr.Get("ws-1", n1.ID); ok {
		t.Fatal("Get after Delete must return false")
	}
	if _, ok := nr.Delete("ws-1", n1.ID); ok {
		t.Fatal("second Delete must return false")
	}

	remaining := nr.List("ws-1")
	if len(remaining) != 1 || remaining[0].ID != n2.ID {
		t.Fatalf("expected only n2 remaining in ws-1, got %+v", remaining)
	}
	if _, ok := nr.Get("ws-2", nOther.ID); !ok {
		t.Fatal("ws-2 notification must remain untouched")
	}

	// Re-routing deleted notification target should create a fresh notification (not dedupe into deleted one).
	nRecreate, emitted := nr.Route(core.NotifyInput{
		WorkspaceID: "ws-1",
		AccountID:   "acct-1",
		AgentID:     "ag-1",
		EventKind:   "agent_notice",
		TargetRef:   "ref-del",
		Title:       "다시 생긴 알림",
	})
	if !emitted || nRecreate == nil || nRecreate.ID == n1.ID || nRecreate.Count != 1 {
		t.Fatalf("expected fresh notification after deleting prior dedupe entry, got emitted=%v n=%+v", emitted, nRecreate)
	}
}
