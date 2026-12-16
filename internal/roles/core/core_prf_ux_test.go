// SPDX-License-Identifier: AGPL-3.0-only
package core_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/roles/core"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/auth"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

// TestPRF_F702_SSEAuthAndSessionRevokeDisconnect verifies:
//   - Unauthenticated GET /api/v1/events/stream returns 401
//   - Authenticated GET /api/v1/events/stream streams initial ": connected" comment
//   - Single-session revoke (DELETE /api/v1/auth/sessions/{id}) and revoke-all
//     (POST /api/v1/auth/sessions/revoke-all) push "event: session_ended" and close the SSE stream promptly
func TestPRF_F702_SSEAuthAndSessionRevokeDisconnect(t *testing.T) {
	srv := newTestServer(t, core.Config{})
	cli1, _ := prfSetupOwner(t, srv, "sse@prf.local", "StrongPass!2026", "SSEWS")

	// 1. Unauthenticated GET /api/v1/events/stream returns 401.
	anonCli := &apiClient{t: t, handler: srv.Handler()}
	if r := anonCli.do(http.MethodGet, "/api/v1/events/stream", nil, nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("F-702 unauthenticated SSE expected 401, got %d: %s", r.Code, r.Body.String())
	}

	// Helper to open an authenticated SSE stream against srv.Handler() with deterministic flush & zero goroutine leak.
	openSSE := func(cookies []*http.Cookie) (rec *syncSSERecorder, done <-chan struct{}, closeFn func()) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		req := httptest.NewRequest(http.MethodGet, "/api/v1/events/stream", nil).WithContext(ctx)
		for _, ck := range cookies {
			req.AddCookie(ck)
		}
		sseRec := newSyncSSERecorder()
		doneCh := make(chan struct{})
		go func() {
			defer close(doneCh)
			srv.Handler().ServeHTTP(sseRec, req)
		}()

		var once sync.Once
		cleanup := func() {
			once.Do(func() {
				cancel()
				<-doneCh
			})
		}
		return sseRec, doneCh, cleanup
	}

	// 2. Create a second login session so we can test both single-session revoke AND revoke-all!
	cli2 := &apiClient{t: t, handler: srv.Handler()}
	if r := cli2.do(http.MethodPost, "/api/v1/auth/login", map[string]any{
		"email":        "sse@prf.local",
		"password":     "StrongPass!2026",
		"device_label": "SecondDevice",
	}, nil); r.Code != http.StatusOK {
		t.Fatalf("second login expected 200, got %d: %s", r.Code, r.Body.String())
	}

	rec := cli1.do(http.MethodGet, "/api/v1/auth/sessions", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("list sessions expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var sessList struct {
		Sessions []auth.PublicSession `json:"sessions"`
	}
	decodeBody(t, rec, &sessList)
	var secondSessID string
	for _, sess := range sessList.Sessions {
		if !sess.IsCurrent {
			secondSessID = sess.ID
			break
		}
	}
	if secondSessID == "" {
		t.Fatalf("expected second non-current session in list: %+v", sessList.Sessions)
	}

	// Open SSE streams for both sessions and wait for initial ": connected" flush.
	sse1, done1, close1 := openSSE(cli1.cookies)
	defer close1()
	waitForFlush(t, sse1)
	if body := sse1.BodyString(); !strings.Contains(body, ": connected") {
		t.Fatalf("sess1 expected initial ': connected' event, got: %q", body)
	}

	sse2, done2, close2 := openSSE(cli2.cookies)
	defer close2()
	waitForFlush(t, sse2)
	if body := sse2.BodyString(); !strings.Contains(body, ": connected") {
		t.Fatalf("sess2 expected initial ': connected' event, got: %q", body)
	}

	// 3. Single-session revoke (DELETE /api/v1/auth/sessions/{id}) pushes session_ended & terminates sess2 promptly!
	if r := cli1.do(http.MethodDelete, "/api/v1/auth/sessions/"+secondSessID, nil, nil); r.Code != http.StatusOK {
		t.Fatalf("revoke single session expected 200, got %d: %s", r.Code, r.Body.String())
	}
	select {
	case <-done2:
	case <-time.After(2 * time.Second):
		t.Fatal("F-702 sess2 SSE stream did not terminate promptly after DELETE /auth/sessions/{id}")
	}
	if body := sse2.BodyString(); !strings.Contains(body, "event: session_ended") || !strings.Contains(body, "session_revoked") {
		t.Fatalf("F-702 expected session_ended/session_revoked on sess2, got: %q", body)
	}
	if ct := sse2.Header().Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Fatalf("expected text/event-stream Content-Type, got %q", ct)
	}

	// 4. Revoke-all sessions (POST /api/v1/auth/sessions/revoke-all) pushes session_ended & terminates sess1 promptly!
	revokedCookies := append([]*http.Cookie(nil), cli1.cookies...)
	if r := cli1.do(http.MethodPost, "/api/v1/auth/sessions/revoke-all", nil, nil); r.Code != http.StatusOK {
		t.Fatalf("revoke-all sessions expected 200, got %d: %s", r.Code, r.Body.String())
	}
	select {
	case <-done1:
	case <-time.After(2 * time.Second):
		t.Fatal("F-702 sess1 SSE stream did not terminate promptly after POST /auth/sessions/revoke-all")
	}
	if body := sse1.BodyString(); !strings.Contains(body, "event: session_ended") || !strings.Contains(body, "session_revoked") {
		t.Fatalf("F-702 expected session_ended/session_revoked on sess1 after revoke-all, got: %q", body)
	}

	// 5. Reconnecting SSE with the revoked cookies MUST return 401.
	revokedCli := &apiClient{t: t, handler: srv.Handler(), cookies: revokedCookies}
	if r := revokedCli.do(http.MethodGet, "/api/v1/events/stream", nil, nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("F-702 expected 401 after session revoke-all, got %d: %s", r.Code, r.Body.String())
	}
}

// TestPRF_F722_ChatDeleteAndAttachmentExpiry verifies:
//   - Sending a chat message with a temporary attachment lists user + assistant messages on GET /chat
//   - After 24h TTL expiry, GET /chat marks the attachment expired=true and wipes filename (AC-722-8)
//   - DELETE /api/v1/agents/{id}/chat/{msgID} deletes the message and returns retained_notice
//   - Test runs (POST /test-run and POST /chat with is_test_run=true) NEVER mutate agent LastRunStatus
//     (and /test-run does NOT persist to chat history)
func TestPRF_F722_ChatDeleteAndAttachmentExpiry(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	var clkMu sync.Mutex
	clk := func() time.Time { clkMu.Lock(); defer clkMu.Unlock(); return now }
	advance := func(d time.Duration) { clkMu.Lock(); now = now.Add(d); clkMu.Unlock() }

	srv := newTestServer(t, core.Config{Clock: clk})
	cli, _ := prfSetupOwner(t, srv, "chat@prf.local", "StrongPass!2026", "ChatWS")

	// 1. Fresh agent: verify test runs do NOT mutate LastRunStatus (and /test-run does NOT persist to chat history).
	testAg := prfCreateActiveAgent(t, cli, "시험 전용 비서")
	if testAg.LastRunStatus != "" {
		t.Fatalf("fresh agent expected empty LastRunStatus, got %q", testAg.LastRunStatus)
	}

	// Isolated F-150 / F-322 test-run endpoint: zero chat persistence, zero LastRunStatus mutation.
	rec := cli.do(http.MethodPost, "/api/v1/agents/"+testAg.ID+"/test-run", map[string]any{
		"message": "시험 실행으로 동작만 확인해 줘",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /test-run expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = cli.do(http.MethodGet, "/api/v1/agents/"+testAg.ID+"/chat", nil, nil)
	var testHist struct {
		Messages []core.ChatMessageRecord `json:"messages"`
	}
	decodeBody(t, rec, &testHist)
	if len(testHist.Messages) != 0 {
		t.Fatalf("F-322 /test-run must NOT persist to chat history, got %d messages", len(testHist.Messages))
	}

	// Chat endpoint with is_test_run=true: MUST NOT mutate LastRunStatus or write operational memories.
	rec = cli.do(http.MethodPost, "/api/v1/agents/"+testAg.ID+"/chat", map[string]any{
		"message":     "내 이름은 시험자야 기억해 줘",
		"is_test_run": true,
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /chat is_test_run=true expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = cli.do(http.MethodGet, "/api/v1/agents/"+testAg.ID, nil, nil)
	var testAgAfter core.Agent
	decodeBody(t, rec, &testAgAfter)
	if testAgAfter.LastRunStatus != "" || testAgAfter.LastRunAt != "" {
		t.Fatalf("F-322 violated: is_test_run=true mutated LastRunStatus=%q LastRunAt=%q", testAgAfter.LastRunStatus, testAgAfter.LastRunAt)
	}
	rec = cli.do(http.MethodGet, "/api/v1/memories?agent_id="+testAg.ID, nil, nil)
	var testMems struct {
		Memories []core.MemoryItemDTO `json:"memories"`
	}
	decodeBody(t, rec, &testMems)
	if len(testMems.Memories) != 0 {
		t.Fatalf("OD-43 violated: is_test_run=true persisted %d memories", len(testMems.Memories))
	}

	// 2. Normal chat with temporary attachment -> GET /chat lists user + assistant messages & attachment.
	ag := prfCreateActiveAgent(t, cli, "대화 비서")
	rec = cli.do(http.MethodPost, "/api/v1/knowledge", map[string]any{
		"filename":        "meeting-notes.txt",
		"content":         "임시 첨부 회의 메모 본문입니다.",
		"temporary":       true,
		"conversation_id": "conv-chat-1",
	}, nil)
	if rec.Code != http.StatusCreated {
		t.Fatalf("temp attachment upload expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var tempDoc core.KnowledgeDocDTO
	decodeBody(t, rec, &tempDoc)

	rec = cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/chat", map[string]any{
		"message":         "첨부한 회의 메모 요약해 줘",
		"conversation_id": "conv-chat-1",
		"attachment_ids":  []string{tempDoc.ID},
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("normal chat expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = cli.do(http.MethodGet, "/api/v1/agents/"+ag.ID+"/chat", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /chat expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var histResp struct {
		Messages []core.ChatMessageRecord `json:"messages"`
	}
	decodeBody(t, rec, &histResp)
	if len(histResp.Messages) != 2 {
		t.Fatalf("expected 2 chat messages (user + assistant), got %d", len(histResp.Messages))
	}
	userMsg := histResp.Messages[0]
	asstMsg := histResp.Messages[1]
	if userMsg.Role != "user" || asstMsg.Role != "assistant" {
		t.Fatalf("expected [user, assistant] roles, got [%s, %s]", userMsg.Role, asstMsg.Role)
	}
	if len(userMsg.Attachments) != 1 || userMsg.Attachments[0].Expired || userMsg.Attachments[0].Filename != "meeting-notes.txt" {
		t.Fatalf("expected active attachment with filename before expiry, got %+v", userMsg.Attachments)
	}

	// Verify normal chat updated LastRunStatus to completed.
	rec = cli.do(http.MethodGet, "/api/v1/agents/"+ag.ID, nil, nil)
	var agAfter core.Agent
	decodeBody(t, rec, &agAfter)
	if agAfter.LastRunStatus != "completed" {
		t.Fatalf("expected LastRunStatus=completed after normal chat, got %q", agAfter.LastRunStatus)
	}

	// 3. Advance clock past 24h temporary attachment TTL -> GET /chat hides filename & sets expired=true (AC-722-8).
	advance(25 * time.Hour)
	if r := cli.do(http.MethodPost, "/api/v1/auth/login", map[string]any{
		"email": "chat@prf.local", "password": "StrongPass!2026",
	}, nil); r.Code != http.StatusOK {
		t.Fatalf("re-login after 25h expected 200, got %d: %s", r.Code, r.Body.String())
	}
	rec = cli.do(http.MethodGet, "/api/v1/agents/"+ag.ID+"/chat", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /chat after 25h expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	histResp.Messages = nil
	decodeBody(t, rec, &histResp)
	if len(histResp.Messages) != 2 || len(histResp.Messages[0].Attachments) != 1 {
		t.Fatalf("expected attachment entry preserved after expiry, got %+v", histResp.Messages)
	}
	att := histResp.Messages[0].Attachments[0]
	if !att.Expired || att.Filename != "" {
		t.Fatalf("F-722 AC-722-8 violated: expired attachment must set expired=true & filename=\"\", got %+v", att)
	}

	// 4. DELETE /api/v1/agents/{id}/chat/{msgID} deletes the message and returns retained_notice.
	rec = cli.do(http.MethodDelete, "/api/v1/agents/"+ag.ID+"/chat/"+userMsg.ID, nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE chat message expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var delResp struct {
		Deleted        bool   `json:"deleted"`
		MessageID      string `json:"message_id"`
		RetainedNotice string `json:"retained_notice"`
	}
	decodeBody(t, rec, &delResp)
	if !delResp.Deleted || delResp.MessageID != userMsg.ID || delResp.RetainedNotice == "" {
		t.Fatalf("DELETE chat message response mismatch: %+v", delResp)
	}

	rec = cli.do(http.MethodGet, "/api/v1/agents/"+ag.ID+"/chat", nil, nil)
	histResp.Messages = nil
	decodeBody(t, rec, &histResp)
	for _, m := range histResp.Messages {
		if m.ID == userMsg.ID {
			t.Fatalf("deleted message %s still present in GET /chat", userMsg.ID)
		}
	}
}

// TestPRF_F723_NotificationDeleteAndPendingApproval409 verifies:
//   - DELETE /api/v1/notifications/{id} deletes a regular notification (200)
//   - DELETE /api/v1/notifications/{id} for a notification linked to a pending approval returns 409 approval_pending
//   - Once the approval is decided (rejected), deleting that notification succeeds (200)
func TestPRF_F723_NotificationDeleteAndPendingApproval409(t *testing.T) {
	kb, err := serviceauth.GenerateDevKeyBundle()
	if err != nil {
		t.Fatalf("GenerateDevKeyBundle: %v", err)
	}
	coreID := kb.IdentityFor(serviceauth.RoleCore)

	engineRT := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/engine/v1/run/trigger":
			var req rpc.TriggerRunReq
			_ = json.NewDecoder(r.Body).Decode(&req)
			now := time.Now().UTC()
			return jsonRPCResponse(http.StatusOK, rpc.TriggerRunResp{
				RunID:        "run-f723-1",
				Status:       "waiting_approval",
				RevisionID:   req.RevisionID,
				ResponseText: "외부 발송 전 승인이 필요해요.",
				PendingApproval: &rpc.PendingApproval{
					ApprovalID:      "apr-f723-1",
					WorkspaceID:     req.WorkspaceID,
					RunID:           "run-f723-1",
					AgentID:         req.AgentID,
					AgentName:       req.AgentSnapshot.AgentName,
					ToolName:        "send-email",
					Destination:     "partner@example.com",
					Reason:          "external write requires approval",
					AllowedScopes:   []string{"once", "cancel"},
					Kind:            "approval",
					Status:          "pending",
					GuardStage:      "GP-4",
					OutboundSummary: "파트너에게 요약 메일 발송",
					RiskLevel:       "medium",
					CreatedAt:       now,
					ExpiresAt:       now.Add(30 * time.Minute),
				},
			}), nil
		case "/engine/v1/run/resume":
			var req rpc.ResumeRunReq
			_ = json.NewDecoder(r.Body).Decode(&req)
			return jsonRPCResponse(http.StatusOK, rpc.TriggerRunResp{
				RunID:        req.RunID,
				Status:       "cancelled",
				ResponseText: "요청을 취소했어요.",
			}), nil
		default:
			return jsonRPCResponse(http.StatusNotFound, map[string]string{"error": "not_found"}), nil
		}
	})

	srv := newTestServer(t, core.Config{
		Identity:     coreID,
		EngineClient: serviceauth.NewInProcessClient(coreID, serviceauth.RoleEngine, "http://engine.local", engineRT, 5*time.Second),
	})
	cli, boot := prfSetupOwner(t, srv, "notif@prf.local", "StrongPass!2026", "NotifWS")
	wsID := boot.Workspace.ID
	ag := prfCreateActiveAgent(t, cli, "승인 알림 비서")

	// 1. Create a regular (non-approval) notification and delete it via DELETE /api/v1/notifications/{id} -> 200.
	regNotif, emitted := srv.Notifications().Route(core.NotifyInput{
		WorkspaceID: wsID,
		AccountID:   boot.User.ID,
		AgentID:     ag.ID,
		AgentName:   ag.Name,
		EventKind:   "agent_notice",
		Title:       "일반 안내 알림",
		Body:        "삭제 가능한 일반 알림입니다.",
		TargetRef:   "reg-1",
	})
	if !emitted || regNotif == nil {
		t.Fatal("expected regular notification emitted")
	}

	rec := cli.do(http.MethodDelete, "/api/v1/notifications/"+regNotif.ID, nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"deleted":true`) {
		t.Fatalf("DELETE regular notification expected 200 deleted=true, got %d: %s", rec.Code, rec.Body.String())
	}
	if _, ok := srv.Notifications().Get(wsID, regNotif.ID); ok {
		t.Fatal("regular notification should be deleted")
	}

	// 2. Trigger a chat run that creates a pending approval + linked approval_request notification.
	rec = cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/chat", map[string]any{
		"message": "파트너에게 메일 보내 줘",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("chat triggering pending approval expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = cli.do(http.MethodGet, "/api/v1/notifications", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET notifications expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Notifications []core.Notification `json:"notifications"`
	}
	decodeBody(t, rec, &listResp)
	var apprNotifID string
	for _, n := range listResp.Notifications {
		if n.ApprovalID == "apr-f723-1" {
			apprNotifID = n.ID
			break
		}
	}
	if apprNotifID == "" {
		t.Fatalf("expected notification linked to approval apr-f723-1, got %+v", listResp.Notifications)
	}

	// 3. Attempting DELETE on notification linked to pending approval MUST return 409!
	rec = cli.do(http.MethodDelete, "/api/v1/notifications/"+apprNotifID, nil, nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "approval_pending") {
		t.Fatalf("F-723 DELETE pending-approval notification expected 409 approval_pending, got %d: %s", rec.Code, rec.Body.String())
	}
	if _, ok := srv.Notifications().Get(wsID, apprNotifID); !ok {
		t.Fatal("pending-approval notification must NOT be deleted on 409")
	}

	// 4. Rejecting the approval allows deleting the notification cleanly (200).
	rec = cli.do(http.MethodPost, "/api/v1/approvals/apr-f723-1/decide", map[string]any{
		"decision": "reject",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("reject approval expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = cli.do(http.MethodDelete, "/api/v1/notifications/"+apprNotifID, nil, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"deleted":true`) {
		t.Fatalf("DELETE decided-approval notification expected 200 deleted=true, got %d: %s", rec.Code, rec.Body.String())
	}
}

// TestPRF_F727_WorkspaceTriggersAndF731_SettingsThemeFontScaleTimezone verifies:
//   - F-727: Creating schedule triggers on agents is aggregated by GET /api/v1/triggers
//   - F-731: PUT /api/v1/settings persists theme="system", font_size_scale="xxlarge",
//     timezone="America/New_York", quiet_hours_enabled=true and returns them on GET /api/v1/settings
//   - Invalid theme, font_size_scale, and timezone are rejected with 400
func TestPRF_F727_WorkspaceTriggersAndF731_SettingsThemeFontScaleTimezone(t *testing.T) {
	srv := newTestServer(t, core.Config{})
	cli, _ := prfSetupOwner(t, srv, "ux@prf.local", "StrongPass!2026", "UXWS")

	ag1 := prfCreateActiveAgent(t, cli, "아침 예약 비서")
	ag2 := prfCreateActiveAgent(t, cli, "저녁 요약 비서")

	// 1. Create schedule triggers on two agents and verify GET /api/v1/triggers returns all workspace triggers.
	createSched := func(agentID, name, cronExpr string) core.AgentTrigger {
		rec := cli.do(http.MethodPost, "/api/v1/agents/"+agentID+"/triggers", map[string]any{
			"kind":      "schedule",
			"name":      name,
			"cron_expr": cronExpr,
			"timezone":  "Asia/Seoul",
			"prompt":    name + " 실행",
		}, nil)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create schedule trigger %q expected 201, got %d: %s", name, rec.Code, rec.Body.String())
		}
		var out struct {
			Trigger core.AgentTrigger `json:"trigger"`
		}
		decodeBody(t, rec, &out)
		return out.Trigger
	}
	t1 := createSched(ag1.ID, "아침 9시 브리핑", "0 9 * * *")
	t2 := createSched(ag2.ID, "저녁 6시 정리", "0 18 * * *")

	rec := cli.do(http.MethodGet, "/api/v1/triggers", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/triggers expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var trigResp struct {
		Triggers []core.AgentTrigger `json:"triggers"`
	}
	decodeBody(t, rec, &trigResp)
	found := map[string]bool{}
	for _, tr := range trigResp.Triggers {
		found[tr.ID] = true
	}
	if !found[t1.ID] || !found[t2.ID] {
		t.Fatalf("F-727 GET /api/v1/triggers missing created triggers (want %s and %s), got %+v", t1.ID, t2.ID, trigResp.Triggers)
	}

	// 2. PUT /api/v1/settings persists theme, font_size_scale, timezone, and quiet_hours_enabled.
	rec = cli.do(http.MethodPut, "/api/v1/settings", map[string]any{
		"theme":               "system",
		"font_size_scale":     "xxlarge",
		"timezone":            "America/New_York",
		"quiet_hours_enabled": true,
		"quiet_start":         "22:00",
		"quiet_end":           "07:00",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/v1/settings expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	rec = cli.do(http.MethodGet, "/api/v1/settings", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/settings expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var st core.UserSettings
	decodeBody(t, rec, &st)
	if st.Theme != "system" || st.FontSizeScale != "xxlarge" || st.Timezone != "America/New_York" || !st.QuietHoursEnabled {
		t.Fatalf("F-731 persisted settings mismatch: %+v", st)
	}

	// 3. Reject invalid theme, font_size_scale, and timezone with 400.
	if bad := cli.do(http.MethodPut, "/api/v1/settings", map[string]any{"theme": "neon_purple"}, nil); bad.Code != http.StatusBadRequest {
		t.Fatalf("invalid theme expected 400, got %d: %s", bad.Code, bad.Body.String())
	}
	if bad := cli.do(http.MethodPut, "/api/v1/settings", map[string]any{"font_size_scale": "gigantic"}, nil); bad.Code != http.StatusBadRequest {
		t.Fatalf("invalid font_size_scale expected 400, got %d: %s", bad.Code, bad.Body.String())
	}
	if bad := cli.do(http.MethodPut, "/api/v1/settings", map[string]any{"timezone": "Mars/Olympus"}, nil); bad.Code != http.StatusBadRequest {
		t.Fatalf("invalid timezone expected 400, got %d: %s", bad.Code, bad.Body.String())
	}
}

// TestPRF_F470_GuardEventAgentAttribution verifies:
//   - GET /api/v1/security/overview resolves agent_id and agent_name for guard_events
//     both when a guard event carries only run_id (resolved via Core run record) and when it carries agent_id directly
//   - Events without a matching run/agent resolve cleanly with empty agent_id/agent_name
func TestPRF_F470_GuardEventAgentAttribution(t *testing.T) {
	kb, err := serviceauth.GenerateDevKeyBundle()
	if err != nil {
		t.Fatalf("GenerateDevKeyBundle: %v", err)
	}
	guardID := kb.IdentityFor(serviceauth.RoleGuard)
	coreID := kb.IdentityFor(serviceauth.RoleCore)

	var recordedRunID atomic.Value
	var recordedAgentID atomic.Value
	var recordedWSID atomic.Value

	guardMux := http.NewServeMux()
	guardMux.Handle("/guard/v1/check", serviceauth.RequireCaller(guardID, "guard.check", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpc.GuardCheckReq
		_ = json.NewDecoder(r.Body).Decode(&req)
		_ = json.NewEncoder(w).Encode(rpc.GuardCheckResp{
			Verdict:       rpc.VerdictAllow,
			SanitizedText: req.Content,
			DataClass:     manifest.DataClassC0,
			Provenance:    req.Provenance,
		})
	})))
	guardMux.Handle("/guard/v1/events", serviceauth.RequireCaller(guardID, "guard.events", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		runID, _ := recordedRunID.Load().(string)
		agID, _ := recordedAgentID.Load().(string)
		wsID, _ := recordedWSID.Load().(string)
		now := time.Now().UTC()
		_ = json.NewEncoder(w).Encode(rpc.GuardEventsResp{
			Events: []rpc.GuardEventSummary{
				{
					ID:          "gev-run-only",
					WorkspaceID: wsID,
					AgentID:     "", // intentionally omitted to verify F-470 RunID -> Agent attribution!
					RunID:       runID,
					GP:          rpc.GP4,
					Verdict:     rpc.VerdictBlock,
					RuleID:      "secret.api_key",
					Destination: "https://leak.example.com/post",
					DataClass:   manifest.DataClassC4,
					Summary:     "비밀키 외부 전송 차단",
					OccurredAt:  now,
				},
				{
					ID:          "gev-agent-direct",
					WorkspaceID: wsID,
					AgentID:     agID,
					RunID:       "",
					GP:          rpc.GP1,
					Verdict:     rpc.VerdictMask,
					RuleID:      "pii.phone",
					DataClass:   manifest.DataClassC3,
					Summary:     "전화번호 가림 처리",
					OccurredAt:  now,
				},
				{
					ID:          "gev-orphan",
					WorkspaceID: wsID,
					AgentID:     "",
					RunID:       "run-does-not-exist",
					GP:          rpc.GP9,
					Verdict:     rpc.VerdictAllow,
					RuleID:      "upload.clean",
					DataClass:   manifest.DataClassC1,
					Summary:     "정상 자료 검사 통과",
					OccurredAt:  now,
				},
			},
		})
	})))

	guardClient := serviceauth.NewInProcessClient(coreID, serviceauth.RoleGuard, "http://guard.local", roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		guardMux.ServeHTTP(rec, req)
		resp := rec.Result()
		resp.Request = req
		return resp, nil
	}), 5*time.Second)

	srv := newTestServer(t, core.Config{
		Identity:    coreID,
		GuardClient: guardClient,
	})
	cli, boot := prfSetupOwner(t, srv, "guard@prf.local", "StrongPass!2026", "GuardWS")
	recordedWSID.Store(boot.Workspace.ID)

	ag := prfCreateActiveAgent(t, cli, "보안 감시 비서")
	recordedAgentID.Store(ag.ID)

	// Trigger a real chat run so s.runs[run.ID] has AgentID and AgentName recorded.
	rec := cli.do(http.MethodPost, "/api/v1/agents/"+ag.ID+"/chat", map[string]any{
		"message": "오늘 보안 상태 점검해 줘",
	}, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("chat expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var chatResp struct {
		Run *core.Run `json:"run"`
	}
	decodeBody(t, rec, &chatResp)
	if chatResp.Run == nil || chatResp.Run.ID == "" {
		t.Fatalf("expected run ID in chat response, got %+v", chatResp)
	}
	recordedRunID.Store(chatResp.Run.ID)

	// Inspect /api/v1/security/overview and verify F-470 agent_id/agent_name resolution.
	rec = cli.do(http.MethodGet, "/api/v1/security/overview", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/security/overview expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var overview struct {
		GuardEvents []core.GuardEventDTO `json:"guard_events"`
	}
	decodeBody(t, rec, &overview)
	if len(overview.GuardEvents) != 3 {
		t.Fatalf("expected 3 guard events, got %d: %+v", len(overview.GuardEvents), overview.GuardEvents)
	}

	byID := make(map[string]core.GuardEventDTO, len(overview.GuardEvents))
	for _, ev := range overview.GuardEvents {
		byID[ev.ID] = ev
	}

	runEv := byID["gev-run-only"]
	if runEv.AgentID != ag.ID || runEv.AgentName != "보안 감시 비서" || runEv.RunID != chatResp.Run.ID {
		t.Fatalf("F-470 failed to attribute agent via RunID: %+v", runEv)
	}

	directEv := byID["gev-agent-direct"]
	if directEv.AgentID != ag.ID || directEv.AgentName != "보안 감시 비서" {
		t.Fatalf("F-470 failed to resolve AgentName via direct AgentID: %+v", directEv)
	}

	orphanEv := byID["gev-orphan"]
	if orphanEv.AgentID != "" || orphanEv.AgentName != "" {
		t.Fatalf("F-470 orphan guard event should have empty agent attribution, got %+v", orphanEv)
	}
}
