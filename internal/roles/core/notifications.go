// SPDX-License-Identifier: AGPL-3.0-only
package core

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// NotificationImportance matches F-710 / spec/registries/notification_events.json.
type NotificationImportance string

const (
	ImportanceUrgent NotificationImportance = "urgent"
	ImportanceNormal NotificationImportance = "normal"
	ImportanceLow    NotificationImportance = "low"

	NotifySoundToken = "sound.notify.duckduck"

	notifyDedupeWindow = 10 * time.Minute
	notifyHourlyCap    = 20
	outboxWindowTTL    = 24 * time.Hour
	outboxMaxEvents    = 2000
)

// NotificationRule defines one entry of the closed 69-code F-710 importance table.
type NotificationRule struct {
	Code         string                 `json:"code"`
	Importance   NotificationImportance `json:"importance"`
	PlaySound    bool                   `json:"play_sound"`
	StickyBanner bool                   `json:"sticky_banner"`
	TemplateKo   string                 `json:"template_ko"`
}

// Notification is a user-visible notification record matching web/src/lib/types.ts.
type Notification struct {
	ID          string                 `json:"id"`
	WorkspaceID string                 `json:"workspace_id,omitempty"`
	AccountID   string                 `json:"account_id,omitempty"`
	AgentID     string                 `json:"agent_id,omitempty"`
	AgentName   string                 `json:"agent_name,omitempty"`
	EventKind   string                 `json:"event_kind"`
	Importance  NotificationImportance `json:"importance"`
	Title       string                 `json:"title"`
	Body        string                 `json:"body"`
	Read        bool                   `json:"read"`
	Held        bool                   `json:"held,omitempty"`
	PlaySound   bool                   `json:"play_sound"`
	SoundToken  string                 `json:"sound_token,omitempty"`
	TargetRef   string                 `json:"target_ref,omitempty"`
	ApprovalID  string                 `json:"approval_id,omitempty"`
	RunID       string                 `json:"run_id,omitempty"`
	CreatedAt   string                 `json:"created_at"`
}

// OutboxEvent is a monotonically sequenced SSE event scoped to a workspace/account.
type OutboxEvent struct {
	Seq         int64          `json:"seq"`
	EventType   string         `json:"event_type"`
	WorkspaceID string         `json:"workspace_id"`
	AccountID   string         `json:"account_id,omitempty"`
	Data        map[string]any `json:"data"`
	CreatedAt   time.Time      `json:"created_at"`
}

// NotifyInput describes an event routed through the F-710 single importance router.
type NotifyInput struct {
	WorkspaceID         string
	AccountID           string
	AgentID             string
	AgentName           string
	EventKind           string
	RequestedImportance NotificationImportance // only honored for agent_notice (clamped to low|normal)
	Title               string
	Body                string
	TargetRef           string
	ApprovalID          string
	RunID               string
	SSEEventType        string // optional override, defaults to "notification"
	Settings            *UserSettings
}

// NotificationRouter implements CP-32 F-710 single importance routing, quiet hours,
// 10-minute deduplication, hourly cap, and SSE outbox fan-out.
type NotificationRouter struct {
	clock func() time.Time
	rules map[string]NotificationRule

	mu            sync.RWMutex
	byWorkspace   map[string][]*Notification // workspaceID -> notifications newest first
	dedupeLast    map[string]time.Time       // dedupeKey -> last emitted time
	hourlyBucket  map[string][]time.Time     // wsID:acctID -> timestamps in past hour
	heldCount     map[string]int             // wsID:acctID -> count of held notifications
	nextSeq       int64
	outbox        []OutboxEvent
	subscribers   map[uint64]*sseSubscriber
	nextSubID     uint64
}

type sseSubscriber struct {
	id          uint64
	accountID   string
	workspaceID string
	ch          chan OutboxEvent
}

// NewNotificationRouter constructs a CP-32 F-710 NotificationRouter with all 69 registry rules.
func NewNotificationRouter(clock func() time.Time) *NotificationRouter {
	if clock == nil {
		clock = time.Now
	}
	rules := make(map[string]NotificationRule, len(compiledNotificationRules))
	for _, r := range compiledNotificationRules {
		rules[r.Code] = r
	}
	return &NotificationRouter{
		clock:        clock,
		rules:        rules,
		byWorkspace:  make(map[string][]*Notification),
		dedupeLast:   make(map[string]time.Time),
		hourlyBucket: make(map[string][]time.Time),
		heldCount:    make(map[string]int),
		outbox:       make([]OutboxEvent, 0, 128),
		subscribers:  make(map[uint64]*sseSubscriber),
	}
}

// RuleCount returns the number of F-710 registered notification event codes.
func (nr *NotificationRouter) RuleCount() int {
	return len(nr.rules)
}

// ResolveImportance resolves importance strictly from the F-710 single table (OD-84).
// Unlisted codes fall back to "normal" (AC-710-4); agent_notice clamps "urgent" to "normal".
func (nr *NotificationRouter) ResolveImportance(eventKind string, requested NotificationImportance) NotificationRule {
	rule, ok := nr.rules[eventKind]
	if !ok {
		rule = nr.rules["unlisted_event"]
		rule.Code = eventKind
	}
	if eventKind == "agent_notice" {
		if requested == ImportanceLow {
			rule.Importance = ImportanceLow
			rule.PlaySound = false
		} else {
			// Clamp "urgent" or empty to "normal" so an agent can never spoof urgent alarms.
			rule.Importance = ImportanceNormal
			rule.PlaySound = true
		}
	}
	return rule
}

// Route evaluates F-710 importance, 10-minute dedupe, quiet hours, and hourly rate cap,
// persists the notification, and publishes a realtime event onto the SSE outbox.
func (nr *NotificationRouter) Route(in NotifyInput) (*Notification, bool) {
	rule := nr.ResolveImportance(in.EventKind, in.RequestedImportance)
	now := nr.clock().UTC()

	title := strings.TrimSpace(in.Title)
	if title == "" {
		title = rule.TemplateKo
	}

	dedupeKey := fmt.Sprintf("%s|%s|%s|%s", in.WorkspaceID, in.AgentID, in.EventKind, in.TargetRef)
	rateKey := fmt.Sprintf("%s|%s", in.WorkspaceID, in.AccountID)

	nr.mu.Lock()
	// 10-minute deduplication for identical non-urgent alerts (F-714).
	if rule.Importance != ImportanceUrgent && in.TargetRef != "" {
		if last, seen := nr.dedupeLast[dedupeKey]; seen && now.Sub(last) < notifyDedupeWindow {
			nr.mu.Unlock()
			return nil, false
		}
	}
	nr.dedupeLast[dedupeKey] = now

	// Check quiet hours & hourly cap.
	held := false
	if in.Settings != nil && in.Settings.QuietHoursEnabled && isWithinQuietHours(now, in.Settings.QuietStart, in.Settings.QuietEnd) {
		if rule.Importance != ImportanceUrgent || !in.Settings.AllowUrgentInQuietHours {
			held = true
		}
	}

	// Hourly cap enforcement (urgent alerts always bypass hourly cap).
	cutoff := now.Add(-time.Hour)
	bucket := nr.hourlyBucket[rateKey]
	kept := bucket[:0]
	for _, ts := range bucket {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if !held && rule.Importance != ImportanceUrgent && len(kept) >= notifyHourlyCap {
		held = true
	}
	if held {
		nr.heldCount[rateKey]++
	} else {
		kept = append(kept, now)
	}
	nr.hourlyBucket[rateKey] = kept

	n := &Notification{
		ID:          newCoreID("ntf"),
		WorkspaceID: in.WorkspaceID,
		AccountID:   in.AccountID,
		AgentID:     in.AgentID,
		AgentName:   in.AgentName,
		EventKind:   in.EventKind,
		Importance:  rule.Importance,
		Title:       title,
		Body:        strings.TrimSpace(in.Body),
		Read:        false,
		Held:        held,
		PlaySound:   rule.PlaySound && !held,
		SoundToken:  NotifySoundToken,
		TargetRef:   in.TargetRef,
		ApprovalID:  in.ApprovalID,
		RunID:       in.RunID,
		CreatedAt:   now.Format(time.RFC3339),
	}

	list := append([]*Notification{n}, nr.byWorkspace[in.WorkspaceID]...)
	if len(list) > 200 {
		list = list[:200]
	}
	nr.byWorkspace[in.WorkspaceID] = list
	nr.mu.Unlock()

	if !held {
		evType := in.SSEEventType
		if evType == "" {
			evType = "notification"
		}
		nr.PublishSSE(evType, in.WorkspaceID, in.AccountID, map[string]any{
			"id":          n.ID,
			"type":        evType,
			"event_kind":  n.EventKind,
			"importance":  n.Importance,
			"title":       n.Title,
			"body":        n.Body,
			"agent_id":    n.AgentID,
			"agent_name":  n.AgentName,
			"target_ref":  n.TargetRef,
			"approval_id": n.ApprovalID,
			"run_id":      n.RunID,
			"play_sound":  n.PlaySound,
			"sound_token": n.SoundToken,
			"created_at":  n.CreatedAt,
		})
	}
	return cloneNotification(n), true
}

// PublishSSE appends an event to the 24-hour ordered outbox and fans out to matching SSE clients.
func (nr *NotificationRouter) PublishSSE(eventType, workspaceID, accountID string, data map[string]any) OutboxEvent {
	now := nr.clock().UTC()
	if data == nil {
		data = make(map[string]any)
	}
	if _, ok := data["type"]; !ok {
		data["type"] = eventType
	}

	nr.mu.Lock()
	nr.nextSeq++
	ev := OutboxEvent{
		Seq:         nr.nextSeq,
		EventType:   eventType,
		WorkspaceID: workspaceID,
		AccountID:   accountID,
		Data:        data,
		CreatedAt:   now,
	}

	// Prune events older than 24 hours and bound total outbox length.
	minTime := now.Add(-outboxWindowTTL)
	trimIdx := 0
	for trimIdx < len(nr.outbox) && nr.outbox[trimIdx].CreatedAt.Before(minTime) {
		trimIdx++
	}
	if trimIdx > 0 {
		nr.outbox = append([]OutboxEvent(nil), nr.outbox[trimIdx:]...)
	}
	nr.outbox = append(nr.outbox, ev)
	if len(nr.outbox) > outboxMaxEvents {
		nr.outbox = append([]OutboxEvent(nil), nr.outbox[len(nr.outbox)-outboxMaxEvents:]...)
	}

	for _, sub := range nr.subscribers {
		if sub.workspaceID != "" && workspaceID != "" && sub.workspaceID != workspaceID {
			continue
		}
		if accountID != "" && sub.accountID != "" && sub.accountID != accountID {
			continue
		}
		select {
		case sub.ch <- ev:
		default:
			// Drop if client buffer full; client can resync via Last-Event-ID.
		}
	}
	nr.mu.Unlock()
	return ev
}

// DeleteByRun physically deletes notifications coupled to a deleted Run (F-819 / F-821).
func (nr *NotificationRouter) DeleteByRun(wsID, runID string) int {
	if strings.TrimSpace(wsID) == "" || strings.TrimSpace(runID) == "" {
		return 0
	}
	nr.mu.Lock()
	defer nr.mu.Unlock()
	list := nr.byWorkspace[wsID]
	kept := list[:0]
	deleted := 0
	for _, n := range list {
		if n != nil && n.RunID == runID {
			deleted++
			continue
		}
		kept = append(kept, n)
	}
	nr.byWorkspace[wsID] = kept
	return deleted
}

// PruneOlderThan removes notifications older than cutoff in wsID (F-821 1-year retention).
func (nr *NotificationRouter) PruneOlderThan(wsID string, cutoff time.Time) int {
	nr.mu.Lock()
	defer nr.mu.Unlock()
	deleted := 0
	pruneWS := func(id string) {
		list := nr.byWorkspace[id]
		kept := list[:0]
		for _, n := range list {
			if n == nil {
				continue
			}
			if ts, err := time.Parse(time.RFC3339, n.CreatedAt); err == nil && ts.Before(cutoff) {
				deleted++
				continue
			}
			kept = append(kept, n)
		}
		nr.byWorkspace[id] = kept
	}
	if strings.TrimSpace(wsID) != "" {
		pruneWS(wsID)
	} else {
		for id := range nr.byWorkspace {
			pruneWS(id)
		}
	}
	return deleted
}

// DeleteWorkspace physically deletes all notifications and outbox entries for wsID (F-819).
func (nr *NotificationRouter) DeleteWorkspace(wsID string) int {
	if strings.TrimSpace(wsID) == "" {
		return 0
	}
	nr.mu.Lock()
	defer nr.mu.Unlock()
	deleted := len(nr.byWorkspace[wsID])
	delete(nr.byWorkspace, wsID)
	keptOut := nr.outbox[:0]
	for _, ev := range nr.outbox {
		if ev.WorkspaceID != wsID {
			keptOut = append(keptOut, ev)
		}
	}
	nr.outbox = keptOut
	return deleted
}

// ServeStream handles GET /api/v1/events/stream with Last-Event-ID replay (OD-168, M-03 §2.2).
func (nr *NotificationRouter) ServeStream(w http.ResponseWriter, r *http.Request, accountID, workspaceID string) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	// Parse Last-Event-ID if present.
	var lastID int64
	hasLastID := false
	if hdr := strings.TrimSpace(r.Header.Get("Last-Event-ID")); hdr != "" {
		if parsed, err := strconv.ParseInt(hdr, 10, 64); err == nil && parsed >= 0 {
			lastID = parsed
			hasLastID = true
		}
	}

	sub := &sseSubscriber{
		accountID:   accountID,
		workspaceID: workspaceID,
		ch:          make(chan OutboxEvent, 64),
	}

	nr.mu.Lock()
	nr.nextSubID++
	sub.id = nr.nextSubID
	nr.subscribers[sub.id] = sub

	var replay []OutboxEvent
	resyncRequired := false
	if hasLastID {
		if len(nr.outbox) > 0 && lastID > 0 && lastID < nr.outbox[0].Seq-1 {
			resyncRequired = true
		} else {
			for _, ev := range nr.outbox {
				if ev.Seq <= lastID {
					continue
				}
				if ev.WorkspaceID != "" && ev.WorkspaceID != workspaceID {
					continue
				}
				if ev.AccountID != "" && ev.AccountID != accountID {
					continue
				}
				replay = append(replay, ev)
			}
		}
	}
	nr.mu.Unlock()

	defer func() {
		nr.mu.Lock()
		delete(nr.subscribers, sub.id)
		nr.mu.Unlock()
	}()

	if resyncRequired {
		_, _ = fmt.Fprintf(w, "event: resync_required\ndata: {\"reason\":\"outbox_window_exceeded\"}\n\n")
		flusher.Flush()
	} else {
		for _, ev := range replay {
			writeSSEEvent(w, ev)
		}
		_, _ = fmt.Fprintf(w, ": connected\n\n")
		flusher.Flush()
	}

	keepalive := time.NewTicker(25 * time.Second)
	defer keepalive.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-sub.ch:
			writeSSEEvent(w, ev)
			flusher.Flush()
		case <-keepalive.C:
			_, _ = fmt.Fprintf(w, ": keepalive\n\n")
			flusher.Flush()
		}
	}
}

func writeSSEEvent(w io.Writer, ev OutboxEvent) {
	raw, err := json.Marshal(ev.Data)
	if err != nil {
		return
	}
	_, _ = fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", ev.Seq, ev.EventType, raw)
}

// List returns notifications for wsID.
func (nr *NotificationRouter) List(wsID string) []*Notification {
	nr.mu.RLock()
	defer nr.mu.RUnlock()
	src := nr.byWorkspace[wsID]
	out := make([]*Notification, len(src))
	for i, n := range src {
		out[i] = cloneNotification(n)
	}
	return out
}

// MarkAllRead marks all notifications in wsID as read.
func (nr *NotificationRouter) MarkAllRead(wsID string) {
	nr.mu.Lock()
	defer nr.mu.Unlock()
	for _, n := range nr.byWorkspace[wsID] {
		n.Read = true
	}
}

// NotificationSnapshot holds serializable notification history and SSE sequence watermark.
type NotificationSnapshot struct {
	ByWorkspace map[string][]*Notification `json:"by_workspace,omitempty"`
	NextSeq     int64                      `json:"next_seq,omitempty"`
}

// ExportSnapshot returns a deep copy of workspace notifications and the monotonic sequence counter.
func (nr *NotificationRouter) ExportSnapshot() NotificationSnapshot {
	nr.mu.RLock()
	defer nr.mu.RUnlock()
	byWS := make(map[string][]*Notification, len(nr.byWorkspace))
	for wsID, list := range nr.byWorkspace {
		cp := make([]*Notification, len(list))
		for i, n := range list {
			cp[i] = cloneNotification(n)
		}
		byWS[wsID] = cp
	}
	return NotificationSnapshot{
		ByWorkspace: byWS,
		NextSeq:     nr.nextSeq,
	}
}

// ImportSnapshot restores persisted workspace notifications and SSE sequence watermark.
func (nr *NotificationRouter) ImportSnapshot(snap NotificationSnapshot) {
	nr.mu.Lock()
	defer nr.mu.Unlock()
	if snap.ByWorkspace != nil {
		restored := make(map[string][]*Notification, len(snap.ByWorkspace))
		for wsID, list := range snap.ByWorkspace {
			cp := make([]*Notification, 0, len(list))
			for _, n := range list {
				if n != nil {
					cp = append(cp, cloneNotification(n))
				}
			}
			restored[wsID] = cp
		}
		nr.byWorkspace = restored
	}
	if snap.NextSeq > nr.nextSeq {
		nr.nextSeq = snap.NextSeq
	}
}

func isWithinQuietHours(now time.Time, startHHMM, endHHMM string) bool {
	sMin, ok1 := parseHHMM(startHHMM)
	eMin, ok2 := parseHHMM(endHHMM)
	if !ok1 || !ok2 || sMin == eMin {
		return false
	}
	cur := now.Hour()*60 + now.Minute()
	if sMin < eMin {
		return cur >= sMin && cur < eMin
	}
	// Wraps past midnight (e.g. 22:00 - 07:00)
	return cur >= sMin || cur < eMin
}

func parseHHMM(s string) (int, bool) {
	parts := strings.Split(strings.TrimSpace(s), ":")
	if len(parts) != 2 {
		return 0, false
	}
	h, err1 := strconv.Atoi(parts[0])
	m, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil || h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, false
	}
	return h*60 + m, true
}

func cloneNotification(n *Notification) *Notification {
	if n == nil {
		return nil
	}
	cp := *n
	return &cp
}

func newCoreID(_ string) string {
	var b [16]byte
	_, _ = io.ReadFull(rand.Reader, b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// compiledNotificationRules mirrors all 69 canonical entries of spec/registries/notification_events.json (F-710).
var compiledNotificationRules = []NotificationRule{
	{Code: "security_block", Importance: ImportanceUrgent, PlaySound: true, StickyBanner: true, TemplateKo: "가드가 막은 일이 있어요"},
	{Code: "agent_stopped_security_incident", Importance: ImportanceUrgent, PlaySound: true, StickyBanner: true, TemplateKo: "안전을 위해 에이전트를 멈췄어요"},
	{Code: "sandbox_dangerous_behavior_killed", Importance: ImportanceUrgent, PlaySound: true, StickyBanner: true, TemplateKo: "위험한 동작이 보여 실행을 멈췄어요"},
	{Code: "approval_expiring", Importance: ImportanceUrgent, PlaySound: true, StickyBanner: true, TemplateKo: "승인 기한이 얼마 남지 않았어요"},
	{Code: "agent_stopped_plugin_revoked", Importance: ImportanceUrgent, PlaySound: true, StickyBanner: true, TemplateKo: "플러그인이 회수돼 에이전트가 멈췄어요"},
	{Code: "revoked_plugin_secret_rotation", Importance: ImportanceUrgent, PlaySound: true, StickyBanner: true, TemplateKo: "회수된 플러그인이 쓰던 연결 정보를 바꿔 주세요"},
	{Code: "similar_plugin_reports_accumulated", Importance: ImportanceUrgent, PlaySound: true, StickyBanner: true, TemplateKo: "같은 플러그인에 신고가 쌓였어요"},
	{Code: "plugin_signature_mismatch", Importance: ImportanceUrgent, PlaySound: true, StickyBanner: true, TemplateKo: "플러그인 서명이 맞지 않아 실행을 막았어요"},
	{Code: "revocation_list_stale_plugins_stopped", Importance: ImportanceUrgent, PlaySound: true, StickyBanner: true, TemplateKo: "회수 목록을 받지 못해 마켓에서 설치한 플러그인을 멈췄어요"},
	{Code: "sandbox_unavailable_features_disabled", Importance: ImportanceUrgent, PlaySound: true, StickyBanner: true, TemplateKo: "격리 공간을 쓸 수 없어 웹 읽기와 파일 열기를 껐어요"},
	{Code: "service_auth_failure_burst", Importance: ImportanceUrgent, PlaySound: true, StickyBanner: true, TemplateKo: "내부 인증 실패가 몰렸어요"},
	{Code: "account_reset_by_admin", Importance: ImportanceUrgent, PlaySound: true, StickyBanner: true, TemplateKo: "관리자가 계정을 재설정했어요"},
	{Code: "operator_suspended_workspace_or_account", Importance: ImportanceUrgent, PlaySound: true, StickyBanner: true, TemplateKo: "운영 조치로 워크스페이스 사용이 멈췄어요"},
	{Code: "quota_check_unavailable", Importance: ImportanceUrgent, PlaySound: true, StickyBanner: true, TemplateKo: "한도를 확인하지 못해 새 일을 받지 않고 있어요"},
	{Code: "takeover_request", Importance: ImportanceUrgent, PlaySound: true, StickyBanner: true, TemplateKo: "직접 입력이 필요해요"},
	{Code: "site_blocked_takeover_available", Importance: ImportanceUrgent, PlaySound: true, StickyBanner: true, TemplateKo: "사이트가 자동 작업을 막았어요"},
	{Code: "watch_condition_met", Importance: ImportanceUrgent, PlaySound: true, StickyBanner: true, TemplateKo: "지켜보던 조건이 맞았어요"},
	{Code: "approval_request", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "승인을 기다려요"},
	{Code: "rules_uncomparable_on_wake", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "규칙이 바뀌어 다시 확인이 필요해요"},
	{Code: "purchase_approval_request", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "결제 승인을 기다려요"},
	{Code: "site_blocked_run_ended", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "사이트가 자동 접근을 막았어요"},
	{Code: "agent_notice", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "알려 드릴 것이 있어요"},
	{Code: "long_request_completed", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "부탁한 일을 마쳤어요"},
	{Code: "combination_comparison_done", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "조합 비교를 마쳤어요"},
	{Code: "run_failed", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "일을 하다 멈췄어요"},
	{Code: "limit_reached_stopped", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "정한 한도에 닿아 멈췄어요"},
	{Code: "quota_near_limit", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "워크스페이스 한도의 80%를 썼어요"},
	{Code: "running_without_revoked_tool", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "플러그인 일부가 빠진 채 일하고 있어요"},
	{Code: "old_version_may_stop", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "보안 수정 버전이 나왔어요"},
	{Code: "agent_stopped_non_revocation", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "플러그인 변경으로 에이전트가 멈췄어요"},
	{Code: "plugin_namespace_owner_changed", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "플러그인을 만든 사람이 바뀌었어요"},
	{Code: "plugin_install_request", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "플러그인 설치 요청이 왔어요"},
	{Code: "plugin_permission_capped_by_admin", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "관리자 설정으로 플러그인 권한이 줄었어요"},
	{Code: "rescan_delayed", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "플러그인 재검사가 늦어지고 있어요"},
	{Code: "staged_rollout_paused", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "새 버전 공개를 멈췄어요"},
	{Code: "rating_hold_overdue", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "평가 보류 기한이 지났어요"},
	{Code: "approved_action_failed", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "승인한 일을 하지 못했어요"},
	{Code: "approval_expired_not_done", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "답이 없어 하지 않았어요"},
	{Code: "reconnect_required", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "다시 연결이 필요해요"},
	{Code: "connection_stopped_mfa_disabled", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "다중 인증이 꺼져 연결이 멈췄어요"},
	{Code: "account_security_notice", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "계정에 새 보안 소식이 있어요"},
	{Code: "workspace_throttled_by_operator", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "운영 조치로 워크스페이스 속도가 느려졌어요"},
	{Code: "pinned_assembly_unavailable", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "고정한 버전을 쓸 수 없어 예약을 멈췄어요"},
	{Code: "action_outcome_unknown", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "끝났는지 확인이 필요해요"},
	{Code: "policy_relaxed", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "에이전트 규칙의 보호가 줄었어요"},
	{Code: "change_by_non_owner", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "다른 구성원이 바꾼 내용이 있어요"},
	{Code: "suspicious_memory_quarantined", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "의심스러운 기억을 쓰지 않게 했어요"},
	{Code: "autonomy_downgrade_suggested", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "맡기는 정도를 낮춰 보세요"},
	{Code: "publisher_notice", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "플러그인에 확인할 일이 있어요"},
	{Code: "scan_infrastructure_outage", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "플러그인 검사를 계속 하지 못하고 있어요"},
	{Code: "market_catalog_verification_failed", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "마켓 목록을 확인하지 못했어요"},
	{Code: "report_save_failed", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "플러그인 신고를 저장하지 못했어요"},
	{Code: "guard_exceptions_disabled_by_key_rotation", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "풀어 둔 가드 예외가 꺼졌어요. 다시 만들어 주세요"},
	{Code: "held_notifications_summary", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "그동안 알림 n건이 있었어요"},
	{Code: "approved_task_done", Importance: ImportanceLow, PlaySound: false, StickyBanner: false, TemplateKo: "승인한 일을 마쳤어요"},
	{Code: "platform_notice", Importance: ImportanceLow, PlaySound: false, StickyBanner: false, TemplateKo: "내보내기가 준비됐어요"},
	{Code: "plugin_reconsent_request", Importance: ImportanceLow, PlaySound: false, StickyBanner: false, TemplateKo: "플러그인 새 버전이 동의를 기다려요"},
	{Code: "plugin_update_available", Importance: ImportanceLow, PlaySound: false, StickyBanner: false, TemplateKo: "플러그인 새 버전이 있어요"},
	{Code: "deprecated_version_migration", Importance: ImportanceLow, PlaySound: false, StickyBanner: false, TemplateKo: "더 이상 지원하지 않는 플러그인이 있어요"},
	{Code: "plugin_install_request_decided", Importance: ImportanceLow, PlaySound: false, StickyBanner: false, TemplateKo: "설치 요청에 답이 왔어요"},
	{Code: "assembly_version_from_plugin_change", Importance: ImportanceLow, PlaySound: false, StickyBanner: false, TemplateKo: "플러그인이 바뀌어 조립 버전이 새로 생겼어요"},
	{Code: "stale_draft_deletion_soon", Importance: ImportanceLow, PlaySound: false, StickyBanner: false, TemplateKo: "손대지 않은 초안이 곧 지워져요"},
	{Code: "brain_changed", Importance: ImportanceLow, PlaySound: false, StickyBanner: false, TemplateKo: "에이전트의 뇌가 바뀌었어요"},
	{Code: "new_brain_first_run_result", Importance: ImportanceLow, PlaySound: false, StickyBanner: false, TemplateKo: "새 뇌 버전의 첫 실행 결과가 나왔어요"},
	{Code: "brain_change_suggested", Importance: ImportanceLow, PlaySound: false, StickyBanner: false, TemplateKo: "뇌를 고치자는 제안이 있어요"},
	{Code: "report_resolved", Importance: ImportanceLow, PlaySound: false, StickyBanner: false, TemplateKo: "신고한 플러그인의 처리 결과가 나왔어요"},
	{Code: "guard_masked_and_sent", Importance: ImportanceLow, PlaySound: false, StickyBanner: false, TemplateKo: "가드가 일부를 가렸어요"},
	{Code: "notification_address_check_needed", Importance: ImportanceLow, PlaySound: false, StickyBanner: false, TemplateKo: "알려 줄 곳을 확인해 주세요"},
	{Code: "unlisted_event", Importance: ImportanceNormal, PlaySound: true, StickyBanner: false, TemplateKo: "확인이 필요한 알림이 있어요"},
}
