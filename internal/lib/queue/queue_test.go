// SPDX-License-Identifier: AGPL-3.0-only

package queue

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestCronParserAndNextFireTime(t *testing.T) {
	cases := []struct {
		name  string
		expr  string
		after time.Time
		want  time.Time
	}{
		{
			name:  "every_15_minutes",
			expr:  "*/15 * * * *",
			after: time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC),
			want:  time.Date(2026, 12, 14, 10, 15, 0, 0, time.UTC),
		},
		{
			name:  "strictly_after_matching_minute",
			expr:  "30 9 * * *",
			after: time.Date(2026, 12, 14, 9, 30, 0, 0, time.UTC),
			want:  time.Date(2026, 12, 15, 9, 30, 0, 0, time.UTC),
		},
		{
			name:  "weekdays_with_aliases",
			expr:  "0 9 * * MON-FRI",
			// 2026-12-12 is Saturday.
			after: time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC),
			// Next weekday is Monday 2026-12-14 09:00.
			want: time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC),
		},
		{
			name:  "sunday_as_7",
			expr:  "45 23 * * 7",
			after: time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC),
			want:  time.Date(2026, 12, 13, 23, 45, 0, 0, time.UTC),
		},
		{
			name:  "leap_day_feb_29",
			expr:  "0 0 29 FEB *",
			after: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
			want:  time.Date(2028, 2, 29, 0, 0, 0, 0, time.UTC),
		},
		{
			name:  "month_rollover_and_list",
			expr:  "5,35 8-10 1 1,6 *",
			after: time.Date(2026, 1, 1, 10, 35, 0, 0, time.UTC),
			want:  time.Date(2026, 6, 1, 8, 5, 0, 0, time.UTC),
		},
		{
			name:  "preserves_timezone_location",
			expr:  "0 9 * * *",
			after: time.Date(2026, 12, 14, 8, 59, 59, 0, time.FixedZone("KST", 9*3600)),
			want:  time.Date(2026, 12, 14, 9, 0, 0, 0, time.FixedZone("KST", 9*3600)),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sched, err := ParseCron(tc.expr)
			if err != nil {
				t.Fatalf("ParseCron(%q) failed: %v", tc.expr, err)
			}
			got := sched.NextFireTime(tc.after)
			if !got.Equal(tc.want) || got.Location().String() != tc.want.Location().String() {
				t.Fatalf("NextFireTime(%s) = %s, want %s", tc.after, got, tc.want)
			}
		})
	}
}

func TestCronParserRejectsMalformedExpressions(t *testing.T) {
	badExprs := []string{
		"",
		"* * *",
		"* * * * * *",
		"60 * * * *",
		"* 24 * * *",
		"* * 0 * *",
		"* * 32 * *",
		"* * * 13 *",
		"* * * * 8",
		"*/0 * * * *",
		"*-5 * * * *",
		"10-5 * * * *",
		"0 0 31 2 *",
		"0 0 30 FEB *",
		"abc * * * *",
	}
	for _, expr := range badExprs {
		if _, err := ParseCron(expr); !errors.Is(err, ErrInvalidCron) {
			t.Errorf("ParseCron(%q) expected ErrInvalidCron, got %v", expr, err)
		}
	}
}

// TestOverdueSkipQA22 verifies QA-22: 30-minute overdue skip and zero burst catch-up.
func TestOverdueSkipQA22(t *testing.T) {
	sched, err := ParseCron("0 * * * *") // top of every hour
	if err != nil {
		t.Fatalf("ParseCron failed: %v", err)
	}

	scheduled := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

	// 1. 10 minutes late (<= 30m): still fires once without skipping.
	now10m := scheduled.Add(10 * time.Minute)
	fireAt, skipped := sched.SkipOverdue(scheduled, now10m, DefaultOverdueSkipWindow)
	if skipped || !fireAt.Equal(scheduled) {
		t.Fatalf("10m late should NOT skip: got fireAt=%s skipped=%v", fireAt, skipped)
	}

	// 2. Exactly 30 minutes late: boundary is still allowed (not strictly > 30m).
	now30m := scheduled.Add(30 * time.Minute)
	fireAt, skipped = sched.SkipOverdue(scheduled, now30m, DefaultOverdueSkipWindow)
	if skipped || !fireAt.Equal(scheduled) {
		t.Fatalf("exact 30m boundary should NOT skip: got fireAt=%s skipped=%v", fireAt, skipped)
	}

	// 3. 40 minutes late (> 30m): skipped, advances cleanly to next future fire (10:00).
	now40m := scheduled.Add(40 * time.Minute)
	fireAt, skipped = sched.SkipOverdue(scheduled, now40m, DefaultOverdueSkipWindow)
	wantNext := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	if !skipped || !fireAt.Equal(wantNext) {
		t.Fatalf("40m late MUST skip to %s: got fireAt=%s skipped=%v", wantNext, fireAt, skipped)
	}

	// 4. Multi-hour outage recovery via ResolveDueFire (every 15m cron, down for 2 hours).
	sched15, err := ParseCron("*/15 * * * *")
	if err != nil {
		t.Fatalf("ParseCron failed: %v", err)
	}
	lastChecked := time.Date(2026, 12, 14, 8, 0, 0, 0, time.UTC)
	// Worker comes back at 10:05. Missed slots: 08:15, 08:30, 08:45, 09:00, 09:15, 09:30, 09:45, 10:00 (8 slots).
	// Latest slot 10:00 is 5m old (<= 30m) -> fire ONLY 10:00, skip the 7 older slots (no burst!).
	nowRecover := time.Date(2026, 12, 14, 10, 5, 0, 0, time.UTC)
	due, shouldFire, skippedCount := sched15.ResolveDueFire(lastChecked, nowRecover, DefaultOverdueSkipWindow)
	wantDue := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	if !shouldFire || !due.Equal(wantDue) || skippedCount != 7 {
		t.Fatalf("ResolveDueFire recovery mismatch: due=%s shouldFire=%v skipped=%d (want %s, true, 7)", due, shouldFire, skippedCount, wantDue)
	}

	// 5. Hourly cron missed 2 slots (09:00, 10:00), worker comes back at 10:40 (> 30m past latest 10:00).
	// Both slots MUST be skipped -> shouldFire=false, skippedCount=2.
	due, shouldFire, skippedCount = sched.ResolveDueFire(
		time.Date(2026, 12, 14, 8, 0, 0, 0, time.UTC),
		time.Date(2026, 12, 14, 10, 40, 0, 0, time.UTC),
		DefaultOverdueSkipWindow,
	)
	if shouldFire || skippedCount != 2 || !due.IsZero() {
		t.Fatalf("expected all 2 overdue slots skipped, got due=%s shouldFire=%v skipped=%d", due, shouldFire, skippedCount)
	}
}

// TestScheduleDedupeQA22 tests concurrent idempotent acquisition and PGQueue DB dedupe.
func TestScheduleDedupeQA22(t *testing.T) {
	// 1. Concurrent 50-goroutine dedupe gate test for identical (triggerID, scheduledAt).
	gate := NewDedupeGate()
	fireTime := time.Date(2026, 12, 14, 9, 0, 12, 0, time.UTC)
	key1 := ScheduleDedupeKey("trig-1", fireTime)
	key2 := ScheduleDedupeKey("trig-1", fireTime.Add(45*time.Second)) // same UTC minute
	if key1 != key2 {
		t.Fatalf("expected same minute dedupe key, got %q vs %q", key1, key2)
	}

	var winners atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if gate.TryAcquire(key1) {
				winners.Add(1)
			}
		}()
	}
	wg.Wait()
	if winners.Load() != 1 {
		t.Fatalf("expected exactly 1 dedupe winner among 50 concurrent goroutines, got %d", winners.Load())
	}

	// 2. PGQueue.EnqueueWorkspaceJobDeduped skips duplicate insert when unfinished job exists.
	ctx := context.Background()
	fixedNow := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	q := newPGQueueWithExecer(nil, WithClock(func() time.Time { return fixedNow }))

	tx := &fakeQueueTx{existingByDedupe: make(map[string]string)}
	wsID := "11111111-1111-4111-8111-111111111111"

	id1, created1, err := q.EnqueueWorkspaceJobDeduped(ctx, tx, wsID, JobScheduleCheck, key1, map[string]any{"trigger_id": "trig-1"}, fixedNow)
	if err != nil || !created1 || id1 == "" {
		t.Fatalf("first deduped enqueue failed: id=%q created=%v err=%v", id1, created1, err)
	}
	id2, created2, err := q.EnqueueWorkspaceJobDeduped(ctx, tx, wsID, JobScheduleCheck, key1, map[string]any{"trigger_id": "trig-1"}, fixedNow)
	if err != nil || created2 || id2 != id1 {
		t.Fatalf("second deduped enqueue should deduplicate: id=%q (want %q) created=%v err=%v", id2, id1, created2, err)
	}
	if tx.insertCount != 1 {
		t.Fatalf("expected exactly 1 INSERT into ops.workspace_job, got %d", tx.insertCount)
	}
}

func TestPGQueueClaimRenewCompleteFailFencing(t *testing.T) {
	ctx := context.Background()
	fixedNow := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	wsID := "11111111-1111-4111-8111-111111111111"
	jobID := "33333333-3333-4333-8333-333333333333"

	mockDB := &fakePickerDB{
		claimJob: &WorkspaceJob{
			ID:              jobID,
			WorkspaceID:     wsID,
			Kind:            JobStepRun,
			RunAt:           fixedNow,
			LeaseOwner:      "engine-1",
			LeaseExpiresAt:  fixedNow.Add(DefaultLeaseDuration),
			LeaseGeneration: 1,
			Attempts:        0,
		},
		rowsAffected: 1,
	}
	q := newPGQueueWithExecer(mockDB, WithClock(func() time.Time { return fixedNow }))

	// 1. Claim verifies FOR UPDATE SKIP LOCKED and lease_generation increment SQL.
	job, err := q.ClaimWorkspaceJob(ctx, "engine-1", JobStepRun)
	if err != nil {
		t.Fatalf("ClaimWorkspaceJob failed: %v", err)
	}
	if job.ID != jobID || job.LeaseGeneration != 1 || job.LeaseOwner != "engine-1" {
		t.Fatalf("unexpected claimed job: %+v", job)
	}
	if !strings.Contains(mockDB.lastSQL, "FOR UPDATE SKIP LOCKED") ||
		!strings.Contains(mockDB.lastSQL, "lease_generation = j.lease_generation + 1") {
		t.Fatalf("ClaimWorkspaceJob SQL missing SKIP LOCKED or lease_generation increment:\n%s", mockDB.lastSQL)
	}
	if strings.Contains(mockDB.lastSQL, "target_ref") {
		t.Fatalf("ClaimWorkspaceJob must NOT select target_ref (queue_picker least privilege):\n%s", mockDB.lastSQL)
	}

	// 2. RenewLease succeeds when fencing matches, returns ErrLeaseLost when rowsAffected == 0.
	exp, err := q.RenewLease(ctx, wsID, jobID, "engine-1", 1)
	if err != nil || !exp.Equal(fixedNow.Add(DefaultLeaseDuration)) {
		t.Fatalf("RenewLease failed: exp=%s err=%v", exp, err)
	}
	mockDB.rowsAffected = 0
	if _, err := q.RenewLease(ctx, wsID, jobID, "engine-1", 1); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("RenewLease expected ErrLeaseLost when fenced out, got %v", err)
	}

	// 3. CompleteJob clears lease_owner & lease_expires_at and checks fencing.
	tx := &fakeQueueTx{rowsAffected: 1}
	if err := q.CompleteJob(ctx, tx, wsID, jobID, "engine-1", 1); err != nil {
		t.Fatalf("CompleteJob failed: %v", err)
	}
	if !strings.Contains(tx.lastExecSQL, "lease_owner = NULL") || !strings.Contains(tx.lastExecSQL, "lease_expires_at = NULL") {
		t.Fatalf("CompleteJob must clear both lease_owner and lease_expires_at: %s", tx.lastExecSQL)
	}

	// 4. FailJob reschedules with exponential backoff and dead-letters at maxAttempts.
	nextRun, dead, err := q.FailJob(ctx, tx, wsID, jobID, "engine-1", 1, 0)
	if err != nil || dead || !nextRun.Equal(fixedNow.Add(2*time.Second)) {
		t.Fatalf("FailJob attempt 0->1 mismatch: nextRun=%s dead=%v err=%v", nextRun, dead, err)
	}
	_, dead, err = q.FailJob(ctx, tx, wsID, jobID, "engine-1", 1, DefaultMaxAttempts-1)
	if err != nil || !dead {
		t.Fatalf("FailJob final attempt should dead-letter: dead=%v err=%v", dead, err)
	}

	// 5. Backoff cap check.
	if BackoffDuration(10) != MaxBackoff {
		t.Fatalf("expected BackoffDuration(10) == %s, got %s", MaxBackoff, BackoffDuration(10))
	}
}

// --- lightweight mock pgx helpers for unit tests ---

type fakeRow struct {
	scanFn func(dest ...any) error
}

func (r fakeRow) Scan(dest ...any) error { return r.scanFn(dest...) }

type fakePickerDB struct {
	claimJob     *WorkspaceJob
	lastSQL      string
	rowsAffected int64
}

func (f *fakePickerDB) QueryRow(_ context.Context, sql string, _ ...any) pgx.Row {
	f.lastSQL = sql
	return fakeRow{scanFn: func(dest ...any) error {
		if f.claimJob == nil {
			return pgx.ErrNoRows
		}
		*(dest[0].(*string)) = f.claimJob.ID
		*(dest[1].(*string)) = f.claimJob.WorkspaceID
		*(dest[2].(*string)) = string(f.claimJob.Kind)
		*(dest[3].(*time.Time)) = f.claimJob.RunAt
		*(dest[4].(*string)) = f.claimJob.LeaseOwner
		*(dest[5].(*time.Time)) = f.claimJob.LeaseExpiresAt
		*(dest[6].(*int64)) = f.claimJob.LeaseGeneration
		*(dest[7].(*int64)) = f.claimJob.Attempts
		return nil
	}}
}

func (f *fakePickerDB) Exec(_ context.Context, sql string, _ ...any) (pgconn.CommandTag, error) {
	f.lastSQL = sql
	if f.rowsAffected == 0 {
		return pgconn.NewCommandTag("UPDATE 0"), nil
	}
	return pgconn.NewCommandTag("UPDATE 1"), nil
}

type fakeQueueTx struct {
	pgx.Tx
	existingByDedupe map[string]string
	insertCount      int
	rowsAffected     int64
	lastExecSQL      string
}

func (f *fakeQueueTx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	if strings.Contains(sql, "SELECT id::text") {
		dk := args[2].(string)
		return fakeRow{scanFn: func(dest ...any) error {
			if id, ok := f.existingByDedupe[dk]; ok {
				*(dest[0].(*string)) = id
				return nil
			}
			return pgx.ErrNoRows
		}}
	}
	if strings.Contains(sql, "INSERT INTO ops.workspace_job") {
		f.insertCount++
		rawRef := args[2].(string)
		newID := "44444444-4444-4444-8444-444444444444"
		if f.existingByDedupe != nil {
			// Record dedupe_key if present.
			if idx := strings.Index(rawRef, `"dedupe_key":"`); idx >= 0 {
				rest := rawRef[idx+len(`"dedupe_key":"`):]
				if end := strings.IndexByte(rest, '"'); end >= 0 {
					f.existingByDedupe[rest[:end]] = newID
				}
			}
		}
		return fakeRow{scanFn: func(dest ...any) error {
			*(dest[0].(*string)) = newID
			return nil
		}}
	}
	return fakeRow{scanFn: func(_ ...any) error { return pgx.ErrNoRows }}
}

func (f *fakeQueueTx) Exec(_ context.Context, sql string, _ ...any) (pgconn.CommandTag, error) {
	f.lastExecSQL = sql
	if strings.Contains(sql, "pg_notify") {
		return pgconn.NewCommandTag("SELECT 1"), nil
	}
	if f.rowsAffected == 0 {
		return pgconn.NewCommandTag("UPDATE 0"), nil
	}
	return pgconn.NewCommandTag("UPDATE 1"), nil
}
