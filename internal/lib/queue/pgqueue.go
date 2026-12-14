// SPDX-License-Identifier: AGPL-3.0-only

// Package queue implements DuckDuck's PostgreSQL SKIP LOCKED durable job queue
// and 5-field cron scheduler with 30-minute overdue skip semantics (CP-37, ADR-003, QA-21, QA-22).
package queue

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// DefaultLeaseDuration is the initial 30-second job execution lease (ADR-003, OD-154).
	DefaultLeaseDuration = 30 * time.Second
	// DefaultRenewInterval is the background lease renewal cadence (ADR-003).
	DefaultRenewInterval = 10 * time.Second
	// DefaultPollInterval is the fallback polling interval if a NOTIFY is missed (ADR-003).
	DefaultPollInterval = 1 * time.Second
	// DefaultMaxAttempts is the default maximum delivery attempts before dead-lettering.
	DefaultMaxAttempts int64 = 5
	// MaxBackoff caps exponential retry backoff at 5 minutes (ADR-003, F-307).
	MaxBackoff = 5 * time.Minute
	// NotifyChannelWorkspaceJob is the hint-only LISTEN/NOTIFY channel for workspace jobs.
	NotifyChannelWorkspaceJob = "dd_ws_job"
)

// WorkspaceJobKind enumerates the closed set of ops.workspace_job.kind values in 001_m0_core.sql.
type WorkspaceJobKind string

const (
	JobStepRun       WorkspaceJobKind = "step_run"
	JobWakeup        WorkspaceJobKind = "wakeup"
	JobDeadline      WorkspaceJobKind = "deadline"
	JobScheduleCheck WorkspaceJobKind = "schedule_check"
	JobNotifySend    WorkspaceJobKind = "notify_send"
	JobCleanup       WorkspaceJobKind = "cleanup"
)

// Valid reports whether k is one of the 6 valid ops.workspace_job kinds.
func (k WorkspaceJobKind) Valid() bool {
	switch k {
	case JobStepRun, JobWakeup, JobDeadline, JobScheduleCheck, JobNotifySend, JobCleanup:
		return true
	default:
		return false
	}
}

var (
	// ErrNilQueue indicates an uninitialized PGQueue or nil database executor.
	ErrNilQueue = errors.New("queue: nil queue or database handle")
	// ErrInvalidJobParams indicates invalid job arguments (empty IDs, invalid kind, or bad owner).
	ErrInvalidJobParams = errors.New("queue: invalid job parameters")
	// ErrNoJobAvailable indicates no runnable, unleased job was available to claim.
	ErrNoJobAvailable = errors.New("queue: no job available")
	// ErrLeaseLost indicates lease fencing failed (job was reclaimed, expired, or already finished, QA-21).
	ErrLeaseLost = errors.New("queue: lease lost or fencing generation mismatch")
)

// WorkspaceJob represents a row in ops.workspace_job (E-111).
type WorkspaceJob struct {
	ID              string
	WorkspaceID     string
	Kind            WorkspaceJobKind
	TargetRef       json.RawMessage
	RunAt           time.Time
	LeaseOwner      string
	LeaseExpiresAt  time.Time
	LeaseGeneration int64
	Attempts        int64
	FinishedAt      *time.Time
}

// queryExecer abstracts *pgxpool.Pool / pgx.Tx for claim and lease-renewal queries.
type queryExecer interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// PGQueue manages durable PostgreSQL jobs on ops.workspace_job using FOR UPDATE SKIP LOCKED.
type PGQueue struct {
	db            queryExecer
	leaseDuration time.Duration
	maxAttempts   int64
	now           func() time.Time
}

// Option configures a PGQueue instance.
type Option func(*PGQueue)

// WithLeaseDuration overrides the default 30-second lease duration.
func WithLeaseDuration(d time.Duration) Option {
	return func(q *PGQueue) {
		if d > 0 {
			q.leaseDuration = d
		}
	}
}

// WithMaxAttempts overrides the default maximum retry attempts before completion/dead-letter.
func WithMaxAttempts(n int64) Option {
	return func(q *PGQueue) {
		if n > 0 {
			q.maxAttempts = n
		}
	}
}

// WithClock injects a custom clock (useful for deterministic unit tests).
func WithClock(now func() time.Time) Option {
	return func(q *PGQueue) {
		if now != nil {
			q.now = now
		}
	}
}

// NewPGQueue constructs a PGQueue backed by pool (typically the queue_picker role pool for claims/renewals).
func NewPGQueue(pool *pgxpool.Pool, opts ...Option) *PGQueue {
	var db queryExecer
	if pool != nil {
		db = pool
	}
	return newPGQueueWithExecer(db, opts...)
}

func newPGQueueWithExecer(db queryExecer, opts ...Option) *PGQueue {
	q := &PGQueue{
		db:            db,
		leaseDuration: DefaultLeaseDuration,
		maxAttempts:   DefaultMaxAttempts,
		now:           func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(q)
		}
	}
	return q
}

// EnqueueWorkspaceJob inserts a durable job inside the caller's workspace-scoped pgx.Tx
// and emits a hint-only pg_notify on dd_ws_job upon commit.
func (q *PGQueue) EnqueueWorkspaceJob(
	ctx context.Context,
	tx pgx.Tx,
	workspaceID string,
	kind WorkspaceJobKind,
	targetRef any,
	runAt time.Time,
) (string, error) {
	if tx == nil {
		return "", ErrNilQueue
	}
	if strings.TrimSpace(workspaceID) == "" || !kind.Valid() {
		return "", fmt.Errorf("%w: workspace_id=%q kind=%q", ErrInvalidJobParams, workspaceID, kind)
	}
	if runAt.IsZero() {
		if q != nil && q.now != nil {
			runAt = q.now()
		} else {
			runAt = time.Now().UTC()
		}
	}

	rawRef, err := marshalTargetRef(targetRef)
	if err != nil {
		return "", fmt.Errorf("%w: marshal target_ref: %v", ErrInvalidJobParams, err)
	}

	var jobID string
	err = tx.QueryRow(ctx,
		`INSERT INTO ops.workspace_job (workspace_id, kind, target_ref, run_at)
		 VALUES ($1, $2, $3::jsonb, $4)
		 RETURNING id::text`,
		workspaceID, string(kind), string(rawRef), runAt.UTC(),
	).Scan(&jobID)
	if err != nil {
		return "", fmt.Errorf("queue: enqueue workspace job: %w", err)
	}

	// Hint-only notification (workspace ID only; zero payload per ADR-008).
	if _, err := tx.Exec(ctx, `SELECT pg_notify($1, $2)`, NotifyChannelWorkspaceJob, workspaceID); err != nil {
		return "", fmt.Errorf("queue: notify workspace job: %w", err)
	}
	return jobID, nil
}

// EnqueueWorkspaceJobDeduped enqueues a workspace job only if no unfinished job with the same
// (workspace_id, kind, dedupe_key) already exists in ops.workspace_job.
// Returns (jobID, true, nil) if newly enqueued, or (existingID, false, nil) if deduplicated.
func (q *PGQueue) EnqueueWorkspaceJobDeduped(
	ctx context.Context,
	tx pgx.Tx,
	workspaceID string,
	kind WorkspaceJobKind,
	dedupeKey string,
	targetRef map[string]any,
	runAt time.Time,
) (jobID string, created bool, err error) {
	if tx == nil {
		return "", false, ErrNilQueue
	}
	if strings.TrimSpace(workspaceID) == "" || !kind.Valid() || strings.TrimSpace(dedupeKey) == "" {
		return "", false, fmt.Errorf("%w: workspace_id, kind, and dedupe_key are required", ErrInvalidJobParams)
	}

	var existingID string
	err = tx.QueryRow(ctx,
		`SELECT id::text
		 FROM ops.workspace_job
		 WHERE workspace_id = $1
		   AND kind = $2
		   AND finished_at IS NULL
		   AND target_ref->>'dedupe_key' = $3
		 LIMIT 1`,
		workspaceID, string(kind), dedupeKey,
	).Scan(&existingID)
	if err == nil && existingID != "" {
		return existingID, false, nil
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", false, fmt.Errorf("queue: dedupe check: %w", err)
	}

	merged := make(map[string]any, len(targetRef)+1)
	for k, v := range targetRef {
		merged[k] = v
	}
	merged["dedupe_key"] = dedupeKey

	newID, err := q.EnqueueWorkspaceJob(ctx, tx, workspaceID, kind, merged, runAt)
	if err != nil {
		return "", false, err
	}
	return newID, true, nil
}

// ClaimWorkspaceJob atomically claims one runnable workspace job using FOR UPDATE SKIP LOCKED,
// sets a 30-second (or configured) lease, and increments lease_generation.
// Only accesses columns granted to the least-privilege queue_picker role (never reads target_ref).
func (q *PGQueue) ClaimWorkspaceJob(ctx context.Context, leaseOwner string, kinds ...WorkspaceJobKind) (*WorkspaceJob, error) {
	if q == nil || q.db == nil {
		return nil, ErrNilQueue
	}
	if strings.TrimSpace(leaseOwner) == "" {
		return nil, fmt.Errorf("%w: lease_owner is required", ErrInvalidJobParams)
	}

	var kindFilter []string
	if len(kinds) > 0 {
		kindFilter = make([]string, len(kinds))
		for i, k := range kinds {
			if !k.Valid() {
				return nil, fmt.Errorf("%w: invalid kind %q", ErrInvalidJobParams, k)
			}
			kindFilter[i] = string(k)
		}
	}

	now := q.now().UTC()
	expiresAt := now.Add(q.leaseDuration)

	var job WorkspaceJob
	var kindStr string
	err := q.db.QueryRow(ctx,
		`WITH next_job AS (
		   SELECT workspace_id, id
		   FROM ops.workspace_job
		   WHERE finished_at IS NULL
		     AND run_at <= $1
		     AND (lease_expires_at IS NULL OR lease_expires_at <= $1)
		     AND ($2::text[] IS NULL OR kind = ANY($2))
		   ORDER BY run_at ASC, id ASC
		   FOR UPDATE SKIP LOCKED
		   LIMIT 1
		 )
		 UPDATE ops.workspace_job j
		 SET lease_owner = $3,
		     lease_expires_at = $4,
		     lease_generation = j.lease_generation + 1
		 FROM next_job
		 WHERE j.workspace_id = next_job.workspace_id
		   AND j.id = next_job.id
		 RETURNING j.id::text, j.workspace_id::text, j.kind, j.run_at, j.lease_owner, j.lease_expires_at, j.lease_generation, j.attempts`,
		now, kindFilter, leaseOwner, expiresAt,
	).Scan(
		&job.ID,
		&job.WorkspaceID,
		&kindStr,
		&job.RunAt,
		&job.LeaseOwner,
		&job.LeaseExpiresAt,
		&job.LeaseGeneration,
		&job.Attempts,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNoJobAvailable
		}
		return nil, fmt.Errorf("queue: claim workspace job: %w", err)
	}
	job.Kind = WorkspaceJobKind(kindStr)
	return &job, nil
}

// RenewLease extends the active lease by leaseDuration using (lease_owner, lease_generation) fencing.
// Returns ErrLeaseLost if another worker has reclaimed the job or it was already finished (QA-21).
func (q *PGQueue) RenewLease(ctx context.Context, workspaceID, jobID, leaseOwner string, leaseGeneration int64) (time.Time, error) {
	if q == nil || q.db == nil {
		return time.Time{}, ErrNilQueue
	}
	if strings.TrimSpace(workspaceID) == "" || strings.TrimSpace(jobID) == "" || strings.TrimSpace(leaseOwner) == "" || leaseGeneration <= 0 {
		return time.Time{}, fmt.Errorf("%w: invalid lease renewal identifiers", ErrInvalidJobParams)
	}

	newExpiry := q.now().UTC().Add(q.leaseDuration)
	tag, err := q.db.Exec(ctx,
		`UPDATE ops.workspace_job
		 SET lease_expires_at = $1
		 WHERE workspace_id = $2
		   AND id = $3
		   AND lease_owner = $4
		   AND lease_generation = $5
		   AND finished_at IS NULL`,
		newExpiry, workspaceID, jobID, leaseOwner, leaseGeneration,
	)
	if err != nil {
		return time.Time{}, fmt.Errorf("queue: renew lease: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return time.Time{}, ErrLeaseLost
	}
	return newExpiry, nil
}

// CompleteJob marks a leased job as finished inside a workspace-scoped transaction and clears
// both lease_owner and lease_expires_at atomically (satisfying workspace_job_ck2).
func (q *PGQueue) CompleteJob(ctx context.Context, tx pgx.Tx, workspaceID, jobID, leaseOwner string, leaseGeneration int64) error {
	if tx == nil {
		return ErrNilQueue
	}
	if strings.TrimSpace(workspaceID) == "" || strings.TrimSpace(jobID) == "" || strings.TrimSpace(leaseOwner) == "" || leaseGeneration <= 0 {
		return fmt.Errorf("%w: invalid complete job identifiers", ErrInvalidJobParams)
	}

	finishedAt := q.clockNow()
	tag, err := tx.Exec(ctx,
		`UPDATE ops.workspace_job
		 SET finished_at = $1,
		     lease_owner = NULL,
		     lease_expires_at = NULL
		 WHERE workspace_id = $2
		   AND id = $3
		   AND lease_owner = $4
		   AND lease_generation = $5
		   AND finished_at IS NULL`,
		finishedAt, workspaceID, jobID, leaseOwner, leaseGeneration,
	)
	if err != nil {
		return fmt.Errorf("queue: complete job: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrLeaseLost
	}
	return nil
}

// FailJob records a failed attempt under lease fencing. If nextAttempts >= maxAttempts,
// the job is marked finished (dead-lettered); otherwise its lease is released and run_at
// is rescheduled with exponential backoff capped at MaxBackoff (5m).
func (q *PGQueue) FailJob(
	ctx context.Context,
	tx pgx.Tx,
	workspaceID, jobID, leaseOwner string,
	leaseGeneration int64,
	currentAttempts int64,
) (nextRunAt time.Time, deadLettered bool, err error) {
	if tx == nil {
		return time.Time{}, false, ErrNilQueue
	}
	if strings.TrimSpace(workspaceID) == "" || strings.TrimSpace(jobID) == "" || strings.TrimSpace(leaseOwner) == "" || leaseGeneration <= 0 || currentAttempts < 0 {
		return time.Time{}, false, fmt.Errorf("%w: invalid fail job identifiers", ErrInvalidJobParams)
	}

	maxAttempts := DefaultMaxAttempts
	if q != nil && q.maxAttempts > 0 {
		maxAttempts = q.maxAttempts
	}
	now := q.clockNow()
	nextAttempts := currentAttempts + 1

	if nextAttempts >= maxAttempts {
		tag, execErr := tx.Exec(ctx,
			`UPDATE ops.workspace_job
			 SET attempts = $1,
			     finished_at = $2,
			     lease_owner = NULL,
			     lease_expires_at = NULL
			 WHERE workspace_id = $3
			   AND id = $4
			   AND lease_owner = $5
			   AND lease_generation = $6
			   AND finished_at IS NULL`,
			nextAttempts, now, workspaceID, jobID, leaseOwner, leaseGeneration,
		)
		if execErr != nil {
			return time.Time{}, false, fmt.Errorf("queue: dead-letter job: %w", execErr)
		}
		if tag.RowsAffected() == 0 {
			return time.Time{}, false, ErrLeaseLost
		}
		return time.Time{}, true, nil
	}

	nextRunAt = now.Add(BackoffDuration(nextAttempts))
	tag, execErr := tx.Exec(ctx,
		`UPDATE ops.workspace_job
		 SET attempts = $1,
		     run_at = $2,
		     lease_owner = NULL,
		     lease_expires_at = NULL
		 WHERE workspace_id = $3
		   AND id = $4
		   AND lease_owner = $5
		   AND lease_generation = $6
		   AND finished_at IS NULL`,
		nextAttempts, nextRunAt, workspaceID, jobID, leaseOwner, leaseGeneration,
	)
	if execErr != nil {
		return time.Time{}, false, fmt.Errorf("queue: retry schedule job: %w", execErr)
	}
	if tag.RowsAffected() == 0 {
		return time.Time{}, false, ErrLeaseLost
	}
	return nextRunAt, false, nil
}

// BackoffDuration computes min(MaxBackoff, 2^attempts * 1s) per ADR-003 / F-307.
func BackoffDuration(attempts int64) time.Duration {
	if attempts <= 0 {
		return time.Second
	}
	if attempts >= 10 {
		return MaxBackoff
	}
	d := time.Duration(1<<uint(attempts)) * time.Second
	if d > MaxBackoff {
		return MaxBackoff
	}
	return d
}

// ScheduleDedupeKey returns the deterministic idempotency key for a scheduled trigger fire (QA-22).
func ScheduleDedupeKey(triggerID string, scheduledAt time.Time) string {
	return "sched:" + strings.TrimSpace(triggerID) + ":" + scheduledAt.UTC().Truncate(time.Minute).Format(time.RFC3339)
}

// DedupeGate provides an in-process concurrency-safe idempotency gate for scheduled fire keys.
type DedupeGate struct {
	mu   sync.Mutex
	seen map[string]struct{}
}

// NewDedupeGate returns an empty DedupeGate.
func NewDedupeGate() *DedupeGate {
	return &DedupeGate{seen: make(map[string]struct{})}
}

// TryAcquire marks key as claimed and returns true only for the first caller.
func (g *DedupeGate) TryAcquire(key string) bool {
	if strings.TrimSpace(key) == "" {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, exists := g.seen[key]; exists {
		return false
	}
	g.seen[key] = struct{}{}
	return true
}

func (q *PGQueue) clockNow() time.Time {
	if q != nil && q.now != nil {
		return q.now().UTC()
	}
	return time.Now().UTC()
}

func marshalTargetRef(targetRef any) ([]byte, error) {
	if targetRef == nil {
		return []byte("{}"), nil
	}
	if raw, ok := targetRef.(json.RawMessage); ok {
		if len(raw) == 0 {
			return []byte("{}"), nil
		}
		if !json.Valid(raw) {
			return nil, errors.New("invalid json.RawMessage")
		}
		return raw, nil
	}
	return json.Marshal(targetRef)
}
