// SPDX-License-Identifier: AGPL-3.0-only
// Guard isolated persistence (F-405, 001_guard.sql, ADR-015, TC-307-8):
// Persists encrypted Run-scoped D-53 pseudonym mappings and D-55 cumulative
// exfiltration states into Guard's dedicated PostgreSQL DB (or isolated local
// Guard data directory in dev mode), plus sanitized Security Center events.
// Plaintext DEKs and raw PII NEVER leave encrypted envelopes.
package guard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/lib/dal"
	"github.com/0xmhha/duckduck/internal/roles/guard/internal/pseudonym"
	"github.com/jackc/pgx/v5"
)

// guardPGBackingStore persists D-53 (guard.pseudonym_mapping) and D-55 (guard.run_accumulation)
// inside Guard's dedicated PostgreSQL 17+ database enforced by ENABLE + FORCE RLS (001_guard.sql).
type guardPGBackingStore struct {
	db *dal.DB
}

func newGuardPGBackingStore(db *dal.DB) *guardPGBackingStore {
	return &guardPGBackingStore{db: db}
}

// verifyGuardDB ensures the dedicated Guard DB is reachable and has its bundled editions seeded.
func verifyGuardDB(ctx context.Context, db *dal.DB) error {
	if db == nil {
		return nil
	}
	return db.WithInstallationTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var policyEdition, ruleEdition int64
		if err := tx.QueryRow(ctx, "SELECT COALESCE(MAX(edition), 0) FROM guard.safety_policy_edition").Scan(&policyEdition); err != nil {
			return fmt.Errorf("guard: verify guard.safety_policy_edition: %w", err)
		}
		if err := tx.QueryRow(ctx, "SELECT COALESCE(MAX(edition), 0) FROM guard.detection_rule_edition").Scan(&ruleEdition); err != nil {
			return fmt.Errorf("guard: verify guard.detection_rule_edition: %w", err)
		}
		if policyEdition < 1 || ruleEdition < 1 {
			return fmt.Errorf("guard: Guard DB missing seeded v1 editions (policy=%d, rules=%d)", policyEdition, ruleEdition)
		}
		return nil
	})
}

func (p *guardPGBackingStore) SaveRunState(ctx context.Context, blob pseudonym.PersistedRunBlob) error {
	if p == nil || p.db == nil {
		return nil
	}
	if err := dal.ValidateUUID(blob.WorkspaceID); err != nil {
		return nil
	}
	if err := dal.ValidateUUID(blob.RunID); err != nil {
		return nil
	}
	return p.db.WithWorkspaceTx(ctx, blob.WorkspaceID, func(ctx context.Context, tx pgx.Tx) error {
		if len(blob.PseudonymBody) > 0 {
			if _, err := tx.Exec(ctx,
				"DELETE FROM guard.pseudonym_mapping WHERE workspace_id = $1 AND run_id = $2",
				blob.WorkspaceID, blob.RunID,
			); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO guard.pseudonym_mapping (
					workspace_id, run_id, grade, provenance, suspicion, wrapped_dek, key_version, body
				) VALUES ($1, $2, 'D-C3', ARRAY['owner']::text[], $3, $4, $5, $6)`,
				blob.WorkspaceID, blob.RunID, blob.Tainted, blob.WrappedDEK, blob.KeyVersion, blob.PseudonymBody,
			); err != nil {
				return err
			}
		}
		if len(blob.AccumBody) > 0 {
			if _, err := tx.Exec(ctx, `
				INSERT INTO guard.run_accumulation (
					workspace_id, run_id, grade, provenance, suspicion, wrapped_dek, key_version, body
				) VALUES ($1, $2, 'D-C3', ARRAY['platform']::text[], $3, $4, $5, $6)
				ON CONFLICT (workspace_id, run_id) DO UPDATE SET
					suspicion = EXCLUDED.suspicion,
					wrapped_dek = EXCLUDED.wrapped_dek,
					key_version = EXCLUDED.key_version,
					body = EXCLUDED.body`,
				blob.WorkspaceID, blob.RunID, blob.Tainted, blob.WrappedDEK, blob.KeyVersion, blob.AccumBody,
			); err != nil {
				return err
			}
		}
		return nil
	})
}

func (p *guardPGBackingStore) LoadRunState(ctx context.Context, workspaceID, runID string) (*pseudonym.PersistedRunBlob, error) {
	if p == nil || p.db == nil {
		return nil, nil
	}
	if err := dal.ValidateUUID(workspaceID); err != nil {
		return nil, nil
	}
	if err := dal.ValidateUUID(runID); err != nil {
		return nil, nil
	}
	var blob pseudonym.PersistedRunBlob
	found := false
	err := p.db.WithWorkspaceTx(ctx, workspaceID, func(ctx context.Context, tx pgx.Tx) error {
		var rowWs string
		var tainted bool
		var wrapped []byte
		var keyVer int
		var body []byte
		qErr := tx.QueryRow(ctx, `
			SELECT workspace_id::text, suspicion, wrapped_dek, key_version, body
			FROM guard.pseudonym_mapping
			WHERE workspace_id = $1 AND run_id = $2
			ORDER BY created_at DESC LIMIT 1`,
			workspaceID, runID,
		).Scan(&rowWs, &tainted, &wrapped, &keyVer, &body)
		if qErr == nil {
			if err := dal.AssertWorkspaceRow(workspaceID, rowWs); err != nil {
				return err
			}
			found = true
			blob.WorkspaceID = rowWs
			blob.RunID = runID
			blob.Tainted = tainted
			blob.WrappedDEK = wrapped
			blob.KeyVersion = keyVer
			blob.PseudonymBody = body
		} else if !errors.Is(qErr, pgx.ErrNoRows) {
			return qErr
		}

		var aRowWs string
		var aTainted bool
		var aWrapped []byte
		var aKeyVer int
		var aBody []byte
		aErr := tx.QueryRow(ctx, `
			SELECT workspace_id::text, suspicion, wrapped_dek, key_version, body
			FROM guard.run_accumulation
			WHERE workspace_id = $1 AND run_id = $2`,
			workspaceID, runID,
		).Scan(&aRowWs, &aTainted, &aWrapped, &aKeyVer, &aBody)
		if aErr == nil {
			if err := dal.AssertWorkspaceRow(workspaceID, aRowWs); err != nil {
				return err
			}
			found = true
			blob.WorkspaceID = aRowWs
			blob.RunID = runID
			blob.Tainted = blob.Tainted || aTainted
			if len(blob.WrappedDEK) == 0 {
				blob.WrappedDEK = aWrapped
				blob.KeyVersion = aKeyVer
			}
			blob.AccumBody = aBody
		} else if !errors.Is(aErr, pgx.ErrNoRows) {
			return aErr
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, nil
	}
	return &blob, nil
}

func (p *guardPGBackingStore) DeleteRunState(ctx context.Context, workspaceID, runID string) error {
	if p == nil || p.db == nil {
		return nil
	}
	if err := dal.ValidateUUID(workspaceID); err != nil {
		return nil
	}
	if err := dal.ValidateUUID(runID); err != nil {
		return nil
	}
	return p.db.WithWorkspaceTx(ctx, workspaceID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx,
			"DELETE FROM guard.pseudonym_mapping WHERE workspace_id = $1 AND run_id = $2",
			workspaceID, runID,
		); err != nil {
			return err
		}
		_, err := tx.Exec(ctx,
			"DELETE FROM guard.run_accumulation WHERE workspace_id = $1 AND run_id = $2",
			workspaceID, runID,
		)
		return err
	})
}

// guardFileBackingStore persists encrypted D-53/D-55 blobs (protected by keys Zone 2 Run key)
// into Guard's isolated local directory when no external Guard PG DB is configured (F-405).
type guardFileBackingStore struct {
	runsDir string
}

func newGuardFileBackingStore(dataDir string) *guardFileBackingStore {
	return &guardFileBackingStore{runsDir: filepath.Join(dataDir, "runs")}
}

func (f *guardFileBackingStore) pathFor(workspaceID, runID string) string {
	sum := sha256.Sum256([]byte(workspaceID + "\x00" + runID))
	return filepath.Join(f.runsDir, hex.EncodeToString(sum[:])+".enc")
}

func (f *guardFileBackingStore) SaveRunState(_ context.Context, blob pseudonym.PersistedRunBlob) error {
	if f == nil || f.runsDir == "" {
		return nil
	}
	if err := os.MkdirAll(f.runsDir, 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(blob)
	if err != nil {
		return err
	}
	target := f.pathFor(blob.WorkspaceID, blob.RunID)
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, target)
}

func (f *guardFileBackingStore) LoadRunState(_ context.Context, workspaceID, runID string) (*pseudonym.PersistedRunBlob, error) {
	if f == nil || f.runsDir == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(f.pathFor(workspaceID, runID))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var blob pseudonym.PersistedRunBlob
	if err := json.Unmarshal(raw, &blob); err != nil {
		return nil, err
	}
	if blob.WorkspaceID != workspaceID || blob.RunID != runID {
		return nil, dal.ErrWorkspaceBoundaryViolation
	}
	return &blob, nil
}

func (f *guardFileBackingStore) DeleteRunState(_ context.Context, workspaceID, runID string) error {
	if f == nil || f.runsDir == "" {
		return nil
	}
	err := os.Remove(f.pathFor(workspaceID, runID))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// --- Sanitized Guard Events Persistence (Security Center, zero raw PII/secrets) ---

type persistedGuardEvents struct {
	Seq    uint64                  `json:"seq"`
	Events []rpc.GuardEventSummary `json:"events"`
}

func (s *Server) loadPersistedEvents() error {
	if s.eventsPath == "" {
		return nil
	}
	raw, err := os.ReadFile(s.eventsPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var snap persistedGuardEvents
	if err := json.Unmarshal(raw, &snap); err != nil {
		return fmt.Errorf("guard: parse persisted events: %w", err)
	}
	s.eventsMu.Lock()
	if len(snap.Events) > s.maxEvents {
		snap.Events = snap.Events[len(snap.Events)-s.maxEvents:]
	}
	s.events = append(s.events[:0], snap.Events...)
	s.eventsMu.Unlock()
	if snap.Seq > 0 {
		s.eventSeq.Store(snap.Seq)
	}
	return nil
}

func (s *Server) persistEventsLocked() {
	if s.eventsPath == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(s.eventsPath), 0o700); err != nil {
		return
	}
	snap := persistedGuardEvents{
		Seq:    s.eventSeq.Load(),
		Events: s.events,
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		return
	}
	tmp := s.eventsPath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, s.eventsPath)
}
