// SPDX-License-Identifier: AGPL-3.0-only
// Package core PostgreSQL 17+ FORCE RLS DAL adapter, F-809 workspace boundary
// enforcement (DP-23, TC-809-1..TC-809-7), and F-306 D-C3 30-day side-column store (E-118).
//
// Security invariant (archcheck AC-04):
//   - NEVER references `ddk.*` or `set_config` directly; ALL PostgreSQL access goes
//     exclusively through internal/lib/dal fail-closed transaction wrappers.
package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/lib/dal"
	"github.com/0xmhha/duckduck/internal/lib/envelope"
	"github.com/0xmhha/duckduck/internal/roles/core/internal/audit"
	"github.com/jackc/pgx/v5"
)

// DefaultC3SideTTL is the F-306 / OD-109 / OD-162 30-day retention window for D-C3 side-column values (E-118).
const DefaultC3SideTTL = 30 * 24 * time.Hour

// C3SideValue represents a D-C3 sensitive value stored out-of-line in app.c3_side_value (E-118)
// with an independent 30-day physical deletion deadline while its parent Run/Step record keeps a placeholder.
type C3SideValue struct {
	ID          string    `json:"id"`
	WorkspaceID string    `json:"workspace_id"`
	OwnerKind   string    `json:"owner_kind"` // "run" | "run_step" | "tool_call"
	OwnerID     string    `json:"owner_id"`
	FieldName   string    `json:"field_name,omitempty"`
	Value       string    `json:"value"`
	CreatedAt   time.Time `json:"created_at"`
	DeleteAfter time.Time `json:"delete_after"`
}

// EnforceWorkspaceKey namespaces cache keys, index names, file paths, queues, and memory keys
// with workspaceID at the front and fails closed when workspaceID is empty (F-809 MUST 1 & 3, TC-809-1).
func EnforceWorkspaceKey(workspaceID, namespace, key string) (string, error) {
	ws := strings.TrimSpace(workspaceID)
	ns := strings.TrimSpace(namespace)
	k := strings.TrimSpace(key)
	if ws == "" || strings.ContainsAny(ws, "/\\|:") {
		return "", fmt.Errorf("%w: workspace_id is required for namespaced key", dal.ErrMissingContext)
	}
	if ns == "" || k == "" {
		return "", fmt.Errorf("%w: namespace and key are required", dal.ErrMissingContext)
	}
	return ws + ":" + ns + ":" + k, nil
}

// ValidateBackgroundJobContext enforces F-809 AC-809-3: background jobs missing a workspace
// context are immediately dropped and a sanitized workspace_boundary_violation audit event is recorded.
func (s *Server) ValidateBackgroundJobContext(ctx context.Context, workspaceID, jobKind string) error {
	if strings.TrimSpace(workspaceID) != "" {
		return nil
	}
	_, _ = s.auditSvc.Append(ctx, audit.AppendInput{
		EventKind:  "workspace_boundary_violation",
		ChainScope: audit.ScopePlatform,
		ActorKind:  "system",
		TargetRefs: []string{"job:" + strings.TrimSpace(jobKind)},
		Result:     "denied",
	})
	return fmt.Errorf("%w: background job %q missing workspace_id (AC-809-3)", dal.ErrMissingContext, jobKind)
}

// VerifyWorkspaceRow applies DP-23 / F-809 MUST 4 defense-in-depth verification on a storage row.
// If actualWsID does not match expectedWsID, it records a sanitized workspace_boundary_violation
// audit event (with ZERO leaked row data, F-809 MUST NOT 3) and returns dal.ErrWorkspaceBoundaryViolation.
func (s *Server) VerifyWorkspaceRow(ctx context.Context, expectedWsID, actualWsID, resourceKind string) error {
	if err := dal.AssertWorkspaceRow(expectedWsID, actualWsID); err != nil {
		scope := audit.ScopeWorkspace
		auditWs := expectedWsID
		if strings.TrimSpace(auditWs) == "" {
			scope = audit.ScopePlatform
		}
		_, _ = s.auditSvc.Append(ctx, audit.AppendInput{
			EventKind:   "workspace_boundary_violation",
			ChainScope:  scope,
			WorkspaceID: auditWs,
			ActorKind:   "system",
			TargetRefs:  []string{"resource:" + strings.TrimSpace(resourceKind)},
			Result:      "denied",
		})
		return err
	}
	return nil
}

// --- PostgreSQL 17+ FORCE RLS Sync & Query Layer (F-809, CP-05) ---

func (s *Server) wrapAndEncryptPG(ctx context.Context, scope rpc.KeyScope, scopeID, table, recordID string, payload any) (wrappedDEK []byte, keyVer int, body []byte, err error) {
	dek, err := envelope.GenerateDEK()
	if err != nil {
		return nil, 0, nil, err
	}
	defer clear(dek)

	scopeType := string(scope)
	if scope == rpc.KeyScopeInstall {
		scopeType = "installation"
	}
	body, err = envelope.EncryptBody(table, scopeType, scopeID, recordID, dek, payload)
	if err != nil {
		return nil, 0, nil, err
	}

	if s.keysClient != nil {
		resp, wrapErr := s.keysClient.WrapDEK(ctx, rpc.WrapDEKReq{
			Scope:        scope,
			ScopeID:      scopeID,
			Table:        table,
			RecordID:     recordID,
			PlaintextDEK: dek,
		})
		if wrapErr != nil {
			return nil, 0, nil, fmt.Errorf("core pg: wrap DEK (%s/%s): %w", table, recordID, wrapErr)
		}
		return resp.WrappedDEK, resp.KeyVersion, body, nil
	}

	// Standalone unit test fallback without keys role: wrap DEK with snapshotDEK.
	wrapped, err := envelope.EncryptBody(table+".dek", scopeType, scopeID, recordID, s.snapshotDEK, dek)
	if err != nil {
		return nil, 0, nil, err
	}
	return wrapped, 1, body, nil
}

func (s *Server) unwrapAndDecryptPG(ctx context.Context, scope rpc.KeyScope, scopeID, table, recordID string, wrappedDEK []byte, keyVer int, body []byte, out any) error {
	scopeType := string(scope)
	if scope == rpc.KeyScopeInstall {
		scopeType = "installation"
	}
	var dek []byte
	if s.keysClient != nil {
		resp, err := s.keysClient.UnwrapDEK(ctx, rpc.UnwrapDEKReq{
			Scope:      scope,
			ScopeID:    scopeID,
			Table:      table,
			RecordID:   recordID,
			WrappedDEK: wrappedDEK,
			KeyVersion: keyVer,
		})
		if err != nil {
			return fmt.Errorf("core pg: unwrap DEK (%s/%s): %w", table, recordID, err)
		}
		dek = resp.PlaintextDEK
	} else {
		if err := envelope.DecryptBody(table+".dek", scopeType, scopeID, recordID, s.snapshotDEK, wrappedDEK, &dek); err != nil {
			return err
		}
	}
	defer clear(dek)
	return envelope.DecryptBody(table, scopeType, scopeID, recordID, dek, body, out)
}

// syncWorkspaceToPG persists a workspace's core tables (app.workspace, app.workspace_member,
// app.agent, app.external_connection, app.trigger_config, app.c3_side_value) into PostgreSQL 17+
// strictly inside dal.WithWorkspaceTx (FORCE RLS).
func (s *Server) syncWorkspaceToPG(ctx context.Context, wsID string, snap *workspacePersistedState) error {
	if s.db == nil || snap == nil || snap.Workspace == nil {
		return nil
	}
	if err := dal.ValidateUUID(wsID); err != nil {
		return fmt.Errorf("core pg: invalid workspace UUID %q: %w", wsID, err)
	}

	wsWrapped, wsVer, wsBody, err := s.wrapAndEncryptPG(ctx, rpc.KeyScopeWorkspace, wsID, "app.workspace", wsID, snap)
	if err != nil {
		return err
	}
	status := snap.Workspace.Status
	if status != "deleting" {
		status = "active"
	}

	type agentRow struct {
		id      string
		wrapped []byte
		ver     int
		body    []byte
	}
	agentRows := make([]agentRow, 0, len(snap.Agents))
	for _, ag := range snap.Agents {
		if ag == nil || dal.ValidateUUID(ag.ID) != nil {
			continue
		}
		w, v, b, wErr := s.wrapAndEncryptPG(ctx, rpc.KeyScopeWorkspace, wsID, "app.agent", ag.ID, ag)
		if wErr != nil {
			return wErr
		}
		agentRows = append(agentRows, agentRow{id: ag.ID, wrapped: w, ver: v, body: b})
	}

	type connRow struct {
		id      string
		wrapped []byte
		ver     int
		body    []byte
	}
	connRows := make([]connRow, 0, len(snap.Connections))
	for _, c := range snap.Connections {
		if c == nil || dal.ValidateUUID(c.ID) != nil {
			continue
		}
		w, v, b, wErr := s.wrapAndEncryptPG(ctx, rpc.KeyScopeWorkspace, wsID, "app.external_connection", c.ID, c)
		if wErr != nil {
			return wErr
		}
		connRows = append(connRows, connRow{id: c.ID, wrapped: w, ver: v, body: b})
	}

	type sideRow struct {
		sv      C3SideValue
		wrapped []byte
		ver     int
		body    []byte
	}
	sideRows := make([]sideRow, 0, len(snap.C3SideValues))
	for _, sv := range snap.C3SideValues {
		if dal.ValidateUUID(sv.ID) != nil || dal.ValidateUUID(sv.OwnerID) != nil {
			continue
		}
		w, v, b, wErr := s.wrapAndEncryptPG(ctx, rpc.KeyScopeDC3Field, wsID, "app.c3_side_value", sv.ID, sv)
		if wErr != nil {
			return wErr
		}
		sideRows = append(sideRows, sideRow{sv: sv, wrapped: w, ver: v, body: b})
	}

	type brainRow struct {
		id         string
		agentID    string
		num        int
		sourceHash []byte
		wrapped    []byte
		ver        int
		body       []byte
	}
	brainRows := make([]brainRow, 0)
	for agID, vers := range snap.Brain.ByAgent {
		if dal.ValidateUUID(agID) != nil {
			continue
		}
		for _, v := range vers {
			if v == nil || dal.ValidateUUID(v.ID) != nil {
				continue
			}
			sh, decErr := hex.DecodeString(v.SHA256)
			if decErr != nil || len(sh) != 32 {
				sum := sha256.Sum256([]byte(v.ID + ":" + v.SHA256))
				sh = sum[:]
			}
			w, kv, b, wErr := s.wrapAndEncryptPG(ctx, rpc.KeyScopeWorkspace, wsID, "app.brain_version", v.ID, v)
			if wErr != nil {
				return wErr
			}
			brainRows = append(brainRows, brainRow{
				id:         v.ID,
				agentID:    agID,
				num:        v.VersionNumber,
				sourceHash: sh,
				wrapped:    w,
				ver:        kv,
				body:       b,
			})
		}
	}

	type revRow struct {
		id             string
		agentID        string
		num            int
		brainVersionID string
		contentHash    []byte
		asmWrapped     []byte
		asmVer         int
		asmBody        []byte
		revWrapped     []byte
		revVer         int
		revBody        []byte
	}
	revRows := make([]revRow, 0)
	for _, ag := range snap.Agents {
		if ag == nil || dal.ValidateUUID(ag.ID) != nil {
			continue
		}
		for _, rv := range ag.Revisions {
			if dal.ValidateUUID(rv.ID) != nil || dal.ValidateUUID(rv.BrainVersionID) != nil {
				continue
			}
			ch, decErr := hex.DecodeString(rv.ContentHash)
			if decErr != nil || len(ch) != 32 {
				sum := sha256.Sum256([]byte(rv.ID + ":" + rv.ContentHash))
				ch = sum[:]
			}
			aw, av, ab, aErr := s.wrapAndEncryptPG(ctx, rpc.KeyScopeWorkspace, wsID, "app.assembly", rv.ID, rv.Blocks)
			if aErr != nil {
				return aErr
			}
			rw, rver, rb, rErr := s.wrapAndEncryptPG(ctx, rpc.KeyScopeWorkspace, wsID, "app.agent_revision", rv.ID, rv)
			if rErr != nil {
				return rErr
			}
			revRows = append(revRows, revRow{
				id:             rv.ID,
				agentID:        ag.ID,
				num:            rv.RevisionNumber,
				brainVersionID: rv.BrainVersionID,
				contentHash:    ch,
				asmWrapped:     aw,
				asmVer:         av,
				asmBody:        ab,
				revWrapped:     rw,
				revVer:         rver,
				revBody:        rb,
			})
		}
	}

	return s.db.WithWorkspaceTx(ctx, wsID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO app.workspace (id, status, grade, provenance, wrapped_dek, key_version, body)
			VALUES ($1, $2, 'D-C1', ARRAY['owner']::text[], $3, $4, $5)
			ON CONFLICT (id) DO UPDATE SET
				status = EXCLUDED.status,
				wrapped_dek = EXCLUDED.wrapped_dek,
				key_version = EXCLUDED.key_version,
				body = EXCLUDED.body`,
			wsID, status, wsWrapped, wsVer, wsBody,
		); err != nil {
			return fmt.Errorf("upsert app.workspace: %w", err)
		}

		for _, m := range snap.Memberships {
			if dal.ValidateUUID(m.AccountID) != nil {
				continue
			}
			mWrapped, mVer, mBody, mErr := s.wrapAndEncryptPG(ctx, rpc.KeyScopeWorkspace, wsID, "app.workspace_member", m.AccountID, m)
			if mErr != nil {
				return mErr
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO app.workspace_member (workspace_id, account_id, grade, provenance, wrapped_dek, key_version, body)
				VALUES ($1, $2, 'D-C1', ARRAY['owner']::text[], $3, $4, $5)
				ON CONFLICT (workspace_id, account_id) DO UPDATE SET
					wrapped_dek = EXCLUDED.wrapped_dek,
					key_version = EXCLUDED.key_version,
					body = EXCLUDED.body`,
				wsID, m.AccountID, mWrapped, mVer, mBody,
			); err != nil {
				return fmt.Errorf("upsert app.workspace_member: %w", err)
			}
		}

		for _, ar := range agentRows {
			if _, err := tx.Exec(ctx, `
				INSERT INTO app.agent (id, workspace_id, grade, provenance, wrapped_dek, key_version, body)
				VALUES ($1, $2, 'D-C1', ARRAY['owner']::text[], $3, $4, $5)
				ON CONFLICT (workspace_id, id) DO UPDATE SET
					wrapped_dek = EXCLUDED.wrapped_dek,
					key_version = EXCLUDED.key_version,
					body = EXCLUDED.body`,
				ar.id, wsID, ar.wrapped, ar.ver, ar.body,
			); err != nil {
				return fmt.Errorf("upsert app.agent: %w", err)
			}
		}

		for _, br := range brainRows {
			if _, err := tx.Exec(ctx, `
				INSERT INTO app.brain_version (id, workspace_id, agent_id, number, source_hash, grade, provenance, wrapped_dek, key_version, body)
				VALUES ($1, $2, $3, $4, $5, 'D-C2', ARRAY['owner']::text[], $6, $7, $8)
				ON CONFLICT (workspace_id, id) DO UPDATE SET
					wrapped_dek = EXCLUDED.wrapped_dek,
					key_version = EXCLUDED.key_version,
					body = EXCLUDED.body`,
				br.id, wsID, br.agentID, br.num, br.sourceHash, br.wrapped, br.ver, br.body,
			); err != nil {
				return fmt.Errorf("upsert app.brain_version: %w", err)
			}
		}

		if len(revRows) > 0 {
			var slotEditionID string
			if err := tx.QueryRow(ctx, `SELECT id::text FROM platform.kind_slot_table ORDER BY edition DESC LIMIT 1`).Scan(&slotEditionID); err == nil && slotEditionID != "" {
				for _, rr := range revRows {
					if _, err := tx.Exec(ctx, `
						INSERT INTO app.assembly (id, workspace_id, agent_id, slot_table_edition_id, content_hash, grade, provenance, wrapped_dek, key_version, body)
						VALUES ($1, $2, $3, $4, $5, 'D-C1', ARRAY['owner']::text[], $6, $7, $8)
						ON CONFLICT (workspace_id, id) DO NOTHING`,
						rr.id, wsID, rr.agentID, slotEditionID, rr.contentHash, rr.asmWrapped, rr.asmVer, rr.asmBody,
					); err != nil {
						return fmt.Errorf("insert app.assembly: %w", err)
					}
					if _, err := tx.Exec(ctx, `
						INSERT INTO app.agent_revision (id, workspace_id, agent_id, number, assembly_id, brain_version_id, slot_table_edition_id, grade, provenance, wrapped_dek, key_version, body)
						VALUES ($1, $2, $3, $4, $1, $5, $6, 'D-C1', ARRAY['owner']::text[], $7, $8, $9)
						ON CONFLICT (workspace_id, id) DO NOTHING`,
						rr.id, wsID, rr.agentID, rr.num, rr.brainVersionID, slotEditionID, rr.revWrapped, rr.revVer, rr.revBody,
					); err != nil {
						return fmt.Errorf("insert app.agent_revision: %w", err)
					}
				}
			}
		}

		for _, cr := range connRows {
			if _, err := tx.Exec(ctx, `
				INSERT INTO app.external_connection (id, workspace_id, grade, provenance, wrapped_dek, key_version, body)
				VALUES ($1, $2, 'D-C2', ARRAY['owner']::text[], $3, $4, $5)
				ON CONFLICT (workspace_id, id) DO UPDATE SET
					wrapped_dek = EXCLUDED.wrapped_dek,
					key_version = EXCLUDED.key_version,
					body = EXCLUDED.body`,
				cr.id, wsID, cr.wrapped, cr.ver, cr.body,
			); err != nil {
				return fmt.Errorf("upsert app.external_connection: %w", err)
			}
		}

		for _, sr := range sideRows {
			if _, err := tx.Exec(ctx, `
				INSERT INTO app.c3_side_value (id, workspace_id, owner_kind, owner_id, created_at, delete_after, wrapped_dek, key_version, body)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
				ON CONFLICT (workspace_id, id) DO UPDATE SET
					delete_after = EXCLUDED.delete_after,
					wrapped_dek = EXCLUDED.wrapped_dek,
					key_version = EXCLUDED.key_version,
					body = EXCLUDED.body`,
				sr.sv.ID, wsID, sr.sv.OwnerKind, sr.sv.OwnerID, sr.sv.CreatedAt, sr.sv.DeleteAfter, sr.wrapped, sr.ver, sr.body,
			); err != nil {
				return fmt.Errorf("upsert app.c3_side_value: %w", err)
			}
		}
		return nil
	})
}

// syncInstallToPG persists installation-level state (initialized, auth, marketplace, platform providers)
// into inst.installation_config strictly inside dal.WithInstallationTx (FORCE RLS).
func (s *Server) syncInstallToPG(ctx context.Context, snap *persistedSnapshot) error {
	if s.db == nil || snap == nil {
		return nil
	}
	wrapped, ver, body, err := s.wrapAndEncryptPG(ctx, rpc.KeyScopeInstall, "install", "inst.installation_config", "install-singleton", snap)
	if err != nil {
		return err
	}
	return s.db.WithInstallationTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var initAt any
		if snap.Initialized {
			initAt = s.clock().UTC()
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO inst.installation_config (config_key, initialized_at, wrapped_dek, key_version, body)
			VALUES ('install-singleton', $1, $2, $3, $4)
			ON CONFLICT (config_key) DO UPDATE SET
				initialized_at = COALESCE(inst.installation_config.initialized_at, EXCLUDED.initialized_at),
				wrapped_dek = EXCLUDED.wrapped_dek,
				key_version = EXCLUDED.key_version,
				body = EXCLUDED.body,
				updated_at = now()`,
			initAt, wrapped, ver, body,
		)
		return err
	})
}

// syncAccountToPG persists an account into acct.account under dal.WithAccountTx (FORCE RLS).
func (s *Server) syncAccountToPG(ctx context.Context, acctID, email string, payload any) error {
	if s.db == nil || dal.ValidateUUID(acctID) != nil {
		return nil
	}
	wrapped, ver, body, err := s.wrapAndEncryptPG(ctx, rpc.KeyScopeAccount, acctID, "acct.account", acctID, payload)
	if err != nil {
		return err
	}
	var emailLookup []byte
	lookupVer := 1
	if s.keysClient != nil {
		hResp, hErr := s.keysClient.ComputeHMAC(ctx, rpc.ComputeHMACReq{
			Scope:   rpc.KeyScopeLookup,
			ScopeID: "install",
			Purpose: "lookup",
			Input:   []byte(strings.ToLower(strings.TrimSpace(email))),
		})
		if hErr == nil && hResp != nil && len(hResp.Digest) == 32 {
			emailLookup = hResp.Digest
			lookupVer = hResp.KeyVersion
		}
	}
	if len(emailLookup) != 32 {
		sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(email))))
		emailLookup = sum[:]
	}
	return s.db.WithAccountTx(ctx, acctID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO acct.account (id, email_lookup, lookup_key_version, wrapped_dek, key_version, body)
			VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (id) DO UPDATE SET
				email_lookup = EXCLUDED.email_lookup,
				lookup_key_version = EXCLUDED.lookup_key_version,
				wrapped_dek = EXCLUDED.wrapped_dek,
				key_version = EXCLUDED.key_version,
				body = EXCLUDED.body`,
			acctID, emailLookup, lookupVer, wrapped, ver, body,
		)
		return err
	})
}

// loadFromPG restores installation state and every active workspace from PostgreSQL 17+
// strictly via dal.WithInstallationTx and per-workspace dal.WithWorkspaceTx + dal.AssertWorkspaceRow.
func (s *Server) loadFromPG(ctx context.Context) (bool, error) {
	if s.db == nil {
		return false, nil
	}
	var instWrapped []byte
	var instVer int
	var instBody []byte
	found := false
	err := s.db.WithInstallationTx(ctx, func(ctx context.Context, tx pgx.Tx) error {
		qErr := tx.QueryRow(ctx, `
			SELECT wrapped_dek, key_version, body
			FROM inst.installation_config
			WHERE config_key = 'install-singleton'`,
		).Scan(&instWrapped, &instVer, &instBody)
		if errors.Is(qErr, pgx.ErrNoRows) {
			return nil
		}
		if qErr != nil {
			return qErr
		}
		found = true
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("core pg: load installation_config: %w", err)
	}
	if !found {
		return false, nil
	}

	var instSnap persistedSnapshot
	if err := s.unwrapAndDecryptPG(ctx, rpc.KeyScopeInstall, "install", "inst.installation_config", "install-singleton", instWrapped, instVer, instBody, &instSnap); err != nil {
		return false, fmt.Errorf("core pg: decrypt installation_config: %w", err)
	}
	s.applyInstallSnapshotLocked(&instSnap)

	for _, wsID := range instSnap.WorkspaceIDs {
		if err := s.loadWorkspaceFromPGLocked(ctx, wsID); err != nil {
			// Crypto-shredded workspaces cannot be decrypted by design (AC-810-3); skip cleanly.
			if isKeyDestroyedError(err) {
				continue
			}
			return false, err
		}
	}
	return true, nil
}

func (s *Server) loadWorkspaceFromPGLocked(ctx context.Context, wsID string) error {
	if s.db == nil || dal.ValidateUUID(wsID) != nil {
		return nil
	}
	var rowID string
	var wrapped []byte
	var keyVer int
	var body []byte
	found := false
	err := s.db.WithWorkspaceTx(ctx, wsID, func(ctx context.Context, tx pgx.Tx) error {
		qErr := tx.QueryRow(ctx, `
			SELECT id::text, wrapped_dek, key_version, body
			FROM app.workspace
			WHERE id = $1`,
			wsID,
		).Scan(&rowID, &wrapped, &keyVer, &body)
		if errors.Is(qErr, pgx.ErrNoRows) {
			return nil
		}
		if qErr != nil {
			return qErr
		}
		if err := s.VerifyWorkspaceRow(ctx, wsID, rowID, "app.workspace"); err != nil {
			return err
		}
		found = true
		return nil
	})
	if err != nil {
		return err
	}
	if !found {
		return nil
	}
	var wsSnap workspacePersistedState
	if err := s.unwrapAndDecryptPG(ctx, rpc.KeyScopeWorkspace, wsID, "app.workspace", wsID, wrapped, keyVer, body, &wsSnap); err != nil {
		return err
	}
	if wsSnap.Workspace != nil {
		if err := s.VerifyWorkspaceRow(ctx, wsID, wsSnap.Workspace.ID, "workspace_payload"); err != nil {
			return err
		}
	}
	s.mergeWorkspaceStateLocked(wsID, &wsSnap)
	return nil
}

// QueryWorkspaceAgentsPG reads agents strictly within workspaceID via dal.WithWorkspaceTx
// and enforces DP-23 dal.AssertWorkspaceRow verification on every returned row (F-809).
func (s *Server) QueryWorkspaceAgentsPG(ctx context.Context, workspaceID string) ([]*Agent, error) {
	if s.db == nil {
		return nil, dal.ErrNilDB
	}
	var out []*Agent
	err := s.db.WithWorkspaceTx(ctx, workspaceID, func(ctx context.Context, tx pgx.Tx) error {
		rows, qErr := tx.Query(ctx, `
			SELECT id::text, workspace_id::text, wrapped_dek, key_version, body
			FROM app.agent
			ORDER BY created_at ASC`)
		if qErr != nil {
			return qErr
		}
		defer rows.Close()
		for rows.Next() {
			var id, rowWs string
			var wrapped, body []byte
			var keyVer int
			if scanErr := rows.Scan(&id, &rowWs, &wrapped, &keyVer, &body); scanErr != nil {
				return scanErr
			}
			if err := s.VerifyWorkspaceRow(ctx, workspaceID, rowWs, "app.agent"); err != nil {
				return err
			}
			var ag Agent
			if decErr := s.unwrapAndDecryptPG(ctx, rpc.KeyScopeWorkspace, workspaceID, "app.agent", id, wrapped, keyVer, body, &ag); decErr != nil {
				return decErr
			}
			if err := s.VerifyWorkspaceRow(ctx, workspaceID, ag.WorkspaceID, "app.agent.body"); err != nil {
				return err
			}
			out = append(out, &ag)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// --- F-306 D-C3 30-day Side-Column Store & Physical Deletion Handler (OD-109, OD-162, E-118) ---

// StoreC3SideValue stores a D-C3 sensitive value out-of-line with a 30-day delete_after
// deadline and returns the placeholder token embedded in the parent Run/Step record.
func (s *Server) StoreC3SideValue(ctx context.Context, workspaceID, ownerKind, ownerID, fieldName, value string) (string, string, error) {
	if strings.TrimSpace(workspaceID) == "" {
		return "", "", dal.ErrMissingContext
	}
	now := s.clock().UTC()
	id := newCoreID("c3")
	sv := C3SideValue{
		ID:          id,
		WorkspaceID: workspaceID,
		OwnerKind:   ownerKind,
		OwnerID:     ownerID,
		FieldName:   fieldName,
		Value:       value,
		CreatedAt:   now,
		DeleteAfter: now.Add(DefaultC3SideTTL),
	}

	s.mu.Lock()
	if s.c3SideValues == nil {
		s.c3SideValues = make(map[string]C3SideValue)
	}
	s.c3SideValues[id] = sv
	_ = s.saveWorkspaceLocked(workspaceID)
	s.mu.Unlock()

	return id, fmt.Sprintf("{{c3_side:%s}}", id), nil
}

// GetC3SideValue retrieves a D-C3 side-column value strictly within workspaceID.
func (s *Server) GetC3SideValue(workspaceID, id string) (C3SideValue, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sv, ok := s.c3SideValues[id]
	if !ok || sv.WorkspaceID != workspaceID {
		return C3SideValue{}, false
	}
	return sv, true
}

// DeleteExpiredC3SideValues physically removes all D-C3 side-column entries whose 30-day
// delete_after timestamp has passed while keeping parent Run/Step records intact (TC-306-12).
func (s *Server) DeleteExpiredC3SideValues(ctx context.Context, now time.Time) (int, error) {
	if now.IsZero() {
		now = s.clock().UTC()
	}
	affectedWS := make(map[string]struct{})
	deleted := 0

	s.mu.Lock()
	for id, sv := range s.c3SideValues {
		if !sv.DeleteAfter.IsZero() && !now.Before(sv.DeleteAfter) {
			delete(s.c3SideValues, id)
			affectedWS[sv.WorkspaceID] = struct{}{}
			deleted++
		}
	}
	for wsID := range affectedWS {
		_ = s.saveWorkspaceLocked(wsID)
	}
	s.mu.Unlock()

	if s.db != nil {
		for wsID := range affectedWS {
			if dal.ValidateUUID(wsID) != nil {
				continue
			}
			_ = s.db.WithWorkspaceTx(ctx, wsID, func(ctx context.Context, tx pgx.Tx) error {
				_, err := tx.Exec(ctx,
					"DELETE FROM app.c3_side_value WHERE workspace_id = $1 AND delete_after IS NOT NULL AND delete_after <= $2",
					wsID, now,
				)
				return err
			})
		}
	}
	return deleted, nil
}
