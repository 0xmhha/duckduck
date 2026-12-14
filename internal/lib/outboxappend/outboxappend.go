// SPDX-License-Identifier: AGPL-3.0-only

// Package outboxappend is the single authorized writer for ops.realtime_event (E-112).
// It enforces the D-C3 ref_only invariant (ADR-016) and delegates seq/commit serialization
// to ops.append_realtime_event (OD-168 advisory lock).
package outboxappend

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/0xmhha/duckduck/internal/lib/envelope"
)

// RealtimeEventTable is the canonical table name for envelope AAD binding.
const RealtimeEventTable = "ops.realtime_event"

// EventKind enumerates the closed set of ops.realtime_event.kind values in 001_m0_core.sql.
type EventKind string

const (
	KindAnswerChunk        EventKind = "answer_chunk"
	KindNotification       EventKind = "notification"
	KindApprovalCardUpdate EventKind = "approval_card_update"
	KindReadMark           EventKind = "read_mark"
)

// Valid reports whether k is one of the 4 permitted realtime event kinds.
func (k EventKind) Valid() bool {
	switch k {
	case KindAnswerChunk, KindNotification, KindApprovalCardUpdate, KindReadMark:
		return true
	default:
		return false
	}
}

// SourceRef identifies the authoritative entity the client fetches for ref_only events.
type SourceRef struct {
	EntityKind string `json:"entity_kind"`
	EntityID   string `json:"entity_id"`
}

// Event describes an outbox event to append via ops.append_realtime_event.
// Any D-C3 event MUST set RefOnly=true and carry empty InlineText and empty Payload (fail-closed).
type Event struct {
	WorkspaceID        string
	RecipientAccountID string
	Kind               EventKind
	SourceRef          SourceRef
	Grade              string // "D-C0"|"D-C1" (promoted to "D-C2"), "D-C2", "D-C3" (RefOnly required), "D-C4" (rejected)
	Provenance         []string
	Suspicion          bool
	DeleteAfter        *time.Time
	RefOnly            bool
	InlineText         string
	Payload            json.RawMessage
	WrappedDEK         []byte
	KeyVersion         int32
	Body               []byte
}

var (
	// ErrNilTx indicates a nil pgx.Tx handle.
	ErrNilTx = errors.New("outboxappend: nil transaction")
	// ErrInvalidEvent indicates missing or malformed required event metadata or envelope bytes.
	ErrInvalidEvent = errors.New("outboxappend: invalid realtime event")
	// ErrSecretGradeForbidden indicates an attempt to publish a D-C4 secret event into the outbox.
	ErrSecretGradeForbidden = errors.New("outboxappend: D-C4 secret events are forbidden in realtime outbox")
	// ErrDC3InlinePayloadForbidden indicates a D-C3 or ref_only event attempted to carry inline content.
	ErrDC3InlinePayloadForbidden = errors.New("outboxappend: D-C3 event must set RefOnly=true and carry no inline text or payload")
)

var validProvenance = map[string]struct{}{
	"owner":    {},
	"platform": {},
	"external": {},
	"model":    {},
}

// ValidateEvent enforces all fail-closed schema and data-classification invariants on ev,
// returning the normalized database grade ("D-C2" or "D-C3").
func ValidateEvent(ev Event) (string, error) {
	grade, err := validateMetadataAndClassification(ev)
	if err != nil {
		return "", err
	}
	if len(ev.WrappedDEK) == 0 {
		return "", fmt.Errorf("%w: wrapped_dek is required", ErrInvalidEvent)
	}
	if ev.KeyVersion <= 0 {
		return "", fmt.Errorf("%w: key_version must be positive", ErrInvalidEvent)
	}
	if len(ev.Body) == 0 {
		return "", fmt.Errorf("%w: encrypted body is required", ErrInvalidEvent)
	}
	return grade, nil
}

func validateMetadataAndClassification(ev Event) (string, error) {
	if strings.TrimSpace(ev.WorkspaceID) == "" {
		return "", fmt.Errorf("%w: workspace_id is required", ErrInvalidEvent)
	}
	if strings.TrimSpace(ev.RecipientAccountID) == "" {
		return "", fmt.Errorf("%w: recipient_account_id is required", ErrInvalidEvent)
	}
	if !ev.Kind.Valid() {
		return "", fmt.Errorf("%w: invalid kind %q", ErrInvalidEvent, ev.Kind)
	}
	if strings.TrimSpace(ev.SourceRef.EntityKind) == "" || strings.TrimSpace(ev.SourceRef.EntityID) == "" {
		return "", fmt.Errorf("%w: source_ref entity_kind and entity_id are required", ErrInvalidEvent)
	}
	if len(ev.Provenance) == 0 {
		return "", fmt.Errorf("%w: provenance must be non-empty", ErrInvalidEvent)
	}
	for _, p := range ev.Provenance {
		if _, ok := validProvenance[p]; !ok {
			return "", fmt.Errorf("%w: invalid provenance %q", ErrInvalidEvent, p)
		}
	}

	var normalizedGrade string
	switch ev.Grade {
	case "D-C0", "D-C1", "D-C2":
		normalizedGrade = "D-C2"
	case "D-C3":
		normalizedGrade = "D-C3"
		if !ev.RefOnly {
			return "", fmt.Errorf("%w: RefOnly must be true for D-C3", ErrDC3InlinePayloadForbidden)
		}
		if hasInlineContent(ev.InlineText, ev.Payload) {
			return "", fmt.Errorf("%w: inline text/payload present on D-C3 event", ErrDC3InlinePayloadForbidden)
		}
	case "D-C4":
		return "", ErrSecretGradeForbidden
	default:
		return "", fmt.Errorf("%w: unrecognized grade %q", ErrInvalidEvent, ev.Grade)
	}

	if ev.RefOnly && hasInlineContent(ev.InlineText, ev.Payload) {
		return "", fmt.Errorf("%w: ref_only event must not carry inline text or payload", ErrDC3InlinePayloadForbidden)
	}
	return normalizedGrade, nil
}

func hasInlineContent(inlineText string, payload json.RawMessage) bool {
	if strings.TrimSpace(inlineText) != "" {
		return true
	}
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) || bytes.Equal(trimmed, []byte("{}")) {
		return false
	}
	return true
}

// SealEventBody validates ev's D-C3/RefOnly classification rules and encrypts the appropriate
// body structure (ref_only pointer for D-C3/RefOnly, or inline body for D-C2) into ev.Body
// using envelope.EncryptBody bound to ops.realtime_event.
func SealEventBody(ev *Event, recordID string, dek []byte) error {
	if ev == nil {
		return ErrInvalidEvent
	}
	grade, err := validateMetadataAndClassification(*ev)
	if err != nil {
		return err
	}

	var bodyObj map[string]any
	if grade == "D-C3" || ev.RefOnly {
		bodyObj = map[string]any{
			"mode":       "ref_only",
			"source_ref": ev.SourceRef,
		}
	} else {
		bodyObj = map[string]any{
			"mode":       "inline",
			"source_ref": ev.SourceRef,
		}
		if ev.InlineText != "" {
			bodyObj["text"] = ev.InlineText
		}
		if len(bytes.TrimSpace(ev.Payload)) > 0 {
			bodyObj["payload"] = ev.Payload
		}
	}

	ct, err := envelope.EncryptBody(RealtimeEventTable, "workspace", ev.WorkspaceID, recordID, dek, bodyObj)
	if err != nil {
		return fmt.Errorf("outboxappend: encrypt body: %w", err)
	}
	ev.Body = ct
	return nil
}

// AppendTx validates ev (failing closed on any D-C3 inline content violation) and invokes
// SELECT ops.append_realtime_event(...) inside tx to serialize seq allocation with commit
// order via pg_advisory_xact_lock (OD-168 #1).
func AppendTx(ctx context.Context, tx pgx.Tx, ev Event) (int64, error) {
	if tx == nil {
		return 0, ErrNilTx
	}
	normalizedGrade, err := ValidateEvent(ev)
	if err != nil {
		return 0, err
	}

	sourceRefJSON, err := json.Marshal(ev.SourceRef)
	if err != nil {
		return 0, fmt.Errorf("%w: marshal source_ref: %v", ErrInvalidEvent, err)
	}

	var seq int64
	err = tx.QueryRow(ctx,
		`SELECT ops.append_realtime_event($1, $2, $3, $4::jsonb, $5, $6, $7, $8, $9, $10, $11)`,
		ev.WorkspaceID,
		ev.RecipientAccountID,
		string(ev.Kind),
		string(sourceRefJSON),
		normalizedGrade,
		ev.Provenance,
		ev.Suspicion,
		ev.DeleteAfter,
		ev.WrappedDEK,
		ev.KeyVersion,
		ev.Body,
	).Scan(&seq)
	if err != nil {
		return 0, fmt.Errorf("outboxappend: append_realtime_event: %w", err)
	}
	return seq, nil
}
