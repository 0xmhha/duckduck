// SPDX-License-Identifier: AGPL-3.0-only

package outboxappend

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/0xmhha/duckduck/internal/lib/envelope"
)

type fakeRow struct {
	seq int64
	err error
}

func (r fakeRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	*(dest[0].(*int64)) = r.seq
	return nil
}

type fakeOutboxTx struct {
	pgx.Tx
	called  bool
	lastSQL string
	args    []any
	nextSeq int64
}

func (f *fakeOutboxTx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	f.called = true
	f.lastSQL = sql
	f.args = append([]any(nil), args...)
	f.nextSeq++
	return fakeRow{seq: f.nextSeq}
}

func baseEvent() Event {
	return Event{
		WorkspaceID:        "11111111-1111-4111-8111-111111111111",
		RecipientAccountID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		Kind:               KindAnswerChunk,
		SourceRef: SourceRef{
			EntityKind: "message",
			EntityID:   "msg-001",
		},
		Grade:      "D-C2",
		Provenance: []string{"model"},
		WrappedDEK: []byte{0x01, 0x02, 0x03},
		KeyVersion: 1,
		Body:       []byte{0xde, 0xad, 0xbe, 0xef},
	}
}

func TestDC3InlinePayloadRejectedFailClosed(t *testing.T) {
	ctx := context.Background()
	tx := &fakeOutboxTx{}

	// 1. D-C3 with RefOnly=false MUST be rejected before touching DB.
	ev1 := baseEvent()
	ev1.Grade = "D-C3"
	ev1.RefOnly = false
	if _, err := AppendTx(ctx, tx, ev1); !errors.Is(err, ErrDC3InlinePayloadForbidden) {
		t.Fatalf("D-C3 with RefOnly=false expected ErrDC3InlinePayloadForbidden, got %v", err)
	}

	// 2. D-C3 with RefOnly=true BUT non-empty InlineText MUST be rejected fail-closed.
	ev2 := baseEvent()
	ev2.Grade = "D-C3"
	ev2.RefOnly = true
	ev2.InlineText = "주민등록번호 900101-1234567 민감 본문"
	if _, err := AppendTx(ctx, tx, ev2); !errors.Is(err, ErrDC3InlinePayloadForbidden) {
		t.Fatalf("D-C3 with InlineText expected ErrDC3InlinePayloadForbidden, got %v", err)
	}

	// 3. D-C3 with RefOnly=true BUT non-empty JSON Payload MUST be rejected fail-closed.
	ev3 := baseEvent()
	ev3.Grade = "D-C3"
	ev3.RefOnly = true
	ev3.Payload = json.RawMessage(`{"secret_text":"sensitive"}`)
	if _, err := AppendTx(ctx, tx, ev3); !errors.Is(err, ErrDC3InlinePayloadForbidden) {
		t.Fatalf("D-C3 with inline JSON Payload expected ErrDC3InlinePayloadForbidden, got %v", err)
	}

	// 4. D-C4 secret class MUST ALWAYS be rejected fail-closed.
	ev4 := baseEvent()
	ev4.Grade = "D-C4"
	ev4.RefOnly = true
	if _, err := AppendTx(ctx, tx, ev4); !errors.Is(err, ErrSecretGradeForbidden) {
		t.Fatalf("D-C4 expected ErrSecretGradeForbidden, got %v", err)
	}

	// 5. SealEventBody ALSO rejects D-C3 inline text fail-closed.
	dek, _ := envelope.GenerateDEK()
	if err := SealEventBody(&ev2, "rec-1", dek); !errors.Is(err, ErrDC3InlinePayloadForbidden) {
		t.Fatalf("SealEventBody on D-C3 inline text expected ErrDC3InlinePayloadForbidden, got %v", err)
	}

	if tx.called {
		t.Fatalf("fail-closed validation must NEVER execute SQL on rejected events")
	}
}

func TestDC3RefOnlyAndDC2AppendTxSuccess(t *testing.T) {
	ctx := context.Background()
	tx := &fakeOutboxTx{}
	dek, err := envelope.GenerateDEK()
	if err != nil {
		t.Fatalf("GenerateDEK: %v", err)
	}

	// 1. Valid D-C3 ref_only event: seals as {"mode":"ref_only","source_ref":...} and calls ops.append_realtime_event.
	evDC3 := baseEvent()
	evDC3.Grade = "D-C3"
	evDC3.RefOnly = true
	evDC3.Body = nil
	if err := SealEventBody(&evDC3, "ev-dc3-1", dek); err != nil {
		t.Fatalf("SealEventBody D-C3 ref_only failed: %v", err)
	}

	// Verify decrypted body is strictly ref_only with zero inline text.
	var decoded map[string]any
	if err := envelope.DecryptBody(RealtimeEventTable, "workspace", evDC3.WorkspaceID, "ev-dc3-1", dek, evDC3.Body, &decoded); err != nil {
		t.Fatalf("DecryptBody failed: %v", err)
	}
	if decoded["mode"] != "ref_only" {
		t.Fatalf("expected ref_only mode in decrypted body, got %+v", decoded)
	}
	if _, hasText := decoded["text"]; hasText {
		t.Fatalf("D-C3 body must never include text field: %+v", decoded)
	}

	seq, err := AppendTx(ctx, tx, evDC3)
	if err != nil || seq != 1 {
		t.Fatalf("AppendTx D-C3 ref_only failed: seq=%d err=%v", seq, err)
	}
	if !strings.Contains(tx.lastSQL, "SELECT ops.append_realtime_event(") {
		t.Fatalf("expected ops.append_realtime_event SQL, got %s", tx.lastSQL)
	}
	if len(tx.args) != 11 {
		t.Fatalf("expected 11 args to ops.append_realtime_event, got %d", len(tx.args))
	}
	if tx.args[4] != "D-C3" {
		t.Fatalf("expected grade D-C3, got %v", tx.args[4])
	}

	// 2. D-C1 event promotes to D-C2 to match ops.realtime_event CHECK constraint.
	delAfter := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	evDC1 := baseEvent()
	evDC1.Grade = "D-C1"
	evDC1.InlineText = "safe chunk"
	evDC1.DeleteAfter = &delAfter
	evDC1.Body = nil
	if err := SealEventBody(&evDC1, "ev-dc1-2", dek); err != nil {
		t.Fatalf("SealEventBody D-C1 failed: %v", err)
	}

	seq2, err := AppendTx(ctx, tx, evDC1)
	if err != nil || seq2 != 2 {
		t.Fatalf("AppendTx D-C1 failed: seq=%d err=%v", seq2, err)
	}
	if tx.args[4] != "D-C2" {
		t.Fatalf("expected D-C1 promoted to D-C2, got %v", tx.args[4])
	}
}

func TestAppendTxValidationErrors(t *testing.T) {
	ctx := context.Background()
	tx := &fakeOutboxTx{}

	if _, err := AppendTx(ctx, nil, baseEvent()); !errors.Is(err, ErrNilTx) {
		t.Fatalf("expected ErrNilTx, got %v", err)
	}

	badProv := baseEvent()
	badProv.Provenance = []string{"untrusted_source"}
	if _, err := AppendTx(ctx, tx, badProv); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("invalid provenance expected ErrInvalidEvent, got %v", err)
	}

	badKind := baseEvent()
	badKind.Kind = "arbitrary_kind"
	if _, err := AppendTx(ctx, tx, badKind); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("invalid kind expected ErrInvalidEvent, got %v", err)
	}

	emptyBody := baseEvent()
	emptyBody.Body = nil
	if _, err := AppendTx(ctx, tx, emptyBody); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("empty body expected ErrInvalidEvent, got %v", err)
	}
}
