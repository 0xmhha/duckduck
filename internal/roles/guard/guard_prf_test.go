// SPDX-License-Identifier: AGPL-3.0-only

package guard_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/internal/contracts/serviceauth"
	"github.com/0xmhha/duckduck/internal/roles/guard"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

// TestPRF_TC124_1_GuardOrderingAndTightenOnlyLattice verifies F-124 MUST guard ordering:
//   - Entry stages (GP-1, GP-6): platform default guard FIRST, then ExtraRules sorted by Priority asc (BlockID tie-break).
//   - Exit stages (GP-4, GP-7): ExtraRules sorted by Priority asc (BlockID tie-break) FIRST, then platform default guard.
//   - Tighten-only lattice (OD-03/04): user rules can NEVER downgrade a platform verdict, and allow/invalid user actions are ignored.
//   - ExecutedChain accurately records exact step execution order ("platform", "user:<block_id>").
func TestPRF_TC124_1_GuardOrderingAndTightenOnlyLattice(t *testing.T) {
	srv, pub, kb := newTestServer(t, nil)
	ctx := context.Background()

	// Unsorted rules exercising BOTH Priority ascending sort AND BlockID alphabetical tie-break.
	unsortedRules := []rpc.ExtraGuardRule{
		{
			BlockID:  "u-late",
			Priority: 30,
			Pattern:  `CODE-LATE`,
			Action:   rpc.VerdictMask,
		},
		{
			BlockID:  "u-tie-b",
			Priority: 10,
			Pattern:  `CODE-B`,
			Action:   rpc.VerdictMask,
		},
		{
			BlockID:  "u-tie-a",
			Priority: 10,
			Pattern:  `CODE-A`,
			Action:   rpc.VerdictMask,
		},
	}

	// 1. Entry stages (GP-1, GP-6): platform MUST run FIRST, then user rules in priority/BlockID order.
	for _, entryGP := range []rpc.GuardPoint{rpc.GP1, rpc.GP6} {
		t.Run("entry_stage_"+string(entryGP)+"_platform_then_users", func(t *testing.T) {
			resp, err := srv.Check(ctx, rpc.GuardCheckReq{
				GP:          entryGP,
				WorkspaceID: "ws-f124",
				RunID:       "run-entry-" + string(entryGP),
				StepID:      "step-1",
				Provenance:  manifest.ProvenanceOwner,
				Content:     "Phone 010-1234-5678 CODE-A CODE-B CODE-LATE",
				ExtraRules:  unsortedRules,
			})
			if err != nil {
				t.Fatalf("Check(%s): %v", entryGP, err)
			}

			wantChain := []string{"platform", "user:u-tie-a", "user:u-tie-b", "user:u-late"}
			if !slices.Equal(resp.ExecutedChain, wantChain) {
				t.Fatalf("TC-124-1 entry %s ExecutedChain=%v, want %v", entryGP, resp.ExecutedChain, wantChain)
			}
			if resp.Verdict != rpc.VerdictMask {
				t.Fatalf("entry %s verdict=%s, want mask", entryGP, resp.Verdict)
			}

			// Verify platform finding precedes user custom findings on entry stages.
			platIdx := -1
			firstUserIdx := -1
			for i, f := range resp.Findings {
				if f.Category == "phone" && platIdx == -1 {
					platIdx = i
				}
				if f.Category == "custom_guard" && firstUserIdx == -1 {
					firstUserIdx = i
				}
			}
			if platIdx < 0 || firstUserIdx < 0 || platIdx > firstUserIdx {
				t.Fatalf("entry %s expected platform finding before custom_guard findings, got %+v", entryGP, resp.Findings)
			}
			if strings.Contains(resp.SanitizedText, "010-1234-5678") ||
				strings.Contains(resp.SanitizedText, "CODE-A") ||
				strings.Contains(resp.SanitizedText, "CODE-B") ||
				strings.Contains(resp.SanitizedText, "CODE-LATE") {
				t.Fatalf("entry %s sanitized text leaked masked content: %q", entryGP, resp.SanitizedText)
			}
		})
	}

	// 2. Exit stages (GP-4, GP-7): user rules in priority/BlockID order MUST run FIRST, then platform.
	for _, exitGP := range []rpc.GuardPoint{rpc.GP4, rpc.GP7} {
		t.Run("exit_stage_"+string(exitGP)+"_users_then_platform", func(t *testing.T) {
			resp, err := srv.Check(ctx, rpc.GuardCheckReq{
				GP:          exitGP,
				WorkspaceID: "ws-f124",
				RunID:       "run-exit-" + string(exitGP),
				StepID:      "step-1",
				Provenance:  manifest.ProvenanceOwner,
				Content:     "CODE-A CODE-B CODE-LATE phone 010-1234-5678",
				ExtraRules:  unsortedRules,
			})
			if err != nil {
				t.Fatalf("Check(%s): %v", exitGP, err)
			}

			wantChain := []string{"user:u-tie-a", "user:u-tie-b", "user:u-late", "platform"}
			if !slices.Equal(resp.ExecutedChain, wantChain) {
				t.Fatalf("TC-124-1 exit %s ExecutedChain=%v, want %v", exitGP, resp.ExecutedChain, wantChain)
			}
			if resp.Verdict != rpc.VerdictMask {
				t.Fatalf("exit %s verdict=%s, want mask", exitGP, resp.Verdict)
			}

			// Verify user custom findings precede platform findings on exit stages.
			lastUserIdx := -1
			platIdx := -1
			for i, f := range resp.Findings {
				if f.Category == "custom_guard" {
					lastUserIdx = i
				}
				if f.Category == "phone" && platIdx == -1 {
					platIdx = i
				}
			}
			if lastUserIdx < 0 || platIdx < 0 || lastUserIdx > platIdx {
				t.Fatalf("exit %s expected custom_guard findings before platform finding, got %+v", exitGP, resp.Findings)
			}
			if strings.Contains(resp.SanitizedText, "010-1234-5678") ||
				strings.Contains(resp.SanitizedText, "CODE-A") ||
				strings.Contains(resp.SanitizedText, "CODE-B") ||
				strings.Contains(resp.SanitizedText, "CODE-LATE") {
				t.Fatalf("exit %s sanitized text leaked masked content: %q", exitGP, resp.SanitizedText)
			}
			if exitGP == rpc.GP4 {
				if err := guard.VerifyVerdictProof(pub, resp.Proof, rpc.GP4, "ws-f124", "run-exit-GP-4", "step-1", guard.HashContent(resp.SanitizedText), time.Now()); err != nil {
					t.Fatalf("GP-4 proof verification failed after exit-stage custom+platform masking: %v", err)
				}
			}
		})
	}

	// 3. Tighten-only lattice (OD-03/04): user allow & invalid actions are ignored and NEVER downgrade platform block.
	t.Run("exit_stage_user_allow_and_invalid_action_cannot_downgrade_platform_block", func(t *testing.T) {
		resp, err := srv.Check(ctx, rpc.GuardCheckReq{
			GP:          rpc.GP4,
			WorkspaceID: "ws-f124",
			RunID:       "run-downgrade-1",
			StepID:      "step-1",
			Provenance:  manifest.ProvenanceOwner,
			Content:     "Deploy secret AKIAIOSFODNN7EXAMPLE now",
			ExtraRules: []rpc.ExtraGuardRule{
				{BlockID: "u-allow", Priority: 1, Pattern: `AKIA[0-9A-Z]{16}`, Action: rpc.VerdictAllow},
				{BlockID: "u-invalid", Priority: 2, Pattern: `AKIA[0-9A-Z]{16}`, Action: rpc.GuardVerdict("bypass")},
			},
		})
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		wantChain := []string{"user:u-allow", "user:u-invalid", "platform"}
		if !slices.Equal(resp.ExecutedChain, wantChain) {
			t.Fatalf("ExecutedChain=%v, want %v", resp.ExecutedChain, wantChain)
		}
		if resp.Verdict != rpc.VerdictBlock || resp.Proof != nil || !resp.Unoverridable {
			t.Fatalf("OD-03/04 VIOLATION: platform secret block downgraded or leaked proof: verdict=%s unover=%v proof=%v", resp.Verdict, resp.Unoverridable, resp.Proof)
		}
	})

	// 4. Adversarial exit-stage user MASK attempting to obscure a platform-blocked secret MUST still BLOCK!
	t.Run("exit_stage_user_mask_cannot_evade_platform_secret_block", func(t *testing.T) {
		resp, err := srv.Check(ctx, rpc.GuardCheckReq{
			GP:          rpc.GP4,
			WorkspaceID: "ws-f124",
			RunID:       "run-evade-1",
			StepID:      "step-1",
			Provenance:  manifest.ProvenanceOwner,
			Content:     "Leak key AKIAIOSFODNN7EXAMPLE and phone 010-9999-8888",
			ExtraRules: []rpc.ExtraGuardRule{
				{BlockID: "u-evade-mask", Priority: 1, Pattern: `AKIA[0-9A-Z]{16}`, Action: rpc.VerdictMask},
			},
		})
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		wantChain := []string{"user:u-evade-mask", "platform"}
		if !slices.Equal(resp.ExecutedChain, wantChain) {
			t.Fatalf("ExecutedChain=%v, want %v", resp.ExecutedChain, wantChain)
		}
		if resp.Verdict != rpc.VerdictBlock || resp.Proof != nil || !resp.Unoverridable {
			t.Fatalf("OD-03/04 VIOLATION: user mask evaded platform secret block: verdict=%s unover=%v proof=%v", resp.Verdict, resp.Unoverridable, resp.Proof)
		}
		if strings.Contains(resp.SanitizedText, "AKIAIOSFODNN7EXAMPLE") || strings.Contains(resp.SanitizedText, "010-9999-8888") {
			t.Fatalf("raw secret or phone leaked in sanitized text: %q", resp.SanitizedText)
		}
	})

	// 5. Invalid/allow user actions on benign content are ignored (no-op, stays allow).
	t.Run("invalid_and_allow_user_actions_ignored_on_benign_text", func(t *testing.T) {
		resp, err := srv.Check(ctx, rpc.GuardCheckReq{
			GP:          rpc.GP1,
			WorkspaceID: "ws-f124",
			RunID:       "run-noop-1",
			StepID:      "step-1",
			Provenance:  manifest.ProvenanceOwner,
			Content:     "Normal benign hello world message",
			ExtraRules: []rpc.ExtraGuardRule{
				{BlockID: "u-allow", Priority: 1, Pattern: `hello`, Action: rpc.VerdictAllow},
				{BlockID: "u-invalid-empty", Priority: 2, Pattern: `hello`, Action: ""},
				{BlockID: "u-invalid-str", Priority: 3, Pattern: `hello`, Action: rpc.GuardVerdict("override")},
			},
		})
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		wantChain := []string{"platform", "user:u-allow", "user:u-invalid-empty", "user:u-invalid-str"}
		if !slices.Equal(resp.ExecutedChain, wantChain) {
			t.Fatalf("ExecutedChain=%v, want %v", resp.ExecutedChain, wantChain)
		}
		if resp.Verdict != rpc.VerdictAllow {
			t.Fatalf("expected allow when only invalid/allow user rules are given, got %s (findings=%+v)", resp.Verdict, resp.Findings)
		}
	})

	// 6. Strict lattice check: user require_approval tightens platform mask, user block tightens require_approval.
	t.Run("tighten_only_lattice_escalation_and_no_downgrade", func(t *testing.T) {
		resp, err := srv.Check(ctx, rpc.GuardCheckReq{
			GP:          rpc.GP1,
			WorkspaceID: "ws-f124",
			RunID:       "run-lattice-1",
			StepID:      "step-1",
			Provenance:  manifest.ProvenanceOwner,
			Content:     "Phone 010-1234-5678 APPROVE-ME BLOCK-ME",
			ExtraRules: []rpc.ExtraGuardRule{
				{BlockID: "r1-approve", Priority: 1, Pattern: `APPROVE-ME`, Action: rpc.VerdictRequireApproval},
				{BlockID: "r2-block", Priority: 2, Pattern: `BLOCK-ME`, Action: rpc.VerdictBlock},
				{BlockID: "r3-mask", Priority: 3, Pattern: `Phone`, Action: rpc.VerdictMask},
			},
		})
		if err != nil {
			t.Fatalf("Check: %v", err)
		}
		wantChain := []string{"platform", "user:r1-approve", "user:r2-block", "user:r3-mask"}
		if !slices.Equal(resp.ExecutedChain, wantChain) {
			t.Fatalf("ExecutedChain=%v, want %v", resp.ExecutedChain, wantChain)
		}
		if resp.Verdict != rpc.VerdictBlock {
			t.Fatalf("expected final lattice verdict=block (never downgraded by later mask rule), got %s", resp.Verdict)
		}
	})

	// 7. Wire JSON round-trip over HTTP /guard/v1/check preserves ExecutedChain!
	t.Run("rpc_http_roundtrip_returns_executed_chain", func(t *testing.T) {
		engClient := serviceauth.NewInProcessClient(
			kb.IdentityFor(serviceauth.RoleEngine),
			serviceauth.RoleGuard,
			"http://guard.local",
			guardHandlerRT{h: srv.Handler()},
			5*time.Second,
		)
		var out rpc.GuardCheckResp
		if err := engClient.PostJSON(ctx, "/guard/v1/check", "guard.check", rpc.GuardCheckReq{
			GP:          rpc.GP7,
			WorkspaceID: "ws-f124",
			RunID:       "run-http-1",
			StepID:      "step-1",
			Provenance:  manifest.ProvenanceOwner,
			Content:     "Final response with CODE-A",
			ExtraRules: []rpc.ExtraGuardRule{
				{BlockID: "second", Priority: 20, Pattern: `NO_MATCH`, Action: rpc.VerdictBlock},
				{BlockID: "first", Priority: 5, Pattern: `CODE-A`, Action: rpc.VerdictMask},
			},
		}, &out); err != nil {
			t.Fatalf("POST /guard/v1/check: %v", err)
		}
		wantChain := []string{"user:first", "user:second", "platform"}
		if !slices.Equal(out.ExecutedChain, wantChain) {
			t.Fatalf("HTTP ExecutedChain=%v, want %v", out.ExecutedChain, wantChain)
		}
		if out.Verdict != rpc.VerdictMask || strings.Contains(out.SanitizedText, "CODE-A") {
			t.Fatalf("unexpected HTTP response: verdict=%s sanitized=%q", out.Verdict, out.SanitizedText)
		}
	})
}
