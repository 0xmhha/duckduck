// SPDX-License-Identifier: AGPL-3.0-only
// Package engine F-306 strict Run 10-state and Step 8-state transition state machines
// (OD-43, OD-115, OD-122, OD-123, OD-126, OD-162, TC-306-1, TC-306-8, TC-306-11).
package engine

import (
	"errors"
	"time"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
)

// Complete 10-state Run lifecycle constants (F-306).
const (
	StatusWaitingTakeover = "waiting_takeover"
	StatusStopping        = "stopping"
)

// Complete 8-state Step lifecycle constants (F-306, OD-162).
const (
	StepPending         = "pending"
	StepRunning         = "running"
	StepWaitingApproval = "waiting_approval"
	StepWaitingTakeover = "waiting_takeover"
	StepBlocked         = "blocked"
	StepSucceeded       = "succeeded"
	StepFailed          = "failed"
	StepSkipped         = "skipped"
)

// AllRunStates enumerates the exact 10 legal Run states (F-306).
var AllRunStates = []string{
	StatusQueued,
	StatusRunning,
	StatusWaitingApproval,
	StatusWaitingTakeover,
	StatusBlocked,
	StatusStopping,
	StatusCompleted,
	StatusFailed,
	StatusStopped,
	StatusExpired,
}

// AllStepStates enumerates the exact 8 legal Step states (F-306, OD-162).
var AllStepStates = []string{
	StepPending,
	StepRunning,
	StepWaitingApproval,
	StepWaitingTakeover,
	StepBlocked,
	StepSucceeded,
	StepFailed,
	StepSkipped,
}

var (
	// ErrIllegalStateTransition is returned when a requested Run or Step state transition
	// is not present in the closed F-306 transition tables (TC-306-1, TC-306-11).
	ErrIllegalStateTransition = errors.New("engine: illegal state transition (F-306)")
	// ErrCheckpointPersistFailed is returned when durable state persistence fails before transition (TC-306-3).
	ErrCheckpointPersistFailed = errors.New("engine: failed to persist checkpoint before state transition (F-306)")
	// ErrAuditTransitionFailed is returned when mandatory transition audit emission fails (TC-306-4).
	ErrAuditTransitionFailed = errors.New("engine: failed to record run_state_changed audit event (F-306)")
)

// RunTransition records a single audited state transition on a Run (F-306 MUST 4).
type RunTransition struct {
	From        string    `json:"from"`
	To          string    `json:"to"`
	ReasonCode  string    `json:"reason_code,omitempty"`
	TriggeredBy string    `json:"triggered_by"` // "user" | "platform" | "limit" | "engine"
	OccurredAt  time.Time `json:"occurred_at"`
}

// validRunTransitions encodes the exact 21 legal transitions in F-306 (1 creation + 20 state-to-state).
// Terminal states (completed, failed, stopped, expired) have 0 outgoing transitions.
var validRunTransitions = map[string]map[string]struct{}{
	"": {
		StatusQueued: {},
	},
	StatusQueued: {
		StatusRunning: {},
		StatusStopped: {},
		StatusExpired: {},
	},
	StatusRunning: {
		StatusWaitingApproval: {},
		StatusWaitingTakeover: {},
		StatusBlocked:         {},
		StatusStopping:        {},
		StatusStopped:         {},
		StatusCompleted:       {},
		StatusFailed:          {},
	},
	StatusWaitingApproval: {
		StatusRunning: {},
		StatusStopped: {},
		StatusExpired: {},
	},
	StatusWaitingTakeover: {
		StatusRunning: {},
		StatusStopped: {},
		StatusExpired: {},
	},
	StatusBlocked: {
		StatusRunning: {},
		StatusStopped: {},
		StatusExpired: {},
	},
	StatusStopping: {
		StatusStopped: {},
	},
}

// validStepTransitions encodes the exact 13 legal Step transitions in F-306 (OD-162, TC-306-11).
// Terminal Step states (succeeded, failed, skipped, and site-blocked blocked) have 0 outgoing transitions.
var validStepTransitions = map[string]map[string]struct{}{
	StepPending: {
		StepRunning: {},
		StepSkipped: {},
	},
	StepRunning: {
		StepWaitingApproval: {},
		StepWaitingTakeover: {},
		StepBlocked:         {},
		StepSucceeded:       {},
		StepFailed:          {},
	},
	StepWaitingApproval: {
		StepRunning: {},
		StepSkipped: {},
	},
	StepWaitingTakeover: {
		StepRunning: {},
		StepSkipped: {},
	},
	StepBlocked: {
		StepRunning: {},
		StepSkipped: {},
	},
}

// CanTransitionRun reports whether transitioning a Run from `from` to `to` is allowed
// by the closed F-306 Run state transition table (TC-306-1).
func CanTransitionRun(from, to string) bool {
	targets, ok := validRunTransitions[from]
	if !ok {
		return false
	}
	_, allowed := targets[to]
	return allowed
}

// CanTransitionStep reports whether transitioning a Step from `from` to `to` is allowed
// by the closed F-306 Step state transition table (TC-306-11).
// When siteBlocked is true (OD-126 automated site block), a `blocked` Step is terminal
// and allows 0 outgoing transitions (AC-306-9).
func CanTransitionStep(from, to string, siteBlocked bool) bool {
	if from == StepBlocked && siteBlocked {
		return false
	}
	targets, ok := validStepTransitions[from]
	if !ok {
		return false
	}
	_, allowed := targets[to]
	return allowed
}

// ComputeOverallRunStatus computes the single display status word for a Run per OD-123 / TC-306-8.
// Terminal Runs always report their Run terminal status. Active Runs report the highest-priority
// Step status in strict order:
//   waiting_approval / waiting_takeover > unknown_outcome > failed > blocked > running > pending > succeeded.
func ComputeOverallRunStatus(runStatus string, steps []rpc.StepRecord) string {
	if isTerminalStatus(runStatus) {
		return runStatus
	}
	if len(steps) == 0 {
		return runStatus
	}
	bestRank := 999
	bestStatus := runStatus
	for _, step := range steps {
		rank, label := stepDisplayPriority(step)
		if rank < bestRank {
			bestRank = rank
			bestStatus = label
		}
	}
	if bestRank == 999 {
		return runStatus
	}
	return bestStatus
}

func stepDisplayPriority(step rpc.StepRecord) (int, string) {
	if step.Status == StepWaitingApproval {
		return 1, StepWaitingApproval
	}
	if step.Status == StepWaitingTakeover {
		return 1, StepWaitingTakeover
	}
	if step.UnknownOutcome {
		return 2, "unknown_outcome"
	}
	switch step.Status {
	case StepFailed:
		return 3, StepFailed
	case StepBlocked:
		return 4, StepBlocked
	case StepRunning:
		return 5, StepRunning
	case StepPending:
		return 6, StepPending
	case StepSucceeded:
		return 7, StepSucceeded
	default:
		return 999, ""
	}
}
