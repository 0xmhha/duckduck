// SPDX-License-Identifier: AGPL-3.0-only
// Package approval policy wakeup comparison for F-307 / F-313 (OD-129, OD-137, OD-139).
// Determines monotonically whether the current live policy tightened, relaxed, or
// mixed changes relative to the policy pinned at Run intake.
package approval

import (
	"slices"
	"strings"

	"github.com/0xmhha/duckduck/internal/contracts/rpc"
	"github.com/0xmhha/duckduck/sdk/manifest"
)

// WakeupPolicyVerdict matches F-215 Step 10 / F-307 OD-129 outcomes.
type WakeupPolicyVerdict string

const (
	WakeupStricterPinned  WakeupPolicyVerdict = "stricter_pinned"
	WakeupStricterCurrent WakeupPolicyVerdict = "stricter_current"
	WakeupIncomparable    WakeupPolicyVerdict = "incomparable"
)

// PolicyRuleSet captures the machine-enforceable behavioral rules compared on Run wakeup.
type PolicyRuleSet struct {
	AutonomyLevel  manifest.AutonomyLevel `json:"autonomy_level"`
	WorkspaceCap   manifest.AutonomyLevel `json:"workspace_cap"`
	PolicyDo       []string               `json:"policy_do,omitempty"`
	PolicyDont     []string               `json:"policy_dont,omitempty"`
	PolicyAskFirst []string               `json:"policy_ask_first,omitempty"`
	AllowedDomains []string               `json:"allowed_domains,omitempty"`
}

// CompareWakeupPolicies compares pinned vs current live policies monotonically (OD-129, OD-137).
//   - If current ONLY tightened (lower autonomy/cap, fewer allowed domains, added PolicyDont/PolicyAskFirst):
//     returns WakeupStricterCurrent (adopt tightened policy!).
//   - If current ONLY relaxed or is structurally identical:
//     returns WakeupStricterPinned (keep pinned policy; never retroactively relax!).
//   - If current BOTH tightened one rule AND relaxed another, or contains an unrecognized autonomy level:
//     returns WakeupIncomparable along with structured diffs for user confirmation (fail-closed!).
func CompareWakeupPolicies(pinned, current PolicyRuleSet) (WakeupPolicyVerdict, []rpc.PolicyDiffItem) {
	var tightened bool
	var relaxed bool
	var diffs []rpc.PolicyDiffItem

	// 1. AutonomyLevel (L0 < L1 < L2 < L3)
	pRank, pOK := autonomyRank(pinned.AutonomyLevel)
	cRank, cOK := autonomyRank(current.AutonomyLevel)
	if !pOK || !cOK {
		diffs = append(diffs, rpc.PolicyDiffItem{
			Field:  "autonomy_level",
			Pinned: string(pinned.AutonomyLevel),
			Live:   string(current.AutonomyLevel),
		})
		return WakeupIncomparable, diffs
	}
	if cRank < pRank {
		tightened = true
		diffs = append(diffs, rpc.PolicyDiffItem{
			Field:  "autonomy_level",
			Pinned: string(pinned.AutonomyLevel),
			Live:   string(current.AutonomyLevel),
		})
	} else if cRank > pRank {
		relaxed = true
		diffs = append(diffs, rpc.PolicyDiffItem{
			Field:  "autonomy_level",
			Pinned: string(pinned.AutonomyLevel),
			Live:   string(current.AutonomyLevel),
		})
	}

	// 2. WorkspaceCap (OD-137)
	if pinned.WorkspaceCap != "" || current.WorkspaceCap != "" {
		pw := pinned.WorkspaceCap
		if pw == "" {
			pw = manifest.AutonomyL3
		}
		cw := current.WorkspaceCap
		if cw == "" {
			cw = manifest.AutonomyL3
		}
		pwRank, pwOK := autonomyRank(pw)
		cwRank, cwOK := autonomyRank(cw)
		if !pwOK || !cwOK {
			diffs = append(diffs, rpc.PolicyDiffItem{
				Field:  "workspace_cap",
				Pinned: string(pw),
				Live:   string(cw),
			})
			return WakeupIncomparable, diffs
		}
		if cwRank < pwRank {
			tightened = true
			diffs = append(diffs, rpc.PolicyDiffItem{
				Field:  "workspace_cap",
				Pinned: string(pw),
				Live:   string(cw),
			})
		} else if cwRank > pwRank {
			relaxed = true
			diffs = append(diffs, rpc.PolicyDiffItem{
				Field:  "workspace_cap",
				Pinned: string(pw),
				Live:   string(cw),
			})
		}
	}

	// 3. AllowedDomains (adding a domain relaxes; removing a domain tightens)
	pDom := normStringSet(pinned.AllowedDomains)
	cDom := normStringSet(current.AllowedDomains)
	domExpanded := hasExtraElements(cDom, pDom)
	domShrunk := hasExtraElements(pDom, cDom)
	if domExpanded {
		relaxed = true
	}
	if domShrunk {
		tightened = true
	}
	if domExpanded || domShrunk {
		diffs = append(diffs, rpc.PolicyDiffItem{
			Field:  "allowed_domains",
			Pinned: strings.Join(pinned.AllowedDomains, ", "),
			Live:   strings.Join(current.AllowedDomains, ", "),
		})
	}

	// 4. PolicyAskFirst (adding tightens; removing relaxes)
	pAsk := normStringSet(pinned.PolicyAskFirst)
	cAsk := normStringSet(current.PolicyAskFirst)
	askAdded := hasExtraElements(cAsk, pAsk)
	askRemoved := hasExtraElements(pAsk, cAsk)
	if askAdded {
		tightened = true
	}
	if askRemoved {
		relaxed = true
	}
	if askAdded || askRemoved {
		diffs = append(diffs, rpc.PolicyDiffItem{
			Field:  "policy_ask_first",
			Pinned: strings.Join(pinned.PolicyAskFirst, "; "),
			Live:   strings.Join(current.PolicyAskFirst, "; "),
		})
	}

	// 5. PolicyDont (adding a prohibition tightens; removing a prohibition relaxes)
	pDont := normStringSet(pinned.PolicyDont)
	cDont := normStringSet(current.PolicyDont)
	dontAdded := hasExtraElements(cDont, pDont)
	dontRemoved := hasExtraElements(pDont, cDont)
	if dontAdded {
		tightened = true
	}
	if dontRemoved {
		relaxed = true
	}
	if dontAdded || dontRemoved {
		diffs = append(diffs, rpc.PolicyDiffItem{
			Field:  "policy_dont",
			Pinned: strings.Join(pinned.PolicyDont, "; "),
			Live:   strings.Join(current.PolicyDont, "; "),
		})
	}

	switch {
	case tightened && relaxed:
		return WakeupIncomparable, diffs
	case tightened && !relaxed:
		return WakeupStricterCurrent, diffs
	default:
		return WakeupStricterPinned, nil
	}
}

// MergeIncomparablePolicies constructs the conservative fail-safe PolicyRuleSet applied when
// a user explicitly chooses to continue a Run after an incomparable policy change (OD-139, TC-307-11):
// effective autonomy drops to L0, prohibitions & ask-first rules are unioned, and allowed domains are intersected.
func MergeIncomparablePolicies(pinned, current PolicyRuleSet) PolicyRuleSet {
	wsCap := pinned.WorkspaceCap
	if pw, ok1 := autonomyRank(pinned.WorkspaceCap); ok1 {
		if cw, ok2 := autonomyRank(current.WorkspaceCap); ok2 && cw < pw {
			wsCap = current.WorkspaceCap
		}
	}
	return PolicyRuleSet{
		AutonomyLevel:  manifest.AutonomyL0,
		WorkspaceCap:   wsCap,
		PolicyDo:       slices.Clone(pinned.PolicyDo),
		PolicyDont:     unionCleanStrings(pinned.PolicyDont, current.PolicyDont),
		PolicyAskFirst: unionCleanStrings(pinned.PolicyAskFirst, current.PolicyAskFirst),
		AllowedDomains: intersectCleanStrings(pinned.AllowedDomains, current.AllowedDomains),
	}
}

func normStringSet(items []string) map[string]struct{} {
	out := make(map[string]struct{}, len(items))
	for _, s := range items {
		k := strings.ToLower(strings.TrimSpace(s))
		if k != "" {
			out[k] = struct{}{}
		}
	}
	return out
}

func hasExtraElements(candidate, baseline map[string]struct{}) bool {
	for k := range candidate {
		if _, exists := baseline[k]; !exists {
			return true
		}
	}
	return false
}

func unionCleanStrings(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, item := range list {
			trimmed := strings.TrimSpace(item)
			if trimmed == "" {
				continue
			}
			key := strings.ToLower(trimmed)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, trimmed)
		}
	}
	return out
}

func intersectCleanStrings(a, b []string) []string {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	bSet := normStringSet(b)
	seen := make(map[string]struct{}, len(a))
	var out []string
	for _, item := range a {
		trimmed := strings.TrimSpace(item)
		key := strings.ToLower(trimmed)
		if key == "" {
			continue
		}
		if _, inB := bSet[key]; !inB {
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}
