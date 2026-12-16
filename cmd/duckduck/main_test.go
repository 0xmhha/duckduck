// SPDX-License-Identifier: AGPL-3.0-only
package main

import "testing"

func TestF824_CheckSafeStartupConfigRefusesSafetyDisables(t *testing.T) {
	// Clean baseline must succeed.
	if err := checkSafeStartupConfig(); err != nil {
		t.Fatalf("clean env should pass checkSafeStartupConfig, got: %v", err)
	}

	forbidden := []string{
		"DUCKDUCK_DISABLE_GUARD",
		"DUCKDUCK_DISABLE_AUDIT",
		"DUCKDUCK_DISABLE_SANDBOX_CHECK",
		"DUCKDUCK_DISABLE_RECALL",
	}
	for _, key := range forbidden {
		t.Run(key, func(t *testing.T) {
			t.Setenv(key, "true")
			if err := checkSafeStartupConfig(); err == nil {
				t.Fatalf("expected checkSafeStartupConfig to fail closed when %s=true", key)
			}
		})
	}
}

func TestF502_EffectiveDevAllowRuncBlockedInProduction(t *testing.T) {
	t.Setenv("DUCKDUCK_ENV", "production")
	if effectiveDevAllowRunc(true) {
		t.Fatal("expected effectiveDevAllowRunc(true) to return false when DUCKDUCK_ENV=production")
	}
}
