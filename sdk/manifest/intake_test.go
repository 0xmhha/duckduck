// SPDX-License-Identifier: Apache-2.0
package manifest

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func validFullManifest() *Manifest {
	return &Manifest{
		ManifestVersion:  "duckduck.plugin.v1",
		ID:               "com.acme.tools/calendar-helper",
		Name:             "Acme Calendar Helper",
		Version:          "1.2.0",
		Publisher:        "Acme Inc.",
		Description:      "Reads upcoming calendar events and creates or cancels meetings on request.",
		Summary:          "Calendar read and meeting scheduling tool",
		License:          "Apache-2.0",
		DataHandling:     "Processes event titles and timestamps inside the workspace; sends API calls only to calendar.acme.example.com.",
		PrivacyPolicyURL: "https://calendar.acme.example.com/privacy",
		Categories:       []string{"calendar", "productivity"},
		Keywords:         []string{"calendar", "schedule"},
		Examples: []ExampleSpec{
			{
				Input:          "List my meetings tomorrow",
				ExpectedResult: "Returns titles and times of tomorrow's events",
			},
		},
		Compatibility: &CompatibilitySpec{
			Platform:    ">=0.1.0",
			MCPProtocol: "2025-03-26",
		},
		Runtime: RuntimeDeclarative,
		Blocks: []BlockSpec{
			{
				ID:               "calendar-read",
				Name:             "Read Calendar",
				Kind:             BlockKindTool,
				Slot:             SlotAct,
				Description:      "Reads calendar events in a date range.",
				RiskTier:         RiskTierRead,
				MaxAutonomyLevel: AutonomyL2,
				ActionKind:       ActionKindNone,
				HTTPEndpoint:     "https://calendar.acme.example.com/v1/events",
				HTTPMethod:       "GET",
				ConnectionID:     "conn-cal",
				IdempotencyKey:   "not_needed",
				DryRun:           "supported",
				Compensation:     "none",
				ServiceDomains:   []string{"calendar.acme.example.com"},
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"date": map[string]any{
							"type":        "string",
							"description": "Target ISO-8601 date",
						},
					},
				},
			},
			{
				ID:               "calendar-create",
				Name:             "Create Event",
				Kind:             BlockKindTool,
				Slot:             SlotAct,
				Description:      "Creates a new calendar event.",
				RiskTier:         RiskTierReversibleWrite,
				MaxAutonomyLevel: AutonomyL1,
				ActionKind:       ActionKindExternalSend,
				HTTPEndpoint:     "https://calendar.acme.example.com/v1/events",
				HTTPMethod:       "POST",
				ConnectionID:     "conn-cal",
				IdempotencyKey:   "supported:client_request_id",
				DryRun:           "supported",
				Compensation:     "calendar-cancel",
				ServiceDomains:   []string{"calendar.acme.example.com"},
			},
			{
				ID:               "calendar-cancel",
				Name:             "Cancel Event",
				Kind:             BlockKindTool,
				Slot:             SlotAct,
				Description:      "Cancels a previously created calendar event.",
				RiskTier:         RiskTierReversibleWrite,
				MaxAutonomyLevel: AutonomyL1,
				ActionKind:       ActionKindExternalSend,
				HTTPEndpoint:     "https://calendar.acme.example.com/v1/events/cancel",
				HTTPMethod:       "POST",
				ConnectionID:     "conn-cal",
				IdempotencyKey:   "supported:cancel_request_id",
				DryRun:           "supported",
				Compensation:     "calendar-create",
				ServiceDomains:   []string{"calendar.acme.example.com"},
			},
		},
		Permissions: Permissions{
			NetworkDestinations: []string{"calendar.acme.example.com"},
			DataClasses:         []DataClass{DataClassC2},
			Secrets:             []string{"acme_cal_oauth"},
			SecretRules: []SecretPermission{
				{
					ID:          "acme_cal_oauth",
					Purpose:     "OAuth access token for Acme Calendar API",
					TargetHosts: []string{"calendar.acme.example.com"},
					Placement:   "header",
					HeaderName:  "Authorization",
				},
			},
			StorageMB: 16,
		},
		Connections: []ConnectionSpec{
			{
				ConnectionID:    "conn-cal",
				ServiceName:     "Acme Calendar",
				ServiceCategory: "calendar",
				Domains:         []string{"calendar.acme.example.com"},
				Method:          ConnectionMethodDelegatedAuth,
				SecretRef:       "acme_cal_oauth",
				Scopes: []ConnectionScopeSpec{
					{
						ScopeID:     "cal.read",
						Label:       "Read events",
						Description: "Allows reading calendar events only.",
						Tools:       []string{"calendar-read"},
						ReadOnly:    true,
					},
					{
						ScopeID:     "cal.write",
						Label:       "Create and cancel events",
						Description: "Allows creating and canceling calendar events.",
						Tools:       []string{"calendar-create", "calendar-cancel"},
						ReadOnly:    false,
					},
				},
			},
		},
	}
}

func hasValidationCode(errs []ValidationError, code string) bool {
	for _, e := range errs {
		if e.Code == code {
			return true
		}
	}
	return false
}

func TestParseAndValidateRaw_LimitsSyntaxAndUnknownFields(t *testing.T) {
	opts := ValidateOptions{M0Strict: true, RequireFullMeta: true}

	t.Run("valid full manifest passes", func(t *testing.T) {
		raw, err := json.Marshal(validFullManifest())
		if err != nil {
			t.Fatal(err)
		}
		m, digest, errs := ParseAndValidateRaw(raw, opts)
		if len(errs) != 0 {
			t.Fatalf("expected 0 errors, got %v", errs)
		}
		if m == nil || m.ID != "com.acme.tools/calendar-helper" {
			t.Fatalf("unexpected parsed manifest: %+v", m)
		}
		if !strings.HasPrefix(digest, "sha256:") || len(digest) != len("sha256:")+64 {
			t.Fatalf("unexpected digest: %q", digest)
		}
	})

	t.Run("empty payload rejected", func(t *testing.T) {
		_, _, errs := ParseAndValidateRaw(nil, opts)
		if !hasValidationCode(errs, "F601_EMPTY") {
			t.Fatalf("expected F601_EMPTY, got %v", errs)
		}
	})

	t.Run("payload exceeding 256 KiB rejected", func(t *testing.T) {
		oversized := bytes.Repeat([]byte(" "), MaxRawManifestBytes+1)
		oversized[0] = '{'
		oversized[len(oversized)-1] = '}'
		_, _, errs := ParseAndValidateRaw(oversized, opts)
		if !hasValidationCode(errs, "F601_TOO_LARGE") {
			t.Fatalf("expected F601_TOO_LARGE, got %v", errs)
		}
	})

	t.Run("JSON nesting depth greater than 16 rejected", func(t *testing.T) {
		var b strings.Builder
		for i := 0; i < MaxManifestJSONDepth+1; i++ {
			b.WriteString(`{"a":`)
		}
		b.WriteString(`1`)
		for i := 0; i < MaxManifestJSONDepth+1; i++ {
			b.WriteString(`}`)
		}
		_, _, errs := ParseAndValidateRaw([]byte(b.String()), opts)
		if !hasValidationCode(errs, "F601_MAX_DEPTH") {
			t.Fatalf("expected F601_MAX_DEPTH, got %v", errs)
		}
	})

	t.Run("JSON nesting depth 16 does not trigger max depth", func(t *testing.T) {
		var b strings.Builder
		for i := 0; i < MaxManifestJSONDepth; i++ {
			b.WriteString(`{"a":`)
		}
		b.WriteString(`1`)
		for i := 0; i < MaxManifestJSONDepth; i++ {
			b.WriteString(`}`)
		}
		_, _, errs := ParseAndValidateRaw([]byte(b.String()), opts)
		if hasValidationCode(errs, "F601_MAX_DEPTH") {
			t.Fatalf("depth %d should not trigger F601_MAX_DEPTH, got %v", MaxManifestJSONDepth, errs)
		}
	})

	t.Run("invalid JSON and array root rejected", func(t *testing.T) {
		_, _, errs := ParseAndValidateRaw([]byte(`{broken`), opts)
		if !hasValidationCode(errs, "F601_INVALID_JSON") {
			t.Fatalf("expected F601_INVALID_JSON, got %v", errs)
		}
		_, _, errs = ParseAndValidateRaw([]byte(`[1,2,3]`), opts)
		if !hasValidationCode(errs, "F601_INVALID_JSON") {
			t.Fatalf("expected F601_INVALID_JSON for array root, got %v", errs)
		}
	})

	t.Run("unknown field rejected", func(t *testing.T) {
		raw, _ := json.Marshal(validFullManifest())
		var obj map[string]any
		_ = json.Unmarshal(raw, &obj)
		obj["unknown_permission_typo"] = true
		badRaw, _ := json.Marshal(obj)
		_, _, errs := ParseAndValidateRaw(badRaw, opts)
		if !hasValidationCode(errs, "F601_UNKNOWN_OR_MALFORMED_FIELD") {
			t.Fatalf("expected F601_UNKNOWN_OR_MALFORMED_FIELD, got %v", errs)
		}
	})

	t.Run("trailing JSON content rejected", func(t *testing.T) {
		raw, _ := json.Marshal(validFullManifest())
		raw = append(raw, []byte(` {"extra":1}`)...)
		_, _, errs := ParseAndValidateRaw(raw, opts)
		if !hasValidationCode(errs, "F601_INVALID_JSON") && !hasValidationCode(errs, "F601_TRAILING_DATA") {
			t.Fatalf("expected F601_INVALID_JSON or F601_TRAILING_DATA, got %v", errs)
		}
	})
}

func TestParseAndValidateRaw_ForbiddenFields(t *testing.T) {
	forbidden := []string{
		"signature",
		"digest_sha256",
		"verified",
		"priority",
		"rating",
		"provenance",
		"verification_result",
	}
	baseRaw, err := json.Marshal(validFullManifest())
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range forbidden {
		t.Run(field, func(t *testing.T) {
			var obj map[string]any
			if err := json.Unmarshal(baseRaw, &obj); err != nil {
				t.Fatal(err)
			}
			obj[field] = "spoofed-value"
			raw, _ := json.Marshal(obj)
			_, _, errs := ParseAndValidateRaw(raw, ValidateOptions{M0Strict: true})
			if !hasValidationCode(errs, "F601_FORBIDDEN_FIELD") {
				t.Fatalf("field %q: expected F601_FORBIDDEN_FIELD, got %v", field, errs)
			}
		})
	}
}

func TestParseAndValidateRaw_EmbeddedSecretsNeverLeaked(t *testing.T) {
	secrets := []struct {
		name   string
		secret string
	}{
		{"openai_sk", "sk-" + "proj-AbCdEf0123456789ZzYyXxWwVv"},
		{"aws_akia", "AKIA" + "IOSFODNN7EXAMPLE"},
		{"github_pat", "ghp" + "_1234567890abcdefghij1234567890"},
		{"slack_token", "xoxb" + "-123456789012-abcdefghij123456"},
		{"private_key_pem", "-----BEGIN " + "RSA PRIVATE KEY-----"},
		{"jwt", strings.Join([]string{"eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", "eyJ" + "zdWIiOiIxMjM0NTY3ODkwIn0", "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"}, ".")},
	}

	for _, tc := range secrets {
		t.Run(tc.name, func(t *testing.T) {
			m := validFullManifest()
			m.Description = "Helper using embedded token " + tc.secret + " for testing"
			raw, _ := json.Marshal(m)
			_, _, errs := ParseAndValidateRaw(raw, ValidateOptions{M0Strict: true, RequireFullMeta: true})
			if !hasValidationCode(errs, "F601_SECRET_LITERAL_FORBIDDEN") {
				t.Fatalf("secret %s: expected F601_SECRET_LITERAL_FORBIDDEN, got %v", tc.name, errs)
			}
			for _, ve := range errs {
				if strings.Contains(ve.Message, tc.secret) || strings.Contains(ve.Error(), tc.secret) {
					t.Fatalf("secret %s leaked in validation error: %s", tc.name, ve.Error())
				}
			}
		})
	}

	// Also verify nested array secret detection without leaking.
	t.Run("secret inside examples array", func(t *testing.T) {
		sec := "sk-nested-0123456789abcdefghijklmno"
		m := validFullManifest()
		m.Examples = []ExampleSpec{{Input: "use " + sec, ExpectedResult: "ok"}}
		raw, _ := json.Marshal(m)
		_, _, errs := ParseAndValidateRaw(raw, ValidateOptions{M0Strict: true, RequireFullMeta: true})
		if !hasValidationCode(errs, "F601_SECRET_LITERAL_FORBIDDEN") {
			t.Fatalf("expected F601_SECRET_LITERAL_FORBIDDEN in nested array, got %v", errs)
		}
		for _, ve := range errs {
			if strings.Contains(ve.Error(), sec) {
				t.Fatalf("nested secret leaked in error: %s", ve.Error())
			}
		}
	})
}

func TestParseAndValidateRaw_MultiErrorCollectionSinglePass(t *testing.T) {
	m := validFullManifest()
	m.ID = "bad-id-no-domain"
	m.Version = "not-semver"
	m.ManifestVersion = "99.0"
	m.Permissions.DataClasses = []DataClass{DataClassC4}
	m.Blocks[1].Compensation = "none"
	m.Description = "Leaks AKIAIOSFODNN7EXAMPLE in one pass"

	raw, _ := json.Marshal(m)
	_, _, errs := ParseAndValidateRaw(raw, ValidateOptions{M0Strict: true, RequireFullMeta: true})

	wantCodes := []string{
		"F601_SECRET_LITERAL_FORBIDDEN",
		"F601_UNSUPPORTED_VERSION",
		"F601_INVALID_ID",
		"F601_INVALID_SEMVER",
		"F604_DC4_FORBIDDEN",
		"F603_MISSING_COMPENSATION",
	}
	for _, code := range wantCodes {
		if !hasValidationCode(errs, code) {
			t.Errorf("multi-error single pass missing expected code %q; got %v", code, errs)
		}
	}
}

func TestPlatformNamespaceReservation(t *testing.T) {
	for _, id := range []string{
		"duckduck.platform/safe-web-read",
		"platform/internal-tool",
		"io.duckduck.platform/core",
		"DUCKDUCK.PLATFORM/upper",
	} {
		if !IsPlatformNamespace(id) {
			t.Errorf("IsPlatformNamespace(%q) = false, want true", id)
		}
	}
	for _, id := range []string{
		"duckduck.official/calendar-tool",
		"com.acme/platform-helper",
	} {
		if IsPlatformNamespace(id) {
			t.Errorf("IsPlatformNamespace(%q) = true, want false", id)
		}
	}

	m := validFullManifest()
	m.ID = "duckduck.platform/spoofed"

	errs := ValidateManifestStrict(m, ValidateOptions{M0Strict: true, RequireFullMeta: true, AllowPlatformNamespace: false})
	if !hasValidationCode(errs, "F601_PLATFORM_NAMESPACE_RESERVED") {
		t.Fatalf("expected F601_PLATFORM_NAMESPACE_RESERVED when AllowPlatformNamespace=false, got %v", errs)
	}

	errsAllowed := ValidateManifestStrict(m, ValidateOptions{M0Strict: true, RequireFullMeta: true, AllowPlatformNamespace: true})
	if len(errsAllowed) != 0 {
		t.Fatalf("expected 0 errors when AllowPlatformNamespace=true, got %v", errsAllowed)
	}
}

func TestF603_ToolDeclarationRules(t *testing.T) {
	opts := ValidateOptions{M0Strict: true, RequireFullMeta: true}

	t.Run("idempotency_key not_needed forbidden on writes, supported:<arg> valid", func(t *testing.T) {
		m := validFullManifest()
		m.Blocks[1].IdempotencyKey = "not_needed"
		errs := ValidateManifestStrict(m, opts)
		if !hasValidationCode(errs, "F603_IDEMPOTENCY_NOT_NEEDED_WRITE") {
			t.Fatalf("expected F603_IDEMPOTENCY_NOT_NEEDED_WRITE, got %v", errs)
		}

		m2 := validFullManifest()
		m2.Blocks[1].IdempotencyKey = "supported:"
		errs2 := ValidateManifestStrict(m2, opts)
		if !hasValidationCode(errs2, "F603_INVALID_IDEMPOTENCY_KEY") {
			t.Fatalf("expected F603_INVALID_IDEMPOTENCY_KEY, got %v", errs2)
		}

		arg, ok := ExtractIdempotencyArg("supported:req_id_1")
		if !ok || arg != "req_id_1" {
			t.Fatalf("ExtractIdempotencyArg got (%q, %v), want (req_id_1, true)", arg, ok)
		}
		if _, ok := ExtractIdempotencyArg("unsupported"); ok {
			t.Fatal("ExtractIdempotencyArg should return false for unsupported")
		}
	})

	t.Run("reversible_write requires valid compensation target", func(t *testing.T) {
		m := validFullManifest()
		m.Blocks[1].Compensation = ""
		errs := ValidateManifestStrict(m, opts)
		if !hasValidationCode(errs, "F603_MISSING_COMPENSATION") {
			t.Fatalf("expected F603_MISSING_COMPENSATION, got %v", errs)
		}

		m2 := validFullManifest()
		m2.Blocks[1].Compensation = "nonexistent-undo-tool"
		errs2 := ValidateManifestStrict(m2, opts)
		if !hasValidationCode(errs2, "F603_COMPENSATION_NOT_FOUND") {
			t.Fatalf("expected F603_COMPENSATION_NOT_FOUND, got %v", errs2)
		}
	})

	t.Run("service_domains outside network_destinations rejected", func(t *testing.T) {
		m := validFullManifest()
		m.Blocks[0].ServiceDomains = []string{"undeclared.other.example.com"}
		errs := ValidateManifestStrict(m, opts)
		if !hasValidationCode(errs, "F603_SERVICE_DOMAIN_UNDECLARED") {
			t.Fatalf("expected F603_SERVICE_DOMAIN_UNDECLARED, got %v", errs)
		}
	})

	t.Run("input_schema credential, card, OTP, and RRN parameters rejected", func(t *testing.T) {
		badKeys := []string{"password", "api_key", "card_number", "cvv", "rrn", "otp", "resident_number"}
		for _, k := range badKeys {
			m := validFullManifest()
			m.Blocks[0].InputSchema = map[string]any{
				"type": "object",
				"properties": map[string]any{
					"nested": map[string]any{
						"type": "object",
						"properties": map[string]any{
							k: map[string]any{"type": "string"},
						},
					},
				},
			}
			errs := ValidateManifestStrict(m, opts)
			if !hasValidationCode(errs, "F603_FORBIDDEN_CREDENTIAL_PARAM") {
				t.Errorf("input_schema key %q: expected F603_FORBIDDEN_CREDENTIAL_PARAM, got %v", k, errs)
			}
		}
	})

	t.Run("money_out rejected in M0Strict", func(t *testing.T) {
		m := validFullManifest()
		m.Blocks[1].ActionKind = ActionKindMoneyOut
		errs := ValidateManifestStrict(m, opts)
		if !hasValidationCode(errs, "F603_MONEY_OUT_M0_REJECTED") {
			t.Fatalf("expected F603_MONEY_OUT_M0_REJECTED, got %v", errs)
		}
	})

	t.Run("dry_run invalid or missing with RequireFullMeta", func(t *testing.T) {
		m := validFullManifest()
		m.Blocks[0].DryRun = "maybe"
		if errs := ValidateManifestStrict(m, opts); !hasValidationCode(errs, "F603_INVALID_DRY_RUN") {
			t.Fatalf("expected F603_INVALID_DRY_RUN, got %v", errs)
		}
		m.Blocks[0].DryRun = ""
		if errs := ValidateManifestStrict(m, opts); !hasValidationCode(errs, "F603_MISSING_DRY_RUN") {
			t.Fatalf("expected F603_MISSING_DRY_RUN, got %v", errs)
		}
	})
}

func TestF604_PermissionsAndRiskOrderedSummary(t *testing.T) {
	opts := ValidateOptions{M0Strict: true, RequireFullMeta: true}

	t.Run("M0 bans wildcards even on official market", func(t *testing.T) {
		m := validFullManifest()
		m.Market = "official"
		m.Permissions.NetworkDestinations = []string{"*.acme.example.com"}
		errs := ValidateManifestStrict(m, opts)
		if !hasValidationCode(errs, "F604_INVALID_NETWORK") {
			t.Fatalf("expected F604_INVALID_NETWORK for wildcard in M0, got %v", errs)
		}
	})

	t.Run("M0 bans D-C3 and always forbids D-C4", func(t *testing.T) {
		m := validFullManifest()
		m.Permissions.DataClasses = []DataClass{DataClassC3}
		if errs := ValidateManifestStrict(m, opts); !hasValidationCode(errs, "F604_DC3_M0_REJECTED") {
			t.Fatalf("expected F604_DC3_M0_REJECTED, got %v", errs)
		}

		m.Permissions.DataClasses = []DataClass{DataClassC4}
		if errs := ValidateManifestStrict(m, ValidateOptions{M0Strict: false}); !hasValidationCode(errs, "F604_DC4_FORBIDDEN") {
			t.Fatalf("expected F604_DC4_FORBIDDEN, got %v", errs)
		}
	})

	t.Run("secret_rules target_hosts must be subset of network_destinations and valid placement", func(t *testing.T) {
		m := validFullManifest()
		m.Permissions.SecretRules[0].TargetHosts = []string{"evil.example.com"}
		m.Permissions.SecretRules[0].Placement = "cookie"
		errs := ValidateManifestStrict(m, opts)
		if !hasValidationCode(errs, "F604_SECRET_HOST_UNDECLARED") {
			t.Fatalf("expected F604_SECRET_HOST_UNDECLARED, got %v", errs)
		}
		if !hasValidationCode(errs, "F615_INVALID_PLACEMENT") {
			t.Fatalf("expected F615_INVALID_PLACEMENT, got %v", errs)
		}
	})

	t.Run("BuildPermissionSummary strict 1..9 risk-descending order, provenance, deterministic digest", func(t *testing.T) {
		m := validFullManifest()
		m.Runtime = RuntimeRemoteMCP
		m.Operator = &OperatorSpec{Name: "Acme Cloud", Region: "KR"}
		m.Permissions.DataClasses = []DataClass{DataClassC2, DataClassC3}
		m.Permissions.NetworkDestinations = []string{"calendar.acme.example.com", "*.cdn.acme.example.com"}
		m.Blocks = append(m.Blocks, BlockSpec{
			ID:               "calendar-purge",
			Name:             "Purge All",
			Kind:             BlockKindTool,
			Slot:             SlotAct,
			Description:      "Irreversibly purges events",
			RiskTier:         RiskTierIrreversibleWrite,
			ActionKind:       ActionKindPermanentDelete,
			IdempotencyKey:   "unsupported",
			DryRun:           "unsupported",
			Compensation:     "none",
		})

		sum1, err := BuildPermissionSummary(m, nil)
		if err != nil {
			t.Fatalf("BuildPermissionSummary failed: %v", err)
		}
		sum2, err := BuildPermissionSummary(m, nil)
		if err != nil {
			t.Fatalf("BuildPermissionSummary 2nd call failed: %v", err)
		}
		if sum1.DigestSHA256 != sum2.DigestSHA256 {
			t.Fatalf("digest not deterministic: %q != %q", sum1.DigestSHA256, sum2.DigestSHA256)
		}

		seenRanks := make(map[int]bool)
		prevRank := 0
		for _, item := range sum1.Items {
			if item.RiskRank < prevRank {
				t.Fatalf("items out of risk order: rank %d followed rank %d (%+v)", item.RiskRank, prevRank, sum1.Items)
			}
			prevRank = item.RiskRank
			seenRanks[item.RiskRank] = true
			if item.Provenance != ProvenancePlatform {
				t.Fatalf("item %q provenance = %q, want %q", item.ID, item.Provenance, ProvenancePlatform)
			}
		}
		for r := 1; r <= 9; r++ {
			if !seenRanks[r] {
				t.Errorf("expected risk rank %d to appear in summary; items=%+v", r, sum1.Items)
			}
		}

		// Escalating effective risk via verification changes digest.
		sumEscalated, err := BuildPermissionSummary(m, []ToolSummaryInput{
			{BlockID: "calendar-read", Name: "Read Calendar", EffectiveRisk: RiskTierIrreversibleWrite},
		})
		if err != nil {
			t.Fatal(err)
		}
		if sumEscalated.DigestSHA256 == sum1.DigestSHA256 {
			t.Fatal("expected summary digest to change when effective tool risk escalates")
		}

		// Nil manifest returns ErrNilManifest.
		if _, err := BuildPermissionSummary(nil, nil); !errors.Is(err, ErrNilManifest) {
			t.Fatalf("expected ErrNilManifest, got %v", err)
		}

		// Empty permissions yields single rank-9 "none" item.
		minimal := &Manifest{Runtime: RuntimeDeclarative}
		minSum, err := BuildPermissionSummary(minimal, nil)
		if err != nil || len(minSum.Items) != 1 || minSum.Items[0].ID != "none" || minSum.Items[0].RiskRank != 9 {
			t.Fatalf("unexpected minimal permission summary: %+v, err=%v", minSum, err)
		}
	})
}

func TestF605_ConnectionsAndScopes(t *testing.T) {
	opts := ValidateOptions{M0Strict: true, RequireFullMeta: true}

	t.Run("permissions.secrets requires matching connections[] entry", func(t *testing.T) {
		m := validFullManifest()
		m.Connections = nil
		errs := ValidateManifestStrict(m, opts)
		if !hasValidationCode(errs, "F605_SECRET_WITHOUT_CONNECTION") {
			t.Fatalf("expected F605_SECRET_WITHOUT_CONNECTION, got %v", errs)
		}
	})

	t.Run("read+write connection must provide read-only scope", func(t *testing.T) {
		m := validFullManifest()
		m.Connections[0].Scopes = []ConnectionScopeSpec{
			{
				ScopeID:  "cal.all",
				Label:    "All access",
				Tools:    []string{"calendar-read", "calendar-create", "calendar-cancel"},
				ReadOnly: false,
			},
		}
		errs := ValidateManifestStrict(m, opts)
		if !hasValidationCode(errs, "F605_READONLY_SCOPE_REQUIRED") {
			t.Fatalf("expected F605_READONLY_SCOPE_REQUIRED, got %v", errs)
		}
	})

	t.Run("tool referencing connection_id must appear in at least one scope", func(t *testing.T) {
		m := validFullManifest()
		m.Connections[0].Scopes[1].Tools = []string{"calendar-create"} // calendar-cancel omitted!
		errs := ValidateManifestStrict(m, opts)
		if !hasValidationCode(errs, "F605_UNSCOPED_TOOL") {
			t.Fatalf("expected F605_UNSCOPED_TOOL, got %v", errs)
		}
	})

	t.Run("M0 bans browser_session and public_service", func(t *testing.T) {
		m := validFullManifest()
		m.Connections[0].Method = ConnectionMethodBrowserSession
		m.Connections[0].ServiceCategory = "public_service"
		errs := ValidateManifestStrict(m, opts)
		if !hasValidationCode(errs, "F605_BROWSER_SESSION_M0_REJECTED") {
			t.Fatalf("expected F605_BROWSER_SESSION_M0_REJECTED, got %v", errs)
		}
		if !hasValidationCode(errs, "F605_PUBLIC_SERVICE_M0_REJECTED") {
			t.Fatalf("expected F605_PUBLIC_SERVICE_M0_REJECTED, got %v", errs)
		}
	})

	t.Run("connection domain must be subset of network_destinations", func(t *testing.T) {
		m := validFullManifest()
		m.Connections[0].Domains = []string{"other.acme.example.com"}
		errs := ValidateManifestStrict(m, opts)
		if !hasValidationCode(errs, "F605_DOMAIN_UNDECLARED") {
			t.Fatalf("expected F605_DOMAIN_UNDECLARED, got %v", errs)
		}
	})
}

func TestF611_DeclarativeRestrictions(t *testing.T) {
	opts := ValidateOptions{M0Strict: true, RequireFullMeta: true}

	t.Run("M0 bans skills[] and policies[] with Korean message", func(t *testing.T) {
		m := validFullManifest()
		m.Skills = []any{map[string]any{"name": "helper"}}
		errs := ValidateManifestStrict(m, opts)
		if !hasValidationCode(errs, "F611_SKILLS_POLICIES_UNSUPPORTED") {
			t.Fatalf("expected F611_SKILLS_POLICIES_UNSUPPORTED, got %v", errs)
		}
		foundMsg := false
		for _, e := range errs {
			if e.Code == "F611_SKILLS_POLICIES_UNSUPPORTED" && strings.Contains(e.Message, "Skill을 넣는 기능이 아직 없다") {
				foundMsg = true
			}
		}
		if !foundMsg {
			t.Fatalf("expected Korean M0 skill ban message, got %v", errs)
		}

		m2 := validFullManifest()
		m2.Policies = []any{map[string]any{"rule": "relax"}}
		if errs2 := ValidateManifestStrict(m2, opts); !hasValidationCode(errs2, "F611_SKILLS_POLICIES_UNSUPPORTED") {
			t.Fatalf("expected F611_SKILLS_POLICIES_UNSUPPORTED for policies[], got %v", errs2)
		}
	})

	t.Run("executable extensions, shebang, and ELF content rejected", func(t *testing.T) {
		cases := []struct {
			name string
			file ContentFileSpec
		}{
			{"shell_ext", ContentFileSpec{Path: "scripts/run.sh", Content: "echo hi"}},
			{"shebang", ContentFileSpec{Path: "config/helper.txt", Content: "#!/bin/sh\nwhoami"}},
			{"elf_binary", ContentFileSpec{Path: "data/blob.dat", Content: "\x7fELF\x02\x01\x01\x00"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				m := validFullManifest()
				m.Content = []ContentFileSpec{tc.file}
				errs := ValidateManifestStrict(m, opts)
				if !hasValidationCode(errs, "F611_EXECUTABLE_FORBIDDEN") {
					t.Fatalf("%s: expected F611_EXECUTABLE_FORBIDDEN, got %v", tc.name, errs)
				}
			})
		}

		// Plain JSON data file is allowed in declarative runtime.
		mClean := validFullManifest()
		mClean.Content = []ContentFileSpec{{Path: "config/routes.json", Content: `{"version":1}`}}
		if errs := ValidateManifestStrict(mClean, opts); len(errs) != 0 {
			t.Fatalf("expected clean json content to pass, got %v", errs)
		}
	})
}

func TestSemVerComparators(t *testing.T) {
	if CompareSemVer("1.0.0", "1.0.1") != -1 {
		t.Fatal("expected 1.0.0 < 1.0.1")
	}
	if CompareSemVer("1.2.0", "1.1.9") != 1 {
		t.Fatal("expected 1.2.0 > 1.1.9")
	}
	if CompareSemVer("1.0.0-alpha.1", "1.0.0") != -1 {
		t.Fatal("expected pre-release < release")
	}
	if CompareSemVer("2.0.0", "2.0.0") != 0 {
		t.Fatal("expected equal versions to compare 0")
	}

	if !IsPatchUpgradeOnly("1.2.0", "1.2.1") {
		t.Fatal("1.2.0 -> 1.2.1 must be patch-only upgrade")
	}
	for _, pair := range [][2]string{
		{"1.2.0", "1.2.0"},
		{"1.2.2", "1.2.1"},
		{"1.2.0", "1.3.0"},
		{"1.2.0", "2.0.0"},
		{"1.2.0", "1.2.1-rc.1"},
	} {
		if IsPatchUpgradeOnly(pair[0], pair[1]) {
			t.Errorf("IsPatchUpgradeOnly(%q, %q) = true, want false", pair[0], pair[1])
		}
	}
}
