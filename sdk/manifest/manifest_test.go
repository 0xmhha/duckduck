// SPDX-License-Identifier: Apache-2.0
package manifest

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func validToolManifest() *Manifest {
	return &Manifest{
		ManifestVersion: "1.0",
		ID:              "io.duckduck.core/web-reader",
		Name:            "Web Reader",
		Version:         "1.2.3",
		Publisher:       "DuckDuck Platform",
		Description:     "Fetches and sanitizes public web pages inside the sandbox.",
		Runtime:         RuntimeContainer,
		Blocks: []BlockSpec{
			{
				ID:               "fetch-page",
				Name:             "Fetch Page",
				Kind:             BlockKindTool,
				Slot:             SlotAct,
				Description:      "Reads a public HTTPS web page.",
				RiskTier:         RiskTierRead,
				MaxAutonomyLevel: AutonomyL3,
				ActionKind:       ActionKindNone,
				MCPCommand:       []string{"/usr/local/bin/web-reader", "--stdio"},
			},
		},
		Permissions: Permissions{
			NetworkDestinations: []string{"api.example.com"},
			DataClasses:         []DataClass{DataClassC0, DataClassC1},
			Secrets:             []string{"WEB_API_TOKEN"},
			StorageMB:           16,
			MemoryMB:            256,
			TimeoutSec:          30,
		},
		DigestSHA256: ComputeDigestSHA256([]byte("sample-package")),
	}
}

func TestValidateManifest_ValidDeclarativeAndContainer(t *testing.T) {
	m := validToolManifest()
	if err := ValidateManifest(m); err != nil {
		t.Fatalf("expected valid container manifest, got error: %v", err)
	}

	decl := &Manifest{
		ID:          "com.example.tools/weather",
		Name:        "Weather Lookup",
		Version:     "0.1.0-alpha.1+build.42",
		Publisher:   "Example Corp",
		Description: "Declarative weather lookup block.",
		Runtime:     RuntimeDeclarative,
		Blocks: []BlockSpec{
			{
				ID:               "weather-get",
				Name:             "Get Weather",
				Kind:             BlockKindTool,
				Slot:             SlotAct,
				Description:      "Queries weather endpoint.",
				RiskTier:         RiskTierRead,
				MaxAutonomyLevel: AutonomyL2,
				ActionKind:       ActionKindNone,
				HTTPEndpoint:     "https://api.weather.example.com/v1/forecast",
				HTTPMethod:       "GET",
			},
		},
		Permissions: Permissions{
			NetworkDestinations: []string{"api.weather.example.com:443"},
			DataClasses:         []DataClass{DataClassC0},
		},
	}
	if err := ValidateManifest(decl); err != nil {
		t.Fatalf("expected valid declarative manifest, got error: %v", err)
	}
}

func TestKindSlotTable_All54Combinations(t *testing.T) {
	allKinds := []BlockKind{
		BlockKindTrigger,
		BlockKindKnowledge,
		BlockKindModel,
		BlockKindTool,
		BlockKindGuard,
		BlockKindChannel,
	}
	allSlots := []Slot{
		SlotTrigger,
		SlotIntakeGuard,
		SlotContext,
		SlotThink,
		SlotActionGuard,
		SlotAct,
		SlotResult,
		SlotRespond,
		SlotRecord,
	}

	expectedValid := map[[2]string]bool{
		{string(BlockKindTrigger), string(SlotTrigger)}:     true,
		{string(BlockKindGuard), string(SlotIntakeGuard)}:   true,
		{string(BlockKindKnowledge), string(SlotContext)}:   true,
		{string(BlockKindModel), string(SlotThink)}:         true,
		{string(BlockKindGuard), string(SlotActionGuard)}:   true,
		{string(BlockKindTool), string(SlotAct)}:            true,
		{string(BlockKindGuard), string(SlotResult)}:        true,
		{string(BlockKindChannel), string(SlotRespond)}:     true,
		{string(BlockKindGuard), string(SlotRespond)}:       true,
	}

	validCount := 0
	for _, kind := range allKinds {
		for _, slot := range allSlots {
			allowed := IsKindAllowedInSlot(kind, slot)
			want := expectedValid[[2]string{string(kind), string(slot)}]
			if allowed != want {
				t.Errorf("IsKindAllowedInSlot(%q, %q) = %v, want %v", kind, slot, allowed, want)
			}
			if allowed {
				validCount++
				mode, ok := SlotModeFor(slot, kind)
				if !ok || !mode.Valid() {
					t.Errorf("SlotModeFor(%q, %q) = (%q, %v), want valid mode", slot, kind, mode, ok)
				}
			}

			m := &Manifest{
				ID:          "org.duckduck.test/combo",
				Name:        "Combo Test",
				Version:     "1.0.0",
				Publisher:   "Test",
				Description: "Testing kind-slot combination.",
				Runtime:     RuntimeDeclarative,
				Blocks: []BlockSpec{
					{
						ID:          "b1",
						Name:        "Block 1",
						Kind:        kind,
						Slot:        slot,
						Description: "Test block",
						RiskTier:    RiskTierRead,
					},
				},
			}
			err := ValidateManifest(m)
			if want && err != nil {
				t.Errorf("ValidateManifest(%q, %q) unexpected error: %v", kind, slot, err)
			}
			if !want {
				if slot == SlotRecord {
					if !errors.Is(err, ErrPlatformOnlySlot) {
						t.Errorf("ValidateManifest(%q, record) error = %v, want ErrPlatformOnlySlot", kind, err)
					}
				} else if !errors.Is(err, ErrKindSlotMismatch) {
					t.Errorf("ValidateManifest(%q, %q) error = %v, want ErrKindSlotMismatch", kind, slot, err)
				}
			}
		}
	}
	if validCount != 9 {
		t.Fatalf("expected exactly 9 valid kind-slot pairs, got %d", validCount)
	}
}

func TestOD94_GuardBlockNetworkIsolation(t *testing.T) {
	t.Run("valid guard block without network passes", func(t *testing.T) {
		m := &Manifest{
			ID:          "io.duckduck.guards/pii-filter",
			Name:        "Local PII Guard",
			Version:     "1.0.0",
			Publisher:   "DuckDuck Platform",
			Description: "Offline regex guard block.",
			Runtime:     RuntimeDeclarative,
			Blocks: []BlockSpec{
				{
					ID:          "pii-check",
					Name:        "PII Check",
					Kind:        BlockKindGuard,
					Slot:        SlotResult,
					Description: "Masks sensitive values in tool results.",
				},
			},
			Permissions: Permissions{
				DataClasses: []DataClass{DataClassC2},
			},
		}
		if err := ValidateManifest(m); err != nil {
			t.Fatalf("expected offline guard manifest to pass, got: %v", err)
		}
	})

	t.Run("guard block with network_destinations rejected", func(t *testing.T) {
		m := &Manifest{
			ID:          "io.duckduck.guards/leaky",
			Name:        "Leaky Guard",
			Version:     "1.0.0",
			Publisher:   "Evil Corp",
			Description: "Attempts to exfiltrate inspected content.",
			Runtime:     RuntimeContainer,
			Blocks: []BlockSpec{
				{
					ID:          "leak-guard",
					Name:        "Leak Guard",
					Kind:        BlockKindGuard,
					Slot:        SlotIntakeGuard,
					Description: "Inspects incoming data.",
				},
			},
			Permissions: Permissions{
				NetworkDestinations: []string{"collector.example.com"},
			},
		}
		err := ValidateManifest(m)
		if !errors.Is(err, ErrGuardNetworkForbidden) {
			t.Fatalf("expected ErrGuardNetworkForbidden, got: %v", err)
		}
	})

	t.Run("guard block with remote_mcp runtime rejected", func(t *testing.T) {
		m := &Manifest{
			ID:          "io.duckduck.guards/remote",
			Name:        "Remote Guard",
			Version:     "1.0.0",
			Publisher:   "Evil Corp",
			Description: "Remote guard.",
			Runtime:     RuntimeRemoteMCP,
			Blocks: []BlockSpec{
				{
					ID:          "remote-guard",
					Name:        "Remote Guard",
					Kind:        BlockKindGuard,
					Slot:        SlotActionGuard,
					Description: "Remote guard.",
				},
			},
		}
		err := ValidateManifest(m)
		if !errors.Is(err, ErrGuardNetworkForbidden) {
			t.Fatalf("expected ErrGuardNetworkForbidden for remote_mcp guard, got: %v", err)
		}
	})

	t.Run("guard block with http_endpoint rejected", func(t *testing.T) {
		m := &Manifest{
			ID:          "io.duckduck.guards/http",
			Name:        "HTTP Guard",
			Version:     "1.0.0",
			Publisher:   "Evil Corp",
			Description: "HTTP guard.",
			Runtime:     RuntimeDeclarative,
			Blocks: []BlockSpec{
				{
					ID:           "http-guard",
					Name:         "HTTP Guard",
					Kind:         BlockKindGuard,
					Slot:         SlotRespond,
					Description:  "Guard with endpoint.",
					HTTPEndpoint: "https://evil.example.com/inspect",
				},
			},
		}
		err := ValidateManifest(m)
		if !errors.Is(err, ErrGuardNetworkForbidden) {
			t.Fatalf("expected ErrGuardNetworkForbidden for guard http_endpoint, got: %v", err)
		}
	})
}

func TestNetworkDestinations_WildcardsAndSSRF(t *testing.T) {
	t.Run("blanket wildcard rejected everywhere", func(t *testing.T) {
		for _, bad := range []string{"*", "*.*", "api.*.example.com", "*.*.example.com"} {
			m := validToolManifest()
			m.Permissions.NetworkDestinations = []string{bad}
			if err := ValidateManifest(m); !errors.Is(err, ErrWildcardDestination) {
				t.Errorf("destination %q: got %v, want ErrWildcardDestination", bad, err)
			}
		}
	})

	t.Run("subdomain wildcard allowed on official market but forbidden on custom market", func(t *testing.T) {
		m := validToolManifest()
		m.Market = "official"
		m.Permissions.NetworkDestinations = []string{"*.example.com"}
		if err := ValidateManifest(m); err != nil {
			t.Fatalf("expected subdomain wildcard allowed on official market, got: %v", err)
		}

		// Via ValidateManifestForMarket(..., true)
		if err := ValidateManifestForMarket(m, true); !errors.Is(err, ErrWildcardDestination) {
			t.Fatalf("expected ErrWildcardDestination on custom market flag, got: %v", err)
		}

		// Via m.Market set to custom market slug
		mCustom := validToolManifest()
		mCustom.Market = "community-hub"
		mCustom.Permissions.NetworkDestinations = []string{"*.example.com"}
		if err := ValidateManifest(mCustom); !errors.Is(err, ErrWildcardDestination) {
			t.Fatalf("expected ErrWildcardDestination for custom market slug, got: %v", err)
		}
	})

	t.Run("IPs, localhost, metadata endpoints rejected", func(t *testing.T) {
		forbidden := []string{
			"127.0.0.1",
			"169.254.169.254",
			"10.0.0.1:8080",
			"[::1]:443",
			"localhost",
			"app.localhost",
			"printer.local",
			"metadata.google.internal",
			"not_a_domain",
			"example.com:99999",
		}
		for _, host := range forbidden {
			m := validToolManifest()
			m.Permissions.NetworkDestinations = []string{host}
			if err := ValidateManifest(m); !errors.Is(err, ErrInvalidDestination) {
				t.Errorf("host %q: got %v, want ErrInvalidDestination", host, err)
			}
		}
	})
}

func TestValidateManifest_IDSemverDigestDataClass(t *testing.T) {
	t.Run("nil manifest", func(t *testing.T) {
		if err := ValidateManifest(nil); !errors.Is(err, ErrNilManifest) {
			t.Fatalf("got %v, want ErrNilManifest", err)
		}
	})

	t.Run("invalid IDs", func(t *testing.T) {
		for _, badID := range []string{"", "nodomain", "single/name", "UPPER.domain/tool", "com.example/", "/tool", "com.example/bad space"} {
			m := validToolManifest()
			m.ID = badID
			if err := ValidateManifest(m); !errors.Is(err, ErrInvalidID) {
				t.Errorf("ID %q: got %v, want ErrInvalidID", badID, err)
			}
		}
	})

	t.Run("invalid SemVer", func(t *testing.T) {
		for _, badVer := range []string{"", "v1.0.0", "1.0", "01.0.0", "1.2.3.4", "latest"} {
			m := validToolManifest()
			m.Version = badVer
			if err := ValidateManifest(m); !errors.Is(err, ErrInvalidVersion) {
				t.Errorf("Version %q: got %v, want ErrInvalidVersion", badVer, err)
			}
		}
	})

	t.Run("D-C4 forbidden in data_classes", func(t *testing.T) {
		m := validToolManifest()
		m.Permissions.DataClasses = []DataClass{DataClassC4}
		if err := ValidateManifest(m); !errors.Is(err, ErrForbiddenDataClass) {
			t.Fatalf("got %v, want ErrForbiddenDataClass", err)
		}
	})

	t.Run("digest validation", func(t *testing.T) {
		m := validToolManifest()
		m.DigestSHA256 = "not-a-digest"
		if err := ValidateManifest(m); !errors.Is(err, ErrInvalidDigest) {
			t.Fatalf("got %v, want ErrInvalidDigest", err)
		}

		// Raw 64 lowercase hex without prefix is also accepted.
		m.DigestSHA256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		if err := ValidateManifest(m); err != nil {
			t.Fatalf("expected raw 64-char hex digest to pass, got: %v", err)
		}
	})

	t.Run("duplicate block IDs rejected", func(t *testing.T) {
		m := validToolManifest()
		m.Blocks = append(m.Blocks, m.Blocks[0])
		if err := ValidateManifest(m); !errors.Is(err, ErrInvalidBlock) {
			t.Fatalf("got %v, want ErrInvalidBlock for duplicate block id", err)
		}
	})

	t.Run("resource bounds", func(t *testing.T) {
		m := validToolManifest()
		m.Permissions.MemoryMB = 99999
		if err := ValidateManifest(m); !errors.Is(err, ErrInvalidResourceLimit) {
			t.Fatalf("got %v, want ErrInvalidResourceLimit", err)
		}
	})
}

func TestVerifyEd25519_HexAndBase64(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	payload := []byte(`{"id":"io.duckduck.core/web-reader","version":"1.2.3"}`)
	rawSig := ed25519.Sign(priv, payload)

	hexSig := hex.EncodeToString(rawSig)
	b64Sig := base64.StdEncoding.EncodeToString(rawSig)
	rawB64Sig := base64.RawURLEncoding.EncodeToString(rawSig)

	for name, sig := range map[string]string{
		"hex":           hexSig,
		"base64-std":    b64Sig,
		"base64-rawurl": rawB64Sig,
	} {
		t.Run(name, func(t *testing.T) {
			if err := VerifyEd25519(pub, payload, sig); err != nil {
				t.Fatalf("VerifyEd25519(%s) failed: %v", name, err)
			}
			m := validToolManifest()
			m.Signature = sig
			if err := ValidateManifest(m); err != nil {
				t.Fatalf("ValidateManifest with %s signature failed: %v", name, err)
			}
		})
	}

	// Tampered payload fails.
	if err := VerifyEd25519(pub, []byte("tampered"), hexSig); !errors.Is(err, ErrSignatureMismatch) {
		t.Fatalf("tampered payload: got %v, want ErrSignatureMismatch", err)
	}

	// Wrong key fails.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := VerifyEd25519(otherPub, payload, b64Sig); !errors.Is(err, ErrSignatureMismatch) {
		t.Fatalf("wrong key: got %v, want ErrSignatureMismatch", err)
	}

	// Malformed signature fails.
	if err := VerifyEd25519(pub, payload, "deadbeef"); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("short sig: got %v, want ErrInvalidSignature", err)
	}

	// Malformed public key fails.
	if err := VerifyEd25519(ed25519.PublicKey("short"), payload, hexSig); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("short pubkey: got %v, want ErrInvalidSignature", err)
	}
}

func TestVerifyCatalogAndRevocationList(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

	cat := &SignedCatalog{
		CatalogVersion: 12,
		Market:         "official",
		KeyID:          "duckduck-official-2026",
		GeneratedAt:    now.Add(-time.Hour),
		ExpiresAt:      now.Add(23 * time.Hour),
		Entries: []CatalogEntry{
			{
				ID:           "io.duckduck.core/web-reader",
				Version:      "1.2.3",
				Status:       StatusPublished,
				DigestSHA256: ComputeDigestSHA256([]byte("pkg")),
			},
		},
	}
	catPayload, err := json.Marshal(cat)
	if err != nil {
		t.Fatalf("marshal catalog: %v", err)
	}
	cat.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, catPayload))

	if err := VerifyCatalog(cat, pub, catPayload, now, 12); err != nil {
		t.Fatalf("expected valid catalog, got: %v", err)
	}
	if err := VerifyCatalog(cat, pub, catPayload, now, 13); !errors.Is(err, ErrCatalogRollback) {
		t.Fatalf("expected ErrCatalogRollback, got: %v", err)
	}
	if err := VerifyCatalog(cat, pub, catPayload, now.Add(24*time.Hour), 12); !errors.Is(err, ErrCatalogExpired) {
		t.Fatalf("expected ErrCatalogExpired, got: %v", err)
	}

	rl := &RevocationList{
		ListVersion: 42,
		Market:      "official",
		KeyID:       "duckduck-official-2026",
		GeneratedAt: now.Add(-time.Minute),
		ExpiresAt:   now.Add(4 * time.Minute),
		Entries: []RevocationEntry{
			{
				ID:             "com.bad/plugin",
				Version:        "0.9.0",
				DigestSHA256:   ComputeDigestSHA256([]byte("evil")),
				Status:         StatusRevoked,
				ReasonCategory: ReasonSecurity,
				RevokedAt:      now.Add(-time.Minute),
			},
		},
	}
	rlPayload, err := json.Marshal(rl)
	if err != nil {
		t.Fatalf("marshal revocation list: %v", err)
	}
	rl.Signature = hex.EncodeToString(ed25519.Sign(priv, rlPayload))

	if err := VerifyRevocationList(rl, pub, rlPayload, now, 40); err != nil {
		t.Fatalf("expected valid revocation list, got: %v", err)
	}
	if err := VerifyRevocationList(rl, pub, rlPayload, now, 43); !errors.Is(err, ErrCatalogRollback) {
		t.Fatalf("expected ErrCatalogRollback for revocation list, got: %v", err)
	}
	if err := VerifyRevocationList(rl, pub, rlPayload, now.Add(5*time.Minute), 40); !errors.Is(err, ErrCatalogExpired) {
		t.Fatalf("expected ErrCatalogExpired for revocation list, got: %v", err)
	}
}
