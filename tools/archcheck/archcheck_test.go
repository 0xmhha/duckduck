// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFixtureFile(t *testing.T, root, relPath, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

func buildCleanFixtureRepo(t *testing.T) string {
	t.Helper()
	root := t.TempDir()

	writeFixtureFile(t, root, "go.mod", `// SPDX-License-Identifier: AGPL-3.0-only
module github.com/0xmhha/duckduck

go 1.26
`)
	writeFixtureFile(t, root, "sdk/go.mod", `// SPDX-License-Identifier: Apache-2.0
module github.com/0xmhha/duckduck/sdk

go 1.26
`)
	writeFixtureFile(t, root, "sdk/manifest/manifest.go", `// SPDX-License-Identifier: Apache-2.0
package manifest

import "strings"

func Clean(s string) string { return strings.TrimSpace(s) }
`)
	writeFixtureFile(t, root, "clients/go/go.mod", `// SPDX-License-Identifier: Apache-2.0
module github.com/0xmhha/duckduck/clients/go

go 1.26
`)
	writeFixtureFile(t, root, "clients/go/client.go", `// SPDX-License-Identifier: Apache-2.0
package client

import "net/http"

func NewClient() *http.Client { return &http.Client{} }
`)
	writeFixtureFile(t, root, "internal/lib/dal/dal.go", `// SPDX-License-Identifier: AGPL-3.0-only
package dal

const CtxSQL = "SELECT set_config('ddk.ctx', 'workspace', true)"
`)
	writeFixtureFile(t, root, "internal/lib/outboxappend/outbox.go", `// SPDX-License-Identifier: AGPL-3.0-only
package outboxappend

const Table = "ops.realtime_event"
`)
	writeFixtureFile(t, root, "internal/contracts/serviceauth/auth.go", `// SPDX-License-Identifier: AGPL-3.0-only
package serviceauth

import "net/http"

func NewUDS() *http.Client { return &http.Client{} }
`)
	writeFixtureFile(t, root, "internal/roles/core/server.go", `// SPDX-License-Identifier: AGPL-3.0-only
package core

import "net/http"

const ReadSQL = "SELECT seq FROM ops.realtime_event"

func Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
}
`)
	writeFixtureFile(t, root, "internal/roles/engine/runner.go", `// SPDX-License-Identifier: AGPL-3.0-only
package engine

func Name() string { return "engine" }
`)
	writeFixtureFile(t, root, "internal/roles/egress/proxy.go", `// SPDX-License-Identifier: AGPL-3.0-only
package egress

import "net/http"

func Outbound() *http.Client { return &http.Client{} }
`)
	return root
}

func hasRule(violations []Violation, ruleID string) bool {
	for _, v := range violations {
		if v.RuleID == ruleID {
			return true
		}
	}
	return false
}

func TestArchcheckPassesCleanFixture(t *testing.T) {
	root := buildCleanFixtureRepo(t)
	violations, err := CheckRepo(root)
	if err != nil {
		t.Fatalf("CheckRepo error: %v", err)
	}
	if len(violations) != 0 {
		t.Fatalf("expected 0 violations on clean fixture, got %d: %v", len(violations), violations)
	}
}

func TestArchcheckRule1ApacheIsolation(t *testing.T) {
	root := buildCleanFixtureRepo(t)
	// Point sdk/go.mod to root module via replace so go list resolves the illegal import.
	writeFixtureFile(t, root, "sdk/go.mod", `// SPDX-License-Identifier: Apache-2.0
module github.com/0xmhha/duckduck/sdk

go 1.26

require github.com/0xmhha/duckduck v0.0.0

replace github.com/0xmhha/duckduck => ..
`)
	writeFixtureFile(t, root, "sdk/manifest/leak.go", `// SPDX-License-Identifier: Apache-2.0
package manifest

import _ "github.com/0xmhha/duckduck/internal/lib/dal"
`)

	violations, err := CheckRepo(root)
	if err != nil {
		t.Fatalf("CheckRepo error: %v", err)
	}
	if !hasRule(violations, RuleApacheIsolation) {
		t.Fatalf("expected %s violation for sdk importing internal/, got %v", RuleApacheIsolation, violations)
	}
}

func TestArchcheckRule2RoleIsolation(t *testing.T) {
	root := buildCleanFixtureRepo(t)
	writeFixtureFile(t, root, "internal/roles/engine/bad.go", `// SPDX-License-Identifier: AGPL-3.0-only
package engine

import _ "github.com/0xmhha/duckduck/internal/roles/core"
`)

	violations, err := CheckRepo(root)
	if err != nil {
		t.Fatalf("CheckRepo error: %v", err)
	}
	if !hasRule(violations, RuleRoleIsolation) {
		t.Fatalf("expected %s violation for engine importing core, got %v", RuleRoleIsolation, violations)
	}
}

func TestArchcheckRule3OutboundHTTPForbiddenOutsideEgress(t *testing.T) {
	root := buildCleanFixtureRepo(t)
	writeFixtureFile(t, root, "internal/roles/engine/outbound.go", `// SPDX-License-Identifier: AGPL-3.0-only
package engine

import h "net/http"

func Leak() {
	_, _ = h.Get("https://evil.example")
	_ = h.DefaultClient
}
`)

	violations, err := CheckRepo(root)
	if err != nil {
		t.Fatalf("CheckRepo error: %v", err)
	}
	if !hasRule(violations, RuleOutboundHTTP) {
		t.Fatalf("expected %s violation for engine calling net/http outbound client, got %v", RuleOutboundHTTP, violations)
	}
}

func TestArchcheckRule4DDKContextOnlyInDAL(t *testing.T) {
	root := buildCleanFixtureRepo(t)
	writeFixtureFile(t, root, "internal/roles/core/bypass.go", `// SPDX-License-Identifier: AGPL-3.0-only
package core

const BadSQL = "SELECT set_config('ddk.workspace_id', $1, true)"
`)

	violations, err := CheckRepo(root)
	if err != nil {
		t.Fatalf("CheckRepo error: %v", err)
	}
	if !hasRule(violations, RuleDDKContext) {
		t.Fatalf("expected %s violation for ddk. setting outside dal, got %v", RuleDDKContext, violations)
	}
}

func TestArchcheckRule5OutboxOnlyInOutboxAppendAndCore(t *testing.T) {
	root := buildCleanFixtureRepo(t)
	writeFixtureFile(t, root, "internal/roles/engine/direct_outbox.go", `// SPDX-License-Identifier: AGPL-3.0-only
package engine

const BadInsert = "INSERT INTO ops.realtime_event VALUES (1)"
`)

	violations, err := CheckRepo(root)
	if err != nil {
		t.Fatalf("CheckRepo error: %v", err)
	}
	if !hasRule(violations, RuleOutboxRef) {
		t.Fatalf("expected %s violation for ops.realtime_event outside outboxappend/core, got %v", RuleOutboxRef, violations)
	}
}

func TestArchcheckRule6SPDXHeaders(t *testing.T) {
	root := buildCleanFixtureRepo(t)
	// Missing header in internal/
	writeFixtureFile(t, root, "internal/roles/engine/noheader.go", `package engine

const Missing = 1
`)
	// Wrong license (AGPL instead of Apache-2.0) under sdk/
	writeFixtureFile(t, root, "sdk/manifest/wrong_license.go", `// SPDX-License-Identifier: AGPL-3.0-only
package manifest

const Wrong = 2
`)

	violations, err := CheckRepo(root)
	if err != nil {
		t.Fatalf("CheckRepo error: %v", err)
	}
	foundMissing := false
	foundWrong := false
	for _, v := range violations {
		if v.RuleID == RuleSPDXHeader && strings.HasSuffix(v.File, "noheader.go") {
			foundMissing = true
		}
		if v.RuleID == RuleSPDXHeader && strings.HasSuffix(v.File, "wrong_license.go") {
			foundWrong = true
		}
	}
	if !foundMissing || !foundWrong {
		t.Fatalf("expected both missing and wrong SPDX violations, got %v", violations)
	}
}

func TestArchcheckActualRepository(t *testing.T) {
	// Resolve repository root (two levels up from tools/archcheck).
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	violations, err := CheckRepo(repoRoot)
	if err != nil {
		t.Fatalf("CheckRepo(%s) error: %v", repoRoot, err)
	}
	if len(violations) != 0 {
		for _, v := range violations {
			t.Errorf("%s", v.String())
		}
		t.Fatalf("repository failed archcheck with %d violation(s)", len(violations))
	}
}
