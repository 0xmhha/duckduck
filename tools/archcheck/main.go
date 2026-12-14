// SPDX-License-Identifier: AGPL-3.0-only

// Command archcheck statically verifies DuckDuck's architectural import, capability,
// SQL-context, outbox, and SPDX license boundaries (ADR-013, ADR-041, OD-167).
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	RuleApacheIsolation = "AC-01"
	RuleRoleIsolation   = "AC-02"
	RuleOutboundHTTP    = "AC-03"
	RuleDDKContext      = "AC-04"
	RuleOutboxRef       = "AC-05"
	RuleSPDXHeader      = "AC-06"
)

// Violation describes a single static architecture or license boundary violation.
type Violation struct {
	RuleID  string
	Package string
	File    string
	Line    int
	Message string
}

func (v Violation) String() string {
	loc := v.File
	if loc == "" {
		loc = v.Package
	} else if v.Line > 0 {
		loc = fmt.Sprintf("%s:%d", v.File, v.Line)
	}
	return fmt.Sprintf("[%s] %s: %s", v.RuleID, loc, v.Message)
}

type goListPackage struct {
	Dir          string   `json:"Dir"`
	ImportPath   string   `json:"ImportPath"`
	Name         string   `json:"Name"`
	Standard     bool     `json:"Standard"`
	GoFiles      []string `json:"GoFiles"`
	TestGoFiles  []string `json:"TestGoFiles"`
	XTestGoFiles []string `json:"XTestGoFiles"`
	Imports      []string `json:"Imports"`
	TestImports  []string `json:"TestImports"`
	XTestImports []string `json:"XTestImports"`
	Deps         []string `json:"Deps"`
	Module       *struct {
		Path string `json:"Path"`
		Dir  string `json:"Dir"`
	} `json:"Module"`
}

var forbiddenHTTPSelectors = map[string]struct{}{
	"Get":              {},
	"Post":             {},
	"PostForm":         {},
	"Head":             {},
	"DefaultClient":    {},
	"DefaultTransport": {},
	"Client":           {},
	"Transport":        {},
}

func main() {
	rootFlag := flag.String("root", ".", "path to DuckDuck repository root")
	flag.Parse()

	absRoot, err := filepath.Abs(*rootFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "archcheck: resolve root: %v\n", err)
		os.Exit(2)
	}

	violations, err := CheckRepo(absRoot)
	if err != nil {
		fmt.Fprintf(os.Stderr, "archcheck: error: %v\n", err)
		os.Exit(2)
	}

	if len(violations) > 0 {
		for _, v := range violations {
			fmt.Fprintln(os.Stderr, v.String())
		}
		fmt.Fprintf(os.Stderr, "archcheck: FAILED with %d violation(s)\n", len(violations))
		os.Exit(1)
	}
	fmt.Println("archcheck: PASS (0 violations)")
}

// CheckRepo executes all 6 DuckDuck static architecture checks against repoRoot.
func CheckRepo(repoRoot string) ([]Violation, error) {
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return nil, err
	}
	if resolved, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = resolved
	}

	rootModPath, err := readModulePath(filepath.Join(absRoot, "go.mod"))
	if err != nil {
		return nil, fmt.Errorf("read root go.mod: %w", err)
	}

	modDirs, err := discoverGoModules(absRoot)
	if err != nil {
		return nil, fmt.Errorf("discover go modules: %w", err)
	}

	var allPkgs []goListPackage
	for _, modDir := range modDirs {
		pkgs, err := runGoList(modDir)
		if err != nil {
			return nil, fmt.Errorf("go list in %s: %w", modDir, err)
		}
		allPkgs = append(allPkgs, pkgs...)
	}

	var violations []Violation

	for _, pkg := range allPkgs {
		pkgDir := pkg.Dir
		if resolved, err := filepath.EvalSymlinks(pkgDir); err == nil {
			pkgDir = resolved
		}
		relDir, err := filepath.Rel(absRoot, pkgDir)
		if err != nil {
			continue
		}
		relDir = filepath.ToSlash(relDir)
		if relDir == "." {
			relDir = ""
		}

		// Rule 1 (AC-01): sdk/ and clients/ isolation.
		if isApacheAreaDir(relDir) {
			violations = append(violations, checkApacheIsolation(pkg, rootModPath)...)
		}

		// Rule 2 (AC-02): Role isolation and internal/lib purity.
		violations = append(violations, checkRoleAndLibIsolation(pkg, rootModPath)...)

		// Rules 3, 4, 5 (AC-03, AC-04, AC-05): AST checks over non-test production Go files.
		astViolations, err := checkPackageAST(absRoot, relDir, pkg)
		if err != nil {
			return nil, err
		}
		violations = append(violations, astViolations...)
	}

	// Rule 6 (AC-06): SPDX-License-Identifier header on every .go file in the repository.
	spdxViolations, err := checkSPDXHeaders(absRoot)
	if err != nil {
		return nil, err
	}
	violations = append(violations, spdxViolations...)

	sort.Slice(violations, func(i, j int) bool {
		if violations[i].RuleID != violations[j].RuleID {
			return violations[i].RuleID < violations[j].RuleID
		}
		if violations[i].File != violations[j].File {
			return violations[i].File < violations[j].File
		}
		if violations[i].Line != violations[j].Line {
			return violations[i].Line < violations[j].Line
		}
		return violations[i].Message < violations[j].Message
	})

	return violations, nil
}

func discoverGoModules(repoRoot string) ([]string, error) {
	var dirs []string
	err := filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "vendor" || name == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == "go.mod" {
			dirs = append(dirs, filepath.Dir(path))
		}
		return nil
	})
	sort.Strings(dirs)
	return dirs, err
}

func readModulePath(goModPath string) (string, error) {
	f, err := os.Open(goModPath)
	if err != nil {
		return "", err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "module ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				return strings.Trim(fields[1], `"`), nil
			}
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("module directive not found in %s", goModPath)
}

func runGoList(modDir string) ([]goListPackage, error) {
	cmd := exec.Command("go", "list", "-json", "./...")
	cmd.Dir = modDir
	cmd.Env = append(os.Environ(), "GOWORK=off")

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		errText := strings.TrimSpace(stderr.String())
		if strings.Contains(errText, "matched no packages") {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: %s", err, errText)
	}

	var pkgs []goListPackage
	dec := json.NewDecoder(&stdout)
	for {
		var pkg goListPackage
		if err := dec.Decode(&pkg); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("decode go list json: %w", err)
		}
		pkgs = append(pkgs, pkg)
	}
	return pkgs, nil
}

func isApacheAreaDir(relDir string) bool {
	return relDir == "sdk" || strings.HasPrefix(relDir, "sdk/") ||
		relDir == "clients" || strings.HasPrefix(relDir, "clients/")
}

func isSPDXApachePath(relPath string) bool {
	return strings.HasPrefix(relPath, "spec/") ||
		strings.HasPrefix(relPath, "sdk/") ||
		strings.HasPrefix(relPath, "clients/")
}

func isStdlibImport(imp string) bool {
	if imp == "" || imp == "C" || imp == "unsafe" {
		return true
	}
	first := imp
	if idx := strings.IndexByte(imp, '/'); idx >= 0 {
		first = imp[:idx]
	}
	return !strings.ContainsRune(first, '.')
}

func checkApacheIsolation(pkg goListPackage, rootModPath string) []Violation {
	var violations []Violation
	ownMod := ""
	if pkg.Module != nil {
		ownMod = pkg.Module.Path
	}
	internalPrefix := rootModPath + "/internal"

	seen := make(map[string]struct{})
	allImports := make([]string, 0, len(pkg.Imports)+len(pkg.TestImports)+len(pkg.XTestImports)+len(pkg.Deps))
	allImports = append(allImports, pkg.Imports...)
	allImports = append(allImports, pkg.TestImports...)
	allImports = append(allImports, pkg.XTestImports...)
	allImports = append(allImports, pkg.Deps...)

	for _, imp := range allImports {
		if _, dup := seen[imp]; dup {
			continue
		}
		seen[imp] = struct{}{}

		if imp == internalPrefix || strings.HasPrefix(imp, internalPrefix+"/") {
			violations = append(violations, Violation{
				RuleID:  RuleApacheIsolation,
				Package: pkg.ImportPath,
				Message: fmt.Sprintf("Apache-2.0 package %s must not import internal package %s", pkg.ImportPath, imp),
			})
			continue
		}

		if isStdlibImport(imp) {
			continue
		}

		// Allow only packages within the same Apache-2.0 module (e.g., sdk/... within sdk, clients/go/... within clients/go).
		if ownMod != "" && ownMod != rootModPath && (imp == ownMod || strings.HasPrefix(imp, ownMod+"/")) {
			continue
		}

		violations = append(violations, Violation{
			RuleID:  RuleApacheIsolation,
			Package: pkg.ImportPath,
			Message: fmt.Sprintf("Apache-2.0 package %s must not import non-stdlib external package %s", pkg.ImportPath, imp),
		})
	}
	return violations
}

func extractRoleName(importPath, rootModPath string) (string, bool) {
	prefix := rootModPath + "/internal/roles/"
	if !strings.HasPrefix(importPath, prefix) {
		return "", false
	}
	rest := strings.TrimPrefix(importPath, prefix)
	if rest == "" {
		return "", false
	}
	if idx := strings.IndexByte(rest, '/'); idx >= 0 {
		return rest[:idx], true
	}
	return rest, true
}

func checkRoleAndLibIsolation(pkg goListPackage, rootModPath string) []Violation {
	var violations []Violation

	imports := make([]string, 0, len(pkg.Imports)+len(pkg.TestImports)+len(pkg.XTestImports))
	imports = append(imports, pkg.Imports...)
	imports = append(imports, pkg.TestImports...)
	imports = append(imports, pkg.XTestImports...)

	// Rule 2: Roles under internal/roles/<role>/... must NEVER import another role's internal/ package.
	if selfRole, ok := extractRoleName(pkg.ImportPath, rootModPath); ok {
		seen := make(map[string]struct{})
		for _, imp := range imports {
			if _, dup := seen[imp]; dup {
				continue
			}
			seen[imp] = struct{}{}

			if targetRole, isRoleImp := extractRoleName(imp, rootModPath); isRoleImp && targetRole != selfRole {
				violations = append(violations, Violation{
					RuleID:  RuleRoleIsolation,
					Package: pkg.ImportPath,
					Message: fmt.Sprintf("role %q package %s must not import role %q package %s", selfRole, pkg.ImportPath, targetRole, imp),
				})
			}
		}
	}

	// Shared foundation purity (M-01 Section 1): internal/lib/* must not import internal/roles/* or internal/contracts/*.
	libPrefix := rootModPath + "/internal/lib/"
	if strings.HasPrefix(pkg.ImportPath, libPrefix) {
		rolesPrefix := rootModPath + "/internal/roles/"
		contractsPrefix := rootModPath + "/internal/contracts/"
		for _, imp := range imports {
			if strings.HasPrefix(imp, rolesPrefix) || strings.HasPrefix(imp, contractsPrefix) {
				violations = append(violations, Violation{
					RuleID:  RuleRoleIsolation,
					Package: pkg.ImportPath,
					Message: fmt.Sprintf("shared library %s must not import %s", pkg.ImportPath, imp),
				})
			}
		}
	}

	return violations
}

func isOutboundHTTPAllowed(relDir string) bool {
	return relDir == "internal/roles/egress" || strings.HasPrefix(relDir, "internal/roles/egress/") ||
		relDir == "internal/contracts/serviceauth" || strings.HasPrefix(relDir, "internal/contracts/serviceauth/") ||
		relDir == "cmd" || strings.HasPrefix(relDir, "cmd/") ||
		relDir == "clients" || strings.HasPrefix(relDir, "clients/") ||
		relDir == "tools" || strings.HasPrefix(relDir, "tools/")
}

func isDDKContextAllowed(relDir string) bool {
	return relDir == "internal/lib/dal" || strings.HasPrefix(relDir, "internal/lib/dal/") ||
		relDir == "tools/archcheck" || strings.HasPrefix(relDir, "tools/archcheck/")
}

func isOutboxRefAllowed(relDir string) bool {
	return relDir == "internal/lib/outboxappend" || strings.HasPrefix(relDir, "internal/lib/outboxappend/") ||
		relDir == "internal/roles/core" || strings.HasPrefix(relDir, "internal/roles/core/") ||
		relDir == "tools/archcheck" || strings.HasPrefix(relDir, "tools/archcheck/")
}

func isKeysTableOwnerACL(relDir string) bool {
	return relDir == "internal/roles/keys/internal/keystore" || strings.HasPrefix(relDir, "internal/roles/keys/internal/keystore/")
}

func checkPackageAST(repoRoot, relDir string, pkg goListPackage) ([]Violation, error) {
	if len(pkg.GoFiles) == 0 {
		return nil, nil
	}

	checkHTTP := !isOutboundHTTPAllowed(relDir)
	checkDDK := !isDDKContextAllowed(relDir)
	checkOutbox := !isOutboxRefAllowed(relDir)
	if !checkHTTP && !checkDDK && !checkOutbox {
		return nil, nil
	}

	fset := token.NewFileSet()
	var violations []Violation

	for _, fileName := range pkg.GoFiles {
		fullPath := filepath.Join(pkg.Dir, fileName)
		relFile, err := filepath.Rel(repoRoot, fullPath)
		if err != nil {
			relFile = fullPath
		}
		relFile = filepath.ToSlash(relFile)

		fileAST, err := parser.ParseFile(fset, fullPath, nil, 0)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", relFile, err)
		}

		// Collect local names bound to "net/http".
		httpAliases := make(map[string]struct{})
		if checkHTTP {
			for _, impSpec := range fileAST.Imports {
				impPath, err := strconv.Unquote(impSpec.Path.Value)
				if err != nil || impPath != "net/http" {
					continue
				}
				if impSpec.Name == nil {
					httpAliases["http"] = struct{}{}
				} else if impSpec.Name.Name == "." {
					pos := fset.Position(impSpec.Pos())
					violations = append(violations, Violation{
						RuleID:  RuleOutboundHTTP,
						Package: pkg.ImportPath,
						File:    relFile,
						Line:    pos.Line,
						Message: "dot-import of net/http is forbidden outside egress/serviceauth/cmd",
					})
				} else if impSpec.Name.Name != "_" {
					httpAliases[impSpec.Name.Name] = struct{}{}
				}
			}
		}

		ast.Inspect(fileAST, func(n ast.Node) bool {
			if n == nil {
				return false
			}
			switch node := n.(type) {
			case *ast.SelectorExpr:
				if checkHTTP && len(httpAliases) > 0 {
					if ident, ok := node.X.(*ast.Ident); ok {
						if _, isHTTP := httpAliases[ident.Name]; isHTTP {
							if _, forbidden := forbiddenHTTPSelectors[node.Sel.Name]; forbidden {
								pos := fset.Position(node.Pos())
								violations = append(violations, Violation{
									RuleID:  RuleOutboundHTTP,
									Package: pkg.ImportPath,
									File:    relFile,
									Line:    pos.Line,
									Message: fmt.Sprintf("outbound net/http client symbol %s.%s is forbidden outside internal/roles/egress, internal/contracts/serviceauth, and cmd/", ident.Name, node.Sel.Name),
								})
							}
						}
					}
				}
			case *ast.BasicLit:
				if node.Kind != token.STRING {
					return true
				}
				val, err := strconv.Unquote(node.Value)
				if err != nil {
					return true
				}
				lower := strings.ToLower(val)
				if checkDDK && (strings.Contains(lower, "ddk.") || strings.Contains(lower, "set_config")) {
					pos := fset.Position(node.Pos())
					violations = append(violations, Violation{
						RuleID:  RuleDDKContext,
						Package: pkg.ImportPath,
						File:    relFile,
						Line:    pos.Line,
						Message: "only internal/lib/dal may set or reference ddk.* PostgreSQL session settings",
					})
				}
				if checkOutbox && (strings.Contains(lower, "ops.realtime_event") || strings.Contains(lower, "ops.append_realtime_event")) {
					// The keys role's TableOwnerACL (OD-169) legitimately lists table-name keys
					// (exact "ops.realtime_event" identifier, never SQL queries) to enforce DEK ownership.
					if isKeysTableOwnerACL(relDir) && lower == "ops.realtime_event" {
						return true
					}
					pos := fset.Position(node.Pos())
					violations = append(violations, Violation{
						RuleID:  RuleOutboxRef,
						Package: pkg.ImportPath,
						File:    relFile,
						Line:    pos.Line,
						Message: "only internal/lib/outboxappend and internal/roles/core may reference ops.realtime_event",
					})
				}
			}
			return true
		})
	}

	return violations, nil
}

func checkSPDXHeaders(repoRoot string) ([]Violation, error) {
	var violations []Violation

	err := filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "vendor" || name == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}

		relPath, err := filepath.Rel(repoRoot, path)
		if err != nil {
			return err
		}
		relPath = filepath.ToSlash(relPath)

		expected := "AGPL-3.0-only"
		if isSPDXApachePath(relPath) {
			expected = "Apache-2.0"
		}

		found, lineNum, err := extractSPDXHeader(path)
		if err != nil {
			return err
		}
		if found == "" {
			violations = append(violations, Violation{
				RuleID:  RuleSPDXHeader,
				File:    relPath,
				Line:    1,
				Message: fmt.Sprintf("missing SPDX-License-Identifier header (expected %s)", expected),
			})
		} else if found != expected {
			violations = append(violations, Violation{
				RuleID:  RuleSPDXHeader,
				File:    relPath,
				Line:    lineNum,
				Message: fmt.Sprintf("invalid SPDX-License-Identifier %q (expected %s)", found, expected),
			})
		}
		return nil
	})
	return violations, err
}

func extractSPDXHeader(filePath string) (license string, lineNum int, err error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for i := 1; sc.Scan() && i <= 10; i++ {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "package ") {
			break
		}
		const prefix = "// SPDX-License-Identifier:"
		if strings.HasPrefix(line, prefix) {
			return strings.TrimSpace(strings.TrimPrefix(line, prefix)), i, nil
		}
	}
	if err := sc.Err(); err != nil {
		return "", 0, err
	}
	return "", 0, nil
}
