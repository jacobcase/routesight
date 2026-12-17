package lint_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

const modPrefix = "github.com/jacobcase/routesight/go/"

// TestImportGraphBoundaries enforces docs/design.md §Package map and
// docs/security-spec.md package-confinement rules across all non-test Go files.
func TestImportGraphBoundaries(t *testing.T) {
	goRoot := filepath.Join("..", "..")
	fset := token.NewFileSet()

	err := filepath.WalkDir(filepath.Join(goRoot, "internal"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(goRoot, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, "internal/proto/") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			t.Errorf("parse %s: %v", rel, err)
			return nil
		}
		for _, imp := range f.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			checkImport(t, rel, p)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk internal/: %v", err)
	}
}

func checkImport(t *testing.T, file, imp string) {
	t.Helper()
	if imp == "github.com/hashicorp/raft-boltdb" || strings.HasPrefix(imp, "github.com/hashicorp/raft-boltdb/") {
		t.Errorf("%s: forbidden import %q (raft-boltdb is banned)", file, imp)
	}
	if (imp == "github.com/hashicorp/raft" || strings.HasPrefix(imp, "github.com/hashicorp/raft/")) &&
		!strings.HasPrefix(file, "internal/cp/cluster/") {
		t.Errorf("%s: hashicorp/raft may only be imported by internal/cp/cluster", file)
	}
	if strings.HasPrefix(file, "internal/agent/") && strings.HasPrefix(imp, modPrefix+"internal/cp") {
		t.Errorf("%s: internal/agent must not import %s", file, imp)
	}
	if strings.HasPrefix(file, "internal/audit/") && imp == modPrefix+"internal/events" {
		t.Errorf("%s: internal/audit must not import internal/events", file)
	}
	if strings.HasPrefix(file, "internal/events/") {
		for _, banned := range []string{
			modPrefix + "internal/audit",
			modPrefix + "internal/icmperr",
			modPrefix + "internal/triggers",
		} {
			if imp == banned || strings.HasPrefix(imp, banned+"/") {
				t.Errorf("%s: internal/events must not import %s", file, imp)
			}
		}
	}
	if strings.HasPrefix(file, "internal/icmperr/") && strings.HasPrefix(imp, modPrefix+"internal/") {
		allowed := strings.HasPrefix(imp, modPrefix+"internal/events") ||
			strings.HasPrefix(imp, modPrefix+"internal/metrics") ||
			strings.HasPrefix(imp, modPrefix+"internal/platform") ||
			strings.HasPrefix(imp, modPrefix+"internal/wire")
		if !allowed {
			t.Errorf("%s: internal/icmperr may only import events, metrics, platform, wire (got %s)", file, imp)
		}
	}
	if !strings.HasPrefix(file, "internal/crypto/") {
		switch imp {
		case "crypto/aes", "crypto/cipher", "crypto/hkdf", "crypto/hmac":
			t.Errorf("%s: %s is confined to internal/crypto", file, imp)
		}
	}
	if strings.HasPrefix(file, "internal/cp/keys/") ||
		strings.HasPrefix(file, "internal/cp/registry/") ||
		strings.HasPrefix(file, "internal/cp/hostpolicy/") {
		if imp == modPrefix+"internal/cp/bundle" || strings.HasPrefix(imp, modPrefix+"internal/cp/bundle/") {
			t.Errorf("%s: must not import internal/cp/bundle", file)
		}
	}
}

// TestNoRuntimeGOOSOutsidePlatform enforces docs/checks.md §Package boundaries.
func TestNoRuntimeGOOSOutsidePlatform(t *testing.T) {
	goRoot := filepath.Join("..", "..")
	fset := token.NewFileSet()
	_ = filepath.WalkDir(filepath.Join(goRoot, "internal"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(goRoot, path)
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, "internal/platform/") || strings.HasPrefix(rel, "internal/proto/") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return nil
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if ok && id.Name == "runtime" && sel.Sel.Name == "GOOS" {
				t.Errorf("%s: runtime.GOOS belongs in internal/platform", rel)
			}
			return true
		})
		return nil
	})
}

// TestCLIStreamsConfinement enforces no os.Stdout / os.Stderr in internal/cli outside internal/cli/output.
func TestCLIStreamsConfinement(t *testing.T) {
	cliDir := filepath.Join("..", "cli")
	fset := token.NewFileSet()
	_ = filepath.WalkDir(cliDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(cliDir, path)
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, "output/") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return nil
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if ok && id.Name == "os" && (sel.Sel.Name == "Stdout" || sel.Sel.Name == "Stderr") {
				t.Errorf("internal/cli/%s: direct os.%s is forbidden outside internal/cli/output", rel, sel.Sel.Name)
			}
			return true
		})
		return nil
	})
}

// TestBboltWritesConfined enforces bbolt write tx confinement to internal/cp/store and internal/cp/cluster.
func TestBboltWritesConfined(t *testing.T) {
	goRoot := filepath.Join("..", "..")
	fset := token.NewFileSet()
	_ = filepath.WalkDir(filepath.Join(goRoot, "internal"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(goRoot, path)
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, "internal/cp/store/") || strings.HasPrefix(rel, "internal/cp/cluster/") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return nil
		}
		for _, imp := range f.Imports {
			if strings.Trim(imp.Path.Value, `"`) == "go.etcd.io/bbolt" {
				t.Errorf("%s: direct go.etcd.io/bbolt import confined to internal/cp/store and internal/cp/cluster", rel)
			}
		}
		return nil
	})
}

// TestMainBinaryIsolation enforces that the core `routesight` binary (cmd/routesight)
// never transitively imports the Web UI BFF or OIDC/JOSE/OAuth2 packages.
func TestMainBinaryIsolation(t *testing.T) {
	goRoot := filepath.Join("..", "..")
	fset := token.NewFileSet()
	visited := make(map[string]bool)

	bannedPrefixes := []string{
		modPrefix + "internal/bff",
		"github.com/coreos/go-oidc",
		"github.com/go-jose/go-jose",
		"golang.org/x/oauth2",
	}

	var walkPkg func(relDir string)
	walkPkg = func(relDir string) {
		if visited[relDir] {
			return
		}
		visited[relDir] = true
		absDir := filepath.Join(goRoot, filepath.FromSlash(relDir))
		entries, err := filepath.Glob(filepath.Join(absDir, "*.go"))
		if err != nil {
			t.Errorf("glob %s: %v", relDir, err)
			return
		}
		for _, path := range entries {
			if strings.HasSuffix(path, "_test.go") {
				continue
			}
			f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if err != nil {
				t.Errorf("parse %s: %v", path, err)
				continue
			}
			for _, imp := range f.Imports {
				p := strings.Trim(imp.Path.Value, `"`)
				for _, banned := range bannedPrefixes {
					if p == banned || strings.HasPrefix(p, banned+"/") {
						t.Errorf("cmd/routesight transitively imports forbidden package %q (via %s)", p, relDir)
					}
				}
				if strings.HasPrefix(p, modPrefix) {
					walkPkg(strings.TrimPrefix(p, modPrefix))
				}
			}
		}
	}

	walkPkg("cmd/routesight")
}
