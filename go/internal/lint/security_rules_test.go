package lint_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

var (
	reSecretIdent  = regexp.MustCompile(`^(?i)(pskBytes|masterKey|masterKeyBytes|hmacTag|pskMaterial|psk_bytes|instanceSalt)$`)
	reWireUnsafe   = regexp.MustCompile(`//\s*nolint:[^\n]*\bwireunsafe\b`)
	loggerLogFuncs = map[string]bool{
		"Info": true, "InfoContext": true,
		"Warn": true, "WarnContext": true,
		"Error": true, "ErrorContext": true,
		"Debug": true, "DebugContext": true,
		"Log": true, "LogAttrs": true,
	}
	fmtFormatFuncs = map[string]bool{
		"Errorf": true, "Sprintf": true, "Printf": true, "Fprintf": true,
	}
)

// TestSemgrepSecurityRulesParity enforces every static security rule declared in
// .semgrep/security.yaml and .semgrep/wrapper-message-rule.yaml natively across
// all Go code under go/ (cmd/, internal/, pkg/) so violations fail immediately
// even in environments without the semgrep CLI.
func TestSemgrepSecurityRulesParity(t *testing.T) {
	goRoot := filepath.Join("..", "..")
	fset := token.NewFileSet()

	for _, rootDir := range []string{"cmd", "internal", "pkg"} {
		absDir := filepath.Join(goRoot, rootDir)
		if _, err := os.Stat(absDir); os.IsNotExist(err) {
			continue
		}
		err := filepath.WalkDir(absDir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") {
				return nil
			}
			rel, _ := filepath.Rel(goRoot, path)
			rel = filepath.ToSlash(rel)

			raw, rerr := os.ReadFile(path)
			if rerr != nil {
				return rerr
			}
			src := string(raw)

			// 1. wrapper-message-rule.yaml: no emptypb.Empty in generated gRPC services.
			if strings.HasPrefix(rel, "internal/proto/v1/") && strings.HasSuffix(rel, "_grpc.pb.go") {
				if strings.Contains(src, "emptypb.Empty") {
					t.Errorf("%s: gRPC RPC uses google.protobuf.Empty (banned by .semgrep/wrapper-message-rule.yaml)", rel)
				}
				return nil
			}

			if strings.HasSuffix(path, "_test.go") || strings.HasPrefix(rel, "internal/proto/") {
				return nil
			}

			// 2. security.yaml: flag any //nolint:*wireunsafe* opt-out.
			if reWireUnsafe.MatchString(src) {
				t.Errorf("%s: contains //nolint:wireunsafe opt-out", rel)
			}

			f, perr := parser.ParseFile(fset, path, raw, 0)
			if perr != nil {
				t.Errorf("parse %s: %v", rel, perr)
				return nil
			}

			// Track any alias used for "crypto/tls" and "fmt", and enforce package-level bans.
			tlsAlias := "tls"
			fmtAlias := "fmt"
			isWirePacketPkg := (strings.HasPrefix(rel, "internal/wire/") && !strings.HasPrefix(rel, "internal/wire/cursor/")) ||
				strings.HasPrefix(rel, "internal/probes/") ||
				strings.HasPrefix(rel, "internal/listeners/") ||
				strings.HasPrefix(rel, "internal/icmperr/")
			for _, imp := range f.Imports {
				p, _ := strconv.Unquote(imp.Path.Value)
				if p == "unsafe" && !strings.HasPrefix(rel, "internal/platform/") {
					t.Errorf("%s: import \"unsafe\" is forbidden outside internal/platform", rel)
				}
				if p == "reflect" {
					t.Errorf("%s: import \"reflect\" is forbidden in non-test production code", rel)
				}
				if p == "encoding/binary" && isWirePacketPkg {
					t.Errorf("%s: use internal/wire/cursor instead of direct encoding/binary", rel)
				}
				if p == "crypto/tls" && imp.Name != nil {
					tlsAlias = imp.Name.Name
				}
				if p == "fmt" && imp.Name != nil {
					fmtAlias = imp.Name.Name
				}
			}

			isTLSConfigExpr := func(expr ast.Expr) bool {
				sel, ok := expr.(*ast.SelectorExpr)
				if !ok {
					return false
				}
				id, ok := sel.X.(*ast.Ident)
				return ok && id.Name == tlsAlias && sel.Sel.Name == "Config"
			}

			inTLSUtil := strings.HasPrefix(rel, "internal/tlsutil/")
			ast.Inspect(f, func(n ast.Node) bool {
				if !inTLSUtil {
					// 3a. No tls.Config{...} literal outside internal/tlsutil.
					if cl, ok := n.(*ast.CompositeLit); ok && isTLSConfigExpr(cl.Type) {
						t.Errorf("%s:%d: tls.Config literal forbidden outside internal/tlsutil", rel, fset.Position(cl.Pos()).Line)
					}
					// 3b. No var x tls.Config declaration outside internal/tlsutil.
					if vs, ok := n.(*ast.ValueSpec); ok && isTLSConfigExpr(vs.Type) {
						t.Errorf("%s:%d: var tls.Config forbidden outside internal/tlsutil", rel, fset.Position(vs.Pos()).Line)
					}
					// 3c. No new(tls.Config) outside internal/tlsutil.
					if call, ok := n.(*ast.CallExpr); ok {
						if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "new" && len(call.Args) == 1 && isTLSConfigExpr(call.Args[0]) {
							t.Errorf("%s:%d: new(tls.Config) forbidden outside internal/tlsutil", rel, fset.Position(call.Pos()).Line)
						}
					}
					// 4. No InsecureSkipVerify assignment outside internal/tlsutil.
					if assign, ok := n.(*ast.AssignStmt); ok {
						for _, lhs := range assign.Lhs {
							if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "InsecureSkipVerify" {
								t.Errorf("%s:%d: InsecureSkipVerify assignment forbidden outside internal/tlsutil", rel, fset.Position(assign.Pos()).Line)
							}
						}
					}
				}
				// 5. Never pass secret-typed identifiers (direct or wrapped) to slog/logger or fmt.*f calls.
				if call, ok := n.(*ast.CallExpr); ok {
					if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
						isFmt := false
						if id, ok := sel.X.(*ast.Ident); ok && id.Name == fmtAlias && fmtFormatFuncs[sel.Sel.Name] {
							isFmt = true
						}
						isLog := loggerLogFuncs[sel.Sel.Name]
						if isFmt || isLog {
							for _, arg := range call.Args {
								ast.Inspect(arg, func(sub ast.Node) bool {
									if aid, ok := sub.(*ast.Ident); ok && reSecretIdent.MatchString(aid.Name) {
										t.Errorf("%s:%d: secret-typed identifier %q passed to %s", rel, fset.Position(aid.Pos()).Line, aid.Name, sel.Sel.Name)
									}
									return true
								})
							}
						}
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", absDir, err)
		}
	}
}

type vulnAllowlist struct {
	Entries []struct {
		CVE           string `yaml:"cve"`
		Justification string `yaml:"justification"`
		Expires       string `yaml:"expires"`
	} `yaml:"entries"`
}

// TestGovulncheckAllowlistValid verifies .govulncheck-allowlist.yaml parses cleanly
// and contains no expired or unjustified entries (docs/security-spec.md §Build and supply chain).
func TestGovulncheckAllowlistValid(t *testing.T) {
	p := filepath.Join("..", "..", "..", ".govulncheck-allowlist.yaml")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %s: %v", p, err)
	}
	var al vulnAllowlist
	if err := yaml.Unmarshal(raw, &al); err != nil {
		t.Fatalf("parse %s: %v", p, err)
	}
	now := time.Now().UTC()
	for _, e := range al.Entries {
		if e.CVE == "" || e.Justification == "" || e.Expires == "" {
			t.Errorf("incomplete allowlist entry: %+v", e)
			continue
		}
		exp, err := time.Parse("2006-01-02", e.Expires)
		if err != nil {
			t.Errorf("allowlist entry %s invalid expires date %q: %v", e.CVE, e.Expires, err)
			continue
		}
		if now.After(exp.Add(24 * time.Hour)) {
			t.Errorf("allowlist entry %s expired on %s", e.CVE, e.Expires)
		}
	}
}
