package lint_test

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type alertFile struct {
	Groups []struct {
		Name  string `yaml:"name"`
		Rules []struct {
			Alert       string            `yaml:"alert"`
			Record      string            `yaml:"record"`
			Expr        string            `yaml:"expr"`
			Annotations map[string]string `yaml:"annotations"`
		} `yaml:"rules"`
	} `yaml:"groups"`
}

type grafanaDashboard struct {
	UID    string `json:"uid"`
	Title  string `json:"title"`
	Panels []struct {
		ID         int    `json:"id"`
		Type       string `json:"type"`
		Title      string `json:"title"`
		Datasource struct {
			Type string `json:"type"`
			UID  string `json:"uid"`
		} `json:"datasource"`
		GridPos struct {
			X int `json:"x"`
			Y int `json:"y"`
			W int `json:"w"`
			H int `json:"h"`
		} `json:"gridPos"`
		Targets []struct {
			Expr string `json:"expr"`
		} `json:"targets"`
	} `json:"panels"`
}

type emittedMetricInfo struct {
	isHistogram bool
	labels      map[string]bool
}

var (
	// Matches both base metrics (routesight_foo_bar) and recording rules (routesight:foo:5m).
	reMetricOrRecord = regexp.MustCompile(`\broutesight(?:_[a-z0-9_]+|:[a-z0-9_:]+)\b`)
	// Matches metric selectors with label matchers: routesight_foo{a="x", b!="y"}
	reMetricWithLabels = regexp.MustCompile(`\b(routesight_[a-z0-9_]+)\s*\{([^}]*)\}`)
	// Matches `by (lbl1, lbl2)` aggregation clauses over a single routesight_* metric.
	reByClause     = regexp.MustCompile(`\bby\s*\(([^)]+)\)\s*\([^)]*\b(routesight_[a-z0-9_]+)\b`)
	reLabelKey     = regexp.MustCompile(`\b([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:=|!=|=~|!~)`)
	reCatalogAlert = regexp.MustCompile("(?m)^\\|\\s*`([^`]+)`\\s*\\|\\s*`(RouteSight[A-Za-z0-9]+)`\\s*\\|\\s*(?:critical|warning)\\s*\\|\\s*\\[`(docs/runbook\\.md#[a-z0-9-]+)`\\]")
)

// collectEmittedMetrics uses go/ast over non-test Go files under go/internal/ to
// extract every registered Prometheus metric name, whether it is a Histogram,
// and its registered label names (plus external remote-write labels agent/node).
func collectEmittedMetrics(t *testing.T, goInternalDir string) map[string]emittedMetricInfo {
	t.Helper()
	out := make(map[string]emittedMetricInfo)
	fset := token.NewFileSet()

	addMetric := func(name string, isHist bool, labels []string) {
		info, exists := out[name]
		if !exists {
			info = emittedMetricInfo{labels: map[string]bool{"agent": true, "node": true, "le": isHist}}
		}
		if isHist {
			info.isHistogram = true
			info.labels["le"] = true
		}
		for _, l := range labels {
			info.labels[l] = true
		}
		out[name] = info
	}

	err := filepath.WalkDir(goInternalDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			// Direct appendTimeSeries(..., "routesight_shutting_down", ...)
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "appendTimeSeries" && len(call.Args) >= 2 {
				if lit, ok := call.Args[1].(*ast.BasicLit); ok {
					if s, err := strconv.Unquote(lit.Value); err == nil && strings.HasPrefix(s, "routesight_") {
						addMetric(s, false, nil)
					}
				}
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			fn := sel.Sel.Name
			if !strings.HasPrefix(fn, "NewCounter") && !strings.HasPrefix(fn, "NewGauge") && !strings.HasPrefix(fn, "NewHistogram") {
				return true
			}
			if len(call.Args) < 1 {
				return true
			}
			isHist := strings.HasPrefix(fn, "NewHistogram")
			var metricName string
			if cl, ok := call.Args[0].(*ast.CompositeLit); ok {
				for _, elt := range cl.Elts {
					kv, ok := elt.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					if k, ok := kv.Key.(*ast.Ident); ok && k.Name == "Name" {
						if lit, ok := kv.Value.(*ast.BasicLit); ok {
							if s, err := strconv.Unquote(lit.Value); err == nil {
								metricName = s
							}
						}
					}
				}
			}
			if metricName == "" {
				return true
			}
			var labels []string
			if len(call.Args) >= 2 {
				if cl, ok := call.Args[1].(*ast.CompositeLit); ok {
					for _, elt := range cl.Elts {
						if lit, ok := elt.(*ast.BasicLit); ok {
							if s, err := strconv.Unquote(lit.Value); err == nil {
								labels = append(labels, s)
							}
						}
					}
				}
			}
			addMetric(metricName, isHist, labels)
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", goInternalDir, err)
	}
	return out
}

func resolveMetric(emitted map[string]emittedMetricInfo, name string) (emittedMetricInfo, bool) {
	if info, ok := emitted[name]; ok {
		return info, true
	}
	for _, suf := range []string{"_bucket", "_sum", "_count"} {
		if strings.HasSuffix(name, suf) {
			base := strings.TrimSuffix(name, suf)
			if info, ok := emitted[base]; ok && info.isHistogram {
				return info, true
			}
		}
	}
	return emittedMetricInfo{}, false
}

func validatePromQLExpr(t *testing.T, owner, expr string, emitted map[string]emittedMetricInfo, recorded map[string]bool) {
	t.Helper()
	if strings.TrimSpace(expr) == "" {
		t.Errorf("%s has empty PromQL expression", owner)
		return
	}
	for _, m := range reMetricOrRecord.FindAllString(expr, -1) {
		if recorded[m] {
			continue
		}
		if _, ok := resolveMetric(emitted, m); !ok {
			t.Errorf("%s references unknown metric or recording rule %q", owner, m)
		}
	}
	for _, match := range reMetricWithLabels.FindAllStringSubmatch(expr, -1) {
		metricName, selBody := match[1], match[2]
		info, ok := resolveMetric(emitted, metricName)
		if !ok {
			continue
		}
		for _, lm := range reLabelKey.FindAllStringSubmatch(selBody, -1) {
			lbl := lm[1]
			if !info.labels[lbl] {
				t.Errorf("%s filters %s by unregistered label %q", owner, metricName, lbl)
			}
		}
	}
	for _, match := range reByClause.FindAllStringSubmatch(expr, -1) {
		lblList, metricName := match[1], match[2]
		info, ok := resolveMetric(emitted, metricName)
		if !ok {
			continue
		}
		for _, raw := range strings.Split(lblList, ",") {
			lbl := strings.TrimSpace(raw)
			if lbl != "" && !info.labels[lbl] {
				t.Errorf("%s groups %s by unregistered label %q", owner, metricName, lbl)
			}
		}
	}
}

// TestAlertCatalogRunbookThreeWayMatch verifies two-way coverage across:
//  1. dashboards/alerts/*.yaml (rules, PromQL metrics + label selectors, no duplicates)
//  2. dashboards/CATALOG.md (alert table + dashboard panel table, no orphaned entries)
//  3. docs/runbook.md (exact id="..." anchors matching YAML and CATALOG.md)
//  4. go/internal/** (AST-extracted registered Prometheus metrics, types, and labels)
//  5. dashboards/*.json (valid Grafana JSON, provisioned datasources, unique panel IDs, catalog parity, real metrics)
func TestAlertCatalogRunbookThreeWayMatch(t *testing.T) {
	repoRoot := filepath.Join("..", "..", "..")
	alertFiles, err := filepath.Glob(filepath.Join(repoRoot, "dashboards", "alerts", "*.yaml"))
	if err != nil || len(alertFiles) == 0 {
		t.Fatalf("glob dashboards/alerts/*.yaml: files=%v err=%v", alertFiles, err)
	}
	catalogRaw, err := os.ReadFile(filepath.Join(repoRoot, "dashboards", "CATALOG.md"))
	if err != nil {
		t.Fatalf("read CATALOG.md: %v", err)
	}
	runbookRaw, err := os.ReadFile(filepath.Join(repoRoot, "docs", "runbook.md"))
	if err != nil {
		t.Fatalf("read runbook.md: %v", err)
	}

	catalog := string(catalogRaw)
	runbook := string(runbookRaw)
	emitted := collectEmittedMetrics(t, filepath.Join(repoRoot, "go", "internal"))

	// Parse all alert files in two passes so recording rules are collected first.
	var parsedFiles []alertFile
	recorded := make(map[string]bool)
	for _, f := range alertFiles {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		var af alertFile
		if err := yaml.Unmarshal(raw, &af); err != nil {
			t.Fatalf("parse %s: %v", f, err)
		}
		for _, g := range af.Groups {
			for _, r := range g.Rules {
				if r.Record != "" {
					recorded[r.Record] = true
				}
			}
		}
		parsedFiles = append(parsedFiles, af)
	}

	// Parse CATALOG.md alert table for two-way parity.
	catalogAlerts := make(map[string]string) // alert -> runbook anchor
	for _, m := range reCatalogAlert.FindAllStringSubmatch(catalog, -1) {
		catalogAlerts[m[2]] = m[3]
	}

	seenAlerts := make(map[string]bool)
	for _, af := range parsedFiles {
		for _, g := range af.Groups {
			for _, r := range g.Rules {
				if r.Record != "" {
					validatePromQLExpr(t, "recording rule "+r.Record, r.Expr, emitted, nil)
				}
				if r.Alert == "" {
					continue
				}
				if seenAlerts[r.Alert] {
					t.Errorf("duplicate alert rule %q", r.Alert)
				}
				seenAlerts[r.Alert] = true
				validatePromQLExpr(t, "alert "+r.Alert, r.Expr, emitted, recorded)

				rb := r.Annotations["runbook"]
				if !strings.HasPrefix(rb, "docs/runbook.md#") {
					t.Errorf("alert %s has invalid runbook annotation %q", r.Alert, rb)
					continue
				}
				catRB, ok := catalogAlerts[r.Alert]
				if !ok {
					t.Errorf("alert %s missing from dashboards/CATALOG.md alert table", r.Alert)
				} else if catRB != rb {
					t.Errorf("alert %s runbook mismatch: yaml=%q catalog=%q", r.Alert, rb, catRB)
				}
				anchor := strings.TrimPrefix(rb, "docs/runbook.md#")
				if !strings.Contains(runbook, `id="`+anchor+`"`) {
					t.Errorf("alert %s runbook anchor #%s missing from docs/runbook.md", r.Alert, anchor)
				}
				vmuiURL := r.Annotations["vmui_url"]
				if !strings.Contains(vmuiURL, "/vmui/#/?") {
					t.Errorf("alert %s missing valid vmui_url deep-link annotation (got %q)", r.Alert, vmuiURL)
				} else if idx := strings.Index(vmuiURL, "?"); idx >= 0 {
					q, qerr := url.ParseQuery(vmuiURL[idx+1:])
					if qerr != nil {
						t.Errorf("alert %s vmui_url invalid query: %v", r.Alert, qerr)
					} else if expr := q.Get("g0.expr"); expr == "" {
						t.Errorf("alert %s vmui_url missing g0.expr parameter", r.Alert)
					} else {
						validatePromQLExpr(t, "alert "+r.Alert+" vmui_url", expr, emitted, recorded)
					}
				}
			}
		}
	}
	if len(seenAlerts) < 24 {
		t.Fatalf("expected >= 24 shipped alerts, found %d", len(seenAlerts))
	}
	for catAlert := range catalogAlerts {
		if !seenAlerts[catAlert] {
			t.Errorf("orphaned alert %s in dashboards/CATALOG.md not found in dashboards/alerts/*.yaml", catAlert)
		}
	}

	// Verify reference Alertmanager config parses cleanly.
	amRaw, err := os.ReadFile(filepath.Join(repoRoot, "deploy", "monitoring", "alertmanager.yml"))
	if err != nil {
		t.Fatalf("read deploy/monitoring/alertmanager.yml: %v", err)
	}
	var amDoc map[string]any
	if err := yaml.Unmarshal(amRaw, &amDoc); err != nil {
		t.Fatalf("parse deploy/monitoring/alertmanager.yml: %v", err)
	}
	if amDoc["route"] == nil || amDoc["receivers"] == nil {
		t.Errorf("deploy/monitoring/alertmanager.yml must define route and receivers")
	}

	// Verify all Grafana dashboards in dashboards/*.json (two-way against CATALOG.md).
	dashFiles, err := filepath.Glob(filepath.Join(repoRoot, "dashboards", "*.json"))
	if err != nil || len(dashFiles) < 4 {
		t.Fatalf("expected >= 4 dashboards in dashboards/*.json, got %v err=%v", dashFiles, err)
	}
	allowedDS := map[string]bool{"routesight-vm": true, "routesight-vl": true}
	for _, df := range dashFiles {
		raw, err := os.ReadFile(df)
		if err != nil {
			t.Fatalf("read %s: %v", df, err)
		}
		var dash grafanaDashboard
		if err := json.Unmarshal(raw, &dash); err != nil {
			t.Fatalf("invalid JSON in %s: %v", df, err)
		}
		base := filepath.Base(df)
		if !strings.Contains(catalog, "`"+base+"`") {
			t.Errorf("dashboard %s missing from dashboards/CATALOG.md", base)
		}
		if dash.UID == "" || dash.Title == "" {
			t.Errorf("dashboard %s missing uid or title", base)
		}
		seenIDs := make(map[int]bool)
		type rect struct {
			title      string
			x, y, w, h int
		}
		var rects []rect
		for _, p := range dash.Panels {
			if seenIDs[p.ID] {
				t.Errorf("dashboard %s has duplicate panel id %d", base, p.ID)
			}
			seenIDs[p.ID] = true
			if p.Type == "row" {
				continue
			}
			if p.GridPos.W <= 0 || p.GridPos.H <= 0 || p.GridPos.X < 0 || p.GridPos.X+p.GridPos.W > 24 {
				t.Errorf("dashboard %s panel %q invalid gridPos %+v", base, p.Title, p.GridPos)
			}
			cur := rect{p.Title, p.GridPos.X, p.GridPos.Y, p.GridPos.W, p.GridPos.H}
			for _, prev := range rects {
				if cur.x < prev.x+prev.w && cur.x+cur.w > prev.x && cur.y < prev.y+prev.h && cur.y+cur.h > prev.y {
					t.Errorf("dashboard %s panels %q and %q overlap in gridPos", base, prev.title, cur.title)
				}
			}
			rects = append(rects, cur)
			if !allowedDS[p.Datasource.UID] {
				t.Errorf("dashboard %s panel %q uses unprovisioned datasource uid %q", base, p.Title, p.Datasource.UID)
			}
			if !strings.Contains(catalog, "`"+p.Title+"`") {
				t.Errorf("dashboard %s panel %q missing from dashboards/CATALOG.md", base, p.Title)
			}
			if len(p.Targets) == 0 {
				t.Errorf("dashboard %s panel %q has no query targets", base, p.Title)
			}
			if p.Datasource.UID == "routesight-vm" {
				for _, tgt := range p.Targets {
					validatePromQLExpr(t, base+" panel "+p.Title, tgt.Expr, emitted, recorded)
				}
			}
		}
	}
}
