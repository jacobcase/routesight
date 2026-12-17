package lint_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type alertFile struct {
	Groups []struct {
		Name  string `yaml:"name"`
		Rules []struct {
			Alert       string            `yaml:"alert"`
			Annotations map[string]string `yaml:"annotations"`
		} `yaml:"rules"`
	} `yaml:"groups"`
}

// TestAlertCatalogRunbookThreeWayMatch verifies every shipped Prometheus alert
// in dashboards/alerts/routesight.yaml appears in dashboards/CATALOG.md and has
// its exact anchor in docs/runbook.md.
func TestAlertCatalogRunbookThreeWayMatch(t *testing.T) {
	repoRoot := filepath.Join("..", "..", "..")
	alertsRaw, err := os.ReadFile(filepath.Join(repoRoot, "dashboards", "alerts", "routesight.yaml"))
	if err != nil {
		t.Fatalf("read alerts yaml: %v", err)
	}
	catalogRaw, err := os.ReadFile(filepath.Join(repoRoot, "dashboards", "CATALOG.md"))
	if err != nil {
		t.Fatalf("read CATALOG.md: %v", err)
	}
	runbookRaw, err := os.ReadFile(filepath.Join(repoRoot, "docs", "runbook.md"))
	if err != nil {
		t.Fatalf("read runbook.md: %v", err)
	}

	var af alertFile
	if err := yaml.Unmarshal(alertsRaw, &af); err != nil {
		t.Fatalf("parse alerts yaml: %v", err)
	}
	catalog := string(catalogRaw)
	runbook := string(runbookRaw)

	alertCount := 0
	for _, g := range af.Groups {
		for _, r := range g.Rules {
			if r.Alert == "" {
				continue
			}
			alertCount++
			if !strings.Contains(catalog, r.Alert) {
				t.Errorf("alert %s missing from dashboards/CATALOG.md", r.Alert)
			}
			rb := r.Annotations["runbook"]
			if !strings.HasPrefix(rb, "docs/runbook.md#") {
				t.Errorf("alert %s has invalid runbook annotation %q", r.Alert, rb)
				continue
			}
			anchor := strings.TrimPrefix(rb, "docs/runbook.md#")
			if !strings.Contains(runbook, `id="`+anchor+`"`) {
				t.Errorf("alert %s runbook anchor #%s missing from docs/runbook.md", r.Alert, anchor)
			}
		}
	}
	if alertCount < 20 {
		t.Fatalf("expected >= 20 shipped alerts, found %d", alertCount)
	}
}
