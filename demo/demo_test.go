// Package demo checks that the demo stack gives exactly the findings that
// spec section 8 lists.
package demo

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brimatt16219/stranded/internal/rules"
	"github.com/brimatt16219/stranded/internal/scan"
)

// findings scans a variant. The plan can come from the environment, so that CI
// can check a plan that it has just made.
func findings(t *testing.T, variant, plan string) []string {
	t.Helper()
	start := time.Now()
	s, err := scan.Run(scan.Options{ConfigFile: variant + ".ssc.yaml", Plan: plan})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Warnings) > 0 {
		t.Errorf("warnings = %q", s.Warnings)
	}
	res := rules.Evaluate(&rules.Input{Graph: s.Graph, KB: s.KB, Config: s.Config, Now: time.Now()})
	if took := time.Since(start); took > 30*time.Second {
		t.Errorf("the scan took %s, and the spec allows 30 seconds", took)
	}
	var out []string
	unverified := 0
	for _, f := range res.Findings {
		if f.Rule == "SSC012" {
			unverified++ // No drill is recorded for this test.
			continue
		}
		out = append(out, fmt.Sprintf("%s %s %s %s", f.Severity, f.Rule, f.Site.File, f.Subject))
	}
	if unverified != 1 {
		t.Errorf("SSC012 findings = %d, want one for the path", unverified)
	}
	slices.Sort(out)
	return out
}

func plans(variant string) map[string]string {
	out := map[string]string{"hcl": "", "plan": "plans/" + variant + ".json"}
	if dir := os.Getenv("SSC_DEMO_PLANS"); dir != "" {
		out["fresh plan"] = dir + "/" + variant + ".json"
	}
	return out
}

func TestBroken(t *testing.T) {
	data, err := os.ReadFile("expected-broken.txt")
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Split(strings.TrimSpace(string(data)), "\n")
	slices.Sort(want)
	for name, plan := range plans("broken") {
		t.Run(name, func(t *testing.T) {
			if got := findings(t, "broken", plan); !slices.Equal(got, want) {
				t.Errorf("findings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
		})
	}
}

func TestFixed(t *testing.T) {
	for name, plan := range plans("fixed") {
		t.Run(name, func(t *testing.T) {
			if got := findings(t, "fixed", plan); len(got) != 0 {
				t.Errorf("findings:\n%s\nwant none", strings.Join(got, "\n"))
			}
		})
	}
}
