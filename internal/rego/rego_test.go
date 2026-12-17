package rego

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/brimatt16219/stranded/internal/config"
	"github.com/brimatt16219/stranded/internal/graph"
	"github.com/brimatt16219/stranded/internal/kb"
	"github.com/brimatt16219/stranded/internal/rules"
)

func setup(t *testing.T, policies map[string]string) (*config.Config, *graph.Graph) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "policies"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, text := range policies {
		if err := os.WriteFile(filepath.Join(dir, "policies", name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c, err := config.Parse([]byte("operating_regions: [us-east-1]\nrego_dirs: [policies]\nrecovery_paths: [{name: p, runs: [{script: a.sh}, {lambda: f}]}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	c.Dir = dir
	k, err := kb.Load()
	if err != nil {
		t.Fatal(err)
	}
	b := graph.NewBuilder(k, k.Operations())
	b.Config(c)
	fn, deep := graph.ComputeID("lambda", "f"), b.Compute("lambda", "deep")
	b.Start(fn, deep)
	b.Call(deep, "SNS", "Publish", &graph.Call{Site: graph.Site{File: "app.py", Line: 7}, Confidence: graph.Certain})
	b.Call(b.Compute("lambda", "unrelated"), "SNS", "Publish", &graph.Call{Site: graph.Site{File: "other.py", Line: 1}, Confidence: graph.Certain})
	g, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	return c, g
}

func example(t *testing.T) string {
	t.Helper()
	text, err := os.ReadFile(filepath.Join("..", "..", "examples", "rego", "no_sns.rego"))
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

func TestExamplePolicy(t *testing.T) {
	c, g := setup(t, map[string]string{"no_sns.rego": example(t), "ignored_test.rego": "not rego at all", "notes.txt": "x"})
	got, err := Evaluate(t.Context(), c, g)
	if err != nil {
		t.Fatal(err)
	}
	// Only the call that the path reaches, through two functions.
	if len(got) != 1 {
		t.Fatalf("findings = %+v", got)
	}
	f := got[0]
	if f.Rule != "ACME001" || f.Severity != "warning" || f.Path != "p" || f.Site.File != "app.py" || f.Site.Line != 7 || f.Subject != "SNS/Publish" || f.Fix == "" {
		t.Errorf("finding = %+v", f)
	}
	// Custom findings get IDs, overrides and suppressions like the others.
	k, err := kb.Load()
	if err != nil {
		t.Fatal(err)
	}
	res := rules.Evaluate(&rules.Input{Graph: g, KB: k, Config: c, Custom: got})
	found := false
	for _, x := range res.Findings {
		found = found || strings.HasPrefix(x.ID, "ACME001-")
	}
	if !found {
		t.Errorf("findings = %+v", res.Findings)
	}
}

func TestNoPolicies(t *testing.T) {
	c, g := setup(t, nil)
	if got, err := Evaluate(t.Context(), c, g); err != nil || got != nil {
		t.Errorf("empty directory: %v, %v", got, err)
	}
	c.RegoDirs = nil
	if got, err := Evaluate(t.Context(), c, g); err != nil || got != nil {
		t.Errorf("no directories: %v, %v", got, err)
	}
	c.RegoDirs = []string{"none"}
	if _, err := Evaluate(t.Context(), c, g); err == nil {
		t.Error("a missing directory was accepted")
	}
}

func TestPolicyMistakesFailTheScan(t *testing.T) {
	finding := func(body string) string {
		return "package ssc.custom\nimport rego.v1\nfindings contains f if { f := " + body + " }\n"
	}
	tests := map[string]string{
		"syntax error":     "package ssc.custom\nfindings contains {",
		"network access":   "package ssc.custom\nimport rego.v1\nfindings contains f if { r := http.send({\"method\": \"get\", \"url\": \"https://example.com\"}); f := {\"rule\": \"ACME001\", \"message\": r.body} }\n",
		"clock":            "package ssc.custom\nimport rego.v1\nfindings contains f if { f := {\"rule\": \"ACME001\", \"message\": sprintf(\"%d\", [time.now_ns()])} }\n",
		"not a set":        "package ssc.custom\nfindings := 3\n",
		"not objects":      "package ssc.custom\nimport rego.v1\nfindings contains 3 if true\n",
		"reserved rule":    finding(`{"rule": "SSC001", "message": "m"}`),
		"lower-case rule":  finding(`{"rule": "acme1", "message": "m"}`),
		"no message":       finding(`{"rule": "ACME001"}`),
		"blank message":    finding(`{"rule": "ACME001", "message": " "}`),
		"unknown severity": finding(`{"rule": "ACME001", "message": "m", "severity": "fatal"}`),
		"unknown path":     finding(`{"rule": "ACME001", "message": "m", "path": "nope"}`),
		"unknown field":    finding(`{"rule": "ACME001", "message": "m", "severty": "error"}`),
		"wrong type":       finding(`{"rule": "ACME001", "message": "m", "line": "seven"}`),
		"endless":          "package ssc.custom\nimport rego.v1\nfindings contains f if { some i in numbers.range(1, 100000000); some j in numbers.range(1, 100000000); i + j == -1; f := {\"rule\": \"ACME001\", \"message\": \"m\"} }\n",
	}
	for name, policy := range tests {
		t.Run(name, func(t *testing.T) {
			if name == "endless" {
				old := timeout
				timeout = 2 * time.Second
				defer func() { timeout = old }()
			}
			c, g := setup(t, map[string]string{"p.rego": policy})
			if got, err := Evaluate(t.Context(), c, g); err == nil {
				t.Errorf("accepted, with findings %+v", got)
			}
		})
	}
	c, g := setup(t, map[string]string{"p.rego": finding(`{"rule": "ACME001", "message": "m", "line": -4}`)})
	got, err := Evaluate(t.Context(), c, g)
	if err != nil || len(got) != 1 || got[0].Site.Line != 0 || got[0].Severity != "warning" {
		t.Errorf("defaults: %+v, %v", got, err)
	}
	other := "package other\nx := 1\n"
	c, g = setup(t, map[string]string{"p.rego": other})
	if got, err := Evaluate(t.Context(), c, g); err != nil || len(got) != 0 {
		t.Errorf("a policy of another package: %+v, %v", got, err)
	}
}
