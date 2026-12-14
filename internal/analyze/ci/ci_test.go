package ci

import (
	"flag"
	"os"
	"strings"
	"testing"

	"github.com/brimatt16219/stranded/internal/analyze/internal/describe"
)

var update = flag.Bool("update", false, "rewrite golden files")

func analyze(t *testing.T, text []byte) ([]string, error) {
	t.Helper()
	b, operations, err := describe.Builder()
	if err != nil {
		t.Fatal(err)
	}
	compute := b.Compute("workflow", "w")
	if err := (&Analyzer{Builder: b, Operations: operations}).Workflow(compute, "w.yml", text); err != nil {
		return nil, err
	}
	out, err := describe.Edges(b, compute)
	if err != nil {
		t.Fatal(err)
	}
	return out, nil
}

func TestWorkflow(t *testing.T) {
	text, err := os.ReadFile("testdata/emergency-deploy.yml")
	if err != nil {
		t.Fatal(err)
	}
	edges, err := analyze(t, text)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(edges, "\n") + "\n"
	const golden = "testdata/emergency-deploy.golden"
	if *update {
		if err := os.WriteFile(golden, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("edges differ from %s, run with -update and review:\n%s", golden, got)
	}
}

func TestWorkflowErrors(t *testing.T) {
	tests := map[string]string{
		"invalid YAML": "jobs: [",
		"empty":        "",
		"list":         "- a",
		"no jobs":      "name: x",
		"jobs list":    "jobs: [a]",
		"large":        strings.Repeat("#", maxWorkflow+1),
	}
	for name, text := range tests {
		if got, err := analyze(t, []byte(text)); err == nil {
			t.Errorf("%s: accepted as %q", name, got)
		}
	}
	got, err := analyze(t, []byte("jobs: {a: 3, b: {steps: 4}, c: {steps: [5, {run: [x]}, {uses: {a: b}}]}}"))
	if err != nil || len(got) != 0 {
		t.Errorf("odd shapes: %q, %v", got, err)
	}
}

// FuzzWorkflow checks that no workflow panics.
func FuzzWorkflow(f *testing.F) {
	text, err := os.ReadFile("testdata/emergency-deploy.yml")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(text)
	f.Add([]byte("jobs: {a: {env: 3, steps: [{uses: 'aws-actions/configure-aws-credentials', with: [1]}]}}"))
	f.Fuzz(func(t *testing.T, text []byte) {
		_, _ = analyze(t, text)
	})
}
