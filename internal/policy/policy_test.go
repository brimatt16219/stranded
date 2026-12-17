package policy

import (
	"slices"
	"strings"
	"testing"

	"github.com/brimatt16219/stranded/internal/config"
	"github.com/brimatt16219/stranded/internal/graph"
	"github.com/brimatt16219/stranded/internal/kb"
	"github.com/brimatt16219/stranded/internal/rules"
)

const role = "arn:aws:iam::123456789012:role/failover"

// build makes a path that runs a state machine, which starts a function. The
// function makes the calls.
func build(t *testing.T, k *kb.KB, allow ...string) (*graph.Graph, *config.Config) {
	t.Helper()
	c, err := config.Parse([]byte("operating_regions: [us-west-2]\nrecovery_paths: [{name: p, runs: [{lambda: f}, {stepfunction: s}]}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	b := graph.NewBuilder(k, k.Operations())
	b.Config(c)
	f, s := graph.ComputeID("lambda", "f"), graph.ComputeID("stepfunction", "s")
	b.Start(s, f)
	for service, operation := range map[string]string{"DynamoDB": "PutItem", "CloudWatch": "PutMetricData", "Route 53": "ChangeResourceRecordSets", "CloudWatch Events": "PutEvents", "S3": "GetObject"} {
		b.Call(f, service, operation, &graph.Call{Site: graph.Site{File: "f.py", Line: 1}, Confidence: graph.Certain, Region: "us-west-2"})
	}
	b.Unresolved(f, graph.Site{File: "f.py", Line: 9}, "unknown client")
	if len(allow) > 0 {
		b.Assume(f, role)
		b.Role(role, &graph.Role{Allow: allow, Complete: true})
	}
	g, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	return g, c
}

func actions(p *Policy) []string {
	var out []string
	for _, s := range p.Statement {
		out = append(out, s.Action...)
	}
	slices.Sort(out)
	return out
}

func TestGenerate(t *testing.T) {
	k, err := kb.Load()
	if err != nil {
		t.Fatal(err)
	}
	g, _ := build(t, k)
	p, notes, err := Generate(g, k, "p", "")
	if err != nil {
		t.Fatal(err)
	}
	all := actions(p)
	for _, want := range []string{"dynamodb:PutItem", "cloudwatch:PutMetricData", "s3:GetObject", "lambda:InvokeFunction"} {
		if !slices.Contains(all, want) {
			t.Errorf("actions = %q, want %s in them", all, want)
		}
	}
	if slices.ContainsFunc(all, func(a string) bool { return strings.HasPrefix(a, "route53:") }) {
		t.Errorf("the policy allows an unsafe control plane: %q", all)
	}
	text := strings.Join(notes, "\n")
	for _, want := range []string{"left out: Route 53 ChangeResourceRecordSets", "CloudWatch Events PutEvents is not known", "f.py:9 could not be resolved", "replace each Resource"} {
		if !strings.Contains(text, want) {
			t.Errorf("notes lack %q:\n%s", want, text)
		}
	}

	// The state machine itself only starts the function.
	p, _, err = Generate(g, k, "p", "stepfunction:s")
	if err != nil || !slices.Equal(actions(p), []string{"lambda:InvokeFunction"}) {
		t.Errorf("state machine = %+v, %v", p, err)
	}
	for _, bad := range [][2]string{{"nope", ""}, {"p", "lambda:nope"}} {
		if _, _, err := Generate(g, k, bad[0], bad[1]); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// TestGeneratedPolicySatisfiesSSC009 closes the loop: a role with the policy
// has no finding.
func TestGeneratedPolicySatisfiesSSC009(t *testing.T) {
	k, err := kb.Load()
	if err != nil {
		t.Fatal(err)
	}
	count := func(allow ...string) int {
		g, c := build(t, k, allow...)
		n := 0
		for _, f := range rules.Evaluate(&rules.Input{Graph: g, KB: k, Config: c}).Findings {
			if f.Rule == "SSC009" {
				n++
			}
		}
		return n
	}
	if count("*") == 0 || count("s3:GetObject") == 0 {
		t.Error("SSC009 does not see bad roles, so this test shows nothing")
	}
	g, _ := build(t, k)
	p, _, err := Generate(g, k, "p", "lambda:f")
	if err != nil {
		t.Fatal(err)
	}
	if n := count(actions(p)...); n != 0 {
		t.Errorf("a role with the generated policy has %d findings", n)
	}
}
