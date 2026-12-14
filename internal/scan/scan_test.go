package scan

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/brimatt16219/stranded/internal/graph"
)

// repo copies fixtures into a directory with a configuration.
func repo(t *testing.T, config string, fixtures ...string) string {
	t.Helper()
	dir := t.TempDir()
	for _, f := range fixtures {
		if err := os.CopyFS(dir, os.DirFS(f)); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(dir, "ssc.yaml")
	if err := os.WriteFile(file, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func edges(g *graph.Graph, from string) []string {
	var out []string
	for _, e := range g.From(from) {
		out = append(out, string(e.Kind)+" "+e.To)
	}
	return out
}

const cfnFixtures = "../analyze/cfn/testdata"

func TestCloudFormation(t *testing.T) {
	file := repo(t, `operating_regions: [us-east-1, us-west-2]
inputs: {cloudformation: [stack.yaml], cdk: [cdk]}
recovery_paths:
  - name: p
    runs: [{stepfunction: drain-and-promote}, {runbook: Failover}, {lambda: cdk-fn}]
    roles: ["arn:aws:iam::123456789012:role/failover"]
`, cfnFixtures)
	r, err := Run(Options{ConfigFile: file})
	if err != nil {
		t.Fatal(err)
	}
	got := edges(r.Graph, "stepfunction:drain-and-promote")
	for _, want := range []string{
		"calls operation:Route53 Recovery Cluster/UpdateRoutingControlState",
		"calls operation:Route 53/ChangeResourceRecordSets",
		"calls operation:Lambda/Invoke",
		"calls operation:SNS/Publish",
		"calls operation:DynamoDB/PutItem",
		"calls lambda:failover-orchestrator",
		"assumes role:arn:aws:iam::123456789012:role/failover",
		"uses resource:stack.yaml#Payments",
		"uses resource:stack.yaml#ApiSecret",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("state machine lacks %q in %q", want, got)
		}
	}
	unresolved := 0
	for _, e := range r.Graph.From("stepfunction:drain-and-promote") {
		if e.Call != nil && e.Call.Confidence == graph.Unknown {
			unresolved++
		}
	}
	if unresolved != 2 {
		t.Errorf("unresolved calls = %d, want the unknown operation and the HTTP task", unresolved)
	}
	runbook := edges(r.Graph, "runbook:Failover")
	if !slices.Contains(runbook, "calls operation:Auto Scaling/SetDesiredCapacity") || !slices.Contains(runbook, "calls action:deploy:aws:createStack") {
		t.Errorf("runbook = %q", runbook)
	}
	if got := edges(r.Graph, "lambda:cdk-fn"); !slices.Contains(got, "uses resource:cdk/cdk.out/App.template.json#Table1") {
		t.Errorf("cdk function = %q", got)
	}
	role, ok := r.Graph.Node(graph.RoleID("arn:aws:iam::123456789012:role/failover"))
	if !ok || role.Role == nil || !slices.Contains(role.Role.Allow, "dynamodb:PutItem") {
		t.Errorf("role = %+v", role)
	}
}

func TestInputErrors(t *testing.T) {
	tests := map[string]string{
		"missing template": "inputs: {cloudformation: [none.yaml]}\n",
		"invalid template": "inputs: {cloudformation: [ssc.yaml]}\n",
		"newer kb":         "minimum_kb_version: 9999.01.01\n",
		"unknown field":    "nope: 1\n",
	}
	for name, config := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := Run(Options{ConfigFile: repo(t, config)}); err == nil || !IsInput(err) {
				t.Errorf("error = %v, want an input error", err)
			}
		})
	}
	_, err := Run(Options{ConfigFile: repo(t, "recovery_paths: []\n"), Plan: "none.json"})
	if err == nil || !IsInput(err) || !strings.Contains(err.Error(), "none.json") {
		t.Errorf("missing plan: %v", err)
	}
}

func TestUnknownDefinition(t *testing.T) {
	file := repo(t, "operating_regions: [us-east-1]\ninputs: {cloudformation: [t.yaml]}\nrecovery_paths: [{name: p, runs: [{stepfunction: M}, {runbook: D}]}]\n")
	template := "Parameters: {P: {Type: String}}\nResources:\n  M: {Type: 'AWS::StepFunctions::StateMachine', Properties: {DefinitionString: !Ref P}}\n  D: {Type: 'AWS::SSM::Document', Properties: {Content: 'not: [valid'}}\n"
	if err := os.WriteFile(filepath.Join(filepath.Dir(file), "t.yaml"), []byte(template), 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := Run(Options{ConfigFile: file})
	if err != nil {
		t.Fatal(err)
	}
	for _, compute := range []string{"stepfunction:M", "runbook:D"} {
		if got := edges(r.Graph, compute); len(got) != 1 || !strings.HasPrefix(got[0], "calls unresolved:") {
			t.Errorf("%s = %q, want one unresolved call", compute, got)
		}
	}
}

func TestCode(t *testing.T) {
	file := repo(t, `operating_regions: [us-east-1]
inputs: {code: ["."]}
recovery_paths:
  - name: p
    runs: [{lambda: f, code: python}, {lambda: nocode}]
`, "../analyze/code/testdata")
	r, err := Run(Options{ConfigFile: file})
	if err != nil {
		t.Fatal(err)
	}
	if got := edges(r.Graph, "lambda:f"); !slices.Contains(got, "calls operation:Route 53/ChangeResourceRecordSets") {
		t.Errorf("function = %q", got)
	}
	if !slices.ContainsFunc(r.Warnings, func(w string) bool { return strings.Contains(w, `"nocode"`) }) {
		t.Errorf("warnings = %q", r.Warnings)
	}
	// Tagged files outside the code of any path are undeclared.
	for file, declared := range map[string]string{"go/main.go": "false", "typescript/handler.ts": "false", "java/Failover.java": "false"} {
		n, ok := r.Graph.Node(graph.ResourceID("file:" + file))
		if !ok || n.Properties["declared"] != declared {
			t.Errorf("%s = %+v", file, n)
		}
	}
}

func TestScriptsAndWorkflows(t *testing.T) {
	file := repo(t, `operating_regions: [us-east-1]
inputs: {code: ["."]}
recovery_paths:
  - name: p
    runs: [{script: promote.sh}, {workflow: emergency-deploy.yml}]
`, "../analyze/scripts/testdata", "../analyze/ci/testdata")
	r, err := Run(Options{ConfigFile: file})
	if err != nil {
		t.Fatal(err)
	}
	if got := edges(r.Graph, "script:promote.sh"); !slices.Contains(got, "calls operation:IAM/CreateRole") || !slices.Contains(got, "calls action:deploy:terraform apply") {
		t.Errorf("script = %q", got)
	}
	if got := edges(r.Graph, "workflow:emergency-deploy.yml"); !slices.Contains(got, "assumes role:arn:aws:iam::123456789012:role/deployer") {
		t.Errorf("workflow = %q", got)
	}
	for _, name := range []string{"promote.sh", "emergency-deploy.yml"} {
		if n, ok := r.Graph.Node(graph.ResourceID("file:" + name)); !ok || n.Properties["declared"] != "true" {
			t.Errorf("%s = %+v", name, n)
		}
	}
}
