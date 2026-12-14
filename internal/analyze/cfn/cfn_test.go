package cfn

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/brimatt16219/stranded/internal/infra"
)

func load(t *testing.T) *infra.Model {
	t.Helper()
	m, err := Load(os.DirFS("testdata"), "stack.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Warnings) > 0 {
		t.Errorf("warnings = %q", m.Warnings)
	}
	return m
}

func find(t *testing.T, m *infra.Model, id string) *infra.Resource {
	t.Helper()
	for _, r := range m.Resources {
		if r.Label == id {
			return r
		}
	}
	t.Fatalf("%s not found", id)
	return nil
}

func TestReplication(t *testing.T) {
	m := load(t)
	tests := []struct {
		id      string
		regions []string
		known   bool
	}{
		{"Payments", []string{infra.StackRegion, "us-west-2"}, true},
		{"Ledger", []string{infra.StackRegion}, true},
		{"ApiSecret", []string{infra.StackRegion, "us-west-2"}, true},
		{"Key", []string{infra.StackRegion}, true},
		{"Artifacts", []string{infra.OtherRegion, infra.StackRegion}, true},
		{"Images", []string{infra.StackRegion, "us-west-2"}, true},
	}
	for _, tt := range tests {
		r := find(t, m, tt.id)
		if !slices.Equal(r.Regions, tt.regions) || r.ReplicationKnown != tt.known {
			t.Errorf("%s: regions %v, known %v", tt.id, r.Regions, r.ReplicationKnown)
		}
	}
}

func TestUnknownReplication(t *testing.T) {
	tests := map[string]string{
		"multi-region key":    "K: {Type: 'AWS::KMS::Key', Properties: {MultiRegion: true}}",
		"key by parameter":    "K: {Type: 'AWS::KMS::Key', Properties: {MultiRegion: !Ref P}}",
		"secret by parameter": "K: {Type: 'AWS::SecretsManager::Secret', Properties: {ReplicaRegions: [{Region: !Ref P}]}}",
		"replicas by ref":     "K: {Type: 'AWS::DynamoDB::GlobalTable', Properties: {Replicas: !Ref P}}",
		"rule status":         "K: {Type: 'AWS::S3::Bucket', Properties: {ReplicationConfiguration: {Rules: [{Status: !Ref P}]}}}",
		"filter by parameter": "K: {Type: 'AWS::ECR::Repository', Properties: {RepositoryName: a}}\n  R: {Type: 'AWS::ECR::ReplicationConfiguration', Properties: {ReplicationConfiguration: {Rules: [{RepositoryFilters: [{Filter: !Ref P}], Destinations: [{Region: us-west-2}]}]}}}",
	}
	for name, resource := range tests {
		t.Run(name, func(t *testing.T) {
			m, err := Parse("t.yaml", []byte("Parameters: {P: {Type: String}}\nResources:\n  "+resource+"\n"))
			if err != nil {
				t.Fatal(err)
			}
			if r := find(t, m, "K"); r.ReplicationKnown {
				t.Errorf("replication of %+v must be unknown", r)
			}
		})
	}
}

func TestResources(t *testing.T) {
	m := load(t)
	f := find(t, m, "Failover")
	if f.Kind != infra.Function || f.Name != "failover-orchestrator" || !f.Recovery || f.Site.Line == 0 || f.Address != "stack.yaml#Failover" {
		t.Errorf("function = %+v", f)
	}
	if got := f.References(); !slices.Equal(got, []string{"stack.yaml#FailoverRole", "stack.yaml#Payments"}) {
		t.Errorf("references = %v, the bucket that holds the code must be left out", got)
	}
	for _, v := range f.Properties {
		if strings.Contains(v, "password") {
			t.Error("an environment variable reached the properties")
		}
	}
	role := infra.Permissions(find(t, m, "FailoverRole"))
	if !slices.Equal(role.Allow, []string{"dynamodb:PutItem", "secretsmanager:GetSecretValue"}) || len(role.Managed) != 1 || role.Complete {
		t.Errorf("role = %+v", role)
	}
	if d := find(t, m, "Drain").Definition; !d.Known || !strings.Contains(d.Text, "${stack.yaml#Failover}") {
		t.Errorf("definition = %+v", d)
	}
	if d := find(t, m, "Runbook").Definition; !d.Known || !strings.Contains(d.Text, `"mainSteps"`) {
		t.Errorf("runbook = %+v", d)
	}
	record := find(t, m, "Record").Properties
	if record["routing"] != "failover" || record["failover"] != "PRIMARY" || record["health_check"] != "true" {
		t.Errorf("record = %v", record)
	}
	group := find(t, m, "Group").Properties
	if group["min_size"] != "0" || group["desired_capacity"] != "us-west-2" {
		t.Errorf("group = %v", group)
	}
	for _, r := range m.Resources {
		if r.Label == "Custom" {
			t.Error("a custom resource is in the model")
		}
	}
}

func TestCDK(t *testing.T) {
	m, err := LoadCDK(os.DirFS("testdata"), "cdk")
	if err != nil {
		t.Fatal(err)
	}
	f := find(t, m, "Fn")
	if f.Name != "cdk-fn" || !slices.Contains(f.References(), "cdk/cdk.out/App.template.json#Table1") {
		t.Errorf("function = %+v", f)
	}
	if r := find(t, m, "R"); len(r.ManagedPolicies) != 0 || len(r.Policies) != 1 || r.Policies[0].Known {
		t.Errorf("a policy ARN with a reference must be an unknown policy: %+v", r)
	}
	m, err = LoadCDK(os.DirFS("testdata"), "none")
	if err != nil || len(m.Warnings) != 1 {
		t.Errorf("without cdk.out: %v, %v", m, err)
	}
}

func TestParseErrors(t *testing.T) {
	tests := map[string]string{
		"empty":        "",
		"list":         "- a",
		"no resources": "Parameters: {}",
		"invalid YAML": "a: [",
		"invalid JSON": "{",
		"alias":        "x: &a {Type: 'AWS::S3::Bucket'}\nResources: {B: *a}",
		"deep":         "Resources: " + strings.Repeat("[", 200) + strings.Repeat("]", 200),
		"deep JSON":    `{"Resources":` + strings.Repeat("[", 20000),
		"scalar":       "3",
	}
	for name, text := range tests {
		if m, err := Parse("t", []byte(text)); err == nil {
			t.Errorf("%s: accepted as %+v", name, m)
		}
	}
	if _, err := Load(os.DirFS("testdata"), "none.yaml"); err == nil {
		t.Error("a missing file was accepted")
	}
	m, err := Parse("t", []byte("Resources:\n  Fn::ForEach::X: [a, [b], {}]\n  B: {Type: 'AWS::S3::Bucket', Properties: 3}\n  C: 4\n"))
	if err != nil || len(m.Warnings) != 1 || len(m.Resources) != 1 {
		t.Errorf("loop: %+v, %v", m, err)
	}
}

// FuzzParse checks that no template panics.
func FuzzParse(f *testing.F) {
	data, err := os.ReadFile("testdata/stack.yaml")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	cdk, err := os.ReadFile("testdata/cdk/cdk.out/App.template.json")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(cdk)
	f.Add([]byte("Resources: {A: {Type: 'AWS::IAM::Role', Properties: {Policies: [3, {PolicyDocument: !Sub ['${a}', 3]}], ManagedPolicyArns: [!Join [3, 4]]}}}"))
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := Parse("t", data)
		if (m == nil) == (err == nil) {
			t.Errorf("model %v with error %v", m, err)
		}
	})
}
