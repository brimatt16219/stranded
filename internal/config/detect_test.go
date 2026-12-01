package config

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

const template = "AWSTemplateFormatVersion: \"2010-09-09\"\nResources:\n  Bucket:\n    Type: AWS::S3::Bucket\n    Properties:\n      BucketName: !Sub \"${AWS::StackName}-x\"\n"

func repoFS(files map[string]string) fstest.MapFS {
	out := fstest.MapFS{}
	for name, content := range files {
		out[name] = &fstest.MapFile{Data: []byte(content)}
	}
	return out
}

func TestDetect(t *testing.T) {
	d, err := Detect(repoFS(map[string]string{
		"main.tf":                                "",
		"infra/prod/a.tf":                        "",
		"infra/prod/b.tf":                        "",
		"infra/json/a.tf.json":                   "{}",
		"cfn/app.yaml":                           template,
		"cfn/app.json":                           `{"Resources":{"B":{"Type":"AWS::S3::Bucket"}}}`,
		"cfn/alias.yaml":                         "x: &r\n  Q: {Type: AWS::SQS::Queue}\nResources: *r\n",
		"empty.yaml":                             "# AWS::",
		"cfn/app.template":                       template,
		"cfn/loop.yaml":                          "Resources:\n  Fn::ForEach::X: [a, [b], {}]\n  Q:\n    Type: AWS::SQS::Queue\n",
		"cdk/cdk.json":                           "{}",
		"cdk/cdk.out/Stack.template.json":        `{"Resources":{"B":{"Type":"AWS::S3::Bucket"}}}`,
		".github/workflows/ci.yml":               "on: push",
		".github/workflows/emergency-deploy.yml": "on: push",
		".github/dependabot.yml":                 "version: 2",
		"ops/promote-replica.sh":                 "",
		"ops/build.sh":                           "",
		"ops/address.sh":                         "",
		"k8s/app.yaml":                           "kind: Service",
		"notes.yaml":                             "text: AWS::S3::Bucket",
		"list.yaml":                              "- AWS::S3::Bucket",
		"types.json":                             `{"Resources":["AWS::S3::Bucket"]}`,
		"other.json":                             `{"Resources":{"a":{"Type":3},"b":"AWS::X"}}`,
		"node_modules/x/main.tf":                 "",
		"vendor/x/main.tf":                       "",
		".terraform/modules/x/main.tf":           "",
		".hidden/main.tf":                        "",
	}))
	if err != nil {
		t.Fatal(err)
	}
	check := func(name string, got []string, want ...string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	check("terraform", d.Inputs.Terraform, ".", "infra/json", "infra/prod")
	check("cloudformation", d.Inputs.CloudFormation, "cfn/alias.yaml", "cfn/app.json", "cfn/app.template", "cfn/app.yaml", "cfn/loop.yaml")
	check("cdk", d.Inputs.CDK, "cdk")
	check("workflows", d.Workflows, ".github/workflows/ci.yml", ".github/workflows/emergency-deploy.yml")
	check("warnings", d.Warnings)
	want := []Run{{Workflow: ".github/workflows/emergency-deploy.yml"}, {Script: "ops/promote-replica.sh"}}
	if !slices.Equal(d.Candidates, want) {
		t.Errorf("candidates = %+v", d.Candidates)
	}
}

func TestDetectWarns(t *testing.T) {
	d, err := Detect(repoFS(map[string]string{
		"helm/broken.yaml": "{{ if }}\nType: AWS::S3::Bucket\n\t- x",
		"broken.json":      `{"Type":"AWS::S3::Bucket",`,
		"large.yaml":       strings.Repeat("a", maxTemplate+1),
		"plain.yaml":       "{{ not aws }}\n\t- x",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Warnings) != 3 {
		t.Errorf("warnings = %q", d.Warnings)
	}
	if len(d.Inputs.CloudFormation) != 0 {
		t.Errorf("templates = %v", d.Inputs.CloudFormation)
	}
}

func TestDetectSkipsNamesThatAreNotPortable(t *testing.T) {
	d, err := Detect(repoFS(map[string]string{"a:b/main.tf": "", "new\nline.tf": "", "ok/main.tf": ""}))
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Warnings) != 2 || !slices.Equal(d.Inputs.Terraform, []string{"ok"}) {
		t.Errorf("warnings = %q, terraform = %v", d.Warnings, d.Inputs.Terraform)
	}
}

// TestHostileInputIsFast covers shapes that make a YAML decoder slow.
func TestHostileInputIsFast(t *testing.T) {
	keys := func(size int, prefix string) string {
		var b strings.Builder
		b.WriteString(prefix)
		for i := 0; b.Len() < size-20; i++ {
			fmt.Fprintf(&b, " A%d: AWS::x\n", i)
		}
		return b.String()
	}
	var aliases strings.Builder
	aliases.WriteString("a: &a [x,x,x,x,x,x,x,x,x]\n")
	for c := 'b'; c <= 'j'; c++ {
		fmt.Fprintf(&aliases, "%c: &%c [%s]\n", c, c, strings.Repeat(fmt.Sprintf("*%c,", c-1), 9))
	}
	bomb := aliases.String()
	configs := map[string]string{
		"keys":     keys(maxSize, "severity_overrides:\n"),
		"lists":    strings.Repeat("[", maxSize),
		"mappings": strings.Repeat("{a: ", maxSize/4),
		"items":    "operating_regions: [" + strings.Repeat("x,", maxSize/2-20) + "]",
		"aliases":  bomb,
	}
	const limit = 20 * time.Second // generous, because CI machines are slow
	for name, data := range configs {
		start := time.Now()
		if _, err := Parse([]byte(data)); err == nil {
			t.Errorf("%s was accepted", name)
		}
		if took := time.Since(start); took > limit {
			t.Errorf("configuration %s took %s", name, took)
		}
	}
	templates := map[string]string{
		"keys":     keys(maxTemplate, "Resources:\n"),
		"lists":    "#AWS::\n" + strings.Repeat("[", maxTemplate-10),
		"mappings": "#AWS::\n" + strings.Repeat("{a: ", maxTemplate/4-10),
		"aliases":  bomb + "Resources: *j\n#AWS::\n",
	}
	for name, data := range templates {
		start := time.Now()
		if _, err := Detect(repoFS(map[string]string{"a.yaml": data})); err != nil {
			t.Error(err)
		}
		if took := time.Since(start); took > limit {
			t.Errorf("template %s took %s", name, took)
		}
	}
}

func TestDetectEmpty(t *testing.T) {
	d, err := Detect(fstest.MapFS{})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Inputs.Terraform)+len(d.Workflows)+len(d.Candidates) != 0 {
		t.Errorf("found something in nothing: %+v", d)
	}
}

func TestStarter(t *testing.T) {
	tests := []struct {
		name string
		d    Detected
	}{
		{"empty", Detected{}},
		{"full", Detected{
			Inputs:     Inputs{Terraform: []string{".", "infra"}, CloudFormation: []string{"cfn/app.yaml"}, CDK: []string{"cdk"}},
			Candidates: []Run{{Workflow: ".github/workflows/failover.yml"}, {Script: "ops/dr.sh"}},
		}},
		// Names that YAML would read differently if they were not quoted.
		{"awkward names", Detected{
			Inputs:     Inputs{Terraform: []string{"# c", "yes", "1e3", "'q'", "a #b", "- x", "{y}"}},
			Candidates: []Run{{Script: "recover\nrecovery_paths: [evil].sh"}},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := Starter(&tt.d, "2026.11.30")
			if err != nil {
				t.Fatal(err)
			}
			c, err := Parse(data)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(c.Inputs.Terraform, tt.d.Inputs.Terraform) || !slices.Equal(c.Inputs.CloudFormation, tt.d.Inputs.CloudFormation) || !slices.Equal(c.Inputs.CDK, tt.d.Inputs.CDK) {
				t.Errorf("inputs = %+v, want %+v", c.Inputs, tt.d.Inputs)
			}
			if len(c.RecoveryPaths) != 0 || len(c.SandboxAccounts) != 0 {
				t.Errorf("a starter must declare nothing: %+v", c)
			}
			if c.MinimumKBVersion != "2026.11.30" {
				t.Errorf("minimum_kb_version = %q", c.MinimumKBVersion)
			}
		})
	}
}

// TestStarterExamplesAreValid removes the comment marks from the examples in
// the starter and checks that they work together.
func TestStarterExamplesAreValid(t *testing.T) {
	var example strings.Builder
	for _, text := range []string{starterPaths, starterTail} {
		inside := false
		for line := range strings.Lines(text) {
			body, isComment := strings.CutPrefix(line, "# ")
			if isComment && (strings.HasPrefix(body, "recovery_paths:") || strings.HasPrefix(body, "suppressions:")) {
				inside = true
			}
			if !isComment {
				inside = false
			}
			if inside {
				example.WriteString(body)
			}
		}
	}
	c, err := Parse([]byte(example.String()))
	if err != nil {
		t.Fatalf("%v\n%s", err, example.String())
	}
	if len(c.RecoveryPaths) != 1 || len(c.Suppressions) != 1 {
		t.Errorf("examples = %+v", c)
	}
}
