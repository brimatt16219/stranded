package terraform

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/brimatt16219/stranded/internal/config"
	"github.com/brimatt16219/stranded/internal/graph"
	"github.com/brimatt16219/stranded/internal/infra"
	"github.com/brimatt16219/stranded/internal/kb"
	"github.com/brimatt16219/stranded/internal/opmap"
)

func find(t *testing.T, m *infra.Model, address string) *infra.Resource {
	t.Helper()
	for _, r := range m.Resources {
		if r.Address == address {
			return r
		}
	}
	t.Fatalf("%s not found", address)
	return nil
}

func loadStack(t *testing.T) *infra.Model {
	t.Helper()
	m, err := LoadHCL(os.DirFS("testdata"), "stack")
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Warnings) > 0 {
		t.Errorf("warnings = %q", m.Warnings)
	}
	return m
}

func loadPlan(t *testing.T) *infra.Model {
	t.Helper()
	m, err := LoadPlan(filepath.Join("testdata", "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Warnings) > 0 {
		t.Errorf("warnings = %q", m.Warnings)
	}
	return m
}

// hclModel reads one HCL file.
func hclModel(t *testing.T, text string) *infra.Model {
	t.Helper()
	m, err := LoadHCL(fstest.MapFS{"main.tf": {Data: []byte(text)}}, ".")
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func check(t *testing.T, r *infra.Resource, region string, regions []string, known bool) {
	t.Helper()
	if r.Region != region || !slices.Equal(r.Regions, regions) || r.ReplicationKnown != known {
		t.Errorf("%s: region %q, regions %v, known %v; want %q, %v, %v", r.Address, r.Region, r.Regions, r.ReplicationKnown, region, regions, known)
	}
}

func TestHCLStack(t *testing.T) {
	m := loadStack(t)
	both := []string{"us-east-1", "us-west-2"}
	check(t, find(t, m, "aws_kms_key.main"), "us-east-1", both, true)
	check(t, find(t, m, "aws_kms_replica_key.west"), "us-west-2", both, true)
	check(t, find(t, m, "aws_dynamodb_table.payments"), "us-east-1", []string{"us-east-1"}, true)
	check(t, find(t, m, "aws_secretsmanager_secret.api"), "us-east-1", both, true)
	check(t, find(t, m, "module.dns.aws_s3_bucket.logs"), "us-west-2", []string{"us-west-2"}, true)

	f := find(t, m, "aws_lambda_function.failover")
	if f.Kind != infra.Function || f.Name != "failover-orchestrator" || !f.Recovery {
		t.Errorf("function = %+v", f)
	}
	if f.Site.File != "stack/main.tf" || f.Site.Line != 48 {
		t.Errorf("site = %+v", f.Site)
	}
	if got := f.Refs["environment"]; !slices.Equal(got, []string{"aws_dynamodb_table.payments"}) {
		t.Errorf("environment refs = %v", got)
	}

	role := find(t, m, "aws_iam_role.failover")
	if len(role.Policies) != 2 || !slices.Equal(role.ManagedPolicies, []string{"arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"}) {
		t.Errorf("role = %+v", role)
	}
	// Locals are followed, and the document keeps its placeholders.
	if got := find(t, m, "aws_iam_role_policy.inline").Refs["policy"]; !slices.Equal(got, []string{"aws_dynamodb_table.payments"}) {
		t.Errorf("policy refs = %v", got)
	}

	drain := find(t, m, "aws_sfn_state_machine.drain")
	if !drain.Definition.Known || !strings.Contains(drain.Definition.Text, "${aws_lambda_function.failover.arn}") {
		t.Errorf("definition = %+v", drain.Definition)
	}
	runbook := find(t, m, "module.dns.aws_ssm_document.runbook")
	if got := runbook.Refs["content"]; !slices.Equal(got, []string{"aws_s3_bucket.code"}) {
		t.Errorf("a variable of a module does not lead to its argument: %v", got)
	}

	record := find(t, m, "aws_route53_record.primary").Properties
	for key, want := range map[string]string{"routing": "failover", "failover": "PRIMARY", "type": "A", "health_check": "true"} {
		if record[key] != want {
			t.Errorf("record %s = %q, want %q", key, record[key], want)
		}
	}
}

func TestPlan(t *testing.T) {
	m := loadPlan(t)
	both := []string{"us-east-1", "us-west-2"}
	// The value of the variable wins over its default.
	check(t, find(t, m, "aws_kms_key.main"), "us-east-1", both, true)
	check(t, find(t, m, "aws_kms_replica_key.west"), "us-west-2", both, true)
	check(t, find(t, m, "aws_dynamodb_table.payments"), "us-east-1", []string{"us-east-1"}, true)
	check(t, find(t, m, "aws_secretsmanager_secret.api[0]"), "us-east-1", both, true)
	check(t, find(t, m, `module.dns["a.b"].aws_s3_bucket.logs`), "us-west-2", []string{"us-west-2"}, true)

	if got := find(t, m, `module.dns["a.b"].aws_s3_bucket.logs`).Config; got != "module.dns.aws_s3_bucket.logs" {
		t.Errorf("config address = %q", got)
	}
	// Through the output of a module, and through a variable into one.
	if got := find(t, m, "aws_lambda_function.failover").Refs["environment"]; !slices.Equal(got, []string{"aws_dynamodb_table.payments", "module.dns.aws_s3_bucket.logs"}) {
		t.Errorf("environment refs = %v", got)
	}
	if got := find(t, m, `module.dns["a.b"].aws_sns_topic.t`).Refs["kms_master_key_id"]; !slices.Equal(got, []string{"aws_kms_key.main"}) {
		t.Errorf("refs through a variable = %v", got)
	}

	role := find(t, m, "aws_iam_role.failover")
	if role.ARN != "arn:aws:iam::123456789012:role/failover" || len(role.Policies) != 1 || role.Policies[0].Known || len(role.ManagedPolicies) != 1 {
		t.Errorf("role = %+v", role)
	}

	standby := find(t, m, "aws_autoscaling_group.standby")
	if standby.Region != "us-west-2" || standby.Properties["min_size"] != "0" || standby.Properties["desired_capacity"] != "unknown" {
		t.Errorf("standby = %+v", standby)
	}

	for _, r := range m.Resources {
		if r.Address == "aws_s3_bucket.removed" || strings.HasPrefix(r.Type, "random") {
			t.Errorf("%s should not be in the model", r.Address)
		}
	}
	find(t, m, "data.aws_caller_identity.me")
	find(t, m, "data.aws_iam_policy_document.late")
}

func TestPlanMergesHCL(t *testing.T) {
	m := loadPlan(t)
	before := len(m.Resources)
	m.Merge(loadStack(t))
	if len(m.Resources) != before {
		t.Error("resources that are not in the plan were added")
	}
	if got := find(t, m, "aws_lambda_function.failover").Site; got.File != "stack/main.tf" || got.Line != 48 {
		t.Errorf("site = %+v", got)
	}
	// Only HCL shows what the local in this policy refers to.
	if got := find(t, m, "aws_iam_role_policy.inline").Refs["policy"]; !slices.Contains(got, "aws_dynamodb_table.payments") || !slices.Contains(got, "data.aws_iam_policy_document.late") {
		t.Errorf("refs = %v", got)
	}
}

func TestReplication(t *testing.T) {
	providers := "provider \"aws\" {\n region = \"us-east-1\"\n}\nprovider \"aws\" {\n alias = \"west\"\n region = \"us-west-2\"\n}\n"
	bucket := "resource \"aws_s3_bucket\" \"x\" {\n bucket = \"x\"\n}\nresource \"aws_s3_bucket\" \"copy\" {\n provider = aws.west\n bucket = \"copy\"\n}\n"
	rule := func(status, destination string) string {
		return "resource \"aws_s3_bucket_replication_configuration\" \"r\" {\n bucket = aws_s3_bucket.x.id\n rule {\n  status = " + status + "\n  destination {\n   bucket = " + destination + "\n  }\n }\n}\n"
	}
	ecr := "resource \"aws_ecr_repository\" \"x\" {\n name = \"pay/api\"\n}\n"
	ecrRule := func(filter, region string) string {
		f := ""
		if filter != "" {
			f = "   repository_filter {\n    filter = " + filter + "\n    filter_type = \"PREFIX_MATCH\"\n   }\n"
		}
		return "resource \"aws_ecr_replication_configuration\" \"r\" {\n replication_configuration {\n  rule {\n" + f + "   destination {\n    region = " + region + "\n    registry_id = \"123456789012\"\n   }\n  }\n }\n}\n"
	}
	one, two := []string{"us-east-1"}, []string{"us-east-1", "us-west-2"}
	tests := []struct {
		name, text, address string
		regions             []string
		known               bool
	}{
		{"key", "resource \"aws_kms_key\" \"x\" {}", "aws_kms_key.x", one, true},
		{"multi-region key without replica", "resource \"aws_kms_key\" \"x\" {\n multi_region = true\n}", "aws_kms_key.x", one, true},
		{"key that may be multi-region", "resource \"aws_kms_key\" \"x\" {\n multi_region = var.m\n}\nvariable \"m\" {}", "aws_kms_key.x", one, false},
		{"replica of an unknown key", "resource \"aws_kms_replica_key\" \"x\" {\n primary_key_arn = \"arn:aws:kms:us-west-2:123456789012:key/mrk-1\"\n}", "aws_kms_replica_key.x", one, false},
		{"secret", "resource \"aws_secretsmanager_secret\" \"x\" {}", "aws_secretsmanager_secret.x", one, true},
		{"secret with unknown region", "resource \"aws_secretsmanager_secret\" \"x\" {\n replica {\n  region = var.r\n }\n}\nvariable \"r\" {}", "aws_secretsmanager_secret.x", one, false},
		{"secret with dynamic replicas", "resource \"aws_secretsmanager_secret\" \"x\" {\n dynamic \"replica\" {\n  for_each = var.r\n  content {\n   region = replica.value\n  }\n }\n}\nvariable \"r\" {}", "aws_secretsmanager_secret.x", one, false},
		{"table", "resource \"aws_dynamodb_table\" \"x\" {}", "aws_dynamodb_table.x", one, true},
		{"global table", "resource \"aws_dynamodb_table\" \"x\" {\n replica {\n  region_name = \"us-west-2\"\n }\n}", "aws_dynamodb_table.x", two, true},
		{"table replica", "resource \"aws_dynamodb_table\" \"x\" {}\nresource \"aws_dynamodb_table_replica\" \"r\" {\n provider = aws.west\n global_table_arn = aws_dynamodb_table.x.arn\n}", "aws_dynamodb_table.x", two, true},
		{"first version of global tables", "resource \"aws_dynamodb_table\" \"x\" {\n name = \"t\"\n}\nresource \"aws_dynamodb_global_table\" \"g\" {\n name = \"t\"\n replica {\n  region_name = \"us-west-2\"\n }\n}", "aws_dynamodb_table.x", two, true},
		{"global table of another name", "resource \"aws_dynamodb_table\" \"x\" {\n name = \"t\"\n}\nresource \"aws_dynamodb_global_table\" \"g\" {\n name = \"u\"\n replica {\n  region_name = \"us-west-2\"\n }\n}", "aws_dynamodb_table.x", one, true},
		{"bucket", bucket, "aws_s3_bucket.x", one, true},
		{"replicated bucket", bucket + rule(`"Enabled"`, "aws_s3_bucket.copy.arn"), "aws_s3_bucket.x", two, true},
		{"replication is one way", bucket + rule(`"Enabled"`, "aws_s3_bucket.copy.arn"), "aws_s3_bucket.copy", []string{"us-west-2"}, true},
		{"disabled rule", bucket + rule(`"Disabled"`, "aws_s3_bucket.copy.arn"), "aws_s3_bucket.x", one, true},
		{"bucket elsewhere", bucket + rule(`"Enabled"`, `"arn:aws:s3:::other"`), "aws_s3_bucket.x", one, false},
		{"repository", ecr, "aws_ecr_repository.x", one, true},
		{"replicated registry", ecr + ecrRule("", `"us-west-2"`), "aws_ecr_repository.x", two, true},
		{"matching filter", ecr + ecrRule(`"pay/"`, `"us-west-2"`), "aws_ecr_repository.x", two, true},
		{"other filter", ecr + ecrRule(`"web/"`, `"us-west-2"`), "aws_ecr_repository.x", one, true},
		{"unknown filter", ecr + ecrRule("var.f", `"us-west-2"`) + "variable \"f\" {}", "aws_ecr_repository.x", one, false},
		{"unknown destination", ecr + ecrRule("", "var.f") + "variable \"f\" {}", "aws_ecr_repository.x", one, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := hclModel(t, providers+tt.text)
			check(t, find(t, m, tt.address), tt.regions[slices.Index(tt.regions, find(t, m, tt.address).Region)], tt.regions, tt.known)
		})
	}
}

func TestRegions(t *testing.T) {
	tests := []struct{ name, text, want string }{
		{"no provider", "resource \"aws_s3_bucket\" \"x\" {}", ""},
		{"provider", "provider \"aws\" {\n region = \"eu-west-1\"\n}\nresource \"aws_s3_bucket\" \"x\" {}", "eu-west-1"},
		{"local", "locals {\n b = local.a\n a = \"eu-west-1\"\n}\nprovider \"aws\" {\n region = local.b\n}\nresource \"aws_s3_bucket\" \"x\" {}", "eu-west-1"},
		{"cycle of locals", "locals {\n b = local.a\n a = local.b\n}\nprovider \"aws\" {\n region = local.b\n}\nresource \"aws_s3_bucket\" \"x\" {}", ""},
		{"undeclared variable", "provider \"aws\" {\n region = var.nope\n}\nresource \"aws_s3_bucket\" \"x\" {}", ""},
		{"not a region", "provider \"aws\" {\n region = \"moon\"\n}\nresource \"aws_s3_bucket\" \"x\" {}", ""},
		{"region argument wins", "provider \"aws\" {\n region = \"eu-west-1\"\n}\nresource \"aws_s3_bucket\" \"x\" {\n region = \"us-west-2\"\n}", "us-west-2"},
		{"unknown region argument", "provider \"aws\" {\n region = \"eu-west-1\"\n}\nvariable \"r\" {}\nresource \"aws_s3_bucket\" \"x\" {\n region = var.r\n}", ""},
		{"alias", "provider \"aws\" {\n alias = \"w\"\n region = \"us-west-2\"\n}\nresource \"aws_s3_bucket\" \"x\" {\n provider = aws.w\n}", "us-west-2"},
		{"alias as text", "provider \"aws\" {\n alias = \"w\"\n region = \"us-west-2\"\n}\nresource \"aws_s3_bucket\" \"x\" {\n provider = \"aws.w\"\n}", "us-west-2"},
		{"missing alias", "provider \"aws\" {\n region = \"us-west-2\"\n}\nresource \"aws_s3_bucket\" \"x\" {\n provider = aws.none\n}", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := find(t, hclModel(t, tt.text), "aws_s3_bucket.x")
			if r.Region != tt.want {
				t.Errorf("region = %q, want %q", r.Region, tt.want)
			}
			if r.ReplicationKnown != (tt.want != "") {
				t.Errorf("replication known = %v in region %q", r.ReplicationKnown, r.Region)
			}
		})
	}
}

func TestPolicies(t *testing.T) {
	role := "resource \"aws_iam_role\" \"x\" {\n name = \"x\"\n"
	tests := []struct {
		name, text     string
		known, unknown int
		managed        int
	}{
		{"none", role + "}", 0, 0, 0},
		{"inline block", role + " inline_policy {\n  policy = \"{}\"\n }\n}", 1, 0, 0},
		{"unknown inline block", role + " inline_policy {\n  policy = file(\"p.json\")\n }\n}", 0, 1, 0},
		{"managed list", role + " managed_policy_arns = [\"arn:aws:iam::aws:policy/ReadOnlyAccess\"]\n}", 0, 0, 1},
		{"unknown managed list", role + " managed_policy_arns = var.a\n}\nvariable \"a\" {}", 0, 1, 0},
		{"role policy", role + "}\nresource \"aws_iam_role_policy\" \"p\" {\n role = aws_iam_role.x.id\n policy = \"{}\"\n}", 1, 0, 0},
		{"role policy by name", role + "}\nresource \"aws_iam_role_policy\" \"p\" {\n role = \"x\"\n policy = \"{}\"\n}", 1, 0, 0},
		{"policy of another role", role + "}\nresource \"aws_iam_role_policy\" \"p\" {\n role = \"y\"\n policy = \"{}\"\n}", 0, 0, 0},
		{"attachment", role + "}\nresource \"aws_iam_policy\" \"p\" {\n policy = \"{}\"\n}\nresource \"aws_iam_role_policy_attachment\" \"a\" {\n role = aws_iam_role.x.name\n policy_arn = aws_iam_policy.p.arn\n}", 1, 0, 0},
		{"attachment of an unknown policy", role + "}\nvariable \"a\" {}\nresource \"aws_iam_role_policy_attachment\" \"a\" {\n role = aws_iam_role.x.name\n policy_arn = var.a\n}", 0, 1, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := find(t, hclModel(t, tt.text), "aws_iam_role.x")
			known := 0
			for _, d := range r.Policies {
				if d.Known {
					known++
				}
			}
			if known != tt.known || len(r.Policies)-known != tt.unknown || len(r.ManagedPolicies) != tt.managed {
				t.Errorf("policies = %+v, managed = %v", r.Policies, r.ManagedPolicies)
			}
		})
	}
}

// TestPolicyOrderAcrossModules covers an attachment that sorts before the
// policy it attaches.
func TestPolicyOrderAcrossModules(t *testing.T) {
	m, err := LoadHCL(fstest.MapFS{
		"main.tf":   {Data: []byte("module \"a\" {\n source = \"./a\"\n arn = module.b.arn\n}\nmodule \"b\" {\n source = \"./b\"\n}\n")},
		"a/main.tf": {Data: []byte("variable \"arn\" {}\nresource \"aws_iam_role\" \"x\" {}\nresource \"aws_iam_role_policy_attachment\" \"a\" {\n role = aws_iam_role.x.name\n policy_arn = var.arn\n}\n")},
		"b/main.tf": {Data: []byte("resource \"aws_iam_policy\" \"p\" {\n policy = \"{}\"\n}\noutput \"arn\" {\n value = aws_iam_policy.p.arn\n}\n")},
	}, ".")
	if err != nil {
		t.Fatal(err)
	}
	r := find(t, m, "module.a.aws_iam_role.x")
	if len(r.Policies) != 1 || !r.Policies[0].Known {
		t.Errorf("policies = %+v", r.Policies)
	}
}

// TestReferencesToInstances covers resources and modules with count.
func TestReferencesToInstances(t *testing.T) {
	m := hclModel(t, `
resource "aws_lambda_function" "f" {
  count = 2
}
resource "aws_iam_role" "r" {}
resource "aws_sfn_state_machine" "m" {
  definition = jsonencode({ a = aws_lambda_function.f[1].arn, b = aws_lambda_function.f[0].arn, c = module.x["k"].out, d = aws_iam_role.r.arn })
}
resource "aws_sfn_state_machine" "huge" {
  definition = jsonencode({ a = aws_lambda_function.f[1000000000].arn })
}
resource "aws_sfn_state_machine" "mixed" {
  definition = jsonencode({ a = aws_lambda_function.f[0].arn, b = aws_lambda_function.f.arn })
}
`)
	d := find(t, m, "aws_sfn_state_machine.m").Definition
	if want := `{"a":"${aws_lambda_function.f.arn}","b":"${aws_lambda_function.f.arn}","c":"${module.x.out}","d":"${aws_iam_role.r.arn}"}`; !d.Known || d.Text != want {
		t.Errorf("definition = %+v", d)
	}
	for _, name := range []string{"huge", "mixed"} {
		if d := find(t, m, "aws_sfn_state_machine."+name).Definition; d.Known {
			t.Errorf("%s = %+v, want unknown", name, d)
		}
	}
}

func TestHCLWarnings(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"syntax error", map[string]string{"main.tf": "resource {"}, "main.tf:1"},
		{"registry module", map[string]string{"main.tf": "module \"m\" {\n source = \"a/b/aws\"\n}"}, "use a plan"},
		{"missing module", map[string]string{"main.tf": "module \"m\" {\n source = \"./none\"\n}"}, "was not found"},
		{"module outside", map[string]string{"main.tf": "module \"m\" {\n source = \"../../x\"\n}"}, "outside the repository"},
		{"large file", map[string]string{"main.tf": strings.Repeat("#", maxHCL+1)}, "larger than"},
		{"declared twice", map[string]string{"main.tf": "resource \"aws_s3_bucket\" \"x\" {}\nresource \"aws_s3_bucket\" \"x\" {}"}, "declared twice"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := fstest.MapFS{}
			for name, text := range tt.files {
				files[name] = &fstest.MapFile{Data: []byte(text)}
			}
			m, err := LoadHCL(files, ".")
			if err != nil {
				t.Fatal(err)
			}
			if len(m.Warnings) == 0 || !strings.Contains(strings.Join(m.Warnings, "\n"), tt.want) {
				t.Errorf("warnings = %q, want %q", m.Warnings, tt.want)
			}
		})
	}
	if _, err := LoadHCL(fstest.MapFS{}, "none"); err == nil {
		t.Error("a missing directory was accepted")
	}
}

func TestHCLDetails(t *testing.T) {
	m := hclModel(t, "resource \"aws_s3_bucket\" \"none\" {\n count = 0\n}\nresource \"aws_s3_bucket\" \"some\" {\n count = var.n\n}\nvariable \"n\" {}\nresource \"google_x\" \"y\" {}\n"+
		"module \"off\" {\n source = \"./off\"\n count = 0\n}\n")
	if len(m.Resources) != 1 || m.Resources[0].Address != "aws_s3_bucket.some" {
		t.Errorf("resources = %+v", m.Resources)
	}

	j, err := LoadHCL(fstest.MapFS{"main.tf.json": {Data: []byte(`{
		"provider": {"aws": {"region": "us-east-1"}},
		"resource": {"aws_dynamodb_table": {"x": {"name": "t", "replica": {"region_name": "us-west-2"}}},
		"aws_lambda_function": {"f": {"function_name": "f", "environment": {"variables": {"T": "${aws_dynamodb_table.x.name}"}}}}}}`)}}, ".")
	if err != nil {
		t.Fatal(err)
	}
	check(t, find(t, j, "aws_dynamodb_table.x"), "us-east-1", []string{"us-east-1", "us-west-2"}, true)
	if got := find(t, j, "aws_lambda_function.f").Refs["environment"]; !slices.Equal(got, []string{"aws_dynamodb_table.x"}) {
		t.Errorf("refs = %v", got)
	}
}

func TestPlanErrors(t *testing.T) {
	tests := []struct{ name, data, want string }{
		{"not JSON", "{", "not a Terraform plan"},
		{"not a plan", "{}", "not a Terraform plan"},
		{"future format", `{"format_version":"2.0","planned_values":{"root_module":{}}}`, "not a Terraform plan"},
		{"state instead of plan", `{"format_version":"1.0","values":{"root_module":{}}}`, "no planned values"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParsePlan([]byte(tt.data)); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
	if _, err := LoadPlan(filepath.Join(t.TempDir(), "none.json")); !os.IsNotExist(err) {
		t.Errorf("missing plan: %v", err)
	}
	m, err := ParsePlan([]byte(`{"format_version":"1.0","planned_values":{"root_module":{}}}`))
	if err != nil || len(m.Warnings) != 1 {
		t.Errorf("plan without configuration: %v, %v", m, err)
	}
}

func link(t *testing.T, m *infra.Model, text string) (g *graph.Graph, warnings []string) {
	t.Helper()
	k, err := kb.Load()
	if err != nil {
		t.Fatal(err)
	}
	operations, err := opmap.Load()
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	b := graph.NewBuilder(k, operations)
	b.Config(c)
	warnings = infra.Link(b, c, m).Warnings
	g, err = b.Build()
	if err != nil {
		t.Fatal(err)
	}
	return g, warnings
}

func targets(g *graph.Graph, id string) []string {
	out := make([]string, 0, len(g.From(id)))
	for _, e := range g.From(id) {
		out = append(out, string(e.Kind)+" "+e.To)
	}
	return out
}

func TestLink(t *testing.T) {
	const head = "operating_regions: [us-east-1, us-west-2]\nrecovery_paths:\n- name: p\n  runs: "
	tests := []struct {
		name, runs, compute string
		want                []string
		warnings            int
	}{
		{"function by name", "[{lambda: failover-orchestrator}]", "lambda:failover-orchestrator", []string{
			"assumes role:aws_iam_role.failover",
			"uses resource:aws_dynamodb_table.payments",
			"uses resource:aws_kms_key.main",
			"uses resource:aws_secretsmanager_secret.api",
		}, 0},
		{"function by label", "[{lambda: failover}]", "lambda:failover", []string{
			"assumes role:aws_iam_role.failover",
			"uses resource:aws_dynamodb_table.payments",
			"uses resource:aws_kms_key.main",
			"uses resource:aws_secretsmanager_secret.api",
		}, 0},
		{"state machine through its function", "[{stepfunction: drain-and-promote}]", "stepfunction:drain-and-promote", []string{
			"uses resource:aws_dynamodb_table.payments",
			"uses resource:aws_kms_key.main",
			"uses resource:aws_secretsmanager_secret.api",
		}, 0},
		{"module", "[{module: module.dns}]", "module:module.dns", []string{
			"uses resource:aws_s3_bucket.code",
			"uses resource:module.dns.aws_s3_bucket.logs",
		}, 0},
		{"runbook", "[{runbook: Failover}]", "runbook:Failover", []string{"uses resource:aws_s3_bucket.code"}, 0},
		{"missing", "[{lambda: nope}]", "lambda:nope", nil, 1},
		{"wrong kind", "[{stepfunction: failover-orchestrator}]", "stepfunction:failover-orchestrator", nil, 1},
		{"script", "[{script: a.sh}]", "script:a.sh", nil, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g, warnings := link(t, loadStack(t), head+tt.runs+"\n")
			if got := targets(g, tt.compute); !slices.Equal(got, tt.want) {
				t.Errorf("edges = %q, want %q", got, tt.want)
			}
			if len(warnings) != tt.warnings {
				t.Errorf("warnings = %q", warnings)
			}
		})
	}
}

func TestLinkNodes(t *testing.T) {
	g, _ := link(t, loadStack(t), "recovery_paths: []\n")
	n, ok := g.Node(graph.ResourceID("aws_lambda_function.failover"))
	if !ok || n.Properties["recovery_tag"] != "true" || n.Properties["declared"] != "false" {
		t.Errorf("tagged function = %+v", n)
	}
	if _, ok := g.Node(graph.ResourceID("aws_route53_record.primary")); !ok {
		t.Error("records are missing")
	}
	g, _ = link(t, loadStack(t), "operating_regions: [us-east-1]\nrecovery_paths: [{name: p, runs: [{lambda: failover}]}]\n")
	if n, ok := g.Node(graph.ResourceID("aws_lambda_function.failover")); !ok || n.Properties["declared"] != "true" {
		t.Errorf("declared function = %+v", n)
	}
	if n, ok := g.Node(graph.ResourceID("aws_kms_key.main")); !ok || !slices.Equal(n.Regions, []string{"us-east-1", "us-west-2"}) || n.Properties["replication_known"] != "true" {
		t.Errorf("key = %+v", n)
	}
	// The ARN is used once it is known.
	g, _ = link(t, loadPlan(t), "operating_regions: [us-east-1]\nrecovery_paths: [{name: p, runs: [{lambda: failover}]}]\n")
	if !slices.Contains(targets(g, "lambda:failover"), "assumes role:arn:aws:iam::123456789012:role/failover") {
		t.Errorf("edges = %q", targets(g, "lambda:failover"))
	}
}

// TestSecretsStayOut checks that values of environment variables, which plans
// contain in clear text, do not reach the graph.
func TestSecretsStayOut(t *testing.T) {
	for name, m := range map[string]*infra.Model{"hcl": loadStack(t), "plan": loadPlan(t)} {
		g, _ := link(t, m, "operating_regions: [us-east-1]\nrecovery_paths: [{name: p, runs: [{lambda: failover}]}]\n")
		var out strings.Builder
		if err := g.WriteJSON(&out); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), "not-a-real-password") {
			t.Errorf("%s: the graph contains a password", name)
		}
	}
}

// FuzzPlan checks that no plan panics.
func FuzzPlan(f *testing.F) {
	data, err := os.ReadFile(filepath.Join("testdata", "plan.json"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	for _, resource := range []string{
		`"type":"aws_dynamodb_table","name":"x","values":{"replica":[{"region_name":"us-west-2"}]}`,
		`"type":"aws_secretsmanager_secret","name":"x","values":{"replica":[{"region":3},null,[]]}`,
		`"type":"aws_ecr_replication_configuration","name":"x","values":{"replication_configuration":[{"rule":[{"destination":[{"region":"a"}],"repository_filter":[{"filter":"b"}]}]}]}`,
		`"type":"aws_s3_bucket_replication_configuration","name":"x","values":{"rule":[{"status":"Enabled"}]}`,
		`"type":"aws_iam_role","name":"x","values":{"inline_policy":[{"policy":"{}"}],"managed_policy_arns":["a",1]}`,
		`"type":"aws_route53_record","name":"x","values":{"failover_routing_policy":[{"type":"PRIMARY"}],"multivalue_answer_routing_policy":true}`,
	} {
		f.Add([]byte(`{"format_version":"1.0","planned_values":{"root_module":{"resources":[{"address":"a.x","mode":"managed",` + resource + `}]}}}`))
	}
	f.Add([]byte(`{"format_version":"1.0","planned_values":{"root_module":{"resources":[null,{"type":"aws_s3_bucket","values":{"replication_configuration":[[]]}}],"child_modules":[null]}},"configuration":{"root_module":{"resources":[null],"module_calls":{"a":null}}}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := ParsePlan(data)
		if (m == nil) == (err == nil) {
			t.Errorf("model %v with error %v", m, err)
		}
	})
}

// FuzzHCL checks that no HCL file panics.
func FuzzHCL(f *testing.F) {
	data, err := os.ReadFile(filepath.Join("testdata", "stack", "main.tf"))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data, false)
	f.Add([]byte(`{"resource":{"aws_s3_bucket":{"x":{"bucket":"${var.a}"}}},"locals":{"a":1}}`), true)
	f.Add([]byte("resource \"aws_s3_bucket\" \"x\" {\n bucket = {(null) = 1}\n rule = [[1]]\n}"), false)
	f.Fuzz(func(t *testing.T, data []byte, isJSON bool) {
		name := "main.tf"
		if isJSON {
			name += ".json"
		}
		m, err := LoadHCL(fstest.MapFS{name: {Data: data}}, ".")
		if (m == nil) == (err == nil) {
			t.Errorf("model %v with error %v", m, err)
		}
	})
}
