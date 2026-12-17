package report

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/brimatt16219/stranded/internal/config"
	"github.com/brimatt16219/stranded/internal/graph"
	"github.com/brimatt16219/stranded/internal/kb"
	"github.com/brimatt16219/stranded/internal/rules"
)

var update = flag.Bool("update", false, "rewrite golden files")

// sample evaluates a graph that produces findings of most rules, one of them
// suppressed, and names that try to break Markdown.
func sample(t *testing.T) *Report {
	t.Helper()
	k, err := kb.Load()
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.Parse([]byte(`operating_regions: [us-east-1, us-west-2]
recovery_paths:
  - {name: regional-failover, runs: [{script: ops/promote.sh}, {lambda: failover}], roles: ["arn:aws:iam::123456789012:role/failover"]}
severity_overrides: {SSC010: error}
suppressions:
  - {rule: SSC004, path: regional-failover, justification: Standby capacity is approved for the next quarter., expires: 2027-03-31}
`))
	if err != nil {
		t.Fatal(err)
	}
	b := graph.NewBuilder(k, k.Operations())
	b.Config(c)
	script, fn := graph.ComputeID("script", "ops/promote.sh"), graph.ComputeID("lambda", "failover")
	at := func(file string, line int) *graph.Call {
		return &graph.Call{Site: graph.Site{File: file, Line: line}, Confidence: graph.Certain, Properties: map[string]string{}}
	}
	b.Call(script, "IAM", "CreateRole", at("ops/promote.sh", 8))
	b.Action(script, graph.DeployAction, "terraform apply", graph.Site{File: "ops/promote.sh", Line: 17})
	create := at("ops/promote.sh", 13)
	create.Properties["bucket"] = "payments-failover"
	b.Call(script, "S3", "CreateBucket", create)
	dns := at("app/failover.py", 21)
	dns.Confidence = graph.Likely
	b.Call(fn, "Route 53", "ChangeResourceRecordSets", dns)
	sts := at("app/failover.py", 22)
	sts.Endpoint = "https://sts.amazonaws.com"
	b.Call(fn, "STS", "GetCallerIdentity", sts)
	scale := at("app/failover.py", 23)
	scale.Properties["desired_capacity"] = "4"
	scale.Region, scale.HardCodedRegion = "us-east-1", true
	scale.Properties["client_site"] = "app/failover.py:5"
	b.Call(fn, "Auto Scaling", "SetDesiredCapacity", scale)
	b.Unresolved(fn, graph.Site{File: "app/a|b<script>.py", Line: 3}, "the method is `computed` [x](y)")
	b.Use(fn, b.Resource("aws_dynamodb_table.payments", "aws_dynamodb_table", graph.Site{File: "main.tf", Line: 30, Address: "aws_dynamodb_table.payments"}, []string{"us-east-1"}, map[string]string{"kind": "table", "replication_known": "true"}))
	b.Resource("file:ops/old.sh", "source-file", graph.Site{File: "ops/old.sh"}, nil, map[string]string{"kind": "source-file", "recovery_tag": "true", "declared": "false"})
	b.Role("arn:aws:iam::123456789012:role/failover", &graph.Role{Allow: []string{"iam:*"}, Deny: []string{}, Managed: []string{}, Complete: true})
	g, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	res := rules.Evaluate(&rules.Input{Graph: g, KB: k, Config: c, Now: time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)})
	return New("0.1.0-test", k.Version, `dir\ssc.yaml`, c.FailOn, res, []string{"lambda \"x\" has no code directory"})
}

func render(t *testing.T, r *Report, format string) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := r.Write(&out, format); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestGolden(t *testing.T) {
	r := sample(t)
	for _, format := range Formats {
		t.Run(format, func(t *testing.T) {
			got := render(t, r, format)
			golden := "testdata/sample." + Extension(format)
			if *update {
				if err := os.WriteFile(golden, got, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("%s differs, run with -update and review:\n%s", golden, got)
			}
		})
	}
}

func validateSARIF(t *testing.T, data []byte) {
	t.Helper()
	schemaFile, err := os.Open("testdata/sarif-schema-2.1.0.json")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := schemaFile.Close(); err != nil {
			t.Error(err)
		}
	}()
	schema, err := jsonschema.UnmarshalJSON(schemaFile)
	if err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource("sarif.json", schema); err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.Compile("sarif.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if err := compiled.Validate(doc); err != nil {
		t.Errorf("SARIF does not validate against the 2.1.0 schema: %v", err)
	}
}

func TestSARIFValidates(t *testing.T) {
	validateSARIF(t, render(t, sample(t), "sarif"))
	empty := New("v", "kb", "ssc.yaml", "warning", &rules.Result{Findings: []rules.Finding{}}, nil)
	validateSARIF(t, render(t, empty, "sarif"))
	custom := New("v", "kb", "ssc.yaml", "warning", &rules.Result{Findings: []rules.Finding{{ID: "ACME001-1", Rule: "ACME001", Severity: "error", Message: "m"}}}, nil)
	validateSARIF(t, render(t, custom, "sarif"))

	// The validation must be able to fail.
	broken := bytes.Replace(render(t, empty, "sarif"), []byte(`"version": "2.1.0"`), []byte(`"version": "9"`), 1)
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(broken))
	if err != nil {
		t.Fatal(err)
	}
	schemaData, err := os.ReadFile("testdata/sarif-schema-2.1.0.json")
	if err != nil {
		t.Fatal(err)
	}
	schema, err := jsonschema.UnmarshalJSON(bytes.NewReader(schemaData))
	if err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource("s.json", schema); err != nil {
		t.Fatal(err)
	}
	if compiled, err := compiler.Compile("s.json"); err != nil || compiled.Validate(doc) == nil {
		t.Errorf("a wrong version validated: %v", err)
	}
}

func TestContent(t *testing.T) {
	r := sample(t)
	if !r.Failed || r.Summary.Suppressed != 1 || r.Summary.Errors == 0 || r.Summary.Info == 0 {
		t.Errorf("summary = %+v, failed %v", r.Summary, r.Failed)
	}
	var decoded struct {
		Findings []struct {
			ID, Rule string
			Sources  []struct{ URL, Retrieved string }
		}
		Warnings []string
	}
	if err := json.Unmarshal(render(t, r, "json"), &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Findings) != len(r.Findings) || len(decoded.Warnings) != 1 {
		t.Errorf("json has %d findings", len(decoded.Findings))
	}
	text := string(render(t, r, "text"))
	for _, want := range []string{"suppressed SSC004", "accepted:", "Standby capacity is approved", "retrieved 2026-11-30", "failed: there are findings", "Not on any path", "reached by:"} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q", want)
		}
	}
	md := string(render(t, r, "md"))
	for _, bad := range []string{"<script>", "a|b", "`computed`", "[x](y)"} {
		if strings.Contains(md, bad) {
			t.Errorf("markdown contains %q unescaped", bad)
		}
	}
	if err := r.Write(&bytes.Buffer{}, "xml"); err == nil {
		t.Error("an unknown format was accepted")
	}
	for _, format := range Formats {
		for _, forbidden := range []string{string(rune(0x2014)), "\\\\ssc.yaml"} {
			if bytes.Contains(render(t, r, format), []byte(forbidden)) {
				t.Errorf("%s contains %q", format, forbidden)
			}
		}
	}
}

func TestURI(t *testing.T) {
	for file, want := range map[string]string{
		"app/failover.py": "app/failover.py", "my ops/a#b.sh": "my%20ops/a%23b.sh", "/repo/a.py": "file:///repo/a.py", "D:/repo/a.py": "file:///D:/repo/a.py",
	} {
		if got := uri(file); got != want {
			t.Errorf("uri(%q) = %q, want %q", file, got, want)
		}
	}
	r := sample(t)
	r.Config = "infra/live/ssc.yaml"
	var out bytes.Buffer
	if err := r.Write(&out, "sarif"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"infra/live/app/failover.py"`, `"infra/live/ssc.yaml"`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no location %s", want)
		}
	}
}

func TestCompare(t *testing.T) {
	r := sample(t)
	var old bytes.Buffer
	if err := r.Write(&old, "json"); err != nil {
		t.Fatal(err)
	}
	if err := r.Compare(old.Bytes()); err != nil || *r.NewFindings != 0 {
		t.Errorf("compared with itself: %v, %v new", err, *r.NewFindings)
	}
	if err := r.Compare([]byte(`{"findings":[]}`)); err != nil || *r.NewFindings != len(r.Findings)-r.Summary.Suppressed {
		t.Errorf("compared with nothing: %v, %v new of %d", err, *r.NewFindings, len(r.Findings))
	}
	for _, format := range Formats {
		var out bytes.Buffer
		if err := r.Write(&out, format); err != nil {
			t.Fatal(err)
		}
		if format != "sarif" && !strings.Contains(out.String(), "new") {
			t.Errorf("%s does not say what is new", format)
		}
	}
	for _, bad := range []string{"", "{}", "[]"} {
		if err := r.Compare([]byte(bad)); err == nil {
			t.Errorf("%q was accepted as a baseline", bad)
		}
	}
}

func TestEmptyReport(t *testing.T) {
	r := New("v", "kb", "ssc.yaml", "warning", &rules.Result{Findings: []rules.Finding{}}, nil)
	if r.Failed || !strings.Contains(string(render(t, r, "md")), "No findings.") || !strings.Contains(string(render(t, r, "text")), "0 errors") {
		t.Errorf("empty report: %s", render(t, r, "text"))
	}
	if !strings.Contains(string(render(t, r, "json")), `"findings": []`) {
		t.Error("empty lists must be [], not null")
	}
}
