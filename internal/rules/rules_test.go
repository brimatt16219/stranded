package rules

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brimatt16219/stranded/internal/config"
	"github.com/brimatt16219/stranded/internal/graph"
	"github.com/brimatt16219/stranded/internal/kb"
	"github.com/brimatt16219/stranded/internal/opmap"
)

var now = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

const role = "arn:aws:iam::123456789012:role/failover"

// evaluate builds a graph with one path, "p", that runs one script, and runs
// the rules. Setup adds to the graph.
func evaluate(t *testing.T, extra string, drills []Drill, setup func(b *graph.Builder, compute string)) *Result {
	t.Helper()
	k, err := kb.Load()
	if err != nil {
		t.Fatal(err)
	}
	operations, err := opmap.Load()
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.Parse([]byte("operating_regions: [us-east-1, us-west-2]\nrecovery_paths:\n- {name: p, runs: [{script: run.sh}], roles: [\"" + role + "\"]}\n" + extra))
	if err != nil {
		t.Fatal(err)
	}
	b := graph.NewBuilder(k, operations)
	b.Config(c)
	if setup != nil {
		setup(b, graph.ComputeID("script", "run.sh"))
	}
	g, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	return Evaluate(&Input{Graph: g, KB: k, Config: c, Drills: drills, Now: now})
}

// of returns the severities of the findings of one rule.
func of(res *Result, rule string) []string {
	out := []string{}
	for _, f := range res.Findings {
		if f.Rule == rule {
			out = append(out, string(f.Severity))
		}
	}
	return out
}

func call(line int) *graph.Call {
	return &graph.Call{Site: graph.Site{File: "run.sh", Line: line}, Confidence: graph.Certain}
}

func with(c *graph.Call, edit func(c *graph.Call)) *graph.Call {
	c.Properties = map[string]string{}
	edit(c)
	return c
}

type setup = func(b *graph.Builder, c string)

// calls returns a setup that makes one call.
func calls(service, operation string, edit func(c *graph.Call)) setup {
	return func(b *graph.Builder, c string) {
		made := call(1)
		if edit != nil {
			made = with(made, edit)
		}
		b.Call(c, service, operation, made)
	}
}

func resource(address, kind string, known bool, regions ...string) setup {
	return func(b *graph.Builder, c string) {
		props := map[string]string{"kind": kind, "replication_known": "false"}
		if known {
			props["replication_known"] = "true"
		}
		b.Use(c, b.Resource(address, "aws_x", graph.Site{Address: address}, regions, props))
	}
}

func permissions(complete bool, allow ...string) setup {
	return func(b *graph.Builder, _ string) {
		b.Role(role, &graph.Role{Allow: allow, Deny: []string{}, Managed: []string{}, Complete: complete})
	}
}

func both(list ...setup) setup {
	return func(b *graph.Builder, c string) {
		for _, s := range list {
			s(b, c)
		}
	}
}

func TestRules(t *testing.T) {
	prop := func(key, value string) func(c *graph.Call) {
		return func(c *graph.Call) { c.Properties[key] = value }
	}
	tests := []struct {
		rule, name string
		setup      setup
		want       []string
	}{
		// SSC000
		{"SSC000", "computed method", func(b *graph.Builder, c string) { b.Unresolved(c, graph.Site{File: "a.py", Line: 3}, "x") }, []string{"info"}},
		{"SSC000", "two places", func(b *graph.Builder, c string) {
			b.Unresolved(c, graph.Site{File: "a.py", Line: 3}, "x")
			b.Unresolved(c, graph.Site{File: "a.py", Line: 4}, "y")
		}, []string{"info", "info"}},
		{"SSC000", "in a started function", func(b *graph.Builder, c string) {
			f := b.Compute("lambda", "f")
			b.Start(c, f)
			b.Unresolved(f, graph.Site{File: "f.py"}, "x")
		}, []string{"info"}},
		{"SSC000", "resolved call", calls("SQS", "SendMessage", nil), []string{}},
		{"SSC000", "nothing", nil, []string{}},
		{"SSC000", "outside any path", func(b *graph.Builder, _ string) {
			b.Unresolved(b.Compute("lambda", "other"), graph.Site{File: "o.py"}, "x")
		}, []string{}},

		// SSC001
		{"SSC001", "iam", calls("IAM", "CreateRole", nil), []string{"error"}},
		{"SSC001", "route 53 records", calls("Route 53", "ChangeResourceRecordSets", nil), []string{"error"}},
		{"SSC001", "bucket configuration", calls("S3", "PutBucketPolicy", nil), []string{"error"}},
		{"SSC001", "waf for cloudfront", calls("WAFV2", "UpdateWebACL", prop("scope", "CLOUDFRONT")), []string{"error"}},
		{"SSC001", "waf of unknown scope", calls("WAFV2", "UpdateWebACL", nil), []string{"info"}},
		{"SSC001", "database provisioning", calls("RDS", "CreateDBInstance", nil), []string{"warning"}},
		{"SSC001", "regional waf", calls("WAFV2", "UpdateWebACL", prop("scope", "REGIONAL")), []string{}},
		{"SSC001", "routing control", calls("Route53 Recovery Cluster", "UpdateRoutingControlState", nil), []string{}},
		{"SSC001", "data plane", calls("DynamoDB", "PutItem", nil), []string{}},
		{"SSC001", "database failover", calls("RDS", "FailoverGlobalCluster", nil), []string{}},
		{"SSC001", "regional sts", calls("STS", "AssumeRole", nil), []string{}},

		// SSC002
		{"SSC002", "record change", calls("Route 53", "ChangeResourceRecordSets", nil), []string{"error"}},
		{"SSC002", "likely record change", calls("Route 53", "ChangeResourceRecordSets", func(c *graph.Call) { c.Confidence = graph.Likely }), []string{"error"}},
		{"SSC002", "two record changes", func(b *graph.Builder, c string) {
			b.Call(c, "Route 53", "ChangeResourceRecordSets", call(1))
			b.Call(c, "Route 53", "ChangeResourceRecordSets", call(2))
		}, []string{"error", "error"}},
		{"SSC002", "reading records", calls("Route 53", "ListResourceRecordSets", nil), []string{}},
		{"SSC002", "health signal", calls("CloudWatch", "PutMetricData", nil), []string{}},
		{"SSC002", "routing control", calls("Route53 Recovery Cluster", "UpdateRoutingControlState", nil), []string{}},

		// SSC003
		{"SSC003", "global sts", calls("STS", "AssumeRole", func(c *graph.Call) { c.Endpoint = "https://sts.amazonaws.com" }), []string{"error"}},
		{"SSC003", "global sts host", calls("STS", "GetCallerIdentity", func(c *graph.Call) { c.Endpoint = "sts.amazonaws.com:443" }), []string{"error"}},
		{"SSC003", "aws-global", calls("STS", "AssumeRole", func(c *graph.Call) { c.Region = "aws-global" }), []string{"error"}},
		{"SSC003", "regional sts", calls("STS", "AssumeRole", func(c *graph.Call) { c.Endpoint = "https://sts.us-west-2.amazonaws.com" }), []string{}},
		{"SSC003", "default sts", calls("STS", "AssumeRole", nil), []string{}},
		{"SSC003", "lookalike host", calls("STS", "AssumeRole", func(c *graph.Call) { c.Endpoint = "https://sts.amazonaws.com.example.org" }), []string{}},

		// SSC004
		{"SSC004", "launch", calls("EC2", "RunInstances", nil), []string{"warning"}},
		{"SSC004", "scale up", calls("Auto Scaling", "SetDesiredCapacity", prop("desired_capacity", "4")), []string{"warning"}},
		{"SSC004", "service count", calls("ECS", "UpdateService", prop("desired_count", "2")), []string{"warning"}},
		{"SSC004", "unknown size", calls("Auto Scaling", "SetDesiredCapacity", nil), []string{"info"}},
		{"SSC004", "scale to zero", calls("Auto Scaling", "SetDesiredCapacity", prop("desired_capacity", "0")), []string{}},
		{"SSC004", "describe", calls("Auto Scaling", "DescribeAutoScalingGroups", nil), []string{}},
		{"SSC004", "data plane", calls("SQS", "SendMessage", nil), []string{}},

		// SSC005
		{"SSC005", "terraform", func(b *graph.Builder, c string) {
			b.Action(c, graph.DeployAction, "terraform apply", graph.Site{File: "run.sh", Line: 2})
		}, []string{"warning"}},
		{"SSC005", "stack update", calls("CloudFormation", "UpdateStack", nil), []string{"warning"}},
		{"SSC005", "cli deploy is one finding", func(b *graph.Builder, c string) {
			b.Action(c, graph.DeployAction, "aws cloudformation deploy", graph.Site{File: "run.sh", Line: 1})
			b.Call(c, "CloudFormation", "CreateChangeSet", call(1))
			b.Call(c, "CloudFormation", "ExecuteChangeSet", call(1))
		}, []string{"warning"}},
		{"SSC005", "describe stacks", calls("CloudFormation", "DescribeStacks", nil), []string{}},
		{"SSC005", "other kind of action", func(b *graph.Builder, c string) {
			b.Action(c, "notify", "page", graph.Site{File: "run.sh"})
		}, []string{}},
		{"SSC005", "nothing", nil, []string{}},

		// SSC006
		{"SSC006", "table in one region", resource("aws_dynamodb_table.t", "table", true, "us-east-1"), []string{"error"}},
		{"SSC006", "key in the wrong regions", resource("aws_kms_key.k", "kms-key", true, "us-east-1", "eu-west-1"), []string{"error"}},
		{"SSC006", "template resource in one region", resource("t.yaml#T", "table", true, "stack-region"), []string{"error"}},
		{"SSC006", "unknown replication", resource("aws_s3_bucket.b", "bucket", false, "us-east-1"), []string{"info"}},
		{"SSC006", "global table", resource("aws_dynamodb_table.t", "table", true, "us-east-1", "us-west-2"), []string{}},
		{"SSC006", "more regions than needed", resource("aws_kms_key.k", "kms-key", true, "eu-west-1", "us-east-1", "us-west-2"), []string{}},
		{"SSC006", "replicated template resource", resource("t.yaml#T", "table", true, "stack-region", "another-region"), []string{}},
		{"SSC006", "not a replicable kind", resource("aws_route53_record.r", "dns-record", true, "us-east-1"), []string{}},

		// SSC007
		{"SSC007", "cost explorer", calls("Cost Explorer", "GetCostAndUsage", nil), []string{"error"}},
		{"SSC007", "device farm", calls("Device Farm", "ListProjects", nil), []string{"error"}},
		{"SSC007", "healthscribe", calls("Transcribe", "StartMedicalScribeJob", nil), []string{"error"}},
		{"SSC007", "other transcribe job", calls("Transcribe", "StartTranscriptionJob", nil), []string{}},
		{"SSC007", "regional service", calls("SQS", "SendMessage", nil), []string{}},
		{"SSC007", "global service", calls("IAM", "GetRole", nil), []string{}},

		// SSC008
		{"SSC008", "region", calls("DynamoDB", "PutItem", func(c *graph.Call) { c.Region, c.HardCodedRegion = "us-east-1", true }), []string{"warning"}},
		{"SSC008", "endpoint", calls("DynamoDB", "PutItem", func(c *graph.Call) { c.Endpoint = "https://dynamodb.us-east-1.amazonaws.com" }), []string{"warning"}},
		{"SSC008", "one client, two calls", func(b *graph.Builder, c string) {
			for line, op := range []string{"PutItem", "GetItem"} {
				b.Call(c, "DynamoDB", op, with(call(line+5), func(c *graph.Call) {
					c.Region, c.HardCodedRegion = "us-east-1", true
					c.Properties["client_site"] = "app.py:2"
				}))
			}
		}, []string{"warning"}},
		{"SSC008", "region from configuration", calls("DynamoDB", "PutItem", func(c *graph.Call) { c.Region = "us-east-1" }), []string{}},
		{"SSC008", "the region of the plane itself", calls("Route 53", "GetChange", func(c *graph.Call) { c.Region, c.HardCodedRegion = "us-east-1", true }), []string{}},
		{"SSC008", "local endpoint", calls("DynamoDB", "PutItem", func(c *graph.Call) { c.Endpoint = "http://localhost:4566" }), []string{}},
		{"SSC008", "global endpoint is another rule", calls("STS", "AssumeRole", func(c *graph.Call) { c.Endpoint = "https://sts.amazonaws.com" }), []string{}},

		// SSC009
		{"SSC009", "too narrow", both(calls("DynamoDB", "PutItem", nil), permissions(true, "dynamodb:GetItem")), []string{"warning"}},
		{"SSC009", "too broad", both(calls("DynamoDB", "PutItem", nil), permissions(true, "dynamodb:PutItem", "iam:*")), []string{"warning"}},
		{"SSC009", "everything", permissions(true, "*"), []string{"warning"}},
		{"SSC009", "unused control action", permissions(true, "route53:ChangeResourceRecordSets"), []string{"warning"}},
		{"SSC009", "broad although incomplete", permissions(false, "iam:CreateRole"), []string{"warning"}},
		{"SSC009", "role of another function", func(b *graph.Builder, c string) {
			f := b.Compute("lambda", "f")
			b.Start(c, f)
			b.Assume(f, "arn:aws:iam::123456789012:role/f")
			b.Role("arn:aws:iam::123456789012:role/f", &graph.Role{Allow: []string{"sqs:SendMessage"}, Complete: true})
			b.Call(f, "DynamoDB", "PutItem", call(1))
		}, []string{"warning"}},
		{"SSC009", "every function has its own role", func(b *graph.Builder, c string) {
			f := b.Compute("lambda", "f")
			b.Start(c, f)
			b.Assume(f, "arn:aws:iam::123456789012:role/f")
			b.Role("arn:aws:iam::123456789012:role/f", &graph.Role{Allow: []string{"dynamodb:PutItem"}, Complete: true})
			b.Call(f, "DynamoDB", "PutItem", call(1))
			b.Call(c, "SNS", "Publish", call(2))
			b.Role(role, &graph.Role{Allow: []string{"sns:Publish"}, Complete: true})
		}, []string{}},
		{"SSC009", "calls that need no permission", both(calls("STS", "GetCallerIdentity", nil), permissions(true)), []string{}},
		{"SSC009", "exact", both(calls("DynamoDB", "PutItem", nil), permissions(true, "dynamodb:PutItem")), []string{}},
		{"SSC009", "wildcard on data actions", both(calls("DynamoDB", "PutItem", nil), permissions(true, "dynamodb:Put*", "sqs:SendMessage")), []string{}},
		{"SSC009", "control action that the path calls", both(calls("Route 53", "ChangeResourceRecordSets", nil), permissions(true, "route53:changeresourcerecordsets")), []string{}},
		{"SSC009", "narrow but incomplete", both(calls("DynamoDB", "PutItem", nil), permissions(false)), []string{}},
		{"SSC009", "unknown permissions", calls("DynamoDB", "PutItem", nil), []string{}},
		{"SSC009", "renamed action", both(calls("Lambda", "Invoke", nil), permissions(true, "lambda:InvokeFunction")), []string{}},

		// SSC010
		{"SSC010", "fixed name", calls("S3", "CreateBucket", prop("bucket", "payments-failover")), []string{"warning"}},
		{"SSC010", "fixed name, likely", calls("S3", "CreateBucket", func(c *graph.Call) { c.Confidence, c.Properties["bucket"] = graph.Likely, "b" }), []string{"warning"}},
		{"SSC010", "two buckets", func(b *graph.Builder, c string) {
			b.Call(c, "S3", "CreateBucket", with(call(1), prop("bucket", "a")))
			b.Call(c, "S3", "CreateBucket", with(call(2), prop("bucket", "b")))
		}, []string{"warning", "warning"}},
		{"SSC010", "computed name", calls("S3", "CreateBucket", nil), []string{}},
		{"SSC010", "writing to a bucket", calls("S3", "PutObject", prop("bucket", "payments")), []string{}},
		{"SSC010", "bucket option of another service", calls("CloudTrail", "CreateTrail", prop("bucket", "logs")), []string{}},
	}
	counts := map[string][2]int{}
	for _, tt := range tests {
		t.Run(tt.rule+" "+tt.name, func(t *testing.T) {
			got := of(evaluate(t, "", nil, tt.setup), tt.rule)
			if !slices.Equal(got, tt.want) {
				t.Errorf("findings = %v, want %v", got, tt.want)
			}
		})
		c := counts[tt.rule]
		if len(tt.want) > 0 {
			c[0]++
		} else {
			c[1]++
		}
		counts[tt.rule] = c
	}
	for _, r := range Catalog {
		if c := counts[r.ID]; (c[0] < 3 || c[1] < 3) && r.ID != "SSC011" && r.ID != "SSC012" {
			t.Errorf("%s has %d positive and %d negative cases, want at least three of each", r.ID, c[0], c[1])
		}
	}
}

func TestUndeclared(t *testing.T) {
	tagged := func(name, declared string) setup {
		return func(b *graph.Builder, _ string) {
			props := map[string]string{"kind": "source-file", "recovery_tag": "true"}
			if declared != "" {
				props["declared"] = declared
			}
			b.Resource(name, "source-file", graph.Site{File: name}, nil, props)
		}
	}
	tests := []struct {
		name  string
		setup setup
		want  int
	}{
		{"tagged file", tagged("file:ops/old.sh", "false"), 1},
		{"tagged function", tagged("aws_lambda_function.f", "false"), 1},
		{"two", both(tagged("file:a.py", "false"), tagged("file:b.py", "false")), 2},
		{"declared", tagged("file:ops/run.sh", "true"), 0},
		{"reached by a path, without a tag", resource("aws_kms_key.k", "kms-key", true, "us-east-1", "us-west-2"), 0},
		{"nothing", nil, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := evaluate(t, "", nil, tt.setup)
			if got := of(res, "SSC011"); len(got) != tt.want {
				t.Errorf("findings = %v, want %d", got, tt.want)
			}
			for _, f := range res.Findings {
				if f.Rule == "SSC011" && (f.Path != "" || f.Severity != "info") {
					t.Errorf("finding = %+v", f)
				}
			}
		})
	}
}

func TestUnverified(t *testing.T) {
	day := 24 * time.Hour
	tests := []struct {
		name   string
		drills []Drill
		want   int
	}{
		{"never drilled", nil, 1},
		{"failed", []Drill{{"p", false, now.Add(-day)}}, 1},
		{"too old", []Drill{{"p", true, now.Add(-91 * day)}}, 1},
		{"another path", []Drill{{"q", true, now.Add(-day)}}, 1},
		{"from the future", []Drill{{"p", true, now.Add(day)}}, 1},
		{"passed", []Drill{{"p", true, now.Add(-day)}}, 0},
		{"passed 90 days ago", []Drill{{"p", true, now.Add(-90 * day)}}, 0},
		{"passed, then failed", []Drill{{"p", true, now.Add(-2 * day)}, {"p", false, now.Add(-day)}}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := of(evaluate(t, "", tt.drills, nil), "SSC012"); len(got) != tt.want {
				t.Errorf("findings = %v, want %d", got, tt.want)
			}
		})
	}
}

func TestFindingContent(t *testing.T) {
	res := evaluate(t, "", nil, func(b *graph.Builder, c string) {
		f := b.Compute("lambda", "f")
		b.Start(c, f)
		b.Call(f, "Route 53", "ChangeResourceRecordSets", &graph.Call{Site: graph.Site{File: "app.py", Line: 9}, Confidence: graph.Likely})
	})
	var f Finding
	for _, x := range res.Findings {
		if x.Rule == "SSC001" {
			f = x
		}
	}
	if f.Path != "p" || f.Site.File != "app.py" || f.Site.Line != 9 || f.Plane != kb.Control || !slices.Equal(f.Regions, []string{"us-east-1"}) || f.Confidence != graph.Likely || f.Fix == "" {
		t.Errorf("finding = %+v", f)
	}
	if !slices.Equal(f.Trace, []string{"run.sh", "f", "Route 53 ChangeResourceRecordSets"}) {
		t.Errorf("trace = %v", f.Trace)
	}
	if len(f.Sources) == 0 || !strings.HasPrefix(f.Sources[0].URL, "https://docs.aws.amazon.com/") || f.Sources[0].Retrieved == "" {
		t.Errorf("sources = %+v", f.Sources)
	}
	if !strings.HasPrefix(f.ID, "SSC001-") || len(f.ID) != len("SSC001-")+8 {
		t.Errorf("id = %q", f.ID)
	}
	// Every finding of a rule from the spec's catalog that is about AWS cites
	// a source.
	for _, x := range res.Findings {
		if len(x.Sources) == 0 && x.Rule != "SSC000" && x.Rule != "SSC011" && x.Rule != "SSC012" {
			t.Errorf("%s has no source", x.Rule)
		}
	}
}

func TestIDsAreStableAndUnique(t *testing.T) {
	build := func(lines ...int) *Result {
		return evaluate(t, "", nil, func(b *graph.Builder, c string) {
			for _, l := range lines {
				b.Call(c, "IAM", "CreateRole", call(l))
			}
		})
	}
	a, moved, two := of2(build(3)), of2(build(40)), of2(build(3, 4))
	if a[0] != moved[0] {
		t.Errorf("the ID changed with the line: %s, %s", a[0], moved[0])
	}
	if len(two) != 2 || two[0] == two[1] || two[0] != a[0] {
		t.Errorf("ids = %v", two)
	}
}

func of2(res *Result) []string {
	var out []string
	for _, f := range res.Findings {
		if f.Rule == "SSC001" {
			out = append(out, f.ID)
		}
	}
	return out
}

func TestOverridesAndSuppressions(t *testing.T) {
	// Launching an instance is also a possible SSC001, for its public DNS name.
	setup := both(calls("IAM", "CreateRole", nil), calls("EC2", "RunInstances", nil))
	suppress := func(rule, target, expires string) string {
		s := "suppressions:\n- {rule: " + rule + ", path: p, justification: Accepted until the standby role exists."
		if target != "" {
			s += ", target: " + target
		}
		if expires != "" {
			s += ", expires: " + expires
		}
		return s + "}\n"
	}
	tests := []struct {
		name, config string
		suppressed   int
		failed       bool
		warnings     int
	}{
		{"none", "", 0, true, 0},
		{"by rule", suppress("SSC001", "", ""), 2, true, 0},
		{"by file", suppress("SSC001", "run.sh", ""), 2, true, 0},
		{"by subject", suppress("SSC001", "IAM CreateRole", ""), 1, true, 0},
		{"other file", suppress("SSC001", "other.sh", ""), 0, true, 1},
		{"not yet expired", suppress("SSC001", "", "2026-12-14"), 2, true, 0},
		{"expired", suppress("SSC001", "", "2026-12-13"), 0, true, 1},
		{"both rules", suppress("SSC001", "", "") + strings.TrimPrefix(suppress("SSC004", "", ""), "suppressions:\n") + strings.TrimPrefix(suppress("SSC012", "", ""), "suppressions:\n"), 4, false, 0},
		{"fail on error only", "fail_on: error\n" + suppress("SSC001", "", ""), 2, false, 0},
		{"override up", "fail_on: error\nseverity_overrides: {SSC004: error}\n" + suppress("SSC001", "", ""), 2, true, 0},
		{"override down", "severity_overrides: {SSC001: info, SSC004: info}\nfail_on: warning\n", 0, false, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := evaluate(t, tt.config, nil, setup)
			suppressed := 0
			for _, f := range res.Findings {
				if f.Suppressed != nil {
					suppressed++
					if f.Suppressed.Justification == "" {
						t.Error("a suppressed finding has no justification")
					}
				}
			}
			c, err := config.Parse([]byte("operating_regions: [us-east-1]\nrecovery_paths: [{name: p, runs: [{script: a.sh}]}]\n" + tt.config))
			if err != nil {
				t.Fatal(err)
			}
			if suppressed != tt.suppressed || res.Failed(c.FailOn) != tt.failed || len(res.Warnings) != tt.warnings {
				t.Errorf("suppressed %d, failed %v, warnings %q", suppressed, res.Failed(c.FailOn), res.Warnings)
			}
			if len(res.Findings) < 3 {
				t.Errorf("suppressed findings must stay in the result: %d", len(res.Findings))
			}
		})
	}
}

func TestCustomFindings(t *testing.T) {
	k, err := kb.Load()
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.Parse([]byte("severity_overrides: {ACME001: error}\n"))
	if err != nil {
		t.Fatal(err)
	}
	g, err := graph.NewBuilder(k, k.Operations()).Build()
	if err != nil {
		t.Fatal(err)
	}
	res := Evaluate(&Input{Graph: g, KB: k, Config: c, Now: now, Custom: []Finding{{Rule: "ACME001", Severity: "info", Subject: "x"}}})
	if len(res.Findings) != 1 || res.Findings[0].Severity != "error" || res.Findings[0].ID == "" {
		t.Errorf("findings = %+v", res.Findings)
	}
}

func TestCatalog(t *testing.T) {
	k, err := kb.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(Catalog) != 13 {
		t.Fatalf("rules = %d", len(Catalog))
	}
	for i, r := range Catalog {
		if want := "SSC0" + string(rune('0'+i/10)) + string(rune('0'+i%10)); r.ID != want {
			t.Errorf("rule %d is %s", i, r.ID)
		}
		if r.Name == "" || r.Summary == "" || r.Fix == "" || r.Example == "" || r.Better == "" {
			t.Errorf("%s is incomplete", r.ID)
		}
		for _, id := range r.Sources {
			if _, ok := k.Sources[id]; !ok {
				t.Errorf("%s cites the unknown source %s", r.ID, id)
			}
		}
		if got, ok := ByID(r.ID); !ok || got.Name != r.Name {
			t.Errorf("ByID(%s) failed", r.ID)
		}
	}
	if _, ok := ByID("SSC999"); ok {
		t.Error("found a rule that does not exist")
	}
}
