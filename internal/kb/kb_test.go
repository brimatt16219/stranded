package kb

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/brimatt16219/stranded/internal/opmap"
)

func load(t *testing.T) *KB {
	t.Helper()
	k, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestClassify(t *testing.T) {
	k := load(t)
	tests := []struct {
		service, operation string
		plane              Plane
		facts              []string
		conditional        []string
	}{
		{"IAM", "CreateRole", Control, []string{"iam-control-plane"}, nil},
		{"Route 53", "ChangeResourceRecordSets", Control, []string{"route53-control-plane"}, []string{"route53-accelerated-recovery"}},
		{"Route 53", "CreateHostedZone", Control, []string{"route53-control-plane"}, nil},
		{"Route53 Recovery Cluster", "UpdateRoutingControlState", Data, []string{"arc-routing-data-plane"}, nil},
		{"Route53 Recovery Control Config", "DescribeCluster", Control, []string{"arc-routing-control-plane"}, nil},
		{"ARC Region switch", "StartPlanExecution", Data, []string{"arc-region-switch-data-plane"}, nil},
		{"ARC Region switch", "CreatePlan", Control, []string{"arc-region-switch-control-plane"}, nil},
		{"STS", "AssumeRole", Data, []string{"sts-global-endpoint", "sts-data-plane"}, nil},
		{"STS", "AssumeRoot", Data, []string{"sts-global-endpoint", "sts-assume-root", "sts-data-plane"}, nil},
		{"S3", "CreateBucket", Control, []string{"s3-bucket-names"}, nil},
		{"S3", "PutBucketPolicy", Control, []string{"s3-bucket-configuration"}, nil},
		{"S3", "PutObject", Data, []string{"s3-object-data-plane"}, nil},
		{"S3 Control", "SubmitMultiRegionAccessPointRoutes", Data, []string{"s3-mrap-routes"}, nil},
		// The plane of these is conditional, so it is not decided here.
		{"WAFV2", "UpdateWebACL", Unclassified, nil, []string{"wafv2-cloudfront-control-plane"}},
		{"ACM", "RequestCertificate", Unclassified, nil, []string{"acm-cloudfront-control-plane"}},
		{"EC2", "RunInstances", Control, []string{"ec2-launch-capacity", "ec2-launch-control-plane"}, []string{"ec2-public-dns"}},
		{"Auto Scaling", "SetDesiredCapacity", Unclassified, nil, []string{"autoscaling-capacity"}},
		{"Cost Explorer", "GetCostAndUsage", Unclassified, []string{"billing-and-cost"}, nil},
		// AWS marks the action as data plane.
		{"DynamoDB", "PutItem", Data, nil, nil},
		{"Lambda", "Invoke", Data, nil, nil},
		{"Lambda", "PublishVersion", Unclassified, nil, []string{"lambda-at-edge-control-plane"}},
		// AWS does not mark these, which proves nothing.
		{"KMS", "Decrypt", Unclassified, nil, nil},
		{"DynamoDB", "UpdateTable", Unclassified, nil, nil},
		{"Not a service", "Nothing", Unclassified, nil, nil},
	}
	ids := func(facts []*Fact) []string {
		out := make([]string, 0, len(facts))
		for _, f := range facts {
			out = append(out, f.ID)
		}
		return out
	}
	for _, tt := range tests {
		t.Run(tt.service+" "+tt.operation, func(t *testing.T) {
			c := k.Classify(tt.service, tt.operation)
			if c.Plane != tt.plane {
				t.Errorf("plane = %s, want %s", c.Plane, tt.plane)
			}
			if (len(c.Basis) > 0) != (c.Plane != Unclassified) {
				t.Errorf("plane %s has %d sources", c.Plane, len(c.Basis))
			}
			if got := ids(c.Facts); !slices.Equal(got, tt.facts) {
				t.Errorf("facts = %v, want %v", got, tt.facts)
			}
			if got := ids(c.Conditional); !slices.Equal(got, tt.conditional) {
				t.Errorf("conditional = %v, want %v", got, tt.conditional)
			}
		})
	}
}

func TestGlobalEndpointFact(t *testing.T) {
	k := load(t)
	tests := map[string]string{
		"sts.amazonaws.com":                     "sts-global-endpoint",
		"https://sts.amazonaws.com":             "sts-global-endpoint",
		"https://STS.amazonaws.com:443/path":    "sts-global-endpoint",
		"sts.amazonaws.com:443":                 "sts-global-endpoint",
		"sts.amazonaws.com.":                    "sts-global-endpoint",
		"https://signin.aws.amazon.com/saml":    "signin-global-endpoint",
		"":                                      "",
		"https://sts.us-west-2.amazonaws.com":   "",
		"sts.amazonaws.com.example.com":         "",
		"https://example.com/sts.amazonaws.com": "",
		"https://[bad":                          "",
	}
	for endpoint, want := range tests {
		f, ok := k.GlobalEndpointFact(endpoint)
		if ok != (want != "") || (ok && f.ID != want) {
			t.Errorf("GlobalEndpointFact(%q) = %v, %v, want %q", endpoint, f, ok, want)
		}
	}
}

func TestActions(t *testing.T) {
	k := load(t)
	tests := []struct {
		service, operation string
		want               []string
		ok                 bool
	}{
		{"Route 53", "ChangeResourceRecordSets", []string{"route53:ChangeResourceRecordSets"}, true},
		{"CloudWatch", "PutMetricData", []string{"cloudwatch:PutMetricData"}, true},
		{"Lambda", "Invoke", []string{"lambda:InvokeFunction"}, true},
		{"EC2", "RunInstances", []string{"ec2:CreateTags", "ec2:RunInstances", "iam:PassRole"}, true},
		{"CloudWatch Events", "PutEvents", nil, false},
		{"Route 53", "NotAnOperation", nil, false},
		{"Not a service", "Nothing", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.service+" "+tt.operation, func(t *testing.T) {
			got, ok := k.Actions(tt.service, tt.operation)
			if ok != tt.ok || !slices.Equal(got, tt.want) {
				t.Errorf("Actions = %v, %v, want %v, %v", got, ok, tt.want, tt.ok)
			}
		})
	}
	got, ok := k.Actions("S3", "ListObjectsV2")
	if !ok || !slices.Contains(got, "s3:ListBucket") || slices.Contains(got, "s3:ListObjectsV2") {
		t.Errorf("S3 ListObjectsV2 = %v, %v", got, ok)
	}
}

// TestGlobalServicesTable checks the facts against the rows of the whitepaper
// table, typed here independently of the YAML.
func TestGlobalServicesTable(t *testing.T) {
	k := load(t)
	rows := map[string]string{
		"IAM":                             "us-east-1",
		"Organizations":                   "us-east-1",
		"Account":                         "us-east-1",
		"Route53 Recovery Control Config": "us-west-2",
		"Route53 Recovery Readiness":      "us-west-2",
		"NetworkManager":                  "us-west-2",
		"Route 53":                        "us-east-1",
		"CloudFront":                      "us-east-1",
		"WAF":                             "us-east-1",
		"Global Accelerator":              "us-west-2",
		"Shield":                          "us-east-1",
	}
	for service, region := range rows {
		svc, ok := k.operations.Service(service)
		if !ok {
			t.Errorf("%s is not in the operation map", service)
			continue
		}
		for i := range svc.Operations {
			name := svc.Operations[i].Name
			c := k.Classify(service, name)
			located := slices.ContainsFunc(c.Facts, func(f *Fact) bool {
				return f.Kind == GlobalService && slices.Equal(f.Regions, []string{region})
			})
			if c.Plane != Control || !located {
				t.Errorf("%s %s: plane %s, located in %s: %v", service, name, c.Plane, region, located)
			}
		}
	}
}

// TestEveryFactIsCited is the citation requirement in spec section 8.
func TestEveryFactIsCited(t *testing.T) {
	k := load(t)
	for _, f := range k.Facts {
		sources := k.SourcesOf(f)
		if len(sources) == 0 {
			t.Errorf("%s has no source", f.ID)
		}
		for _, s := range sources {
			if !strings.HasPrefix(s.URL, "https://") || s.Retrieved == "" {
				t.Errorf("%s cites %+v", f.ID, s)
			}
		}
	}
}

// base is a small valid knowledge base. Tests break it in one way each.
func base() fstest.MapFS {
	files := map[string]string{
		"kb.yaml":         "version: 2026.11.30\npartition: aws\n",
		"sources.yaml":    "sources:\n- {id: doc, title: Doc, url: \"https://docs.aws.amazon.com/x\", retrieved: 2026-11-30}\n",
		"conditions.yaml": "conditions:\n- {id: maybe, description: Maybe.}\n",
		"facts.yaml": "facts:\n" +
			"- {id: one, kind: global-service, services: [IAM], plane: control, regions: [us-east-1], summary: s, sources: [doc]}\n" +
			"- {id: two, kind: plane, services: [S3], operations: [GetObject], plane: data, when: maybe, summary: s, sources: [doc]}\n" +
			"- {id: three, kind: global-endpoint, services: [STS], host: sts.amazonaws.com, regional_host: \"sts.{region}.amazonaws.com\", regions: [us-east-1], summary: s, sources: [doc]}\n" +
			"- {id: four, kind: dns-dependent, services: [RDS], depends_on: Route 53, regions: [us-east-1], summary: s, sources: [doc]}\n",
		"service-authorization.json": `{"source":"doc","retrieved":"2026-11-30","snapshot":"` + strings.Repeat("a", 64) +
			`","services":{"S3":{"prefix":"s3","operations":{"PutObject":{"data":true}},"unknown":["GetObject"]}}}`,
	}
	out := fstest.MapFS{}
	for name, content := range files {
		out[name] = &fstest.MapFile{Data: []byte(content)}
	}
	return out
}

func loadFS(t *testing.T, files fstest.MapFS) (*KB, error) {
	t.Helper()
	operations, err := opmap.Load()
	if err != nil {
		t.Fatal(err)
	}
	return LoadFS(files, operations)
}

func TestLoadRejects(t *testing.T) {
	if _, err := loadFS(t, base()); err != nil {
		t.Fatalf("the base is invalid: %v", err)
	}
	extra := func(fact string) [3]string {
		return [3]string{"facts.yaml", "- {id: four,", "- " + fact + "\n- {id: four,"}
	}
	tests := []struct {
		name string
		edit [3]string // file, old text, new text
		want string
	}{
		{"unknown field", [3]string{"facts.yaml", "plane: control", "plain: control"}, "field plain not found"},
		{"two documents", [3]string{"kb.yaml", "partition: aws\n", "partition: aws\n---\na: b\n"}, "single YAML document"},
		{"empty fact", extra("null"), "is empty"},
		{"bad version", [3]string{"kb.yaml", "2026.11.30", "one"}, "is not a date"},
		{"other partition", [3]string{"kb.yaml", "partition: aws", "partition: aws-cn"}, "not supported"},
		{"duplicate source", [3]string{"sources.yaml", "sources:\n", "sources:\n- {id: doc}\n"}, "duplicate source"},
		{"duplicate condition", [3]string{"conditions.yaml", "conditions:\n", "conditions:\n- {id: maybe}\n"}, "duplicate condition"},
		{"condition without description", [3]string{"conditions.yaml", "Maybe.", "\"\""}, "a description"},
		{"source id", [3]string{"sources.yaml", "sources:\n", "sources:\n- {id: Doc2, title: D, url: \"https://aws.amazon.com/x\", retrieved: 2026-11-30}\n"}, "not kebab-case"},
		{"no retrieval date", [3]string{"sources.yaml", ", retrieved: 2026-11-30", ""}, "retrieval date"},
		{"retrieved after version", [3]string{"sources.yaml", "retrieved: 2026-11-30", "retrieved: 2026-12-01"}, "after knowledge base version"},
		{"bad publication date", [3]string{"sources.yaml", "retrieved:", "published: soon, retrieved:"}, "publication date"},
		{"no title", [3]string{"sources.yaml", "title: Doc", "title: \"\""}, "has no title"},
		{"not AWS", [3]string{"sources.yaml", "docs.aws.amazon.com", "example.com"}, "is not an https address"},
		{"lookalike host", [3]string{"sources.yaml", "docs.aws.amazon.com", "docs.aws.amazon.com.example.com"}, "is not an https address"},
		{"not https", [3]string{"sources.yaml", "https:", "http:"}, "is not an https address"},
		{"uncited source", [3]string{"sources.yaml", "sources:\n", "sources:\n- {id: other, title: D, url: \"https://aws.amazon.com/x\", retrieved: 2026-11-30}\n"}, "is not cited"},
		{"unused condition", [3]string{"conditions.yaml", "conditions:\n", "conditions:\n- {id: other, description: d}\n"}, "is not used"},
		{"duplicate fact", extra("{id: one, kind: plane, services: [S3], plane: data, summary: s, sources: [doc]}"), "duplicate fact"},
		{"fact id", extra("{id: A_b, kind: plane, services: [S3], plane: data, summary: s, sources: [doc]}"), "not kebab-case"},
		{"kind", extra("{id: x, kind: other, services: [S3], plane: data, regions: [us-east-1], summary: s, sources: [doc]}"), "unknown kind"},
		{"no summary", extra("{id: x, kind: plane, services: [S3], plane: data, summary: \" \", sources: [doc]}"), "no summary"},
		{"no sources", extra("{id: x, kind: plane, services: [S3], plane: data, summary: s}"), "no sources"},
		{"unknown source", extra("{id: x, kind: plane, services: [S3], plane: data, summary: s, sources: [nope]}"), "unknown source"},
		{"unknown condition", extra("{id: x, kind: plane, services: [S3], plane: data, when: nope, summary: s, sources: [doc]}"), "unknown condition"},
		{"no service", extra("{id: x, kind: plane, plane: data, summary: s, sources: [doc]}"), "names no service"},
		{"unknown service", extra("{id: x, kind: plane, services: [Nope], plane: data, summary: s, sources: [doc]}"), "not an SDK ID"},
		{"service alias", extra("{id: x, kind: plane, services: [route53], plane: data, summary: s, sources: [doc]}"), "not an SDK ID"},
		{"unknown operation", extra("{id: x, kind: plane, services: [S3], operations: [Nope], plane: data, summary: s, sources: [doc]}"), "no operation"},
		{"operation spelling", extra("{id: x, kind: plane, services: [S3], operations: [putobject], plane: data, summary: s, sources: [doc]}"), "no operation"},
		{"operations of two services", extra("{id: x, kind: plane, services: [S3, IAM], operations: [GetObject], plane: data, summary: s, sources: [doc]}"), "exactly one service"},
		{"unknown dependency", extra("{id: x, kind: dns-dependent, services: [S3], depends_on: Nope, regions: [us-east-1], summary: s, sources: [doc]}"), "not an SDK ID"},
		{"no dependency", extra("{id: x, kind: dns-dependent, services: [S3], regions: [us-east-1], summary: s, sources: [doc]}"), "depends_on is needed"},
		{"duplicate region", extra("{id: x, kind: single-region, services: [S3], regions: [us-east-1, us-east-1], summary: s, sources: [doc]}"), "regions has duplicates"},
		{"region", extra("{id: x, kind: single-region, services: [S3], regions: [virginia], summary: s, sources: [doc]}"), "is not a region"},
		{"no region", extra("{id: x, kind: single-region, services: [S3], summary: s, sources: [doc]}"), "regions are needed"},
		{"plane", extra("{id: x, kind: plane, services: [S3], plane: both, summary: s, sources: [doc]}"), "is not control or data"},
		{"unclassified as a fact", extra("{id: x, kind: plane, services: [S3], plane: unclassified, summary: s, sources: [doc]}"), "is not control or data"},
		{"no plane", extra("{id: x, kind: plane, services: [S3], summary: s, sources: [doc]}"), "plane is needed"},
		{"host on another kind", extra("{id: x, kind: plane, services: [S3], plane: data, host: a.b, summary: s, sources: [doc]}"), "hosts belong to"},
		{"regional global host", [3]string{"facts.yaml", "host: sts.amazonaws.com", "host: \"sts.{region}.amazonaws.com\""}, "not a global host name"},
		{"regional host without region", [3]string{"facts.yaml", "sts.{region}.amazonaws.com", "sts.amazonaws.com"}, "does not contain {region}"},
		{"recovery endpoint on another kind", extra("{id: x, kind: plane, services: [S3], plane: data, recovery_endpoint: true, summary: s, sources: [doc]}"), "recovery_endpoint belongs"},
		{"contradiction", extra("{id: x, kind: plane, services: [IAM], plane: data, summary: s, sources: [doc]}"), "is data here but control"},
		{"interpretation without operations", extra("{id: x, kind: plane, services: [S3], plane: data, interpreted: true, summary: s, sources: [doc]}"), "interpreted needs operations"},
		{"authorization source", [3]string{"service-authorization.json", `"source":"doc"`, `"source":"nope"`}, "unknown source"},
		{"authorization date", [3]string{"service-authorization.json", "2026-11-30", "2026-11-29"}, "retrieved on"},
		{"authorization snapshot", [3]string{"service-authorization.json", "aaaa", "zzzz"}, "not a SHA-256"},
		{"authorization service", [3]string{"service-authorization.json", `"S3":`, `"Nope":`}, "not an SDK ID"},
		{"authorization null service", [3]string{"service-authorization.json", `"S3":`, `"IAM":null,"S3":`}, "is empty"},
		{"authorization operation", [3]string{"service-authorization.json", "PutObject", "Nope"}, "no operation"},
		{"authorization unknown list", [3]string{"service-authorization.json", `["GetObject"]`, `["Nope"]`}, "no operation"},
		{"authorization prefix", [3]string{"service-authorization.json", `"prefix":"s3"`, `"prefix":"S 3"`}, "invalid prefix"},
		{"authorization action", [3]string{"service-authorization.json", `"data":true`, `"actions":["*"]`}, "invalid action"},
		{"authorization JSON", [3]string{"service-authorization.json", "{", ""}, "service-authorization.json"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			files := base()
			content := string(files[tt.edit[0]].Data)
			if !strings.Contains(content, tt.edit[1]) {
				t.Fatalf("%s does not contain %q", tt.edit[0], tt.edit[1])
			}
			files[tt.edit[0]] = &fstest.MapFile{Data: []byte(strings.Replace(content, tt.edit[1], tt.edit[2], 1))}
			_, err := loadFS(t, files)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
	for _, name := range slices.Sorted(maps.Keys(base())) {
		t.Run("missing "+name, func(t *testing.T) {
			files := base()
			delete(files, name)
			if _, err := loadFS(t, files); err == nil {
				t.Error("loaded without the file")
			}
		})
	}
}

func TestSpecificFactWins(t *testing.T) {
	files := base()
	files["more.yaml"] = &fstest.MapFile{Data: []byte("facts:\n" +
		"- {id: exception, kind: plane, services: [IAM], operations: [GetRole], plane: data, summary: s, sources: [doc]}\n")}
	k, err := loadFS(t, files)
	if err != nil {
		t.Fatal(err)
	}
	if c := k.Classify("IAM", "GetRole"); c.Plane != Data {
		t.Errorf("GetRole = %s, want the specific fact", c.Plane)
	}
	if c := k.Classify("IAM", "CreateRole"); c.Plane != Control {
		t.Errorf("CreateRole = %s, want the general fact", c.Plane)
	}
	// A conditional plane never decides.
	if c := k.Classify("S3", "GetObject"); c.Plane != Unclassified || len(c.Conditional) != 1 {
		t.Errorf("GetObject = %+v", c)
	}
}

func TestProblems(t *testing.T) {
	a, b := errors.New("a"), errors.New("b")
	if got := Problems(errors.Join(a, b)); len(got) != 2 {
		t.Errorf("joined = %v", got)
	}
	if got := Problems(a); len(got) != 1 || !errors.Is(got[0], a) {
		t.Errorf("single = %v", got)
	}
}
