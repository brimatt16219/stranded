package drill

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	cwtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sfn"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"github.com/brimatt16219/stranded/internal/config"
	"github.com/brimatt16219/stranded/internal/graph"
	"github.com/brimatt16219/stranded/internal/kb"
)

func load(t *testing.T) *kb.KB {
	t.Helper()
	k, err := kb.Load()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestPolicyCoversTheKnowledgeBase is the drill requirement of spec section 8:
// every listed control-plane action is denied, and no data-plane action is.
func TestPolicyCoversTheKnowledgeBase(t *testing.T) {
	k := load(t)
	policy, notes := Blackout(k, []string{"us-west-2", "eu-west-1"})
	control, data := 0, 0
	for _, s := range k.Operations().Services {
		for i := range s.Operations {
			name := s.Operations[i].Name
			action, ok := k.PrimaryAction(s.ID, name)
			if !ok {
				continue
			}
			c := k.Classify(s.ID, name)
			denied := policy.Denies(action, "us-west-2")
			unsafe := slices.ContainsFunc(c.Facts, func(f *kb.Fact) bool {
				return f.Plane == kb.Control && (f.Kind == kb.GlobalService || f.Kind == kb.GloballyScoped)
			})
			switch {
			case unsafe && !denied:
				t.Errorf("%s is control plane and not denied", action)
			case unsafe:
				control++
			case c.Plane == kb.Data && denied && name != "AssumeRoot":
				t.Errorf("%s is data plane and denied", action)
			case c.Plane == kb.Data:
				data++
			}
		}
	}
	if control < 500 || data < 400 {
		t.Errorf("checked %d control-plane and %d data-plane actions, which is too few", control, data)
	}
	if len(notes) == 0 {
		t.Error("conditional facts are left out without a note")
	}
}

func TestDenies(t *testing.T) {
	policy, _ := Blackout(load(t), []string{"us-west-2"})
	tests := []struct {
		action, region string
		want           bool
	}{
		{"iam:CreateRole", "us-east-1", true},
		{"route53:ChangeResourceRecordSets", "us-east-1", true},
		{"ROUTE53:changeresourcerecordsets", "us-east-1", true},
		{"route53:", "us-east-1", true}, // any operation of the service
		{"cloudfront:CreateInvalidation", "us-east-1", true},
		{"s3:CreateBucket", "us-west-2", true},
		{"s3:PutBucketPolicy", "us-west-2", true},
		{"ec2:RunInstances", "us-west-2", true},
		{"autoscaling:SetDesiredCapacity", "us-west-2", true},
		{"sts:AssumeRole", "us-east-1", true}, // not an operating region
		{"sts:AssumeRole", "us-west-2", false},
		{"sts:AssumeRoot", "us-west-2", true},
		{"sts:GetCallerIdentity", "us-east-1", false}, // IAM never denies it
		{"s3:PutObject", "us-west-2", false},
		{"s3:", "us-west-2", false},
		{"dynamodb:PutItem", "us-west-2", false},
		{"route53-recovery-cluster:UpdateRoutingControlState", "us-west-2", false},
		{"cloudwatch:PutMetricData", "us-west-2", false},
		{"", "", false},
	}
	for _, tt := range tests {
		if got := policy.Denies(tt.action, tt.region); got != tt.want {
			t.Errorf("Denies(%q, %q) = %v", tt.action, tt.region, got)
		}
	}
}

func TestPolicyFitsIAM(t *testing.T) {
	policy, _ := Blackout(load(t), []string{"us-east-1", "us-west-2"})
	document, err := policy.Document()
	if err != nil {
		t.Fatal(err)
	}
	// The inline policies of a role can have 10,240 characters together.
	if len(document) > 6000 {
		t.Errorf("the policy has %d characters", len(document))
	}
	var parsed struct {
		Version   string
		Statement []struct {
			Sid, Effect, Resource string
			Action                []string
		}
	}
	if err := json.Unmarshal([]byte(document), &parsed); err != nil || parsed.Version != "2012-10-17" {
		t.Fatalf("document = %s, %v", document, err)
	}
	for _, s := range parsed.Statement {
		if s.Effect != "Deny" || s.Resource != "*" || len(s.Action) == 0 || s.Sid == "" {
			t.Errorf("statement = %+v", s)
		}
	}
}

// startGateway puts a gateway in front of a server that answers every request
// with an empty success.
func startGateway(t *testing.T) (*Gateway, aws.Config, *[]string) {
	t.Helper()
	var reached []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = append(reached, r.Method+" "+r.URL.Path)
		if strings.HasPrefix(r.URL.Path, "/service/") {
			w.Header().Set("Smithy-Protocol", "rpc-v2-cbor")
			w.Header().Set("Content-Type", "application/cbor")
			_, _ = w.Write([]byte{0xa0})
			return
		}
		if r.Header.Get("X-Amz-Target") != "" {
			_, _ = io.WriteString(w, "{}")
		}
	}))
	t.Cleanup(upstream.Close)
	policy, _ := Blackout(load(t), []string{"us-west-2"})
	g, err := NewGateway(t.Context(), load(t), policy, upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := g.Close(); err != nil {
			t.Error(err)
		}
	})
	cfg, err := LoadAWS(t.Context(), "us-west-2", g.URL())
	if err != nil {
		t.Fatal(err)
	}
	cfg.RetryMaxAttempts = 1
	return g, cfg, &reached
}

func isDenied(err error) bool {
	api, ok := errors.AsType[smithy.APIError](err)
	return ok && (strings.Contains(api.ErrorCode(), "AccessDenied") || api.ErrorCode() == "UnauthorizedOperation")
}

// TestGatewayWithRealClients sends requests of the AWS SDK in every protocol.
func TestGatewayWithRealClients(t *testing.T) {
	g, cfg, reached := startGateway(t)
	ctx := t.Context()

	// Denied, in the query, JSON, REST-XML and S3 protocols.
	_, err := iam.NewFromConfig(cfg).CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String("x"), AssumeRolePolicyDocument: aws.String("{}")})
	if !isDenied(err) {
		t.Errorf("iam: %v", err)
	}
	_, err = organizations.NewFromConfig(cfg).ListRoots(ctx, &organizations.ListRootsInput{})
	if !isDenied(err) {
		t.Errorf("organizations: %v", err)
	}
	store := s3.NewFromConfig(cfg, func(o *s3.Options) { o.UsePathStyle = true })
	_, err = store.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String("b")})
	if !isDenied(err) {
		t.Errorf("s3 create bucket: %v", err)
	}
	_, err = store.DeleteBucketPolicy(ctx, &s3.DeleteBucketPolicyInput{Bucket: aws.String("b")})
	if !isDenied(err) {
		t.Errorf("s3 bucket policy: %v", err)
	}
	_, err = sts.NewFromConfig(cfg, func(o *sts.Options) { o.Region = "us-east-1" }).AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: aws.String("arn:aws:iam::123456789012:role/x"), RoleSessionName: aws.String("s")})
	if !isDenied(err) {
		t.Errorf("sts outside the operating regions: %v", err)
	}
	if len(*reached) != 0 {
		t.Errorf("denied requests reached LocalStack: %q", *reached)
	}

	// Allowed, and passed on.
	if _, err = store.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String("b"), Key: aws.String("k"), Body: strings.NewReader("x")}); err != nil {
		t.Errorf("s3 put object: %v", err)
	}
	_, err = cloudwatch.NewFromConfig(cfg).PutMetricData(ctx, &cloudwatch.PutMetricDataInput{Namespace: aws.String("n"), MetricData: []cwtypes.MetricDatum{{MetricName: aws.String("m"), Value: aws.Float64(1)}}})
	if err != nil {
		t.Errorf("cloudwatch: %v", err)
	}
	if _, err = sfn.NewFromConfig(cfg).ListStateMachines(ctx, &sfn.ListStateMachinesInput{}); err != nil {
		t.Errorf("step functions: %v", err)
	}
	if len(*reached) != 3 {
		t.Errorf("requests that reached LocalStack = %q", *reached)
	}

	var names []string
	for _, c := range g.Calls() {
		text := c.Name()
		if c.Denied {
			text += " denied"
		}
		names = append(names, text)
	}
	want := []string{
		"IAM CreateRole denied", "Organizations ListRoots denied", "S3 CreateBucket denied", "S3 DeleteBucketPolicy denied",
		"STS AssumeRole denied", "S3 PutObject", "CloudWatch PutMetricData", "SFN ListStateMachines",
	}
	if !slices.Equal(names, want) {
		t.Errorf("calls = %q", names)
	}
}

func TestDeniedCBOR(t *testing.T) {
	policy := &Policy{Statement: []Statement{{Effect: "Deny", Action: []string{"cloudwatch:*"}}}}
	g, err := NewGateway(t.Context(), load(t), policy, "http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := g.Close(); err != nil {
			t.Error(err)
		}
	}()
	cfg, err := LoadAWS(t.Context(), "us-west-2", g.URL())
	if err != nil {
		t.Fatal(err)
	}
	_, err = cloudwatch.NewFromConfig(cfg).PutMetricData(t.Context(), &cloudwatch.PutMetricDataInput{Namespace: aws.String("n")})
	if !isDenied(err) {
		t.Errorf("cloudwatch: %v", err)
	}
}

// TestNothingLeavesLocalStack uses the gateway as a proxy, as a client with an
// explicit endpoint would.
func TestNothingLeavesLocalStack(t *testing.T) {
	g, _, reached := startGateway(t)
	proxy, err := url.Parse(g.URL())
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}, Timeout: 10 * time.Second}
	for _, address := range []string{"https://sts.amazonaws.com/", "https://example.com/", "http://example.com/x"} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, address, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err == nil {
			if resp.StatusCode != http.StatusForbidden {
				t.Errorf("%s answered %s", address, resp.Status)
			}
			if err := resp.Body.Close(); err != nil {
				t.Error(err)
			}
		}
	}
	calls := g.Calls()
	if len(calls) != 3 || len(*reached) != 0 {
		t.Fatalf("calls = %+v, reached = %q", calls, *reached)
	}
	if !calls[0].GlobalEndpoint || calls[0].Name() != "connection to sts.amazonaws.com" || calls[1].GlobalEndpoint || !calls[1].Denied {
		t.Errorf("calls = %+v", calls)
	}
}

func TestLoopbackOnly(t *testing.T) {
	for _, address := range []string{"http://127.0.0.1:4566", "http://localhost:4566", "http://[::1]:4566"} {
		if err := Loopback(address); err != nil {
			t.Errorf("%s: %v", address, err)
		}
	}
	for _, address := range []string{"https://iam.amazonaws.com", "http://10.0.0.1:4566", "http://localhost.example.com", "http://127.0.0.1.example.com", "", "::"} {
		if err := Loopback(address); err == nil {
			t.Errorf("%q was accepted", address)
		}
		if _, err := LoadAWS(t.Context(), "us-east-1", address); err == nil && address != "" {
			t.Errorf("a local drill would talk to %q", address)
		}
	}
	if _, err := NewGateway(t.Context(), load(t), &Policy{}, "https://example.com"); err == nil {
		t.Error("a gateway to another machine was started")
	}
}

func TestLocalEnv(t *testing.T) {
	t.Setenv("AWS_PROFILE", "production")
	t.Setenv("AWS_SESSION_TOKEN", "x")
	t.Setenv("HTTPS_PROXY", "http://corporate")
	t.Setenv("GITHUB_TOKEN", "x")
	t.Setenv("SSC_TEST_KEPT", "yes")
	env := LocalEnv("http://127.0.0.1:9", "us-west-2", map[string]string{"TABLE": "payments"})
	joined := "\n" + strings.Join(env, "\n") + "\n"
	for _, want := range []string{"\nSSC_TEST_KEPT=yes\n", "\nTABLE=payments\n", "\nHTTPS_PROXY=http://127.0.0.1:9\n", "\nAWS_ENDPOINT_URL=http://127.0.0.1:9\n", "\nAWS_REGION=us-west-2\n", "\nAWS_CONFIG_FILE=" + os.DevNull + "\n"} {
		if !strings.Contains(joined, want) {
			t.Errorf("environment lacks %q", strings.TrimSpace(want))
		}
	}
	for _, bad := range []string{"production", "corporate", "AWS_SESSION_TOKEN", "GITHUB_TOKEN"} {
		if strings.Contains(joined, bad) {
			t.Errorf("environment contains %s", bad)
		}
	}
}

func TestS3Operations(t *testing.T) {
	tests := []struct{ method, host, target, want string }{
		{"PUT", "127.0.0.1", "/b", "CreateBucket"},
		{"DELETE", "127.0.0.1", "/b/", "DeleteBucket"},
		{"PUT", "127.0.0.1", "/b?policy", "PutBucketPolicy"},
		{"DELETE", "127.0.0.1", "/b?cors=", "DeleteBucketCors"},
		{"PUT", "127.0.0.1", "/b?publicAccessBlock", "PutPublicAccessBlock"},
		{"PUT", "127.0.0.1", "/b/k?x-id=PutObject", "PutObject"},
		{"GET", "127.0.0.1", "/b/k", "GetObject"},
		{"PUT", "127.0.0.1", "/b/k?acl", ""},
		{"GET", "127.0.0.1", "/b?list-type=2", "ListObjectsV2"},
		{"GET", "127.0.0.1", "/b?policy", ""},
		{"GET", "127.0.0.1", "/", "ListBuckets"},
		{"PUT", "b.s3.us-west-2.amazonaws.com", "/k", "PutObject"},
		{"PUT", "b.s3.us-west-2.amazonaws.com", "/", "CreateBucket"},
	}
	for _, tt := range tests {
		r := httptest.NewRequestWithContext(t.Context(), tt.method, tt.target, http.NoBody)
		r.Host = tt.host
		if got := s3Operation(r); got != tt.want {
			t.Errorf("%s %s%s = %q, want %q", tt.method, tt.host, tt.target, got, tt.want)
		}
	}
}

func TestReport(t *testing.T) {
	k := load(t)
	c, err := config.Parse([]byte("operating_regions: [us-west-2]\nrecovery_paths: [{name: p, runs: [{lambda: f}], roles: [\"" + role + "\"]}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	b := graph.NewBuilder(k, k.Operations())
	b.Config(c)
	f := graph.ComputeID("lambda", "f")
	call := &graph.Call{Site: graph.Site{File: "f.py"}, Confidence: graph.Certain}
	b.Call(f, "Route 53", "ChangeResourceRecordSets", call)
	b.Call(f, "IAM", "CreateRole", call)
	b.Call(f, "DynamoDB", "PutItem", call)
	b.Call(f, "STS", "GetCallerIdentity", &graph.Call{Site: graph.Site{File: "f.py"}, Confidence: graph.Certain, Endpoint: "https://sts.amazonaws.com"})
	g, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	p, _, _ := newPlan(t)
	p.Endpoint = "http://127.0.0.1:4566"
	start := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	res := &Result{Started: start, Finished: start.Add(1500 * time.Millisecond), Outcome: Outcome{Detail: "exit | 1"}, Restored: true, Calls: []Observed{
		{Service: "Route 53", Operation: "ChangeResourceRecordSets", Action: "route53:ChangeResourceRecordSets", Region: "us-east-1", Denied: true},
		{Service: "Route 53", Operation: "ChangeResourceRecordSets", Action: "route53:ChangeResourceRecordSets", Region: "us-east-1", Denied: true},
		{Host: "sts.amazonaws.com", GlobalEndpoint: true, Denied: true},
		{Service: "Organizations", Operation: "ListRoots", Denied: true, Region: "us-east-1"},
		{Service: "DynamoDB", Operation: "PutItem"},
		{Service: "S3", Action: "s3:"},
		{Service: "STS", Operation: "GetCallerIdentity", Host: "sts.amazonaws.com", GlobalEndpoint: true},
	}}
	r := NewReport(p, res, g, k, "v", []string{"a note"})
	if r.Passed || len(r.Denied) != 3 || r.Denied[0].Count != 2 || !r.Denied[0].Predicted || !r.Denied[1].Predicted || r.Denied[2].Predicted || r.Unidentified != 1 || r.Seconds != 1.5 {
		t.Errorf("report = %+v", r)
	}
	if !slices.Equal(r.NotPredicted, []string{"Organizations ListRoots"}) || !slices.Equal(r.NotSeen, []string{"IAM CreateRole"}) {
		t.Errorf("not predicted = %q, not seen = %q", r.NotPredicted, r.NotSeen)
	}
	if !slices.ContainsFunc(r.Notes, func(n string) bool { return strings.Contains(n, "global endpoint sts.amazonaws.com") }) || !slices.ContainsFunc(r.Notes, func(n string) bool { return strings.Contains(n, "does not show that AWS IAM enforces it") }) {
		t.Errorf("notes = %q", r.Notes)
	}
	dir := t.TempDir()
	file, err := r.Save(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(strings.TrimSuffix(file, ".json") + ".md"); err != nil {
		t.Error(err)
	}
	if md := r.Markdown(); !strings.Contains(md, "FAILED") || !strings.Contains(md, `exit \| 1`) {
		t.Errorf("markdown:\n%s", md)
	}
	// A recovery that worked does not pass if the blackout is still there.
	res.Outcome.Succeeded, res.Restored = true, false
	if NewReport(p, res, g, k, "v", nil).Passed {
		t.Error("a drill that was not cleaned up passed")
	}
	res.Restored = true
	if !NewReport(p, res, g, k, "v", nil).Passed {
		t.Error("a successful recovery did not pass")
	}
	// Without any call of the role, nothing was tested.
	res.Calls = nil
	if r := NewReport(p, res, g, k, "v", nil); r.Passed || r.Outcome.Succeeded {
		t.Error("a drill without calls passed")
	}
}

func TestGatewayCloseEndsRequests(t *testing.T) {
	policy, _ := Blackout(load(t), []string{"us-west-2"})
	g, err := NewGateway(t.Context(), load(t), policy, "http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	address := strings.TrimPrefix(g.URL(), "http://")
	if err := g.Close(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", address); err == nil {
		t.Error("the gateway still listens")
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	}
}
