package cloudtrail

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"

	"github.com/brimatt16219/stranded/internal/config"
	"github.com/brimatt16219/stranded/internal/graph"
	"github.com/brimatt16219/stranded/internal/kb"
)

const role = "arn:aws:iam::123456789012:role/ops/failover"

func log(t *testing.T) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/trail.json")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func names(events []Event) []string {
	out := make([]string, 0, len(events))
	for _, e := range events {
		out = append(out, e.Name)
	}
	return out
}

func TestRead(t *testing.T) {
	at := func(text string) time.Time {
		v, err := time.Parse(time.RFC3339, text)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	tests := []struct {
		name   string
		filter Filter
		want   int
	}{
		{"everything that is a call", Filter{}, 11},
		{"one role", Filter{Role: role}, 10},
		{"another role", Filter{Role: "arn:aws:iam::123456789012:role/other"}, 1},
		{"same name in another account", Filter{Role: "arn:aws:iam::999999999999:role/failover"}, 0},
		{"since", Filter{Role: role, Since: at("2026-12-01T10:00:05Z")}, 5},
		{"window", Filter{Role: role, Since: at("2026-12-01T10:00:01Z"), Until: at("2026-12-01T10:00:02Z")}, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			events, err := Read(bytes.NewReader(log(t)), tt.filter)
			if err != nil || len(events) != tt.want {
				t.Errorf("events = %v, %v, want %d", names(events), err, tt.want)
			}
		})
	}
}

func TestReadErrors(t *testing.T) {
	for name, text := range map[string]string{
		"empty": "", "list": "[]", "no records": `{"a":1}`, "records object": `{"Records":{}}`,
		"cut off": `{"Records":[{"eventName":"x"}`, "wrong type": `{"Records":[{"eventTime":3}]}`,
	} {
		if events, err := Read(strings.NewReader(text), Filter{}); err == nil {
			t.Errorf("%s: accepted as %v", name, events)
		}
	}
}

func compress(t *testing.T, data []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	z := gzip.NewWriter(&out)
	if _, err := z.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestLoadLocal(t *testing.T) {
	dir := t.TempDir()
	deep := filepath.Join(dir, "AWSLogs", "us-east-1")
	if err := os.MkdirAll(deep, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		filepath.Join(dir, "a.json"):                    log(t),
		filepath.Join(deep, "b.json.gz"):                compress(t, log(t)),
		filepath.Join(deep, "CloudTrail-Digest_x.json"): []byte("{}"),
		filepath.Join(dir, "notes.txt"):                 []byte("x"),
	} {
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	events, err := LoadLocal(dir, Filter{Role: role})
	if err != nil || len(events) != 20 {
		t.Errorf("directory: %d events, %v", len(events), err)
	}
	events, err = LoadLocal(filepath.Join(deep, "b.json.gz"), Filter{Role: role})
	if err != nil || len(events) != 10 {
		t.Errorf("file: %d events, %v", len(events), err)
	}
	for _, path := range []string{filepath.Join(dir, "none"), t.TempDir()} {
		if _, err := LoadLocal(path, Filter{}); err == nil {
			t.Errorf("%s was accepted", path)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadLocal(dir, Filter{}); err == nil || !strings.Contains(err.Error(), "bad.json") {
		t.Errorf("a broken log must be named: %v", err)
	}
}

// bucket is a fake S3 with two pages of objects.
type bucket struct {
	objects map[string][]byte
	fail    bool
}

func (b *bucket) ListObjectsV2(_ context.Context, in *s3.ListObjectsV2Input, _ ...func(*s3.Options)) (*s3.ListObjectsV2Output, error) {
	old := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	fresh := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	if in.ContinuationToken == nil {
		return &s3.ListObjectsV2Output{IsTruncated: aws.Bool(true), NextContinuationToken: aws.String("2"), Contents: []types.Object{
			{Key: aws.String("logs/a.json.gz"), LastModified: &fresh}, {Key: aws.String("logs/old.json.gz"), LastModified: &old},
		}}, nil
	}
	return &s3.ListObjectsV2Output{Contents: []types.Object{{Key: aws.String("logs/b.json"), LastModified: &fresh}, {Key: aws.String("logs/readme.txt"), LastModified: &fresh}}}, nil
}

func (b *bucket) GetObject(_ context.Context, in *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	data, ok := b.objects[*in.Key]
	if !ok || b.fail {
		return nil, errors.New("no such key")
	}
	return &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(data))}, nil
}

func TestLoadS3(t *testing.T) {
	b := &bucket{objects: map[string][]byte{"logs/a.json.gz": compress(t, log(t)), "logs/b.json": log(t)}}
	filter := Filter{Role: role, Since: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	events, err := LoadS3(t.Context(), b, "s3://trail/logs/", filter)
	if err != nil || len(events) != 20 {
		t.Errorf("events = %d, %v", len(events), err)
	}
	b.fail = true
	if _, err := LoadS3(t.Context(), b, "s3://trail/logs/", filter); err == nil || !strings.Contains(err.Error(), "s3://trail/logs/a.json.gz") {
		t.Errorf("error = %v", err)
	}
	if _, err := LoadS3(t.Context(), b, "s3://", filter); err == nil {
		t.Error("an address without a bucket was accepted")
	}
}

func build(t *testing.T) (*graph.Graph, *kb.KB) {
	t.Helper()
	k, err := kb.Load()
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.Parse([]byte("operating_regions: [us-east-1]\nrecovery_paths: [{name: p, runs: [{lambda: f}, {script: a.sh}], roles: [\"" + role + "\"]}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	b := graph.NewBuilder(k, k.Operations())
	b.Config(c)
	f := graph.ComputeID("lambda", "f")
	b.Assume(f, role)
	call := &graph.Call{Site: graph.Site{File: "f.py"}, Confidence: graph.Certain}
	b.Call(f, "Route 53", "ChangeResourceRecordSets", call)
	b.Call(f, "Auto Scaling", "SetDesiredCapacity", call)
	// The script has its own credentials, so the role is not expected to
	// make its calls.
	b.Call(graph.ComputeID("script", "a.sh"), "SQS", "SendMessage", call)
	g, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	return g, k
}

func TestCompare(t *testing.T) {
	events, err := Read(bytes.NewReader(log(t)), Filter{Role: role})
	if err != nil {
		t.Fatal(err)
	}
	g, k := build(t)
	c := Compare(g, k, role, events)
	list := func(calls []Call) []string {
		out := make([]string, 0, len(calls))
		for i := range calls {
			out = append(out, calls[i].Name())
		}
		return out
	}
	if got := list(c.Confirmed); !slices.Equal(got, []string{"Route 53 ChangeResourceRecordSets"}) {
		t.Errorf("confirmed = %q", got)
	}
	// Control-plane gaps come first.
	if got := list(c.Gaps); !slices.Equal(got, []string{"IAM CreateRole", "S3 PutBucketLifecycleConfiguration", "KMS Decrypt", "Lambda GetFunction", "STS GetCallerIdentity"}) {
		t.Errorf("gaps = %q", got)
	}
	if got := list(c.OnBehalf); !slices.Equal(got, []string{"KMS GenerateDataKey"}) {
		t.Errorf("on behalf = %q", got)
	}
	if !slices.Equal(c.NotSeen, []string{"Auto Scaling SetDesiredCapacity"}) || !slices.Equal(c.Paths, []string{"p"}) {
		t.Errorf("not seen = %q, paths = %q", c.NotSeen, c.Paths)
	}
	if c.Unidentified["new.amazonaws.com DoNewThing"] != 1 {
		t.Errorf("unidentified = %v", c.Unidentified)
	}
	for i := range c.Gaps {
		switch gap := &c.Gaps[i]; gap.Name() {
		case "IAM CreateRole":
			if gap.Count != 2 || gap.Denied != 1 || gap.Plane != kb.Control || gap.First.Second() != 1 {
				t.Errorf("gap = %+v", gap)
			}
		case "STS GetCallerIdentity":
			if gap.GlobalEndpoint != "sts.amazonaws.com" {
				t.Errorf("gap = %+v", gap)
			}
		}
	}
	var text, doc bytes.Buffer
	if err := errors.Join(c.WriteText(&text), c.WriteJSON(&doc)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text.String(), "Analyzer gaps, seen in the logs but not in the graph: 5") || !strings.Contains(text.String(), "1 denied") || !strings.Contains(doc.String(), `"gaps"`) {
		t.Errorf("text:\n%s", text.String())
	}
	if strings.Contains(doc.String()+text.String(), "not-a-real-value") {
		t.Error("request parameters reached the output")
	}
}

func TestCompareUnknownRole(t *testing.T) {
	g, k := build(t)
	c := Compare(g, k, "arn:aws:iam::123456789012:role/other", nil)
	if len(c.Warnings) != 2 || len(c.Paths) != 0 {
		t.Errorf("comparison = %+v", c)
	}
}

func TestDenied(t *testing.T) {
	for code, want := range map[string]bool{"": false, "AccessDenied": true, "Client.UnauthorizedOperation": true, "ThrottlingException": false} {
		if got := (&Event{ErrorCode: code}).Denied(); got != want {
			t.Errorf("%q = %v", code, got)
		}
	}
}

func TestParseEvent(t *testing.T) {
	e, err := ParseEvent([]byte(`{"eventSource":"iam.amazonaws.com","eventName":"CreateRole","eventTime":"2026-12-01T10:00:00Z"}`))
	if err != nil || e.Name != "CreateRole" {
		t.Errorf("event = %+v, %v", e, err)
	}
	for _, text := range []string{"{", "{}", `{"eventType":"AwsServiceEvent","eventSource":"a","eventName":"b"}`} {
		if _, err := ParseEvent([]byte(text)); err == nil {
			t.Errorf("%s was accepted", text)
		}
	}
}

// FuzzRead checks that no log panics.
func FuzzRead(f *testing.F) {
	data, err := os.ReadFile("testdata/trail.json")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(data)
	f.Add([]byte(`{"x":[1,{}],"Records":[{"userIdentity":{"arn":":::::/"}}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		events, err := Read(bytes.NewReader(data), Filter{Role: role})
		if err != nil && events != nil {
			t.Errorf("events %v with error %v", events, err)
		}
	})
}
