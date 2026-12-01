package graph

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/brimatt16219/stranded/internal/config"
	"github.com/brimatt16219/stranded/internal/kb"
	"github.com/brimatt16219/stranded/internal/opmap"
)

var update = flag.Bool("update", false, "rewrite golden files")

func builder(t *testing.T) *Builder {
	t.Helper()
	k, err := kb.Load()
	if err != nil {
		t.Fatal(err)
	}
	operations, err := opmap.Load()
	if err != nil {
		t.Fatal(err)
	}
	return NewBuilder(k, operations)
}

func build(t *testing.T, b *Builder) *Graph {
	t.Helper()
	g, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	return g
}

const configuration = `operating_regions: [us-west-2, us-east-1]
recovery_paths:
  - name: regional-failover
    runs:
      - lambda: failover
      - script: ops/promote.sh
    roles: ["arn:aws:iam::123456789012:role/failover"]
  - name: zonal
    runs: [{lambda: failover}]
    operating_regions: [us-east-1]
`

// steps build a graph with every kind of node and edge. They can run in any
// order.
func steps(t *testing.T, b *Builder) []func() {
	t.Helper()
	c, err := config.Parse([]byte(configuration))
	if err != nil {
		t.Fatal(err)
	}
	failover, script, drain := ComputeID("lambda", "failover"), ComputeID("script", "ops/promote.sh"), ComputeID("stepfunction", "drain")
	at := func(line int) Site { return Site{File: "app/failover.py", Line: line} }
	return []func(){
		func() { b.Config(c) },
		func() { b.Compute("stepfunction", "drain") },
		func() { b.Start(failover, drain) },
		func() { b.Start(drain, failover) }, // a cycle
		func() {
			b.Call(failover, "Route 53", "ChangeResourceRecordSets", &Call{Site: at(9), Confidence: Certain, Conditions: map[string]bool{"route53-accelerated-recovery": false}})
		},
		func() {
			b.Call(failover, "Route 53", "ChangeResourceRecordSets", &Call{Site: at(10), Confidence: Likely})
		},
		func() {
			b.Call(failover, "STS", "AssumeRole", &Call{Site: at(3), Confidence: Certain, Endpoint: "https://sts.amazonaws.com"})
		},
		func() {
			b.Call(failover, "STS", "GetCallerIdentity", &Call{Site: at(4), Confidence: Certain, Region: "us-east-1", HardCodedRegion: true, Endpoint: "https://sts.us-east-1.amazonaws.com"})
		},
		func() {
			b.Call(drain, "Route53 Recovery Cluster", "UpdateRoutingControlState", &Call{Site: Site{Address: "aws_sfn_state_machine.drain"}, Confidence: Certain})
		},
		func() {
			b.Call(script, "DynamoDB", "UpdateTable", &Call{Site: Site{File: "ops/promote.sh", Line: 2}, Confidence: Certain, Properties: map[string]string{"table": "payments"}})
		},
		func() { b.Unresolved(failover, at(20), "the method name is computed") },
		func() {
			b.Use(failover, b.Resource("aws_kms_key.main", "aws_kms_key", Site{File: "main.tf", Line: 5, Address: "aws_kms_key.main"}, []string{"us-east-1"}, map[string]string{"multi_region": "false"}))
		},
	}
}

func sample(t *testing.T) *Graph {
	t.Helper()
	b := builder(t)
	for _, step := range steps(t, b) {
		step()
	}
	return build(t, b)
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	file := filepath.Join("testdata", name)
	if *update {
		if err := os.MkdirAll("testdata", 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs, run with -update and review:\n%s", file, got)
	}
}

func export(t *testing.T, write func(*bytes.Buffer) error) []byte {
	t.Helper()
	var out bytes.Buffer
	if err := write(&out); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestGolden(t *testing.T) {
	g := sample(t)
	golden(t, "sample.json", export(t, func(w *bytes.Buffer) error { return g.WriteJSON(w) }))
	golden(t, "sample.mmd", export(t, func(w *bytes.Buffer) error { return g.WriteMermaid(w) }))
}

// TestOrderDoesNotMatter builds the same graph in many orders.
func TestOrderDoesNotMatter(t *testing.T) {
	want := export(t, func(w *bytes.Buffer) error { return sample(t).WriteJSON(w) })
	for seed := range uint64(25) {
		b := builder(t)
		list := steps(t, b)
		random := rand.New(rand.NewPCG(seed, 1)) //nolint:gosec // The test needs repeatable orders, not secrecy.
		random.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
		for _, step := range list {
			step()
		}
		g := build(t, b)
		if got := export(t, func(w *bytes.Buffer) error { return g.WriteJSON(w) }); !bytes.Equal(got, want) {
			t.Fatalf("seed %d gives a different graph", seed)
		}
	}
}

func TestRepeatedFactsAreOneEdge(t *testing.T) {
	b := builder(t)
	for range 2 {
		for _, step := range steps(t, b) {
			step()
		}
	}
	if got, want := len(build(t, b).Edges), len(sample(t).Edges); got != want {
		t.Errorf("edges = %d, want %d", got, want)
	}
}

func TestOperationNodes(t *testing.T) {
	g := sample(t)
	tests := []struct {
		service, name string
		plane         kb.Plane
		regions       []string
		global        bool
	}{
		{"Route 53", "ChangeResourceRecordSets", kb.Control, []string{"us-east-1"}, false},
		{"Route53 Recovery Cluster", "UpdateRoutingControlState", kb.Data, nil, false},
		{"STS", "AssumeRole", kb.Data, nil, true},
		{"STS", "GetCallerIdentity", kb.Data, nil, false},
		{"DynamoDB", "UpdateTable", kb.Unclassified, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.service+" "+tt.name, func(t *testing.T) {
			n, ok := g.Node(OperationID(tt.service, tt.name))
			if !ok {
				t.Fatal("node not found")
			}
			op := n.Operation
			if op.Plane != tt.plane || !slices.Equal(op.PlaneRegions, tt.regions) || op.GlobalEndpoint != tt.global {
				t.Errorf("operation = %+v", op)
			}
		})
	}
	n, ok := g.Node(OperationID("Route 53", "ChangeResourceRecordSets"))
	if !ok || !slices.Equal(n.Operation.Conditional, []string{"route53-accelerated-recovery"}) {
		t.Errorf("node = %+v", n)
	}
}

func TestReachAndTrace(t *testing.T) {
	g := sample(t)
	reached := map[string]int{}
	for _, e := range g.Reach(PathID("zonal")) {
		reached[e.To]++
	}
	for _, id := range []string{OperationID("Route 53", "ChangeResourceRecordSets"), OperationID("Route53 Recovery Cluster", "UpdateRoutingControlState"), ResourceID("aws_kms_key.main")} {
		if reached[id] == 0 {
			t.Errorf("%s is not reached", id)
		}
	}
	// Both places that change records are reported, not only the first.
	if got := reached[OperationID("Route 53", "ChangeResourceRecordSets")]; got != 2 {
		t.Errorf("record changes reached %d times, want 2", got)
	}
	// Only the other path runs the script.
	if reached[OperationID("DynamoDB", "UpdateTable")] != 0 {
		t.Error("the script is reached from a path that does not run it")
	}

	chain := g.Trace(PathID("zonal"), OperationID("Route53 Recovery Cluster", "UpdateRoutingControlState"))
	ids := make([]string, 0, len(chain))
	for _, e := range chain {
		ids = append(ids, e.To)
	}
	if want := []string{"lambda:failover", "stepfunction:drain", OperationID("Route53 Recovery Cluster", "UpdateRoutingControlState")}; !slices.Equal(ids, want) {
		t.Errorf("trace = %v", ids)
	}
	if got := g.Trace(PathID("zonal"), OperationID("DynamoDB", "UpdateTable")); got != nil {
		t.Errorf("trace to something unreachable = %v", got)
	}
	if got := g.Trace(PathID("zonal"), PathID("zonal")); len(got) != 0 {
		t.Errorf("trace to itself = %v", got)
	}
	if got := len(g.Paths()); got != 2 {
		t.Errorf("paths = %d", got)
	}
}

func TestBuildRejects(t *testing.T) {
	ok := func() *Call { return &Call{Site: Site{File: "a.py", Line: 1}, Confidence: Certain} }
	tests := []struct {
		name string
		do   func(b *Builder, compute string)
		want string
	}{
		{"unknown service", func(b *Builder, c string) { b.Call(c, "Nope", "X", ok()) }, `unknown service "Nope"`},
		{"alias instead of SDK ID", func(b *Builder, c string) { b.Call(c, "route53", "GetChange", ok()) }, "unknown service"},
		{"unknown operation", func(b *Builder, c string) { b.Call(c, "S3", "Nope", ok()) }, "unknown operation"},
		{"spelling of an operation", func(b *Builder, c string) { b.Call(c, "S3", "putobject", ok()) }, "unknown operation"},
		{"no confidence", func(b *Builder, c string) { b.Call(c, "S3", "PutObject", &Call{}) }, "confidence"},
		{"unknown condition", func(b *Builder, c string) {
			call := ok()
			call.Conditions = map[string]bool{"nope": true}
			b.Call(c, "S3", "PutObject", call)
		}, "unknown condition"},
		{"unresolved without detail", func(b *Builder, c string) { b.Unresolved(c, Site{File: "a.py"}, "") }, "no detail"},
		{"call from nowhere", func(b *Builder, _ string) { b.Call("lambda:none", "S3", "PutObject", ok()) }, "node is missing"},
		{"use of nothing", func(b *Builder, c string) { b.Use(c, ResourceID("none")) }, "node is missing"},
		{"call from a path", func(b *Builder, _ string) { b.Call(b.Path("p", nil), "S3", "PutObject", ok()) }, "cannot lead from path to operation"},
		{"path that runs a path", func(b *Builder, _ string) { b.Run(b.Path("p", nil), b.Path("q", nil)) }, "cannot lead from path to path"},
		{"use of compute", func(b *Builder, c string) { b.Use(c, c) }, "cannot lead from compute to compute"},
		{"no name", func(b *Builder, _ string) { b.Compute("lambda", "") }, "has no name"},
		{"conflicting nodes", func(b *Builder, _ string) {
			b.Resource("a.b", "a", Site{}, []string{"us-east-1"}, nil)
			b.Resource("a.b", "a", Site{}, []string{"us-west-2"}, nil)
		}, "added twice"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := builder(t)
			tt.do(b, b.Compute("lambda", "f"))
			_, err := b.Build()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

// TestBuilderCopies checks that later changes by an analyzer have no effect.
func TestBuilderCopies(t *testing.T) {
	b := builder(t)
	compute := b.Compute("lambda", "f")
	call := &Call{Site: Site{File: "a.py"}, Confidence: Certain, Conditions: map[string]bool{"ec2-public-ip": true}, Properties: map[string]string{"k": "v"}, GlobalEndpoint: "made-up"}
	b.Call(compute, "EC2", "RunInstances", call)
	call.Conditions["ec2-public-ip"] = false
	call.Properties["k"] = "changed"
	regions := []string{"us-west-2", "us-east-1"}
	b.Path("p", regions)
	if regions[0] != "us-west-2" {
		t.Error("the caller's list was sorted")
	}
	got := build(t, b).Edges[0].Call
	if !got.Conditions["ec2-public-ip"] || got.Properties["k"] != "v" || got.GlobalEndpoint != "" {
		t.Errorf("call = %+v", got)
	}
}

func TestSiteString(t *testing.T) {
	tests := map[string]Site{
		"":                    {},
		"a.sh":                {File: "a.sh"},
		"a.sh:3":              {File: "a.sh", Line: 3},
		"aws_x.y":             {Address: "aws_x.y"},
		"aws_x.y (main.tf:7)": {File: "main.tf", Line: 7, Address: "aws_x.y"},
		"aws_x.z":             {Line: 7, Address: "aws_x.z"},
	}
	for want, s := range tests {
		if got := s.String(); got != want {
			t.Errorf("String = %q, want %q", got, want)
		}
	}
}

// TestMermaidCannotBeInjected uses names that try to leave their label.
func TestMermaidCannotBeInjected(t *testing.T) {
	names := []string{
		`x"] --> evil["y`, "x\nclick n1 href \"javascript:alert(1)\"", "%%{init: {}}%%", "<script>alert(1)</script>",
		"`code`", "#quot;", "end", "\u2028x", "a;b|c{d}[e]\\", "\u00e9\x00\x7f",
	}
	b := builder(t)
	path := b.Path("p", nil)
	for _, name := range names {
		b.Run(path, b.Compute("lambda", name))
	}
	out := string(export(t, func(w *bytes.Buffer) error { return build(t, b).WriteMermaid(w) }))

	// Header, nodes, arrows and classes: nothing else may appear.
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if want := 2 + 1 + 2*len(names) + 4; len(lines) != want {
		t.Errorf("lines = %d, want %d:\n%s", len(lines), want, out)
	}
	for _, bad := range []string{"<script", "javascript:alert(1)\"", "%%{", "`", "evil[\"", "\u2028", "\x00"} {
		if strings.Contains(out, bad) {
			t.Errorf("output contains %q:\n%s", bad, out)
		}
	}
	for _, line := range lines[2 : 2+1+len(names)] {
		if strings.Count(line, `"`) != 2 {
			t.Errorf("label is not closed: %s", line)
		}
	}
}

func TestEmptyGraph(t *testing.T) {
	g := build(t, builder(t))
	var out struct{ Nodes, Edges []any }
	if err := json.Unmarshal(export(t, func(w *bytes.Buffer) error { return g.WriteJSON(w) }), &out); err != nil {
		t.Fatal(err)
	}
	if out.Nodes == nil || out.Edges == nil {
		t.Error("empty lists must be [], not null")
	}
}

type failing struct{}

var errFull = errors.New("disk full")

func (failing) Write([]byte) (int, error) { return 0, errFull }

func TestWriteErrorsAreReturned(t *testing.T) {
	g := sample(t)
	if err := g.WriteJSON(failing{}); !errors.Is(err, errFull) {
		t.Errorf("JSON: %v", err)
	}
	if err := g.WriteMermaid(failing{}); !errors.Is(err, errFull) {
		t.Errorf("Mermaid: %v", err)
	}
}
