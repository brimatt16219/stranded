package infra

import (
	"slices"
	"testing"

	"github.com/brimatt16219/stranded/internal/config"
	"github.com/brimatt16219/stranded/internal/graph"
)

func addresses(list []*Resource) []string {
	out := make([]string, 0, len(list))
	for _, r := range list {
		out = append(out, r.Address)
	}
	slices.Sort(out)
	return out
}

func resource(address string, kind Kind, refs map[string][]string) *Resource {
	return &Resource{Address: address, Config: address, Kind: kind, Refs: refs}
}

func TestReachable(t *testing.T) {
	f := resource("f", Function, map[string][]string{"environment": {"t"}, "role": {"r"}, "s3_bucket": {"code"}, "depends_on": {"later"}})
	m := &Model{Resources: []*Resource{
		f,
		resource("t", Table, map[string][]string{"kms": {"k"}}),
		resource("k", Key, map[string][]string{"policy": {"f"}}), // a cycle
		resource("r", Role, nil),
		resource("p", Policy, map[string][]string{"role": {"r"}, "policy": {"s"}}),
		resource("s", Secret, nil),
		resource("other", Policy, map[string][]string{"role": {"r2"}, "policy": {"unrelated"}}),
		resource("unrelated", Secret, nil),
		resource("code", Bucket, nil),
		resource("later", Bucket, nil),
		{Address: "t2[0]", Config: "t2", Kind: Table},
	}}
	x := NewIndex(m)
	if got := addresses(x.Reachable([]*Resource{f})); !slices.Equal(got, []string{"k", "p", "r", "s", "t"}) {
		t.Errorf("reachable = %v", got)
	}
	if got := x.Reachable(nil); len(got) != 0 {
		t.Errorf("reachable from nothing = %v", addresses(got))
	}
	if got := addresses(x.Config("t2")); !slices.Equal(got, []string{"t2[0]"}) {
		t.Errorf("instances = %v", got)
	}
}

func TestFind(t *testing.T) {
	m := &Model{Resources: []*Resource{
		{Address: "aws_lambda_function.f[0]", Config: "aws_lambda_function.f", Kind: Function, Label: "f", Name: "failover"},
		{Address: "aws_lambda_function.f[1]", Config: "aws_lambda_function.f", Kind: Function, Label: "f", Name: "failover"},
		{Address: "aws_sfn_state_machine.f", Config: "aws_sfn_state_machine.f", Kind: StateMachine, Label: "f", Name: "failover"},
		{Address: "module.a.aws_s3_bucket.b", Config: "module.a.aws_s3_bucket.b", Kind: Bucket},
		{Address: "module.ab.aws_s3_bucket.b", Config: "module.ab.aws_s3_bucket.b", Kind: Bucket},
	}}
	x := NewIndex(m)
	tests := []struct {
		kind   config.Kind
		target string
		want   int
	}{
		{config.Lambda, "failover", 2},
		{config.Lambda, "f", 2},
		{config.Lambda, "aws_lambda_function.f", 2},
		{config.Lambda, "aws_lambda_function.f[1]", 1},
		{config.Lambda, "", 0},
		{config.StepFunction, "failover", 1},
		{config.Runbook, "failover", 0},
		{config.Module, "module.a", 1}, // not module.ab
	}
	for _, tt := range tests {
		if got := x.Find(tt.kind, tt.target); len(got) != tt.want {
			t.Errorf("Find(%s, %q) = %v, want %d", tt.kind, tt.target, addresses(got), tt.want)
		}
	}
}

func TestMergeDoesNotShare(t *testing.T) {
	shared := map[string][]string{"a": {"x"}}
	m := &Model{Resources: []*Resource{resource("r", Other, shared), {Address: "bare", Config: "bare"}}}
	m.Merge(&Model{Resources: []*Resource{
		{Address: "r", Config: "r", Refs: map[string][]string{"a": {"w", "x"}}, Site: graph.Site{File: "main.tf", Line: 3}},
		{Address: "bare", Config: "bare", Refs: map[string][]string{"b": {"y"}}},
		{Address: "extra", Config: "extra"},
	}})
	if got := m.Resources[0]; !slices.Equal(got.Refs["a"], []string{"w", "x"}) || got.Site.Line != 3 {
		t.Errorf("merged = %+v", got)
	}
	if got := m.Resources[1].Refs["b"]; !slices.Equal(got, []string{"y"}) {
		t.Errorf("merged = %v", got)
	}
	if len(shared["a"]) != 1 {
		t.Error("merging changed a shared map")
	}
	if len(m.Resources) != 2 {
		t.Errorf("resources = %v", addresses(m.Resources))
	}
}

func TestWarnOnce(t *testing.T) {
	m := &Model{}
	m.Warn("a")
	m.Warn("a")
	if len(m.Warnings) != 1 {
		t.Errorf("warnings = %v", m.Warnings)
	}
}

func TestReplicable(t *testing.T) {
	for _, k := range []Kind{Key, Secret, Bucket, Table, Repository} {
		if !k.Replicable() {
			t.Errorf("%s must be replicable, spec SSC006 lists it", k)
		}
	}
	for _, k := range []Kind{Other, Function, Role, Record} {
		if k.Replicable() {
			t.Errorf("%s is not replicable", k)
		}
	}
}
