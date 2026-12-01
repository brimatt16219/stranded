package infra

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/brimatt16219/stranded/internal/config"
	"github.com/brimatt16219/stranded/internal/graph"
)

// Index finds resources of a model.
type Index struct {
	model    *Model
	byConfig map[string][]*Resource
	// attached maps a role to the resources that attach policies to it.
	attached map[string][]string
}

// NewIndex indexes a model.
func NewIndex(m *Model) *Index {
	x := &Index{model: m, byConfig: map[string][]*Resource{}, attached: map[string][]string{}}
	for _, r := range m.Resources {
		x.byConfig[r.Config] = append(x.byConfig[r.Config], r)
		if r.Kind == Policy {
			for _, role := range r.Refs["role"] {
				x.attached[role] = append(x.attached[role], r.Config)
			}
		}
	}
	return x
}

// Config returns the instances of a configuration address.
func (x *Index) Config(address string) []*Resource { return x.byConfig[address] }

// kindsOf says which resources a run can name.
var kindsOf = map[config.Kind]Kind{
	config.Lambda:       Function,
	config.StepFunction: StateMachine,
	config.Runbook:      Runbook,
}

// Find returns the resources that a run names: by address, by name in the
// cloud or by label. Several can match, for example one per region.
func (x *Index) Find(kind config.Kind, target string) []*Resource {
	var out []*Resource
	for _, r := range x.model.Resources {
		if kind == config.Module {
			if strings.HasPrefix(r.Config, target+".") {
				out = append(out, r)
			}
			continue
		}
		if r.Kind == kindsOf[kind] && slices.Contains([]string{r.Address, r.Config, r.Name, r.Label}, target) {
			out = append(out, r)
		}
	}
	return out
}

// Reachable returns the resources that start depends on while it runs,
// directly or through others, without start itself.
func (x *Index) Reachable(start []*Resource) []*Resource {
	seen := map[string]bool{}
	pending := make([]string, 0, len(start))
	for _, r := range start {
		seen[r.Config] = true
		pending = append(pending, r.Config)
	}
	var out []*Resource
	visit := func(addresses []string) {
		for _, a := range addresses {
			if !seen[a] {
				seen[a] = true
				pending = append(pending, a)
				out = append(out, x.byConfig[a]...)
			}
		}
	}
	for ; len(pending) > 0; pending = pending[1:] {
		for _, r := range x.byConfig[pending[0]] {
			visit(r.References())
		}
		visit(x.attached[pending[0]])
	}
	return out
}

// Link adds to the graph what the recovery paths of a configuration depend on.
// It returns warnings about runs that the model does not contain.
func Link(b *graph.Builder, c *config.Config, m *Model) []string {
	l := &linker{builder: b, index: NewIndex(m), declared: map[string]bool{}, nodes: map[string]*Resource{}}
	var warnings []string
	for i := range c.RecoveryPaths {
		p := &c.RecoveryPaths[i]
		for j := range p.Runs {
			kind, target := p.Runs[j].Target()
			if kind == config.Workflow || kind == config.Script {
				continue
			}
			if !l.run(kind, target) {
				warnings = append(warnings, fmt.Sprintf("recovery path %s runs %s %q, which is not in the analyzed infrastructure", p.Name, kind, target))
			}
		}
	}
	for _, r := range m.Resources {
		if r.Recovery || r.Kind.always() {
			l.nodes[r.Address] = r
		}
	}
	for _, address := range slices.Sorted(maps.Keys(l.nodes)) {
		add(b, l.nodes[address], l.declared[address])
	}
	return warnings
}

type linker struct {
	builder  *graph.Builder
	index    *Index
	declared map[string]bool
	nodes    map[string]*Resource
}

// run links what one run depends on. It returns false if nothing matches.
func (l *linker) run(kind config.Kind, target string) bool {
	found := l.index.Find(kind, target)
	if len(found) == 0 {
		return false
	}
	compute := l.builder.Compute(string(kind), target)
	for _, r := range found {
		l.declared[r.Address] = true
	}
	reached := l.index.Reachable(found)
	if kind == config.Module {
		reached = append(reached, found...)
	}
	for _, r := range reached {
		switch {
		case r.Kind == Role && kind != config.Module:
			l.builder.Assume(compute, roleName(r))
		case r.Kind.Replicable():
			l.nodes[r.Address] = r
			l.builder.Use(compute, graph.ResourceID(r.Address))
		}
	}
	return true
}

// roleName prefers the ARN, which configurations use. A role that does not
// exist yet has none.
func roleName(r *Resource) string {
	if r.ARN != "" {
		return r.ARN
	}
	return r.Address
}

func add(b *graph.Builder, r *Resource, declared bool) {
	properties := maps.Clone(r.Properties)
	if properties == nil {
		properties = map[string]string{}
	}
	properties["kind"] = string(r.Kind)
	if r.Kind.Replicable() {
		properties["replication_known"] = strconv.FormatBool(r.ReplicationKnown)
	}
	if r.Recovery {
		properties["recovery_tag"] = "true"
		properties["declared"] = strconv.FormatBool(declared)
	}
	regions := r.Regions
	if len(regions) == 0 && r.Region != "" {
		regions = []string{r.Region}
	}
	site := r.Site
	site.Address = r.Address
	b.Resource(r.Address, r.Type, site, regions, properties)
}
