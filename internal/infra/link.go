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

// Linked is what Link found.
type Linked struct {
	// Warnings name runs that the model does not contain.
	Warnings []string
	// Runs maps compute nodes to the resources that they stand for.
	Runs map[string][]*Resource
}

// Link adds to the graph what the recovery paths of a configuration depend on.
func Link(b *graph.Builder, c *config.Config, m *Model) *Linked {
	l := &linker{builder: b, index: NewIndex(m), declared: map[string]bool{}, nodes: map[string]*Resource{}, out: &Linked{Runs: map[string][]*Resource{}}}
	for i := range c.RecoveryPaths {
		l.arns = append(l.arns, c.RecoveryPaths[i].Roles...)
	}
	for i := range c.RecoveryPaths {
		p := &c.RecoveryPaths[i]
		for j := range p.Runs {
			kind, target := p.Runs[j].Target()
			if kind == config.Workflow || kind == config.Script {
				continue
			}
			if !l.run(kind, target) {
				l.out.Warnings = append(l.out.Warnings, fmt.Sprintf("recovery path %s runs %s %q, which is not in the analyzed infrastructure", p.Name, kind, target))
			}
		}
	}
	for _, r := range m.Resources {
		if r.Recovery || r.Kind.always() {
			l.nodes[r.Address] = r
		}
		// Roles that paths declare get their permissions too.
		if r.Kind == Role && slices.Contains(l.arns, l.roleName(r)) {
			b.Role(l.roleName(r), Permissions(r))
		}
	}
	for _, address := range slices.Sorted(maps.Keys(l.nodes)) {
		add(b, l.nodes[address], l.declared[address])
	}
	return l.out
}

type linker struct {
	builder  *graph.Builder
	index    *Index
	declared map[string]bool
	nodes    map[string]*Resource
	arns     []string
	out      *Linked
}

// run links what one run depends on. It returns false if nothing matches.
func (l *linker) run(kind config.Kind, target string) bool {
	found := l.index.Find(kind, target)
	if len(found) == 0 {
		return false
	}
	compute := l.builder.Compute(string(kind), target)
	l.out.Runs[compute] = found
	for _, r := range found {
		l.declared[r.Address] = true
	}
	if kind != config.Module {
		l.assume(compute, found)
	}
	reached := l.index.Reachable(found)
	if kind == config.Module {
		reached = append(reached, found...)
	}
	for _, r := range reached {
		if r.Kind.Replicable() {
			l.nodes[r.Address] = r
			l.builder.Use(compute, graph.ResourceID(r.Address))
		}
	}
	return true
}

// assume links the roles that resources name themselves. Roles further away,
// such as that of a function that a state machine starts, belong to others.
func (l *linker) assume(compute string, resources []*Resource) {
	for _, r := range resources {
		for _, address := range r.References() {
			for _, role := range l.index.Config(address) {
				if role.Kind == Role {
					l.builder.Assume(compute, l.roleName(role))
					l.builder.Role(l.roleName(role), Permissions(role))
				}
			}
		}
	}
}

// roleName prefers the ARN, which configurations use. A role that is not
// deployed yet has none, so a declared ARN that ends in its name is used.
func (l *linker) roleName(r *Resource) string {
	if r.ARN != "" {
		return r.ARN
	}
	for _, arn := range l.arns {
		if r.Name != "" && strings.HasSuffix(arn, "/"+r.Name) {
			return arn
		}
	}
	return r.Address
}

// Named returns the resources of a kind with a name or a label.
func (x *Index) Named(kind Kind, name string) []*Resource {
	var out []*Resource
	for _, r := range x.model.Resources {
		if r.Kind == kind && name != "" && (r.Name == name || r.Label == name) {
			out = append(out, r)
		}
	}
	return out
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
