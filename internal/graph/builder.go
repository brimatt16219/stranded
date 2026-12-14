package graph

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"

	"github.com/brimatt16219/stranded/internal/config"
	"github.com/brimatt16219/stranded/internal/kb"
	"github.com/brimatt16219/stranded/internal/opmap"
)

// Builder collects what analyzers find. Its methods record mistakes instead of
// returning them, and Build reports them together.
type Builder struct {
	kb         *kb.KB
	operations *opmap.Map
	nodes      map[string]*Node
	edges      map[string]*Edge
	problems   []error
}

// NewBuilder returns an empty builder.
func NewBuilder(k *kb.KB, operations *opmap.Map) *Builder {
	return &Builder{kb: k, operations: operations, nodes: map[string]*Node{}, edges: map[string]*Edge{}}
}

func (b *Builder) failf(format string, args ...any) {
	b.problems = append(b.problems, fmt.Errorf(format, args...))
}

// node adds a node. Adding an equal node again is fine.
func (b *Builder) node(n *Node) string {
	if n.Name == "" {
		b.failf("%s node %q has no name", n.Kind, n.ID)
	}
	if old, ok := b.nodes[n.ID]; ok && !reflect.DeepEqual(old, n) {
		b.failf("node %q was added twice with different content", n.ID)
		return n.ID
	}
	b.nodes[n.ID] = n
	return n.ID
}

func (b *Builder) edge(e *Edge) {
	key, err := json.Marshal(e)
	if err != nil {
		b.failf("edge from %q to %q: %w", e.From, e.To, err)
		return
	}
	b.edges[string(key)] = e
}

// Config adds the recovery paths of a configuration, what they run and the
// roles they assume.
func (b *Builder) Config(c *config.Config) {
	for i := range c.RecoveryPaths {
		p := &c.RecoveryPaths[i]
		id := b.Path(p.Name, c.Regions(p))
		for j := range p.Runs {
			kind, target := p.Runs[j].Target()
			b.Run(id, b.Compute(string(kind), target))
		}
		for _, arn := range p.Roles {
			b.Assume(id, arn)
		}
	}
}

// Path adds a recovery path and returns its ID.
func (b *Builder) Path(name string, regions []string) string {
	return b.node(&Node{ID: PathID(name), Kind: PathNode, Name: name, Regions: sorted(regions)})
}

// Compute adds something that runs and returns its ID.
func (b *Builder) Compute(kind, name string) string {
	return b.node(&Node{ID: ComputeID(kind, name), Kind: ComputeNode, Name: name, Type: kind})
}

// Resource adds a resource and returns its ID.
func (b *Builder) Resource(address, resourceType string, site Site, regions []string, properties map[string]string) string {
	return b.node(&Node{
		ID: ResourceID(address), Kind: ResourceNode, Name: address, Type: resourceType,
		Site: &site, Regions: sorted(regions), Properties: maps.Clone(properties),
	})
}

// Run records that a path runs compute.
func (b *Builder) Run(path, compute string) {
	b.edge(&Edge{From: path, To: compute, Kind: Runs})
}

// Start records that compute starts other compute.
func (b *Builder) Start(from, to string) {
	b.edge(&Edge{From: from, To: to, Kind: Calls})
}

// Assume records that a path or compute assumes a role.
func (b *Builder) Assume(from, arn string) {
	b.edge(&Edge{From: from, To: b.node(&Node{ID: RoleID(arn), Kind: RoleNode, Name: arn}), Kind: Assumes})
}

// Use records that a path or compute depends on a resource.
func (b *Builder) Use(from, resource string) {
	b.edge(&Edge{From: from, To: resource, Kind: Uses})
}

// Call records a call of an operation. The service is an SDK ID and the
// operation an API name, both exactly as in the operation map.
func (b *Builder) Call(from, service, operation string, call *Call) {
	svc, ok := b.operations.Service(service)
	if !ok || svc.ID != service {
		b.failf("call at %s: unknown service %q", call.Site, service)
		return
	}
	if op, ok := svc.Operation(operation); !ok || op.Name != operation {
		b.failf("call at %s: unknown operation %s %q", call.Site, service, operation)
		return
	}
	if call.Confidence != Certain && call.Confidence != Likely {
		b.failf("call at %s: confidence %q of a resolved call", call.Site, call.Confidence)
	}
	for id := range call.Conditions {
		if _, ok := b.kb.Conditions[id]; !ok {
			b.failf("call at %s: unknown condition %q", call.Site, id)
		}
	}
	id := OperationID(service, operation)
	if _, ok := b.nodes[id]; !ok {
		b.nodes[id] = b.operationNode(id, service, operation)
	}
	c := *call
	c.Conditions, c.Properties = maps.Clone(call.Conditions), maps.Clone(call.Properties)
	c.GlobalEndpoint = ""
	if f, ok := b.kb.GlobalEndpointFact(c.Endpoint); ok {
		c.GlobalEndpoint = f.ID
		b.nodes[id].Operation.GlobalEndpoint = true
	}
	b.edge(&Edge{From: from, To: id, Kind: Calls, Call: &c})
}

// Action records something that compute does besides calling an API, such as
// a deployment. Name says what, for example "terraform apply".
func (b *Builder) Action(from, actionType, name string, site Site) {
	id := b.node(&Node{ID: "action:" + actionType + ":" + name, Kind: ActionNode, Name: name, Type: actionType})
	b.edge(&Edge{From: from, To: id, Kind: Calls, Call: &Call{Site: site, Confidence: Certain}})
}

// Role adds what is known about a role. The role must be assumed by something.
func (b *Builder) Role(arn string, role *Role) {
	id := RoleID(arn)
	if n, ok := b.nodes[id]; ok {
		copied := *n
		copied.Role = role
		b.nodes[id] = &copied
		return
	}
	b.failf("role %q has permissions but nothing assumes it", arn)
}

// Unresolved records a call that an analyzer saw but could not identify, so
// that it can be reported. Detail says what is missing.
func (b *Builder) Unresolved(from string, site Site, detail string) {
	if detail == "" {
		b.failf("unresolved call at %s has no detail", site)
	}
	name := "unresolved call at " + site.String()
	id := b.node(&Node{ID: "unresolved:" + from + "@" + site.String(), Kind: UnresolvedNode, Name: name, Site: &site})
	b.edge(&Edge{From: from, To: id, Kind: Calls, Call: &Call{Site: site, Confidence: Unknown, Detail: detail}})
}

func (b *Builder) operationNode(id, service, name string) *Node {
	c := b.kb.Classify(service, name)
	op := &Operation{
		Service: service, Name: name, Plane: c.Plane,
		PlaneRegions: []string{}, Facts: factIDs(c.Facts), Conditional: factIDs(c.Conditional),
	}
	for _, f := range c.Facts {
		// A global endpoint says where the endpoint is. Whether a call uses it
		// depends on the call.
		if f.Kind != kb.GlobalEndpoint {
			op.PlaneRegions = append(op.PlaneRegions, f.Regions...)
		}
	}
	slices.Sort(op.PlaneRegions)
	op.PlaneRegions = slices.Compact(op.PlaneRegions)
	return &Node{ID: id, Kind: OperationNode, Name: service + " " + name, Operation: op}
}

func factIDs(facts []*kb.Fact) []string {
	out := make([]string, 0, len(facts))
	for _, f := range facts {
		out = append(out, f.ID)
	}
	slices.Sort(out)
	return out
}

// allowed lists the kinds of nodes that each kind of edge may join.
var allowed = map[EdgeKind]struct{ from, to []NodeKind }{
	Runs:    {[]NodeKind{PathNode}, []NodeKind{ComputeNode}},
	Assumes: {[]NodeKind{PathNode, ComputeNode}, []NodeKind{RoleNode}},
	Calls:   {[]NodeKind{ComputeNode}, []NodeKind{ComputeNode, OperationNode, UnresolvedNode, ActionNode}},
	Uses:    {[]NodeKind{PathNode, ComputeNode}, []NodeKind{ResourceNode}},
}

// Build returns the graph. The error lists every mistake of the analyzers.
func (b *Builder) Build() (*Graph, error) {
	problems := slices.Clone(b.problems)
	g := &Graph{KBVersion: b.kb.Version, byID: b.nodes, out: map[string][]*Edge{}}
	for _, id := range slices.Sorted(maps.Keys(b.nodes)) {
		g.Nodes = append(g.Nodes, b.nodes[id])
	}
	for _, key := range slices.Sorted(maps.Keys(b.edges)) {
		e := b.edges[key]
		from, okFrom := b.nodes[e.From]
		to, okTo := b.nodes[e.To]
		if !okFrom || !okTo {
			problems = append(problems, fmt.Errorf("edge from %q to %q: node is missing", e.From, e.To))
			continue
		}
		rule := allowed[e.Kind]
		if !slices.Contains(rule.from, from.Kind) || !slices.Contains(rule.to, to.Kind) {
			problems = append(problems, fmt.Errorf("edge from %q to %q: a %s cannot lead from %s to %s", e.From, e.To, e.Kind, from.Kind, to.Kind))
			continue
		}
		g.Edges = append(g.Edges, e)
	}
	if len(problems) > 0 {
		return nil, errors.Join(problems...)
	}
	// The sort is stable, so edges with equal ends keep the order of their
	// JSON keys.
	slices.SortStableFunc(g.Edges, func(x, y *Edge) int {
		return cmp.Or(
			cmp.Compare(x.From, y.From), cmp.Compare(x.Kind, y.Kind), cmp.Compare(x.To, y.To),
			compareSites(x.Call, y.Call),
		)
	})
	for _, e := range g.Edges {
		g.out[e.From] = append(g.out[e.From], e)
	}
	return g, nil
}

// compareSites orders calls by place, with line 9 before line 10.
func compareSites(x, y *Call) int {
	if x == nil || y == nil {
		return 0
	}
	return cmp.Or(
		cmp.Compare(x.Site.File, y.Site.File),
		cmp.Compare(x.Site.Line, y.Site.Line),
		cmp.Compare(x.Site.Address, y.Site.Address),
	)
}

func sorted(list []string) []string {
	if len(list) == 0 {
		return nil
	}
	out := slices.Clone(list)
	slices.Sort(out)
	return out
}
