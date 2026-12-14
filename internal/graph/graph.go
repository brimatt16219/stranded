// Package graph holds the dependency graph: which recovery paths run which
// code, and which AWS operations and resources that code depends on.
package graph

import (
	"fmt"
	"slices"
	"strconv"

	"github.com/brimatt16219/stranded/internal/kb"
)

// NodeKind says what a node is.
type NodeKind string

// Kinds of nodes.
const (
	PathNode       NodeKind = "path"
	ComputeNode    NodeKind = "compute"
	RoleNode       NodeKind = "role"
	OperationNode  NodeKind = "operation"
	ResourceNode   NodeKind = "resource"
	UnresolvedNode NodeKind = "unresolved"
	// ActionNode is something that is not an API operation, such as running
	// "terraform apply". Its type says what kind of action it is.
	ActionNode NodeKind = "action"
)

// EdgeKind says how two nodes relate.
type EdgeKind string

// Kinds of edges.
const (
	// Runs leads from a path to compute.
	Runs EdgeKind = "runs"
	// Assumes leads from a path or compute to a role.
	Assumes EdgeKind = "assumes"
	// Calls leads from compute to an operation, to an unresolved call, or to
	// other compute that it starts.
	Calls EdgeKind = "calls"
	// Uses leads from a path or compute to a resource.
	Uses EdgeKind = "uses"
)

// Confidence says how sure an analyzer is of a call.
type Confidence string

// Levels of confidence.
const (
	// Certain is a direct call.
	Certain Confidence = "certain"
	// Likely is a call through a simple wrapper.
	Likely Confidence = "likely"
	// Unknown is a call that could not be resolved.
	Unknown Confidence = "unknown"
)

// Site is where something was found. It has a file, an address, or both.
type Site struct {
	File string `json:"file,omitempty"`
	Line int    `json:"line,omitempty"`
	// Address is the address of a Terraform or CloudFormation resource.
	Address string `json:"address,omitempty"`
}

// String returns the site as people write it, such as "ops/run.sh:12".
func (s Site) String() string {
	place := s.File
	if s.File != "" && s.Line > 0 {
		place += ":" + strconv.Itoa(s.Line)
	}
	switch {
	case s.Address == "":
		return place
	case place == "":
		return s.Address
	default:
		return s.Address + " (" + place + ")"
	}
}

// Node is one thing in the graph.
type Node struct {
	ID   string   `json:"id"`
	Kind NodeKind `json:"kind"`
	Name string   `json:"name"`
	// Type is the kind of compute, or the type of a resource.
	Type string `json:"type,omitempty"`
	Site *Site  `json:"site,omitempty"`
	// Regions is where a resource exists, or where a path operates.
	Regions []string `json:"regions,omitempty"`
	// Properties holds facts about a resource, as its analyzer found them.
	Properties map[string]string `json:"properties,omitempty"`
	// Role is set on role nodes whose policies were found.
	Role *Role `json:"role,omitempty"`
	// Operation is set on operation nodes only.
	Operation *Operation `json:"operation,omitempty"`
}

// Role is what is known about the permissions of a role.
type Role struct {
	// Allow and Deny hold action patterns such as "s3:Get*".
	Allow []string `json:"allow"`
	Deny  []string `json:"deny"`
	// Managed lists attached policies whose content is not known.
	Managed []string `json:"managed"`
	// Complete is false if some policy could not be read.
	Complete bool `json:"complete"`
}

// DeployAction is the type of action nodes that deploy infrastructure.
const DeployAction = "deploy"

// Operation is an AWS API operation and what the knowledge base says about it.
type Operation struct {
	Service string   `json:"service"`
	Name    string   `json:"name"`
	Plane   kb.Plane `json:"plane"`
	// PlaneRegions is where the operation depends on, whatever region it is
	// called in. It is empty if no unconditional fact places the operation.
	PlaneRegions []string `json:"planeRegions"`
	// GlobalEndpoint is true if any call goes through a global endpoint.
	GlobalEndpoint bool `json:"globalEndpoint"`
	// Facts and Conditional are IDs of knowledge base facts.
	Facts       []string `json:"facts"`
	Conditional []string `json:"conditional"`
}

// Edge is a relation between two nodes.
type Edge struct {
	From string   `json:"from"`
	To   string   `json:"to"`
	Kind EdgeKind `json:"kind"`
	// Call is set on edges to operations and unresolved calls.
	Call *Call `json:"call,omitempty"`
}

// Call describes one place that makes a call.
type Call struct {
	Site       Site       `json:"site"`
	Confidence Confidence `json:"confidence"`
	// Region is where the call goes, if known.
	Region string `json:"region,omitempty"`
	// HardCodedRegion is true if the source names the region itself.
	HardCodedRegion bool `json:"hardCodedRegion,omitempty"`
	// Endpoint is an explicit endpoint, or a global one implied by settings.
	Endpoint string `json:"endpoint,omitempty"`
	// GlobalEndpoint is the fact about Endpoint, if it is a global endpoint.
	GlobalEndpoint string `json:"globalEndpoint,omitempty"`
	// Conditions holds the knowledge base conditions that the analyzer could
	// decide. A missing condition is undecided, not false.
	Conditions map[string]bool `json:"conditions,omitempty"`
	// Properties holds arguments that rules need, such as a bucket name.
	Properties map[string]string `json:"properties,omitempty"`
	// Detail explains a call that could not be resolved.
	Detail string `json:"detail,omitempty"`
}

// Graph is a finished graph. Nodes are sorted by ID, and edges by their ends.
type Graph struct {
	KBVersion string
	Nodes     []*Node
	Edges     []*Edge

	byID map[string]*Node
	out  map[string][]*Edge
}

// Node returns the node with an ID.
func (g *Graph) Node(id string) (*Node, bool) {
	n, ok := g.byID[id]
	return n, ok
}

// From returns the edges that leave a node.
func (g *Graph) From(id string) []*Edge { return g.out[id] }

// Paths returns the recovery path nodes.
func (g *Graph) Paths() []*Node {
	var out []*Node
	for _, n := range g.Nodes {
		if n.Kind == PathNode {
			out = append(out, n)
		}
	}
	return out
}

// Reach returns every edge that can be followed from a node, each once, in
// breadth-first order. It ends even if the graph has cycles.
func (g *Graph) Reach(id string) []*Edge {
	var out []*Edge
	seen := map[string]bool{id: true}
	for pending := []string{id}; len(pending) > 0; pending = pending[1:] {
		for _, e := range g.out[pending[0]] {
			out = append(out, e)
			if !seen[e.To] {
				seen[e.To] = true
				pending = append(pending, e.To)
			}
		}
	}
	return out
}

// Trace returns the shortest chain of edges from one node to another, or nil.
func (g *Graph) Trace(from, to string) []*Edge {
	via := map[string]*Edge{}
	for _, e := range g.Reach(from) {
		if _, known := via[e.To]; !known && e.To != from {
			via[e.To] = e
		}
	}
	var chain []*Edge
	for at := to; at != from; {
		e, ok := via[at]
		if !ok {
			return nil
		}
		chain = append(chain, e)
		at = e.From
	}
	slices.Reverse(chain)
	return chain
}

// PathID returns the ID of a recovery path node.
func PathID(name string) string { return "path:" + name }

// ComputeID returns the ID of a compute node. Kind is a kind of run, such as
// "lambda".
func ComputeID(kind, name string) string { return kind + ":" + name }

// RoleID returns the ID of a role node.
func RoleID(arn string) string { return "role:" + arn }

// ResourceID returns the ID of a resource node.
func ResourceID(address string) string { return "resource:" + address }

// OperationID returns the ID of an operation node.
func OperationID(service, name string) string {
	return fmt.Sprintf("operation:%s/%s", service, name)
}
