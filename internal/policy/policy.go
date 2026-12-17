// Package policy generates least-privilege policies for recovery roles.
package policy

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/brimatt16219/stranded/internal/graph"
	"github.com/brimatt16219/stranded/internal/kb"
)

// Policy is an IAM policy that allows actions.
type Policy struct {
	Version   string      `json:"Version"`
	Statement []Statement `json:"Statement"`
}

// Statement allows the actions of one service.
type Statement struct {
	Sid      string   `json:"Sid"`
	Effect   string   `json:"Effect"`
	Action   []string `json:"Action"`
	Resource string   `json:"Resource"`
}

// starts maps kinds of compute to the action that starts them.
var starts = map[string]string{"lambda": "lambda:InvokeFunction", "stepfunction": "states:StartExecution"}

// free lists operations of STS that need no permission: the API reference says
// so for the first, and the other two are not signed.
var free = []string{"GetCallerIdentity", "AssumeRoleWithWebIdentity", "AssumeRoleWithSAML"}

// Generate returns the policy that a recovery path needs according to the
// graph. If compute is set, as in "lambda:failover", only its own calls count.
//
// Calls that depend on an unsafe control plane are left out, because the path
// should not make them. The notes name them, and everything else that the
// policy may lack.
func Generate(g *graph.Graph, k *kb.KB, path, compute string) (*Policy, []string, error) {
	if _, ok := g.Node(graph.PathID(path)); !ok {
		return nil, nil, fmt.Errorf("there is no recovery path %q", path)
	}
	reached := g.Reach(graph.PathID(path))
	if compute != "" && !slices.ContainsFunc(reached, func(e *graph.Edge) bool {
		n, ok := g.Node(e.To)
		return ok && n.Kind == graph.ComputeNode && n.ID == compute
	}) {
		return nil, nil, fmt.Errorf("recovery path %s does not run %q", path, compute)
	}
	actions := map[string][]string{}
	allow := func(list ...string) {
		for _, action := range list {
			prefix, _, _ := strings.Cut(action, ":")
			if !slices.Contains(actions[prefix], action) {
				actions[prefix] = append(actions[prefix], action)
			}
		}
	}
	notes := map[string]bool{}
	for _, e := range reached {
		if e.Kind != graph.Calls || compute != "" && e.From != compute {
			continue
		}
		n, ok := g.Node(e.To)
		if !ok {
			continue
		}
		switch n.Kind {
		case graph.ComputeNode:
			kind, _, _ := strings.Cut(n.ID, ":")
			if action, ok := starts[kind]; ok {
				allow(action)
			}
		case graph.UnresolvedNode:
			notes[fmt.Sprintf("the call at %s could not be resolved, so its permission may be missing", e.Call.Site)] = true
		case graph.ActionNode:
			notes[fmt.Sprintf("left out: %s is no single API call, and a recovery path should not need it", n.Name)] = true
		case graph.OperationNode:
			list, known := k.Actions(n.Operation.Service, n.Operation.Name)
			switch {
			case n.Operation.Service == "STS" && slices.Contains(free, n.Operation.Name):
			case n.Operation.Plane == kb.Control && len(n.Operation.Facts) > 0:
				notes[fmt.Sprintf("left out: %s needs a control plane that is unsafe for recovery, so change the path first", n.Name)] = true
			case !known:
				notes[fmt.Sprintf("the IAM action of %s is not known, so add it yourself", n.Name)] = true
			default:
				allow(list...)
			}
		case graph.PathNode, graph.RoleNode, graph.ResourceNode:
		}
	}

	p := &Policy{Version: "2012-10-17", Statement: []Statement{}}
	for prefix, list := range actions {
		slices.Sort(list)
		p.Statement = append(p.Statement, Statement{Sid: sid(prefix), Effect: "Allow", Action: list, Resource: "*"})
	}
	slices.SortFunc(p.Statement, func(a, b Statement) int { return strings.Compare(a.Sid, b.Sid) })
	if len(p.Statement) > 0 {
		notes["replace each Resource with the ARNs that the path uses, in every operating region"] = true
		notes["data that is encrypted with your own KMS key can need kms:Decrypt and kms:GenerateDataKey as well"] = true
	}
	out := make([]string, 0, len(notes))
	for note := range notes {
		out = append(out, note)
	}
	slices.Sort(out)
	return p, out, nil
}

// sid turns a service prefix into a statement ID, which allows letters and
// digits only.
func sid(prefix string) string {
	var b strings.Builder
	for word := range strings.SplitSeq(prefix, "-") {
		if word != "" {
			b.WriteString(strings.ToUpper(word[:1]) + word[1:])
		}
	}
	return b.String()
}

// JSON returns the policy the way IAM accepts it, indented.
func (p *Policy) JSON() (string, error) {
	data, err := json.MarshalIndent(p, "", "  ")
	return string(data) + "\n", err
}
