package infra

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/brimatt16219/stranded/internal/graph"
)

// Permissions summarizes the policies of a role. Resources and conditions are
// ignored, so Allow can include more than the role may really do.
func Permissions(r *Resource) *graph.Role {
	out := &graph.Role{Allow: []string{}, Deny: []string{}, Managed: slices.Clone(r.ManagedPolicies), Complete: true}
	if out.Managed == nil {
		out.Managed = []string{}
	}
	for _, d := range r.Policies {
		if !d.Known || !statements(d.Text, out) {
			out.Complete = false
		}
	}
	if len(out.Managed) > 0 {
		out.Complete = false
	}
	for _, list := range []*[]string{&out.Allow, &out.Deny, &out.Managed} {
		slices.Sort(*list)
		*list = slices.Compact(*list)
	}
	return out
}

// statements adds the actions of a policy document. It returns false if a
// part of the document could not be understood.
func statements(text string, out *graph.Role) bool {
	var doc struct {
		Statement json.RawMessage `json:"Statement"`
	}
	if json.Unmarshal([]byte(text), &doc) != nil || doc.Statement == nil {
		return false
	}
	type statement struct {
		Effect    string          `json:"Effect"`
		Action    json.RawMessage `json:"Action"`
		NotAction json.RawMessage `json:"NotAction"`
	}
	var list []statement
	if json.Unmarshal(doc.Statement, &list) != nil {
		var one statement
		if json.Unmarshal(doc.Statement, &one) != nil {
			return false
		}
		list = []statement{one}
	}
	complete := true
	for _, s := range list {
		actions, ok := stringOrList(s.Action)
		if !ok || s.NotAction != nil {
			complete = false
		}
		for _, a := range actions {
			if strings.Contains(a, "${") {
				complete = false
				continue
			}
			switch s.Effect {
			case "Allow":
				out.Allow = append(out.Allow, a)
			case "Deny":
				out.Deny = append(out.Deny, a)
			default:
				complete = false
			}
		}
	}
	return complete
}

func stringOrList(raw json.RawMessage) ([]string, bool) {
	if raw == nil {
		return nil, true
	}
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}, true
	}
	var list []string
	if json.Unmarshal(raw, &list) == nil {
		return list, true
	}
	return nil, false
}
