// Package drill runs blackout drills: it takes the control planes away from a
// recovery role, runs the recovery path, and gives them back.
package drill

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/brimatt16219/stranded/internal/kb"
)

// PolicyName is the name of the inline policy that a drill attaches.
const PolicyName = "ssc-blackout"

// Policy is the blackout policy.
type Policy struct {
	Version   string      `json:"Version"`
	Statement []Statement `json:"Statement"`
}

// Statement is one statement of the policy. All of them deny.
type Statement struct {
	Sid       string                         `json:"Sid"`
	Effect    string                         `json:"Effect"`
	Action    []string                       `json:"Action"`
	Resource  string                         `json:"Resource"`
	Condition map[string]map[string][]string `json:"Condition,omitempty"`
}

// requestedRegion is the condition key that names the region of a request.
const requestedRegion = "aws:RequestedRegion"

// always lists operations that IAM never denies. AWS documents that
// GetCallerIdentity needs no permission, even with an explicit deny.
var always = []string{"sts:GetCallerIdentity"}

// Blackout returns the policy that denies everything that the knowledge base
// marks as unsafe for recovery: control-plane operations of global services,
// operations that depend on another region, and operations that add capacity.
// STS is denied outside the operating regions, which covers its global
// endpoint unless us-east-1 is an operating region.
//
// Facts with a condition are left out, because IAM cannot check them. Notes
// names them.
func Blackout(k *kb.KB, regions []string) (policy *Policy, notes []string) {
	actions := map[string]bool{}
	capacity := map[string]bool{}
	for _, f := range k.Facts {
		switch {
		case f.Kind == kb.Capacity:
			// A drill tests static stability, so adding capacity is denied even
			// where the analyzer could not tell whether a call does.
			add(k, f, capacity)
		case (f.Kind == kb.GlobalService || f.Kind == kb.GloballyScoped) && f.When != "" && f.When != "route53-accelerated-recovery":
			notes = append(notes, "not denied, because IAM cannot check the condition: "+f.ID)
		case f.Kind == kb.GlobalService && f.When == "" && f.Plane == kb.Control,
			f.Kind == kb.GloballyScoped && f.When == "":
			add(k, f, actions)
		}
	}
	if slices.Contains(regions, "us-east-1") {
		notes = append(notes, "calls to the global STS endpoint look like calls to us-east-1, which is an operating region, so IAM cannot deny them")
	}
	notes = append(notes, "IAM never denies sts:GetCallerIdentity")
	slices.Sort(notes)
	policy = &Policy{Version: "2012-10-17", Statement: []Statement{
		{Sid: "ControlPlanes", Effect: "Deny", Action: keys(actions), Resource: "*"},
		{Sid: "NewCapacity", Effect: "Deny", Action: keys(capacity), Resource: "*"},
		{
			Sid: "StsOutsideOperatingRegions", Effect: "Deny", Action: []string{"sts:*"}, Resource: "*",
			Condition: map[string]map[string][]string{"StringNotEquals": {requestedRegion: slices.Clone(regions)}},
		},
	}}
	return policy, notes
}

func keys(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// add collects the actions of a fact. A whole service becomes a wildcard,
// unless that would deny a data-plane action with the same prefix.
func add(k *kb.KB, f *kb.Fact, into map[string]bool) {
	for _, service := range f.Services {
		auth := k.Authorization.Services[service]
		svc, ok := k.Operations().Service(service)
		if !ok {
			continue
		}
		names := f.Operations
		if len(names) == 0 {
			if auth != nil && !sharesPrefixWithData(k, auth.Prefix) {
				into[auth.Prefix+":*"] = true
				continue
			}
			for i := range svc.Operations {
				names = append(names, svc.Operations[i].Name)
			}
		}
		for _, name := range names {
			if action, ok := k.PrimaryAction(service, name); ok {
				into[action] = true
			}
		}
	}
}

// sharesPrefixWithData reports whether an IAM prefix also covers a data-plane
// operation, possibly of another service.
func sharesPrefixWithData(k *kb.KB, prefix string) bool {
	for _, s := range k.Operations().Services {
		auth := k.Authorization.Services[s.ID]
		if auth == nil {
			continue
		}
		for i := range s.Operations {
			name := s.Operations[i].Name
			if action, ok := k.PrimaryAction(s.ID, name); ok && strings.HasPrefix(action, prefix+":") && k.Classify(s.ID, name).Plane == kb.Data {
				return true
			}
		}
	}
	return false
}

// Document returns the policy as IAM accepts it.
func (p *Policy) Document() (string, error) {
	data, err := json.Marshal(p)
	return string(data), err
}

// Denies evaluates the policy the way IAM does, for the statements that
// Blackout writes. An action that is not known is written as "prefix:".
func (p *Policy) Denies(action, region string) bool {
	if slices.ContainsFunc(always, func(a string) bool { return strings.EqualFold(a, action) }) {
		return false
	}
	for i := range p.Statement {
		s := &p.Statement[i]
		if allowed := s.Condition["StringNotEquals"][requestedRegion]; s.Condition != nil && slices.Contains(allowed, region) {
			continue
		}
		for _, pattern := range s.Action {
			prefix, isWildcard := strings.CutSuffix(pattern, "*")
			if strings.EqualFold(pattern, action) || isWildcard && strings.HasPrefix(strings.ToLower(action), strings.ToLower(prefix)) {
				return true
			}
		}
	}
	return false
}
