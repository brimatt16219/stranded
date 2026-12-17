package rules

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/brimatt16219/stranded/internal/config"
	"github.com/brimatt16219/stranded/internal/graph"
	"github.com/brimatt16219/stranded/internal/infra"
	"github.com/brimatt16219/stranded/internal/kb"
	"github.com/brimatt16219/stranded/internal/severity"
)

// DrillWindow is how long a passing drill verifies a path.
const DrillWindow = 90 * 24 * time.Hour

// Drill is the outcome of one blackout drill.
type Drill struct {
	Path     string
	Passed   bool
	Finished time.Time
}

// Input is everything that rules look at.
type Input struct {
	Graph  *graph.Graph
	KB     *kb.KB
	Config *config.Config
	Drills []Drill
	Now    time.Time
	// Custom holds findings of custom rules, which get the same overrides
	// and suppressions.
	Custom []Finding
}

// Suppression says why a finding was accepted.
type Suppression struct {
	Justification string `json:"justification"`
	Expires       string `json:"expires,omitempty"`
}

// Finding is one result.
type Finding struct {
	ID       string            `json:"id"`
	Rule     string            `json:"rule"`
	Name     string            `json:"name"`
	Severity severity.Severity `json:"severity"`
	// Path is the recovery path, or empty for findings about no path.
	Path string     `json:"path,omitempty"`
	Site graph.Site `json:"site"`
	// Subject is what the finding is about: an operation, a resource, a
	// role or an action.
	Subject    string           `json:"subject"`
	Message    string           `json:"message"`
	Fix        string           `json:"fix"`
	Plane      kb.Plane         `json:"plane,omitempty"`
	Regions    []string         `json:"planeRegions,omitempty"`
	Confidence graph.Confidence `json:"confidence,omitempty"`
	Sources    []kb.Source      `json:"sources"`
	// Trace leads from the path to the subject.
	Trace      []string     `json:"trace,omitempty"`
	Suppressed *Suppression `json:"suppressed,omitempty"`
	// New is set if the scan was compared with an earlier one that does not
	// have the finding.
	New bool `json:"new,omitempty"`
}

// Result is the outcome of an evaluation.
type Result struct {
	Findings []Finding
	// Warnings name suppressions that are expired or match nothing.
	Warnings []string
}

// Failed reports whether a finding that is not suppressed reaches a severity.
func (r *Result) Failed(limit severity.Severity) bool {
	return slices.ContainsFunc(r.Findings, func(f Finding) bool { return f.Suppressed == nil && f.Severity.AtLeast(limit) })
}

type evaluator struct {
	in  *Input
	out []Finding
	// seen removes findings that several edges would repeat.
	seen map[string]bool
}

// Evaluate runs every rule.
func Evaluate(in *Input) *Result {
	e := &evaluator{in: in, seen: map[string]bool{}}
	for _, p := range in.Graph.Paths() {
		e.path(p)
	}
	e.undeclared()
	e.out = append(e.out, in.Custom...)
	res := &Result{}
	e.finish(res)
	return res
}

func (e *evaluator) path(p *graph.Node) {
	reached := e.in.Graph.Reach(p.ID)
	for _, edge := range reached {
		n, _ := e.in.Graph.Node(edge.To)
		switch {
		case edge.Kind == graph.Calls && n.Kind == graph.OperationNode:
			e.operation(p, edge, n)
		case edge.Kind == graph.Calls && n.Kind == graph.UnresolvedNode:
			e.add(p, edge, n, "SSC000", "", n.Name, "Static analysis could not identify this call: "+edge.Call.Detail+".", nil)
		case edge.Kind == graph.Calls && n.Kind == graph.ActionNode && n.Type == graph.DeployAction:
			e.deploy(p, edge, n, n.Name)
		case edge.Kind == graph.Uses && n.Kind == graph.ResourceNode:
			e.resource(p, edge, n)
		}
	}
	e.roles(p, reached)
	e.unverified(p)
}

// add records a finding of a built-in rule. Level replaces the severity of
// the rule if it is not empty.
func (e *evaluator) add(p *graph.Node, edge *graph.Edge, n *graph.Node, ruleID string, level severity.Severity, subject, message string, sources []kb.Source) {
	rule, _ := ByID(ruleID)
	f := Finding{Rule: rule.ID, Name: rule.Name, Severity: rule.Severity, Subject: subject, Message: message, Fix: rule.Fix}
	if level != "" {
		f.Severity = level
	}
	if p != nil {
		f.Path = p.Name
	}
	if edge != nil && edge.Call != nil {
		f.Site, f.Confidence = edge.Call.Site, edge.Call.Confidence
	} else if n != nil && n.Site != nil {
		f.Site = *n.Site
	}
	if n != nil && n.Operation != nil {
		f.Plane, f.Regions = n.Operation.Plane, n.Operation.PlaneRegions
	}
	for _, id := range rule.Sources {
		sources = append(sources, e.in.KB.Sources[id])
	}
	f.Sources = uniqueSources(sources)
	if p != nil && n != nil {
		for _, step := range e.in.Graph.Trace(p.ID, n.ID) {
			to, _ := e.in.Graph.Node(step.To)
			f.Trace = append(f.Trace, to.Name)
		}
	}
	key := strings.Join([]string{f.Rule, f.Path, f.Site.String(), f.Subject, string(f.Severity)}, "|")
	if e.seen[key] {
		return
	}
	e.seen[key] = true
	e.out = append(e.out, f)
}

func uniqueSources(list []kb.Source) []kb.Source {
	out := []kb.Source{}
	for _, s := range list {
		if s.ID != "" && !slices.ContainsFunc(out, func(o kb.Source) bool { return o.ID == s.ID }) {
			out = append(out, s)
		}
	}
	return out
}

// decide says whether a condition of the knowledge base holds for a call.
// decided is false if nobody can tell.
func decide(condition string, call *graph.Call, operation string) (holds, decided bool) {
	if v, ok := call.Conditions[condition]; ok {
		return v, true
	}
	switch condition {
	case "increases-capacity":
		for _, key := range []string{"desired_capacity", "desired_count", "min_size"} {
			if n, err := strconv.Atoi(call.Properties[key]); err == nil {
				return n > 0, true
			}
		}
	case "waf-scope-cloudfront":
		if scope := call.Properties["scope"]; scope != "" {
			return strings.EqualFold(scope, "CLOUDFRONT"), true
		}
	case "creates-updates-deletes":
		for _, prefix := range []string{"Create", "Delete", "Update", "Modify", "Put", "Remove", "Register", "Deregister", "Restore"} {
			if strings.HasPrefix(operation, prefix) {
				return true, true
			}
		}
		return false, true
	}
	return false, false
}

// applies returns the facts of an operation that hold for a call, and the
// conditional ones that nobody can decide.
func (e *evaluator) applies(n *graph.Node, call *graph.Call) (hold, maybe []*kb.Fact) {
	for _, id := range n.Operation.Facts {
		if f, ok := e.in.KB.Fact(id); ok {
			hold = append(hold, f)
		}
	}
	for _, id := range n.Operation.Conditional {
		f, ok := e.in.KB.Fact(id)
		if !ok {
			continue
		}
		switch holds, decided := decide(f.When, call, n.Operation.Name); {
		case decided && holds:
			hold = append(hold, f)
		case !decided:
			maybe = append(maybe, f)
		}
	}
	return hold, maybe
}

// cloudFormationDeploys are the operations that change stacks.
var cloudFormationDeploys = []string{"CreateStack", "UpdateStack", "DeleteStack", "CreateChangeSet", "ExecuteChangeSet", "CreateStackInstances", "UpdateStackInstances", "UpdateStackSet"}

func (e *evaluator) operation(p *graph.Node, edge *graph.Edge, n *graph.Node) {
	op, call := n.Operation, edge.Call
	hold, maybe := e.applies(n, call)
	of := func(list []*kb.Fact, kinds ...kb.Kind) []*kb.Fact {
		var out []*kb.Fact
		for _, f := range list {
			if slices.Contains(kinds, f.Kind) {
				out = append(out, f)
			}
		}
		return out
	}
	describe := func(list []*kb.Fact) (text string, sources []kb.Source) {
		parts := make([]string, 0, len(list))
		for _, f := range list {
			parts = append(parts, f.Summary)
			sources = append(sources, e.in.KB.SourcesOf(f)...)
		}
		return strings.Join(parts, " "), sources
	}

	// SSC001: control planes in other regions.
	if facts := of(hold, kb.GlobalService, kb.GloballyScoped); len(facts) > 0 {
		text, sources := describe(facts)
		e.add(p, edge, n, "SSC001", "", n.Name, fmt.Sprintf("%s is called on a recovery path. %s", n.Name, text), sources)
	} else if facts := of(hold, kb.DNSDependent); len(facts) > 0 {
		text, sources := describe(facts)
		e.add(p, edge, n, "SSC001", severity.Warning, n.Name, fmt.Sprintf("%s is called on a recovery path. %s", n.Name, text), sources)
	} else if facts := of(maybe, kb.GlobalService, kb.GloballyScoped, kb.DNSDependent); len(facts) > 0 {
		text, sources := describe(facts)
		e.add(p, edge, n, "SSC001", severity.Info, n.Name, fmt.Sprintf("%s is called on a recovery path, and this may apply: %s Only when: %s", n.Name, text, e.conditions(facts)), sources)
	}

	// SSC002: failover by editing DNS.
	if op.Service == "Route 53" && op.Name == "ChangeResourceRecordSets" {
		e.add(p, edge, n, "SSC002", "", n.Name, "The path changes Route 53 records, which needs the Route 53 control plane in us-east-1. DNS answers and health checks keep working without it.", nil)
	}

	// SSC003: global endpoints.
	if f, ok := e.in.KB.Fact(call.GlobalEndpoint); ok {
		e.add(p, edge, n, "SSC003", "", n.Name, fmt.Sprintf("%s is sent to the global endpoint %s. %s", n.Name, f.Host, f.Summary), e.in.KB.SourcesOf(f))
	} else if call.Region == "aws-global" {
		e.add(p, edge, n, "SSC003", "", n.Name, n.Name+" uses the region aws-global, which selects a global endpoint.", nil)
	}

	// SSC004: capacity that has to be created.
	if facts := of(hold, kb.Capacity); len(facts) > 0 {
		text, sources := describe(facts)
		e.add(p, edge, n, "SSC004", "", n.Name, fmt.Sprintf("%s adds capacity during recovery. %s", n.Name, text), sources)
	} else if facts := of(maybe, kb.Capacity); len(facts) > 0 {
		text, sources := describe(facts)
		e.add(p, edge, n, "SSC004", severity.Info, n.Name, fmt.Sprintf("%s may add capacity during recovery, which could not be decided from the code. %s", n.Name, text), sources)
	}

	// SSC005: deployments through the API.
	if op.Service == "CloudFormation" && slices.Contains(cloudFormationDeploys, op.Name) {
		e.deploy(p, edge, n, n.Name)
	}

	// SSC007: services in one region only.
	if facts := of(hold, kb.SingleRegion); len(facts) > 0 {
		text, sources := describe(facts)
		e.add(p, edge, n, "SSC007", "", n.Name, fmt.Sprintf("%s is called on a recovery path. %s", n.Name, text), sources)
	}

	// SSC008: regions and endpoints written into the code. A service whose
	// plane lives in that region anyway has no other choice.
	client := cmp.Or(call.Properties["client_site"], call.Site.String())
	if call.HardCodedRegion && !slices.Contains(op.PlaneRegions, call.Region) && call.Region != "aws-global" {
		e.hardCoded(p, edge, client, fmt.Sprintf("The client is fixed to the region %s. During a failover the path should work in the region it runs in.", call.Region))
	} else if call.Endpoint != "" && call.GlobalEndpoint == "" && strings.Contains(call.Endpoint, ".amazonaws.com") {
		e.hardCoded(p, edge, client, fmt.Sprintf("The client is fixed to the endpoint %s.", call.Endpoint))
	}

	// SSC010: bucket names that must be free.
	if bucket := call.Properties["bucket"]; bucket != "" && op.Service == "S3" && op.Name == "CreateBucket" {
		e.add(p, edge, n, "SSC010", "", n.Name, fmt.Sprintf("Recovery creates the bucket %q. Bucket names are global, so the name may be taken, and creating a bucket depends on us-east-1.", bucket), nil)
	}
}

func (e *evaluator) conditions(facts []*kb.Fact) string {
	var parts []string
	for _, f := range facts {
		if c := e.in.KB.Conditions[f.When].Description; !slices.Contains(parts, c) {
			parts = append(parts, c)
		}
	}
	return strings.Join(parts, " ")
}

// hardCoded reports SSC008 once per client, however many calls it makes.
func (e *evaluator) hardCoded(p *graph.Node, edge *graph.Edge, client, message string) {
	at := *edge
	call := *edge.Call
	if file, line, ok := strings.Cut(client, ":"); ok {
		if n, err := strconv.Atoi(line); err == nil {
			call.Site = graph.Site{File: file, Line: n}
		}
	}
	at.Call = &call
	e.add(p, &at, nil, "SSC008", "", "client at "+client, message, nil)
}

// deploy reports SSC005 once per place.
func (e *evaluator) deploy(p *graph.Node, edge *graph.Edge, n *graph.Node, what string) {
	key := "deploy|" + p.Name + "|" + edge.Call.Site.String()
	if e.seen[key] {
		return
	}
	e.seen[key] = true
	e.add(p, edge, n, "SSC005", "", what, fmt.Sprintf("The path runs %s. A deployment needs many control planes to work at the moment of an outage.", what), nil)
}

func (e *evaluator) resource(p *graph.Node, edge *graph.Edge, n *graph.Node) {
	if !infra.Kind(n.Properties["kind"]).Replicable() || len(p.Regions) < 2 {
		return
	}
	what := fmt.Sprintf("%s (%s)", n.Name, n.Type)
	if n.Properties["replication_known"] != "true" {
		e.add(p, edge, n, "SSC006", severity.Info, n.Name, fmt.Sprintf("Whether %s exists in every operating region could not be determined from the analyzed files.", what), nil)
		return
	}
	placeholders := slices.Contains(n.Regions, infra.StackRegion) || slices.Contains(n.Regions, infra.OtherRegion)
	var missing []string
	for _, r := range p.Regions {
		if !slices.Contains(n.Regions, r) {
			missing = append(missing, r)
		}
	}
	switch {
	case placeholders && len(n.Regions) < 2:
		e.add(p, edge, n, "SSC006", "", n.Name, fmt.Sprintf("The path depends on %s, which exists in one region only, while the path operates in %s.", what, strings.Join(p.Regions, " and ")), nil)
	case !placeholders && len(missing) > 0:
		e.add(p, edge, n, "SSC006", "", n.Name, fmt.Sprintf("The path depends on %s, which exists in %s but not in %s.", what, strings.Join(n.Regions, ", "), strings.Join(missing, ", ")), nil)
	}
}

// free lists data-plane actions that need no permission of the caller. The
// STS documentation says so for GetCallerIdentity, and the two federated
// operations are not signed at all.
var free = []string{"sts:GetCallerIdentity", "sts:AssumeRoleWithWebIdentity", "sts:AssumeRoleWithSAML"}

// roles checks the permissions of every role that a path uses (SSC009). A role
// is compared with the calls of the compute that assumes it. A role that only
// the path names is compared with the compute that has no role of its own.
func (e *evaluator) roles(p *graph.Node, reached []*graph.Edge) {
	users := map[string][]string{}
	hasRole := map[string]bool{}
	var order []string
	for _, edge := range reached {
		if edge.Kind != graph.Assumes {
			continue
		}
		if _, seen := users[edge.To]; !seen {
			users[edge.To] = nil
			order = append(order, edge.To)
		}
		if edge.From != p.ID {
			users[edge.To] = append(users[edge.To], edge.From)
			hasRole[edge.From] = true
		}
	}
	for _, id := range order {
		n, _ := e.in.Graph.Node(id)
		if n.Role == nil {
			continue
		}
		e.role(p, n, reached, func(compute string) bool {
			if len(users[id]) > 0 {
				return slices.Contains(users[id], compute)
			}
			return !hasRole[compute]
		})
	}
}

// role compares one role with the calls of the compute that uses it.
func (e *evaluator) role(p, n *graph.Node, reached []*graph.Edge, uses func(compute string) bool) {
	var data []string
	used := map[string]bool{}
	for _, edge := range reached {
		to, _ := e.in.Graph.Node(edge.To)
		if to.Kind != graph.OperationNode || !uses(edge.From) {
			continue
		}
		action, ok := e.in.KB.PrimaryAction(to.Operation.Service, to.Operation.Name)
		if !ok {
			continue
		}
		used[strings.ToLower(action)] = true
		if to.Operation.Plane == kb.Data && !slices.Contains(free, action) && !slices.Contains(data, action) {
			data = append(data, action)
		}
	}
	var problems []string
	if n.Role.Complete {
		var narrow []string
		for _, action := range data {
			if !allowed(n.Role, action) {
				narrow = append(narrow, action)
			}
		}
		if len(narrow) > 0 {
			problems = append(problems, "it cannot perform "+list(narrow)+", which the path calls")
		}
	}
	if broad := e.broad(n.Role, used); len(broad) > 0 {
		problems = append(problems, "it allows "+list(broad)+", which are control-plane actions that the path does not call")
	}
	if len(problems) > 0 {
		e.add(p, nil, n, "SSC009", "", n.Name, fmt.Sprintf("The role %s does not fit the path: %s.", n.Name, strings.Join(problems, ", and ")), nil)
	}
}

// list joins up to five items.
func list(items []string) string {
	slices.Sort(items)
	if len(items) > 5 {
		return strings.Join(items[:5], ", ") + fmt.Sprintf(" and %d more", len(items)-5)
	}
	return strings.Join(items, ", ")
}

// match reports whether an IAM action pattern matches an action. Patterns
// can contain * and ?, and case does not matter.
func match(pattern, action string) bool {
	ok, err := path.Match(strings.ToLower(strings.NewReplacer("[", "\\[", "\\", "\\\\").Replace(pattern)), strings.ToLower(action))
	return err == nil && ok
}

func allowed(role *graph.Role, action string) bool {
	if slices.ContainsFunc(role.Deny, func(p string) bool { return match(p, action) }) {
		return false
	}
	return slices.ContainsFunc(role.Allow, func(p string) bool { return match(p, action) })
}

// broad returns the allowed patterns that reach control-plane actions which
// the path does not use.
func (e *evaluator) broad(role *graph.Role, used map[string]bool) []string {
	var out []string
	for _, pattern := range role.Allow {
		for _, action := range e.controlActions() {
			if !used[strings.ToLower(action)] && match(pattern, action) && allowed(role, action) {
				out = append(out, pattern)
				break
			}
		}
	}
	return out
}

var controlCache = map[*kb.KB][]string{}

// controlActions lists the IAM actions of every operation that the knowledge
// base classifies as control plane.
func (e *evaluator) controlActions() []string {
	if cached, ok := controlCache[e.in.KB]; ok {
		return cached
	}
	var out []string
	for _, s := range e.in.KB.Operations().Services {
		for i := range s.Operations {
			name := s.Operations[i].Name
			if e.in.KB.Classify(s.ID, name).Plane != kb.Control {
				continue
			}
			if action, ok := e.in.KB.PrimaryAction(s.ID, name); ok {
				out = append(out, action)
			}
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	controlCache[e.in.KB] = out
	return out
}

// unverified reports paths without a recent passing drill (SSC012).
func (e *evaluator) unverified(p *graph.Node) {
	for _, d := range e.in.Drills {
		if d.Path == p.Name && d.Passed && !d.Finished.After(e.in.Now) && e.in.Now.Sub(d.Finished) <= DrillWindow {
			return
		}
	}
	e.add(p, nil, p, "SSC012", "", "path "+p.Name, fmt.Sprintf("The recovery path %s has no passing blackout drill in the last 90 days.", p.Name), nil)
}

// undeclared reports tagged code and resources that no path runs (SSC011).
func (e *evaluator) undeclared() {
	for _, n := range e.in.Graph.Nodes {
		if n.Kind == graph.ResourceNode && n.Properties["recovery_tag"] == "true" && n.Properties["declared"] == "false" {
			e.add(nil, nil, n, "SSC011", "", n.Name, fmt.Sprintf("%s is tagged ssc:recovery, but no declared recovery path runs it.", strings.TrimPrefix(n.Name, "file:")), nil)
		}
	}
}

// finish applies overrides and suppressions, gives IDs and sorts.
func (e *evaluator) finish(res *Result) {
	c := e.in.Config
	slices.SortStableFunc(e.out, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.Site.File, b.Site.File),
			cmp.Compare(a.Site.Line, b.Site.Line), cmp.Compare(a.Site.Address, b.Site.Address), cmp.Compare(a.Subject, b.Subject))
	})
	used := make([]bool, len(c.Suppressions))
	ids := map[string]int{}
	for i := range e.out {
		f := &e.out[i]
		if s, ok := c.SeverityOverride[f.Rule]; ok {
			f.Severity = s
		}
		// The line is left out, so that IDs survive edits above a finding.
		sum := sha256.Sum256([]byte(strings.Join([]string{f.Rule, f.Path, f.Site.File, f.Site.Address, f.Subject}, "\x00")))
		f.ID = f.Rule + "-" + hex.EncodeToString(sum[:4])
		if ids[f.ID]++; ids[f.ID] > 1 {
			f.ID += "-" + strconv.Itoa(ids[f.ID])
		}
		for j := range c.Suppressions {
			s := &c.Suppressions[j]
			if !slices.ContainsFunc([]string{f.Site.File, f.Site.Address, f.Subject}, func(target string) bool { return s.Matches(f.Rule, f.Path, target) }) {
				continue
			}
			used[j] = true
			if !s.Expired(e.in.Now) {
				f.Suppressed = &Suppression{Justification: s.Justification, Expires: s.Expires}
			}
		}
	}
	for j := range c.Suppressions {
		s := &c.Suppressions[j]
		switch {
		case !used[j]:
			res.Warnings = append(res.Warnings, fmt.Sprintf("the suppression of %s on path %s matches no finding and can be removed", s.Rule, s.Path))
		case s.Expired(e.in.Now):
			res.Warnings = append(res.Warnings, fmt.Sprintf("the suppression of %s on path %s expired on %s and no longer applies", s.Rule, s.Path, s.Expires))
		}
	}
	res.Findings = e.out
	if res.Findings == nil {
		res.Findings = []Finding{}
	}
}
