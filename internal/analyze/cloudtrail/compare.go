package cloudtrail

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/brimatt16219/stranded/internal/graph"
	"github.com/brimatt16219/stranded/internal/kb"
	"github.com/brimatt16219/stranded/internal/opmap"
)

// Call summarizes the events of one operation.
type Call struct {
	Service   string    `json:"service"`
	Operation string    `json:"operation"`
	Plane     kb.Plane  `json:"plane"`
	Count     int       `json:"count"`
	Denied    int       `json:"denied"`
	Regions   []string  `json:"regions"`
	First     time.Time `json:"first"`
	// GlobalEndpoint is a global host that a client used, if any.
	GlobalEndpoint string `json:"globalEndpoint,omitempty"`
}

// Name returns the name that the graph uses.
func (c *Call) Name() string { return c.Service + " " + c.Operation }

// Comparison is the result of comparing logs with the graph.
type Comparison struct {
	Role   string   `json:"role"`
	Paths  []string `json:"paths"`
	Events int      `json:"events"`
	// Gaps are calls in the logs that static analysis missed.
	Gaps []Call `json:"gaps"`
	// Confirmed are calls that both show.
	Confirmed []Call `json:"confirmed"`
	// NotSeen are calls in the graph that the logs do not show.
	NotSeen []string `json:"notSeen"`
	// OnBehalf are calls that AWS services made for the role. Source code
	// cannot show them.
	OnBehalf []Call `json:"onBehalf"`
	// Unidentified counts events by source and name that are not in the
	// operation map.
	Unidentified map[string]int `json:"unidentified"`
	Warnings     []string       `json:"warnings"`
}

var (
	// versioned matches the API versions that some services append to the
	// names of events, as in GetFunction20150331v2.
	versioned = regexp.MustCompile(`(_?\d{4}_?\d{2}_?\d{2})(v\d+)?$`)
	// renamed lists events of S3 whose names differ from the API.
	renamed = map[string]string{
		"PutBucketLifecycle":               "PutBucketLifecycleConfiguration",
		"GetBucketLifecycle":               "GetBucketLifecycleConfiguration",
		"PutBucketNotification":            "PutBucketNotificationConfiguration",
		"GetBucketNotification":            "GetBucketNotificationConfiguration",
		"PutBucketPublicAccessBlock":       "PutPublicAccessBlock",
		"GetBucketPublicAccessBlock":       "GetPublicAccessBlock",
		"DeleteBucketPublicAccessBlock":    "DeletePublicAccessBlock",
		"PutAccelerateConfiguration":       "PutBucketAccelerateConfiguration",
		"GetAccelerateConfiguration":       "GetBucketAccelerateConfiguration",
		"PutBucketObjectLockConfiguration": "PutObjectLockConfiguration",
		"GetBucketObjectLockConfiguration": "GetObjectLockConfiguration",
	}
)

// Identify returns the operation that an event is about.
func Identify(operations *opmap.Map, e *Event) (service, operation string, ok bool) {
	candidates := operations.EventSource(e.Source)
	if s, found := operations.Resolve(e.Source); found && !slices.Contains(candidates, s) {
		candidates = append(slices.Clone(candidates), s)
	}
	names := []string{e.Name, versioned.ReplaceAllString(e.Name, "")}
	if other, found := renamed[e.Name]; found && e.Source == "s3.amazonaws.com" {
		names = append(names, other)
	}
	for _, name := range names {
		for _, s := range candidates {
			if op, found := s.Operation(name); found {
				return s.ID, op.Name, true
			}
		}
	}
	return "", "", false
}

// Compare matches the events of a role with the calls of the paths that use
// it.
func Compare(g *graph.Graph, k *kb.KB, role string, events []Event) *Comparison {
	c := &Comparison{Role: role, Events: len(events), Paths: []string{}, Gaps: []Call{}, Confirmed: []Call{}, NotSeen: []string{}, OnBehalf: []Call{}, Unidentified: map[string]int{}, Warnings: []string{}}
	static := c.static(g, role)
	if len(events) == 0 {
		c.Warnings = append(c.Warnings, "the logs have no events of this role in the time window, so nothing was verified")
	}

	direct, behalf := map[string]*Call{}, map[string]*Call{}
	for i := range events {
		e := &events[i]
		service, operation, ok := Identify(k.Operations(), e)
		if !ok {
			c.Unidentified[e.Source+" "+e.Name]++
			continue
		}
		group := direct
		if e.Via != "" {
			group = behalf
		}
		call := group[service+" "+operation]
		if call == nil {
			call = &Call{Service: service, Operation: operation, Plane: k.Classify(service, operation).Plane, First: e.Time, Regions: []string{}}
			group[call.Name()] = call
		}
		call.Count++
		if e.Denied() {
			call.Denied++
		}
		if e.Time.Before(call.First) {
			call.First = e.Time
		}
		if e.Region != "" && !slices.Contains(call.Regions, e.Region) {
			call.Regions = append(call.Regions, e.Region)
			slices.Sort(call.Regions)
		}
		if f, ok := k.GlobalEndpointFact(e.Host); ok {
			call.GlobalEndpoint = f.Host
		}
	}
	for _, name := range slices.Sorted(maps.Keys(direct)) {
		if static[name] {
			c.Confirmed = append(c.Confirmed, *direct[name])
		} else {
			c.Gaps = append(c.Gaps, *direct[name])
		}
	}
	for _, name := range slices.Sorted(maps.Keys(behalf)) {
		c.OnBehalf = append(c.OnBehalf, *behalf[name])
	}
	for _, name := range slices.Sorted(maps.Keys(static)) {
		if direct[name] == nil {
			c.NotSeen = append(c.NotSeen, name)
		}
	}
	// Control-plane gaps matter most.
	slices.SortStableFunc(c.Gaps, func(a, b Call) int {
		return cmp.Compare(order(a.Plane), order(b.Plane))
	})
	return c
}

func order(p kb.Plane) int {
	switch p {
	case kb.Control:
		return 0
	case kb.Unclassified:
		return 1
	case kb.Data:
	}
	return 2
}

// static returns the operations that the graph expects of a role: the calls of
// the compute that assumes it, or else of the paths that name it.
func (c *Comparison) static(g *graph.Graph, role string) map[string]bool {
	out := map[string]bool{}
	id := graph.RoleID(role)
	users := map[string]bool{}
	for _, e := range g.Edges {
		if e.Kind == graph.Assumes && e.To == id {
			users[e.From] = true
		}
	}
	for _, p := range g.Paths() {
		reached := g.Reach(p.ID)
		uses := users[p.ID]
		compute := false
		for _, e := range reached {
			compute = compute || users[e.From] && e.From != p.ID
		}
		if !uses && !compute {
			continue
		}
		c.Paths = append(c.Paths, p.Name)
		for _, e := range reached {
			if n, ok := g.Node(e.To); ok && n.Kind == graph.OperationNode && (!compute || users[e.From]) {
				out[n.Name] = true
			}
		}
	}
	if len(c.Paths) == 0 {
		c.Warnings = append(c.Warnings, "no recovery path uses this role, so every call counts as a gap")
	}
	return out
}

// WriteJSON writes the comparison as JSON.
func (c *Comparison) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(c)
}

// WriteText writes the comparison for people.
func (c *Comparison) WriteText(w io.Writer) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Role %s\nPaths: %s\nEvents: %d\n", c.Role, cmp.Or(strings.Join(c.Paths, ", "), "none"), c.Events)
	section := func(title string, calls []Call) {
		fmt.Fprintf(&b, "\n%s: %d\n", title, len(calls))
		for i := range calls {
			call := &calls[i]
			fmt.Fprintf(&b, "  %-50s %-12s %d calls", call.Name(), call.Plane, call.Count)
			if call.Denied > 0 {
				fmt.Fprintf(&b, ", %d denied", call.Denied)
			}
			if len(call.Regions) > 0 {
				fmt.Fprintf(&b, ", in %s", strings.Join(call.Regions, ", "))
			}
			if call.GlobalEndpoint != "" {
				fmt.Fprintf(&b, ", through the global endpoint %s", call.GlobalEndpoint)
			}
			b.WriteByte('\n')
		}
	}
	section("Analyzer gaps, seen in the logs but not in the graph", c.Gaps)
	section("Confirmed, seen in both", c.Confirmed)
	fmt.Fprintf(&b, "\nIn the graph but not in the logs: %d\n", len(c.NotSeen))
	for _, name := range c.NotSeen {
		fmt.Fprintf(&b, "  %s\n", name)
	}
	section("Made by AWS services for the role", c.OnBehalf)
	if len(c.Unidentified) > 0 {
		fmt.Fprintf(&b, "\nEvents that are not in the operation map: %d\n", len(c.Unidentified))
		for _, name := range slices.Sorted(maps.Keys(c.Unidentified)) {
			fmt.Fprintf(&b, "  %s, %d events\n", name, c.Unidentified[name])
		}
	}
	b.WriteString("\nCloudTrail does not record data events, such as dynamodb:PutItem, unless the trail is set up for them.\n")
	for _, warning := range c.Warnings {
		fmt.Fprintf(&b, "warning: %s\n", warning)
	}
	_, err := io.WriteString(w, b.String())
	return err
}
