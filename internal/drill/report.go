package drill

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/brimatt16219/stranded/internal/graph"
	"github.com/brimatt16219/stranded/internal/history"
	"github.com/brimatt16219/stranded/internal/kb"
)

// Report is the evidence of one drill.
type Report struct {
	Path     string    `json:"path"`
	Passed   bool      `json:"passed"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
	Seconds  float64   `json:"durationSeconds"`
	// Mode is "local" or "sandbox".
	Mode      string   `json:"mode"`
	Account   string   `json:"account"`
	Roles     []string `json:"roles"`
	Version   string   `json:"version"`
	KBVersion string   `json:"knowledgeBaseVersion"`
	Outcome   Outcome  `json:"outcome"`
	Restored  bool     `json:"restored"`
	// Denied lists every refused call. Each one is a hidden dependency.
	Denied []Denied `json:"denied"`
	// Calls counts all calls that were seen.
	Calls int `json:"calls"`
	// NotPredicted are denied calls that static analysis did not find, and
	// NotSeen are calls it found that the policy denies but nobody made.
	NotPredicted []string `json:"notPredicted"`
	NotSeen      []string `json:"notSeen"`
	// Unidentified counts requests whose operation is not known.
	Unidentified int      `json:"unidentified"`
	Policy       *Policy  `json:"policy"`
	Notes        []string `json:"notes"`
}

// Denied summarizes the refusals of one call.
type Denied struct {
	Name      string    `json:"name"`
	Action    string    `json:"action,omitempty"`
	Regions   []string  `json:"regions"`
	Count     int       `json:"count"`
	First     time.Time `json:"first"`
	Predicted bool      `json:"predicted"`
}

// NewReport combines a result with the static graph.
func NewReport(p *Plan, res *Result, g *graph.Graph, k *kb.KB, version string, notes []string) *Report {
	r := &Report{
		Path: p.Path, Passed: res.Outcome.Succeeded && res.Restored, Started: res.Started, Finished: res.Finished,
		Seconds: res.Finished.Sub(res.Started).Round(time.Millisecond).Seconds(), Mode: "sandbox", Account: p.Account, Roles: p.RoleARNs,
		Version: version, KBVersion: k.Version, Outcome: res.Outcome, Restored: res.Restored, Denied: []Denied{}, Calls: len(res.Calls),
		NotPredicted: []string{}, NotSeen: []string{}, Policy: p.Policy, Notes: slices.Clone(notes),
	}
	if r.Calls == 0 {
		// A drill that the role took no part in is no evidence.
		r.Passed = false
		if r.Outcome.Succeeded {
			r.Outcome = Outcome{Detail: "the recovery finished, but no call of the recovery roles was seen, so nothing was tested"}
			if p.Endpoint == "" {
				r.Notes = append(r.Notes, "CloudTrail event history does not contain data-plane calls. If the recovery makes no others, let it call sts:GetCallerIdentity at a regional endpoint, which leaves a trace")
			}
		}
	}
	if p.Endpoint != "" {
		r.Mode = "local"
		r.Notes = append(r.Notes, "local drill: the policy was evaluated by ssc in front of LocalStack, so this does not show that AWS IAM enforces it")
	}

	predicted := predictions(g, k, p)
	index := map[string]int{}
	for i := range res.Calls {
		o := &res.Calls[i]
		if o.Operation == "" && o.Host == "" {
			r.Unidentified++
		}
		if !o.Denied {
			if o.GlobalEndpoint {
				note := fmt.Sprintf("%s went through the global endpoint %s, which IAM cannot deny", o.Name(), o.Host)
				if !slices.Contains(r.Notes, note) {
					r.Notes = append(r.Notes, note)
				}
			}
			continue
		}
		name := o.Name()
		at, ok := index[name]
		if !ok {
			at = len(r.Denied)
			index[name] = at
			_, known := predicted[name]
			if o.GlobalEndpoint {
				known = predicted["connection to "+o.Host]
			}
			r.Denied = append(r.Denied, Denied{Name: name, Action: o.Action, Regions: []string{}, First: o.Time, Predicted: known})
		}
		d := &r.Denied[at]
		d.Count++
		if o.Region != "" && !slices.Contains(d.Regions, o.Region) {
			d.Regions = append(d.Regions, o.Region)
			slices.Sort(d.Regions)
		}
	}
	for i := range r.Denied {
		if !r.Denied[i].Predicted {
			r.NotPredicted = append(r.NotPredicted, r.Denied[i].Name)
		}
	}
	for name, denied := range predicted {
		if _, seen := index[name]; denied && !seen {
			r.NotSeen = append(r.NotSeen, name)
		}
	}
	slices.Sort(r.NotPredicted)
	slices.Sort(r.NotSeen)
	return r
}

// predictions maps the calls that static analysis found on a path to whether
// the blackout denies them.
func predictions(g *graph.Graph, k *kb.KB, p *Plan) map[string]bool {
	out := map[string]bool{}
	for _, e := range g.Reach(graph.PathID(p.Path)) {
		n, ok := g.Node(e.To)
		if !ok || n.Kind != graph.OperationNode {
			continue
		}
		if e.Call.GlobalEndpoint != "" {
			host := e.Call.Endpoint
			if _, after, found := strings.Cut(host, "://"); found {
				host = after
			}
			host, _, _ = strings.Cut(strings.TrimSuffix(host, "/"), ":")
			out["connection to "+host] = true
			continue
		}
		region := cmp.Or(e.Call.Region, p.Region)
		action, ok := k.PrimaryAction(n.Operation.Service, n.Operation.Name)
		denied := ok && p.Policy.Denies(action, region)
		out[n.Name] = out[n.Name] || denied
	}
	return out
}

// Save writes the report as JSON and Markdown to the drill history and returns
// the path of the JSON file.
func (r *Report) Save(configDir string) (string, error) {
	dir := filepath.Join(configDir, history.Dir)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", err
	}
	base := filepath.Join(dir, r.Path+"-"+r.Started.UTC().Format("20060102T150405Z"))
	err = errors.Join(
		os.WriteFile(base+".json", append(data, '\n'), 0o600),
		os.WriteFile(base+".md", []byte(r.Markdown()), 0o600),
	)
	return base + ".json", err
}

// Markdown renders the report for people.
func (r *Report) Markdown() string {
	var b strings.Builder
	result := "FAILED"
	if r.Passed {
		result = "PASSED"
	}
	fmt.Fprintf(&b, "# Blackout drill of %s: %s\n\n", r.Path, result)
	fmt.Fprintf(&b, "| | |\n| --- | --- |\n| Started | %s |\n| Finished | %s |\n| Duration | %.1f s |\n| Mode | %s |\n| Account | %s |\n| Roles | %s |\n| Knowledge base | %s |\n| ssc | %s |\n| Recovery | %s |\n| Blackout removed | %t |\n| Calls seen | %d |\n",
		r.Started.Format(time.RFC3339), r.Finished.Format(time.RFC3339), r.Seconds, r.Mode, r.Account, strings.Join(r.Roles, ", "), r.KBVersion, r.Version, inline(r.Outcome.Detail), r.Restored, r.Calls)
	b.WriteString("\n## Denied calls\n\n")
	if len(r.Denied) == 0 {
		b.WriteString("None. The recovery asked for nothing that the blackout takes away.\n")
	} else {
		b.WriteString("Each one is a dependency that can be missing in a real outage.\n\n| Call | Times | Regions | Found by static analysis |\n| --- | --- | --- | --- |\n")
		for i := range r.Denied {
			d := &r.Denied[i]
			found := "no"
			if d.Predicted {
				found = "yes"
			}
			fmt.Fprintf(&b, "| %s | %d | %s | %s |\n", inline(d.Name), d.Count, strings.Join(d.Regions, ", "), found)
		}
	}
	list := func(title string, items []string) {
		if len(items) > 0 {
			fmt.Fprintf(&b, "\n## %s\n\n", title)
			for _, item := range items {
				fmt.Fprintf(&b, "- %s\n", inline(item))
			}
		}
	}
	list("Found by static analysis, but not attempted", r.NotSeen)
	if r.Unidentified > 0 {
		r := fmt.Sprintf("%d requests could not be identified and were only checked against whole services", r.Unidentified)
		list("Unidentified requests", []string{r})
	}
	list("Notes", r.Notes)
	return b.String()
}

func inline(text string) string {
	return strings.NewReplacer("|", "\\|", "\n", " ", "<", "&lt;", ">", "&gt;").Replace(text)
}
