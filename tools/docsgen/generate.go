package main

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/brimatt16219/stranded/internal/cli"
	"github.com/brimatt16219/stranded/internal/kb"
	"github.com/brimatt16219/stranded/internal/report"
	"github.com/brimatt16219/stranded/internal/rules"
	"github.com/brimatt16219/stranded/internal/scan"
)

// guides names the guide that helps with a rule.
var guides = map[string][2]string{
	"SSC002": {"Fail over DNS without editing it", "/guides/dns-failover/"},
	"SSC003": {"Use regional STS endpoints", "/guides/regional-sts/"},
	"SSC004": {"Static stability", "/concepts/static-stability/"},
	"SSC006": {"Replicate what recovery needs", "/guides/replication/"},
	"SSC010": {"Replicate what recovery needs", "/guides/replication/"},
	"SSC012": {"Run drills safely", "/guides/drills/"},
}

func link(s kb.Source) string {
	return fmt.Sprintf("[%s](%s), retrieved %s", s.Title, s.URL, s.Retrieved)
}

func fence(text string) string { return "```\n" + strings.TrimSpace(text) + "\n```\n" }

func rulePages(k *kb.KB) []*Page {
	const edit = "internal/rules/catalog.go"
	index := &Page{Path: "rules/", Title: "Rules", Description: "Every rule that ssc checks, with its default severity.", Edit: edit}
	var b strings.Builder
	b.WriteString("Each rule looks at the calls and resources that a [recovery path](/concepts/recovery-paths/) reaches. Change a severity with `severity_overrides`, or accept a finding with `suppressions` and a written reason. Both are in the [configuration](/reference/configuration/).\n\n| Rule | Name | Severity |\n| --- | --- | --- |\n")
	pages := []*Page{index}
	for _, r := range rules.Catalog {
		at := "rules/" + strings.ToLower(r.ID) + "/"
		fmt.Fprintf(&b, "| [%s](/%s) | %s | %s |\n", r.ID, at, r.Name, r.Severity)
		var p strings.Builder
		fmt.Fprintf(&p, "Default severity: **%s**\n\n## Violates the rule\n\n%s\n## Does not\n\n%s\n## How to fix it\n\n%s\n", r.Severity, fence(r.Example), fence(r.Better), r.Fix)
		if g, ok := guides[r.ID]; ok {
			fmt.Fprintf(&p, "\nSee also: [%s](%s).\n", g[0], g[1])
		}
		if len(r.Sources) > 0 {
			p.WriteString("\n## AWS sources\n\n")
			for _, id := range r.Sources {
				fmt.Fprintf(&p, "- %s\n", link(k.Sources[id]))
			}
		}
		pages = append(pages, &Page{Path: at, Title: r.ID + ": " + r.Name, Description: r.Summary, Source: p.String(), Edit: edit})
	}
	b.WriteString("\nYou can add rules of your own in Rego. See [custom rules](/reference/custom-rules/).\n")
	index.Source = b.String()
	return pages
}

// kinds describes the kinds of facts for the knowledge base page.
var kinds = map[kb.Kind][2]string{
	kb.GlobalService:  {"Global services", "These services work in every region, but changing them needs a control plane in one region."},
	kb.GloballyScoped: {"Operations that reach into another region", "The service is regional, but these operations depend on a control plane elsewhere."},
	kb.DNSDependent:   {"Services that provision through Route 53", "Creating, updating or deleting their resources needs the Route 53 control plane. AWS says that its list is not complete."},
	kb.GlobalEndpoint: {"Global endpoints", "These host names have no region in them. They are served, or can be served, from one region."},
	kb.SingleRegion:   {"Services in one region", "These services are not offered anywhere else, so recovery in another region cannot rely on them."},
	kb.PlaneOnly:      {"Planes of other operations", "AWS names the plane of these operations."},
	kb.Capacity:       {"Operations that add capacity", "They need a regional control plane at the moment when everyone else needs it too."},
}

func kbPage(k *kb.KB) *Page {
	var b strings.Builder
	fmt.Fprintf(&b, "This is version **%s** of the knowledge base, for the partition `%s`. It has %d facts from %d AWS documents. An operation that no fact covers is *unclassified*. `ssc` never guesses.\n\nTo read the same data on the command line, use `ssc kb list`.\n", k.Version, k.Partition, len(k.Facts), len(k.Sources))
	for _, kind := range kb.Kinds {
		fmt.Fprintf(&b, "\n## %s\n\n%s\n\n| Service | Plane and region | Operations | What to know, and who says so |\n| --- | --- | --- | --- |\n", kinds[kind][0], kinds[kind][1])
		for _, f := range k.Facts {
			if f.Kind == kind {
				b.WriteString(factRow(k, f))
			}
		}
	}
	b.WriteString("\n## Sources\n\n")
	ids := make([]string, 0, len(k.Sources))
	for id := range k.Sources {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		fmt.Fprintf(&b, "- %s\n", link(k.Sources[id]))
	}
	fmt.Fprintf(&b, "\nThe IAM actions of operations come from %s.\n", link(k.Sources[k.Authorization.Source]))
	return &Page{Path: "kb/", Title: "Knowledge base", Description: "Where the control planes of AWS services are, with an AWS source for every fact.", Source: b.String(), Edit: "kb/aws"}
}

func factRow(k *kb.KB, f *kb.Fact) string {
	operations := "all"
	if len(f.Operations) > 0 {
		operations = "`" + strings.Join(f.Operations, "`, `") + "`"
	}
	about := f.Summary
	if f.When != "" {
		about += " Applies if: " + k.Conditions[f.When].Description
	}
	if f.Interpreted {
		about += " (The choice of operations is ours.)"
	}
	if f.Host != "" {
		about += " Host: `" + f.Host + "`."
	}
	where := string(f.Plane)
	if len(f.Regions) > 0 {
		where = strings.TrimSpace(where + " in " + strings.Join(f.Regions, ", "))
	}
	if where == "" {
		where = "not stated"
	}
	services := strings.Join(f.Services, ", ")
	if services == "" {
		services = "not specific"
	}
	sources := make([]string, 0, len(f.Sources))
	for _, id := range f.Sources {
		sources = append(sources, link(k.Sources[id]))
	}
	cell := func(text string) string { return strings.ReplaceAll(text, "|", "\\|") }
	return fmt.Sprintf("| %s | %s | %s | %s Source: %s. |\n", cell(services), where, cell(operations), cell(about), cell(strings.Join(sources, "; ")))
}

func cliPage() *Page {
	var b strings.Builder
	b.WriteString("Reports go to standard output and logs to standard error.\n\n## Exit codes\n\n| Code | Meaning |\n| --- | --- |\n| 0 | No findings at or above the fail level |\n| 1 | Findings at or above the fail level |\n| 2 | A blackout drill failed |\n| 3 | Configuration error, or a drill was refused |\n| 64 | Wrong usage |\n| 70 | Internal error |\n")
	var walk func(c *cobra.Command)
	walk = func(c *cobra.Command) {
		if c.Name() != "help" && c.Name() != "completion" {
			about := c.Long
			if about == "" {
				about = c.Short + "."
			}
			fmt.Fprintf(&b, "\n## %s\n\n%s\n\n", c.CommandPath(), about)
			if c.Runnable() && c.HasParent() {
				b.WriteString(fence(c.UseLine()))
			}
			c.InitDefaultHelpFlag()
			if flags := c.NonInheritedFlags().FlagUsages(); strings.TrimSpace(flags) != "" {
				b.WriteString("\nFlags:\n\n```\n" + strings.TrimRight(flags, "\n ") + "\n```\n")
			}
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(cli.NewRootCommand())
	return &Page{Path: "reference/cli/", Title: "Command line", Description: "Every command and flag of ssc, and its exit codes.", Source: b.String(), Edit: "internal/cli"}
}

// demoScan scans the broken demo and returns the start and the end of its real
// text report.
func demoScan(ctx context.Context, repo string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	s, err := scan.Run(scan.Options{ConfigFile: filepath.Join(repo, "demo", "broken.ssc.yaml"), Plan: filepath.Join(repo, "demo", "plans", "broken.json")})
	if err != nil {
		return "", err
	}
	res := rules.Evaluate(&rules.Input{Graph: s.Graph, KB: s.KB, Config: s.Config, Now: time.Now()})
	var b strings.Builder
	if err := report.New(cli.Version, s.KB.Version, "broken.ssc.yaml", s.Config.FailOn, res, s.Warnings).Write(&b, "text"); err != nil {
		return "", err
	}
	blocks := strings.Split(strings.TrimSpace(b.String()), "\n\n")
	if len(blocks) < 4 {
		return "", fmt.Errorf("the report of the demo is too short:\n%s", b.String())
	}
	return strings.Join([]string{blocks[0], blocks[1], fmt.Sprintf("  ... %d more findings ...", len(res.Findings)-1), blocks[len(blocks)-1]}, "\n\n"), nil
}
