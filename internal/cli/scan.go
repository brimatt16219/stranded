package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/brimatt16219/stranded/internal/config"
	"github.com/brimatt16219/stranded/internal/history"
	"github.com/brimatt16219/stranded/internal/rego"
	"github.com/brimatt16219/stranded/internal/report"
	"github.com/brimatt16219/stranded/internal/rules"
	"github.com/brimatt16219/stranded/internal/scan"
	"github.com/brimatt16219/stranded/internal/severity"
)

// findings scans and evaluates every rule, built in and custom.
func findings(ctx context.Context, configFile, plan, failOn string) (*report.Report, *scan.Result, error) {
	s, err := scan.Run(scan.Options{ConfigFile: configFile, Plan: plan})
	if err != nil {
		if scan.IsInput(err) {
			return nil, nil, &ExitError{Code: ExitConfig, Err: err}
		}
		return nil, nil, err
	}
	limit := s.Config.FailOn
	if failOn != "" {
		if limit, err = severity.Parse(failOn); err != nil {
			return nil, nil, &ExitError{Code: ExitUsage, Err: err}
		}
	}
	drills, warnings, err := history.Load(s.Config.Dir)
	if err != nil {
		return nil, nil, err
	}
	custom, err := rego.Evaluate(ctx, s.Config, s.Graph)
	if err != nil {
		return nil, nil, &ExitError{Code: ExitConfig, Err: err}
	}
	res := rules.Evaluate(&rules.Input{Graph: s.Graph, KB: s.KB, Config: s.Config, Drills: drills, Now: time.Now(), Custom: custom})
	return report.New(Version, s.KB.Version, configFile, limit, res, append(s.Warnings, warnings...)), s, nil
}

func newScanCommand() *cobra.Command {
	var configFile, plan, formats, out, failOn, baseline string
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Find control-plane dependencies on recovery paths",
		Long: "scan builds the dependency graph, runs all rules and reports the findings.\n" +
			"It reads local files only and never calls AWS.\n\n" +
			"With one format the report goes to standard output, or to the file named by\n" +
			"--out. With several formats --out names a directory, which gets one file per\n" +
			"format: ssc-report.txt, .json, .sarif and .md.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			list := strings.Split(formats, ",")
			for i, f := range list {
				list[i] = strings.TrimSpace(f)
				if !slices.Contains(report.Formats, list[i]) {
					return &ExitError{Code: ExitUsage, Err: fmt.Errorf("unknown format %q: use %s", f, strings.Join(report.Formats, ", "))}
				}
			}
			if len(list) > 1 && out == "" {
				return &ExitError{Code: ExitUsage, Err: fmt.Errorf("several formats need --out to name a directory")}
			}
			r, _, err := findings(cmd.Context(), configFile, plan, failOn)
			if err != nil {
				return err
			}
			if baseline != "" {
				data, err := os.ReadFile(baseline) //nolint:gosec // The user names the file.
				if err == nil {
					err = r.Compare(data)
				}
				if err != nil {
					return &ExitError{Code: ExitUsage, Err: err}
				}
			}
			switch {
			case len(list) > 1:
				if err := os.MkdirAll(out, 0o750); err != nil {
					return err
				}
				for _, f := range list {
					name := filepath.Join(out, "ssc-report."+report.Extension(f))
					if err := writeFile(name, func(w io.Writer) error { return r.Write(w, f) }); err != nil {
						return err
					}
				}
			case out != "":
				if err := writeFile(out, func(w io.Writer) error { return r.Write(w, list[0]) }); err != nil {
					return err
				}
			default:
				if err := r.Write(cmd.OutOrStdout(), list[0]); err != nil {
					return err
				}
			}
			if r.Failed {
				s := r.Summary
				return &ExitError{Code: ExitFindings, Err: fmt.Errorf("%d errors and %d warnings, with the fail level %s", s.Errors, s.Warnings, r.FailOn)}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&configFile, "config", config.FileName, "configuration file")
	cmd.Flags().StringVar(&plan, "plan", "", "Terraform plan, from terraform show -json")
	cmd.Flags().StringVar(&formats, "format", "text", "output formats, separated by commas: "+strings.Join(report.Formats, ", "))
	cmd.Flags().StringVar(&out, "out", "", "output file, or directory for several formats")
	cmd.Flags().StringVar(&baseline, "baseline", "", "earlier JSON report: findings that it lacks are marked as new")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "lowest severity that fails the scan: info, warning or error (default from the configuration)")
	return cmd
}

func newExplainCommand() *cobra.Command {
	var configFile, plan string
	cmd := &cobra.Command{
		Use:   "explain <rule or finding ID>",
		Short: "Explain a rule or a finding, with sources and fixes",
		Long: "explain describes a rule, such as SSC001. With the ID of a finding, such as\n" +
			"SSC001-14485b2e, it scans again and describes that finding.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id := strings.ToUpper(args[0])
			ruleID, _, isFinding := strings.Cut(id, "-")
			var b strings.Builder
			if isFinding {
				r, _, err := findings(cmd.Context(), configFile, plan, "")
				if err != nil {
					return err
				}
				i := slices.IndexFunc(r.Findings, func(f rules.Finding) bool { return strings.EqualFold(f.ID, id) })
				if i < 0 {
					return &ExitError{Code: ExitUsage, Err: fmt.Errorf("the scan has no finding %s", args[0])}
				}
				one := *r
				one.Findings, one.Warnings, one.Failed = r.Findings[i:i+1], nil, false
				one.Summary = report.Summary{}
				var text strings.Builder
				if err := one.Write(&text, "text"); err != nil {
					return err
				}
				// The totals of a single finding say nothing.
				body, _, _ := strings.Cut(text.String(), "\n0 errors")
				b.WriteString(body + "\n\n")
			}
			rule, ok := rules.ByID(ruleID)
			if !ok {
				if isFinding {
					_, err := io.WriteString(cmd.OutOrStdout(), b.String()+ruleID+" is a custom rule, which has no entry in the catalog.\n")
					return err
				}
				return &ExitError{Code: ExitUsage, Err: fmt.Errorf("there is no rule %s: the catalog has SSC000 to SSC012", args[0])}
			}
			k, err := loadKB("")
			if err != nil {
				return err
			}
			fmt.Fprintf(&b, "%s  %s  (default severity: %s)\n\n", rule.ID, rule.Name, rule.Severity)
			fmt.Fprintf(&b, "Fires when:\n  %s\n\nFix:\n  %s\n\nViolates the rule:\n  %s\n\nDoes not:\n  %s\n", rule.Summary, rule.Fix, rule.Example, rule.Better)
			if len(rule.Sources) > 0 {
				b.WriteString("\nAWS sources:\n")
				for _, sid := range rule.Sources {
					s := k.Sources[sid]
					fmt.Fprintf(&b, "  %s\n  %s (retrieved %s)\n", s.Title, s.URL, s.Retrieved)
				}
			}
			fmt.Fprintf(&b, "\nMore: %srules/%s/\n", report.DocsURL, strings.ToLower(rule.ID))
			_, err = io.WriteString(cmd.OutOrStdout(), b.String())
			return err
		},
	}
	cmd.Flags().StringVar(&configFile, "config", config.FileName, "configuration file, for finding IDs")
	cmd.Flags().StringVar(&plan, "plan", "", "Terraform plan, for finding IDs")
	return cmd
}
