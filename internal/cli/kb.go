package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/brimatt16219/stranded/internal/kb"
	"github.com/brimatt16219/stranded/internal/opmap"
)

func newKBCommand() *cobra.Command {
	var dir string
	cmd := &cobra.Command{
		Use:   "kb",
		Short: "Browse and check the knowledge base",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}
	cmd.PersistentFlags().StringVar(&dir, "dir", "", "read the knowledge base from this directory instead of the one built into ssc")
	cmd.AddCommand(newKBListCommand(&dir), newKBCheckCommand(&dir))
	return cmd
}

func loadKB(dir string) (*kb.KB, error) {
	if dir == "" {
		return kb.Load()
	}
	operations, err := opmap.Load()
	if err != nil {
		return nil, err
	}
	return kb.LoadFS(os.DirFS(dir), operations)
}

func newKBCheckCommand(dir *string) *cobra.Command {
	return &cobra.Command{
		Use:   "check",
		Short: "Validate the facts and their citations",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			k, err := loadKB(*dir)
			if err != nil {
				problems := kb.Problems(err)
				for _, p := range problems {
					if _, err := fmt.Fprintln(cmd.OutOrStdout(), p); err != nil {
						return err
					}
				}
				return &ExitError{Code: ExitConfig, Err: fmt.Errorf("the knowledge base has %d problem(s)", len(problems))}
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "knowledge base %s is valid: %d facts, %d sources\n", k.Version, len(k.Facts), len(k.Sources))
			return err
		},
	}
}

func newKBListCommand(dir *string) *cobra.Command {
	var kind, service, format string
	kinds := make([]string, len(kb.Kinds))
	for i, k := range kb.Kinds {
		kinds[i] = string(k)
	}
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the facts with their sources",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if kind != "" && !slices.Contains(kinds, kind) {
				return &ExitError{Code: ExitUsage, Err: fmt.Errorf("unknown kind %q: use %s", kind, strings.Join(kinds, ", "))}
			}
			if format != "text" && format != "json" {
				return &ExitError{Code: ExitUsage, Err: fmt.Errorf("unknown format %q: use text or json", format)}
			}
			id, err := serviceID(service)
			if err != nil {
				return err
			}
			k, err := loadKB(*dir)
			if err != nil {
				return &ExitError{Code: ExitConfig, Err: err}
			}
			facts := slices.DeleteFunc(slices.Clone(k.Facts), func(f *kb.Fact) bool {
				return (kind != "" && string(f.Kind) != kind) || (id != "" && !slices.Contains(f.Services, id))
			})
			if format == "json" {
				return writeFactsJSON(cmd.OutOrStdout(), k, facts)
			}
			return writeFactsText(cmd.OutOrStdout(), k, facts)
		},
	}
	cmd.Flags().StringVar(&kind, "kind", "", "only this kind: "+strings.Join(kinds, ", "))
	cmd.Flags().StringVar(&service, "service", "", "only this service, by SDK ID or client name, for example route53")
	cmd.Flags().StringVar(&format, "format", "text", "output format: text or json")
	return cmd
}

// serviceID turns any client name into the SDK ID that facts use.
func serviceID(name string) (string, error) {
	if name == "" {
		return "", nil
	}
	operations, err := opmap.Load()
	if err != nil {
		return "", err
	}
	s, ok := operations.Service(name)
	if !ok {
		return "", &ExitError{Code: ExitUsage, Err: fmt.Errorf("unknown service %q", name)}
	}
	return s.ID, nil
}

func writeFactsJSON(w io.Writer, k *kb.KB, facts []*kb.Fact) error {
	type fact struct {
		*kb.Fact
		Sources []kb.Source `json:"sources"`
	}
	out := struct {
		Version   string `json:"version"`
		Partition string `json:"partition"`
		Facts     []fact `json:"facts"`
	}{k.Version, k.Partition, make([]fact, 0, len(facts))}
	for _, f := range facts {
		out.Facts = append(out.Facts, fact{f, k.SourcesOf(f)})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(out)
}

func writeFactsText(w io.Writer, k *kb.KB, facts []*kb.Fact) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Knowledge base %s, %d fact(s)\n", k.Version, len(facts))
	for _, f := range facts {
		fmt.Fprintf(&b, "\n%s (%s)\n  %s\n", f.ID, f.Kind, f.Summary)
		line := func(label string, values ...string) {
			if text := strings.Join(values, ", "); text != "" {
				fmt.Fprintf(&b, "  %s: %s\n", label, text)
			}
		}
		line("Services", f.Services...)
		line("Operations", f.Operations...)
		if f.Interpreted {
			line("Note", "AWS describes these operations in words or under other names. The operation names are our reading.")
		}
		line("No SDK equivalent", f.Unmodeled...)
		line("Plane", string(f.Plane))
		line("Regions", f.Regions...)
		line("Depends on", f.DependsOn)
		line("Host", f.Host)
		line("Regional host", f.RegionalHost)
		if f.When != "" {
			line("Only when", k.Conditions[f.When].Description)
		}
		for _, s := range k.SourcesOf(f) {
			line("Source", fmt.Sprintf("%s, %s (retrieved %s)", s.Title, s.URL, s.Retrieved))
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}
