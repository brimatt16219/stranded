package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/brimatt16219/stranded/internal/analyze/terraform"
	"github.com/brimatt16219/stranded/internal/config"
	"github.com/brimatt16219/stranded/internal/graph"
	"github.com/brimatt16219/stranded/internal/infra"
	"github.com/brimatt16219/stranded/internal/kb"
	"github.com/brimatt16219/stranded/internal/opmap"
)

func newGraphCommand() *cobra.Command {
	var configFile, plan, out, format string
	cmd := &cobra.Command{
		Use:   "graph",
		Short: "Export the dependency graph",
		Long: "graph writes the dependency graph as Mermaid or JSON. It reads local files only.\n" +
			"Without --format, the name of the output file decides: .json is JSON and anything\n" +
			"else is Mermaid.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if format == "" {
				format = "mermaid"
				if filepath.Ext(out) == ".json" {
					format = "json"
				}
			}
			if format != "mermaid" && format != "json" {
				return &ExitError{Code: ExitUsage, Err: fmt.Errorf("unknown format %q: use mermaid or json", format)}
			}
			g, err := buildGraph(cmd.ErrOrStderr(), configFile, plan)
			if err != nil {
				return err
			}
			write := g.WriteMermaid
			if format == "json" {
				write = g.WriteJSON
			}
			if out == "" {
				return write(cmd.OutOrStdout())
			}
			return writeFile(out, write)
		},
	}
	cmd.Flags().StringVar(&configFile, "config", config.FileName, "configuration file")
	cmd.Flags().StringVar(&plan, "plan", "", "Terraform plan, from terraform show -json")
	cmd.Flags().StringVar(&out, "out", "", "output file, replaced if it exists (default standard output)")
	cmd.Flags().StringVar(&format, "format", "", "output format: mermaid or json")
	return cmd
}

// buildGraph loads the configuration and what it names, and builds the graph.
// It reports gaps on stderr.
func buildGraph(stderr io.Writer, configFile, plan string) (*graph.Graph, error) {
	c, err := config.Load(configFile)
	if err != nil {
		return nil, &ExitError{Code: ExitConfig, Err: err}
	}
	k, err := kb.Load()
	if err != nil {
		return nil, err
	}
	if err := c.CheckKB(k.Version); err != nil {
		return nil, &ExitError{Code: ExitConfig, Err: err}
	}
	operations, err := opmap.Load()
	if err != nil {
		return nil, err
	}
	b := graph.NewBuilder(k, operations)
	b.Config(c)
	m, err := loadTerraform(c, plan)
	if err != nil {
		return nil, &ExitError{Code: ExitConfig, Err: err}
	}
	if m != nil {
		for _, w := range append(m.Warnings, infra.Link(b, c, m)...) {
			if _, err := fmt.Fprintln(stderr, "warning:", w); err != nil {
				return nil, err
			}
		}
	}
	return b.Build()
}

// loadTerraform reads the plan, if there is one, and the HCL directories of
// the configuration. A plan has the values, and HCL adds places and the
// references through locals that plans leave out.
func loadTerraform(c *config.Config, plan string) (m *infra.Model, err error) {
	if plan != "" {
		if m, err = terraform.LoadPlan(plan); err != nil {
			return nil, err
		}
	}
	if len(c.Inputs.Terraform) == 0 {
		return m, nil
	}
	root, err := os.OpenRoot(c.Dir)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	if m != nil {
		for _, dir := range c.Inputs.Terraform {
			h, err := terraform.LoadHCL(root.FS(), dir)
			if err != nil {
				return nil, err
			}
			m.Merge(h)
		}
		return m, nil
	}
	return hclOnly(root, c.Inputs.Terraform)
}

// hclOnly reads directories without a plan. Two of them cannot declare the same
// address, because references to it would be ambiguous.
func hclOnly(root *os.Root, dirs []string) (*infra.Model, error) {
	all := &infra.Model{}
	seen := map[string]string{}
	for _, dir := range dirs {
		h, err := terraform.LoadHCL(root.FS(), dir)
		if err != nil {
			return nil, err
		}
		for _, w := range h.Warnings {
			all.Warn(w)
		}
		for _, r := range h.Resources {
			if other, taken := seen[r.Address]; taken {
				return nil, fmt.Errorf("%s is declared in both %s and %s: analyze one at a time or use a plan", r.Address, other, dir)
			}
			seen[r.Address] = dir
			all.Resources = append(all.Resources, r)
		}
	}
	return all, nil
}

// writeFile writes a file through a temporary one, so that a failure leaves
// an existing file as it was.
func writeFile(name string, write func(io.Writer) error) (err error) {
	f, err := os.CreateTemp(filepath.Dir(name), ".ssc-*")
	if err != nil {
		return err
	}
	// Temporary files are private, but exports are meant to be shared.
	err = errors.Join(write(f), f.Chmod(0o644), f.Close())
	if err == nil {
		err = os.Rename(f.Name(), name)
	}
	if err != nil {
		return errors.Join(err, os.Remove(f.Name()))
	}
	return nil
}
