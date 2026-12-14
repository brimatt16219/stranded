package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/brimatt16219/stranded/internal/config"
	"github.com/brimatt16219/stranded/internal/scan"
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
			r, err := buildGraph(cmd.ErrOrStderr(), configFile, plan)
			if err != nil {
				return err
			}
			g := r.Graph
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

// buildGraph scans what the configuration names. It reports gaps on stderr.
func buildGraph(stderr io.Writer, configFile, plan string) (*scan.Result, error) {
	r, err := scan.Run(scan.Options{ConfigFile: configFile, Plan: plan})
	if err != nil {
		if scan.IsInput(err) {
			return nil, &ExitError{Code: ExitConfig, Err: err}
		}
		return nil, err
	}
	for _, w := range r.Warnings {
		if _, err := fmt.Fprintln(stderr, "warning:", w); err != nil {
			return nil, err
		}
	}
	return r, nil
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
