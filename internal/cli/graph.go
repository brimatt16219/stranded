package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/brimatt16219/stranded/internal/config"
	"github.com/brimatt16219/stranded/internal/graph"
	"github.com/brimatt16219/stranded/internal/kb"
	"github.com/brimatt16219/stranded/internal/opmap"
)

func newGraphCommand() *cobra.Command {
	var configFile, out, format string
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
			g, err := buildGraph(configFile)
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
	cmd.Flags().StringVar(&out, "out", "", "output file, replaced if it exists (default standard output)")
	cmd.Flags().StringVar(&format, "format", "", "output format: mermaid or json")
	return cmd
}

// buildGraph loads the configuration and builds the graph it describes.
func buildGraph(configFile string) (*graph.Graph, error) {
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
	return b.Build()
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
