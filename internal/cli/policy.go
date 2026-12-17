package cli

import (
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/brimatt16219/stranded/internal/config"
	"github.com/brimatt16219/stranded/internal/policy"
)

func newPolicyCommand() *cobra.Command {
	var configFile, plan, compute, out string
	cmd := &cobra.Command{
		Use:   "policy <recovery path>",
		Short: "Generate a least-privilege policy for a recovery role",
		Long: "policy writes an IAM policy that allows the calls which the dependency graph\n" +
			"has for a recovery path, and nothing else. Calls that need an unsafe control\n" +
			"plane are left out. Notes on standard error name them, and everything else to\n" +
			"check before you use the policy. It reads local files only.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			s, err := buildGraph(cmd.ErrOrStderr(), configFile, plan)
			if err != nil {
				return err
			}
			p, notes, err := policy.Generate(s.Graph, s.KB, args[0], compute)
			if err != nil {
				return &ExitError{Code: ExitUsage, Err: err}
			}
			for _, note := range notes {
				if _, err := fmt.Fprintln(cmd.ErrOrStderr(), "note:", note); err != nil {
					return err
				}
			}
			if len(p.Statement) == 0 {
				// IAM does not accept a policy without statements.
				return &ExitError{Code: ExitConfig, Err: fmt.Errorf("the graph has no call of %s that a policy could allow", args[0])}
			}
			text, err := p.JSON()
			if err != nil {
				return err
			}
			write := func(w io.Writer) error { _, err := io.WriteString(w, text); return err }
			if out != "" {
				return writeFile(out, write)
			}
			return write(cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVar(&configFile, "config", config.FileName, "configuration file")
	cmd.Flags().StringVar(&plan, "plan", "", "Terraform plan, from terraform show -json")
	cmd.Flags().StringVar(&compute, "for", "", "only what one part of the path calls, such as lambda:failover")
	cmd.Flags().StringVar(&out, "out", "", "output file")
	return cmd
}
