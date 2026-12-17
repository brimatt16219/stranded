// Package cli builds the ssc command tree and maps errors to exit codes.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"runtime/debug"

	"github.com/spf13/cobra"

	"github.com/brimatt16219/stranded/internal/logging"
)

// Version is the ssc version. Release builds set it with -ldflags -X.
var Version = "0.1.0-dev"

// NewRootCommand returns the ssc command tree.
func NewRootCommand() *cobra.Command {
	var level, format string

	root := &cobra.Command{
		Use:   "ssc",
		Short: "Find control-plane dependencies on recovery paths",
		Long: "ssc finds the places where failover or recovery depends on a cloud control\n" +
			"plane that may be down during the outage it is recovering from.",
		Version:       Version,
		Args:          cobra.NoArgs,
		SilenceErrors: true,
		SilenceUsage:  true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			logger, err := logging.New(cmd.ErrOrStderr(), level, format)
			if err != nil {
				return &ExitError{Code: ExitUsage, Err: err}
			}
			slog.SetDefault(logger)
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}
	root.CompletionOptions.DisableDefaultCmd = true
	root.PersistentFlags().StringVar(&level, "log-level", "warn", "log level: debug, info, warn or error")
	root.PersistentFlags().StringVar(&format, "log-format", "text", "log format: text or json")
	root.AddCommand(newCloudTrailCommand(), newDrillCommand(), newExplainCommand(), newGraphCommand(), newInitCommand(), newKBCommand(), newPolicyCommand(), newScanCommand())
	return root
}

// Run executes root with args and returns the process exit code. It reports
// every error on stderr and converts a panic on the calling goroutine to
// ExitInternal, because the Go runtime would otherwise exit with 2, which
// means a failed drill.
func Run(ctx context.Context, root *cobra.Command, args []string, stdout, stderr io.Writer) (code int) {
	defer func() {
		if p := recover(); p != nil {
			printError(stderr, fmt.Errorf("internal error: %v\n%s", p, debug.Stack()))
			code = int(ExitInternal)
		}
	}()

	markRunErrors(root)
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)

	err := root.ExecuteContext(ctx)
	if err == nil {
		return int(ExitOK)
	}
	result := codeOf(err)
	printError(stderr, err)
	if result == ExitUsage {
		printError(stderr, errors.New("run 'ssc --help' for usage"))
	}
	return int(result)
}

// printError writes err to w. If even stderr cannot be written to, there is
// nowhere left to report that, and the exit code still carries the failure.
func printError(w io.Writer, err error) {
	if _, writeErr := fmt.Fprintf(w, "ssc: %v\n", err); writeErr != nil {
		slog.Error("cannot write to stderr", "error", writeErr)
	}
}

// markRunErrors gives ExitInternal to errors from command bodies that do not
// choose a code themselves, so they are never mistaken for usage errors.
func markRunErrors(cmd *cobra.Command) {
	if run := cmd.RunE; run != nil {
		cmd.RunE = func(c *cobra.Command, args []string) error {
			err := run(c, args)
			if err == nil {
				return nil
			}
			if _, ok := errors.AsType[*ExitError](err); ok {
				return err
			}
			return &ExitError{Code: ExitInternal, Err: err}
		}
	}
	for _, child := range cmd.Commands() {
		markRunErrors(child)
	}
}
