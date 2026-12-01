package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// rootWith returns the real root command plus a "probe" command whose body
// behaves as given.
func rootWith(body func() error) *cobra.Command {
	root := NewRootCommand()
	root.AddCommand(&cobra.Command{
		Use:  "probe",
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error { return body() },
	})
	return root
}

func TestRunExitCodes(t *testing.T) {
	ok := func() error { return nil }
	fails := func(err error) func() error { return func() error { return err } }

	tests := []struct {
		name   string
		body   func() error
		args   []string
		want   int
		stderr string
	}{
		{"no arguments prints help", ok, nil, 0, ""},
		{"help", ok, []string{"--help"}, 0, ""},
		{"version", ok, []string{"--version"}, 0, ""},
		{"success", ok, []string{"probe"}, 0, ""},
		{"unknown command", ok, []string{"bogus"}, 64, "unknown command"},
		{"unknown flag", ok, []string{"--bogus"}, 64, "unknown flag"},
		{"unknown flag on a command", ok, []string{"probe", "--bogus"}, 64, "unknown flag"},
		{"extra argument", ok, []string{"probe", "extra"}, 64, "ssc --help"},
		{"bad log level", ok, []string{"probe", "--log-level", "loud"}, 64, "log level"},
		{"bad log format", ok, []string{"probe", "--log-format", "xml"}, 64, "log format"},
		{"findings", fails(&ExitError{Code: ExitFindings, Err: errors.New("f")}), []string{"probe"}, 1, "ssc: f"},
		{"drill failed", fails(&ExitError{Code: ExitDrillFailed}), []string{"probe"}, 2, "exit code 2"},
		{"wrapped config error", fails(fmt.Errorf("load: %w", &ExitError{Code: ExitConfig, Err: errors.New("c")})), []string{"probe"}, 3, "load: c"},
		{"plain error is internal", fails(errors.New("disk full")), []string{"probe"}, 70, "disk full"},
		{"panic is internal", func() error { panic("boom") }, []string{"probe"}, 70, "internal error: boom"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			got := Run(context.Background(), rootWith(tt.body), tt.args, &stdout, &stderr)
			if got != tt.want {
				t.Errorf("exit code = %d, want %d; stderr: %s", got, tt.want, stderr.String())
			}
			if !strings.Contains(stderr.String(), tt.stderr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr.String(), tt.stderr)
			}
			if tt.want == 0 && stderr.Len() > 0 {
				t.Errorf("unexpected stderr: %s", stderr.String())
			}
		})
	}
}

func TestVersionOutput(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := Run(context.Background(), NewRootCommand(), []string{"--version"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit code = %d, stderr: %s", code, stderr.String())
	}
	if want := "ssc version " + Version + "\n"; stdout.String() != want {
		t.Errorf("stdout = %q, want %q", stdout.String(), want)
	}
}

func TestExitErrorUnwraps(t *testing.T) {
	inner := errors.New("inner")
	if err := error(&ExitError{Code: ExitConfig, Err: inner}); !errors.Is(err, inner) {
		t.Error("ExitError does not unwrap to its cause")
	}
}
