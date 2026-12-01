package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/brimatt16219/stranded/internal/config"
	"github.com/brimatt16219/stranded/internal/kb"
)

func newInitCommand() *cobra.Command {
	var dir string
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Write a starter " + config.FileName + " for a repository",
		Long: "init looks for Terraform, CloudFormation, CDK and GitHub Actions files and\n" +
			"writes a starter " + config.FileName + ". It never replaces an existing file.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runInit(cmd, dir)
		},
	}
	cmd.Flags().StringVar(&dir, "dir", ".", "root directory of the repository")
	return cmd
}

func runInit(cmd *cobra.Command, dir string) (err error) {
	k, err := kb.Load()
	if err != nil {
		return err
	}
	info, err := os.Stat(dir)
	if err != nil {
		return &ExitError{Code: ExitUsage, Err: err}
	}
	if !info.IsDir() {
		return &ExitError{Code: ExitUsage, Err: fmt.Errorf("%s is not a directory", dir)}
	}
	found, err := config.Detect(os.DirFS(dir))
	if err != nil {
		return err
	}
	content, err := config.Starter(found, k.Version)
	if err != nil {
		return err
	}
	file := filepath.Join(dir, config.FileName)
	if err := writeNew(file, content); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return &ExitError{Code: ExitConfig, Err: fmt.Errorf("%s already exists and was not changed", file)}
		}
		return err
	}

	for _, w := range found.Warnings {
		if _, err := fmt.Fprintln(cmd.ErrOrStderr(), "warning:", w); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(),
		"wrote %s\nfound: %d Terraform directories, %d CloudFormation templates, %d CDK apps, %d workflows\n"+
			"next: declare your recovery paths in it (%d candidates are listed there)\n",
		file, len(found.Inputs.Terraform), len(found.Inputs.CloudFormation), len(found.Inputs.CDK), len(found.Workflows), len(found.Candidates))
	return err
}

// writeNew creates a file. It fails if the name exists, even as a link. If
// writing fails, it removes the incomplete file.
func writeNew(file string, content []byte) (err error) {
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644) //nolint:gosec // The file is meant to be committed and read by others.
	if err != nil {
		return err
	}
	_, err = f.Write(content)
	err = errors.Join(err, f.Close())
	if err != nil {
		err = errors.Join(err, os.Remove(file))
	}
	return err
}
