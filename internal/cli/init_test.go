package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brimatt16219/stranded/internal/config"
)

func TestInit(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "infra"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"infra/main.tf": "", "failover.sh": "", "broken.json": `{"Type":"AWS::S3::Bucket",`} {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, stdout, stderr := runCLI(t, "init", "--dir", dir)
	if code != 0 {
		t.Fatalf("code = %d, stderr = %q", code, stderr)
	}
	if !strings.Contains(stdout, "1 Terraform directories") || !strings.Contains(stdout, "1 candidates") {
		t.Errorf("stdout = %q", stdout)
	}
	if !strings.Contains(stderr, "broken.json") {
		t.Errorf("stderr = %q, want a warning", stderr)
	}
	c, err := config.Load(filepath.Join(dir, config.FileName))
	if err != nil {
		t.Fatalf("the written file does not load: %v", err)
	}
	if len(c.Inputs.Terraform) != 1 || c.Inputs.Terraform[0] != "infra" {
		t.Errorf("inputs = %+v", c.Inputs)
	}
}

func TestInitKeepsAnExistingFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, config.FileName)
	if err := os.WriteFile(file, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI(t, "init", "--dir", dir)
	if code != 3 || !strings.Contains(stderr, "already exists") {
		t.Errorf("code = %d, stderr = %q", code, stderr)
	}
	content, err := os.ReadFile(file)
	if err != nil || string(content) != "mine" {
		t.Errorf("content = %q, %v", content, err)
	}
}

func TestInitUsageErrors(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{file, filepath.Join(t.TempDir(), "none")} {
		if code, _, stderr := runCLI(t, "init", "--dir", dir); code != 64 {
			t.Errorf("init --dir %s: code = %d, stderr = %q", dir, code, stderr)
		}
	}
}
