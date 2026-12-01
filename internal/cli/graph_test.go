package cli

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const graphConfig = "operating_regions: [us-east-1]\nrecovery_paths:\n- {name: failover, runs: [{lambda: f}], roles: [\"arn:aws:iam::123456789012:role/r\"]}\n"

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "ssc.yaml")
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestGraphFormats(t *testing.T) {
	file := writeConfig(t, graphConfig)
	dir := t.TempDir()
	tests := []struct {
		name, out, format string
		wantJSON          bool
	}{
		{"default", "", "", false},
		{"json to stdout", "", "json", true},
		{"mermaid file", "g.mmd", "", false},
		{"json by name", "g.json", "", true},
		{"format wins over name", "h.json", "mermaid", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := []string{"graph", "--config", file}
			if tt.out != "" {
				args = append(args, "--out", filepath.Join(dir, tt.out))
			}
			if tt.format != "" {
				args = append(args, "--format", tt.format)
			}
			code, stdout, stderr := runCLI(t, args...)
			if code != 0 {
				t.Fatalf("code = %d, stderr = %q", code, stderr)
			}
			content := stdout
			if tt.out != "" {
				if stdout != "" {
					t.Errorf("stdout = %q", stdout)
				}
				data, err := os.ReadFile(filepath.Join(dir, tt.out))
				if err != nil {
					t.Fatal(err)
				}
				content = string(data)
			}
			if got := json.Valid([]byte(content)); got != tt.wantJSON {
				t.Errorf("JSON = %v, want %v: %s", got, tt.wantJSON, content)
			}
			for _, want := range []string{"failover", "role/r"} {
				if !strings.Contains(content, want) {
					t.Errorf("output does not mention %s: %s", want, content)
				}
			}
		})
	}
}

func TestGraphErrors(t *testing.T) {
	good := writeConfig(t, graphConfig)
	tests := []struct {
		name string
		args []string
		want int
	}{
		{"format", []string{"--config", good, "--format", "svg"}, 64},
		{"missing configuration", []string{"--config", filepath.Join(t.TempDir(), "none.yaml")}, 3},
		{"invalid configuration", []string{"--config", writeConfig(t, "nope: 1\n")}, 3},
		{"newer knowledge base needed", []string{"--config", writeConfig(t, "minimum_kb_version: 9999.01.01\n")}, 3},
		{"output directory is missing", []string{"--config", good, "--out", filepath.Join(t.TempDir(), "none", "g.mmd")}, 70},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if code, _, stderr := runCLI(t, append([]string{"graph"}, tt.args...)...); code != tt.want {
				t.Errorf("code = %d, want %d, stderr = %q", code, tt.want, stderr)
			}
		})
	}
}

func TestWriteFileKeepsTheOldFileOnFailure(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "out")
	if err := os.WriteFile(file, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	fail := errors.New("failed")
	err := writeFile(file, func(w io.Writer) error {
		if _, err := io.WriteString(w, "half"); err != nil {
			return err
		}
		return fail
	})
	if !errors.Is(err, fail) {
		t.Errorf("error = %v", err)
	}
	content, err := os.ReadFile(file)
	if err != nil || string(content) != "old" {
		t.Errorf("content = %q, %v", content, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Errorf("temporary file left behind: %v, %v", entries, err)
	}
}

func TestGraphReadsTerraform(t *testing.T) {
	dir := t.TempDir()
	stack := filepath.Join("..", "analyze", "terraform", "testdata")
	if err := os.CopyFS(filepath.Join(dir, "stack"), os.DirFS(filepath.Join(stack, "stack"))); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "ssc.yaml")
	content := "operating_regions: [us-east-1]\ninputs: {terraform: [stack]}\nrecovery_paths: [{name: p, runs: [{lambda: failover}, {lambda: nope}]}]\n"
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	plan := filepath.Join(stack, "plan.json")
	for name, args := range map[string][]string{"hcl": nil, "plan": {"--plan", plan}} {
		t.Run(name, func(t *testing.T) {
			code, stdout, stderr := runCLI(t, append([]string{"graph", "--config", file, "--format", "json"}, args...)...)
			if code != 0 {
				t.Fatalf("code = %d, stderr = %q", code, stderr)
			}
			for _, want := range []string{"resource:aws_kms_key.main", "stack/main.tf"} {
				if !strings.Contains(stdout, want) {
					t.Errorf("graph does not mention %s", want)
				}
			}
			if !strings.Contains(stderr, `lambda "nope"`) {
				t.Errorf("stderr = %q, want a warning", stderr)
			}
		})
	}
	if code, _, _ := runCLI(t, "graph", "--config", file, "--plan", file); code != 3 {
		t.Errorf("invalid plan: code = %d, want 3", code)
	}

	// Two directories with the same addresses cannot be told apart.
	if err := os.CopyFS(filepath.Join(dir, "copy"), os.DirFS(filepath.Join(stack, "stack"))); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(strings.Replace(content, "[stack]", "[stack, copy]", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI(t, "graph", "--config", file)
	if code != 3 || !strings.Contains(stderr, "declared in both") {
		t.Errorf("code = %d, stderr = %q", code, stderr)
	}
}
