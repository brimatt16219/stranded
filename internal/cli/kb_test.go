package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func runCLI(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errs bytes.Buffer
	code = Run(t.Context(), NewRootCommand(), args, &out, &errs)
	return code, out.String(), errs.String()
}

func TestKBCheck(t *testing.T) {
	code, stdout, stderr := runCLI(t, "kb", "check")
	if code != 0 || !strings.Contains(stdout, "is valid") {
		t.Errorf("code = %d, stdout = %q, stderr = %q", code, stdout, stderr)
	}
	source := filepath.Join("..", "..", "kb", "aws")
	if code, stdout, stderr = runCLI(t, "kb", "check", "--dir", source); code != 0 {
		t.Errorf("check of the source directory: code = %d, stdout = %q, stderr = %q", code, stdout, stderr)
	}
}

func TestKBCheckReportsEveryProblem(t *testing.T) {
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(filepath.Join("..", "..", "kb", "aws"))); err != nil {
		t.Fatal(err)
	}
	bad := "facts:\n- {id: one, kind: plane, services: [IAM], plane: control, summary: x, sources: []}\n" +
		"- {id: two, kind: plane, services: [Nope], plane: data, summary: x, sources: [planes]}\n"
	if err := os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runCLI(t, "kb", "check", "--dir", dir)
	if code != 3 {
		t.Errorf("code = %d, want 3", code)
	}
	for _, want := range []string{"fact one: no sources", `fact two: service "Nope"`} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout = %q, want %q", stdout, want)
		}
	}
	if !strings.Contains(stderr, "2 problem(s)") {
		t.Errorf("stderr = %q", stderr)
	}
}

func TestKBListFilters(t *testing.T) {
	tests := []struct {
		name          string
		args          []string
		want, without string
	}{
		{"all", nil, "iam-control-plane", "fact(s)\n\n\n"},
		{"kind", []string{"--kind", "global-endpoint"}, "sts-global-endpoint", "iam-control-plane"},
		{"service by client name", []string{"--service", "route53"}, "route53-control-plane", "iam-control-plane"},
		{"both", []string{"--service", "sts", "--kind", "plane"}, "sts-data-plane", "sts-global-endpoint"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr := runCLI(t, append([]string{"kb", "list"}, tt.args...)...)
			if code != 0 {
				t.Fatalf("code = %d, stderr = %q", code, stderr)
			}
			if !strings.Contains(stdout, tt.want) || strings.Contains(stdout, tt.without) {
				t.Errorf("stdout = %q", stdout)
			}
		})
	}
}

func TestKBListJSON(t *testing.T) {
	code, stdout, stderr := runCLI(t, "kb", "list", "--service", "iam", "--format", "json")
	if code != 0 {
		t.Fatalf("code = %d, stderr = %q", code, stderr)
	}
	var out struct {
		Version string
		Facts   []struct {
			ID      string
			Regions []string
			Sources []struct{ URL, Retrieved string }
		}
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatal(err)
	}
	if out.Version == "" || len(out.Facts) != 1 || out.Facts[0].ID != "iam-control-plane" {
		t.Fatalf("output = %+v", out)
	}
	for _, s := range out.Facts[0].Sources {
		if !strings.HasPrefix(s.URL, "https://docs.aws.amazon.com/") || s.Retrieved == "" {
			t.Errorf("source = %+v", s)
		}
	}
}

func TestKBUsageErrors(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want int
	}{
		{"kind", []string{"kb", "list", "--kind", "nope"}, 64},
		{"format", []string{"kb", "list", "--format", "xml"}, 64},
		{"service", []string{"kb", "list", "--service", "nope"}, 64},
		{"unknown subcommand", []string{"kb", "nope"}, 64},
		{"missing directory", []string{"kb", "list", "--dir", filepath.Join(t.TempDir(), "none")}, 3},
		{"help", []string{"kb"}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if code, _, stderr := runCLI(t, tt.args...); code != tt.want {
				t.Errorf("code = %d, want %d, stderr = %q", code, tt.want, stderr)
			}
		})
	}
}
