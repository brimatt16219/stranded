package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// scanRepo is a repository with one script on a recovery path.
func scanRepo(t *testing.T, script, extra string) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"ssc.yaml": "operating_regions: [us-east-1, us-west-2]\nrecovery_paths: [{name: failover, runs: [{script: run.sh}]}]\n" + extra,
		"run.sh":   script,
	}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, "ssc.yaml")
}

func TestScanExitCodes(t *testing.T) {
	broken, clean := "aws iam create-role --role-name x\n", "aws cloudwatch put-metric-data --namespace f\n"
	tests := []struct {
		name, script, extra string
		args                []string
		want                int
	}{
		{"findings", broken, "", nil, 1},
		{"clean, apart from the missing drill", clean, "", nil, 0},
		{"info fails if asked", clean, "", []string{"--fail-on", "info"}, 1},
		{"fail level from the configuration", clean, "fail_on: info\n", nil, 1},
		{"flag wins over the configuration", broken, "fail_on: info\n", []string{"--fail-on", "error"}, 1},
		{"suppressed", broken, "suppressions: [{rule: SSC001, path: failover, justification: The role is created until the standby exists.}]\n", nil, 0},
		{"bad fail level", clean, "", []string{"--fail-on", "never"}, 64},
		{"bad format", clean, "", []string{"--format", "xml"}, 64},
		{"several formats without a directory", clean, "", []string{"--format", "json,sarif"}, 64},
		{"bad configuration", clean, "nope: 1\n", nil, 3},
		{"missing rego directory", clean, "rego_dirs: [none]\n", nil, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file := scanRepo(t, tt.script, tt.extra)
			code, stdout, stderr := runCLI(t, append([]string{"scan", "--config", file}, tt.args...)...)
			if code != tt.want {
				t.Errorf("code = %d, want %d\nstdout: %s\nstderr: %s", code, tt.want, stdout, stderr)
			}
			if tt.want == 1 && !strings.Contains(stderr, "fail level") {
				t.Errorf("stderr = %q", stderr)
			}
		})
	}
}

func TestScanOutputs(t *testing.T) {
	file := scanRepo(t, "aws iam create-role --role-name x\n", "")
	code, stdout, _ := runCLI(t, "scan", "--config", file, "--format", "json")
	var doc struct {
		Failed   bool
		Findings []struct{ ID, Rule string }
	}
	if err := json.Unmarshal([]byte(stdout), &doc); err != nil || code != 1 || !doc.Failed || len(doc.Findings) != 2 {
		t.Fatalf("code %d, error %v, output %s", code, err, stdout)
	}
	out := filepath.Join(t.TempDir(), "reports")
	if code, _, stderr := runCLI(t, "scan", "--config", file, "--format", "text, json,sarif,md", "--out", out); code != 1 {
		t.Fatalf("code = %d, stderr = %q", code, stderr)
	}
	for _, name := range []string{"ssc-report.txt", "ssc-report.json", "ssc-report.sarif", "ssc-report.md"} {
		if info, err := os.Stat(filepath.Join(out, name)); err != nil || info.Size() == 0 {
			t.Errorf("%s: %v", name, err)
		}
	}
	single := filepath.Join(t.TempDir(), "one.sarif")
	if code, stdout, _ := runCLI(t, "scan", "--config", file, "--format", "sarif", "--out", single); code != 1 || stdout != "" {
		t.Errorf("code = %d, stdout = %q", code, stdout)
	}
	if data, err := os.ReadFile(single); err != nil || !strings.Contains(string(data), `"version": "2.1.0"`) {
		t.Errorf("sarif file: %v", err)
	}

	// A passing drill in the history removes SSC012.
	record := filepath.Join(filepath.Dir(file), ".ssc", "drills")
	if err := os.MkdirAll(record, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(record, "a.json"), []byte(`{"path":"failover","passed":true,"finished":"`+time.Now().Add(-24*time.Hour).UTC().Format(time.RFC3339)+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(file), "run.sh"), []byte("echo nothing\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ = runCLI(t, "scan", "--config", file, "--fail-on", "info")
	if code != 0 || !strings.Contains(stdout, "0 errors, 0 warnings, 0 info") {
		t.Errorf("code = %d, stdout = %s", code, stdout)
	}
}

func TestExplain(t *testing.T) {
	code, stdout, stderr := runCLI(t, "explain", "ssc002")
	if code != 0 || !strings.Contains(stdout, "DNS edit for failover") || !strings.Contains(stdout, "https://docs.aws.amazon.com/") || !strings.Contains(stdout, "retrieved") {
		t.Errorf("code %d, stdout %q, stderr %q", code, stdout, stderr)
	}
	for _, args := range [][]string{{"explain"}, {"explain", "SSC999"}, {"explain", "nonsense"}, {"explain", "a", "b"}} {
		if code, _, _ := runCLI(t, args...); code != 64 {
			t.Errorf("%v: code = %d, want 64", args, code)
		}
	}
	file := scanRepo(t, "aws iam create-role --role-name x\n", "")
	_, report, _ := runCLI(t, "scan", "--config", file, "--format", "json")
	var doc struct{ Findings []struct{ ID, Rule string } }
	if err := json.Unmarshal([]byte(report), &doc); err != nil {
		t.Fatal(err)
	}
	for _, f := range doc.Findings {
		code, stdout, stderr := runCLI(t, "explain", strings.ToLower(f.ID), "--config", file)
		if code != 0 || !strings.Contains(stdout, f.ID) || !strings.Contains(stdout, "Fires when:") {
			t.Errorf("%s: code %d, stdout %q, stderr %q", f.ID, code, stdout, stderr)
		}
	}
	if code, _, _ := runCLI(t, "explain", "SSC001-00000000", "--config", file); code != 64 {
		t.Errorf("unknown finding: code = %d", code)
	}
	if code, _, _ := runCLI(t, "explain", "SSC001-00000000", "--config", filepath.Join(t.TempDir(), "none.yaml")); code != 3 {
		t.Errorf("missing configuration: code = %d", code)
	}
}
