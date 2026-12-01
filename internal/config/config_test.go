package config

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brimatt16219/stranded/internal/severity"
)

const full = `minimum_kb_version: 2026.11.30
fail_on: error
operating_regions: [us-east-1]
inputs:
  terraform: [infra]
  cloudformation: [cfn/app.yaml]
  cdk: [cdk]
  code: ["."]
recovery_paths:
  - name: regional-failover
    triggers: ["alarm: api-5xx-high"]
    runs:
      - lambda: failover-orchestrator
        code: services/failover
      - stepfunction: drain-and-promote
      - runbook: Failover-Runbook
      - module: module.failover.module.dns
      - workflow: .github/workflows/emergency-deploy.yml
      - script: ops/promote-replica.sh
    roles: ["arn:aws:iam::123456789012:role/failover"]
    operating_regions: [us-east-1, us-west-2]
  - name: zonal
    runs: [{lambda: shift}]
sandbox_accounts: [012345678901, "123456789012"]
severity_overrides: {SSC004: error, ACME001: info}
suppressions:
  - rule: SSC004
    path: regional-failover
    target: ops/promote-replica.sh
    justification: Standby capacity is approved for the next quarter.
    expires: 2027-03-31
rego_dirs: [policies]
`

func TestParse(t *testing.T) {
	c, err := Parse([]byte(full))
	if err != nil {
		t.Fatal(err)
	}
	p, ok := c.Path("regional-failover")
	if !ok {
		t.Fatal("path not found")
	}
	want := []struct {
		kind   Kind
		target string
	}{
		{Lambda, "failover-orchestrator"},
		{StepFunction, "drain-and-promote"},
		{Runbook, "Failover-Runbook"},
		{Module, "module.failover.module.dns"},
		{Workflow, ".github/workflows/emergency-deploy.yml"},
		{Script, "ops/promote-replica.sh"},
	}
	if len(p.Runs) != len(want) {
		t.Fatalf("runs = %+v", p.Runs)
	}
	for i, w := range want {
		if kind, target := p.Runs[i].Target(); kind != w.kind || target != w.target {
			t.Errorf("run %d = %s %s, want %s %s", i, kind, target, w.kind, w.target)
		}
	}
	if got := c.Regions(p); !slices.Equal(got, []string{"us-east-1", "us-west-2"}) {
		t.Errorf("regions = %v", got)
	}
	zonal, ok := c.Path("zonal")
	if !ok || !slices.Equal(c.Regions(zonal), []string{"us-east-1"}) {
		t.Errorf("zonal does not inherit regions: %+v", zonal)
	}
	// An unquoted account ID with a leading zero must not become a number.
	if !slices.Equal(c.SandboxAccounts, []string{"012345678901", "123456789012"}) {
		t.Errorf("sandbox accounts = %v", c.SandboxAccounts)
	}
	if c.SeverityOverride["SSC004"] != severity.Error {
		t.Errorf("overrides = %v", c.SeverityOverride)
	}
	if _, ok := c.Path("none"); ok {
		t.Error("found a path that does not exist")
	}
}

func TestDefaults(t *testing.T) {
	c, err := Parse([]byte("recovery_paths: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.FailOn != severity.Warning {
		t.Errorf("fail_on = %s", c.FailOn)
	}
	if len(c.SandboxAccounts) != 0 {
		t.Errorf("sandbox accounts = %v, want none by default", c.SandboxAccounts)
	}
}

func TestParseRejects(t *testing.T) {
	replace := func(old, replacement string) string {
		if !strings.Contains(full, old) {
			t.Fatalf("configuration does not contain %q", old)
		}
		return strings.Replace(full, old, replacement, 1)
	}
	tests := []struct{ name, data, want string }{
		{"empty", "", "empty"},
		{"only a comment", "# nothing\n", "empty"},
		{"not a mapping", "- a\n", "cannot unmarshal"},
		{"two documents", full + "---\na: b\n", "single YAML document"},
		{"too large", "#" + strings.Repeat("a", maxSize), "larger than"},
		{"misspelled field", replace("sandbox_accounts", "sandbox_account"), "not found in type"},
		{"duplicate field", full + "fail_on: info\n", "already defined"},
		{"kb version", replace("2026.11.30", "latest"), "is not a date"},
		{"fail_on", replace("fail_on: error", "fail_on: never"), "fail_on: unknown severity"},
		{"region", replace("[us-east-1, us-west-2]", "[us-east-1, oregon]"), "is not a region"},
		{"duplicate region", replace("[us-east-1, us-west-2]", "[us-east-1, us-east-1]"), "listed twice"},
		{"no region", "recovery_paths: [{name: a, runs: [{lambda: x}]}]", "needs operating_regions"},
		{"path name", replace("name: zonal", "name: Zonal Shift"), "lower-case words"},
		{"no path name", replace("name: zonal", "name: \"\""), "lower-case words"},
		{"duplicate path", replace("name: zonal", "name: regional-failover"), "used twice"},
		{"blank trigger", replace(`"alarm: api-5xx-high"`, `" "`), "is blank"},
		{"no runs", replace("[{lambda: shift}]", "[]"), "runs: is empty"},
		{"empty run", replace("[{lambda: shift}]", "[{}]"), "exactly one of"},
		{"two kinds", replace("{lambda: shift}", "{lambda: shift, script: a.sh}"), "exactly one of"},
		{"duplicate run", replace("[{lambda: shift}]", "[{lambda: shift}, {lambda: shift, code: a}]"), "listed twice"},
		{"spaces", replace("{lambda: shift}", "{lambda: \"shift \"}"), "starts or ends with a space"},
		{"module", replace("module.failover.module.dns", "failover"), "not a module address"},
		{"workflow type", replace("emergency-deploy.yml", "emergency-deploy.sh"), "not a .yml or .yaml file"},
		{"code on a script", replace("- script: ops/promote-replica.sh", "- {script: a.sh, code: b}"), "only a lambda has code"},
		{"role", replace("arn:aws:iam::123456789012:role/failover", "failover"), "not an IAM role ARN"},
		{"wildcard role", replace("role/failover", "role/*"), "not an IAM role ARN"},
		{"wildcard account", replace("012345678901, ", "\"*\", "), "not a 12-digit account ID"},
		{"short account", replace("012345678901", "12345678901"), "not a 12-digit account ID"},
		{"duplicate account", replace("012345678901", "123456789012"), "listed twice"},
		{"parent directory", replace("ops/promote-replica.sh\n    roles", "../ops/x.sh\n    roles"), "inside the directory"},
		{"hidden parent directory", replace("terraform: [infra]", "terraform: [infra/../../x]"), "inside the directory"},
		{"absolute path", replace("terraform: [infra]", "terraform: [/etc]"), "inside the directory"},
		{"empty path", replace("terraform: [infra]", "terraform: [\"\"]"), "inside the directory"},
		{"backslash", replace("terraform: [infra]", `terraform: ['a\b']`), "forward slashes"},
		{"colon", replace("terraform: [infra]", "terraform: [\"c:infra\"]"), "not every system"},
		{"control character", replace("terraform: [infra]", "terraform: [\"a\\nb\"]"), "not every system"},
		{"unclean path", replace("terraform: [infra]", "terraform: [./infra/]"), `as "infra"`},
		{"duplicate path entry", replace("terraform: [infra]", "terraform: [infra, infra]"), "listed twice"},
		{"rego path", replace("rego_dirs: [policies]", "rego_dirs: [../p]"), "inside the directory"},
		{"rule zero", replace("{SSC004", "{SSC000"), "is not a rule"},
		{"rule too high", replace("{SSC004", "{SSC013"), "is not a rule"},
		{"rule in lower case", replace("{SSC004", "{ssc004"), "is not a rule"},
		{"rule turned off", replace("SSC004: error", "SSC004: off"), "unknown severity"},
		{"suppressed rule", replace("rule: SSC004", "rule: SSC4"), "is not a rule"},
		{"suppression of every rule", replace("rule: SSC004", "rule: \"*\""), "is not a rule"},
		{"suppressed path", replace("path: regional-failover", "path: other"), "no recovery path"},
		{"suppression without path", replace("    path: regional-failover\n", ""), "no recovery path"},
		{"no justification", replace("    justification: Standby capacity is approved for the next quarter.\n", ""), "say why"},
		{"blank justification", replace("Standby capacity is approved for the next quarter.", "\""+strings.Repeat(" ", 40)+"\""), "say why"},
		{"short justification", replace("Standby capacity is approved for the next quarter.", "ok"), "say why"},
		{"expiry", replace("2027-03-31", "soon"), "is not a date"},
	}
	if _, err := Parse([]byte(full)); err != nil {
		t.Fatalf("the base is invalid: %v", err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.data))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestEveryProblemIsReported(t *testing.T) {
	_, err := Parse([]byte("fail_on: never\noperating_regions: [x]\nsandbox_accounts: [y]\n"))
	if err == nil {
		t.Fatal("no error")
	}
	for _, want := range []string{"fail_on", "operating_regions[0]", "sandbox_accounts[0]"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %s", err, want)
		}
	}
}

func TestSuppression(t *testing.T) {
	whole := Suppression{Rule: "SSC004", Path: "p"}
	one := Suppression{Rule: "SSC004", Path: "p", Target: "a.sh"}
	tests := []struct {
		name               string
		s                  Suppression
		rule, path, target string
		want               bool
	}{
		{"whole path", whole, "SSC004", "p", "a.sh", true},
		{"same target", one, "SSC004", "p", "a.sh", true},
		{"other target", one, "SSC004", "p", "b.sh", false},
		{"no target in the finding", one, "SSC004", "p", "", false},
		{"other rule", whole, "SSC001", "p", "a.sh", false},
		{"other path", whole, "SSC004", "q", "a.sh", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.s.Matches(tt.rule, tt.path, tt.target); got != tt.want {
				t.Errorf("Matches = %v", got)
			}
		})
	}
}

func TestSuppressionExpiry(t *testing.T) {
	s := Suppression{Expires: "2027-03-31"}
	last := time.Date(2027, 3, 31, 23, 59, 59, 0, time.UTC)
	if s.Expired(last) {
		t.Error("expired during its last day")
	}
	if !s.Expired(last.Add(time.Second)) {
		t.Error("still applies on the next day")
	}
	// The same moment must give the same answer in every time zone.
	if s.Expired(last.In(time.FixedZone("east", 14*3600))) {
		t.Error("the time zone changed the answer")
	}
	if (&Suppression{}).Expired(last) {
		t.Error("a suppression without a date expired")
	}
}

func TestCheckKB(t *testing.T) {
	c := &Config{MinimumKBVersion: "2026.11.30"}
	for version, ok := range map[string]bool{"2026.11.30": true, "2027.01.01": true, "2026.11.29": false, "2025.12.31": false} {
		if err := c.CheckKB(version); (err == nil) != ok {
			t.Errorf("CheckKB(%s) = %v", version, err)
		}
	}
	if err := (&Config{}).CheckKB("2020.01.01"); err != nil {
		t.Errorf("no minimum, but %v", err)
	}
}

// repo creates the files that the full configuration names.
func repo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, d := range []string{"infra", "cfn", "cdk", "services/failover", "policies", ".github/workflows", "ops"} {
		if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(d)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"cfn/app.yaml", ".github/workflows/emergency-deploy.yml", "ops/promote-replica.sh"} {
		write(t, filepath.Join(dir, filepath.FromSlash(f)), "x")
	}
	write(t, filepath.Join(dir, FileName), full)
	return dir
}

func write(t *testing.T, file, content string) {
	t.Helper()
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoad(t *testing.T) {
	dir := repo(t)
	c, err := Load(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if c.Dir != dir {
		t.Errorf("dir = %q, want %q", c.Dir, dir)
	}
}

func TestLoadRejects(t *testing.T) {
	t.Run("missing configuration", func(t *testing.T) {
		if _, err := Load(filepath.Join(t.TempDir(), FileName)); !os.IsNotExist(err) {
			t.Errorf("error = %v", err)
		}
	})
	t.Run("invalid configuration", func(t *testing.T) {
		file := filepath.Join(t.TempDir(), FileName)
		write(t, file, "fail_on: never\n")
		if _, err := Load(file); err == nil || !strings.Contains(err.Error(), file) {
			t.Errorf("error = %v, want it to name the file", err)
		}
	})
	for _, name := range []string{"infra", "cdk", "policies", "services/failover", "ops/promote-replica.sh", "cfn/app.yaml", ".github/workflows/emergency-deploy.yml"} {
		t.Run("missing "+name, func(t *testing.T) {
			dir := repo(t)
			if err := os.Remove(filepath.Join(dir, filepath.FromSlash(name))); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(filepath.Join(dir, FileName)); err == nil {
				t.Error("loaded although a file is missing")
			}
		})
	}
	t.Run("file instead of directory", func(t *testing.T) {
		dir := repo(t)
		if err := os.Remove(filepath.Join(dir, "infra")); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(dir, "infra"), "x")
		if _, err := Load(filepath.Join(dir, FileName)); err == nil || !strings.Contains(err.Error(), "is not a directory") {
			t.Errorf("error = %v", err)
		}
	})
	t.Run("directory instead of file", func(t *testing.T) {
		dir := repo(t)
		script := filepath.Join(dir, "ops", "promote-replica.sh")
		if err := os.Remove(script); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(script, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(filepath.Join(dir, FileName)); err == nil || !strings.Contains(err.Error(), "is a directory") {
			t.Errorf("error = %v", err)
		}
	})
}

// FuzzParse checks that no input panics, and that every accepted
// configuration survives being written and read again.
func FuzzParse(f *testing.F) {
	f.Add([]byte(full))
	f.Add([]byte("recovery_paths: []\n"))
	f.Add([]byte("recovery_paths: [{name: a, runs: [{lambda: &x y}, {script: *x}]}]\noperating_regions: [us-east-1]\n"))
	f.Add([]byte("a: &a [*a]\n"))
	f.Add([]byte("suppressions: [null]\nseverity_overrides: {SSC001: ~}\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := Parse(data)
		if err != nil {
			return
		}
		first, err := marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		again, err := Parse(first)
		if err != nil {
			t.Fatalf("accepted, but refused after writing: %v\n%s", err, first)
		}
		second, err := marshal(again)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(first, second) {
			t.Errorf("changed by writing:\n%s\n%s", first, second)
		}
	})
}
