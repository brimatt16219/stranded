package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPolicy(t *testing.T) {
	demo := filepath.Join("..", "..", "demo", "fixed.ssc.yaml")
	code, stdout, stderr := runCLI(t, "policy", "regional-failover", "--config", demo, "--for", "lambda:failover-orchestrator")
	if code != 0 || !json.Valid([]byte(stdout)) || !strings.Contains(stdout, "dynamodb:PutItem") || !strings.Contains(stdout, "cloudwatch:PutMetricData") {
		t.Errorf("code = %d, stdout = %s, stderr = %s", code, stdout, stderr)
	}
	out := filepath.Join(t.TempDir(), "policy.json")
	if code, stdout, _ := runCLI(t, "policy", "regional-failover", "--config", demo, "--out", out); code != 0 || stdout != "" {
		t.Errorf("with --out: code = %d, stdout = %s", code, stdout)
	}
	if data, err := os.ReadFile(out); err != nil || !json.Valid(data) {
		t.Errorf("file = %s, %v", data, err)
	}
	broken := filepath.Join("..", "..", "demo", "broken.ssc.yaml")
	if _, stdout, stderr := runCLI(t, "policy", "regional-failover", "--config", broken); strings.Contains(stdout, "route53:") || !strings.Contains(stderr, "left out: Route 53") {
		t.Errorf("broken: stdout = %s, stderr = %s", stdout, stderr)
	}
	if code, _, _ := runCLI(t, "policy", "nope", "--config", demo); code != 64 {
		t.Errorf("unknown path: code = %d", code)
	}
	empty := filepath.Join(t.TempDir(), "ssc.yaml")
	if err := os.WriteFile(empty, []byte("operating_regions: [us-west-2]\nrecovery_paths: [{name: p, runs: [{lambda: f}]}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, stdout, _ := runCLI(t, "policy", "p", "--config", empty); code != 3 || stdout != "" {
		t.Errorf("path without calls: code = %d, stdout = %s", code, stdout)
	}
}
