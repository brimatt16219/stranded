package cli

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCloudTrail(t *testing.T) {
	const role = "arn:aws:iam::123456789012:role/ops/failover"
	file := scanRepo(t, "aws route53 change-resource-record-sets --hosted-zone-id x\n", "")
	logs := filepath.Join("..", "analyze", "cloudtrail", "testdata")
	tests := []struct {
		name string
		args []string
		code int
		want string
	}{
		{"text", []string{"--logs", logs, "--role", role}, 0, "Analyzer gaps"},
		{"json", []string{"--logs", logs, "--role", role, "--format", "json", "--since", "2026-01-01"}, 0, `"gaps"`},
		{"window without events", []string{"--logs", logs, "--role", role, "--since", "2030-01-01"}, 0, "nothing was verified"},
		{"no logs", []string{"--role", role}, 64, ""},
		{"role name", []string{"--logs", logs, "--role", "failover"}, 64, ""},
		{"bad time", []string{"--logs", logs, "--role", role, "--since", "soon"}, 64, ""},
		{"bad end", []string{"--logs", logs, "--role", role, "--until", "-3h"}, 64, ""},
		{"bad format", []string{"--logs", logs, "--role", role, "--format", "csv"}, 64, ""},
		{"missing logs", []string{"--logs", "none", "--role", role}, 3, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr := runCLI(t, append([]string{"cloudtrail", "--config", file}, tt.args...)...)
			if code != tt.code || !strings.Contains(stdout, tt.want) {
				t.Errorf("code = %d, stdout = %q, stderr = %q", code, stdout, stderr)
			}
		})
	}
}

func TestParseTime(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	for text, want := range map[string]time.Time{
		"":                     {},
		"2026-12-01":           time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		"2026-12-01T10:00:00Z": time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
		"7d":                   now.AddDate(0, 0, -7),
		"36h":                  now.Add(-36 * time.Hour),
	} {
		if got, err := parseTime(text, now); err != nil || !got.Equal(want) {
			t.Errorf("%q = %v, %v", text, got, err)
		}
	}
}
