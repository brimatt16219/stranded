package config

import (
	"strings"
	"testing"
	"time"
)

func TestDrillSettings(t *testing.T) {
	parse := func(drill string) (*Config, error) {
		return Parse([]byte("operating_regions: [us-east-1, us-west-2]\nrecovery_paths: [{name: p, runs: [{lambda: f}], drill: " + drill + "}]\n"))
	}
	for _, drill := range []string{
		"{trigger: {lambda: f, payload: '{}'}, success: {url: 'https://api.example.com/health', alarm: api-ok}, fis_template: EXT1}",
		"{trigger: {command: [./run.sh, x]}, timeout: 90s}",
		"{trigger: {stepfunction: 'arn:aws:states:us-west-2:123456789012:stateMachine:drain'}}",
		"{trigger: {workflow: go.yml, repository: a/b, ref: main}}",
		"{local: {commands: [[a], [b, c]], env: {TABLE: x}}}",
	} {
		if _, err := parse(drill); err != nil {
			t.Errorf("%s: %v", drill, err)
		}
	}
	for drill, want := range map[string]string{
		"{}":                                   "needs a trigger",
		"{trigger: {lambda: f, command: [x]}}": "at most one",
		"{trigger: {stepfunction: drain}}":     "not the ARN",
		"{trigger: {workflow: go.yml}}":        "needs its file name",
		"{trigger: {workflow: ../x.yml, repository: a/b, ref: m}}": "needs its file name",
		"{trigger: {lambda: f, ref: main}}":                        "belong to a workflow",
		"{trigger: {lambda: f}, region: oregon}":                   "not a region",
		"{trigger: {lambda: f}, timeout: 10h}":                     "not a duration",
		"{trigger: {lambda: f}, timeout: fast}":                    "not a duration",
		"{trigger: {lambda: f}, success: {url: 'file:///x'}}":      "not an http",
		"{trigger: {lambda: f}, success: {url: 'https://a:b@x'}}":  "without credentials",
		"{trigger: {command: ['']}}":                               "command is empty",
		"{local: {commands: [[]]}}":                                "command is empty",
		"{local: {commands: [[a]], env: {AWS_PROFILE: x}}}":        "cannot be set",
		"{local: {commands: [[a]], env: {https_proxy: x}}}":        "cannot be set",
		"{trigger: {lambda: f}, tmeout: 5m}":                       "not found in type",
	} {
		if _, err := parse(drill); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error = %v, want %q", drill, err, want)
		}
	}
	c, err := parse("{trigger: {lambda: f}}")
	if err != nil {
		t.Fatal(err)
	}
	p := &c.RecoveryPaths[0]
	if c.DrillRegion(p) != "us-west-2" || p.Drill.Limit() != DefaultDrillTimeout {
		t.Errorf("defaults: %s, %s", c.DrillRegion(p), p.Drill.Limit())
	}
	p.Drill.Region, p.Drill.Timeout = "us-east-1", "5m"
	if c.DrillRegion(p) != "us-east-1" || p.Drill.Limit() != 5*time.Minute {
		t.Errorf("settings: %s, %s", c.DrillRegion(p), p.Drill.Limit())
	}
}
