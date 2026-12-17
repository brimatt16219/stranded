// Package config reads ssc.yaml.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/brimatt16219/stranded/internal/severity"
)

// FileName is the default name of the configuration file.
const FileName = "ssc.yaml"

// maxSize limits the configuration file. Real files are a few kilobytes. The
// YAML decoder compares every pair of keys in a mapping, so a large file could
// take minutes.
const maxSize = 64 << 10

// Config is the content of ssc.yaml. Every file path in it is relative to the
// directory of the file and uses forward slashes.
type Config struct {
	// MinimumKBVersion is the oldest acceptable knowledge base.
	MinimumKBVersion string `yaml:"minimum_kb_version,omitempty"`
	// FailOn is the lowest severity that makes a scan fail.
	FailOn severity.Severity `yaml:"fail_on,omitempty"`
	// OperatingRegions applies to paths that do not list their own.
	OperatingRegions []string                     `yaml:"operating_regions,omitempty"`
	Inputs           Inputs                       `yaml:"inputs,omitempty"`
	RecoveryPaths    []RecoveryPath               `yaml:"recovery_paths,omitempty"`
	SandboxAccounts  []string                     `yaml:"sandbox_accounts,omitempty"`
	SeverityOverride map[string]severity.Severity `yaml:"severity_overrides,omitempty"`
	Suppressions     []Suppression                `yaml:"suppressions,omitempty"`
	// RegoDirs holds directories with custom rules.
	RegoDirs []string `yaml:"rego_dirs,omitempty"`

	// Dir is the directory that paths are relative to.
	Dir string `yaml:"-"`
}

// Inputs says what to analyze.
type Inputs struct {
	// Terraform lists directories with HCL files.
	Terraform []string `yaml:"terraform,omitempty"`
	// CloudFormation lists template files.
	CloudFormation []string `yaml:"cloudformation,omitempty"`
	// CDK lists directories with a cdk.json.
	CDK []string `yaml:"cdk,omitempty"`
	// Code lists directories to search for tagged recovery code.
	Code []string `yaml:"code,omitempty"`
}

// RecoveryPath is something that runs to restore service.
type RecoveryPath struct {
	Name             string   `yaml:"name"`
	Triggers         []string `yaml:"triggers,omitempty"`
	Runs             []Run    `yaml:"runs"`
	Roles            []string `yaml:"roles,omitempty"`
	OperatingRegions []string `yaml:"operating_regions,omitempty"`
	Drill            *Drill   `yaml:"drill,omitempty"`
}

// Run is one thing a recovery path runs. Exactly one kind is set.
type Run struct {
	// Lambda is a Terraform or CloudFormation resource, or a function name.
	Lambda string `yaml:"lambda,omitempty"`
	// StepFunction is a resource or a state machine name.
	StepFunction string `yaml:"stepfunction,omitempty"`
	// Runbook is a resource or the name of a Systems Manager automation.
	Runbook string `yaml:"runbook,omitempty"`
	// Module is the address of a Terraform module, such as module.failover.
	Module string `yaml:"module,omitempty"`
	// Workflow is the path of a GitHub Actions workflow.
	Workflow string `yaml:"workflow,omitempty"`
	// Script is the path of a script.
	Script string `yaml:"script,omitempty"`

	// Code is the directory of the source code of a Lambda function.
	Code string `yaml:"code,omitempty"`
}

// Kind says what a Run is.
type Kind string

// Kinds of runs.
const (
	Lambda       Kind = "lambda"
	StepFunction Kind = "stepfunction"
	Runbook      Kind = "runbook"
	Module       Kind = "module"
	Workflow     Kind = "workflow"
	Script       Kind = "script"
)

// set returns every kind that is set. A valid Run has one.
func (r *Run) set() (kinds []Kind, target string) {
	for _, field := range []struct {
		kind  Kind
		value string
	}{
		{Lambda, r.Lambda},
		{StepFunction, r.StepFunction},
		{Runbook, r.Runbook},
		{Module, r.Module},
		{Workflow, r.Workflow},
		{Script, r.Script},
	} {
		if field.value != "" {
			kinds = append(kinds, field.kind)
			target = field.value
		}
	}
	return kinds, target
}

// Target returns the kind of a valid Run and what it names.
func (r *Run) Target() (kind Kind, target string) {
	kinds, target := r.set()
	if len(kinds) != 1 {
		return "", ""
	}
	return kinds[0], target
}

// Suppression accepts findings, with a written reason.
type Suppression struct {
	Rule string `yaml:"rule"`
	// Path is the name of a recovery path.
	Path string `yaml:"path"`
	// Target is a file or a resource address. Without it, the suppression
	// covers every finding of the rule on the path.
	Target        string `yaml:"target,omitempty"`
	Justification string `yaml:"justification"`
	// Expires is the last day the suppression applies, as YYYY-MM-DD.
	Expires string `yaml:"expires,omitempty"`
}

// Matches reports whether the suppression names a finding, expired or not.
func (s *Suppression) Matches(rule, path, target string) bool {
	return s.Rule == rule && s.Path == path && (s.Target == "" || s.Target == target)
}

// Expired reports whether the suppression no longer applies on the day of now,
// in UTC. An expired suppression suppresses nothing.
func (s *Suppression) Expired(now time.Time) bool {
	// Validated dates have a fixed width, so they compare as text.
	return s.Expires != "" && now.UTC().Format(time.DateOnly) > s.Expires
}

// Regions returns the operating regions of a path.
func (c *Config) Regions(p *RecoveryPath) []string {
	if len(p.OperatingRegions) > 0 {
		return p.OperatingRegions
	}
	return c.OperatingRegions
}

// Path returns the recovery path with a name.
func (c *Config) Path(name string) (*RecoveryPath, bool) {
	for i := range c.RecoveryPaths {
		if c.RecoveryPaths[i].Name == name {
			return &c.RecoveryPaths[i], true
		}
	}
	return nil, false
}

// CheckKB fails if the knowledge base is older than the configuration allows.
func (c *Config) CheckKB(version string) error {
	// Versions are validated dates of fixed width, so they compare as text.
	if c.MinimumKBVersion > version {
		return fmt.Errorf("knowledge base %s is older than minimum_kb_version %s: update ssc", version, c.MinimumKBVersion)
	}
	return nil
}

// Load reads and validates a configuration file, and checks that the files it
// names exist. The error lists every problem.
func Load(file string) (c *Config, err error) {
	f, err := os.Open(file) //nolint:gosec // The user chooses the configuration file.
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()

	data, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil {
		return nil, err
	}
	c, err = Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	c.Dir = filepath.Dir(file)
	if err := c.checkFiles(); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return c, nil
}

// Parse reads and validates a configuration without looking at other files.
func Parse(data []byte) (*Config, error) {
	if len(data) > maxSize {
		return nil, fmt.Errorf("larger than %d bytes", maxSize)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	c := &Config{}
	if err := dec.Decode(c); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the file is empty")
		}
		return nil, err
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("want a single YAML document")
	}
	if c.FailOn == "" {
		c.FailOn = severity.Warning
	}
	if problems := c.validate(); len(problems) > 0 {
		return nil, errors.Join(problems...)
	}
	return c, nil
}
