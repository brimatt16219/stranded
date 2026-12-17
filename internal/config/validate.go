package config

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/brimatt16219/stranded/internal/awsid"
	"github.com/brimatt16219/stranded/internal/severity"
)

// minJustification rejects reasons such as "ok" or "see ticket".
const minJustification = 20

var (
	namePattern    = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	builtInPattern = regexp.MustCompile(`^SSC0(0[0-9]|1[012])$`)
	customPattern  = regexp.MustCompile(`^[A-Z]{2,10}\d{3,5}$`)
	modulePattern  = regexp.MustCompile(`^module\.[A-Za-z_][A-Za-z0-9_-]*(\.module\.[A-Za-z_][A-Za-z0-9_-]*)*$`)
)

type problems []error

func (p *problems) addf(format string, args ...any) {
	*p = append(*p, fmt.Errorf(format, args...))
}

// validate returns every problem, in a stable order.
func (c *Config) validate() []error {
	var p problems
	if c.MinimumKBVersion != "" {
		if _, err := time.Parse("2006.01.02", c.MinimumKBVersion); err != nil {
			p.addf("minimum_kb_version: %q is not a date such as 2026.01.31", c.MinimumKBVersion)
		}
	}
	if _, err := severity.Parse(string(c.FailOn)); err != nil {
		p.addf("fail_on: %w", err)
	}
	p.regions("operating_regions", c.OperatingRegions)
	p.paths("inputs.terraform", c.Inputs.Terraform)
	p.paths("inputs.cloudformation", c.Inputs.CloudFormation)
	p.paths("inputs.cdk", c.Inputs.CDK)
	p.paths("inputs.code", c.Inputs.Code)
	p.paths("rego_dirs", c.RegoDirs)

	names := map[string]bool{}
	for i := range c.RecoveryPaths {
		at := fmt.Sprintf("recovery_paths[%d]", i)
		rp := &c.RecoveryPaths[i]
		if names[rp.Name] {
			p.addf("%s.name: %q is used twice", at, rp.Name)
		}
		names[rp.Name] = true
		p.recoveryPath(at, rp)
		if len(c.Regions(rp)) == 0 {
			p.addf("%s: needs operating_regions, here or at the top level", at)
		}
	}

	for i, id := range c.SandboxAccounts {
		if !awsid.IsAccount(id) {
			p.addf("sandbox_accounts[%d]: %q is not a 12-digit account ID", i, id)
		}
	}
	p.unique("sandbox_accounts", c.SandboxAccounts)

	for _, rule := range slices.Sorted(maps.Keys(c.SeverityOverride)) {
		at := "severity_overrides." + rule
		p.rule(at, rule)
		if _, err := severity.Parse(string(c.SeverityOverride[rule])); err != nil {
			p.addf("%s: %w", at, err)
		}
	}
	for i := range c.Suppressions {
		p.suppression(fmt.Sprintf("suppressions[%d]", i), &c.Suppressions[i], names)
	}
	return p
}

func (p *problems) recoveryPath(at string, rp *RecoveryPath) {
	if !namePattern.MatchString(rp.Name) {
		p.addf("%s.name: %q must be lower-case words joined by hyphens", at, rp.Name)
	}
	if rp.Name == "cleanup" {
		p.addf("%s.name: cleanup is a command of ssc drill", at)
	}
	for i, t := range rp.Triggers {
		if strings.TrimSpace(t) == "" {
			p.addf("%s.triggers[%d]: is blank", at, i)
		}
	}
	if len(rp.Runs) == 0 {
		p.addf("%s.runs: is empty", at)
	}
	seen := map[Run]bool{}
	for i := range rp.Runs {
		r := rp.Runs[i]
		runAt := fmt.Sprintf("%s.runs[%d]", at, i)
		p.run(runAt, &r)
		r.Code = ""
		if seen[r] {
			p.addf("%s: is listed twice", runAt)
		}
		seen[r] = true
	}
	for i, role := range rp.Roles {
		if !awsid.IsRoleARN(role) {
			p.addf("%s.roles[%d]: %q is not an IAM role ARN", at, i, role)
		}
	}
	p.unique(at+".roles", rp.Roles)
	if rp.Drill != nil {
		p.drill(at+".drill", rp.Drill)
	}
	p.regions(at+".operating_regions", rp.OperatingRegions)
}

func (p *problems) run(at string, r *Run) {
	kinds, target := r.set()
	if len(kinds) != 1 {
		p.addf("%s: needs exactly one of lambda, stepfunction, runbook, module, workflow or script", at)
		return
	}
	kind := kinds[0]
	if strings.TrimSpace(target) != target {
		p.addf("%s.%s: %q starts or ends with a space", at, kind, target)
	}
	switch kind {
	case Module:
		if !modulePattern.MatchString(target) {
			p.addf("%s.module: %q is not a module address such as module.failover", at, target)
		}
	case Workflow:
		p.path(at+".workflow", target)
		if ext := path.Ext(target); ext != ".yml" && ext != ".yaml" {
			p.addf("%s.workflow: %q is not a .yml or .yaml file", at, target)
		}
	case Script:
		p.path(at+".script", target)
	case Lambda, StepFunction, Runbook:
	}
	if r.Code != "" {
		if kind != Lambda {
			p.addf("%s.code: only a lambda has code", at)
		}
		p.path(at+".code", r.Code)
	}
}

func (p *problems) suppression(at string, s *Suppression, paths map[string]bool) {
	p.rule(at+".rule", s.Rule)
	if !paths[s.Path] {
		p.addf("%s.path: there is no recovery path %q", at, s.Path)
	}
	if utf8.RuneCountInString(strings.TrimSpace(s.Justification)) < minJustification {
		p.addf("%s.justification: say why in at least %d characters", at, minJustification)
	}
	if s.Expires != "" {
		if _, err := time.Parse(time.DateOnly, s.Expires); err != nil {
			p.addf("%s.expires: %q is not a date such as 2026-01-31", at, s.Expires)
		}
	}
}

// rule accepts the built-in rules and IDs of custom rules. Anything else that
// starts with SSC is a misspelled built-in rule.
func (p *problems) rule(at, id string) {
	if builtInPattern.MatchString(id) {
		return
	}
	if strings.HasPrefix(id, "SSC") || !customPattern.MatchString(id) {
		p.addf("%s: %q is not a rule: use SSC000 to SSC012, or a custom rule ID such as ACME001", at, id)
	}
}

func (p *problems) regions(at string, list []string) {
	for i, r := range list {
		if !awsid.IsRegion(r) {
			p.addf("%s[%d]: %q is not a region", at, i, r)
		}
	}
	p.unique(at, list)
}

func (p *problems) paths(at string, list []string) {
	for i, name := range list {
		p.path(fmt.Sprintf("%s[%d]", at, i), name)
	}
	p.unique(at, list)
}

// path accepts clean relative paths that stay inside the directory. The answer
// does not depend on the operating system. Access goes through os.Root, which
// adds the rules of the system at hand.
func (p *problems) path(at, name string) {
	clean := path.Clean(name)
	switch {
	case strings.Contains(name, `\`):
		p.addf("%s: %q must use forward slashes", at, name)
	case name == "" || !fs.ValidPath(clean):
		p.addf("%s: %q must be a relative path inside the directory of the configuration file", at, name)
	case clean != name:
		p.addf("%s: write %q as %q", at, name, clean)
	case !portable(name):
		p.addf("%s: %q contains a character that not every system allows in a name", at, name)
	}
}

// portable reports whether a name avoids the characters that Windows forbids.
func portable(name string) bool {
	return utf8.ValidString(name) && !strings.ContainsFunc(name, func(r rune) bool {
		return r < ' ' || strings.ContainsRune(`\:*?"<>|`, r)
	})
}

func (p *problems) unique(at string, list []string) {
	seen := map[string]bool{}
	for i, s := range list {
		if seen[s] {
			p.addf("%s[%d]: %q is listed twice", at, i, s)
		}
		seen[s] = true
	}
}

// checkFiles reports files that do not exist. It opens the directory as a
// root, so a symbolic link cannot lead outside it.
func (c *Config) checkFiles() (err error) {
	root, err := os.OpenRoot(c.Dir)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, root.Close()) }()

	var p problems
	check := func(at, name string, wantDir bool) {
		info, err := root.Stat(filepath.FromSlash(name))
		switch {
		case err != nil:
			p.addf("%s: %w", at, err)
		case info.IsDir() != wantDir && wantDir:
			p.addf("%s: %q is not a directory", at, name)
		case info.IsDir() != wantDir:
			p.addf("%s: %q is a directory", at, name)
		}
	}
	for _, group := range []struct {
		at      string
		names   []string
		wantDir bool
	}{
		{"inputs.terraform", c.Inputs.Terraform, true},
		{"inputs.cloudformation", c.Inputs.CloudFormation, false},
		{"inputs.cdk", c.Inputs.CDK, true},
		{"inputs.code", c.Inputs.Code, true},
		{"rego_dirs", c.RegoDirs, true},
	} {
		for i, name := range group.names {
			check(fmt.Sprintf("%s[%d]", group.at, i), name, group.wantDir)
		}
	}
	for i := range c.RecoveryPaths {
		for j := range c.RecoveryPaths[i].Runs {
			r := &c.RecoveryPaths[i].Runs[j]
			at := fmt.Sprintf("recovery_paths[%d].runs[%d]", i, j)
			if kind, target := r.Target(); kind == Workflow || kind == Script {
				check(at+"."+string(kind), target, false)
			}
			if r.Code != "" {
				check(at+".code", r.Code, true)
			}
		}
	}
	return errors.Join(p...)
}
