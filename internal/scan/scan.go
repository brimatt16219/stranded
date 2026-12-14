// Package scan builds the dependency graph from everything a configuration
// names. It reads local files only.
package scan

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/brimatt16219/stranded/internal/analyze/cfn"
	"github.com/brimatt16219/stranded/internal/analyze/ci"
	"github.com/brimatt16219/stranded/internal/analyze/code"
	"github.com/brimatt16219/stranded/internal/analyze/definitions"
	"github.com/brimatt16219/stranded/internal/analyze/scripts"
	"github.com/brimatt16219/stranded/internal/analyze/terraform"
	"github.com/brimatt16219/stranded/internal/config"
	"github.com/brimatt16219/stranded/internal/graph"
	"github.com/brimatt16219/stranded/internal/infra"
	"github.com/brimatt16219/stranded/internal/kb"
	"github.com/brimatt16219/stranded/internal/opmap"
)

// Options says what to scan.
type Options struct {
	ConfigFile string
	// Plan is a Terraform plan in JSON form, or empty.
	Plan string
}

// Result is a finished scan.
type Result struct {
	Config *config.Config
	KB     *kb.KB
	Graph  *graph.Graph
	// Warnings lists what could not be analyzed.
	Warnings []string
}

// inputError marks problems with the configuration or the files it names.
type inputError struct{ err error }

func (e *inputError) Error() string { return e.err.Error() }
func (e *inputError) Unwrap() error { return e.err }

// IsInput reports whether an error is about the input and not about ssc.
func IsInput(err error) bool {
	_, ok := errors.AsType[*inputError](err)
	return ok
}

func input(err error) error {
	if err == nil {
		return nil
	}
	return &inputError{err}
}

// Run scans.
func Run(opts Options) (res *Result, err error) {
	c, err := config.Load(opts.ConfigFile)
	if err != nil {
		return nil, input(err)
	}
	k, err := kb.Load()
	if err != nil {
		return nil, err
	}
	if err := c.CheckKB(k.Version); err != nil {
		return nil, input(err)
	}
	operations, err := opmap.Load()
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(c.Dir)
	if err != nil {
		return nil, input(err)
	}
	defer func() { err = errors.Join(err, root.Close()) }()

	s := &scanner{config: c, kb: k, operations: operations, root: root, builder: graph.NewBuilder(k, operations)}
	s.builder.Config(c)
	m, err := s.infrastructure(opts.Plan)
	if err != nil {
		return nil, input(err)
	}
	s.warnings = append(s.warnings, m.Warnings...)
	s.link(m)
	if err := s.sources(); err != nil {
		return nil, input(err)
	}
	g, err := s.builder.Build()
	if err != nil {
		return nil, err
	}
	return &Result{Config: c, KB: k, Graph: g, Warnings: s.warnings}, nil
}

type scanner struct {
	config     *config.Config
	kb         *kb.KB
	operations *opmap.Map
	root       *os.Root
	builder    *graph.Builder
	warnings   []string
}

// infrastructure reads every infrastructure input into one model.
func (s *scanner) infrastructure(plan string) (*infra.Model, error) {
	all := &infra.Model{}
	seen := map[string]string{}
	add := func(m *infra.Model, from string) error {
		for _, w := range m.Warnings {
			all.Warn(w)
		}
		for _, r := range m.Resources {
			if other, taken := seen[r.Address]; taken {
				return fmt.Errorf("%s is declared in both %s and %s: analyze one at a time or use a plan", r.Address, other, from)
			}
			seen[r.Address] = from
			all.Resources = append(all.Resources, r)
		}
		return nil
	}
	fsys := s.root.FS()
	if plan != "" {
		// A plan has the values. HCL adds places, and the references through
		// locals that plans leave out.
		m, err := terraform.LoadPlan(plan)
		if err != nil {
			return nil, err
		}
		for _, dir := range s.config.Inputs.Terraform {
			h, err := terraform.LoadHCL(fsys, dir)
			if err != nil {
				return nil, err
			}
			m.Merge(h)
		}
		if err := add(m, plan); err != nil {
			return nil, err
		}
	} else {
		for _, dir := range s.config.Inputs.Terraform {
			m, err := terraform.LoadHCL(fsys, dir)
			if err != nil {
				return nil, err
			}
			if err := add(m, dir); err != nil {
				return nil, err
			}
		}
	}
	for _, name := range s.config.Inputs.CloudFormation {
		m, err := cfn.Load(fsys, name)
		if err != nil {
			return nil, err
		}
		if err := add(m, name); err != nil {
			return nil, err
		}
	}
	for _, dir := range s.config.Inputs.CDK {
		m, err := cfn.LoadCDK(fsys, dir)
		if err != nil {
			return nil, err
		}
		if err := add(m, dir); err != nil {
			return nil, err
		}
	}
	return all, nil
}

// link connects the model to the graph and reads the definitions of the
// state machines and runbooks that paths run.
func (s *scanner) link(m *infra.Model) {
	linked := infra.Link(s.builder, s.config, m)
	s.warnings = append(s.warnings, linked.Warnings...)
	computeOf := map[string]string{}
	for compute, resources := range linked.Runs {
		for _, r := range resources {
			computeOf[r.Address] = compute
		}
	}
	a := &definitions.Analyzer{
		Builder: s.builder, Operations: s.operations, Index: infra.NewIndex(m),
		ComputeOf: func(r *infra.Resource) string {
			if id, ok := computeOf[r.Address]; ok {
				return id
			}
			name := r.Name
			if name == "" {
				name = r.Label
			}
			return s.builder.Compute(string(config.Lambda), name)
		},
	}
	for compute, resources := range linked.Runs {
		for _, r := range resources {
			switch r.Kind { //nolint:exhaustive // Other kinds have no definition.
			case infra.StateMachine:
				a.StateMachine(compute, r)
			case infra.Runbook:
				a.Runbook(compute, r)
			}
		}
	}
}

// sources analyzes the code, workflows and scripts that paths run.
func (s *scanner) sources() error {
	fsys := s.root.FS()
	a := &code.Analyzer{Builder: s.builder, Operations: s.operations}
	declared := map[string]bool{}
	for i := range s.config.RecoveryPaths {
		for j := range s.config.RecoveryPaths[i].Runs {
			run := &s.config.RecoveryPaths[i].Runs[j]
			kind, target := run.Target()
			compute := graph.ComputeID(string(kind), target)
			switch {
			case kind == config.Lambda && run.Code != "":
				tree, err := code.ParseTree(fsys, run.Code)
				if err != nil {
					return err
				}
				s.warnings = append(s.warnings, tree.Warnings...)
				s.builder.Compute(string(kind), target)
				for _, dir := range slices.Sorted(maps.Keys(tree.Dirs)) {
					a.Files(compute, tree.Dirs[dir])
					for _, f := range tree.Dirs[dir] {
						declared[f.Path] = true
					}
				}
			case kind == config.Lambda:
				s.warnings = append(s.warnings, fmt.Sprintf("lambda %q has no code directory in the configuration, so its calls were not analyzed", target))
			case kind == config.Script || kind == config.Workflow:
				text, err := s.read(target)
				if err != nil {
					return err
				}
				declared[target] = true
				if kind == config.Script {
					(&scripts.Analyzer{Builder: s.builder, Operations: s.operations}).Script(compute, target, text, 1, scripts.Defaults{})
				} else if err := (&ci.Analyzer{Builder: s.builder, Operations: s.operations}).Workflow(compute, target, text); err != nil {
					return err
				}
			}
		}
	}
	return s.tagged(declared)
}

// read returns a file of the repository, up to the size that scripts allow.
func (s *scanner) read(name string) ([]byte, error) {
	f, err := s.root.Open(filepath.FromSlash(name))
	if err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, scripts.MaxScript+1))
	return data, errors.Join(err, f.Close())
}

// tagged adds the source files that carry the recovery tag, so that rules can
// tell whether a path declares them.
func (s *scanner) tagged(declared map[string]bool) error {
	for _, dir := range s.config.Inputs.Code {
		tree, err := code.ParseTree(s.root.FS(), dir)
		if err != nil {
			return err
		}
		s.warnings = append(s.warnings, tree.Warnings...)
		var found []string
		for _, files := range tree.Dirs {
			for _, f := range files {
				if f.Tagged {
					found = append(found, f.Path)
				}
			}
		}
		// Scripts and workflows carry the tag in a comment as well.
		err = fs.WalkDir(s.root.FS(), dir, func(name string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			base := path.Base(name)
			if entry.IsDir() && name != dir && (base == "node_modules" || base == "vendor" || (strings.HasPrefix(base, ".") && base != ".github")) {
				return fs.SkipDir
			}
			if ext := path.Ext(name); entry.Type().IsRegular() && (ext == ".sh" || ext == ".yml" || ext == ".yaml") {
				text, err := s.read(name)
				if err != nil {
					return err
				}
				if scripts.Tagged(text) {
					found = append(found, name)
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		for _, name := range found {
			s.builder.Resource("file:"+name, "source-file", graph.Site{File: name}, nil,
				map[string]string{"kind": "source-file", "recovery_tag": "true", "declared": strconv.FormatBool(declared[name])})
		}
	}
	return nil
}
