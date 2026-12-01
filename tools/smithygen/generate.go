package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/brimatt16219/stranded/internal/opmap"
)

// pins is the content of pins.json: the exact inputs of the generator.
type pins struct {
	Models   opmap.Source `json:"models"`
	Botocore opmap.Source `json:"botocore"`
	// Aliases maps boto3 client names to hyphenated SDK IDs.
	Aliases map[string]string `json:"aliases"`
	// Unmodeled lists aliases whose service has no model. They are named so
	// that a service that disappears from the models is noticed.
	Unmodeled []string `json:"unmodeled"`
}

func readPins(path string) (*pins, error) {
	data, err := os.ReadFile(path) //nolint:gosec // The path is a flag set by the developer who runs the tool.
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	p := &pins{}
	if err := dec.Decode(p); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, s := range []opmap.Source{p.Models, p.Botocore} {
		if s.Repository == "" || s.Commit == "" || s.Retrieved == "" {
			return nil, fmt.Errorf("%s: every source needs a repository, commit and retrieval date", path)
		}
	}
	return p, nil
}

// verifyCheckout fails unless dir is a clean checkout of commit.
func verifyCheckout(ctx context.Context, dir, commit string) error {
	head, err := git(ctx, dir, "rev-parse", "HEAD")
	if err != nil {
		return err
	}
	if head != commit {
		return fmt.Errorf("%s is at commit %s, want %s", dir, head, commit)
	}
	status, err := git(ctx, dir, "status", "--porcelain")
	if err != nil {
		return err
	}
	if status != "" {
		return fmt.Errorf("%s has local changes:\n%s", dir, status)
	}
	return nil
}

func git(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...) //nolint:gosec // The program is fixed and no shell is involved.
	out, err := cmd.Output()
	if err != nil {
		if exit, ok := errors.AsType[*exec.ExitError](err); ok {
			return "", fmt.Errorf("git %s: %w: %s", args[0], err, bytes.TrimSpace(exit.Stderr))
		}
		return "", fmt.Errorf("git %s: %w", args[0], err)
	}
	return strings.TrimSpace(string(out)), nil
}

// generate reads every model under dir and returns operations.json.
func generate(dir string, p *pins) ([]byte, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "models", "*", "service", "*", "*.json"))
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("no models found under %s", dir)
	}

	file := opmap.File{Models: p.Models, Botocore: p.Botocore, Unbound: []string{}}
	for _, path := range paths {
		data, err := os.ReadFile(path) //nolint:gosec // Reading the given checkout is the purpose of the tool.
		if err != nil {
			return nil, err
		}
		svc, unbound, err := parseModel(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		file.Services = append(file.Services, svc)
		file.Unbound = append(file.Unbound, unbound...)
	}
	slices.SortFunc(file.Services, func(a, b *opmap.Service) int { return strings.Compare(a.ID, b.ID) })
	slices.Sort(file.Unbound)

	if err := addAliases(file.Services, p); err != nil {
		return nil, err
	}
	out, err := encode(&file)
	if err != nil {
		return nil, err
	}
	// Parse applies the same uniqueness checks that ssc applies at run time.
	if _, err := opmap.Parse(out); err != nil {
		return nil, err
	}
	return out, nil
}

// addAliases attaches each alias to its service. Aliases that already
// normalize to the SDK ID are not needed.
func addAliases(services []*opmap.Service, p *pins) error {
	byKey := make(map[string]*opmap.Service, len(services))
	for _, s := range services {
		byKey[opmap.Key(s.ID)] = s
	}
	var unmodeled []string
	for alias, target := range p.Aliases {
		svc, ok := byKey[opmap.Key(target)]
		switch {
		case !ok:
			unmodeled = append(unmodeled, alias)
		case opmap.Key(alias) != opmap.Key(target):
			svc.Aliases = append(svc.Aliases, alias)
		}
	}
	for _, s := range services {
		slices.Sort(s.Aliases)
	}
	slices.Sort(unmodeled)
	want := slices.Sorted(slices.Values(p.Unmodeled))
	if !slices.Equal(unmodeled, want) {
		return fmt.Errorf("aliases without a model are %q, but pins.json lists %q", unmodeled, want)
	}
	return nil
}

// encode writes one operation per line, so that diffs between model versions
// are readable.
func encode(file *opmap.File) ([]byte, error) {
	var out bytes.Buffer
	out.WriteString("{\n")
	for _, field := range []struct {
		name  string
		value any
	}{
		{"models", file.Models},
		{"botocore", file.Botocore},
		{"unbound", file.Unbound},
	} {
		value, err := json.Marshal(field.value)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&out, "%q: %s,\n", field.name, value)
	}
	out.WriteString("\"services\": [\n")
	for i, svc := range file.Services {
		if i > 0 {
			out.WriteString(",\n")
		}
		if err := encodeService(&out, svc); err != nil {
			return nil, err
		}
	}
	out.WriteString("\n]\n}\n")
	return out.Bytes(), nil
}

func encodeService(out *bytes.Buffer, svc *opmap.Service) error {
	header := *svc
	header.Operations = nil
	data, err := json.Marshal(&header)
	if err != nil {
		return err
	}
	start, ok := bytes.CutSuffix(data, []byte("null}"))
	if !ok {
		return fmt.Errorf("%s: operations is not the last field", svc.ID)
	}
	out.Write(start)
	out.WriteString("[\n")
	for i := range svc.Operations {
		if i > 0 {
			out.WriteString(",\n")
		}
		op, err := json.Marshal(&svc.Operations[i])
		if err != nil {
			return err
		}
		out.Write(op)
	}
	out.WriteString("\n]}")
	return nil
}
