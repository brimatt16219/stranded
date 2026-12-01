// Command sargen condenses the AWS service reference, which lists IAM actions
// and their properties, into kb/aws/service-authorization.json.
//
// It reads one JSON file per service from a directory and makes no network
// calls. ADR-0006 explains how to fetch the files. AWS publishes no
// versions of them, so the output records the retrieval date and a SHA-256
// over the files.
//
//	go run ./tools/sargen -dir <files> -retrieved 2026-11-30
package main

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/brimatt16219/stranded/internal/kb"
	"github.com/brimatt16219/stranded/internal/opmap"
)

// reference is the part of a service reference file that sargen reads.
type reference struct {
	Name    string `json:"Name"`
	Actions []struct {
		Name        string `json:"Name"`
		Annotations struct {
			Properties struct {
				IsDataPlane bool `json:"IsDataPlane"`
			} `json:"Properties"`
		} `json:"Annotations"`
	} `json:"Actions"`
	Operations []struct {
		Name              string `json:"Name"`
		AuthorizedActions []struct {
			Name    string `json:"Name"`
			Service string `json:"Service"`
		} `json:"AuthorizedActions"`
		SDK []struct {
			Name   string `json:"Name"`
			Method string `json:"Method"`
		} `json:"SDK"`
	} `json:"Operations"`
}

// found is what one reference file says about an operation.
type found struct {
	prefix  string
	actions []string
}

// result is the condensed data and what could not be placed.
type result struct {
	file      kb.Authorization
	unmatched []string
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "sargen:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("sargen", flag.ContinueOnError)
	dir := flags.String("dir", "", "directory with one service reference JSON file per service")
	retrieved := flags.String("retrieved", "", "date the files were fetched, as YYYY-MM-DD")
	out := flags.String("out", "kb/aws/service-authorization.json", "generated file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *dir == "" {
		return errors.New("-dir is required")
	}
	if _, err := time.Parse(time.DateOnly, *retrieved); err != nil {
		return fmt.Errorf("-retrieved: %w", err)
	}
	operations, err := opmap.Load()
	if err != nil {
		return err
	}
	refs, snapshot, err := readAll(*dir)
	if err != nil {
		return err
	}
	res := condense(refs, operations)
	res.file.Source = "service-reference"
	res.file.Retrieved = *retrieved
	res.file.Snapshot = snapshot

	data, err := json.MarshalIndent(&res.file, "", " ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, append(data, '\n'), 0o600); err != nil {
		return err
	}
	for _, name := range res.unmatched {
		if _, err := fmt.Fprintf(stdout, "not in the operation map: %s\n", name); err != nil {
			return err
		}
	}
	_, err = fmt.Fprintf(stdout, "wrote %s (%d bytes, %d services)\n", *out, len(data)+1, len(res.file.Services))
	return err
}

// readAll parses every file and hashes names and contents, in name order.
func readAll(dir string) ([]reference, string, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, "", err
	}
	if len(paths) == 0 {
		return nil, "", fmt.Errorf("no JSON files in %s", dir)
	}
	slices.Sort(paths)
	hash := sha256.New()
	refs := make([]reference, 0, len(paths))
	for _, path := range paths {
		data, err := os.ReadFile(path) //nolint:gosec // The directory is a flag set by the developer who runs the tool.
		if err != nil {
			return nil, "", err
		}
		if _, err := fmt.Fprintf(hash, "%x  %s\n", sha256.Sum256(data), filepath.Base(path)); err != nil {
			return nil, "", err
		}
		var r reference
		if err := json.Unmarshal(data, &r); err != nil {
			return nil, "", fmt.Errorf("%s: %w", path, err)
		}
		if r.Name == "" {
			return nil, "", fmt.Errorf("%s: no service name", path)
		}
		refs = append(refs, r)
	}
	return refs, hex.EncodeToString(hash.Sum(nil)), nil
}

func condense(refs []reference, operations *opmap.Map) result {
	data := map[string]bool{}
	byOperation := map[string]map[string][]found{} // SDK ID, operation
	var unmatched []string

	for i := range refs {
		ref := &refs[i]
		for _, a := range ref.Actions {
			data[ref.Name+":"+a.Name] = a.Annotations.Properties.IsDataPlane
		}
		for _, op := range ref.Operations {
			actions := make([]string, 0, len(op.AuthorizedActions))
			for _, a := range op.AuthorizedActions {
				actions = append(actions, a.Service+":"+a.Name)
			}
			slices.Sort(actions)
			actions = slices.Compact(actions)
			for _, sdk := range op.SDK {
				service, name, ok := resolve(operations, sdk.Name, sdk.Method)
				if !ok {
					unmatched = append(unmatched, sdk.Name+"."+sdk.Method)
					continue
				}
				if byOperation[service] == nil {
					byOperation[service] = map[string][]found{}
				}
				byOperation[service][name] = append(byOperation[service][name], found{ref.Name, actions})
			}
		}
	}

	res := result{file: kb.Authorization{Services: map[string]*kb.ServiceAuthorization{}}}
	for id, ops := range byOperation {
		svc, ok := operations.Service(id)
		if ok {
			res.file.Services[id] = condenseService(svc, ops, data)
		}
	}
	slices.Sort(unmatched)
	res.unmatched = slices.Compact(unmatched)
	return res
}

func resolve(operations *opmap.Map, client, method string) (service, operation string, ok bool) {
	svc, ok := operations.Service(client)
	if !ok {
		return "", "", false
	}
	op, ok := svc.Operation(method)
	return svc.ID, op.Name, ok
}

func condenseService(svc *opmap.Service, ops map[string][]found, data map[string]bool) *kb.ServiceAuthorization {
	out := &kb.ServiceAuthorization{Prefix: commonPrefix(ops), Operations: map[string]kb.OperationAuthorization{}}
	for i := range svc.Operations {
		name := svc.Operations[i].Name
		actions, ok := agreed(ops[name])
		if !ok {
			out.Unknown = append(out.Unknown, name)
			continue
		}
		entry := kb.OperationAuthorization{Data: isData(actions, name, data)}
		if !slices.Equal(actions, []string{out.Prefix + ":" + name}) {
			entry.Actions = actions
		}
		if entry.Data || entry.Actions != nil {
			out.Operations[name] = entry
		}
	}
	return out
}

// commonPrefix returns the IAM prefix used by most operations of a service.
func commonPrefix(ops map[string][]found) string {
	count := map[string]int{}
	for _, list := range ops {
		for _, f := range list {
			count[f.prefix]++
		}
	}
	prefixes := slices.Sorted(maps.Keys(count))
	return slices.MaxFunc(prefixes, func(a, b string) int {
		// On a tie the first in alphabetical order wins.
		return cmp.Or(cmp.Compare(count[a], count[b]), cmp.Compare(b, a))
	})
}

// agreed returns the actions of an operation. It fails when AWS states none,
// or when two files disagree.
func agreed(list []found) ([]string, bool) {
	if len(list) == 0 || len(list[0].actions) == 0 {
		return nil, false
	}
	for _, f := range list[1:] {
		if !slices.Equal(f.actions, list[0].actions) {
			return nil, false
		}
	}
	return list[0].actions, true
}

// isData reports whether AWS marks an operation as data plane: either the
// action of the same name is marked, or every action is. Other actions, such
// as iam:PassRole, only accompany the operation.
func isData(actions []string, name string, data map[string]bool) bool {
	all := true
	for _, action := range actions {
		_, local, _ := strings.Cut(action, ":")
		if local == name {
			return data[action]
		}
		all = all && data[action]
	}
	return all
}
