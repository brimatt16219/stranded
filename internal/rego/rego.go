// Package rego evaluates custom rules, written in Rego, over the dependency
// graph.
//
// Policies declare the package ssc.custom and a set named findings. The input
// is the graph as "ssc graph --format json" writes it.
package rego

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/open-policy-agent/opa/v1/rego"

	"github.com/brimatt16219/stranded/internal/config"
	"github.com/brimatt16219/stranded/internal/graph"
	"github.com/brimatt16219/stranded/internal/rules"
	"github.com/brimatt16219/stranded/internal/severity"
)

// Query is what policies must define.
const Query = "data.ssc.custom.findings"

// Limits on policies, which come from the scanned repository.
const (
	maxPolicy   = 1 << 20
	maxPolicies = 200
)

// timeout limits one evaluation. Tests shorten it.
var timeout = 30 * time.Second

// unsafe lists built-in functions that reach outside the evaluation. Policies
// that use them do not compile.
var unsafe = map[string]struct{}{
	"http.send": {}, "net.lookup_ip_addr": {}, "opa.runtime": {}, "rego.parse_module": {}, "trace": {},
	"providers.aws.sign_req": {}, "io.jwt.decode_verify": {}, "time.now_ns": {},
}

var customID = regexp.MustCompile(`^[A-Z]{2,10}\d{3,5}$`)

// Evaluate runs the policies in the Rego directories of a configuration and
// returns their findings. Without directories it returns nothing.
func Evaluate(ctx context.Context, c *config.Config, g *graph.Graph) (out []rules.Finding, err error) {
	if len(c.RegoDirs) == 0 {
		return nil, nil
	}
	root, err := os.OpenRoot(c.Dir)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	options := []func(*rego.Rego){rego.Query(Query), rego.UnsafeBuiltins(unsafe), rego.StrictBuiltinErrors(true)}
	count := 0
	for _, dir := range c.RegoDirs {
		err := fs.WalkDir(root.FS(), dir, func(name string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !entry.Type().IsRegular() || path.Ext(name) != ".rego" || strings.HasSuffix(name, "_test.rego") {
				return nil
			}
			if count++; count > maxPolicies {
				return fmt.Errorf("more than %d policies", maxPolicies)
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if info.Size() > maxPolicy {
				return fmt.Errorf("%s: larger than %d bytes", name, maxPolicy)
			}
			text, err := fs.ReadFile(root.FS(), name)
			if err != nil {
				return err
			}
			options = append(options, rego.Module(name, string(text)))
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("custom rules: %w", err)
		}
	}
	if count == 0 {
		return nil, nil
	}
	var doc bytes.Buffer
	if err := g.WriteJSON(&doc); err != nil {
		return nil, err
	}
	var input any
	if err := json.Unmarshal(doc.Bytes(), &input); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	results, err := rego.New(append(options, rego.Input(input))...).Eval(ctx)
	if err != nil {
		return nil, fmt.Errorf("custom rules: %w", err)
	}
	for _, result := range results {
		for _, expression := range result.Expressions {
			found, err := convert(expression.Value, g)
			if err != nil {
				return nil, fmt.Errorf("custom rules: %w", err)
			}
			out = append(out, found...)
		}
	}
	return out, nil
}

// convert checks what policies returned. A policy with a mistake fails the
// scan, so that its findings cannot go missing.
func convert(value any, g *graph.Graph) ([]rules.Finding, error) {
	list, ok := value.([]any)
	if !ok {
		return nil, fmt.Errorf("%s must be a set or a list of objects", Query)
	}
	out := make([]rules.Finding, 0, len(list))
	for _, item := range list {
		data, err := json.Marshal(item)
		if err != nil {
			return nil, err
		}
		var raw struct {
			Rule     string `json:"rule"`
			Severity string `json:"severity"`
			Path     string `json:"path"`
			Subject  string `json:"subject"`
			Message  string `json:"message"`
			Fix      string `json:"fix"`
			File     string `json:"file"`
			Line     int    `json:"line"`
			Address  string `json:"address"`
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&raw); err != nil {
			return nil, fmt.Errorf("a finding is not valid: %w", err)
		}
		if !customID.MatchString(raw.Rule) || strings.HasPrefix(raw.Rule, "SSC") {
			return nil, fmt.Errorf("a finding has the rule %q: custom rules need an ID such as ACME001, and SSC is reserved", raw.Rule)
		}
		if strings.TrimSpace(raw.Message) == "" {
			return nil, fmt.Errorf("a finding of %s has no message", raw.Rule)
		}
		level := severity.Warning
		if raw.Severity != "" {
			if level, err = severity.Parse(raw.Severity); err != nil {
				return nil, fmt.Errorf("a finding of %s: %w", raw.Rule, err)
			}
		}
		if _, ok := g.Node(graph.PathID(raw.Path)); raw.Path != "" && !ok {
			return nil, fmt.Errorf("a finding of %s names the recovery path %q, which does not exist", raw.Rule, raw.Path)
		}
		out = append(out, rules.Finding{
			Rule: raw.Rule, Name: "Custom rule " + raw.Rule, Severity: level, Path: raw.Path,
			Site: graph.Site{File: raw.File, Line: max(raw.Line, 0), Address: raw.Address}, Subject: raw.Subject,
			Message: raw.Message, Fix: raw.Fix,
		})
	}
	return out, nil
}
