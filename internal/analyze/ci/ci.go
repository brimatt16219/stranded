// Package ci finds what GitHub Actions workflows do with AWS.
package ci

import (
	"errors"
	"fmt"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/brimatt16219/stranded/internal/analyze/scripts"
	"github.com/brimatt16219/stranded/internal/awsid"
	"github.com/brimatt16219/stranded/internal/graph"
	"github.com/brimatt16219/stranded/internal/opmap"
)

// maxWorkflow limits the size of a workflow file.
const maxWorkflow = 256 << 10

// Analyzer adds what workflows do to a graph.
type Analyzer struct {
	Builder    *graph.Builder
	Operations *opmap.Map
}

// Workflow analyzes one workflow file.
func (a *Analyzer) Workflow(compute, file string, text []byte) error {
	if len(text) > maxWorkflow {
		return fmt.Errorf("%s: larger than %d bytes", file, maxWorkflow)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(text, &doc); err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("%s: not a workflow", file)
	}
	root := doc.Content[0]
	jobs := child(root, "jobs")
	if jobs == nil || jobs.Kind != yaml.MappingNode {
		return errors.New(file + ": the workflow has no jobs")
	}
	w := &workflow{a: a, compute: compute, file: file}
	base := w.env(scripts.Defaults{}, child(root, "env"))
	for i := 0; i+1 < len(jobs.Content); i += 2 {
		w.job(jobs.Content[i].Value, jobs.Content[i+1], base)
	}
	return nil
}

type workflow struct {
	a       *Analyzer
	compute string
	file    string
}

// child returns the value of a key of a mapping, or nil. It walks nodes,
// because decoding compares every pair of keys.
func child(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

// constant returns the text of a scalar that has no expression in it.
func constant(n *yaml.Node) (string, bool) {
	if n == nil || n.Kind != yaml.ScalarNode || strings.Contains(n.Value, "${{") {
		return "", false
	}
	return n.Value, true
}

// env applies the environment variables that the AWS tools read.
func (w *workflow) env(d scripts.Defaults, env *yaml.Node) scripts.Defaults {
	for _, name := range []string{"AWS_DEFAULT_REGION", "AWS_REGION"} {
		if n := child(env, name); n != nil {
			d.Region, d.HardCoded = "", false
			if v, ok := constant(n); ok && awsid.IsRegion(v) {
				d.Region, d.HardCoded = v, true
			}
		}
	}
	if v, ok := constant(child(env, "AWS_STS_REGIONAL_ENDPOINTS")); ok {
		d.LegacySTS = v == "legacy"
	}
	return d
}

func (w *workflow) job(name string, job *yaml.Node, d scripts.Defaults) {
	site := graph.Site{File: w.file, Line: job.Line}
	if uses, ok := constant(child(job, "uses")); ok {
		w.a.Builder.Unresolved(w.compute, site, fmt.Sprintf("job %s calls the workflow %s, which is not analyzed", name, uses))
		return
	}
	d = w.env(d, child(job, "env"))
	steps := child(job, "steps")
	if steps == nil || steps.Kind != yaml.SequenceNode {
		return
	}
	for _, step := range steps.Content {
		d = w.step(step, d)
	}
}

// step analyzes one step and returns the defaults for the steps after it.
func (w *workflow) step(step *yaml.Node, d scripts.Defaults) scripts.Defaults {
	site := graph.Site{File: w.file, Line: step.Line}
	local := w.env(d, child(step, "env"))
	with := child(step, "with")
	if run := child(step, "run"); run != nil && run.Kind == yaml.ScalarNode {
		first := run.Line
		if run.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
			first++ // The text of a block starts on the next line.
		}
		// Expressions are only known when the workflow runs.
		text := strings.ReplaceAll(run.Value, "${{", "$(")
		text = strings.ReplaceAll(text, "}}", ")")
		(&scripts.Analyzer{Builder: w.a.Builder, Operations: w.a.Operations}).Script(w.compute, w.file, []byte(text), first, local)
	}
	uses, ok := constant(child(step, "uses"))
	if !ok {
		return d
	}
	action, _, _ := strings.Cut(uses, "@")
	action = strings.ToLower(action)
	call := &graph.Call{Site: site, Confidence: graph.Likely, Region: local.Region, HardCodedRegion: local.HardCoded, Properties: map[string]string{"client_site": fmt.Sprintf("%s:%d", w.file, step.Line)}}
	switch action {
	case "aws-actions/configure-aws-credentials":
		if n := child(with, "aws-region"); n != nil {
			d.Region, d.HardCoded = "", false
			if v, ok := constant(n); ok && awsid.IsRegion(v) {
				d.Region, d.HardCoded = v, true
			}
			call.Region, call.HardCodedRegion = d.Region, d.HardCoded
		}
		if role := child(with, "role-to-assume"); role != nil {
			if arn, ok := constant(role); ok && awsid.IsRoleARN(arn) {
				w.a.Builder.Assume(w.compute, arn)
			}
			operation := "AssumeRoleWithWebIdentity"
			if child(with, "aws-access-key-id") != nil {
				operation = "AssumeRole"
			}
			w.a.Builder.Call(w.compute, "STS", operation, call)
		}
	case "aws-actions/aws-cloudformation-github-deploy":
		w.a.Builder.Action(w.compute, graph.DeployAction, action, site)
	case "aws-actions/amazon-ecs-deploy-task-definition":
		w.a.Builder.Action(w.compute, graph.DeployAction, action, site)
		w.a.Builder.Call(w.compute, "ECS", "UpdateService", call)
	case "aws-actions/amazon-ecr-login":
		w.a.Builder.Call(w.compute, "ECR", "GetAuthorizationToken", call)
	case "aws-actions/amazon-ecs-render-task-definition", "aws-actions/setup-sam", "hashicorp/setup-terraform":
		// These change nothing in the cloud.
	default:
		if strings.HasPrefix(action, "aws-actions/") {
			w.a.Builder.Unresolved(w.compute, site, fmt.Sprintf("the action %s is not analyzed", action))
		}
	}
	return d
}
