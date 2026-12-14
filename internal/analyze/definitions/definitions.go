// Package definitions finds the AWS calls in Step Functions state machines
// and in Systems Manager automation runbooks.
package definitions

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/brimatt16219/stranded/internal/graph"
	"github.com/brimatt16219/stranded/internal/infra"
	"github.com/brimatt16219/stranded/internal/opmap"
)

// maxDefinition limits definitions. Step Functions accepts 1 MiB.
const maxDefinition = 1 << 20

const maxDepth = 100

// Analyzer adds the calls of definitions to a graph.
type Analyzer struct {
	Builder    *graph.Builder
	Operations *opmap.Map
	Index      *infra.Index
	// ComputeOf returns the compute node of a function that a definition
	// starts.
	ComputeOf func(r *infra.Resource) string
}

// StateMachine adds the calls of a state machine to its compute node.
func (a *Analyzer) StateMachine(compute string, r *infra.Resource) {
	site := graph.Site{File: r.Site.File, Line: r.Site.Line, Address: r.Address}
	doc, ok := a.parse(compute, r, site)
	if !ok {
		return
	}
	states, _ := doc["States"].(map[string]any)
	a.states(compute, site, states, 0)
}

// Runbook adds the calls of an automation runbook to its compute node.
func (a *Analyzer) Runbook(compute string, r *infra.Resource) {
	site := graph.Site{File: r.Site.File, Line: r.Site.Line, Address: r.Address}
	doc, ok := a.parse(compute, r, site)
	if !ok {
		return
	}
	steps, _ := doc["mainSteps"].([]any)
	for _, item := range steps {
		step, _ := item.(map[string]any)
		inputs, _ := step["inputs"].(map[string]any)
		name := fmt.Sprint(step["name"])
		switch action := fmt.Sprint(step["action"]); action {
		case "aws:executeAwsApi", "aws:waitForAwsResourceProperty", "aws:assertAwsResourceProperty":
			service, _ := inputs["Service"].(string)
			api, _ := inputs["Api"].(string)
			a.call(compute, site, service, api, "step "+name)
		case "aws:executeScript", "aws:runCommand", "aws:invokeLambdaFunction", "aws:executeAutomation", "aws:executeStateMachine":
			a.Builder.Unresolved(compute, site, fmt.Sprintf("step %s uses %s, whose calls are not analyzed", name, action))
		case "aws:createStack", "aws:deleteStack":
			a.Builder.Action(compute, graph.DeployAction, action, site)
		}
	}
}

func (a *Analyzer) parse(compute string, r *infra.Resource, site graph.Site) (map[string]any, bool) {
	d := r.Definition
	switch {
	case d == nil || !d.Known:
		a.Builder.Unresolved(compute, site, "the definition is not known before deployment")
		return nil, false
	case len(d.Text) > maxDefinition:
		a.Builder.Unresolved(compute, site, fmt.Sprintf("the definition is larger than %d bytes", maxDefinition))
		return nil, false
	}
	var doc map[string]any
	var err error
	if text := strings.TrimSpace(d.Text); strings.HasPrefix(text, "{") {
		err = json.Unmarshal([]byte(text), &doc)
	} else {
		// Runbooks are often YAML. They are small, and decoding is limited by
		// the size check above.
		dec := yaml.NewDecoder(bytes.NewReader([]byte(d.Text)))
		err = dec.Decode(&doc)
	}
	if err != nil || doc == nil {
		a.Builder.Unresolved(compute, site, "the definition could not be read")
		return nil, false
	}
	return doc, true
}

func (a *Analyzer) states(compute string, site graph.Site, states map[string]any, depth int) {
	if depth > maxDepth {
		a.Builder.Unresolved(compute, site, "states are nested too deeply")
		return
	}
	for name, item := range states {
		state, _ := item.(map[string]any)
		switch state["Type"] {
		case "Task":
			resource, _ := state["Resource"].(string)
			a.task(compute, site, name, resource, state)
		case "Parallel":
			branches, _ := state["Branches"].([]any)
			for _, b := range branches {
				a.nested(compute, site, b, depth)
			}
		case "Map":
			for _, key := range []string{"ItemProcessor", "Iterator"} {
				a.nested(compute, site, state[key], depth)
			}
		}
	}
}

func (a *Analyzer) nested(compute string, site graph.Site, value any, depth int) {
	if branch, ok := value.(map[string]any); ok {
		states, _ := branch["States"].(map[string]any)
		a.states(compute, site, states, depth+1)
	}
}

var (
	integration = regexp.MustCompile(`^arn:[^:]*:states:::([A-Za-z0-9-]+):([A-Za-z0-9]+)(\.[A-Za-z]+)?$`)
	sdkCall     = regexp.MustCompile(`^arn:[^:]*:states:::aws-sdk:([A-Za-z0-9-]+):([A-Za-z0-9]+)(\.[A-Za-z]+)?$`)
	lambdaARN   = regexp.MustCompile(`^arn:[^:]*:lambda:[^:]*:[^:]*:function:([^:]+)`)
	placeholder = regexp.MustCompile(`\$\{([^}]+)\}`)
)

func (a *Analyzer) task(compute string, site graph.Site, name, resource string, state map[string]any) {
	where := "state " + name
	if m := sdkCall.FindStringSubmatch(resource); m != nil {
		a.call(compute, site, m[1], m[2], where)
		return
	}
	if m := integration.FindStringSubmatch(resource); m != nil {
		switch m[1] {
		case "lambda":
			a.call(compute, site, "lambda", "Invoke", where)
			params := firstMap(state, "Parameters", "Arguments")
			a.start(compute, site, fmt.Sprint(params["FunctionName"]), where)
		case "apigateway", "http":
			a.Builder.Unresolved(compute, site, where+" calls an HTTP endpoint, which is not analyzed")
		default:
			a.call(compute, site, m[1], m[2], where)
		}
		return
	}
	// Anything else that names a function invokes it.
	if a.start(compute, site, resource, where) {
		a.call(compute, site, "lambda", "Invoke", where)
		return
	}
	if strings.Contains(resource, ":activity:") {
		return // Activities are polled by workers, which are other compute.
	}
	a.Builder.Unresolved(compute, site, fmt.Sprintf("%s has the resource %q, which could not be identified", where, resource))
}

func firstMap(state map[string]any, keys ...string) map[string]any {
	for _, key := range keys {
		if m, ok := state[key].(map[string]any); ok {
			return m
		}
	}
	return nil
}

// start links a function that a text names, by placeholder, ARN or name.
func (a *Analyzer) start(compute string, site graph.Site, text, where string) bool {
	var found []*infra.Resource
	if m := placeholder.FindStringSubmatch(text); m != nil {
		address := m[1]
		for found = a.functions(address); len(found) == 0 && strings.Contains(address, "."); found = a.functions(address) {
			address = address[:strings.LastIndex(address, ".")]
		}
	} else if m := lambdaARN.FindStringSubmatch(text); m != nil {
		found = a.named(m[1])
	} else if text != "" && !strings.Contains(text, ":") {
		found = a.named(text)
	}
	for _, r := range found {
		a.Builder.Start(compute, a.ComputeOf(r))
	}
	if len(found) == 0 && (strings.Contains(text, "lambda") || strings.Contains(text, "${")) {
		a.Builder.Unresolved(compute, site, where+" invokes a function that is not in the analyzed infrastructure")
		return strings.Contains(text, "lambda")
	}
	return len(found) > 0
}

func (a *Analyzer) functions(address string) []*infra.Resource {
	var out []*infra.Resource
	for _, r := range a.Index.Config(address) {
		if r.Kind == infra.Function {
			out = append(out, r)
		}
	}
	return out
}

func (a *Analyzer) named(name string) []*infra.Resource {
	return a.Index.Named(infra.Function, name)
}

func (a *Analyzer) call(compute string, site graph.Site, service, operation, where string) {
	svc, ok := a.Operations.Resolve(service)
	if !ok {
		a.Builder.Unresolved(compute, site, fmt.Sprintf("%s names the service %q, which is not known", where, service))
		return
	}
	op, ok := svc.Operation(operation)
	if !ok {
		a.Builder.Unresolved(compute, site, fmt.Sprintf("%s names %s %q, which is not a known operation", where, svc.ID, operation))
		return
	}
	a.Builder.Call(compute, svc.ID, op.Name, &graph.Call{Site: site, Confidence: graph.Certain})
}
