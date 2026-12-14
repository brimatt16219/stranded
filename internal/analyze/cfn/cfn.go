// Package cfn reads CloudFormation templates, including the ones that
// "cdk synth" writes.
package cfn

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/brimatt16219/stranded/internal/awsid"
	"github.com/brimatt16219/stranded/internal/graph"
	"github.com/brimatt16219/stranded/internal/infra"
)

// maxTemplate is the largest template that CloudFormation itself accepts.
const maxTemplate = 1 << 20

// maxDepth limits how deeply a template nests.
const maxDepth = 100

// Load reads one template of a repository. Addresses are the name of the file,
// a number sign and the logical ID, so that templates cannot clash.
func Load(repo fs.FS, name string) (*infra.Model, error) {
	info, err := fs.Stat(repo, name)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxTemplate {
		return nil, fmt.Errorf("%s: larger than %d bytes, which CloudFormation does not accept either", name, maxTemplate)
	}
	data, err := fs.ReadFile(repo, name)
	if err != nil {
		return nil, err
	}
	m, err := Parse(name, data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return m, nil
}

// LoadCDK reads the templates that "cdk synth" wrote for the app in dir.
func LoadCDK(repo fs.FS, dir string) (*infra.Model, error) {
	names, err := fs.Glob(repo, path.Join(dir, "cdk.out", "*.template.json"))
	if err != nil {
		return nil, err
	}
	all := &infra.Model{}
	if len(names) == 0 {
		all.Warn(fmt.Sprintf("%s has no synthesized templates in cdk.out: run cdk synth before scanning", dir))
	}
	for _, name := range names {
		m, err := Load(repo, name)
		if err != nil {
			return nil, err
		}
		all.Resources = append(all.Resources, m.Resources...)
		for _, w := range m.Warnings {
			all.Warn(w)
		}
	}
	return all, nil
}

// Parse reads a template in JSON or YAML.
func Parse(name string, data []byte) (*infra.Model, error) {
	doc, lines, err := decode(data)
	if err != nil {
		return nil, err
	}
	top, ok := doc.(map[string]any)
	if !ok {
		return nil, errors.New("not a CloudFormation template: the document is not a mapping")
	}
	resources, ok := top["Resources"].(map[string]any)
	if !ok {
		return nil, errors.New("not a CloudFormation template: there is no Resources section")
	}
	t := &template{file: name, resources: resources, defaults: map[string]string{}, byID: map[string]*infra.Resource{}, model: &infra.Model{}}
	if params, ok := top["Parameters"].(map[string]any); ok {
		for id, p := range params {
			if def, ok := p.(map[string]any); ok {
				if text, ok := scalar(def["Default"]); ok {
					t.defaults[id] = text
				}
			}
		}
	}
	for _, id := range slices.Sorted(maps.Keys(resources)) {
		t.add(id, lines[id])
	}
	for _, id := range slices.Sorted(maps.Keys(resources)) {
		t.relate(id)
	}
	for _, r := range t.model.Resources {
		slices.Sort(r.Regions)
		r.Regions = slices.Compact(r.Regions)
	}
	return t.model, nil
}

// decode returns a document as maps, lists and scalars, and the line of each
// resource. Short forms such as !Ref become the long forms.
func decode(data []byte) (doc any, lines map[string]int, err error) {
	lines = map[string]int{}
	if trimmed := bytes.TrimSpace(data); bytes.HasPrefix(trimmed, []byte("{")) {
		if err := json.Unmarshal(trimmed, &doc); err != nil {
			return nil, nil, err
		}
		return doc, lines, nil
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, nil, err
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) == 0 {
		return nil, nil, errors.New("the file is empty")
	}
	top := root.Content[0]
	for i := 0; top.Kind == yaml.MappingNode && i+1 < len(top.Content); i += 2 {
		if section := top.Content[i+1]; top.Content[i].Value == "Resources" && section.Kind == yaml.MappingNode {
			for j := 0; j+1 < len(section.Content); j += 2 {
				lines[section.Content[j].Value] = section.Content[j].Line
			}
		}
	}
	doc, err = fromYAML(top, 0)
	return doc, lines, err
}

// fromYAML walks nodes instead of decoding them, because decoding compares
// every pair of keys in a mapping.
func fromYAML(n *yaml.Node, depth int) (any, error) {
	if depth > maxDepth {
		return nil, fmt.Errorf("nested more than %d levels deep", maxDepth)
	}
	var value any
	switch n.Kind {
	case yaml.MappingNode:
		out := make(map[string]any, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			v, err := fromYAML(n.Content[i+1], depth+1)
			if err != nil {
				return nil, err
			}
			out[n.Content[i].Value] = v
		}
		value = out
	case yaml.SequenceNode:
		out := make([]any, 0, len(n.Content))
		for _, item := range n.Content {
			v, err := fromYAML(item, depth+1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		value = out
	case yaml.ScalarNode:
		value = n.Value
		switch n.Tag {
		case "!!bool":
			value = n.Value == "true" || n.Value == "True" || n.Value == "TRUE"
		case "!!null":
			value = nil
		}
	case yaml.DocumentNode, yaml.AliasNode:
		// Templates do not need aliases or nested documents, and aliases allow small
		// files to describe very large documents.
		return nil, errors.New("YAML aliases are not supported in templates")
	default:
		value = nil
	}
	tag, isShort := strings.CutPrefix(n.Tag, "!")
	if !isShort || strings.HasPrefix(tag, "!") {
		return value, nil
	}
	switch tag {
	case "Ref", "Condition":
		return map[string]any{tag: value}, nil
	case "GetAtt":
		if text, ok := value.(string); ok {
			id, attr, _ := strings.Cut(text, ".")
			value = []any{id, attr}
		}
	}
	return map[string]any{"Fn::" + tag: value}, nil
}

type template struct {
	file      string
	resources map[string]any
	defaults  map[string]string
	byID      map[string]*infra.Resource
	model     *infra.Model
}

var kinds = map[string]infra.Kind{
	"AWS::Lambda::Function":                       infra.Function,
	"AWS::Serverless::Function":                   infra.Function,
	"AWS::StepFunctions::StateMachine":            infra.StateMachine,
	"AWS::Serverless::StateMachine":               infra.StateMachine,
	"AWS::SSM::Document":                          infra.Runbook,
	"AWS::IAM::Role":                              infra.Role,
	"AWS::IAM::Policy":                            infra.Policy,
	"AWS::IAM::ManagedPolicy":                     infra.Policy,
	"AWS::KMS::Key":                               infra.Key,
	"AWS::KMS::ReplicaKey":                        infra.Key,
	"AWS::SecretsManager::Secret":                 infra.Secret,
	"AWS::S3::Bucket":                             infra.Bucket,
	"AWS::DynamoDB::Table":                        infra.Table,
	"AWS::DynamoDB::GlobalTable":                  infra.Table,
	"AWS::ECR::Repository":                        infra.Repository,
	"AWS::Route53::RecordSet":                     infra.Record,
	"AWS::Route53::HealthCheck":                   infra.HealthCheck,
	"AWS::Route53RecoveryControl::RoutingControl": infra.RoutingControl,
	"AWS::AutoScaling::AutoScalingGroup":          infra.AutoScalingGroup,
	"AWS::ECS::Service":                           infra.ContainerService,
}

// nameProperties lists the property that names a resource in the cloud.
var nameProperties = map[infra.Kind][]string{
	infra.Function:     {"FunctionName"},
	infra.StateMachine: {"StateMachineName", "Name"},
	infra.Runbook:      {"Name"},
	infra.Role:         {"RoleName"},
	infra.Bucket:       {"BucketName"},
	infra.Table:        {"TableName"},
	infra.Secret:       {"Name"},
	infra.Repository:   {"RepositoryName"},
}

func (t *template) address(id string) string { return t.file + "#" + id }

func (t *template) properties(id string) (resourceType string, props map[string]any) {
	r, _ := t.resources[id].(map[string]any)
	resourceType, _ = r["Type"].(string)
	props, _ = r["Properties"].(map[string]any)
	return resourceType, props
}

func (t *template) add(id string, line int) {
	resourceType, props := t.properties(id)
	if !strings.HasPrefix(resourceType, "AWS::") {
		if strings.HasPrefix(id, "Fn::ForEach") {
			t.model.Warn(fmt.Sprintf("%s uses Fn::ForEach, whose resources were not analyzed: scan the processed template", t.file))
		}
		return
	}
	kind, ok := kinds[resourceType]
	if !ok {
		kind = infra.Other
	}
	out := &infra.Resource{
		Address: t.address(id), Config: t.address(id), Type: resourceType, Kind: kind, Label: id,
		Region: infra.StackRegion, Site: graph.Site{File: t.file, Line: line, Address: t.address(id)},
		Refs: map[string][]string{}, Properties: map[string]string{},
	}
	for _, name := range nameProperties[kind] {
		if text, known := t.text(props[name]); known && text != "" {
			out.Name = text
		}
	}
	for name, value := range props {
		if refs := t.refs(value, 0); len(refs) > 0 {
			out.Refs[deployName(name)] = refs
		}
	}
	out.Recovery = tagged(props["Tags"])
	t.describe(out, props)
	t.byID[id] = out
	t.model.Resources = append(t.model.Resources, out)
}

// deployName gives properties that only matter at deployment the names that
// the model leaves out of dependency searches.
func deployName(property string) string {
	switch property {
	case "Code", "CodeUri", "DefinitionS3Location", "Tags":
		return "source_code_hash"
	}
	return property
}

func tagged(tags any) bool {
	switch v := tags.(type) {
	case []any:
		for _, item := range v {
			tag, ok := item.(map[string]any)
			if ok && tag["Key"] == "ssc:recovery" && fmt.Sprint(tag["Value"]) == "true" {
				return true
			}
		}
	case map[string]any: // the form that AWS::Serverless resources use
		return fmt.Sprint(v["ssc:recovery"]) == "true"
	}
	return false
}

// describe fills in what depends on the kind of the resource.
func (t *template) describe(out *infra.Resource, props map[string]any) {
	set := func(key string, value any) {
		if text, known := t.text(value); known {
			out.Properties[key] = text
		} else if value != nil {
			out.Properties[key] = "unknown"
		}
	}
	switch out.Kind {
	case infra.StateMachine:
		out.Definition = t.document(out.Address, firstSet(props, "DefinitionString", "Definition"))
	case infra.Runbook:
		out.Definition = t.document(out.Address, props["Content"])
	case infra.Role:
		t.rolePolicies(out, props)
	case infra.Policy:
		out.Policies = []infra.Document{*t.document(out.Address, props["PolicyDocument"])}
	case infra.Record:
		set("type", props["Type"])
		set("name", props["Name"])
		out.Properties["routing"] = "simple"
		for property, routing := range map[string]string{"Failover": "failover", "Weight": "weighted", "Region": "latency", "GeoLocation": "geolocation", "MultiValueAnswer": "multivalue"} {
			if props[property] != nil {
				out.Properties["routing"] = routing
			}
		}
		set("failover", props["Failover"])
		out.Properties["health_check"] = fmt.Sprint(props["HealthCheckId"] != nil)
	case infra.HealthCheck:
		if c, ok := props["HealthCheckConfig"].(map[string]any); ok {
			set("type", c["Type"])
		}
	case infra.AutoScalingGroup:
		set("min_size", props["MinSize"])
		set("desired_capacity", props["DesiredCapacity"])
	case infra.ContainerService:
		set("desired_count", props["DesiredCount"])
	case infra.Function:
		set("runtime", props["Runtime"])
		set("handler", props["Handler"])
	case infra.Key, infra.Secret, infra.Bucket, infra.Table, infra.Repository, infra.RoutingControl, infra.Other:
	}
	if out.Kind.Replicable() {
		out.Regions = []string{infra.StackRegion}
		out.ReplicationKnown = true
		t.replicas(out, props)
	}
}

func firstSet(props map[string]any, names ...string) any {
	for _, name := range names {
		if props[name] != nil {
			return props[name]
		}
	}
	return nil
}

// replicas adds the regions that a resource is copied to.
func (t *template) replicas(out *infra.Resource, props map[string]any) {
	region := func(value any) {
		text, known := t.text(value)
		switch {
		case known && awsid.IsRegion(text):
			out.Regions = append(out.Regions, text)
		case known && text == placeholderOf("AWS::Region"):
		default:
			out.ReplicationKnown = false
		}
	}
	each := func(list any, visit func(item map[string]any)) {
		items, ok := list.([]any)
		if !ok && list != nil {
			out.ReplicationKnown = false
		}
		for _, item := range items {
			if m, ok := item.(map[string]any); ok {
				visit(m)
			} else {
				out.ReplicationKnown = false
			}
		}
	}
	switch out.Type {
	case "AWS::KMS::Key":
		// Replicas of a multi-Region key are declared in the stacks of other
		// regions, which this template cannot show.
		if multi, known := t.text(props["MultiRegion"]); !known || multi == "true" {
			out.ReplicationKnown = false
		}
	case "AWS::KMS::ReplicaKey":
		out.Regions = append(out.Regions, infra.OtherRegion)
	case "AWS::SecretsManager::Secret":
		each(props["ReplicaRegions"], func(item map[string]any) { region(item["Region"]) })
	case "AWS::DynamoDB::GlobalTable":
		out.Regions = nil
		each(props["Replicas"], func(item map[string]any) {
			if text, _ := t.text(item["Region"]); text == placeholderOf("AWS::Region") {
				out.Regions = append(out.Regions, infra.StackRegion)
				return
			}
			region(item["Region"])
		})
	case "AWS::S3::Bucket":
		config, ok := props["ReplicationConfiguration"].(map[string]any)
		if !ok {
			out.ReplicationKnown = out.ReplicationKnown && props["ReplicationConfiguration"] == nil
			return
		}
		each(config["Rules"], func(item map[string]any) {
			// The region of the destination is not in the template.
			if status, known := t.text(item["Status"]); !known {
				out.ReplicationKnown = false
			} else if status == "Enabled" {
				out.Regions = append(out.Regions, infra.OtherRegion)
			}
		})
	}
}

// relate handles resources that say something about other resources.
func (t *template) relate(id string) {
	resourceType, props := t.properties(id)
	switch resourceType {
	case "AWS::IAM::Policy", "AWS::IAM::ManagedPolicy":
		policy := t.byID[id]
		for _, role := range t.targets(props["Roles"], infra.Role) {
			role.Policies = append(role.Policies, policy.Policies...)
			// Make the link visible to dependency searches.
			policy.Refs["role"] = append(policy.Refs["role"], role.Config)
		}
	case "AWS::ECR::ReplicationConfiguration":
		config, _ := props["ReplicationConfiguration"].(map[string]any)
		rules, _ := config["Rules"].([]any)
		for _, r := range t.model.Resources {
			if r.Kind == infra.Repository {
				t.registry(r, rules)
			}
		}
	}
}

func (t *template) registry(repo *infra.Resource, rules []any) {
	for _, item := range rules {
		rule, ok := item.(map[string]any)
		if !ok {
			repo.ReplicationKnown = false
			continue
		}
		filters, _ := rule["RepositoryFilters"].([]any)
		matches := len(filters) == 0
		for _, f := range filters {
			filter, _ := f.(map[string]any)
			prefix, known := t.text(filter["Filter"])
			if !known || repo.Name == "" || filter == nil {
				repo.ReplicationKnown = false
				return
			}
			matches = matches || strings.HasPrefix(repo.Name, prefix)
		}
		if !matches {
			continue
		}
		destinations, _ := rule["Destinations"].([]any)
		for _, d := range destinations {
			destination, _ := d.(map[string]any)
			if text, known := t.text(destination["Region"]); known && awsid.IsRegion(text) {
				repo.Regions = append(repo.Regions, text)
			} else {
				repo.ReplicationKnown = false
			}
		}
	}
}

// targets returns the resources of a kind that a list of references names.
func (t *template) targets(list any, kind infra.Kind) []*infra.Resource {
	var out []*infra.Resource
	for _, address := range t.refs(list, 0) {
		id := strings.TrimPrefix(address, t.file+"#")
		if r := t.byID[id]; r != nil && r.Kind == kind {
			out = append(out, r)
		}
	}
	return out
}

func (t *template) rolePolicies(out *infra.Resource, props map[string]any) {
	inline, ok := props["Policies"].([]any)
	if !ok && props["Policies"] != nil {
		out.Policies = append(out.Policies, infra.Document{Address: out.Address})
	}
	for _, item := range inline {
		policy, _ := item.(map[string]any)
		out.Policies = append(out.Policies, *t.document(out.Address, policy["PolicyDocument"]))
	}
	managed, ok := props["ManagedPolicyArns"].([]any)
	if !ok && props["ManagedPolicyArns"] != nil {
		out.Policies = append(out.Policies, infra.Document{Address: out.Address})
	}
	for _, item := range managed {
		if text, known := t.text(item); known {
			out.ManagedPolicies = append(out.ManagedPolicies, text)
			continue
		}
		// A reference to a policy in this template is resolved by relate, if
		// the policy lists the role. Otherwise its content is not known here.
		if len(t.refs(item, 0)) == 0 {
			out.Policies = append(out.Policies, infra.Document{Address: out.Address})
		}
	}
	// Policies attached by reference are added to the role when they are read.
	for _, item := range managed {
		for _, address := range t.refs(item, 0) {
			id := strings.TrimPrefix(address, t.file+"#")
			_, p := t.properties(id)
			if p != nil && p["Roles"] == nil {
				out.Policies = append(out.Policies, *t.document(address, p["PolicyDocument"]))
			}
		}
	}
}

// document renders a value as text. Objects become JSON, and references
// become placeholders.
func (t *template) document(address string, value any) *infra.Document {
	switch v := value.(type) {
	case nil:
		return &infra.Document{Address: address}
	case map[string]any:
		if _, isFunction := function(v); !isFunction {
			data, err := json.Marshal(t.resolve(v, 0))
			return &infra.Document{Address: address, Text: string(data), Known: err == nil}
		}
	}
	text, _ := t.render(value, 0)
	return &infra.Document{Address: address, Text: text, Known: text != ""}
}

func placeholderOf(name string) string { return "${" + name + "}" }

// function returns the name of an intrinsic function, if v is a call of one.
func function(v map[string]any) (string, bool) {
	if len(v) != 1 {
		return "", false
	}
	for name := range v {
		return name, name == "Ref" || strings.HasPrefix(name, "Fn::")
	}
	return "", false
}

// text returns a value as text. known is false if it contains a reference.
func (t *template) text(value any) (text string, known bool) {
	text, known = t.render(value, 0)
	return text, known && value != nil
}

func scalar(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return v, true
	case bool:
		return fmt.Sprint(v), true
	case float64:
		return strings.TrimSuffix(fmt.Sprintf("%.6f", v), ".000000"), true
	}
	return "", false
}

var subVariable = regexp.MustCompile(`\$\{([^!}][^}]*)\}`)

// render returns a value as text, with placeholders for references.
func (t *template) render(value any, depth int) (text string, known bool) {
	if text, ok := scalar(value); ok {
		return text, true
	}
	v, ok := value.(map[string]any)
	if !ok || depth > maxDepth {
		return "", false
	}
	name, _ := function(v)
	switch arg := v[name]; name {
	case "Ref":
		id, _ := arg.(string)
		if def, ok := t.defaults[id]; ok {
			return def, true
		}
		return t.placeholder(id), id == "AWS::Region"
	case "Fn::GetAtt":
		if parts, ok := arg.([]any); ok && len(parts) == 2 {
			return t.placeholder(fmt.Sprint(parts[0])), false
		}
	case "Fn::Sub":
		body := arg
		if list, ok := arg.([]any); ok && len(list) > 0 {
			body = list[0]
		}
		if text, ok := body.(string); ok {
			known = true
			return subVariable.ReplaceAllStringFunc(text, func(m string) string {
				id, _, _ := strings.Cut(m[2:len(m)-1], ".")
				if def, ok := t.defaults[id]; ok {
					return def
				}
				known = false
				return t.placeholder(id)
			}), known
		}
	case "Fn::Join":
		list, _ := arg.([]any)
		if len(list) != 2 {
			return "", false
		}
		separator, _ := list[0].(string)
		items, _ := list[1].([]any)
		parts := make([]string, 0, len(items))
		known = true
		for _, item := range items {
			part, partKnown := t.render(item, depth+1)
			parts = append(parts, part)
			known = known && partKnown
		}
		return strings.Join(parts, separator), known
	}
	return "", false
}

// placeholder names a resource by its address, and anything else by its name.
func (t *template) placeholder(id string) string {
	if _, ok := t.resources[id]; ok {
		return placeholderOf(t.address(id))
	}
	return placeholderOf(id)
}

// resolve replaces function calls inside a document by text.
func (t *template) resolve(value any, depth int) any {
	if depth > maxDepth {
		return nil
	}
	switch v := value.(type) {
	case map[string]any:
		if _, isFunction := function(v); isFunction {
			text, _ := t.render(v, depth)
			return text
		}
		out := make(map[string]any, len(v))
		for key, item := range v {
			out[key] = t.resolve(item, depth+1)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = t.resolve(item, depth+1)
		}
		return out
	}
	return value
}

// refs returns the addresses of the resources that a value refers to.
func (t *template) refs(value any, depth int) []string {
	found := map[string]bool{}
	t.collect(value, depth, found)
	return slices.Sorted(maps.Keys(found))
}

func (t *template) collect(value any, depth int, found map[string]bool) {
	if depth > maxDepth {
		return
	}
	note := func(id string) {
		if _, ok := t.resources[id]; ok {
			found[t.address(id)] = true
		}
	}
	switch v := value.(type) {
	case []any:
		for _, item := range v {
			t.collect(item, depth+1, found)
		}
	case map[string]any:
		for key, item := range v {
			switch text, isText := item.(string); {
			case key == "Ref" && isText:
				note(text)
			case key == "Fn::Sub" && isText:
				for _, m := range subVariable.FindAllStringSubmatch(text, -1) {
					id, _, _ := strings.Cut(m[1], ".")
					note(id)
				}
			case key == "Fn::GetAtt":
				if parts, ok := item.([]any); ok && len(parts) > 0 {
					note(fmt.Sprint(parts[0]))
				}
			}
			t.collect(item, depth+1, found)
		}
	}
}
