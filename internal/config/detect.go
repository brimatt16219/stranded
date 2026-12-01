package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// maxTemplate limits the files that Detect parses.
const maxTemplate = 1 << 20

// Detected is what a repository contains.
type Detected struct {
	Inputs Inputs
	// Workflows lists GitHub Actions workflows.
	Workflows []string
	// Candidates lists workflows and scripts whose names suggest recovery.
	Candidates []Run
	// Warnings lists files that could not be inspected.
	Warnings []string
}

// skipped directories hold generated files or other people's code. Hidden
// directories other than .github are skipped too.
var skipped = map[string]bool{"node_modules": true, "vendor": true, "cdk.out": true}

var recoveryWord = regexp.MustCompile(`(?i)(^|[^a-z])(failover|fail-over|recover|recovery|emergency|disaster|promote|evacuate|dr)([^a-z]|$)`)

// Detect inspects a repository without following symbolic links.
func Detect(repo fs.FS) (*Detected, error) {
	d := &Detected{}
	err := fs.WalkDir(repo, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		base := path.Base(name)
		if !portable(name) {
			d.Warnings = append(d.Warnings, fmt.Sprintf("%q was not inspected, because not every system allows its name", name))
			if entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if entry.IsDir() {
			hidden := strings.HasPrefix(base, ".") && name != "." && name != ".github"
			if hidden || skipped[base] {
				return fs.SkipDir
			}
			return nil
		}
		if entry.Type().IsRegular() {
			return d.file(repo, name, base)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.Sort(d.Inputs.Terraform)
	d.Inputs.Terraform = slices.Compact(d.Inputs.Terraform)
	return d, nil
}

func (d *Detected) file(repo fs.FS, name, base string) error {
	ext := path.Ext(base)
	isYAML := ext == ".yml" || ext == ".yaml"
	switch {
	case path.Dir(name) == ".github/workflows" && isYAML:
		d.Workflows = append(d.Workflows, name)
		if recoveryWord.MatchString(base) {
			d.Candidates = append(d.Candidates, Run{Workflow: name})
		}
	case ext == ".tf" || strings.HasSuffix(base, ".tf.json"):
		d.Inputs.Terraform = append(d.Inputs.Terraform, path.Dir(name))
	case base == "cdk.json":
		d.Inputs.CDK = append(d.Inputs.CDK, path.Dir(name))
	case ext == ".sh" && recoveryWord.MatchString(base):
		d.Candidates = append(d.Candidates, Run{Script: name})
	case isYAML || ext == ".json" || ext == ".template":
		return d.template(repo, name)
	}
	return nil
}

// template records name if it is a CloudFormation template.
func (d *Detected) template(repo fs.FS, name string) error {
	info, err := fs.Stat(repo, name)
	if err != nil {
		return err
	}
	if info.Size() > maxTemplate {
		d.Warnings = append(d.Warnings, fmt.Sprintf("%s is larger than %d bytes and was not inspected", name, maxTemplate))
		return nil
	}
	data, err := fs.ReadFile(repo, name)
	if err != nil {
		return err
	}
	// Most YAML and JSON files are something else. A template cannot avoid
	// this text, because it is part of every resource type.
	if !bytes.Contains(data, []byte("AWS::")) {
		return nil
	}
	is, err := isTemplate(data)
	if err != nil {
		d.Warnings = append(d.Warnings, fmt.Sprintf("%s mentions AWS resource types but could not be read: %v", name, err))
		return nil
	}
	if is {
		d.Inputs.CloudFormation = append(d.Inputs.CloudFormation, name)
	}
	return nil
}

// isTemplate reports whether a document has a resource of an AWS type. It walks
// the syntax tree instead of decoding, because decoding compares every pair of
// keys in a mapping. JSON is read as JSON, since YAML does not allow its tabs.
func isTemplate(data []byte) (bool, error) {
	if trimmed := bytes.TrimSpace(data); bytes.HasPrefix(trimmed, []byte("{")) {
		return isJSONTemplate(trimmed)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return false, err
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return false, nil
	}
	resources := value(doc.Content[0], "Resources")
	if resources == nil || resources.Kind != yaml.MappingNode {
		return false, nil
	}
	for i := 1; i < len(resources.Content); i += 2 {
		if t := value(resources.Content[i], "Type"); t != nil && strings.HasPrefix(t.Value, "AWS::") {
			return true, nil
		}
	}
	return false, nil
}

// value returns the value of a key in a mapping, or nil.
func value(n *yaml.Node, key string) *yaml.Node {
	if n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	if n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			v := n.Content[i+1]
			if v.Kind == yaml.AliasNode {
				return v.Alias
			}
			return v
		}
	}
	return nil
}

func isJSONTemplate(data []byte) (bool, error) {
	var doc struct {
		Resources json.RawMessage `json:"Resources"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return false, err
	}
	var resources map[string]json.RawMessage
	if json.Unmarshal(doc.Resources, &resources) != nil {
		return false, nil //nolint:nilerr // It is valid JSON of another shape.
	}
	for _, raw := range resources {
		var r struct {
			Type string `json:"Type"`
		}
		if json.Unmarshal(raw, &r) == nil && strings.HasPrefix(r.Type, "AWS::") {
			return true, nil
		}
	}
	return false, nil
}
