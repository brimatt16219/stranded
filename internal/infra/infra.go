// Package infra is a model of cloud resources that does not depend on the tool
// that declares them.
package infra

import (
	"maps"
	"slices"

	"github.com/brimatt16219/stranded/internal/graph"
)

// Kind is what a resource is.
type Kind string

// Kinds of resources that rules and analyzers care about.
const (
	Other            Kind = "other"
	Function         Kind = "function"
	StateMachine     Kind = "state-machine"
	Runbook          Kind = "runbook"
	Role             Kind = "role"
	Policy           Kind = "policy"
	Key              Kind = "kms-key"
	Secret           Kind = "secret"
	Bucket           Kind = "bucket"
	Table            Kind = "table"
	Repository       Kind = "repository"
	Record           Kind = "dns-record"
	HealthCheck      Kind = "health-check"
	RoutingControl   Kind = "routing-control"
	AutoScalingGroup Kind = "auto-scaling-group"
	ContainerService Kind = "container-service"
)

// Replicable reports whether SSC006 expects resources of a kind to exist in
// every operating region.
func (k Kind) Replicable() bool {
	switch k {
	case Key, Secret, Bucket, Table, Repository:
		return true
	case Other, Function, StateMachine, Runbook, Role, Policy, Record, HealthCheck,
		RoutingControl, AutoScalingGroup, ContainerService:
	}
	return false
}

// always reports whether resources of a kind are in the graph even if nothing
// reaches them, because they say how failover works.
func (k Kind) always() bool {
	return k == Record || k == HealthCheck || k == RoutingControl
}

// Regions that templates cannot name. A CloudFormation template does not say
// where its stack is deployed, and a replication target can be outside it.
const (
	StackRegion = "stack-region"
	OtherRegion = "another-region"
)

// Document is a policy or a definition.
type Document struct {
	// Address is the resource that holds the document.
	Address string
	// Text may contain placeholders such as ${aws_sqs_queue.a.arn}. It is
	// empty if Known is false.
	Text  string
	Known bool
}

// Resource is one declared resource.
type Resource struct {
	// Address is unique in a model. Config is the address without instance
	// keys, as references use it.
	Address string
	Config  string
	Type    string
	Kind    Kind
	// Label is the name of the resource in the configuration, and Name its
	// name in the cloud, if known.
	Label string
	Name  string
	ARN   string
	// Region is empty if it is unknown or the resource is global.
	Region string
	Site   graph.Site
	// Recovery is true if the resource is tagged ssc:recovery = true.
	Recovery bool

	// Regions lists every region a replicable resource exists in. It is
	// complete only if ReplicationKnown is true.
	Regions          []string
	ReplicationKnown bool

	// Refs maps attributes to the Config addresses they refer to.
	Refs map[string][]string
	// Definition is the body of a state machine or a runbook.
	Definition *Document
	// Policies are the permissions of a role or the content of a policy.
	Policies []Document
	// ManagedPolicies are ARNs of policies attached to a role.
	ManagedPolicies []string
	// Properties holds facts for rules. It never holds environment variables,
	// passwords or other free-form values.
	Properties map[string]string
}

// References returns everything a resource refers to, without attributes that
// matter only when it is deployed.
func (r *Resource) References() []string {
	var out []string
	for attr, refs := range r.Refs {
		if !deployOnly[attr] {
			out = append(out, refs...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// deployOnly lists attributes that name where code comes from, and links that
// order deployment. Running code does not depend on them.
var deployOnly = map[string]bool{
	"s3_bucket": true, "s3_key": true, "filename": true, "image_uri": true,
	"source_code_hash": true, "depends_on": true, "lifecycle": true, "tags": true,
	"provider": true, "count": true, "for_each": true,
}

// Model is a set of resources and what could not be understood about them.
type Model struct {
	Resources []*Resource
	// Warnings lists gaps, which reports must show.
	Warnings []string
}

// Warn records a gap, once.
func (m *Model) Warn(text string) {
	if !slices.Contains(m.Warnings, text) {
		m.Warnings = append(m.Warnings, text)
	}
}

// Merge adds what is known about the same resources from another source, such
// as places and references from HCL for resources from a plan. Resources that
// only other has are left out.
func (m *Model) Merge(other *Model) {
	byConfig := map[string]*Resource{}
	for _, r := range other.Resources {
		byConfig[r.Config] = r
	}
	configOf := map[string]string{}
	for _, r := range m.Resources {
		configOf[r.Address] = r.Config
	}
	for _, r := range m.Resources {
		o, ok := byConfig[r.Config]
		if !ok {
			continue
		}
		if r.Site.File == "" {
			r.Site.File, r.Site.Line = o.Site.File, o.Site.Line
		}
		// A document that refers to other resources is not known before apply.
		// HCL shows it with placeholders.
		if d := o.Definition; r.Definition != nil && !r.Definition.Known && d != nil && d.Known {
			r.Definition = &Document{Address: r.Definition.Address, Text: d.Text, Known: true}
		}
		for i := range r.Policies {
			for _, d := range o.Policies {
				if p := &r.Policies[i]; !p.Known && d.Known && configOf[p.Address] == d.Address {
					p.Text, p.Known = d.Text, true
				}
			}
		}
		refs := maps.Clone(r.Refs)
		if refs == nil {
			refs = map[string][]string{}
		}
		for attr, list := range o.Refs {
			all := append(slices.Clone(refs[attr]), list...)
			slices.Sort(all)
			refs[attr] = slices.Compact(all)
		}
		r.Refs = refs
	}
}
