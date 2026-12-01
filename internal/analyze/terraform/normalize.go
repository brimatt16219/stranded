package terraform

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/brimatt16219/stranded/internal/awsid"
	"github.com/brimatt16219/stranded/internal/infra"
)

// kinds maps Terraform types to kinds. Other types only matter as steps
// between resources.
var kinds = map[string]infra.Kind{
	"aws_lambda_function":                              infra.Function,
	"aws_sfn_state_machine":                            infra.StateMachine,
	"aws_ssm_document":                                 infra.Runbook,
	"aws_iam_role":                                     infra.Role,
	"aws_iam_policy":                                   infra.Policy,
	"aws_iam_role_policy":                              infra.Policy,
	"aws_iam_role_policy_attachment":                   infra.Policy,
	"aws_kms_key":                                      infra.Key,
	"aws_kms_replica_key":                              infra.Key,
	"aws_secretsmanager_secret":                        infra.Secret,
	"aws_s3_bucket":                                    infra.Bucket,
	"aws_dynamodb_table":                               infra.Table,
	"aws_ecr_repository":                               infra.Repository,
	"aws_route53_record":                               infra.Record,
	"aws_route53_health_check":                         infra.HealthCheck,
	"aws_route53recoverycontrolconfig_routing_control": infra.RoutingControl,
	"aws_autoscaling_group":                            infra.AutoScalingGroup,
	"aws_ecs_service":                                  infra.ContainerService,
}

// names maps types to the attribute that names them in the cloud.
var names = map[string]string{
	"aws_lambda_function": "function_name",
	"aws_s3_bucket":       "bucket",
}

// normalize interprets raw resources.
func normalize(list []*raw) *infra.Model {
	m := &infra.Model{}
	n := &normalizer{model: m, byAddress: map[string]*infra.Resource{}, byConfig: map[string][]*infra.Resource{}}
	slices.SortFunc(list, func(a, b *raw) int { return strings.Compare(a.address, b.address) })
	for _, r := range list {
		if _, taken := n.byAddress[r.address]; taken {
			m.Warn(r.address + " is declared twice, and only the first declaration was analyzed")
			continue
		}
		n.add(r)
	}
	for _, r := range list {
		n.replicate(r)
	}
	for _, r := range list {
		if r.typ == "aws_iam_policy" && !r.data {
			n.byAddress[r.address].Policies = []infra.Document{*document(r, "policy")}
		}
	}
	for _, r := range list {
		n.permissions(r)
	}
	for _, r := range m.Resources {
		if r.Kind.Replicable() {
			slices.Sort(r.Regions)
			r.Regions = slices.Compact(r.Regions)
			if r.Region == "" {
				r.ReplicationKnown = false
			}
		}
	}
	return m
}

type normalizer struct {
	model     *infra.Model
	byAddress map[string]*infra.Resource
	byConfig  map[string][]*infra.Resource
}

func (n *normalizer) add(r *raw) {
	kind, ok := kinds[r.typ]
	if !ok || r.data {
		kind = infra.Other
	}
	nameAttr := names[r.typ]
	if nameAttr == "" {
		nameAttr = "name"
	}
	name, _ := r.str(nameAttr)
	arn, _ := r.str("arn")
	out := &infra.Resource{
		Address: r.address, Config: r.config, Type: r.typ, Kind: kind, Label: r.label,
		Name: name, ARN: arn, Region: region(r), Site: r.site, Refs: r.refs,
		Recovery: tagged(r), Properties: map[string]string{},
	}
	out.Site.Address = r.address
	switch kind {
	case infra.StateMachine:
		out.Definition = document(r, "definition")
	case infra.Runbook:
		out.Definition = document(r, "content")
	case infra.Record:
		record(r, out.Properties)
	case infra.HealthCheck:
		property(r, out.Properties, "type")
	case infra.AutoScalingGroup:
		property(r, out.Properties, "min_size")
		property(r, out.Properties, "desired_capacity")
	case infra.ContainerService:
		property(r, out.Properties, "desired_count")
	case infra.Function:
		property(r, out.Properties, "runtime")
		property(r, out.Properties, "handler")
	case infra.Other, infra.Role, infra.Policy, infra.Key, infra.Secret, infra.Bucket,
		infra.Table, infra.Repository, infra.RoutingControl:
	}
	if kind.Replicable() {
		out.ReplicationKnown = true
		if out.Region != "" {
			out.Regions = []string{out.Region}
		}
	}
	n.byAddress[r.address] = out
	n.byConfig[r.config] = append(n.byConfig[r.config], out)
	n.model.Resources = append(n.model.Resources, out)
}

// region returns where a resource is. The region argument that version 6 of
// the provider added wins over the provider, and the ARN is the last resort.
func region(r *raw) string {
	if value, known := r.str("region"); value != "" && awsid.IsRegion(value) {
		return value
	} else if !known {
		return ""
	}
	if r.providerRegion != "" {
		return r.providerRegion
	}
	arn, _ := r.str("arn")
	if parts := strings.SplitN(arn, ":", 6); len(parts) == 6 && awsid.IsRegion(parts[3]) {
		return parts[3]
	}
	return ""
}

func tagged(r *raw) bool {
	for _, attr := range []string{"tags", "tags_all"} {
		tags, ok := r.values[attr].(map[string]any)
		if ok && fmt.Sprint(tags["ssc:recovery"]) == "true" {
			return true
		}
	}
	return false
}

func document(r *raw, attr string) *infra.Document {
	text, known := r.text(attr)
	return &infra.Document{Address: r.address, Text: text, Known: known}
}

// property copies a plain value. A value that is not known becomes "unknown".
func property(r *raw, properties map[string]string, attr string) {
	switch v := r.values[attr].(type) {
	case nil:
		if hasUnknown(r.unknown[attr]) {
			properties[attr] = "unknown"
		}
	case string:
		if strings.Contains(v, placeholder) {
			v = "unknown"
		}
		properties[attr] = v
	case bool:
		properties[attr] = strconv.FormatBool(v)
	case float64:
		properties[attr] = strconv.FormatFloat(v, 'f', -1, 64)
	default:
		properties[attr] = "unknown"
	}
}

// routings maps blocks of a record to the routing policy they select.
var routings = map[string]string{
	"failover_routing_policy":          "failover",
	"weighted_routing_policy":          "weighted",
	"latency_routing_policy":           "latency",
	"geolocation_routing_policy":       "geolocation",
	"geoproximity_routing_policy":      "geoproximity",
	"cidr_routing_policy":              "cidr",
	"multivalue_answer_routing_policy": "multivalue",
}

func record(r *raw, properties map[string]string) {
	property(r, properties, "type")
	property(r, properties, "name")
	properties["routing"] = "simple"
	for _, attr := range slices.Sorted(maps.Keys(routings)) {
		list, _ := r.blocks(attr)
		if len(list) > 0 || r.values[attr] == true {
			properties["routing"] = routings[attr]
		}
		if attr == "failover_routing_policy" && len(list) > 0 {
			if role, known := list[0].str("type"); known {
				properties["failover"] = role
			}
		}
	}
	id, known := r.str("health_check_id")
	properties["health_check"] = strconv.FormatBool(id != "" || !known || len(r.refs["health_check_id"]) > 0)
}

// replicate follows the ways a resource is copied to other regions.
func (n *normalizer) replicate(r *raw) {
	if r.data {
		return
	}
	switch r.typ {
	case "aws_kms_replica_key":
		n.join(r, "primary_key_arn", infra.Key)
	case "aws_kms_key":
		if _, known := r.boolean("multi_region"); !known {
			n.doubt(n.byAddress[r.address])
		}
	case "aws_secretsmanager_secret":
		n.listed(n.byAddress[r.address], r, "region")
	case "aws_dynamodb_table":
		n.listed(n.byAddress[r.address], r, "region_name")
	case "aws_dynamodb_table_replica":
		n.join(r, "global_table_arn", infra.Table)
	case "aws_dynamodb_global_table":
		n.globalTable(r)
	case "aws_s3_bucket":
		n.bucket(r, []*infra.Resource{n.byAddress[r.address]}, "replication_configuration")
	case "aws_s3_bucket_replication_configuration":
		n.bucket(r, n.targets(r, "bucket", infra.Bucket), "")
	case "aws_ecr_replication_configuration":
		n.registry(r)
	}
}

// doubt marks the list of regions as incomplete.
func (n *normalizer) doubt(list ...*infra.Resource) {
	for _, r := range list {
		r.ReplicationKnown = false
	}
}

// targets returns the resources of a kind that an attribute refers to.
func (n *normalizer) targets(r *raw, attr string, kind infra.Kind) []*infra.Resource {
	var out []*infra.Resource
	for _, address := range r.refs[attr] {
		for _, t := range n.byConfig[address] {
			if t.Kind == kind {
				out = append(out, t)
			}
		}
	}
	return out
}

// join handles a resource that is a copy of another one. Both then exist in
// all their regions.
func (n *normalizer) join(r *raw, attr string, kind infra.Kind) {
	copied := n.byAddress[r.address]
	primaries := n.targets(r, attr, kind)
	if len(primaries) == 0 {
		n.model.Warn(r.address + " is a replica of a resource that was not found")
		n.doubt(copied)
		return
	}
	for _, p := range primaries {
		if copied.Region == "" {
			n.doubt(p)
			continue
		}
		p.Regions = append(p.Regions, copied.Region)
		if copied.Kind.Replicable() {
			copied.Regions = append(copied.Regions, p.Region)
		}
	}
}

// listed handles a resource with replica blocks, which name regions.
func (n *normalizer) listed(out *infra.Resource, r *raw, attr string) {
	list, known := r.blocks("replica")
	if !known {
		n.doubt(out)
	}
	for _, b := range list {
		value, known := b.str(attr)
		switch {
		case known && awsid.IsRegion(value):
			out.Regions = append(out.Regions, value)
		default:
			n.doubt(out)
		}
	}
}

// globalTable handles the first version of global tables, which joins tables
// by name.
func (n *normalizer) globalTable(r *raw) {
	name, known := r.str("name")
	for _, t := range n.model.Resources {
		if t.Kind != infra.Table {
			continue
		}
		switch {
		case !known || t.Name == "":
			if slices.Contains(r.refs["name"], t.Config) {
				n.listed(t, r, "region_name")
			}
		case t.Name == name:
			n.listed(t, r, "region_name")
		}
	}
}

// bucket handles S3 replication rules. Without a nested name, the rules are
// blocks of r itself.
func (n *normalizer) bucket(r *raw, sources []*infra.Resource, nested string) {
	refs := r.refs["rule"]
	rules, known := r.blocks("rule")
	if nested != "" {
		refs = r.refs[nested]
		rules, known = nestedRules(r, nested)
	}
	if !known {
		n.doubt(sources...)
	}
	enabled := 0
	for _, rule := range rules {
		status, statusKnown := rule.str("status")
		if !statusKnown {
			n.doubt(sources...)
		}
		if !statusKnown || strings.EqualFold(status, "Enabled") {
			enabled++
		}
	}
	if enabled == 0 {
		return
	}
	found := n.destinations(refs, sources)
	for _, s := range sources {
		s.Regions = append(s.Regions, found...)
	}
	// A destination outside the configuration has an unknown region.
	if len(found) < enabled {
		n.doubt(sources...)
	}
}

// nestedRules returns the rules of the old form, inside the bucket itself.
func nestedRules(r *raw, name string) (rules []block, known bool) {
	outer, known := r.blocks(name)
	for _, b := range outer {
		inner, innerKnown := b.blocks("rules")
		rules = append(rules, inner...)
		known = known && innerKnown
	}
	return rules, known
}

// destinations returns the regions of the buckets that rules refer to.
func (n *normalizer) destinations(refs []string, sources []*infra.Resource) []string {
	var out []string
	for _, address := range refs {
		for _, d := range n.byConfig[address] {
			if d.Kind == infra.Bucket && d.Region != "" && !slices.Contains(sources, d) {
				out = append(out, d.Region)
			}
		}
	}
	return out
}

// registry handles ECR, where one setting covers the repositories of a region.
func (n *normalizer) registry(r *raw) {
	own := n.byAddress[r.address].Region
	for _, repo := range n.model.Resources {
		if repo.Kind != infra.Repository || (own != "" && repo.Region != "" && own != repo.Region) {
			continue
		}
		if own == "" {
			n.doubt(repo)
		}
		outer, known := r.blocks("replication_configuration")
		if !known {
			n.doubt(repo)
		}
		for _, o := range outer {
			rules, known := o.blocks("rule")
			if !known {
				n.doubt(repo)
			}
			for _, rule := range rules {
				n.registryRule(repo, rule)
			}
		}
	}
}

func (n *normalizer) registryRule(repo *infra.Resource, rule block) {
	filters, known := rule.blocks("repository_filter")
	if !known {
		n.doubt(repo)
		return
	}
	matches := len(filters) == 0
	for _, f := range filters {
		prefix, known := f.str("filter")
		if !known || repo.Name == "" {
			n.doubt(repo)
			return
		}
		matches = matches || strings.HasPrefix(repo.Name, prefix)
	}
	if !matches {
		return
	}
	destinations, known := rule.blocks("destination")
	if !known {
		n.doubt(repo)
	}
	for _, d := range destinations {
		if value, known := d.str("region"); known && awsid.IsRegion(value) {
			repo.Regions = append(repo.Regions, value)
		} else {
			n.doubt(repo)
		}
	}
}

// permissions collects the policies of roles. The content of managed policies
// is already there.
func (n *normalizer) permissions(r *raw) {
	if r.data {
		return
	}
	out := n.byAddress[r.address]
	switch r.typ {
	case "aws_iam_role_policy":
		doc := *document(r, "policy")
		out.Policies = []infra.Document{doc}
		for _, role := range n.roles(r, "role") {
			role.Policies = append(role.Policies, doc)
		}
	case "aws_iam_role":
		list, known := r.blocks("inline_policy")
		if !known {
			out.Policies = append(out.Policies, infra.Document{Address: r.address})
		}
		for _, b := range list {
			text, ok := b.values["policy"].(string)
			out.Policies = append(out.Policies, infra.Document{Address: r.address, Text: text, Known: ok})
		}
		arns, ok := r.values["managed_policy_arns"].([]any)
		if !ok && (hasUnknown(r.unknown["managed_policy_arns"]) || r.values["managed_policy_arns"] != nil) {
			out.Policies = append(out.Policies, infra.Document{Address: r.address})
		}
		for _, v := range arns {
			n.attach(r, out, v)
		}
	case "aws_iam_role_policy_attachment":
		for _, role := range n.roles(r, "role") {
			n.attach(r, role, r.values["policy_arn"])
		}
	}
}

// roles returns the roles that an attribute names, by reference or by name.
func (n *normalizer) roles(r *raw, attr string) []*infra.Resource {
	out := n.targets(r, attr, infra.Role)
	if name, known := r.str(attr); known && name != "" {
		for _, t := range n.model.Resources {
			if t.Kind != infra.Role || t.Name != name || slices.Contains(out, t) {
				continue
			}
			out = append(out, t)
			// Make the link visible to dependency searches as well.
			refs := maps.Clone(n.byAddress[r.address].Refs)
			if refs == nil {
				refs = map[string][]string{}
			}
			refs[attr] = append(slices.Clone(refs[attr]), t.Config)
			n.byAddress[r.address].Refs = refs
		}
	}
	return out
}

// attach adds a managed policy to a role: the document if the policy is in the
// configuration, or else its ARN.
func (n *normalizer) attach(r *raw, role *infra.Resource, arn any) {
	found := false
	for _, attr := range []string{"policy_arn", "managed_policy_arns"} {
		for _, p := range n.targets(r, attr, infra.Policy) {
			found = true
			if !slices.ContainsFunc(role.Policies, func(d infra.Document) bool { return d.Address == p.Address }) {
				role.Policies = append(role.Policies, p.Policies...)
			}
		}
	}
	text, known := str(arn, nil)
	switch {
	case found:
	case known && text != "":
		role.ManagedPolicies = append(role.ManagedPolicies, text)
	default:
		role.Policies = append(role.Policies, infra.Document{Address: r.address})
	}
}
