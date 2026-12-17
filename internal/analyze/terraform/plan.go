package terraform

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"

	tfjson "github.com/hashicorp/terraform-json"

	"github.com/brimatt16219/stranded/internal/awsid"
	"github.com/brimatt16219/stranded/internal/infra"
)

// maxPlan limits plan files. Plans of large systems have tens of megabytes.
const maxPlan = 256 << 20

// maxDepth limits nested modules and blocks.
const maxDepth = 100

// LoadPlan reads the output of "terraform show -json" for a plan.
func LoadPlan(file string) (m *infra.Model, err error) {
	f, err := os.Open(file) //nolint:gosec // The user chooses the plan.
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	data, err := io.ReadAll(io.LimitReader(f, maxPlan+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPlan {
		return nil, fmt.Errorf("%s: larger than %d bytes", file, maxPlan)
	}
	m, err = ParsePlan(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	return m, nil
}

// ParsePlan reads a plan in JSON form.
func ParsePlan(data []byte) (*infra.Model, error) {
	plan := &tfjson.Plan{}
	if err := plan.UnmarshalJSON(data); err != nil {
		return nil, fmt.Errorf("not a Terraform plan in JSON form: %w", err)
	}
	if plan.PlannedValues == nil || plan.PlannedValues.RootModule == nil {
		return nil, errors.New("the plan has no planned values: use terraform show -json on a saved plan")
	}
	p := &planReader{plan: plan, configs: map[string]*planConfig{}, unknown: map[string]map[string]any{}, found: map[string]*raw{}}
	if err := p.read(); err != nil {
		return nil, err
	}
	m := normalize(slices.Collect(maps.Values(p.found)))
	for _, w := range p.warnings {
		m.Warn(w)
	}
	return m, nil
}

type planReader struct {
	plan     *tfjson.Plan
	configs  map[string]*planConfig
	unknown  map[string]map[string]any
	found    map[string]*raw
	warnings []string
}

// read collects everything that the plan describes.
func (p *planReader) read() error {
	plan := p.plan
	for _, c := range plan.ResourceChanges {
		if c != nil && c.Change != nil {
			if u, ok := c.Change.AfterUnknown.(map[string]any); ok {
				p.unknown[c.Address] = u
			}
		}
	}
	if plan.Config != nil && plan.Config.RootModule != nil {
		if err := p.module(plan.Config.RootModule, newScope("", nil), 0); err != nil {
			return err
		}
	} else {
		p.warnings = append(p.warnings, "the plan has no configuration, so references between resources are missing")
	}
	// Data sources that were read during planning are in the prior state.
	if plan.PriorState != nil && plan.PriorState.Values != nil {
		if err := p.values(plan.PriorState.Values.RootModule, true, 0); err != nil {
			return err
		}
	}
	if err := p.values(plan.PlannedValues.RootModule, false, 0); err != nil {
		return err
	}
	p.unread()
	return nil
}

// planConfig is the configuration of a resource.
type planConfig struct {
	resource *tfjson.ConfigResource
	scope    *scope
}

var errDeep = fmt.Errorf("modules or blocks are nested more than %d levels deep", maxDepth)

// module records the configuration of a module and its children.
func (p *planReader) module(m *tfjson.ConfigModule, s *scope, depth int) error {
	if depth > maxDepth {
		return errDeep
	}
	for name, o := range m.Outputs {
		if o != nil {
			s.outputs[name] = references(o.Expression, 0)
		}
	}
	for _, r := range m.Resources {
		if r != nil {
			p.configs[s.prefix+r.Address] = &planConfig{r, s}
		}
	}
	for name, call := range m.ModuleCalls {
		if call == nil || call.Module == nil {
			continue
		}
		child := newScope(s.prefix+"module."+name+".", s)
		for arg, e := range call.Expressions {
			child.args[arg] = references(e, 0)
		}
		s.children[name] = child
		if err := p.module(call.Module, child, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// references returns every reference in an expression and its nested blocks.
func references(e *tfjson.Expression, depth int) []string {
	if e == nil || e.ExpressionData == nil || depth > maxDepth {
		return nil
	}
	out := slices.Clone(e.References)
	for _, b := range e.NestedBlocks {
		for _, nested := range b {
			out = append(out, references(nested, depth+1)...)
		}
	}
	return out
}

// values collects resources with their values. From the prior state, only data
// sources are taken, because planned values describe everything else.
func (p *planReader) values(m *tfjson.StateModule, onlyData bool, depth int) error {
	if m == nil {
		return nil
	}
	if depth > maxDepth {
		return errDeep
	}
	for _, r := range m.Resources {
		if r == nil || (onlyData && r.Mode != tfjson.DataResourceMode) {
			continue
		}
		p.resource(r)
	}
	for _, child := range m.ChildModules {
		if err := p.values(child, onlyData, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// optional lists attributes that the provider fills in if they are not set. A
// plan calls them unknown, but leaving them out has a known meaning: no
// replication, and no policies.
var optional = []string{"multi_region", "replication_configuration", "inline_policy", "managed_policy_arns"}

func (p *planReader) resource(r *tfjson.StateResource) {
	if !strings.HasPrefix(r.Type, "aws_") {
		return
	}
	out := &raw{
		address: r.Address, config: withoutKeys(r.Address), typ: r.Type, label: r.Name,
		data: r.Mode == tfjson.DataResourceMode, values: r.AttributeValues, unknown: p.unknown[r.Address],
	}
	if c, ok := p.configs[out.config]; ok {
		out.refs, out.providerRegion = p.configured(c)
		out.unknown = maps.Clone(out.unknown)
		for _, attr := range optional {
			if _, set := c.resource.Expressions[attr]; !set {
				delete(out.unknown, attr)
			}
		}
	}
	p.found[r.Address] = out
}

func (p *planReader) configured(c *planConfig) (refs map[string][]string, region string) {
	refs = map[string][]string{}
	for attr, e := range c.resource.Expressions {
		if list := c.scope.resolve(references(e, 0)); len(list) > 0 {
			refs[attr] = list
		}
	}
	return refs, p.providerRegion(c.resource.ProviderConfigKey)
}

// unread adds data sources that are read during apply. Their values are not
// known, but references through them are.
func (p *planReader) unread() {
	read := map[string]bool{}
	for _, r := range p.found {
		read[r.config] = true
	}
	for address, c := range p.configs {
		if c.resource.Mode != tfjson.DataResourceMode || !strings.HasPrefix(c.resource.Type, "aws_") {
			continue
		}
		if read[address] {
			continue
		}
		refs, region := p.configured(c)
		p.found[address] = &raw{address: address, config: address, typ: c.resource.Type, label: c.resource.Name, data: true, refs: refs, providerRegion: region}
	}
}

// providerRegion returns the region of a provider configuration, if it is a
// constant or a variable of the root module.
func (p *planReader) providerRegion(key string) string {
	c := p.plan.Config.ProviderConfigs[key]
	if c == nil {
		return ""
	}
	e := c.Expressions["region"]
	if e == nil || e.ExpressionData == nil {
		return ""
	}
	if text, ok := e.ConstantValue.(string); ok {
		return validRegion(text)
	}
	if len(e.References) == 1 && c.ModuleAddress == "" {
		if name, ok := strings.CutPrefix(e.References[0], "var."); ok {
			return p.rootVariable(name)
		}
	}
	return ""
}

func (p *planReader) rootVariable(name string) string {
	if v := p.plan.Variables[name]; v != nil {
		if text, ok := v.Value.(string); ok {
			return validRegion(text)
		}
	}
	if v := p.plan.Config.RootModule.Variables[name]; v != nil {
		if text, ok := v.Default.(string); ok {
			return validRegion(text)
		}
	}
	return ""
}

func validRegion(text string) string {
	if awsid.IsRegion(text) {
		return text
	}
	return ""
}
