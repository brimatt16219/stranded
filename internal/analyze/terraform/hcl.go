package terraform

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	hcljson "github.com/hashicorp/hcl/v2/json"
	"github.com/zclconf/go-cty/cty"

	"github.com/brimatt16219/stranded/internal/graph"
	"github.com/brimatt16219/stranded/internal/infra"
)

// maxHCL limits one HCL file, and maxModules the module calls.
const (
	maxHCL     = 256 << 10
	maxModules = 1000
)

var errModules = fmt.Errorf("more than %d module calls, or more than %d levels of them", maxModules, maxDepth)

// LoadHCL reads the HCL files of a directory of a repository and the local
// modules they use. It evaluates literals, variable defaults, locals and a few
// functions. Everything else is unknown.
func LoadHCL(repo fs.FS, dir string) (*infra.Model, error) {
	h := &hclReader{repo: repo, model: &infra.Model{}}
	root := &module{dir: dir, scope: newScope("", nil), providers: map[string]string{}}
	if err := h.module(root, nil, 0); err != nil {
		return nil, err
	}
	for _, resolve := range h.pending {
		resolve()
	}
	m := normalize(h.found)
	for _, w := range h.model.Warnings {
		m.Warn(w)
	}
	return m, nil
}

type hclReader struct {
	repo    fs.FS
	found   []*raw
	pending []func()
	model   *infra.Model
	modules int
}

// module is a directory of HCL files, as one call uses it.
type module struct {
	dir   string
	scope *scope
	// providers maps configurations, such as "aws.west", to regions.
	providers map[string]string
	vars      map[string]cty.Value
	locals    map[string]cty.Value
}

var fileSchema = &hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{
	{Type: "resource", LabelNames: []string{"type", "name"}},
	{Type: "data", LabelNames: []string{"type", "name"}},
	{Type: "provider", LabelNames: []string{"name"}},
	{Type: "variable", LabelNames: []string{"name"}},
	{Type: "output", LabelNames: []string{"name"}},
	{Type: "module", LabelNames: []string{"name"}},
	{Type: "locals"},
}}

// module reads a directory. Args are the arguments of the call, already
// evaluated in the calling module.
func (h *hclReader) module(m *module, args map[string]cty.Value, depth int) error {
	// Modules that call each other twice would multiply at every level.
	h.modules++
	if depth > maxDepth || h.modules > maxModules {
		return errModules
	}
	blocks, err := h.files(m.dir)
	if err != nil {
		return err
	}
	byType := map[string][]*hcl.Block{}
	for _, b := range blocks {
		byType[b.Type] = append(byType[b.Type], b)
	}
	m.vars = map[string]cty.Value{}
	for _, b := range byType["variable"] {
		m.vars[b.Labels[0]] = h.variable(b, args)
	}
	h.locals(m, byType["locals"])
	for _, b := range byType["provider"] {
		h.provider(m, b)
	}
	for _, b := range byType["output"] {
		if a := h.attributes(b.Body)["value"]; a != nil {
			m.scope.outputs[b.Labels[0]] = refNames(a.Expr.Variables())
		}
	}
	for _, kind := range []string{"resource", "data"} {
		for _, b := range byType[kind] {
			h.resource(m, b)
		}
	}
	for _, b := range byType["module"] {
		if err := h.call(m, b, depth); err != nil {
			return err
		}
	}
	return nil
}

// files parses the HCL files of a directory.
func (h *hclReader) files(dir string) ([]*hcl.Block, error) {
	entries, err := fs.ReadDir(h.repo, dir)
	if err != nil {
		return nil, err
	}
	var out []*hcl.Block
	for _, e := range entries {
		name := path.Join(dir, e.Name())
		isJSON := strings.HasSuffix(name, ".tf.json")
		if !e.Type().IsRegular() || (!isJSON && path.Ext(name) != ".tf") {
			continue
		}
		data, err := h.read(name)
		if err != nil {
			return nil, err
		}
		if data == nil {
			continue
		}
		var file *hcl.File
		var diags hcl.Diagnostics
		if isJSON {
			file, diags = hcljson.Parse(data, name)
		} else {
			file, diags = hclsyntax.ParseConfig(data, name, hcl.InitialPos)
		}
		h.diagnostics(name, diags)
		if file == nil || file.Body == nil {
			continue
		}
		content, _, diags := file.Body.PartialContent(fileSchema)
		h.diagnostics(name, diags)
		out = append(out, content.Blocks...)
	}
	return out, nil
}

// read returns the content of a file, or nil if it must not be parsed.
func (h *hclReader) read(name string) ([]byte, error) {
	info, err := fs.Stat(h.repo, name)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxHCL {
		h.model.Warn(fmt.Sprintf("%s is larger than %d bytes and was not analyzed", name, maxHCL))
		return nil, nil
	}
	data, err := fs.ReadFile(h.repo, name)
	if err != nil {
		return nil, err
	}
	if problem := unsafe(name, data); problem != "" {
		h.model.Warn(fmt.Sprintf("%s %s and was not analyzed: use a plan", name, problem))
		return nil, nil
	}
	return data, nil
}

func (h *hclReader) diagnostics(name string, diags hcl.Diagnostics) {
	for _, d := range diags {
		if d.Severity != hcl.DiagError {
			continue
		}
		place := name
		if d.Subject != nil {
			place = fmt.Sprintf("%s:%d", name, d.Subject.Start.Line)
		}
		h.model.Warn(fmt.Sprintf("%s: %s", place, d.Summary))
	}
}

// attributes returns the attributes of a body and ignores its nested blocks.
func (h *hclReader) attributes(body hcl.Body) map[string]*hcl.Attribute {
	if native, ok := body.(*hclsyntax.Body); ok {
		out := make(map[string]*hcl.Attribute, len(native.Attributes))
		for name, a := range native.Attributes {
			out[name] = a.AsHCLAttribute()
		}
		return out
	}
	attrs, diags := body.JustAttributes()
	h.diagnostics(body.MissingItemRange().Filename, diags)
	return attrs
}

func (h *hclReader) variable(b *hcl.Block, args map[string]cty.Value) cty.Value {
	if v, ok := args[b.Labels[0]]; ok {
		return v
	}
	if a := h.attributes(b.Body)["default"]; a != nil {
		return evaluate(a.Expr, nil)
	}
	return cty.DynamicVal
}

// locals evaluates local values. They can refer to each other in any order, so
// each is evaluated once, after the ones it refers to.
func (h *hclReader) locals(m *module, list []*hcl.Block) {
	exprs := map[string]hcl.Expression{}
	for _, b := range list {
		for name, a := range h.attributes(b.Body) {
			exprs[name] = a.Expr
			m.scope.locals[name] = refNames(a.Expr.Variables())
		}
	}
	m.locals = map[string]cty.Value{}
	var settle func(name string, depth int)
	settle = func(name string, depth int) {
		if _, done := m.locals[name]; done {
			return
		}
		// Until it has a value, a local in a cycle is unknown.
		m.locals[name] = cty.DynamicVal
		if depth > maxDepth {
			return
		}
		for _, ref := range m.scope.locals[name] {
			parts := strings.Split(ref, ".")
			if len(parts) > 1 && parts[0] == "local" && exprs[parts[1]] != nil {
				settle(parts[1], depth+1)
			}
		}
		m.locals[name] = evaluate(exprs[name], m)
	}
	for _, name := range slices.Sorted(maps.Keys(exprs)) {
		settle(name, 0)
	}
}

func (h *hclReader) provider(m *module, b *hcl.Block) {
	if b.Labels[0] != "aws" {
		return
	}
	attrs := h.attributes(b.Body)
	key := "aws"
	if a := attrs["alias"]; a != nil {
		if alias, ok := goValue(evaluate(a.Expr, m)).(string); ok {
			key += "." + alias
		}
	}
	m.providers[key] = ""
	if a := attrs["region"]; a != nil {
		if text, ok := goValue(evaluate(a.Expr, m)).(string); ok {
			m.providers[key] = validRegion(text)
		}
	}
}

func (h *hclReader) resource(m *module, b *hcl.Block) {
	if !strings.HasPrefix(b.Labels[0], "aws_") {
		return
	}
	address := b.Labels[0] + "." + b.Labels[1]
	if b.Type == "data" {
		address = "data." + address
	}
	address = m.scope.prefix + address
	r := &raw{
		address: address, config: address, typ: b.Labels[0], label: b.Labels[1], data: b.Type == "data",
		refs: map[string][]string{}, site: graph.Site{File: b.DefRange.Filename, Line: b.DefRange.Start.Line},
	}
	attrs := h.attributes(b.Body)
	if a := attrs["count"]; a != nil {
		if n, ok := goValue(evaluate(a.Expr, m)).(float64); ok && n == 0 {
			return
		}
	}
	refs := map[string][]string{}
	r.values, r.unknown = h.body(m, b.Body, func(name string, list []string) {
		refs[name] = append(refs[name], list...)
	}, 0)
	// Locals and outputs of modules that are not read yet can be involved, so
	// references are resolved at the end.
	h.pending = append(h.pending, func() {
		for name, list := range refs {
			if found := m.scope.resolve(list); len(found) > 0 {
				r.refs[name] = found
			}
		}
	})
	key := "aws"
	if a := attrs["provider"]; a != nil {
		key = providerKey(a.Expr)
	}
	r.providerRegion = m.providers[key]
	h.found = append(h.found, r)
}

// body returns the values of a body, and what is unknown about them. It
// reports the references of each top-level name.
func (h *hclReader) body(m *module, body hcl.Body, report func(string, []string), depth int) (values, unknown map[string]any) {
	values, unknown = map[string]any{}, map[string]any{}
	attrs := h.attributes(body)
	for _, name := range slices.Sorted(maps.Keys(attrs)) {
		a := attrs[name]
		report(name, refNames(a.Expr.Variables()))
		v := evaluate(a.Expr, m)
		if !v.IsWhollyKnown() {
			unknown[name] = true
		}
		values[name] = goValue(v)
	}
	native, ok := body.(*hclsyntax.Body)
	if !ok || depth > maxDepth {
		return values, unknown
	}
	lists, unknowns := map[string][]any{}, map[string][]any{}
	for _, b := range native.Blocks {
		name, inner := b.Type, b.Body
		if name == "dynamic" && len(b.Labels) == 1 {
			// How many blocks there will be is not known.
			name = b.Labels[0]
			h.body(m, b.Body, func(_ string, refs []string) { report(name, refs) }, depth+1)
			unknown[name] = true
			continue
		}
		v, u := h.body(m, inner, func(_ string, refs []string) { report(name, refs) }, depth+1)
		lists[name] = append(lists[name], v)
		unknowns[name] = append(unknowns[name], u)
	}
	for name, list := range lists {
		values[name] = list
		if _, dynamic := unknown[name]; !dynamic {
			unknown[name] = unknowns[name]
		}
	}
	return values, unknown
}

// providerKey returns the provider configuration that an expression names. It
// can be written as a reference or, in old files, as text.
func providerKey(e hcl.Expression) string {
	if t, diags := hcl.AbsTraversalForExpr(e); !diags.HasErrors() {
		return traversalName(t)
	}
	if text, ok := goValue(evaluate(e, nil)).(string); ok {
		return text
	}
	return "unknown"
}

// call reads a module that this module uses.
func (h *hclReader) call(m *module, b *hcl.Block, depth int) error {
	name := b.Labels[0]
	attrs := h.attributes(b.Body)
	var source string
	if a := attrs["source"]; a != nil {
		source, _ = goValue(evaluate(a.Expr, nil)).(string) //nolint:errcheck // An unusual source is reported below.
	}
	at := fmt.Sprintf("%s:%d", b.DefRange.Filename, b.DefRange.Start.Line)
	if !strings.HasPrefix(source, "./") && !strings.HasPrefix(source, "../") {
		h.model.Warn(fmt.Sprintf("%s: module %s comes from %q, which was not analyzed: use a plan", at, name, source))
		return nil
	}
	dir := path.Join(m.dir, source)
	if !fs.ValidPath(dir) {
		h.model.Warn(fmt.Sprintf("%s: module %s is outside the repository and was not analyzed", at, name))
		return nil
	}
	if n, ok := goValue(evaluate(countOf(attrs), m)).(float64); ok && n == 0 {
		return nil
	}
	child := &module{dir: dir, scope: newScope(m.scope.prefix+"module."+name+".", m.scope), providers: maps.Clone(m.providers)}
	m.scope.children[name] = child.scope
	args := map[string]cty.Value{}
	for arg, a := range attrs {
		args[arg] = evaluate(a.Expr, m)
		child.scope.args[arg] = refNames(a.Expr.Variables())
	}
	if a := attrs["providers"]; a != nil {
		child.providers = h.passed(m, a.Expr)
	}
	err := h.module(child, args, depth+1)
	if errors.Is(err, fs.ErrNotExist) {
		h.model.Warn(fmt.Sprintf("%s: module %s was not found at %s", at, name, dir))
		return nil
	}
	return err
}

func countOf(attrs map[string]*hcl.Attribute) hcl.Expression {
	if a := attrs["count"]; a != nil {
		return a.Expr
	}
	return hcl.StaticExpr(cty.DynamicVal, hcl.Range{})
}

// passed returns the provider configurations that a call passes on.
func (h *hclReader) passed(m *module, e hcl.Expression) map[string]string {
	out := map[string]string{}
	pairs, diags := hcl.ExprMap(e)
	h.diagnostics(e.Range().Filename, diags)
	for _, p := range pairs {
		out[providerKey(p.Key)] = m.providers[providerKey(p.Value)]
	}
	return out
}
