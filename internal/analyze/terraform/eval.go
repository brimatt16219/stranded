package terraform

import (
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/function/stdlib"
)

// Limits keep evaluation of hostile files fast: a value that refers to a value
// that refers to a value can otherwise grow without bound.
const (
	maxValue      = 64 << 10  // size of an evaluated value
	maxExpression = 128 << 10 // length of the text of an expression
	maxReferences = 1000      // references in one expression
)

// functions are the ones that only combine their arguments. Functions that
// read files, the clock or the network, or that produce long results from
// short arguments, are left out, so calls of them are unknown.
var functions = map[string]function.Function{
	"coalesce":   stdlib.CoalesceFunc,
	"concat":     stdlib.ConcatFunc,
	"jsonencode": stdlib.JSONEncodeFunc,
	"join":       stdlib.JoinFunc,
	"lower":      stdlib.LowerFunc,
	"merge":      stdlib.MergeFunc,
	"upper":      stdlib.UpperFunc,
}

// evaluate returns the value of an expression in a module, or an unknown
// value. Attributes of resources become placeholders.
func evaluate(e hcl.Expression, m *module) cty.Value {
	r := e.Range()
	if r.End.Byte-r.Start.Byte > maxExpression || hasLoop(e) {
		return cty.DynamicVal
	}
	refs := e.Variables()
	if len(refs) > maxReferences {
		return cty.DynamicVal
	}
	v, diags := e.Value(&hcl.EvalContext{Variables: variables(refs, m), Functions: functions})
	if diags.HasErrors() {
		return cty.DynamicVal
	}
	v, _ = v.UnmarkDeep()
	if size(v, maxValue) < 0 {
		return cty.DynamicVal
	}
	return v
}

// hasLoop reports whether an expression contains a for expression or a splat.
// Those can repeat large values many times, so they are not evaluated.
func hasLoop(e hcl.Expression) bool {
	native, ok := e.(hclsyntax.Node)
	if !ok {
		return false // JSON files with loops are not parsed
	}
	found := false
	// The callback reports no diagnostics.
	_ = hclsyntax.VisitAll(native, func(n hclsyntax.Node) hcl.Diagnostics {
		switch n.(type) {
		case *hclsyntax.ForExpr, *hclsyntax.SplatExpr:
			found = true
		}
		return nil
	})
	return found
}

// variables returns the values that references need.
func variables(refs []hcl.Traversal, m *module) map[string]cty.Value {
	out := map[string]cty.Value{}
	tree := map[string]any{}
	vars, locals := map[string]cty.Value{}, map[string]cty.Value{}
	for _, t := range refs {
		root := t.RootName()
		switch root {
		case "var":
			named(vars, t, m, func(m *module) map[string]cty.Value { return m.vars })
		case "local":
			named(locals, t, m, func(m *module) map[string]cty.Value { return m.locals })
		case "each", "count", "path", "self", "terraform":
			out[root] = cty.DynamicVal
		default:
			if !insertIndexed(tree, t) && !insert(tree, traversalPath(t), root) {
				out[root] = cty.DynamicVal
			}
		}
	}
	if len(vars) > 0 {
		out["var"] = cty.ObjectVal(vars)
	}
	if len(locals) > 0 {
		out["local"] = cty.ObjectVal(locals)
	}
	for root, node := range tree {
		if _, dynamic := out[root]; !dynamic {
			out[root] = values(node)
		}
	}
	return out
}

// named adds the variable or local that a reference names. One that is not
// declared is unknown.
func named(out map[string]cty.Value, t hcl.Traversal, m *module, get func(*module) map[string]cty.Value) {
	if len(t) < 2 {
		return
	}
	step, ok := t[1].(hcl.TraverseAttr)
	if !ok {
		return
	}
	out[step.Name] = cty.DynamicVal
	if m != nil {
		if v, declared := get(m)[step.Name]; declared {
			out[step.Name] = v
		}
	}
}

// traversalPath returns the attribute names of a traversal, or nil if it also
// has indexes.
func traversalPath(t hcl.Traversal) []string {
	out := make([]string, 0, len(t))
	for _, step := range t {
		switch s := step.(type) {
		case hcl.TraverseRoot:
			out = append(out, s.Name)
		case hcl.TraverseAttr:
			out = append(out, s.Name)
		default:
			return nil
		}
	}
	return out
}

// insert adds a placeholder for type.name.attribute, data.type.name.attribute
// or module.name.output. It refuses other shapes and conflicts.
func insert(tree map[string]any, parts []string, root string) bool {
	want := 3
	if root == "data" {
		want = 4
	}
	if len(parts) != want {
		return false
	}
	at := tree
	for _, name := range parts[:len(parts)-1] {
		next, ok := at[name]
		if !ok {
			next = map[string]any{}
			at[name] = next
		}
		child, ok := next.(map[string]any)
		if !ok {
			return false
		}
		at = child
	}
	at[parts[len(parts)-1]] = placeholder + strings.Join(parts, ".") + "}"
	return true
}

// maxIndex limits the instances that a reference such as x.y[3].arn creates.
const maxIndex = 100

// instances stands for the instances of a resource or a module that uses count
// or for_each. Keys are numbers or texts.
type instances map[any]map[string]any

// insertIndexed adds a placeholder for type.name[key].attribute or
// module.name[key].output. The placeholder leaves the key out, because
// references go to configurations and not to instances.
func insertIndexed(tree map[string]any, t hcl.Traversal) bool {
	if len(t) != 4 || t.RootName() == "data" {
		return false
	}
	name, ok1 := t[1].(hcl.TraverseAttr)
	index, ok2 := t[2].(hcl.TraverseIndex)
	attr, ok3 := t[3].(hcl.TraverseAttr)
	if !ok1 || !ok2 || !ok3 || index.Key.IsNull() || !index.Key.IsKnown() {
		return false
	}
	var key any
	switch index.Key.Type() {
	case cty.Number:
		n, _ := index.Key.AsBigFloat().Int64()
		if n < 0 || n >= maxIndex {
			return false
		}
		key = n
	case cty.String:
		key = index.Key.AsString()
	default:
		return false
	}
	group, ok := tree[t.RootName()].(map[string]any)
	if !ok {
		group = map[string]any{}
		tree[t.RootName()] = group
	}
	list, ok := group[name.Name].(instances)
	if !ok {
		if _, taken := group[name.Name]; taken {
			return false
		}
		list = instances{}
		group[name.Name] = list
	}
	if list[key] == nil {
		list[key] = map[string]any{}
	}
	list[key][attr.Name] = placeholder + t.RootName() + "." + name.Name + "." + attr.Name + "}"
	return true
}

// value returns a tuple if the keys are numbers, or else an object.
func (list instances) value() cty.Value {
	byText, byNumber := map[string]cty.Value{}, []cty.Value{}
	for key, attrs := range list {
		switch k := key.(type) {
		case string:
			byText[k] = values(attrs)
		case int64:
			for int64(len(byNumber)) <= k {
				byNumber = append(byNumber, cty.DynamicVal)
			}
			byNumber[k] = values(attrs)
		}
	}
	switch {
	case len(byText) == 0:
		return cty.TupleVal(byNumber)
	case len(byNumber) == 0:
		return cty.ObjectVal(byText)
	}
	return cty.DynamicVal
}

func values(node any) cty.Value {
	switch n := node.(type) {
	case instances:
		return n.value()
	case string:
		return cty.StringVal(n)
	case map[string]any:
		out := make(map[string]cty.Value, len(n))
		for name, child := range n {
			out[name] = values(child)
		}
		return cty.ObjectVal(out)
	}
	return cty.DynamicVal
}

// size returns what is left of a budget after a value, or a negative number if
// the value is larger.
func size(v cty.Value, budget int) int {
	budget--
	if budget < 0 || v.IsNull() || !v.IsKnown() {
		return budget
	}
	if v.Type() == cty.String {
		return budget - len(v.AsString())
	}
	if v.CanIterateElements() {
		for it := v.ElementIterator(); it.Next(); {
			key, item := it.Element()
			if budget = size(key, budget); budget < 0 {
				return budget
			}
			if budget = size(item, budget); budget < 0 {
				return budget
			}
		}
	}
	return budget
}

// goValue converts a value to what encoding/json would produce. Unknown parts
// become nil.
func goValue(v cty.Value) any {
	if v.IsNull() || !v.IsKnown() {
		return nil
	}
	t := v.Type()
	switch {
	case t == cty.String:
		return v.AsString()
	case t == cty.Bool:
		return v.True()
	case t == cty.Number:
		f, _ := v.AsBigFloat().Float64()
		return f
	case t.IsMapType() || t.IsObjectType():
		out := map[string]any{}
		for it := v.ElementIterator(); it.Next(); {
			key, item := it.Element()
			out[key.AsString()] = goValue(item)
		}
		return out
	case v.CanIterateElements():
		out := []any{}
		for it := v.ElementIterator(); it.Next(); {
			_, item := it.Element()
			out = append(out, goValue(item))
		}
		return out
	}
	return nil
}

// refNames returns references as text.
func refNames(list []hcl.Traversal) []string {
	out := make([]string, 0, len(list))
	for _, t := range list {
		out = append(out, traversalName(t))
	}
	return out
}

// traversalName joins the attribute names of a traversal, without indexes.
func traversalName(t hcl.Traversal) string {
	var out []string
	for _, step := range t {
		switch s := step.(type) {
		case hcl.TraverseRoot:
			out = append(out, s.Name)
		case hcl.TraverseAttr:
			out = append(out, s.Name)
		}
	}
	return strings.Join(out, ".")
}
