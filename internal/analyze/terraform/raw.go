// Package terraform reads Terraform plans and HCL files.
package terraform

import (
	"regexp"
	"slices"
	"strings"

	"github.com/brimatt16219/stranded/internal/graph"
)

// raw is a resource before its type is interpreted. Plans and HCL files are
// both turned into raw resources.
type raw struct {
	address string // with instance keys
	config  string // without instance keys
	typ     string
	label   string
	data    bool // a data source
	values  map[string]any
	// unknown has the shape of values. It is true, or contains true, where a
	// value is not known.
	unknown        map[string]any
	refs           map[string][]string
	providerRegion string
	site           graph.Site
}

// placeholder marks text that refers to another resource. HCL evaluation uses
// it in place of values that only exist after apply.
const placeholder = "${"

// str returns a string attribute. known is false if the value exists but is
// not known. A missing attribute is known to be empty.
func (r *raw) str(name string) (value string, known bool) {
	return str(r.values[name], r.unknown[name])
}

func str(value, unknown any) (text string, known bool) {
	if s, ok := value.(string); ok {
		if strings.Contains(s, placeholder) {
			return "", false
		}
		return s, true
	}
	return "", value == nil && !hasUnknown(unknown)
}

// boolean returns a boolean attribute, which is false if it is missing.
func (r *raw) boolean(name string) (value, known bool) {
	if b, ok := r.values[name].(bool); ok {
		return b, true
	}
	return false, r.values[name] == nil && !hasUnknown(r.unknown[name])
}

// text returns a document, with placeholders.
func (r *raw) text(name string) (text string, known bool) {
	if s, ok := r.values[name].(string); ok {
		return s, true
	}
	return "", false
}

// block is one nested block.
type block struct {
	values  map[string]any
	unknown map[string]any
}

func (b block) str(name string) (value string, known bool) {
	return str(b.values[name], b.unknown[name])
}

// blocks returns the nested blocks of an attribute. known is false if there
// may be others.
func (r *raw) blocks(name string) (out []block, known bool) {
	return blocks(r.values[name], r.unknown[name])
}

func (b block) blocks(name string) (out []block, known bool) {
	return blocks(b.values[name], b.unknown[name])
}

func blocks(value, unknown any) (out []block, known bool) {
	known = unknown != true
	switch v := value.(type) {
	case nil:
		return nil, !hasUnknown(unknown)
	case map[string]any: // JSON syntax allows a single block without a list
		u, ok := unknown.(map[string]any)
		return []block{{v, u}}, ok || !hasUnknown(unknown)
	case []any:
		list, listKnown := blockList(v, unknown)
		return list, known && listKnown
	}
	return nil, false
}

// blockList pairs a list of blocks with what is unknown about each.
func blockList(values []any, unknown any) (out []block, known bool) {
	mirror, isList := unknown.([]any)
	known = true
	for i, item := range values {
		v, ok := item.(map[string]any)
		if !ok {
			known = false
			continue
		}
		b := block{values: v}
		if i < len(mirror) {
			b.unknown, ok = mirror[i].(map[string]any)
			known = known && (ok || !hasUnknown(mirror[i]))
		}
		out = append(out, b)
	}
	if isList && len(mirror) > len(values) {
		known = known && !hasUnknown(mirror[len(values):])
	}
	return out, known
}

// hasUnknown reports whether true appears anywhere in a mirror of unknowns.
func hasUnknown(v any) bool {
	switch v := v.(type) {
	case bool:
		return v
	case map[string]any:
		for _, item := range v {
			if hasUnknown(item) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(v, hasUnknown)
	}
	return false
}

var instanceKey = regexp.MustCompile(`\[("(\\.|[^"\\])*"|[^\]"]*)\]`)

// withoutKeys removes instance keys, such as [0] or ["a"], from an address.
func withoutKeys(address string) string {
	return instanceKey.ReplaceAllString(address, "")
}

// scope is one module. It resolves references to resource addresses.
type scope struct {
	prefix   string // "" or "module.a.module.b."
	parent   *scope
	children map[string]*scope
	// locals, outputs and args map names to the references they contain. The
	// references of args belong to the scope of the parent.
	locals, outputs, args map[string][]string
}

func newScope(prefix string, parent *scope) *scope {
	return &scope{
		prefix: prefix, parent: parent, children: map[string]*scope{},
		locals: map[string][]string{}, outputs: map[string][]string{}, args: map[string][]string{},
	}
}

// resolve returns the addresses that references lead to, sorted, through
// locals, variables and module outputs.
func (s *scope) resolve(refs []string) []string {
	found := map[string]bool{}
	type visit struct {
		scope *scope
		ref   string
	}
	seen := map[visit]bool{}
	var follow func(s *scope, refs []string)
	follow = func(s *scope, refs []string) {
		if s == nil {
			return
		}
		for _, ref := range refs {
			v := visit{s, ref}
			if seen[v] {
				continue
			}
			seen[v] = true
			parts := strings.Split(withoutKeys(ref), ".")
			if len(parts) < 2 {
				continue
			}
			switch parts[0] {
			case "local":
				follow(s, s.locals[parts[1]])
			case "var":
				follow(s.parent, s.args[parts[1]])
			case "module":
				if child := s.children[parts[1]]; child != nil && len(parts) > 2 {
					follow(child, child.outputs[parts[2]])
				}
			case "data":
				if len(parts) > 2 {
					found[s.prefix+strings.Join(parts[:3], ".")] = true
				}
			case "each", "count", "path", "self", "terraform":
			default:
				found[s.prefix+parts[0]+"."+parts[1]] = true
			}
		}
	}
	follow(s, refs)
	out := make([]string, 0, len(found))
	for address := range found {
		out = append(out, address)
	}
	slices.Sort(out)
	return out
}
