//go:build cgo

package code

import (
	"errors"
	"strconv"
	"strings"
	"time"

	ts "github.com/tree-sitter/go-tree-sitter"
	tsgo "github.com/tree-sitter/tree-sitter-go/bindings/go"
	tsjava "github.com/tree-sitter/tree-sitter-java/bindings/go"
	tspython "github.com/tree-sitter/tree-sitter-python/bindings/go"
	tstypescript "github.com/tree-sitter/tree-sitter-typescript/bindings/go"
)

// Available says whether this build can parse source code.
const Available = true

// Limits on parsing one file.
const (
	maxNesting   = 1000
	parseTimeout = 5 * time.Second
)

// nesting returns an upper bound of how deeply brackets are nested. It counts
// brackets in strings and comments too, which only makes the answer larger.
func nesting(src []byte) int {
	depth, deepest := 0, 0
	for _, c := range src {
		switch c {
		case '(', '[', '{':
			depth++
			deepest = max(deepest, depth)
		case ')', ']', '}':
			depth = max(depth-1, 0)
		}
	}
	return deepest
}

// maxWalk limits how deep the walk over a syntax tree goes. Deeper code is
// not looked at, which the parser of the language would refuse as well.
const maxWalk = 400

// front is the state of one walk.
type front struct {
	src   []byte
	file  *File
	funcs []string
	stmt  func(f *front, n *ts.Node)
	expr  func(f *front, n *ts.Node, depth int) *Expr
	// enter returns the name of the function that a node declares.
	enter func(f *front, n *ts.Node) string
}

// parse reads one file. The extension decides the language.
func parse(path, ext string, src []byte) (*File, error) {
	f := &front{src: src, file: &File{Path: path}}
	var grammar *ts.Language
	switch ext {
	case ".go":
		f.file.Lang, grammar = "go", ts.NewLanguage(tsgo.Language())
		f.stmt, f.expr, f.enter = goStmt, goExpr, named("function_declaration", "method_declaration")
	case ".py":
		f.file.Lang, grammar = "python", ts.NewLanguage(tspython.Language())
		f.stmt, f.expr, f.enter = pyStmt, pyExpr, named("function_definition")
	case ".java":
		f.file.Lang, grammar = "java", ts.NewLanguage(tsjava.Language())
		f.stmt, f.expr, f.enter = javaStmt, javaExpr, named("method_declaration", "constructor_declaration")
	case ".tsx", ".jsx":
		f.file.Lang, grammar = "typescript", ts.NewLanguage(tstypescript.LanguageTSX())
		f.stmt, f.expr, f.enter = tsStmt, tsExpr, tsEnter
	default:
		f.file.Lang, grammar = "typescript", ts.NewLanguage(tstypescript.LanguageTypescript())
		f.stmt, f.expr, f.enter = tsStmt, tsExpr, tsEnter
	}
	parser := ts.NewParser()
	defer parser.Close()
	if err := parser.SetLanguage(grammar); err != nil {
		return nil, err
	}
	// Error recovery can take very long on input that never closes its
	// brackets, so such files are refused, and every parse has a time limit.
	if nesting(src) > maxNesting {
		return nil, errors.New("brackets are nested too deeply")
	}
	deadline := time.Now().Add(parseTimeout)
	tree := parser.ParseWithOptions(func(offset int, _ ts.Point) []byte {
		if offset >= len(src) {
			return nil
		}
		return src[offset:]
	}, nil, &ts.ParseOptions{ProgressCallback: func(ts.ParseState) bool { return time.Now().After(deadline) }})
	if tree == nil {
		return nil, errors.New("parsing took too long")
	}
	defer tree.Close()
	f.walk(tree.RootNode(), 0)
	return f.file, nil
}

func named(kinds ...string) func(f *front, n *ts.Node) string {
	return func(f *front, n *ts.Node) string {
		for _, kind := range kinds {
			if n.Kind() == kind {
				return f.field(n, "name")
			}
		}
		return ""
	}
}

func (f *front) walk(n *ts.Node, depth int) {
	if n == nil || depth > maxWalk {
		return
	}
	if strings.Contains(n.Kind(), "comment") {
		if strings.Contains(f.text(n), "ssc:recovery") {
			f.file.Tagged = true
		}
		return
	}
	if name := f.enter(f, n); name != "" {
		f.funcs = append(f.funcs, name)
		defer func() { f.funcs = f.funcs[:len(f.funcs)-1] }()
	}
	f.stmt(f, n)
	for i := range n.ChildCount() {
		f.walk(n.Child(i), depth+1)
	}
}

func (f *front) text(n *ts.Node) string {
	if n == nil {
		return ""
	}
	return n.Utf8Text(f.src)
}

func (f *front) field(n *ts.Node, name string) string {
	return f.text(n.ChildByFieldName(name))
}

func (f *front) add(kind StmtKind, target, name string, value *Expr) {
	fn := ""
	if len(f.funcs) > 0 {
		fn = f.funcs[len(f.funcs)-1]
	}
	f.file.Stmts = append(f.file.Stmts, Stmt{Kind: kind, Target: target, Name: name, Value: value, Func: fn})
}

func (f *front) assign(target *ts.Node, value *ts.Node) {
	if target == nil || value == nil {
		return
	}
	if name := text(f.expr(f, target, 0)); name != "" {
		f.add(Assign, name, "", f.expr(f, value, 0))
	}
}

func line(n *ts.Node) int { return int(n.StartPosition().Row) + 1 }

func (f *front) leaf(kind Kind, name string, n *ts.Node) *Expr {
	return &Expr{Kind: kind, Name: name, Line: line(n)}
}

// inner converts the first named child, for wrappers such as parentheses.
func (f *front) inner(n *ts.Node, depth int) *Expr {
	if n.NamedChildCount() == 0 {
		return &Expr{Line: line(n)}
	}
	return f.expr(f, n.NamedChild(0), depth+1)
}

// args converts the named children of an argument list. keyword says which
// kind of child is a named argument, with the fields name and value.
func (f *front) args(list *ts.Node, keyword string, depth int) []Arg {
	if list == nil {
		return nil
	}
	out := make([]Arg, 0, list.NamedChildCount())
	for i := range list.NamedChildCount() {
		c := list.NamedChild(i)
		switch {
		case strings.Contains(c.Kind(), "comment"):
		case c.Kind() == keyword:
			out = append(out, Arg{Name: f.field(c, "name"), Value: f.expr(f, c.ChildByFieldName("value"), depth+1)})
		default:
			out = append(out, Arg{Value: f.expr(f, c, depth+1)})
		}
	}
	return out
}

// fragments joins the children of a string node that hold its content. It
// fails if the string has interpolation.
func (f *front) fragments(n *ts.Node, content, interpolation string) (string, bool) {
	var b strings.Builder
	for i := range n.NamedChildCount() {
		c := n.NamedChild(i)
		switch c.Kind() {
		case content:
			b.WriteString(f.text(c))
		case interpolation:
			return "", false
		}
	}
	return b.String(), true
}

func (f *front) call(n *ts.Node, kind Kind, function, arguments, keyword string, depth int) *Expr {
	return &Expr{
		Kind: kind, Line: line(n),
		X:    f.expr(f, n.ChildByFieldName(function), depth+1),
		Args: f.args(n.ChildByFieldName(arguments), keyword, depth),
	}
}

func (f *front) member(n *ts.Node, object, property string, depth int) *Expr {
	return &Expr{Kind: Member, Line: line(n), Name: f.field(n, property), X: f.expr(f, n.ChildByFieldName(object), depth+1)}
}

// Go

func goStmt(f *front, n *ts.Node) {
	switch n.Kind() {
	case "import_spec":
		p, err := strconv.Unquote(f.field(n, "path"))
		if err != nil {
			return
		}
		alias := f.field(n, "name")
		if alias == "" {
			alias = lastSegment(p, "/")
		}
		f.add(Import, alias, p, nil)
	case "short_var_declaration", "assignment_statement":
		left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
		if left == nil || right == nil {
			return
		}
		for i := range min(left.NamedChildCount(), right.NamedChildCount()) {
			f.assign(left.NamedChild(i), right.NamedChild(i))
		}
	case "var_spec", "const_spec", "parameter_declaration", "field_declaration":
		prefix := ""
		if n.Kind() == "field_declaration" {
			prefix = "_."
		}
		var names []string
		for i := range n.NamedChildCount() {
			if c := n.NamedChild(i); c.Kind() == "identifier" || c.Kind() == "field_identifier" {
				names = append(names, prefix+f.text(c))
			}
		}
		if t := f.field(n, "type"); t != "" {
			for _, name := range names {
				f.add(Typed, name, t, nil)
			}
		}
		if v := n.ChildByFieldName("value"); v != nil && len(names) > 0 && v.NamedChildCount() > 0 {
			f.add(Assign, names[0], "", f.expr(f, v.NamedChild(0), 0))
		}
	case "keyed_element":
		// A field of a struct literal, such as Service{client: x}.
		if n.NamedChildCount() == 2 {
			if k := f.expr(f, n.NamedChild(0), 0); k != nil && k.Kind == Ident {
				f.add(Assign, "_."+k.Name, "", f.expr(f, n.NamedChild(1), 0))
			}
		}
	case "return_statement":
		if n.NamedChildCount() > 0 && n.NamedChild(0).NamedChildCount() > 0 {
			f.add(Return, "", "", f.expr(f, n.NamedChild(0).NamedChild(0), 0))
		}
	case "call_expression":
		f.add(Invoke, "", "", f.expr(f, n, 0))
	}
}

func goExpr(f *front, n *ts.Node, depth int) *Expr {
	if n == nil || depth > maxEval {
		return &Expr{}
	}
	switch n.Kind() {
	case "identifier", "field_identifier", "package_identifier", "type_identifier":
		return f.leaf(Ident, f.text(n), n)
	case "selector_expression":
		return f.member(n, "operand", "field", depth)
	case "call_expression":
		return f.call(n, Call, "function", "arguments", "", depth)
	case "interpreted_string_literal", "raw_string_literal":
		if s, err := strconv.Unquote(f.text(n)); err == nil {
			return f.leaf(Str, s, n)
		}
	case "int_literal":
		return f.leaf(Num, f.text(n), n)
	case "unary_expression":
		return f.expr(f, n.ChildByFieldName("operand"), depth+1)
	case "parenthesized_expression", "literal_element":
		return f.inner(n, depth)
	case "composite_literal":
		out := &Expr{Kind: Object, Line: line(n)}
		body := n.ChildByFieldName("body")
		for i := 0; body != nil && uint(i) < body.NamedChildCount(); i++ {
			if e := body.NamedChild(uint(i)); e.Kind() == "keyed_element" && e.NamedChildCount() == 2 {
				out.Args = append(out.Args, Arg{Name: f.text(e.NamedChild(0)), Value: f.expr(f, e.NamedChild(1), depth+1)})
			}
		}
		return out
	case "func_literal":
		// Options functions set fields: func(o *Options) { o.Region = "x" }.
		out := &Expr{Kind: Object, Line: line(n)}
		f.optionFields(n.ChildByFieldName("body"), out, depth)
		return out
	}
	return &Expr{Line: line(n)}
}

func (f *front) optionFields(n *ts.Node, out *Expr, depth int) {
	if n == nil || depth > maxEval {
		return
	}
	if n.Kind() == "assignment_statement" {
		left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
		if left != nil && right != nil && left.NamedChildCount() == 1 && right.NamedChildCount() == 1 {
			if target := f.expr(f, left.NamedChild(0), depth+1); target.Kind == Member {
				out.Args = append(out.Args, Arg{Name: target.Name, Value: f.expr(f, right.NamedChild(0), depth+1)})
			}
		}
		return
	}
	for i := range n.NamedChildCount() {
		f.optionFields(n.NamedChild(i), out, depth+1)
	}
}

// Python

func pyStmt(f *front, n *ts.Node) {
	switch n.Kind() {
	case "assignment":
		f.assign(n.ChildByFieldName("left"), n.ChildByFieldName("right"))
	case "return_statement":
		if n.NamedChildCount() > 0 {
			f.add(Return, "", "", f.expr(f, n.NamedChild(0), 0))
		}
	case "call":
		f.add(Invoke, "", "", f.expr(f, n, 0))
	}
}

func pyExpr(f *front, n *ts.Node, depth int) *Expr {
	if n == nil || depth > maxEval {
		return &Expr{}
	}
	switch n.Kind() {
	case "identifier":
		return f.leaf(Ident, f.text(n), n)
	case "attribute":
		return f.member(n, "object", "attribute", depth)
	case "call":
		return f.call(n, Call, "function", "arguments", "keyword_argument", depth)
	case "string":
		if s, ok := f.fragments(n, "string_content", "interpolation"); ok {
			return f.leaf(Str, s, n)
		}
	case "integer":
		return f.leaf(Num, f.text(n), n)
	case "dictionary":
		out := &Expr{Kind: Object, Line: line(n)}
		for i := range n.NamedChildCount() {
			if p := n.NamedChild(i); p.Kind() == "pair" {
				if k := f.expr(f, p.ChildByFieldName("key"), depth+1); k.Kind == Str {
					out.Args = append(out.Args, Arg{Name: k.Name, Value: f.expr(f, p.ChildByFieldName("value"), depth+1)})
				}
			}
		}
		return out
	case "subscript":
		return &Expr{Kind: Index, Line: line(n), X: f.expr(f, n.ChildByFieldName("value"), depth+1)}
	case "parenthesized_expression", "await":
		return f.inner(n, depth)
	}
	return &Expr{Line: line(n)}
}

// TypeScript and JavaScript

func tsEnter(f *front, n *ts.Node) string {
	switch n.Kind() {
	case "function_declaration", "method_definition":
		return f.field(n, "name")
	case "variable_declarator":
		if v := n.ChildByFieldName("value"); v != nil && (v.Kind() == "arrow_function" || v.Kind() == "function_expression") {
			return f.field(n, "name")
		}
	}
	return ""
}

// required returns the module of a require("module") call.
func (f *front) required(n *ts.Node) string {
	e := f.expr(f, n, 0)
	if e.Kind == Call && e.X != nil && e.X.Kind == Ident && e.X.Name == "require" && len(e.Args) == 1 && e.Args[0].Value.Kind == Str {
		return e.Args[0].Value.Name
	}
	return ""
}

func (f *front) typeName(n *ts.Node) string {
	for n != nil && n.NamedChildCount() > 0 && n.Kind() != "type_identifier" {
		n = n.NamedChild(0)
	}
	return f.text(n)
}

func tsStmt(f *front, n *ts.Node) {
	switch n.Kind() {
	case "import_statement":
		module := f.expr(f, n.ChildByFieldName("source"), 0).Name
		f.imports(n, module, 0)
	case "variable_declarator":
		name, value := n.ChildByFieldName("name"), n.ChildByFieldName("value")
		if name == nil {
			return
		}
		if module := f.required(value); module != "" {
			if name.Kind() == "identifier" {
				f.add(Import, f.text(name), module, nil)
			}
			f.imports(name, module, 0)
			return
		}
		if t := n.ChildByFieldName("type"); t != nil {
			f.add(Typed, f.text(name), f.typeName(t), nil)
		}
		if value != nil && value.Kind() == "arrow_function" {
			if body := value.ChildByFieldName("body"); body != nil && body.Kind() != "statement_block" {
				f.add(Return, "", "", f.expr(f, body, 0))
			}
			return
		}
		f.assign(name, value)
	case "assignment_expression":
		f.assign(n.ChildByFieldName("left"), n.ChildByFieldName("right"))
	case "public_field_definition", "required_parameter", "optional_parameter":
		name := f.field(n, "name")
		if name == "" {
			name = f.field(n, "pattern")
		}
		if name == "" {
			return
		}
		// Fields, and constructor parameters with a modifier, belong to the
		// object.
		isField := n.Kind() == "public_field_definition"
		for i := range n.ChildCount() {
			isField = isField || n.Child(i).Kind() == "accessibility_modifier"
		}
		if isField {
			name = "_." + name
		}
		if t := n.ChildByFieldName("type"); t != nil {
			f.add(Typed, name, f.typeName(t), nil)
		}
		if v := n.ChildByFieldName("value"); v != nil {
			f.add(Assign, name, "", f.expr(f, v, 0))
		}
	case "return_statement":
		if n.NamedChildCount() > 0 {
			f.add(Return, "", "", f.expr(f, n.NamedChild(0), 0))
		}
	case "call_expression":
		f.add(Invoke, "", "", f.expr(f, n, 0))
	}
}

// imports records the names that an import clause or a destructuring pattern
// brings in from a module.
func (f *front) imports(n *ts.Node, module string, depth int) {
	if n == nil || depth > 6 {
		return
	}
	for i := range n.NamedChildCount() {
		c := n.NamedChild(i)
		switch c.Kind() {
		case "identifier", "shorthand_property_identifier_pattern":
			f.add(Import, f.text(c), module, nil)
		case "import_specifier":
			name := f.field(c, "alias")
			if name == "" {
				name = f.field(c, "name")
			}
			f.add(Import, name, module, nil)
		case "pair_pattern":
			f.add(Import, f.field(c, "value"), module, nil)
		case "import_clause", "named_imports", "namespace_import":
			f.imports(c, module, depth+1)
		}
	}
}

func tsExpr(f *front, n *ts.Node, depth int) *Expr {
	if n == nil || depth > maxEval {
		return &Expr{}
	}
	switch n.Kind() {
	case "identifier", "property_identifier", "shorthand_property_identifier", "type_identifier", "this":
		return f.leaf(Ident, f.text(n), n)
	case "member_expression":
		return f.member(n, "object", "property", depth)
	case "call_expression":
		return f.call(n, Call, "function", "arguments", "", depth)
	case "new_expression":
		return f.call(n, New, "constructor", "arguments", "", depth)
	case "string", "template_string":
		if s, ok := f.fragments(n, "string_fragment", "template_substitution"); ok {
			return f.leaf(Str, s, n)
		}
	case "number":
		return f.leaf(Num, f.text(n), n)
	case "object":
		out := &Expr{Kind: Object, Line: line(n)}
		for i := range n.NamedChildCount() {
			switch p := n.NamedChild(i); p.Kind() {
			case "pair":
				name := f.expr(f, p.ChildByFieldName("key"), depth+1).Name
				out.Args = append(out.Args, Arg{Name: name, Value: f.expr(f, p.ChildByFieldName("value"), depth+1)})
			case "shorthand_property_identifier":
				out.Args = append(out.Args, Arg{Name: f.text(p), Value: f.leaf(Ident, f.text(p), p)})
			}
		}
		return out
	case "subscript_expression":
		return &Expr{Kind: Index, Line: line(n), X: f.expr(f, n.ChildByFieldName("object"), depth+1)}
	case "await_expression", "parenthesized_expression", "non_null_expression", "as_expression", "satisfies_expression":
		return f.inner(n, depth)
	}
	return &Expr{Line: line(n)}
}

// Java

func javaStmt(f *front, n *ts.Node) {
	switch n.Kind() {
	case "import_declaration":
		if n.NamedChildCount() == 0 {
			return
		}
		name := f.text(n.NamedChild(0))
		if strings.HasSuffix(strings.TrimSuffix(strings.TrimSpace(f.text(n)), ";"), ".*") {
			f.add(Import, "*"+lastSegment(name, "."), name, nil)
			return
		}
		f.add(Import, lastSegment(name, "."), name, nil)
	case "local_variable_declaration", "field_declaration":
		prefix := ""
		if n.Kind() == "field_declaration" {
			prefix = "_."
		}
		t := f.typeName(n.ChildByFieldName("type"))
		for i := range n.NamedChildCount() {
			d := n.NamedChild(i)
			if d.Kind() != "variable_declarator" {
				continue
			}
			name := prefix + f.field(d, "name")
			f.add(Typed, name, t, nil)
			if v := d.ChildByFieldName("value"); v != nil {
				f.add(Assign, name, "", f.expr(f, v, 0))
			}
		}
	case "formal_parameter":
		f.add(Typed, f.field(n, "name"), f.typeName(n.ChildByFieldName("type")), nil)
	case "assignment_expression":
		f.assign(n.ChildByFieldName("left"), n.ChildByFieldName("right"))
	case "return_statement":
		if n.NamedChildCount() > 0 {
			f.add(Return, "", "", f.expr(f, n.NamedChild(0), 0))
		}
	case "method_invocation":
		f.add(Invoke, "", "", f.expr(f, n, 0))
	}
}

func javaExpr(f *front, n *ts.Node, depth int) *Expr {
	if n == nil || depth > maxEval {
		return &Expr{}
	}
	switch n.Kind() {
	case "identifier", "type_identifier", "this":
		return f.leaf(Ident, f.text(n), n)
	case "field_access":
		return f.member(n, "object", "field", depth)
	case "method_invocation":
		out := &Expr{Kind: Call, Line: line(n), Args: f.args(n.ChildByFieldName("arguments"), "", depth)}
		name := f.leaf(Ident, f.field(n, "name"), n)
		if object := n.ChildByFieldName("object"); object != nil {
			name.Kind, name.X = Member, f.expr(f, object, depth+1)
		}
		out.X = name
		return out
	case "object_creation_expression":
		return &Expr{Kind: New, Line: line(n), X: f.leaf(Ident, f.typeName(n.ChildByFieldName("type")), n), Args: f.args(n.ChildByFieldName("arguments"), "", depth)}
	case "string_literal":
		if s, ok := f.fragments(n, "string_fragment", "string_interpolation"); ok {
			return f.leaf(Str, s, n)
		}
	case "decimal_integer_literal":
		return f.leaf(Num, f.text(n), n)
	case "parenthesized_expression":
		return f.inner(n, depth)
	case "cast_expression":
		return f.expr(f, n.ChildByFieldName("value"), depth+1)
	}
	return &Expr{Line: line(n)}
}
