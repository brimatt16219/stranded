// Package code finds AWS SDK calls in Go, Python, TypeScript, JavaScript and
// Java source code.
//
// Each language has a front-end that turns a syntax tree into the small
// language-neutral form in this file. One engine then follows clients from
// where they are made to where they are used.
package code

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/brimatt16219/stranded/internal/awsid"
	"github.com/brimatt16219/stranded/internal/graph"
	"github.com/brimatt16219/stranded/internal/opmap"
)

// Kind is the kind of an expression.
type Kind int

// Kinds of expressions.
const (
	Other  Kind = iota
	Ident       // a name
	Member      // X.Name
	Call        // X(Args)
	New         // new X(Args)
	Str         // a string without interpolation, in Name
	Num         // a number, in Name
	Object      // named values: keyword arguments, object and struct literals
	Index       // X[...]
)

// Expr is an expression.
type Expr struct {
	Kind Kind
	Name string
	X    *Expr
	Args []Arg
	Line int
}

// Arg is an argument. Name is set for keyword arguments and object keys.
type Arg struct {
	Name  string
	Value *Expr
}

// StmtKind is the kind of a statement.
type StmtKind int

// Kinds of statements.
const (
	Assign StmtKind = iota // Target = Value
	Typed                  // Target is declared with the type Name
	Invoke                 // Value is a call
	Return                 // the function Func returns Value
	Import                 // Target names the module or package Name
)

// Stmt is something a front-end found.
type Stmt struct {
	Kind   StmtKind
	Target string
	Name   string
	Value  *Expr
	// Func is the enclosing function, or empty at the top level.
	Func string
}

// File is one parsed source file.
type File struct {
	Path string
	Lang string
	// Tagged is true if a comment contains ssc:recovery.
	Tagged bool
	Stmts  []Stmt
}

// language holds what differs between SDKs.
type language struct {
	// constructor returns the service of a client that an expression makes.
	constructor func(e *Expr, imports map[string]string) string
	// typeService returns the service of a client type.
	typeService func(name string, imports map[string]string) string
}

var languages = map[string]*language{
	"go":         {goConstructor, goType},
	"python":     {pyConstructor, func(string, map[string]string) string { return "" }},
	"typescript": {tsConstructor, tsType},
	"java":       {javaConstructor, javaType},
}

// binding is what a name stands for.
type binding struct {
	service    string // a client of this service
	confidence graph.Confidence
	op         string // a command object for this operation
	text       string // a string constant
	isText     bool
	settings
}

// settings are what a client was configured with.
type settings struct {
	region     string
	hardCoded  bool
	endpoint   string
	clientSite string
}

// Analyzer adds the calls in source files to a graph.
type Analyzer struct {
	Builder    *graph.Builder
	Operations *opmap.Map
}

// Files analyzes the files of one directory, which share package-level names,
// and attributes their calls to a compute node.
func (a *Analyzer) Files(compute string, files []*File) {
	shared := map[string]*binding{}
	scopes := make([]*scope, 0, len(files))
	for _, f := range files {
		s := &scope{file: f, lang: languages[f.Lang], names: map[string]*binding{}, imports: map[string]string{}, factories: map[string]*binding{}, shared: shared}
		s.declare()
		scopes = append(scopes, s)
	}
	for _, s := range scopes {
		for _, st := range s.file.Stmts {
			if st.Kind == Invoke {
				s.invoke(a, compute, st.Value)
			}
		}
	}
}

type scope struct {
	file      *File
	lang      *language
	names     map[string]*binding
	imports   map[string]string
	factories map[string]*binding
	shared    map[string]*binding
}

// declare records what every name in a file stands for. Names are looked up
// by their text, so two functions that use one name for different clients
// are told apart only by which assignment comes last.
func (s *scope) declare() {
	// Two rounds, so that a name can be used above the line that defines it.
	for range 2 {
		for _, st := range s.file.Stmts {
			switch st.Kind {
			case Import:
				s.imports[st.Target] = st.Name
			case Assign:
				if b := s.eval(st.Value, 0); b != nil {
					s.bind(st.Target, b, st.Func == "")
				}
			case Typed:
				if svc := s.lang.typeService(st.Name, s.imports); svc != "" && s.names[st.Target] == nil {
					s.bind(st.Target, &binding{service: svc, confidence: graph.Likely}, false)
				}
			case Return:
				if b := s.eval(st.Value, 0); b != nil && b.service != "" {
					wrapped := *b
					wrapped.confidence = graph.Likely
					s.factories[st.Func] = &wrapped
					s.shared["()"+st.Func] = &wrapped
				}
			case Invoke:
			}
		}
	}
}

func (s *scope) bind(target string, b *binding, topLevel bool) {
	if target == "" {
		return
	}
	s.names[target] = b
	if i := strings.LastIndex(target, "."); i >= 0 {
		// Fields are found by name alone, because the receiver is named
		// differently in every method.
		field := target[i:]
		s.names[field] = b
		s.shared[field] = b
	} else if topLevel {
		s.shared[target] = b
	}
}

// lookup finds a name in the file, or else in the other files of the
// directory, which lowers the confidence.
func (s *scope) lookup(text string) *binding {
	if text == "" {
		return nil
	}
	keys := []string{text}
	if i := strings.LastIndex(text, "."); i >= 0 {
		keys = append(keys, text[i:])
	} else {
		// A field used without naming the object, as Java allows.
		keys = append(keys, "."+text)
	}
	for _, key := range keys {
		if b := s.names[key]; b != nil {
			return b
		}
	}
	for _, key := range keys {
		if b := s.shared[key]; b != nil {
			other := *b
			if other.confidence == graph.Certain {
				other.confidence = graph.Likely
			}
			return &other
		}
	}
	return nil
}

// text returns a dotted name, or "" for anything else.
func text(e *Expr) string {
	switch {
	case e == nil:
		return ""
	case e.Kind == Ident:
		return e.Name
	case e.Kind == Member:
		if x := text(e.X); x != "" {
			return x + "." + e.Name
		}
	}
	return ""
}

const maxEval = 50

// eval returns what an expression stands for, or nil.
func (s *scope) eval(e *Expr, depth int) *binding {
	if e == nil || depth > maxEval {
		return nil
	}
	switch e.Kind {
	case Str:
		return &binding{text: e.Name, isText: true}
	case Ident, Member:
		return s.lookup(text(e))
	case New, Call:
		if svc := s.lang.constructor(e, s.imports); svc != "" {
			b := &binding{service: svc, confidence: graph.Certain, settings: s.settings(e)}
			b.clientSite = s.file.Path + ":" + strconv.Itoa(e.Line)
			return b
		}
		if e.Kind == New {
			if name, ok := strings.CutSuffix(text(e.X), "Command"); ok && name != "" {
				return &binding{op: name[strings.LastIndex(name, ".")+1:]}
			}
			return nil
		}
		if name := text(e.X); name != "" {
			if f := s.factories[name[strings.LastIndex(name, ".")+1:]]; f != nil {
				return f
			}
			if f := s.shared["()"+name[strings.LastIndex(name, ".")+1:]]; f != nil {
				return f
			}
		}
		// A resource object of boto3, such as dynamodb.Table("x"), still
		// belongs to the service of the object it comes from.
		if e.X != nil && e.X.Kind == Member {
			if recv := s.eval(e.X.X, depth+1); recv != nil && recv.service != "" && e.X.Name != "" && e.X.Name[0] >= 'A' && e.X.Name[0] <= 'Z' && s.lang == languages["python"] {
				derived := *recv
				derived.confidence = graph.Likely
				return &derived
			}
		}
		// Anything else that carries a region or an endpoint is a
		// configuration, which a client can be made from.
		if set := s.settings(e); set != (settings{}) {
			return &binding{settings: set}
		}
	case Other, Num, Object, Index:
	}
	return nil
}

// settings collects the region and the endpoint that an expression sets,
// directly or through a configuration it is made from.
func (s *scope) settings(e *Expr) settings {
	var out settings
	s.collect(e, 0, func(key string, value *Expr) {
		literal, isLiteral := s.literal(value)
		switch key {
		case "region", "regionname", "withregion", "awsregion":
			if isLiteral && (awsid.IsRegion(literal) || literal == "aws-global") {
				out.region, out.hardCoded = literal, true
			}
		case "endpoint", "endpointurl", "baseendpoint", "endpointoverride", "withendpoint":
			if isLiteral {
				out.endpoint = literal
			}
		case "":
			// A configuration passed as an argument is inherited.
			if b := s.lookup(text(value)); b != nil && b.service == "" && !b.isText && b.op == "" {
				inherited := b.settings
				if out.region == "" {
					out.region, out.hardCoded = inherited.region, inherited.hardCoded
				}
				if out.endpoint == "" {
					out.endpoint = inherited.endpoint
				}
			}
		}
	})
	// A client made from a session or a configuration object inherits too.
	if e.Kind == Call && e.X != nil && e.X.Kind == Member {
		if b := s.lookup(text(e.X.X)); b != nil && b.service == "" && out.region == "" {
			out.region, out.hardCoded = b.region, b.hardCoded
		}
	}
	return out
}

// collect reports named values: keyword arguments, object keys, and builder
// calls such as .region(x), which it reports under the name of the method.
func (s *scope) collect(e *Expr, depth int, visit func(key string, value *Expr)) {
	if e == nil || depth > maxEval {
		return
	}
	for _, a := range e.Args {
		if a.Value == nil {
			continue
		}
		visit(key(a.Name), a.Value)
		if a.Value.Kind == Object || a.Value.Kind == Call || a.Value.Kind == New {
			s.collect(a.Value, depth+1, visit)
		}
	}
	if e.Kind == Call && e.X != nil && e.X.Kind == Member {
		if len(e.Args) == 1 && e.Args[0].Name == "" {
			visit(key(e.X.Name), e.Args[0].Value)
		}
		s.collect(e.X.X, depth+1, visit)
	}
}

// key makes names comparable across naming styles.
func key(name string) string {
	return strings.ToLower(strings.NewReplacer("_", "", "-", "").Replace(name))
}

var javaRegion = regexp.MustCompile(`^[A-Z]{2}(_[A-Z]+)+_\d$`)

// literal returns the constant that an expression is, looking through names
// of constants and through wrappers such as aws.String("x").
func (s *scope) literal(e *Expr) (string, bool) {
	for range 4 {
		switch {
		case e == nil:
			return "", false
		case e.Kind == Str || e.Kind == Num:
			return e.Name, true
		case e.Kind == Member && javaRegion.MatchString(e.Name):
			// Region.US_EAST_1 of the SDK for Java.
			return strings.ToLower(strings.ReplaceAll(e.Name, "_", "-")), true
		case e.Kind == Ident || e.Kind == Member:
			b := s.lookup(text(e))
			if b == nil || !b.isText {
				return "", false
			}
			return b.text, true
		case (e.Kind == Call || e.Kind == New) && len(e.Args) == 1 && e.Args[0].Name == "":
			e = e.Args[0].Value
		default:
			return "", false
		}
	}
	return "", false
}

// properties are the arguments of calls that rules look at.
var properties = map[string]string{
	"desiredcapacity": "desired_capacity",
	"desiredcount":    "desired_count",
	"minsize":         "min_size",
	"bucket":          "bucket",
	"scope":           "scope",
}

// ignored are methods of clients that call no operation.
var ignored = map[string]bool{
	"close": true, "destroy": true, "config": true, "meta": true, "exceptions": true, "canpaginate": true,
	"generatepresignedurl": true, "generatepresignedpost": true, "options": true, "servicename": true,
	"serviceclientconfiguration": true, "middlewarestack": true, "utilities": true, "waiter": true, "tobuilder": true,
}

var goPaginator = regexp.MustCompile(`^New([A-Z]\w+)Paginator$`)

// invoke handles one call expression.
func (s *scope) invoke(a *Analyzer, compute string, call *Expr) {
	fn := call.X
	if fn == nil {
		return
	}
	site := graph.Site{File: s.file.Path, Line: call.Line}
	dynamic := func(client *Expr, how string) {
		if b := s.eval(client, 0); b != nil && b.service != "" {
			a.Builder.Unresolved(compute, site, fmt.Sprintf("a method of the %s client is chosen %s", b.service, how))
		}
	}
	switch {
	case fn.Kind == Index:
		dynamic(fn.X, "by a computed name")
		return
	case fn.Kind == Ident && fn.Name == "getattr" && len(call.Args) > 0:
		dynamic(call.Args[0].Value, "with getattr")
		return
	case fn.Kind != Member:
		return
	}
	if m := goPaginator.FindStringSubmatch(fn.Name); m != nil && s.lang == languages["go"] && len(call.Args) > 0 {
		if b := s.eval(call.Args[0].Value, 0); b != nil && b.service != "" {
			s.emit(a, compute, site, b, m[1], call)
		}
		return
	}
	// Steps of building a client, and resource objects of boto3, are not
	// operations.
	if s.lang.constructor(call, s.imports) != "" || (s.lang == languages["python"] && fn.Name != "" && fn.Name[0] >= 'A' && fn.Name[0] <= 'Z') {
		return
	}
	b := s.eval(fn.X, 0)
	if b == nil || b.service == "" {
		return
	}
	method := fn.Name
	switch key(method) {
	case "send":
		if len(call.Args) == 0 {
			return
		}
		command := s.eval(call.Args[0].Value, 0)
		if command == nil || command.op == "" {
			a.Builder.Unresolved(compute, site, fmt.Sprintf("the command sent to the %s client is not known here", b.service))
			return
		}
		method, call = command.op, call.Args[0].Value
	case "getpaginator":
		name, ok := "", false
		if len(call.Args) > 0 {
			name, ok = s.literal(call.Args[0].Value)
		}
		if !ok {
			a.Builder.Unresolved(compute, site, fmt.Sprintf("the %s paginator is chosen by a computed name", b.service))
			return
		}
		method = name
	case "getwaiter", "waituntil":
		a.Builder.Unresolved(compute, site, fmt.Sprintf("a waiter of the %s client polls an operation that is not analyzed", b.service))
		return
	}
	if ignored[key(method)] {
		return
	}
	s.emit(a, compute, site, b, strings.TrimSuffix(method, "Paginator"), call)
}

func (s *scope) emit(a *Analyzer, compute string, site graph.Site, b *binding, method string, call *Expr) {
	svc, ok := a.Operations.Resolve(b.service)
	if !ok {
		a.Builder.Unresolved(compute, site, fmt.Sprintf("the service %q of an SDK client is not known", b.service))
		return
	}
	op, ok := svc.Operation(method)
	if !ok {
		a.Builder.Unresolved(compute, site, fmt.Sprintf("%s is not a known operation of %s", method, svc.ID))
		return
	}
	c := &graph.Call{
		Site: site, Confidence: b.confidence, Region: b.region, HardCodedRegion: b.hardCoded,
		Endpoint: b.endpoint, Properties: map[string]string{},
	}
	if b.clientSite != "" {
		c.Properties["client_site"] = b.clientSite
	}
	s.collect(call, 0, func(k string, value *Expr) {
		if name, wanted := properties[k]; wanted {
			if text, ok := s.literal(value); ok {
				c.Properties[name] = text
			}
		}
	})
	a.Builder.Call(compute, svc.ID, op.Name, c)
}

func lastSegment(path, separator string) string {
	return path[strings.LastIndex(path, separator)+1:]
}

func goConstructor(e *Expr, imports map[string]string) string {
	if e.Kind != Call || e.X == nil || e.X.Kind != Member || (e.X.Name != "NewFromConfig" && e.X.Name != "New") {
		return ""
	}
	return goService(text(e.X.X), imports)
}

func goService(alias string, imports map[string]string) string {
	p := imports[alias]
	for _, prefix := range []string{"github.com/aws/aws-sdk-go-v2/service/", "github.com/aws/aws-sdk-go/service/"} {
		if rest, ok := strings.CutPrefix(p, prefix); ok && !strings.Contains(rest, "/") {
			return rest
		}
	}
	return ""
}

func goType(name string, imports map[string]string) string {
	alias, typeName, ok := strings.Cut(strings.TrimLeft(name, "*"), ".")
	if !ok || (typeName != "Client" && !strings.HasSuffix(typeName, "API")) {
		return ""
	}
	return goService(alias, imports)
}

func pyConstructor(e *Expr, _ map[string]string) string {
	if e.Kind != Call || e.X == nil || e.X.Kind != Member || (e.X.Name != "client" && e.X.Name != "resource") {
		return ""
	}
	for i, a := range e.Args {
		if a.Value != nil && a.Value.Kind == Str && ((i == 0 && a.Name == "") || a.Name == "service_name") {
			return a.Value.Name
		}
	}
	return ""
}

func tsConstructor(e *Expr, imports map[string]string) string {
	if e.Kind != New || e.X == nil {
		return ""
	}
	name := text(e.X)
	if svc := tsType(name, imports); svc != "" {
		return svc
	}
	// Version 2 of the SDK: new AWS.Route53().
	if root, class, ok := strings.Cut(name, "."); ok && imports[root] == "aws-sdk" {
		return class
	}
	if module := imports[name]; strings.HasPrefix(module, "aws-sdk/clients/") {
		return lastSegment(module, "/")
	}
	return ""
}

func tsType(name string, imports map[string]string) string {
	svc, ok := strings.CutPrefix(imports[name], "@aws-sdk/client-")
	if !ok || strings.HasSuffix(name, "Command") || strings.HasSuffix(name, "Input") || strings.HasSuffix(name, "Output") {
		return ""
	}
	return svc
}

func javaConstructor(e *Expr, imports map[string]string) string {
	if e.Kind != Call {
		return ""
	}
	for at := e; at != nil; at = at.X {
		if at.Kind == Call && at.X != nil && at.X.Kind == Member && at.X.X != nil && at.X.X.Kind == Ident {
			switch at.X.Name {
			case "builder", "create", "standard", "defaultClient":
				return javaType(at.X.X.Name, imports)
			}
		}
	}
	return ""
}

func javaType(name string, imports map[string]string) string {
	if !strings.Contains(name, "Client") {
		return ""
	}
	p := imports[name]
	if p == "" {
		// A wildcard import names the package only.
		for alias, wild := range imports {
			base := key(strings.NewReplacer("AsyncClient", "", "ClientBuilder", "", "Client", "", "Amazon", "", "AWS", "").Replace(name))
			if strings.HasPrefix(alias, "*") && key(lastSegment(wild, ".")) == base {
				p = wild + "." + name
			}
		}
	}
	for _, prefix := range []string{"software.amazon.awssdk.services.", "com.amazonaws.services."} {
		if rest, ok := strings.CutPrefix(p, prefix); ok && !strings.Contains(rest, ".model.") {
			svc, _, _ := strings.Cut(rest, ".")
			return svc
		}
	}
	return ""
}
