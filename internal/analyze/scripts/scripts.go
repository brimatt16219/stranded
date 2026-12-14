// Package scripts finds AWS CLI calls and deployments in shell scripts.
package scripts

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/brimatt16219/stranded/internal/awsid"
	"github.com/brimatt16219/stranded/internal/graph"
	"github.com/brimatt16219/stranded/internal/opmap"
)

// MaxScript limits the size of one script.
const MaxScript = 1 << 20

// Defaults are settings that apply before a script sets its own.
type Defaults struct {
	Region string
	// HardCoded is true if the region is a constant in a file.
	HardCoded bool
	// LegacySTS is true if STS calls go to the global endpoint.
	LegacySTS bool
}

// Analyzer adds the calls of scripts to a graph.
type Analyzer struct {
	Builder    *graph.Builder
	Operations *opmap.Map
}

// word is one word of a command. Dynamic words contain something that is only
// known when the script runs.
type word struct {
	text    string
	dynamic bool
}

type command struct {
	words []word
	line  int
}

// Tagged reports whether a script has a comment with ssc:recovery.
func Tagged(text []byte) bool {
	for line := range strings.Lines(string(text)) {
		if i := strings.Index(line, "#"); i >= 0 && strings.Contains(line[i:], "ssc:recovery") {
			return true
		}
	}
	return false
}

// Script analyzes a script. Lines are counted from firstLine, so that scripts
// inside other files report the right place.
func (a *Analyzer) Script(compute, file string, text []byte, firstLine int, defaults Defaults) {
	if len(text) > MaxScript {
		a.Builder.Unresolved(compute, graph.Site{File: file, Line: firstLine}, fmt.Sprintf("the script is larger than %d bytes and was not analyzed", MaxScript))
		return
	}
	s := &state{a: a, compute: compute, file: file, vars: map[string]string{}, defaults: defaults}
	for _, c := range split(string(text), firstLine) {
		s.run(c)
	}
}

type state struct {
	a        *Analyzer
	compute  string
	file     string
	vars     map[string]string
	defaults Defaults
}

// split cuts a script into commands. It understands quotes, comments and line
// continuations, and treats every control operator as the end of a command.
func split(text string, firstLine int) []command { //nolint:cyclop // A tokenizer is one loop with a case per kind of character.
	var out []command
	var words []word
	var cur strings.Builder
	line, start := firstLine, firstLine
	inWord, dynamic := false, false
	endWord := func() {
		if inWord {
			words = append(words, word{cur.String(), dynamic})
		}
		cur.Reset()
		inWord, dynamic = false, false
	}
	endCommand := func() {
		endWord()
		if len(words) > 0 {
			out = append(out, command{words, start})
		}
		words = nil
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		if !inWord && len(words) == 0 {
			start = line
		}
		switch c {
		case '\n':
			endCommand()
			line++
		case ' ', '\t', '\r':
			endWord()
		case '#':
			if inWord {
				cur.WriteByte(c)
				continue
			}
			for i+1 < len(text) && text[i+1] != '\n' {
				i++
			}
		case '\\':
			if i+1 < len(text) {
				i++
				if text[i] == '\n' {
					line++
					continue
				}
				cur.WriteByte(text[i])
				inWord = true
			}
		case '\'':
			inWord = true
			for i++; i < len(text) && text[i] != '\''; i++ {
				if text[i] == '\n' {
					line++
				}
				cur.WriteByte(text[i])
			}
		case '"':
			inWord = true
			for i++; i < len(text) && text[i] != '"'; i++ {
				switch text[i] {
				case '\n':
					line++
				case '\\':
					if i+1 < len(text) {
						i++
					}
				case '`':
					dynamic = true
				}
				cur.WriteByte(text[i])
			}
		case ';', '&', '|', '(', ')', '{', '}', '<', '>':
			// A substitution starts a command of its own, and makes the word
			// it is part of dynamic.
			if c == '(' && i > 0 && text[i-1] == '$' {
				dynamic = true
				endWord()
				words = append(words, word{"$(", true})
			}
			if (c == '{' || c == '}') && inWord {
				cur.WriteByte(c) // part of ${NAME}
				continue
			}
			endCommand()
		case '`':
			dynamic = true
			endCommand()
		default:
			cur.WriteByte(c)
			inWord = true
		}
	}
	endCommand()
	return out
}

// expand replaces variables that the script itself set to constants. Any
// other variable makes the word dynamic.
func (s *state) expand(w word) word {
	if w.dynamic || !strings.Contains(w.text, "$") {
		return w
	}
	var b strings.Builder
	for i := 0; i < len(w.text); i++ {
		if w.text[i] != '$' {
			b.WriteByte(w.text[i])
			continue
		}
		j := i + 1
		braced := j < len(w.text) && w.text[j] == '{'
		if braced {
			j++
		}
		k := j
		for k < len(w.text) && (w.text[k] == '_' || w.text[k] >= '0' && w.text[k] <= '9' || w.text[k] >= 'A' && w.text[k] <= 'Z' || w.text[k] >= 'a' && w.text[k] <= 'z') {
			k++
		}
		value, known := s.vars[w.text[j:k]]
		if braced && (k >= len(w.text) || w.text[k] != '}') {
			known = false // ${NAME:-default} and other forms
		}
		if !known || k == j {
			return word{w.text, true}
		}
		b.WriteString(value)
		if braced {
			k++
		}
		i = k - 1
	}
	return word{b.String(), false}
}

// prefixes are words that come before the command that really runs.
var prefixes = map[string]bool{
	"sudo": true, "exec": true, "time": true, "command": true, "env": true, "nohup": true,
	"if": true, "then": true, "else": true, "elif": true, "do": true, "while": true, "until": true, "!": true,
	"export": true, "local": true, "readonly": true, "declare": true,
}

func (s *state) run(c command) {
	words := make([]word, 0, len(c.words))
	for _, w := range c.words {
		words = append(words, s.expand(w))
	}
	// Assignments and prefix words come first.
	for len(words) > 0 {
		w := words[0]
		name, value, isAssignment := strings.Cut(w.text, "=")
		switch {
		case isAssignment && isName(name):
			s.assign(name, value, w.dynamic || (len(words) > 1 && words[1].text == "$(" && value == ""))
		case prefixes[w.text] && !w.dynamic:
		default:
			s.command(words, c.line)
			return
		}
		words = words[1:]
	}
}

func isName(s string) bool {
	if s == "" || s[0] >= '0' && s[0] <= '9' {
		return false
	}
	for _, r := range s {
		if r != '_' && (r < '0' || r > '9') && (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') {
			return false
		}
	}
	return true
}

func (s *state) assign(name, value string, dynamic bool) {
	if dynamic {
		delete(s.vars, name)
	} else {
		s.vars[name] = value
	}
	switch name {
	case "AWS_REGION", "AWS_DEFAULT_REGION":
		s.defaults.Region, s.defaults.HardCoded = "", false
		if !dynamic && awsid.IsRegion(value) {
			s.defaults.Region, s.defaults.HardCoded = value, true
		}
	case "AWS_STS_REGIONAL_ENDPOINTS":
		s.defaults.LegacySTS = !dynamic && value == "legacy"
	}
}

// deployers maps tools to the subcommands that change infrastructure.
var deployers = map[string][]string{
	"terraform":  {"apply", "destroy", "import"},
	"tofu":       {"apply", "destroy", "import"},
	"terragrunt": {"apply", "destroy", "run-all"},
	"cdk":        {"deploy", "destroy"},
	"sam":        {"deploy", "delete"},
	"pulumi":     {"up", "destroy"},
	"serverless": {"deploy", "remove"},
	"sls":        {"deploy", "remove"},
}

func (s *state) command(words []word, line int) {
	site := graph.Site{File: s.file, Line: line}
	tool := words[0].text
	if i := strings.LastIndexAny(tool, `/\`); i >= 0 {
		tool = tool[i+1:]
	}
	if subcommands, ok := deployers[tool]; ok && !words[0].dynamic {
		for _, w := range words[1:] {
			if strings.HasPrefix(w.text, "-") {
				continue
			}
			for _, sub := range subcommands {
				if w.text == sub && !w.dynamic {
					s.a.Builder.Action(s.compute, graph.DeployAction, tool+" "+sub, site)
				}
			}
			break
		}
		return
	}
	if tool == "aws" && !words[0].dynamic {
		s.aws(words[1:], site)
	}
}

// flags are global options of the AWS CLI that take no value.
var flags = map[string]bool{
	"debug": true, "no-verify-ssl": true, "no-paginate": true, "no-sign-request": true,
	"no-cli-pager": true, "no-cli-auto-prompt": true, "cli-auto-prompt": true, "version": true, "dry-run": true, "no-dry-run": true,
}

// highLevel maps the commands of "aws s3" to operations.
var highLevel = map[string]string{
	"mb": "CreateBucket", "rb": "DeleteBucket", "ls": "ListObjectsV2", "rm": "DeleteObject", "website": "PutBucketWebsite",
}

// properties are the options that rules look at.
var properties = map[string]string{
	"desired-capacity": "desired_capacity", "desired-count": "desired_count", "min-size": "min_size", "bucket": "bucket", "scope": "scope",
}

func (s *state) aws(words []word, site graph.Site) {
	options := map[string]word{}
	var positional []word
	for i := 0; i < len(words); i++ {
		w := words[i]
		name, isOption := strings.CutPrefix(w.text, "--")
		switch {
		case !isOption || w.dynamic:
			positional = append(positional, w)
		case strings.Contains(name, "="):
			k, v, _ := strings.Cut(name, "=")
			options[k] = word{v, false}
		case flags[name] || i+1 >= len(words) || strings.HasPrefix(words[i+1].text, "--"):
			options[name] = word{}
		default:
			options[name] = words[i+1]
			i++
		}
	}
	if len(positional) == 0 {
		return
	}
	if len(positional) < 2 || positional[0].dynamic || positional[1].dynamic {
		if positional[0].text != "help" && positional[0].text != "configure" || positional[0].dynamic {
			s.a.Builder.Unresolved(s.compute, site, "an aws command whose service or operation is only known when the script runs")
		}
		return
	}
	service, operation := positional[0].text, positional[1].text
	call := s.call(site, options)
	switch {
	case service == "configure" || service == "help" || operation == "help":
		return
	case operation == "wait":
		s.a.Builder.Unresolved(s.compute, site, fmt.Sprintf("aws %s wait polls an operation that is not analyzed", service))
		return
	case service == "s3":
		s.s3(operation, positional[2:], site, call)
		return
	case service == "cloudformation" && operation == "deploy":
		s.a.Builder.Action(s.compute, graph.DeployAction, "aws cloudformation deploy", site)
		s.emit("cloudformation", "CreateChangeSet", site, call)
		s.emit("cloudformation", "ExecuteChangeSet", site, call)
		return
	case service == "ecr" && operation == "get-login-password":
		operation = "GetAuthorizationToken"
	case service == "eks" && operation == "update-kubeconfig":
		operation = "DescribeCluster"
	}
	s.emit(service, operation, site, call)
}

// call builds what is common to the calls of one command.
func (s *state) call(site graph.Site, options map[string]word) *graph.Call {
	c := &graph.Call{Site: site, Confidence: graph.Certain, Region: s.defaults.Region, HardCodedRegion: s.defaults.HardCoded, Properties: map[string]string{}}
	if r, ok := options["region"]; ok {
		c.Region, c.HardCodedRegion = "", false
		if !r.dynamic && awsid.IsRegion(r.text) {
			c.Region, c.HardCodedRegion = r.text, true
		}
	}
	if e, ok := options["endpoint-url"]; ok && !e.dynamic {
		c.Endpoint = e.text
	}
	for option, property := range properties {
		if v, ok := options[option]; ok && !v.dynamic && v.text != "" {
			c.Properties[property] = v.text
		}
	}
	c.Properties["client_site"] = site.File + ":" + strconv.Itoa(site.Line)
	return c
}

func (s *state) s3(operation string, args []word, site graph.Site, call *graph.Call) {
	name, ok := highLevel[operation]
	switch operation {
	case "cp", "mv", "sync":
		// The last argument is the destination.
		name, ok = "GetObject", true
		if len(args) > 0 && strings.HasPrefix(args[len(args)-1].text, "s3://") {
			name = "PutObject"
		}
	case "ls":
		if len(args) == 0 {
			name = "ListBuckets"
		}
	case "mb":
		if len(args) > 0 && !args[0].dynamic {
			bucket, _, _ := strings.Cut(strings.TrimPrefix(args[0].text, "s3://"), "/")
			call.Properties["bucket"] = bucket
		}
	case "presign":
		return // Signing happens locally.
	}
	if !ok {
		s.a.Builder.Unresolved(s.compute, site, fmt.Sprintf("aws s3 %s is not a known command", operation))
		return
	}
	s.emit("s3", name, site, call)
}

func (s *state) emit(service, operation string, site graph.Site, call *graph.Call) {
	svc, ok := s.a.Operations.Resolve(service)
	if !ok {
		s.a.Builder.Unresolved(s.compute, site, fmt.Sprintf("aws %s is not a known service", service))
		return
	}
	op, ok := svc.Operation(operation)
	if !ok {
		s.a.Builder.Unresolved(s.compute, site, fmt.Sprintf("aws %s %s is not a known operation", service, operation))
		return
	}
	c := *call
	if svc.ID == "STS" && s.defaults.LegacySTS && c.Endpoint == "" {
		c.Endpoint = "https://sts.amazonaws.com"
	}
	s.a.Builder.Call(s.compute, svc.ID, op.Name, &c)
}
