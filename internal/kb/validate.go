package kb

import (
	"errors"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/brimatt16219/stranded/internal/opmap"
)

var (
	idPattern     = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	regionPattern = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d$`)
	actionPattern = regexp.MustCompile(`^[a-z0-9-]+:[A-Za-z0-9-]+$`)
	hostPattern   = regexp.MustCompile(`^(\{region\}\.)?[a-z0-9-]+(\.([a-z0-9-]+|\{region\}))+$`)
	snapPattern   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// validate returns every problem, in a stable order.
func (k *KB) validate() []error {
	v := &validator{kb: k, usedSources: map[string]bool{}, usedConditions: map[string]bool{}}
	if _, err := time.Parse("2006.01.02", k.Version); err != nil {
		v.addf("%s: version %q is not a date such as 2026.01.31", metaFile, k.Version)
	}
	if k.Partition != "aws" {
		v.addf("%s: partition %q is not supported, want aws", metaFile, k.Partition)
	}
	for _, id := range slices.Sorted(maps.Keys(k.Sources)) {
		s := k.Sources[id]
		v.source(&s)
	}
	for _, id := range slices.Sorted(maps.Keys(k.Conditions)) {
		c := k.Conditions[id]
		if !idPattern.MatchString(c.ID) || c.Description == "" {
			v.addf("%s: condition %q needs a kebab-case id and a description", conditionsFile, c.ID)
		}
	}
	if len(k.Facts) == 0 {
		v.addf("there are no facts")
	}
	seen := map[string]bool{}
	for _, f := range k.Facts {
		if seen[f.ID] {
			v.addf("%s: duplicate fact %q", f.File, f.ID)
		}
		seen[f.ID] = true
		v.fact(f)
	}
	v.planes()
	v.authorization()
	v.unused()
	return v.problems
}

type validator struct {
	kb             *KB
	problems       []error
	usedSources    map[string]bool
	usedConditions map[string]bool
}

func (v *validator) addf(format string, args ...any) {
	v.problems = append(v.problems, fmt.Errorf(format, args...))
}

func (v *validator) source(s *Source) {
	if !idPattern.MatchString(s.ID) {
		v.addf("%s: source id %q is not kebab-case", sourcesFile, s.ID)
	}
	if s.Title == "" {
		v.addf("%s: source %q has no title", sourcesFile, s.ID)
	}
	if err := checkURL(s.URL); err != nil {
		v.addf("%s: source %q: %w", sourcesFile, s.ID, err)
	}
	retrieved, err := time.Parse(time.DateOnly, s.Retrieved)
	if err != nil {
		v.addf("%s: source %q: retrieval date %q is not a date", sourcesFile, s.ID, s.Retrieved)
	} else if version, err := time.Parse("2006.01.02", v.kb.Version); err == nil && retrieved.After(version) {
		v.addf("%s: source %q was retrieved on %s, after knowledge base version %s", sourcesFile, s.ID, s.Retrieved, v.kb.Version)
	}
	if s.Published != "" {
		if _, err := time.Parse(time.DateOnly, s.Published); err != nil {
			v.addf("%s: source %q: publication date %q is not a date", sourcesFile, s.ID, s.Published)
		}
	}
}

// checkURL accepts AWS documentation only.
func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "https" || (u.Host != "docs.aws.amazon.com" && u.Host != "aws.amazon.com") {
		return fmt.Errorf("%q is not an https address on docs.aws.amazon.com or aws.amazon.com", raw)
	}
	return nil
}

func (v *validator) fact(f *Fact) {
	at := f.File + ": fact " + f.ID
	if !idPattern.MatchString(f.ID) {
		v.addf("%s: id %q is not kebab-case", f.File, f.ID)
	}
	if !slices.Contains(Kinds, f.Kind) {
		v.addf("%s: unknown kind %q", at, f.Kind)
	}
	if strings.TrimSpace(f.Summary) == "" {
		v.addf("%s: no summary", at)
	}
	if len(f.Sources) == 0 {
		v.addf("%s: no sources", at)
	}
	for _, id := range f.Sources {
		if _, ok := v.kb.Sources[id]; !ok {
			v.addf("%s: unknown source %q", at, id)
		}
		v.usedSources[id] = true
	}
	if f.When != "" {
		if _, ok := v.kb.Conditions[f.When]; !ok {
			v.addf("%s: unknown condition %q", at, f.When)
		}
		v.usedConditions[f.When] = true
	}
	for _, r := range f.Regions {
		if !regionPattern.MatchString(r) {
			v.addf("%s: %q is not a region", at, r)
		}
	}
	for _, field := range []struct {
		name string
		list []string
	}{
		{"services", f.Services},
		{"operations", f.Operations},
		{"unmodeled", f.Unmodeled},
		{"regions", f.Regions},
		{"sources", f.Sources},
	} {
		if len(slices.Compact(slices.Sorted(slices.Values(field.list)))) != len(field.list) {
			v.addf("%s: %s has duplicates", at, field.name)
		}
	}
	v.names(at, f)
	v.shape(at, f)
}

// names checks services and operations against the operation map. They must
// be spelled exactly, so that facts can be found by name.
func (v *validator) names(at string, f *Fact) {
	if len(f.Services) == 0 && len(f.Unmodeled) == 0 {
		v.addf("%s: names no service", at)
	}
	if len(f.Operations) > 0 && len(f.Services) != 1 {
		v.addf("%s: operations need exactly one service", at)
	}
	for _, name := range f.Services {
		v.service(at, name)
	}
	if len(f.Services) == 1 {
		v.operationNames(at, f.Services[0], f.Operations)
	}
	if f.DependsOn != "" {
		v.service(at, f.DependsOn)
	}
}

func (v *validator) service(at, name string) *opmap.Service {
	s, ok := v.kb.operations.Service(name)
	if !ok || s.ID != name {
		v.addf("%s: service %q is not an SDK ID in the operation map", at, name)
		return nil
	}
	return s
}

func (v *validator) operationNames(at, service string, names []string) {
	s, ok := v.kb.operations.Service(service)
	if !ok {
		return // reported by service
	}
	for _, name := range names {
		if op, ok := s.Operation(name); !ok || op.Name != name {
			v.addf("%s: %s has no operation %q in the operation map", at, service, name)
		}
	}
}

// shape checks that a fact has the fields its kind needs.
func (v *validator) shape(at string, f *Fact) {
	if !slices.Contains([]Plane{"", Control, Data}, f.Plane) {
		v.addf("%s: plane %q is not control or data", at, f.Plane)
	}
	if (f.Host != "" || f.RegionalHost != "") != (f.Kind == GlobalEndpoint) {
		v.addf("%s: hosts belong to, and are needed by, kind %s", at, GlobalEndpoint)
	}
	if f.Kind == GlobalEndpoint {
		v.hosts(at, f)
	}
	if f.Kind == DNSDependent && f.DependsOn == "" {
		v.addf("%s: depends_on is needed", at)
	}
	if f.Kind == PlaneOnly && f.Plane == "" {
		v.addf("%s: plane is needed", at)
	}
	if f.RecoveryEndpoint && f.Kind != DNSDependent {
		v.addf("%s: recovery_endpoint belongs to kind %s", at, DNSDependent)
	}
	if f.Interpreted && len(f.Operations) == 0 {
		v.addf("%s: interpreted needs operations", at)
	}
	v.located(at, f)
}

func (v *validator) located(at string, f *Fact) {
	if f.Kind != PlaneOnly && f.Kind != Capacity && len(f.Regions) == 0 {
		v.addf("%s: regions are needed", at)
	}
}

func (v *validator) hosts(at string, f *Fact) {
	if !hostPattern.MatchString(f.Host) || strings.Contains(f.Host, "{region}") {
		v.addf("%s: host %q is not a global host name", at, f.Host)
	}
	if !hostPattern.MatchString(f.RegionalHost) || !strings.Contains(f.RegionalHost, "{region}") {
		v.addf("%s: regional host %q does not contain {region}", at, f.RegionalHost)
	}
}

// planes reports facts that give the same operation different planes at the
// same level, because neither could be preferred.
func (v *validator) planes() {
	type key struct{ service, operation string }
	first := map[key]*Fact{}
	for _, f := range v.kb.Facts {
		if f.Plane == "" || f.When != "" {
			continue
		}
		operations := f.Operations
		if len(operations) == 0 {
			operations = []string{"*"}
		}
		for _, s := range f.Services {
			for _, op := range operations {
				other, taken := first[key{s, op}]
				if taken && other.Plane != f.Plane {
					v.addf("%s: fact %s: %s %s is %s here but %s in fact %s", f.File, f.ID, s, op, f.Plane, other.Plane, other.ID)
				}
				if !taken {
					first[key{s, op}] = f
				}
			}
		}
	}
}

func (v *validator) authorization() {
	a := &v.kb.Authorization
	source, ok := v.kb.Sources[a.Source]
	if !ok {
		v.addf("%s: unknown source %q", authorizationFile, a.Source)
	} else if source.Retrieved != a.Retrieved {
		v.addf("%s: retrieved on %q, but source %s says %q", authorizationFile, a.Retrieved, a.Source, source.Retrieved)
	}
	v.usedSources[a.Source] = true
	if !snapPattern.MatchString(a.Snapshot) {
		v.addf("%s: snapshot is not a SHA-256", authorizationFile)
	}
	for _, id := range slices.Sorted(maps.Keys(a.Services)) {
		s := a.Services[id]
		if s == nil {
			v.addf("%s: service %s is empty", authorizationFile, id)
			continue
		}
		if v.service(authorizationFile, id) == nil {
			continue
		}
		names := slices.Sorted(maps.Keys(s.Operations))
		v.operationNames(authorizationFile, id, names)
		v.operationNames(authorizationFile, id, s.Unknown)
		if !actionPattern.MatchString(s.Prefix + ":X") {
			v.addf("%s: service %s has invalid prefix %q", authorizationFile, id, s.Prefix)
		}
		for _, name := range names {
			for _, action := range s.Operations[name].Actions {
				if !actionPattern.MatchString(action) {
					v.addf("%s: %s %s has invalid action %q", authorizationFile, id, name, action)
				}
			}
		}
	}
}

// unused reports sources and conditions that no fact refers to.
func (v *validator) unused() {
	for _, id := range slices.Sorted(maps.Keys(v.kb.Sources)) {
		if !v.usedSources[id] {
			v.addf("%s: source %q is not cited", sourcesFile, id)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(v.kb.Conditions)) {
		if !v.usedConditions[id] {
			v.addf("%s: condition %q is not used", conditionsFile, id)
		}
	}
}

// Problems returns the separate errors that LoadFS joined.
func Problems(err error) []error {
	if joined, ok := errors.AsType[interface {
		error
		Unwrap() []error
	}](err); ok {
		return joined.Unwrap()
	}
	return []error{err}
}
