package kb

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"

	"go.yaml.in/yaml/v3"

	"github.com/brimatt16219/stranded/internal/opmap"
	kbdata "github.com/brimatt16219/stranded/kb"
)

const (
	metaFile          = "kb.yaml"
	sourcesFile       = "sources.yaml"
	conditionsFile    = "conditions.yaml"
	authorizationFile = "service-authorization.json"
)

var loadOnce = sync.OnceValues(func() (*KB, error) {
	dir, err := fs.Sub(kbdata.AWS, "aws")
	if err != nil {
		return nil, err
	}
	operations, err := opmap.Load()
	if err != nil {
		return nil, err
	}
	return LoadFS(dir, operations)
})

// Load returns the embedded knowledge base. Callers must not change it.
func Load() (*KB, error) { return loadOnce() }

// LoadFS reads and validates a knowledge base. The error lists every problem.
func LoadFS(dir fs.FS, operations *opmap.Map) (*KB, error) {
	k, err := read(dir)
	if err != nil {
		return nil, err
	}
	k.operations = operations
	if problems := k.validate(); len(problems) > 0 {
		return nil, errors.Join(problems...)
	}
	k.byService = map[string][]*Fact{}
	for _, f := range k.Facts {
		for _, s := range f.Services {
			k.byService[s] = append(k.byService[s], f)
		}
	}
	return k, nil
}

// read loads every file without checking how the facts relate.
func read(dir fs.FS) (*KB, error) {
	k := &KB{Sources: map[string]Source{}, Conditions: map[string]Condition{}}

	var meta struct {
		Version   string `yaml:"version"`
		Partition string `yaml:"partition"`
	}
	if err := readYAML(dir, metaFile, &meta); err != nil {
		return nil, err
	}
	k.Version, k.Partition = meta.Version, meta.Partition

	var sources struct {
		Sources []Source `yaml:"sources"`
	}
	if err := readYAML(dir, sourcesFile, &sources); err != nil {
		return nil, err
	}
	for _, s := range sources.Sources {
		if _, taken := k.Sources[s.ID]; taken {
			return nil, fmt.Errorf("%s: duplicate source %q", sourcesFile, s.ID)
		}
		k.Sources[s.ID] = s
	}

	var conditions struct {
		Conditions []Condition `yaml:"conditions"`
	}
	if err := readYAML(dir, conditionsFile, &conditions); err != nil {
		return nil, err
	}
	for _, c := range conditions.Conditions {
		if _, taken := k.Conditions[c.ID]; taken {
			return nil, fmt.Errorf("%s: duplicate condition %q", conditionsFile, c.ID)
		}
		k.Conditions[c.ID] = c
	}

	if err := k.readFacts(dir); err != nil {
		return nil, err
	}
	data, err := fs.ReadFile(dir, authorizationFile)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &k.Authorization); err != nil {
		return nil, fmt.Errorf("%s: %w", authorizationFile, err)
	}
	return k, nil
}

func (k *KB) readFacts(dir fs.FS) error {
	names, err := fs.Glob(dir, "*.yaml")
	if err != nil {
		return err
	}
	for _, name := range names {
		if name == metaFile || name == sourcesFile || name == conditionsFile {
			continue
		}
		var file struct {
			Facts []*Fact `yaml:"facts"`
		}
		if err := readYAML(dir, name, &file); err != nil {
			return err
		}
		for i, f := range file.Facts {
			if f == nil {
				return fmt.Errorf("%s: fact %d is empty", name, i+1)
			}
			f.File = path.Join("kb", "aws", name)
			k.Facts = append(k.Facts, f)
		}
	}
	return nil
}

// readYAML decodes exactly one document and rejects unknown fields, so a
// misspelled field cannot be ignored.
func readYAML(dir fs.FS, name string, into any) error {
	data, err := fs.ReadFile(dir, name)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(into); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%s: want a single YAML document", name)
	}
	return nil
}

// covers reports whether f says something about an operation of one of its
// services.
func (f *Fact) covers(operation string) bool {
	return len(f.Operations) == 0 || slices.Contains(f.Operations, operation)
}

// Classify returns what is known about an operation of the operation map.
//
// The plane comes from the most specific fact without a condition: one that
// names the operation, or else one about the whole service. If there is
// neither, AWS marking the action as data plane is enough for Data. The
// opposite marking is not enough for Control, see ADR-0006.
func (k *KB) Classify(service, operation string) Classification {
	c := Classification{Plane: Unclassified}
	var specific, general *Fact
	for _, f := range k.byService[service] {
		if !f.covers(operation) {
			continue
		}
		if f.When != "" {
			c.Conditional = append(c.Conditional, f)
			continue
		}
		c.Facts = append(c.Facts, f)
		switch {
		case f.Plane == "":
		case len(f.Operations) > 0:
			specific = f
		default:
			general = f
		}
	}

	decisive := specific
	if decisive == nil {
		decisive = general
	}
	switch {
	case decisive != nil:
		c.Plane, c.Basis = decisive.Plane, k.SourcesOf(decisive)
	case k.markedData(service, operation):
		c.Plane, c.Basis = Data, []Source{k.Sources[k.Authorization.Source]}
	}
	return c
}

func (k *KB) markedData(service, operation string) bool {
	auth := k.Authorization.Services[service]
	return auth != nil && auth.Operations[operation].Data
}

// Actions returns the IAM actions that an operation can need. ok is false
// when AWS does not state them.
func (k *KB) Actions(service, operation string) (actions []string, ok bool) {
	auth := k.Authorization.Services[service]
	if auth == nil || slices.Contains(auth.Unknown, operation) {
		return nil, false
	}
	svc, found := k.operations.Service(service)
	if !found {
		return nil, false
	}
	if _, found := svc.Operation(operation); !found {
		return nil, false
	}
	if listed := auth.Operations[operation].Actions; len(listed) > 0 {
		return slices.Clone(listed), true
	}
	return []string{auth.Prefix + ":" + operation}, true
}

// GlobalEndpointFact returns the fact about a global endpoint. The endpoint is
// a host name or a URL.
func (k *KB) GlobalEndpointFact(endpoint string) (*Fact, bool) {
	host := endpoint
	if strings.Contains(endpoint, "://") {
		u, err := url.Parse(endpoint)
		if err != nil {
			return nil, false
		}
		host = u.Host
	}
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, f := range k.Facts {
		if f.Kind == GlobalEndpoint && f.Host == host {
			return f, true
		}
	}
	return nil, false
}

// SourcesOf returns the documents a fact cites.
func (k *KB) SourcesOf(f *Fact) []Source {
	out := make([]Source, 0, len(f.Sources))
	for _, id := range f.Sources {
		out = append(out, k.Sources[id])
	}
	return out
}

// Fact returns the fact with an ID.
func (k *KB) Fact(id string) (*Fact, bool) {
	for _, f := range k.Facts {
		if f.ID == id {
			return f, true
		}
	}
	return nil, false
}

// Operations returns the operation map that the knowledge base was checked
// against.
func (k *KB) Operations() *opmap.Map { return k.operations }

// PrimaryAction returns the IAM action that an operation is authorized by
// first of all: the one with its own name, or else the first one listed.
func (k *KB) PrimaryAction(service, operation string) (string, bool) {
	actions, ok := k.Actions(service, operation)
	if !ok || len(actions) == 0 {
		return "", false
	}
	for _, a := range actions {
		if _, name, _ := strings.Cut(a, ":"); name == operation {
			return a, true
		}
	}
	return actions[0], true
}
