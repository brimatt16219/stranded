package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/brimatt16219/stranded/internal/opmap"
)

// The types below are the parts of a Smithy JSON AST that the generator reads.
// See https://smithy.io/2.0/spec/json-ast.html

type ref struct {
	Target string `json:"target"`
}

type shape struct {
	Type                 string `json:"type"`
	Operations           []ref  `json:"operations"`
	CollectionOperations []ref  `json:"collectionOperations"`
	Resources            []ref  `json:"resources"`

	// Lifecycle operations of a resource.
	Put    *ref `json:"put"`
	Create *ref `json:"create"`
	Read   *ref `json:"read"`
	Update *ref `json:"update"`
	Delete *ref `json:"delete"`
	List   *ref `json:"list"`

	Traits traits `json:"traits"`
}

type traits struct {
	Service *struct {
		SDKID          string `json:"sdkId"`
		ARNNamespace   string `json:"arnNamespace"`
		EndpointPrefix string `json:"endpointPrefix"`
		EventSource    string `json:"cloudTrailEventSource"`
	} `json:"aws.api#service"`
	SigV4 *struct {
		Name string `json:"name"`
	} `json:"aws.auth#sigv4"`
	IAMAction *struct {
		Name            string   `json:"name"`
		RequiredActions []string `json:"requiredActions"`
	} `json:"aws.iam#iamAction"`
	ReadOnly     *struct{} `json:"smithy.api#readonly"`
	ControlPlane *struct{} `json:"aws.api#controlPlane"`
	DataPlane    *struct{} `json:"aws.api#dataPlane"`
}

// children returns every shape that s binds.
func (s *shape) children() []string {
	var out []string
	for _, list := range [][]ref{s.Operations, s.CollectionOperations, s.Resources} {
		for _, r := range list {
			out = append(out, r.Target)
		}
	}
	for _, r := range []*ref{s.Put, s.Create, s.Read, s.Update, s.Delete, s.List} {
		if r != nil {
			out = append(out, r.Target)
		}
	}
	return out
}

// plane returns the plane hint of a shape.
func (t *traits) plane() (opmap.Plane, error) {
	switch {
	case t.ControlPlane != nil && t.DataPlane != nil:
		return opmap.PlaneNone, errors.New("has both plane traits")
	case t.ControlPlane != nil:
		return opmap.PlaneControl, nil
	case t.DataPlane != nil:
		return opmap.PlaneData, nil
	default:
		return opmap.PlaneNone, nil
	}
}

// parseModel reads one Smithy model. It returns the service and the names of
// operations that the model defines but does not bind to the service.
func parseModel(data []byte) (svc *opmap.Service, unbound []string, err error) {
	var model struct {
		Shapes map[string]*shape `json:"shapes"`
	}
	if err := json.Unmarshal(data, &model); err != nil {
		return nil, nil, err
	}

	serviceID, err := findService(model.Shapes)
	if err != nil {
		return nil, nil, err
	}
	root := model.Shapes[serviceID]
	info := root.Traits.Service
	if info == nil || info.SDKID == "" {
		return nil, nil, fmt.Errorf("%s has no SDK ID", serviceID)
	}
	defaultPlane, err := root.Traits.plane()
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", serviceID, err)
	}

	svc = &opmap.Service{
		ID:             info.SDKID,
		ARNNamespace:   info.ARNNamespace,
		EndpointPrefix: info.EndpointPrefix,
		EventSource:    info.EventSource,
	}
	if root.Traits.SigV4 != nil {
		svc.SigningName = root.Traits.SigV4.Name
	}

	bound, err := boundOperations(model.Shapes, serviceID)
	if err != nil {
		return nil, nil, err
	}
	for id, s := range model.Shapes {
		if s.Type != "operation" {
			continue
		}
		if !bound[id] {
			unbound = append(unbound, svc.ID+"."+localName(id))
			continue
		}
		op, err := operation(id, s, defaultPlane)
		if err != nil {
			return nil, nil, err
		}
		svc.Operations = append(svc.Operations, op)
	}
	if len(svc.Operations) == 0 {
		return nil, nil, fmt.Errorf("%s has no operations", serviceID)
	}
	slices.SortFunc(svc.Operations, func(a, b opmap.Operation) int { return strings.Compare(a.Name, b.Name) })
	slices.Sort(unbound)
	return svc, unbound, nil
}

func findService(shapes map[string]*shape) (string, error) {
	var found []string
	for id, s := range shapes {
		if s.Type == "service" {
			found = append(found, id)
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("model has %d service shapes, want 1", len(found))
	}
	return found[0], nil
}

// boundOperations walks from the service through its resources and returns
// the operations it reaches.
func boundOperations(shapes map[string]*shape, serviceID string) (map[string]bool, error) {
	bound := map[string]bool{}
	seen := map[string]bool{}
	pending := []string{serviceID}
	for len(pending) > 0 {
		id := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		if seen[id] {
			continue
		}
		seen[id] = true

		s, ok := shapes[id]
		if !ok {
			return nil, fmt.Errorf("shape %s is bound but not defined", id)
		}
		if s.Type == "operation" {
			bound[id] = true
			continue
		}
		pending = append(pending, s.children()...)
	}
	return bound, nil
}

func operation(id string, s *shape, defaultPlane opmap.Plane) (opmap.Operation, error) {
	plane, err := s.Traits.plane()
	if err != nil {
		return opmap.Operation{}, fmt.Errorf("%s: %w", id, err)
	}
	if plane == opmap.PlaneNone {
		plane = defaultPlane
	}
	op := opmap.Operation{
		Name:      localName(id),
		ReadOnly:  s.Traits.ReadOnly != nil,
		PlaneHint: plane,
	}
	if action := s.Traits.IAMAction; action != nil {
		if action.Name != op.Name {
			op.IAMAction = action.Name
		}
		op.Requires = slices.Compact(slices.Sorted(slices.Values(action.RequiredActions)))
	}
	return op, nil
}

// localName returns the part of a shape ID after the namespace.
func localName(id string) string {
	_, name, _ := strings.Cut(id, "#")
	return name
}
