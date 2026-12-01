// Package kb loads the knowledge base: cited facts about where AWS control
// planes live and which operations belong to which plane.
package kb

import (
	"github.com/brimatt16219/stranded/internal/opmap"
)

// Plane says which plane an operation belongs to.
type Plane string

// Planes. An operation that no cited fact covers is unclassified. It is never
// assumed to belong to either plane.
const (
	Unclassified Plane = "unclassified"
	Control      Plane = "control"
	Data         Plane = "data"
)

// Kind says what a fact is about.
type Kind string

// Kinds of facts.
const (
	// GlobalService is a service with its control plane in one region.
	GlobalService Kind = "global-service"
	// GloballyScoped is an operation of a regional service that depends on
	// another region.
	GloballyScoped Kind = "globally-scoped"
	// DNSDependent is a service that provisions through Route 53.
	DNSDependent Kind = "dns-dependent"
	// GlobalEndpoint is an endpoint without a region in its name.
	GlobalEndpoint Kind = "global-endpoint"
	// SingleRegion is a service offered in one region only.
	SingleRegion Kind = "single-region"
	// PlaneOnly gives the plane of operations and nothing else.
	PlaneOnly Kind = "plane"
	// Capacity is an operation that adds capacity.
	Capacity Kind = "capacity"
)

// Kinds lists every kind in display order.
var Kinds = []Kind{GlobalService, GloballyScoped, DNSDependent, GlobalEndpoint, SingleRegion, PlaneOnly, Capacity}

// Source is an AWS document.
type Source struct {
	ID        string `yaml:"id" json:"id"`
	Title     string `yaml:"title" json:"title"`
	URL       string `yaml:"url" json:"url"`
	Published string `yaml:"published,omitempty" json:"published,omitempty"`
	Retrieved string `yaml:"retrieved" json:"retrieved"`
}

// Condition limits when a fact applies.
type Condition struct {
	ID          string `yaml:"id" json:"id"`
	Description string `yaml:"description" json:"description"`
}

// Fact is one cited statement.
type Fact struct {
	ID      string `yaml:"id" json:"id"`
	Kind    Kind   `yaml:"kind" json:"kind"`
	Summary string `yaml:"summary" json:"summary"`
	// Services are SDK IDs, as in the operation map.
	Services []string `yaml:"services,omitempty" json:"services,omitempty"`
	// Operations limits the fact. Without it, the fact covers every
	// operation of its services.
	Operations []string `yaml:"operations,omitempty" json:"operations,omitempty"`
	// Interpreted is true when AWS describes the operations in words, or under
	// other names, and the knowledge base chose the operation names.
	Interpreted bool `yaml:"interpreted,omitempty" json:"interpreted,omitempty"`
	// Unmodeled names things AWS lists that have no SDK client or operation.
	Unmodeled []string `yaml:"unmodeled,omitempty" json:"unmodeled,omitempty"`
	Plane     Plane    `yaml:"plane,omitempty" json:"plane,omitempty"`
	// Regions is where the control plane, endpoint or service lives.
	Regions []string `yaml:"regions,omitempty" json:"regions,omitempty"`
	// DependsOn is the SDK ID of the service the operations rely on.
	DependsOn string `yaml:"depends_on,omitempty" json:"dependsOn,omitempty"`
	// RecoveryEndpoint is true when AWS says the service can also use the
	// internal Route 53 recovery endpoint.
	RecoveryEndpoint bool `yaml:"recovery_endpoint,omitempty" json:"recoveryEndpoint,omitempty"`
	// When is a condition ID. Without it, the fact always applies.
	When         string   `yaml:"when,omitempty" json:"when,omitempty"`
	Host         string   `yaml:"host,omitempty" json:"host,omitempty"`
	RegionalHost string   `yaml:"regional_host,omitempty" json:"regionalHost,omitempty"`
	Sources      []string `yaml:"sources" json:"sources"`

	// File is the file that states the fact.
	File string `yaml:"-" json:"-"`
}

// Authorization is the content of service-authorization.json, which
// tools/sargen condenses from the AWS service reference.
type Authorization struct {
	Source    string `json:"source"`
	Retrieved string `json:"retrieved"`
	// Snapshot is a SHA-256 over the files it was made from.
	Snapshot string                           `json:"snapshot"`
	Services map[string]*ServiceAuthorization `json:"services"`
}

// ServiceAuthorization describes the operations of one service. An operation
// in neither Operations nor Unknown needs exactly the action Prefix:Name.
type ServiceAuthorization struct {
	Prefix     string                            `json:"prefix"`
	Operations map[string]OperationAuthorization `json:"operations,omitempty"`
	// Unknown lists operations whose actions AWS does not state.
	Unknown []string `json:"unknown,omitempty"`
}

// OperationAuthorization describes one operation.
type OperationAuthorization struct {
	// Actions lists the IAM actions that can be needed, when they differ
	// from the default.
	Actions []string `json:"actions,omitempty"`
	// Data is true when AWS marks the action of the operation as data plane.
	Data bool `json:"data,omitempty"`
}

// KB is a loaded and validated knowledge base.
type KB struct {
	Version       string
	Partition     string
	Sources       map[string]Source
	Conditions    map[string]Condition
	Facts         []*Fact
	Authorization Authorization

	operations *opmap.Map
	byService  map[string][]*Fact
}

// Classification is everything the knowledge base says about an operation.
type Classification struct {
	Plane Plane
	// Basis cites the plane. It is empty when the plane is Unclassified.
	Basis []Source
	// Facts always apply.
	Facts []*Fact
	// Conditional facts apply when their condition holds.
	Conditional []*Fact
}
