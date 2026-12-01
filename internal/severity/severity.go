// Package severity orders the severities of findings.
package severity

import (
	"fmt"
	"slices"
)

// Severity is how serious a finding is.
type Severity string

// Severities.
const (
	Info    Severity = "info"
	Warning Severity = "warning"
	Error   Severity = "error"
)

// order lists severities from least to most serious.
var order = []Severity{Info, Warning, Error}

// Parse returns the severity with the given name.
func Parse(name string) (Severity, error) {
	if s := Severity(name); slices.Contains(order, s) {
		return s, nil
	}
	return "", fmt.Errorf("unknown severity %q: use info, warning or error", name)
}

// AtLeast reports whether s is as serious as limit or more.
func (s Severity) AtLeast(limit Severity) bool {
	return slices.Index(order, s) >= slices.Index(order, limit)
}
