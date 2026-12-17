package report

import (
	"fmt"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/brimatt16219/stranded/internal/rules"
	"github.com/brimatt16219/stranded/internal/severity"
)

// The types below are the part of SARIF 2.1.0 that ssc writes.

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
	// Notifications carry what could not be analyzed.
	Invocations []sarifInvocation `json:"invocations"`
}

type sarifInvocation struct {
	ExecutionSuccessful        bool                `json:"executionSuccessful"`
	ToolExecutionNotifications []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Level   string       `json:"level"`
	Message sarifMessage `json:"message"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string         `json:"name"`
	Version        string         `json:"version"`
	InformationURI string         `json:"informationUri"`
	Rules          []sarifRule    `json:"rules"`
	Properties     map[string]any `json:"properties"`
}

type sarifRule struct {
	ID               string             `json:"id"`
	Name             string             `json:"name"`
	ShortDescription sarifMessage       `json:"shortDescription"`
	FullDescription  sarifMessage       `json:"fullDescription"`
	Help             sarifMessage       `json:"help"`
	HelpURI          string             `json:"helpUri,omitempty"`
	Default          sarifConfiguration `json:"defaultConfiguration"`
}

type sarifConfiguration struct {
	Level string `json:"level"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID       string             `json:"ruleId"`
	RuleIndex    int                `json:"ruleIndex"`
	Level        string             `json:"level"`
	Message      sarifMessage       `json:"message"`
	Locations    []sarifLocation    `json:"locations"`
	Fingerprints map[string]string  `json:"partialFingerprints"`
	Suppressions []sarifSuppression `json:"suppressions,omitempty"`
	Properties   map[string]any     `json:"properties"`
}

type sarifSuppression struct {
	Kind          string `json:"kind"`
	Justification string `json:"justification"`
}

type sarifLocation struct {
	Physical sarifPhysical  `json:"physicalLocation"`
	Logical  []sarifLogical `json:"logicalLocations,omitempty"`
}

type sarifPhysical struct {
	Artifact sarifArtifact `json:"artifactLocation"`
	Region   *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

type sarifLogical struct {
	FullyQualifiedName string `json:"fullyQualifiedName"`
}

func level(s severity.Severity) string {
	switch s {
	case severity.Error:
		return "error"
	case severity.Warning:
		return "warning"
	case severity.Info:
	}
	return "note"
}

// camel turns a rule name into the identifier form that SARIF asks for.
func camel(name string) string {
	var b strings.Builder
	for word := range strings.FieldsSeq(strings.NewReplacer("-", " ", ",", " ").Replace(name)) {
		b.WriteString(strings.ToUpper(word[:1]) + word[1:])
	}
	return b.String()
}

func (r *Report) sarif() *sarifLog {
	driver := sarifDriver{Name: "ssc", Version: r.Version, InformationURI: ProjectURL, Rules: []sarifRule{}, Properties: map[string]any{"knowledgeBaseVersion": r.KBVersion}}
	index := map[string]int{}
	rule := func(f rules.Finding) int {
		if i, ok := index[f.Rule]; ok {
			return i
		}
		out := sarifRule{ID: f.Rule, Name: camel(f.Name), ShortDescription: sarifMessage{f.Name}, FullDescription: sarifMessage{f.Message}, Help: sarifMessage{f.Fix}, Default: sarifConfiguration{level(f.Severity)}}
		if known, ok := rules.ByID(f.Rule); ok {
			out.FullDescription, out.Help = sarifMessage{known.Summary}, sarifMessage{"Fix: " + known.Fix}
			out.HelpURI = DocsURL + "rules/" + strings.ToLower(known.ID) + "/"
			out.Default.Level = level(known.Severity)
		}
		if out.Name == "" {
			out.Name, out.ShortDescription = f.Rule, sarifMessage{f.Rule}
		}
		for _, text := range []*sarifMessage{&out.FullDescription, &out.Help} {
			if text.Text == "" {
				text.Text = out.ShortDescription.Text
			}
		}
		index[f.Rule] = len(driver.Rules)
		driver.Rules = append(driver.Rules, out)
		return index[f.Rule]
	}
	run := sarifRun{Results: []sarifResult{}, Invocations: []sarifInvocation{{ExecutionSuccessful: true}}}
	for _, warning := range r.Warnings {
		n := &run.Invocations[0].ToolExecutionNotifications
		*n = append(*n, sarifNotification{Level: "warning", Message: sarifMessage{warning}})
	}
	for _, f := range r.Findings {
		text := f.Message
		if f.Fix != "" {
			text += " Fix: " + f.Fix
		}
		for _, s := range f.Sources {
			text += fmt.Sprintf(" Source: %s (%s, retrieved %s).", s.Title, s.URL, s.Retrieved)
		}
		// Code scanning needs a file for every result. Findings about no file
		// point at the configuration, which is where paths are declared.
		location := sarifLocation{Physical: sarifPhysical{Artifact: sarifArtifact{URI: uri(r.Config)}}}
		if f.Site.File != "" {
			location.Physical.Artifact.URI = uri(path.Join(path.Dir(r.Config), f.Site.File))
			if f.Site.Line > 0 {
				location.Physical.Region = &sarifRegion{StartLine: f.Site.Line}
			}
		}
		if f.Site.Address != "" {
			location.Logical = []sarifLogical{{f.Site.Address}}
		}
		result := sarifResult{
			RuleID: f.Rule, RuleIndex: rule(f), Level: level(f.Severity), Message: sarifMessage{text},
			Locations: []sarifLocation{location}, Fingerprints: map[string]string{"sscFindingId/v1": f.ID},
			Properties: map[string]any{"recoveryPath": f.Path, "subject": f.Subject},
		}
		if f.Plane != "" {
			result.Properties["plane"] = f.Plane
		}
		if f.Confidence != "" {
			result.Properties["confidence"] = f.Confidence
		}
		if f.Suppressed != nil {
			result.Suppressions = []sarifSuppression{{Kind: "external", Justification: f.Suppressed.Justification}}
		}
		run.Results = append(run.Results, result)
	}
	run.Tool.Driver = driver
	return &sarifLog{Schema: "https://json.schemastore.org/sarif-2.1.0.json", Version: "2.1.0", Runs: []sarifRun{run}}
}

// uri turns a path with forward slashes into a URI. Files of findings are
// relative to the configuration, but code scanning wants them relative to the
// repository, which is where ssc is expected to run.
func uri(file string) string {
	u := url.URL{Path: file}
	if path.IsAbs(file) || drive.MatchString(file) {
		u.Scheme = "file"
		u.Path = "/" + strings.TrimPrefix(file, "/")
	}
	return u.String()
}

var drive = regexp.MustCompile(`^[A-Za-z]:/`)
