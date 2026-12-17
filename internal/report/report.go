// Package report writes findings as text, JSON, SARIF and Markdown.
package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/brimatt16219/stranded/internal/kb"
	"github.com/brimatt16219/stranded/internal/rules"
	"github.com/brimatt16219/stranded/internal/severity"
)

// Addresses of the project. If the repository moves, these two lines change.
const (
	ProjectURL = "https://github.com/brimatt16219/stranded"
	DocsURL    = "https://brimatt16219.github.io/stranded/"
)

// Formats lists the formats in the order of the spec.
var Formats = []string{"text", "json", "sarif", "md"}

// Extension returns the file extension of a format.
func Extension(format string) string {
	if format == "text" {
		return "txt"
	}
	return format
}

// Report is everything a scan found.
type Report struct {
	Version   string `json:"version"`
	KBVersion string `json:"knowledgeBaseVersion"`
	// Config is the path of the configuration file, with forward slashes.
	Config   string            `json:"config"`
	FailOn   severity.Severity `json:"failOn"`
	Failed   bool              `json:"failed"`
	Summary  Summary           `json:"summary"`
	Findings []rules.Finding   `json:"findings"`
	// Warnings say what could not be analyzed.
	Warnings []string `json:"warnings"`
	// NewFindings counts the findings that an earlier report lacks. It is nil
	// without one.
	NewFindings *int `json:"newFindings,omitempty"`
}

// Summary counts the findings that are not suppressed, and those that are.
type Summary struct {
	Errors     int `json:"errors"`
	Warnings   int `json:"warnings"`
	Info       int `json:"info"`
	Suppressed int `json:"suppressed"`
}

// New builds a report.
func New(version, kbVersion, configFile string, failOn severity.Severity, res *rules.Result, warnings []string) *Report {
	r := &Report{
		Version: version, KBVersion: kbVersion, Config: strings.ReplaceAll(configFile, `\`, "/"), FailOn: failOn,
		Failed: res.Failed(failOn), Findings: res.Findings, Warnings: append(slices.Clone(warnings), res.Warnings...),
	}
	if r.Warnings == nil {
		r.Warnings = []string{}
	}
	for _, f := range res.Findings {
		switch {
		case f.Suppressed != nil:
			r.Summary.Suppressed++
		case f.Severity == severity.Error:
			r.Summary.Errors++
		case f.Severity == severity.Warning:
			r.Summary.Warnings++
		default:
			r.Summary.Info++
		}
	}
	return r
}

// Compare marks the findings that an earlier JSON report does not have.
// Suppressed findings are never new.
func (r *Report) Compare(earlier []byte) error {
	var old struct {
		Findings []struct {
			ID string `json:"id"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(earlier, &old); err != nil {
		return fmt.Errorf("the baseline is not a JSON report: %w", err)
	}
	if old.Findings == nil {
		return errors.New("the baseline is not a JSON report: it has no list of findings")
	}
	known := map[string]bool{}
	for _, f := range old.Findings {
		known[f.ID] = true
	}
	count := 0
	for i := range r.Findings {
		f := &r.Findings[i]
		if f.New = f.Suppressed == nil && !known[f.ID]; f.New {
			count++
		}
	}
	r.NewFindings = &count
	return nil
}

// Write writes the report in a format.
func (r *Report) Write(w io.Writer, format string) error {
	switch format {
	case "text":
		return r.text(w)
	case "json":
		return encode(w, r)
	case "sarif":
		return encode(w, r.sarif())
	case "md":
		return r.markdown(w)
	}
	return fmt.Errorf("unknown format %q: use %s", format, strings.Join(Formats, ", "))
}

func encode(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

func (r *Report) totals() string {
	s := r.Summary
	text := fmt.Sprintf("%d errors, %d warnings, %d info, %d suppressed", s.Errors, s.Warnings, s.Info, s.Suppressed)
	if r.NewFindings != nil {
		text += fmt.Sprintf(", %d new", *r.NewFindings)
	}
	return text
}

// groups returns the findings by path, with the findings about no path last.
func (r *Report) groups() (names []string, byPath map[string][]rules.Finding) {
	byPath = map[string][]rules.Finding{}
	for _, f := range r.Findings {
		if _, seen := byPath[f.Path]; !seen {
			names = append(names, f.Path)
		}
		byPath[f.Path] = append(byPath[f.Path], f)
	}
	slices.SortStableFunc(names, func(a, b string) int {
		switch {
		case a == b:
			return 0
		case a == "":
			return 1
		case b == "":
			return -1
		}
		return strings.Compare(a, b)
	})
	return names, byPath
}

func heading(path string) string {
	if path == "" {
		return "Not on any path"
	}
	return "Recovery path " + path
}

func source(s kb.Source) string {
	return fmt.Sprintf("%s, %s (retrieved %s)", s.Title, s.URL, s.Retrieved)
}

// plane describes where the plane of an operation lives.
func plane(f rules.Finding) string {
	if f.Plane == "" {
		return ""
	}
	text := string(f.Plane)
	if f.Plane != kb.Unclassified {
		text += " plane"
	}
	if len(f.Regions) > 0 {
		text += " in " + strings.Join(f.Regions, ", ")
	}
	return text
}

func (r *Report) text(w io.Writer) error {
	var b strings.Builder
	names, byPath := r.groups()
	for _, name := range names {
		fmt.Fprintf(&b, "%s\n", heading(name))
		for _, f := range byPath[name] {
			level := string(f.Severity)
			if f.Suppressed != nil {
				level = "suppressed"
			}
			if f.New {
				level += " (new)"
			}
			fmt.Fprintf(&b, "\n  %-10s %s  %s\n", level, f.Rule, f.Name)
			line := func(label, value string) {
				if value != "" {
					fmt.Fprintf(&b, "    %-11s %s\n", label+":", value)
				}
			}
			line("id", f.ID)
			line("where", f.Site.String())
			line("what", f.Subject)
			line("plane", plane(f))
			line("confidence", string(f.Confidence))
			line("why", f.Message)
			line("fix", f.Fix)
			if len(f.Trace) > 1 {
				line("reached by", strings.Join(f.Trace, " > "))
			}
			for _, s := range f.Sources {
				line("source", source(s))
			}
			if f.Suppressed != nil {
				line("accepted", f.Suppressed.Justification)
				line("until", f.Suppressed.Expires)
			}
		}
		b.WriteString("\n")
	}
	for _, warning := range r.Warnings {
		fmt.Fprintf(&b, "warning: %s\n", warning)
	}
	fmt.Fprintf(&b, "%s\n", r.totals())
	if r.Failed {
		fmt.Fprintf(&b, "failed: there are findings at severity %s or above\n", r.FailOn)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// cell makes text safe inside a Markdown table and outside of one. File names
// and messages can contain anything.
func cell(text string) string {
	return strings.NewReplacer("|", "\\|", "\n", " ", "\r", " ", "<", "&lt;", ">", "&gt;", "`", "'", "[", "\\[", "]", "\\]", "*", "\\*", "_", "\\_").Replace(text)
}

func (r *Report) markdown(w io.Writer) error {
	var b strings.Builder
	b.WriteString("# Static stability report\n\n")
	status := "Passed"
	if r.Failed {
		status = "Failed"
	}
	fmt.Fprintf(&b, "**%s.** %s. Fail level: %s. Knowledge base %s, ssc %s.\n", status, r.totals(), r.FailOn, r.KBVersion, r.Version)
	names, byPath := r.groups()
	for _, name := range names {
		fmt.Fprintf(&b, "\n## %s\n\n| Severity | Rule | Where | What | Why |\n| --- | --- | --- | --- | --- |\n", cell(heading(name)))
		for _, f := range byPath[name] {
			level := string(f.Severity)
			why := f.Message
			if f.Suppressed != nil {
				level = "suppressed"
				why += " Accepted: " + f.Suppressed.Justification
			}
			if f.New {
				level += " (**new**)"
			}
			fmt.Fprintf(&b, "| %s | [%s](%srules/%s/) %s | %s | %s | %s Fix: %s |\n", level, f.Rule, DocsURL, strings.ToLower(f.Rule), cell(f.Name), cell(f.Site.String()), cell(f.Subject), cell(why), cell(f.Fix))
		}
	}
	if len(r.Findings) == 0 {
		b.WriteString("\nNo findings.\n")
	}
	if len(r.Warnings) > 0 {
		b.WriteString("\n## Not analyzed\n\n")
		for _, warning := range r.Warnings {
			fmt.Fprintf(&b, "- %s\n", cell(warning))
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}
