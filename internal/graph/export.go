package graph

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/brimatt16219/stranded/internal/kb"
)

// FormatVersion is the version of the JSON export.
const FormatVersion = 1

// WriteJSON writes the graph as JSON.
func (g *Graph) WriteJSON(w io.Writer) error {
	out := struct {
		Version   int     `json:"version"`
		KBVersion string  `json:"knowledgeBaseVersion"`
		Nodes     []*Node `json:"nodes"`
		Edges     []*Edge `json:"edges"`
	}{FormatVersion, g.KBVersion, g.Nodes, g.Edges}
	if out.Nodes == nil {
		out.Nodes = []*Node{}
	}
	if out.Edges == nil {
		out.Edges = []*Edge{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(out)
}

// classes are the styles of nodes. Color is never the only sign: labels name
// the plane, and shapes differ by kind.
const classes = `  classDef path fill:#e8eaf6,stroke:#283593,color:#000
  classDef control fill:#ffebee,stroke:#b71c1c,color:#000,stroke-width:3px
  classDef data fill:#e8f5e9,stroke:#1b5e20,color:#000
  classDef unknown fill:#fff8e1,stroke:#8d6e00,color:#000,stroke-dasharray:5 3
`

// WriteMermaid writes the graph as a Mermaid flowchart. Calls of the same
// operation by the same compute become one arrow.
func (g *Graph) WriteMermaid(w io.Writer) error {
	var b strings.Builder
	fmt.Fprintf(&b, "%%%% ssc dependency graph, knowledge base %s\nflowchart LR\n", g.KBVersion)
	names := make(map[string]string, len(g.Nodes))
	for i, n := range g.Nodes {
		// Generated names cannot clash with words of the Mermaid language.
		names[n.ID] = fmt.Sprintf("n%d", i+1)
		left, right := shape(n)
		fmt.Fprintf(&b, "  %s%s\"%s\"%s", names[n.ID], left, label(n), right)
		if c := class(n); c != "" {
			b.WriteString(":::" + c)
		}
		b.WriteByte('\n')
	}
	type arrow struct {
		from, to string
		kind     EdgeKind
	}
	count := map[arrow]int{}
	for _, e := range g.Edges {
		count[arrow{e.From, e.To, e.Kind}]++
	}
	done := map[arrow]bool{}
	for _, e := range g.Edges {
		a := arrow{e.From, e.To, e.Kind}
		if done[a] {
			continue
		}
		done[a] = true
		text := string(e.Kind)
		if n := count[a]; n > 1 {
			text = fmt.Sprintf("%s, %d places", text, n)
		}
		fmt.Fprintf(&b, "  %s -->|\"%s\"| %s\n", names[e.From], text, names[e.To])
	}
	b.WriteString(classes)
	_, err := io.WriteString(w, b.String())
	return err
}

func shape(n *Node) (left, right string) {
	switch n.Kind {
	case PathNode:
		return "([", "])"
	case RoleNode:
		return "{{", "}}"
	case OperationNode:
		return "[[", "]]"
	case ResourceNode:
		return "[(", ")]"
	case ActionNode:
		return "[/", "/]"
	case ComputeNode, UnresolvedNode:
	}
	return "[", "]"
}

func class(n *Node) string {
	switch n.Kind {
	case PathNode:
		return "path"
	case UnresolvedNode:
		return "unknown"
	case OperationNode:
		switch n.Operation.Plane {
		case kb.Control:
			return "control"
		case kb.Data:
			return "data"
		case kb.Unclassified:
			return "unknown"
		}
	case ComputeNode, RoleNode, ResourceNode, ActionNode:
	}
	return ""
}

func label(n *Node) string {
	lines := []string{n.Name}
	switch n.Kind {
	case PathNode:
		lines = append(lines, "recovery path")
	case RoleNode:
		lines = append(lines, "role")
	case ComputeNode, ResourceNode, ActionNode:
		lines = append(lines, n.Type)
	case OperationNode:
		op := n.Operation
		plane := string(op.Plane)
		if op.Plane != kb.Unclassified {
			plane += " plane"
		}
		if len(op.PlaneRegions) > 0 {
			plane += " in " + strings.Join(op.PlaneRegions, ", ")
		}
		lines = append(lines, plane)
		if op.GlobalEndpoint {
			lines = append(lines, "global endpoint")
		}
		if len(op.Conditional) > 0 {
			lines = append(lines, "may also apply: "+strings.Join(op.Conditional, ", "))
		}
	case UnresolvedNode:
	}
	for i, line := range lines {
		lines[i] = escape(line)
	}
	return strings.Join(lines, "<br/>")
}

// escape makes text safe inside a quoted Mermaid label. Names come from the
// analyzed repository, so they must not end the label, add markup or start a
// directive.
func escape(text string) string {
	var b strings.Builder
	for _, r := range text {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', strings.ContainsRune(" -_.,:/@+=()", r):
			b.WriteRune(r)
		case r < ' ' || r == 0x7f:
			b.WriteByte(' ')
		default:
			fmt.Fprintf(&b, "#%d;", r)
		}
	}
	return b.String()
}
