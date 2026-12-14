// Package describe renders the edges of a compute node as text, for tests of
// analyzers.
package describe

import (
	"fmt"
	"slices"
	"strings"

	"github.com/brimatt16219/stranded/internal/graph"
	"github.com/brimatt16219/stranded/internal/kb"
	"github.com/brimatt16219/stranded/internal/opmap"
)

// Builder returns a builder with the embedded data, and the operation map.
func Builder() (*graph.Builder, *opmap.Map, error) {
	k, err := kb.Load()
	if err != nil {
		return nil, nil, err
	}
	operations, err := opmap.Load()
	if err != nil {
		return nil, nil, err
	}
	return graph.NewBuilder(k, operations), operations, nil
}

// Edges describes every edge that leaves a node, one per line, sorted.
func Edges(b *graph.Builder, from string) ([]string, error) {
	g, err := b.Build()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range g.From(from) {
		line := strings.TrimPrefix(e.To, "operation:")
		if c := e.Call; c != nil {
			line = fmt.Sprintf("%s :%d %s", line, c.Site.Line, c.Confidence)
			if strings.HasPrefix(e.To, "unresolved:") {
				line = fmt.Sprintf("unresolved :%d %s", c.Site.Line, c.Detail)
			}
			if c.Region != "" {
				line += " region=" + c.Region
			}
			if c.HardCodedRegion {
				line += " hard-coded"
			}
			if c.GlobalEndpoint != "" {
				line += " global"
			}
			for _, key := range []string{"desired_capacity", "bucket"} {
				if v, ok := c.Properties[key]; ok {
					line += " " + key + "=" + v
				}
			}
		} else {
			line = string(e.Kind) + " " + line
		}
		out = append(out, line)
	}
	slices.Sort(out)
	return out, nil
}
