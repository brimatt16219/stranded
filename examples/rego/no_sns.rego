# An example of a custom rule: this team does not want its recovery paths to
# depend on SNS, because subscribers are in one region.
#
# The input is the dependency graph, as "ssc graph --format json" writes it.
package ssc.custom

import rego.v1

# neighbors maps every node to the nodes that its edges lead to.
neighbors[node.id] := {e.to | some e in input.edges; e.from == node.id} if some node in input.nodes

findings contains finding if {
	some path in input.nodes
	path.kind == "path"
	reached := graph.reachable(neighbors, {path.id})
	some e in input.edges
	e.kind == "calls"
	startswith(e.to, "operation:SNS/")
	e.from in reached
	finding := {
		"rule": "ACME001",
		"severity": "warning",
		"path": path.name,
		"subject": trim_prefix(e.to, "operation:"),
		"file": e.call.site.file,
		"line": e.call.site.line,
		"message": "This team's recovery paths must not depend on SNS.",
		"fix": "Write the event to the replicated table instead.",
	}
}
