# Custom rules

Add rules of your own over the dependency graph, written in Rego.

`ssc` contains the [Open Policy Agent](https://www.openpolicyagent.org/docs/latest/policy-language/), so you do not have to install anything. List your directories in `ssc.yaml`:

```
rego_dirs: [policies]
```

## What a rule looks like

A policy declares `package ssc.custom` and adds objects to the set `findings`. This one keeps SNS out of recovery paths:

```
package ssc.custom

import rego.v1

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
```

## Input

The input is the dependency graph. To see it, run:

```
ssc graph --format json
```

It has `nodes` and `edges`. Nodes have a `kind`: `path`, `compute`, `role`, `operation`, `resource`, `unresolved` or `action`. Edges have one too: `runs`, `assumes`, `calls` or `uses`.

## Output

| Field | Needed | Meaning |
| --- | --- | --- |
| `rule` | yes | Two to ten capital letters and three to five digits. `SSC` is taken |
| `message` | yes | Why this is a problem |
| `severity` | no | `info`, `warning` (default) or `error` |
| `path` | no | Name of the recovery path |
| `subject`, `fix` | no | What it is about, and what to do |
| `file`, `line`, `address` | no | Where it is |

Custom findings can be suppressed like any other. If a policy does not compile or returns something else, the scan stops with exit code 3, so that a broken rule never looks like a passing one.

## Limits

Policies cannot use functions that reach the network, such as `http.send`. An evaluation may take 30 seconds. Files that end in `_test.rego` are not loaded.
