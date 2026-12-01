# ADR-0008: Nodes, edges and exports of the dependency graph

- Status: Accepted
- Date: 2026-11-30

## Context

The spec names four kinds of nodes and two kinds of edges. Rules also need to know which path runs what, which resources a path depends on (SSC006), and which calls could not be resolved, since those must be reported and not dropped.

## Decision

1. Nodes are recovery paths, compute, roles, operations, resources and unresolved calls. Edges are `runs`, `assumes`, `calls` and `uses`. Each kind of edge may join certain kinds of nodes only, and the builder refuses others.
2. An operation is one node, however many places call it. What differs per call (place, region, endpoint, confidence, conditions) is on the edge.
3. An operation's plane and regions come from unconditional facts. Conditional facts are listed by ID. An analyzer can decide a condition for one call. A missing condition is undecided, not false.
4. `planeRegions` does not include the region of a global endpoint. Whether a call uses one depends on the call. The node says if any call does.
5. Analyzers must name services and operations exactly as in the operation map. A mistake by an analyzer is an internal error, never a missing node.
6. Output is sorted, so the same input gives the same bytes.
7. The JSON export has a format version. The Mermaid export escapes every character outside a short safe list, because names come from the analyzed repository. Colors repeat what labels and shapes already say.
8. `ssc graph` prints to standard output without `--out`. With `--out`, it replaces the file in one step.

## Alternatives considered

One operation node per call site was rejected, because diagrams would be unreadable. Keeping unresolved calls in a separate list was rejected, because rules would have to look in two places.

## Consequences

Mermaid merges repeated calls into one arrow with a count, so exact places are in the JSON export only.
