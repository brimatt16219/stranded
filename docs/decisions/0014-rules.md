# ADR-0014: How the rules decide

- Status: Accepted
- Date: 2026-12-14

## Context

The rule catalog in the spec says when each rule fires in one sentence. The knowledge base has conditional facts and unclassified operations, analyzers have unresolved calls, and some resources have unknown replication. The spec forbids dropping any of these silently.

## Decision

1. Rules walk every edge that a path reaches. A finding has a stable ID, made from the rule, the path, the file or address and the subject, without the line.
2. SSC001 covers global services and globally scoped operations (error), and services that provision through Route 53 (warning). The spec names only global services, but the whitepaper treats the others as the same kind of dependency.
3. A conditional fact fires fully when its condition is decided true for the call, not at all when decided false, and at severity info, with the words "may apply", when nobody can decide. Conditions are decided from constants in the call, such as a desired capacity or a WAF scope.
4. Unresolved calls are findings of SSC000 at severity info. SSC000 is not in the spec's catalog. It exists so that such calls are reported and can be suppressed like anything else.
5. SSC006 compares the regions of a resource with the operating regions of the path. With placeholder regions from templates it counts regions. Unknown replication is a finding at severity info. Paths that operate in one region have no SSC006 findings.
6. SSC008 is reported once per client, and not at all if the hard-coded region is the region the plane of the service lives in.
7. SSC009 ignores resources and conditions in policies. "Too narrow" needs complete knowledge of the policies and looks at data-plane calls only. "Too broad" means an allowed pattern matches a control-plane action that the path does not call.
8. SSC012 accepts a passing drill of the last 90 days, local or real. Drill records are read from `.ssc/drills` next to the configuration.
9. Severity overrides apply before the fail level. Suppressed findings stay in every report with their justification. A suppression that is expired or matches nothing is a warning.

## Alternatives considered

Reporting undecided conditions at full severity was rejected, because common calls such as `lambda:UpdateFunctionCode` would be errors for the rare Lambda@Edge case.

## Consequences

On a path that was never drilled, SSC012 is always present, including on the fixed demo until its drill has passed.
