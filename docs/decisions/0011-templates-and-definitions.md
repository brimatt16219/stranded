# ADR-0011: How CloudFormation, CDK and definitions are read

- Status: Accepted
- Date: 2026-12-14

## Context

A CloudFormation template does not say where its stack is deployed, and some replication targets are outside it. State machines and runbooks are documents inside resources.

## Decision

1. Templates are read as JSON or YAML into the model of ADR-0009. YAML is walked as nodes and limited to 100 levels and 1 MiB, the limit of CloudFormation itself. YAML aliases are errors.
2. Addresses are the file name, a number sign and the logical ID.
3. The region of a resource is the placeholder `stack-region`. A replication target whose region is not in the template is `another-region`. Rules count regions when placeholders are present.
4. A multi-Region KMS key has unknown replication, because its replicas are declared in the stacks of other regions.
5. CDK apps are read from `cdk.out/*.template.json`. A missing `cdk.out` is a warning that asks for `cdk synth`. `ssc` never runs CDK.
6. In state machines, `aws-sdk` integrations and optimized integrations become calls. A task that names a function becomes a Lambda `Invoke` call and a link to that function. In automation runbooks, `aws:executeAwsApi` steps become calls. Everything else that could call AWS becomes an unresolved call.
7. `internal/scan` builds the graph from all inputs, so every command sees the same graph.

## Alternatives considered

Asking for a region per template in `ssc.yaml` was rejected for now, because counting regions is enough for SSC006.

## Consequences

`Fn::ForEach` and other transforms are not expanded. Their resources are reported as not analyzed. Calls made by scripts inside runbooks are unresolved.
