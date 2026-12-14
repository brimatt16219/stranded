# ADR-0013: How scripts and workflows are read

- Status: Accepted
- Date: 2026-12-14

## Context

No shell grammar is among the pinned parsers, and scripts on recovery paths are mostly short sequences of `aws` commands. Deployments such as `terraform apply` are not API operations, but SSC005 needs them.

## Decision

1. Shell scripts are read by a small tokenizer that knows quotes, comments, line continuations, control operators and command substitution. It does not evaluate anything.
2. `aws <service> <command>` becomes a call. Variables that the script sets to constants are replaced. A service or command that is only known at run time becomes an unresolved call. `aws s3` commands and a few other commands that are not operation names are mapped by a table.
3. `--region`, `--endpoint-url`, `AWS_REGION`, `AWS_DEFAULT_REGION` and `AWS_STS_REGIONAL_ENDPOINTS=legacy` are followed. An assignment in front of one command is treated as lasting, which can only add findings.
4. Deployments are action nodes of type `deploy`: `terraform`, `tofu`, `terragrunt`, `cdk`, `sam`, `pulumi` and `serverless` with a subcommand that changes infrastructure, and `aws cloudformation deploy`.
5. In workflows, `run` steps are read as scripts. `aws-actions/configure-aws-credentials` sets the region and the role for later steps. Known deployment actions are actions of type `deploy`. Other `aws-actions/*` steps and reusable workflows are unresolved calls. Expressions in `${{ }}` are unknown values.
6. Scripts and workflows with a comment that contains `ssc:recovery` are tagged recovery code, like source files.

## Alternatives considered

A tree-sitter grammar for Bash was rejected for now, because it would be a fifth grammar to compile for little gain on scripts of this kind.

## Consequences

Functions, loops over lists of commands, `eval`, and tools that wrap the AWS CLI are not understood. Calls in them are missed or unresolved, and CloudTrail comparison shows the difference.
