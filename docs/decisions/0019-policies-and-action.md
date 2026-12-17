# ADR-0019: Generated policies and the GitHub Action

- Status: Accepted
- Date: 2026-12-16

## Context

The spec asks for a least-privilege policy generated from the graph, and for a composite Action that "installs" `ssc` and reports "new findings". It does not say what happens to calls that a recovery path should not make, how the tool gets onto the runner without a release, or what new means.

## Decision

1. `ssc policy` allows what the graph has for a path, or for one part of it with `--for`. Calls that need an unsafe control plane are left out, because allowing them would make the mistake permanent. Notes on standard error name everything that is left out or not known.
2. Every statement has the resource `*`. The graph does not know account IDs, and a wrong ARN would break a recovery. A note asks the user to narrow it.
3. The Action builds `ssc` from the commit of the Action. There is no release to download, and pinning the Action by SHA then pins the tool. Runners need a C compiler, which the ones hosted by GitHub have.
4. Inputs reach the script as environment variables and are never pasted into it. The JSON of a binary plan can contain secrets, so it is private and is deleted at the end of the step.
5. New means that the base commit of the pull request does not have the finding. The Action scans the base commit too, without a plan, and passes the report to `ssc scan --baseline`. Finding IDs are the same with and without a plan, unless only the plan shows the finding. Such findings are marked as new, which errs on the side of showing too much.
6. The extra input `upload-sarif` turns off the upload, for repositories without code scanning and for pull requests from forks, whose token cannot write.

## Alternatives considered

A Docker action would start faster, but needs a published image. Marking new findings with GitHub code scanning alone was rejected, because private repositories may not have it.

## Consequences

The first run on a runner takes a few minutes, because the parsers are C code. Later runs use the build cache. The Action changes the Go version that is on the `PATH` for later steps of the same job.
