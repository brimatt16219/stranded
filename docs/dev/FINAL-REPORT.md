# Final report

State of Stranded 0.1 on 2026-12-16, at the end of the build described in [PLAN.md](PLAN.md). Nothing has been tagged, released or published, and GitHub Pages is off.

## What was built

| Part | Where |
| --- | --- |
| Command line with `init`, `scan`, `graph`, `explain`, `kb`, `cloudtrail`, `drill`, `drill cleanup` and `policy` | `cmd/ssc`, `internal/cli` |
| Knowledge base: 53 facts from 14 AWS documents, each with a retrieval date | `kb/aws`, `internal/kb` |
| Map of 20,429 operations of 452 AWS services, generated from pinned models | `internal/opmap`, `tools/smithygen` |
| Analyzers for infrastructure, code, pipelines, scripts and CloudTrail | `internal/analyze` |
| Dependency graph, rules SSC000 to SSC012, custom rules in Rego | `internal/graph`, `internal/rules`, `internal/rego` |
| Reports as text, JSON, SARIF and Markdown, graphs as Mermaid and JSON | `internal/report`, `internal/graph` |
| Blackout drills in a sandbox account or against LocalStack | `internal/drill` |
| Demo in a broken and a fixed variant | `demo` |
| GitHub Action | `action` |
| Documentation site with 36 pages, of which 18 are generated | `docs/site`, `tools/docsgen` |
| Workflows for CI, the site and releases | `.github/workflows` |

Twenty decision records in [docs/decisions](../decisions/README.md) explain where the spec was open or had to change.

## Definition of done

| Requirement | Result |
| --- | --- |
| Broken demo: exactly the expected findings | Met, checked in CI on a stored and on a fresh plan |
| Fixed demo: no findings | Met after a drill. Without one, SSC012 says at severity info that the path was never drilled |
| LocalStack drill fails on broken and passes on fixed | Met, in the CI job `drill` |
| Every fact is cited and validated | Met, `ssc kb check` |
| Static analysis and `govulncheck` are clean | Met |
| Scan of the demo in under 30 seconds | Met, about 4 seconds on the build machine |
| The site builds and would deploy | Builds. The deployment itself has never run, because Pages is off |
| Real drill in a sandbox account | Not done. This is owner task T-03 |

## Test results

- Unit tests run on Linux and Windows with the race detector, in random order. No test is skipped.
- Each rule has at least three cases that fire and three that do not. A test counts them.
- SARIF output validates against the 2.1.0 schema.
- Seven fuzzers cover the configuration, Terraform plans, HCL, templates, scripts, workflows and CloudTrail logs. Each ran for a minute at the end without a failure, and they run in CI for 30 seconds each.
- Integration tests drill a role on LocalStack, also with an interrupt in the middle, and check that nothing stays behind.
- The accessibility scan finds no problem on any page, at 320 and 1280 pixels, in light and dark. It is automated and cannot replace a check with a screen reader.

## What the last review found

The review against sections 3, 5 and 9 of the spec found these problems, all in drills. They are fixed and have tests.

1. `ssc drill cleanup` believed the policy name in its record. A planted record could have made it delete another inline policy. It now accepts only `ssc-blackout` and roles in the recorded account.
2. `ssc drill cleanup --role` deleted the record even if it was about another role.
3. An interrupt while the blackout was being attached could let the change take effect after the cleanup.
4. Two drills that started at the same moment could overwrite each other's record.
5. An event from CloudTrail that could not be read was passed over without a word. It is an error now.

## What the analyzers cover

| Input | Covered | Not covered |
| --- | --- | --- |
| Terraform | Plans as JSON, HCL with variables, locals and local modules | Remote modules without a plan, most functions in HCL |
| CloudFormation, CDK | Templates and `cdk synth` output, common intrinsic functions | `Fn::ForEach` and other transforms, which are reported |
| Go, Python, TypeScript, JavaScript, Java | SDK clients, their regions and endpoints, calls through simple wrappers in one package | Clients passed through several layers, calls inside libraries |
| GitHub Actions, shell | AWS CLI calls, deployments, scripts that call scripts | `eval`, loops over lists of commands, wrappers of the CLI |
| Step Functions, Systems Manager | SDK integrations and API steps | Scripts inside runbooks, which are reported as unresolved |
| CloudTrail | Local files and S3 | CloudTrail Lake |

Calls have one of three levels of confidence. **Certain** is a call on a client that is made in the same file. **Likely** is a call on a client that comes from a declared type, a function, another file, a boto3 resource or an AWS action of a workflow. **Unknown** is a call whose operation is chosen at run time. It becomes the finding SSC000 and is never dropped.

Of the 20,429 operations, 1,015 are classified as control plane and 536 as data plane. The other 18,878 have no source that settles the question, so they are unclassified. `ssc` does not call them safe.

## Gaps of LocalStack

- It does not enforce IAM without a paid plan. `ssc` evaluates the blackout policy in a gateway of its own, and every local report says so (ADR-0003).
- Route 53 health checks and DNS failover are not simulated. The local drill shows that the failover signal is sent, and not that DNS follows it.
- The API, the failover function, the state machine, the DNS records, the network and the Auto Scaling group of the demo are not deployed there. A local drill runs the code of the function and the script as ordinary programs, so it does not test Lambda or Step Functions themselves (ADR-0016).
- The Fault Injection Service is not used in local drills.

## Known limits

- **No drill has run in a real AWS account.** The AWS clients are tested against simulated answers only. The first real drill may show surprises, so use an empty sandbox.
- CloudTrail event history has no data-plane calls. In a sandbox drill, a recovery that makes no other calls leaves no trace and fails. The report explains the remedy, which is one regional call of `sts:GetCallerIdentity`.
- IAM cannot deny `sts:GetCallerIdentity`, and cannot tell the global STS endpoint from a call to `us-east-1`.
- While the demo plans were made, `terraform plan` once sent a request to the real Step Functions API to validate a definition. It carried dummy credentials and was rejected. No account was involved. The demo now avoids this (ADR-0016).
- The knowledge base is from 2026-11-30. AWS changes, so it needs regular review.
- Only the `aws` partition is supported, so GovCloud and China are not.
- The release workflow has built on every platform only if its run on `main` is green. Its release step has never run.

## Tasks for the owner

| ID | Task | State |
| --- | --- | --- |
| T-01 | Choose the final name, and check that it and `ssc` are free | Open |
| T-02 | Confirm with your employer that this project is allowed. The spec names the employer, and the repository is public. Decide whether the name should stay. It is also in the Git history | Open |
| T-03 | Create a sandbox account with a budget alert, deploy the demo, and run a real drill | Open |
| T-04 | Enable GitHub Pages: Settings, Pages, source "GitHub Actions". The next push to `main` publishes the site | Repository exists, Pages is off |
| T-05 | Decide about the GitHub Marketplace. It needs `action.yml` in the root of a repository, and here it is in `action/` | Open |
| T-06 | Put a contact into `SECURITY.md`, or turn on private vulnerability reporting | Open |

To release, push a tag such as `v0.1.0`. `release.yml` then builds all platforms and creates a draft, which you publish by hand. Update `CHANGELOG.md`, the installation steps and the default version in `internal/cli/cli.go` first.
