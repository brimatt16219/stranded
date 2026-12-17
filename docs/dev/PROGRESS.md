# Progress

Read this first when resuming. Sections are defined in [PLAN.md](PLAN.md).

## Status

| Section | State |
| --- | --- |
| 1. Foundation | Done |
| 2. Go module and CLI skeleton | Done |
| 3. Smithy operation map | Done |
| 4. Knowledge base | Done |
| 5. Configuration | Done |
| 6. Dependency graph | Done |
| 7. Terraform analyzers | Done |
| 8. CloudFormation, CDK and Step Functions analyzers | Done |
| 9 to 21 | Done, see the log |

## Build machine

Checked on 2026-11-30 (Windows 10). Present: Git, Node.js, Python, .NET SDK. Installed for this build, outside the repository in `~/ssc-tools`: Go 1.27.4 and golangci-lint 2.15.0. Since 2026-12-14 also Zig 0.17.1 as the C compiler, Terraform 1.17.2 and tflint 0.66.0. `~/ssc-tools/env.sh` sets them up. Missing: Docker, so LocalStack runs in CI only.

## Open points for the owner

- All open tasks are in [FINAL-REPORT.md](FINAL-REPORT.md).
- Spec task T-02 names an employer, and the repository is public. Decide whether that stays in the text.

## Section log

### 1. Foundation

- Moved the spec to `spec/SPEC.md`. Edits are limited to the decisions in ADR-0001 and ADR-0003.
- Pinned versions in ADR-0002.
- The docs site will reuse l3lint's generator: DocFX with the `default` and `modern` templates.
- Checks: em dash, credential and stub-marker searches, relative links and LF line endings. The only hits are the rules' own mentions of the word in the spec.

### 2. Go module and CLI skeleton

- Root command, exit codes, redacting logger, repository checks, CI workflow and LocalStack compose file. Conventions are in ADR-0004.
- The race detector runs in CI only, because this machine has no C compiler.
- The owner pushes to GitHub. On 2026-11-30 every CI job passed on `0c2eea2`, including the LocalStack start without a token (ADR-0003), the race detector, the fuzzer and the symbolic link test.

### 3. Smithy operation map

- Generator in `tools/smithygen`, data and lookup in `internal/opmap`. Decisions and limits are in ADR-0005.
- 452 services and 20,429 operations. Five unbound HealthLake operations are listed in the file and left out.
- The model checkout is in `~/ssc-tools/api-models`, outside the repository.
- For section 4: IAM prefixes must come from cited AWS documentation, not from the models.
- For section 16: 95 services have no CloudTrail event source in their model.

### 4. Knowledge base

- 53 facts with 14 AWS sources in `kb/aws`, loader and validator in `internal/kb`, `ssc kb list` and `ssc kb check`. Decisions are in ADR-0006.
- Every region and host in the facts appears on a page the fact cites. Every operation does too, or the fact is marked `interpreted` (18 facts).
- For section 12: unclassified operations are unknown, not safe. Conditional facts need analyzers to decide `when`.
- For section 19: 912 operations have unknown IAM actions.

### 5. Configuration

- Reader and validator in `internal/config`, `ssc init`, shared packages `internal/awsid` and `internal/severity`. Decisions are in ADR-0007.
- Timing hostile input showed that the YAML library takes quadratic time in the number of keys of a mapping. The file limit is 64 KiB, and template detection walks the syntax tree instead. Section 8 must keep this in mind when it reads CloudFormation.
- Drill settings are added in section 17.

### 6. Dependency graph

- Graph, builder and exports in `internal/graph`, and `ssc graph`. Decisions are in ADR-0008.
- Only the configuration feeds the graph so far. Analyzers in sections 7 to 11 add calls and resources through `graph.Builder`.

### 7. Terraform analyzers

- Model of resources in `internal/infra`, readers in `internal/analyze/terraform`, `ssc graph --plan`. Decisions and limits are in ADR-0009.
- Measuring hostile input showed that the HCL parser overflows the stack, so limits are checked on tokens first.
- For section 8: `infra.Resource.Definition` holds state machines and runbooks as text with placeholders. Reuse `infra.Link`.
- For section 15: replace trust in the handwritten plan fixture with real plans.

### 8. CloudFormation, CDK and Step Functions

- Readers in `internal/analyze/cfn` and `internal/analyze/definitions`, pipeline in `internal/scan`. Decisions are in ADR-0011.
- From here on the build session commits and pushes (ADR-0010).
- The lint configuration no longer runs perfsprint, prealloc and unparam, and allows explicitly discarded results.

### 9 and 10. Code analyzers

- Engine and four front-ends in `internal/analyze/code`. Decisions are in ADR-0012.
- Expected calls are golden files in `testdata`, reviewed by hand.

### 11. Scripts and workflows

- `internal/analyze/scripts` and `internal/analyze/ci`, wired into `internal/scan`. Decisions are in ADR-0013.

### 12. Rules

- Catalog and rules in `internal/rules`. Decisions are in ADR-0014.

### 13 and 14. Reports, scan, explain and custom rules

- `internal/report`, `internal/history`, `internal/rego`, and the commands `ssc scan` and `ssc explain`. Decisions are in ADR-0015.
- Report formats have golden files. SARIF validates against the 2.1.0 schema.

### 15. Demo stack

- `demo/` with both variants, real plans, expected findings and a Go test. Decisions are in ADR-0016.
- SSC009 now compares a role only with the calls of the compute that assumes it.

### 16. CloudTrail comparison

- `internal/analyze/cloudtrail` and `ssc cloudtrail`. Decisions are in ADR-0017.

### 17. Blackout drills

- `internal/drill` (policy, gateway, engine, state, AWS clients, report), `internal/telemetry`, and `ssc drill` with `ssc drill cleanup`. Decisions are in ADR-0018.
- Tests end a drill in every way it can end and check that nothing is left behind. No test talks to AWS.

### 18. Local drills in CI

- `demo/drill.sh` deploys a variant to LocalStack and drills it. `demo/check-drill.sh` checks the result in the CI job `drill`.
- `test/integration/drill_test.go` drills a role on LocalStack, including an interrupt in the middle.

### 19. Policy generator and GitHub Action

- `internal/policy` and `ssc policy`, `ssc scan --baseline`, and the composite Action in `action/`. Decisions are in ADR-0019.
- The CI job `action` runs the Action from the checkout on both demo variants, with a JSON plan and with a binary one.

### 20. Documentation site

- `tools/docsgen` builds the site from `docs/site` and the data of ssc. `tools/a11y` scans it. `.github/workflows/docs.yml` publishes it once Pages is enabled. Decisions are in ADR-0020.

### 21. Hardening and final report

- The review against spec sections 3, 5 and 9 found five problems in drills, which are fixed and tested. They are listed in [FINAL-REPORT.md](FINAL-REPORT.md).
- `.github/workflows/release.yml` builds every platform and creates a draft for a version tag. Changes of the file run the builds alone.
- README, CONTRIBUTING, SECURITY and CHANGELOG are complete, except for the security contact (T-06).
