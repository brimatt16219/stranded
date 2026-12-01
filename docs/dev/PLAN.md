# Build plan

Each section is one commit, explained to the owner before the next begins (ADR-0001). Phases refer to spec section 10. Every section from 2 on also needs formatting, vet, lint and all earlier tests green.

| # | Section | Phase | Done when |
| --- | --- | --- | --- |
| 1 | Foundation: spec, plan, decisions, license | 0 | Documents are consistent; style and credential searches are clean |
| 2 | Go module, CLI skeleton, linters, CI, LocalStack compose file | 0 | `ssc` builds |
| 3 | Smithy operation map generator | 1 | The map regenerates identically from the pinned models |
| 4 | Knowledge base, loader, validator, `ssc kb` | 1 | `ssc kb check` passes |
| 5 | Configuration: `ssc.yaml`, recovery paths, suppressions, `ssc init` | 2 | Config tests and fuzz seeds pass |
| 6 | Dependency graph and exports, `ssc graph` | 2 | Graph tests pass |
| 7 | Terraform plan and HCL analyzers | 3 | Fixture tests pass |
| 8 | CloudFormation, CDK and Step Functions analyzers | 3 | Fixture tests pass |
| 9 | Code analyzer core, Go and Python | 4 | Fixture tests pass |
| 10 | TypeScript and Java analyzers | 4 | Fixture tests pass |
| 11 | GitHub Actions and shell script analyzers | 4 | Fixture tests pass |
| 12 | Rules SSC001 to SSC012 and suppressions | 5 | Three positive and three negative fixtures per rule |
| 13 | Reports, `ssc scan`, `ssc explain` | 5 | Golden tests pass; SARIF validates |
| 14 | Rego custom rules | 5 | Example policies are tested |
| 15 | Demo stack, broken and fixed | 6 | Exactly the expected findings; Terraform checks clean |
| 16 | CloudTrail comparison | 7 | Analyzer gaps are reported from fixtures |
| 17 | Drill safety, blackout policy, apply, observe, cleanup | 7 | LocalStack starts without a token (moved from section 2); refusal, policy and interruption tests pass |
| 18 | Local drills and OpenTelemetry | 7 | LocalStack drill fails on broken, passes on fixed |
| 19 | Policy generator and GitHub Action | 8 | The Action runs in a local workflow test |
| 20 | Documentation website | 9 | Site builds; link and accessibility checks pass |
| 21 | Hardening, reviews, release documents, final report | 10 | Definition of done met |
