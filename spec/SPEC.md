# Stranded: Build Spec

Nov 28, 2026 · @brian

> **How to use this doc.** Export it to Markdown and save it as `spec/SPEC.md` in an empty repository. Then open Claude Code in that repository and paste the prompt from the "Build prompt for Claude Code" section. This spec is the single source of truth for the build.

## 1. Overview

**Stranded** (working name, CLI `ssc`) finds every place where a system's failover or recovery depends on a cloud control plane that may be down during the very outage it is recovering from, then proves the result with a safe drill. v0.1 targets AWS.

### The problem

On October 20, 2025, a race condition in DynamoDB's DNS automation in us-east-1 took down DynamoDB's regional endpoint and spread to EC2 launches, load-balancer health checks, sign-in and more. Many companies with "multi-region" architectures still went down, because their failover needed something that was itself broken: launching instances, editing DNS records, creating IAM roles, or reaching a global endpoint hosted in us-east-1.

AWS's own fault-isolation guidance is explicit. IAM, Organizations, Route 53, CloudFront, ACM for CloudFront, WAF for CloudFront and Shield Advanced have their control planes in us-east-1; ARC, Global Accelerator and Network Manager have theirs in us-west-2; S3 bucket-level configuration and `CreateBucket` depend on us-east-1; STS and Sign-In have global endpoints. AWS says: do not rely on a global service's control plane for recovery, use regional endpoints, and avoid single-region services in recovery workflows. This principle is called **static stability**.

Teams apply it by hand, in design reviews and runbooks. AWS Resilience Hub assesses resilience policies, but nothing open checks the actual infrastructure code, application code, pipelines and logs for control-plane calls on recovery paths.

### What it does

1. **You mark recovery paths:** failover Lambda functions, Step Functions state machines, runbook automation, GitHub Actions workflows, scripts and Terraform modules that run during an incident.
2. **It builds a dependency graph** from Terraform plans, CloudFormation and CDK output, application code (Go, Python, TypeScript and Java SDK calls), CI workflows and CloudTrail logs.
3. **It classifies every AWS API call** on those paths as data plane or control plane, and locates each control plane using a curated knowledge base built from AWS's published fault-isolation guidance.
4. **It reports violations** with explanations and fixes (for example "use Route 53 ARC routing controls instead of `ChangeResourceRecordSets` for failover").
5. **It proves the result** with a blackout drill: in a sandbox account, it denies the recovery role every control-plane action the knowledge base names, runs the recovery automation, and checks that it still succeeds.

### Goals (v0.1)

- A Go CLI and library with analyzers for Terraform, CloudFormation and CDK, four SDK languages, GitHub Actions and CloudTrail.
- A versioned, cited knowledge base of AWS control and data planes, global endpoints and single-region services.
- A rule catalog with fixes, SARIF output and a GitHub Action.
- Blackout drills for sandbox accounts, with a local mode on LocalStack.
- A reference "payments API" demo stack in Terraform with intentional violations and a fixed version.
- A documentation website on GitHub Pages.

### Non-goals (v0.1)

- No Google Cloud or Azure in v0.1 (the design keeps providers pluggable).
- No production drills. Drills only run in accounts the user marks as sandbox.
- No automatic remediation; the tool explains and suggests.
- No claim of guaranteed availability.

### Users

| User | What they get |
| --- | --- |
| SRE and platform teams | A CI gate that keeps hidden control-plane dependencies out of recovery paths |
| Architects | A dependency graph and evidence for resilience reviews |
| Incident commanders | Confidence that the failover runbook works when a region's control plane is down |
| Auditors and regulators (for example under the EU's DORA rules for financial firms) | Drill reports as evidence of tested recovery |

### Success criteria

- On the demo stack, every seeded violation is reported, and the fixed stack reports none.
- Every knowledge-base entry cites its AWS source.
- The blackout drill fails on the broken demo stack and passes on the fixed one, in LocalStack and (owner-run) in a real sandbox account.
- A full scan of the demo stack runs in under 30 seconds.

## 2. How it works

### Recovery paths

A recovery path is anything that runs to restore service during an incident. Users declare them in `ssc.yaml`:

```yaml
recovery_paths:
  - name: regional-failover
    triggers: ["alarm: api-5xx-high"]
    runs:
      - lambda: failover-orchestrator          # Terraform resource or function name
      - stepfunction: drain-and-promote
      - workflow: .github/workflows/emergency-deploy.yml
      - script: ops/promote-replica.sh
    roles: ["arn:aws:iam::123456789012:role/failover"]
    operating_regions: [us-east-1, us-west-2]
```

Anything not declared is treated as normal operation, where control-plane calls are fine. Teams can also tag resources (`ssc:recovery = true`) and code (`// ssc:recovery`) to mark paths.

### Inputs

| Input | What is extracted |
| --- | --- |
| Terraform plan JSON (`terraform show -json`) | Resources, regions, providers, endpoints, IAM policies, Route 53 and CloudFront configuration |
| CloudFormation templates and CDK synth output | The same, from templates |
| Application and function code | AWS SDK calls (service, operation, region and endpoint configuration) in Go, Python, TypeScript and Java |
| CI workflows (GitHub Actions) | Steps that call AWS (CLI, SDK, Terraform, CDK deploy), their regions and roles |
| Shell scripts | `aws` CLI invocations |
| CloudTrail logs (optional) | Actual API calls made by recovery roles during past drills or incidents |

### Dependency graph

Nodes are recovery paths, compute units (functions, workflows, scripts), roles and AWS API operations; edges say "calls" or "assumes", and also "runs" (from a path to compute) and "uses" (from a path or compute to a resource). Resources and calls that could not be resolved are nodes too (ADR-0008). Each API operation node carries its plane (data or control), the region or regions its plane lives in, and whether it is reached through a global endpoint. The graph is exported as JSON and Mermaid for the docs and reports.

### Knowledge base

`kb/aws/*.yaml` holds the facts the rules use, each with a citation to an AWS document:

- **Planes:** for each service and operation, whether it is data plane or control plane (for example Route 53 `ChangeResourceRecordSets` is control plane; Route 53 DNS resolution and health checks are data plane; ARC routing-control state changes are data plane).
- **Control plane locations:** the global services table from AWS's fault-isolation whitepaper (IAM, Organizations, Account Management, Route 53, CloudFront, WAF and ACM for CloudFront, Shield Advanced in us-east-1; ARC, Network Manager and Global Accelerator in us-west-2), including the Route 53 standby control-plane endpoint in us-west-2 added in December 2025.
- **Globally scoped operations:** S3 bucket configuration and `CreateBucket`, Route 53 DNS provisioning used by ELB, RDS and CloudFront, API Gateway edge-optimized endpoints.
- **Global endpoints:** STS, Sign-In and the Management Console, each with the regions that serve it (ADR-0006).
- **Single-region services:** the whitepaper's list (for example billing and Cost Explorer, Marketplace catalog APIs).

Operations that no cited fact covers are unclassified. `kb/aws/service-authorization.json`, condensed from AWS's service reference, adds data-plane markings and IAM actions (ADR-0006).

The knowledge base is versioned and dated, ships with a test that every entry has a source, and is the part contributors are invited to extend.

## 3. Rule catalog

| ID | Name | Severity | Fires when | Suggested fix |
| --- | --- | --- | --- | --- |
| SSC001 | Global control plane on recovery path | Error | A recovery path calls a control-plane operation of a global service (IAM, Organizations, Route 53 record changes, CloudFront, ACM or WAF for CloudFront, Shield) | Pre-create the resources; move the change out of the recovery path |
| SSC002 | DNS edit for failover | Error | Failover is done by changing Route 53 records instead of data-plane mechanisms | Route 53 health-check failover records or ARC routing controls |
| SSC003 | Global endpoint | Error | Code or config on a recovery path uses a global endpoint (STS `sts.amazonaws.com`, Sign-In) | Use regional STS endpoints and regional sign-in |
| SSC004 | Scale-up needs control plane | Warning | Recovery creates capacity (for example `RunInstances`, `CreateAutoScalingGroup`, `UpdateService` to a higher count from zero) instead of using pre-provisioned capacity | Pre-provision standby capacity in the failover region (static stability) |
| SSC005 | Deploy during recovery | Warning | A recovery path runs a deployment (Terraform apply, CDK deploy, CloudFormation updates) | Keep failover independent of deployments; deploy before, not during |
| SSC006 | Single-region dependency | Error | A recovery path depends on a resource that exists in only one region: a KMS key without a multi-region replica, a secret without replication, an S3 bucket without replication, a DynamoDB table that is not a global table, an ECR repository without replication | Replicate the resource to the failover region |
| SSC007 | Single-region service | Error | A recovery path calls a service the knowledge base lists as single-region | Remove it from the recovery path |
| SSC008 | Hard-coded region | Warning | Code on a recovery path hard-codes a region or endpoint (for example `us-east-1`) instead of the operating region | Read the region from configuration |
| SSC009 | Recovery role too broad or too narrow | Warning | The recovery role cannot perform the data-plane calls the path needs, or can perform control-plane actions the path should not need | Least-privilege policy generated from the graph |
| SSC010 | Bucket name dependency | Warning | Recovery creates an S3 bucket with a fixed name | Pre-create buckets; never depend on a specific name being available |
| SSC011 | Undeclared recovery code | Info | Code tagged as recovery-related is not part of any declared recovery path | Declare it or remove the tag |
| SSC012 | Unverified path | Info | A recovery path has no passing blackout drill in the last 90 days | Run `ssc drill` |

Calls that analysis could not resolve are reported as SSC000 at severity info, and undecided conditions as "may apply" at severity info (ADR-0014).

Each finding includes the path, the call site (file and line, or resource address), the plane and its location, the AWS source that supports the rule, and the fix. Users can suppress a finding only with a written justification, which appears in the report.

## 4. Analyzers

### Infrastructure (Terraform, CloudFormation, CDK)

- Parse Terraform plan JSON (preferred, since it has resolved values) and HCL files with HashiCorp's `hcl` library, as a fallback and for what plans leave out (ADR-0009); parse CloudFormation JSON and YAML, including CDK synth output.
- Extract resource addresses, regions (from provider aliases), replication settings (KMS multi-region keys, Secrets Manager replicas, S3 replication, DynamoDB global tables, ECR replication), Route 53 record types and failover policies, ARC resources, Lambda and Step Functions definitions, and IAM policies attached to recovery roles.
- Step Functions definitions are parsed for AWS SDK service integrations (`arn:aws:states:::aws-sdk:<service>:<action>`).

### Application code

- Parse source files with tree-sitter grammars for Go, Python, TypeScript and Java.
- Recognize AWS SDK client construction (service, region, endpoint overrides, STS regional endpoint settings) and method calls (operation names), following simple local data flow (a client created in one function and used in another in the same file or package).
- Map SDK method names to API operations through a generated table built from the AWS SDK service models (Smithy JSON), which also gives the plane hints used by the knowledge base.
- Report confidence levels: certain (direct call), likely (through a simple wrapper), unknown (dynamic dispatch). Unknown calls on recovery paths are reported at Info level, not dropped.

### CI pipelines and scripts

- GitHub Actions workflows: steps using `aws-actions/configure-aws-credentials`, the AWS CLI, Terraform or CDK; their regions and roles.
- Shell scripts: `aws <service> <command>` invocations mapped to API operations.

### CloudTrail (optional)

- Read CloudTrail JSON logs (local files or an S3 export) and filter events by recovery-role ARNs and time windows (for example a past drill).
- Every event already names its API and region, so this gives ground truth that the static analyzers are checked against: calls seen in CloudTrail but missed by static analysis are reported as analyzer gaps.

## 5. Blackout drills

Static analysis can miss things. A blackout drill tests the real recovery path with control planes made unavailable to it.

### How a drill works

1. **Safety check:** the target account must carry the tag `ssc:sandbox = true` on the account (through AWS Organizations tags) or be listed in `ssc.yaml` under `sandbox_accounts`, and the user must pass `--i-understand-this-is-a-sandbox`. Otherwise the drill refuses to run.
2. **Blackout policy:** `ssc` generates an IAM policy that denies the recovery role every control-plane action the knowledge base marks as unsafe for recovery (for example `iam:*`, `route53:*`, `cloudfront:*`, operations that add capacity such as `ec2:RunInstances`, and STS calls outside the operating regions through the condition key `aws:RequestedRegion`), and attaches it as the inline policy `ssc-blackout` on the recovery role (ADR-0018). Optionally it also applies an AWS Fault Injection Service experiment (for example network disruption to a region's endpoints) when the path's operating regions allow it.
3. **Run:** `ssc` triggers the recovery path the way the user declares (invoking the failover Lambda, starting the Step Functions execution, dispatching the workflow, or running a script), and waits for its success signal (a health check URL, a CloudWatch alarm state, or the execution status).
4. **Observe:** it collects CloudTrail events for the recovery role during the drill, recording every denied call.
5. **Restore:** it removes the blackout policy and stops any FIS experiment, even if the run fails or is interrupted (with a cleanup record saved before the blackout is applied, and an `ssc drill cleanup` command). No drill starts while an earlier one is not cleaned up.
6. **Report:** pass or fail, duration, every denied call (each one is a hidden dependency), and a diff between denied calls and static findings. A drill in which no call of the recovery role was seen fails, because it tested nothing.

### Local mode

`ssc drill --local` runs the same flow against LocalStack, with the demo stack deployed by Terraform, so drills are part of CI without any AWS account. LocalStack is pinned to 4.14.0. Because its documentation lists IAM enforcement only under paid plans, local mode evaluates the blackout policy in a gateway run by `ssc` in front of LocalStack, and local reports say that AWS IAM enforcement itself was not tested (ADR-0003).

### Drill reports as evidence

Reports are JSON and Markdown, timestamped and include the knowledge-base version, so they can serve as evidence of tested recovery for internal reviews or for regulations such as the EU's Digital Operational Resilience Act (DORA) for financial firms.

## 6. Architecture, tech stack, repo layout and docs site

### Stack

| Area | Choice |
| --- | --- |
| Core and CLI | Go (current stable), `cobra` for the CLI, `log/slog` for logging |
| Infrastructure parsing | Terraform plan JSON (`terraform-json` library), `hashicorp/hcl/v2` for HCL fallback, `goformation` or a YAML/JSON parser for CloudFormation |
| Code parsing | tree-sitter through Go bindings, with grammars for Go, Python, TypeScript and Java |
| SDK operation map | Generated from pinned AWS Smithy service models, committed, and checked in CI (ADR-0005) |
| Custom rules | Optional Rego policies evaluated with the embedded Open Policy Agent Go library, so teams can add their own rules over the dependency graph |
| AWS access (drills, CloudTrail) | AWS SDK for Go v2 |
| Local cloud | LocalStack 4.14.0 in Docker for drill and integration tests (ADR-0003) |
| Demo stack | Terraform (AWS provider): API Gateway, Lambda, DynamoDB, Route 53, Step Functions, in two regions, with broken and fixed variants |
| Observability | OpenTelemetry traces for drill runs, exportable to any OTLP backend |
| Outputs | Text, JSON, SARIF 2.1.0, Markdown, Mermaid graphs |
| Docs site | `tools/docsgen`, a generator in Go with a theme of its own; GitHub Pages via Actions (ADR-0020) |
| License | Apache-2.0 |

### Repository layout

```
stranded/
  spec/SPEC.md
  cmd/ssc/                 # CLI
  internal/
    config/                # ssc.yaml, recovery paths
    awsid/  severity/  logging/  cli/  repocheck/  telemetry/  history/
    kb/                    # knowledge base loader and validator
    opmap/                 # generated SDK operation map
    graph/                 # dependency graph, exports
    infra/                 # model of cloud resources, linked to the graph
    scan/                  # builds the graph from all inputs
    analyze/definitions/   # state machines and runbooks
    analyze/terraform/  analyze/cfn/  analyze/code/  analyze/ci/  analyze/scripts/  analyze/cloudtrail/
    rules/  rego/          # SSC001 to SSC012, Rego engine
    policy/                # least-privilege policies
    drill/                 # blackout policies, triggers, observers, cleanup
    report/                # text, JSON, SARIF, Markdown, Mermaid
  kb/aws/                  # knowledge base YAML with citations
  tools/smithygen/         # SDK operation map generator
  tools/sargen/            # condenses the AWS service reference
  tools/docsgen/  tools/a11y/  # docs site generator and accessibility scan
  demo/terraform/broken/  demo/terraform/fixed/  demo/app/
  action/                  # GitHub Action
  docs/site/  docs/decisions/  docs/dev/  # website source, ADRs, progress and reports
  examples/rego/           # an example of a custom rule
  .github/workflows/ ci.yml docs.yml release.yml
  README.md CONTRIBUTING.md SECURITY.md LICENSE NOTICE CHANGELOG.md CLAUDE.md
```

### Documentation website (GitHub Pages)

| Section | Pages |
| --- | --- |
| Home | The October 2025 outage story, what static stability means, a scan of the demo stack |
| Getting started | Install, declare a recovery path, scan the demo stack, run a local drill, in ten minutes |
| Concepts | Control planes and data planes, global services, static stability, recovery paths, blackout drills |
| Rules | One generated page per rule with examples, sources and fixes |
| Knowledge base | Browsable tables generated from `kb/aws/`, each row with its citation |
| Guides | Fixing common violations (DNS failover with ARC, regional STS, replication), CI setup with SARIF, running drills safely |
| Reference | CLI, `ssc.yaml`, Rego custom rules, report formats, GitHub Action inputs |
| Security | Drill safety model, permissions the tool needs, reporting vulnerabilities |
| Project | FAQ, roadmap (Google Cloud and Azure), changelog |

## 7. CLI, configuration, outputs and GitHub Action

### Commands

| Command | What it does |
| --- | --- |
| `ssc init` | Writes a starter `ssc.yaml` by detecting Terraform, CloudFormation and workflows in the repo |
| `ssc scan [--plan plan.json] [--format text,json,sarif,md] [--out path] [--fail-on level] [--baseline report.json]` | Builds the graph, runs all rules and reports findings |
| `ssc graph [--plan plan.json] --out graph.mmd` | Exports the dependency graph (Mermaid or JSON) |
| `ssc explain <finding-id or rule>` | Explains a finding or rule with sources and fixes |
| `ssc kb list` and `ssc kb check` | Browses the knowledge base and validates citations |
| `ssc cloudtrail --logs <dir or s3://...> --role <arn> --since <time>` | Compares real calls with static findings |
| `ssc drill <path> --account <id> --i-understand-this-is-a-sandbox` | Runs a blackout drill (section 5) |
| `ssc drill --local <path>` | Runs a drill against LocalStack, with the `drill.local` commands of the path |
| `ssc drill cleanup [--role <arn>]` | Removes any leftover blackout policies and stops experiments |
| `ssc policy <path>` | Generates a least-privilege recovery-role policy from the graph (for SSC009) |

Exit codes: 0 no findings at or above the fail level, 1 findings, 2 drill failed, 3 configuration error, 64 usage error, 70 internal error (ADR-0004).

Global flags: `--log-level`, `--log-format` and `--version`. Logs go to stderr (ADR-0004).

### Configuration (`ssc.yaml`)

Recovery paths (section 2), operating regions, sandbox accounts, severity overrides, suppressions with required justifications, custom Rego rule directories, the minimum knowledge-base version, the fail level (`fail_on`) and the inputs to analyze. Unknown fields are errors. Besides the kinds shown in section 2, a path can run a `runbook` or a Terraform `module`, and a lambda can name its `code` directory (ADR-0007).

### GitHub Action

A composite action that installs `ssc`, runs `terraform show -json` when a plan is provided, runs `ssc scan --format sarif`, uploads results with `github/codeql-action/upload-sarif`, and writes a job summary per recovery path. In pull requests, findings that the base commit does not have are marked as new. Inputs: `config`, `plan`, `fail-on`, `upload-sarif`. The Action builds `ssc` from its own commit (ADR-0019).

## 8. Testing strategy and demo scenarios

### Tests

- **Knowledge base:** schema validation; every entry has a source URL and a retrieval date; operation names exist in the generated SDK operation map.
- **Analyzers:** fixture-based tests for each input type (Terraform plans, HCL, CloudFormation, CDK output, code in four languages, workflows, scripts, CloudTrail samples), with expected graph nodes and edges.
- **Rules:** at least three positive and three negative fixtures per rule; golden-file tests for text, JSON, SARIF and Markdown output; SARIF validated against the 2.1.0 schema.
- **Drills:** unit tests for blackout-policy generation (every listed control-plane action denied, no data-plane action denied); integration tests on LocalStack covering apply, trigger, observe and guaranteed cleanup, including interruption mid-drill.
- **Fuzzing:** Go native fuzz tests for the config, Terraform plan and CloudTrail parsers.

### Demo stack scenarios

The demo is a small two-region payments API (API Gateway, Lambda, DynamoDB, Route 53, Step Functions) in two Terraform variants.

| Scenario (broken variant) | Expected finding | Fixed variant |
| --- | --- | --- |
| Failover Lambda calls `route53:ChangeResourceRecordSets` | SSC001, SSC002 | Route 53 failover records that follow a health check on a failover signal (ADR-0016) |
| Failover code uses the global STS endpoint | SSC003 | Regional STS endpoint configured |
| Failover scales an Auto Scaling group up from zero | SSC004 | Warm standby capacity |
| Emergency workflow runs `terraform apply` | SSC005 | Workflow only publishes the failover signal (ADR-0016) |
| DynamoDB table is single-region; KMS key has no replica | SSC006 | Global table; multi-region KMS key |
| Recovery script creates an IAM role | SSC001 | Role pre-created |
| Code hard-codes `us-east-1` | SSC008 | Region from config |

In CI, the broken variant must produce exactly the expected findings, the fixed variant none, and the LocalStack drill must fail on broken and pass on fixed.

## 9. Engineering standards and hard constraints

### Hard constraints

1. **Drills never touch production.** Drills run only in accounts explicitly marked as sandbox, require the confirmation flag, and always clean up. The build session runs drills only against LocalStack.
2. **No real AWS spending by the build session.** All automated tests use fixtures and LocalStack. Real-account tests are owner-run and opt-in.
3. **Read-only by default.** `ssc scan`, `graph`, `explain`, `kb` and `cloudtrail` never modify cloud resources; only `drill` makes changes, and only the ones documented in section 5.
4. **Every knowledge-base fact is cited** to an AWS source with a retrieval date. No unsourced claims about where a control plane lives.
5. **No publishing.** Do not tag, release, publish the Action to the Marketplace, or enable GitHub Pages. Since 2026-12-14 the build session may push `main`, by the owner's decision (ADR-0010).
6. **No credentials in the repo or logs.** Use the standard AWS credential chain; never print secrets.
7. **Employer separation.** Public sources only; the demo is a fictional company.
8. **Spec is the source of truth.** Deviations get an ADR and a matching edit to `spec/SPEC.md`.
9. **No shortcuts.** No `TODO` stubs, skipped tests, ignored errors or findings silently dropped.
10. **Writing style.** No em dashes in docs, comments, CLI text or reports.

### Code standards

- Go: `gofmt`, `go vet`, `staticcheck`, `golangci-lint` with a strict config, `govulncheck`; context-aware AWS calls with timeouts and retries; table-driven tests.
- Terraform: `terraform fmt` and `terraform validate`; `tflint` on the demo stack.
- Rules are pure functions over the graph and knowledge base, so they are easy to test and extend.

## 10. Build phases and definition of done

Each phase ends with `go test ./...`, `golangci-lint run` and (once they exist) LocalStack integration tests green, and an update to `docs/dev/PROGRESS.md`. The phases are delivered as the sections in `docs/dev/PLAN.md`, one commit each, explained to the owner before the next begins (ADR-0001).

| Phase | Deliverable | Done when |
| --- | --- | --- |
| 0. Scaffold | Go module, CLI skeleton, CI, LocalStack compose file, `CLAUDE.md`, `PROGRESS.md` | Everything builds |
| 1. Knowledge base | `kb/aws/` with citations, loader, validator, Smithy operation map generator | `ssc kb check` passes |
| 2. Config and graph | `ssc.yaml`, recovery paths, dependency graph, exports | Graph tests pass |
| 3. Infrastructure analyzers | Terraform plan, HCL, CloudFormation, CDK, Step Functions | Fixture tests pass |
| 4. Code, CI and script analyzers | tree-sitter analyzers for four languages, workflows, scripts | Fixture tests pass |
| 5. Rules and reports | SSC001 to SSC012, suppressions, text, JSON, SARIF, Markdown, Mermaid; Rego custom rules | Golden tests pass; SARIF validates |
| 6. Demo stack | Broken and fixed Terraform variants and demo app | Scan gives exactly the expected findings |
| 7. CloudTrail and drills | CloudTrail comparison, blackout drills, local mode, cleanup, OpenTelemetry traces | LocalStack drill fails on broken, passes on fixed |
| 8. Action and policy generator | GitHub Action, `ssc policy` | Action runs in a local workflow test |
| 9. Docs site | All pages in section 6, generated rule and knowledge-base pages, `docs.yml` | Site builds; link check and accessibility scan pass |
| 10. Hardening | Fuzzing, review against sections 3, 5 and 9, final report | Definition of done met |

### Definition of done

- All demo scenarios behave as in section 8, statically and in LocalStack drills.
- Every knowledge-base entry is cited and validated.
- Static analysis and `govulncheck` are clean.
- A full demo scan runs in under 30 seconds.
- The docs site builds and would deploy once Pages is enabled.
- `spec/SPEC.md` matches the implementation; every deviation has an ADR.
- `docs/dev/FINAL-REPORT.md` lists what was built, test results, analyzer coverage and confidence levels, known limits and owner tasks.

## 11. Owner tasks, open questions and future work

### Owner tasks

| ID | Task |
| --- | --- |
| T-01 | Name check: choose a final project name and confirm it and `ssc` are free on GitHub and as a Go module path |
| T-02 | Employer clearance: confirm with Fiserv that this side project is allowed |
| T-03 | Create a personal AWS sandbox account (with a budget alert), deploy the demo stack, and run a real blackout drill to record results for the docs site |
| T-04 | Create the GitHub repository, enable GitHub Pages with the "GitHub Actions" source, and replace `<owner>` |
| T-05 | Decide whether to publish the Action to the GitHub Marketplace |
| T-06 | Fill in the security contact in `SECURITY.md` |

### Open questions (answer with ADRs during the build)

- How completely LocalStack emulates the services the demo uses (Route 53 failover, ARC, Step Functions SDK integrations); where it does not, the drill's local mode uses a simplified variant and the gap is documented.
- The best source for a data-plane versus control-plane classification of every operation; start with the services in the demo stack plus the global services, and mark everything else "unclassified".
- How to express the global-STS-endpoint denial in IAM for drills (condition keys available at build time). Answered in ADR-0018.

### Future work

- Google Cloud and Azure knowledge bases and analyzers.
- Kubernetes and Helm analyzers (for example recovery that needs the cluster API or a registry in one region).
- Third-party dependencies (identity providers, CI services, package registries) on recovery paths.
- A public dataset of anonymized drill results.

## 12. Build prompt for Claude Code

**Setup:** create an empty folder, save this doc exported to Markdown as `spec/SPEC.md`. Install Go, Terraform, Docker (for LocalStack) and Node.js (for the docs site). Start Claude Code with Opus 5.5 at `ultracode` effort. If the session stops early, start a new one and say: "Continue from docs/dev/PROGRESS.md."

```text
You are building Stranded v0.1 (CLI: ssc) from scratch in this repository, in one session, to production quality.

1. SOURCE OF TRUTH
- spec/SPEC.md is the complete specification. Read all of it before writing code. Follow it exactly.
- If the spec is silent or ambiguous, choose the safest reasonable option, record it as an ADR in docs/decisions/, and update spec/SPEC.md in the same change.
- Never contradict section 5 (drill safety) or section 9 (hard constraints).

2. HARD CONSTRAINTS (section 9)
- Drills run only against LocalStack in this session; real-account drills require the sandbox marking and the confirmation flag, and always clean up.
- No real AWS spending; fixtures and LocalStack only.
- Scan, graph, explain, kb and cloudtrail commands are read-only.
- Every knowledge-base fact cites an AWS source with a retrieval date; no unsourced claims.
- No git push, tags, releases, Marketplace publishing, or enabling GitHub Pages. Write workflows only.
- No credentials in the repo or logs.
- No TODO stubs, skipped tests, ignored errors, or silently dropped findings.
- No em dashes in docs, comments, CLI text or reports.

3. HOW TO WORK
- Create docs/dev/PROGRESS.md first and keep it current. Resume from it if interrupted.
- Follow the phases in section 10 in order; end each phase with tests and linters green.
- Build the knowledge base first from AWS's fault-isolation whitepaper (global services, globally scoped operations, global endpoints, single-region services), fetching the current page and recording retrieval dates.
- Check and pin current versions of Go, terraform-json, hcl, tree-sitter bindings and grammars, OPA, the AWS SDK for Go v2, LocalStack and the Terraform AWS provider; record them in an ADR.
- Use subagents for independent work where it helps (code analyzers per language, demo stack, docs site), but keep one consistent codebase and one knowledge base.

4. WHAT TO BUILD (sections 2 to 8)
- The ssc CLI with all commands in section 7, the knowledge base, the dependency graph, all analyzers, rules SSC001 to SSC012, Rego custom rules, all output formats, CloudTrail comparison, blackout drills with local mode and guaranteed cleanup, the policy generator and the GitHub Action.
- The two-region demo stack in broken and fixed Terraform variants, with every scenario in section 8 asserted in CI.

5. DOCUMENTATION WEBSITE (GitHub Pages)
- Build every page in section 6 under docs/.
- Build the site with tools/docsgen, which has its own theme (ADR-0020).
- Generate the rule pages and knowledge-base tables during the docs build.
- Add .github/workflows/docs.yml using actions/configure-pages, actions/upload-pages-artifact and actions/deploy-pages on push to main. Do not enable Pages yourself.
- Meet WCAG 2.2 AA and work at phone width; add a link check and an accessibility scan to CI.

6. QUALITY GATES
- gofmt, go vet, staticcheck, golangci-lint and govulncheck clean; terraform fmt, validate and tflint clean on the demo.
- SARIF validates against the 2.1.0 schema; fuzzers run clean.
- Broken demo: exactly the expected findings and a failing drill; fixed demo: no findings and a passing drill.

7. FINISH
- Complete README, CONTRIBUTING, SECURITY (placeholder contact), CHANGELOG, LICENSE (Apache-2.0), NOTICE and CLAUDE.md.
- Review against sections 3, 5 and 9 and fix what you find. Search for em dashes, credentials and TODO and fix any hits.
- Write docs/dev/FINAL-REPORT.md: what was built, test results, analyzer coverage, LocalStack gaps, known limits, and the owner tasks from section 11.
- Stop after the final report. Do not publish, push or run drills against real AWS accounts.
```

## 13. Sources

- [AWS Fault Isolation Boundaries: global services](https://docs.aws.amazon.com/whitepapers/latest/aws-fault-isolation-boundaries/global-services.html) and [full whitepaper (PDF)](https://docs.aws.amazon.com/pdfs/whitepapers/latest/aws-fault-isolation-boundaries/aws-fault-isolation-boundaries.pdf)
- [What the October 2025 AWS us-east-1 outage teaches (Safeguard)](https://safeguard.sh/resources/blog/aws-us-east-1-dynamodb-dns-outage-october-2025-lessons)
- [The Engineering Guide to Control Plane Independence](https://ctolunchnyc.substack.com/p/the-engineering-guide-to-control)
- [AWS Global Services: the hidden layer of resilience](https://www.techwithdarin.com/p/aws-global-services-the-hidden-layer)
- [List of us-east-1 differences and edge cases](https://gist.github.com/mbarneyjr/a4eb1a756121445a05b6fcca87c91e3d)
- [AWS Resilience Hub finding a missed failure mode](https://www.javierinthecloud.com/the-new-aws-resilience-hub-found-a-failure-mode-missed-for-two-years/)
