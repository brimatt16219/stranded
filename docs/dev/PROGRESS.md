# Progress

Read this first when resuming. Sections are defined in [PLAN.md](PLAN.md).

## Status

| Section | State |
| --- | --- |
| 1. Foundation | Done |
| 2. Go module and CLI skeleton | Written and tested. Waiting for the LocalStack check, which needs Docker |
| 3 to 21 | Not started |

## Build machine

Checked on 2026-11-30 (Windows 10). Present: Git, Node.js, Python, .NET SDK. Installed for this build, outside the repository in `~/ssc-tools`: Go 1.27.4 and golangci-lint 2.15.0. Missing: a C compiler (needed by tree-sitter and the race detector), Docker (needed by LocalStack), Terraform, tflint.

## Open points for the owner

- Spec task T-02 names an employer. Decide whether that stays in the text before the repository becomes public.

## Section log

### 1. Foundation

- Moved the spec to `spec/SPEC.md`. Edits are limited to the decisions in ADR-0001 and ADR-0003.
- Pinned versions in ADR-0002.
- The docs site will reuse l3lint's generator: DocFX with the `default` and `modern` templates.
- Checks: em dash, credential and stub-marker searches, relative links and LF line endings. The only hits are the rules' own mentions of the word in the spec.

### 2. Go module and CLI skeleton

- Root command, exit codes, redacting logger, repository checks, CI workflow and LocalStack compose file. Conventions are in ADR-0004.
- The race detector runs in CI only, because this machine has no C compiler.
- The CI workflow has not run, because nothing is pushed.
