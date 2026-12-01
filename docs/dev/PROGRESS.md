# Progress

Read this first when resuming. Sections are defined in [PLAN.md](PLAN.md).

## Status

| Section | State |
| --- | --- |
| 1. Foundation | Done |
| 2. Go module and CLI skeleton | Next |
| 3 to 21 | Not started |

## Build machine

Checked on 2026-11-30 (Windows 10). Present: Git, Node.js, Python, .NET SDK. Missing: Go, a C compiler (needed by tree-sitter), Docker (needed by LocalStack), Terraform, tflint, golangci-lint. Section 2 needs Go, golangci-lint and Docker.

## Open points for the owner

- Spec task T-02 names an employer. Decide whether that stays in the text before the repository becomes public.

## Section log

### 1. Foundation

- Moved the spec to `spec/SPEC.md`. Edits are limited to the decisions in ADR-0001 and ADR-0003.
- Pinned versions in ADR-0002.
- The docs site will reuse l3lint's generator: DocFX with the `default` and `modern` templates.
- Checks: em dash, credential and stub-marker searches, relative links and LF line endings. The only hits are the rules' own mentions of the word in the spec.
