# ADR-0002: Pinned toolchain and dependency versions

- Status: Accepted
- Date: 2026-11-30

## Context

The build prompt asks for current versions to be checked and pinned. The versions below were read on 2026-11-30 from the Go module proxy, go.dev, GitHub and Docker Hub.

## Decision

| Component | Version | Source |
| --- | --- | --- |
| Go | 1.27.5 | go.dev/dl. Raised from 1.27.4 on 2026-12-14 for GO-2026-7038 in `encoding/json` |
| `github.com/spf13/cobra` | v1.10.2 | module proxy |
| `github.com/hashicorp/terraform-json` | v0.29.0 | module proxy |
| `github.com/hashicorp/hcl/v2` | v2.25.0 | module proxy |
| `github.com/tree-sitter/go-tree-sitter` | v0.25.0 | module proxy version list |
| `github.com/tree-sitter/tree-sitter-go` | v0.25.0 | module proxy |
| `github.com/tree-sitter/tree-sitter-python` | v0.25.0 | module proxy |
| `github.com/tree-sitter/tree-sitter-typescript` | v0.23.2 | module proxy |
| `github.com/tree-sitter/tree-sitter-java` | v0.23.5 | module proxy |
| `github.com/open-policy-agent/opa` | v1.23.0 | module proxy |
| `github.com/aws/aws-sdk-go-v2` (core) | v1.48.2 | module proxy |
| `go.opentelemetry.io/otel` | v1.48.0 | module proxy |
| `go.yaml.in/yaml/v3` | v3.0.6 | module proxy |
| `github.com/santhosh-tekuri/jsonschema/v6` | v6.0.3 | module proxy |
| `github.com/yuin/goldmark` | v1.8.8 | module proxy, for the documentation site |
| Playwright and `@axe-core/playwright` | 1.66.0 and 4.14.1 | npm, for the accessibility scan |
| boto3, for drills in CI | 1.45.2 | PyPI |
| staticcheck (`honnef.co/go/tools`) | v0.8.2 | module proxy |
| govulncheck (`golang.org/x/vuln`) | v1.10.0 | module proxy |
| golangci-lint | v2.15.0 | GitHub releases |
| Terraform | 1.17.2 | GitHub releases |
| Terraform AWS provider | 6.74.0 | GitHub releases |
| tflint | 0.66.0 | GitHub releases |
| LocalStack | 4.14.0 | Docker Hub, see ADR-0003 |
| Smithy models (`aws/api-models-aws`) | commit `5f67801665323ce243c208079783ed895324e99a` | git ls-remote |
| boto3 client aliases (`boto/botocore` 1.44.15) | commit `5fcd9d76a0711fdd02f93b0a402971921fdc2d9d` | git ls-remote, see ADR-0005 |

CloudFormation is parsed with `go.yaml.in/yaml/v3` directly, which the spec allows. The latest `goformation` v7 release on the module proxy dates from April 2024.

`golang.org/x/text`, which HCL needs, is raised above the version HCL asks for, because v0.31.0 has a known infinite loop (GO-2026-5970) that HCL evaluation can reach.

Each dependency enters `go.mod` in the section that first uses it. AWS service modules are versioned separately and are pinned there too.

## Alternatives considered

Floating versions were rejected because results must be reproducible.

## Consequences

The official tree-sitter bindings use cgo, so building `ssc` needs a C compiler. The build machine uses Zig 0.17.1 as `CC`, and CI uses the compiler of the runner. On 2026-12-14 v0.25.0 of the bindings built and loaded all four grammars. The module proxy's `@latest` endpoint reports go-tree-sitter v0.24.0 while its version list includes v0.25.0. Section 9 must confirm that v0.25.0 builds and loads all four grammars. If a pin changes, this record changes in the same commit.
