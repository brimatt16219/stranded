# Architecture decision records

Each record explains one decision that the spec left open, or one deviation from it. A deviation also edits `spec/SPEC.md` in the same commit.

| ADR | Decision |
| --- | --- |
| [0001](0001-sectional-delivery.md) | Build in reviewed sections, one commit each |
| [0002](0002-pinned-versions.md) | Pinned toolchain and dependency versions |
| [0003](0003-local-drill-enforcement.md) | Pin LocalStack 4.14.0 and enforce the blackout in an `ssc` gateway |
| [0004](0004-cli-conventions.md) | Module path, internal error code and global flags |
| [0005](0005-operation-map.md) | Commit the operation map and match names by key |
| [0006](0006-plane-classification.md) | Where plane classifications and IAM actions come from |
| [0007](0007-configuration.md) | Shape and strictness of `ssc.yaml` |
| [0008](0008-dependency-graph.md) | Nodes, edges and exports of the dependency graph |
| [0009](0009-terraform-analysis.md) | How Terraform is read |
| [0010](0010-commits-and-pushes.md) | The build session commits and pushes main |
| [0011](0011-templates-and-definitions.md) | How CloudFormation, CDK and definitions are read |
| [0012](0012-code-analysis.md) | How source code is analyzed |
| [0013](0013-scripts-and-workflows.md) | How scripts and workflows are read |
| [0014](0014-rules.md) | How the rules decide |
| [0015](0015-reports-and-custom-rules.md) | Reports, scan output and custom rules |
| [0016](0016-demo-stack.md) | Shape of the demo stack |
| [0017](0017-cloudtrail-comparison.md) | What the CloudTrail comparison counts |
| [0018](0018-blackout-drills.md) | How blackout drills work and stay safe |
| [0019](0019-policies-and-action.md) | Generated policies and the GitHub Action |
| [0020](0020-documentation-site.md) | The documentation site |
