# Changelog

All notable changes are listed here. The project follows [Semantic Versioning](https://semver.org/). The knowledge base has a version of its own, which is a date.

## Unreleased

The first version, 0.1.0, is not released yet. It contains:

- `ssc scan`, which finds control-plane dependencies on recovery paths in Terraform, CloudFormation, CDK output, Step Functions, Systems Manager runbooks, GitHub Actions, shell scripts, and code in Go, Python, TypeScript, JavaScript and Java.
- Rules SSC000 to SSC012, suppressions with written reasons, and custom rules in Rego.
- Reports as text, JSON, SARIF and Markdown, and a comparison with an earlier report.
- `ssc kb` with a knowledge base in which every fact cites an AWS source.
- `ssc graph`, `ssc explain`, `ssc init` and `ssc policy`.
- `ssc cloudtrail`, which compares real calls with the static findings.
- `ssc drill`, which runs a recovery while its control planes are denied, in a sandbox account or against LocalStack.
- A GitHub Action and a demo stack in a broken and a fixed variant.
