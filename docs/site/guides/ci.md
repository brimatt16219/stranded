# Scan every pull request

Keep new control-plane dependencies out of your recovery paths with the GitHub Action.

## The workflow

```
name: static-stability
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: brimatt16219/stranded/action@main
        with:
          config: ssc.yaml
```

Pin the Action to a commit SHA instead of `main`. It builds `ssc` from that same commit, so the SHA pins the tool as well. The [Action reference](/reference/action/) has all inputs.

## What you get

- Findings appear as code scanning alerts, next to the lines that cause them.
- The job summary lists the findings of each recovery path. In a pull request, the ones that the base branch does not have are marked as new.
- The job fails if a finding reaches the fail level, which is `warning` unless you change it.

## With a Terraform plan

Without a plan, `ssc` reads the Terraform files. A plan is more exact, because modules, variables and counts are resolved. Make one in the same job and pass it on:

```
      - uses: hashicorp/setup-terraform@v4
      - run: terraform init && terraform plan -out tfplan
        working-directory: infra
      - uses: brimatt16219/stranded/action@main
        with:
          plan: infra/tfplan
```

A plan can contain secrets. The Action converts it in a private file and deletes that file at the end of the step. It is never uploaded.

## Adopting it in an existing repository

A first scan often finds things that cannot be fixed this week. You have three ways to start:

1. Set `fail-on: error`, so that warnings are shown but do not block.
2. Accept single findings with a [suppression](/reference/configuration/#suppressions). It needs a reason, and it can expire.
3. Set `upload-sarif: "false"` if your repository has no code scanning.

## Other CI systems

Run `ssc` directly. It exits with 1 if there are findings at the fail level:

```
ssc scan --format sarif,json,md --out reports
```
