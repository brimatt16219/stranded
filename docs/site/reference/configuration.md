# Configuration

Every setting of ssc.yaml, with its default.

The file is strict. Unknown fields are errors, because a misspelled setting would otherwise go unnoticed. Paths are relative to the file, use forward slashes, and cannot leave its directory.

## Overview

| Field | Default | Meaning |
| --- | --- | --- |
| `minimum_kb_version` | none | Oldest knowledge base that is acceptable |
| `fail_on` | `warning` | Lowest severity that fails a scan: `info`, `warning` or `error` |
| `operating_regions` | none | Regions that the system runs in |
| `inputs` | none | What to analyze |
| `recovery_paths` | none | What runs during an incident |
| `sandbox_accounts` | none | Account IDs where drills may run |
| `severity_overrides` | none | Other severities for rules, such as `SSC004: error` |
| `suppressions` | none | Findings that you accept |
| `rego_dirs` | none | Directories with [custom rules](/reference/custom-rules/) |

## Inputs

```
inputs:
  terraform: [infra]
  cloudformation: [templates/api.yaml]
  cdk: [cdk.out]
  code: [services, ops]
```

`terraform` lists directories with root modules. `cloudformation` lists template files. `cdk` lists the output of `cdk synth`. `code` lists directories with source code, scripts and workflows.

## Recovery paths

```
recovery_paths:
  - name: regional-failover
    triggers: ["alarm: api-5xx-high"]
    runs:
      - lambda: failover-orchestrator
        code: services/failover
      - stepfunction: drain-and-promote
      - runbook: PromoteReplica
      - module: module.failover
      - workflow: .github/workflows/emergency-deploy.yml
      - script: ops/promote-replica.sh
    roles: ["arn:aws:iam::123456789012:role/failover"]
    operating_regions: [us-east-1, us-west-2]
```

Each entry of `runs` has exactly one kind. A `lambda`, `stepfunction` or `runbook` is named by its Terraform or CloudFormation address or by its real name. `code` is the source directory of a function, for the case that the infrastructure does not show it. `triggers` is a note for readers. `operating_regions` replaces the list at the top of the file for this path.

## Drills

`drill` belongs to a recovery path. [Run drills safely](/guides/drills/) explains how to use it.

| Field | Meaning |
| --- | --- |
| `trigger.lambda` | Name or ARN of a function to invoke |
| `trigger.stepfunction` | ARN of a state machine to start |
| `trigger.workflow` | File name of a GitHub Actions workflow to dispatch. Needs `trigger.repository`, `trigger.ref` and a token in `GITHUB_TOKEN` |
| `trigger.command` | Program with arguments, run next to the file |
| `trigger.payload` | JSON input for a function or state machine |
| `success.url` | Address that must answer with a 2xx status |
| `success.alarm` | CloudWatch alarm that must be in the state OK |
| `region` | Region of the role, trigger and alarm. The default is the last operating region |
| `timeout` | Limit for the recovery, such as `15m`, which is the default |
| `fis_template` | Experiment template of the Fault Injection Service to run during the drill |
| `local.commands` | Programs with arguments, for `ssc drill --local` |
| `local.env` | Environment variables for them. `AWS_` and proxy variables are set by `ssc` |

## Suppressions

A suppression accepts a finding. It stays in every report, together with its reason, but it does not fail the scan.

```
suppressions:
  - rule: SSC004
    path: regional-failover
    target: ops/promote-replica.sh
    justification: Standby capacity is approved for the next quarter.
    expires: 2027-03-31
```

`target` is a file or a resource address. Without it, the suppression covers every finding of the rule on that path. The justification needs at least 20 characters. After the day in `expires`, the finding counts again.
