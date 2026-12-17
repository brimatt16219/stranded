# Security

What ssc reads, what it changes, which permissions it needs, and how to report a vulnerability.

## What each command does

| Command | Network | Changes |
| --- | --- | --- |
| `scan`, `graph`, `explain`, `policy`, `kb`, `init` | none | Files that you name |
| `cloudtrail` with local logs | none | none |
| `cloudtrail` with an S3 address | Lists and reads log files | none |
| `drill --local` | LocalStack on your machine | Roles in LocalStack |
| `drill` | AWS | One inline policy per recovery role, and an experiment if you configured one |

`ssc` sends no usage data. Traces are sent only if you set `OTEL_EXPORTER_OTLP_ENDPOINT`, and only for drills.

## The safety model of drills

A drill in AWS is refused, before anything changes, unless all of this is true:

1. You passed `--i-understand-this-is-a-sandbox`.
2. The account in `--account` is the account of your credentials.
3. Every recovery role is in that account.
4. The account is in `sandbox_accounts`, or has the tag `ssc:sandbox` = `true` in AWS Organizations.
5. No earlier drill is waiting for cleanup, and no role has a policy named `ssc-blackout` already.

The change itself is small. `ssc` adds one inline policy that only denies. It does not touch other policies or permissions boundaries. Before it adds the policy, it saves a record to disk. The record is deleted only after the policy is gone.

A local drill accepts only an address on your own machine. It never uses your credentials.

## Permissions

For a drill in AWS, your credentials need these permissions, as narrow as you like:

| Action | Purpose |
| --- | --- |
| `iam:GetRole`, `iam:GetRolePolicy`, `iam:PutRolePolicy`, `iam:DeleteRolePolicy` | The blackout, on the recovery roles only |
| `cloudtrail:LookupEvents` | Seeing the calls of the role |
| `organizations:ListTagsForResource` | Only if the account is marked with a tag |
| `lambda:InvokeFunction`, or `states:StartExecution` and `states:DescribeExecution` | Starting the recovery, depending on the trigger |
| `cloudwatch:DescribeAlarms` | Only for an alarm as a success signal |
| `fis:StartExperiment`, `fis:StopExperiment`, `fis:GetExperiment`, `fis:ListExperiments` | Only with `fis_template` |

For `cloudtrail` with an S3 address: `s3:ListBucket` and `s3:GetObject`.

## Untrusted input

`ssc` is made to run on pull requests. It parses files but never runs them, does not follow links out of the repository, and limits the size, depth and time of everything that it parses. Names from the repository are escaped in reports.

A drill is different. It runs the commands in `ssc.yaml`. Never start one for a branch that you have not read.

## Report a vulnerability

Please do not open a public issue. [SECURITY.md](https://github.com/brimatt16219/stranded/blob/main/SECURITY.md) says how to report it in private.
