# Static stability report

**Failed.** 7 errors, 3 warnings, 3 info, 1 suppressed. Fail level: warning. Knowledge base 2026.11.30, ssc 0.1.0-test.

## Recovery path regional-failover

| Severity | Rule | Where | What | Why |
| --- | --- | --- | --- | --- |
| info | [SSC000](https://brimatt16219.github.io/stranded/rules/ssc000/) Unresolved call | app/a\|b&lt;script&gt;.py:3 | unresolved call at app/a\|b&lt;script&gt;.py:3 | Static analysis could not identify this call: the method is 'computed' \[x\](y). Fix: Make the call explicit, or compare with CloudTrail logs to see what it does. |
| error | [SSC001](https://brimatt16219.github.io/stranded/rules/ssc001/) Global control plane on recovery path | app/failover.py:21 | Route 53 ChangeResourceRecordSets | Route 53 ChangeResourceRecordSets is called on a recovery path. All public Route 53 APIs are control plane, hosted in us-east-1. DNS resolution, health checks and the routing changes they cause are data plane and have no API call. Fix: Pre-create the resources and move the change out of the recovery path. |
| error | [SSC001](https://brimatt16219.github.io/stranded/rules/ssc001/) Global control plane on recovery path | ops/promote.sh:8 | IAM CreateRole | IAM CreateRole is called on a recovery path. All public IAM APIs are control plane, hosted in us-east-1. Existing principals keep authenticating and authorizing in every region when it is impaired. Fix: Pre-create the resources and move the change out of the recovery path. |
| error | [SSC001](https://brimatt16219.github.io/stranded/rules/ssc001/) Global control plane on recovery path | ops/promote.sh:13 | S3 CreateBucket | S3 CreateBucket is called on a recovery path. Creating and deleting buckets depends on us-east-1, because bucket names are globally unique. Recovery should not depend on a specific name being available. Fix: Pre-create the resources and move the change out of the recovery path. |
| error | [SSC002](https://brimatt16219.github.io/stranded/rules/ssc002/) DNS edit for failover | app/failover.py:21 | Route 53 ChangeResourceRecordSets | The path changes Route 53 records, which needs the Route 53 control plane in us-east-1. DNS answers and health checks keep working without it. Fix: Use Route 53 failover records with health checks, or ARC routing controls. |
| error | [SSC003](https://brimatt16219.github.io/stranded/rules/ssc003/) Global endpoint | app/failover.py:22 | STS GetCallerIdentity | STS GetCallerIdentity is sent to the global endpoint sts.amazonaws.com. The global STS endpoint is hosted in us-east-1. Since April 2025, requests from a VPC that uses the Route 53 Resolver, in regions enabled by default, are served in the same region. AWS still recommends regional endpoints. Fix: Use regional STS endpoints and regional sign-in. |
| suppressed | [SSC004](https://brimatt16219.github.io/stranded/rules/ssc004/) Scale-up needs control plane | app/failover.py:23 | Auto Scaling SetDesiredCapacity | Auto Scaling SetDesiredCapacity adds capacity during recovery. Auto Scaling depends on the EC2 control plane to launch instances, so raising capacity during recovery does too. Accepted: Standby capacity is approved for the next quarter. Fix: Pre-provision standby capacity in the failover region. |
| warning | [SSC005](https://brimatt16219.github.io/stranded/rules/ssc005/) Deploy during recovery | ops/promote.sh:17 | terraform apply | The path runs terraform apply. A deployment needs many control planes to work at the moment of an outage. Fix: Keep failover independent of deployments: deploy before, not during. |
| error | [SSC006](https://brimatt16219.github.io/stranded/rules/ssc006/) Single-region dependency | aws\_dynamodb\_table.payments (main.tf:30) | aws\_dynamodb\_table.payments | The path depends on aws\_dynamodb\_table.payments (aws\_dynamodb\_table), which exists in us-east-1 but not in us-west-2. Fix: Replicate the resource to the failover region. |
| warning | [SSC008](https://brimatt16219.github.io/stranded/rules/ssc008/) Hard-coded region | app/failover.py:5 | client at app/failover.py:5 | The client is fixed to the region us-east-1. During a failover the path should work in the region it runs in. Fix: Read the region from configuration. |
| warning | [SSC009](https://brimatt16219.github.io/stranded/rules/ssc009/) Recovery role too broad or too narrow |  | arn:aws:iam::123456789012:role/failover | The role arn:aws:iam::123456789012:role/failover does not fit the path: it cannot perform sts:GetCallerIdentity, which the path calls, and it allows iam:\*, which are control-plane actions that the path does not call. Fix: Use the least-privilege policy that ssc policy generates from the graph. |
| error | [SSC010](https://brimatt16219.github.io/stranded/rules/ssc010/) Bucket name dependency | ops/promote.sh:13 | S3 CreateBucket | Recovery creates the bucket "payments-failover". Bucket names are global, so the name may be taken, and creating a bucket depends on us-east-1. Fix: Pre-create buckets, and never depend on a specific name being available. |
| info | [SSC012](https://brimatt16219.github.io/stranded/rules/ssc012/) Unverified path |  | path regional-failover | The recovery path regional-failover has no passing blackout drill in the last 90 days. Fix: Run ssc drill. |

## Not on any path

| Severity | Rule | Where | What | Why |
| --- | --- | --- | --- | --- |
| info | [SSC011](https://brimatt16219.github.io/stranded/rules/ssc011/) Undeclared recovery code | ops/old.sh | file:ops/old.sh | ops/old.sh is tagged ssc:recovery, but no declared recovery path runs it. Fix: Declare it in ssc.yaml, or remove the tag. |

## Not analyzed

- lambda "x" has no code directory
