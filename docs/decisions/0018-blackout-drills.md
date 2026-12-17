# ADR-0018: How blackout drills work and stay safe

- Status: Accepted
- Date: 2026-12-16

## Context

A drill changes roles in an account, so it is the only part of `ssc` that can do harm. The spec leaves open how the blackout is attached, how the global STS endpoint is denied, how cleanup survives a crash, and what counts as a pass.

## Decision

1. The blackout is an inline policy named `ssc-blackout`. A permissions boundary would replace a boundary that the role already has, and restoring it could fail. An inline policy is added and removed without touching anything else.
2. The policy denies every control-plane operation of the global services, every operation that depends on another region, and every operation that adds capacity. A whole service becomes a wildcard only if no data-plane operation shares its IAM prefix. Facts with a condition that IAM cannot check are left out and named in the report.
3. STS is denied where `aws:RequestedRegion` is not an operating region. AWS documents that requests to the global STS endpoint have the value `us-east-1`, whichever region serves them ([STS endpoints](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_region-endpoints.html), retrieved 2026-12-16). If `us-east-1` is an operating region, IAM cannot tell the two apart, and the report says so.
4. IAM never denies `sts:GetCallerIdentity` ([API reference](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html), retrieved 2026-12-16). Calls to it through the global endpoint appear in the notes of a real drill. The local gateway refuses the connection.
5. A real drill needs all of these, and is refused before any change otherwise: the flag, an account number that equals the one of the credentials, recovery roles in that account, and the account in `sandbox_accounts` or with the tag `ssc:sandbox` = `true` in AWS Organizations.
6. A record of what will be changed is on disk before the policy is attached. It is deleted only after everything was restored. The restore step runs after failures, timeouts, interrupts and panics, with its own time limit and retries. If the process is killed, `ssc drill cleanup` uses the record. No drill starts while a record or a leftover policy exists. Cleanup only accepts a record that names the policy `ssc-blackout` and roles in the recorded account, because the file could have been planted in a repository. An interrupt waits for the answer to a change that is under way, so that no change takes effect after the cleanup.
7. Local drills accept loopback addresses only. `ssc` runs a gateway in front of LocalStack. It evaluates the policy, answers denied calls like AWS does, and refuses to connect anywhere else. Commands get dummy credentials, and the AWS settings, proxies and tokens of the user are removed from their environment.
8. A drill passes if the trigger and all success signals succeeded, the blackout was removed, and at least one call of the recovery roles was seen. Denied calls alone do not fail it, because a recovery may cope with them, but each one is listed as a dependency.
9. In a real drill the calls come from CloudTrail event history after a wait, 10 minutes by default. It has management events only, so data-plane calls do not appear. A recovery that makes no other calls would therefore fail under decision 8. The report then suggests one call of `sts:GetCallerIdentity` at a regional endpoint, which is a management event that no blackout can stop. Counting weaker evidence, such as a service that assumed the role, was rejected: it would let a drill pass that tested nothing.
10. The output of triggers goes to the terminal and never into the report, because it could contain secrets.

## Alternatives considered

Service control policies would also cover service-linked roles, but they affect a whole account and need the management account. Session policies would need control over how the recovery gets its credentials.

## Consequences

The blackout applies to the recovery roles only. A trigger command that runs with other credentials is not restricted, and the drill fails for lack of calls by the role if nothing else uses it. Real drills have not been run by this project. The owner does that in a sandbox account (task T-03).
