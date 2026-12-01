# ADR-0003: Pin LocalStack 4.14.0 and enforce the blackout in an ssc gateway

- Status: Accepted. The gateway is proven or revised in section 18.
- Date: 2026-11-30

## Context

The spec requires drills to run in LocalStack in CI without an AWS account, to fail on the broken demo and to pass on the fixed one. Two facts, checked on 2026-11-30, get in the way:

- LocalStack's documentation requires an auth token for its current image, and the GitHub repository was archived on 2026-03-23. See [auth token](https://docs.localstack.cloud/aws/getting-started/auth-token/), [announcement](https://blog.localstack.cloud/the-road-ahead-for-localstack/) and [repository](https://github.com/localstack/localstack).
- LocalStack's documentation lists IAM policy enforcement under its Base and Ultimate plans, and says enforcement is off by default. See [IAM policy enforcement](https://docs.localstack.cloud/aws/capabilities/security-testing/iam-policy-enforcement/).

Without enforcement, a deny policy blocks nothing in LocalStack, and the broken demo would pass its drill.

## Decision

1. Pin `localstack/localstack:4.14.0` by digest `sha256:3ebc37595918b8accb852f8048fef2aff047d465167edd655528065b07bc364a`. Docker Hub dates it 2026-02-26, before the archive date. The announcement says earlier tags still run without authentication, and CI confirmed on 2026-11-30 that this tag starts without one. Bind it to loopback only, because pinned versions get no further fixes.
2. In local mode, `ssc` runs a policy gateway: a small HTTP proxy between the recovery path and LocalStack. It identifies the AWS action and caller of each request, evaluates the same generated blackout policy a real drill would attach, returns `AccessDenied` for denied actions, records them and forwards the rest. It exists only in local mode and is never used against AWS.
3. The policy is still attached to the role in LocalStack, so the apply, observe and cleanup steps are exercised as in a real drill.

## Alternatives considered

Requiring a LocalStack token was rejected because CI would need a secret and contributors would need an account. Simulating the whole drill in memory was rejected because it would not run the recovery code.

## Consequences

A local drill can show that the recovery path tolerates the denials. It cannot show that AWS IAM would enforce the policy text. That needs the owner-run sandbox drill (T-03), and local reports must say so. Emulation gaps found in later sections are added here and to the final report.
