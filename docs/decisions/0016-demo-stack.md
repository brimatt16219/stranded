# ADR-0016: Shape of the demo stack

- Status: Accepted
- Date: 2026-12-16

## Context

The spec asks for a two-region payments API in a broken and a fixed variant. Its fixed workflow flips an ARC routing control. An ARC cluster is billed by the hour whether it is used or not, and the drill must also pass on LocalStack, whose free edition the spec chose.

## Decision

1. The fixed variant publishes a CloudWatch metric. An alarm in the standby region watches it, a Route 53 health check watches the alarm, and failover records follow the health check. The whitepaper describes this approach. Publishing a metric is data plane according to the service reference. The failover function and the emergency workflow use the same signal, so the workflow does not flip a routing control.
2. A variable `mode` selects a real deployment, a plan without an account, or the part that LocalStack supports.
3. The plans in `demo/plans` are committed, so tests need no Terraform. CI makes fresh plans and checks the same expectations.
4. The expected findings of the broken variant are in `demo/expected-broken.txt`. They are exactly the scenarios of spec section 8. SSC012 is checked separately, because it depends on the drill history.

## What real plans taught

- The provider contacts AWS during a plan to validate state machines. The first plan of this demo did so with the dummy credentials `test`, and AWS refused the request. In plan mode, all endpoints are now a closed local port.
- Optional attributes that are not set appear as unknown in a plan. For replication and role policies, the analyzer reads a missing attribute as its default.
- State machine definitions and policies that refer to other resources are unknown in a plan. They are taken from HCL, with placeholders.

## Consequences

ARC is not part of the demo. The rules and the knowledge base cover it, and tests use it.
