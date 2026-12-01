# ADR-0006: Where plane classifications and IAM actions come from

- Status: Accepted
- Date: 2026-11-30

## Context

The spec asks for the best source of a control-plane or data-plane classification for every operation, and for citations of every fact. The whitepaper was revised on 2026-10-29. It now points to the machine-readable service reference, which has an `IsDataPlane` property per IAM action and maps operations to the actions they can need.

AWS says the property comes from CloudTrail event categories. On 2026-11-30 it was `true` for 512 actions, `false` for 18,249 and absent for 4,723. It was `false` for `sts:AssumeRole` and `route53-recovery-cluster:UpdateRoutingControlState`, although the whitepaper calls STS data-plane-only and the ARC cluster data plane.

## Decision

1. A plane comes from a cited fact in `kb/aws/*.yaml`. A fact that names the operation wins over one about the service. Facts with a condition never decide the plane on their own.
2. Without a fact, `IsDataPlane: true` means data plane. This applies when the action with the operation's own name is marked or, if there is none, when all its actions are.
3. `IsDataPlane: false` and absence mean nothing. Such operations are unclassified.
4. IAM actions come from the operation mapping in the same reference. Operations without a mapping, or with two that disagree, have unknown actions.
5. `tools/sargen` condenses the reference into `kb/aws/service-authorization.json`. AWS publishes no versions, so the file records the retrieval date and a SHA-256 over the inputs.
6. A fact whose operation names are our reading of AWS's wording is marked `interpreted`, and `ssc kb list` says so.
7. Conditions are named. If nobody can decide one, the fact is reported as possibly applying. It is never assumed not to apply.
8. A knowledge base that fails validation is a configuration error (exit code 3).

### What differs from the spec's summary

- The global console endpoint is now served from three regions. The global STS endpoint is served in the caller's region for many callers since April 2025, but AWS still recommends regional endpoints, so SSC003 stands.
- The whitepaper table places ARC in us-west-2. AWS's endpoint page lists the Region switch control plane in us-east-1. Both are recorded, separately.
- The whitepaper calls Multi-Region Access Point routing operations data plane, while the S3 guide calls them the failover control plane. The whitepaper's classification is used, and the fact says so.

## Alternatives considered

Treating `false` as control plane would report `kms:Decrypt` and ARC routing changes as violations. Guessing from verbs such as Create or Get would be an unsourced claim.

## Consequences

On 2026-11-30, 1,015 operations are control plane, 536 data plane and 18,878 unclassified. Rules must treat unclassified operations as unknown, not as safe. 912 operations have unknown IAM actions. The condensed file cannot be regenerated in CI, because AWS does not keep old versions.

To refresh it, download the list at `https://servicereference.us-east-1.amazonaws.com/`, then each `url` in it, into one directory that holds nothing else. Run `go run ./tools/sargen -dir <directory> -retrieved <date>`, update the retrieval date of the `service-reference` source, change the version in `kb/aws/kb.yaml` and run `ssc kb check --dir kb/aws`.
