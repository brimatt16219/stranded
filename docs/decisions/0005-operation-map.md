# ADR-0005: Commit the operation map and match names by key

- Status: Accepted
- Date: 2026-11-30

## Context

The spec asks for an operation map generated from the AWS Smithy models at build time. The pinned models take 174 MB on disk and need the network. The spec also suggests that the models give plane hints.

In the pinned models, read on 2026-11-30:

- 452 models define 20,434 operations. Five, all in HealthLake, are not attached to their service, so clients cannot call them.
- Within a service, no two operations share a name once case and separators are removed. The same is true of service names and aliases.
- Only 25 services carry control-plane or data-plane traits. IAM, STS, EC2 and the original Route 53 service are not among them.
- The models do not give IAM prefixes. CloudWatch, for example, has `monitoring` as both its signing name and its ARN namespace, while its IAM prefix is `cloudwatch`.

## Decision

1. `tools/smithygen` generates `internal/opmap/operations.json`, which is committed and embedded in `ssc`. Building `ssc` needs no network. CI regenerates the file from the pinned commit and fails on any difference.
2. The generator refuses a checkout that is not exactly the pinned commit. Pins are in `tools/smithygen/pins.json`.
3. Names match by key: lower-case ASCII letters and digits only. One table then serves Go, Java, TypeScript, Python and the CLI. The generator and the loader both fail if two names ever share a key.
4. boto3 client names that differ from SDK IDs come from the `CLIENT_NAME_TO_HYPHENIZED_SERVICE_ID_OVERRIDES` table in botocore.
5. Plane traits are kept as hints only. They are never used as a classification, which needs a citation in the knowledge base.
6. An IAM action is stored only when the model states one that differs from the operation name. IAM prefixes and other exceptions, such as `s3:ListBucket` for `ListObjectsV2`, belong to the knowledge base.

## Alternatives considered

Downloading models on every build was rejected because builds would need the network. Generating each SDK's method names was rejected because the key gives the same answer with far less data.

## Consequences

Matching ignores case, so a misspelled method such as `listobjectsv2` in Go resolves although it would not compile. Names that only the CLI uses, such as `s3api` and `deploy`, are added with the script analyzer in section 11. The map is as current as its pin, and an operation AWS added later is reported as unknown.
