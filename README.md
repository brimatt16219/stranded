# Stranded

Stranded (CLI: `ssc`) finds the places where a system's failover depends on a cloud control plane that may be down during the outage it is recovering from. It then tests the result with a blackout drill in a sandbox. v0.1 targets AWS.

**Status:** under construction. There is nothing to install yet. See the [build plan](docs/dev/PLAN.md) and [progress](docs/dev/PROGRESS.md).

The complete specification is [spec/SPEC.md](spec/SPEC.md). Design decisions are in [docs/decisions](docs/decisions/README.md).

Licensed under [Apache-2.0](LICENSE).
