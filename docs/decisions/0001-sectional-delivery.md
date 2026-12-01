# ADR-0001: Build in reviewed sections, one commit each

- Status: Accepted
- Date: 2026-11-30

## Context

The spec's build prompt asks for the whole of v0.1 in one session. The owner asked instead for sections, each committed on its own and explained before the next starts. Some phases in spec section 10 are too large to review in one commit. The spec also names the repository root `static-stability-checker/`, while the folder and the product are named `stranded`.

## Decision

The eleven phases are split into 21 sections, listed in `docs/dev/PLAN.md`, in phase order. Each section is one commit on `main`, made only after its checks pass. Nothing is pushed. The repository root is `stranded/`.

## Alternatives considered

One commit per phase was rejected because phases 4, 5 and 7 would each be too large to explain well. Building everything and splitting it into commits afterward was rejected because the intermediate commits would not have been tested as they stand.

## Consequences

From section 2 on, every commit builds and passes its tests, so any commit can be checked out on its own. The build spans several sessions, with `docs/dev/PROGRESS.md` as the handoff.
