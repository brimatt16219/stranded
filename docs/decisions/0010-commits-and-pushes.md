# ADR-0010: The build session commits and pushes main

- Status: Accepted
- Date: 2026-12-14

## Context

ADR-0001 left every commit to the owner, and spec section 9 forbade all git remote operations. Docker is not installed on the build machine, so LocalStack drills can only be verified by GitHub CI. On 2026-12-14 the owner asked for the rest of the spec to be finished with as many commits as needed, and approved pushing `main`.

## Decision

The build session commits each section when its checks pass and pushes `main` to `origin`, then reads the CI results. It still creates no tags and no releases, publishes nothing to the Marketplace and changes no repository settings, including GitHub Pages.

## Alternatives considered

Committing without pushing was rejected, because drills and the docs build would stay unverified until the end.

## Consequences

Spec section 9 and `CLAUDE.md` change with this record. Sections are no longer explained one at a time before the next begins. The final report explains them together.
