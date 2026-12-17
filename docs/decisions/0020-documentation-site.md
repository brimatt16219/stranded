# ADR-0020: The documentation site

- Status: Accepted
- Date: 2026-12-16

## Context

The spec asks for the generator and theme of l3lint, or else Astro Starlight. On 2026-12-14 the owner left the design of the site open, as long as it suits the project and is published with GitHub Pages.

## Decision

1. A small Go program, `tools/docsgen`, builds the site. l3lint uses DocFX, which would add the .NET SDK to a Go project. Rules, facts, commands and the demo scan are data of Go packages, so a Go generator reads them directly and these pages cannot go stale.
2. Pages written by hand are Markdown in `docs/site`. The navigation is a list in the generator. A page that is missing on either side fails the build.
3. The look comes from nautical charts, because the product looks for things that run aground. Land colors mark the navigation, water the text, magenta the route. Colors have a dark variant. Fonts are the ones of the reader's system, so nothing is loaded from elsewhere.
4. Links are relative, so the site works below any address. The page for missing addresses is the exception.
5. Every internal link and every part after a `#` is checked when the site is built. Links to other sites are checked in CI, but a broken one only gives an annotation.
6. `tools/a11y` scans every page with axe against WCAG 2.2 AA, at 320 and 1280 pixels, in light and dark, and checks that no page scrolls sideways and that the skip link works.
7. `docs.yml` publishes only if GitHub Pages is enabled with the source "GitHub Actions". The workflow reads that setting and never changes it.

## Alternatives considered

Starlight was rejected because the generated pages would need a second step that exports data from Go to JavaScript.

## Consequences

There is no full-text search. The knowledge base page has a filter. Node.js is needed for the accessibility scan only. An automated scan finds only some kinds of problems, so a check with a screen reader is still worth doing.
