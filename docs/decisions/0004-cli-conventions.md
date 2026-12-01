# ADR-0004: Module path, internal error code and global flags

- Status: Accepted
- Date: 2026-11-30

## Context

The spec leaves three CLI details open: the Go module path (T-01 and T-04 are owner tasks), what happens when a command fails for a reason outside its exit code table, and how logging is configured. A Go panic exits with 2 by default, which the spec reserves for a failed drill.

## Decision

1. The module path is `github.com/brimatt16219/stranded`, under the same owner as l3lint.
2. Failures outside the spec's table, including panics, exit with 70 (`EX_SOFTWARE` in `sysexits.h`). They are never reported as findings, a failed drill or a usage error.
3. Global flags are `--log-level` (default `warn`), `--log-format` (`text` or `json`) and `--version`. Logs go to stderr so that stdout holds only results. Attributes with names that suggest credentials are redacted.
4. A command is added to the CLI only in the section that implements it, because placeholder commands would be stubs.

## Alternatives considered

Using 1 for unexpected failures was rejected because CI would read them as findings. A `<owner>` placeholder is not a valid Go module path.

## Consequences

If T-01 changes the name, the module path and imports change with it. Panic recovery covers the main goroutine only, so code that starts goroutines must return their failures as errors. Redaction looks at attribute names, so credentials must never be placed in messages or in unrelated attributes.
