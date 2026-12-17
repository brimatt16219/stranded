# ADR-0015: Reports, scan output and custom rules

- Status: Accepted
- Date: 2026-12-14

## Context

The spec lists the output formats and says that teams can add Rego rules over the graph. It leaves open how several formats are written at once, what SARIF contains, and what a Rego rule must return. Policies and file names come from the scanned repository.

## Decision

1. `ssc scan --format` takes one format or several. One format goes to standard output or to the file named by `--out`. Several formats need `--out` as a directory and are written as `ssc-report.txt`, `.json`, `.sarif` and `.md`. `--fail-on` overrides the fail level of the configuration.
2. Suppressed findings are in every format. In SARIF they carry a `suppressions` entry with the justification.
3. SARIF results always have a file, because code scanning needs one. Findings about no file point at the configuration file. The finding ID is a partial fingerprint. What could not be analyzed is a tool notification. The output is validated against the 2.1.0 schema in tests.
4. Markdown escapes every character that could add markup, because file names and messages come from the repository.
5. `ssc explain` takes a rule ID or a finding ID. A finding ID scans again, because nothing is stored between runs.
6. Custom rules are Rego files in `rego_dirs`. They declare `package ssc.custom` and a set `findings` of objects with `rule` and `message`, and optionally `severity`, `path`, `subject`, `fix`, `file`, `line` and `address`. The input is the graph as `ssc graph --format json` writes it.
7. A policy that does not compile, returns something else, uses an unknown field, or names a rule that starts with SSC fails the scan with exit code 3. A finding that cannot be understood is never dropped.
8. Policies cannot use built-in functions that reach outside, such as `http.send`, and an evaluation is limited to 30 seconds. Files that end in `_test.rego` are not loaded.

## Alternatives considered

Storing the last scan to explain findings without scanning again was rejected, because a stale answer about a changed repository is worse than a slower one.

## Consequences

Rego does not allow recursive rules, so policies use `graph.reachable` to follow the graph. The example in `examples/rego` shows how.
