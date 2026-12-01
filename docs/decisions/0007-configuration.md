# ADR-0007: Shape and strictness of ssc.yaml

- Status: Accepted
- Date: 2026-11-30

## Context

The spec lists what `ssc.yaml` holds and shows one recovery path. It does not fix the other field names, defaults, how inputs are named, or how strict the reader is. The file decides which code counts as recovery and in which accounts drills may run, so a misread setting is dangerous.

## Decision

1. Unknown fields, duplicate fields, a second YAML document and files over 64 KiB are errors. The size limit exists because the YAML library compares every pair of keys in a mapping. All validation problems are reported together.
2. Added fields: `fail_on` (default `warning`, the stricter of the useful choices), `inputs` (what to analyze) and, on a lambda, `code` (its source directory). `operating_regions` at the top level is a default for paths.
3. Besides the kinds in the spec's example, a path can run a `runbook` and a Terraform `module`, because spec section 1 names both.
4. File paths are relative, use forward slashes, stay inside the directory of the file and avoid characters that Windows forbids. The answer is the same on every system. Files are checked through `os.Root`, so a symbolic link cannot lead outside.
5. Sandbox accounts are exact 12-digit IDs and roles are exact ARNs. There are no wildcards, and the default is no sandbox account.
6. A suppression names one rule and one recovery path, and optionally one exact target. Its justification has at least 20 characters. It can expire, at the end of a UTC day. An expired suppression suppresses nothing.
7. Severities can be changed but rules cannot be turned off, because that would drop findings without a justification.
8. Rule IDs are SSC001 to SSC012, or custom IDs of two to ten capital letters and three to five digits. Any other ID that starts with SSC is an error.
9. `ssc init` never replaces a file. It declares no recovery path and no sandbox account by itself. Candidates are listed as comments.

Settings for drill triggers and success signals are added with drills in section 17.

## Alternatives considered

Ignoring unknown fields was rejected, because a misspelled `sandbox_accounts` or `suppressions` would go unnoticed. Glob patterns in suppressions were rejected, because they grow to cover findings nobody reviewed.

## Consequences

Newer configuration files do not load in older versions of `ssc`. Repositories with file names that Windows forbids cannot list those files.
