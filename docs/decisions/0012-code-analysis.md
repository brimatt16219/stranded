# ADR-0012: How source code is analyzed

- Status: Accepted
- Date: 2026-12-14

## Context

The spec asks for tree-sitter parsers for Go, Python, TypeScript and Java, simple local data flow, and three levels of confidence. The official bindings need cgo.

## Decision

1. Each language has a front-end that turns its syntax tree into one small neutral form: assignments, declared types, calls, returns and imports. One engine does the rest, so the four languages cannot drift apart. JavaScript is read with the TypeScript grammar.
2. A client is found where it is made: `service.NewFromConfig` in Go, `boto3.client` in Python, `new XClient` from `@aws-sdk/client-x` or `new AWS.X` in JavaScript, and `XClient.builder()` or `create()` in Java. A declared type that names a client counts as well.
3. Names are followed by their text within a file. Fields are followed by the field name, and names shared at the top level are followed across the files of a directory.
4. Confidence is `certain` for a call on a client made in the same file, and `likely` for a client that comes from a declared type, from a function that returns one, from a boto3 resource object, or from another file. A call that is chosen at run time is recorded as unresolved, with the reason.
5. A region or endpoint counts as hard-coded only if it is a constant in the code, directly or through a named constant. A client made from a configuration or session inherits its region.
6. A few arguments are kept for rules, if they are constants: desired capacity, desired count, minimum size, bucket and scope.
7. Files are limited to 1 MiB, 1,000 levels of brackets and five seconds of parsing, because tree-sitter's error recovery is slow on input that never closes its brackets. Directories such as `node_modules` and `vendor` are skipped.
8. Builds without cgo still work. They report that source code was not analyzed, for every file.

## Alternatives considered

A separate analyzer per language was rejected, because the logic that follows clients is the same. Type checking each language was rejected as far outside the scope.

## Consequences

Two functions that use one name for clients of different services can be confused. Clients passed through several layers of an application are not followed. Calls made by libraries are not seen. CloudTrail comparison (section 16) exists to show such gaps.
