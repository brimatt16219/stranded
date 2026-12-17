# Contributing

Thank you for helping. The most useful contributions are facts for the knowledge base and examples of calls that `ssc` misses.

## Set up

You need Go (the version in `go.mod`) and a C compiler, because the code parsers use cgo. On Windows, Zig works if you set `CC` to `zig cc`.

```
go build ./...
go test ./...
```

Run these before you open a pull request. CI runs them as well:

```
gofmt -l .
go vet -tags integration ./...
golangci-lint run
go run ./cmd/ssc kb check --dir kb/aws
```

The tests against LocalStack need Docker:

```
docker compose up --detach --wait
go test -tags integration -count=1 ./test/integration/...
```

Never run a drill against an AWS account to test a change.

## Add a fact

The facts are in `kb/aws/*.yaml`. Each one needs:

1. **An AWS source.** A page of the AWS documentation or an AWS announcement. Blog posts of others are not enough.
2. **The day you read it**, as `retrieved` of the source in `sources.yaml`.
3. **A short summary in your own words.** If the page does not name the operation itself, mark the fact as `interpreted`.

Then raise the version of the knowledge base in `kb/aws/kb.yaml`, and run `ssc kb check --dir kb/aws`. [ADR-0006](docs/decisions/0006-plane-classification.md) explains the format.

## Report a call that was missed

Open an issue with the smallest piece of code that shows it. Please remove account IDs, names and secrets first. `ssc cloudtrail` helps to find such calls.

## Change a rule or an analyzer

- Rules are pure functions over the graph and the knowledge base. Each needs at least three cases that fire and three that do not.
- If `ssc` cannot decide something, it says so in a finding or a warning. It never drops it.
- If a change departs from `spec/SPEC.md`, add a decision record in `docs/decisions` and edit the spec in the same pull request.

## Change the documentation

Pages are in `docs/site`. The first line is the title and the next paragraph the description. Pages for rules, facts and commands are generated.

```
go run ./tools/docsgen
python -m http.server --directory docs/_site
```

For the accessibility scan, run `npm ci && npx playwright install chromium` in `tools/a11y` once, and then `node tools/a11y/scan.js docs/_site`.

## Style

Write short sentences and plain words. Do not use em dashes. Comments say why, not what.

By contributing, you agree that your work is licensed under [Apache-2.0](LICENSE).

Vulnerabilities do not belong in an issue. See the [security policy](SECURITY.md).
