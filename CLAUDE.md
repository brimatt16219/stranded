# Working on Stranded

`spec/SPEC.md` is the source of truth. Read it before changing code. Start from `docs/dev/PROGRESS.md`, which says what is done and what comes next.

## How work is delivered

- One section of `docs/dev/PLAN.md` at a time, one commit per section (ADR-0001).
- The owner makes every commit. Never run `git commit`.
- When a section's checks in the plan pass, explain the section to the owner, then wait before starting the next.

## Checks

- `gofmt -l .`, `go vet -tags integration ./...`, `go test -shuffle=on ./...`, `golangci-lint run`
- `go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 -tags integration ./...`
- `go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...`
- `go test -run '^$' -fuzz FuzzParse -fuzztime 30s -fuzzminimizetime 20x ./internal/config`, and the same for `FuzzPlan` and `FuzzHCL` in `./internal/analyze/terraform`
- `go run ./cmd/ssc kb check --dir kb/aws`
- `go run ./tools/smithygen -models <checkout of aws/api-models-aws> -check`
- With Docker: `docker compose up --detach --wait`, then `go test -tags integration -count=1 ./test/integration/...`

## Rules that always apply

- Drills run only against LocalStack here. Never call a real AWS account.
- `scan`, `graph`, `explain`, `kb` and `cloudtrail` never modify cloud resources.
- Every knowledge-base fact cites an AWS source and a retrieval date.
- Never push, tag, release, publish to the Marketplace or enable GitHub Pages.
- No credentials in the repository or in logs.
- No stubs, skipped tests, ignored errors or dropped findings.
- No em dashes in docs, comments, CLI text or reports.
- If the spec is silent or cannot be followed, take the safest option, write an ADR in `docs/decisions/` and edit `spec/SPEC.md` in the same commit. Sections 5 and 9 of the spec can never be contradicted.
