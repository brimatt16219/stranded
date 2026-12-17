# Working on Stranded

`spec/SPEC.md` is the source of truth. Read it before changing code. Start from `docs/dev/PROGRESS.md`, which says what is done and what comes next.

## How work is delivered

- One section of `docs/dev/PLAN.md` at a time, one commit per section (ADR-0001).
- Commit each section when its checks pass, push `main` and read the CI results (ADR-0010).
- Building needs cgo, because the code analyzers use tree-sitter. On the build machine, source `~/ssc-tools/env.sh` first.

## Checks

- `gofmt -l .`, `go vet -tags integration ./...`, `go test -shuffle=on ./...`, `golangci-lint run`
- `go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 -tags integration ./...`
- `go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...`
- `go test -run '^$' -fuzz FuzzParse -fuzztime 30s -fuzzminimizetime 20x ./internal/config`, and the same for `FuzzPlan` and `FuzzHCL` in `./internal/analyze/terraform` `FuzzParse` in `./internal/analyze/cfn`, `FuzzScript` in `./internal/analyze/scripts`, `FuzzWorkflow` in `./internal/analyze/ci` and `FuzzRead` in `./internal/analyze/cloudtrail`
- `go run ./cmd/ssc kb check --dir kb/aws`
- `go run ./tools/smithygen -models <checkout of aws/api-models-aws> -check`
- `go run ./tools/docsgen`, then `node tools/a11y/scan.js docs/_site` (once: `npm ci` in `tools/a11y`; `SSC_CHANNEL=chrome` uses an installed browser)
- With Docker: `docker compose up --detach --wait`, then `go test -tags integration -count=1 ./test/integration/...`

## Rules that always apply

- Drills run only against LocalStack here. Never call a real AWS account.
- `scan`, `graph`, `explain`, `kb` and `cloudtrail` never modify cloud resources.
- Every knowledge-base fact cites an AWS source and a retrieval date.
- Never tag, release, publish to the Marketplace or change repository settings such as GitHub Pages.
- No credentials in the repository or in logs.
- No stubs, skipped tests, ignored errors or dropped findings.
- No em dashes in docs, comments, CLI text or reports.
- If the spec is silent or cannot be followed, take the safest option, write an ADR in `docs/decisions/` and edit `spec/SPEC.md` in the same commit. Sections 5 and 9 of the spec can never be contradicted.
