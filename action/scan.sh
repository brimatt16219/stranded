#!/usr/bin/env bash
# Builds ssc, scans the repository and writes the job summary. Called by
# action.yml. Inputs arrive as environment variables, so that they are never
# part of a script.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d "$RUNNER_TEMP/ssc.XXXXXX")
out=$work/report
mkdir "$out"

# A plan can contain secrets, so the JSON never outlives this step.
cleanup() {
  rm -f "$work/plan.json"
  if [ -d "$work/base" ]; then git worktree remove --force "$work/base"; fi
}
trap cleanup EXIT

(cd "$root" && CGO_ENABLED=1 go build -trimpath -o "$work/ssc" ./cmd/ssc)

args=(--config "$SSC_CONFIG")
if [ -n "$SSC_PLAN" ]; then
  if [ ! -f "$SSC_PLAN" ]; then
    echo "::error::There is no plan at the path in the input plan"
    exit 3
  fi
  case "$SSC_PLAN" in
    *.json) plan=$SSC_PLAN ;;
    *)
      # setup-terraform wraps terraform, and the wrapper adds output.
      terraform=$(command -v terraform-bin || command -v terraform)
      plan=$work/plan.json
      (umask 077 && "$terraform" -chdir="$(dirname "$SSC_PLAN")" show -json "$(basename "$SSC_PLAN")" >"$plan")
      ;;
  esac
  args+=(--plan "$plan")
fi
if [ -n "$SSC_FAIL_ON" ]; then args+=(--fail-on "$SSC_FAIL_ON"); fi

# In a pull request, findings that the base commit does not have are marked as
# new. Without the base everything still works, but nothing is marked.
if [ -n "${SSC_BASE_SHA:-}" ]; then
  if git cat-file -e "$SSC_BASE_SHA^{commit}" 2>/dev/null || git fetch --quiet --depth 1 origin "$SSC_BASE_SHA"; then
    git worktree add --quiet --detach "$work/base" "$SSC_BASE_SHA"
    base=0
    (cd "$work/base" && "$work/ssc" scan --config "$SSC_CONFIG" --format json --out "$work/base.json") >/dev/null 2>&1 || base=$?
    if [ "$base" -le 1 ]; then
      args+=(--baseline "$work/base.json")
    else
      echo "::notice::The base commit could not be scanned, so new findings are not marked"
    fi
  else
    echo "::notice::The base commit could not be fetched, so new findings are not marked"
  fi
fi

status=0
"$work/ssc" scan "${args[@]}" --format sarif,json,md,text --out "$out" || status=$?
echo "exit-code=$status" >>"$GITHUB_OUTPUT"
if [ -f "$out/ssc-report.sarif" ]; then
  echo "sarif=$out/ssc-report.sarif" >>"$GITHUB_OUTPUT"
  echo "json=$out/ssc-report.json" >>"$GITHUB_OUTPUT"
  cat "$out/ssc-report.txt"
  # GitHub refuses summaries above 1 MiB.
  head -c 1000000 "$out/ssc-report.md" >>"$GITHUB_STEP_SUMMARY"
else
  echo "::error::The scan did not run. See the log of this step."
fi
