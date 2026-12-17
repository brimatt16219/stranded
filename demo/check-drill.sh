#!/usr/bin/env bash
# Runs the drill of a demo variant and checks its result, for CI. The broken
# variant must fail for the known reasons, and the fixed one must pass.
set -euo pipefail

variant=$1
cd "$(dirname "$0")"
aws() { AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_REGION=us-east-1 command aws --endpoint-url http://127.0.0.1:4566 "$@"; }

status=0
./drill.sh "$variant" || status=$?
want=0
if [ "$variant" = broken ]; then want=2; fi
if [ "$status" -ne "$want" ]; then
  echo "the drill of the $variant variant ended with $status, want $want" >&2
  exit 1
fi

policies=$(aws iam list-role-policies --role-name larkspur-failover --query PolicyNames --output text)
if [ "$policies" != failover ]; then
  echo "policies of the role after the drill: $policies, want failover" >&2
  exit 1
fi

report=$(find .ssc/drills -name 'regional-failover-*.json')
if [ "$variant" = broken ]; then
  jq --exit-status '
    (.passed | not) and .restored and .mode == "local"
    and ([.denied[].name] | sort) == ["IAM CreateRole", "connection to sts.amazonaws.com"]
    and all(.denied[]; .predicted)' "$report"
else
  jq --exit-status '.passed and .restored and .denied == [] and .calls >= 4' "$report"
  # With a passing drill, even SSC012 is gone.
  findings=$("${SSC:-ssc}" scan --config fixed.ssc.yaml --plan plans/fixed.json --format json)
  jq --exit-status '[.findings[] | select(.suppressed != true)] == []' <<<"$findings"
fi
