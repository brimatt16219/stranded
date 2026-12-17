#!/usr/bin/env bash
# Deploys a demo variant to LocalStack and runs its blackout drill:
#
#   docker compose up --detach --wait
#   demo/drill.sh fixed
#
# Needs terraform, python with boto3, the AWS CLI, and ssc (set SSC to use
# another binary). It exits like ssc drill: 0 if the drill passed, 2 if not.
set -euo pipefail

variant=${1:-}
case "$variant" in
  broken | fixed) ;;
  *)
    echo "usage: $0 broken|fixed" >&2
    exit 64
    ;;
esac

cd "$(dirname "$0")"
terraform -chdir="terraform/$variant" init -input=false -no-color
terraform -chdir="terraform/$variant" apply -input=false -no-color -auto-approve -var mode=localstack
exec "${SSC:-ssc}" drill regional-failover --local --config "$variant.ssc.yaml" --plan "plans/$variant.json"
