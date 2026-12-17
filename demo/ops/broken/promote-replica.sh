#!/usr/bin/env bash
# ssc:recovery
# Broken on purpose: creates the role it needs in the middle of an outage.
set -euo pipefail

aws iam create-role \
  --role-name failover-emergency \
  --assume-role-policy-document "file://${TRUST_POLICY}"

aws dynamodb put-item \
  --table-name "${PAYMENTS_TABLE}" \
  --item '{"id": {"S": "promoted"}}'
