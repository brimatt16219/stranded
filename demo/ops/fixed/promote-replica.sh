#!/usr/bin/env bash
# ssc:recovery
# The emergency role exists already (see terraform/fixed), so nothing has to be
# created here.
set -euo pipefail

aws dynamodb put-item \
  --table-name "${PAYMENTS_TABLE}" \
  --item '{"id": {"S": "promoted"}}'
