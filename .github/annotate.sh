#!/usr/bin/env bash
# Runs a command. If it fails, its last lines become an annotation, so that the
# reason is visible without opening the log.
set -uo pipefail

log=$(mktemp)
"$@" 2>&1 | tee "$log"
status=${PIPESTATUS[0]}
if [ "$status" -ne 0 ]; then
  text=$(tail -n 40 "$log" | sed 's/\x1b\[[0-9;]*m//g' | tail -c 3000)
  text=${text//'%'/'%25'}
  text=${text//$'\r'/}
  text=${text//$'\n'/'%0A'}
  echo "::error title=$1 failed with $status::$text"
fi
exit "$status"
