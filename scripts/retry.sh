#!/usr/bin/env bash
# Starts a GitHub run again, but only if every job that did not pass never got a computer.
# A job that really failed stays red, so a problem is never hidden by trying again.
#   scripts/retry.sh <run> [--look]   --look only says what it would do
set -euo pipefail
run=$1
repo="repos/${GITHUB_REPOSITORY:-badd-rabbit/haltward}/actions/runs/$run"
jobs=$(gh api --paginate "$repo/jobs?per_page=100" --jq '.jobs[] | select(.conclusion != "success" and .conclusion != "skipped") | "\(.id) \(.check_run_url) \(.name)"')
[ -n "$jobs" ] || { echo "Every job passed."; exit 0; }
while read -r _ check name; do
  notes=$(gh api "${check#https://api.github.com/}/annotations" --jq '.[].message' </dev/null)
  if ! grep -q "not acquired by Runner" <<<"$notes"; then
    echo "$name really failed or was stopped by someone. Not starting again."
    exit 0
  fi
  echo "$name never got a computer."
done <<<"$jobs"
if [ "${2:-}" = --look ]; then echo "Would start them again."; exit 0; fi
gh api -X POST "$repo/rerun-failed-jobs" --silent
echo "Started them again."
