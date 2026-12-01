#!/usr/bin/env bash
# Download the security reports of recent GitHub Actions runs into the local
# dashboard database. Needs the GitHub CLI (gh) logged in:  gh auth login
# Usage: ./scripts/fetch_github_reports.sh [number-of-runs]   (default 20)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
LIMIT="${1:-20}"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

for run in $(gh run list --workflow devsecops.yml --limit "$LIMIT" --json databaseId --jq '.[].databaseId'); do
  for name in security-report-pre-deploy security-report-final; do
    if gh run download "$run" --name "$name" --dir "$TMP/$run-$name" >/dev/null 2>&1; then
      python3 -m aggregator import "$TMP/$run-$name/security-report.json" --db "$ROOT/data/security.db"
    fi
  done
done
echo "Done. Start the dashboard with:  streamlit run dashboard/app.py"
