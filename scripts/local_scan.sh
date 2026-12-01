#!/usr/bin/env bash
# Run the whole security pipeline on your own laptop - no GitHub, no cloud.
# Needs only Docker and Python 3. Every scanner runs from its official
# Docker image, pinned to the same version the GitHub pipeline uses.
#
# Usage:  ./scripts/local_scan.sh            # static scans + image scan
#         ./scripts/local_scan.sh --dast     # also start the app and attack it with ZAP
set -uo pipefail

# Optional extra "docker run" flags, e.g. to pass a college/corporate proxy CA:
#   DOCKER_EXTRA_ARGS="-v /path/ca.crt:/etc/ssl/certs/ca-certificates.crt:ro"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
source scripts/versions.env

REPORTS="$ROOT/reports"
rm -rf "$REPORTS" && mkdir -p "$REPORTS"
IMAGE="campusportal:local"
RUN_DAST=false
STAGE=pre-deploy
[[ "${1:-}" == "--dast" ]] && RUN_DAST=true && STAGE=post-deploy

step() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }

step "1/6 Secret detection (Gitleaks)"
docker run --rm ${DOCKER_EXTRA_ARGS:-} -v "$ROOT:/repo" -w /repo "$GITLEAKS_IMAGE" \
  dir . --config .gitleaks.toml --redact --no-banner --exit-code 0 \
  --report-format json --report-path reports/gitleaks.json

step "2/6 Static code analysis (Semgrep)"
SEMGREP_CONFIGS=(--config /src/semgrep-rules)
# Public rule packs need internet access to semgrep.dev; skip with OFFLINE=1
[[ "${OFFLINE:-0}" != "1" ]] && SEMGREP_CONFIGS+=(--config p/python --config p/flask)
docker run --rm ${DOCKER_EXTRA_ARGS:-} -v "$ROOT:/src" -w /src "$SEMGREP_IMAGE" \
  semgrep scan "${SEMGREP_CONFIGS[@]}" --metrics off --quiet \
  --json --output /src/reports/semgrep.json app

step "3/6 Dependency scanning (Trivy fs)"
docker run --rm ${DOCKER_EXTRA_ARGS:-} -v "$ROOT:/src" -v trivy-cache:/root/.cache "$TRIVY_IMAGE" \
  fs --scanners vuln --format json --output /src/reports/trivy-fs.json /src/app

step "4/6 Infrastructure-as-Code scanning (Checkov)"
docker run --rm ${DOCKER_EXTRA_ARGS:-} -v "$ROOT:/src" -w /src "$CHECKOV_IMAGE" \
  -d . --framework terraform dockerfile --external-checks-dir checkov-policies \
  --skip-path reports --skip-path tests --skip-download \
  --quiet --compact -o json --soft-fail > "$REPORTS/checkov.json"

step "5/6 Build image + container scanning (Trivy image)"
if [[ -n "${PREBUILT_IMAGE:-}" ]]; then
  IMAGE="$PREBUILT_IMAGE"          # reuse an image you already built
else
  docker build -q -t "$IMAGE" . >/dev/null || { echo "docker build failed"; exit 2; }
fi
docker run --rm ${DOCKER_EXTRA_ARGS:-} -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$ROOT:/src" -v trivy-cache:/root/.cache "$TRIVY_IMAGE" \
  image --scanners vuln --format json --output /src/reports/trivy-image.json "$IMAGE"

if $RUN_DAST; then
  step "6/6 Dynamic testing (OWASP ZAP against the running app)"
  ./scripts/dast_scan.sh "$IMAGE"
else
  step "6/6 DAST skipped (run with --dast to include it)"
fi

step "Aggregating results and applying the security gate"
"${PYTHON:-python3}" -m aggregator \
  --reports-dir "$REPORTS" \
  --policy policy/policy.yaml \
  --out-dir "$REPORTS" \
  --stage "$STAGE" \
  --build-id "local-$(date +%Y%m%d-%H%M%S)" \
  --commit "$(git rev-parse --short HEAD 2>/dev/null || echo none)" \
  --branch "$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo none)" \
  --db data/security.db
STATUS=$?

echo
echo "Unified report : reports/security-report.md  (and .json)"
echo "Dashboard      : streamlit run dashboard/app.py"
exit $STATUS
