#!/usr/bin/env bash
# Start the app in a container and attack it with OWASP ZAP (DAST).
# Usage: ./scripts/dast_scan.sh <image>    -> writes reports/zap.json
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
source "$ROOT/scripts/versions.env"
IMAGE="${1:?usage: dast_scan.sh <image>}"
NET=dast-net
APP=campusportal-staging
ZAP_MINUTES="${ZAP_MINUTES:-3}"   # max minutes for the active attack phase

cleanup() { docker rm -f "$APP" >/dev/null 2>&1; docker network rm "$NET" >/dev/null 2>&1; }
trap cleanup EXIT
cleanup

docker network create "$NET" >/dev/null
# publish on a random free local port, so nothing else on the machine can
# answer the health check by mistake
docker run -d --name "$APP" --network "$NET" -p 127.0.0.1::5000 "$IMAGE" >/dev/null \
  || { echo "Could not start the app container"; exit 2; }
PORT="$(docker port "$APP" 5000/tcp | head -1 | awk -F: '{print $NF}')"
URL="http://127.0.0.1:$PORT/login"

echo "Waiting for the app to start on port $PORT..."
for _ in $(seq 1 30); do
  curl -sf -o /dev/null "$URL" && break
  sleep 2
done
curl -sf -o /dev/null "$URL" || { echo "App did not start"; docker logs "$APP"; exit 2; }

mkdir -p "$ROOT/reports" && chmod 777 "$ROOT/reports"
# zap-full-scan = spider the site, then actively attack every form and parameter.
#   -m  minutes to spend spidering      -T  max minutes for the whole scan
#   -I  don't fail on warnings: our aggregator decides pass/fail, not ZAP
docker run --rm --network "$NET" \
  -v "$ROOT/reports:/zap/wrk:rw" "$ZAP_IMAGE" \
  zap-full-scan.py -t "http://$APP:5000" -m 1 -T "$ZAP_MINUTES" -I -J zap.json
echo "ZAP report: reports/zap.json"
