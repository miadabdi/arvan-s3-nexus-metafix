#!/bin/sh
# Container smoke test: ./tests/smoke.sh <image>. Dummy env only, no network.
set -u
image=${1:?usage: smoke.sh IMAGE}
engine=${ENGINE:-docker}
name=gw-smoke
fail() { echo "SMOKE FAIL: $1"; "$engine" logs "$name" 2>&1 | tail -n 50; "$engine" rm -f "$name" >/dev/null 2>&1; exit 1; }

"$engine" rm -f "$name" >/dev/null 2>&1
"$engine" run -d --init --name "$name" \
  -e S3GW_UPSTREAM=https://s3.invalid.example \
  -e S3GW_REGION=dummy-region \
  -e S3GW_BUCKET=dummy-bucket \
  -e S3GW_ACCESS_KEY=dummy-access \
  -e S3GW_SECRET_KEY=dummy-secret \
  "$image" >/dev/null || fail "container did not start"
sleep 2
# Crash diagnosis first: dump logs before any exec.
echo "--- container logs"; "$engine" logs "$name" 2>&1
[ "$("$engine" inspect -f '{{.State.Running}}' "$name")" = true ] || fail "container is not running"

[ "$("$engine" exec "$name" id -u)" = 65534 ] || fail "not running as uid 65534"
"$engine" exec "$name" test -x /app || fail "/app is not traversable"
"$engine" exec "$name" python -c 'open("/app/s3-resign-gateway.py").close()' || fail "script not readable as uid 65534"

ok=0
for i in $(seq 1 20); do
  if "$engine" exec "$name" python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/_gateway/health' % os.environ.get('S3GW_PORT', '9000'), timeout=3)"; then ok=1; break; fi
  sleep 1
done
[ "$ok" = 1 ] || fail "healthcheck never passed"
! "$engine" logs "$name" 2>&1 | grep -q 'dummy-secret' || fail "secret in logs"
"$engine" rm -f "$name" >/dev/null
echo "SMOKE OK"
