#!/bin/sh
# Builds everything in Podman and checks it end to end, with the offline model stand-in.
# Needs network for the image build and for the gateway checks. No model is called.
# It uses its own compose project (logpipe-test) and ./data/test, and removes both afterwards.
set -eu
cd "$(dirname "$0")/.."

# no login in the test's secrets folder, so nothing here can spend money
export LOGPIPE_DATA=./data/test LOGPIPE_LOGS=./data/test/demo/logs LOGPIPE_SECRETS=./data/test/secrets
export LOGPIPE_BACKEND=mock LOGPIPE_AT=0 LOGPIPE_POLL=1 LOGPIPE_ERRORS=1 LOGPIPE_MIN_LEVEL=worker=WARNING,mail=INFO
compose() { podman compose -p logpipe-test "$@" 2>&1 | grep -v 'external compose provider' || true; }
in_service() { podman compose -p logpipe-test exec -T "$@" 2>/dev/null; }
fail() { echo "FAIL: $*" >&2; compose logs --tail 20 >&2; exit 1; }
ok() { echo "ok: $*"; }
cleanup() { podman rm -f -t 1 logpipe-test-quiet logpipe-test-model >/dev/null 2>&1 || true; compose down --timeout 3 >/dev/null; rm -rf ./data/test; }
trap cleanup EXIT

podman build -q --target test -t localhost/logpipe-test . >/dev/null || { echo "FAIL: test image"; exit 1; }
podman run --rm --network none localhost/logpipe-test || { echo "FAIL: lint, tests or coverage"; exit 1; }
ok "lint, tests and coverage inside a container without network"

compose build -q >/dev/null
for image in worker analyst gateway; do
  podman image exists "localhost/logpipe-$image" || { echo "FAIL: no image for $image"; exit 1; }
done
ok "images built"

mkdir -p data/test/secrets data/test/demo data/test/state data/test/outbox data/test/reports
podman run --rm --network none -v "$PWD/data/test/demo:/demo" localhost/logpipe-worker logpipe synth /demo --seed 1
# one rotated, gzipped log, as a real server would have
gzip data/test/demo/logs/mail.log && mv data/test/demo/logs/mail.log.gz data/test/demo/logs/mail.log.1.gz

# a second worker, whose logs stopped weeks ago
mkdir -p data/test/quiet/logs data/test/quiet/state data/test/quiet/outbox
echo '2026-12-01T10:00:00Z INFO hello Anna Rossi' > data/test/quiet/logs/app.log
echo 'anna rossi' > data/test/quiet/state/names.txt
# a summary by an older version: everything must be read again, also files that have not changed for long
mkdir data/test/quiet/state/history
echo '{"keys":[],"patterns":{},"already_reported":{"2026-12-01":9},"unparsed":0}' > data/test/quiet/state/history/2026-12-01.json
touch -t 202601010000 data/test/quiet/logs/app.log
podman run -d --rm --name logpipe-test-quiet --network none -e LOGPIPE_AT=0 -v "$PWD/data/test/quiet/logs:/logs:ro" \
  -v "$PWD/data/test/quiet/state:/state" -v "$PWD/data/test/quiet/outbox:/outbox" localhost/logpipe-worker >/dev/null

compose up -d >/dev/null
# the synthetic logs end on 23 December, and reports are named after the day of the logs
report=data/test/reports/2026-12-23.txt
i=0
while [ ! -s "$report" ]; do
  i=$((i + 1)); [ $i -lt 60 ] || fail "no report after 60 s"
  sleep 1
done
ok "report written: logs -> worker -> digest -> analyst -> report"
grep -q '^Log report for 2026-12-23' "$report" || fail "unexpected report"
grep -q 'status=bounced' data/test/outbox/2026-12-23.digest.json || fail "the gzipped log was not read"
grep -q 'POST /checkout 500' data/test/outbox/2026-12-23.digest.json || fail "LOGPIPE_ERRORS=1 had no effect"
grep -q 'mail INFO' data/test/outbox/2026-12-23.digest.json || fail "LOGPIPE_MIN_LEVEL hid too much"
! grep -q 'worker INFO' data/test/outbox/2026-12-23.digest.json || fail "LOGPIPE_MIN_LEVEL had no effect"
[ "$(ls data/test/state/history | wc -l)" -eq 14 ] || fail "expected 14 days of history"
! grep -rqE '203\.0\.113\.[0-9]+' data/test/outbox data/test/reports || fail "an address reached the digest"
ok "14 days of history, gzipped log read, no raw address past the worker"

grep -q 'No readable log line' data/test/quiet/outbox/*.notice || fail "silent logs went unnoticed"
ok "worker: says so when the logs go silent"
grep -q 'hello' data/test/quiet/state/history/2026-12-01.json || fail "the older summary was not replaced"
! grep -qi 'rossi' data/test/quiet/state/history/2026-12-01.json || fail "a name in names.txt was not masked"
ok "worker: masks the names in names.txt, replaces summaries of an older version"

[ "$(in_service worker ls /sys/class/net | tr -d '[:space:]')" = lo ] || fail "the worker has a network"
ok "worker: no network"
in_service analyst sh -c '[ ! -e /logs ] && [ ! -e /state ]' || fail "the analyst can see logs or the key"
ok "analyst: sees neither logs nor the key"
for service in worker analyst gateway; do
  in_service "$service" grep -qE '^[^ ]+ / [^ ]+ ro[, ]' /proc/mounts || fail "$service can change its own files"
done
ok "all services: read-only filesystem"
in_service analyst node /usr/local/lib/logpipe/probe.js || fail "network isolation of the analyst"
ok "analyst: reaches the model API through the gateway, and nothing else"
in_service analyst claude --version | grep -q 'Claude Code' || fail "no claude in the analyst"
ok "analyst: claude is installed"
rm data/test/reports/2026-12-23.txt
LOGPIPE_BACKEND=claude compose up -d analyst >/dev/null
i=0
while [ ! -e data/test/reports/2026-12-23.failed ]; do
  i=$((i + 1)); [ $i -lt 60 ] || fail "a call without a login should have failed"
  sleep 1
done
sleep 4 # several polls
tries=$(podman compose -p logpipe-test logs analyst 2>/dev/null | grep -c '2026-12-23 failed')
[ "$tries" -eq 1 ] || fail "a failed call was tried $tries times"
ok "analyst: a failed call is not repeated ($(head -c 120 data/test/reports/2026-12-23.failed | tr '\n' ' '))"

# any other model server: the gateway must open for it, and close for the default one
podman run -d --rm --name logpipe-test-model --network logpipe-test_outside -v "$PWD/deploy/fake-model.js:/fake-model.js:ro" \
  localhost/logpipe-analyst node /fake-model.js >/dev/null
echo key-for-the-test > data/test/secrets/LOGPIPE_API_KEY
compose stop -t 1 analyst >/dev/null # it would fail once more as soon as the marker is gone
rm data/test/reports/2026-12-23.failed
export LOGPIPE_BACKEND=openai LOGPIPE_URL=http://logpipe-test-model:8080/v1 LOGPIPE_MODEL=fake
compose up -d >/dev/null
i=0
while [ ! -s "$report" ]; do
  i=$((i + 1)); [ $i -lt 60 ] || fail "no report from the other model server: $(cat data/test/reports/*.failed 2>/dev/null)"
  sleep 1
done
grep -q 'FAKE with key' "$report" || fail "the other model server did not get the key"
! grep -rq key-for-the-test data/test/reports data/test/outbox || fail "the key was written down"
ok "analyst: another model server answers through the gateway"
in_service analyst node /usr/local/lib/logpipe/probe.js || fail "network isolation with another model server"
ok "analyst: reaches that server only; the default one is closed"
echo "all checks passed"
