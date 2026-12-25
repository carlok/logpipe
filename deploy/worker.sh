#!/bin/sh
# Once a day: summarise finished days into /state and put a digest of the newest one in /outbox.
set -eu
umask 077
format=2 # FORMAT in src/stats.rs: summaries with another number cannot be compared
at=${LOGPIPE_AT:-6} # UTC hour from which yesterday's logs count as complete

run_once() {
  today=$1
  mkdir -p /state/history
  # after the first run, only recently written files can hold anything new
  recent=
  for last in /state/history/*.json; do :; done
  # after an update that names patterns differently, everything still there is read again
  if [ -e "$last" ] && [ "$(cat /state/format 2>/dev/null)" = "$format" ]; then
    # reaches back to the last day we have, however long this service was stopped
    last=$(date -u -d "$(basename "$last" .json)" +%s)
    recent="--modified-within $((($(date -u -d "$today" +%s) - last) / 86400 + 2))"
  fi
  errors=
  case ${LOGPIPE_ERRORS:-0} in 1 | true | yes) errors=--errors ;; esac
  names=
  if [ -e /state/names.txt ]; then names="--names /state/names.txt"; fi
  # shellcheck disable=SC2086
  logpipe scan /logs $recent $errors $names --by-day /state/history --before "$today" --key-file /state/key || return 1
  echo "$format" > /state/format

  yesterday=$(date -u -d "$today - 1 day" +%F)
  if [ ! -e "/state/history/$yesterday.json" ]; then
    # silence is news: logging, or the service itself, may have stopped
    echo "No readable log line is dated $yesterday. Did the logs, or the service, stop?" > /outbox/.notice.tmp
    mv /outbox/.notice.tmp "/outbox/$yesterday.notice"
  fi

  set -- /state/history/*.json
  [ -e "$1" ] || { echo "worker: no finished day in the logs yet"; return 0; }
  while [ $# -gt 28 ]; do shift; done # four weeks are enough to compare with
  for newest in "$@"; do :; done
  day=$(basename "$newest" .json)
  # one digest, so one model call, per day of logs
  [ ! -e "/outbox/$day.digest.json" ] || { echo "worker: nothing newer than $day"; return 0; }
  logpipe diff "$@" --mute /state/muted.txt ${LOGPIPE_MIN_LEVEL:+--min-level "$LOGPIPE_MIN_LEVEL"} > /outbox/.digest.tmp || return 1
  mv /outbox/.digest.tmp "/outbox/$day.digest.json"
  echo "worker: digest for $day"
}

while :; do
  today=$(date -u +%F)
  hour=$(date -u +%H)
  if [ ! -e "/state/scanned-$today" ] && [ "${hour#0}" -ge "$at" ]; then
    if run_once "$today"; then
      rm -f /state/scanned-*
      : > "/state/scanned-$today"
    else
      echo "worker: run failed, trying again in an hour" >&2
      sleep 3600
    fi
  fi
  sleep "${LOGPIPE_POLL:-300}"
done
