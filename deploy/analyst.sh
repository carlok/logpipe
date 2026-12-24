#!/bin/sh
# Has the model explain the newest digest. One attempt each: a failing call is never repeated by itself.
set -eu
umask 077
for name in CLAUDE_CODE_OAUTH_TOKEN ANTHROPIC_API_KEY LOGPIPE_API_KEY; do
  if [ -s "/run/secrets/$name" ]; then
    value=$(cat "/run/secrets/$name")
    export "$name=$value"
  fi
done

while :; do
  for notice in /outbox/*.notice; do
    day=$(basename "$notice" .notice)
    if [ -e "$notice" ] && [ ! -e "/reports/$day.txt" ]; then
      cp "$notice" "/reports/$day.txt"
      echo "analyst: no logs for $day" >&2
    fi
  done

  newest=
  for digest in /outbox/*.digest.json; do
    if [ -e "$digest" ]; then newest=$digest; fi
  done
  if [ -n "$newest" ]; then
    day=$(basename "$newest" .digest.json)
    if [ ! -e "/reports/$day.txt" ] && [ ! -e "/reports/$day.failed" ]; then
      if logpipe analyze "$newest" --backend "${LOGPIPE_BACKEND:-claude}" \
        ${LOGPIPE_MODEL:+--model "$LOGPIPE_MODEL"} --max-prompt-kb "${LOGPIPE_MAX_PROMPT_KB:-80}" --json "/reports/$day.json" \
        > "/reports/.$day.tmp" 2> "/reports/.$day.err"; then
        mv "/reports/.$day.tmp" "/reports/$day.txt"
        rm -f "/reports/.$day.err"
        echo "analyst: report for $day written"
      else
        cat "/reports/.$day.err" >&2
        mv "/reports/.$day.err" "/reports/$day.failed"
        rm -f "/reports/.$day.tmp"
        echo "analyst: $day failed; delete reports/$day.failed to try again" >&2
      fi
    fi
  fi
  sleep "${LOGPIPE_POLL:-30}"
done
