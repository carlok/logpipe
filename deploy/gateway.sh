#!/bin/sh
# Lets the analyst reach the one configured model server, and nothing else.
set -eu
umask 077
host=api.anthropic.com port=443
if [ "${LOGPIPE_BACKEND:-claude}" = openai ]; then
  case ${LOGPIPE_URL:-} in
    https://*) port=443 ;;
    http://*) port=80 ;;
    *) echo "gateway: LOGPIPE_URL must start with http:// or https://" >&2; exit 1 ;;
  esac
  host=${LOGPIPE_URL#*://}
  host=${host%%/*}
  case $host in *:*) port=${host##*:} host=${host%:*} ;; esac
fi
# both end up in a configuration file and a pattern: plain names and numbers only
case $host in '' | *[!A-Za-z0-9.-]*) echo "gateway: unusable host in LOGPIPE_URL" >&2; exit 1 ;; esac
case $port in '' | *[!0-9]*) echo "gateway: unusable port in LOGPIPE_URL" >&2; exit 1 ;; esac
printf '^%s$\n' "$(printf %s "$host" | sed 's/\./\\./g')" > /tmp/allowed-hosts
{ cat /etc/logpipe/tinyproxy.conf; echo "ConnectPort $port"; } > /tmp/tinyproxy.conf
echo "gateway: only $host:$port can be reached" >&2
exec tinyproxy -d -c /tmp/tinyproxy.conf
