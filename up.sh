#!/bin/sh
# Creates the directories and starts the three services. Extra arguments go to "podman compose up".
set -eu
cd "$(dirname "$0")"
umask 077
data=${LOGPIPE_DATA:-./data}
mkdir -p "${LOGPIPE_LOGS:-./data/logs}" "$data/state" "$data/outbox" "$data/reports" "${LOGPIPE_SECRETS:-./secrets}"
exec podman compose up -d --build "$@"
