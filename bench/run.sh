#!/bin/sh
# Scores masking and grouping on Loghub's 16 labelled samples, in containers. Data stays in ./data/bench.
set -eu
cd "$(dirname "$0")/.."
mkdir -p data/bench
if [ ! -s data/bench/LICENSE ]; then
  podman run --rm -v "$PWD/bench/fetch.js:/fetch.js:ro" -v "$PWD/data/bench:/bench" \
    docker.io/library/node:22-trixie-slim node /fetch.js /bench
fi
podman build -q --target worker -t localhost/logpipe-worker . >/dev/null
podman run --rm --network none -v "$PWD/data/bench:/bench:ro" localhost/logpipe-worker logpipe bench /bench
