# One file, four images: test, worker, analyst, gateway. Nothing is built or run on the host.
FROM docker.io/library/rust:1.96-slim-trixie AS source
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
# dependencies first, so that editing the code does not fetch them again
RUN mkdir src && echo 'fn main() {}' > src/main.rs && cargo fetch --locked
COPY src ./src
COPY tests ./tests

FROM source AS build
RUN touch src/main.rs && cargo build --release --locked --offline

FROM source AS test
RUN rustup component add clippy llvm-tools-preview && cargo install --locked cargo-llvm-cov
CMD ["sh", "-c", "cargo clippy --offline --all-targets -q -- -D warnings && cargo llvm-cov --offline -q --summary-only --fail-under-lines 95"]

# reads the logs; no network
FROM docker.io/library/debian:trixie-slim AS worker
COPY --from=build /src/target/release/logpipe /usr/local/bin/logpipe
COPY --chmod=755 deploy/worker.sh /usr/local/bin/worker.sh
CMD ["worker.sh"]

# calls the model; sees only digests
FROM docker.io/library/node:22-trixie-slim AS analyst
RUN npm install -g @anthropic-ai/claude-code@2.1.355 && npm cache clean --force
COPY --from=build /src/target/release/logpipe /usr/local/bin/logpipe
COPY --chmod=755 deploy/analyst.sh /usr/local/bin/analyst.sh
COPY deploy/probe.js /usr/local/lib/logpipe/probe.js
ENV HOME=/tmp DISABLE_AUTOUPDATER=1
CMD ["analyst.sh"]

# the only way out, and only to the configured model server
FROM docker.io/library/debian:trixie-slim AS gateway
RUN apt-get update && apt-get install -y --no-install-recommends tinyproxy && rm -rf /var/lib/apt/lists/*
COPY deploy/tinyproxy.conf /etc/logpipe/
COPY --chmod=755 deploy/gateway.sh /usr/local/bin/gateway.sh
USER tinyproxy
CMD ["gateway.sh"]
