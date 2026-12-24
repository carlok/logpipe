# Contributing

Issues and pull requests are welcome, from people and from agents working for them.

**Most useful:** a log format that is misread. Send a few invented or fully anonymised lines and the pattern you
expected. Never post real logs: masking is not perfect, and issues are public.

Pull requests: one topic, with a test that fails without the change. `cargo test` and
`cargo clippy --all-targets -- -D warnings` must pass. If you change grouping or parsing, include the
`bench/run.sh` totals before and after. The rules in [AGENTS.md](AGENTS.md) apply to everyone.

For a larger change, open an issue first. [BACKLOG.md](BACKLOG.md) lists what is open.

**Security:** for a masking leak or a way out of the containers, open an issue that says only that you found one, without
details, and a maintainer will arrange a private channel.
