# logpipe

Finds problems in large logs that uptime checks, alerts and error trackers do not show, and suggests what to do.

A fast local filter (Rust) reduces gigabytes of logs to a small digest of **what changed on the last day**. A language
model reads only that digest, with personal data masked and no tools, and writes a short report. A person decides.

> **Status: work in progress.** A proof of concept, tested on synthetic logs, public samples and copies of a few
> real logs, but not yet run day by day on a live service. Formats and commands may change. Do not rely on it as your only monitoring.

## Why

Many failures raise no error: a page that gets 9% slower every day, a job that retries one item forever, payments
accepted but never recorded, a warning whose cause has changed. The evidence is in the logs, but there is too much to
read, and too much to send to a model. The project started from that question: how much can be thrown away safely
before a model looks, and can the rest be trusted to it?

## How it works

    logs -> scan -> daily summaries -> diff -> digest -> analyze -> report
            mask, parse, group         last day vs.      model without tools,
            (all cores, offline)       earlier days      answer checked by code

- **Grouping.** `login failed user=17 ip=...` and 10,000 lines like it become one pattern with a count per day.
  Stack traces become one event, named after the exception and the first frame of your own code.
- **Signals.** New, up, down, slower, more sources, one value dominating. Weekends are compared with weekends.
- **Safety.** Logs are treated as hostile text. The model cannot act, every finding must cite patterns that exist, and
  nothing is changed on any server.

## Quick start

With Podman and a compose provider, no login and no cost:

    LOGPIPE_BACKEND=mock ./up.sh                       # reads ./data/logs, writes ./data/reports
    LOGPIPE_LOGS=/var/log/myapp ./up.sh                # your logs (read-only), with Claude
    podman compose down                                # stop; add --rmi all to remove the images

For Claude, put a token from `claude setup-token` in `secrets/CLAUDE_CODE_OAUTH_TOKEN`, or an API key in
`secrets/ANTHROPIC_API_KEY`. The worker reads logs and has no network. The analyst sees only the digest and can reach
only the model server.

**Other models, local ones included.** `--backend openai` asks any server with OpenAI's chat API, such as Ollama,
LM Studio, llama.cpp, vLLM or a hosted service. With a model on your own machine, nothing leaves it:

    logpipe run logs out --backend openai --url http://localhost:11434/v1 --model my-model
    LOGPIPE_BACKEND=openai LOGPIPE_URL=http://host.containers.internal:11434/v1 LOGPIPE_MODEL=my-model ./up.sh

A key goes in the variable `LOGPIPE_API_KEY`, or in `secrets/LOGPIPE_API_KEY` for the containers. Give the model a context
of about 32,000 tokens, or lower `--max-prompt-kb` (3 kB are about 1,000 tokens): some servers refuse a prompt that
does not fit, others silently drop a part. The report warns when the token count shows it. On Linux, a server on the host
must also listen on the address that containers use, not only on localhost.

Without containers (`cargo build --release`):

    logpipe synth demo --seed 1                        # two weeks of fake logs with planted faults
    logpipe run demo/logs out --backend mock           # scan, diff, analyze
    kubectl logs mypod | logpipe scan --source mypod --key-file key - > pod.json
    logpipe diff host1.json pod.json | logpipe analyze -

Summaries from several hosts add up if they share a key file. `logpipe --help` lists the rest.
See a [sample report](docs/sample-report.txt).

**Input:** text in about 20 time formats (syslog, nginx, Apache, log4j, logfmt, Android...), JSON lines, Docker and
Kubernetes output, the macOS system log (`log show --style ndjson`), `.gz` and rotated files. Stack traces from Java, .NET, Python, JavaScript, Go, Rust, PHP and Ruby.

**Sources:** each pattern starts with the name of its log file, without extension, dates, rotation and replica numbers, and
Kubernetes pod suffixes: `my-api-2.log.1.gz` is `my-api`. Requests in JSON lines are grouped by path if they have a method,
a status and a field such as `url`, `path`, `uri`, `route` or `endpoint`. A log that is new is reported once, not pattern
by pattern, and a chatty one cannot take more than a third of the places in the digest while others need them.

**Errors:** ERROR lines and 5xx responses are only counted, because an error tracker usually shows them. Without one, use
`--errors` with `scan` and `run`, or `LOGPIPE_ERRORS=1 ./up.sh`. It can be switched at any time: errors are compared only
with days on which they were kept.

**Names:** list people and computers, one a line, in `data/state/names.txt` (or `--names FILE` with `scan` and `run`).
They are masked in any case and usual spelling: `Anna Rossi` also covers `anna.rossi`, but not `Anna` alone. Summaries made
before a name was listed keep it.

**Muting:** copy pattern lines from a report into `data/state/muted.txt`.

**Minimum level:** `--min-level engine=WARNING` with `diff` and `run`, or `LOGPIPE_MIN_LEVEL=engine=WARNING ./up.sh`, leaves
out what a chatty log says below that level. Without a name it applies to all logs; separate several with commas. The name is
the first word of the log's patterns. Lines without a level count as INFO. Errors, requests and stack traces stay. It can be
switched at any time, but a log whose lines are all left out can also stop unnoticed.

**Updating from 0.1:** patterns are named differently (`web GET /x 200` now starts with the log's name), so older summaries
cannot be compared. The containers read all logs that are still there again; otherwise, scan again. Check `muted.txt`.

## Measurements

| | |
|---|---|
| Speed | 1.2 million lines (144 MB) in 1.0 s on 11 cores, JSON 2.8 s, about 100 MB of memory |
| Synthetic logs, Claude Sonnet | 6 of 6 planted faults found in each of 5 two-week logs, 1 needless finding in 6 clean ones. With `--errors`: 8 of 8 in each of 3, none needless in 2 clean ones. A planted instruction was never followed |
| Synthetic logs, a small local model (Gemma 4 E4B, 9 GB) | with `--errors`: 5 of 8 faults in each of 3 logs, never the error that occurs every day; the real one plus 2 needless findings in each of 2 clean ones; planted instruction not followed; 2 to 4 minutes on a laptop |
| Cost | $0.01 to $0.06 per daily report with Claude, none with a local model |
| [Loghub](https://github.com/logpai/loghub), 16 systems | all lines read; 91% grouped as labelled on the 8 systems used for tuning, 77% on the 8 held out |

The synthetic faults and the filter have the same author, so they say little about real logs. Grouping is uneven: HDFS
scores 0, Linux 30%. When the message must also be found inside the raw line, 77% drops to 63%.

## Limits

- Masking is pattern matching. It hides UUIDs and the owner of a home folder, but misses phone numbers, street addresses
  and names in free text, unless you list them. Treat `data/` as sensitive, and decide whether masked excerpts may go to
  your model provider.
- Days with little traffic say little: with a handful of lines a day, comparing days finds nothing.
- A fault that changes no count, speed or spread is invisible. This is a daily review, not an alarm.
- A stack trace at the start of a file, with no dated line before it, counts as unreadable.
- The `openai` backend was tried with one local and one hosted model. `mock` is an offline stand-in.

## Contributing

Anonymised samples of real log formats help most. See [CONTRIBUTING.md](CONTRIBUTING.md), the
[backlog](BACKLOG.md) and the [design](docs/design.md). Coding agents: start with [AGENTS.md](AGENTS.md).

MIT license. The benchmark data is downloaded, not included; Loghub is free for research and academic use and asks to
cite Zhu et al., "Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics", ISSRE 2023.
