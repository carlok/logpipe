# Backlog

Ordered by what would hurt first on real, large logs.

## Open

| # | Item | Why |
|---|------|-----|
| 1 | Try it on real logs from different services | everything so far is synthetic or a public sample; nothing else here matters as much |
| 2 | Find the message inside the raw line, in more layouts | solved for the 8 tuning systems; still costs 14 points on the held-out half. Needs new sample formats, not a look at the held-out ones |
| 3 | Read one large file on several cores | reading and decompression use one core per run |
| 4 | Deliver the report (mail, chat, webhook) | today it is a file |
| 5 | Lab: reproduce a finding with synthetic data and try the remedy | the second half of the [design](docs/design.md), not started |
| 6 | A test for the worker's catch-up after downtime and its hourly retry | both work by design only |
| 7 | Traces interleaved by several threads or containers in one stream | frames are attributed to the wrong event |
| 8 | Mask given words | a person or a computer named in free text is not masked; a list of known names would catch most of it |
| 9 | Get more out of small local models | the one tried finds about half of what Claude finds; shorter instructions or one question per pattern may help |

## Done

JSON, Docker, Kubernetes and macOS system log input. Isolated containers. Directories, rotated and gzipped logs. Time zones. About 20
time formats. Stack traces. Merging patterns that differ only by a name. Muting. Explaining errors on request. A notice when logs go
silent. Any model server with OpenAI's chat API, local ones included. Loghub benchmark.

## Deliberately not doing

- Storing or searching logs. VictoriaLogs, Loki and others do that.
- Acting on servers.
- A web interface. The output is a text file.
