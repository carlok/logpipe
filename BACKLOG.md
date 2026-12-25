# Backlog

Ordered by what would hurt first on real, large logs.

## Open

| # | Item | Why |
|---|------|-----|
| 1 | Run it day by day on a live service, and count which findings people accept | first trials on copies of real logs: masking and grouping held up after some adapting, but nobody has judged daily reports yet; nothing else here matters as much |
| 2 | Find the message inside the raw line, in more layouts | solved for the 8 tuning systems; still costs 14 points on the held-out half. Needs new sample formats, not a look at the held-out ones |
| 3 | Read one large file on several cores | reading and decompression use one core per run |
| 4 | Deliver the report (mail, chat, webhook) | today it is a file |
| 5 | Lab: reproduce a finding with synthetic data and try the remedy | the second half of the [design](docs/design.md), not started |
| 6 | A test for the worker's catch-up after downtime and its hourly retry | both work by design only |
| 7 | Traces interleaved by several threads or containers in one stream | frames are attributed to the wrong event |
| 8 | Configurable names of JSON fields | the usual names of path, method and status are built in; a service with others gets one pattern for all requests |
| 9 | Get more out of small local models | the one tried finds 5 of 8 planted faults and never the error that occurs every day. Better explained signals made no clear difference; one question per pattern may |

## Done

JSON, Docker, Kubernetes and macOS system log input. Isolated containers. Directories, rotated and gzipped logs. Time zones. About 20
time formats. Stack traces. Merging patterns that differ only by a name. Muting. A minimum level per source. Masking listed names. Explaining errors on request. A notice when logs go
silent. Any model server with OpenAI's chat API, local ones included. Loghub benchmark.

## Deliberately not doing

- Storing or searching logs. VictoriaLogs, Loki and others do that.
- Acting on servers.
- A web interface. The output is a text file.
