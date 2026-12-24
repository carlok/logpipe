# Design

What the project aims at. Steps 1, 2 and 4 exist, and part of 5 (muting); step 3 is not started.

    logs -> 1 filter -> 2 analyse -> 3 lab -> 4 report -> person decides
               ^                                              |
               +------------------- 5 memory <----------------+

1. **Filter without a model.** Mask, group into patterns, compare the last day with earlier ones. This bounds cost and
   noise, and keeps raw logs on the machine.
2. **Analyse.** A model reads the digest and returns findings: what was seen, pattern ids as evidence, likely cause,
   remedy, how to test it. Code checks the form and that the ids exist.
3. **Lab.** Reproduce the problem with synthetic data in a container, apply the remedy, show that the problem is gone. A
   finding that cannot be reproduced is labelled unproven.
4. **Report.** At most 10 ranked findings as plain text. The best remedy is often a new alert rule: next time no model is
   needed.
5. **Memory.** A rejected finding is not raised again unless it grows. After a fix, later runs check that the pattern
   is gone.

It assumes the ordinary layer is in place: uptime checks, an error tracker, a few alerts. Without an error tracker,
`--errors` adds error lines and 5xx responses to what the model sees.

## Safety

| Risk | Control |
|---|---|
| Text in a log instructs the model | no tools; the answer must fit a schema; a planted instruction is part of the tests |
| Data leaves through the answer or the network | containers without network, or with one allowed host and port; no live links in reports |
| Personal data reaches the provider | masked first, with pseudonyms keyed per installation; masking misses things |
| Production breaks | read-only access to logs, nothing else |
| Runaway cost | bounded input and output, one call per day of logs, no automatic repeat after a failure |
| A flood of junk hides a problem | new patterns cannot take every place in the digest; memory is bounded |

## Decisions

- **Patterns come from one line at a time**, so work can be split over cores and hosts, and summaries add up. Merging
  names that vary (`collapse.rs`) needs many lines and runs afterwards.
- **Statistics have a fixed size** (HyperLogLog, space saving, logarithmic buckets): approximate, but independent of
  volume.
- **A stack trace is separate from the line above it.** An undated crash may follow an unrelated line. Traces below an
  ERROR line belong to that error and are only counted, unless errors are included.
- **The change filter decides what the model may see.** This is the main weakness: a fault that changes no number is
  invisible.

## Does it help?

Plant faults in synthetic logs and count what is found; check that clean weeks stay quiet; on real logs, track the share
of findings that people accept. If most are noise after a month, turn it off.
