//! Streams logs through masking and parsing on every core.

use crate::json;
use crate::mask::Masker;
use crate::header::{Stamp, stamp};
use crate::parse::{Event, Origin, Parsed, parse};
use crate::stats::{FORMAT, Summary};
use crate::trace::{Builder, Found};
use std::io::{self, BufRead, Read};
use std::sync::mpsc::{Receiver, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread;

const CHUNK: u64 = 1 << 20;
const LINE_LIMIT: u64 = 1 << 16;
/// How far past its size a chunk may grow to hold the end of a stack trace
const MAX_TRACE: usize = 1 << 17;
const PARSE_LIMIT: usize = 8 << 10;
const JSON_LIMIT: usize = 64 << 10; // a cut object cannot be read at all

/// One source of lines, with the name its patterns are filed under.
pub struct Input {
    pub origin: Origin,
    pub reader: Box<dyn BufRead>,
}

/// About a megabyte of whole lines, ending where the next event starts: a stack trace is not split.
/// `carry` is the line that was read too far. A longer "line" than the limit is cut.
fn next_chunk(mut reader: &mut Box<dyn BufRead>, carry: &mut Vec<u8>, starts: impl Fn(&[u8]) -> bool) -> io::Result<Vec<u8>> {
    // sized once: a growing buffer would double
    let mut chunk = Vec::with_capacity(CHUNK as usize + MAX_TRACE);
    chunk.append(carry);
    (&mut reader).take(CHUNK).read_to_end(&mut chunk)?;
    if (chunk.len() as u64) < CHUNK {
        return Ok(chunk); // the end of the input
    }
    if !chunk.ends_with(b"\n") {
        (&mut reader).take(LINE_LIMIT).read_until(b'\n', &mut chunk)?;
    }
    let enough = chunk.len() + MAX_TRACE;
    while chunk.len() < enough {
        let mut line = Vec::new();
        if (&mut reader).take(LINE_LIMIT).read_until(b'\n', &mut line)? == 0 {
            break;
        }
        if starts(&line) {
            *carry = line;
            break;
        }
        chunk.extend(line);
    }
    Ok(chunk)
}

/// `<time> stdout F <text>`, as Kubernetes keeps container output: the time and the text.
fn kubernetes<'a>(origin: &Origin, line: &'a str) -> Option<(Stamp, &'a str)> {
    let at = line.find(" std").filter(|&at| at < 40)?;
    let rest = &line[at + 1..];
    let text = ["stdout F", "stderr F", "stdout P", "stderr P"].iter().find_map(|tag| rest.strip_prefix(tag))?;
    let text = if text.is_empty() { text } else { text.strip_prefix(' ')? };
    let (stamp, length) = stamp(&line[..at], &origin.today)?;
    (length == at).then_some((stamp, text))
}

fn read(origin: &Origin, raw: &[u8], masker: &Masker) -> Option<(Parsed, String)> {
    let is_json = raw.first() == Some(&b'{');
    let raw = &raw[..raw.len().min(if is_json { JSON_LIMIT } else { PARSE_LIMIT })];
    let text = String::from_utf8_lossy(raw);
    let text = text.trim_end();
    if text.is_empty() {
        return None;
    }
    // JSON is masked field by field inside: the text rules alone would miss `"password": "x"`
    Some(if is_json {
        json::parse(origin, text, masker)
    } else if let Some((stamp, inner)) = kubernetes(origin, text) {
        json::wrapped(origin, inner, stamp.day, stamp.time, masker)
    } else {
        let line = masker.line(text).into_owned();
        (parse(origin, &line), line)
    })
}

/// The event that undated lines belong to.
struct Before {
    day: String,
    time: String,
    error: bool,
    line: String,
}

/// Follows one stretch of a file line by line.
struct Follower<'a> {
    summary: &'a mut Summary,
    origin: &'a Origin,
    /// The day of the last dated line
    day: String,
    traces: Builder,
    before: Option<Before>,
    /// The time of the trace being read, where its lines have one
    stamp: Option<(String, String)>,
    /// A line that is an event unless a stack trace follows, and the text to name the trace after
    held: Option<(Event, String, String)>,
}

impl Follower<'_> {
    fn found(&mut self, found: Option<Found>) {
        let Some(found) = found else { return };
        let before = self.before.as_ref();
        let error = before.filter(|b| b.error && self.stamp.as_ref().is_none_or(|(day, _)| *day == b.day));
        if error.is_some() {
            return; // the error is counted already
        }
        let at = self.stamp.clone().or_else(|| before.map(|b| (b.day.clone(), b.time.clone())));
        let Some((day, time)) = at else {
            self.summary.unparsed += found.lines;
            return;
        };
        let line = before.map_or("", |b| b.line.as_str());
        let title = found.title(line);
        let sample = if line.is_empty() { found.headline } else { format!("{}; after: {line}", found.headline) };
        self.trace(day, time, &title, &sample);
    }

    fn trace(&mut self, day: String, time: String, title: &str, sample: &str) {
        let pattern = format!("{} EXCEPTION {title}", self.origin.source);
        self.summary.add(&Event { day, time, pattern, ..Event::default() }, sample);
    }

    /// Ends the trace being read and lets go of the line held back.
    fn finish(&mut self) {
        let (found, loose) = self.traces.finish();
        self.found(found);
        self.summary.unparsed += loose;
        self.stamp = None;
        if let Some((event, line, _)) = self.held.take() {
            self.event(event, line);
        }
    }

    fn event(&mut self, mut event: Event, line: String) {
        self.summary.add(&event, &line);
        if let Some((title, headline)) = event.trace.take() {
            self.trace(event.day.clone(), event.time.clone(), &title, &headline);
        }
        self.before = Some(Before { day: event.day, time: event.time, error: false, line });
    }

    fn feed(&mut self, line: &str) {
        let found = self.traces.feed(line);
        self.found(found);
    }

    fn take(&mut self, parsed: Parsed, line: String) {
        if let Parsed::Event(Event { day, .. }) | Parsed::Known(day) = &parsed
            && *day != self.day
        {
            self.summary.saw(&self.origin.source, day);
            self.day.clone_from(day);
        }
        match parsed {
            // a broken JSON object: never part of a trace, and not safe to keep
            Parsed::Unreadable if line.is_empty() => {
                self.finish();
                self.summary.unparsed += 1;
            }
            Parsed::Unreadable => {
                if self.held.is_some() {
                    if self.traces.wants(&line) {
                        self.name_after_held();
                    } else {
                        self.finish();
                    }
                }
                self.feed(&line);
            }
            Parsed::Known(day) => {
                self.finish();
                *self.summary.already_reported.entry(day.clone()).or_default() += 1;
                self.before = Some(Before { day, time: String::new(), error: true, line });
            }
            Parsed::Event(mut event) => {
                let bare = event.bare.take();
                if let Some(bare) = &bare
                    && self.traces.wants(bare)
                {
                    self.name_after_held();
                    self.feed(bare);
                    if self.stamp.is_none() || !self.traces.is_open() {
                        self.stamp = Some((event.day, event.time));
                    }
                    return;
                }
                self.finish();
                match bare {
                    Some(bare) if self.traces.names(&bare) => self.held = Some((event, line, bare)),
                    _ => self.event(event, line),
                }
            }
        }
    }

    /// The line held back turns out to name the exception of the trace that starts now.
    fn name_after_held(&mut self) {
        if let Some((event, _, bare)) = self.held.take() {
            self.feed(&bare);
            self.stamp = Some((event.day, event.time));
        }
    }
}

type Job = (Arc<Origin>, Vec<u8>);

fn work(jobs: &Mutex<Receiver<Job>>, masker: &Masker) -> Summary {
    let mut summary = Summary::default();
    loop {
        // the lock is released before the chunk is processed
        let job = jobs.lock().expect("no worker panics while holding the lock").recv();
        let Ok((origin, chunk)) = job else { return summary };
        let body = chunk.strip_suffix(b"\n").unwrap_or(&chunk);
        let mut follower =
            Follower { summary: &mut summary, origin: &origin, day: String::new(), traces: Builder::default(), before: None, stamp: None, held: None };
        for raw in body.split(|&b| b == b'\n') {
            if let Some((parsed, line)) = read(&origin, raw, masker) {
                follower.take(parsed, line);
            }
        }
        follower.finish();
    }
}

pub fn scan(inputs: Vec<Input>, masker: &Masker, threads: usize) -> io::Result<Summary> {
    let threads = threads.max(1);
    let (send, receive) = sync_channel::<Job>(threads * 2); // bounded: reading waits for the workers
    let jobs = Mutex::new(receive);
    let mut summary = thread::scope(|scope| -> io::Result<Summary> {
        let workers: Vec<_> = (0..threads).map(|_| scope.spawn(|| work(&jobs, masker))).collect();
        let fed = inputs.into_iter().try_for_each(|mut input| -> io::Result<()> {
            let origin = Arc::new(input.origin);
            let mut carry = Vec::new();
            let starts = |raw: &[u8]| match read(&origin, raw, masker) {
                Some((Parsed::Event(Event { bare: Some(bare), .. }), _)) => !Builder::default().belongs(&bare),
                Some((Parsed::Unreadable, _)) | None => false,
                Some(_) => true,
            };
            loop {
                let chunk = next_chunk(&mut input.reader, &mut carry, starts)?;
                if chunk.is_empty() {
                    return Ok(());
                }
                send.send((origin.clone(), chunk)).expect("workers outlive the sender");
            }
        });
        drop(send);
        let mut total = Summary::default();
        for worker in workers {
            total.merge(worker.join().expect("worker panicked"));
        }
        fed.map(|()| total)
    })?;
    summary.collapse();
    summary.prune();
    summary.keys.insert(masker.fingerprint());
    summary.format = FORMAT;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin() -> Origin {
        Origin { source: "app".into(), today: "2026-12-24".into(), errors: false }
    }

    fn input(text: &str) -> Input {
        Input { origin: origin(), reader: Box::new(io::Cursor::new(text.as_bytes().to_vec())) }
    }

    #[test]
    fn every_line_is_counted_once_across_chunks_and_threads() {
        let line = "2026-12-01T10:00:00Z INFO padding padding padding padding padding padding\n";
        let n = 3 * CHUNK as usize / line.len();
        let text = line.repeat(n) + "\r\n\njunk";
        let summary = scan(vec![input(&text)], &Masker::new(b"k"), 4).unwrap();
        let total: u64 = summary.patterns.values().flat_map(|d| d.values()).map(|s| s.n).sum();
        assert_eq!((total, summary.unparsed), (n as u64, 1));
    }

    #[test]
    fn a_read_error_is_reported() {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("disk gone"))
            }
        }
        let broken = Input { origin: origin(), reader: Box::new(io::BufReader::new(Broken)) };
        assert!(scan(vec![broken], &Masker::new(b"k"), 2).is_err());
    }
}
