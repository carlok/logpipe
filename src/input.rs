//! Which files to read, and how: directories, rotated names, gzip.

use crate::header::from_seconds;
use crate::parse::Origin;
use crate::scan::Input;
use flate2::read::MultiGzDecoder;
use std::fs;
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const BUFFER: usize = 1 << 16;
const EXTENSIONS: [&str; 4] = [".log", ".jsonl", ".ndjson", ".json"];

/// `app.log`, `app.jsonl`, and their rotations `app.log.1`, `app.log.2.gz`, `app.log-20261224.gz`.
fn is_log(name: &str) -> bool {
    let name = name.strip_suffix(".gz").unwrap_or(name);
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let name = match name.rsplit_once(['.', '-']) {
        Some((rest, number)) if digits(number) => rest,
        _ => name,
    };
    !name.starts_with('.') && EXTENSIONS.iter().any(|e| name.ends_with(e))
}

/// `-7f9c6d5b8-x2x4z`, which Kubernetes adds to a pod's name. It uses no vowels, so words are safe.
fn without_pod(name: &str) -> Option<&str> {
    let random = |s: &str| s.bytes().all(|b| b"bcdfghjklmnpqrstvwxz2456789".contains(&b));
    let (rest, pod) = name.rsplit_once('-')?;
    let (rest, set) = rest.rsplit_once('-')?;
    (pod.len() == 5 && random(pod) && (6..=10).contains(&set.len()) && random(set)).then_some(rest)
}

/// Drops, from the end, what differs between the files of one source: extension, date, rotation, replica, pod.
fn without_endings(mut name: &str) -> &str {
    let numbered = |name| {
        let (rest, number): (&str, &str) = str::rsplit_once(name, ['.', '-', '_'])?;
        (!number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())).then_some(rest)
    };
    while let Some(rest) =
        EXTENSIONS.iter().find_map(|e| name.strip_suffix(e)).or_else(|| numbered(name)).or_else(|| without_pod(name))
    {
        name = rest;
    }
    name
}

/// The name that a file's patterns are filed under. It is one word: patterns are split at spaces.
fn source_of(file: &str) -> String {
    let file = file.strip_suffix(".gz").unwrap_or(file);
    let named = |s: &&str| s.contains(char::is_alphabetic);
    let parts = without_endings(file).split('_').map(|part| Some(without_endings(part)).filter(named).unwrap_or(part));
    let source = parts.collect::<Vec<_>>().join("_");
    // a file named after nothing but its date
    let source = if named(&source.as_str()) { source } else { file.split('.').next().unwrap_or_default().to_string() };
    if source.contains(char::is_alphanumeric) { source.split_whitespace().collect::<Vec<_>>().join("_") } else { "log".into() }
}

/// Log files under a directory. Links to directories are not followed: they can loop.
fn walk(dir: &Path, since: Option<SystemTime>, found: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            walk(&path, since, found)?;
        } else if entry.file_name().to_str().is_some_and(is_log) {
            let meta = fs::metadata(&path)?;
            if meta.is_file() && since.is_none_or(|since| meta.modified().is_ok_and(|m| m >= since)) {
                found.push(path);
            }
        }
    }
    Ok(())
}

/// Files named directly are always taken; `modified_within` (days) applies to what a directory holds.
pub fn files(paths: &[PathBuf], modified_within: Option<u64>) -> Result<Vec<PathBuf>, String> {
    let since = modified_within.map(|days| {
        let age = Duration::from_secs(days.saturating_mul(86_400));
        SystemTime::now().checked_sub(age).unwrap_or(SystemTime::UNIX_EPOCH)
    });
    let mut all = Vec::new();
    for path in paths {
        if path.is_dir() {
            let mut found = Vec::new();
            walk(path, since, &mut found).map_err(|e| format!("{}: {e}", path.display()))?;
            found.sort();
            all.append(&mut found);
        } else {
            all.push(path.clone());
        }
    }
    Ok(all)
}

/// Read errors carry the file name: "corrupt deflate stream" alone helps nobody.
struct Named<R> {
    path: PathBuf,
    inner: R,
}

impl<R: Read> Read for Named<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", self.path.display())))
    }
}

fn day_of(time: SystemTime) -> String {
    let seconds = time.duration_since(SystemTime::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    from_seconds(seconds as i64).map_or_else(String::new, |stamp| stamp.day)
}

/// `-` is standard input, filed under `stdin_source`; a file is filed under its name, see `source_of`.
pub fn open(path: &Path, stdin_source: &str, errors: bool) -> Result<Input, String> {
    if path == Path::new("-") {
        return Ok(Input { origin: Origin { source: stdin_source.to_string(), today: day_of(SystemTime::now()), errors }, reader: Box::new(BufReader::new(io::stdin())) });
    }
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let source = source_of(&name);
    let file = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let today = day_of(file.metadata().and_then(|m| m.modified()).unwrap_or_else(|_| SystemTime::now()));
    let file: Box<dyn Read> = if name.ends_with(".gz") { Box::new(MultiGzDecoder::new(file)) } else { Box::new(file) };
    let reader: Box<dyn BufRead> = Box::new(BufReader::with_capacity(BUFFER, Named { path: path.to_path_buf(), inner: file }));
    Ok(Input { origin: Origin { source, today, errors }, reader })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_source_is_the_file_name_without_what_changes() {
        for (name, source) in [
            ("app.log", "app"), ("app.log.2.gz", "app"), ("app.log-20261224.gz", "app"), ("app-2026-12-24.log", "app"),
            ("app.2026-12-24.log", "app"), ("app_20261224.json", "app"), ("app.log.2026-12-24", "app"),
            ("my-first.log", "my-first"), ("my-second.log", "my-second"), ("api.beta.jsonl", "api.beta"), ("syslog", "syslog"),
            ("order_worker.log", "order_worker"), ("My App.log", "My_App"),
            // replicas of one service belong together
            ("web-1.log", "web"), ("web-2.log", "web"), ("db-0", "db"),
            ("api-7f9c6d5b8-x2x4z.log", "api"), ("api-7f9c6d5b8-x2x4z_prod_api-0.log", "api_prod_api"),
            // ordinary words are not pod names
            ("web-http2.log", "web-http2"), ("my-background-tasks.log", "my-background-tasks"), ("log-v2.log", "log-v2"),
            // something is always left
            (".log", "log"), ("2026-12-24.log", "2026-12-24"), ("", "log"), ("-", "log"),
        ] {
            assert_eq!(source_of(name), source, "{name}");
        }
    }

    #[test]
    fn log_names() {
        for yes in ["a.log", "a.log.1", "a.log.2.gz", "a.log-20261224", "a.log-20261224.gz", "a.json", "a.ndjson.gz"] {
            assert!(is_log(yes), "{yes}");
        }
        for no in ["a.txt", "a.log.bak", ".a.log", "a.gz", "log", "a.log.", "a-1"] {
            assert!(!is_log(no), "{no}");
        }
    }
}
