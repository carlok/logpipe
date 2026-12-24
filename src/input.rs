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

/// `-` is standard input, filed under `stdin_source`; a file is filed under its name up to the first dot or dash.
pub fn open(path: &Path, stdin_source: &str, errors: bool) -> Result<Input, String> {
    if path == Path::new("-") {
        return Ok(Input { origin: Origin { source: stdin_source.to_string(), today: day_of(SystemTime::now()), errors }, reader: Box::new(BufReader::new(io::stdin())) });
    }
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let source = name.split(['.', '-']).next().filter(|s| !s.is_empty()).unwrap_or("log").to_string();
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
    fn log_names() {
        for yes in ["a.log", "a.log.1", "a.log.2.gz", "a.log-20261224", "a.log-20261224.gz", "a.json", "a.ndjson.gz"] {
            assert!(is_log(yes), "{yes}");
        }
        for no in ["a.txt", "a.log.bak", ".a.log", "a.gz", "log", "a.log.", "a-1"] {
            assert!(!is_log(no), "{no}");
        }
    }
}
