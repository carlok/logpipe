//! logpipe: reduce logs to what changed, then ask a model what a person should look at.

mod analyst;
mod bench;
mod collapse;
mod diff;
mod header;
mod input;
mod json;
mod mask;
mod openai;
mod parse;
mod scan;
mod stats;
mod synth;
mod trace;

use clap::{Args, Parser, Subcommand};
use mask::Masker;
use serde::de::DeserializeOwned;
use stats::{FORMAT, Summary};
use analyst::Backend;
use clap::builder::{PossibleValue, PossibleValuesParser};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};
use header::date;

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct ScanOptions {
    /// Name for the lines read from standard input
    #[arg(long, default_value = "stdin")]
    source: String,
    /// File holding the pseudonym secret, created if missing. Without it (or LOGPIPE_KEY) each run uses a new one
    #[arg(long)]
    key_file: Option<PathBuf>,
    /// File with names of people and computers to mask, one a line, in any case and spelling (Anna Rossi, anna.rossi)
    #[arg(long, value_name = "FILE")]
    names: Option<PathBuf>,
    /// Worker threads (default: one per core)
    #[arg(long)]
    threads: Option<usize>,
    /// Leave out this day and later ones (YYYY-MM-DD, or "today" in UTC): a day in progress looks like a collapse
    #[arg(long)]
    before: Option<String>,
    /// In directories, read only files written during the last DAYS days
    #[arg(long, value_name = "DAYS")]
    modified_within: Option<u64>,
    /// Explain errors and 5xx responses too, instead of only counting them: for services without an error tracker
    #[arg(long)]
    errors: bool,
}

#[derive(Args)]
struct ModelOptions {
    /// "claude" runs the claude command; "openai" asks any server with OpenAI's chat API, local ones included;
    /// "mock" is an offline stand-in
    #[arg(long, default_value = "claude", value_parser = PossibleValuesParser::new([
        PossibleValue::new("claude"), PossibleValue::new("openai"), PossibleValue::new("mock").alias("mock-deepseek")]))]
    backend: String,
    /// Model name (default for claude: sonnet; required for openai)
    #[arg(long)]
    model: Option<String>,
    /// Address of the openai server, such as http://localhost:11434/v1 (or LOGPIPE_URL). A key goes in LOGPIPE_API_KEY
    #[arg(long)]
    url: Option<String>,
    /// Largest prompt in kilobytes; about 3 bytes are a token. Less important patterns are left out to fit
    #[arg(long, default_value_t = analyst::MAX_PROMPT_KB)]
    max_prompt_kb: usize,
}

#[derive(Subcommand)]
enum Command {
    /// Mask and summarise log files and directories (gzip and rotated files included), or standard input with "-"
    Scan {
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Write one summary per day into this directory instead of printing
        #[arg(long)]
        by_day: Option<PathBuf>,
        #[command(flatten)]
        options: ScanOptions,
    },
    /// Merge summaries and print what changed on the last day
    Diff {
        #[arg(required = true)]
        summaries: Vec<PathBuf>,
        #[arg(long)]
        before: Option<String>,
        /// File with patterns to leave out, one a line, as the report prints them
        #[arg(long)]
        mute: Option<PathBuf>,
        /// Leave out what is less serious than LEVEL: "WARNING" for all logs, "engine=WARNING" for one, several with commas.
        /// Errors, requests and stack traces stay
        #[arg(long, value_name = "[SOURCE=]LEVEL", value_delimiter = ',')]
        min_level: Vec<String>,
    },
    /// Ask the model about a digest ("-" for standard input) and print the report
    Analyze {
        digest: PathBuf,
        /// Also save the checked answer as JSON
        #[arg(long)]
        json: Option<PathBuf>,
        #[command(flatten)]
        model: ModelOptions,
    },
    /// scan, diff and analyze a directory of log files (.log, .jsonl, .ndjson, .json)
    Run {
        logs: PathBuf,
        out: PathBuf,
        /// Leave out what is less serious than LEVEL: "WARNING" for all logs, "engine=WARNING" for one, several with commas.
        /// Errors, requests and stack traces stay
        #[arg(long, value_name = "[SOURCE=]LEVEL", value_delimiter = ',')]
        min_level: Vec<String>,
        #[command(flatten)]
        scan: ScanOptions,
        #[command(flatten)]
        model: ModelOptions,
    },
    /// Write synthetic logs
    Synth {
        out: PathBuf,
        #[arg(long, default_value_t = 1)]
        seed: u64,
        /// No planted faults
        #[arg(long)]
        clean: bool,
        /// Multiply the volume (1 is about 40,000 lines)
        #[arg(long, default_value_t = 1)]
        scale: u32,
        /// Write JSON lines instead of text
        #[arg(long)]
        json: bool,
        /// Also plant faults that only "scan --errors" can show
        #[arg(long)]
        errors: bool,
    },
    /// Score reading and grouping on Loghub's labelled samples (see bench/run.sh)
    Bench {
        dir: PathBuf,
        /// Show the largest mistakes for one of the tuning systems
        #[arg(long)]
        explain: Option<String>,
    },
    /// Compare a report on synthetic logs with what was planted
    Score { truth: PathBuf, report: PathBuf, digest: PathBuf },
}

type Result<T> = std::result::Result<T, String>;

fn named<T>(path: &Path, result: io::Result<T>) -> Result<T> {
    result.map_err(|e| format!("{}: {e}", path.display()))
}

fn read(path: &Path) -> Result<String> {
    if path == Path::new("-") {
        let mut text = String::new();
        named(path, io::stdin().read_to_string(&mut text))?;
        return Ok(text);
    }
    named(path, fs::read_to_string(path))
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    serde_json::from_str(&read(path)?).map_err(|e| format!("{}: {e}", path.display()))
}

fn json<T: serde::Serialize>(value: &T) -> Result<String> {
    serde_json::to_string(value).map_err(|e| e.to_string())
}

/// Files that only their owner can read: they hold masked log lines.
fn write_private(path: &Path, text: &str) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = named(path, fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path))?;
    named(path, file.write_all(text.as_bytes()))
}

fn random() -> Result<Vec<u8>> {
    let mut bytes = vec![0; 32];
    let device = Path::new("/dev/urandom");
    named(device, fs::File::open(device).and_then(|mut f| f.read_exact(&mut bytes)))?;
    Ok(bytes)
}

fn masker(key_file: Option<&Path>) -> Result<Masker> {
    if let Some(path) = key_file {
        if !path.exists() {
            let hex: String = random()?.iter().map(|b| format!("{b:02x}")).collect();
            write_private(path, &hex)?;
        }
        let secret = read(path)?;
        if secret.trim().len() < 16 {
            return Err(format!("{}: the key is empty or too short; delete the file to get a new one", path.display()));
        }
        return Ok(Masker::new(secret.trim().as_bytes()));
    }
    match std::env::var("LOGPIPE_KEY") {
        Ok(secret) if !secret.is_empty() => Ok(Masker::new(secret.as_bytes())),
        _ => Ok(Masker::new(&random()?)),
    }
}

fn cutoff(before: Option<&str>) -> Option<String> {
    match before {
        Some("today") => {
            let seconds = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
            Some(date((seconds / 86_400) as i64))
        }
        other => other.map(String::from),
    }
}

fn scan_files(files: &[PathBuf], options: &ScanOptions) -> Result<Summary> {
    let mut masker = masker(options.key_file.as_deref())?;
    if let Some(path) = &options.names {
        let list = read(path)?;
        let names = list.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#'));
        masker = masker.with_names(names).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    let mut inputs = input::files(files, options.modified_within)?
        .iter()
        .map(|path| input::open(path, &options.source, options.errors))
        .collect::<Result<Vec<_>>>()?;
    for input in &mut inputs {
        input.origin.source = masker.listed(&input.origin.source).into_owned(); // it comes from the file's name
    }
    let threads = options.threads.unwrap_or_else(|| std::thread::available_parallelism().map_or(1, usize::from));
    let mut summary = scan::scan(inputs, &masker, threads).map_err(|e| e.to_string())?;
    if options.errors {
        summary.error_days = summary.days().into_iter().map(String::from).collect();
    }
    if let Some(cutoff) = cutoff(options.before.as_deref()) {
        summary.retain_days(|day| day < cutoff.as_str());
    }
    Ok(summary)
}

/// A day's file is replaced only by a summary with at least as many lines, so a rotated, partial log cannot shrink it.
fn write_by_day(summary: &Summary, dir: &Path) -> Result<()> {
    named(dir, fs::create_dir_all(dir))?;
    let lines = |s: &Summary| s.patterns.values().flat_map(|d| d.values()).map(|p| p.n).sum::<u64>();
    let newest = summary.days().pop_last();
    for day in summary.days() {
        let mut one = summary.clone();
        one.retain_days(|d| d == day);
        if Some(day) != newest {
            one.unparsed = 0; // unreadable lines have no date: file them once, under the newest day
        }
        let path = dir.join(format!("{day}.json"));
        if path.exists() {
            let old = read_json::<Summary>(&path)?;
            if old.format == one.format && lines(&old) > lines(&one) {
                continue;
            }
        }
        write_private(&path, &json(&one)?)?;
    }
    Ok(())
}

fn muted(path: Option<&Path>) -> Result<BTreeSet<String>> {
    let Some(path) = path.filter(|p| p.exists()) else { return Ok(BTreeSet::new()) };
    let bare = |line: &str| {
        // "P008: mail ..." as copied from a report
        let line = line.trim();
        let id = |s: &str| s.len() > 1 && s.starts_with('P') && s[1..].bytes().all(|b| b.is_ascii_digit());
        line.split_once(": ").filter(|(start, _)| id(start)).map_or(line, |(_, rest)| rest).to_string()
    };
    Ok(read(path)?.lines().map(bare).filter(|l| !l.is_empty() && !l.starts_with('#')).collect())
}

fn compare(summary: &Summary, mute: &BTreeSet<String>, levels: &diff::MinLevels) -> Result<diff::Digest> {
    for source in levels.unknown(summary) {
        eprintln!("warning: minimum level: no log is named {source}; use the first word of its patterns");
    }
    diff::digest(summary, mute, levels).ok_or_else(|| "nothing to compare: no readable log lines".into())
}

fn merged(summaries: &[PathBuf], before: Option<&str>, mute: Option<&Path>, levels: &diff::MinLevels) -> Result<diff::Digest> {
    let mut total = Summary::default();
    let mut older = 0;
    for path in summaries {
        let summary: Summary = read_json(path)?;
        if summary.format == FORMAT {
            total.merge(summary);
        } else {
            older += 1;
        }
    }
    if older == summaries.len() {
        return Err("all summaries were made by an older version of logpipe: scan the logs again".into());
    }
    if total.keys.len() > 1 {
        eprintln!("warning: summaries were made with different keys; pseudonyms do not match between them (use --key-file)");
    }
    if let Some(cutoff) = cutoff(before) {
        total.retain_days(|day| day < cutoff.as_str());
    }
    total.collapse();
    let digest = compare(&total, &muted(mute)?, levels)?;
    Ok(diff::Digest { older_summaries: (older > 0).then_some(older), ..digest })
}

fn backend(options: &ModelOptions) -> Result<Backend> {
    let from_env = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    Ok(match options.backend.as_str() {
        "openai" => {
            let url = options.url.clone().or_else(|| from_env("LOGPIPE_URL")).ok_or("--backend openai needs --url or LOGPIPE_URL")?;
            let model = options.model.clone().ok_or("--backend openai needs --model")?;
            Backend::OpenAi { server: openai::Server::new(&url, from_env("LOGPIPE_API_KEY"))?, model }
        }
        "claude" => Backend::Claude { model: options.model.clone().unwrap_or_else(|| "sonnet".into()) },
        _ => Backend::Mock,
    })
}

fn analyze(mut digest: diff::Digest, model: &ModelOptions, save: Option<&Path>) -> Result<String> {
    let backend = backend(model)?;
    analyst::fit(&mut digest, model.max_prompt_kb);
    let digest = &digest;
    let analysis = analyst::analyze(digest, &backend, model.max_prompt_kb)?;
    if let Some(path) = save {
        write_private(path, &json(&analysis)?)?;
    }
    let mut text = analyst::render(&analysis, digest);
    if let Some(cost) = analysis.cost_usd {
        text += &format!("Model cost reported by claude: ${cost:.4}\n");
    }
    Ok(text)
}

fn execute(command: Command) -> Result<String> {
    match command {
        Command::Scan { files, by_day, options } => {
            let summary = scan_files(&files, &options)?;
            match by_day {
                Some(dir) => write_by_day(&summary, &dir).map(|()| String::new()),
                None => json(&summary),
            }
        }
        Command::Diff { summaries, before, mute, min_level } => {
            json(&merged(&summaries, before.as_deref(), mute.as_deref(), &diff::MinLevels::new(&min_level)?)?)
        }
        Command::Analyze { digest, json: save, model } => analyze(read_json(&digest)?, &model, save.as_deref()),
        Command::Run { logs, out, min_level, scan, model } => {
            let levels = diff::MinLevels::new(&min_level)?;
            let files = input::files(std::slice::from_ref(&logs), scan.modified_within)?;
            if files.is_empty() {
                return Err(format!("no log files (.log, .jsonl, .ndjson, .json) in {}", logs.display()));
            }
            named(&out, fs::create_dir_all(&out))?;
            let digest = compare(&scan_files(&files, &scan)?, &BTreeSet::new(), &levels)?;
            write_private(&out.join("digest.json"), &json(&digest)?)?;
            let text = analyze(digest, &model, Some(&out.join("report.json")))?;
            write_private(&out.join("report.txt"), &text)?;
            Ok(text)
        }
        Command::Synth { out, seed, clean, scale, json, errors } => {
            named(&out, synth::generate(&out, seed, &synth::Options { faults: !clean, scale: scale.max(1), json, errors })).map(|()| String::new())
        }
        Command::Bench { dir, explain } => bench::run(&dir, explain.as_deref()),
        Command::Score { truth, report, digest } => {
            #[derive(serde::Deserialize)]
            struct Saved {
                report: analyst::Report,
            }
            let saved: Saved = read_json(&report)?;
            json(&synth::score(&saved.report, &read_json(&truth)?, &read_json(&digest)?)?)
        }
    }
}

fn main() -> ExitCode {
    let printed = execute(Cli::parse().command).and_then(|text| {
        match io::stdout().write_all(text.as_bytes()) {
            // `logpipe ... | head` closes the pipe early; that is not a failure
            Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(e.to_string()),
            _ => Ok(()),
        }
    });
    match printed {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("logpipe: {message}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_from_day_numbers() {
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(11_016), "2000-02-29");
        assert_eq!(date(20_811), "2026-12-24");
        assert_eq!(cutoff(Some("today")).unwrap().len(), 10);
        assert_eq!(cutoff(Some("2026-01-02")).unwrap(), "2026-01-02");
    }
}
