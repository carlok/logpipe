//! Compares the last day with the days before it and keeps what differs.

use crate::header::{is_error, level, rank};
use crate::parse::web_status;
use crate::stats::{PatternDay, Summary};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The model sees at most this many patterns, however large the logs were.
const MAX_CHANGED: usize = 30;
const MAX_UNCHANGED: usize = 50;
/// New patterns are the ones a stranger can produce at will, so they cannot take every place.
const MAX_NEW: usize = 15;
/// For how many days a pattern, or a source, is called new
const NEW_DAYS: usize = 3;
/// Places kept for steady errors, which are rare next to ordinary lines
const MAX_STEADY_ERRORS: usize = 25;
/// A smaller difference is noise, whatever its share: 1 ms more is 100% more of 1 ms.
const MIN_SLOWER_SECONDS: f64 = 0.010;

#[derive(Serialize, Deserialize, Debug)]
pub struct Entry {
    pub id: String,
    pub pattern: String,
    pub today: u64,
    pub usual: u64,
    /// Earlier days this pattern can be compared with, where that is not all of them
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days_compared: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signals: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub daily_count: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub daily_p95_seconds: Vec<Option<f64>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub distinct: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub top_values: BTreeMap<String, (String, f64)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub samples: Vec<String>,
}

/// A log that was not there before. All its patterns are new, which says nothing about them.
#[derive(Serialize, Deserialize, Debug)]
pub struct NewSource {
    pub source: String,
    pub since: String,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Digest {
    pub day: String,
    pub days_of_history: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub new_sources: Vec<NewSource>,
    pub changed: Vec<Entry>,
    pub unchanged: Vec<Entry>,
    pub patterns_left_out: usize,
    #[serde(default)]
    pub muted: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub below_level: Option<usize>,
    /// Summaries that could not be compared because their patterns have other names
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub older_summaries: Option<usize>,
    #[serde(default)]
    pub errors_included: bool,
    pub already_reported: u64,
    pub unparsed_lines: u64,
}

/// Day of the week from `YYYY-MM-DD` (Sakamoto's method), 0 = Sunday.
fn weekday(day: &str) -> Option<u32> {
    let mut parts = day.split('-').map(|p| p.parse::<u32>().ok());
    let (mut y, m, d) = (parts.next()??, parts.next()??, parts.next()??);
    let offset = [0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4].get(m.checked_sub(1)? as usize)?;
    y = y.checked_sub(u32::from(m < 3))?;
    Some((y + y / 4 - y / 100 + y / 400 + offset + d) % 7)
}

fn weekend(day: &str) -> bool {
    matches!(weekday(day), Some(0 | 6))
}

/// Errors, 5xx responses and stack traces: what a scan without errors leaves out, wholly or in part.
pub fn about_errors(pattern: &str) -> bool {
    if let Some(status) = web_status(pattern) {
        return status.starts_with('5');
    }
    let second = pattern.split(' ').nth(1).unwrap_or("");
    is_error(second) || second == "EXCEPTION"
}

fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(f64::total_cmp);
    match values.len() {
        0 => 0.0,
        n if n % 2 == 1 => values[n / 2],
        n => (values[n / 2 - 1] + values[n / 2]) / 2.0,
    }
}

fn share(stats: &PatternDay, field: &str) -> Option<(String, f64)> {
    let (value, count) = stats.fields.get(field)?.top.first()?;
    Some((value.to_string(), (count as f64 / stats.n as f64 * 100.0).round() / 100.0))
}

fn signals(by_day: &BTreeMap<String, PatternDay>, days: &[&str]) -> Vec<String> {
    let Some((&today, past)) = days.split_last() else { return vec![] };
    // weekends are compared with weekends; with no such day yet, with whatever there is
    let mut base: Vec<&str> = past.iter().copied().filter(|d| weekend(d) == weekend(today)).collect();
    let same_kind = !base.is_empty();
    if !same_kind {
        base = past.to_vec();
    }
    if base.is_empty() {
        return vec![];
    }
    let empty = PatternDay::default();
    let now = by_day.get(today).unwrap_or(&empty);
    let n = now.n as f64;
    let counts: Vec<f64> = base.iter().map(|d| by_day.get(*d).map_or(0.0, |s| s.n as f64)).collect();
    let mean = counts.iter().sum::<f64>() / counts.len() as f64;
    let spread = (counts.iter().map(|c| (c - mean).powi(2)).sum::<f64>() / counts.len() as f64).sqrt();
    let present: Vec<&PatternDay> = base.iter().filter_map(|d| by_day.get(*d)).collect();

    let mut out = vec![];
    if days.len() > NEW_DAYS && n > 0.0 && !days[..days.len() - NEW_DAYS].iter().any(|d| by_day.contains_key(*d)) {
        out.push("new");
    }
    if n >= 10.0 && n > mean * 1.5 && n > mean + 3.0 * spread {
        out.push("up");
    }
    if same_kind && mean >= 10.0 && n < mean * 0.6 {
        out.push("down");
    }
    let past_p95: Vec<f64> = present.iter().filter_map(|s| s.p95()).collect();
    if let Some(p95) = now.p95()
        && n >= 10.0 && !past_p95.is_empty()
    {
        let usual = median(past_p95);
        if p95 > usual * 1.25 && p95 - usual > MIN_SLOWER_SECONDS {
            out.push("slower");
        }
    }
    let sources = |s: &PatternDay| s.fields.get("ip").map_or(0.0, |f| f.distinct.count() as f64);
    if !present.is_empty() && sources(now) >= 10.0 && sources(now) > median(present.iter().map(|s| sources(s)).collect()) * 1.5
    {
        out.push("more_sources");
    }
    for field in now.fields.keys() {
        let Some((value, today_share)) = share(now, field) else { continue };
        let past_shares: Vec<f64> = present
            .iter()
            .filter(|s| s.fields.contains_key(field))
            .map(|s| share(s, field).filter(|(v, _)| *v == value).map_or(0.0, |(_, share)| share))
            .collect();
        if past_shares.is_empty() {
            continue;
        }
        let before = median(past_shares);
        if n >= 20.0 && today_share >= 0.8 && before < 0.5 {
            out.push("one_value");
        } else if field == "domain" && n >= 10.0 && today_share - before > 0.25 {
            out.push("domain_shift");
        }
    }
    out.sort_unstable();
    out.dedup();
    out.into_iter().map(String::from).collect()
}

/// For a list with the most important entries first: true once a source has had a third of the places. Such entries go
/// to the end, so a chatty source fills only what the others leave.
fn enough_of(places: usize) -> impl FnMut(&Entry) -> bool {
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    move |entry| {
        let count = seen.entry(entry.pattern.split(' ').next().unwrap_or_default().to_string()).or_default();
        *count += 1;
        *count > places / 3
    }
}

/// The least serious level to show, for one source or for all that have no rule of their own.
#[derive(Default)]
pub struct MinLevels {
    all: usize,
    by_source: BTreeMap<String, usize>,
}

impl MinLevels {
    /// From rules such as `engine=WARNING` or `NOTICE`
    pub fn new(rules: &[String]) -> Result<Self, String> {
        let mut levels = Self::default();
        for rule in rules {
            let (source, name) = rule.rsplit_once('=').map_or((None, rule.as_str()), |(source, name)| (Some(source.trim()), name));
            let least = level(name.trim()).ok_or_else(|| format!("minimum level {rule:?}: {name:?} is not a level such as WARNING"))?;
            let least = rank(least).expect("every level has a rank");
            if Some(least) > rank("ERROR") {
                return Err(format!("minimum level {rule:?}: errors are never left out, so ERROR is the highest"));
            }
            match source {
                Some("") => return Err(format!("minimum level {rule:?}: the source is missing")),
                Some(source) => drop(levels.by_source.insert(source.to_string(), least)),
                None => levels.all = least,
            }
        }
        Ok(levels)
    }

    /// Requests and stack traces have no level, and errors are a matter of `--errors` alone.
    fn hides(&self, pattern: &str) -> bool {
        let mut words = pattern.split(' ');
        let (Some(source), Some(level)) = (words.next(), words.next().and_then(rank)) else { return false };
        level < *self.by_source.get(source).unwrap_or(&self.all) && !about_errors(pattern) && web_status(pattern).is_none()
    }

    /// Sources with a rule that no log has: probably a typing mistake.
    pub fn unknown<'a>(&'a self, summary: &Summary) -> Vec<&'a str> {
        let named = |source: &str| summary.patterns.keys().any(|name| name.split(' ').next() == Some(source));
        self.by_source.keys().map(String::as_str).filter(|s| !summary.sources.contains_key(*s) && !named(s)).collect()
    }
}

/// `None` when there is nothing to compare.
pub fn digest(summary: &Summary, mute: &BTreeSet<String>, levels: &MinLevels) -> Option<Digest> {
    let days: Vec<&str> = summary.days().into_iter().collect();
    let today = *days.last()?;
    let errors_included = summary.error_days.contains(today);
    let with_errors: Vec<&str> = days.iter().copied().filter(|d| summary.error_days.contains(*d)).collect();
    let all_days = days.len();
    let (mut changed, mut unchanged, mut muted) = (vec![], vec![], 0);
    let mut below = 0;
    for (number, (name, by_day)) in summary.patterns.iter().enumerate() {
        if mute.contains(name) {
            muted += 1;
            continue;
        }
        // here and not while reading: older summaries, made without the rule, stay comparable
        if levels.hides(name) {
            below += 1;
            continue;
        }
        // days whose errors were only counted say nothing about them
        let days = if summary.error_days.is_empty() || !about_errors(name) {
            &days
        } else if errors_included {
            &with_errors
        } else if name.contains(" EXCEPTION ") && by_day.contains_key(today) {
            &days
        } else {
            continue;
        };
        // nor do days before this log existed; a silent day after that counts, or an outage would be missed
        let source = name.split(' ').next().and_then(|source| summary.sources.get(source)?.first());
        let first = source.map_or(0, |since| days.partition_point(|day| day < &since.as_str()));
        let days = &days[first.min(days.len() - 1)..];
        let window = &days[days.len().saturating_sub(10)..];
        let past: Vec<f64> = days[..days.len() - 1].iter().map(|d| by_day.get(*d).map_or(0.0, |s| s.n as f64)).collect();
        let now = by_day.get(today);
        let recent = now.or_else(|| by_day.values().next_back()).expect("a pattern has at least one day");
        let mut entry = Entry {
            id: format!("P{:03}", number + 1),
            pattern: name.clone(),
            today: now.map_or(0, |s| s.n),
            usual: median(past).round() as u64,
            days_compared: (days.len() < all_days).then(|| days.len() - 1),
            signals: signals(by_day, days),
            daily_count: vec![],
            daily_p95_seconds: vec![],
            distinct: BTreeMap::new(),
            top_values: BTreeMap::new(),
            samples: vec![recent.longest.clone()],
        };
        if entry.signals.is_empty() {
            unchanged.push(entry);
            continue;
        }
        entry.daily_count = window.iter().map(|d| by_day.get(*d).map_or(0, |s| s.n)).collect();
        if by_day.values().any(|s| !s.durations.is_empty()) {
            entry.daily_p95_seconds = window.iter().map(|d| by_day.get(*d).and_then(PatternDay::p95)).collect();
        }
        if let Some(now) = now {
            entry.distinct = now.fields.iter().map(|(k, f)| (k.clone(), f.distinct.count())).collect();
            entry.top_values = now
                .fields
                .keys()
                .filter_map(|k| Some((k.clone(), share(now, k).filter(|(_, share)| *share >= 0.4)?)))
                .collect();
        }
        if let Some((_, first)) = &recent.first
            && *first != recent.longest {
                entry.samples.insert(0, first.clone());
            }
        changed.push(entry);
    }
    // the strongest and largest differences first, then the busiest of the rest
    changed.sort_by_key(|e| (std::cmp::Reverse((e.signals.len(), about_errors(&e.pattern), e.today.abs_diff(e.usual))), e.id.clone()));
    let mut enough = enough_of(MAX_CHANGED);
    changed.sort_by_cached_key(|e| enough(e));
    let mut new = 0;
    changed.sort_by_cached_key(|e| {
        new += usize::from(e.signals.iter().any(|s| s == "new"));
        new > MAX_NEW && e.signals.iter().any(|s| s == "new")
    });
    unchanged.sort_by_key(|e| (std::cmp::Reverse(e.today), e.id.clone()));
    if errors_included {
        let mut errors = 0;
        unchanged.sort_by_cached_key(|e| {
            errors += usize::from(about_errors(&e.pattern));
            !about_errors(&e.pattern) || errors > MAX_STEADY_ERRORS
        });
    }
    let mut enough = enough_of(MAX_UNCHANGED);
    unchanged.sort_by_cached_key(|e| enough(e));
    let known = &days[..all_days.saturating_sub(NEW_DAYS)];
    let new_sources = (summary.sources.iter())
        .filter_map(|(source, seen)| Some((source, seen.first()?)))
        .filter(|(_, since)| known.last().is_some_and(|day| since.as_str() > *day))
        .map(|(source, since)| NewSource { source: source.clone(), since: since.clone() })
        .collect();
    let left_out = changed.len().saturating_sub(MAX_CHANGED) + unchanged.len().saturating_sub(MAX_UNCHANGED);
    changed.truncate(MAX_CHANGED);
    unchanged.truncate(MAX_UNCHANGED);
    changed.sort_by(|a, b| a.id.cmp(&b.id));
    unchanged.sort_by(|a, b| a.id.cmp(&b.id));
    Some(Digest {
        day: today.to_string(),
        days_of_history: days.len() - 1,
        new_sources,
        changed,
        unchanged,
        patterns_left_out: left_out,
        muted,
        below_level: (below > 0).then_some(below),
        older_summaries: None,
        errors_included,
        already_reported: summary.already_reported.get(today).copied().unwrap_or(0),
        unparsed_lines: summary.unparsed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn days(counts: &[(u32, u64)]) -> BTreeMap<String, PatternDay> {
        counts.iter().map(|&(d, n)| (format!("2026-12-{d:02}"), PatternDay { n, ..Default::default() })).collect()
    }

    const DAYS: [&str; 5] = ["2026-12-14", "2026-12-15", "2026-12-16", "2026-12-17", "2026-12-18"];

    #[test]
    fn weekdays_are_right() {
        assert_eq!(weekday("2026-12-24"), Some(4)); // a Thursday
        assert!(weekend("2026-12-19") && weekend("2026-12-20") && !weekend("2026-01-01"));
        assert_eq!(weekday("nonsense"), None);
    }

    #[test]
    fn counts_give_new_up_and_down() {
        let steady = days(&[(14, 40), (15, 41), (16, 39), (17, 40), (18, 42)]);
        assert!(signals(&steady, &DAYS).is_empty());
        assert_eq!(signals(&days(&[(18, 30)]), &DAYS), ["new", "up"]);
        assert_eq!(signals(&days(&[(14, 40), (15, 41), (16, 39), (17, 40)]), &DAYS), ["down"]);
        assert!(signals(&steady, &DAYS[..1]).is_empty(), "one day cannot be compared");
    }

    #[test]
    fn slower_needs_a_difference_that_someone_could_notice() {
        let took = |usual: f64, last: f64| {
            let mut by_day = BTreeMap::new();
            for day in DAYS {
                let mut stats = PatternDay::default();
                let seconds = if day == DAYS[4] { last } else { usual };
                (0..40).for_each(|_| stats.add(&crate::parse::Event { seconds: Some(seconds), ..Default::default() }, ""));
                by_day.insert(day.to_string(), stats);
            }
            signals(&by_day, &DAYS)
        };
        for (usual, last) in [(0.001, 0.002), (0.002, 0.009), (0.020, 0.026), (1.0, 1.1)] {
            assert!(took(usual, last).is_empty(), "{usual} -> {last}");
        }
        for (usual, last) in [(0.001, 0.015), (0.020, 0.040), (1.0, 1.5)] {
            assert_eq!(took(usual, last), ["slower"], "{usual} -> {last}");
        }
    }

    #[test]
    fn median_of_odd_even_and_nothing() {
        assert_eq!((median(vec![3.0, 1.0, 2.0]), median(vec![1.0, 3.0]), median(vec![])), (2.0, 2.0, 0.0));
    }

    #[test]
    fn an_empty_summary_has_no_digest() {
        assert!(digest(&Summary::default(), &BTreeSet::new(), &MinLevels::default()).is_none());
    }

    #[test]
    fn a_first_weekend_is_not_called_a_collapse() {
        let week = ["2026-12-14", "2026-12-15", "2026-12-16", "2026-12-17", "2026-12-18", "2026-12-19"];
        assert!(signals(&days(&[(14, 40), (15, 41), (16, 39), (17, 40), (18, 40), (19, 8)]), &week).is_empty());
    }

    #[test]
    fn a_chatty_source_leaves_room_for_the_others() {
        let mut summary = Summary::default();
        for i in 0..200 {
            summary.patterns.insert(format!("chatty INFO steady {i}"), days(&[(14, 900), (15, 900), (16, 900), (17, 900), (18, 900)]));
            summary.patterns.insert(format!("chatty INFO rising {i}"), days(&[(14, 100), (15, 100), (16, 100), (17, 100), (18, 9000)]));
        }
        let alone = digest(&summary, &BTreeSet::new(), &MinLevels::default()).unwrap();
        assert_eq!((alone.changed.len(), alone.unchanged.len()), (MAX_CHANGED, MAX_UNCHANGED), "no place stays empty");
        for i in 0..12 {
            summary.patterns.insert(format!("quiet INFO steady {i}"), days(&[(14, 20), (15, 20), (16, 20), (17, 20), (18, 20)]));
            summary.patterns.insert(format!("quiet INFO rising {i}"), days(&[(14, 20), (15, 20), (16, 20), (17, 20), (18, 60)]));
        }
        let both = digest(&summary, &BTreeSet::new(), &MinLevels::default()).unwrap();
        for (list, all) in [(&both.changed, MAX_CHANGED), (&both.unchanged, MAX_UNCHANGED)] {
            assert_eq!(list.len(), all);
            assert_eq!(list.iter().filter(|e| e.pattern.starts_with("quiet")).count(), 12.min(all / 3));
        }
        assert_eq!(both.changed.len() + both.unchanged.len() + both.patterns_left_out, 424);
    }

    #[test]
    fn a_flood_of_new_patterns_does_not_hide_a_drop() {
        let mut summary = Summary::default();
        for i in 0..100 {
            summary.patterns.insert(format!("junk{i}"), days(&[(18, 5000)]));
        }
        summary.patterns.insert("orders".into(), days(&[(14, 40), (15, 41), (16, 39), (17, 40), (18, 5)]));
        let digest = digest(&summary, &BTreeSet::new(), &MinLevels::default()).unwrap();
        assert!(digest.changed.iter().any(|e| e.pattern == "orders"));
        assert_eq!(digest.changed.len() + digest.unchanged.len() + digest.patterns_left_out, 101);
    }
}
