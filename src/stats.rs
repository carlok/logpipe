//! Fixed-size statistics that can be merged, so memory does not grow with the number of lines and
//! summaries from different cores, hosts or days can be added together.

use crate::parse::{Event, web_status};
use serde::{Deserialize, Serialize};
use siphasher::sip::SipHasher13;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::Hasher;

pub const MAX_PATTERNS: usize = 5_000;
pub const OTHER: &str = "{other patterns}";
const MAX_FIELD_NAMES: usize = 64;
const EXACT_LIMIT: usize = 128;
const REGISTERS: usize = 1024;
const TOP: usize = 32;
const SAMPLE_CHARS: usize = 260;
const BUCKET: f64 = 1.05;

/// Counts different values: exactly while there are few, then with HyperLogLog (about 3% error).
#[derive(Clone, Serialize, Deserialize, Debug, PartialEq)]
pub enum Distinct {
    Exact(BTreeSet<u64>),
    Estimate(Vec<u8>),
}

impl Default for Distinct {
    fn default() -> Self {
        Distinct::Exact(BTreeSet::new())
    }
}

fn record(registers: &mut [u8], hash: u64) {
    let index = (hash >> 54) as usize;
    let rank = (hash << 10).leading_zeros().min(54) as u8 + 1;
    registers[index] = registers[index].max(rank);
}

impl Distinct {
    pub fn add(&mut self, value: &str) {
        let mut hasher = SipHasher13::new();
        hasher.write(value.as_bytes());
        self.add_hash(hasher.finish());
    }

    fn add_hash(&mut self, hash: u64) {
        match self {
            Distinct::Exact(set) => {
                set.insert(hash);
                if set.len() > EXACT_LIMIT {
                    let mut registers = vec![0; REGISTERS];
                    set.iter().for_each(|&h| record(&mut registers, h));
                    *self = Distinct::Estimate(registers);
                }
            }
            Distinct::Estimate(registers) => record(registers, hash),
        }
    }

    pub fn merge(&mut self, other: &Distinct) {
        match other {
            Distinct::Exact(set) => set.iter().for_each(|&h| self.add_hash(h)),
            Distinct::Estimate(theirs) => {
                if let Distinct::Exact(mine) = self {
                    let mut registers = vec![0; REGISTERS];
                    mine.iter().for_each(|&h| record(&mut registers, h));
                    *self = Distinct::Estimate(registers);
                }
                if let Distinct::Estimate(mine) = self {
                    mine.iter_mut().zip(theirs).for_each(|(a, &b)| *a = (*a).max(b));
                }
            }
        }
    }

    pub fn count(&self) -> u64 {
        match self {
            Distinct::Exact(set) => set.len() as u64,
            Distinct::Estimate(registers) => {
                let m = registers.len() as f64;
                let sum: f64 = registers.iter().map(|&r| 2f64.powi(-i32::from(r))).sum();
                let raw = 0.7213 / (1.0 + 1.079 / m) * m * m / sum;
                let empty = registers.iter().filter(|&&r| r == 0).count();
                let estimate = if raw <= 2.5 * m && empty > 0 { m * (m / empty as f64).ln() } else { raw };
                estimate.round() as u64
            }
        }
    }
}

/// The most frequent values ("space saving"): each entry is (value, count, possible overcount).
#[derive(Clone, Default, Serialize, Deserialize, Debug)]
pub struct Top(Vec<(String, u64, u64)>);

impl Top {
    pub fn add(&mut self, value: &str) {
        if let Some(entry) = self.0.iter_mut().find(|e| e.0 == value) {
            entry.1 += 1;
        } else if self.0.len() < TOP {
            self.0.push((value.to_string(), 1, 0));
        } else if let Some(smallest) = self.0.iter_mut().min_by_key(|e| e.1) {
            *smallest = (value.to_string(), smallest.1 + 1, smallest.1);
        }
    }

    pub fn merge(&mut self, other: &Top) {
        let mut all: BTreeMap<String, (u64, u64)> = BTreeMap::new();
        for (value, count, over) in self.0.iter().chain(&other.0) {
            let entry = all.entry(value.clone()).or_default();
            entry.0 += count;
            entry.1 += over;
        }
        self.0 = all.into_iter().map(|(v, (c, o))| (v, c, o)).collect();
        self.0.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        self.0.truncate(TOP);
    }

    /// The leading value and how many times it was certainly seen.
    pub fn first(&self) -> Option<(&str, u64)> {
        self.0
            .iter()
            .map(|(v, count, over)| (v.as_str(), count - over))
            .max_by(|a, b| a.1.cmp(&b.1).then_with(|| b.0.cmp(a.0)))
    }
}

#[derive(Clone, Default, Serialize, Deserialize, Debug)]
pub struct Field {
    pub distinct: Distinct,
    pub top: Top,
}

/// One pattern on one day.
#[derive(Clone, Default, Serialize, Deserialize, Debug)]
pub struct PatternDay {
    pub n: u64,
    pub durations: BTreeMap<i32, u64>,
    pub fields: BTreeMap<String, Field>,
    /// (time, line) of the earliest line seen
    pub first: Option<(String, String)>,
    /// the longest line: unusual content tends to be long
    pub longest: String,
}

impl PatternDay {
    pub fn add(&mut self, event: &Event, line: &str) {
        self.n += 1;
        if let Some(seconds) = event.seconds {
            let bucket = (seconds.max(1e-6).ln() / BUCKET.ln()).floor() as i32;
            *self.durations.entry(bucket).or_default() += 1;
        }
        for (name, value) in &event.fields {
            if !self.fields.contains_key(name) {
                if self.fields.len() >= MAX_FIELD_NAMES {
                    continue;
                }
                self.fields.insert(name.clone(), Field::default());
            }
            let field = self.fields.get_mut(name).expect("just inserted");
            field.distinct.add(value);
            field.top.add(value);
        }
        // ties are broken by content, so the choice does not depend on the order lines arrive in
        let short = line.char_indices().nth(SAMPLE_CHARS).map_or(line, |(end, _)| &line[..end]);
        if self.first.as_ref().is_none_or(|(time, l)| (event.time.as_str(), short) < (time.as_str(), l.as_str())) {
            self.first = Some((event.time.clone(), short.to_string()));
        }
        if (short.len(), short) > (self.longest.len(), self.longest.as_str()) {
            short.clone_into(&mut self.longest);
        }
    }

    pub fn merge(&mut self, other: &PatternDay) {
        self.n += other.n;
        for (bucket, count) in &other.durations {
            *self.durations.entry(*bucket).or_default() += count;
        }
        for (name, theirs) in &other.fields {
            if self.fields.len() >= MAX_FIELD_NAMES && !self.fields.contains_key(name) {
                continue;
            }
            let mine = self.fields.entry(name.clone()).or_default();
            mine.distinct.merge(&theirs.distinct);
            mine.top.merge(&theirs.top);
        }
        if let Some(theirs) = &other.first
            && self.first.as_ref().is_none_or(|mine| theirs < mine) {
                self.first = Some(theirs.clone());
            }
        if (other.longest.len(), &other.longest) > (self.longest.len(), &self.longest) {
            self.longest = other.longest.clone();
        }
    }

    pub fn p95(&self) -> Option<f64> {
        let total: u64 = self.durations.values().sum();
        let rank = (total.checked_sub(1)? as f64 * 0.95) as u64;
        let mut seen = 0;
        for (bucket, count) in &self.durations {
            seen += count;
            if seen > rank {
                return Some((BUCKET.powf(f64::from(*bucket) + 0.5) * 1000.0).round() / 1000.0);
            }
        }
        None
    }
}

/// Goes up when the same line gets another pattern: older summaries cannot be compared then.
/// deploy/worker.sh has the same number.
pub const FORMAT: u32 = 2;

/// Everything one scan learned: pattern -> day -> statistics.
#[derive(Clone, Default, Serialize, Deserialize, Debug)]
pub struct Summary {
    /// Missing, so 0, in summaries made before patterns were named as they are now
    #[serde(default)]
    pub format: u32,
    pub keys: BTreeSet<String>,
    pub patterns: BTreeMap<String, BTreeMap<String, PatternDay>>,
    pub already_reported: BTreeMap<String, u64>,
    /// Days whose errors are among the patterns instead of only counted
    #[serde(default)]
    pub error_days: BTreeSet<String>,
    /// Source -> days with a readable line in it
    #[serde(default)]
    pub sources: BTreeMap<String, BTreeSet<String>>,
    pub unparsed: u64,
}

impl Summary {
    pub fn add(&mut self, event: &Event, line: &str) {
        let name = event.pattern.as_str();
        if !self.patterns.contains_key(name) {
            self.patterns.insert(name.to_string(), BTreeMap::new());
        }
        let days = self.patterns.get_mut(name).expect("just inserted");
        if !days.contains_key(&event.day) {
            days.insert(event.day.clone(), PatternDay::default());
        }
        days.get_mut(&event.day).expect("just inserted").add(event, line);
        if self.patterns.len() > 2 * MAX_PATTERNS {
            self.collapse();
            self.prune();
        }
    }

    pub fn saw(&mut self, source: &str, day: &str) {
        self.sources.entry(source.to_string()).or_default().insert(day.to_string());
    }

    pub fn merge(&mut self, other: Summary) {
        self.keys.extend(other.keys);
        self.unparsed += other.unparsed;
        self.error_days.extend(other.error_days);
        for (source, days) in other.sources {
            self.sources.entry(source).or_default().extend(days);
        }
        for (day, count) in other.already_reported {
            *self.already_reported.entry(day).or_default() += count;
        }
        for (name, days) in other.patterns {
            let mine = self.patterns.entry(name).or_default();
            for (day, stats) in days {
                mine.entry(day).or_default().merge(&stats);
            }
        }
        if self.patterns.len() > 2 * MAX_PATTERNS {
            self.collapse();
            self.prune();
        }
    }

    /// Joins patterns that differ only by a name in the sentence.
    pub fn collapse(&mut self) {
        // web patterns are routes, and their words are not names
        let names = self.patterns.keys().filter(|n| *n != OTHER && web_status(n).is_none() && !n.contains(" EXCEPTION "));
        for (old, new) in crate::collapse::names(names.cloned(), 2) {
            let days = self.patterns.remove(&old).expect("listed above");
            let mine = self.patterns.entry(new).or_default();
            for (day, stats) in days {
                mine.entry(day).or_default().merge(&stats);
            }
        }
    }

    /// Keeps the busiest patterns and lumps the rest together, so that junk cannot take every place.
    pub fn prune(&mut self) {
        if self.patterns.len() <= MAX_PATTERNS + 1 {
            return;
        }
        let mut sizes: Vec<(u64, String)> = (self.patterns.iter())
            .filter(|(name, _)| *name != OTHER)
            .map(|(name, days)| (days.values().map(|d| d.n).sum(), name.clone()))
            .collect();
        sizes.sort_unstable_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        for (_, name) in sizes.drain(MAX_PATTERNS..) {
            let days = self.patterns.remove(&name).expect("listed above");
            let other = self.patterns.entry(OTHER.to_string()).or_default();
            for (day, stats) in days {
                other.entry(day).or_default().merge(&PatternDay { fields: BTreeMap::new(), ..stats });
            }
        }
    }

    /// Keeps only the days accepted by `keep`.
    pub fn retain_days(&mut self, keep: impl Fn(&str) -> bool) {
        self.patterns.values_mut().for_each(|days| days.retain(|day, _| keep(day)));
        self.patterns.retain(|_, days| !days.is_empty());
        self.already_reported.retain(|day, _| keep(day));
        self.error_days.retain(|day| keep(day));
        self.sources.values_mut().for_each(|days| days.retain(|day| keep(day)));
        self.sources.retain(|_, days| !days.is_empty());
    }

    pub fn days(&self) -> BTreeSet<&str> {
        // a day with nothing but errors is a day too, and probably the worst one
        let quiet = self.already_reported.keys();
        self.patterns.values().flat_map(|days| days.keys()).chain(quiet).map(String::as_str).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinct_is_exact_when_small_and_close_when_large() {
        let (mut a, mut b) = (Distinct::default(), Distinct::default());
        (0..100).for_each(|i| a.add(&i.to_string()));
        assert_eq!(a.count(), 100);
        (0..20_000).for_each(|i| b.add(&i.to_string()));
        let estimate = b.count();
        assert!((19_000..21_000).contains(&estimate), "{estimate}");
        for (mut into, from) in [(a.clone(), &b), (b.clone(), &a)] {
            into.merge(from);
            assert_eq!(into.count(), estimate, "the small set is inside the large one");
        }
    }

    #[test]
    fn top_finds_the_heavy_value_among_many_and_survives_a_merge() {
        let mut top = Top::default();
        for i in 0..5_000 {
            top.add(&format!("filler{i}"));
            top.add("4711");
        }
        assert_eq!(top.first().map(|f| f.0), Some("4711"));
        let mut other = Top::default();
        other.add("4711");
        other.merge(&top);
        assert_eq!(other.first().map(|f| f.0), Some("4711"));
        assert!(other.first().unwrap().1 <= 5_001, "certain count never exceeds the truth");
    }

    #[test]
    fn p95_is_within_one_bucket() {
        let mut stats = PatternDay::default();
        assert_eq!(stats.p95(), None);
        for i in 1..=100 {
            let event = Event { day: "d".into(), time: "t".into(), pattern: "p".into(), fields: vec![],
                                seconds: Some(f64::from(i) / 100.0), ..Event::default() };
            stats.add(&event, "line");
        }
        let p95 = stats.p95().unwrap();
        assert!((0.90..1.0).contains(&p95), "{p95}");
    }

    #[test]
    fn pattern_explosion_goes_to_one_bucket() {
        let mut summary = Summary::default();
        for i in 0..MAX_PATTERNS + 10 {
            let event = Event { day: "d".into(), time: "t".into(), pattern: format!("p{i}"), fields: vec![], ..Event::default() };
            summary.add(&event, "line");
        }
        summary.prune();
        assert_eq!(summary.patterns.len(), MAX_PATTERNS + 1);
        assert_eq!(summary.patterns[OTHER]["d"].n, 10);
        let mut merged = Summary::default();
        merged.merge(summary.clone());
        merged.merge(summary);
        assert_eq!(merged.patterns[OTHER]["d"].n, 20);
    }

    #[test]
    fn a_flood_of_rare_patterns_does_not_push_out_a_busy_one() {
        let event = |pattern: String, fields| Event { day: "d".into(), time: "t".into(), pattern, fields, ..Event::default() };
        let mut summary = Summary::default();
        for i in 0..3 * MAX_PATTERNS {
            summary.add(&event(format!("junk{i}"), vec![]), "line");
        }
        for _ in 0..50 {
            summary.add(&event("real".into(), vec![]), "line");
        }
        summary.prune();
        // its very first line may have been lumped with the junk
        assert!(summary.patterns["real"]["d"].n >= 49);
        assert!(summary.patterns.len() <= MAX_PATTERNS + 1);
        let total: u64 = summary.patterns.values().map(|d| d["d"].n).sum();
        assert_eq!(total, 3 * MAX_PATTERNS as u64 + 50, "nothing is lost, only lumped together");
    }

    #[test]
    fn field_names_chosen_by_strangers_cannot_grow_without_limit() {
        let (mut a, mut b) = (PatternDay::default(), PatternDay::default());
        for i in 0..1000 {
            let fields = vec![(format!("k{i}"), "v".into())];
            let event = Event { day: "d".into(), time: "t".into(), pattern: "p".into(), fields, ..Event::default() };
            (if i % 2 == 0 { &mut a } else { &mut b }).add(&event, "line");
        }
        a.merge(&b);
        assert!(a.fields.len() <= 64);
    }
}
