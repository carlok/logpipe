//! Scores reading and grouping against Loghub's labelled samples (see bench/fetch.js).
//!
//! The rules are tuned while looking at TUNE only. The other systems are the honest score, so their details are
//! never printed.

use crate::mask::Masker;
use crate::parse;
use crate::{collapse, header};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;

const TUNE: [&str; 8] = ["Android", "BGL", "HPC", "HealthApp", "Mac", "OpenStack", "Spark", "Windows"];
const HELD_OUT: [&str; 8] = ["Apache", "HDFS", "Hadoop", "Linux", "OpenSSH", "Proxifier", "Thunderbird", "Zookeeper"];

/// Rows of a CSV file with quoted fields.
fn csv(text: &str) -> Vec<Vec<String>> {
    let (mut rows, mut row, mut cell, mut quoted) = (vec![], vec![], String::new(), false);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => cell.extend(chars.next()),
            '"' => quoted = !quoted,
            ',' if !quoted => row.push(std::mem::take(&mut cell)),
            '\r' if !quoted => {}
            '\n' if !quoted => {
                row.push(std::mem::take(&mut cell));
                rows.push(std::mem::take(&mut row));
            }
            _ => cell.push(c),
        }
    }
    if !cell.is_empty() || !row.is_empty() {
        row.push(cell);
        rows.push(row);
    }
    rows
}

#[derive(Debug, PartialEq)]
struct Grouping {
    /// share of lines whose group holds exactly the lines of one labelled group ("grouping accuracy")
    lines: f64,
    /// the same for groups instead of lines, as an F1 score, so that rare messages count as much as common ones
    groups: f64,
    found: usize,
    labelled: usize,
}

fn compare(found: &[String], labels: &[String]) -> Grouping {
    let index = |keys: &[String]| {
        let mut groups: HashMap<String, Vec<usize>> = HashMap::new();
        keys.iter().enumerate().for_each(|(i, k)| groups.entry(k.clone()).or_default().push(i));
        groups
    };
    let (mine, theirs) = (index(found), index(labels));
    let right: Vec<usize> = mine.values().filter(|lines| theirs[&labels[lines[0]]] == **lines).map(Vec::len).collect();
    Grouping {
        lines: right.iter().sum::<usize>() as f64 / found.len().max(1) as f64,
        groups: 2.0 * right.len() as f64 / (mine.len() + theirs.len()).max(1) as f64,
        found: mine.len(),
        labelled: theirs.len(),
    }
}

fn joined(shapes: Vec<String>) -> Vec<String> {
    let new = collapse::names(shapes.iter().cloned(), 0);
    shapes.into_iter().map(|s| new.get(&s).cloned().unwrap_or(s)).collect()
}

struct Score {
    read: f64,
    /// lines grouped right when the program also has to find the message in the line by itself
    whole: Option<f64>,
    grouping: Grouping,
    wrong: Vec<String>,
    wrong_whole: Vec<String>,
}

/// Which labelled groups were split and which were merged, the largest first.
fn mistakes(shapes: &[String], labels: &[String]) -> Vec<String> {
    let mut split: BTreeMap<&String, BTreeMap<&String, usize>> = BTreeMap::new();
    let mut merged = split.clone();
    for (shape, label) in shapes.iter().zip(labels) {
        *split.entry(label).or_default().entry(shape).or_default() += 1;
        *merged.entry(shape).or_default().entry(label).or_default() += 1;
    }
    let mut wrong: Vec<(usize, String)> = split
        .values()
        .filter(|s| s.len() > 1)
        .map(|s| (s.values().sum(), format!("split into {}: {:?}", s.len(), s.keys().take(3).collect::<Vec<_>>())))
        .chain(merged.iter().filter(|(_, l)| l.len() > 1).map(|(s, l)| (l.values().sum(), format!("merged {}: {s:?}", l.len()))))
        .collect();
    wrong.sort_by(|a, b| b.cmp(a));
    wrong.into_iter().map(|(n, text)| format!("{n} lines {text}")).collect()
}

fn score(dir: &Path, system: &str, masker: &Masker) -> Result<Score, String> {
    let load = |name: String| {
        let path = dir.join(name);
        fs::read(&path).map(|b| String::from_utf8_lossy(&b).into_owned()).map_err(|e| format!("{}: {e}", path.display()))
    };
    let log = load(format!("{system}_2k.log"))?;
    let lines: Vec<&str> = log.lines().filter(|l| !l.trim().is_empty()).collect();
    let messages: Vec<Option<String>> =
        lines.iter().map(|l| header::split(&masker.line(l), "2026-12-24").map(|h| parse::body(&h).0)).collect();
    let read = messages.iter().flatten().count();

    let mut rows = csv(&load(format!("{system}_2k.log_structured.csv"))?).into_iter();
    let header = rows.next().unwrap_or_default();
    let column = |name: &str| header.iter().position(|h| h == name).ok_or(format!("{system}: no column {name}"));
    let (content, label) = (column("Content")?, column("EventId")?);
    let rows: Vec<Vec<String>> = rows.filter(|r| r.len() == header.len()).collect();
    let labels: Vec<String> = rows.iter().map(|r| r[label].clone()).collect();
    let shapes = joined(rows.iter().map(|r| parse::shape(&masker.line(&r[content])).0).collect());
    let whole = joined(messages.into_iter().map(Option::unwrap_or_default).collect());

    Ok(Score {
        read: read as f64 / lines.len().max(1) as f64,
        whole: (whole.len() == labels.len()).then(|| compare(&whole, &labels).lines),
        grouping: compare(&shapes, &labels),
        wrong: mistakes(&shapes, &labels),
        wrong_whole: if whole.len() == labels.len() { mistakes(&whole, &labels) } else { vec![] },
    })
}

pub fn run(dir: &Path, explain: Option<&str>) -> Result<String, String> {
    let masker = Masker::new(b"benchmark");
    if let Some(system) = explain {
        if !TUNE.contains(&system) {
            return Err(format!("{system} is held out: looking at its mistakes would spoil the score (choose from {TUNE:?})"));
        }
        let score = score(dir, system, &masker)?;
        let list = |wrong: &[String]| wrong.iter().take(12).map(|w| format!("{w}\n")).collect::<String>();
        return Ok(format!("message given:\n{}\nmessage found in the raw line:\n{}", list(&score.wrong), list(&score.wrong_whole)));
    }
    let mut out = format!("{:<14}{:>8}{:>10}{:>10}{:>10}{:>16}\n", "", "read", "raw ok", "lines ok", "groups ok", "found/labelled");
    for (title, systems) in [("tuned on", TUNE), ("held out", HELD_OUT)] {
        let (mut read, mut raw, mut lines, mut groups) = (0.0, 0.0, 0.0, 0.0);
        for system in systems {
            let Score { read: r, whole, grouping: g, .. } = score(dir, system, &masker)?;
            let w = whole.unwrap_or(f64::NAN);
            out += &format!("{system:<14}{r:>8.2}{w:>10.2}{:>10.2}{:>10.2}{:>16}\n", g.lines, g.groups, format!("{}/{}", g.found, g.labelled));
            (read, raw, lines, groups) = (read + r / 8.0, raw + w / 8.0, lines + g.lines / 8.0, groups + g.groups / 8.0);
        }
        out += &format!("= {title:<12}{read:>8.2}{raw:>10.2}{lines:>10.2}{groups:>10.2}\n\n");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_csv() {
        let rows = csv("a,b\r\n1,\"x, \"\"y\"\"\nz\"\n2,");
        assert_eq!(rows, [["a", "b"], ["1", "x, \"y\"\nz"], ["2", ""]]);
    }

    #[test]
    fn grouping_counts_only_exact_groups() {
        let keys = |s: &str| s.chars().map(String::from).collect::<Vec<_>>();
        assert_eq!(compare(&keys("aabb"), &keys("xxyy")), Grouping { lines: 1.0, groups: 1.0, found: 2, labelled: 2 });
        // "b" and "c" split what is labelled "y"
        assert_eq!(compare(&keys("aabc"), &keys("xxyy")), Grouping { lines: 0.5, groups: 0.4, found: 3, labelled: 2 });
        assert_eq!(compare(&keys("aaaa"), &keys("xxyy")).lines, 0.0);
    }

    #[test]
    fn held_out_systems_cannot_be_explained() {
        assert!(run(Path::new("/nowhere"), Some("Apache")).unwrap_err().contains("held out"));
        assert!(run(Path::new("/nowhere"), None).is_err());
    }
}
