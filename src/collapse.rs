//! Merges patterns that are the same sentence with a different name in it: "welcome Anna", "welcome Bob".
//!
//! One line cannot tell a name from a word that matters; many lines can. A place in a sentence where many
//! different words were seen, all else being equal, holds a value.

use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Any word was seen here, or only identifiers.
const WORD: &str = "<word>";
const ID: &str = "<id>";
/// What the parser puts where it recognised a value by itself.
const VALUE: &str = "<*>";
/// Ordinary words: high, because "login ok / failed / refused" are different messages.
const PLAIN: usize = 20;
/// Words that look like identifiers: `com.apple.Safari`, `cluster_root`, `lib/x`, `LauncherUI`.
const IDENTIFIERS: usize = 5;

fn identifier(word: &str) -> bool {
    let core = word.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    core.contains(['.', '_', '/', '\\', '$'])
        || core.as_bytes().windows(2).any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())
}

/// The part of a word that stays: `name=` of `name=android`.
fn key(word: &str) -> &str {
    word.split_once('=').map_or("", |(k, _)| &word[..=k.len()])
}

/// How many words at the start only say who is speaking ("PanelView:", "[main] c.e.App -"). They are no reason to
/// think that what follows is one sentence with a name in it.
fn author(words: &[&str]) -> usize {
    let threads = words.iter().take_while(|w| w.starts_with('[')).count();
    match &words[threads..] {
        [name, ..] if name.ends_with(':') => threads + 1,
        [_, dash, ..] if *dash == "-" => threads + 2,
        _ => threads,
    }
}

/// Stands for the varying place while patterns are compared.
const HERE: &str = "\0";

fn pass(names: &BTreeSet<String>, skip: usize, width: usize) -> HashMap<String, String> {
    let mut groups: BTreeMap<String, Vec<(&String, String)>> = BTreeMap::new();
    for name in names {
        let words: Vec<&str> = name.split(' ').collect();
        for at in skip..(words.len() + 1).saturating_sub(width) {
            let value = &words[at..at + width];
            let rest = words[(skip + author(&words[skip..])).min(at)..at].iter().chain(&words[at + width..]);
            let plain = |w: &&str| !w.contains('<') || w.contains(WORD) || (width == 1 && w.ends_with(VALUE) || w.ends_with(ID));
            if !value.iter().all(plain) || !rest.clone().any(|w| !w.starts_with('<')) {
                continue;
            }
            let masked = words[..at].iter().map(|w| (*w).to_string());
            let masked = masked.chain([format!("{}{HERE}", key(value[0]))]);
            let masked: Vec<String> = masked.chain(words[at + width..].iter().map(|w| (*w).to_string())).collect();
            groups.entry(masked.join(" ")).or_default().push((name, value.join(" ")));
        }
    }
    let mut sized: Vec<_> = groups.into_iter().filter(|(_, g)| g.len() > 1).collect();
    sized.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));
    let mut renamed = HashMap::new();
    for (target, group) in sized {
        // a mark left by an earlier merge, on another day or host, counts as well
        let marked = |mark: &str| group.iter().any(|(_, value)| value.ends_with(mark));
        let mark = |value: &str| [WORD, ID, VALUE].iter().any(|m| value.ends_with(m));
        let words = group.iter().filter(|(_, value)| !mark(value)).count();
        let identifiers = group.iter().filter(|(_, value)| !mark(value) && identifier(value)).count();
        let all = marked(WORD) || words >= PLAIN;
        let some = width == 1 && (identifiers >= IDENTIFIERS || identifiers > 0 && (marked(ID) || marked(VALUE)));
        if !all && !some {
            continue;
        }
        let new = target.replace(HERE, if all { WORD } else if marked(VALUE) { VALUE } else { ID });
        for (name, value) in group {
            if (all || mark(&value) || identifier(&value)) && *name != new {
                renamed.entry(name.clone()).or_insert_with(|| new.clone());
            }
        }
    }
    renamed
}

/// Old name -> new name, for those that change. The first `skip` words are never touched.
pub fn names(all: impl Iterator<Item = String>, skip: usize) -> HashMap<String, String> {
    let mut current: BTreeMap<String, String> = all.map(|n| (n.clone(), n)).collect();
    // each round can uncover another place that varies; two words side by side are a full name
    for width in [1, 1, 2, 1] {
        let distinct: BTreeSet<String> = current.values().cloned().collect();
        let renamed = pass(&distinct, skip, width);
        for name in current.values_mut() {
            if let Some(new) = renamed.get(name) {
                name.clone_from(new);
            }
        }
    }
    current.into_iter().filter(|(old, new)| old != new).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(all: &[String]) -> BTreeSet<String> {
        let map = names(all.iter().cloned(), 2);
        all.iter().map(|n| map.get(n).unwrap_or(n).clone()).collect()
    }

    fn people(n: u8) -> Vec<String> {
        (0..n).map(|i| format!("{}nna", (b'A' + i) as char)).collect()
    }

    #[test]
    fn names_in_a_sentence_become_one_pattern() {
        let one: Vec<String> = people(25).iter().map(|p| format!("app INFO welcome {p} to the shop")).collect();
        assert_eq!(run(&one), BTreeSet::from(["app INFO welcome <word> to the shop".to_string()]));
        let two: Vec<String> = people(25).iter().map(|p| format!("app INFO welcome {p} {}", p.to_uppercase())).collect();
        assert_eq!(run(&two), BTreeSet::from(["app INFO welcome <word>".to_string()]));
    }

    #[test]
    fn a_few_different_words_stay_different() {
        let all: Vec<String> = ["ok", "failed", "refused", "expired", "locked", "throttled"].iter().map(|w| format!("app INFO login {w}")).collect();
        assert_eq!(run(&all).len(), 6);
    }

    #[test]
    fn identifiers_need_fewer_examples_and_spare_the_plain_words() {
        let mut all: Vec<String> = (0..6u8).map(|i| format!("app INFO opened name=com.shop.{}", (b'a' + i) as char)).collect();
        all.push("app INFO opened name=main".into());
        assert_eq!(run(&all), BTreeSet::from(["app INFO opened name=<id>".to_string(), "app INFO opened name=main".to_string()]));
    }

    #[test]
    fn a_day_with_few_names_joins_the_days_with_many() {
        let all = ["app INFO welcome <word>".to_string(), "app INFO welcome Zoe".to_string()];
        assert_eq!(run(&all).len(), 1);
    }

    #[test]
    fn names_with_and_without_digits_are_the_same_place() {
        let all = ["app INFO domain <*> is down".to_string(), "app INFO domain cluster_root is down".to_string()];
        assert_eq!(run(&all), BTreeSet::from(["app INFO domain <*> is down".to_string()]));
    }

    #[test]
    fn source_and_level_never_merge() {
        let all: Vec<String> = people(25).iter().map(|p| format!("{p} INFO started")).collect();
        assert_eq!(run(&all).len(), 25);
    }
}
