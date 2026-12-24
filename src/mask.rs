//! Masks personal data and secrets in one line. Best effort: it does not find names or street addresses.
//!
//! Every log line goes through here, so each pattern is guarded by a cheap byte test.

use regex::{Captures, Regex};
use siphasher::sip::SipHasher13;
use std::borrow::Cow;
use std::hash::Hasher;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

macro_rules! re {
    ($name:ident, $pattern:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($pattern).expect("valid pattern"));
    };
}

re!(BEARER, r"(?i)\b(bearer|basic)\s+[A-Za-z0-9_.~+/=-]+");
re!(JWT, r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+");
// names that announce a secret or a person, then `=`, `:` or `=>`, then a value that may be quoted (also `\"`)
re!(HINT, r"(?i)passw|pwd|key|token|secret|cookie|session|authorization|user|uid|login|account|customer|_?name");
re!(COOKIE, r#"(?i)\b((?:set-)?cookie:\s*)[^"]+"#);
re!(SECRET, r#"(?i)([\w-]*(?:password|passwd|pwd|api[_-]?key|private[_-]?key|token|secret|cookie|session(?:[_-]?id)?|authorization)\\?["']?\s*(?:=>|[:=])\s*)(\\?"[^"]*"|'[^']*'|[^\s&,;}"']+)"#);
re!(PERSON, r#"(?i)\b((?:user(?:[_-]?(?:name|id))?\\?["']?\s*[:=]|(?:uid|login|account|customer|(?:account|customer)[_-]?id|(?:first|last|full|customer)[_-]?name)(?:=|\\?["']\s*:))\s*)(\\?"[^"]*"|'[^']*'|[^\s&,;}"']+)"#);
re!(PERSON_WORDS, r"(?i)\b((?:for|invalid|illegal|unknown) user |password for (?:(?:invalid|illegal) user )?)([^\s:,;]+)");
re!(QUERY, r#"([?&][^=&\s"]+)=[^&\s"]*"#);
re!(EMAIL, r"[A-Za-z0-9_.%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})");
// in one piece, or in the groups printed on a card: other spaced numbers are dates and counters
re!(CARD, r"(order=|item=)?\b(?:[2-6][0-9]{12,18}|[2-6][0-9]{3}([ -])[0-9]{4}[ -][0-9]{4}[ -][0-9]{1,7}|3[0-9]{3}[ -][0-9]{6}[ -][0-9]{5})\b");
re!(IPV4, r"(Chrome/|Firefox/|Edg/|[0-9.])?\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b");
// a folder in /home needs something after it: `/home/index.html` is more likely a web page
re!(UUID, r"(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
re!(HOME, r#"(/Users/|\\Users\\|/home/)([^/\\\s"':,;)]+)(/?)"#);
re!(LONG_HEX, r"\b[A-Fa-f0-9]{24,}\b");

#[derive(Clone)]
pub struct Masker {
    k0: u64,
    k1: u64,
    names: Option<Regex>,
}

/// A listed name with any usual separator between its words: `Anna Rossi` is also `anna.rossi` and `AnnaRossi`.
fn spellings(name: &str) -> Result<String, String> {
    if name.chars().filter(|c| c.is_alphanumeric()).count() < 2 || !name.contains(char::is_alphabetic) {
        return Err(format!("\"{name}\" is too short to be masked everywhere: a name needs two characters, one of them a letter"));
    }
    let separator = |c: char| c.is_whitespace() || matches!(c, '.' | '_' | '-');
    let words: Vec<String> = name.split(separator).filter(|w| !w.is_empty()).map(regex::escape).collect();
    Ok(words.join(r"[\s._-]*"))
}

fn siphash(k0: u64, k1: u64, bytes: &[u8]) -> u64 {
    let mut hasher = SipHasher13::new_with_keys(k0, k1);
    hasher.write(bytes);
    hasher.finish()
}

pub(crate) fn luhn(text: &str) -> bool {
    let sum: u32 = text
        .bytes()
        .rev()
        .filter(u8::is_ascii_digit)
        .enumerate()
        .map(|(i, b)| {
            let d = u32::from(b - b'0') * if i % 2 == 1 { 2 } else { 1 };
            if d > 9 { d - 9 } else { d }
        })
        .sum();
    sum.is_multiple_of(10)
}

/// True when some run of bytes accepted by `inside` holds at least `need` bytes accepted by `count`.
fn has_run(bytes: &[u8], need: usize, inside: impl Fn(u8) -> bool, count: impl Fn(u8) -> bool) -> bool {
    let mut seen = 0;
    for &b in bytes {
        if !inside(b) {
            seen = 0;
        } else if count(b) {
            seen += 1;
            if seen >= need {
                return true;
            }
        }
    }
    false
}

fn replace(text: &mut Cow<str>, re: &Regex, with: impl Fn(&Captures) -> String) {
    if let Cow::Owned(new) = re.replace_all(text, |c: &Captures| with(c)) {
        *text = Cow::Owned(new);
    }
}

impl Masker {
    /// The same secret gives the same pseudonyms, so values can be compared between runs.
    pub fn new(secret: &[u8]) -> Self {
        Self { k0: siphash(1, 2, secret), k1: siphash(3, 4, secret), names: None }
    }

    /// Also masks these names of people or computers, wherever they stand as a word of their own.
    pub fn with_names<'a>(mut self, names: impl IntoIterator<Item = &'a str>) -> Result<Self, String> {
        let mut names: Vec<&str> = names.into_iter().collect();
        names.sort_by_key(|name| std::cmp::Reverse(name.len())); // the first that matches wins: full names before parts
        let spellings = names.into_iter().map(spellings).collect::<Result<Vec<_>, _>>()?;
        if !spellings.is_empty() {
            let regex = Regex::new(&format!("(?i){}", spellings.join("|")));
            self.names = Some(regex.map_err(|_| "too many names")?);
        }
        Ok(self)
    }

    /// Only the listed names; `line` does this too.
    pub fn listed<'a>(&self, text: &'a str) -> Cow<'a, str> {
        let Some(names) = &self.names else { return Cow::Borrowed(text) };
        // part of a longer word or number: `anna` in `Joanna`
        let joined = |a: Option<char>, b: Option<char>| {
            a.zip(b).is_some_and(|(a, b)| (a.is_alphabetic() && b.is_alphabetic()) || (a.is_numeric() && b.is_numeric()))
        };
        let (mut out, mut copied, mut from) = (String::new(), 0, 0);
        while let Some(found) = names.find_at(text, from) {
            let word = found.as_str();
            if joined(text[..found.start()].chars().next_back(), word.chars().next())
                || joined(word.chars().next_back(), text[found.end()..].chars().next())
            {
                from = found.start() + word.chars().next().map_or(1, char::len_utf8);
                continue;
            }
            let plain: String = word.chars().filter(|c| c.is_alphanumeric()).flat_map(char::to_lowercase).collect();
            out += &text[copied..found.start()];
            out += &self.pseudonym("u", &plain);
            (copied, from) = (found.end(), found.end());
        }
        if copied == 0 { Cow::Borrowed(text) } else { Cow::Owned(out + &text[copied..]) }
    }

    /// Lets summaries say which key made them, without revealing it.
    pub fn fingerprint(&self) -> String {
        format!("{:08x}", siphash(self.k0, self.k1, b"fingerprint") as u32)
    }

    pub(crate) fn pseudonym(&self, prefix: &str, value: &str) -> String {
        format!("{prefix}:{:08x}", siphash(self.k0, self.k1, value.as_bytes()) as u32)
    }

    /// Whole words only, so that `std::fs` is not taken for the address `d::f`.
    fn ipv6(&self, text: &str) -> Option<String> {
        let mut out = String::new();
        let mut copied = 0;
        let word = |c: char| c.is_ascii_alphanumeric() || c == ':' || c == '_';
        let mut start = 0;
        for piece in text.split(|c| !word(c)) {
            let mut from = start;
            start += piece.len() + text[start + piece.len()..].chars().next().map_or(0, char::len_utf8);
            if piece.bytes().filter(|&b| b == b':').count() < 2 {
                continue;
            }
            let mut rest = piece;
            // "src:2001:db8::1" and "2001:db8::1:" hold an address as well
            loop {
                let end = if rest.ends_with("::") { rest } else { rest.trim_end_matches(':') };
                // with a digit in it: `a::b` is far more often code
                if end.bytes().any(|b| b.is_ascii_digit()) && end.parse::<Ipv6Addr>().is_ok() {
                    out.push_str(&text[copied..from]);
                    out.push_str(&self.pseudonym("ip", end));
                    copied = from + end.len();
                    break;
                }
                let Some((head, tail)) = rest.split_once(':') else { break };
                if head.bytes().all(|b| b.is_ascii_hexdigit()) && head.len() <= 4 {
                    break;
                }
                from += head.len() + 1;
                rest = tail;
            }
        }
        (copied > 0).then(|| out + &text[copied..])
    }

    pub fn line<'a>(&self, line: &'a str) -> Cow<'a, str> {
        let mut text = Cow::Borrowed(line);
        if line.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            text = Cow::Owned(line.chars().map(|c| if c.is_control() && c != '\t' { ' ' } else { c }).collect());
        }
        let bytes = line.as_bytes();
        if bytes.windows(6).any(|w| w.eq_ignore_ascii_case(b"bearer") || w[..5].eq_ignore_ascii_case(b"basic")) {
            replace(&mut text, &BEARER, |c| format!("{} <secret>", &c[1]));
        }
        if line.contains("eyJ") {
            replace(&mut text, &JWT, |_| "<secret>".into());
        }
        let hinted = HINT.is_match(line);
        if hinted {
            replace(&mut text, &COOKIE, |c| format!("{}<secret>", &c[1]));
            replace(&mut text, &SECRET, |c| format!("{}<secret>", &c[1]));
        }
        if line.contains('=') && line.contains(['?', '&']) {
            replace(&mut text, &QUERY, |c| format!("{}=<v>", &c[1]));
        }
        if line.contains("Users") || line.contains("/home/") {
            replace(&mut text, &HOME, |c| {
                if &c[2] == "Shared" || c[2].starts_with('<') || (&c[1] == "/home/" && c[3].is_empty()) {
                    c[0].to_string()
                } else {
                    format!("{}{}{}", &c[1], self.pseudonym("u", &c[2]), &c[3])
                }
            });
        }
        if line.contains('@') {
            replace(&mut text, &EMAIL, |c| format!("<user>@{}", &c[1]));
        }
        // in many applications it is the name of a person's file, order or session
        if has_run(bytes, 32, |b| b.is_ascii_hexdigit() || b == b'-', |b| b != b'-') {
            replace(&mut text, &UUID, |c| self.pseudonym("uuid", &c[0].to_ascii_lowercase()));
        }
        if has_run(bytes, 13, |b| b.is_ascii_digit() || b == b' ' || b == b'-', |b| b.is_ascii_digit()) {
            replace(&mut text, &CARD, |c| {
                if c.get(1).is_none() && luhn(&c[0]) { "<card>".into() } else { c[0].to_string() }
            });
        }
        if line.contains('.') {
            replace(&mut text, &IPV4, |c| {
                let start = c.get(1).map_or(0, |p| p.len());
                if start == 0 && c[0].parse::<Ipv4Addr>().is_ok() {
                    self.pseudonym("ip", &c[0])
                } else {
                    c[0].to_string() // a version number, or not an address
                }
            });
        }
        if has_run(bytes, 2, |b| b.is_ascii_hexdigit() || b == b':', |b| b == b':')
            && let Some(new) = self.ipv6(&text)
        {
            text = Cow::Owned(new);
        }
        if hinted {
            let person = |c: &Captures| {
                let value = c[2].trim_matches(['"', '\'', '\\']);
                // an address was masked already and keeps its domain
                if value.starts_with('<') { c[0].to_string() } else { format!("{}{}", &c[1], self.pseudonym("u", value)) }
            };
            replace(&mut text, &PERSON, person);
            replace(&mut text, &PERSON_WORDS, person);
        }
        if has_run(bytes, 24, |b| b.is_ascii_hexdigit(), |_| true) {
            replace(&mut text, &LONG_HEX, |_| "<secret>".into());
        }
        if let Cow::Owned(new) = self.listed(&text) {
            text = Cow::Owned(new);
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mask(line: &str) -> String {
        Masker::new(b"test").line(line).into_owned()
    }

    #[test]
    fn listed_names_are_masked_in_every_usual_spelling() {
        let masker = Masker::new(b"test").with_names(["Anna Rossi", "anna", "Zoë", "build-box.7", "O'Neil (ext)"]).unwrap();
        let person = masker.pseudonym("u", "annarossi");
        for written in ["Anna Rossi", "ANNA  ROSSI", "anna.rossi", "anna_rossi", "AnnaRossi", "anna-rossi"] {
            assert_eq!(masker.line(&format!("call from {written}, again")), format!("call from {person}, again"));
        }
        for line in ["Anna's Mac", "anna2 joined", "x_anna_y", "(ZOË)", "on Build-Box.7:", "by O'Neil (ext)", "at anna.example", "mail bob@anna.example"] {
            let out = masker.line(line).to_lowercase();
            assert!(out.contains("u:") && !["anna", "zoë", "build", "neil"].iter().any(|n| out.contains(n)), "{line} -> {out}");
        }
        for line in ["Joanna called", "annals of history", "savannah anna\u{e8}"] {
            assert_eq!(masker.line(line), line);
        }
        // a rejected match does not hide a good one right after it
        assert!(masker.line("annanna anna").ends_with(&masker.pseudonym("u", "anna")));
        assert_eq!(Masker::new(b"test").with_names([]).unwrap().line("anna"), "anna");
        for bad in ["a", "-", "7"] {
            assert!(Masker::new(b"test").with_names([bad]).is_err(), "{bad} would match nearly everything");
        }
    }

    #[test]
    fn uuids_become_pseudonyms() {
        let id = "550e8400-e29b-41d4-a716-446655440000";
        let hidden = mask(id);
        assert!(hidden.starts_with("uuid:") && hidden.len() == 13, "{hidden}");
        assert_eq!(mask(&id.to_uppercase()), hidden);
        assert_eq!(mask(&format!("file={id}.pdf upload_{id}, {{{id}}}")), format!("file={hidden}.pdf upload_{hidden}, {{{hidden}}}"));
        // digits only, which could pass for card numbers
        assert!(mask("x 41111111-1111-1111-1111-111111111111").starts_with("x uuid:"));
        for line in ["2026-12-01-10-00", "a-b-c-d-e", "550e8400-e29b-41d4-a716"] {
            assert_eq!(mask(line), line);
        }
    }

    #[test]
    fn home_folders_do_not_name_their_owner() {
        for line in ["open /Users/anna/Library/x.db", "open /home/anna/x", "file:///Users/anna/x", "in \"/Users/anna\"", r"C:\Users\anna\x"] {
            let out = mask(line);
            assert!(!out.contains("anna") && out.contains("u:"), "{out}");
        }
        for line in ["GET /home/index.html", "GET /users/42", "/Users/Shared/x"] {
            assert_eq!(mask(line), line);
        }
        assert_eq!(mask("/Users/anna/a").split('/').nth(2), mask("x /Users/anna/b").split('/').nth(2));
    }

    #[test]
    fn email_keeps_only_the_domain() {
        let out = mask("status=sent to=anna.rossi@corp.example template=receipt");
        assert!(!out.contains("anna") && out.contains("<user>@corp.example"), "{out}");
    }

    #[test]
    fn addresses_and_users_become_stable_pseudonyms() {
        let a = mask("login failed user=551 ip=203.0.113.7 from 2001:db8::1");
        assert_eq!(a, mask("login failed user=551 ip=203.0.113.7 from 2001:db8::1"));
        assert!(!a.contains("203.0.113.7") && !a.contains("=551") && !a.contains("2001:db8"), "{a}");
        assert_ne!(a, mask("login failed user=552 ip=203.0.113.8 from 2001:db8::2"));
        assert_ne!(a, Masker::new(b"other").line("login failed user=551 ip=203.0.113.7 from 2001:db8::1"));
        assert_ne!(Masker::new(b"test").fingerprint(), Masker::new(b"other").fingerprint());
    }

    #[test]
    fn secrets_and_cards_are_removed() {
        let out = mask(
            "Authorization: Bearer abc.def.ghi password=hunter2 api_key=sk-12345 card 4111 1111 1111 1111 \
             GET /reset?token=deadbeefcafe&email=a@b.example jwt eyJhbGc.eyJzdWI.c2ln id 0123456789abcdef01234567",
        );
        for secret in ["abc.def.ghi", "hunter2", "sk-12345", "4111", "deadbeefcafe", "a@b", "eyJ", "0123456789abcdef"] {
            assert!(!out.contains(secret), "{secret} survived in {out}");
        }
    }

    #[test]
    fn ordinary_numbers_times_and_browser_versions_survive() {
        let line = "2026-12-01T10:02:11Z job=sync item=4711 attempt=57 amount=49.90 order=1234567890123 \
                    Chrome/131.0.0.0 v1.2.3.4.5 [01/Dec/2026:10:02:11 +0000]";
        assert_eq!(mask(line), line);
    }

    #[test]
    fn control_characters_are_removed() {
        assert_eq!(mask("a\u{1b}[31mb\0c"), "a [31mb c");
    }

    #[test]
    fn secrets_are_found_however_they_are_written() {
        for line in [
            r#"password="hunter2""#, "db_password=hunter2", "access_token=hunter2", "client-secret=hunter2", "password: hunter2",
            r#"payload {"password":"hunter2","a":1}"#, r#"payload {\"password\": \"hunter2\"}"#, "{'apiKey': 'hunter2'}",
            "PASSWORD=hunter2", "Cookie: theme=dark; sid=hunter2", "password => hunter2", r#"token="two hunter2 words""#,
        ] {
            assert!(!mask(line).contains("hunter2"), "{line} -> {}", mask(line));
        }
    }

    #[test]
    fn people_are_found_however_they_are_written() {
        for line in [
            "user=anna.rossi ok", "username=anna", r#"user="anna rossi" ok"#, "user: anna", r#"{"user_name":"anna"}"#,
            "Invalid user anna from 1.2.3.4", "session opened for user anna by x", "Failed password for anna from 1.2.3.4", "Failed password for invalid user anna from 1.2.3.4",
            r#"{"full_name": "anna rossi"}"#, "User=anna",
        ] {
            let out = mask(line);
            assert!(!out.contains("anna") && !out.contains("rossi"), "{line} -> {out}");
        }
        assert_eq!(mask("user login failed"), "user login failed");
        assert!(mask("user=a.b@corp.example").contains("<user>@corp.example"));
    }

    #[test]
    fn ipv6_is_found_next_to_punctuation_and_code_is_left_alone() {
        for line in ["from 2001:db8::1: refused", "[2001:db8::1]:443", "src:2001:db8::1", "ip=2001:db8::1,x"] {
            assert!(!mask(line).contains("db8"), "{line} -> {}", mask(line));
        }
        for line in ["std::fs failed", "Cache::add", "a::b", "at 10:02:11"] {
            assert_eq!(mask(line), line);
        }
    }

    #[test]
    fn separate_numbers_are_not_a_card() {
        for i in 0..200 {
            let line = format!("081109 2036{:02} {} INFO x {}", i % 60, 100 + i, 1_798_797_600_000u64 + i);
            assert_eq!(mask(&line), line);
        }
        assert_eq!(mask("paid 4111-1111-1111-1111 and 378282246310005"), "paid <card> and <card>");
    }
}
