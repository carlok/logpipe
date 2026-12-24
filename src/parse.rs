//! Turns one masked line into a pattern, a day and a few fields.
//!
//! Patterns are decided from the line alone, so lines can be handled in any order, on any core or host.

use crate::header::{self, is_error, stamp};

const MAX_WORDS: usize = 30;
pub const MAX_FIELDS: usize = 16;

#[derive(Debug, Default, PartialEq)]
pub struct Event {
    pub day: String,
    pub time: String,
    pub pattern: String,
    pub fields: Vec<(String, String)>,
    pub seconds: Option<f64>,
    /// The text as written, if the line had a time but no level: it may be part of a stack trace
    pub bare: Option<String>,
    /// A stack trace inside the event: its title and the line that names the exception
    pub trace: Option<(String, String)>,
}

#[derive(Debug, PartialEq)]
pub enum Parsed {
    Event(Event),
    /// An error or a 5xx response, unless they were asked for: the error tracker already shows it.
    Known(String),
    Unreadable,
}

/// Where a line comes from.
#[derive(Clone, Debug)]
pub struct Origin {
    pub source: String,
    /// When the file was last written: tells the year where the log leaves it out.
    pub today: String,
    /// Treat errors like any other line instead of only counting them
    pub errors: bool,
}

pub fn parse(origin: &Origin, line: &str) -> Parsed {
    web(origin, line).or_else(|| plain(origin, line)).unwrap_or(Parsed::Unreadable)
}

/// The pattern of what a line says and who says it
pub(crate) fn body(found: &header::Header) -> (String, Vec<(String, String)>) {
    let (text, fields) = shape(found.message);
    (found.speaker.map_or_else(|| text.clone(), |speaker| format!("{speaker}: {text}")), fields)
}

fn plain(origin: &Origin, line: &str) -> Option<Parsed> {
    let found = header::split(line, &origin.today)?;
    let level = found.level.unwrap_or("INFO");
    if is_error(level) && !origin.errors {
        return Some(Parsed::Known(found.stamp.day));
    }
    let (shape, fields) = body(&found);
    let pattern = format!("{} {level} {shape}", origin.source);
    let bare = found.level.is_none().then(|| found.bare.to_string());
    Some(Parsed::Event(Event { day: found.stamp.day, time: found.stamp.time, pattern, fields, bare, ..Event::default() }))
}

/// Access log in "common" or "combined" format, as nginx and Apache write it; `rt=<seconds>` at the end is used
fn web(origin: &Origin, line: &str) -> Option<Parsed> {
    let (ip, rest) = line.split_once(' ')?;
    let (_, rest) = rest.split_once('[')?;
    let (time, rest) = rest.split_once("] \"")?;
    let (request, rest) = rest.split_once("\" ")?;
    let mut words = request.split(' ');
    let (method, url) = (words.next()?, words.next()?);
    let status = rest.split(' ').next()?;
    if status.len() != 3 || !status.bytes().all(|b| b.is_ascii_digit()) || method.len() > 10 {
        return None;
    }
    let (stamp, _) = stamp(time, &origin.today)?;
    if status.starts_with('5') && !origin.errors {
        return Some(Parsed::Known(stamp.day));
    }
    let seconds = line.rsplit_once(" rt=").and_then(|(_, s)| s.trim().parse::<f64>().ok());
    Some(Parsed::Event(Event {
        day: stamp.day,
        time: stamp.time,
        pattern: format!("{} {method} {} {status}", origin.source, route(url, status)),
        fields: vec![("ip".to_string(), ip.to_string())],
        seconds: seconds.filter(|s| s.is_finite() && *s >= 0.0),
        ..Event::default()
    }))
}

/// The status, if this is the pattern of a request: `<source> <METHOD> <route> <status>`.
pub(crate) fn web_status(pattern: &str) -> Option<&str> {
    let mut words = pattern.split(' ');
    let (_, method, _, status) = (words.next()?, words.next()?, words.next()?, words.next()?);
    let web = words.next().is_none()
        && method.bytes().all(|b| b.is_ascii_uppercase())
        && status.len() == 3
        && status.bytes().all(|b| b.is_ascii_digit());
    web.then_some(status)
}

pub(crate) fn route(url: &str, status: &str) -> String {
    if status == "404" {
        return "{unknown}".into(); // paths that do not exist are attacker-chosen and would each look new
    }
    let path = url.split(['?', '#']).next().unwrap_or("");
    let segments: Vec<&str> = path
        .split('/')
        .map(|s| {
            let digits = s.bytes().filter(u8::is_ascii_digit).count();
            if s.starts_with("uuid:") || digits > 0 && (digits == s.len() || s.len() > 16) { "{id}" } else { s }
        })
        .collect();
    let path: String = segments.join("/").chars().take(80).collect();
    if path.contains(char::is_whitespace) { path.replace(char::is_whitespace, "%20") } else { path }
}

/// Words of a message; a quoted string, even after `key=`, is one word.
pub(crate) fn words(message: &str) -> impl Iterator<Item = &str> {
    let mut rest = message;
    std::iter::from_fn(move || {
        rest = rest.trim_start_matches([' ', '\t', '|']);
        if rest.is_empty() {
            return None;
        }
        let mut quoted = false;
        let end = rest
            .char_indices()
            .find(|&(_, c)| {
                quoted ^= c == '"';
                (c == ' ' || c == '|') && !quoted
            })
            .map_or(rest.len(), |(i, _)| i);
        let (word, tail) = rest.split_at(end);
        rest = tail;
        Some(word)
    })
}

const UNITS: [&str; 14] = ["B", "KB", "MB", "GB", "TB", "KiB", "MiB", "GiB", "bytes", "ms", "us", "ns", "s", "sec"];
const METHODS: [&str; 7] = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

fn bare(word: &str) -> &str {
    word.trim_matches(|c: char| !c.is_ascii_alphanumeric())
}

pub(crate) fn variable(value: &str) -> bool {
    let core = bare(value);
    value.starts_with(['"', '<', '\''])
        || value.starts_with("u:")
        || value.starts_with("ip:")
        || value.starts_with("uuid:")
        || value.bytes().any(|b| b.is_ascii_digit())
        || value.trim_start_matches(['(', '[', '"', '.', '~']).starts_with('/') && core.len() > 1 // a path
        || value.matches('/').count() > 2
        || core.len() >= 8 && core.bytes().all(|b| matches!(b, b'a'..=b'f')) // hexadecimal without digits
}

/// "Fri" or "Jul" in a date written out in a message
fn calendar(word: &str) -> bool {
    let word = word.trim_end_matches(',');
    word.len() == 3 && word.starts_with(|c: char| c.is_ascii_uppercase()) && header::is_calendar(word)
}

/// `sshd[24200]:` is `sshd:`
fn without_pid(word: &str) -> Option<&str> {
    let (name, rest) = word.split_once('[')?;
    let number = rest.strip_suffix("]:")?;
    (!name.is_empty() && !name.bytes().any(|b| b.is_ascii_digit()) && number.bytes().all(|b| b.is_ascii_digit())).then_some(name)
}

/// `"GET /items/42 HTTP/1.1"` as one quoted word
fn quoted_request(word: &str) -> Option<String> {
    let mut parts = word.strip_prefix('"')?.split([' ', '"']);
    let method = parts.next().filter(|m| METHODS.contains(m))?;
    Some(format!("{method} {}", route(parts.next()?, "")))
}

/// `key=value`, also with nothing after it, or `label:value` when the value is clearly one
fn key_value(word: &str) -> Option<(&str, char, &str)> {
    let at = word.find(['=', ':'])?;
    let (key, value) = (&word[..at], &word[at + 1..]);
    if key.is_empty() || key.len() > 40 || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return None;
    }
    if word.as_bytes()[at] == b'=' {
        return Some((key, '=', value));
    }
    let label = key.len() > 1 && !["ip", "uuid"].contains(&key) && key.bytes().all(|b| b.is_ascii_alphabetic());
    (label && variable(value) && !value.starts_with("//")).then_some((key, ':', value))
}

/// Values of a `key=` that are not worth a pattern of their own; the field keeps them.
fn switch(value: &str) -> bool {
    let core = bare(value).to_ascii_lowercase();
    matches!(core.as_str(), "" | "null" | "nil" | "none" | "true" | "false" | "yes" | "no")
}

pub(crate) fn shape(message: &str) -> (String, Vec<(String, String)>) {
    // logfmt: the message itself is a quoted value
    let logfmt = message.split_once("msg=\"").and_then(|(before, rest)| {
        let (text, after) = rest.split_once('"')?;
        Some(format!("{text} {before}{after}"))
    });
    let message = logfmt.as_deref().unwrap_or(message);
    let mut out: Vec<String> = Vec::new();
    let mut fields: Vec<(String, String)> = Vec::new();
    let mut words = words(message).take(MAX_WORDS).peekable();
    while let Some(word) = words.next() {
        let domain = word.split_once("<user>@").map(|(_, d)| d.trim_matches(|c: char| !c.is_ascii_alphanumeric()));
        let after_value = out.last().is_some_and(|w| w.ends_with("<*>"));
        if let Some((key, sign, value)) = key_value(word) {
            out.push(format!("{key}{sign}{}", if variable(value) || switch(value) { "<*>" } else { value }));
            if domain.is_none() && !value.is_empty() && fields.len() < MAX_FIELDS {
                fields.push((key.to_string(), value.trim_matches('"').chars().take(80).collect()));
            }
        } else if let Some(request) = quoted_request(word) {
            out.push(request);
        } else if let Some(name) = without_pid(word) {
            out.push(format!("{name}:"));
        } else if after_value && UNITS.contains(&bare(word)) {
            // "512 B" and "2 KB" are both a size
        } else if variable(word) || calendar(word) && words.peek().is_some_and(|next| variable(next) || calendar(next)) {
            // a list of values is one value, however long
            if out.last().is_none_or(|w| w != "<*>") {
                out.push("<*>".to_string());
            }
        } else {
            out.push(word.to_string());
        }
        if let Some(domain) = domain {
            fields.push(("domain".to_string(), domain.chars().take(80).collect()));
        }
    }
    (out.join(" ").chars().take(200).collect(), fields)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_patterns_name_their_source_and_can_be_told_apart() {
        let line = "203.0.113.7 - - [01/Dec/2026:10:00:00 +0000] \"GET /health HTTP/1.1\" 200 5 \"-\" \"x\"";
        assert_eq!(event("beta", line).pattern, "beta GET /health 200");
        for (pattern, status) in [("beta GET /health 200", Some("200")), ("web POST {unknown} 404", Some("404")),
                                  ("app INFO x", None), ("app INFO took long 200s", None), ("app ERROR a b", None),
                                  ("app GET /a 200 more", None), ("app EXCEPTION E at f", None)] {
            assert_eq!(web_status(pattern), status, "{pattern}");
        }
        assert_eq!(route("/a b\tc", "200"), "/a%20b%20c", "a pattern has four words");
    }

    #[test]
    fn a_masked_uuid_is_a_value() {
        for (message, expected) in [("opened uuid:abcdefab now", "opened <*> now"), ("file=uuid:abcdefab", "file=<*>"),
                                    ("GET \"GET /f/uuid:abcdefab HTTP/1.1\"", "GET GET /f/{id}")] {
            assert_eq!(shape(message).0, expected);
        }
    }

    fn origin(source: &str) -> Origin {
        Origin { source: source.into(), today: "2026-12-24".into(), errors: false }
    }

    fn event(source: &str, line: &str) -> Event {
        match parse(&origin(source), line) {
            Parsed::Event(e) => e,
            other => panic!("{line}: {other:?}"),
        }
    }

    fn pair(a: &str, b: &str) -> (String, String) {
        (a.into(), b.into())
    }

    #[test]
    fn words_that_carry_meaning_stay_and_values_go() {
        let ok = event("app", "2026-12-01T10:00:00Z INFO login ok user=u:ab ip=ip:cd");
        let bad = event("app", "2026-12-01T10:00:00Z INFO login failed user=u:ab ip=ip:cd");
        assert_eq!(ok.pattern, "app INFO login ok user=<*> ip=<*>");
        assert_ne!(ok.pattern, bad.pattern);
        let job = event("worker", "2026-12-01T10:00:00Z WARNING job=sync item=4711 attempt=3 timeout");
        assert_eq!(job.pattern, "worker WARNING job=sync item=<*> attempt=<*> timeout");
        assert_eq!(job.fields[1], pair("item", "4711"));
    }

    #[test]
    fn mail_domain_is_a_field_and_quotes_stay_together() {
        let e = event("mail", r#"2026-12-01T10:00:00Z WARNING status=bounced to=<user>@corp.example reason="550 no box""#);
        assert_eq!(e.pattern, "mail WARNING status=bounced to=<*> reason=<*>");
        assert!(e.fields.contains(&pair("domain", "corp.example")));
        assert!(e.fields.contains(&pair("reason", "550 no box")));
    }

    #[test]
    fn web_routes_lose_ids_and_unknown_paths_collapse() {
        let line = |url: &str, status: u16| {
            format!(r#"ip:ab - - [09/Dec/2026:10:00:00 +0000] "GET {url} HTTP/1.1" {status} 5 "-" "x" rt=0.25"#)
        };
        let e = event("web", &line("/products/42?ref=1", 200));
        assert_eq!((e.pattern.as_str(), e.day.as_str(), e.seconds), ("web GET /products/{id} 200", "2026-12-09", Some(0.25)));
        assert_eq!(event("web", &line("/a/b9f3c2d1e8a7b6c5d4e3", 200)).pattern, "web GET /a/{id} 200");
        assert_eq!(event("web", &line("/wp-login.php", 404)).pattern, "web GET {unknown} 404");
        assert_eq!(parse(&origin("web"), &line("/x", 502)), Parsed::Known("2026-12-09".into()));
    }

    #[test]
    fn errors_are_known_and_junk_is_unreadable() {
        assert_eq!(parse(&origin("app"), "2026-12-01T10:00:00Z ERROR boom"), Parsed::Known("2026-12-01".into()));
        for junk in ["", "hello", "2026-12-01 10:00 INFO x",
                     r#"1 - - [xx] "GET / H" 200"#, r#"1 - - [09/Xxx/2026:1] "GET / H" 200 "#, "ééééééééééé x y"] {
            assert_eq!(parse(&origin("app"), junk), Parsed::Unreadable, "{junk}");
        }
    }

    #[test]
    fn values_without_digits_are_values_too() {
        for (message, expected) in [
            ("sshd[24200]: closed", "sshd: closed"),
            ("loading /opt/app/run failed", "loading <*> failed"),
            ("size 512 B, free 2 KB)", "size <*> free <*>"),
            ("nodes 1 2 3 4 bad", "nodes <*> bad"),
            ("since Fri Jul 03 10:00:00 2026 ok", "since <*> ok"),
            ("mask=ffffffff on", "mask=<*> on"),
            (r#"1.2.3.4 "GET /items/42 HTTP/1.1" status: 200"#, "<*> GET /items/{id} status: <*>"),
            (r#"msg="cache miss" key=a1"#, "cache miss key=<*>"),
            ("May we go", "May we go"),
            ("logname= user=root tty:4 done:", "logname=<*> user=root tty:<*> done:"),
            ("Step_LSC|30002312|walked 12", "Step_LSC <*> walked <*>"),
            ("ws=null, on=true see http://a.example/1", "ws=<*> on=<*> see <*>"),
        ] {
            assert_eq!(shape(message).0, expected, "{message}");
        }
    }
}
