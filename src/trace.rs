//! Stack traces: many lines that are one event, named after the exception and the place in your own code.

use regex::Regex;
use std::sync::LazyLock;

const MAX_NAME: usize = 100;
/// Undated lines just before the first frame (a quoted source line, a message on several lines) belong to it.
const MAX_BEFORE: u64 = 20;

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("a constant pattern")
}

/// `com.shop.PayError: declined`, possibly after what the runtime puts in front
static NAMED: LazyLock<Regex> = LazyLock::new(|| {
    regex(r#"^(?:Exception in thread "[^"]*" |Unhandled exception\. |(?:PHP )?Fatal error: +|Uncaught )*([A-Za-z_][\w.$\\]*)(?::|$| \[| in )"#)
});
static KIND: LazyLock<Regex> = LazyLock::new(|| regex(r"(?:Exception|Error|Throwable|Interrupt|Exit|Fault|Timeout|Failure)$"));
/// Java, JavaScript and .NET: `at name(place)`
static AT: LazyLock<Regex> = LazyLock::new(|| regex(r"^at (?:async |new )*(\S+?)(?: \[as \S+\])? ?\(([^)]*)\)(.*)$"));
static AT_FILE: LazyLock<Regex> = LazyLock::new(|| regex(r"^at (?:async )?(\S+?):\d+(?::\d+)?$"));
static PYTHON: LazyLock<Regex> = LazyLock::new(|| regex(r#"^File "([^"]+)", line \d+(?:, in (.+))?$"#));
static PHP: LazyLock<Regex> = LazyLock::new(|| regex(r"^#\d+ (.+?)(?:\(\d+\))?: ([^(]+)\("));
static RUBY: LazyLock<Regex> = LazyLock::new(|| regex(r"^(from )?(\S+\.rb):\d+:in [`']([^']+)'(?:.*\(([A-Z][\w:]*)\)$)?"));
static RUST: LazyLock<Regex> = LazyLock::new(|| regex(r"^thread '[^']*'.* panicked at (?:.*, )?([\w./\\-]+\.rs):\d+"));
/// An exception somewhere in a log message
static INSIDE: LazyLock<Regex> = LazyLock::new(|| regex(r"[A-Za-z_][\w.$\\]*(?:Exception|Error)\b"));
/// Numbers a compiler gives to lambdas change with every build.
static BUILD_NUMBER: LazyLock<Regex> = LazyLock::new(|| regex(r"\$\d+|\$\$.*"));

const LIBRARIES: [&str; 20] = [
    "java.", "javax.", "jdk.", "sun.", "kotlin.", "kotlinx.", "scala.", "System.", "Microsoft.", "org.springframework.",
    "org.apache.", "org.hibernate.", "io.netty.", "reactor.", "com.fasterxml.", "okhttp3.", "runtime.", "panic", "net/http.", "reflect.",
];
const LIBRARY_PLACES: [&str; 8] =
    ["node_modules/", "node:", "internal/", "site-packages/", "dist-packages/", "/lib/python", "/vendor/", "/gems/"];

#[derive(Debug, PartialEq)]
pub enum Part {
    Frame { name: String, own: bool },
    /// The exception behind the one named before
    Cause(String),
    /// A line that may name an exception; `sure` when the name says so
    Named { name: String, sure: bool },
    /// Name and place in one line
    Whole { name: String, frame: String },
    Python,
    /// "During handling of the above exception": the next trace is a consequence of this one
    Chain,
    Start,
    /// Belongs to a trace if there is one
    More,
    Text,
}

fn tidy(name: &str) -> String {
    let name = BUILD_NUMBER.replace_all(name, "");
    let keep = |c: &char| c.is_alphanumeric() || "._$:/\\<>()*-#`".contains(*c);
    name.chars().filter(keep).take(MAX_NAME).collect()
}

fn file(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

fn frame(name: &str, place: &str) -> Part {
    let own = !LIBRARIES.iter().any(|l| name.starts_with(l)) && !LIBRARY_PLACES.iter().any(|l| place.contains(l)) && !place.starts_with('<');
    Part::Frame { name: tidy(name), own }
}

fn at(text: &str) -> Option<Part> {
    if let Some(found) = AT.captures(text) {
        let (name, place) = (&found[1], &found[2]);
        let located = place.contains(':') || place.starts_with('<') || matches!(place, "Native Method" | "Unknown Source" | "native");
        if !located && !name.contains('.') {
            return None;
        }
        // "java.base/java.net.Socket.read"
        let name = name.rsplit('/').next().unwrap_or(name);
        return Some(frame(name, &format!("{place}{}", &found[3]).replace("<anonymous>", "")));
    }
    let found = AT_FILE.captures(text)?;
    Some(frame(file(&found[1]), &found[1]))
}

/// What a line would be in a stack trace. `go`: inside a Go trace, where frames look like calls.
fn part(line: &str, go: bool) -> Part {
    let text = line.trim();
    let indented = line.starts_with([' ', '\t']);
    let more = ["... ", "--- End", "created by ", "note: run with", "thrown in "];
    if text.is_empty() || more.iter().any(|m| text.starts_with(m)) {
        return Part::More;
    }
    if text.starts_with("at ")
        && let Some(found) = at(text)
    {
        return found;
    }
    if text.starts_with("File \"")
        && let Some(found) = PYTHON.captures(text)
    {
        let name = format!("{}:{}", file(&found[1]), found.get(2).map_or("", |m| m.as_str()));
        return frame(&name, &found[1]);
    }
    if text.starts_with('#') {
        if let Some(found) = PHP.captures(text) {
            return frame(&found[2], &found[1]);
        }
        return Part::More;
    }
    if text.contains(".rb:")
        && let Some(found) = RUBY.captures(text)
    {
        let name = format!("{}:{}", file(&found[2]), &found[3]);
        return match found.get(4).filter(|_| found.get(1).is_none()) {
            Some(kind) => Part::Whole { name: tidy(kind.as_str()), frame: tidy(&name) },
            None => frame(&name, &found[2]),
        };
    }
    if text.starts_with("thread '")
        && let Some(found) = RUST.captures(text)
    {
        return Part::Whole { name: "panic".into(), frame: tidy(&found[1]) };
    }
    if text.starts_with("Traceback (most recent call last)") {
        return Part::Python;
    }
    if text.starts_with("During handling of the above") || text.starts_with("The above exception was") {
        return Part::Chain;
    }
    if (text.starts_with("goroutine ") && text.ends_with("]:")) || text == "Stack trace:" || text == "stack backtrace:" {
        return Part::Start;
    }
    let cause = ["Caused by: ", "---> ", "Suppressed: "].iter().find_map(|c| text.strip_prefix(c));
    if let Some(found) = cause.and_then(|c| NAMED.captures(c)) {
        return Part::Cause(tidy(&found[1]));
    }
    if indented {
        return Part::More;
    }
    if go
        && text.ends_with(')')
        && let Some((name, _)) = text.rsplit_once('(')
    {
        return frame(name, "");
    }
    if text.starts_with("panic: ") || text.starts_with("fatal error: ") {
        return Part::Named { name: "panic".into(), sure: true };
    }
    match NAMED.captures(text) {
        Some(found) => Part::Named { name: tidy(&found[1]), sure: KIND.is_match(&found[1]) },
        None => Part::Text,
    }
}

/// One trace that has ended.
#[derive(Debug, PartialEq)]
pub struct Found {
    exception: Option<String>,
    frame: Option<String>,
    /// The line that names the exception
    pub headline: String,
    pub lines: u64,
}

impl Found {
    /// `KeyError at pay.py:charge`; the log line before the trace helps when the trace has no name of its own.
    pub fn title(&self, before: &str) -> String {
        let inside = || INSIDE.find_iter(before).last().map(|m| tidy(m.as_str()));
        let exception = self.exception.clone().or_else(inside).unwrap_or_else(|| "unknown".into());
        format!("{exception} at {}", self.frame.as_deref().unwrap_or("unknown"))
    }
}

#[derive(Default)]
struct Open {
    exception: Option<String>,
    headline: String,
    frame: Option<(String, bool)>,
    lines: u64,
    python: bool,
    /// Python names the exception after the frames
    finished: bool,
    chained: bool,
    /// A cause was named: its frames replace those before
    fresh: bool,
    /// Rust puts the message on the line after
    message_follows: bool,
}

/// Puts traces together from lines, one at a time.
#[derive(Default)]
pub struct Builder {
    open: Option<Open>,
    go: bool,
    /// (exception, sure, line)
    named: Option<(String, bool, String)>,
    /// Lines that belong to nothing so far
    loose: u64,
}

impl Builder {
    pub fn is_open(&self) -> bool {
        self.open.is_some()
    }

    /// Whether a line that has a date of its own is still part of a trace.
    pub fn wants(&self, line: &str) -> bool {
        match (part(line, self.go), &self.open) {
            (Part::Frame { .. } | Part::Python | Part::Start | Part::Whole { .. }, _) => true,
            (Part::Cause(_) | Part::More | Part::Chain, open) => open.is_some(),
            (Part::Named { .. } | Part::Text, Some(open)) => open.message_follows || (open.python && !open.finished),
            (Part::Named { .. } | Part::Text, None) => false,
        }
    }

    /// Whether a line is more likely the middle of a trace than an event.
    pub fn belongs(&self, line: &str) -> bool {
        !matches!(part(line, false), Part::Text | Part::Named { sure: false, .. })
    }

    /// Whether a trace could start with this line.
    pub fn names(&self, line: &str) -> bool {
        matches!(part(line, false), Part::Named { .. })
    }

    fn close(&mut self) -> Option<Found> {
        self.go = false;
        let open = self.open.take()?;
        Some(Found { exception: open.exception, frame: open.frame.map(|f| f.0), headline: open.headline, lines: open.lines })
    }

    /// The trace being read, opened with the loose lines before it if there is none.
    fn opened(&mut self) -> &mut Open {
        if self.open.is_none() {
            let mut open = Open::default();
            if self.loose <= MAX_BEFORE {
                open.lines = std::mem::take(&mut self.loose);
            }
            if let Some((name, _, line)) = self.named.take() {
                (open.exception, open.headline) = (Some(name), line);
            }
            self.open = Some(open);
        }
        self.open.as_mut().expect("just opened")
    }

    /// Takes a line; gives back the trace that ended before it, if one did.
    pub fn feed(&mut self, line: &str) -> Option<Found> {
        let part = part(line, self.go);
        let mut ended = None;
        if let Some(open) = &mut self.open
            && std::mem::take(&mut open.message_follows)
            && matches!(part, Part::Text | Part::Named { .. })
        {
            open.lines += 1;
            return None;
        }
        match part {
            Part::Frame { name, own } => {
                let open = self.opened();
                open.lines += 1;
                let better = match &open.frame {
                    None => true,
                    Some((_, had_own)) if open.python => !open.finished && (own || !had_own),
                    Some((_, had_own)) => own && (!had_own || open.fresh),
                };
                if better {
                    open.frame = Some((name, own));
                    open.fresh &= !own;
                }
            }
            Part::Cause(name) => match &mut self.open {
                Some(open) => {
                    open.lines += 1;
                    line.trim().clone_into(&mut open.headline);
                    (open.exception, open.fresh) = (Some(name), true);
                }
                None => {
                    self.loose += 1;
                    self.named = Some((name, true, line.trim().to_string()));
                }
            },
            Part::Whole { name, frame } => {
                ended = self.close();
                self.named = None;
                let open = self.opened();
                open.lines += 1;
                open.message_follows = name == "panic";
                (open.exception, open.headline, open.frame) = (Some(name), line.trim().to_string(), Some((frame, true)));
            }
            Part::Python => {
                if self.open.as_ref().is_some_and(|open| !open.chained) {
                    ended = self.close();
                }
                self.named = None;
                let open = self.opened();
                open.lines += 1;
                (open.python, open.chained) = (true, false);
            }
            Part::Start => {
                self.go |= line.trim().starts_with("goroutine ");
                self.opened().lines += 1;
            }
            Part::Chain | Part::More if self.open.is_some() => {
                let open = self.opened();
                open.lines += 1;
                open.chained |= part == Part::Chain;
            }
            Part::Named { name, .. } if self.open.as_ref().is_some_and(|open| open.python && !open.finished) => {
                let open = self.opened();
                open.lines += 1;
                (open.exception, open.headline, open.finished) = (Some(name), line.trim().to_string(), true);
            }
            // the second half of a chain ends like the first
            Part::Named { .. } | Part::Text if self.open.as_ref().is_some_and(|open| open.chained) => self.opened().lines += 1,
            Part::Named { name, sure } => {
                ended = self.close();
                self.loose += 1;
                if sure || !self.named.as_ref().is_some_and(|n| n.1) {
                    self.named = Some((name, sure, line.trim().to_string()));
                }
            }
            Part::Chain | Part::More | Part::Text => {
                ended = self.close();
                self.loose += u64::from(!line.trim().is_empty());
            }
        }
        ended
    }

    /// The end of the text, or a line that starts something else: the last trace and how many lines belonged to none.
    pub fn finish(&mut self) -> (Option<Found>, u64) {
        self.named = None;
        (self.close(), std::mem::take(&mut self.loose))
    }
}

/// `ValueError at pay.py:charge` for the trace in a text of several lines, and the line that names the exception.
pub fn read(text: &str) -> Option<(String, String)> {
    let mut builder = Builder::default();
    let first = text.lines().find_map(|line| builder.feed(line));
    let found = first.or_else(|| builder.finish().0)?;
    Some((found.title(""), found.headline))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CASES: [(&str, &str, &str); 11] = [
        ("java, root cause, library frames skipped",
         "com.shop.PayException: failed for order 17\n\tat com.shop.Pay.charge(Pay.java:42)\n\tat com.shop.Main.main(Main.java:3)\nCaused by: java.net.SocketTimeoutException: Read timed out\n\tat java.base/java.net.Socket.read(Socket.java:99)\n\tat com.shop.Http.post(Http.java:7)\n\t... 2 more",
         "java.net.SocketTimeoutException at com.shop.Http.post"),
        ("java thread", "Exception in thread \"main\" java.lang.NullPointerException\n\tat com.shop.A.b(A.java:1)", "java.lang.NullPointerException at com.shop.A.b"),
        ("java, only library frames", "java.io.IOException: x\n\tat java.base/java.io.File.read(File.java:1)", "java.io.IOException at java.io.File.read"),
        ("python, innermost own frame",
         "Traceback (most recent call last):\n  File \"/app/main.py\", line 3, in run\n    pay()\n  File \"/app/pay.py\", line 9, in charge\n    post()\n    ^^^^^^\n  File \"/usr/lib/python3.12/site-packages/requests/api.py\", line 1, in post\n    x()\nrequests.exceptions.Timeout: slow",
         "requests.exceptions.Timeout at pay.py:charge"),
        ("python, first of a chain is the origin",
         "Traceback (most recent call last):\n  File \"/app/a.py\", line 3, in get\n    d[k]\nKeyError: 'x'\n\nDuring handling of the above exception, another exception occurred:\n\nTraceback (most recent call last):\n  File \"/app/b.py\", line 3, in run\n    get()\nRuntimeError: no",
         "KeyError at a.py:get"),
        ("node",
         "/app/pay.js:4\n    x.y.z\n        ^\n\nTypeError: Cannot read properties of undefined (reading 'z')\n    at node:internal/fs:3:4\n    at async Object.charge (/app/pay.js:4:5)\n    at run (/app/node_modules/x/i.js:1:1)",
         "TypeError at Object.charge"),
        ("dotnet",
         "System.InvalidOperationException: no\n ---> System.TimeoutException: slow\n   at System.Net.Http.Send(String s)\n   at Shop.Pay.Charge(String a, Int32 b) in C:\\src\\Pay.cs:line 12\n   --- End of inner exception stack trace ---\n   at Shop.Main.Run()",
         "System.TimeoutException at Shop.Pay.Charge"),
        ("go",
         "panic: runtime error: index out of range [5] with length 3\n\ngoroutine 1 [running]:\nruntime.gopanic(0x1)\n\t/usr/local/go/src/runtime/panic.go:9 +0x1\nmain.(*Shop).Charge(0xc000012345, 0x5)\n\t/app/main.go:12 +0x1d\nmain.main()\n\t/app/main.go:5 +0x1",
         "panic at main.(*Shop).Charge"),
        ("rust", "thread 'main' panicked at src/pay.rs:12:5:\nindex out of bounds\nnote: run with `RUST_BACKTRACE=1` environment variable to display a backtrace", "panic at src/pay.rs"),
        ("php",
         "PHP Fatal error:  Uncaught Shop\\PayError: no in /app/pay.php:12\nStack trace:\n#0 /app/vendor/x/y.php(3): X->y()\n#1 /app/index.php(42): Shop\\Pay->charge()\n#2 {main}\n  thrown in /app/pay.php on line 12",
         "Shop\\PayError at Shop\\Pay->charge"),
        ("ruby", "/app/pay.rb:3:in `charge': declined (PaymentError)\n\tfrom /app/main.rb:9:in `<main>'", "PaymentError at pay.rb:charge"),
    ];

    #[test]
    fn languages() {
        for (language, text, expected) in CASES {
            assert_eq!(read(text).map(|t| t.0).as_deref(), Some(expected), "{language}");
        }
    }

    #[test]
    fn the_same_fault_has_the_same_name_after_a_deploy() {
        let one = "a.B: 1\n\tat a.C.lambda$run$3(C.java:10)\n\tat a.D$$Lambda$14/0x00080.run(Unknown Source)";
        let two = "a.B: 2\n\tat a.C.lambda$run$4(C.java:99)";
        assert!(read(one).is_some());
        assert_eq!(read(one).unwrap().0, read(two).unwrap().0);
    }

    #[test]
    fn the_line_that_names_it_is_kept() {
        assert_eq!(read(CASES[1].1).unwrap().1, "Exception in thread \"main\" java.lang.NullPointerException");
    }

    #[test]
    fn prose_is_not_a_trace() {
        for text in ["", "one\ntwo", "meet at noon (UTC)\nor later", "  SELECT *\n  FROM orders\n  WHERE id = 3", "Error: disk full", "see File \"x\""] {
            assert_eq!(read(text), None, "{text}");
        }
    }
}
