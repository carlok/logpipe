//! Finds the time and the level at the start of a log line, whatever wrote it.

/// A moment in UTC, as far as the line tells: a time without an offset is taken as it is.
#[derive(Debug, PartialEq, Clone)]
pub struct Stamp {
    pub day: String,
    pub time: String,
}

#[derive(Debug, PartialEq)]
pub struct Header<'a> {
    pub stamp: Stamp,
    pub level: Option<&'static str>,
    /// The component or process the line names as its author
    pub speaker: Option<&'a str>,
    pub message: &'a str,
    /// What the program wrote, indentation included, when only a time was put in front of it
    pub bare: &'a str,
}

const MONTHS: [&str; 12] = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
const WEEKDAYS: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];

/// One character per field: Y year, y two-digit year, M month, b month name, w weekday, D day, d day of one or two
/// digits (or padded with a space), h/m/s two digits, H/N/S one or two digits. Everything else is literal.
/// Longer ones come before those they contain.
const FORMATS: [&str; 19] = [
    "Y-M-DTh:m:s",
    "Y-M-D h:m:s",
    "Y-M-D-h.m.s",
    "Y/M/D h:m:s",
    "Y.M.D h:m:s",
    "D/b/Y:h:m:s",
    "D-b-Y h:m:s",
    "D b Y h:m:s",
    "w, D b Y h:m:s",
    "w b d h:m:s Y",
    "b d Y h:m:s",
    "b d h:m:s Y",
    "b d h:m:s",
    "YMD-H:N:S",
    "YMD h:m:s",
    "yMD hms",
    "y/M/D h:m:s",
    "M-D h:m:s",
    "M.D h:m:s",
];

const LEVELS: [(&str, &str); 26] = [
    ("TRACE", "TRACE"), ("VERBOSE", "TRACE"), ("DEBUG", "DEBUG"), ("DBG", "DEBUG"), ("INFO", "INFO"),
    ("INFORMATION", "INFO"), ("INF", "INFO"), ("NOTICE", "NOTICE"), ("WARN", "WARNING"), ("WARNING", "WARNING"),
    ("WRN", "WARNING"), ("ERROR", "ERROR"), ("ERR", "ERROR"), ("SEVERE", "ERROR"), ("CRITICAL", "CRITICAL"),
    ("CRIT", "CRITICAL"), ("FATAL", "FATAL"), ("PANIC", "FATAL"), ("EMERG", "FATAL"), ("EMERGENCY", "FATAL"),
    ("ALERT", "FATAL"), ("FAILURE", "ERROR"), ("FTL", "FATAL"), ("FINE", "DEBUG"), ("FINER", "DEBUG"),
    ("FINEST", "TRACE"),
];

pub fn level(word: &str) -> Option<&'static str> {
    LEVELS.iter().find(|(name, _)| name.eq_ignore_ascii_case(word)).map(|(_, level)| *level)
}

/// The levels as patterns name them, from the least to the most serious
const ORDER: [&str; 8] = ["TRACE", "DEBUG", "INFO", "NOTICE", "WARNING", "ERROR", "CRITICAL", "FATAL"];

pub fn rank(level: &str) -> Option<usize> {
    ORDER.iter().position(|l| *l == level)
}

/// Levels an error tracker is assumed to show already.
pub fn is_error(level: &str) -> bool {
    matches!(level, "ERROR" | "CRITICAL" | "FATAL")
}

/// Days since 1970 (Howard Hinnant's days-from-civil).
fn day_number(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

/// The date from the number of days since 1970 (civil-from-days).
pub fn date(days: i64) -> String {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

/// From seconds since 1970; only the years 2000 to 2099, so that other numbers are not taken for times.
pub fn from_seconds(seconds: i64) -> Option<Stamp> {
    if !(946_684_800..4_102_444_800).contains(&seconds) {
        return None;
    }
    let (day, s) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    Some(Stamp { day: date(day), time: format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60) })
}

fn digits(text: &str, least: usize, most: usize) -> Option<(i64, usize)> {
    let n = text.bytes().take(most).take_while(u8::is_ascii_digit).count();
    (n >= least).then(|| (text[..n].parse().expect("digits"), n))
}

fn name(text: &str, names: &[&str]) -> Option<i64> {
    let start = text.get(..3)?;
    names.iter().position(|n| n.eq_ignore_ascii_case(start)).map(|i| i as i64 + 1)
}

pub fn is_calendar(word: &str) -> bool {
    name(word, &MONTHS).or_else(|| name(word, &WEEKDAYS)).is_some()
}

/// Seconds east of UTC, and the length of what says so.
fn offset(text: &str) -> (i64, usize) {
    let body = text.strip_prefix(' ').unwrap_or(text);
    let space = text.len() - body.len();
    let sign = match body.as_bytes().first() {
        Some(b'Z') if space == 0 => return (0, 1),
        Some(b'+') => 1,
        Some(b'-') => -1,
        _ => return (0, 0),
    };
    let Some((hours, 2)) = digits(&body[1..], 2, 2) else { return (0, 0) };
    let colon = usize::from(body.as_bytes().get(3) == Some(&b':'));
    let Some((minutes, 2)) = body.get(3 + colon..).and_then(|t| digits(t, 2, 2)) else { return (0, 0) };
    let length = 5 + colon;
    let ends = body.as_bytes().get(length).is_none_or(|b| !b.is_ascii_alphanumeric());
    if ends && hours <= 14 && minutes < 60 { (sign * (hours * 3600 + minutes * 60), space + length) } else { (0, 0) }
}

/// Reads one format at the start of `text`. `today` decides the year where the log leaves it out.
fn read(format: &str, text: &str, today: &str) -> Option<(Stamp, usize)> {
    let (mut year, mut month, mut day, mut clock) = (None, 0, 0, [0i64; 3]);
    let mut at = 0;
    for field in format.chars() {
        let rest = text.get(at..)?;
        let (value, used) = match field {
            'Y' => digits(rest, 4, 4)?,
            'y' | 'M' | 'D' | 'h' | 'm' | 's' => digits(rest, 2, 2)?,
            'H' | 'N' | 'S' => digits(rest, 1, 2)?,
            'd' => match rest.strip_prefix(' ') {
                Some(padded) => digits(padded, 1, 1).map(|(v, n)| (v, n + 1))?,
                None => digits(rest, 1, 2)?,
            },
            'b' => (name(rest, &MONTHS)?, 3),
            'w' => (name(rest, &WEEKDAYS)?, 3),
            literal => (0, rest.starts_with(literal).then_some(1)?),
        };
        match field {
            'Y' => year = Some(value),
            'y' => year = Some(2000 + value),
            'M' | 'b' => month = value,
            'D' | 'd' => day = value,
            'h' | 'H' => clock[0] = value,
            'm' | 'N' => clock[1] = value,
            's' | 'S' => clock[2] = value,
            _ => {}
        }
        at += used;
    }
    // a second of 60 is a leap second
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || clock[0] > 23 || clock[1] > 59 || clock[2] > 60 {
        return None;
    }
    // fraction, then offset
    let rest = &text[at..];
    if rest.starts_with(['.', ',', ':'])
        && let Some((_, n)) = digits(&rest[1..], 1, 9)
    {
        at += 1 + n;
    }
    let (east, used) = offset(&text[at..]);
    at += used;
    if text[at..].starts_with(|c: char| c.is_ascii_alphanumeric()) {
        return None; // the digits go on: something else
    }
    let year = year.unwrap_or_else(|| {
        let this: i64 = today.get(..4).and_then(|y| y.parse().ok()).unwrap_or(1970);
        // "Dec 31" read on the first of January is last year's; one day of grace for clocks and zones
        let limit = today.get(5..7).zip(today.get(8..10)).and_then(|(m, d)| Some((m.parse().ok()?, d.parse::<i64>().ok()?)));
        let ahead = limit.is_some_and(|(m, d)| day_number(this, month, day) > day_number(this, m, d) + 1);
        if ahead { this - 1 } else { this }
    });
    let seconds = day_number(year, month, day) * 86_400 + clock[0] * 3600 + clock[1] * 60 + clock[2] - east;
    from_seconds(seconds).map(|stamp| (stamp, at))
}

/// A time at the very start of `text`, and how long it is.
pub fn stamp(text: &str, today: &str) -> Option<(Stamp, usize)> {
    let first = *text.as_bytes().first()?;
    // Kubernetes and glog: "I1224 10:00:00.000000"
    if matches!(first, b'I' | b'W' | b'E' | b'F') && text.as_bytes().get(1).is_some_and(u8::is_ascii_digit) {
        return read("MD h:m:s", &text[1..], today).map(|(s, n)| (s, n + 1));
    }
    let named = first.is_ascii_alphabetic();
    if !named && !first.is_ascii_digit() {
        return None;
    }
    FORMATS.iter().filter(|f| f.starts_with(['b', 'w']) == named).find_map(|format| read(format, text, today))
}

fn epoch(word: &str) -> Option<Stamp> {
    if !word.bytes().all(|b| b.is_ascii_digit()) || !matches!(word.len(), 10 | 13) {
        return None;
    }
    from_seconds(word[..10].parse().ok()?)
}

/// Where each of the first few words begins, without brackets, quotes or `time=` in front of it.
fn word_starts(line: &str) -> impl Iterator<Item = usize> {
    let mut at = 0;
    let words = line.split(' ').take(8).map(move |word| {
        let start = at;
        at += word.len() + 1;
        (start, word)
    });
    words.filter(|(_, w)| !w.is_empty()).map(|(start, word)| {
        let key = ["time=", "ts=", "timestamp="].iter().find_map(|k| word.strip_prefix(k)).unwrap_or(word);
        start + word.len() - key.trim_start_matches(['[', '(', '"', '<']).len()
    })
}

const SEPARATORS: [char; 10] = [' ', '\t', ']', ')', '|', ',', '-', ':', '"', ';'];

/// The level near the start of `text`, and what follows it. Words of a sentence end the search.
fn find_level(text: &str) -> Option<(&'static str, &str)> {
    let mut at = 0;
    for word in text.split([' ', '|', '\t']).take(12) {
        let end = at + word.len();
        let bare = word.trim_matches(|c: char| !c.is_ascii_alphabetic());
        let marked = word.starts_with(['[', '<', '(']) || word.ends_with(':') || word.starts_with("level=") || word.starts_with("lvl=");
        let bare = bare.strip_prefix("level=").or(bare.strip_prefix("lvl=")).unwrap_or(bare);
        let shouted = bare.starts_with(|c: char| c.is_ascii_uppercase());
        if (marked || shouted)
            && let Some(level) = level(bare)
        {
            return Some((level, &text[end..]));
        }
        let header = word.is_empty()
            || word.starts_with(['[', '('])
            || !word.bytes().any(|b| b.is_ascii_lowercase())
            || word.bytes().any(|b| b.is_ascii_digit());
        if !header {
            return None;
        }
        at = (end + 1).min(text.len());
    }
    None
}

/// Android's "1702  2395 D Tag: message"
fn letter_level(text: &str) -> Option<(&'static str, &str)> {
    let mut words = text.split(' ').filter(|w| !w.is_empty());
    let number = |w: &str| w.bytes().all(|b| b.is_ascii_digit());
    if !(number(words.next()?) && number(words.next()?)) {
        return None;
    }
    let letter = words.next()?;
    let level = match letter {
        "V" => "TRACE",
        "D" => "DEBUG",
        "I" => "INFO",
        "W" => "WARNING",
        "E" => "ERROR",
        "F" => "FATAL",
        _ => return None,
    };
    text.split_once(&format!(" {letter} ")).map(|(_, rest)| (level, rest))
}

/// "host sshd[123]: message" as the name of the process and its message. The kernel and some others give no number;
/// they are recognised only where the time is written as syslog does, since "retrying payment: failed" looks the same.
fn syslog(text: &str, classic: bool) -> Option<(&str, &str)> {
    let (_, rest) = text.split_once(' ')?;
    let (process, message) = rest.split_once(": ")?;
    // macOS: "sandboxd[129] ([31211]): message"
    let process = process.split_once(" (").map_or(process, |(process, _)| process);
    let name = process.split(['[', '(']).next()?;
    let numbered = process.ends_with(']') && process.contains('[');
    ((numbered || classic) && !name.is_empty() && !process.contains(' ')).then_some((name, message))
}

/// "component|1234|message": the component, and the message without them
fn piped(text: &str) -> Option<(&str, &str)> {
    let field = |text: &'_ str| -> Option<(usize, usize)> {
        let end = text.find('|')?;
        let name = text[..end].trim();
        (!name.is_empty() && !name.contains(' ')).then_some((end, end + 1))
    };
    let (end, next) = field(text)?;
    let (name, mut message) = (text[..end].trim(), &text[next..]);
    if !name.bytes().any(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    while let Some((end, next)) = field(message).filter(|&(end, _)| message[..end].trim().bytes().all(|b| b.is_ascii_digit())) {
        debug_assert!(end < next);
        message = &message[next..];
    }
    Some((name, message.trim_start()))
}

/// log4j's "[thread name] com.shop.Pay: message" as the logger and the message. The logger must look like a class:
/// in "[billing] result: ok" the words matter.
fn threaded(text: &str) -> Option<(&str, &str)> {
    let (_, rest) = text.strip_prefix('[')?.split_once("] ")?;
    let (logger, rest) = rest.trim_start().split_once(' ')?;
    let (logger, message) = match logger.strip_suffix(':') {
        Some(logger) => (logger, rest),
        None => (logger, rest.trim_start().strip_prefix("- ")?),
    };
    let class = logger.contains('.') && logger.bytes().all(|b| b.is_ascii_alphanumeric() || b"._$".contains(&b));
    class.then_some((logger, message))
}

/// `None` when no time is found near the start of the line.
pub fn split<'a>(line: &'a str, today: &str) -> Option<Header<'a>> {
    let found = word_starts(line).find_map(|at| stamp(line.get(at..)?, today).map(|(stamp, n)| (stamp, at, at + n)));
    let (stamp, start, end) = found.or_else(|| {
        word_starts(line).find_map(|at| {
            let word = line.get(at..)?.split([' ', ']', ')', '.']).next()?;
            epoch(word).map(|stamp| (stamp, at, at + word.len()))
        })
    })?;
    let after = line[end..].trim_start_matches([']', ')']);
    let after = after.strip_prefix(' ').unwrap_or(after);
    let rest = after.trim_start_matches(SEPARATORS);
    let glog = match line.as_bytes()[start] {
        b'I' => Some("INFO"),
        b'W' => Some("WARNING"),
        b'E' => Some("ERROR"),
        b'F' => Some("FATAL"),
        _ => None,
    };
    if let Some(level) = glog.filter(|_| line.as_bytes()[start + 1].is_ascii_digit()) {
        let message = rest.split_once("] ").map_or(rest, |(_, message)| message);
        return Some(Header { stamp, level: Some(level), speaker: None, message, bare: "" });
    }
    let pipes = after.trim_start().starts_with('|');
    if let Some((level, message)) = letter_level(rest).or_else(|| find_level(rest)) {
        let message = message.trim_start_matches(SEPARATORS);
        let found = if pipes { piped(message) } else { threaded(message) };
        let (speaker, message) = found.map_or((None, message), |(name, message)| (Some(name), message));
        return Some(Header { stamp, level: Some(level), speaker, message, bare: "" });
    }
    // "Dec  1 10:00:00", with no year and no day of the week
    let classic = name(line.get(start..start + 3).unwrap_or(""), &MONTHS).is_some();
    let found = if pipes { piped(rest) } else { syslog(rest, classic) };
    Some(match found {
        Some((name, message)) => Header { stamp, level: None, speaker: Some(name), message, bare: message },
        None => Header { stamp, level: None, speaker: None, message: rest, bare: after },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(day: &str, time: &str) -> Stamp {
        Stamp { day: day.into(), time: time.into() }
    }

    #[test]
    fn times_as_different_programs_write_them() {
        for (text, day, time) in [
            ("2026-12-01T10:02:11Z", "2026-12-01", "10:02:11"),
            ("2026-12-01 10:02:11,978", "2026-12-01", "10:02:11"),
            ("2026/12/01 10:02:11", "2026-12-01", "10:02:11"),
            ("01/Dec/2026:10:02:11 +0000", "2026-12-01", "10:02:11"),
            ("Tue Dec 01 10:02:11 2026", "2026-12-01", "10:02:11"),
            ("Tue, 01 Dec 2026 10:02:11 +0100", "2026-12-01", "09:02:11"),
            ("Dec  1 10:02:11", "2026-12-01", "10:02:11"),
            ("Dec 1 10:02:11", "2026-12-01", "10:02:11"),
            ("20261201-1:2:3:606", "2026-12-01", "01:02:03"),
            ("261201 100211", "2026-12-01", "10:02:11"),
            ("26/12/01 10:02:11", "2026-12-01", "10:02:11"),
            ("12-01 10:02:11.123", "2026-12-01", "10:02:11"),
            ("I1201 10:02:11.123456", "2026-12-01", "10:02:11"),
            // offsets move the day
            ("2026-12-01T00:30:00+02:00", "2026-11-30", "22:30:00"),
            ("2026-12-31 23:30:00.5 -0100", "2027-01-01", "00:30:00"),
        ] {
            let (stamp, used) = stamp(text, "2026-12-24").unwrap_or_else(|| panic!("{text}"));
            assert_eq!((stamp, used), (at(day, time), text.len()), "{text}");
        }
        for text in ["2026-13-01T10:00:00Z", "2026-12-01", "10:02:11", "Dec 1", "1900-01-01 00:00:00", "é", "", "2026-12-01 10:02:111"] {
            assert_eq!(stamp(text, "2026-12-24"), None, "{text}");
        }
    }

    #[test]
    fn a_missing_year_is_the_latest_that_is_not_in_the_future() {
        assert_eq!(stamp("Dec 31 23:59:00", "2027-01-01").unwrap().0.day, "2026-12-31");
        assert_eq!(stamp("Jan  2 00:00:00", "2027-01-01").unwrap().0.day, "2027-01-02");
    }

    #[test]
    fn dates_and_day_numbers_agree() {
        for days in (10_957..47_000).step_by(37) {
            let text = date(days);
            let part = |r: std::ops::Range<usize>| text[r].parse::<i64>().unwrap();
            assert_eq!(day_number(part(0..4), part(5..7), part(8..10)), days);
        }
        assert_eq!((date(0).as_str(), date(11_016).as_str(), date(20_811).as_str()), ("1970-01-01", "2000-02-29", "2026-12-24"));
    }

    #[test]
    fn level_and_message_after_any_kind_of_prefix() {
        for (line, level, message) in [
            ("2026-12-01T10:00:00Z INFO login ok", Some("INFO"), "login ok"),
            ("2026-12-01 10:00:00.123 WARN  [main] c.e.App - low disk", Some("WARNING"), "low disk"),
            ("2026-12-01 10:00:00 [http-1] ERROR c.e.App - boom", Some("ERROR"), "c.e.App - boom"),
            ("[Tue Dec 01 10:00:00 2026] [notice] workerEnv ok", Some("NOTICE"), "workerEnv ok"),
            ("Dec  1 10:00:00 web1 sshd[24200]: Failed password", None, "Failed password"),
            ("12-01 10:00:00.1  1702  2395 D Window: shown", Some("DEBUG"), "Window: shown"),
            ("I1201 10:00:00.123456    1234 node.go:10] Ready", Some("INFO"), "Ready"),
            ("time=\"2026-12-01T10:00:00Z\" level=warning msg=\"slow\"", Some("WARNING"), "msg=\"slow\""),
            ("- 1796119200 R02-M1 RAS KERNEL INFO parity error corrected", Some("INFO"), "parity error corrected"),
            ("2026-12-01 10:00:00 the error was fixed", None, "the error was fixed"),
            ("2026-12-01T10:00:00Z", None, ""),
        ] {
            let header = split(line, "2026-12-24").unwrap_or_else(|| panic!("{line}"));
            assert_eq!((header.stamp.day.as_str(), header.level, header.message), ("2026-12-01", level, message), "{line}");
        }
        for line in ["hello world", "", "order 1234567890123456 shipped", "at 10:00 it broke"] {
            assert_eq!(split(line, "2026-12-24"), None, "{line}");
        }
    }
}
