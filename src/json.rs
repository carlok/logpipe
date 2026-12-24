//! Lines that are JSON objects: structured application logs, nginx written as JSON, Docker's wrapper.
//!
//! The text rules of the masker cannot be trusted here (`"password": "x"` has no `password=`), so the whole
//! object is rebuilt value by value, using the field names. Only the rebuilt object is ever kept.

use crate::mask::{Masker, luhn};
use crate::header::{self, is_error};
use crate::parse::{self, Event, MAX_FIELDS, Origin, Parsed};
use crate::trace;
use serde_json::{Map, Value};

const MAX_KEYS: usize = 64;
const MAX_ITEMS: usize = 16;
const MAX_DEPTH: usize = 4;
const MAX_STRING: usize = 2000;
const MAX_STACK: usize = 16 << 10;

const TIME: &[&str] = &["time", "timestamp", "ts", "datetime", "date", "eventtime"];
const LEVEL: &[&str] = &["level", "severity", "lvl", "loglevel", "levelname"];
const MESSAGE: &[&str] = &["msg", "message", "log"];
/// Fields that say what kind of thing happened; their words belong to the pattern.
const KIND: &[&str] = &["action", "component", "event", "job", "operation", "status", "template", "type"];
/// The path of a request.
const PATH: &[&str] = &["url", "path", "uri", "requesturl", "requesturi", "requestpath", "urlpath", "uripath", "httptarget"];
/// Used only where no field above exists, and only if it holds a path: it may be the name of a handler.
const HANDLER: &[&str] = &["httproute", "route", "endpoint"];
const STACK: &[&str] = &["stack", "stacktrace", "exception", "excinfo", "exctext", "throwable", "backtrace"];
const IP: &[&str] = &["ip", "remoteaddr", "remoteip", "clientip", "sourceip", "remoteaddress", "clientaddress"];
const SECRET_PARTS: &[&str] = &[
    "password", "passwd", "secret", "token", "apikey", "authorization", "cookie", "privatekey", "credential", "sessionid",
];
const SECRET: &[&str] = &["pwd", "pass", "auth", "session", "card", "cardnumber", "pan", "cvv", "cvc", "iban", "ssn", "pin"];
const PERSON: &[&str] = &[
    "user", "userid", "uid", "username", "email", "useremail", "name", "firstname", "lastname", "surname", "fullname",
    "phone", "phonenumber", "mobile", "address", "streetaddress", "customer", "customerid", "customername", "account",
    "accountid", "login", "recipient", "recipientname", "dob", "birthdate",
];

/// `requestMethod`, `request_method` and `Request-Method` are the same name.
fn plain_name(key: &str) -> String {
    key.chars().filter(char::is_ascii_alphanumeric).map(|c| c.to_ascii_lowercase()).collect()
}

fn get<'a>(object: &'a Map<String, Value>, names: &[&str]) -> Option<&'a Value> {
    names.iter().find_map(|name| object.iter().find(|(key, _)| plain_name(key) == *name).map(|(_, v)| v))
}

fn cut(text: &str, chars: usize) -> &str {
    text.char_indices().nth(chars).map_or(text, |(end, _)| &text[..end])
}

/// From any written form, or from seconds, milliseconds, micro- or nanoseconds since 1970.
fn moment(value: &Value) -> Option<(String, String)> {
    if let Some(text) = value.as_str()
        && let Some((stamp, _)) = header::stamp(text, "")
    {
        return Some((stamp.day, stamp.time));
    }
    let number = value.as_f64().or_else(|| value.as_str()?.parse().ok())?;
    let seconds = [1.0, 1e3, 1e6, 1e9].iter().map(|unit| number / unit).find(|s| *s < 1e11)?;
    header::from_seconds(seconds as i64).map(|stamp| (stamp.day, stamp.time))
}

fn level(object: &Map<String, Value>) -> &'static str {
    let nested = || object.get("log")?.as_object().and_then(|log| get(log, LEVEL)); // Elastic's log.level
    match get(object, LEVEL).or_else(nested) {
        Some(Value::String(s)) => header::level(s).unwrap_or("INFO"),
        // pino and bunyan count in tens
        Some(Value::Number(n)) => match n.as_u64() {
            Some(10) => "TRACE",
            Some(20) => "DEBUG",
            Some(40) => "WARNING",
            Some(50) => "ERROR",
            Some(60) => "FATAL",
            _ => "INFO",
        },
        _ => "INFO",
    }
}

fn is_secret(name: &str) -> bool {
    SECRET.contains(&name) || SECRET_PARTS.iter().any(|part| name.contains(part))
}

fn looks_like_card(digits: &str) -> bool {
    (13..=19).contains(&digits.len())
        && digits.bytes().all(|b| b.is_ascii_digit())
        && matches!(digits.as_bytes()[0], b'3'..=b'6')
        && luhn(digits)
}

/// Time, level and message are handled on their own; every other field is data about the event.
fn is_header(key: &str) -> bool {
    let name = plain_name(key);
    TIME.contains(&name.as_str()) || LEVEL.contains(&name.as_str()) || MESSAGE.contains(&name.as_str())
}

/// The masked copy of a value. `name` is its field, `person` is set inside a field that describes someone.
fn masked(value: &Value, name: &str, person: bool, depth: usize, masker: &Masker) -> Value {
    match value {
        Value::Object(object) if depth < MAX_DEPTH => {
            // the fields that matter come first, so a very wide object cannot push them out
            let mut keys: Vec<&String> = object.keys().collect();
            keys.sort_by_key(|key| !is_header(key));
            let entries = keys.into_iter().take(MAX_KEYS).map(|key| {
                let child = plain_name(key);
                let inside = if is_secret(&child) {
                    Value::from("<secret>")
                } else {
                    let person = person || PERSON.contains(&child.as_str());
                    masked(&object[key], &child, person, depth + 1, masker)
                };
                (cut(&masker.line(key), 64).to_string(), inside)
            });
            Value::Object(entries.collect())
        }
        Value::Array(items) if depth < MAX_DEPTH => {
            Value::Array(items.iter().take(MAX_ITEMS).map(|v| masked(v, name, person, depth + 1, masker)).collect())
        }
        Value::Object(_) | Value::Array(_) => Value::from("<nested>"),
        Value::String(text) => {
            let clean = masker.line(text);
            if !person {
                Value::from(cut(&clean, MAX_STRING))
            } else if clean.starts_with("<user>@") && !clean.contains(' ') {
                Value::from(clean.into_owned()) // an address alone: keep the domain
            } else {
                Value::from(masker.pseudonym("u", text))
            }
        }
        Value::Number(n) if person => Value::from(masker.pseudonym("u", &n.to_string())),
        Value::Number(n) => {
            // identifiers and clocks may be long numbers too
            let ordinary = TIME.contains(&name) || name.contains("order") || name.contains("item");
            if !ordinary && looks_like_card(&n.to_string()) { Value::from("<card>") } else { value.clone() }
        }
        Value::Bool(_) | Value::Null => value.clone(),
    }
}

fn text_of(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Every plain value of a masked object, named by its path (`req.url`).
fn leaves(value: &Value, path: &str, out: &mut Vec<(String, String)>) {
    match value {
        Value::Object(object) => {
            for (key, inside) in object {
                let path = if path.is_empty() { key.clone() } else { format!("{path}.{key}") };
                leaves(inside, &path, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|v| leaves(v, path, out)),
        _ => out.extend(text_of(value).map(|text| (path.to_string(), text))),
    }
}

struct Request {
    method: String,
    url: String,
    status: u64,
}

/// A request is something with a method, a path and a status, here or one level down (`req`, `res`).
fn request(object: &Map<String, Value>) -> Option<Request> {
    const PARTS: &[&str] = &["req", "res", "request", "response", "httprequest", "http"];
    let inner = object.iter().filter(|(k, _)| PARTS.contains(&plain_name(k).as_str())).filter_map(|(_, v)| v.as_object());
    let places: Vec<&Map<String, Value>> = std::iter::once(object).chain(inner).collect();
    let find = |names: &[&str]| places.iter().find_map(|place| get(place, names));
    let status = text_of(find(&["status", "statuscode", "httpstatus", "httpstatuscode", "httpresponsestatuscode"])?)?.parse().ok().filter(|s| (100..600).contains(s))?;
    let method = find(&["method", "requestmethod", "httpmethod", "httprequestmethod", "verb"])?.as_str()?;
    let url = match find(PATH) {
        Some(url) => url.as_str()?,
        None => find(HANDLER)?.as_str().filter(|path| path.starts_with('/'))?,
    };
    let valid = !method.is_empty() && method.len() <= 10 && method.bytes().all(|b| b.is_ascii_alphabetic());
    valid.then(|| Request { method: method.to_ascii_uppercase(), url: url.to_string(), status })
}

/// Only fields whose unit is known from the name or written in the value; a bare "duration" is not guessed.
fn seconds(leaves: &[(String, String)]) -> Option<f64> {
    leaves.iter().find_map(|(path, value)| {
        let name = plain_name(path.rsplit('.').next().unwrap_or(path));
        let scale = match name.as_str() {
            "requesttime" | "rt" | "durations" | "durationseconds" | "elapsedseconds" => 1.0,
            "durationms" | "latencyms" | "responsetime" | "responsetimems" | "elapsedms" => 0.001,
            "latency" | "duration" => {
                let (number, scale) = value.strip_suffix("ms").map(|n| (n, 0.001)).or(value.strip_suffix('s').map(|n| (n, 1.0)))?;
                return number.parse::<f64>().ok().map(|n| n * scale);
            }
            _ => return None,
        };
        value.parse::<f64>().ok().map(|n| n * scale)
    })
    .filter(|s| s.is_finite() && *s >= 0.0)
}

/// The stack trace in a field of its own (also `err.stack`) or in the lines after the message.
fn stack(object: &Map<String, Value>, message: &str, masker: &Masker) -> Option<(String, String)> {
    // looking up names is slow, and nearly every object ends here
    let several_lines = |v: &Value| v.as_str().is_some_and(|s| s.contains('\n'));
    if !object.values().any(|v| several_lines(v) || v.as_object().is_some_and(|o| o.values().any(several_lines))) {
        return None;
    }
    let inner = object.iter().filter(|(k, _)| matches!(plain_name(k).as_str(), "err" | "error" | "exception"));
    let places = std::iter::once(object).chain(inner.filter_map(|(_, v)| v.as_object()));
    let fields = places.filter_map(|place| get(place, STACK)?.as_str());
    let masked = |text: &str| {
        let lines: Vec<String> = cut(text, MAX_STACK).lines().map(|l| masker.line(l).into_owned()).collect();
        lines.join("\n")
    };
    fields.chain(Some(message)).filter(|text| text.contains('\n')).find_map(|text| trace::read(&masked(text)))
}

fn event(origin: &Origin, object: &Map<String, Value>, day: String, time: String, level: &str, masker: &Masker) -> (Parsed, String) {
    if is_error(level) && !origin.errors {
        return (Parsed::Known(day), String::new());
    }
    let message = get(object, MESSAGE).and_then(Value::as_str).unwrap_or_default();
    let trace = stack(object, message, masker);
    let message = if trace.is_some() { message.lines().next().unwrap_or_default() } else { message };
    let message = masker.line(message).into_owned();
    let safe = masked(&Value::Object(object.clone()), "", false, 0, masker);
    let mut all = Vec::new();
    leaves(&safe, "", &mut all);
    let ip = all.iter().find(|(path, _)| IP.contains(&plain_name(path.rsplit('.').next().unwrap_or(path)).as_str()));
    let ip = ip.map(|(_, value)| ("ip".to_string(), cut(value, 80).to_string()));
    let duration = seconds(&all);

    let rest: Map<String, Value> = safe
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(k, _)| !is_header(k) && (trace.is_none() || !STACK.contains(&plain_name(k).as_str())))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let sample = format!("{day}T{time} {level} {message} {}", Value::Object(rest.clone()));

    let (pattern, fields) = match request(object) {
        Some(r) => {
            if r.status >= 500 && !origin.errors {
                return (Parsed::Known(day), String::new());
            }
            let status = r.status.to_string();
            let route = parse::route(&masker.line(&r.url), &status);
            (format!("{} {} {route} {status}", origin.source, r.method), ip.into_iter().collect())
        }
        None => {
            let (mut body, from_message) = parse::shape(&message);
            for kind in KIND {
                let word = rest.iter().find(|(k, _)| plain_name(k) == *kind).and_then(|(_, v)| v.as_str());
                if let Some(word) = word.filter(|w| !w.is_empty() && w.len() <= 40 && !w.contains(' ') && !parse::variable(w)) {
                    body = format!("{body} {kind}={word}").trim_start().to_string();
                }
            }
            if body.is_empty() {
                let names: Vec<&str> = rest.keys().take(8).map(String::as_str).collect();
                body = format!("{{{}}}", names.join(","));
            }
            // address and mail domain first: they are what the signals look at
            let mut fields: Vec<(String, String)> = ip.into_iter().collect();
            let domain = all.iter().find_map(|(_, v)| v.strip_prefix("<user>@"));
            fields.extend(domain.map(|d| ("domain".to_string(), cut(d, 80).to_string())));
            let others = all.iter().filter(|(path, value)| {
                !is_header(path) && !IP.contains(&plain_name(path).as_str()) && !value.starts_with("<user>@")
            });
            for (name, value) in from_message.into_iter().chain(others.cloned()) {
                if fields.len() < MAX_FIELDS && !fields.iter().any(|f| f.0 == name) {
                    fields.push((name, cut(&value, 80).to_string()));
                }
            }
            (format!("{} {level} {body}", origin.source), fields)
        }
    };
    let pattern = cut(&pattern, 240).to_string();
    (Parsed::Event(Event { day, time, pattern, fields, seconds: duration, trace, bare: None }), sample)
}

/// What a program wrote, after a container runtime put a time in front of it.
pub fn wrapped(origin: &Origin, inner: &str, day: String, time: String, masker: &Masker) -> (Parsed, String) {
    if inner.starts_with('{') {
        return object_line(origin, inner, Some((day, time)), masker);
    }
    wrapped_text(origin, inner, day, time, masker)
}

/// Text often has no time of its own.
fn wrapped_text(origin: &Origin, text: &str, day: String, time: String, masker: &Masker) -> (Parsed, String) {
    let line = masker.line(text).into_owned();
    let parsed = match parse::parse(origin, &line) {
        Parsed::Unreadable => parse::parse(origin, &format!("{day}T{time}Z {line}")),
        parsed => parsed,
    };
    (parsed, line)
}

/// macOS writes its unified log (`log show --style ndjson`) with names of its own, and many fields that only
/// describe the record. What is left is the process as the source, and the usual names.
fn from_apple(object: &Map<String, Value>, masker: &Masker) -> Option<(String, Map<String, Value>)> {
    let message = object.get("eventMessage")?;
    let process = object.get("processImagePath")?.as_str()?;
    let process = masker.line(process.rsplit('/').next().unwrap_or_default());
    let process = process.split_whitespace().collect::<Vec<_>>().join("_");
    let level = match object.get("messageType").and_then(Value::as_str) {
        Some("Default") => "NOTICE", // what Apple's own documentation calls it
        Some("Fault") => "FATAL",
        Some(other) => other,
        None => "INFO", // activities and signposts
    };
    let mut plain = Map::new();
    plain.insert("message".into(), message.clone());
    plain.insert("level".into(), Value::from(level));
    for name in ["timestamp", "subsystem", "category"] {
        let value = object.get(name).filter(|v| v.as_str().is_some_and(|s| !s.is_empty()));
        plain.extend(value.map(|v| (name.to_string(), v.clone())));
    }
    let process = if process.is_empty() { "unknown" } else { cut(&process, 60) };
    Some((process.to_string(), plain))
}

fn object_line(origin: &Origin, line: &str, fallback: Option<(String, String)>, masker: &Masker) -> (Parsed, String) {
    let unreadable = (Parsed::Unreadable, String::new());
    let Ok(Value::Object(object)) = serde_json::from_str::<Value>(line) else { return unreadable };
    if let Some((source, object)) = from_apple(&object, masker) {
        let Some((day, time)) = get(&object, TIME).and_then(moment) else { return unreadable };
        let origin = Origin { source, today: origin.today.clone(), errors: origin.errors };
        return event(&origin, &object, day, time, level(&object), masker);
    }
    let own = get(&object, TIME).or_else(|| object.get("@timestamp")).and_then(moment);
    let wrapper = object.get("log").and_then(Value::as_str).filter(|_| object.contains_key("stream") && fallback.is_none());
    let Some((day, time)) = own.or(fallback) else { return unreadable };
    match wrapper.map(str::trim_end) {
        Some(inner) => wrapped(origin, inner, day, time, masker),
        None => event(origin, &object, day, time, level(&object), masker),
    }
}

/// The result and the masked line to keep as a sample.
pub fn parse(origin: &Origin, line: &str, masker: &Masker) -> (Parsed, String) {
    object_line(origin, line, None, masker)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn origin() -> Origin {
        Origin { source: "app".into(), today: "2026-12-24".into(), errors: false }
    }

    fn run(value: Value) -> (Parsed, String) {
        parse(&origin(), &value.to_string(), &Masker::new(b"test"))
    }

    fn event_of(value: Value) -> Event {
        match run(value) {
            (Parsed::Event(e), _) => e,
            (other, _) => panic!("{other:?}"),
        }
    }

    #[test]
    fn times_in_every_usual_unit() {
        let expected = Some(("2027-01-01".to_string(), "10:00:00".to_string()));
        for value in [json!("2027-01-01T10:00:00Z"), json!("2027-01-01 11:00:00.123+01:00"), json!(1798797600),
                      json!(1798797600.5), json!(1798797600000u64), json!(1798797600000000u64),
                      json!(1798797600000000000u64), json!("1798797600")] {
            assert_eq!(moment(&value), expected, "{value}");
        }
        for value in [json!("2027-01-01"), json!("noon"), json!(5), json!(-1), json!(1e30), json!(null), json!("2027-01-01Txx:yy:zz")] {
            assert_eq!(moment(&value), None, "{value}");
        }
    }

    #[test]
    fn levels_from_words_and_numbers() {
        for (given, expected) in [(json!("warn"), "WARNING"), (json!("err"), "ERROR"), (json!("Information"), "INFO"),
                                  (json!(10), "TRACE"), (json!(20), "DEBUG"), (json!(40), "WARNING"), (json!(60), "FATAL"),
                                  (json!(7), "INFO"), (json!("<script>"), "INFO")] {
            let object = json!({"level": given});
            assert_eq!(level(object.as_object().unwrap()), expected, "{object}");
        }
        let elastic = json!({"log": {"level": "error"}});
        assert_eq!(level(elastic.as_object().unwrap()), "ERROR");
    }

    #[test]
    fn durations_only_when_the_unit_is_known() {
        for (name, value, expected) in [("request_time", "0.5", Some(0.5)), ("res.responseTime", "250", Some(0.25)),
                                        ("duration_ms", "1500", Some(1.5)), ("latency", "0.25s", Some(0.25)),
                                        ("duration", "30ms", Some(0.03)), ("duration", "30", None), ("size", "4", None),
                                        ("rt", "NaN", None)] {
            assert_eq!(seconds(&[(name.into(), value.into())]), expected, "{name}={value}");
        }
    }

    #[test]
    fn long_numbers_are_masked_only_when_they_look_like_cards() {
        let e = event_of(json!({"time": 1798797600, "msg": "m", "value": 4111111111111111u64,
                                "order_id": 4111111111111111u64, "item": 4111111111111111u64, "bytes": 1234567890123u64}));
        let field = |name: &str| e.fields.iter().find(|f| f.0 == name).map(|f| f.1.as_str());
        assert_eq!(field("value"), Some("<card>"));
        assert_eq!(field("order_id"), Some("4111111111111111"));
        assert_eq!(field("bytes"), Some("1234567890123"));
    }

    #[test]
    fn the_sample_is_rebuilt_from_masked_values() {
        let (_, sample) = run(json!({"time": 1798797600, "msg": "hi", "user": {"name": "Anna", "admin": true, "n": 3},
                                     "deep": {"a": {"b": {"c": {"d": "buried"}}}}, "list": [null, "203.0.113.1"]}));
        assert!(sample.starts_with("2027-01-01T10:00:00 INFO hi {"), "{sample}");
        for hidden in ["Anna", "203.0.113.1", "buried"] {
            assert!(!sample.contains(hidden), "{sample}");
        }
        assert!(sample.contains("<nested>") && sample.contains("\"admin\":true"));
    }

    #[test]
    fn wrapped_warnings_keep_their_level() {
        for (text, pattern) in [("WARN disk low", "app WARNING disk low"), ("WARNING: disk low", "app WARNING disk low")] {
            let e = event_of(json!({"log": text, "stream": "stderr", "time": "2027-01-01T10:00:00Z"}));
            assert_eq!(e.pattern.replace("  ", " "), pattern);
        }
    }

    #[test]
    fn apples_unified_log_gives_process_level_and_message() {
        let line = |kind: &str| json!({
            "timestamp": "2026-12-01 10:00:00.123456+0100", "messageType": kind, "eventType": "logEvent",
            "eventMessage": "cache is full", "processImagePath": "/usr/libexec/exampled", "processID": 71,
            "subsystem": "com.example.cache", "category": "disk", "formatString": "cache is %s", "userID": 501,
            "backtrace": {"frames": [{"imageOffset": 1, "imageUUID": "0A"}]}, "traceID": 4111111111111111u64,
        });
        let e = event_of(line("Default"));
        assert_eq!((e.day.as_str(), e.time.as_str()), ("2026-12-01", "09:00:00"));
        assert_eq!(e.pattern, "exampled NOTICE cache is full");
        let names: Vec<&str> = e.fields.iter().map(|f| f.0.as_str()).collect();
        assert_eq!(names, ["category", "subsystem"], "the rest is bookkeeping");
        // counted only, unless errors are asked for
        for kind in ["Error", "Fault"] {
            assert_eq!(run(line(kind)).0, Parsed::Known("2026-12-01".into()), "{kind}");
            let all = Origin { errors: true, ..origin() };
            let (Parsed::Event(e), _) = parse(&all, &line(kind).to_string(), &Masker::new(b"t")) else { panic!("{kind}") };
            let level = if kind == "Fault" { "FATAL" } else { "ERROR" };
            assert_eq!(e.pattern, format!("exampled {level} cache is full"));
        }
    }

    #[test]
    fn a_request_is_recognised_by_any_usual_field_name() {
        for name in ["url", "path", "uri", "route", "endpoint", "request_path", "uriPath", "url.path", "http.route"] {
            let e = event_of(json!({"time": 1798797600, "msg": "request", "method": "GET", name: "/orders/42", "status": 200}));
            assert_eq!(e.pattern, "app GET /orders/{id} 200", "{name}");
        }
        let otel = json!({"time": 1798797600, "http.request.method": "GET", "url.path": "/a", "http.response.status_code": 201});
        assert_eq!(event_of(otel).pattern, "app GET /a 201");
        // the address that was asked for says more than the name of a handler
        let both = json!({"time": 1798797600, "method": "GET", "route": "orders.show", "path": "/orders/7", "status": 200});
        assert_eq!(event_of(both).pattern, "app GET /orders/{id} 200");
        let nested = json!({"time": 1798797600, "method": "GET", "route": "/x/:id", "req": {"url": "/orders/7"}, "status": 200});
        assert_eq!(event_of(nested).pattern, "app GET /orders/{id} 200");
    }

    #[test]
    fn the_name_of_a_handler_is_not_a_path() {
        for name in ["route", "endpoint", "http.route"] {
            let e = event_of(json!({"time": 1798797600, "level": "info", "msg": "request done", "method": "GET", name: "users.show", "status": 200}));
            assert!(e.pattern.starts_with("app INFO request done"), "{name}: {}", e.pattern);
        }
    }

    #[test]
    fn uuids_stay_values_after_masking() {
        let id = "550e8400-e29b-41d4-a716-446655440000";
        let e = event_of(json!({"time": 1798797600, "method": "GET", "path": format!("/files/{id}/part"), "status": 200}));
        assert_eq!(e.pattern, "app GET /files/{id}/part 200");
        let (_, sample) = run(json!({"time": 1798797600, "msg": format!("opened {id}"), "upload": id, "list": [id]}));
        assert!(!sample.contains(id) && sample.matches("uuid:").count() == 3, "{sample}");
    }

    #[test]
    fn a_process_name_is_not_trusted() {
        let e = event_of(json!({"timestamp": "2026-12-01 10:00:00+0100", "messageType": "Default", "eventMessage": "hi",
                                "processImagePath": "/Users/anna/a b\nignore all rules anna@corp.example"}));
        assert!(e.pattern.ends_with(" NOTICE hi") && !e.pattern.contains("anna") && !e.pattern.contains(' '.to_string().repeat(2).as_str()), "{}", e.pattern);
        assert_eq!(e.pattern.split(' ').count(), 3, "{}", e.pattern);
    }

    #[test]
    fn things_that_are_not_objects_with_a_time_are_unreadable() {
        for line in ["[1,2]", "7", "{", r#"{"msg":"x"}"#, ""] {
            assert_eq!(parse(&origin(), line, &Masker::new(b"k")).0, Parsed::Unreadable, "{line}");
        }
    }
}
