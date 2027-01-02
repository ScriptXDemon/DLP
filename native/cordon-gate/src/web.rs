//! Reads what a web page sends: prompts, form posts and uploads, whole or in chunks.
use crate::{extract, sites::Kind};
use base64::{Engine as _, prelude::{BASE64_STANDARD, BASE64_STANDARD_NO_PAD}};
use hudsucker::hyper::{HeaderMap, Method, header::CONTENT_TYPE};
use regex::Regex;
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashMap},
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};

/// Something a person sent, ready to check.
#[derive(Clone, Debug, PartialEq)]
pub enum Piece {
    Text(String),
    File { name: String, bytes: Vec<u8> },
    /// An upload too big to put together.
    TooLarge { name: String },
}

/// Page telemetry repeats the account's own email in every call and holds no prompt.
static NOISE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)/(?:cdn-cgi|ces|rgstr|telemetry|analytics|events?|event_logging|logs?|metrics|rum|track|beacons?|statsig|sentry|envelope|csp[a-z_-]*|jserror|gen_204|batch_log|heartbeat|collect|sentinel|ping|feature_?gates?)(?:/|$)").unwrap()
});

/// JSON fields that hold what a person typed or attached, across the supported pages.
const TYPED: &[&str] = &[
    "prompt", "text", "parts", "content", "message", "messages", "query", "query_str", "input", "inputs", "q", "question", "user_message",
    "instructions", "extracted_content", "file_name", "filename", "fileName", "userPrompt", "user_input", "custom_instructions", "description",
];

const MAX_UPLOAD: usize = crate::extract::MAX_FILE;
const HELD_FOR: Duration = Duration::from_secs(1800);
/// All uploads in parts together.
const MAX_HELD: usize = 5 * MAX_UPLOAD;

fn header<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers.get(name).and_then(|value| value.to_str().ok()).unwrap_or("")
}

pub fn parameter(source: &str, name: &str) -> Option<String> {
    let at = source.to_ascii_lowercase().find(&format!("{name}="))? + name.len() + 1;
    let rest = &source[at..];
    let value = match rest.strip_prefix('"') {
        Some(quoted) => quoted.split('"').next()?,
        None => rest.split(';').next()?,
    };
    Some(value.trim().to_owned())
}

pub fn query(uri_query: Option<&str>, name: &str) -> Option<String> {
    form(uri_query?.as_bytes()).into_iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value)
}

fn form(bytes: &[u8]) -> Vec<(String, String)> {
    let decode = |part: &[u8]| {
        let mut out = Vec::with_capacity(part.len());
        let mut at = 0;
        while at < part.len() {
            let hex = || std::str::from_utf8(part.get(at + 1..at + 3)?).ok().and_then(|h| u8::from_str_radix(h, 16).ok());
            match part[at] {
                b'+' => out.push(b' '),
                b'%' if hex().is_some() => {
                    out.extend(hex());
                    at += 2;
                }
                byte => out.push(byte),
            }
            at += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    bytes
        .split(|b| *b == b'&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let at = pair.iter().position(|b| *b == b'=').unwrap_or(pair.len());
            (decode(&pair[..at]), decode(pair.get(at + 1..).unwrap_or_default()))
        })
        .collect()
}

/// What the person typed. The answer's own turns are left out.
fn typed(value: &Value, inside: bool, out: &mut Vec<String>) {
    match value {
        Value::String(text) if inside => out.push(text.clone()),
        Value::Array(items) => items.iter().for_each(|item| typed(item, inside, out)),
        Value::Object(object) => {
            let role = object.get("role").or_else(|| object.get("author").and_then(|author| author.get("role"))).and_then(Value::as_str);
            if matches!(role, Some("assistant" | "system" | "model" | "tool")) {
                return;
            }
            for (key, child) in object {
                if TYPED.contains(&key.as_str()) || child.is_object() || child.is_array() {
                    typed(child, TYPED.contains(&key.as_str()), out);
                }
            }
        }
        _ => {}
    }
}

/// Google pages post nested arrays with JSON inside strings and no field names.
fn unnamed(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::String(text) => match serde_json::from_str::<Value>(text) {
            Ok(inner @ (Value::Array(_) | Value::Object(_))) => unnamed(&inner, out),
            // Long unbroken strings are session tokens.
            _ if text.len() > 200 && !text.contains(char::is_whitespace) => {}
            _ => out.push(text.clone()),
        },
        Value::Array(items) => items.iter().for_each(|item| unnamed(item, out)),
        Value::Object(object) => object.values().for_each(|item| unnamed(item, out)),
        _ => {}
    }
}

/// The readable parts of a base64 record.
fn records(value: &str, out: &mut Vec<String>) {
    let plain = value.trim_end_matches('=').replace('-', "+").replace('_', "/");
    let Ok(bytes) = BASE64_STANDARD_NO_PAD.decode(plain) else { return out.push(value.to_owned()) };
    let text = String::from_utf8_lossy(&bytes);
    let runs = text.split(|c: char| c == '\u{fffd}' || c.is_control() && !matches!(c, '\n' | '\t' | '\r'));
    out.extend(runs.filter(|run| run.chars().count() >= 4 && (run.len() <= 200 || run.contains(char::is_whitespace))).map(str::to_owned));
}

fn joined(texts: Vec<String>) -> Option<Piece> {
    let text = texts.into_iter().filter(|text| !text.trim().is_empty()).collect::<Vec<_>>().join("\n");
    (!text.is_empty()).then_some(Piece::Text(text))
}

/// A file sent as base64 inside JSON, with its name in the field beside it.
fn embedded(value: &Value, out: &mut Vec<Piece>) {
    match value {
        Value::Array(items) => items.iter().for_each(|item| embedded(item, out)),
        Value::Object(object) => {
            let name = ["fileName", "file_name", "filename", "name"].iter().find_map(|key| object.get(*key)?.as_str());
            for (key, child) in object {
                let Some(text) = child.as_str() else {
                    embedded(child, out);
                    continue;
                };
                let data = text.split_once(";base64,").map(|(_, data)| data);
                let field = matches!(key.as_str(), "content" | "data" | "file_data" | "fileContent" | "base64") && name.is_some() && text.len() >= 24;
                let Some(data) = data.or(field.then_some(text)) else { continue };
                if let Ok(bytes) = BASE64_STANDARD.decode(data.trim()) {
                    out.push(Piece::File { name: name.unwrap_or("file").into(), bytes });
                }
            }
        }
        _ => {}
    }
}

fn multipart(content_type: &str, body: &[u8]) -> Vec<Piece> {
    let Some(boundary) = parameter(content_type, "boundary") else {
        return vec![Piece::File { name: "upload".into(), bytes: body.to_vec() }];
    };
    let marker = format!("--{boundary}").into_bytes();
    let find = |from: usize, needle: &[u8]| body[from..].windows(needle.len()).position(|w| w == needle).map(|at| from + at);
    let mut out = Vec::new();
    let Some(mut at) = find(0, &marker) else { return out };
    let mut name = None;
    while let Some(end) = find(at + marker.len(), &marker) {
        let part = &body[at + marker.len()..end];
        at = end;
        let part = part.strip_prefix(b"\r\n").or_else(|| part.strip_prefix(b"\n")).unwrap_or(part);
        let gap = |sep: &[u8]| part.windows(sep.len()).position(|w| w == sep).map(|p| (p, p + sep.len()));
        let Some((head, start)) = gap(b"\r\n\r\n").or_else(|| gap(b"\n\n")) else { continue };
        let head = String::from_utf8_lossy(&part[..head]);
        let content = &part[start..];
        let content = content.strip_suffix(b"\r\n").or_else(|| content.strip_suffix(b"\n")).unwrap_or(content);
        let lower = head.to_ascii_lowercase();
        let base64 = lower.contains("content-transfer-encoding: base64");
        let bytes = if base64 { BASE64_STANDARD.decode(content).unwrap_or_else(|_| content.to_vec()) } else { content.to_vec() };
        if let Some(file) = parameter(&head, "filename") {
            out.push(Piece::File { name: file, bytes });
        } else if lower.contains("application/json") && out.is_empty() && name.is_none() {
            // Drive describes the file in a first part and sends it in the next.
            let about: Value = serde_json::from_slice(&bytes).unwrap_or_default();
            name = ["title", "name"].iter().find_map(|key| about[*key].as_str().map(str::to_owned));
        } else if name.is_some() || base64 {
            out.push(Piece::File { name: name.take().unwrap_or_else(|| "upload".into()), bytes });
        } else if let Ok(text) = String::from_utf8(bytes) {
            out.push(Piece::Text(text));
        }
    }
    out
}

pub struct Outgoing<'a> {
    pub kind: Kind,
    pub method: &'a Method,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub headers: &'a HeaderMap,
    pub body: &'a [u8],
}

impl Outgoing<'_> {
    fn name(&self) -> String {
        let named = parameter(header(self.headers, "content-disposition"), "filename")
            .or_else(|| ["name", "filename", "file_name"].iter().find_map(|key| query(self.query, key)))
            .or_else(|| {
                let last = form(self.path.rsplit('/').find(|part| part.contains('.'))?.as_bytes());
                last.into_iter().next().map(|(name, _)| name.trim_end_matches(':').to_owned())
            });
        named.filter(|name| !name.is_empty()).unwrap_or_else(|| "upload".into())
    }

    pub fn pieces(&self) -> Vec<Piece> {
        if self.body.is_empty() || NOISE.is_match(self.path) {
            return Vec::new();
        }
        let content_type = header(self.headers, CONTENT_TYPE.as_str()).to_ascii_lowercase();
        if content_type.starts_with("multipart/") {
            // The boundary is case-sensitive.
            return multipart(header(self.headers, CONTENT_TYPE.as_str()), self.body);
        }
        let upload = || vec![Piece::File { name: self.name(), bytes: self.body.to_vec() }];
        let upload_path = self.path.to_ascii_lowercase().contains("upload");
        if self.kind == Kind::Files {
            let starts_session = header(self.headers, "x-goog-upload-command") == "start"
                || content_type.contains("json") && *self.method == Method::POST
                || content_type.contains("x-www-form-urlencoded");
            let sends_file = *self.method == Method::PUT || upload_path || content_type.contains("octet-stream");
            return if sends_file && !starts_session { upload() } else { Vec::new() };
        }
        if content_type.contains("x-www-form-urlencoded") {
            let mut texts = Vec::new();
            for (key, value) in form(self.body) {
                match serde_json::from_str::<Value>(&value) {
                    Ok(json @ (Value::Array(_) | Value::Object(_))) => unnamed(&json, &mut texts),
                    _ if TYPED.contains(&key.as_str()) => texts.push(value),
                    // Google pages send binary records this way, Gemini its prompts.
                    _ if key.starts_with("req") && key.ends_with("__data__") => records(&value, &mut texts),
                    _ => {}
                }
            }
            return joined(texts).into_iter().collect();
        }
        if let Ok(json) = serde_json::from_slice::<Value>(self.body) {
            if *self.method == Method::PUT && content_type.contains("octet-stream") {
                return upload();
            }
            let mut pieces = Vec::new();
            embedded(&json, &mut pieces);
            let mut texts = Vec::new();
            typed(&json, false, &mut texts);
            if !pieces.is_empty() {
                // The same bytes were just taken as a file.
                texts.retain(|text| BASE64_STANDARD.decode(text.trim()).is_err());
            }
            pieces.extend(joined(texts));
            return pieces;
        }
        if content_type.starts_with("text/plain") && *self.method == Method::POST && !upload_path {
            return joined(vec![String::from_utf8_lossy(self.body).into_owned()]).into_iter().collect();
        }
        // Pages report clicks and errors in small binary forms of their own. Stopping those breaks
        // the page, so only their readable text is searched; a real file has a name, a kind or size.
        let known = extract::is_image(self.body) || [&b"%PDF"[..], b"PK\x03\x04", b"\xd0\xcf\x11\xe0", b"\x1f\x8b", b"Rar!", b"7z\xbc\xaf"].iter().any(|start| self.body.starts_with(start));
        if !known && !upload_path && *self.method == Method::POST && self.body.len() <= 64 * 1024 && self.name() == "upload" && std::str::from_utf8(self.body).is_err() {
            return joined(vec![String::from_utf8_lossy(self.body).into_owned()]).into_iter().collect();
        }
        upload()
    }
}

/// What a WebSocket message holds. Office pages send several JSON records split by 0x1E.
pub fn message(text: &str) -> Option<Piece> {
    let mut texts = Vec::new();
    for record in text.split('\u{1e}').filter(|record| !record.trim().is_empty()) {
        match serde_json::from_str::<Value>(record) {
            Ok(json) => typed(&json, false, &mut texts),
            Err(_) => texts.push(record.to_owned()),
        }
    }
    joined(texts)
}

/// Where one request's bytes belong in a larger upload.
#[derive(Debug, PartialEq)]
enum Chunk {
    /// Not part of a larger upload.
    Whole,
    Part { session: String, offset: u64, total: Option<u64>, last: bool },
    /// No bytes of the file; asks the site to put the parts together.
    Finish { session: String },
}

fn chunk(host: &str, out: &Outgoing) -> Chunk {
    let session = |id: &str| format!("{host}|{id}");
    let base = |suffix: &str| session(self_path(out.path, suffix));
    if let Some(range) = header(out.headers, "content-range").strip_prefix("bytes ") {
        let (span, total) = range.split_once('/').unwrap_or((range, "*"));
        let Some((start, end)) = span.split_once('-') else { return Chunk::Whole };
        let (Ok(offset), Ok(end)) = (start.trim().parse::<u64>(), end.trim().parse::<u64>()) else { return Chunk::Whole };
        let total = total.trim().parse::<u64>().ok();
        if offset == 0 && total == Some(end + 1) {
            return Chunk::Whole;
        }
        let id = query(out.query, "upload_id").or_else(|| query(out.query, "guid")).unwrap_or_default();
        return Chunk::Part { session: session(&format!("{}|{id}", out.path)), offset, total, last: false };
    }
    let command = header(out.headers, "x-goog-upload-command").to_ascii_lowercase();
    if command.contains("upload") {
        let offset = header(out.headers, "x-goog-upload-offset").parse().unwrap_or(0);
        let last = command.contains("finalize");
        if offset == 0 && last {
            return Chunk::Whole;
        }
        let id = query(out.query, "upload_id").unwrap_or_default();
        return Chunk::Part { session: session(&format!("{}|{id}", out.path)), offset, total: None, last };
    }
    // Azure storage, which ChatGPT and OneDrive use.
    match query(out.query, "comp").as_deref() {
        Some("block") => {
            let id = query(out.query, "blockid").unwrap_or_default();
            // Block ids are equal-length and count up, so their order is the file's order.
            let order = BASE64_STANDARD.decode(&id).unwrap_or_else(|_| id.into_bytes());
            let offset = order.iter().filter(|b| b.is_ascii_digit()).fold(0u64, |n, b| n.wrapping_mul(10).wrapping_add((b - b'0').into()));
            return Chunk::Part { session: session(out.path), offset, total: None, last: false };
        }
        Some("blocklist") => return Chunk::Finish { session: session(out.path) },
        _ => {}
    }
    // Amazon S3, which WeTransfer and Perplexity use.
    if let Some(id) = query(out.query, "uploadId") {
        return match query(out.query, "partNumber").and_then(|part| part.parse().ok()) {
            Some(offset) => Chunk::Part { session: session(&id), offset, total: None, last: false },
            None if *out.method == Method::POST => Chunk::Finish { session: session(&id) },
            None => Chunk::Whole,
        };
    }
    if out.path.contains("/upload_session/") || out.path.contains("/upload_session_") {
        let about: Value = serde_json::from_str(header(out.headers, "dropbox-api-arg")).unwrap_or_default();
        // This form of the request may bring the last bytes along.
        if let (true, Some(id)) = (out.path.ends_with("/finish"), about["cursor"]["session_id"].as_str()) {
            return Chunk::Part { session: session(id), offset: about["cursor"]["offset"].as_u64().unwrap_or(0), total: None, last: true };
        }
        if out.path.contains("finish") {
            let body: Value = serde_json::from_slice(out.body).unwrap_or_default();
            let id = [&about["cursor"]["session_id"], &body["entries"][0]["cursor"]["session_id"]].iter().find_map(|id| id.as_str()).unwrap_or_default().to_owned();
            return Chunk::Finish { session: session(&id) };
        }
        if let Some(id) = about["cursor"]["session_id"].as_str() {
            return Chunk::Part { session: session(id), offset: about["cursor"]["offset"].as_u64().unwrap_or(0), total: None, last: false };
        }
    }
    if out.path.contains("/upload_sessions/") && out.path.ends_with("/commit") {
        return Chunk::Finish { session: format!("{}|", base("/commit")) };
    }
    Chunk::Whole
}

fn self_path<'a>(path: &'a str, suffix: &str) -> &'a str {
    path.strip_suffix(suffix).unwrap_or(path)
}

struct Session {
    parts: BTreeMap<u64, Vec<u8>>,
    size: usize,
    name: String,
    touched: Instant,
    /// Its parts are no longer all here, so nothing may end it: the site would keep what it has.
    lost: bool,
}

impl Session {
    fn lose(&mut self) {
        (self.parts, self.lost) = (BTreeMap::new(), true);
    }
}

/// Uploads under way. A site has the file only once its last part arrives, so the check waits
/// for that part and refuses it when the whole is private.
#[derive(Default)]
pub struct Uploads(Mutex<HashMap<String, Session>>);

impl Uploads {
    /// What to check before this request may go. Empty for a chunk that completes nothing.
    pub fn pieces(&self, host: &str, out: &Outgoing) -> Vec<Piece> {
        let (session, last) = match chunk(host, out) {
            Chunk::Whole => return out.pieces(),
            Chunk::Finish { session } => (session, true),
            Chunk::Part { session, offset, total, last } => {
                let mut open = self.0.lock().unwrap();
                open.values_mut().filter(|upload| upload.touched.elapsed() > HELD_FOR).for_each(Session::lose);
                let held: usize = open.values().flat_map(|upload| upload.parts.values()).map(Vec::len).sum();
                let upload = open.entry(session.clone()).or_insert_with(|| Session { parts: BTreeMap::new(), size: 0, name: out.name(), touched: Instant::now(), lost: false });
                upload.touched = Instant::now();
                upload.size += out.body.len();
                if upload.lost || upload.size > MAX_UPLOAD || total.is_some_and(|total| total > MAX_UPLOAD as u64) || held + out.body.len() > MAX_HELD {
                    // Held at once: the parts cannot be kept, so the whole never could be checked.
                    upload.lose();
                    return vec![Piece::TooLarge { name: upload.name.clone() }];
                }
                // A retried part replaces the first try.
                if let Some(old) = upload.parts.insert(offset, out.body.to_vec()) {
                    upload.size -= old.len();
                }
                let complete = total.is_some_and(|total| upload.size as u64 >= total);
                (session, last || complete)
            }
        };
        if !last {
            return Vec::new();
        }
        let open = self.0.lock().unwrap();
        // Kept until it goes stale, so a retried last part is checked against the whole again.
        // shortcut: parts sent before a restart of this service are not known here, keep their sizes on disk if that is abused
        let Some(upload) = open.get(&session) else { return Vec::new() };
        if upload.lost || upload.touched.elapsed() > HELD_FOR {
            return vec![Piece::TooLarge { name: upload.name.clone() }];
        }
        vec![Piece::File { name: upload.name.clone(), bytes: upload.parts.values().flatten().copied().collect() }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn send(uploads: &Uploads, kind: Kind, method: &str, url: &str, headers: &[(&'static str, &str)], body: &[u8]) -> Vec<Piece> {
        let (host, rest) = url.split_once('/').unwrap();
        let rest = format!("/{rest}");
        let (path, query) = rest.split_once('?').map_or((rest.as_str(), None), |(p, q)| (p, Some(q)));
        let mut map = HeaderMap::new();
        for (name, value) in headers {
            map.insert(*name, value.parse().unwrap());
        }
        let method = method.parse().unwrap();
        uploads.pieces(host, &Outgoing { kind, method: &method, path, query, headers: &map, body })
    }

    fn text(pieces: Vec<Piece>) -> String {
        match pieces.as_slice() {
            [Piece::Text(text)] => text.clone(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn reads_prompts_from_each_kind_of_page() {
        let up = Uploads::default();
        let json = [("content-type", "application/json")];
        let chatgpt = br#"{"action":"next","messages":[{"author":{"role":"user"},"content":{"content_type":"text","parts":["my card"]}},{"author":{"role":"assistant"},"content":{"parts":["old answer"]}}],"model":"auto"}"#;
        assert_eq!(text(send(&up, Kind::Ai, "POST", "chatgpt.com/backend-api/conversation", &json, chatgpt)), "my card");
        let claude = br#"{"prompt":"hello there","timezone":"Asia/Kolkata","attachments":[{"file_name":"a.txt","extracted_content":"secret plan"}]}"#;
        assert_eq!(text(send(&up, Kind::Ai, "POST", "claude.ai/api/organizations/x/chat_conversations/y/completion", &json, claude)), "hello there\na.txt\nsecret plan");
        let form = [("content-type", "application/x-www-form-urlencoded;charset=UTF-8")];
        let gemini = b"f.req=%5Bnull%2C%22%5B%5B%5C%22my+PAN+is%5C%22%2C0%5D%5D%22%5D&at=token";
        assert_eq!(text(send(&up, Kind::Ai, "POST", "gemini.google.com/_/BardChatUi/data/x/StreamGenerate", &form, gemini)), "my PAN is");
        let record = b"count=1&ofs=1&req0___data__=Ei8IAUorCilNeSBjYXJkIGlzIDU1NTUgNTU1NSA1NTU1IDQ0NDQsIGV4cCAwNC8yOQ%3D%3D";
        assert!(text(send(&up, Kind::Ai, "POST", "geminiweb-pa.clients6.google.com/v1/processSession", &form, record)).contains("5555 5555 5555 4444, exp 04/29"));
        assert!(send(&up, Kind::Ai, "POST", "chatgpt.com/ces/v1/t", &json, br#"{"message":"asha@acme.in"}"#).is_empty());
        assert!(send(&up, Kind::Ai, "POST", "chatgpt.com/cdn-cgi/challenge-platform/h/g/x", &json, b"\xff\x00\x01").is_empty());
        let clicks = [("content-type", "application/octet-stream")];
        assert!(matches!(send(&up, Kind::Ai, "POST", "chatgpt.com/x", &clicks, b"\xff\x00my card").as_slice(), [Piece::Text(text)] if text.contains("my card")));
        assert!(matches!(send(&up, Kind::Ai, "POST", "chatgpt.com/x", &clicks, b"PK\x03\x04\xff").as_slice(), [Piece::File { .. }]));
        assert_eq!(message("{\"event\":\"send\",\"content\":[{\"type\":\"text\",\"text\":\"hi\"}]}\u{1e}"), Some(Piece::Text("hi".into())));
    }

    #[test]
    fn reads_whole_uploads() {
        let up = Uploads::default();
        let file = |name: &str, bytes: &[u8]| vec![Piece::File { name: name.into(), bytes: bytes.to_vec() }];
        let form = b"--AbC\r\nContent-Disposition: form-data; name=\"file\"; filename=\"list.csv\"\r\nContent-Type: text/csv\r\n\r\na,b\r\n1,2\r\n--AbC--\r\n";
        assert_eq!(send(&up, Kind::Ai, "POST", "claude.ai/api/x/upload", &[("content-type", "multipart/form-data; boundary=AbC")], form), file("list.csv", b"a,b\r\n1,2"));
        let related = b"--Z\r\ncontent-type: application/json; charset=UTF-8\r\n\r\n{\"title\":\"q.txt\"}\r\n--Z\r\ncontent-transfer-encoding: base64\r\ncontent-type: text/plain\r\n\r\naGVsbG8=\r\n--Z--";
        assert_eq!(send(&up, Kind::Files, "POST", "clients6.google.com/upload/drive/v2internal/files?uploadType=multipart", &[("content-type", "multipart/related; boundary=\"Z\"")], related), file("q.txt", b"hello"));
        assert_eq!(send(&up, Kind::Ai, "PUT", "files.oaiusercontent.com/file-1?sig=x", &[("content-type", "application/json")], b"%PDF"), file("upload", b"%PDF"));
        let grok = br#"{"fileName":"note.txt","fileMimeType":"text/plain","content":"dGhlIHNlY3JldCBwbGFuIGZvciBNYXk="}"#;
        assert_eq!(send(&up, Kind::Ai, "POST", "grok.com/rest/app-chat/upload-file", &[("content-type", "application/json")], grok)[0], file("note.txt", b"the secret plan for May")[0]);
        assert!(send(&up, Kind::Files, "POST", "www.dropbox.com/2/files/list_folder", &[("content-type", "application/json")], b"{\"path\":\"asha@acme.in\"}").is_empty());
    }

    #[test]
    fn checks_a_chunked_upload_at_its_last_part() {
        let up = Uploads::default();
        let whole = |pieces: Vec<Piece>| match pieces.as_slice() {
            [Piece::File { bytes, .. }] => String::from_utf8(bytes.clone()).unwrap(),
            other => panic!("{other:?}"),
        };
        // OneDrive and Box, arriving out of order.
        let one = "a.sharepoint.com/_api/uploadSession?guid=1";
        assert!(send(&up, Kind::Files, "PUT", one, &[("content-range", "bytes 3-5/6")], b"def").is_empty());
        assert_eq!(whole(send(&up, Kind::Files, "PUT", one, &[("content-range", "bytes 0-2/6")], b"abc")), "abcdef");
        // Google.
        let google = "push.clients6.google.com/upload/?upload_id=9";
        assert!(send(&up, Kind::Ai, "POST", google, &[("x-goog-upload-command", "upload"), ("x-goog-upload-offset", "0")], b"abc").is_empty());
        assert_eq!(whole(send(&up, Kind::Ai, "POST", google, &[("x-goog-upload-command", "upload, finalize"), ("x-goog-upload-offset", "3")], b"def")), "abcdef");
        // Azure and S3 finish with a request of their own.
        for (part, finish) in [
            ("files.oaiusercontent.com/f?comp=block&blockid=MDAwMQ==", "files.oaiusercontent.com/f?comp=blocklist"),
            ("wetransfer.com/k?partNumber=1&uploadId=u", "wetransfer.com/k?uploadId=u"),
        ] {
            assert!(send(&up, Kind::Ai, "PUT", part, &[], b"abc").is_empty());
            assert_eq!(whole(send(&up, Kind::Ai, "POST", finish, &[], b"<xml/>")), "abc");
        }
        let arg = r#"{"cursor":{"session_id":"s","offset":0}}"#;
        assert!(send(&up, Kind::Files, "POST", "www.dropbox.com/2/files/upload_session/append_v2", &[("dropbox-api-arg", arg)], b"abc").is_empty());
        let finish = br#"{"entries":[{"cursor":{"session_id":"s","offset":3}}]}"#;
        assert_eq!(whole(send(&up, Kind::Files, "POST", "www.dropbox.com/2/files/upload_session/finish_batch_v2", &[("content-type", "application/json")], finish)), "abc");
        let box_part = "upload.app.box.com/api/2.0/files/upload_sessions/F1";
        assert!(send(&up, Kind::Files, "PUT", box_part, &[("content-range", "bytes 0-2/9")], b"abc").is_empty());
        assert_eq!(whole(send(&up, Kind::Files, "POST", &format!("{box_part}/commit"), &[("content-type", "application/json")], b"{}")), "abc");
        let big = format!("bytes 0-2/{}", MAX_UPLOAD + 1);
        assert!(matches!(send(&up, Kind::Files, "PUT", "a.sharepoint.com/big", &[("content-range", &big)], b"abc")[..], [Piece::TooLarge { .. }]));

        // Ending an upload that was refused must not leave its first parts with the site.
        let part = |offset: usize, body: &[u8]| {
            let about = format!(r#"{{"cursor":{{"session_id":"s9","offset":{offset}}}}}"#);
            send(&up, Kind::Files, "POST", "content.dropboxapi.com/2/files/upload_session/append_v2", &[("dropbox-api-arg", &about)], body)
        };
        assert!(part(0, b"card 4539").is_empty());
        assert!(matches!(part(9, &vec![b'a'; MAX_UPLOAD])[..], [Piece::TooLarge { .. }]));
        let end = |up: &Uploads, id: &str, body: &[u8]| {
            let about = format!(r#"{{"cursor":{{"session_id":"{id}","offset":9}}}}"#);
            send(up, Kind::Files, "POST", "content.dropboxapi.com/2/files/upload_session/finish", &[("dropbox-api-arg", &about)], body)
        };
        let batch = br#"{"entries":[{"cursor":{"session_id":"s9","offset":9}}]}"#;
        assert!(matches!(end(&up, "s9", b"")[..], [Piece::TooLarge { .. }]));
        assert!(matches!(send(&up, Kind::Files, "POST", "content.dropboxapi.com/2/files/upload_session/finish_batch", &[("content-type", "application/json")], batch)[..], [Piece::TooLarge { .. }]));
        // Nor may waiting until the parts are forgotten.
        let late = Uploads::default();
        let (part, commit) = ("wetransfer.com/k?partNumber=1&uploadId=w", "wetransfer.com/k?uploadId=w");
        assert!(send(&late, Kind::Files, "PUT", part, &[], b"abc").is_empty());
        late.0.lock().unwrap().values_mut().for_each(|upload| upload.touched = Instant::now().checked_sub(HELD_FOR * 2).unwrap());
        assert!(matches!(send(&late, Kind::Files, "POST", commit, &[], b"")[..], [Piece::TooLarge { .. }]));
        assert!(matches!(send(&late, Kind::Files, "PUT", part, &[], b"abc")[..], [Piece::TooLarge { .. }]));
        // The last bytes may come with the end.
        assert!(send(&late, Kind::Files, "POST", "content.dropboxapi.com/2/files/upload_session/append_v2", &[("dropbox-api-arg", r#"{"cursor":{"session_id":"t","offset":0}}"#)], b"card 4539").is_empty());
        assert_eq!(whole(end(&late, "t", b" 1488")), "card 4539 1488");
    }
}
