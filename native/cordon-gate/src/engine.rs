use crate::{
    agent::OWN_HOST,
    ai::Classifier,
    detect::{Detector, Finding, Scope, merge},
    extract, origin,
    policy::{Mode, Policy, PolicyFile, current_user},
};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const AUDIT_LIMIT: u64 = 10 * 1024 * 1024;
const EXTRACT_CACHE: usize = 64;
/// In bytes, of all files in the cache together.
const EXTRACT_BYTES: usize = 64 * 1024 * 1024;

type Extracted = Arc<Result<extract::Content, String>>;

/// What people chose to send after a warning. Kept in memory, so a restart asks again.
#[derive(Default)]
struct Approvals {
    /// Salted hashes of single values and of whole files.
    values: HashSet<[u8; 32]>,
    /// Texts whose marking or unfinished check was accepted, which only the whole text identifies.
    texts: Vec<String>,
}

/// Where a finding came from. The app's own check fills in the place only.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Source {
    pub place: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub app: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub user: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub process: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub file: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub summary: String,
}

impl From<&str> for Source {
    fn from(place: &str) -> Self {
        Self { place: place.into(), ..Self::default() }
    }
}

/// Receives every recorded event, for the company console.
pub type Sink = tokio::sync::mpsc::UnboundedSender<Value>;

pub struct Engine {
    sink: Option<Sink>,
    /// As written by the administrator, with its exceptions.
    policy: RwLock<Policy>,
    /// Compiled for the person signed in.
    detector: RwLock<Arc<Detector>>,
    people: Vec<String>,
    /// Inside the app on a company laptop: the way to the agent, which alone holds the fingerprints.
    pub agent: Option<reqwest::Client>,
    approvals: Mutex<Approvals>,
    pub classifier: Classifier,
    pub file: PolicyFile,
    salt: [u8; 32],
    audit_path: PathBuf,
    audit_lock: Mutex<HashSet<String>>,
    extracted: Mutex<HashMap<[u8; 32], Extracted>>,
    pub inspected: Mutex<BTreeMap<String, u64>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Checked {
    pub findings: Vec<Finding>,
    /// Why the check could not finish. Set means blocked.
    pub error: Option<String>,
    /// The text with every finding replaced; absent when redaction cannot make it safe.
    pub redacted_text: Option<String>,
}

impl Engine {
    pub fn new(data_dir: &Path) -> Result<Self, String> {
        std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
        let file = PolicyFile::locate(data_dir);
        let policy = file.load()?;
        Self::for_people(data_dir, file, policy, current_user(), None)
    }

    pub fn for_people(data_dir: &Path, file: PolicyFile, policy: Policy, people: Vec<String>, sink: Option<Sink>) -> Result<Self, String> {
        let salt = load_salt(&data_dir.join("placeholder.key"))?;
        let detector = Detector::new(policy.for_person(&people), salt)?;
        Ok(Self {
            sink,
            policy: RwLock::new(policy),
            people,
            agent: None,
            approvals: Mutex::default(),
            detector: RwLock::new(Arc::new(detector)),
            classifier: Classifier::new(),
            file,
            salt,
            audit_path: data_dir.join("audit.jsonl"),
            audit_lock: Mutex::new(HashSet::new()),
            extracted: Mutex::new(HashMap::new()),
            inspected: Mutex::new(BTreeMap::new()),
        })
    }

    pub fn detector(&self) -> Arc<Detector> {
        self.detector.read().unwrap().clone()
    }

    pub fn policy(&self) -> Policy {
        self.policy.read().unwrap().clone()
    }

    pub fn set_policy(&self, policy: Policy) -> Result<(), String> {
        policy.validate()?;
        self.file.save(&policy)?;
        self.apply(policy)
    }

    /// Takes a policy that is already stored elsewhere.
    pub fn apply(&self, policy: Policy) -> Result<(), String> {
        let detector = Detector::new(policy.for_person(&self.people), self.salt)?;
        *self.policy.write().unwrap() = policy;
        *self.detector.write().unwrap() = Arc::new(detector);
        Ok(())
    }

    fn seal(&self, value: &[u8]) -> [u8; 32] {
        Sha256::new().chain_update(self.salt).chain_update(value).finalize().into()
    }

    /// Lowers `Warn` to `Approved` for what the person already chose to send.
    pub fn settle(&self, text: &str, findings: &mut [Finding]) {
        if findings.iter().all(|f| f.mode != Mode::Warn) {
            return;
        }
        let approvals = self.approvals.lock().unwrap();
        let whole = approvals.texts.iter().any(|approved| approved_text(approved, &plain_text(text)));
        for finding in findings.iter_mut().filter(|f| f.mode == Mode::Warn) {
            let value = &text[finding.start..finding.end];
            if whole || (finding.redactable && approvals.values.contains(&self.seal(value.as_bytes()))) {
                finding.mode = Mode::Approved;
            }
        }
    }

    /// Remembers every value the policy only warns about. Blocked values stay blocked.
    pub fn approve(&self, text: &str, findings: &[Finding]) {
        let mut approvals = self.approvals.lock().unwrap();
        for finding in findings.iter().filter(|f| f.mode == Mode::Warn) {
            if finding.redactable {
                approvals.values.insert(self.seal(&text.as_bytes()[finding.start..finding.end]));
            } else {
                approvals.texts.push(plain_text(text));
            }
        }
    }

    /// A check that could not finish, as the policy treats it: an error blocks.
    pub fn unfinished(&self, reason: String, end: usize) -> Result<Vec<Finding>, String> {
        let mode = self.detector().policy().mode("unreadable");
        match mode {
            Mode::Block => Err(reason),
            Mode::Off => Ok(Vec::new()),
            _ => Ok(vec![Finding {
                category: "unreadable".into(),
                label: "Could not be checked".into(),
                sample: reason,
                source: "rule",
                redactable: false,
                mode,
                start: 0,
                end,
            }]),
        }
    }

    /// The parts of a text that come from protected company files and records.
    pub async fn copies(&self, text: &str) -> Result<Vec<origin::Copy>, String> {
        if text.is_empty() || !self.detector().policy().enabled("protected_data") {
            return Ok(Vec::new());
        }
        let Some(http) = &self.agent else {
            let (index, text) = (origin::current(), text.to_owned());
            if index.is_empty() {
                return Ok(Vec::new());
            }
            return tokio::task::spawn_blocking(move || index.copies(&text)).await.map_err(|_| "The comparison with company files failed.".into());
        };
        let asked = http.post(format!("http://{OWN_HOST}/copies")).header("x-cordon", "1").timeout(Duration::from_secs(60)).body(text.to_owned()).send();
        let failed = |e: reqwest::Error| format!("Your company's Cordon agent did not compare this with company files: {}", e.without_url());
        let reply = asked.await.map_err(failed)?;
        // An agent from before this version holds no fingerprints.
        if reply.status() == 404 {
            return Ok(Vec::new());
        }
        let copies: Vec<origin::Copy> = reply.error_for_status().map_err(failed)?.json().await.map_err(failed)?;
        if copies.iter().all(|copy| text.get(copy.start..copy.end).is_some()) { Ok(copies) } else { Err("The agent's comparison with company files was damaged.".into()) }
    }

    pub async fn check_text(&self, text: &str) -> Checked {
        let detector = self.detector();
        let mut findings = detector.scan(text, Scope::Full);
        let (more, copies) = tokio::join!(self.classifier.scan(&detector, text), self.copies(text));
        let more = more.or_else(|error| self.unfinished(error, text.len()));
        let mut unfinished = Vec::new();
        let error = match more {
            // Covers the whole text, so merging it would hide everything the rules found.
            Ok(more) if more.iter().any(|f| f.category == "unreadable") => {
                unfinished = more;
                None
            }
            Ok(more) => {
                findings.extend(more);
                findings = merge(findings);
                None
            }
            Err(error) => Some(error),
        };
        // Never let through as "could not be checked": the agent runs on this same computer.
        let error = match copies {
            Ok(copies) => {
                findings = detector.with_copies(text, findings, copies);
                error
            }
            Err(failed) => error.or(Some(failed)),
        };
        self.settle(text, &mut findings);
        self.settle(text, &mut unfinished);
        let held: Vec<Finding> = findings.iter().filter(|f| f.mode >= Mode::Warn).cloned().collect();
        let redactable = error.is_none()
            && !held.is_empty()
            && held.iter().all(|f| f.redactable)
            && unfinished.iter().all(|f| f.mode < Mode::Warn);
        let redacted_text = if !redactable {
            None
        } else if held.iter().any(|f| f.source == "ai") {
            self.redact_fully(&detector, detector.redact(text, &held)).await
        } else {
            let redacted = detector.redact(text, &held);
            if held.len() == findings.len() {
                self.classifier.mark_clean(detector.policy(), &redacted);
            }
            Some(redacted)
        };
        findings.append(&mut unfinished);
        Checked { findings, error, redacted_text }
    }

    /// The model quotes the first rows of a long table and stops, so what is left is judged again.
    async fn redact_fully(&self, detector: &Detector, mut text: String) -> Option<String> {
        // Judging a long file up to three more times would hold up everybody else.
        if text.len() > 60_000 {
            return None;
        }
        for _ in 0..3 {
            let mut left = self.classifier.scan(detector, &text).await.ok()?;
            self.settle(&text, &mut left);
            left.retain(|f| f.mode >= Mode::Warn);
            if left.is_empty() {
                return Some(text);
            }
            if left.iter().any(|f| !f.redactable) {
                return None;
            }
            text = detector.redact(&text, &merge(left));
        }
        None
    }

    /// What was found, in words: from the local model when there is one, else from the labels.
    pub async fn describe(&self, text: &str, findings: &[Finding]) -> String {
        let detector = self.detector();
        let ai = &detector.policy().ai;
        if ai.enabled && !text.is_empty() {
            let ranged: Vec<_> = findings.iter().filter(|f| f.category != "unreadable").cloned().collect();
            if let Some(answer) = self.classifier.describe(ai, &detector.redact(text, &merge(ranged))).await {
                // The model may still have let something slip.
                return detector.redact(&answer, &detector.scan(&answer, Scope::Full));
            }
        }
        let mut labels: Vec<_> = findings.iter().map(|f| f.label.as_str()).collect();
        labels.sort_unstable();
        labels.dedup();
        if labels.is_empty() { String::new() } else { format!("Contains: {}.", labels.join(", ")) }
    }

    /// The words of a file, for `describe`.
    pub fn text_of(&self, name: &str, bytes: &[u8]) -> String {
        self.extract(name, bytes).as_ref().as_ref().map(|content| content.text.clone()).unwrap_or_default()
    }

    pub async fn check_file(self: &Arc<Self>, name: &str, bytes: Vec<u8>) -> Checked {
        let named = self.check_text(name).await;
        let whole = self.seal(&bytes);
        let engine = self.clone();
        let owned = name.to_owned();
        let picture = extract::is_image(&bytes);
        let extracted = tokio::task::spawn_blocking(move || engine.extract(&owned, &bytes))
            .await
            .unwrap_or_else(|_| Arc::new(Err("it could not be opened".into())));
        let mut checked = match extracted.as_ref() {
            Ok(content) => {
                let mut checked = self.check_text(&content.text).await;
                if checked.error.is_none() && !content.pictures.is_empty() {
                    match self.classifier.look(&self.detector(), &content.pictures).await.or_else(|error| self.unfinished(error, 0)) {
                        Ok(seen) => {
                            if seen.iter().any(|f| f.mode >= Mode::Warn) {
                                checked.redacted_text = None;
                            }
                            checked.findings.extend(seen);
                        }
                        Err(error) => checked.error = Some(error),
                    }
                }
                checked
            }
            Err(reason) => match self.unfinished(format!("{name} cannot be checked: {reason}."), 0) {
                Ok(findings) => Checked { findings, error: None, redacted_text: None },
                Err(error) => Checked { findings: Vec::new(), error: Some(error), redacted_text: None },
            },
        };
        if self.approvals.lock().unwrap().values.contains(&whole) {
            for finding in checked.findings.iter_mut().filter(|f| f.mode == Mode::Warn) {
                finding.mode = Mode::Approved;
            }
        }
        if picture {
            // Recognized words are a poor stand-in for a picture.
            checked.redacted_text = None;
        }
        if !named.findings.is_empty() {
            checked.findings.splice(0..0, named.findings);
            checked.redacted_text = None;
        }
        checked
    }

    /// Accepts a whole file, plus its single values, which a CLI may read out of it by itself.
    pub async fn approve_file(self: &Arc<Self>, name: &str, bytes: Vec<u8>) {
        let named = self.check_text(name).await;
        self.approve(name, &named.findings);
        self.approvals.lock().unwrap().values.insert(self.seal(&bytes));
        let engine = self.clone();
        let owned = name.to_owned();
        let extracted = tokio::task::spawn_blocking(move || engine.extract(&owned, &bytes)).await;
        if let Ok(Ok(content)) = extracted.as_deref() {
            let checked = self.check_text(&content.text).await;
            self.approve(&content.text, &checked.findings);
        }
    }

    fn extract(&self, name: &str, bytes: &[u8]) -> Extracted {
        let look = {
            let detector = self.detector();
            detector.policy().ai.enabled && detector.policy().ai.vision
        };
        let key: [u8; 32] = Sha256::new().chain_update([u8::from(look)]).chain_update(bytes).finalize().into();
        if let Some(done) = self.extracted.lock().unwrap().get(&key) {
            return done.clone();
        }
        let done = Arc::new(extract::extract(name, bytes, look));
        let mut cache = self.extracted.lock().unwrap();
        let size = |file: &Extracted| file.as_ref().as_ref().map_or(0, |content| content.text.len() + content.pictures.iter().map(Vec::len).sum::<usize>());
        if cache.len() >= EXTRACT_CACHE || cache.values().map(size).sum::<usize>() + size(&done) > EXTRACT_BYTES {
            cache.clear();
        }
        cache.insert(key, done.clone());
        done
    }

    /// Records what was stopped, never the value itself. `once` drops repeats, since every request
    /// carries the whole conversation again.
    pub fn audit(&self, source: &Source, action: &str, findings: &[Finding], detail: Option<&str>, once: bool) {
        let mut items: Vec<Value> = Vec::new();
        for f in findings {
            let item = json!({ "category": f.category, "label": f.label, "sample": f.sample, "source": f.source, "mode": f.mode });
            if !items.contains(&item) {
                items.push(item);
            }
        }
        let mut seen = self.audit_lock.lock().unwrap();
        if once && !seen.insert(format!("{source:?}|{action}|{items:?}|{detail:?}")) {
            return;
        }
        let at = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
        let mut line = json!(source);
        for (key, value) in [("at", json!(at)), ("action", json!(action)), ("findings", json!(items)), ("detail", json!(detail))] {
            line[key] = value;
        }
        if let Some(sink) = &self.sink {
            let _ = sink.send(line.clone());
        }
        if std::fs::metadata(&self.audit_path).is_ok_and(|m| m.len() > AUDIT_LIMIT) {
            let _ = std::fs::rename(&self.audit_path, self.audit_path.with_extension("jsonl.1"));
        }
        let written = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.audit_path)
            .and_then(|mut file| writeln!(file, "{line}"));
        if let Err(error) = written {
            eprintln!("audit log write failed: {error}");
        }
    }

    pub fn recent_audit(&self, limit: usize) -> Vec<Value> {
        let raw = std::fs::read_to_string(&self.audit_path).unwrap_or_default();
        raw.lines().rev().take(limit).filter_map(|l| serde_json::from_str(l).ok()).collect()
    }
}

/// Drops what a file-reading tool adds: line numbers and spacing.
fn plain_text(text: &str) -> String {
    let words = text.lines().flat_map(|line| {
        let trimmed = line.trim_start();
        let after = trimmed.trim_start_matches(|c: char| c.is_ascii_digit());
        let numbered = after.len() < trimmed.len() && after.starts_with(['\t', '→']);
        if numbered { &after[after.chars().next().map_or(0, char::len_utf8)..] } else { line }.split_whitespace()
    });
    words.collect::<Vec<_>>().join(" ")
}

/// A short approved text must be the whole message; otherwise approving the one word
/// "CONFIDENTIAL" would open every document that carries it.
fn approved_text(approved: &str, text: &str) -> bool {
    approved == text || (approved.len() >= 40 && text.contains(approved)) || (text.len() >= 40 && approved.contains(text))
}

fn load_salt(path: &Path) -> Result<[u8; 32], String> {
    if let Some(salt) = std::fs::read(path).ok().and_then(|raw| raw.try_into().ok()) {
        return Ok(salt);
    }
    let salt = crate::random_bytes();
    std::fs::write(path, salt).map_err(|e| format!("Cannot write {}: {e}", path.display()))?;
    Ok(salt)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine(name: &str, policy: &str) -> Arc<Engine> {
        let dir = std::env::temp_dir().join(format!("cordon-engine-{name}-{}", std::process::id()));
        let engine = Engine::new(&dir).unwrap();
        engine.set_policy(serde_json::from_str(policy).unwrap()).unwrap();
        Arc::new(engine)
    }

    fn strictest(checked: &Checked) -> Option<Mode> {
        checked.findings.iter().map(|f| f.mode).max()
    }

    #[tokio::test]
    async fn approval_covers_the_value_and_nothing_else() {
        let engine = engine("approve", r#"{"modes":{"phone":"warn","email":"monitor"}}"#);
        let text = "ring +91 98765 43210";
        let checked = engine.check_text(text).await;
        assert_eq!(strictest(&checked), Some(Mode::Warn));
        engine.approve(text, &checked.findings);
        assert_eq!(strictest(&engine.check_text("again: +91 98765 43210").await), Some(Mode::Approved));
        assert_eq!(strictest(&engine.check_text("ring +91 98765 43211").await), Some(Mode::Warn));
        let card = "card 4111 1111 1111 1111, mail asha@acme.in";
        let checked = engine.check_text(card).await;
        engine.approve(card, &checked.findings);
        assert_eq!(strictest(&engine.check_text(card).await), Some(Mode::Block), "a block cannot be approved");
        assert!(checked.redacted_text.unwrap().ends_with("mail asha@acme.in"), "monitored values stay");
    }

    #[tokio::test]
    async fn approved_marking_survives_line_numbers_but_not_other_documents() {
        let engine = engine("marking", r#"{"modes":{"confidential_marking":"warn","unreadable":"monitor"}}"#);
        let memo = b"STRICTLY CONFIDENTIAL\nThe canteen menu changes on Monday morning.".to_vec();
        engine.approve_file("memo.txt", memo.clone()).await;
        assert_eq!(strictest(&engine.check_file("memo.txt", memo).await), Some(Mode::Approved));
        let read = "     1\tSTRICTLY CONFIDENTIAL\n     2\tThe canteen menu changes on Monday morning.";
        assert_eq!(strictest(&engine.check_text(read).await), Some(Mode::Approved));
        assert_eq!(strictest(&engine.check_text("STRICTLY CONFIDENTIAL\nWe buy Acme.").await), Some(Mode::Warn));
        let opaque = engine.check_file("a.bin", b"\0\x01\x02".to_vec()).await;
        assert!(opaque.error.is_none());
        assert_eq!(strictest(&opaque), Some(Mode::Monitor));
    }
}
