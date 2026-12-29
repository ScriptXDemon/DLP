use crate::{
    ai::Classifier,
    detect::{Detector, Finding, Scope, merge},
    extract,
    policy::{Policy, PolicyFile},
};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, RwLock},
    time::{SystemTime, UNIX_EPOCH},
};

const AUDIT_LIMIT: u64 = 10 * 1024 * 1024;
const EXTRACT_CACHE: usize = 64;

type Extracted = Arc<Result<String, String>>;

pub struct Engine {
    detector: RwLock<Arc<Detector>>,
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
        let salt = load_salt(&data_dir.join("placeholder.key"))?;
        let file = PolicyFile::locate(data_dir);
        let detector = Detector::new(file.load()?, salt)?;
        Ok(Self {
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

    pub fn set_policy(&self, policy: Policy) -> Result<(), String> {
        let detector = Detector::new(policy, self.salt)?;
        self.file.save(detector.policy())?;
        *self.detector.write().unwrap() = Arc::new(detector);
        Ok(())
    }

    pub async fn check_text(&self, text: &str) -> Checked {
        let detector = self.detector();
        let mut findings = detector.scan(text, Scope::Full);
        let error = match self.classifier.scan(&detector, text).await {
            Ok(more) => {
                findings.extend(more);
                findings = merge(findings);
                None
            }
            Err(error) => Some(error),
        };
        let redactable = error.is_none() && !findings.is_empty() && findings.iter().all(|f| f.redactable);
        let redacted_text = redactable.then(|| {
            let text = detector.redact(text, &findings);
            self.classifier.mark_clean(detector.policy(), &text);
            text
        });
        Checked { findings, error, redacted_text }
    }

    pub async fn check_file(self: &Arc<Self>, name: &str, bytes: Vec<u8>) -> Checked {
        let named = self.check_text(name).await;
        let engine = self.clone();
        let owned = name.to_owned();
        let picture = extract::is_image(&bytes);
        let extracted = tokio::task::spawn_blocking(move || engine.extract(&owned, &bytes))
            .await
            .unwrap_or_else(|_| Arc::new(Err("it could not be opened".into())));
        let mut checked = match extracted.as_ref() {
            Ok(text) => self.check_text(text).await,
            Err(reason) => Checked {
                findings: Vec::new(),
                error: Some(format!("{name} cannot be checked: {reason}.")),
                redacted_text: None,
            },
        };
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

    fn extract(&self, name: &str, bytes: &[u8]) -> Extracted {
        let key: [u8; 32] = Sha256::digest(bytes).into();
        if let Some(done) = self.extracted.lock().unwrap().get(&key) {
            return done.clone();
        }
        let done = Arc::new(extract::extract(name, bytes));
        let mut cache = self.extracted.lock().unwrap();
        if cache.len() >= EXTRACT_CACHE {
            cache.clear();
        }
        cache.insert(key, done.clone());
        done
    }

    /// Records what was stopped, never the value itself. `once` drops repeats, since every request
    /// carries the whole conversation again.
    pub fn audit(&self, place: &str, action: &str, findings: &[Finding], detail: Option<&str>, once: bool) {
        let mut items: Vec<Value> = Vec::new();
        for f in findings {
            let item = json!({ "category": f.category, "label": f.label, "sample": f.sample, "source": f.source });
            if !items.contains(&item) {
                items.push(item);
            }
        }
        let mut seen = self.audit_lock.lock().unwrap();
        if once && !seen.insert(format!("{place}|{action}|{items:?}|{detail:?}")) {
            return;
        }
        let at = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
        let line = json!({ "at": at, "place": place, "action": action, "findings": items, "detail": detail });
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

fn load_salt(path: &Path) -> Result<[u8; 32], String> {
    if let Some(salt) = std::fs::read(path).ok().and_then(|raw| raw.try_into().ok()) {
        return Ok(salt);
    }
    let salt = crate::random_bytes();
    std::fs::write(path, salt).map_err(|e| format!("Cannot write {}: {e}", path.display()))?;
    Ok(salt)
}
