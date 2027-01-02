//! The laptop-wide check: a local proxy that every browser and desktop app goes through.
use crate::{
    detect::Finding,
    engine::{Engine, Sink, Source},
    extract, origin,
    policy::{Mode, Policy, PolicyFile, is_local_url, site_matches},
    random_bytes,
    sites::{App, Kind, app_for, app_on_host, has_account_limit, limit_accounts},
    web::{Outgoing, Piece, Uploads, message},
    who::{Who, who},
    wire::{self, Gate, audit_sent, host_of, is_ai_path},
};
use http_body_util::{BodyExt, Full, Limited, combinators::BoxBody};
use hudsucker::{
    Body, HttpContext, HttpHandler, RequestOrResponse, WebSocketContext, WebSocketHandler, decode_request, decode_response,
    hyper::{
        Method, Request, Response, StatusCode,
        header::{ACCEPT, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HeaderValue, LOCATION, TRANSFER_ENCODING, UPGRADE},
    },
    tokio_tungstenite::tungstenite::Message,
};
use regex::Regex;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    path::{Path, PathBuf},
    sync::{
        Arc, LazyLock, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

/// Answered by the agent itself; the name exists nowhere else.
pub const OWN_HOST: &str = "cordon.agent";
/// A file of the largest size in base64, with room for the rest of the request.
const MAX_BODY: usize = crate::extract::MAX_FILE / 2 * 3;
/// Of a download, which the person waits for while the antivirus reads it.
const MAX_DOWNLOAD: usize = 96 * 1024 * 1024;
/// More than any file the check opens can expand to.
const MAX_TEXT: usize = 256 * 1024 * 1024;
const NOTICES: usize = 200;
const NOTICE_LIFE: Duration = Duration::from_secs(15 * 60);
/// Pages send a prompt several times: while typing, before and at the send.
const REPEAT: Duration = Duration::from_secs(20);
const SITE_WARNING_LIFE: Duration = Duration::from_secs(8 * 3600);

/// What the console sends: one policy for each person seen on this laptop.
#[derive(Clone, Default, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Policies {
    pub default: Policy,
    /// By lower-case user name, as `DOMAIN\user`.
    pub users: HashMap<String, Policy>,
}

#[derive(Default)]
pub struct Counters {
    requests: AtomicU64,
    sent: AtomicU64,
    received: AtomicU64,
}

struct Notice {
    number: u64,
    token: String,
    user: String,
    app: String,
    action: &'static str,
    lines: Vec<String>,
    /// Set only when the person may send it anyway.
    pieces: Vec<Piece>,
    /// Set for a whole site that is only warned about.
    site: Option<(String, String)>,
    made: Instant,
}

impl Notice {
    fn title(&self) -> String {
        match self.action {
            "monitored" => format!("Private data was sent to {} and recorded", self.app),
            OUTSIDE => format!("{} is not allowed here", self.app),
            _ => format!("Private data was stopped on its way to {}", self.app),
        }
    }
}

/// The notice about AI used outside the Cordon app.
const OUTSIDE: &str = "outside";
const USE_CORDON: &str = "Your company allows AI only in the Cordon app, where private data is taken out first. Open Cordon from the Start menu.";

#[derive(Default)]
struct Notices {
    list: VecDeque<Notice>,
    last: u64,
    recent: HashMap<String, Instant>,
}

pub struct Agent {
    dir: PathBuf,
    port: u16,
    policies: RwLock<Policies>,
    engines: Mutex<HashMap<String, Arc<Engine>>>,
    uploads: Uploads,
    notices: Mutex<Notices>,
    visits: Mutex<HashMap<(String, String), Instant>>,
    usage: Mutex<HashMap<(String, String), Arc<Counters>>>,
    sink: Sink,
    pub disabled: AtomicBool,
}

impl Agent {
    pub fn new(dir: &Path, port: u16, policies: Policies, sink: Sink) -> Arc<Self> {
        Arc::new(Self {
            dir: dir.into(),
            port,
            policies: RwLock::new(policies),
            engines: Mutex::default(),
            uploads: Uploads::default(),
            notices: Mutex::default(),
            visits: Mutex::default(),
            usage: Mutex::default(),
            sink,
            disabled: AtomicBool::new(false),
        })
    }

    fn policy_for(&self, user: &str) -> Policy {
        let policies = self.policies.read().unwrap();
        policies.users.get(&user.to_ascii_lowercase()).unwrap_or(&policies.default).clone()
    }

    pub fn engine(&self, who: &Who) -> Result<Arc<Engine>, String> {
        let mut engines = self.engines.lock().unwrap();
        if let Some(engine) = engines.get(&who.user) {
            return Ok(engine.clone());
        }
        let file = PolicyFile { path: self.dir.join("policies.json"), managed: true };
        let engine = Arc::new(Engine::for_people(&self.dir, file, self.policy_for(&who.user), who.names(), Some(self.sink.clone()))?);
        engines.insert(who.user.clone(), engine.clone());
        Ok(engine)
    }

    /// Checks the whole set first, so a bad policy leaves the old one in force.
    pub fn set_policies(&self, policies: Policies) -> Result<(), String> {
        policies.default.validate()?;
        policies.users.values().try_for_each(Policy::validate)?;
        *self.policies.write().unwrap() = policies;
        let engines: Vec<_> = self.engines.lock().unwrap().iter().map(|(user, engine)| (user.clone(), engine.clone())).collect();
        engines.into_iter().try_for_each(|(user, engine)| engine.apply(self.policy_for(&user)))
    }

    /// The name that goes into records.
    fn shown(&self, who: &Who) -> String {
        if self.policy_for(&who.user).anonymize { "Anonymized".into() } else { who.user.clone() }
    }

    /// The site lists that somebody's rules need.
    pub fn site_lists(&self) -> Vec<String> {
        let policies = self.policies.read().unwrap();
        let mut ids: Vec<String> = policies.users.values().chain([&policies.default]).flat_map(|p| &p.site_rules).filter_map(|r| r.site.strip_prefix("category:")).filter(|id| crate::categories::known(id)).chain(["ai"]).map(str::to_owned).collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    /// Whether anybody here may not run AI programs outside Cordon.
    pub fn limits_programs(&self) -> bool {
        let policies = self.policies.read().unwrap();
        !self.disabled.load(Ordering::Relaxed) && policies.users.values().chain([&policies.default]).any(|p| p.other_ai != Mode::Off)
    }

    /// Ports of this computer at which the company's own checking model answers.
    pub fn local_checks(&self) -> Vec<u16> {
        let policies = self.policies.read().unwrap();
        let urls = policies.users.values().chain([&policies.default]).filter(|p| p.ai.enabled).flat_map(|p| p.ai.url.split(',')).filter_map(|url| reqwest::Url::parse(url.trim()).ok());
        urls.filter(|url| matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))).filter_map(|url| url.port_or_known_default()).collect()
    }

    pub fn checks_with(&self, port: u16) -> bool {
        self.local_checks().contains(&port)
    }

    pub fn blocks_direct(&self) -> bool {
        let policies = self.policies.read().unwrap();
        !self.disabled.load(Ordering::Relaxed) && policies.users.values().chain([&policies.default]).any(|p| p.block_direct)
    }

    /// Programs that may reach the web around the agent: bypassed apps written with their full path.
    pub fn direct_programs(&self) -> Vec<String> {
        let policies = self.policies.read().unwrap();
        let mut paths: Vec<String> = policies.users.values().chain([&policies.default]).flat_map(|p| &p.bypass_apps).map(|app| app.trim().to_owned()).filter(|app| app.contains('\\')).collect();
        paths.sort_unstable();
        paths.dedup();
        paths
    }

    /// Records an AI program that runs outside Cordon and says what to do with it.
    pub fn outside_program(&self, who: &Who, name: &str) -> Mode {
        let policy = self.policy_for(&who.user);
        let bypassed = who.is_in(&policy.bypass_apps);
        // The person must be known: a service of Windows itself is nobody's AI program.
        if bypassed || who.user.is_empty() || policy.other_ai == Mode::Off {
            return Mode::Off;
        }
        self.outside(who, &policy, "this computer", name);
        policy.other_ai
    }

    /// Whether this process, named like the app, has Cordon's own check beside it.
    pub fn is_app(&self, pid: u32) -> bool {
        let Some(who) = crate::who::system::process(pid) else { return false };
        let check = std::path::Path::new(&who.path).with_file_name("resources").join("resource-monitor").join("cordon-gate.exe");
        is_check(&check.to_string_lossy(), &self.policy_for(&who.user))
    }

    fn outside(&self, who: &Who, policy: &Policy, place: &str, app: &str) {
        let stopped = policy.other_ai == Mode::Block;
        if self.seen_recently(format!("outside|{stopped}|{}|{app}", who.user)) {
            return;
        }
        if let Ok(engine) = self.engine(who) {
            let source = Source { place: place.into(), app: app.into(), user: self.shown(who), process: who.process.clone(), ..Source::default() };
            engine.audit(&source, if stopped { "blocked" } else { "monitored" }, &[], Some("AI outside Cordon"), false);
        }
        if stopped {
            self.notify(Notice { number: 0, token: token(), user: who.user.clone(), app: app.into(), action: OUTSIDE, lines: vec![USE_CORDON.into()], pieces: Vec::new(), site: None, made: Instant::now() });
        }
    }

    /// The answer to AI use outside Cordon, or nothing when this request may go on.
    fn outside_site(&self, who: &Who, policy: &Policy, host: &str, req: &Request<Body>) -> Option<Response<Body>> {
        if policy.other_ai == Mode::Off || !uses_ai(policy, host, req) {
            return None;
        }
        let app = app_for(host, req.uri().path()).map_or(host, |app| app.name);
        self.outside(who, policy, host, app);
        if policy.other_ai != Mode::Block {
            return None;
        }
        Some(if wants_page(req) {
            page(policy, StatusCode::FORBIDDEN, &format!("{app} is not allowed here"), USE_CORDON, "")
        } else {
            answer(StatusCode::FORBIDDEN, "application/json", json!({ "type": "error", "detail": USE_CORDON, "message": USE_CORDON, "error": { "type": "permission_error", "code": "cordon_only", "message": USE_CORDON } }).to_string())
        })
    }

    /// Protects a text from a company site from now on, and records who took it.
    fn learn(&self, who: &Who, host: String, name: String, text: &str, how: &str) {
        let Some(prints) = origin::current().learn(text) else { return };
        let user = self.shown(who);
        // Waits with the events until the console answers.
        let _ = self.sink.send(json!({ "learned": { "name": name, "host": host, "user": user, "prints": prints } }));
        if let Ok(engine) = self.engine(who) {
            let source = Source { place: host, user, process: who.process.clone(), file: name, ..Source::default() };
            engine.audit(&source, "protected", &[], Some(how), false);
        }
    }

    /// Records where on this laptop copies of protected files lie.
    pub fn found_copies(&self, user: &str, path: &str, copies: &[origin::Copy]) {
        let who = Who { user: user.into(), ..Who::default() };
        let mut labels: Vec<_> = copies.iter().map(|copy| copy.label.as_str()).collect();
        labels.dedup();
        // The path names the person, so it goes the same way as the name.
        let anonymize = self.policy_for(user).anonymize;
        let file = if anonymize { path.rsplit(['\\', '/']).next().unwrap_or("") } else { path };
        if let Ok(engine) = self.engine(&Who::default()) {
            let findings: Vec<_> = copies.iter().take(20).map(|copy| Finding { category: "protected_data".into(), label: copy.label.clone(), sample: copy.about.clone().unwrap_or_default(), source: "origin", redactable: false, mode: Mode::Monitor, start: 0, end: 0 }).collect();
            engine.audit(&Source { place: "this computer".into(), user: self.shown(&who), file: file.into(), ..Source::default() }, "found", &findings, None, false);
        }
    }

    pub fn users(&self) -> Vec<String> {
        self.engines.lock().unwrap().keys().filter(|user| !user.is_empty()).cloned().collect()
    }

    pub fn count(&self, app: &str, user: &str) -> Arc<Counters> {
        self.usage.lock().unwrap().entry((app.into(), user.into())).or_default().clone()
    }

    /// Takes the counts since the last call.
    pub fn take_usage(&self) -> Vec<Value> {
        let usage = self.usage.lock().unwrap();
        let take = |counter: &AtomicU64| counter.swap(0, Ordering::Relaxed);
        usage
            .iter()
            .filter(|((_, user), _)| !self.policy_for(user).anonymize)
            .map(|((app, user), c)| json!({ "app": app, "user": user, "requests": take(&c.requests), "sent": take(&c.sent), "received": take(&c.received) }))
            .filter(|row| row["requests"] != 0 || row["received"] != 0)
            .collect()
    }

    /// Returns the page for it, or nothing when the same thing was just shown.
    fn notify(&self, mut notice: Notice) -> String {
        let mut notices = self.notices.lock().unwrap();
        let key = format!("{}|{}|{}|{:?}", notice.user, notice.app, notice.action, notice.lines);
        notices.recent.retain(|_, at| at.elapsed() < REPEAT);
        notices.list.retain(|old| old.made.elapsed() < NOTICE_LIFE);
        let repeated = notices.recent.insert(key, Instant::now()).is_some();
        let same = |old: &&mut Notice| old.user == notice.user && old.app == notice.app && old.lines == notice.lines;
        if repeated && let Some(old) = notices.list.iter_mut().rev().find(same) {
            // The newest try is what the person means to send.
            old.pieces = notice.pieces;
            return old.token.clone();
        }
        notices.last += 1;
        notice.number = notices.last;
        let token = notice.token.clone();
        notices.list.push_back(notice);
        if notices.list.len() > NOTICES {
            notices.list.pop_front();
        }
        token
    }

    fn seen_recently(&self, key: String) -> bool {
        let mut notices = self.notices.lock().unwrap();
        notices.recent.retain(|_, at| at.elapsed() < REPEAT);
        notices.recent.insert(key, Instant::now()).is_some()
    }

    /// Checks what is going out. `Err` holds what to tell the person.
    async fn judge(&self, who: &Who, app: &App, host: &str, pieces: Vec<Piece>) -> Result<(), Held> {
        let engine = self.engine(who).map_err(|error| Held { lines: vec![error], token: None })?;
        let mut held = Vec::new();
        let mut errors = Vec::new();
        let mut watched = false;
        let mut blocked = false;
        for piece in &pieces {
            let (file, findings, error) = match piece {
                Piece::Text(text) => {
                    let checked = engine.check_text(text).await;
                    ("", checked.findings, checked.error)
                }
                Piece::File { name, bytes } => {
                    let checked = engine.check_file(name, bytes.clone()).await;
                    (name.as_str(), checked.findings, checked.error)
                }
                Piece::TooLarge { name } => match engine.unfinished(format!("{name} cannot be checked: it is larger than 200 MB, or its upload took too long."), 0) {
                    Ok(findings) => (name.as_str(), findings, None),
                    Err(error) => (name.as_str(), Vec::new(), Some(error)),
                },
            };
            let source = Source { place: host.into(), app: app.name.into(), user: self.shown(who), process: who.process.clone(), file: file.into(), summary: String::new() };
            let (stop, sent): (Vec<Finding>, Vec<Finding>) = findings.into_iter().partition(|f| f.mode >= Mode::Warn);
            let fresh = !self.seen_recently(format!("{source:?}|{sent:?}|{stop:?}|{error:?}"));
            watched |= sent.iter().any(|f| f.mode == Mode::Monitor);
            let holds = !stop.is_empty() || error.is_some();
            let strict = error.is_some() || stop.iter().any(|f| f.mode == Mode::Block);
            blocked |= strict;
            if fresh && (holds || !sent.is_empty()) {
                let (engine, piece, stop, error, mut source) = (engine.clone(), piece.clone(), stop.clone(), error.clone(), source);
                // The summary may take the local model a moment, and nobody waits for it.
                tokio::spawn(async move {
                    let text = match &piece {
                        Piece::Text(text) => text.clone(),
                        Piece::File { name, bytes } => engine.text_of(name, bytes),
                        Piece::TooLarge { .. } => String::new(),
                    };
                    let all: Vec<_> = stop.iter().chain(&sent).cloned().collect();
                    source.summary = engine.describe(&text, &all).await;
                    audit_sent(&engine, &source, &sent, false);
                    if holds {
                        engine.audit(&source, if strict { "blocked" } else { "warned" }, &stop, error.as_deref(), false);
                    }
                });
            }
            if !holds {
                continue;
            }
            held.extend(stop);
            errors.extend(error);
        }
        let mut lines: Vec<String> = held.iter().map(|f| format!("{}: {}", f.label, f.sample)).chain(errors).collect();
        lines.sort_unstable();
        lines.dedup();
        let stopped = !lines.is_empty();
        if !stopped && !watched {
            return Ok(());
        }
        let token = self.notify(Notice {
            number: 0,
            token: token(),
            user: who.user.clone(),
            app: app.name.into(),
            action: if blocked { "blocked" } else if stopped { "warned" } else { "monitored" },
            lines: lines.clone(),
            pieces: if stopped && !blocked { pieces } else { Vec::new() },
            site: None,
            made: Instant::now(),
        });
        if stopped { Err(Held { lines, token: (!blocked).then_some(token) }) } else { Ok(()) }
    }

    async fn own_page(&self, who: &Who, req: Request<Body>) -> Response<Body> {
        let path = req.uri().path().to_owned();
        let parts: Vec<&str> = path.trim_matches('/').split('/').collect();
        let policy = self.policy_for(&who.user);
        match (req.method(), parts.as_slice()) {
            // The header keeps web pages out: a browser asks permission before sending it elsewhere.
            (&Method::GET, ["notices"]) if req.headers().contains_key("x-cordon") => {
                let after = crate::web::query(req.uri().query(), "after").and_then(|n| n.parse().ok()).unwrap_or(0);
                let notices = self.notices.lock().unwrap();
                let list: Vec<_> = notices
                    .list
                    .iter()
                    .filter(|n| n.number > after && n.user == who.user)
                    .map(|n| json!({ "number": n.number, "app": n.app, "action": n.action, "title": n.title(), "lines": n.lines, "page": format!("https://{OWN_HOST}/notice/{}", n.token) }))
                    .collect();
                answer(StatusCode::OK, "application/json", json!({ "last": notices.last, "notices": list, "sites": origin::current().sites() }).to_string())
            }
            (&Method::GET, ["policy"]) if req.headers().contains_key("x-cordon") => answer(StatusCode::OK, "application/json", json!(policy).to_string()),
            (&Method::POST, ["events"]) if req.headers().contains_key("x-cordon") => {
                let body = Limited::new(req.into_body(), 1024 * 1024).collect().await.map(|body| body.to_bytes());
                let Some(mut event) = body.ok().and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok()).filter(Value::is_object) else {
                    return answer(StatusCode::BAD_REQUEST, "text/plain", String::new());
                };
                // Who it came from is known here; a program could write any name.
                event["user"] = json!(self.shown(who));
                event["process"] = json!(who.process);
                if event["app"].as_str().unwrap_or("").is_empty() {
                    event["app"] = json!("Cordon");
                }
                let _ = self.sink.send(event);
                answer(StatusCode::OK, "application/json", "{}".into())
            }
            (&Method::POST, ["copies"]) if req.headers().contains_key("x-cordon") => {
                let body = Limited::new(req.into_body(), MAX_TEXT).collect().await.map(|body| body.to_bytes());
                let Some(text) = body.ok().and_then(|bytes| String::from_utf8(bytes.into()).ok()) else {
                    return answer(StatusCode::PAYLOAD_TOO_LARGE, "text/plain", String::new());
                };
                let found = tokio::task::spawn_blocking(move || origin::current().copies(&text)).await;
                found.map_or_else(|_| answer(StatusCode::INTERNAL_SERVER_ERROR, "text/plain", String::new()), |found| answer(StatusCode::OK, "application/json", json!(found).to_string()))
            }
            // Only from this program's own watcher, or anybody could have any text blocked for the company.
            (&Method::POST, ["copied"]) if req.headers().contains_key("x-cordon") && is_check(&who.path, &policy) => {
                let body = Limited::new(req.into_body(), MAX_BODY).collect().await.map(|body| body.to_bytes());
                let copy = body.ok().and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok()).unwrap_or_default();
                if let (Some(host), Some(text)) = (copy["host"].as_str().filter(|host| origin::current().is_origin(host)), copy["text"].as_str()) {
                    self.learn(who, host.into(), format!("Text copied from {host}"), text, "Copied from a company site");
                }
                answer(StatusCode::OK, "application/json", "{}".into())
            }
            #[cfg(windows)]
            (&Method::POST, ["linux"]) if req.headers().contains_key("x-cordon") && is_check(&who.path, &policy) => {
                let body = Limited::new(req.into_body(), MAX_TEXT).collect().await.map(|body| body.to_bytes()).unwrap_or_default();
                answer(StatusCode::OK, "application/json", json!(crate::linux::to_end(self, who, &String::from_utf8_lossy(&body))).to_string())
            }
            (&Method::GET, ["notice", token]) => {
                let notices = self.notices.lock().unwrap();
                let Some(notice) = notices.list.iter().find(|n| n.token == *token) else {
                    return page(&policy, StatusCode::NOT_FOUND, "This page has expired", "", "");
                };
                let list = notice.lines.iter().map(|line| format!("<li>{}</li>", escape(line))).collect::<String>();
                let form = if notice.pieces.is_empty() {
                    String::new()
                } else {
                    format!(r#"<form method="post" action="/notice/{token}/approve"><button>Allow it this time</button></form><p>Your administrator can see that this was found and that you allowed it.</p>"#)
                };
                page(&policy, StatusCode::OK, &notice.title(), "", &format!("<ul>{list}</ul>{form}"))
            }
            (&Method::POST, ["notice", token, "approve"]) => {
                let found = self.notices.lock().unwrap().list.iter_mut().find(|n| n.token == *token).map(|n| (std::mem::take(&mut n.pieces), n.app.clone()));
                let (Some((pieces, app)), Ok(engine)) = (found.filter(|(pieces, _)| !pieces.is_empty()), self.engine(who)) else {
                    return page(&policy, StatusCode::NOT_FOUND, "This page has expired", "", "");
                };
                for piece in pieces {
                    match piece {
                        Piece::Text(text) => {
                            let checked = engine.check_text(&text).await;
                            engine.approve(&text, &checked.findings);
                        }
                        Piece::File { name, bytes } => engine.approve_file(&name, bytes).await,
                        Piece::TooLarge { .. } => {}
                    }
                }
                page(&policy, StatusCode::OK, "Allowed", &format!("Go back to {app} and send it again."), "")
            }
            (&Method::POST, ["site", token]) => {
                let site = self.notices.lock().unwrap().list.iter().find(|n| n.token == *token).and_then(|n| n.site.clone());
                let Some((site, url)) = site else { return page(&policy, StatusCode::NOT_FOUND, "This page has expired", "", "") };
                self.visits.lock().unwrap().insert((who.user.clone(), site), Instant::now());
                let mut response = answer(StatusCode::SEE_OTHER, "text/plain", String::new());
                if let Ok(url) = url.parse() {
                    response.headers_mut().insert(LOCATION, url);
                }
                response
            }
            _ => page(&policy, StatusCode::NOT_FOUND, "Nothing here", "", ""),
        }
    }

    /// The page for a site the policy blocks or warns about.
    fn site_page(&self, who: &Who, policy: &Policy, host: &str, req: &Request<Body>) -> Option<Response<Body>> {
        let rule = policy.site_rule(host, req.uri().path())?;
        let visited = || {
            let mut visits = self.visits.lock().unwrap();
            visits.retain(|_, at| at.elapsed() < SITE_WARNING_LIFE);
            visits.contains_key(&(who.user.clone(), rule.site.clone()))
        };
        if rule.mode < Mode::Monitor || (rule.mode == Mode::Warn && visited()) {
            return None;
        }
        let action = match rule.mode {
            Mode::Block => "blocked",
            Mode::Warn => "warned",
            _ => "monitored",
        };
        if !self.seen_recently(format!("site|{}|{host}|{action}", who.user))
            && let Ok(engine) = self.engine(who)
        {
            let source = Source { place: host.into(), user: self.shown(who), process: who.process.clone(), ..Source::default() };
            engine.audit(&source, action, &[], Some(&format!("Site rule: {}", rule.site)), false);
        }
        match rule.mode {
            Mode::Monitor => None,
            Mode::Block => Some(page(policy, StatusCode::FORBIDDEN, "This site is blocked", &format!("Your company does not allow {host}."), "")),
            _ => {
                let token = token();
                let mut notices = self.notices.lock().unwrap();
                let (number, url) = (notices.last, req.uri().to_string());
                // Not announced: the page itself is the warning.
                notices.list.push_back(Notice {
                    number,
                    token: token.clone(),
                    user: who.user.clone(),
                    app: host.into(),
                    action,
                    lines: Vec::new(),
                    pieces: Vec::new(),
                    site: Some((rule.site.clone(), url)),
                    made: Instant::now(),
                });
                let form = format!(r#"<form method="post" action="https://{OWN_HOST}/site/{token}"><button>Continue</button></form>"#);
                Some(page(policy, StatusCode::FORBIDDEN, "Check before you continue", &format!("Your company asks you to be careful on {host}. Do not enter private data."), &form))
            }
        }
    }
}

struct Held {
    lines: Vec<String>,
    /// The page where the person may allow it.
    token: Option<String>,
}

impl Held {
    fn message(&self) -> String {
        let after = match &self.token {
            Some(token) => format!(" To allow it, open https://{OWN_HOST}/notice/{token} and send it again."),
            None => " Remove it and send again.".into(),
        };
        format!("Cordon stopped this because it holds private data: {}.{after}", self.lines.join("; "))
    }

    /// The error shapes the supported pages show to the person.
    fn response(&self) -> Response<Body> {
        let text = self.message();
        answer(
            StatusCode::FORBIDDEN,
            "application/json",
            json!({ "type": "error", "detail": text, "message": text, "error": { "type": "permission_error", "code": "cordon_blocked", "message": text } }).to_string(),
        )
    }
}

fn wants_page(req: &Request<Body>) -> bool {
    *req.method() == Method::GET && req.headers().get(ACCEPT).is_some_and(|accept| String::from_utf8_lossy(accept.as_bytes()).contains("text/html"))
}

/// Hosts that carry other work too, so only what belongs to an AI page counts there.
const SHARED: &[&str] = &["substrate.office.com", "push.clients6.google.com", "content-push.googleapis.com", "m365.cloud.microsoft", "huggingface.co"];

/// Whether a request opens or uses an AI service. Signing in stays possible, since the tools inside
/// Cordon sign in through the browser.
fn uses_ai(policy: &Policy, host: &str, req: &Request<Body>) -> bool {
    static SIGN_IN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(?:^|[/_-])(?:auth|oauth2?|authorize|log-?in|sign-?in|sso|saml|callback|magic-link|verify|device|cdn-cgi)(?:[/_-]|$)").unwrap());
    let path = req.uri().path();
    let known = app_for(host, path).is_some_and(|app| app.kind == Kind::Ai) || wire::is_ai_host(host, &policy.extra_hosts) || is_ai_path(path);
    let allowed = policy.trusts(host, path) || policy.site_rule(host, path).is_some_and(|rule| rule.mode == Mode::Off);
    if !known || allowed || matches!(*req.method(), Method::HEAD | Method::OPTIONS) {
        return false;
    }
    if SHARED.contains(&host) && !path.to_ascii_lowercase().contains("copilot") {
        let from = ["origin", "referer"].iter().find_map(|name| req.headers().get(*name)?.to_str().ok()?.parse::<hudsucker::hyper::Uri>().ok()?.host().map(str::to_owned));
        let ai_page = from.is_some_and(|from| !SHARED.contains(&from.as_str()) && app_for(&from, "/").is_some_and(|app| app.kind == Kind::Ai));
        // Hugging Face is also where models and code are read; only its chat and its API take prompts.
        return ai_page || is_ai_path(path) || path.starts_with("/chat");
    }
    if req.headers().contains_key(UPGRADE) {
        return true;
    }
    // Pictures and scripts of a page are harmless, and the sign-in page needs them.
    !SIGN_IN.is_match(path) && (*req.method() != Method::GET || wants_page(req))
}

/// Whether the caller is the check inside the Cordon app.
fn is_cordon(who: &Who, policy: &Policy) -> bool {
    who.process.eq_ignore_ascii_case("cordon-gate.exe") && is_check(&who.path, policy)
}

/// Whether this program is Cordon's own check, by its hash.
fn is_check(path: &str, policy: &Policy) -> bool {
    static HASHES: LazyLock<Mutex<HashMap<(String, Option<std::time::SystemTime>), String>>> = LazyLock::new(Mutex::default);
    let hash = |path: &str| {
        let changed = std::fs::metadata(path).and_then(|file| file.modified()).ok();
        let key = (path.to_owned(), changed);
        if let Some(known) = HASHES.lock().unwrap().get(&key) {
            return Some(known.clone());
        }
        let hash = crate::console::store::hex(&Sha256::digest(std::fs::read(path).ok()?));
        HASHES.lock().unwrap().insert(key, hash.clone());
        Some(hash)
    };
    let own = std::env::current_exe().ok().and_then(|exe| hash(&exe.to_string_lossy()));
    hash(path).is_some_and(|caller| own.as_ref() == Some(&caller) || policy.app_versions.iter().any(|version| version.trim().eq_ignore_ascii_case(&caller)))
}

fn token() -> String {
    random_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn answer(status: StatusCode, kind: &str, body: String) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, kind)
        .header(CACHE_CONTROL, "no-store")
        .body(Body::from(body))
        .expect("static response")
}

fn page(policy: &Policy, status: StatusCode, title: &str, text: &str, extra: &str) -> Response<Body> {
    let own = |value: &str, fallback: &str| escape(if value.trim().is_empty() { fallback } else { value });
    let company = own(&policy.organization, "your company");
    let html = format!(
        r#"<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>{title}</title>
<style>:root{{color-scheme:light dark}}body{{font:16px/1.5 system-ui,sans-serif;max-width:34rem;margin:15vh auto;padding:0 1.25rem}}h1{{font-size:1.4rem;line-height:1.3}}button{{font:inherit;padding:.5rem 1rem;cursor:pointer}}footer{{margin-top:2.5rem;opacity:.7;font-size:.85rem}}</style>
<h1>{heading}</h1><p>{text}</p>{extra}<p>{note}</p><footer>Checked on this computer by Cordon for {company}.</footer></html>"#,
        title = escape(title),
        heading = if status == StatusCode::FORBIDDEN { own(&policy.block_page.heading, title) } else { escape(title) },
        text = escape(text),
        note = escape(&policy.block_page.message),
    );
    answer(status, "text/html; charset=utf-8", html)
}

/// One per connection; each request works on its own copy.
#[derive(Clone)]
pub struct Handler {
    agent: Arc<Agent>,
    who: Option<Arc<Who>>,
    counters: Option<Arc<Counters>>,
    /// Where the current request went, when its answer must be scanned.
    scan: Option<String>,
    /// The company site and path a request went to, whose files are company data.
    origin: Option<(String, String)>,
}

impl Handler {
    pub fn new(agent: Arc<Agent>) -> Self {
        Self { agent, who: None, counters: None, scan: None, origin: None }
    }

    fn who(&mut self, client: std::net::SocketAddr) -> Arc<Who> {
        self.who.get_or_insert_with(|| Arc::new(who(client))).clone()
    }

    fn opens(&self, who: &Who, host: &str) -> bool {
        let policy = self.agent.policy_for(&who.user);
        if is_cordon(who, &policy) {
            return false;
        }
        let bypassed = policy.bypass_sites.iter().any(|site| site_matches(site, host, ""))
            || who.is_in(&policy.bypass_apps);
        let ruled = policy.host_rule(host).is_some_and(|rule| rule.mode != Mode::Off);
        !self.agent.disabled.load(Ordering::Relaxed)
            && !bypassed
            && (policy.inspect_all || ruled || origin::current().is_origin(host) || has_account_limit(&policy.accounts, host) || app_on_host(host).is_some_and(|app| app.kind != Kind::Cloud) || wire::is_ai_host(host, &policy.extra_hosts))
    }

    async fn check(&mut self, who: &Who, host: &str, mut req: Request<Body>) -> RequestOrResponse {
        let agent = self.agent.clone();
        let policy = agent.policy_for(&who.user);
        if let Some(page) = agent.site_page(who, &policy, host, &req).or_else(|| agent.outside_site(who, &policy, host, &req)) {
            return page.into();
        }
        let path = req.uri().path().to_owned();
        if let Err(service) = limit_accounts(&policy.accounts, host, &path, req.headers_mut()) {
            let text = format!("Only your company's {service} account is allowed on this computer.");
            return if wants_page(&req) { page(&policy, StatusCode::FORBIDDEN, "This account is blocked", &text, "").into() } else { answer(StatusCode::FORBIDDEN, "application/json", json!({ "error": { "message": text } }).to_string()).into() };
        }
        let api = is_ai_path(&path);
        let Some(app) = app_for(host, &path) else {
            return if api || wire::is_ai_host(host, &policy.extra_hosts) { self.api(who, host, host, req).await } else { req.into() };
        };
        let counters = agent.count(app.id, &who.user);
        counters.requests.fetch_add(1, Ordering::Relaxed);
        self.counters = Some(counters.clone());
        if app.kind == Kind::Cloud || policy.trusts(host, &path) {
            return req.into();
        }
        if req.headers().contains_key(UPGRADE) {
            if api {
                return answer(StatusCode::UPGRADE_REQUIRED, "text/plain", "Retry over HTTPS.".into()).into();
            }
            // Compressed frames could not be read here.
            req.headers_mut().remove("sec-websocket-extensions");
            return req.into();
        }
        if matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) || path.split('/').any(|part| part == "oauth" || part == "oauth2") {
            return req.into();
        }
        if api || host.starts_with("api.") && app.kind == Kind::Ai {
            return self.api(who, host, app.name, req).await;
        }
        let size = req.headers().get(CONTENT_LENGTH).and_then(|v| v.to_str().ok()?.parse::<usize>().ok()).unwrap_or(0);
        if size > MAX_BODY {
            return match agent.judge(who, app, host, vec![Piece::TooLarge { name: "The upload".into() }]).await {
                Ok(()) => req.into(),
                Err(held) => held.response().into(),
            };
        }
        let Ok(req) = decode_request(req) else {
            return answer(StatusCode::BAD_REQUEST, "text/plain", "Cordon could not read this request, so it was not sent.".into()).into();
        };
        let (mut parts, body) = req.into_parts();
        let Ok(body) = Limited::new(body, MAX_BODY).collect().await else {
            return answer(StatusCode::PAYLOAD_TOO_LARGE, "text/plain", "Cordon could not check this upload, so it was not sent.".into()).into();
        };
        let bytes = body.to_bytes();
        counters.sent.fetch_add(bytes.len() as u64, Ordering::Relaxed);
        let pieces = agent.uploads.pieces(host, &Outgoing { kind: app.kind, method: &parts.method, path: &path, query: parts.uri.query(), headers: &parts.headers, body: &bytes });
        if !pieces.is_empty()
            && let Err(held) = agent.judge(who, app, host, pieces).await
        {
            return held.response().into();
        }
        parts.headers.remove(TRANSFER_ENCODING);
        parts.headers.insert(CONTENT_LENGTH, bytes.len().into());
        Request::from_parts(parts, Body::from(Full::new(bytes))).into()
    }

    /// Keeps a copy of a file on its way down from a company site, to know it again later. The person waits for nothing.
    fn learned(&mut self, res: Response<Body>) -> Response<Body> {
        let (Some((host, path)), Some(who)) = (self.origin.take(), self.who.clone()) else { return res };
        let header = |name| res.headers().get(name).and_then(|v| v.to_str().ok()).unwrap_or("");
        let (kind, about) = (header(CONTENT_TYPE).to_ascii_lowercase(), header(CONTENT_DISPOSITION));
        let file = about.to_ascii_lowercase().starts_with("attachment") || ["pdf", "officedocument", "msword", "ms-excel", "ms-powerpoint", "csv", "octet-stream"].iter().any(|part| kind.contains(part));
        if !file || res.status() != StatusCode::OK {
            return res;
        }
        let name = crate::web::parameter(about, "filename").unwrap_or_else(|| path.rsplit('/').next().unwrap_or("").into());
        let mut download = Download { agent: self.agent.clone(), who, host, name, encoding: res.headers().get(CONTENT_ENCODING).cloned(), bytes: Vec::new() };
        res.map(|body| {
            Body::from(BoxBody::new(body.map_frame(move |frame| {
                if let Some(data) = frame.data_ref().filter(|data| download.bytes.len() + data.len() <= MAX_DOWNLOAD) {
                    download.bytes.extend_from_slice(data);
                }
                frame
            })))
        })
    }

    /// Hands a downloaded file to the antivirus before the person gets it.
    async fn scanned(&mut self, res: Response<Body>) -> Response<Body> {
        let (Some(host), Some(who)) = (self.scan.take(), self.who.clone()) else { return res };
        let header = |name: hudsucker::hyper::header::HeaderName| res.headers().get(name).and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase();
        let (kind, name) = (header(CONTENT_TYPE), header(CONTENT_DISPOSITION));
        let file = name.starts_with("attachment") || ["octet-stream", "zip", "msdownload", "msi", "x-dosexec", "java-archive"].iter().any(|part| kind.contains(part));
        let size = header(CONTENT_LENGTH).parse::<usize>().ok();
        // shortcut: files over 96 MB or of unknown size pass unscanned, spool to disk if that matters
        if !file || size.is_none_or(|size| size > MAX_DOWNLOAD) {
            return res;
        }
        let (parts, body) = res.into_parts();
        let Ok(body) = Limited::new(body, MAX_DOWNLOAD).collect().await else {
            return answer(StatusCode::BAD_GATEWAY, "text/plain", "The download broke off.".into());
        };
        let bytes = body.to_bytes();
        let (content, label) = (bytes.clone(), name.clone());
        let bad = tokio::task::spawn_blocking(move || crate::malware::is_malware(&label, &content)).await.ok().flatten();
        if bad != Some(true) {
            return Response::from_parts(parts, Body::from(Full::new(bytes)));
        }
        if let Ok(engine) = self.agent.engine(&who) {
            let source = Source { place: host.clone(), user: self.agent.shown(&who), process: who.process.clone(), file: name, ..Source::default() };
            engine.audit(&source, "blocked", &[], Some("Malware"), false);
        }
        page(&self.agent.policy_for(&who.user), StatusCode::FORBIDDEN, "This file is malware", &format!("Your antivirus recognised a file from {host}, so it was not downloaded."), "")
    }

    /// Programs that call an AI service directly get placeholders in place of private values.
    async fn api(&self, who: &Who, host: &str, app: &str, req: Request<Body>) -> RequestOrResponse {
        let Ok(engine) = self.agent.engine(who) else {
            return answer(StatusCode::FORBIDDEN, "text/plain", "The privacy check is not running.".into()).into();
        };
        let source = Source { place: host.into(), app: app.into(), user: self.agent.shown(who), process: who.process.clone(), ..Source::default() };
        let gate = Gate(engine);
        let seen = |body: &Value| {
            for (server, size) in wire::mcp_calls(body) {
                let counters = self.agent.count(&format!("mcp:{server}"), &who.user);
                counters.requests.fetch_add(1, Ordering::Relaxed);
                counters.received.fetch_add(size, Ordering::Relaxed);
            }
        };
        gate.inspect(req, &source, seen).await
    }
}

/// A file from a company site. Its end, also when the person breaks it off, starts the reading.
struct Download {
    agent: Arc<Agent>,
    who: Arc<Who>,
    host: String,
    name: String,
    encoding: Option<HeaderValue>,
    bytes: Vec<u8>,
}

impl Drop for Download {
    fn drop(&mut self) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else { return };
        let (agent, who, host, name, bytes) = (self.agent.clone(), self.who.clone(), std::mem::take(&mut self.host), std::mem::take(&mut self.name), std::mem::take(&mut self.bytes));
        let mut packed = Response::new(Body::from(Full::new(bytes.into())));
        if let Some(encoding) = self.encoding.take() {
            packed.headers_mut().insert(CONTENT_ENCODING, encoding);
        }
        runtime.spawn(async move {
            let Ok(plain) = decode_response(packed) else { return };
            let Ok(body) = Limited::new(plain.into_body(), MAX_DOWNLOAD).collect().await else { return };
            let (bytes, label) = (body.to_bytes(), name.clone());
            let read = tokio::task::spawn_blocking(move || extract::extract(&label, &bytes, false).ok()).await;
            if let Ok(Some(content)) = read {
                agent.learn(&who, host, name, &content.text, "Downloaded from a company site");
            }
        });
    }
}

impl HttpHandler for Handler {
    async fn handle_request(&mut self, ctx: &HttpContext, req: Request<Body>) -> RequestOrResponse {
        // Windows asks for this directly, not as a proxy.
        if req.uri().host().is_none() && req.uri().path() == "/proxy.pac" {
            return answer(StatusCode::OK, "application/x-ns-proxy-autoconfig", crate::install::proxy_script(self.agent.port)).into();
        }
        let host = host_of(&req).trim_end_matches('.').to_ascii_lowercase();
        let who = self.who(ctx.client_addr);
        if req.method() == Method::CONNECT {
            // An opened connection is counted by request instead.
            if !self.opens(&who, &host)
                && let Some(app) = app_on_host(&host)
            {
                self.agent.count(app.id, &who.user).requests.fetch_add(1, Ordering::Relaxed);
            }
            return req.into();
        }
        if host == OWN_HOST {
            return self.agent.own_page(&who, req).await.into();
        }
        if !self.opens(&who, &host) {
            if !is_ai_path(req.uri().path()) || self.agent.disabled.load(Ordering::Relaxed) {
                return req.into();
            }
            // A model on the company's own network is not somebody else's service.
            let own = is_local_url(&format!("http://{host}"));
            return match self.agent.outside_site(&who, &self.agent.policy_for(&who.user), &host, &req).filter(|_| !own) {
                Some(page) => page.into(),
                None => self.api(&who, &host, &host, req).await,
            };
        }
        self.scan = self.agent.policy_for(&who.user).malware_scan.then(|| host.clone());
        self.origin = origin::current().is_origin(&host).then(|| (host.clone(), req.uri().path().to_owned()));
        self.check(&who, &host, req).await
    }

    async fn handle_response(&mut self, _: &HttpContext, res: Response<Body>) -> Response<Body> {
        let res = self.scanned(res).await;
        let res = self.learned(res);
        let Some(counters) = self.counters.clone() else { return res };
        res.map(|body| {
            let counted = body.map_frame(move |frame| {
                counters.received.fetch_add(frame.data_ref().map_or(0, |data| data.len() as u64), Ordering::Relaxed);
                frame
            });
            Body::from(BoxBody::new(counted))
        })
    }

    async fn handle_error(&mut self, _: &HttpContext, error: hudsucker::hyper_util::client::legacy::Error) -> Response<Body> {
        crate::unreachable(&error)
    }

    async fn should_intercept_connect(&mut self, ctx: &HttpContext, req: &Request<Body>) -> bool {
        // A secure page may only send its form to another secure page.
        if req.uri().host().is_some_and(|host| host.eq_ignore_ascii_case(OWN_HOST)) {
            return true;
        }
        let who = self.who(ctx.client_addr);
        self.opens(&who, &req.uri().host().unwrap_or("").to_ascii_lowercase())
    }
}

impl WebSocketHandler for Handler {
    async fn handle_message(&mut self, ctx: &WebSocketContext, sent: Message) -> Option<Message> {
        let WebSocketContext::ClientToServer { src, dst, .. } = ctx else { return Some(sent) };
        let who = self.who(*src);
        let host = dst.host().unwrap_or("").to_ascii_lowercase();
        let policy = self.agent.policy_for(&who.user);
        let Some(app) = app_for(&host, dst.path()).filter(|app| app.kind != Kind::Cloud && !policy.trusts(&host, dst.path())) else { return Some(sent) };
        let piece = match &sent {
            Message::Text(text) => message(text),
            // Voice, or a format this cannot read. Its text, if any, is still searched.
            Message::Binary(bytes) => message(&String::from_utf8_lossy(bytes)),
            _ => None,
        };
        let Some(piece) = piece else { return Some(sent) };
        match self.agent.judge(&who, app, &host, vec![piece]).await {
            Ok(()) => Some(sent),
            Err(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_ai_use_from_signing_in_and_other_work() {
        let policy: Policy = serde_json::from_str(r#"{"otherAi":"block","siteRules":[{"site":"ai.partner.com","mode":"off"}],"extraHosts":["ai.partner.com","llm.vendor.com"],"trustedSites":["poe.com"]}"#).unwrap();
        let uses = |method: &str, url: &str, headers: &[(&str, &str)]| {
            let mut req = Request::builder().method(method).uri(url);
            for (name, value) in headers {
                req = req.header(*name, *value);
            }
            let req = req.body(Body::empty()).unwrap();
            uses_ai(&policy, req.uri().host().unwrap(), &req)
        };
        let page = [("accept", "text/html,*/*")];
        assert!(uses("GET", "https://chatgpt.com/", &page));
        assert!(uses("GET", "https://claude.ai/new", &page));
        assert!(uses("POST", "https://chatgpt.com/backend-api/conversation", &[]));
        assert!(uses("POST", "https://api.anthropic.com/v1/messages", &[]));
        assert!(uses("POST", "https://llm.vendor.com/v1/chat/completions", &[]));
        assert!(uses("POST", "https://unknown.example/v1/chat/completions", &[]));
        assert!(uses("GET", "https://copilot.microsoft.com/c/api/chat", &[("upgrade", "websocket")]));
        assert!(uses("GET", "https://substrate.office.com/m365Copilot/Chathub", &[("upgrade", "websocket")]));
        assert!(uses("POST", "https://push.clients6.google.com/upload/", &[("origin", "https://gemini.google.com")]));
        // Signing in, page parts, office work and what the company allows.
        assert!(!uses("GET", "https://claude.ai/oauth/authorize", &page));
        assert!(!uses("POST", "https://claude.ai/v1/oauth/org/authorize", &[]));
        assert!(!uses("GET", "https://claude.ai/login", &page));
        assert!(!uses("POST", "https://claude.ai/api/auth/send_magic_link", &[]));
        assert!(!uses("GET", "https://chatgpt.com/assets/app.js", &[]));
        assert!(!uses("POST", "https://substrate.office.com/search/api/v2/query", &[("origin", "https://outlook.office.com")]));
        assert!(!uses("POST", "https://push.clients6.google.com/upload/", &[("origin", "https://drive.google.com")]));
        assert!(!uses("GET", "https://huggingface.co/Qwen", &page));
        assert!(!uses("POST", "https://ai.partner.com/v1/chat/completions", &[]));
        assert!(!uses("POST", "https://poe.com/api/gql", &[]));
        assert!(!uses("POST", "https://github.com/login", &[]));
    }
}
