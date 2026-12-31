//! The company console: one place for every laptop's rules, findings and usage.
mod assistant;
pub mod directory;
pub mod drives;
pub mod protect;
pub mod siem;
pub mod store;

use crate::{
    categories::{self, SITE_CATEGORIES},
    detect::Detector,
    origin::Kind,
    policy::{CATEGORIES, is_company_url},
    sites::{APPS, SERVICES},
};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{ConnectInfo, DefaultBodyLimit, OriginalUri, State, connect_info::Connected},
    http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header},
    response::{Html, IntoResponse, Response},
    routing::{any, get},
    serve::IncomingStream,
};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use store::{Actor, EventFilter, Role, Store};
use tokio::{net::TcpListener, sync::{mpsc, watch}};

const PAGE: &str = include_str!("console.html");
const MAX_BODY: usize = 32 * 1024 * 1024;
/// How long a laptop's question waits for a change, so a new rule arrives within a second.
const WAIT: Duration = Duration::from_secs(45);

pub struct Console {
    pub store: Arc<Store>,
    pub http: reqwest::Client,
    changed: watch::Sender<u64>,
    /// Failed sign-ins by address and by email.
    failures: Mutex<HashMap<String, (u32, Instant)>>,
    /// Printed at the first start; proves the person setting up can read the server's log.
    setup_code: String,
    secure: bool,
    /// A web server in front adds each caller's address to a header.
    proxied: bool,
    /// The console's folder: `updates` holds the signed agent release that laptops update to.
    dir: PathBuf,
    /// Companies whose drives are being read now.
    scanning: Mutex<HashSet<i64>>,
    /// Folders that companies may name as protected; set by whoever runs this server.
    folders: Vec<PathBuf>,
    /// Ready for the laptops, by company. Taken out when something changes.
    packed: Mutex<HashMap<i64, Option<protect::Packed>>>,
}

type App = Arc<Console>;

#[derive(Debug)]
struct Failure(StatusCode, String);

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self(StatusCode::BAD_REQUEST, message)
    }
}

impl From<&str> for Failure {
    fn from(message: &str) -> Self {
        message.to_owned().into()
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

/// Addresses an administrator enters. Plain HTTP would show the events and the key to the network.
pub fn outside_url(url: &str) -> Result<reqwest::Url, String> {
    let parsed = reqwest::Url::parse(url).map_err(|_| format!("'{url}' is not a web address."))?;
    let own = parsed.host_str().is_some_and(|host| matches!(host, "localhost" | "127.0.0.1" | "[::1]"));
    if parsed.scheme() == "https" || (parsed.scheme() == "http" && own) { Ok(parsed) } else { Err("The address must start with https://.".into()) }
}

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let all = headers.get(header::COOKIE)?.to_str().ok()?;
    all.split(';').find_map(|pair| pair.trim().strip_prefix(name)?.strip_prefix('=').map(str::to_owned))
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers.get(header::AUTHORIZATION)?.to_str().ok()?.strip_prefix("Bearer ")
}

fn words<'a>(body: &'a Value, key: &str) -> &'a str {
    body[key].as_str().unwrap_or("").trim()
}

/// Values of these settings are shown as set or not set, never sent back.
const SECRETS: &[&str] = &["secret", "accessKey"];

fn without_secrets(mut value: Value) -> Value {
    if let Some(object) = value.as_object_mut() {
        for (key, child) in object.iter_mut() {
            *child = if SECRETS.contains(&key.as_str()) && child.is_string() { json!({ "set": child != "" }) } else { without_secrets(child.take()) };
        }
    }
    value
}

/// Puts back secrets the page left alone.
fn keep_secrets(new: &mut Value, old: &Value) {
    for key in SECRETS {
        if new[*key].is_object() {
            new[*key] = old[*key].clone();
        }
    }
}

fn csv(rows: &[Value], columns: &[(&str, &str)]) -> String {
    let cell = |value: &Value| {
        let text = match value {
            Value::String(text) => text.clone(),
            Value::Null => String::new(),
            other => other.to_string(),
        };
        // Excel runs a cell that starts like a formula.
        let text = if text.starts_with(['=', '+', '-', '@', '\t', '\r']) { format!("'{text}") } else { text };
        format!("\"{}\"", text.replace('"', "\"\""))
    };
    let mut out = String::from("\u{feff}") + &columns.iter().map(|(_, title)| *title).collect::<Vec<_>>().join(",") + "\r\n";
    for row in rows {
        out += &(columns.iter().map(|(key, _)| cell(&row[*key])).collect::<Vec<_>>().join(",") + "\r\n");
    }
    out
}

fn download(name: &str, body: String) -> Response {
    ([(header::CONTENT_TYPE, "text/csv; charset=utf-8".to_owned()), (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\""))], body).into_response()
}

fn filter(uri: &Uri) -> EventFilter {
    let get = |name: &str| crate::web::query(uri.query(), name).unwrap_or_default();
    let number = |name: &str| get(name).parse().unwrap_or(0);
    EventFilter { text: get("text"), user: get("user"), app: get("app"), action: get("action"), since: number("since"), until: number("until"), before: number("before"), after: None, limit: if number("limit") > 0 { number("limit").min(1000) } else { 100 } }
}

fn app_names(mut rows: Vec<Value>) -> Vec<Value> {
    for row in &mut rows {
        let id = row["app"].as_str().unwrap_or("").to_owned();
        let (name, kind) = match id.strip_prefix("mcp:") {
            Some(server) => (server.to_owned(), "mcp"),
            None => APPS.iter().find(|app| app.id == id).map_or((id.clone(), "cloud"), |app| (app.name.into(), if app.kind == crate::sites::Kind::Ai { "ai" } else { "cloud" })),
        };
        row["name"] = json!(name);
        row["kind"] = json!(kind);
    }
    rows
}

impl Console {
    pub fn new(store: Store, secure: bool, proxied: bool, dir: PathBuf, folders: Vec<PathBuf>) -> Self {
        Self {
            store: Arc::new(store),
            http: reqwest::Client::builder().timeout(Duration::from_secs(60)).redirect(reqwest::redirect::Policy::none()).build().expect("http client"),
            changed: watch::channel(0).0,
            failures: Mutex::default(),
            setup_code: store::new_secret()[..12].to_owned(),
            secure,
            proxied,
            dir,
            scanning: Mutex::default(),
            folders,
            packed: Mutex::default(),
        }
    }

    fn bump(&self) {
        self.changed.send_modify(|version| *version += 1);
    }

    /// Five wrong tries lock an address or an account for fifteen minutes.
    fn locked(&self, keys: &[String]) -> bool {
        let mut failures = self.failures.lock().unwrap();
        failures.retain(|_, (_, at)| at.elapsed() < Duration::from_secs(900));
        keys.iter().any(|key| failures.get(key).is_some_and(|(count, _)| *count >= 5))
    }

    fn failed(&self, keys: &[String]) {
        let mut failures = self.failures.lock().unwrap();
        for key in keys {
            let entry = failures.entry(key.clone()).or_insert((0, Instant::now()));
            *entry = (entry.0 + 1, Instant::now());
        }
    }

    async fn sign_in(self: &Arc<Self>, email: &str, password: &str, from: SocketAddr) -> Result<Response, Failure> {
        let keys = [format!("ip:{}", from.ip()), format!("email:{}", email.to_ascii_lowercase())];
        if self.locked(&keys) {
            return Err(Failure(StatusCode::TOO_MANY_REQUESTS, "Too many tries. Wait 15 minutes.".into()));
        }
        let (console, email, password) = (self.clone(), email.to_owned(), password.to_owned());
        let result = tokio::task::spawn_blocking(move || console.store.sign_in(&email, &password)).await.map_err(|e| e.to_string())??;
        let Some((token, admin)) = result else {
            self.failed(&keys);
            return Err(Failure(StatusCode::UNAUTHORIZED, "The email address or password is wrong.".into()));
        };
        if let Some(actor) = self.store.session(&token, 0)? {
            self.store.note(actor.tenant, &actor.name, "Administrators", "Signed in")?;
        }
        let mut response = Json(json!({ "admin": admin })).into_response();
        let secure = if self.secure { "; Secure" } else { "" };
        let cookie = format!("cordon={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200{secure}");
        response.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_str(&cookie).expect("hex token"));
        Ok(response)
    }

    fn actor(&self, headers: &HeaderMap) -> Result<Actor, Failure> {
        let tenant = headers.get("x-company").and_then(|v| v.to_str().ok()?.parse().ok()).unwrap_or(0);
        let found = match bearer(headers) {
            Some(key) => self.store.key(key)?,
            None => match cookie(headers, "cordon") {
                Some(token) => self.store.session(&token, tenant)?,
                None => None,
            },
        };
        found.ok_or_else(|| Failure(StatusCode::UNAUTHORIZED, "Sign in first.".into()))
    }

    async fn public(self: &Arc<Self>, path: &[&str], body: &Value, from: SocketAddr) -> Option<Result<Response, Failure>> {
        Some(match path {
            ["state"] => self.store.is_new().map(|new| Json(json!({ "new": new })).into_response()).map_err(Into::into),
            ["setup"] => {
                let keys = [format!("ip:{}", from.ip())];
                if self.locked(&keys) || words(body, "code") != self.setup_code {
                    self.failed(&keys);
                    return Some(Err("The setup code is wrong. It is in the server's output.".into()));
                }
                let made = self.store.add_first_admin(words(body, "email"), words(body, "password")).and_then(|admin| self.store.add_tenant(words(body, "company"), admin));
                match made {
                    Ok(_) => self.sign_in(words(body, "email"), words(body, "password"), from).await,
                    Err(error) => Err(error.into()),
                }
            }
            ["login"] => self.sign_in(words(body, "email"), words(body, "password"), from).await,
            ["accept"] => self.store.accept_invite(words(body, "code"), words(body, "password")).map(|()| Json(json!({})).into_response()).map_err(Into::into),
            _ => return None,
        })
    }

    async fn api(self: &Arc<Self>, method: &Method, uri: &Uri, headers: &HeaderMap, body: Value, from: SocketAddr) -> Result<Response, Failure> {
        let path: Vec<&str> = uri.path().trim_start_matches("/api/").trim_matches('/').split('/').collect();
        let changes = *method != Method::GET;
        // A page elsewhere cannot add this header without the browser asking first.
        if changes && bearer(headers).is_none() && !headers.contains_key("x-cordon") {
            return Err(Failure(StatusCode::FORBIDDEN, "This request did not come from the console.".into()));
        }
        if let Some(answer) = self.public(&path, &body, from).await {
            return answer;
        }
        let actor = self.actor(headers)?;
        let tenant = actor.tenant;
        let store = &self.store;
        let need = |role: Role| if actor.role >= role { Ok(()) } else { Err(Failure(StatusCode::FORBIDDEN, "Your role does not allow this.".into())) };
        let note = |area: &str, what: String| store.note(tenant, &actor.name, area, &what);
        let get = |name: &str| crate::web::query(uri.query(), name).unwrap_or_default();
        let days = || get("days").parse().unwrap_or(7).clamp(1, 365);
        let done = || Ok(Json(json!({})).into_response());
        let show = |value: Value| Ok(Json(value).into_response());

        match (method.as_str(), path.as_slice()) {
            ("GET", ["me"]) => show(json!({
                "name": actor.name, "admin": actor.admin, "company": tenant, "role": format!("{:?}", actor.role).to_lowercase(), "companies": store.tenants(actor.admin)?,
                "categories": CATEGORIES.iter().map(|(id, label)| json!({ "id": id, "label": label })).collect::<Vec<_>>(),
                "services": SERVICES.iter().map(|s| json!({ "id": s.id, "label": s.label, "entry": s.entry })).collect::<Vec<_>>(),
                "logs": siem::KINDS,
                "siteCategories": SITE_CATEGORIES.iter().map(|(id, label)| json!({ "id": id, "label": label })).collect::<Vec<_>>(),
            })),
            ("POST", ["logout"]) => {
                if let Some(token) = cookie(headers, "cordon") {
                    note("Administrators", "Signed out".into())?;
                    store.sign_out(&token)?;
                }
                done()
            }
            ("POST", ["companies"]) => {
                need(Role::Admin)?;
                if actor.admin == 0 {
                    return Err("Sign in as a person to add a company.".into());
                }
                let id = store.add_tenant(words(&body, "name"), actor.admin)?;
                note("Companies", format!("Added {}", words(&body, "name")))?;
                show(json!({ "id": id }))
            }

            ("GET", ["overview"]) => show(store.overview(tenant, days())?),
            ("GET", ["events"]) => show(json!(store.events(tenant, &filter(uri))?)),
            ("GET", ["events.csv"]) => {
                let mut rows = store.events(tenant, &EventFilter { limit: 50_000, ..filter(uri) })?;
                for row in &mut rows {
                    row["when"] = json!(siem::stamp(row["at"].as_i64().unwrap_or(0)).0);
                    let found: Vec<String> = row["findings"].as_array().into_iter().flatten().map(|f| format!("{} {}", words(f, "label"), words(f, "sample"))).collect();
                    row["what"] = json!(found.join("; "));
                }
                note("Reports", format!("Exported {} events", rows.len()))?;
                let columns = [("when", "Time"), ("user", "User"), ("device", "Laptop"), ("app", "App"), ("place", "Site"), ("process", "Program"), ("file", "File"), ("action", "Action"), ("what", "Found"), ("summary", "Summary"), ("detail", "Detail")];
                Ok(download("cordon-events.csv", csv(&rows, &columns)))
            }
            ("GET", ["usage"]) => show(json!(app_names(store.usage(tenant, days())?))),
            ("GET", ["usage.csv"]) => {
                note("Reports", "Exported usage".into())?;
                let columns = [("name", "App"), ("kind", "Kind"), ("user", "User"), ("requests", "Requests"), ("sent", "Bytes sent"), ("received", "Bytes received")];
                Ok(download("cordon-usage.csv", csv(&app_names(store.usage(tenant, days())?), &columns)))
            }
            ("GET", ["log"]) => show(json!(store.notes(tenant, &get("text"), get("before").parse().unwrap_or(0))?)),

            ("GET", ["policies"]) => show(json!(store.policies(tenant)?)),
            ("POST", ["policies"]) => {
                // An analyst may change who is exempt and which sites are trusted, nothing else.
                need(Role::Analyst)?;
                let id = body["id"].as_i64();
                if actor.role < Role::Admin {
                    let old = store.policies(tenant)?.into_iter().find(|p| p["id"].as_i64() == id && id.is_some()).ok_or("Your role does not allow adding a policy.")?;
                    let strip = |own: &Value| {
                        let mut own = own.clone();
                        if let Some(own) = own.as_object_mut() {
                            own.remove("exceptions");
                            own.remove("trustedSites");
                        }
                        own
                    };
                    if strip(&old["own"]) != strip(&body["own"]) || old["people"] != body["people"] || old["name"] != body["name"] {
                        return Err(Failure(StatusCode::FORBIDDEN, "Your role allows changing exceptions and trusted sites only.".into()));
                    }
                }
                let people = if body["people"].is_array() { body["people"].clone() } else { json!([]) };
                let id = store.save_policy(tenant, id, words(&body, "name"), &body["own"], &people)?;
                note("Policies", format!("Saved {}", words(&body, "name")))?;
                self.bump();
                show(json!({ "id": id }))
            }
            ("DELETE", ["policies", id]) => {
                need(Role::Admin)?;
                store.remove_policy(tenant, id.parse().map_err(|_| "No such policy.")?)?;
                note("Policies", format!("Deleted policy {id}"))?;
                self.bump();
                done()
            }
            ("POST", ["test"]) => show(self.test(tenant, &body)?),
            ("POST", ["ask"]) => show(json!({ "answer": assistant::ask(self, tenant, words(&body, "question")).await? })),

            ("GET", ["people"]) => show(json!(store.people(tenant)?)),
            ("POST", ["people", source @ ("csv" | "microsoft" | "google")]) => {
                need(Role::Admin)?;
                let settings = store.settings(tenant)?;
                let config = &settings[*source];
                let people = match *source {
                    "csv" => directory::from_csv(body["text"].as_str().unwrap_or(""))?,
                    "microsoft" => directory::from_microsoft(&self.http, config).await?,
                    _ => directory::from_google(&self.http, config).await?,
                };
                let result = store.import_people(tenant, source, &people)?;
                note("People", format!("Imported {} people from {source}, was {}", result["now"], result["before"]))?;
                self.bump();
                show(result)
            }

            ("GET", ["devices"]) => show(json!(store.devices(tenant)?)),
            ("POST", ["devices", id]) => {
                need(Role::Analyst)?;
                let disabled = body["disabled"].as_bool().unwrap_or(false);
                store.set_device(tenant, id, disabled)?;
                note("Laptops", format!("{} laptop {id}", if disabled { "Turned off checking on" } else { "Turned on checking on" }))?;
                self.bump();
                done()
            }
            ("DELETE", ["devices", id]) => {
                need(Role::Admin)?;
                store.remove_device(tenant, id)?;
                note("Laptops", format!("Removed laptop {id}"))?;
                done()
            }

            ("GET", ["admins"]) => show(json!(store.admins(tenant)?)),
            ("POST", ["admins"]) => {
                need(Role::Admin)?;
                let code = store.invite(tenant, words(&body, "email"), words(&body, "role"))?;
                note("Administrators", format!("Gave {} the role {}", words(&body, "email"), words(&body, "role")))?;
                show(json!({ "code": code }))
            }
            ("DELETE", ["admins", id]) => {
                need(Role::Admin)?;
                let id: i64 = id.parse().map_err(|_| "No such administrator.")?;
                if id == actor.admin {
                    return Err("You cannot remove yourself.".into());
                }
                store.remove_admin(tenant, id)?;
                note("Administrators", format!("Removed administrator {id}"))?;
                done()
            }
            ("GET", ["keys"]) => show(json!(store.keys(tenant)?)),
            ("POST", ["keys"]) => {
                need(Role::Admin)?;
                let (id, secret) = store.add_key(tenant, words(&body, "name"), words(&body, "role"))?;
                note("API keys", format!("Added {}", words(&body, "name")))?;
                show(json!({ "key": format!("{id}:{secret}") }))
            }
            ("DELETE", ["keys", id]) => {
                need(Role::Admin)?;
                store.remove_key(tenant, id)?;
                note("API keys", format!("Removed {id}"))?;
                done()
            }

            ("GET", ["settings"]) => {
                need(Role::Admin)?;
                let mut settings = store.settings(tenant)?;
                settings["tamperPassword"] = json!(settings["tamper"].is_string());
                if let Some(settings) = settings.as_object_mut() {
                    settings.remove("tamper");
                }
                show(without_secrets(settings))
            }
            ("POST", ["settings"]) => {
                need(Role::Admin)?;
                let old = store.settings(tenant)?;
                let mut change = json!({});
                for key in ["siem", "microsoft", "google", "drives", "retentionDays", "failClosed", "contact"] {
                    if let Some(new) = body.get(key) {
                        let mut new = new.clone();
                        if new.is_object() {
                            keep_secrets(&mut new, &old[key]);
                        }
                        change[key] = new;
                    }
                }
                if let Some(siem) = change.get("siem").cloned() {
                    siem::check(&siem)?;
                    if siem != old["siem"] {
                        // A new destination starts with new events, not the whole history.
                        let newest = store.events(tenant, &EventFilter { limit: 1, ..Default::default() })?;
                        change["siemSent"] = newest.first().map_or(json!(0), |event| event["id"].clone());
                        change["siemError"] = Value::Null;
                    }
                }
                store.change_settings(tenant, &change)?;
                note("Settings", format!("Changed {}", change.as_object().map(|c| c.keys().cloned().collect::<Vec<_>>().join(", ")).unwrap_or_default()))?;
                self.bump();
                done()
            }
            ("POST", ["settings", "siem-test"]) => {
                need(Role::Admin)?;
                let settings = store.settings(tenant)?;
                let sample = json!({ "id": 0, "at": store::now(), "action": "test", "user": "", "device": "console", "summary": "Test event from Cordon", "findings": [] });
                siem::check(&settings["siem"])?;
                siem::send(&self.http, &settings["siem"], &[sample]).await?;
                done()
            }
            ("POST", ["settings", "tamper"]) => {
                need(Role::Admin)?;
                // The laptops hold only its hash; people need the password itself, so it is shown once.
                let password = &store::new_secret()[..16];
                store.change_settings(tenant, &json!({ "tamper": store::sealed(password) }))?;
                note("Settings", "Made a new anti-tamper password".into())?;
                self.bump();
                show(json!({ "password": password }))
            }
            ("POST", ["settings", "enroll"]) => {
                need(Role::Admin)?;
                let token = store::new_secret();
                store.change_settings(tenant, &json!({ "enroll": store::sealed(&token) }))?;
                note("Settings", "Made a new enrollment code. The old one stopped working.".into())?;
                show(json!({ "token": format!("{tenant}:{token}") }))
            }

            ("GET", ["files"]) => {
                let settings = store.settings(tenant)?;
                show(json!({ "files": store.risky_files(tenant, &get("sharing"), &get("status"), &get("text"))?, "scan": settings["driveScan"], "scanning": self.scanning.lock().unwrap().contains(&tenant), "drives": settings["drives"] }))
            }
            ("POST", ["files", "scan"]) => {
                need(Role::Analyst)?;
                if body["everything"] == true {
                    store.forget_places(tenant)?;
                }
                note("Cloud drives", "Started a scan".into())?;
                self.clone().scan_drives(tenant);
                done()
            }
            ("POST", ["files", "review"]) => {
                need(Role::Analyst)?;
                let mut file = store.file(tenant, words(&body, "provider"), words(&body, "drive"), words(&body, "item"))?.ok_or("This file is no longer in the list.")?;
                if let status @ ("open" | "accepted") = words(&body, "status") {
                    file["status"] = json!(status);
                }
                if let (comment, Some(comments)) = (words(&body, "comment"), file["comments"].as_array_mut())
                    && !comment.is_empty()
                {
                    comments.push(json!({ "at": store::now(), "who": actor.name, "text": comment }));
                }
                store.keep_file(tenant, &file)?;
                note("Cloud drives", format!("Reviewed {}", words(&file, "name")))?;
                done()
            }
            ("POST", ["files", "private"]) => {
                need(Role::Admin)?;
                self.scan(tenant)?.make_private(words(&body, "provider"), words(&body, "drive"), words(&body, "item")).await?;
                note("Cloud drives", format!("Made {} private", words(&body, "name")))?;
                done()
            }
            ("GET", ["protected"]) => {
                let settings = store.settings(tenant)?;
                show(json!({ "items": store.protected(tenant)?, "sources": settings["protect"], "scan": settings["protectScan"], "reading": self.scanning.lock().unwrap().contains(&-tenant), "limit": crate::origin::LIMIT }))
            }
            ("POST", ["protected"]) => {
                need(Role::Analyst)?;
                let kind = Kind::parse(words(&body, "kind")).ok_or("Choose what the file is.")?;
                let name = words(&body, "name").to_owned();
                let bytes = base64::Engine::decode(&base64::prelude::BASE64_STANDARD, words(&body, "content")).map_err(|_| "The file did not arrive whole.")?;
                if name.is_empty() || bytes.is_empty() {
                    return Err("Choose a file.".into());
                }
                let (console, label, who) = (self.clone(), name.clone(), actor.name.clone());
                let place = format!("upload/{name}");
                let problem = tokio::task::spawn_blocking(move || console.protect(tenant, kind, &label, "Uploaded", &place, "", &who, &bytes)).await.map_err(|e| e.to_string())??;
                note("Protected data", format!("Added {name}"))?;
                self.repack(tenant);
                show(json!({ "problem": problem }))
            }
            ("POST", ["protected", "sources"]) => {
                need(Role::Admin)?;
                let mut new = json!({ "folders": body["folders"], "sites": body["sites"], "copies": body["copies"] == true });
                self.sources(tenant, &store.settings(tenant)?, &mut new)?;
                store.change_settings(tenant, &json!({ "protect": new }))?;
                note("Protected data", "Changed the sources".into())?;
                self.repack(tenant);
                self.clone().read_protected(tenant);
                done()
            }
            ("POST", ["protected", "read"]) => {
                need(Role::Analyst)?;
                self.clone().read_protected(tenant);
                done()
            }
            ("POST", ["protected", id]) => {
                need(Role::Analyst)?;
                let kind = if body["harmless"] == true { Kind::Harmless } else { Kind::File };
                if !store.set_protected(tenant, id.parse().map_err(|_| "No such file.")?, kind)? {
                    return Err("Only files can be marked harmless.".into());
                }
                note("Protected data", format!("Marked {} as {}", words(&body, "name"), if kind == Kind::Harmless { "harmless" } else { "protected" }))?;
                self.repack(tenant);
                done()
            }
            ("DELETE", ["protected", id]) => {
                need(Role::Admin)?;
                store.unprotect(tenant, id.parse().map_err(|_| "No such file.")?)?;
                note("Protected data", format!("Removed {id}"))?;
                self.repack(tenant);
                done()
            }
            ("GET", ["apps"]) => show(json!(self.scan(tenant)?.apps().await?)),
            ("POST", ["apps", "remove"]) => {
                need(Role::Admin)?;
                self.scan(tenant)?.remove_app(words(&body, "provider"), words(&body, "id"), words(&body, "user")).await?;
                note("Cloud drives", format!("Took away the access of {}", words(&body, "name")))?;
                done()
            }
            _ => Err(Failure(StatusCode::NOT_FOUND, "There is nothing here.".into())),
        }
    }

    fn scan(&self, tenant: i64) -> Result<drives::Scan<'_>, String> {
        Ok(drives::Scan { store: &self.store, http: &self.http, tenant, settings: self.store.settings(tenant)?, folder: &self.dir })
    }

    /// Reads one company's drives in the background, once at a time.
    fn scan_drives(self: Arc<Self>, tenant: i64) {
        if !self.scanning.lock().unwrap().insert(tenant) {
            return;
        }
        tokio::spawn(async move {
            let result = match self.scan(tenant) {
                Ok(scan) => scan.all().await,
                Err(error) => Err(error),
            };
            let _ = self.store.change_settings(tenant, &json!({ "driveScan": { "at": store::now(), "error": result.err() } }));
            self.scanning.lock().unwrap().remove(&tenant);
        });
    }

    /// The largest list is cut into `domains.0`, `domains.1` and so on.
    async fn site_list(&self, address: &str) -> reqwest::Result<String> {
        let get = |address: String| async move { self.http.get(address).timeout(Duration::from_secs(600)).send().await };
        let whole = get(address.to_owned()).await?;
        if whole.status() != StatusCode::NOT_FOUND {
            return whole.error_for_status()?.text().await;
        }
        let mut bytes = Vec::new();
        for part in 0..50 {
            let reply = get(format!("{address}.{part}")).await?;
            if part > 0 && reply.status() == StatusCode::NOT_FOUND {
                break;
            }
            bytes.extend_from_slice(&reply.error_for_status()?.bytes().await?);
        }
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Downloads the site lists that rules name, once a day, and keeps them ready for laptops.
    async fn site_lists(&self, source: &str) {
        let folder = self.dir.join("categories");
        let _ = std::fs::create_dir_all(&folder);
        for id in self.store.site_lists().unwrap_or_default() {
            let file = folder.join(format!("{id}.bin"));
            let loaded = categories::loaded(&id);
            if !loaded && let Ok(packed) = std::fs::read(&file) {
                categories::load(&id, &packed);
            }
            let age = std::fs::metadata(&file).and_then(|m| m.modified()).ok().and_then(|at| at.elapsed().ok());
            if age.is_some_and(|age| age < Duration::from_secs(86_400)) {
                continue;
            }
            match self.site_list(&format!("{source}/{id}/domains")).await.map(|text| categories::pack(&text)) {
                Ok(packed) if !packed.is_empty() => {
                    categories::load(&id, &packed);
                    if let Err(error) = std::fs::write(&file, &packed) {
                        eprintln!("site list {id} was not stored: {error}");
                    }
                }
                Ok(_) => eprintln!("site list {id} is empty, so the old one stays"),
                Err(error) => eprintln!("site list {id} was not downloaded: {}", error.without_url()),
            }
        }
    }

    /// What would happen, without anyone having to try it on a laptop.
    fn test(&self, tenant: i64, body: &Value) -> Result<Value, Failure> {
        let (policy, name) = self.store.policy_for(tenant, words(body, "user"))?;
        let mut answer = json!({ "policy": name });
        let url = words(body, "url");
        if !url.is_empty() {
            let url = if url.contains("://") { url.to_owned() } else { format!("https://{url}") };
            let url = reqwest::Url::parse(&url).map_err(|_| "Enter a web address.")?;
            let host = url.host_str().unwrap_or("");
            let rule = policy.site_rule(host, url.path());
            answer["site"] = json!({
                "app": crate::sites::app_for(host, url.path()).map(|app| app.name),
                "rule": rule.map(|rule| &rule.site),
                "result": rule.map(|rule| rule.mode),
                "trusted": policy.trusts(host, url.path()),
                "accountLimit": crate::sites::has_account_limit(&policy.accounts, host),
            });
        }
        if !words(body, "text").is_empty() {
            let detector = Detector::new(policy, [0; 32])?;
            let text = words(body, "text");
            let copies = match self.packed(tenant)? {
                Some(packed) if detector.policy().enabled("protected_data") => crate::origin::Index::unpack(&packed.1).ok_or("The fingerprints are damaged.")?.copies(text),
                _ => Vec::new(),
            };
            answer["findings"] = json!(detector.with_copies(text, detector.scan(text, crate::detect::Scope::Full), copies));
        }
        Ok(answer)
    }

    /// Laptops: joining, then one long question at a time.
    async fn agent(self: &Arc<Self>, path: &str, headers: &HeaderMap, body: Value, from: SocketAddr) -> Result<Response, Failure> {
        if path == "/agent/enroll" {
            let keys = [format!("enroll:{}", from.ip())];
            let refused = || Failure(StatusCode::UNAUTHORIZED, "This enrollment code is not valid.".into());
            if self.locked(&keys) {
                return Err(refused());
            }
            let (tenant, token) = words(&body, "token").split_once(':').ok_or_else(refused)?;
            let tenant: i64 = tenant.parse().map_err(|_| refused())?;
            let expected = self.store.settings(tenant).unwrap_or_default();
            if expected["enroll"].as_str() != Some(&store::sealed(token)) {
                self.failed(&keys);
                return Err(refused());
            }
            let (id, secret) = self.store.enroll(tenant, words(&body, "name"), &body["about"])?;
            self.store.note(tenant, "Cordon", "Laptops", &format!("{} joined", words(&body, "name")))?;
            return Ok(Json(json!({ "device": id, "secret": secret })).into_response());
        }
        let device = bearer(headers).map(|key| self.store.device(key)).transpose()?.flatten();
        let (device, tenant) = device.ok_or_else(|| Failure(StatusCode::UNAUTHORIZED, "This laptop is not enrolled.".into()))?;
        match path {
            "/agent/report" => {
                let list = |key: &str| body[key].as_array().cloned().unwrap_or_default();
                self.store.add_reports(tenant, &device, &list("events"), &list("usage"))?;
                Ok(Json(json!({})).into_response())
            }
            "/agent/update" => match std::fs::read(self.dir.join("updates/cordon-agent.json")) {
                Ok(offer) => Ok(([(header::CONTENT_TYPE, "application/json")], offer).into_response()),
                Err(_) => Ok(Json(json!({})).into_response()),
            },
            "/agent/update/file" => {
                let file = tokio::fs::read(self.dir.join("updates/cordon-agent.exe")).await.map_err(|_| Failure(StatusCode::NOT_FOUND, "There is no update.".into()))?;
                Ok(file.into_response())
            }
            "/agent/category" => {
                let id = words(&body, "id");
                if !categories::known(id) {
                    return Err("There is no such site list.".into());
                }
                let packed = tokio::fs::read(self.dir.join(format!("categories/{id}.bin"))).await.map_err(|_| Failure(StatusCode::NOT_FOUND, "This site list is not downloaded yet.".into()))?;
                let same = store::hex(&<sha2::Sha256 as sha2::Digest>::digest(&packed)) == words(&body, "digest");
                Ok(if same { StatusCode::NO_CONTENT.into_response() } else { packed.into_response() })
            }
            "/agent/protected" => match self.packed(tenant)? {
                Some(packed) => Ok(packed.1.clone().into_response()),
                None => Err(Failure(StatusCode::NOT_FOUND, "Nothing is protected yet.".into())),
            },
            "/agent/learn" => {
                let console = self.clone();
                tokio::task::spawn_blocking(move || console.learn(tenant, &body)).await.map_err(|e| e.to_string())??;
                Ok(Json(json!({})).into_response())
            }
            "/agent/left" => {
                self.store.note(tenant, "Cordon", "Laptops", &format!("{device} was uninstalled"))?;
                self.store.remove_device(tenant, &device)?;
                Ok(Json(json!({})).into_response())
            }
            "/agent/sync" => {
                let mut changed = self.changed.subscribe();
                let asked = Instant::now();
                loop {
                    let disabled = self.store.device_seen(&device, &body["about"], &body["users"])?;
                    let answer = self.instructions(tenant, disabled, &body["users"])?;
                    if answer["etag"] != body["etag"] {
                        return Ok(Json(answer).into_response());
                    }
                    let left = WAIT.saturating_sub(asked.elapsed());
                    if left.is_zero() || tokio::time::timeout(left, changed.changed()).await.is_err() {
                        return Ok(StatusCode::NO_CONTENT.into_response());
                    }
                }
            }
            _ => Err(Failure(StatusCode::NOT_FOUND, "There is nothing here.".into())),
        }
    }

    fn instructions(&self, tenant: i64, disabled: bool, users: &Value) -> Result<Value, String> {
        let settings = self.store.settings(tenant)?;
        let mut policies = json!({ "default": self.store.policy_for(tenant, "")?.0, "users": {} });
        for user in users.as_array().into_iter().flatten().filter_map(Value::as_str) {
            policies["users"][user.to_lowercase()] = json!(self.store.policy_for(tenant, user)?.0);
        }
        let mut answer = json!({ "disabled": disabled, "policies": policies, "tamper": settings["tamper"], "failClosed": settings["failClosed"].as_bool().unwrap_or(true), "protected": self.packed(tenant)?.map(|packed| packed.0.clone()) });
        answer["etag"] = json!(store::sealed(&answer.to_string()));
        Ok(answer)
    }
}

async fn api(State(console): State<App>, ConnectInfo(Peer(mut from)): ConnectInfo<Peer>, method: Method, OriginalUri(uri): OriginalUri, headers: HeaderMap, body: Bytes) -> Response {
    // Only the last address was written by our own web server; a caller can invent the others.
    let forwarded = headers.get_all("x-forwarded-for").iter().next_back().and_then(|v| v.to_str().ok()?.rsplit(',').next()?.trim().parse().ok());
    if let Some(address) = forwarded.filter(|_| console.proxied) {
        from.set_ip(address);
    }
    let body = if body.is_empty() { Value::Null } else { serde_json::from_slice(&body).unwrap_or_default() };
    let result = if uri.path().starts_with("/agent/") { console.agent(uri.path(), &headers, body, from).await } else { console.api(&method, &uri, &headers, body, from).await };
    result.unwrap_or_else(IntoResponse::into_response)
}

async fn mcp(State(console): State<App>, headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let actor = match console.actor(&headers) {
        Ok(actor) => actor,
        Err(failure) => return failure.into_response(),
    };
    if body.get("id").is_none() {
        return StatusCode::ACCEPTED.into_response();
    }
    Json(assistant::mcp(&console, &actor, &body)).into_response()
}

pub fn router(console: App) -> Router {
    let secured = |mut response: Response| async {
        let headers = response.headers_mut();
        for (name, value) in [
            ("content-security-policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; form-action 'none'; frame-ancestors 'none'; base-uri 'none'"),
            ("x-content-type-options", "nosniff"),
            ("referrer-policy", "no-referrer"),
            ("cache-control", "no-store"),
        ] {
            headers.insert(name, HeaderValue::from_static(value));
        }
        response
    };
    Router::new()
        .route("/", get(|| async { Html(PAGE) }))
        .route("/api/{*rest}", any(api))
        .route("/agent/{*rest}", any(api))
        .route("/mcp", axum::routing::post(mcp))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(axum::middleware::map_response(secured))
        .with_state(console)
}

type Shaken = (tokio_rustls::server::TlsStream<tokio::net::TcpStream>, SocketAddr);

/// Hands over only connections that finished a TLS handshake. Each has its own task, so a caller
/// that says nothing holds up nobody.
struct Secured(mpsc::Receiver<Shaken>, SocketAddr);

impl Secured {
    fn new(listener: TcpListener, tls: tokio_rustls::TlsAcceptor) -> std::io::Result<Self> {
        let address = listener.local_addr()?;
        let (ready, shaken) = mpsc::channel(256);
        tokio::spawn(async move {
            loop {
                let Ok((stream, from)) = listener.accept().await else {
                    // Out of file handles, most likely; trying again at once would spin.
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                };
                let (tls, ready) = (tls.clone(), ready.clone());
                tokio::spawn(async move {
                    if let Ok(Ok(stream)) = tokio::time::timeout(Duration::from_secs(10), tls.accept(stream)).await {
                        let _ = ready.send((stream, from)).await;
                    }
                });
            }
        });
        Ok(Self(shaken, address))
    }
}

impl axum::serve::Listener for Secured {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.0.recv().await {
            Some(connection) => connection,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(self.1)
    }
}

/// The address of a caller, over either kind of connection.
#[derive(Clone, Copy)]
struct Peer(SocketAddr);

impl Connected<IncomingStream<'_, TcpListener>> for Peer {
    fn connect_info(stream: IncomingStream<'_, TcpListener>) -> Self {
        Self(*stream.remote_addr())
    }
}

impl Connected<IncomingStream<'_, Secured>> for Peer {
    fn connect_info(stream: IncomingStream<'_, Secured>) -> Self {
        Self(*stream.remote_addr())
    }
}

fn certificate(cert: &str, key: &str) -> Result<tokio_rustls::TlsAcceptor, String> {
    use hudsucker::rustls::{ServerConfig, crypto::aws_lc_rs, pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject}};
    let chain = CertificateDer::pem_file_iter(cert).and_then(Iterator::collect).map_err(|e| format!("Cannot read {cert}: {e}"))?;
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("Cannot read {key}: {e}"))?;
    let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .and_then(|builder| builder.with_no_client_auth().with_single_cert(chain, key))
        .map_err(|e| format!("The certificate cannot be used: {e}"))?;
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

pub async fn command(args: &[String]) -> Result<(), String> {
    let option = |flag: &str| args.iter().position(|arg| arg == flag).and_then(|at| args.get(at + 1)).cloned();
    let dir = PathBuf::from(option("--data-dir").ok_or("usage: cordon-gate console --data-dir <folder> [--listen <address:port>] [--cert <file> --key <file> | --behind-proxy] [--folders <folder;folder>]")?);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let address: SocketAddr = option("--listen").unwrap_or_else(|| "127.0.0.1:47700".into()).parse().map_err(|_| "--listen needs an address such as 0.0.0.0:443")?;
    let tls = match (option("--cert"), option("--key")) {
        (Some(cert), Some(key)) => Some(certificate(&cert, &key)?),
        _ => None,
    };
    let proxied = args.iter().any(|arg| arg == "--behind-proxy");
    if tls.is_none() && !address.ip().is_loopback() && !proxied {
        return Err("Other computers can reach this address, so give --cert and --key, or --behind-proxy if a proxy adds HTTPS.".into());
    }
    let folders = option("--folders").map(|all| all.split(';').map(PathBuf::from).collect()).unwrap_or_default();
    let console = Arc::new(Console::new(Store::open(&dir.join("console.db"))?, tls.is_some() || proxied, proxied, dir.clone(), folders));
    let listener = TcpListener::bind(address).await.map_err(|e| format!("Cannot listen on {address}: {e}"))?;
    println!("{}", json!({ "listening": listener.local_addr().map_err(|e| e.to_string())?.to_string() }));
    if console.store.is_new()? {
        println!("Setup code: {}", console.setup_code);
    }
    tokio::spawn(console.clone().read_all_protected());
    tokio::spawn(siem::deliver_all(console.store.clone(), console.http.clone()));
    let (lists, source) = (console.clone(), option("--site-lists").unwrap_or_else(|| categories::SOURCE.into()));
    outside_url(&source)?;
    tokio::spawn(async move {
        loop {
            lists.site_lists(&source).await;
            tokio::time::sleep(Duration::from_secs(20)).await;
        }
    });
    let (store, drives) = (console.store.clone(), console.clone());
    tokio::spawn(async move {
        loop {
            for tenant in store.all_tenants().unwrap_or_default() {
                let days = store.settings(tenant).ok().and_then(|s| s["retentionDays"].as_i64()).unwrap_or(90).clamp(1, 3650);
                let _ = store.purge(tenant, days);
                if store.settings(tenant).is_ok_and(|s| s["drives"]["microsoft"] == true || s["drives"]["google"] == true) {
                    drives.clone().scan_drives(tenant);
                }
            }
            tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
        }
    });
    let app = router(console).into_make_service_with_connect_info::<Peer>();
    let result = match tls {
        Some(tls) => axum::serve(Secured::new(listener, tls).map_err(|e| e.to_string())?, app).await,
        None => axum::serve(listener, app).await,
    };
    result.map_err(|e| e.to_string())
}

/// The assistant sees findings, so it uses the same local model as the check and nothing else.
fn local_model(policy: &crate::policy::Policy) -> Result<&crate::policy::AiPolicy, String> {
    let ai = &policy.ai;
    if !ai.enabled || !is_company_url(&ai.url) {
        return Err("Turn on the local model in the base policy to use the assistant.".into());
    }
    Ok(ai)
}
