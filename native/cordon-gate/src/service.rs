//! Runs the agent: its files, its certificate and its link to the console.
use crate::{
    agent::{Agent, Handler, Policies},
    Way, categories, install, new_ca, origin, programs, proxy, write_ca_bundle,
};
use hudsucker::{certificate_authority::RcgenAuthority, rcgen::KeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::Write,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, atomic::Ordering},
    time::{Duration, Instant},
};
use tokio::{net::TcpListener, sync::mpsc};

pub const DEFAULT_PORT: u16 = 47_600;

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct Config {
    pub port: u16,
    /// Company console address, such as `https://cordon.example.com`.
    pub console: String,
    /// Given by the console when this laptop joins.
    pub device: String,
    pub secret: String,
    /// The public half of the key that signs updates. Empty turns updates off.
    pub update_key: String,
}

impl Default for Config {
    fn default() -> Self {
        Self { port: DEFAULT_PORT, console: String::new(), device: String::new(), secret: String::new(), update_key: String::new() }
    }
}

/// What the console last said, so a laptop that starts offline keeps its rules.
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Orders {
    etag: String,
    disabled: bool,
    /// The hash of the password that allows turning the agent off or removing it.
    tamper: Option<String>,
    fail_closed: Option<bool>,
    /// The hash of the fingerprints this laptop should check with.
    protected: Option<String>,
}

pub fn read_json<T: Default + for<'a> Deserialize<'a>>(path: &Path) -> Result<T, String> {
    match std::fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str(raw.trim_start_matches('\u{feff}')).map_err(|e| format!("{} is invalid: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(format!("Cannot read {}: {e}", path.display())),
    }
}

/// Written beside the old file and swapped in, so a crash never leaves half a file.
pub fn write_json(path: &Path, value: &impl Serialize) -> Result<(), String> {
    let pending = path.with_extension("part");
    let body = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    std::fs::write(&pending, body).and_then(|()| std::fs::rename(&pending, path)).map_err(|e| format!("Cannot write {}: {e}", path.display()))
}

/// The same authority after every start, since browsers are told to trust it once.
fn load_key(dir: &Path) -> Result<KeyPair, String> {
    let path = dir.join("ca.key");
    match std::fs::read_to_string(&path) {
        Ok(pem) => KeyPair::from_pem(&pem).map_err(|e| format!("{} is damaged: {e}", path.display())),
        Err(_) => {
            let key = KeyPair::generate().map_err(|e| e.to_string())?;
            std::fs::write(&path, key.serialize_pem()).map_err(|e| format!("Cannot write {}: {e}", path.display()))?;
            Ok(key)
        }
    }
}

pub fn default_dir() -> PathBuf {
    let root = std::env::var_os("ProgramData").map_or_else(|| PathBuf::from("/var/lib"), PathBuf::from);
    root.join("Cordon")
}

/// Makes or loads this laptop's certificate authority. Returns it with its certificate's file.
pub fn authority(dir: &Path) -> Result<(RcgenAuthority, PathBuf), String> {
    let (ca, certificate) = new_ca(load_key(dir)?)?;
    // Kept once written: browsers and MDM profiles hold this exact certificate.
    let own = dir.join("cordon-root.crt");
    if !own.exists() {
        std::fs::write(&own, &certificate).map_err(|e| e.to_string())?;
    }
    let trusted = std::fs::read_to_string(&own).map_err(|e| e.to_string())?;
    write_ca_bundle(&dir.join("ca-bundle.pem"), &trusted).map_err(|e| e.to_string())?;
    Ok((ca, own))
}

/// `programs_in` lets an agent that is not installed end AI programs, but only those in that folder.
pub async fn run(dir: PathBuf, port: Option<u16>, programs_in: Option<PathBuf>) -> Result<(), String> {
    std::fs::create_dir_all(&dir).map_err(|e| format!("Cannot create {}: {e}", dir.display()))?;
    let config: Config = read_json(&dir.join("agent.json"))?;
    let policies: Policies = read_json(&dir.join("policies.json"))?;
    let (ca, own) = authority(&dir)?;
    if install::is_installed() {
        install::publish(&dir, port.unwrap_or(config.port))?;
    }

    let (sink, mut events) = mpsc::unbounded_channel::<Value>();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port.unwrap_or(config.port))).await.map_err(|e| format!("Port {} is taken: {e}", port.unwrap_or(config.port)))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let agent = Agent::new(&dir, port, policies, sink);
    let orders: Orders = read_json(&dir.join("orders.json"))?;
    let (switch, folder) = (agent.clone(), dir.clone());
    tokio::spawn(async move {
        loop {
            // Unreadable orders leave checking on.
            let orders: Orders = read_json(&folder.join("orders.json")).unwrap_or_default();
            switch.disabled.store(orders.disabled || folder.join("disabled").exists(), Ordering::Relaxed);
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });
    if install::is_installed() || programs_in.is_some() {
        tokio::spawn(programs::watch(agent.clone(), programs_in));
    }
    #[cfg(windows)]
    if install::is_installed() {
        tokio::spawn(crate::linux::watch_docker(agent.clone()));
        tokio::spawn(close_direct(agent.clone(), dir.clone()));
    }
    println!("{}", json!({ "port": port, "caPath": own }));

    // Held while the queue file is renamed, so an event is never written to a file already sent.
    let queue = Arc::new(Mutex::new(dir.join("events.jsonl")));
    let joined = !config.console.is_empty() && !config.device.is_empty();
    let writer = queue.clone();
    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            if joined {
                append(&writer.lock().unwrap(), &event);
            }
        }
    });
    if joined {
        let link = Arc::new(Link::new(&config)?);
        tokio::spawn(report(agent.clone(), link.clone(), queue, dir.clone()));
        if install::is_installed() && !config.update_key.is_empty() {
            tokio::spawn(update(link.clone(), config.update_key.clone()));
        }
        tokio::spawn(site_lists(agent.clone(), link.clone(), dir.clone()));
        tokio::spawn(fingerprints(link.clone(), dir.clone()));
        tokio::spawn(find_copies(agent.clone(), dir.clone()));
        tokio::spawn(follow(agent.clone(), link, orders, dir, port));
    }
    let handler = Handler::new(agent.clone());
    proxy(listener, ca, handler.clone(), handler, Way::new(None)).await
}

/// Follows the setting that lets nothing reach the web around the agent.
#[cfg(windows)]
async fn close_direct(agent: Arc<Agent>, dir: PathBuf) {
    let mut now: Option<(Vec<String>, crate::direct::Closed)> = None;
    let mut linux = None;
    loop {
        let wanted = agent.blocks_direct();
        if linux != Some(wanted) {
            let folder = dir.clone();
            if let Ok(Err(error)) = tokio::task::spawn_blocking(move || install::close_linux(&folder, wanted)).await {
                let _ = std::fs::write(dir.join("last-error.txt"), &error);
            }
            linux = Some(wanted);
        }
        if wanted != now.is_some() {
            now = None;
            if wanted {
                let allowed = agent.direct_programs();
                match crate::direct::close(&allowed) {
                    Ok(closed) => now = Some((allowed, closed)),
                    Err(error) => drop(std::fs::write(dir.join("last-error.txt"), &error)),
                }
            }
        } else if now.as_ref().is_some_and(|(allowed, _)| *allowed != agent.direct_programs()) {
            // Opened and closed again with the new list on the next round.
            now = None;
            continue;
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// The console, reached directly: the agent never goes through itself.
struct Link {
    http: reqwest::Client,
    console: String,
    key: String,
}

impl Link {
    fn new(config: &Config) -> Result<Self, String> {
        crate::console::outside_url(&config.console)?;
        Ok(Self { http: client()?, console: config.console.trim_end_matches('/').into(), key: format!("{}:{}", config.device, config.secret) })
    }

    async fn post(&self, path: &str, body: &Value) -> Result<Value, String> {
        let reply = self.http.post(format!("{}/agent/{path}", self.console)).bearer_auth(&self.key).json(body).send().await.map_err(|e| e.without_url().to_string())?;
        if !reply.status().is_success() {
            return Err(format!("the console answered {}", reply.status()));
        }
        Ok(reply.json().await.unwrap_or_default())
    }
}

fn client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(70)).build().map_err(|e| e.to_string())
}

pub fn about() -> Value {
    json!({ "version": env!("CARGO_PKG_VERSION"), "system": std::env::consts::OS })
}

async fn follow(agent: Arc<Agent>, link: Arc<Link>, mut orders: Orders, dir: PathBuf, port: u16) {
    let mut pause = 1;
    loop {
        let asked = json!({ "etag": orders.etag, "users": agent.users(), "about": about() });
        let known = agent.users().len();
        // A new person on this laptop needs their own policy, so stop waiting for the console.
        let new_person = async {
            while agent.users().len() == known {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        };
        let answer = tokio::select! {
            answer = link.post("sync", &asked) => answer,
            () = new_person => continue,
        };
        match answer {
            Ok(answer) if answer["policies"].is_object() => {
                pause = 1;
                let applied = serde_json::from_value::<Policies>(answer["policies"].clone()).map_err(|e| e.to_string()).and_then(|policies| {
                    let next: Orders = serde_json::from_value(answer.clone()).map_err(|e| e.to_string())?;
                    write_json(&dir.join("policies.json"), &policies)?;
                    agent.set_policies(policies)?;
                    write_json(&dir.join("orders.json"), &next)?;
                    if next.fail_closed != orders.fail_closed {
                        install::follow_setting(port, next.fail_closed.unwrap_or(true));
                    }
                    orders = next;
                    Ok(())
                });
                if let Err(error) = applied {
                    eprintln!("the new policy was not used: {error}");
                    tokio::time::sleep(Duration::from_secs(60)).await;
                }
            }
            Ok(_) => pause = 1,
            Err(error) => {
                eprintln!("no answer from the console: {error}");
                tokio::time::sleep(Duration::from_secs(pause)).await;
                pause = (pause * 2).min(300);
            }
        }
    }
}

/// Keeps the site lists that the rules name. Lists already on disk work before the console answers.
async fn site_lists(agent: Arc<Agent>, link: Arc<Link>, dir: PathBuf) {
    let folder = dir.join("categories");
    let _ = std::fs::create_dir_all(&folder);
    let mut have: HashMap<String, (String, Option<Instant>)> = HashMap::new();
    loop {
        for id in agent.site_lists() {
            let file = folder.join(format!("{id}.bin"));
            if !have.contains_key(&id)
                && let Ok(packed) = std::fs::read(&file)
            {
                categories::load(&id, &packed);
                have.insert(id.clone(), (crate::console::store::hex(&Sha256::digest(&packed)), None));
            }
            if have.get(&id).is_some_and(|(_, at)| at.is_some_and(|at| at.elapsed() < Duration::from_secs(6 * 3600))) {
                continue;
            }
            let digest = have.get(&id).map(|(digest, _)| digest.clone()).unwrap_or_default();
            let asked = link.http.post(format!("{}/agent/category", link.console)).bearer_auth(&link.key).json(&json!({ "id": id, "digest": digest })).send().await;
            let Ok(reply) = asked else { continue };
            if reply.status() == 204 {
                have.insert(id, (digest, Some(Instant::now())));
            } else if reply.status().is_success()
                && let Ok(packed) = reply.bytes().await
            {
                categories::load(&id, &packed);
                let _ = std::fs::write(&file, &packed);
                have.insert(id, (crate::console::store::hex(&Sha256::digest(&packed)), Some(Instant::now())));
            }
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

/// Keeps the fingerprints of protected company files. Those on disk work before the console answers.
async fn fingerprints(link: Arc<Link>, dir: PathBuf) {
    let file = dir.join("protected.bin");
    let digest = |packed: &[u8]| crate::console::store::hex(&Sha256::digest(packed));
    let mut have = String::new();
    if let Ok(packed) = std::fs::read(&file)
        && origin::load(&packed)
    {
        have = digest(&packed);
    }
    loop {
        let wanted = read_json::<Orders>(&dir.join("orders.json")).unwrap_or_default().protected.unwrap_or_default();
        if wanted != have && !wanted.is_empty() {
            let asked = link.http.post(format!("{}/agent/protected", link.console)).bearer_auth(&link.key).timeout(Duration::from_secs(600)).send().await;
            if let Ok(reply) = asked
                && reply.status().is_success()
                && let Ok(packed) = reply.bytes().await
                && origin::load(&packed)
            {
                have = digest(&packed);
                let pending = file.with_extension("part");
                let _ = std::fs::write(&pending, &packed).and_then(|()| std::fs::rename(&pending, &file));
            } else {
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

const READABLE: &[&str] = &["csv", "docx", "eml", "htm", "html", "md", "pdf", "pptx", "txt", "xls", "xlsx", "zip"];

/// Once a day, looks for copies of protected files on people's desktops and in their documents and downloads.
async fn find_copies(agent: Arc<Agent>, dir: PathBuf) {
    let users = std::env::var("SystemDrive").map_or_else(|_| PathBuf::from("/home"), |drive| PathBuf::from(drive + r"\Users"));
    let seen_file = dir.join("copies.json");
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        let last = std::fs::metadata(&seen_file).and_then(|m| m.modified()).ok().and_then(|at| at.elapsed().ok());
        if !origin::current().looks_for_copies() || last.is_some_and(|age| age < Duration::from_secs(86_400)) {
            continue;
        }
        let old: HashMap<String, Vec<i64>> = read_json(&seen_file).unwrap_or_default();
        let mut now: HashMap<String, Vec<i64>> = HashMap::new();
        for home in std::fs::read_dir(&users).into_iter().flatten().flatten() {
            let user = home.file_name().to_string_lossy().into_owned();
            let folders = std::fs::read_dir(home.path()).into_iter().flatten().flatten().filter(|folder| {
                let name = folder.file_name().to_string_lossy().into_owned();
                ["Desktop", "Documents", "Downloads"].contains(&name.as_str()) || name.starts_with("OneDrive")
            });
            for folder in folders.collect::<Vec<_>>() {
                for path in origin::files_in(&folder.path()) {
                    let kind = path.extension().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
                    if !READABLE.contains(&kind.as_str()) {
                        continue;
                    }
                    let own = path.clone();
                    let copies = tokio::task::spawn_blocking(move || {
                        let bytes = std::fs::read(&own).ok()?;
                        Some(origin::current().copies(&crate::extract::extract(&own.to_string_lossy(), &bytes, false).ok()?.text))
                    });
                    let copies = copies.await.ok().flatten().unwrap_or_default();
                    // Nobody is waiting, so people's own work comes first.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    if copies.is_empty() {
                        continue;
                    }
                    let path = path.to_string_lossy().into_owned();
                    let mut items: Vec<i64> = copies.iter().map(|copy| copy.item).collect();
                    items.sort_unstable();
                    items.dedup();
                    if old.get(&path) != Some(&items) {
                        agent.found_copies(&user, &path, &copies);
                    }
                    now.insert(path, items);
                }
            }
        }
        if let Err(error) = write_json(&seen_file, &now) {
            eprintln!("{error}");
        }
    }
}

async fn update(link: Arc<Link>, key: String) {
    loop {
        tokio::time::sleep(Duration::from_secs(3600)).await;
        let round = async {
            let offer = link.post("update", &json!({})).await?;
            if !install::wanted(&offer) {
                return Ok(());
            }
            let file = link.http.post(format!("{}/agent/update/file", link.console)).bearer_auth(&link.key).timeout(Duration::from_secs(900)).send().await.map_err(|e| e.without_url().to_string())?;
            let file = file.bytes().await.map_err(|e| e.without_url().to_string())?;
            if !install::genuine(&key, &offer, &file) {
                return Err("the console offered an update that the release key did not sign".to_owned());
            }
            install::replace(&file, offer["version"].as_str().unwrap_or(""))
        };
        if let Err(error) = round.await {
            eprintln!("no update: {error}");
        }
    }
}

/// Tells the console that this laptop was uninstalled. It may be offline, which changes nothing.
pub async fn leave(dir: &Path) {
    let config: Config = read_json(&dir.join("agent.json")).unwrap_or_default();
    if let Ok(link) = Link::new(&config) {
        let _ = tokio::time::timeout(Duration::from_secs(10), link.post("left", &json!({}))).await;
    }
}

const QUEUE_LIMIT: u64 = 50 * 1024 * 1024;

async fn report(agent: Arc<Agent>, link: Arc<Link>, queue: Arc<Mutex<PathBuf>>, dir: PathBuf) {
    let sending = dir.join("events.sending.jsonl");
    let mut round = 0u32;
    loop {
        tokio::time::sleep(Duration::from_secs(5)).await;
        round += 1;
        {
            let file = queue.lock().unwrap();
            if round % 12 == 0 {
                agent.take_usage().iter().for_each(|row| append(&file, &json!({ "usage": row })));
            }
            if !sending.exists() && file.exists() {
                let _ = std::fs::rename(&*file, &sending);
            } else if std::fs::metadata(&*file).is_ok_and(|m| m.len() > QUEUE_LIMIT) {
                eprintln!("the console has been away too long; the oldest unsent events were dropped");
                let _ = std::fs::rename(&*file, &sending);
            }
        }
        let Ok(raw) = std::fs::read_to_string(&sending) else { continue };
        let rows = raw.lines().filter_map(|line| serde_json::from_str(line).ok());
        let (learned, rows): (Vec<Value>, Vec<Value>) = rows.partition(|row: &Value| row["learned"].is_object());
        let (usage, events): (Vec<Value>, Vec<Value>) = rows.into_iter().partition(|row| row["usage"].is_object());
        let usage: Vec<_> = usage.into_iter().map(|row| row["usage"].clone()).collect();
        let mut sent = true;
        for row in &learned {
            sent &= link.post("learn", &row["learned"]).await.is_ok();
        }
        // shortcut: a lost answer repeats a batch, give batches ids if duplicates show up in reports
        for (at, batch) in events.chunks(500).enumerate().chain((events.is_empty()).then_some((0, &[][..]))) {
            let rows = if at == 0 { usage.as_slice() } else { &[] };
            sent &= link.post("report", &json!({ "events": batch, "usage": rows })).await.is_ok();
        }
        if sent {
            let _ = std::fs::remove_file(&sending);
        }
    }
}

fn append(path: &Path, event: &Value) {
    let written = std::fs::OpenOptions::new().create(true).append(true).open(path).and_then(|mut file| writeln!(file, "{event}"));
    if let Err(error) = written {
        eprintln!("event was not queued: {error}");
    }
}

/// Joins this laptop to a company console.
pub async fn enroll(dir: &Path, console: &str, token: &str) -> Result<(), String> {
    crate::console::outside_url(console)?;
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let name = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_else(|_| "unnamed".into());
    let body = json!({ "token": token, "name": name, "about": about() });
    let reply = client()?.post(format!("{}/agent/enroll", console.trim_end_matches('/'))).json(&body).send().await.map_err(|e| format!("The console is not answering: {}", e.without_url()))?;
    let answer: Value = reply.json().await.map_err(|_| "That address is not a Cordon console.")?;
    let (Some(device), Some(secret)) = (answer["device"].as_str(), answer["secret"].as_str()) else {
        return Err(answer["error"].as_str().unwrap_or("The console refused.").into());
    };
    let path = dir.join("agent.json");
    let config: Config = read_json(&path)?;
    write_json(&path, &Config { console: console.into(), device: device.into(), secret: secret.into(), ..config })
}

/// Turning the agent off or removing it needs the company's password, once there is one.
pub fn allowed(dir: &Path, password: Option<&str>) -> Result<(), String> {
    let orders: Orders = read_json(&dir.join("orders.json"))?;
    match orders.tamper {
        Some(hash) if password.map(crate::console::store::sealed).as_deref() != Some(hash.as_str()) => Err("This needs your company's anti-tamper password: --password <password>".into()),
        _ => Ok(()),
    }
}

/// What support needs, without the secrets.
async fn diagnose(dir: &Path) -> Result<Value, String> {
    let config: Config = read_json(&dir.join("agent.json"))?;
    let orders: Orders = read_json(&dir.join("orders.json"))?;
    let through = reqwest::Proxy::http(format!("http://127.0.0.1:{}", config.port)).map_err(|e| e.to_string())?;
    let local = reqwest::Client::builder().proxy(through).timeout(Duration::from_secs(5)).build().map_err(|e| e.to_string())?;
    let running = local.get(format!("http://{}/", crate::agent::OWN_HOST)).send().await.is_ok();
    let console = match config.console.as_str() {
        "" => json!("not joined"),
        address => json!(client()?.get(address).timeout(Duration::from_secs(10)).send().await.map_or_else(|e| e.without_url().to_string(), |r| r.status().to_string())),
    };
    let waiting = std::fs::metadata(dir.join("events.jsonl")).map_or(0, |m| m.len());
    Ok(json!({
        "about": about(), "folder": dir, "port": config.port, "running": running, "console": console, "device": config.device, "unsentBytes": waiting,
        "turnedOff": orders.disabled || dir.join("disabled").exists(), "tamperPassword": orders.tamper.is_some(), "certificate": dir.join("cordon-root.crt").exists(),
        "lastError": std::fs::read_to_string(dir.join("last-error.txt")).ok(),
    }))
}

pub async fn command(name: &str, args: &[String]) -> Result<(), String> {
    let option = |flag: &str| args.iter().position(|arg| arg == flag).and_then(|at| args.get(at + 1)).cloned();
    let dir = option("--data-dir").map_or_else(default_dir, PathBuf::from);
    match name {
        "run" => {
            let port = option("--port").map(|port| port.parse().map_err(|_| "--port needs a number".to_owned())).transpose()?;
            run(dir, port, option("--programs-in").map(PathBuf::from)).await
        }
        "enroll" => {
            let (console, token) = option("--console").zip(option("--token")).ok_or("usage: cordon-gate agent enroll --console <address> --token <code>")?;
            enroll(&dir, &console, &token).await
        }
        "disable" => {
            allowed(&dir, option("--password").as_deref())?;
            std::fs::write(dir.join("disabled"), "").map_err(|e| e.to_string())
        }
        "enable" => match std::fs::remove_file(dir.join("disabled")) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
            _ => Ok(()),
        },
        "install" => install::install(args).await,
        "uninstall" => install::uninstall(args).await,
        "release-key" | "release" => install::release(name, args),
        "version" => {
            println!("{}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        #[cfg(windows)]
        "service" => install::system::service(dir),
        #[cfg(windows)]
        "notify" => install::system::notify(option("--port").and_then(|port| port.parse().ok()).unwrap_or(DEFAULT_PORT)).await,
        "diagnose" => {
            println!("{}", serde_json::to_string_pretty(&diagnose(&dir).await?).map_err(|e| e.to_string())?);
            Ok(())
        }
        _ => Err("usage: cordon-gate agent install | uninstall | run | enroll | enable | disable | diagnose | version | release-key | release [--data-dir <folder>]".into()),
    }
}
