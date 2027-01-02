//! Protected files, record lists and company sites: what they are, and the fingerprints laptops get.
use super::{
    Console,
    store::{hex, new_secret},
};
use crate::{
    extract,
    origin::{self, Item, Kind},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    sync::Arc,
    time::{Duration, UNIX_EPOCH},
};

/// The packed fingerprints of one company, with their hash.
pub type Packed = Arc<(String, Vec<u8>)>;

const FILE_LIMIT: u64 = crate::extract::MAX_FILE as u64;

fn list<'a>(settings: &'a Value, key: &str) -> Vec<&'a str> {
    settings["protect"][key].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::trim).filter(|line| !line.is_empty()).collect()
}

impl Console {
    /// Makes fingerprints useless to anyone who does not hold this company's key.
    fn print_key(&self, tenant: i64) -> Result<String, String> {
        // Held over both steps, or two first files would get different keys.
        let _one = self.packed.lock().unwrap();
        if let Some(key) = self.store.settings(tenant)?["fingerprints"]["secret"].as_str() {
            return Ok(key.into());
        }
        let key = new_secret();
        self.store.change_settings(tenant, &json!({ "fingerprints": { "secret": key } }))?;
        Ok(key)
    }

    /// Nothing while a company protects nothing, so its laptops do not ask.
    pub fn packed(&self, tenant: i64) -> Result<Option<Packed>, String> {
        let key = self.print_key(tenant)?;
        let mut all = self.packed.lock().unwrap();
        if let Some(packed) = all.get(&tenant) {
            return Ok(packed.clone());
        }
        let settings = self.store.settings(tenant)?;
        let (sites, items) = (list(&settings, "sites"), self.store.prints(tenant)?);
        // A company that stops protecting anything still has to tell its laptops.
        let packed = (!settings["protect"].is_null() || !items.is_empty()).then(|| {
            let packed = origin::pack(&key, sites.into_iter().map(str::to_owned).collect(), settings["protect"]["copies"] == true, items);
            Arc::new((hex(&Sha256::digest(&packed)), packed))
        });
        all.insert(tenant, packed.clone());
        Ok(packed)
    }

    /// After a change to what is protected.
    pub fn repack(&self, tenant: i64) {
        self.packed.lock().unwrap().remove(&tenant);
        self.bump();
    }

    /// Checks new sources and forgets what came from those that were taken away.
    pub fn sources(&self, tenant: i64, old: &Value, new: &mut Value) -> Result<(), String> {
        let sites: Vec<String> = list(&json!({ "protect": new }), "sites").iter().map(|site| site.split_once("://").map_or(*site, |(_, rest)| rest).split('/').next().unwrap_or("").to_ascii_lowercase()).collect();
        if let Some(site) = sites.iter().find(|site| !site.contains('.') || site.contains(char::is_whitespace) || site.trim_start_matches("*.").contains('*')) {
            return Err(format!("'{site}' is not a site. Write it like crm.example.com or *.example.com."));
        }
        new["sites"] = json!(sites);
        let now = json!({ "protect": new });
        for folder in list(&now, "folders") {
            self.allowed(folder)?;
        }
        for folder in list(old, "folders").iter().filter(|folder| !list(&now, "folders").contains(folder)) {
            self.store.unprotect_origin(tenant, folder)?;
        }
        Ok(())
    }

    /// Whoever runs this server names the folders that companies may read from.
    fn allowed(&self, folder: &str) -> Result<(), String> {
        let real = std::fs::canonicalize(folder).map_err(|e| format!("The console's server cannot open {folder}: {e}"))?;
        let inside = self.folders.iter().any(|root| std::fs::canonicalize(root).is_ok_and(|root| real.starts_with(root)));
        if inside { Ok(()) } else { Err(format!("Start the console with --folders and a folder that holds {folder}, so that it may read there.")) }
    }

    /// Fingerprints one file. What cannot be protected is listed with the reason.
    pub fn protect(&self, tenant: i64, kind: Kind, name: &str, origin: &str, place: &str, changed: &str, who: &str, bytes: &[u8]) -> Result<Option<String>, String> {
        let made = extract::extract(name, bytes, false).map_err(|error| format!("It cannot be read: {error}.")).and_then(|content| origin::digest(&self.print_key(tenant)?, kind, &content.text));
        let (made, problem) = match made {
            Ok(made) => (made, None),
            Err(problem) => ((Vec::new(), 0, 1), Some(problem)),
        };
        let item = Item { id: 0, kind, name: name.into(), origin: origin.into(), count: made.1, need: made.2 };
        self.store.protect(tenant, &item, place, changed, who, problem.as_deref(), &made.0)?;
        Ok(problem)
    }

    /// Takes the fingerprints of a file that somebody downloaded from a company site.
    pub fn learn(&self, tenant: i64, body: &Value) -> Result<(), String> {
        use base64::{Engine as _, prelude::BASE64_STANDARD};
        let text = |key: &str| body[key].as_str().unwrap_or("").chars().take(300).collect::<String>();
        let settings = self.store.settings(tenant)?;
        let host = text("host");
        // A laptop may only add what the company asked for. Anything else is dropped, not tried again.
        let wanted = list(&settings, "sites").iter().any(|site| crate::policy::site_matches(site, &host, ""));
        let prints = BASE64_STANDARD.decode(body["prints"].as_str().unwrap_or("")).unwrap_or_default();
        if !wanted || prints.is_empty() || !prints.len().is_multiple_of(8) {
            return Ok(());
        }
        let place = format!("{host}/{}", hex(&Sha256::digest(&prints)));
        if self.store.protected(tenant)?.iter().any(|item| item["place"] == place.as_str()) {
            return Ok(());
        }
        let item = Item { id: 0, kind: Kind::File, name: text("name"), origin: host, count: prints.len() / 8, need: 1 };
        match self.store.protect(tenant, &item, &place, "", &text("user"), None, &prints) {
            Ok(()) => self.repack(tenant),
            Err(error) => self.store.note(tenant, "Cordon", "Protected data", &format!("{} from {} was not protected. {error}", item.name, item.origin))?,
        }
        Ok(())
    }

    /// Reads new and changed files in one company's folders.
    fn read_folders(&self, tenant: i64) -> Result<(), String> {
        let settings = self.store.settings(tenant)?;
        let folders = list(&settings, "folders");
        if folders.is_empty() {
            return Ok(());
        }
        let known = self.store.protected(tenant)?;
        let (mut problem, mut changes) = (None, false);
        for folder in folders {
            if let Err(error) = self.allowed(folder) {
                problem = Some(error);
                continue;
            }
            for path in origin::files_in(Path::new(folder)) {
                let place = path.to_string_lossy().into_owned();
                let Ok(about) = std::fs::metadata(&path) else { continue };
                let at = about.modified().ok().and_then(|at| at.duration_since(UNIX_EPOCH).ok()).map_or(0, |at| at.as_millis());
                let changed = format!("{at}:{}", about.len());
                let old = known.iter().find(|item| item["place"] == place.as_str());
                if old.is_some_and(|item| item["changed"] == changed.as_str()) {
                    continue;
                }
                let bytes = if about.len() > FILE_LIMIT { Err("it is larger than 200 MB".to_owned()) } else { std::fs::read(&path).map_err(|e| e.to_string()) };
                // A file that somebody has open is read the next time.
                let bytes = match bytes {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        problem = Some(format!("{place}: {error}"));
                        continue;
                    }
                };
                let kind = old.and_then(|item| Kind::parse(item["kind"].as_str()?)).unwrap_or(Kind::File);
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                if let Err(error) = self.protect(tenant, kind, &name, folder, &place, &changed, "", &bytes) {
                    problem = Some(error);
                } else {
                    changes = true;
                }
            }
        }
        self.store.change_settings(tenant, &json!({ "protectScan": { "at": super::store::now(), "error": problem } }))?;
        if changes {
            self.repack(tenant);
        }
        Ok(())
    }

    /// Reads one company's folders in the background, once at a time.
    pub fn read_protected(self: Arc<Self>, tenant: i64) {
        // Cloud drives use the plain number.
        if !self.scanning.lock().unwrap().insert(-tenant) {
            return;
        }
        tokio::task::spawn_blocking(move || {
            if let Err(error) = self.read_folders(tenant) {
                eprintln!("protected folders were not read: {error}");
            }
            self.scanning.lock().unwrap().remove(&-tenant);
        });
    }

    /// Reads all companies' folders every hour.
    pub async fn read_all_protected(self: Arc<Self>) {
        loop {
            for tenant in self.store.all_tenants().unwrap_or_default() {
                self.clone().read_protected(tenant);
            }
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    }
}
