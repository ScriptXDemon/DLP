//! Reads the files that already sit in OneDrive, SharePoint and Google Drive, finds private data
//! in ones that are shared too widely, and takes the sharing away.
use super::{
    directory::{google_token, list, read, text},
    store::{Store, now},
};
use crate::{
    engine::Engine,
    policy::{Policy, PolicyFile},
};
use serde_json::{Value, json};
use std::{collections::BTreeSet, path::Path, sync::Arc};

const FILE_LIMIT: u64 = 25 * 1024 * 1024;
/// Sound, film and programs hold no text to find.
const SKIPPED: &[&str] = &["mp4", "mov", "avi", "mkv", "mp3", "wav", "m4a", "exe", "dll", "iso", "msi", "zip", "rar", "7z", "gz"];
const GOOGLE_READ: &str = "https://www.googleapis.com/auth/drive.readonly";
const GOOGLE_WRITE: &str = "https://www.googleapis.com/auth/drive";
const GOOGLE_USERS: &str = "https://www.googleapis.com/auth/admin.directory.user.readonly";
const GOOGLE_TOKENS: &str = "https://www.googleapis.com/auth/admin.directory.user.security";

pub struct Scan<'a> {
    pub store: &'a Store,
    pub http: &'a reqwest::Client,
    pub tenant: i64,
    pub settings: Value,
    /// Where the check keeps its key.
    pub folder: &'a Path,
}

/// One file as a drive describes it.
struct Item {
    id: String,
    name: String,
    url: String,
    changed: String,
    size: u64,
    sharing: &'static str,
    people: Vec<String>,
}

fn domain(email: &str) -> String {
    email.rsplit_once('@').map_or("", |(_, domain)| domain).to_ascii_lowercase()
}

/// The widest of the ways a file is shared, and the people outside the company who can open it.
fn widest(ways: impl Iterator<Item = (&'static str, Option<String>)>) -> (&'static str, Vec<String>) {
    const ORDER: [&str; 4] = ["private", "company", "external", "public"];
    let mut found = ("private", Vec::new());
    for (way, who) in ways {
        if ORDER.iter().position(|w| *w == way) > ORDER.iter().position(|w| *w == found.0) {
            found.0 = way;
        }
        found.1.extend(who);
    }
    found
}

fn microsoft_sharing(permissions: &[Value], own: &BTreeSet<String>) -> (&'static str, Vec<String>) {
    let ways = permissions.iter().filter(|p| !roles(p).any(|role| role == "owner")).flat_map(|permission| {
        let scope = match permission["link"]["scope"].as_str() {
            Some("anonymous") => Some(("public", None)),
            Some("organization") => Some(("company", None)),
            _ => None,
        };
        let one = [&permission["grantedToV2"], &permission["grantedTo"]].into_iter().find(|v| v.is_object());
        let many = [&permission["grantedToIdentitiesV2"], &permission["grantedToIdentities"]].into_iter().find_map(Value::as_array).into_iter().flatten();
        let people: Vec<_> = one
            .into_iter()
            .chain(many)
            .map(|who| {
                let user = [&who["user"], &who["siteUser"]].into_iter().find(|v| v.is_object()).unwrap_or(&Value::Null);
                match text(user, "email") {
                    "" => ("company", None),
                    email if own.contains(&domain(email)) => ("company", None),
                    email => ("external", Some(email.to_owned())),
                }
            })
            .collect();
        scope.into_iter().chain(people)
    });
    widest(ways)
}

fn roles(permission: &Value) -> impl Iterator<Item = &str> {
    permission["roles"].as_array().into_iter().flatten().filter_map(Value::as_str)
}

fn google_sharing(permissions: &[Value], own: &BTreeSet<String>) -> (&'static str, Vec<String>) {
    widest(permissions.iter().filter(|p| p["role"] != "owner").map(|p| match text(p, "type") {
        "anyone" => ("public", None),
        "domain" if own.contains(&text(p, "domain").to_ascii_lowercase()) => ("company", None),
        "domain" => ("external", Some(text(p, "domain").to_owned())),
        _ if own.contains(&domain(text(p, "emailAddress"))) => ("company", None),
        _ => ("external", Some(text(p, "emailAddress").to_owned())),
    }))
}

fn base<'a>(config: &'a Value, key: &str, usual: &'a str) -> &'a str {
    if text(config, key).is_empty() { usual } else { text(config, key) }
}

async fn microsoft_token(http: &reqwest::Client, config: &Value) -> Result<String, String> {
    let form = [("grant_type", "client_credentials"), ("client_id", text(config, "clientId")), ("client_secret", text(config, "secret")), ("scope", "https://graph.microsoft.com/.default")];
    let address = format!("{}/{}/oauth2/v2.0/token", base(config, "signInUrl", "https://login.microsoftonline.com"), text(config, "tenantId"));
    Ok(text(&read(http.post(address).form(&form), "Microsoft").await?, "access_token").to_owned())
}

fn graph(config: &Value) -> String {
    format!("{}/v1.0", base(config, "graphUrl", "https://graph.microsoft.com"))
}

async fn google_user_token(http: &reqwest::Client, config: &Value, user: &str, scopes: &str) -> Result<String, String> {
    let account: Value = serde_json::from_str(text(config, "secret")).map_err(|_| "Paste the whole service account file.")?;
    google_token(http, &account, user, scopes).await
}

fn google(config: &Value) -> &str {
    base(config, "driveUrl", "https://www.googleapis.com")
}

/// Gets a file. A service answers with another address, which must not see the token.
async fn fetch(http: &reqwest::Client, url: &str, token: &str) -> Result<Vec<u8>, String> {
    let refused = |e: reqwest::Error| format!("It could not be read: {}", e.without_url());
    let mut reply = http.get(url).bearer_auth(token).send().await.map_err(refused)?;
    if reply.status().is_redirection() {
        let next = reply.headers().get("location").and_then(|v| v.to_str().ok()).ok_or("It could not be read.")?.to_owned();
        reply = http.get(super::outside_url(&next)?).send().await.map_err(refused)?;
    }
    if !reply.status().is_success() {
        return Err(format!("It could not be read: {}.", reply.status()));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = reply.chunk().await.map_err(refused)? {
        bytes.extend_from_slice(&chunk);
        if bytes.len() as u64 > FILE_LIMIT {
            return Err("It is larger than 25 MB.".into());
        }
    }
    Ok(bytes)
}

impl Scan<'_> {
    fn engine(&self, owner: &str) -> Result<Arc<Engine>, String> {
        let policy: Policy = self.store.policy_for(self.tenant, owner)?.0;
        let file = PolicyFile { path: self.folder.join("unused.json"), managed: true };
        Ok(Arc::new(Engine::for_people(self.folder, file, policy, Vec::new(), None)?))
    }

    /// Records a file, reading it only when it changed since the last look.
    async fn look(&self, engine: &Arc<Engine>, provider: &str, drive: &str, owner: &str, item: Item, content: impl Future<Output = Result<Vec<u8>, String>>) -> Result<(), String> {
        let known = self.store.file(self.tenant, provider, drive, &item.id)?;
        let mut row = known.clone().unwrap_or_else(|| json!({ "status": "open", "comments": [], "findings": [] }));
        if row["changed"] != item.changed.as_str() {
            let kind = item.name.rsplit_once('.').map_or("", |(_, kind)| kind).to_ascii_lowercase();
            let (findings, problem) = if SKIPPED.contains(&kind.as_str()) || item.size > FILE_LIMIT {
                (json!([]), Some("Not read: its size or kind.".to_owned()))
            } else {
                match content.await {
                    Ok(bytes) => {
                        let checked = engine.check_file(&item.name, bytes).await;
                        // A file nobody can read is a problem on its way out, not where it is stored.
                        let (unread, found): (Vec<_>, Vec<_>) = checked.findings.into_iter().partition(|f| f.category == "unreadable");
                        (json!(found), checked.error.or_else(|| unread.first().map(|f| f.label.clone())))
                    }
                    Err(error) => (json!([]), Some(error)),
                }
            };
            if row["findings"] != findings {
                row["status"] = json!("open");
            }
            row["findings"] = findings;
            row["problem"] = json!(problem);
        }
        if row["sharing"] != item.sharing && item.sharing != "private" {
            row["status"] = json!("open");
        }
        for (key, value) in [("provider", json!(provider)), ("drive", json!(drive)), ("item", json!(item.id)), ("owner", json!(owner)), ("name", json!(item.name)), ("url", json!(item.url)), ("changed", json!(item.changed)), ("sharing", json!(item.sharing)), ("people", json!(item.people))] {
            row[key] = value;
        }
        self.store.keep_file(self.tenant, &row)
    }

    pub async fn all(&self) -> Result<(), String> {
        let mut problems = Vec::new();
        for (provider, on) in [("microsoft", &self.settings["drives"]["microsoft"]), ("google", &self.settings["drives"]["google"])] {
            if *on == true {
                let result = if provider == "microsoft" { self.microsoft().await } else { self.google().await };
                problems.extend(result.err());
            }
        }
        if problems.is_empty() { Ok(()) } else { Err(problems.join(" ")) }
    }

    async fn microsoft(&self) -> Result<(), String> {
        let config = &self.settings["microsoft"];
        let (http, api) = (self.http, graph(config));
        let token = microsoft_token(http, config).await?;
        let users = list(http, &token, format!("{api}/users?$select=id,mail,userPrincipalName&$top=999"), "value", "Microsoft").await?;
        let own: BTreeSet<String> = users.iter().flat_map(|u| [domain(text(u, "mail")), domain(text(u, "userPrincipalName"))]).filter(|d| !d.is_empty()).collect();
        let mut drives = Vec::new();
        for user in &users {
            // Someone without a licence has no drive.
            if let Ok(drive) = read(http.get(format!("{api}/users/{}/drive?$select=id", text(user, "id"))).bearer_auth(&token), "Microsoft").await {
                drives.push((text(&drive, "id").to_owned(), text(user, "userPrincipalName").to_owned()));
            }
        }
        // Without Sites.Read.All only personal drives are read.
        for site in list(http, &token, format!("{api}/sites?search=*&$select=id,displayName"), "value", "Microsoft").await.unwrap_or_default() {
            for drive in list(http, &token, format!("{api}/sites/{}/drives?$select=id,name", text(&site, "id")), "value", "Microsoft").await.unwrap_or_default() {
                if !drives.iter().any(|(id, _)| id == text(&drive, "id")) {
                    drives.push((text(&drive, "id").to_owned(), format!("{} (site)", text(&site, "displayName"))));
                }
            }
        }
        for (drive, owner) in drives {
            // A large company outlives one token.
            let token = microsoft_token(http, config).await?;
            self.microsoft_drive(&token, &api, &drive, &owner, &own).await?;
        }
        Ok(())
    }

    /// The service lists only what changed since the address it gave last time.
    async fn microsoft_drive(&self, token: &str, api: &str, drive: &str, owner: &str, own: &BTreeSet<String>) -> Result<(), String> {
        let engine = self.engine(owner)?;
        let start = format!("{api}/drives/{drive}/root/delta?$select=id,name,size,webUrl,file,shared,deleted,lastModifiedDateTime");
        let mut page = self.store.cursor(self.tenant, drive)?.unwrap_or_else(|| start.clone());
        loop {
            let mut body = match read(self.http.get(&page).bearer_auth(token), "Microsoft").await {
                Ok(body) => body,
                // The saved place is too old, so start over.
                Err(error) if error.contains("410") && page != start => {
                    page = start.clone();
                    continue;
                }
                Err(error) => return Err(error),
            };
            for entry in body["value"].take().as_array().into_iter().flatten() {
                let id = text(entry, "id").to_owned();
                if entry["deleted"].is_object() {
                    self.store.forget_file(self.tenant, "microsoft", drive, &id)?;
                    continue;
                }
                if !entry["file"].is_object() {
                    continue;
                }
                let permissions = if entry["shared"].is_object() { list(self.http, token, format!("{api}/drives/{drive}/items/{id}/permissions?$top=200"), "value", "Microsoft").await? } else { Vec::new() };
                let (sharing, people) = microsoft_sharing(&permissions, own);
                let content = format!("{api}/drives/{drive}/items/{id}/content");
                let item = Item { id, name: text(entry, "name").into(), url: text(entry, "webUrl").into(), changed: text(entry, "lastModifiedDateTime").into(), size: entry["size"].as_u64().unwrap_or(0), sharing, people };
                self.look(&engine, "microsoft", drive, owner, item, fetch(self.http, &content, token)).await?;
            }
            let next = |key: &str| body[key].as_str().filter(|next| next.split('/').take(3).eq(start.split('/').take(3))).map(str::to_owned);
            if let Some(next) = next("@odata.nextLink") {
                page = next;
            } else {
                return next("@odata.deltaLink").map_or(Ok(()), |place| self.store.keep_cursor(self.tenant, drive, &place));
            }
        }
    }

    async fn google(&self) -> Result<(), String> {
        let config = &self.settings["google"];
        let http = self.http;
        let admin = google_user_token(http, config, text(config, "admin"), GOOGLE_USERS).await?;
        let directory = base(config, "apiUrl", "https://admin.googleapis.com");
        let users = list(http, &admin, format!("{directory}/admin/directory/v1/users?customer=my_customer&maxResults=500"), "users", "Google").await?;
        let own: BTreeSet<String> = users.iter().map(|u| domain(text(u, "primaryEmail"))).filter(|d| !d.is_empty()).collect();
        let api = format!("{}/drive/v3/files", google(config));
        // shortcut: files in shared drives are not listed, add corpora=allDrives when a customer uses them
        for user in users.iter().filter(|u| u["suspended"] != true) {
            let owner = text(user, "primaryEmail");
            let token = google_user_token(http, config, owner, GOOGLE_READ).await?;
            let engine = self.engine(owner)?;
            let started = now();
            let fields = "nextPageToken,files(id,name,mimeType,size,webViewLink,modifiedTime,permissions(id,type,role,emailAddress,domain))";
            let files = list(http, &token, format!("{api}?q=%27me%27+in+owners+and+trashed%3Dfalse&pageSize=1000&fields={fields}"), "files", "Google").await?;
            for file in &files {
                let (id, kind) = (text(file, "id"), text(file, "mimeType"));
                let export = match kind.strip_prefix("application/vnd.google-apps.") {
                    None => None,
                    Some("document" | "presentation") => Some(("text/plain", "txt")),
                    Some("spreadsheet") => Some(("text/csv", "csv")),
                    // Folders, forms and shortcuts hold no file.
                    Some(_) => continue,
                };
                let (content, name) = match export {
                    Some((mime, ending)) => (format!("{api}/{id}/export?mimeType={mime}"), format!("{}.{ending}", text(file, "name"))),
                    None => (format!("{api}/{id}?alt=media"), text(file, "name").to_owned()),
                };
                let (sharing, people) = google_sharing(file["permissions"].as_array().map_or(&[], Vec::as_slice), &own);
                let size = text(file, "size").parse().unwrap_or(0);
                let item = Item { id: id.into(), name, url: text(file, "webViewLink").into(), changed: text(file, "modifiedTime").into(), size, sharing, people };
                self.look(&engine, "google", owner, owner, item, fetch(http, &content, &token)).await?;
            }
            self.store.forget_files_before(self.tenant, "google", owner, started)?;
        }
        Ok(())
    }

    /// Takes every permission away except the owner's.
    pub async fn make_private(&self, provider: &str, drive: &str, item: &str) -> Result<(), String> {
        let mut row = self.store.file(self.tenant, provider, drive, item)?.ok_or("This file is no longer in the list.")?;
        let config = &self.settings[provider];
        let (token, address, items) = match provider {
            "microsoft" => (microsoft_token(self.http, config).await?, format!("{}/drives/{drive}/items/{item}/permissions", graph(config)), "value"),
            _ => (google_user_token(self.http, config, drive, GOOGLE_WRITE).await?, format!("{}/drive/v3/files/{item}/permissions", google(config)), "permissions"),
        };
        let mut left = false;
        for permission in list(self.http, &token, format!("{address}?fields=*"), items, "The service").await? {
            if permission["role"] == "owner" || roles(&permission).any(|role| role == "owner") {
                continue;
            }
            if permission["inheritedFrom"].is_object() {
                left = true;
                continue;
            }
            let id = text(&permission, "id");
            read(self.http.delete(format!("{address}/{id}")).bearer_auth(&token), "The service").await?;
        }
        if left {
            return Err("The file is still shared through its folder. Change the folder's sharing.".into());
        }
        row["sharing"] = json!("private");
        row["people"] = json!([]);
        row["status"] = json!("fixed");
        self.store.keep_file(self.tenant, &row)
    }

    /// Other companies' apps that people let into their accounts.
    pub async fn apps(&self) -> Result<Vec<Value>, String> {
        let mut found = Vec::new();
        if self.settings["drives"]["microsoft"] == true {
            let config = &self.settings["microsoft"];
            let (token, api) = (microsoft_token(self.http, config).await?, graph(config));
            let apps = list(self.http, &token, format!("{api}/servicePrincipals?$select=id,displayName,appOwnerOrganizationId,verifiedPublisher&$top=999"), "value", "Microsoft").await?;
            for grant in list(self.http, &token, format!("{api}/oauth2PermissionGrants?$top=999"), "value", "Microsoft").await? {
                let app = apps.iter().find(|app| app["id"] == grant["clientId"]).unwrap_or(&Value::Null);
                let everyone = grant["consentType"] == "AllPrincipals";
                found.push(json!({
                    "provider": "microsoft", "id": grant["id"], "name": app["displayName"], "publisher": app["verifiedPublisher"]["displayName"],
                    "user": if everyone { "Everyone" } else { text(&grant, "principalId") }, "scopes": text(&grant, "scope").split_whitespace().collect::<Vec<_>>(),
                }));
            }
        }
        if self.settings["drives"]["google"] == true {
            let config = &self.settings["google"];
            let token = google_user_token(self.http, config, text(config, "admin"), &format!("{GOOGLE_USERS} {GOOGLE_TOKENS}")).await?;
            let root = format!("{}/admin/directory/v1/users", base(config, "apiUrl", "https://admin.googleapis.com"));
            for user in list(self.http, &token, format!("{root}?customer=my_customer&maxResults=500"), "users", "Google").await? {
                let email = text(&user, "primaryEmail");
                for app in list(self.http, &token, format!("{root}/{email}/tokens?fields=*"), "items", "Google").await? {
                    found.push(json!({ "provider": "google", "id": app["clientId"], "name": app["displayText"], "publisher": null, "user": email, "scopes": app["scopes"] }));
                }
            }
        }
        for app in &mut found {
            app["risky"] = json!(app["scopes"].as_array().into_iter().flatten().filter_map(Value::as_str).any(broad));
        }
        Ok(found)
    }

    pub async fn remove_app(&self, provider: &str, id: &str, user: &str) -> Result<(), String> {
        let config = &self.settings[provider];
        let request = if provider == "microsoft" {
            self.http.delete(format!("{}/oauth2PermissionGrants/{id}", graph(config))).bearer_auth(microsoft_token(self.http, config).await?)
        } else {
            let token = google_user_token(self.http, config, text(config, "admin"), GOOGLE_TOKENS).await?;
            self.http.delete(format!("{}/admin/directory/v1/users/{user}/tokens/{id}", base(config, "apiUrl", "https://admin.googleapis.com"))).bearer_auth(token)
        };
        read(request, "The service").await.map(drop)
    }
}

/// Permissions that reach mail, files or the whole directory.
fn broad(scope: &str) -> bool {
    let scope = scope.to_ascii_lowercase();
    ["mail.", "files.", "sites.", "directory.", ".readwrite.all", "auth/drive", "auth/gmail", "mail.google.com", "auth/admin"].iter().any(|part| scope.contains(part))
        && !scope.ends_with("auth/drive.file")
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, extract::Request, http::StatusCode, response::IntoResponse};
    use std::sync::Mutex;

    /// Stands in for Microsoft Graph with one user, one public file and one private file.
    async fn service(deleted: Arc<Mutex<Vec<String>>>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let root = format!("http://{}", listener.local_addr().unwrap());
        let own = root.clone();
        let app = Router::new().fallback(move |request: Request| {
            let (deleted, own) = (deleted.clone(), own.clone());
            async move {
                let path = request.uri().path().to_owned();
                if request.method() == "DELETE" {
                    deleted.lock().unwrap().push(path);
                    return StatusCode::NO_CONTENT.into_response();
                }
                let file = |id: &str, shared: bool| json!({ "id": id, "name": format!("{id}.txt"), "size": 40, "webUrl": "https://x", "file": {}, "lastModifiedDateTime": "1", "shared": if shared { json!({}) } else { Value::Null } });
                let answer = match path.as_str() {
                    "/t/oauth2/v2.0/token" => json!({ "access_token": "k" }),
                    "/v1.0/users" => json!({ "value": [{ "id": "u", "mail": "asha@acme.in", "userPrincipalName": "asha@acme.in" }] }),
                    "/v1.0/users/u/drive" => json!({ "id": "d" }),
                    "/v1.0/drives/d/root/delta" => json!({ "value": [file("open", true), file("own", false)], "@odata.deltaLink": format!("{own}/v1.0/drives/d/root/later") }),
                    "/v1.0/drives/d/root/later" => json!({ "value": [{ "id": "own", "deleted": {} }], "@odata.deltaLink": format!("{own}/v1.0/drives/d/root/later") }),
                    "/v1.0/drives/d/items/open/permissions" => json!({ "value": [{ "id": "o", "roles": ["owner"] }, { "id": "l", "roles": ["read"], "link": { "scope": "anonymous" } }, { "id": "g", "roles": ["write"], "grantedToV2": { "user": { "email": "bob@rival.com" } } }] }),
                    "/v1.0/drives/d/items/open/content" => return (StatusCode::FOUND, [("location", format!("{own}/raw"))]).into_response(),
                    "/v1.0/drives/d/items/own/content" => return "Lunch at one".into_response(),
                    "/raw" if request.headers().contains_key("authorization") => return "the token leaked".into_response(),
                    "/raw" => return "Card 4111 1111 1111 1111 exp 04/29".into_response(),
                    _ => return StatusCode::NOT_FOUND.into_response(),
                };
                Json(answer).into_response()
            }
        });
        tokio::spawn(async move { axum::serve(listener, app).await });
        root
    }

    #[tokio::test]
    async fn finds_a_public_file_with_a_card_and_closes_it() {
        let _ = hudsucker::rustls::crypto::aws_lc_rs::default_provider().install_default();
        let deleted = Arc::new(Mutex::new(Vec::new()));
        let root = service(deleted.clone()).await;
        let store = Store::memory();
        let admin = store.add_first_admin("it@acme.in", "correct horse battery").unwrap();
        let tenant = store.add_tenant("Acme", admin).unwrap();
        let folder = std::env::temp_dir().join(format!("cordon-drives-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let settings = json!({ "drives": { "microsoft": true }, "microsoft": { "tenantId": "t", "clientId": "c", "secret": "s", "signInUrl": root, "graphUrl": root } });
        let http = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
        let scan = Scan { store: &store, http: &http, tenant, settings, folder: &folder };
        scan.all().await.unwrap();
        let open = store.file(tenant, "microsoft", "d", "open").unwrap().unwrap();
        assert_eq!((open["sharing"].as_str(), open["people"][0].as_str()), (Some("public"), Some("bob@rival.com")));
        assert_eq!(open["findings"][0]["category"], "payment_card");
        assert!(!open.to_string().contains("4111 1111 1111 1111"));
        assert_eq!(store.file(tenant, "microsoft", "d", "own").unwrap().unwrap()["sharing"], "private");

        scan.make_private("microsoft", "d", "open").await.unwrap();
        assert_eq!(*deleted.lock().unwrap(), ["/v1.0/drives/d/items/open/permissions/l", "/v1.0/drives/d/items/open/permissions/g"]);
        assert_eq!(store.file(tenant, "microsoft", "d", "open").unwrap().unwrap()["status"], "fixed");

        scan.all().await.unwrap();
        assert!(store.file(tenant, "microsoft", "d", "own").unwrap().is_none());
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn tells_how_widely_a_google_file_is_shared() {
        let own = BTreeSet::from(["acme.in".to_owned()]);
        let one = |kind: &str, key: &str, value: &str| vec![json!({ "role": "owner", "type": "user", "emailAddress": "a@acme.in" }), json!({ "role": "reader", "type": kind, key: value })];
        assert_eq!(google_sharing(&one("anyone", "id", "x"), &own).0, "public");
        assert_eq!(google_sharing(&one("domain", "domain", "ACME.in"), &own).0, "company");
        assert_eq!(google_sharing(&one("user", "emailAddress", "b@acme.in"), &own).0, "company");
        assert_eq!(google_sharing(&one("user", "emailAddress", "b@else.in"), &own), ("external", vec!["b@else.in".into()]));
        assert_eq!(google_sharing(&one("user", "emailAddress", "")[..1], &own).0, "private");
        assert!(broad("https://www.googleapis.com/auth/drive") && !broad("https://www.googleapis.com/auth/drive.file") && !broad("openid"));
    }
}
