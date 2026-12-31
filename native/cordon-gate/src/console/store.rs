//! The console's database. One file, one connection: a write takes well under a millisecond.
use crate::{
    origin::{Item, Kind, LIMIT},
    policy::Policy,
    random_bytes,
};
use aws_lc_rs::pbkdf2;
use rusqlite::{Connection, OptionalExtension, params, params_from_iter, types::Value as Sql};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    num::NonZeroU32,
    path::Path,
    sync::{Mutex, MutexGuard},
    time::{SystemTime, UNIX_EPOCH},
};

const SCHEMA: &str = "
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS tenants (id INTEGER PRIMARY KEY, name TEXT NOT NULL, settings TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE COLLATE NOCASE, password TEXT, invite TEXT, last_seen INTEGER);
CREATE TABLE IF NOT EXISTS roles (admin INTEGER NOT NULL REFERENCES admins ON DELETE CASCADE, tenant INTEGER NOT NULL REFERENCES tenants ON DELETE CASCADE, role TEXT NOT NULL, PRIMARY KEY (admin, tenant));
CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, admin INTEGER NOT NULL REFERENCES admins ON DELETE CASCADE, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS api_keys (id TEXT PRIMARY KEY, tenant INTEGER NOT NULL REFERENCES tenants ON DELETE CASCADE, name TEXT NOT NULL, secret TEXT NOT NULL, role TEXT NOT NULL, last_used INTEGER);
CREATE TABLE IF NOT EXISTS policies (id INTEGER PRIMARY KEY, tenant INTEGER NOT NULL REFERENCES tenants ON DELETE CASCADE, name TEXT NOT NULL, base INTEGER NOT NULL DEFAULT 0, own TEXT NOT NULL DEFAULT '{}', people TEXT NOT NULL DEFAULT '[]', UNIQUE (tenant, name));
CREATE TABLE IF NOT EXISTS people (tenant INTEGER NOT NULL REFERENCES tenants ON DELETE CASCADE, email TEXT NOT NULL COLLATE NOCASE, login TEXT NOT NULL DEFAULT '' COLLATE NOCASE, name TEXT NOT NULL DEFAULT '', groups TEXT NOT NULL DEFAULT '[]', source TEXT NOT NULL, PRIMARY KEY (tenant, email));
CREATE TABLE IF NOT EXISTS devices (id TEXT PRIMARY KEY, tenant INTEGER NOT NULL REFERENCES tenants ON DELETE CASCADE, secret TEXT NOT NULL, name TEXT NOT NULL, about TEXT NOT NULL DEFAULT '{}', users TEXT NOT NULL DEFAULT '[]', last_seen INTEGER NOT NULL, disabled INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, tenant INTEGER NOT NULL REFERENCES tenants ON DELETE CASCADE, device TEXT NOT NULL, at INTEGER NOT NULL, user TEXT NOT NULL, app TEXT NOT NULL, place TEXT NOT NULL, process TEXT NOT NULL, file TEXT NOT NULL, action TEXT NOT NULL, detail TEXT, findings TEXT NOT NULL, summary TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_at ON events (tenant, at);
CREATE TABLE IF NOT EXISTS usage (tenant INTEGER NOT NULL REFERENCES tenants ON DELETE CASCADE, day INTEGER NOT NULL, app TEXT NOT NULL, user TEXT NOT NULL, requests INTEGER NOT NULL, sent INTEGER NOT NULL, received INTEGER NOT NULL, PRIMARY KEY (tenant, day, app, user));
CREATE TABLE IF NOT EXISTS log (id INTEGER PRIMARY KEY AUTOINCREMENT, tenant INTEGER NOT NULL REFERENCES tenants ON DELETE CASCADE, at INTEGER NOT NULL, actor TEXT NOT NULL, area TEXT NOT NULL, action TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS log_at ON log (tenant, at);
CREATE TABLE IF NOT EXISTS files (tenant INTEGER NOT NULL REFERENCES tenants ON DELETE CASCADE, provider TEXT NOT NULL, drive TEXT NOT NULL, item TEXT NOT NULL, owner TEXT NOT NULL, name TEXT NOT NULL, url TEXT NOT NULL, changed TEXT NOT NULL, sharing TEXT NOT NULL, people TEXT NOT NULL, findings TEXT NOT NULL, problem TEXT, status TEXT NOT NULL, comments TEXT NOT NULL, seen INTEGER NOT NULL, PRIMARY KEY (tenant, provider, drive, item));
CREATE TABLE IF NOT EXISTS protected (id INTEGER PRIMARY KEY AUTOINCREMENT, tenant INTEGER NOT NULL REFERENCES tenants ON DELETE CASCADE, kind TEXT NOT NULL, name TEXT NOT NULL, origin TEXT NOT NULL, place TEXT NOT NULL, changed TEXT NOT NULL, at INTEGER NOT NULL, who TEXT NOT NULL, count INTEGER NOT NULL, need INTEGER NOT NULL, problem TEXT, body BLOB NOT NULL, UNIQUE (tenant, place));
CREATE TABLE IF NOT EXISTS cursors (tenant INTEGER NOT NULL REFERENCES tenants ON DELETE CASCADE, drive TEXT NOT NULL, place TEXT NOT NULL, PRIMARY KEY (tenant, drive));
";

const ROUNDS: NonZeroU32 = NonZeroU32::new(600_000).unwrap();
const FILE: &str = "provider, drive, item, owner, name, url, changed, sharing, people, findings, problem, status, comments";
const FILE_COLUMNS: &[&str] = &["provider", "drive", "item", "owner", "name", "url", "changed", "sharing", "*people", "*findings", "problem", "status", "*comments"];
pub const DAY: i64 = 86_400_000;
const SESSION: i64 = 12 * 3_600_000;

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn new_secret() -> String {
    hex(&random_bytes())
}

/// Random secrets need no slow hash; passwords do.
pub fn sealed(secret: &str) -> String {
    hex(&Sha256::digest(secret.as_bytes()))
}

fn hash_password(password: &str) -> String {
    let salt = random_bytes();
    let mut hash = [0; 32];
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, ROUNDS, &salt, password.as_bytes(), &mut hash);
    format!("{}:{}", hex(&salt), hex(&hash))
}

fn check_password(stored: Option<&str>, password: &str) -> bool {
    let bytes = |text: &str| (0..text.len() / 2).filter_map(|i| u8::from_str_radix(text.get(i * 2..i * 2 + 2)?, 16).ok()).collect::<Vec<_>>();
    // An unknown address takes as long as a known one.
    let (salt, hash) = stored.and_then(|stored| stored.split_once(':')).map_or((vec![0; 32], vec![0; 32]), |(salt, hash)| (bytes(salt), bytes(hash)));
    pbkdf2::verify(pbkdf2::PBKDF2_HMAC_SHA256, ROUNDS, &salt, password.as_bytes(), &hash).is_ok() && stored.is_some()
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Role {
    Viewer,
    Analyst,
    Admin,
}

impl Role {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "viewer" => Some(Self::Viewer),
            "analyst" => Some(Self::Analyst),
            "admin" => Some(Self::Admin),
            _ => None,
        }
    }
}

/// Who is asking, and for which company.
#[derive(Clone, Debug)]
pub struct Actor {
    /// Zero for an API key.
    pub admin: i64,
    pub name: String,
    pub tenant: i64,
    pub role: Role,
}

#[derive(Default)]
pub struct EventFilter {
    pub text: String,
    pub user: String,
    pub app: String,
    pub action: String,
    pub since: i64,
    pub until: i64,
    /// Events older than this id, for the next page.
    pub before: i64,
    /// Events newer than this id, oldest first, for log export.
    pub after: Option<i64>,
    pub limit: i64,
}

pub struct Store(Mutex<Connection>);

type Result<T> = std::result::Result<T, String>;

fn sql(error: rusqlite::Error) -> String {
    match error {
        rusqlite::Error::SqliteFailure(failure, _) if failure.code == rusqlite::ErrorCode::ConstraintViolation => "That name is already in use.".into(),
        error => format!("The database refused: {error}"),
    }
}

fn parsed(text: String) -> Value {
    serde_json::from_str(&text).unwrap_or_default()
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        Self::with(Connection::open(path).map_err(sql)?)
    }

    #[cfg(test)]
    pub fn memory() -> Self {
        Self::with(Connection::open_in_memory().unwrap()).unwrap()
    }

    fn with(connection: Connection) -> Result<Self> {
        connection.execute_batch(SCHEMA).map_err(sql)?;
        Ok(Self(Mutex::new(connection)))
    }

    fn db(&self) -> MutexGuard<'_, Connection> {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn rows(&self, query: &str, values: impl rusqlite::Params, columns: &[&str]) -> Result<Vec<Value>> {
        let db = self.db();
        let mut statement = db.prepare(query).map_err(sql)?;
        let rows = statement.query_map(values, |row| {
            let mut object = Map::new();
            for (index, column) in columns.iter().enumerate() {
                let (name, is_json) = column.strip_prefix('*').map_or((*column, false), |name| (name, true));
                let value = match row.get::<_, Sql>(index)? {
                    Sql::Text(text) if is_json => parsed(text),
                    Sql::Text(text) => json!(text),
                    Sql::Integer(number) => json!(number),
                    Sql::Real(number) => json!(number),
                    _ => Value::Null,
                };
                object.insert(name.into(), value);
            }
            Ok(Value::Object(object))
        });
        rows.map_err(sql)?.collect::<rusqlite::Result<_>>().map_err(sql)
    }

    fn run(&self, query: &str, values: impl rusqlite::Params) -> Result<usize> {
        self.db().execute(query, values).map_err(sql)
    }

    // Companies and their settings

    pub fn is_new(&self) -> Result<bool> {
        self.db().query_row("SELECT COUNT(*) = 0 FROM admins WHERE password IS NOT NULL", [], |row| row.get(0)).map_err(sql)
    }

    pub fn add_tenant(&self, name: &str, admin: i64) -> Result<i64> {
        let name = name.trim();
        if name.is_empty() {
            return Err("Enter the company's name.".into());
        }
        let mut db = self.db();
        let change = db.transaction().map_err(sql)?;
        change.execute("INSERT INTO tenants (name) VALUES (?)", [name]).map_err(sql)?;
        let id = change.last_insert_rowid();
        let base = json!({ "organization": name }).to_string();
        change.execute("INSERT INTO policies (tenant, name, base, own) VALUES (?, 'Base policy', 1, ?)", params![id, base]).map_err(sql)?;
        change.execute("INSERT INTO roles (admin, tenant, role) VALUES (?, ?, 'admin')", params![admin, id]).map_err(sql)?;
        change.commit().map_err(sql)?;
        Ok(id)
    }

    pub fn tenants(&self, admin: i64) -> Result<Vec<Value>> {
        self.rows("SELECT t.id, t.name, r.role FROM tenants t JOIN roles r ON r.tenant = t.id WHERE r.admin = ? ORDER BY t.name", [admin], &["id", "name", "role"])
    }

    pub fn all_tenants(&self) -> Result<Vec<i64>> {
        let db = self.db();
        let mut statement = db.prepare("SELECT id FROM tenants").map_err(sql)?;
        statement.query_map([], |row| row.get(0)).map_err(sql)?.collect::<rusqlite::Result<_>>().map_err(sql)
    }

    pub fn settings(&self, tenant: i64) -> Result<Value> {
        self.db().query_row("SELECT settings FROM tenants WHERE id = ?", [tenant], |row| row.get(0)).map(parsed).map_err(sql)
    }

    /// Replaces the named settings and keeps the others.
    pub fn change_settings(&self, tenant: i64, change: &Value) -> Result<()> {
        let db = self.db();
        let mut settings: Value = db.query_row("SELECT settings FROM tenants WHERE id = ?", [tenant], |row| row.get(0)).map(parsed).map_err(sql)?;
        for (key, value) in change.as_object().ok_or("Settings must be an object.")? {
            settings[key] = value.clone();
        }
        db.execute("UPDATE tenants SET settings = ? WHERE id = ?", params![settings.to_string(), tenant]).map(drop).map_err(sql)
    }

    // Administrators

    /// Returns the invitation code the person signs up with.
    pub fn invite(&self, tenant: i64, email: &str, role: &str) -> Result<Option<String>> {
        Role::parse(role).ok_or("Choose viewer, analyst or admin.")?;
        let email = email.trim();
        if !email.contains('@') {
            return Err("Enter an email address.".into());
        }
        let code = new_secret();
        let mut db = self.db();
        let change = db.transaction().map_err(sql)?;
        change.execute("INSERT INTO admins (email, invite) VALUES (?, ?) ON CONFLICT (email) DO NOTHING", params![email, sealed(&code)]).map_err(sql)?;
        // Someone who has a password already keeps it.
        let pending = change.execute("UPDATE admins SET invite = ? WHERE email = ? AND password IS NULL", params![sealed(&code), email]).map_err(sql)? > 0;
        change
            .execute("INSERT INTO roles (admin, tenant, role) SELECT id, ?, ? FROM admins WHERE email = ? ON CONFLICT (admin, tenant) DO UPDATE SET role = excluded.role", params![tenant, role, email])
            .map_err(sql)?;
        change.commit().map_err(sql)?;
        Ok(pending.then_some(code))
    }

    /// The first administrator, before any company exists.
    pub fn add_first_admin(&self, email: &str, password: &str) -> Result<i64> {
        if !self.is_new()? {
            return Err("This console is already set up.".into());
        }
        let hash = accepted_password(password)?;
        if !email.contains('@') {
            return Err("Enter an email address.".into());
        }
        self.run("INSERT INTO admins (email, password) VALUES (?, ?) ON CONFLICT (email) DO UPDATE SET password = excluded.password", params![email.trim(), hash])?;
        self.db().query_row("SELECT id FROM admins WHERE email = ?", [email.trim()], |row| row.get(0)).map_err(sql)
    }

    pub fn accept_invite(&self, code: &str, password: &str) -> Result<()> {
        let hash = accepted_password(password)?;
        match self.run("UPDATE admins SET password = ?, invite = NULL WHERE invite = ?", params![hash, sealed(code)])? {
            1 => Ok(()),
            _ => Err("This invitation is no longer valid.".into()),
        }
    }

    pub fn admins(&self, tenant: i64) -> Result<Vec<Value>> {
        self.rows("SELECT a.id, a.email, r.role, a.last_seen, a.password IS NULL FROM admins a JOIN roles r ON r.admin = a.id WHERE r.tenant = ? ORDER BY a.email", [tenant], &["id", "email", "role", "lastSeen", "invited"])
    }

    pub fn remove_admin(&self, tenant: i64, admin: i64) -> Result<()> {
        self.run("DELETE FROM roles WHERE tenant = ? AND admin = ?", params![tenant, admin]).map(drop)
    }

    /// Returns a session token.
    pub fn sign_in(&self, email: &str, password: &str) -> Result<Option<(String, i64)>> {
        let found: Option<(i64, Option<String>)> =
            self.db().query_row("SELECT id, password FROM admins WHERE email = ?", [email.trim()], |row| Ok((row.get(0)?, row.get(1)?))).optional().map_err(sql)?;
        // Outside the lock: it takes a noticeable part of a second.
        if !check_password(found.as_ref().and_then(|(_, hash)| hash.as_deref()), password) {
            return Ok(None);
        }
        let (admin, _) = found.expect("a password was checked");
        let token = new_secret();
        self.run("DELETE FROM sessions WHERE expires < ?", [now()])?;
        self.run("INSERT INTO sessions (token, admin, expires) VALUES (?, ?, ?)", params![sealed(&token), admin, now() + SESSION])?;
        self.run("UPDATE admins SET last_seen = ? WHERE id = ?", params![now(), admin])?;
        Ok(Some((token, admin)))
    }

    pub fn sign_out(&self, token: &str) -> Result<()> {
        self.run("DELETE FROM sessions WHERE token = ?", [sealed(token)]).map(drop)
    }

    /// `tenant` zero means the first company this person belongs to.
    pub fn session(&self, token: &str, tenant: i64) -> Result<Option<Actor>> {
        self.db()
            .query_row(
                "SELECT a.id, a.email, r.tenant, r.role FROM sessions s JOIN admins a ON a.id = s.admin JOIN roles r ON r.admin = a.id
                 WHERE s.token = ?1 AND s.expires > ?2 AND (?3 = 0 OR r.tenant = ?3) ORDER BY r.tenant LIMIT 1",
                params![sealed(token), now(), tenant],
                |row| Ok(Actor { admin: row.get(0)?, name: row.get(1)?, tenant: row.get(2)?, role: Role::parse(&row.get::<_, String>(3)?).unwrap_or(Role::Viewer) }),
            )
            .optional()
            .map_err(sql)
    }

    // API keys

    pub fn add_key(&self, tenant: i64, name: &str, role: &str) -> Result<(String, String)> {
        Role::parse(role).ok_or("Choose viewer, analyst or admin.")?;
        let (id, secret) = (new_secret()[..16].to_owned(), new_secret());
        self.run("INSERT INTO api_keys (id, tenant, name, secret, role) VALUES (?, ?, ?, ?, ?)", params![id, tenant, name.trim(), sealed(&secret), role])?;
        Ok((id, secret))
    }

    pub fn keys(&self, tenant: i64) -> Result<Vec<Value>> {
        self.rows("SELECT id, name, role, last_used FROM api_keys WHERE tenant = ? ORDER BY name", [tenant], &["id", "name", "role", "lastUsed"])
    }

    pub fn remove_key(&self, tenant: i64, id: &str) -> Result<()> {
        self.run("DELETE FROM api_keys WHERE tenant = ? AND id = ?", params![tenant, id]).map(drop)
    }

    /// `credentials` is `id:secret`.
    pub fn key(&self, credentials: &str) -> Result<Option<Actor>> {
        let Some((id, secret)) = credentials.split_once(':') else { return Ok(None) };
        let found = self
            .db()
            .query_row("SELECT tenant, name, role FROM api_keys WHERE id = ? AND secret = ?", params![id, sealed(secret)], |row| {
                Ok(Actor { admin: 0, name: format!("API key {}", row.get::<_, String>(1)?), tenant: row.get(0)?, role: Role::parse(&row.get::<_, String>(2)?).unwrap_or(Role::Viewer) })
            })
            .optional()
            .map_err(sql)?;
        if found.is_some() {
            self.run("UPDATE api_keys SET last_used = ? WHERE id = ?", params![now(), id])?;
        }
        Ok(found)
    }

    // Policies

    pub fn policies(&self, tenant: i64) -> Result<Vec<Value>> {
        self.rows("SELECT id, name, base, own, people FROM policies WHERE tenant = ? ORDER BY base DESC, id", [tenant], &["id", "name", "base", "*own", "*people"])
    }

    /// `own` holds only the parts this policy sets itself; the base policy supplies the others.
    pub fn save_policy(&self, tenant: i64, id: Option<i64>, name: &str, own: &Value, people: &Value) -> Result<i64> {
        if name.trim().is_empty() {
            return Err("Name the policy.".into());
        }
        merged(&self.base(tenant)?, own)?;
        match id {
            Some(id) => match self.run("UPDATE policies SET name = ?, own = ?, people = ? WHERE id = ? AND tenant = ?", params![name.trim(), own.to_string(), people.to_string(), id, tenant])? {
                1 => Ok(id),
                _ => Err("This policy no longer exists.".into()),
            },
            None => {
                let db = self.db();
                db.execute("INSERT INTO policies (tenant, name, own, people) VALUES (?, ?, ?, ?)", params![tenant, name.trim(), own.to_string(), people.to_string()]).map_err(sql)?;
                Ok(db.last_insert_rowid())
            }
        }
    }

    pub fn remove_policy(&self, tenant: i64, id: i64) -> Result<()> {
        match self.run("DELETE FROM policies WHERE tenant = ? AND id = ? AND base = 0", params![tenant, id])? {
            1 => Ok(()),
            _ => Err("The base policy cannot be deleted.".into()),
        }
    }

    fn base(&self, tenant: i64) -> Result<Value> {
        self.db().query_row("SELECT own FROM policies WHERE tenant = ? AND base = 1", [tenant], |row| row.get(0)).map(parsed).map_err(sql)
    }

    /// The policy for one person as the laptop gets it, and the name of the policy it came from.
    /// Naming a person beats naming a group; among groups, the policy made first wins.
    pub fn policy_for(&self, tenant: i64, user: &str) -> Result<(Policy, String)> {
        let short = user.rsplit('\\').next().unwrap_or(user);
        let person: Option<(String, String, String)> = self
            .db()
            .query_row(
                "SELECT email, login, groups FROM people WHERE tenant = ?1 AND (email = ?2 OR (login <> '' AND login IN (?2, ?3))) LIMIT 1",
                params![tenant, user, short],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(sql)?;
        let mut names = vec![user.to_owned(), short.to_owned()];
        let mut groups = Vec::new();
        if let Some((email, login, member)) = person {
            names.extend([email, login]);
            groups = parsed(member).as_array().into_iter().flatten().filter_map(|g| g.as_str().map(str::to_owned)).collect();
        }
        names.retain(|name| !name.is_empty());
        let policies = self.policies(tenant)?;
        let gives = |policy: &&Value, to: &[String]| policy["people"].as_array().into_iter().flatten().filter_map(Value::as_str).any(|who| to.iter().any(|name| name.eq_ignore_ascii_case(who.trim())));
        let own = policies.iter().find(|p| gives(p, &names)).or_else(|| policies.iter().find(|p| gives(p, &groups)));
        let base = self.base(tenant)?;
        let nothing = json!({});
        let policy = merged(&base, own.map_or(&nothing, |policy| &policy["own"]))?;
        names.extend(groups);
        Ok((policy.for_person(&names), own.and_then(|policy| policy["name"].as_str()).unwrap_or("Base policy").to_owned()))
    }

    // People

    /// Replaces everyone who came from the same source, so a person who left is removed.
    pub fn import_people(&self, tenant: i64, source: &str, people: &[Value]) -> Result<Value> {
        let mut db = self.db();
        let change = db.transaction().map_err(sql)?;
        let before = change.execute("DELETE FROM people WHERE tenant = ? AND source = ?", params![tenant, source]).map_err(sql)?;
        for person in people {
            let text = |key: &str| person[key].as_str().unwrap_or("").trim().to_owned();
            if !text("email").contains('@') {
                return Err(format!("'{}' is not an email address, so nobody was imported.", text("email")));
            }
            let groups = if person["groups"].is_array() { person["groups"].to_string() } else { "[]".into() };
            change
                .execute(
                    "INSERT INTO people (tenant, email, login, name, groups, source) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (tenant, email) DO UPDATE SET login = excluded.login, name = excluded.name, groups = excluded.groups, source = excluded.source",
                    params![tenant, text("email"), text("login"), text("name"), groups, source],
                )
                .map_err(sql)?;
        }
        change.commit().map_err(sql)?;
        Ok(json!({ "before": before, "now": people.len() }))
    }

    pub fn people(&self, tenant: i64) -> Result<Vec<Value>> {
        self.rows("SELECT email, login, name, groups, source FROM people WHERE tenant = ? ORDER BY email", [tenant], &["email", "login", "name", "*groups", "source"])
    }

    // Laptops

    pub fn enroll(&self, tenant: i64, name: &str, about: &Value) -> Result<(String, String)> {
        let (id, secret) = (new_secret()[..24].to_owned(), new_secret());
        self.run("INSERT INTO devices (id, tenant, secret, name, about, last_seen) VALUES (?, ?, ?, ?, ?, ?)", params![id, tenant, sealed(&secret), name, about.to_string(), now()])?;
        Ok((id, secret))
    }

    /// The company of the laptop with this secret, and whether an administrator turned it off.
    pub fn device(&self, credentials: &str) -> Result<Option<(String, i64)>> {
        let Some((id, secret)) = credentials.split_once(':') else { return Ok(None) };
        let tenant = self.db().query_row("SELECT tenant FROM devices WHERE id = ? AND secret = ?", params![id, sealed(secret)], |row| row.get(0)).optional().map_err(sql)?;
        Ok(tenant.map(|tenant| (id.to_owned(), tenant)))
    }

    pub fn device_seen(&self, id: &str, about: &Value, users: &Value) -> Result<bool> {
        self.run("UPDATE devices SET last_seen = ?, about = ?, users = ? WHERE id = ?", params![now(), about.to_string(), users.to_string(), id])?;
        self.db().query_row("SELECT disabled FROM devices WHERE id = ?", [id], |row| row.get(0)).map_err(sql)
    }

    pub fn devices(&self, tenant: i64) -> Result<Vec<Value>> {
        self.rows("SELECT id, name, about, users, last_seen, disabled FROM devices WHERE tenant = ? ORDER BY last_seen DESC", [tenant], &["id", "name", "*about", "*users", "lastSeen", "disabled"])
    }

    pub fn set_device(&self, tenant: i64, id: &str, disabled: bool) -> Result<()> {
        self.run("UPDATE devices SET disabled = ? WHERE tenant = ? AND id = ?", params![disabled, tenant, id]).map(drop)
    }

    pub fn remove_device(&self, tenant: i64, id: &str) -> Result<()> {
        self.run("DELETE FROM devices WHERE tenant = ? AND id = ?", params![tenant, id]).map(drop)
    }

    // What the laptops report

    pub fn add_reports(&self, tenant: i64, device: &str, events: &[Value], usage: &[Value]) -> Result<()> {
        let mut db = self.db();
        let change = db.transaction().map_err(sql)?;
        for event in events {
            let text = |key: &str| event[key].as_str().unwrap_or("").chars().take(2000).collect::<String>();
            // A laptop with a wrong clock must not hide its events in the future.
            let at = event["at"].as_i64().unwrap_or(0).min(now());
            change
                .execute(
                    "INSERT INTO events (tenant, device, at, user, app, place, process, file, action, detail, findings, summary) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    params![tenant, device, at, text("user"), text("app"), text("place"), text("process"), text("file"), text("action"), event["detail"].as_str(), event["findings"].to_string(), text("summary")],
                )
                .map_err(sql)?;
        }
        for row in usage {
            let number = |key: &str| row[key].as_i64().unwrap_or(0).max(0);
            change
                .execute(
                    "INSERT INTO usage (tenant, day, app, user, requests, sent, received) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET requests = requests + excluded.requests, sent = sent + excluded.sent, received = received + excluded.received",
                    params![tenant, now() / DAY, row["app"].as_str().unwrap_or(""), row["user"].as_str().unwrap_or(""), number("requests"), number("sent"), number("received")],
                )
                .map_err(sql)?;
        }
        change.commit().map_err(sql)
    }

    pub fn events(&self, tenant: i64, filter: &EventFilter) -> Result<Vec<Value>> {
        let mut query = "SELECT e.id, e.at, e.user, e.app, e.place, e.process, e.file, e.action, e.detail, e.findings, e.summary, COALESCE(d.name, e.device) FROM events e LEFT JOIN devices d ON d.id = e.device WHERE e.tenant = ?".to_owned();
        let mut values = vec![Sql::Integer(tenant)];
        for (column, value) in [("e.user", &filter.user), ("e.app", &filter.app), ("e.action", &filter.action)] {
            if !value.is_empty() {
                query += &format!(" AND {column} = ? COLLATE NOCASE");
                values.push(Sql::Text(value.clone()));
            }
        }
        if !filter.text.is_empty() {
            query += " AND instr(lower(e.user || ' ' || e.app || ' ' || e.place || ' ' || e.file || ' ' || e.process || ' ' || e.findings || ' ' || e.summary || ' ' || COALESCE(e.detail, '')), lower(?)) > 0";
            values.push(Sql::Text(filter.text.clone()));
        }
        for (condition, value) in [(" AND e.at >= ?", filter.since), (" AND e.at < ?", filter.until), (" AND e.id < ?", filter.before)] {
            if value > 0 {
                query += condition;
                values.push(Sql::Integer(value));
            }
        }
        if let Some(after) = filter.after {
            query += " AND e.id > ?";
            values.push(Sql::Integer(after));
        }
        query += if filter.after.is_some() { " ORDER BY e.id LIMIT ?" } else { " ORDER BY e.id DESC LIMIT ?" };
        values.push(Sql::Integer(filter.limit.clamp(1, 50_000)));
        self.rows(&query, params_from_iter(values), &["id", "at", "user", "app", "place", "process", "file", "action", "detail", "*findings", "summary", "device"])
    }

    /// Use over the last `days`, by app and person.
    pub fn usage(&self, tenant: i64, days: i64) -> Result<Vec<Value>> {
        self.rows(
            "SELECT app, user, SUM(requests), SUM(sent), SUM(received) FROM usage WHERE tenant = ? AND day > ? GROUP BY app, user ORDER BY 3 DESC",
            params![tenant, now() / DAY - days],
            &["app", "user", "requests", "sent", "received"],
        )
    }

    pub fn overview(&self, tenant: i64, days: i64) -> Result<Value> {
        let since = now() - days * DAY;
        let count = |column: &str| {
            self.rows(&format!("SELECT {column}, COUNT(*) FROM events WHERE tenant = ? AND at >= ? AND action NOT IN ('protected', 'found') GROUP BY 1 ORDER BY 2 DESC LIMIT 10"), params![tenant, since], &["name", "count"])
        };
        Ok(json!({
            "actions": count("action")?,
            "apps": count("app")?,
            "users": count("user")?,
            "days": self.rows("SELECT at / 86400000, action, COUNT(*) FROM events WHERE tenant = ? AND at >= ? GROUP BY 1, 2 ORDER BY 1", params![tenant, since], &["day", "action", "count"])?,
            "categories": self.rows("SELECT json_extract(f.value, '$.category'), COUNT(DISTINCT e.id) FROM events e, json_each(e.findings) f WHERE e.tenant = ? AND e.at >= ? AND e.action <> 'found' GROUP BY 1 ORDER BY 2 DESC", params![tenant, since], &["name", "count"])?,
            "devices": self.rows("SELECT COUNT(*), SUM(last_seen > ?2), SUM(disabled) FROM devices WHERE tenant = ?1", params![tenant, now() - DAY], &["all", "active", "disabled"])?[0],
        }))
    }

    // Files in cloud drives

    pub fn file(&self, tenant: i64, provider: &str, drive: &str, item: &str) -> Result<Option<Value>> {
        let query = format!("SELECT {FILE} FROM files WHERE tenant = ? AND provider = ? AND drive = ? AND item = ?");
        Ok(self.rows(&query, params![tenant, provider, drive, item], FILE_COLUMNS)?.pop())
    }

    pub fn keep_file(&self, tenant: i64, row: &Value) -> Result<()> {
        let text = |key: &str| row[key].as_str().unwrap_or("").to_owned();
        self.run(
            &format!("INSERT OR REPLACE INTO files (tenant, seen, {FILE}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"),
            params![tenant, now(), text("provider"), text("drive"), text("item"), text("owner"), text("name"), text("url"), text("changed"), text("sharing"), row["people"].to_string(), row["findings"].to_string(), row["problem"].as_str(), text("status"), row["comments"].to_string()],
        )
        .map(drop)
    }

    pub fn forget_file(&self, tenant: i64, provider: &str, drive: &str, item: &str) -> Result<()> {
        self.run("DELETE FROM files WHERE tenant = ? AND provider = ? AND drive = ? AND item = ?", params![tenant, provider, drive, item]).map(drop)
    }

    pub fn forget_files_before(&self, tenant: i64, provider: &str, drive: &str, seen: i64) -> Result<()> {
        self.run("DELETE FROM files WHERE tenant = ? AND provider = ? AND drive = ? AND seen < ?", params![tenant, provider, drive, seen]).map(drop)
    }

    /// Files worth a look: private data inside, or open to people outside the company.
    pub fn risky_files(&self, tenant: i64, sharing: &str, status: &str, text: &str) -> Result<Vec<Value>> {
        let query = format!(
            "SELECT {FILE} FROM files WHERE tenant = ?1 AND (findings <> '[]' OR sharing IN ('external', 'public')) AND (?2 = '' OR sharing = ?2) AND (?3 = '' OR status = ?3)
             AND (?4 = '' OR instr(lower(name || ' ' || owner || ' ' || findings || ' ' || people), lower(?4)) > 0)
             ORDER BY findings = '[]', sharing = 'public' DESC, sharing = 'external' DESC, seen DESC LIMIT 1000"
        );
        self.rows(&query, params![tenant, sharing, status, text], FILE_COLUMNS)
    }

    // Protected files and lists: fingerprints only, never the text

    pub fn protected(&self, tenant: i64) -> Result<Vec<Value>> {
        self.rows("SELECT id, kind, name, origin, place, changed, at, who, count, problem FROM protected WHERE tenant = ? ORDER BY problem IS NULL, at DESC, id DESC", [tenant], &["id", "kind", "name", "origin", "place", "changed", "at", "who", "count", "problem"])
    }

    /// Everything that can be compared with, for the laptops.
    pub fn prints(&self, tenant: i64) -> Result<Vec<(Item, Vec<u8>)>> {
        let db = self.db();
        let mut statement = db.prepare("SELECT id, kind, name, origin, count, need, body FROM protected WHERE tenant = ? AND count > 0 ORDER BY id").map_err(sql)?;
        let rows = statement.query_map([tenant], |row| {
            let kind = Kind::parse(&row.get::<_, String>(1)?).unwrap_or(Kind::File);
            Ok((Item { id: row.get(0)?, kind, name: row.get(2)?, origin: row.get(3)?, count: row.get(4)?, need: row.get(5)? }, row.get(6)?))
        });
        rows.map_err(sql)?.collect::<rusqlite::Result<_>>().map_err(sql)
    }

    /// Adds an item, or replaces what was known about the same place. An empty body says why with `problem`.
    pub fn protect(&self, tenant: i64, item: &Item, place: &str, changed: &str, who: &str, problem: Option<&str>, body: &[u8]) -> Result<()> {
        let db = self.db();
        let used: i64 = db.query_row("SELECT COALESCE(SUM(count), 0) FROM protected WHERE tenant = ? AND place <> ?", params![tenant, place], |row| row.get(0)).map_err(sql)?;
        if used as usize + item.count > LIMIT {
            return Err("There is no room for more protected data. Remove files or lists that are no longer secret.".into());
        }
        db.execute(
            "INSERT INTO protected (tenant, kind, name, origin, place, changed, at, who, count, need, problem, body) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT (tenant, place) DO UPDATE SET kind = excluded.kind, name = excluded.name, origin = excluded.origin, changed = excluded.changed, at = excluded.at, who = excluded.who, count = excluded.count, need = excluded.need, problem = excluded.problem, body = excluded.body",
            params![tenant, json!(item.kind).as_str(), item.name, item.origin, place, changed, now(), who, item.count, item.need, problem, body],
        )
        .map(drop)
        .map_err(sql)
    }

    /// Changes whether a file is secret or harmless wording. Lists stay lists.
    pub fn set_protected(&self, tenant: i64, id: i64, kind: Kind) -> Result<bool> {
        self.run("UPDATE protected SET kind = ? WHERE tenant = ? AND id = ? AND kind <> 'records'", params![json!(kind).as_str(), tenant, id]).map(|changed| changed > 0)
    }

    pub fn unprotect(&self, tenant: i64, id: i64) -> Result<()> {
        self.run("DELETE FROM protected WHERE tenant = ? AND id = ?", params![tenant, id]).map(drop)
    }

    /// Forgets what came from a folder or site that is no longer a source.
    pub fn unprotect_origin(&self, tenant: i64, origin: &str) -> Result<()> {
        self.run("DELETE FROM protected WHERE tenant = ? AND origin = ?", params![tenant, origin]).map(drop)
    }

    pub fn cursor(&self, tenant: i64, drive: &str) -> Result<Option<String>> {
        self.db().query_row("SELECT place FROM cursors WHERE tenant = ? AND drive = ?", params![tenant, drive], |row| row.get(0)).optional().map_err(sql)
    }

    pub fn keep_cursor(&self, tenant: i64, drive: &str, place: &str) -> Result<()> {
        self.run("INSERT OR REPLACE INTO cursors (tenant, drive, place) VALUES (?, ?, ?)", params![tenant, drive, place]).map(drop)
    }

    /// After a rule changes, every file is read again.
    pub fn forget_places(&self, tenant: i64) -> Result<()> {
        self.run("DELETE FROM cursors WHERE tenant = ?", [tenant])?;
        self.run("UPDATE files SET changed = '' WHERE tenant = ?", [tenant]).map(drop)
    }

    /// The site lists that some company's rules name.
    pub fn site_lists(&self) -> Result<Vec<String>> {
        let rows = self.rows("SELECT DISTINCT substr(json_extract(r.value, '$.site'), 10) FROM policies p, json_each(p.own, '$.siteRules') r WHERE json_extract(r.value, '$.site') LIKE 'category:%'", [], &["id"])?;
        let ruled = rows.iter().filter_map(|row| row["id"].as_str()).filter(|id| crate::categories::known(id) && *id != "ai");
        // Every laptop checks the AI services on this list, rule or no rule.
        Ok(["ai"].into_iter().chain(ruled).map(str::to_owned).collect())
    }

    pub fn purge(&self, tenant: i64, days: i64) -> Result<()> {
        self.run("DELETE FROM events WHERE tenant = ? AND at < ?", params![tenant, now() - days * DAY])?;
        self.run("DELETE FROM usage WHERE tenant = ? AND day < ?", params![tenant, now() / DAY - days])?;
        self.run("DELETE FROM log WHERE tenant = ? AND at < ?", params![tenant, now() - days.max(365) * DAY]).map(drop)
    }

    // What administrators did

    pub fn note(&self, tenant: i64, actor: &str, area: &str, action: &str) -> Result<()> {
        self.run("INSERT INTO log (tenant, at, actor, area, action) VALUES (?, ?, ?, ?, ?)", params![tenant, now(), actor, area, action]).map(drop)
    }

    pub fn notes(&self, tenant: i64, text: &str, before: i64) -> Result<Vec<Value>> {
        self.rows(
            "SELECT id, at, actor, area, action FROM log WHERE tenant = ?1 AND (?2 = '' OR instr(lower(actor || ' ' || area || ' ' || action), lower(?2)) > 0) AND (?3 = 0 OR id < ?3) ORDER BY id DESC LIMIT 200",
            params![tenant, text, before],
            &["id", "at", "actor", "area", "action"],
        )
    }
}

fn accepted_password(password: &str) -> Result<String> {
    if password.chars().count() < 12 {
        return Err("Use a password of at least 12 characters.".into());
    }
    Ok(hash_password(password))
}

/// The base policy with the parts a custom policy sets itself.
fn merged(base: &Value, own: &Value) -> Result<Policy> {
    let mut whole = base.clone();
    for (key, value) in own.as_object().ok_or("A policy must be an object.")? {
        whole[key] = value.clone();
    }
    let policy: Policy = serde_json::from_value(whole).map_err(|e| format!("The policy is invalid: {e}"))?;
    policy.validate()?;
    Ok(policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::Mode;

    fn company() -> (Store, i64) {
        let store = Store::memory();
        let admin = store.add_first_admin("it@acme.in", "correct horse battery").unwrap();
        let tenant = store.add_tenant("Acme", admin).unwrap();
        (store, tenant)
    }

    #[test]
    fn signs_in_only_with_the_password_and_keeps_companies_apart() {
        let (store, tenant) = company();
        assert!(store.add_first_admin("evil@x.in", "another long password").is_err());
        assert!(store.sign_in("it@acme.in", "wrong password!").unwrap().is_none());
        assert!(store.sign_in("nobody@acme.in", "").unwrap().is_none());
        let (token, admin) = store.sign_in("IT@acme.in", "correct horse battery").unwrap().unwrap();
        assert_eq!(store.session(&token, 0).unwrap().unwrap().tenant, tenant);
        let code = store.invite(tenant, "soc@acme.in", "analyst").unwrap().unwrap();
        store.accept_invite(&code, "a different password").unwrap();
        assert!(store.accept_invite(&code, "a different password").is_err());
        let other = store.add_tenant("Other", admin).unwrap();
        let (soc, _) = store.sign_in("soc@acme.in", "a different password").unwrap().unwrap();
        assert_eq!(store.session(&soc, tenant).unwrap().unwrap().role, Role::Analyst);
        assert!(store.session(&soc, other).unwrap().is_none());
        let (id, secret) = store.add_key(tenant, "script", "viewer").unwrap();
        assert_eq!(store.key(&format!("{id}:{secret}")).unwrap().unwrap().role, Role::Viewer);
        assert!(store.key(&format!("{id}:guess")).unwrap().is_none());
    }

    #[test]
    fn gives_each_person_the_right_policy() {
        let (store, tenant) = company();
        let base = store.policies(tenant).unwrap()[0]["id"].as_i64();
        store.save_policy(tenant, base, "Base policy", &json!({ "organization": "Acme", "modes": { "email": "warn" }, "terms": ["Falcon"], "exceptions": [{ "who": ["Legal"], "mode": "monitor" }] }), &json!([])).unwrap();
        store.save_policy(tenant, None, "Sales", &json!({ "modes": { "phone": "off" } }), &json!(["Sales"])).unwrap();
        store.save_policy(tenant, None, "Ravi", &json!({ "modes": {} }), &json!(["ravi@acme.in"])).unwrap();
        assert!(store.save_policy(tenant, None, "Bad", &json!({ "modes": { "email": "maybe" } }), &json!([])).is_err());
        let people = [
            json!({ "email": "asha@acme.in", "login": "asha", "groups": ["Sales", "Legal"] }),
            json!({ "email": "ravi@acme.in", "login": "ravi", "groups": ["Sales"] }),
        ];
        store.import_people(tenant, "csv", &people).unwrap();
        let (asha, from) = store.policy_for(tenant, r"ACME\Asha").unwrap();
        assert_eq!((from.as_str(), asha.mode("phone"), asha.mode("email")), ("Sales", Mode::Off, Mode::Monitor));
        assert_eq!(asha.terms, ["Falcon"], "inherited");
        assert_eq!(store.policy_for(tenant, "ravi").unwrap().1, "Ravi");
        let (guest, from) = store.policy_for(tenant, "guest").unwrap();
        assert_eq!((from.as_str(), guest.mode("email")), ("Base policy", Mode::Warn));
        store.import_people(tenant, "csv", &people[..1]).unwrap();
        assert_eq!(store.people(tenant).unwrap().len(), 1);
    }

    #[test]
    fn finds_events_and_adds_up_use() {
        let (store, tenant) = company();
        let (device, secret) = store.enroll(tenant, "LAPTOP-1", &json!({})).unwrap();
        assert_eq!(store.device(&format!("{device}:{secret}")).unwrap(), Some((device.clone(), tenant)));
        let event = |user: &str, action: &str| json!({ "at": now(), "user": user, "app": "ChatGPT", "action": action, "findings": [{ "category": "email", "label": "Email address" }] });
        store.add_reports(tenant, &device, &[event("asha", "blocked"), event("ravi", "monitored")], &[json!({ "app": "chatgpt", "user": "asha", "requests": 3, "sent": 10 })]).unwrap();
        store.add_reports(tenant, &device, &[], &[json!({ "app": "chatgpt", "user": "asha", "requests": 2, "sent": 5 })]).unwrap();
        let find = |filter: EventFilter| store.events(tenant, &filter).unwrap().len();
        assert_eq!(find(EventFilter { limit: 9, ..Default::default() }), 2);
        assert_eq!(find(EventFilter { limit: 9, action: "blocked".into(), text: "EMAIL".into(), ..Default::default() }), 1);
        assert_eq!(find(EventFilter { limit: 9, after: Some(1), ..Default::default() }), 1);
        let usage = store.usage(tenant, 7).unwrap();
        assert_eq!((&usage[0]["requests"], &usage[0]["sent"]), (&json!(5), &json!(15)));
        let overview = store.overview(tenant, 7).unwrap();
        assert_eq!(overview["categories"][0], json!({ "name": "email", "count": 2 }));
        assert_eq!(overview["devices"]["active"], 1);
    }
}
