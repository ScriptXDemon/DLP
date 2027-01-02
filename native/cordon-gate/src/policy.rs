use crate::sites::{Accounts, SERVICES};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::IpAddr,
    path::{Path, PathBuf},
};

pub const CATEGORIES: &[(&str, &str)] = &[
    ("credential", "Passwords, API keys and tokens"),
    ("payment_card", "Payment card numbers"),
    ("bank_account", "Bank accounts, IBAN and IFSC"),
    ("government_id", "Government and tax IDs"),
    ("phone", "Phone numbers"),
    ("email", "Email addresses"),
    ("financial", "Company financial figures"),
    ("internal_system", "Internal hosts, addresses and shares"),
    ("personal", "Personal, HR and health details"),
    ("business_secret", "Unreleased plans, deals and customer data"),
    ("confidential_marking", "Documents marked confidential"),
    ("company_term", "Your blocked terms and patterns"),
    ("protected_data", "Copies of protected company files and records"),
    ("unreadable", "Files and text that cannot be checked"),
];

/// What happens to a finding, from the mildest to the strictest.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Off,
    /// Sent and recorded.
    Monitor,
    /// A `Warn` finding the person chose to send. Never set in a policy.
    Approved,
    /// Held until the person approves it.
    Warn,
    #[default]
    Block,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct Policy {
    pub organization: String,
    /// Anything not listed is blocked.
    pub modes: BTreeMap<String, Mode>,
    /// People and groups who work under another mode.
    pub exceptions: Vec<Exception>,
    /// Sites that may receive private data: `host`, `*.host` or `host/path`.
    pub trusted_sites: Vec<String>,
    /// Which company accounts each service accepts, by service. See `sites::SERVICES`.
    pub accounts: Accounts,
    /// Sites whose connections are never opened, such as apps that refuse any other certificate.
    pub bypass_sites: Vec<String>,
    /// Programs whose connections are never opened, such as `backup.exe` or its full path.
    pub bypass_apps: Vec<String>,
    /// Whole sites to warn about or block. The first match wins.
    pub site_rules: Vec<SiteRule>,
    /// The company's own site categories, by name.
    pub categories: BTreeMap<String, Vec<String>>,
    /// Files from opened sites go through the computer's antivirus.
    pub malware_scan: bool,
    /// Open every site, so files from anywhere are checked. Bypassed sites stay closed.
    pub inspect_all: bool,
    /// AI websites and AI programs outside the Cordon app. Off checks what they send, like any site.
    pub other_ai: Mode,
    /// Programs that go around the agent get no web connection.
    pub block_direct: bool,
    /// SHA-256 of the `cordon-gate.exe` of further app versions that may use AI. The agent's own always may.
    pub app_versions: Vec<String>,
    pub block_page: BlockPage,
    /// Findings are recorded without a name, and use is not counted.
    pub anonymize: bool,
    /// Company words that must never leave: project names, customers, product codes.
    pub terms: Vec<String>,
    pub patterns: Vec<CustomPattern>,
    /// Exact values, or `@domain` for a whole mail domain, that are safe to send.
    pub allowed: Vec<String>,
    pub ai: AiPolicy,
    /// AI service hosts to inspect in addition to the built-in list.
    pub extra_hosts: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Exception {
    /// `user`, `DOMAIN\user`, an email address or a group name.
    pub who: Vec<String>,
    /// Replaces the mode of every category that is not off.
    pub mode: Mode,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CustomPattern {
    pub name: String,
    pub regex: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct AiPolicy {
    pub enabled: bool,
    /// OpenAI-compatible base URL, e.g. `http://127.0.0.1:8090/v1`.
    pub url: String,
    pub model: String,
    /// Plain-language company rules added to the model's instructions.
    pub instructions: String,
    /// The model can look at pictures, so scans and photos go to it as they are.
    pub vision: bool,
    /// Sent as a bearer token, for a model server that serves the whole company.
    pub key: String,
    /// Lets the model read only the telling parts of a text too long to read in full, instead of refusing it.
    /// Written only when on, since laptops with an older agent refuse a policy with a word they do not know.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub sample_long: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            organization: String::new(),
            modes: BTreeMap::new(),
            exceptions: Vec::new(),
            trusted_sites: Vec::new(),
            accounts: Accounts::new(),
            bypass_sites: Vec::new(),
            bypass_apps: Vec::new(),
            site_rules: Vec::new(),
            categories: BTreeMap::new(),
            malware_scan: false,
            inspect_all: false,
            other_ai: Mode::Off,
            block_direct: false,
            app_versions: Vec::new(),
            block_page: BlockPage::default(),
            anonymize: false,
            terms: Vec::new(),
            patterns: Vec::new(),
            allowed: Vec::new(),
            ai: AiPolicy::default(),
            extra_hosts: Vec::new(),
        }
    }
}

impl Default for AiPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            url: "http://127.0.0.1:11434/v1".into(),
            model: String::new(),
            instructions: String::new(),
            vision: false,
            key: String::new(),
            sample_long: false,
        }
    }
}

impl Policy {
    pub fn validate(&self) -> Result<(), String> {
        for id in self.modes.keys() {
            if !CATEGORIES.iter().any(|(known, _)| known == id) {
                return Err(format!("Unknown category '{id}'."));
            }
        }
        if let Some(id) = self.accounts.keys().find(|id| !SERVICES.iter().any(|service| service.id == id.as_str())) {
            return Err(format!("Unknown service '{id}'."));
        }
        let modes = self.modes.values().chain(self.exceptions.iter().map(|e| &e.mode)).chain(self.site_rules.iter().map(|r| &r.mode));
        if modes.into_iter().any(|mode| *mode == Mode::Approved) {
            return Err("Choose block, warn, monitor or off.".into());
        }
        if !matches!(self.other_ai, Mode::Off | Mode::Monitor | Mode::Block) {
            return Err("AI outside Cordon can be blocked, monitored or off.".into());
        }
        for rule in &self.site_rules {
            if let Some(id) = rule.site.strip_prefix("category:")
                && !self.categories.contains_key(id)
                && !crate::categories::known(id)
            {
                return Err(format!("Unknown site category '{id}'."));
            }
        }
        for pattern in &self.patterns {
            let regex = Regex::new(&pattern.regex)
                .map_err(|_| format!("Pattern '{}' is not a valid regular expression.", pattern.name))?;
            if regex.is_match("") {
                return Err(format!("Pattern '{}' matches empty text.", pattern.name));
            }
        }
        if self.ai.enabled {
            if self.ai.model.trim().is_empty() {
                return Err("Choose a local model name.".into());
            }
            if !is_company_url(&self.ai.url) {
                return Err("The checking model must run on this computer or a private network address.".into());
            }
        }
        Ok(())
    }

    pub fn enabled(&self, category: &str) -> bool {
        self.mode(category) != Mode::Off
    }

    pub fn mode(&self, category: &str) -> Mode {
        self.modes.get(category).copied().unwrap_or_default()
    }

    /// The policy as it applies to one person. `names` holds their user names and groups; the
    /// first exception that names them wins.
    pub fn for_person(&self, names: &[String]) -> Self {
        let mut own = self.clone();
        own.exceptions.clear();
        let named = |e: &&Exception| e.who.iter().any(|who| names.iter().any(|name| name.eq_ignore_ascii_case(who.trim())));
        if let Some(exception) = self.exceptions.iter().find(named) {
            for (category, _) in CATEGORIES.iter().filter(|(category, _)| self.enabled(category)) {
                own.modes.insert((*category).into(), exception.mode);
            }
        }
        own
    }

    pub fn site_rule(&self, host: &str, path: &str) -> Option<&SiteRule> {
        self.site_rules.iter().find(|rule| self.covers(rule, host, |site| site_matches(site, host, path)))
    }

    /// The first rule that could apply to a host, before its path is known.
    pub fn host_rule(&self, host: &str) -> Option<&SiteRule> {
        self.site_rules.iter().find(|rule| self.covers(rule, host, |site| site_matches(site.split('/').next().unwrap_or(""), host, "")))
    }

    fn covers(&self, rule: &SiteRule, host: &str, matches: impl Fn(&str) -> bool) -> bool {
        match rule.site.strip_prefix("category:") {
            Some(id) => match self.categories.get(id) {
                Some(own) => own.iter().any(|site| matches(site)),
                None => crate::categories::lists(id, host),
            },
            None => matches(&rule.site),
        }
    }

    pub fn trusts(&self, host: &str, path: &str) -> bool {
        self.trusted_sites.iter().any(|site| site_matches(site, host, path))
    }
}

/// The company's own words on the pages people see.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct BlockPage {
    pub heading: String,
    pub message: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SiteRule {
    /// `host`, `*.host`, `host/path` or `category:<id>`.
    pub site: String,
    /// `off` allows it, which carves a site out of a blocked category below.
    pub mode: Mode,
}

/// Whether `host` and `path` fall under a site written as `host`, `*.host` or `host/path`.
pub fn site_matches(site: &str, host: &str, path: &str) -> bool {
    let site = site.trim();
    let site = site.split_once("://").map_or(site, |(_, rest)| rest);
    let (site_host, site_path) = site.split_once('/').unwrap_or((site, ""));
    if site_host.is_empty() {
        return false;
    }
    let (host, site_host) = (host.trim_end_matches('.').to_ascii_lowercase(), site_host.to_ascii_lowercase());
    let host_matches = match site_host.strip_prefix("*.") {
        Some(parent) => host.strip_suffix(parent).is_some_and(|rest| rest.ends_with('.')),
        None => host == site_host,
    };
    let site_path = site_path.trim_end_matches('/');
    let path = path.trim_start_matches('/');
    host_matches && (site_path.is_empty() || path.strip_prefix(site_path).is_some_and(|rest| rest.is_empty() || rest.starts_with(['/', '?'])))
}

/// The signed-in Windows account, from the system rather than the environment, which a person can edit.
#[cfg(windows)]
pub fn current_user() -> Vec<String> {
    use windows::{Win32::System::WindowsProgramming::GetUserNameW, core::PWSTR};
    let mut name = [0u16; 257];
    let mut length = name.len() as u32;
    // SAFETY: the buffer outlives the call and `length` is its size.
    if unsafe { GetUserNameW(Some(PWSTR(name.as_mut_ptr())), &mut length) }.is_err() {
        return Vec::new();
    }
    let user = String::from_utf16_lossy(&name[..(length as usize).saturating_sub(1)]);
    let domain = std::env::var("USERDOMAIN").map(|domain| format!("{domain}\\{user}"));
    std::iter::once(user).chain(domain).collect()
}

#[cfg(not(windows))]
pub fn current_user() -> Vec<String> {
    std::env::var("USER").into_iter().collect()
}

pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local(),
    }
}

/// The host of a web address, as an IP address when it is written as one.
fn host_of(url: &str) -> Option<Result<IpAddr, String>> {
    let url = reqwest::Url::parse(url).ok().filter(|url| matches!(url.scheme(), "http" | "https"))?;
    let host = url.host_str()?.trim_matches(['[', ']']);
    Some(host.parse().map_err(|_| host.to_owned()))
}

pub fn is_local_url(url: &str) -> bool {
    match host_of(url) {
        Some(Ok(ip)) => is_private_ip(ip),
        Some(Err(name)) => name == "localhost",
        None => false,
    }
}

/// The checking model sees raw data. A name is accepted here because the client that connects
/// (`ai::local_client`) refuses it when it leads to a public address. Commas separate servers.
pub fn is_company_url(urls: &str) -> bool {
    urls.split(',').all(|url| host_of(url.trim()).is_some_and(|host| host.map_or(true, is_private_ip)))
}

pub struct PolicyFile {
    pub path: PathBuf,
    pub managed: bool,
}

impl PolicyFile {
    /// A policy an administrator deployed machine-wide wins and cannot be edited from the app.
    pub fn locate(data_dir: &Path) -> Self {
        let machine = std::env::var_os("ProgramData")
            .map(|root| PathBuf::from(root).join("Cordon").join("policy.json"))
            .filter(|path| path.exists());
        match machine {
            Some(path) => Self { path, managed: true },
            None => Self { path: data_dir.join("policy.json"), managed: false },
        }
    }

    pub fn load(&self) -> Result<Policy, String> {
        if !self.path.exists() {
            return Ok(Policy::default());
        }
        let raw = std::fs::read_to_string(&self.path).map_err(|e| format!("Cannot read the policy: {e}"))?;
        read(&raw).map_err(|e| format!("Policy {} is invalid: {e}", self.path.display()))
    }

    pub fn save(&self, policy: &Policy) -> Result<(), String> {
        if self.managed {
            return Err("Your organization manages this policy.".into());
        }
        policy.validate()?;
        let pending = self.path.with_extension("json.part");
        let body = serde_json::to_string_pretty(policy).map_err(|e| e.to_string())?;
        std::fs::write(&pending, body)
            .and_then(|()| std::fs::rename(&pending, &self.path))
            .map_err(|e| format!("Cannot save the policy: {e}"))
    }
}

fn read(raw: &str) -> Result<Policy, String> {
    let mut raw: serde_json::Value = serde_json::from_str(raw.trim_start_matches('\u{feff}')).map_err(|e| e.to_string())?;
    // Version 0.1.18 and older knew only on and off.
    if let Some(serde_json::Value::Array(off)) = raw.as_object_mut().and_then(|policy| policy.remove("disabledCategories")) {
        for category in off.iter().filter_map(serde_json::Value::as_str) {
            raw["modes"][category] = "off".into();
        }
    }
    let policy: Policy = serde_json::from_value(raw).map_err(|e| e.to_string())?;
    policy.validate()?;
    Ok(policy)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_policy_of_an_older_version() {
        let policy = read(r#"{"organization":"Acme","disabledCategories":["phone"],"terms":["Falcon"]}"#).unwrap();
        assert_eq!((policy.mode("phone"), policy.mode("email")), (Mode::Off, Mode::Block));
        assert!(read(r#"{"surprise":1}"#).is_err());
    }

    #[test]
    fn exceptions_change_only_the_people_they_name() {
        let policy: Policy = serde_json::from_str(
            r#"{"modes":{"email":"off","phone":"warn"},"exceptions":[{"who":["Marketing"],"mode":"monitor"}]}"#,
        )
        .unwrap();
        let mode = |names: &[&str], category| policy.for_person(&names.iter().map(|n| n.to_string()).collect::<Vec<_>>()).mode(category);
        assert_eq!(mode(&["asha", "marketing"], "payment_card"), Mode::Monitor);
        assert_eq!(mode(&["asha", "marketing"], "email"), Mode::Off);
        assert_eq!(mode(&["ravi"], "phone"), Mode::Warn);
        assert_eq!(mode(&["ravi"], "payment_card"), Mode::Block);
    }

    #[test]
    fn trusted_sites_match_hosts_and_paths() {
        assert!(site_matches("https://example.com/upload", "example.com", "/upload/a?b"));
        assert!(!site_matches("example.com/upload", "example.com", "/uploads"));
        assert!(site_matches("*.example.com", "a.b.example.com", "/"));
        assert!(!site_matches("*.example.com", "evilexample.com", "/"));
        assert!(!site_matches("example.com", "example.com.evil.net", "/"));
    }

    #[test]
    fn checking_model_must_be_local() {
        assert!(is_local_url("http://127.0.0.1:8090/v1"));
        assert!(is_local_url("http://192.168.1.5:8090/v1"));
        assert!(!is_local_url("https://api.openai.com/v1"));
        assert!(!is_local_url("http://127.0.0.1.evil.com/v1"));
        assert!(!is_local_url("http://8.8.8.8/v1"));
        assert!(is_company_url("https://models.acme.internal/v1") && is_company_url("http://10.0.0.4/v1"));
        assert!(!is_company_url("http://8.8.8.8/v1") && !is_company_url("ftp://models.acme.internal"));
        assert!(is_company_url("http://10.0.0.4/v1, http://10.0.0.5/v1"));
        assert!(!is_company_url("http://10.0.0.4/v1, http://8.8.8.8/v1") && !is_company_url("http://10.0.0.4/v1,"));
    }
}
