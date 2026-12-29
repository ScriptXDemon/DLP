use regex::Regex;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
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
];

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct Policy {
    pub organization: String,
    /// Categories that are not checked. Everything else is blocked.
    pub disabled_categories: BTreeSet<String>,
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
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            organization: String::new(),
            disabled_categories: BTreeSet::new(),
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
        }
    }
}

impl Policy {
    pub fn validate(&self) -> Result<(), String> {
        for id in &self.disabled_categories {
            if !CATEGORIES.iter().any(|(known, _)| known == id) {
                return Err(format!("Unknown category '{id}'."));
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
            if !is_local_url(&self.ai.url) {
                return Err("The checking model must run on this computer or a private network address.".into());
            }
        }
        Ok(())
    }

    pub fn enabled(&self, category: &str) -> bool {
        !self.disabled_categories.contains(category)
    }
}

/// The checking model sees raw data, so only a loopback or private literal address is accepted.
fn is_local_url(url: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(url) else { return false };
    if !matches!(url.scheme(), "http" | "https") {
        return false;
    }
    let host = url.host_str().unwrap_or("").trim_matches(['[', ']']);
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => ip.is_loopback() || ip.is_private(),
        Ok(IpAddr::V6(ip)) => ip.is_loopback() || ip.is_unique_local(),
        Err(_) => host == "localhost",
    }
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
        let policy: Policy = serde_json::from_str(raw.trim_start_matches('\u{feff}'))
            .map_err(|e| format!("Policy {} is invalid: {e}", self.path.display()))?;
        policy.validate()?;
        Ok(policy)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checking_model_must_be_local() {
        assert!(is_local_url("http://127.0.0.1:8090/v1"));
        assert!(is_local_url("http://192.168.1.5:8090/v1"));
        assert!(!is_local_url("https://api.openai.com/v1"));
        assert!(!is_local_url("http://127.0.0.1.evil.com/v1"));
        assert!(!is_local_url("http://8.8.8.8/v1"));
    }
}
