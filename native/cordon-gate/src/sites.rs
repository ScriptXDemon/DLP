//! The sites the agent knows: what they are, and how each limits people to company accounts.
use crate::policy::site_matches;
use hudsucker::hyper::{HeaderMap, header::HeaderName, http::HeaderValue};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    /// Prompts and files are checked.
    Ai,
    /// Uploads are checked.
    Files,
    /// Only counted, for the cloud app report.
    Cloud,
}

pub struct App {
    pub id: &'static str,
    pub name: &'static str,
    pub kind: Kind,
    /// `host`, `*.host` or `host/path`.
    hosts: &'static [&'static str],
}

const fn app(id: &'static str, name: &'static str, kind: Kind, hosts: &'static [&'static str]) -> App {
    App { id, name, kind, hosts }
}

/// The first match wins, so an upload host shared by several sites belongs to the more specific one.
pub const APPS: &[App] = &[
    app("chatgpt", "ChatGPT", Kind::Ai, &["chatgpt.com", "*.chatgpt.com", "chat.openai.com", "*.oaiusercontent.com", "api.openai.com", "*.api.openai.com", "sora.com"]),
    app("claude", "Claude", Kind::Ai, &["claude.ai", "*.claude.ai", "claude.com", "*.claude.com", "api.anthropic.com", "mcp-proxy.anthropic.com", "*.claudeusercontent.com"]),
    app("gemini", "Gemini", Kind::Ai, &["gemini.google.com", "geminiweb-pa.clients6.google.com", "push.clients6.google.com", "content-push.googleapis.com", "generativelanguage.googleapis.com", "aistudio.google.com", "alkalimakersuite-pa.clients6.google.com", "cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com", "antigravity.google"]),
    app("notebooklm", "NotebookLM", Kind::Ai, &["notebooklm.google.com"]),
    app("copilot", "Microsoft Copilot", Kind::Ai, &["copilot.com", "*.copilot.com", "copilot.microsoft.com", "*.copilot.microsoft.com", "m365.cloud.microsoft", "copilot.cloud.microsoft", "substrate.office.com", "*.githubcopilot.com", "copilot-proxy.githubusercontent.com"]),
    app("perplexity", "Perplexity", Kind::Ai, &["perplexity.ai", "*.perplexity.ai", "ppl-ai-file-upload.s3.amazonaws.com"]),
    app("grok", "Grok", Kind::Ai, &["grok.com", "*.grok.com", "api.x.ai", "x.com/i/api/2/grok", "grok.x.com"]),
    app("abacus", "Abacus AI", Kind::Ai, &["abacus.ai", "*.abacus.ai"]),
    app("deepseek", "DeepSeek", Kind::Ai, &["chat.deepseek.com", "api.deepseek.com"]),
    app("mistral", "Mistral", Kind::Ai, &["chat.mistral.ai", "api.mistral.ai"]),
    app("meta-ai", "Meta AI", Kind::Ai, &["meta.ai", "*.meta.ai"]),
    app("cursor", "Cursor", Kind::Ai, &["*.cursor.sh", "*.cursor.com"]),
    app("windsurf", "Windsurf", Kind::Ai, &["windsurf.com", "*.windsurf.com", "*.codeium.com", "*.devin.ai"]),
    app("ollama", "Ollama cloud", Kind::Ai, &["ollama.com/api", "ollama.com/v1"]),
    app("poe", "Poe", Kind::Ai, &["poe.com", "*.poe.com"]),
    app("huggingface", "Hugging Face", Kind::Ai, &["huggingface.co", "router.huggingface.co", "api-inference.huggingface.co"]),
    app("duck", "Duck.ai", Kind::Ai, &["duck.ai", "*.duck.ai", "duckduckgo.com/duckchat"]),
    app("qwen", "Qwen", Kind::Ai, &["qwen.ai", "*.qwen.ai"]),
    app("kimi", "Kimi", Kind::Ai, &["kimi.com", "*.kimi.com", "kimi.ai", "*.kimi.ai"]),
    app("zai", "Z.ai", Kind::Ai, &["z.ai", "*.z.ai"]),
    app("manus", "Manus", Kind::Ai, &["manus.im", "*.manus.im"]),
    app("genspark", "Genspark", Kind::Ai, &["genspark.ai", "*.genspark.ai"]),
    app("character", "Character.AI", Kind::Ai, &["character.ai", "*.character.ai"]),
    app("you", "You.com", Kind::Ai, &["you.com", "*.you.com"]),
    app("lmarena", "LMArena", Kind::Ai, &["lmarena.ai", "*.lmarena.ai"]),
    app("docker-ai", "Docker AI", Kind::Ai, &["ai-backend-service.docker.com"]),
    app("openrouter", "OpenRouter", Kind::Ai, &["openrouter.ai", "*.openrouter.ai"]),
    app("google-drive", "Google Drive", Kind::Files, &["drive.google.com", "docs.google.com", "clients6.google.com/upload", "*.clients6.google.com/upload", "www.googleapis.com/upload/drive", "content.googleapis.com/upload", "drivefrontend-pa.clients6.google.com"]),
    app("onedrive", "OneDrive and SharePoint", Kind::Files, &["onedrive.live.com", "api.onedrive.com", "*.sharepoint.com", "*.1drv.com", "*.1drv.ms", "*.files.1drv.com", "my.microsoftpersonalcontent.com", "*.svc.ms", "graph.microsoft.com"]),
    app("box", "Box", Kind::Files, &["box.com", "*.box.com", "*.boxcloud.com"]),
    app("dropbox", "Dropbox", Kind::Files, &["dropbox.com", "*.dropbox.com", "*.dropboxapi.com", "dl-web.dropbox.com"]),
    app("wetransfer", "WeTransfer", Kind::Files, &["wetransfer.com", "*.wetransfer.com", "*.wetransfer.net", "wetransfer-eu-prod-incoming.s3.eu-west-1.amazonaws.com", "wetransfer-us-prod-incoming.s3.amazonaws.com"]),
    app("google-mail", "Gmail", Kind::Cloud, &["mail.google.com"]),
    app("outlook", "Outlook", Kind::Cloud, &["outlook.office.com", "outlook.live.com", "outlook.office365.com", "outlook.cloud.microsoft"]),
    app("teams", "Microsoft Teams", Kind::Cloud, &["teams.microsoft.com", "teams.live.com", "*.teams.microsoft.com", "teams.cloud.microsoft"]),
    app("slack", "Slack", Kind::Cloud, &["slack.com", "*.slack.com", "*.slack-edge.com"]),
    app("zoom", "Zoom", Kind::Cloud, &["zoom.us", "*.zoom.us"]),
    app("webex", "Webex", Kind::Cloud, &["webex.com", "*.webex.com", "*.wbx2.com", "*.ciscospark.com"]),
    app("salesforce", "Salesforce", Kind::Cloud, &["salesforce.com", "*.salesforce.com", "*.force.com"]),
    app("github", "GitHub", Kind::Cloud, &["github.com", "*.github.com", "*.githubusercontent.com"]),
    app("gitlab", "GitLab", Kind::Cloud, &["gitlab.com", "*.gitlab.com"]),
    app("bitbucket", "Bitbucket", Kind::Cloud, &["bitbucket.org", "*.bitbucket.org"]),
    app("atlassian", "Atlassian", Kind::Cloud, &["*.atlassian.net", "*.atlassian.com", "trello.com", "*.trello.com"]),
    app("notion", "Notion", Kind::Cloud, &["notion.so", "*.notion.so", "notion.com", "*.notion.com"]),
    app("asana", "Asana", Kind::Cloud, &["asana.com", "*.asana.com"]),
    app("monday", "monday.com", Kind::Cloud, &["monday.com", "*.monday.com"]),
    app("clickup", "ClickUp", Kind::Cloud, &["clickup.com", "*.clickup.com"]),
    app("airtable", "Airtable", Kind::Cloud, &["airtable.com", "*.airtable.com"]),
    app("figma", "Figma", Kind::Cloud, &["figma.com", "*.figma.com"]),
    app("canva", "Canva", Kind::Cloud, &["canva.com", "*.canva.com"]),
    app("miro", "Miro", Kind::Cloud, &["miro.com", "*.miro.com"]),
    app("grammarly", "Grammarly", Kind::Cloud, &["grammarly.com", "*.grammarly.com", "*.grammarly.io"]),
    app("deepl", "DeepL", Kind::Cloud, &["deepl.com", "*.deepl.com"]),
    app("quillbot", "QuillBot", Kind::Cloud, &["quillbot.com", "*.quillbot.com"]),
    app("zoho", "Zoho", Kind::Cloud, &["zoho.com", "*.zoho.com", "zoho.in", "*.zoho.in"]),
    app("freshworks", "Freshworks", Kind::Cloud, &["*.freshdesk.com", "*.freshservice.com", "*.freshworks.com", "*.myfreshworks.com"]),
    app("zendesk", "Zendesk", Kind::Cloud, &["zendesk.com", "*.zendesk.com"]),
    app("intercom", "Intercom", Kind::Cloud, &["intercom.com", "*.intercom.com", "*.intercom.io"]),
    app("hubspot", "HubSpot", Kind::Cloud, &["hubspot.com", "*.hubspot.com"]),
    app("mailchimp", "Mailchimp", Kind::Cloud, &["mailchimp.com", "*.mailchimp.com"]),
    app("docusign", "DocuSign", Kind::Cloud, &["docusign.com", "*.docusign.com", "*.docusign.net"]),
    app("adobe", "Adobe", Kind::Cloud, &["adobe.com", "*.adobe.com", "*.adobe.io"]),
    app("workday", "Workday", Kind::Cloud, &["workday.com", "*.workday.com", "*.myworkdayjobs.com"]),
    app("servicenow", "ServiceNow", Kind::Cloud, &["*.service-now.com", "servicenow.com", "*.servicenow.com"]),
    app("okta", "Okta", Kind::Cloud, &["okta.com", "*.okta.com"]),
    app("aws", "Amazon Web Services", Kind::Cloud, &["aws.amazon.com", "*.aws.amazon.com", "signin.aws.amazon.com"]),
    app("azure", "Microsoft Azure", Kind::Cloud, &["portal.azure.com", "*.azure.com"]),
    app("google-cloud", "Google Cloud", Kind::Cloud, &["console.cloud.google.com", "cloud.google.com"]),
    app("icloud", "iCloud", Kind::Cloud, &["icloud.com", "*.icloud.com"]),
    app("mega", "MEGA", Kind::Cloud, &["mega.nz", "*.mega.nz", "mega.io", "*.mega.co.nz"]),
    app("mediafire", "MediaFire", Kind::Cloud, &["mediafire.com", "*.mediafire.com"]),
    app("evernote", "Evernote", Kind::Cloud, &["evernote.com", "*.evernote.com"]),
    app("pastebin", "Pastebin", Kind::Cloud, &["pastebin.com"]),
    app("whatsapp", "WhatsApp Web", Kind::Cloud, &["web.whatsapp.com", "*.web.whatsapp.com"]),
    app("telegram", "Telegram", Kind::Cloud, &["web.telegram.org", "*.web.telegram.org"]),
    app("discord", "Discord", Kind::Cloud, &["discord.com", "*.discord.com", "discord.gg"]),
    app("linkedin", "LinkedIn", Kind::Cloud, &["linkedin.com", "*.linkedin.com"]),
    app("yahoo-mail", "Yahoo Mail", Kind::Cloud, &["mail.yahoo.com"]),
    app("proton", "Proton", Kind::Cloud, &["proton.me", "*.proton.me"]),
];

pub fn app_for(host: &str, path: &str) -> Option<&'static App> {
    APPS.iter().find(|app| app.hosts.iter().any(|site| site_matches(site, host, path))).or_else(|| listed(host))
}

/// AI services that are not named above, from the public list that the console keeps current.
fn listed(host: &str) -> Option<&'static App> {
    static OTHER: App = app("other-ai", "Another AI service", Kind::Ai, &[]);
    crate::categories::lists("ai", host).then_some(&OTHER)
}

/// An app that may own a host before the path is known, which is all a CONNECT request shows.
pub fn app_on_host(host: &str) -> Option<&'static App> {
    APPS.iter().find(|app| app.hosts.iter().any(|site| site_matches(site.split('/').next().unwrap_or(site), host, ""))).or_else(|| listed(host))
}

/// Which company accounts a service accepts, by service id.
pub type Accounts = BTreeMap<String, Vec<String>>;

pub struct Service {
    pub id: &'static str,
    pub label: &'static str,
    /// What the administrator enters.
    pub entry: &'static str,
    hosts: &'static [&'static str],
}

const fn service(id: &'static str, label: &'static str, entry: &'static str, hosts: &'static [&'static str]) -> Service {
    Service { id, label, entry, hosts }
}

pub const SERVICES: &[Service] = &[
    service("chatgpt", "ChatGPT", "Workspace ID", &["chatgpt.com", "*.chatgpt.com", "chat.openai.com"]),
    service("claude", "Claude", "Organization ID", &["claude.ai", "*.claude.ai", "claude.com", "*.claude.com", "anthropic.com", "*.anthropic.com"]),
    service("google", "Google", "Domain", &["google.com", "*.google.com", "*.googleapis.com"]),
    service("microsoft", "Microsoft 365", "Tenant domain or ID, your own first", &["login.microsoftonline.com", "login.microsoft.com", "login.windows.net", "login.live.com"]),
    service("slack", "Slack", "Workspace or organization ID, your own first", &["slack.com", "*.slack.com"]),
    service("dropbox", "Dropbox", "Team ID", &["dropbox.com", "*.dropbox.com"]),
    service("webex", "Webex", "Domain", &["identity.webex.com", "identity-eu.webex.com", "idbroker.webex.com", "idbroker-secondary.webex.com", "idbroker-b-us.webex.com", "idbroker-au.webex.com", "atlas-a.wbx2.com"]),
    service("github", "GitHub", "Enterprise ID", &["github.com", "*.github.com", "*.githubcopilot.com"]),
    service("box", "Box", "Subdomain", &["box.com", "*.box.com"]),
    service("salesforce", "Salesforce", "Subdomain", &["login.salesforce.com", "*.my.salesforce.com", "*.lightning.force.com"]),
];

fn limits(accounts: &Accounts) -> impl Iterator<Item = (&'static Service, &Vec<String>)> {
    SERVICES.iter().filter_map(|service| Some((service, accounts.get(service.id).filter(|allowed| !allowed.is_empty())?)))
}

pub fn has_account_limit(accounts: &Accounts, host: &str) -> bool {
    limits(accounts).any(|(service, _)| service.hosts.iter().any(|site| site_matches(site, host, "")))
}

/// Asks the service to accept company accounts only. Returns the service's name when the request
/// itself already belongs to another account.
pub fn limit_accounts(accounts: &Accounts, host: &str, path: &str, headers: &mut HeaderMap) -> Result<(), &'static str> {
    let here = limits(accounts).filter(|(service, _)| service.hosts.iter().any(|site| site_matches(site, host, "")));
    for (service, allowed) in here {
        let list = allowed.iter().map(|a| a.trim().trim_start_matches('@')).filter(|a| !a.is_empty()).collect::<Vec<_>>();
        let all = list.join(",");
        let own = list.first().copied().unwrap_or_default();
        // Replaces what the page or a script may have set to widen its own access.
        let mut set = |name: &'static str, value: &str| {
            if let Ok(value) = HeaderValue::from_str(value) {
                headers.insert(HeaderName::from_static(name), value);
            }
        };
        match service.id {
            "chatgpt" => {
                if path.starts_with("/backend-anon/") {
                    return Err(service.label);
                }
                set("chatgpt-allowed-workspace-id", &all);
            }
            "claude" => set("anthropic-allowed-org-ids", &all),
            "google" => set("x-googapps-allowed-domains", &all),
            "microsoft" if host == "login.live.com" => set("sec-restrict-tenant-access-policy", "restrict-msa"),
            "microsoft" => {
                set("restrict-access-to-tenants", &all);
                set("restrict-access-context", own);
            }
            "slack" => {
                set("x-slack-allowed-workspaces-requester", own);
                set("x-slack-allowed-workspaces", &all);
            }
            "dropbox" => set("x-dropbox-allowed-team-ids", &all),
            "webex" => set("ciscospark-allowed-domains", &all),
            "github" => set("sec-github-allowed-enterprise", &all),
            // These two have no header; each company has its own subdomain.
            "box" | "salesforce" => {
                let shared = ["www", "account", "api", "upload", "dl", "cdn01", "sso", "support"];
                let label = host.split('.').next().unwrap_or_default();
                let own_site = list.iter().any(|name| label.eq_ignore_ascii_case(name));
                if !own_site && !(service.id == "box" && shared.contains(&label)) {
                    return Err(service.label);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_app_behind_a_request() {
        let id = |host, path| app_for(host, path).map(|app| app.id);
        assert_eq!(id("chatgpt.com", "/backend-api/conversation"), Some("chatgpt"));
        assert_eq!(id("clients6.google.com", "/upload/drive/v2internal/files"), Some("google-drive"));
        assert_eq!(id("clients6.google.com", "/calendar"), None);
        assert_eq!(id("notchatgpt.com", "/"), None);
        assert_eq!(app_on_host("clients6.google.com").map(|app| app.id), Some("google-drive"));
    }

    #[test]
    fn limits_services_to_company_accounts() {
        let accounts: Accounts = serde_json::from_str(r#"{"claude":["org-1","org-2"],"box":["acme"],"microsoft":["acme.com"],"slack":[]}"#).unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("anthropic-allowed-org-ids", HeaderValue::from_static("mine"));
        limit_accounts(&accounts, "claude.ai", "/api", &mut headers).unwrap();
        assert_eq!(headers["anthropic-allowed-org-ids"], "org-1,org-2");
        limit_accounts(&accounts, "login.live.com", "/", &mut headers).unwrap();
        assert_eq!(headers["sec-restrict-tenant-access-policy"], "restrict-msa");
        assert!(limit_accounts(&accounts, "acme.app.box.com", "/", &mut headers).is_ok());
        assert_eq!(limit_accounts(&accounts, "other.app.box.com", "/", &mut headers), Err("Box"));
        assert!(!has_account_limit(&accounts, "slack.com"));
    }
}
