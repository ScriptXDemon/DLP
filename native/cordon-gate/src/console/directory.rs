//! Reads people and groups from a spreadsheet, Microsoft 365 or Google Workspace.
use aws_lc_rs::{
    rand::SystemRandom,
    signature::{RSA_PKCS1_SHA256, RsaKeyPair},
};
use base64::{Engine as _, prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD}};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// Columns `email`, `login`, `name` and `groups`, with groups split by semicolons.
pub fn from_csv(text: &str) -> Result<Vec<Value>, String> {
    let mut rows = csv(text.trim_start_matches('\u{feff}')).into_iter();
    let head: Vec<String> = rows.next().unwrap_or_default().iter().map(|name| name.trim().to_ascii_lowercase()).collect();
    if !head.iter().any(|name| name == "email") {
        return Err("The first line must name the columns, with one called email.".into());
    }
    let people = rows
        .filter(|row| row.iter().any(|cell| !cell.trim().is_empty()))
        .map(|row| {
            let cell = |name: &str| head.iter().position(|h| h == name).and_then(|at| row.get(at)).map_or("", |cell| cell.trim());
            let groups: Vec<_> = cell("groups").split(';').map(str::trim).filter(|g| !g.is_empty()).collect();
            json!({ "email": cell("email"), "login": cell("login"), "name": cell("name"), "groups": groups })
        })
        .collect();
    Ok(people)
}

fn csv(text: &str) -> Vec<Vec<String>> {
    let (mut rows, mut row, mut cell, mut quoted) = (Vec::new(), Vec::new(), String::new(), false);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                chars.next();
                cell.push('"');
            }
            '"' => quoted = !quoted,
            ',' if !quoted => row.push(std::mem::take(&mut cell)),
            '\n' if !quoted => {
                row.push(std::mem::take(&mut cell));
                rows.push(std::mem::take(&mut row));
            }
            '\r' if !quoted => {}
            c => cell.push(c),
        }
    }
    if !cell.is_empty() || !row.is_empty() {
        row.push(cell);
        rows.push(row);
    }
    rows
}

pub(super) async fn read(request: reqwest::RequestBuilder, from: &str) -> Result<Value, String> {
    let reply = request.send().await.map_err(|e| format!("{from} is not reachable: {}", e.without_url()))?;
    let status = reply.status();
    let body: Value = reply.json().await.unwrap_or_default();
    if status.is_success() {
        return Ok(body);
    }
    let why = [&body["error_description"], &body["error"]["message"], &body["error"]].iter().find_map(|v| v.as_str()).unwrap_or("").to_owned();
    Err(format!("{from} answered {status}. {why}"))
}

/// Follows the pages of a list. `next` finds the address or token of the page after this one.
pub(super) async fn list(http: &reqwest::Client, token: &str, url: String, items: &str, from: &str) -> Result<Vec<Value>, String> {
    let mut all = Vec::new();
    let mut page = url.clone();
    // A bound, in case a service keeps handing out the same page.
    for _ in 0..2000 {
        let mut body = read(http.get(&page).bearer_auth(token), from).await?;
        if let Value::Array(found) = body[items].take() {
            all.extend(found);
        }
        page = match (body["@odata.nextLink"].as_str(), body["nextPageToken"].as_str()) {
            (Some(next), _) if next.split('/').take(3).eq(url.split('/').take(3)) => next.to_owned(),
            (_, Some(next)) => format!("{url}&pageToken={}", reqwest::Url::parse_with_params("http://x", [("t", next)]).map_err(|e| e.to_string())?.query().unwrap_or("").trim_start_matches("t=")),
            _ => return Ok(all),
        };
    }
    Err(format!("{from} returned too many pages."))
}

pub(super) fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or("").trim()
}

/// Needs an app registration with the application permissions User.Read.All and GroupMember.Read.All.
pub async fn from_microsoft(http: &reqwest::Client, config: &Value) -> Result<Vec<Value>, String> {
    let base = |key: &str, usual: &str| if text(config, key).is_empty() { usual.to_owned() } else { text(config, key).to_owned() };
    let (sign_in, graph) = (base("signInUrl", "https://login.microsoftonline.com"), base("graphUrl", "https://graph.microsoft.com"));
    let form = [("grant_type", "client_credentials"), ("client_id", text(config, "clientId")), ("client_secret", text(config, "secret")), ("scope", "https://graph.microsoft.com/.default")];
    let token = read(http.post(format!("{sign_in}/{}/oauth2/v2.0/token", text(config, "tenantId"))).form(&form), "Microsoft").await?;
    let token = text(&token, "access_token");
    let users = list(http, token, format!("{graph}/v1.0/users?$select=id,mail,userPrincipalName,displayName,onPremisesSamAccountName&$top=999"), "value", "Microsoft").await?;
    let mut member: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for group in list(http, token, format!("{graph}/v1.0/groups?$select=id,displayName&$top=999"), "value", "Microsoft").await? {
        for person in list(http, token, format!("{graph}/v1.0/groups/{}/transitiveMembers?$select=id&$top=999", text(&group, "id")), "value", "Microsoft").await? {
            member.entry(text(&person, "id").into()).or_default().push(text(&group, "displayName").into());
        }
    }
    Ok(users
        .iter()
        .map(|user| {
            let email = if text(user, "mail").is_empty() { text(user, "userPrincipalName") } else { text(user, "mail") };
            // Windows signs cloud accounts in under the part before the @.
            let login = match text(user, "onPremisesSamAccountName") {
                "" => text(user, "userPrincipalName").split('@').next().unwrap_or(""),
                login => login,
            };
            json!({ "email": email, "login": login, "name": text(user, "displayName"), "groups": member.get(text(user, "id")).cloned().unwrap_or_default() })
        })
        .collect())
}

/// A signed request for a token, as a service account makes it on behalf of an administrator.
pub async fn google_token(http: &reqwest::Client, account: &Value, admin: &str, scopes: &str) -> Result<String, String> {
    let pem = text(account, "private_key").lines().filter(|line| !line.starts_with("-----")).collect::<String>();
    let der = BASE64_STANDARD.decode(pem).map_err(|_| "The service account file holds no private key.")?;
    let key = RsaKeyPair::from_pkcs8(&der).map_err(|_| "The service account's private key is damaged.")?;
    let audience = if text(account, "token_uri").is_empty() { "https://oauth2.googleapis.com/token" } else { text(account, "token_uri") };
    super::outside_url(audience)?;
    let now = super::store::now() / 1000;
    let claims = json!({ "iss": text(account, "client_email"), "sub": admin, "scope": scopes, "aud": audience, "iat": now, "exp": now + 3600 });
    let part = |value: Value| BASE64_URL_SAFE_NO_PAD.encode(value.to_string());
    let unsigned = format!("{}.{}", part(json!({ "alg": "RS256", "typ": "JWT" })), part(claims));
    let mut signature = vec![0; key.public_modulus_len()];
    key.sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), unsigned.as_bytes(), &mut signature).map_err(|_| "The request could not be signed.")?;
    let assertion = format!("{unsigned}.{}", BASE64_URL_SAFE_NO_PAD.encode(signature));
    let form = [("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"), ("assertion", &assertion)];
    Ok(text(&read(http.post(audience).form(&form), "Google").await?, "access_token").to_owned())
}

/// Needs a service account with domain-wide delegation for the two read-only directory scopes.
pub async fn from_google(http: &reqwest::Client, config: &Value) -> Result<Vec<Value>, String> {
    let account: Value = serde_json::from_str(text(config, "secret")).map_err(|_| "Paste the whole service account file.")?;
    let scopes = "https://www.googleapis.com/auth/admin.directory.user.readonly https://www.googleapis.com/auth/admin.directory.group.readonly";
    let token = google_token(http, &account, text(config, "admin"), scopes).await?;
    let api = if text(config, "apiUrl").is_empty() { "https://admin.googleapis.com" } else { text(config, "apiUrl") };
    let root = format!("{api}/admin/directory/v1");
    let users = list(http, &token, format!("{root}/users?customer=my_customer&maxResults=500"), "users", "Google").await?;
    let mut member: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for group in list(http, &token, format!("{root}/groups?customer=my_customer&maxResults=200"), "groups", "Google").await? {
        for person in list(http, &token, format!("{root}/groups/{}/members?includeDerivedMembership=true&maxResults=200", text(&group, "id")), "members", "Google").await? {
            member.entry(text(&person, "email").to_ascii_lowercase()).or_default().push(text(&group, "name").into());
        }
    }
    Ok(users
        .iter()
        .map(|user| {
            let email = text(user, "primaryEmail");
            json!({ "email": email, "login": email.split('@').next().unwrap_or(""), "name": text(&user["name"], "fullName"), "groups": member.get(&email.to_ascii_lowercase()).cloned().unwrap_or_default() })
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_spreadsheet() {
        let people = from_csv("\u{feff}Name,Email,Groups\r\n\"Rao, Asha\",asha@acme.in,Sales; Legal\r\n\r\nRavi,ravi@acme.in,\r\n").unwrap();
        assert_eq!(people[0], json!({ "email": "asha@acme.in", "login": "", "name": "Rao, Asha", "groups": ["Sales", "Legal"] }));
        assert_eq!(people.len(), 2);
        assert!(from_csv("a,b\n1,2").is_err());
    }
}
