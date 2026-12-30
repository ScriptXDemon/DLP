//! Sends events to the company's security tools. Progress is stored, so an outage loses nothing.
use super::store::{EventFilter, Store, hex, now};
use aws_lc_rs::hmac;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::Duration;

/// Tools that take plain JSON over HTTPS differ only in their address, sign-in and wrapping.
pub const KINDS: &[&str] = &["splunk", "crowdstrike", "datadog", "qradar", "taegis", "sentinel", "s3", "webhook"];
const BATCH: i64 = 200;

fn text<'a>(config: &'a Value, key: &str) -> &'a str {
    config[key].as_str().unwrap_or("").trim()
}

pub fn check(config: &Value) -> Result<(), String> {
    let kind = text(config, "kind");
    if kind.is_empty() {
        return Ok(());
    }
    if !KINDS.contains(&kind) {
        return Err(format!("Unknown log destination '{kind}'."));
    }
    let needed: &[&str] = match kind {
        "s3" => &["bucket", "region", "accessKey", "secret"],
        "sentinel" => &["url", "tenantId", "clientId", "secret", "ruleId", "stream"],
        "webhook" | "qradar" => &["url"],
        _ => &["url", "secret"],
    };
    if let Some(missing) = needed.iter().find(|key| text(config, key).is_empty()) {
        return Err(format!("Fill in '{missing}' for {kind}."));
    }
    match text(config, "url") {
        "" => Ok(()),
        url => super::outside_url(url).map(drop),
    }
}

async fn accepted(response: Result<reqwest::Response, reqwest::Error>) -> Result<reqwest::Response, String> {
    let response = response.map_err(|e| format!("No connection: {}", e.without_url()))?;
    if response.status().is_success() {
        return Ok(response);
    }
    let status = response.status();
    let why: String = response.text().await.unwrap_or_default().chars().take(200).collect();
    Err(format!("The log destination answered {status}. {why}"))
}

fn lines(items: impl Iterator<Item = Value>) -> String {
    items.map(|item| item.to_string() + "\n").collect()
}

pub async fn send(http: &reqwest::Client, config: &Value, events: &[Value]) -> Result<(), String> {
    let (url, secret) = (text(config, "url"), text(config, "secret"));
    let request = match text(config, "kind") {
        kind @ ("splunk" | "crowdstrike") => {
            let scheme = if kind == "splunk" { "Splunk" } else { "Bearer" };
            let body = lines(events.iter().map(|event| json!({ "time": event["at"].as_f64().unwrap_or(0.0) / 1000.0, "source": "cordon", "sourcetype": "cordon:dlp", "event": event })));
            http.post(url).header("authorization", format!("{scheme} {secret}")).header("content-type", "application/json").body(body)
        }
        "datadog" => {
            let body: Vec<_> = events
                .iter()
                .map(|event| json!({ "ddsource": "cordon", "service": "cordon", "hostname": event["device"], "date": event["at"], "message": event["summary"], "cordon": event }))
                .collect();
            http.post(url).header("dd-api-key", secret).json(&body)
        }
        "sentinel" => {
            let sign_in = text(config, "signInUrl");
            let sign_in = if sign_in.is_empty() { "https://login.microsoftonline.com" } else { sign_in };
            let form = [("grant_type", "client_credentials"), ("client_id", text(config, "clientId")), ("client_secret", secret), ("scope", "https://monitor.azure.com//.default")];
            let reply = http.post(format!("{sign_in}/{}/oauth2/v2.0/token", text(config, "tenantId"))).form(&form).send().await;
            let token: Value = accepted(reply).await?.json().await.map_err(|_| "Microsoft gave an unreadable answer.")?;
            let body: Vec<_> = events
                .iter()
                .map(|event| {
                    let mut row = event.clone();
                    row["TimeGenerated"] = json!(stamp(event["at"].as_i64().unwrap_or(0)).0);
                    row
                })
                .collect();
            http.post(format!("{}/dataCollectionRules/{}/streams/{}?api-version=2023-01-01", url.trim_end_matches('/'), text(config, "ruleId"), text(config, "stream")))
                .bearer_auth(token["access_token"].as_str().unwrap_or(""))
                .json(&body)
        }
        "s3" => return accepted(s3(http, config, lines(events.iter().cloned()), now()).send().await).await.map(drop),
        _ => {
            let request = http.post(url).header("content-type", "application/x-ndjson").body(lines(events.iter().cloned()));
            if secret.is_empty() { request } else { request.bearer_auth(secret) }
        }
    };
    accepted(request.send().await).await.map(drop)
}

/// `2026-12-30T09:15:00Z`, and the compact forms Amazon signs.
pub fn stamp(at: i64) -> (String, String, String) {
    let (days, rest) = (at.div_euclid(86_400_000), at.rem_euclid(86_400_000) / 1000);
    // Civil date from days, after Howard Hinnant.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let (day, month) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
    let year = yoe + era * 400 + i64::from(month <= 2);
    let (hour, minute, second) = (rest / 3600, rest / 60 % 60, rest % 60);
    (
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"),
        format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z"),
        format!("{year:04}{month:02}{day:02}"),
    )
}

fn sign(key: &[u8], message: &str) -> Vec<u8> {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), message.as_bytes()).as_ref().to_vec()
}

fn s3(http: &reqwest::Client, config: &Value, body: String, at: i64) -> reqwest::RequestBuilder {
    let (region, bucket) = (text(config, "region"), text(config, "bucket"));
    let (_, time, day) = stamp(at);
    let digest = hex(&Sha256::digest(body.as_bytes()));
    let path = format!("/cordon/{day}/{time}-{}.jsonl", &digest[..12]);
    let host = format!("{bucket}.s3.{region}.amazonaws.com");
    let canonical = format!("PUT\n{path}\n\nhost:{host}\nx-amz-content-sha256:{digest}\nx-amz-date:{time}\n\nhost;x-amz-content-sha256;x-amz-date\n{digest}");
    let scope = format!("{day}/{region}/s3/aws4_request");
    let to_sign = format!("AWS4-HMAC-SHA256\n{time}\n{scope}\n{}", hex(&Sha256::digest(canonical.as_bytes())));
    let key = [region, "s3", "aws4_request"].iter().fold(sign(format!("AWS4{}", text(config, "secret")).as_bytes(), &day), |key, part| sign(&key, part));
    let signature = hex(&sign(&key, &to_sign));
    let address = match text(config, "url") {
        "" => format!("https://{host}{path}"),
        // A server that speaks the same protocol, such as MinIO behind the bucket's name.
        own => format!("{}{path}", own.trim_end_matches('/')),
    };
    http.put(address)
        .header("host", host)
        .header("x-amz-date", time)
        .header("x-amz-content-sha256", digest)
        .header("authorization", format!("AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={signature}", text(config, "accessKey")))
        .body(body)
}

/// One round for one company. Returns whether more may be waiting.
pub async fn deliver(store: &Store, http: &reqwest::Client, tenant: i64) -> Result<bool, String> {
    let settings = store.settings(tenant)?;
    let config = &settings["siem"];
    if text(config, "kind").is_empty() {
        return Ok(false);
    }
    let after = settings["siemSent"].as_i64().unwrap_or(0);
    let events = store.events(tenant, &EventFilter { after: Some(after), limit: BATCH, ..Default::default() })?;
    let Some(last) = events.last() else { return Ok(false) };
    let was = settings["siemError"].as_str().map(str::to_owned);
    match send(http, config, &events).await {
        Ok(()) => {
            store.change_settings(tenant, &json!({ "siemSent": last["id"], "siemAt": now(), "siemError": null }))?;
            if was.is_some() {
                store.note(tenant, "Cordon", "Log export", "Connection restored")?;
            }
            Ok(events.len() as i64 == BATCH)
        }
        Err(error) => {
            if was.is_none() {
                store.note(tenant, "Cordon", "Log export", &format!("Connection lost: {error}"))?;
            }
            store.change_settings(tenant, &json!({ "siemError": error }))?;
            Ok(false)
        }
    }
}

pub async fn deliver_all(store: std::sync::Arc<Store>, http: reqwest::Client) {
    loop {
        for tenant in store.all_tenants().unwrap_or_default() {
            while deliver(&store, &http, tenant).await.unwrap_or(false) {}
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_dates_amazon_accepts() {
        assert_eq!(stamp(1_440_938_160_000), ("2015-08-30T12:36:00Z".into(), "20150830T123600Z".into(), "20150830".into()));
        assert_eq!(stamp(1_709_164_800_000).2, "20240229");
    }

    #[test]
    fn derives_the_signing_key_from_amazons_example() {
        let key = ["us-east-1", "iam", "aws4_request"].iter().fold(sign(b"AWS4wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "20150830"), |key, part| sign(&key, part));
        assert_eq!(hex(&key), "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9");
    }

    #[test]
    fn asks_for_what_each_destination_needs() {
        assert!(check(&json!({ "kind": "splunk", "url": "https://splunk.acme.in/services/collector" })).is_err());
        assert!(check(&json!({ "kind": "splunk", "url": "http://splunk.acme.in", "secret": "t" })).is_err());
        assert!(check(&json!({ "kind": "webhook", "url": "https://hooks.acme.in/x" })).is_ok());
        assert!(check(&json!({})).is_ok());
    }
}
