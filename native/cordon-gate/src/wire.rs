//! The last check before the network. Provider CLIs read files and run commands on their own, so
//! what they send is inspected here rather than only what the person typed.
use crate::{
    detect::{Finding, Scope, merge},
    engine::{Engine, Source},
    policy::Mode,
};
use base64::{Engine as _, prelude::BASE64_STANDARD};
use futures::{StreamExt, stream};
use http_body_util::{BodyExt, Limited};
use hudsucker::{
    Body, HttpContext, HttpHandler, RequestOrResponse, decode_request,
    hyper::{
        Method, Request, Response, StatusCode,
        header::{CONTENT_LENGTH, CONTENT_TYPE, HOST, TRANSFER_ENCODING, UPGRADE},
    },
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

const MAX_BODY: usize = 96 * 1024 * 1024;

/// Services that receive prompts. A leading dot matches every subdomain.
const AI_HOSTS: &[&str] = &[
    "api.anthropic.com", "claude.ai", ".claude.ai",
    "api.openai.com", ".api.openai.com", "chatgpt.com", ".chatgpt.com", ".openai.azure.com", ".services.ai.azure.com", ".cognitiveservices.azure.com",
    ".githubcopilot.com", "models.github.ai", "copilot.microsoft.com",
    "generativelanguage.googleapis.com", "cloudcode-pa.googleapis.com", ".cloudcode-pa.googleapis.com", "-cloudcode-pa.googleapis.com", "aiplatform.googleapis.com", ".aiplatform.googleapis.com", "-aiplatform.googleapis.com",
    "api.x.ai", ".grok.com", "openrouter.ai", ".openrouter.ai", "opencode.ai", ".opencode.ai", "models.dev",
    ".cursor.sh", ".cursor.com", "api.mistral.ai", "api.deepseek.com", "api.groq.com", "api.together.xyz", "api.fireworks.ai",
    "api.perplexity.ai", "api.cohere.com", "api.cerebras.ai", "api.moonshot.ai", "api.z.ai", ".minimax.io", "dashscope.aliyuncs.com", "dashscope-intl.aliyuncs.com",
    "router.huggingface.co", "api-inference.huggingface.co", "ai-gateway.vercel.sh", "gateway.ai.cloudflare.com", "integrate.api.nvidia.com", "ai-backend-service.docker.com",
    ".meta.ai", "api.llama.com",
];

#[derive(Clone, Copy, PartialEq)]
enum Zone {
    /// System prompts, tool definitions and the model's own turns.
    Machine,
    /// What people typed and what tools read.
    Data,
}

enum Item<'a> {
    Text(&'a mut String, Zone),
    /// A file in base64, with the block to swap in when it may not go.
    Media { block: &'a mut Value, bytes: Vec<u8>, text_type: Option<&'static str> },
}

/// Protocol fields. Changing one breaks the request, and none carries what a person wrote.
const PROTOCOL_KEYS: &[&str] = &[
    "id", "tool_use_id", "call_id", "item_id", "signature", "thoughtSignature", "thinking", "encrypted_content", "model", "type", "role",
    "name", "media_type", "mimeType", "mime_type", "previous_response_id", "prompt_cache_key", "tool_call_id", "status", "format",
];

fn media(block: &Value) -> Option<(Vec<u8>, Option<&'static str>)> {
    let object = block.as_object()?;
    let decode = |data: &str| BASE64_STANDARD.decode(data.trim()).unwrap_or_else(|_| data.as_bytes().to_vec());
    let data_url = |url: &str| {
        url.strip_prefix("data:").map(|rest| match rest.split_once(";base64,") {
            Some((_, data)) => decode(data),
            None => rest.as_bytes().to_vec(),
        })
    };
    if let Some(source) = object.get("source").filter(|s| s["type"] == "base64") {
        return Some((decode(source["data"].as_str()?), Some("text")));
    }
    if let Some(inline) = object.get("inlineData").or_else(|| object.get("inline_data")) {
        return Some((decode(inline["data"].as_str()?), None));
    }
    match object.get("type")?.as_str()? {
        "input_image" => Some((data_url(object.get("image_url")?.as_str()?)?, Some("input_text"))),
        "input_file" => {
            let data = object.get("file_data")?.as_str()?;
            Some((data_url(data).unwrap_or_else(|| decode(data)), Some("input_text")))
        }
        "image_url" => Some((data_url(object.get("image_url")?["url"].as_str()?)?, Some("text"))),
        "file" => {
            let data = object.get("file")?["file_data"].as_str()?;
            Some((data_url(data).unwrap_or_else(|| decode(data)), Some("text")))
        }
        "input_audio" => Some((decode(object.get("input_audio")?["data"].as_str()?), Some("text"))),
        _ => None,
    }
}

fn zone_of(object: &Map<String, Value>, zone: Zone) -> Zone {
    match object.get("role").and_then(Value::as_str) {
        Some("system" | "developer" | "assistant" | "model") => return Zone::Machine,
        Some(_) => return Zone::Data,
        None => {}
    }
    match object.get("type").and_then(Value::as_str) {
        Some("tool_use" | "function_call" | "custom_tool_call" | "local_shell_call" | "reasoning") => Zone::Machine,
        Some("tool_result" | "function_call_output" | "custom_tool_call_output") => Zone::Data,
        _ => zone,
    }
}

/// `free` is set inside tool arguments and results, whose keys are the tool's, not the protocol's.
fn walk(value: &mut Value, zone: Zone, free: bool, visit: &mut dyn FnMut(Item)) {
    if let Some((bytes, text_type)) = media(value) {
        return visit(Item::Media { block: value, bytes, text_type });
    }
    match value {
        Value::String(text) => visit(Item::Text(text, zone)),
        Value::Array(items) => items.iter_mut().for_each(|item| walk(item, zone, free, visit)),
        Value::Object(object) => {
            let zone = zone_of(object, zone);
            for (key, child) in object.iter_mut() {
                if !free && PROTOCOL_KEYS.contains(&key.as_str()) {
                    continue;
                }
                let zone = match key.as_str() {
                    "system" | "instructions" | "tools" | "systemInstruction" | "system_instruction" if !free => Zone::Machine,
                    _ => zone,
                };
                let free = free
                    || matches!(key.as_str(), "args" | "arguments" | "response" | "functionResponse")
                    || (key == "input" && child.is_object());
                walk(child, zone, free, visit);
            }
        }
        _ => {}
    }
}

/// What a request body held.
#[derive(Default)]
pub struct Cleaned {
    pub removed: Vec<Finding>,
    /// Sent as it was, because the policy only records it or the person approved it.
    pub sent: Vec<Finding>,
}

/// Removes private data from a request body in place.
pub async fn clean(engine: &Arc<Engine>, body: &mut Value) -> Result<Cleaned, String> {
    let detector = engine.detector();
    let (mut texts, mut all) = (Vec::new(), HashSet::new());
    let mut files: HashMap<[u8; 32], Vec<u8>> = HashMap::new();
    walk(body, Zone::Data, false, &mut |item| {
        // A reminder may quote a file the person attached, and two short values can be a whole record.
        if let Item::Text(text, Zone::Data) = &item {
            all.insert(text.to_string());
        }
        match item {
        // The CLI's own reminders are repeated in every request and hold no documents.
        Item::Text(text, Zone::Data) if text.len() >= 40 && !text.starts_with("<system-reminder>") => texts.push(text.clone()),
        Item::Text(..) => {}
        Item::Media { bytes, .. } => {
            files.insert(Sha256::digest(&bytes).into(), bytes);
        }
        }
    });
    let compared: Vec<_> = stream::iter(all).map(|text| async move { engine.copies(&text).await.map(|copies| (text, copies)) }).buffer_unordered(4).collect().await;
    let copied = compared.into_iter().filter(|done| done.as_ref().map_or(true, |(_, copies)| !copies.is_empty())).collect::<Result<HashMap<_, _>, _>>()?;
    texts.sort_unstable();
    texts.dedup();

    let judged: Vec<_> = stream::iter(texts)
        .map(|text| {
            let detector = detector.clone();
            async move {
                let found = engine.classifier.scan(&detector, &text).await;
                (text, found)
            }
        })
        .buffer_unordered(4)
        .collect()
        .await;
    let mut quoted = HashMap::new();
    for (text, found) in judged {
        // The model is unsure about code; hosts and shares in tool output are left to the rules.
        let found = match found {
            Err(_) if detector.policy().mode("unreadable") < Mode::Warn => continue,
            found => found.or_else(|error| engine.unfinished(error, text.len()))?,
        };
        let found: Vec<_> = found.into_iter().filter(|f| f.category != "internal_system").collect();
        if !found.is_empty() {
            quoted.insert(text, found);
        }
    }

    let mut cleaned = Cleaned::default();
    let mut withheld: HashMap<[u8; 32], String> = HashMap::new();
    for (key, bytes) in files {
        let checked = engine.check_file("attachment", bytes).await;
        if let Some(error) = checked.error {
            withheld.insert(key, error);
        } else if checked.findings.iter().any(|f| f.mode >= Mode::Warn) {
            let mut labels: Vec<_> = checked.findings.iter().filter(|f| f.mode >= Mode::Warn).map(|f| match f.category.as_str() {
                // The name of a protected file is a secret of its own.
                "protected_data" => "Protected company data".into(),
                _ => f.label.clone(),
            }).collect();
            labels.sort_unstable();
            labels.dedup();
            withheld.insert(key, format!("it contains private data ({})", labels.join(", ")));
        }
        cleaned.sort(checked.findings);
    }

    walk(body, Zone::Data, false, &mut |item| match item {
        Item::Text(text, zone) => {
            let scope = if zone == Zone::Data { Scope::Full } else { Scope::Hard };
            let mut found = detector.scan(text, scope);
            if let Some(more) = quoted.get(text.as_str()).filter(|_| zone == Zone::Data) {
                found.extend(more.iter().cloned());
                found = merge(found);
            }
            if let Some(copies) = copied.get(text.as_str()).filter(|_| zone == Zone::Data) {
                found = detector.with_copies(text, found, copies.clone());
            }
            engine.settle(text, &mut found);
            let found = cleaned.sort(found);
            if found.is_empty() {
                return;
            }
            *text = if found.iter().all(|f| f.redactable) {
                detector.redact(text, &found)
            } else {
                "[Withheld by Cordon: this content is confidential and was not sent.]".into()
            };
        }
        Item::Media { block, bytes, text_type } => {
            let key: [u8; 32] = Sha256::digest(&bytes).into();
            if let Some(reason) = withheld.get(&key) {
                let text = format!("[File withheld by Cordon: {reason}]");
                *block = match text_type {
                    Some(kind) => json!({ "type": kind, "text": text }),
                    None => json!({ "text": text }),
                };
            }
        }
    });
    Ok(cleaned)
}

impl Cleaned {
    /// Files the findings and returns those that must be cut out.
    fn sort(&mut self, findings: Vec<Finding>) -> Vec<Finding> {
        let (held, sent): (Vec<_>, Vec<_>) = findings.into_iter().partition(|f| f.mode >= Mode::Warn);
        self.sent.extend(sent);
        self.removed.extend(held.iter().cloned());
        held
    }
}

/// Records findings that were let through, under the milder or stricter of the two reasons.
pub fn audit_sent(engine: &Engine, place: &Source, sent: &[Finding], once: bool) {
    for (mode, action) in [(Mode::Approved, "approved"), (Mode::Monitor, "monitored")] {
        let found: Vec<_> = sent.iter().filter(|f| f.mode == mode).cloned().collect();
        if !found.is_empty() {
            engine.audit(place, action, &found, None, once);
        }
    }
}

#[derive(Clone)]
pub struct Gate(pub Arc<Engine>);

/// The MCP servers whose answers the newest turn carries, with the size of each answer.
pub fn mcp_calls(body: &Value) -> Vec<(String, u64)> {
    let turns = [&body["messages"], &body["input"]].into_iter().find_map(Value::as_array).map(Vec::as_slice).unwrap_or_default();
    let blocks = |turn: &Value| match turn["content"].as_array() {
        Some(blocks) => blocks.clone(),
        None => vec![turn.clone()],
    };
    let mut answers = HashMap::new();
    let mut calls = Vec::new();
    // Earlier turns repeat in every request, so only what follows the last question is new.
    for turn in turns.iter().rev() {
        let mut asked = false;
        for block in blocks(turn) {
            match block["type"].as_str() {
                Some("tool_result") => drop(answers.insert(block["tool_use_id"].to_string(), block["content"].to_string().len())),
                Some("function_call_output") => drop(answers.insert(block["call_id"].to_string(), block["output"].to_string().len())),
                Some("tool_use" | "function_call") => {
                    asked = true;
                    let id = if block["type"] == "tool_use" { &block["id"] } else { &block["call_id"] };
                    let server = block["name"].as_str().and_then(|name| name.strip_prefix("mcp__")?.split("__").next());
                    if let (Some(server), Some(size)) = (server, answers.get(&id.to_string())) {
                        calls.push((server.to_owned(), *size as u64));
                    }
                }
                _ => {}
            }
        }
        if asked && turn["content"].is_array() || (!asked && !calls.is_empty()) || answers.is_empty() {
            break;
        }
    }
    calls
}

pub fn is_ai_host(host: &str, extra: &[String]) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    AI_HOSTS.iter().copied().chain(extra.iter().map(|h| h.trim())).filter(|h| !h.is_empty()).any(|known| {
        let known = known.to_ascii_lowercase();
        if known.starts_with(['.', '-']) { host.ends_with(&known) } else { host == known }
    })
}

/// A CLI pointed at a local router or a company gateway still sends one of these requests.
pub fn is_ai_path(path: &str) -> bool {
    let path = path.trim_end_matches('/');
    path.contains("/v1/messages")
        || ["/chat/completions", "/completions", "/responses", "/responses/compact", "/embeddings", "/api/chat", "/api/generate"].iter().any(|end| path.ends_with(end))
        || [":generateContent", ":streamGenerateContent", ":countTokens", ":rawPredict", ":streamRawPredict"].iter().any(|verb| path.ends_with(verb))
}

pub fn host_of(req: &Request<Body>) -> String {
    req.uri()
        .host()
        .map(str::to_owned)
        .or_else(|| {
            let header = req.headers().get(HOST)?.to_str().ok()?;
            Some(header.rsplit_once(':').map_or(header, |(host, _)| host).to_owned())
        })
        .unwrap_or_default()
}

fn refuse(status: StatusCode, message: &str) -> RequestOrResponse {
    let body = json!({
        "type": "error",
        "error": { "type": "invalid_request_error", "code": "cordon_blocked", "message": format!("Cordon privacy gate: {message}") },
    });
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .expect("static response")
        .into()
}

impl Gate {
    pub async fn inspect(&self, req: Request<Body>, host: &Source, seen: impl FnOnce(&Value)) -> RequestOrResponse {
        let engine = &self.0;
        let Ok(req) = decode_request(req) else {
            return refuse(StatusCode::BAD_REQUEST, "the request is compressed in a way that cannot be checked, so it was not sent.");
        };
        let (mut parts, body) = req.into_parts();
        let bytes = match Limited::new(body, MAX_BODY).collect().await {
            Ok(body) => body.to_bytes(),
            Err(_) => return refuse(StatusCode::BAD_REQUEST, "the request is too large to check, so it was not sent."),
        };
        let mut outgoing = Body::from(http_body_util::Full::new(bytes.clone()));
        if let Ok(mut json) = serde_json::from_slice::<Value>(&bytes) {
            seen(&json);
            match clean(engine, &mut json).await {
                Ok(cleaned) => {
                    audit_sent(engine, host, &cleaned.sent, true);
                    if !cleaned.removed.is_empty() {
                        engine.audit(host, "redacted", &cleaned.removed, None, true);
                        outgoing = Body::from(json.to_string());
                    }
                }
                Err(error) => {
                    engine.audit(host, "blocked", &[], Some(&error), false);
                    return refuse(StatusCode::BAD_REQUEST, &format!("the privacy check could not finish, so nothing was sent. {error}"));
                }
            }
        } else if !bytes.is_empty() {
            let multipart = parts.headers.get(CONTENT_TYPE).is_some_and(|t| t.as_bytes().starts_with(b"multipart/"));
            if multipart && std::str::from_utf8(&bytes).is_err() {
                engine.audit(host, "blocked", &[], Some("File upload that cannot be checked"), false);
                return refuse(StatusCode::FORBIDDEN, "file uploads outside the chat cannot be checked, so this one was not sent.");
            }
            let text = String::from_utf8_lossy(&bytes);
            let copies = match engine.copies(&text).await {
                Ok(copies) => copies,
                Err(error) => return refuse(StatusCode::BAD_REQUEST, &format!("the privacy check could not finish, so nothing was sent. {error}")),
            };
            let mut found = engine.detector().with_copies(&text, engine.detector().scan(&text, Scope::Full), copies);
            engine.settle(&text, &mut found);
            let mut cleaned = Cleaned::default();
            let held = cleaned.sort(found);
            audit_sent(engine, host, &cleaned.sent, true);
            if !held.is_empty() {
                engine.audit(host, "blocked", &held, None, false);
                return refuse(StatusCode::FORBIDDEN, "the request contains private data, so it was not sent.");
            }
        }
        // hyper sets the length again from the new body.
        parts.headers.remove(CONTENT_LENGTH);
        parts.headers.remove(TRANSFER_ENCODING);
        Request::from_parts(parts, outgoing).into()
    }
}

impl HttpHandler for Gate {
    async fn handle_request(&mut self, _: &HttpContext, req: Request<Body>) -> RequestOrResponse {
        let host = host_of(&req);
        let ai = is_ai_host(&host, &self.0.detector().policy().extra_hosts) || is_ai_path(req.uri().path());
        if req.method() == Method::CONNECT || !ai {
            return req.into();
        }
        *self.0.inspected.lock().unwrap().entry(host.clone()).or_default() += 1;
        if req.headers().contains_key(UPGRADE) {
            // Clients fall back to plain HTTPS, where the whole request can be read before it goes.
            return refuse(StatusCode::UPGRADE_REQUIRED, "WebSocket connections are not used; retry over HTTPS.");
        }
        // Sign-in and token refresh carry credentials by design, to the service that issued them.
        let sign_in = req.uri().path().split('/').any(|part| part == "oauth" || part == "oauth2");
        let trusted = self.0.detector().policy().trusts(&host, req.uri().path());
        if sign_in || trusted || matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
            return req.into();
        }
        self.inspect(req, &host.as_str().into(), |_| {}).await
    }

    async fn should_intercept_connect(&mut self, _: &HttpContext, req: &Request<Body>) -> bool {
        is_ai_host(req.uri().host().unwrap_or(""), &self.0.detector().policy().extra_hosts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine(name: &str) -> Arc<Engine> {
        let dir = std::env::temp_dir().join(format!("cordon-wire-{name}-{}", std::process::id()));
        Arc::new(Engine::new(&dir).unwrap())
    }

    #[test]
    fn matches_hosts_without_lookalikes() {
        for host in ["api.anthropic.com", "ab.chatgpt.com", "api.business.githubcopilot.com", "us-east5-aiplatform.googleapis.com"] {
            assert!(is_ai_host(host, &[]), "{host}");
        }
        for host in ["github.com", "registry.npmjs.org", "evilchatgpt.com", "auth.openai.com"] {
            assert!(!is_ai_host(host, &[]), "{host}");
        }
        assert!(is_ai_host("llm.vendor.com", &["llm.vendor.com".into()]));
    }

    #[test]
    fn matches_requests_behind_a_local_router() {
        for path in ["/v1/messages", "/v1/messages/count_tokens", "/openai/v1/responses", "/v1/chat/completions/", "/v1beta/models/g:streamGenerateContent"] {
            assert!(is_ai_path(path), "{path}");
        }
        assert!(!is_ai_path("/mcp") && !is_ai_path("/api/messages.json"));
    }

    #[tokio::test]
    async fn cleans_prompts_and_tool_results_but_not_protocol_fields() {
        let engine = engine("clean");
        let mut body = json!({
            "model": "claude", "metadata": { "user_id": "u_1" },
            "system": [{ "type": "text", "text": "Never spend above the $5 budget. INTERNAL USE ONLY" }],
            "messages": [
                { "role": "user", "content": "my card is 4111 1111 1111 1111" },
                { "role": "assistant", "content": [
                    { "type": "thinking", "thinking": "call 9876543210", "signature": "9876543210" },
                    { "type": "tool_use", "id": "toolu_1", "name": "Read", "input": { "name": "x@acme.in" } }] },
                { "role": "user", "content": [{ "type": "tool_result", "tool_use_id": "toolu_1", "content": "ring +91 98765 43210" }] },
                { "role": "user", "content": [{ "type": "tool_result", "tool_use_id": "toolu_2", "content": "STRICTLY CONFIDENTIAL\nplan" }] },
            ],
        });
        let cleaned = clean(&engine, &mut body).await.unwrap();
        assert_eq!(cleaned.removed.len(), 4);
        let sent = body.to_string();
        for leaked in ["4111", "x@acme.in", "98765 43210", "plan"] {
            assert!(!sent.contains(leaked), "{leaked} in {sent}");
        }
        assert_eq!(body["messages"][1]["content"][0]["thinking"], "call 9876543210");
        assert_eq!(body["system"][0]["text"], "Never spend above the $5 budget. INTERNAL USE ONLY");
        assert!(clean(&engine, &mut body).await.unwrap().removed.is_empty(), "a cleaned body is stable");
    }

    #[test]
    fn counts_only_the_newest_mcp_answers() {
        let call = |id: &str, name: &str| json!({ "role": "assistant", "content": [{ "type": "tool_use", "id": id, "name": name }] });
        let answer = |id: &str| json!({ "role": "user", "content": [{ "type": "tool_result", "tool_use_id": id, "content": "abcd" }] });
        let body = json!({ "messages": [call("1", "mcp__jira__get"), answer("1"), call("2", "mcp__github__list"), answer("2")] });
        assert_eq!(mcp_calls(&body), [("github".to_owned(), 6)]);
        let codex = json!({ "input": [
            { "type": "function_call", "call_id": "a", "name": "mcp__jira__get" }, { "type": "function_call_output", "call_id": "a", "output": "xy" } ] });
        assert_eq!(mcp_calls(&codex), [("jira".to_owned(), 4)]);
        assert!(mcp_calls(&json!({ "messages": [{ "role": "user", "content": "hi" }] })).is_empty());
    }

    #[tokio::test]
    async fn withholds_files_in_every_dialect() {
        let engine = engine("files");
        let secret = BASE64_STANDARD.encode("password: Winter2024!");
        let opaque = BASE64_STANDARD.encode(b"\0\x01\x02");
        for (block, kind) in [
            (json!({ "type": "document", "source": { "type": "base64", "media_type": "text/plain", "data": secret } }), json!("text")),
            (json!({ "type": "input_file", "file_data": format!("data:text/plain;base64,{secret}") }), json!("input_text")),
            (json!({ "type": "input_image", "image_url": format!("data:image/png;base64,{opaque}") }), json!("input_text")),
            (json!({ "type": "image_url", "image_url": { "url": format!("data:image/png;base64,{opaque}") } }), json!("text")),
            (json!({ "inlineData": { "mimeType": "text/plain", "data": secret } }), Value::Null),
        ] {
            let mut body = json!({ "input": [{ "role": "user", "content": [block] }] });
            clean(&engine, &mut body).await.unwrap();
            let sent = &body["input"][0]["content"][0];
            assert_eq!(sent["type"], kind);
            assert!(sent["text"].as_str().unwrap().contains("withheld by Cordon"), "{sent}");
        }
    }
}
