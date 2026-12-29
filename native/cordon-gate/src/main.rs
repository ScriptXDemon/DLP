mod ai;
mod detect;
mod engine;
mod extract;
mod policy;
mod wire;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Query, Request, State},
    http::{StatusCode, header::AUTHORIZATION},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use engine::{Checked, Engine};
use hudsucker::{
    Proxy,
    certificate_authority::RcgenAuthority,
    rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose},
    rustls::{ClientConfig, crypto::aws_lc_rs},
};
use rustls_platform_verifier::BuilderVerifierExt;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{net::Ipv4Addr, path::PathBuf, sync::Arc};
use tokio::{io::AsyncReadExt, net::TcpListener};

pub fn random_bytes() -> [u8; 32] {
    use hudsucker::rustls::crypto::SecureRandom;
    let mut bytes = [0; 32];
    let random: &dyn SecureRandom = aws_lc_rs::default_provider().secure_random;
    random.fill(&mut bytes).expect("the system random source works");
    bytes
}

type App = Arc<Engine>;
type Failure = (StatusCode, Json<Value>);

fn failure(message: String) -> Failure {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": message })))
}

#[derive(Deserialize)]
struct ScanFile {
    path: PathBuf,
    name: String,
}

#[derive(Deserialize)]
struct ScanInput {
    #[serde(default)]
    text: String,
    #[serde(default)]
    files: Vec<ScanFile>,
    /// Off while the person is only previewing, so the log holds one entry per attempt.
    #[serde(default)]
    record: bool,
}

async fn scan(State(engine): State<App>, Json(input): Json<ScanInput>) -> Json<Value> {
    let message = engine.check_text(&input.text).await;
    let mut allowed = message.error.is_none() && message.findings.is_empty();
    let note = |place: &str, checked: &Checked| {
        let clean = checked.error.is_none() && checked.findings.is_empty();
        if input.record && !clean {
            engine.audit(place, "blocked", &checked.findings, checked.error.as_deref(), false);
        }
        clean
    };
    note("message", &message);
    let mut files = Vec::new();
    for file in &input.files {
        let checked = match tokio::fs::read(&file.path).await {
            Ok(bytes) => engine.check_file(&file.name, bytes).await,
            Err(_) => Checked {
                findings: Vec::new(),
                error: Some(format!("{} cannot be checked: it could not be opened.", file.name)),
                redacted_text: None,
            },
        };
        allowed &= note("attachment", &checked);
        files.push(json!({ "name": file.name, "result": checked }));
    }
    Json(json!({ "allowed": allowed, "message": message, "files": files }))
}

fn policy_view(engine: &Engine) -> Value {
    json!({
        "policy": engine.detector().policy(),
        "managed": engine.file.managed,
        "path": engine.file.path,
        "categories": policy::CATEGORIES.iter().map(|(id, label)| json!({ "id": id, "label": label })).collect::<Vec<_>>(),
    })
}

async fn get_policy(State(engine): State<App>) -> Json<Value> {
    Json(policy_view(&engine))
}

async fn put_policy(State(engine): State<App>, Json(policy): Json<Value>) -> Result<Json<Value>, Failure> {
    let policy = serde_json::from_value(policy).map_err(|e| failure(e.to_string()))?;
    engine.set_policy(policy).map_err(failure)?;
    Ok(Json(policy_view(&engine)))
}

async fn status(State(engine): State<App>) -> Json<Value> {
    let detector = engine.detector();
    let ai = &detector.policy().ai;
    let model = if ai.enabled {
        match engine.classifier.health(ai).await {
            Ok(models) => json!({ "state": "ready", "models": models }),
            Err(error) => json!({ "state": "offline", "error": error }),
        }
    } else {
        json!({ "state": "off" })
    };
    Json(json!({ "model": model, "inspected": *engine.inspected.lock().unwrap() }))
}

#[derive(Deserialize)]
struct AuditQuery {
    limit: Option<usize>,
}

async fn audit(State(engine): State<App>, Query(query): Query<AuditQuery>) -> Json<Value> {
    Json(json!({ "entries": engine.recent_audit(query.limit.unwrap_or(100).min(1000)) }))
}

/// The CLIs take one bundle in place of the system roots, so it must hold those roots too.
fn write_ca_bundle(path: &PathBuf, own: &str) -> std::io::Result<()> {
    use base64::{Engine as _, prelude::BASE64_STANDARD};
    let mut bundle = own.to_owned();
    let native = rustls_native_certs::load_native_certs().certs;
    for der in webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().chain(&native) {
        bundle.push_str("-----BEGIN CERTIFICATE-----\n");
        for line in BASE64_STANDARD.encode(der).as_bytes().chunks(64) {
            bundle.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
            bundle.push('\n');
        }
        bundle.push_str("-----END CERTIFICATE-----\n");
    }
    std::fs::write(path, bundle)
}

async fn run() -> Result<(), String> {
    let mut args = std::env::args_os().skip(1);
    let data_dir = match (args.next(), args.next()) {
        (Some(flag), Some(dir)) if flag == "--data-dir" => PathBuf::from(dir),
        _ => return Err("usage: cordon-gate --data-dir <folder>".into()),
    };
    let text = |e: &dyn std::fmt::Display| e.to_string();
    let engine = Arc::new(Engine::new(&data_dir)?);
    let token = random_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>();

    // The key lives only in this process, and nothing but the CLIs Cordon starts trusts it.
    let key = KeyPair::generate().map_err(|e| text(&e))?;
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, "Cordon privacy gate");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let certificate = params.self_signed(&key).map_err(|e| text(&e))?;
    let ca_path = data_dir.join("ca-bundle.pem");
    write_ca_bundle(&ca_path, &certificate.pem()).map_err(|e| text(&e))?;
    let provider = aws_lc_rs::default_provider();
    let ca = RcgenAuthority::new(Issuer::new(params, key), 1_000, provider.clone());

    let tls = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| text(&e))?
        .with_platform_verifier()
        .map_err(|e| text(&e))?
        .with_no_client_auth();
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls)
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .build();
    let proxy_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.map_err(|e| text(&e))?;
    let proxy_port = proxy_listener.local_addr().map_err(|e| text(&e))?.port();
    let proxy = Proxy::builder()
        .with_listener(proxy_listener)
        .with_ca(ca)
        .with_http_connector(connector)
        .with_http_handler(wire::Gate(engine.clone()))
        .build()
        .map_err(|e| text(&e))?;

    let expected = format!("Bearer {token}");
    let api = Router::new()
        .route("/scan", post(scan))
        .route("/policy", get(get_policy).put(put_policy))
        .route("/status", get(status))
        .route("/audit", get(audit))
        .layer(DefaultBodyLimit::max(32 * 1024 * 1024))
        .layer(middleware::from_fn(move |req: Request, next: Next| {
            let authorized = req.headers().get(AUTHORIZATION).is_some_and(|h| h.as_bytes() == expected.as_bytes());
            async move {
                if authorized { next.run(req).await } else { StatusCode::UNAUTHORIZED.into_response() as Response }
            }
        }))
        .with_state(engine);
    let api_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.map_err(|e| text(&e))?;
    let api_port = api_listener.local_addr().map_err(|e| text(&e))?.port();

    println!("{}", json!({ "apiPort": api_port, "proxyPort": proxy_port, "token": token, "caPath": ca_path }));

    tokio::select! {
        result = proxy.start() => Err(format!("The proxy stopped: {result:?}")),
        result = axum::serve(api_listener, api) => Err(format!("The API stopped: {result:?}")),
        // The app holds the other end of stdin, so its exit or crash ends this process too.
        () = async { let _ = tokio::io::stdin().read_to_end(&mut Vec::new()).await; } => Ok(()),
    }
}

fn main() {
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("runtime");
    let result = runtime.block_on(run());
    // A pending stdin read would otherwise hold the runtime open.
    runtime.shutdown_background();
    if let Err(error) = result {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
