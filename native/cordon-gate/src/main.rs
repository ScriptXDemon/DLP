mod agent;
mod ai;
mod categories;
#[cfg(windows)]
mod clipboard;
mod company;
mod console;
mod detect;
#[cfg(windows)]
mod direct;
mod engine;
mod extract;
mod install;
#[cfg(windows)]
mod linux;
mod malware;
mod origin;
mod policy;
mod programs;
mod service;
mod sites;
mod web;
mod who;
mod wire;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Query, Request, State},
    http::{StatusCode, header::AUTHORIZATION},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use engine::{Checked, Engine, Source};
use policy::Mode;
use wire::audit_sent;
use hudsucker::{
    Proxy,
    certificate_authority::RcgenAuthority,
    hyper::Uri,
    hyper_util::{
        client::legacy::connect::{HttpConnector, proxy::Tunnel},
        rt::TokioIo,
    },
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
    /// The person accepted the warning, so remember what it was about.
    #[serde(default)]
    approve: bool,
}

async fn scan(State(engine): State<App>, Json(input): Json<ScanInput>) -> Json<Value> {
    let mut message = engine.check_text(&input.text).await;
    if input.approve {
        engine.approve(&input.text, &message.findings);
        message = engine.check_text(&input.text).await;
    }
    let note = |place: &str, checked: &Checked| {
        let place = &Source::from(place);
        let held: Vec<_> = checked.findings.iter().filter(|f| f.mode >= Mode::Warn).cloned().collect();
        let clean = checked.error.is_none() && held.is_empty();
        if input.record && clean {
            audit_sent(&engine, place, &checked.findings, false);
        } else if input.record {
            let blocked = checked.error.is_some() || held.iter().any(|f| f.mode == Mode::Block);
            engine.audit(place, if blocked { "blocked" } else { "warned" }, &held, checked.error.as_deref(), false);
        }
        clean
    };
    let mut allowed = note("message", &message);
    let mut files = Vec::new();
    for file in &input.files {
        let read = async {
            // One byte past the limit is enough to refuse it; the app takes files of 2 GB.
            let mut bytes = Vec::new();
            tokio::fs::File::open(&file.path).await?.take(extract::MAX_FILE as u64 + 1).read_to_end(&mut bytes).await?;
            std::io::Result::Ok(bytes)
        };
        let checked = match read.await {
            Ok(bytes) => {
                if input.approve {
                    engine.approve_file(&file.name, bytes.clone()).await;
                }
                engine.check_file(&file.name, bytes).await
            }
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
        "policy": engine.policy(),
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

/// The certificate authority that opens AI traffic, and its own certificate for the CLIs to trust.
fn new_ca(key: KeyPair) -> Result<(RcgenAuthority, String), String> {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, "Cordon privacy gate");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let certificate = params.self_signed(&key).map_err(|e| e.to_string())?.pem();
    Ok((RcgenAuthority::new(Issuer::new(params, key), 1_000, aws_lc_rs::default_provider()), certificate))
}

/// Says why a site did not answer, in place of an empty page.
fn unreachable(error: &dyn std::error::Error) -> hudsucker::hyper::Response<hudsucker::Body> {
    let mut why = error.to_string();
    let mut source = error.source();
    while let Some(inner) = source {
        why += &format!(": {inner}");
        source = inner.source();
    }
    eprintln!("a site did not answer: {why}");
    let body = hudsucker::Body::from(format!("Cordon could not reach this site. {why}"));
    hudsucker::hyper::Response::builder().status(502).header("content-type", "text/plain; charset=utf-8").body(body).expect("static response")
}

/// How connections leave. The app's check goes through the laptop's agent while nothing else may
/// reach the web, and otherwise straight out.
#[derive(Clone)]
struct Way {
    straight: HttpConnector,
    agent: Option<(Tunnel<HttpConnector>, Arc<Engine>)>,
}

impl Way {
    fn new(agent: Option<(u16, Arc<Engine>)>) -> Self {
        let mut straight = HttpConnector::new();
        // The caller adds TLS on top.
        straight.enforce_http(false);
        let tunnel = |port| Tunnel::new(format!("http://127.0.0.1:{port}").parse().expect("static address"), straight.clone());
        Self { agent: agent.map(|(port, engine)| (tunnel(port), engine)), straight }
    }
}

impl tower_service::Service<Uri> for Way {
    type Response = TokioIo<tokio::net::TcpStream>;
    type Error = Box<dyn std::error::Error + Send + Sync>;
    type Future = std::pin::Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _: &mut std::task::Context<'_>) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, to: Uri) -> Self::Future {
        let near = policy::is_local_url(&to.to_string());
        match &self.agent {
            Some((tunnel, engine)) if !near && engine.detector().policy().block_direct => {
                let mut tunnel = tunnel.clone();
                Box::pin(async move { Ok(tunnel.call(to).await?) })
            }
            _ => {
                let mut straight = self.straight.clone();
                Box::pin(async move { Ok(straight.call(to).await?) })
            }
        }
    }
}

async fn proxy<H, W>(listener: TcpListener, ca: RcgenAuthority, http: H, socket: W, way: Way) -> Result<(), String>
where
    H: hudsucker::HttpHandler,
    W: hudsucker::WebSocketHandler,
{
    let tls = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_platform_verifier()
        .map_err(|e| e.to_string())?
        .with_no_client_auth();
    let connector = hyper_rustls::HttpsConnectorBuilder::new()
        .with_tls_config(tls.clone())
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .wrap_connector(way);
    let mut client = hudsucker::hyper_util::client::legacy::Client::builder(hudsucker::hyper_util::rt::TokioExecutor::new());
    client.http1_title_case_headers(true).http1_preserve_header_case(true).http2_max_header_list_size(1024 * 1024);
    Proxy::builder()
        .with_listener(listener)
        .with_ca(ca)
        .with_http_connector(connector)
        // Google's pages answer with more headers than the usual 16 KB.
        .with_client(client)
        .with_http_handler(http)
        .with_websocket_handler(socket)
        .with_websocket_connector(hudsucker::tokio_tungstenite::Connector::Rustls(Arc::new(tls)))
        .build()
        .map_err(|e| e.to_string())?
        .start()
        .await
        .map_err(|e| format!("The proxy stopped: {e}"))
}

async fn run() -> Result<(), String> {
    let mut args = std::env::args_os().skip(1);
    let data_dir = match (args.next(), args.next()) {
        (Some(flag), Some(dir)) if flag == "--data-dir" => PathBuf::from(dir),
        (Some(role), Some(command)) if role == "agent" => {
            let rest: Vec<String> = args.map(|arg| arg.to_string_lossy().into_owned()).collect();
            return service::command(&command.to_string_lossy(), &rest).await;
        }
        (Some(role), Some(first)) if role == "console" => {
            let rest: Vec<String> = std::iter::once(first).chain(args).map(|arg| arg.to_string_lossy().into_owned()).collect();
            return console::command(&rest).await;
        }
        _ => return Err("usage: cordon-gate --data-dir <folder> | agent <command> | console --data-dir <folder>".into()),
    };
    let text = |e: &dyn std::fmt::Display| e.to_string();
    // `--agent` points at an agent that is not installed, for testing.
    let agent = args.next().filter(|flag| flag == "--agent").and_then(|_| args.next()?.to_str()?.parse().ok());
    let agent = company::agent_port().or(agent);
    let engine = match agent {
        Some(port) => company::engine(&data_dir, port).await?,
        None => Arc::new(Engine::new(&data_dir)?),
    };
    let token = random_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>();

    // The key lives only in this process, and nothing but the CLIs Cordon starts trusts it.
    let (ca, certificate) = new_ca(KeyPair::generate().map_err(|e| text(&e))?)?;
    let ca_path = data_dir.join("ca-bundle.pem");
    write_ca_bundle(&ca_path, &certificate).map_err(|e| text(&e))?;
    let proxy_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.map_err(|e| text(&e))?;
    let proxy_port = proxy_listener.local_addr().map_err(|e| text(&e))?.port();
    let proxy = proxy(proxy_listener, ca, wire::Gate(engine.clone()), hudsucker::NoopHandler::default(), Way::new(agent.map(|port| (port, engine.clone()))));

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
        result = proxy => result,
        result = axum::serve(api_listener, api) => Err(format!("The API stopped: {result:?}")),
        // The app holds the other end of stdin, so its exit or crash ends this process too.
        () = async { let _ = tokio::io::stdin().read_to_end(&mut Vec::new()).await; } => Ok(()),
    }
}

fn main() {
    // One crypto library for the proxy, the console and every outgoing call.
    let _ = aws_lc_rs::default_provider().install_default();
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("runtime");
    let result = runtime.block_on(run());
    // A pending stdin read would otherwise hold the runtime open.
    runtime.shutdown_background();
    if let Err(error) = result {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
