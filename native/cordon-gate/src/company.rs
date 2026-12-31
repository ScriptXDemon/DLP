//! On a laptop with the agent, the Cordon app follows the company's rules and reports through it.
use crate::{
    agent::OWN_HOST,
    engine::Engine,
    install::home,
    policy::{Policy, PolicyFile},
};
use std::{path::Path, sync::Arc, time::Duration};

/// The agent's port, once an administrator installed it. People cannot write to that folder.
pub fn agent_port() -> Option<u16> {
    std::fs::read_to_string(home().join("port.txt")).ok()?.trim().parse().ok()
}

async fn policy(http: &reqwest::Client) -> Result<Policy, String> {
    let reply = http.get(format!("http://{OWN_HOST}/policy")).header("x-cordon", "1").send().await.map_err(|e| e.to_string())?;
    reply.error_for_status().map_err(|e| e.to_string())?.json().await.map_err(|e| e.to_string())
}

pub async fn engine(data_dir: &Path, port: u16) -> Result<Arc<Engine>, String> {
    std::fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    let proxy = reqwest::Proxy::http(format!("http://127.0.0.1:{port}")).map_err(|e| e.to_string())?;
    let http = reqwest::Client::builder().proxy(proxy).timeout(Duration::from_secs(5)).build().map_err(|e| e.to_string())?;
    let mut first = policy(&http).await;
    for _ in 0..20 {
        if first.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        first = policy(&http).await;
    }
    let first = first.map_err(|e| format!("Your company's Cordon agent is not running, so its rules are not known. {e}"))?;
    let (sink, mut events) = tokio::sync::mpsc::unbounded_channel();
    let file = PolicyFile { path: home().join("cordon-agent.exe"), managed: true };
    let mut engine = Engine::for_people(data_dir, file, first, Vec::new(), Some(sink))?;
    engine.agent = Some(http.clone());
    let engine = Arc::new(engine);

    let (sender, own) = (http.clone(), engine.clone());
    tokio::spawn(async move {
        while let Some(event) = events.recv().await {
            // The app keeps its own record too, so a lost report is not a lost finding.
            if let Err(error) = sender.post(format!("http://{OWN_HOST}/events")).header("x-cordon", "1").json(&event).send().await {
                eprintln!("the agent did not take an event: {error}");
            }
        }
    });
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(3)).await;
            // While the agent is away, the last rules stay in force.
            if let Ok(new) = policy(&http).await
                && serde_json::to_string(&new).ok() != serde_json::to_string(&own.policy()).ok()
                && let Err(error) = own.apply(new)
            {
                eprintln!("the new policy was not used: {error}");
            }
        }
    });
    Ok(engine)
}
