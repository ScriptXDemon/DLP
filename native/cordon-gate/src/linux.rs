//! AI programs and local models that run in Linux on this laptop: in Docker containers and in WSL.
//! Windows does not show their processes, so Docker's engine and the distributions are asked.
use crate::{agent::Agent, policy::Mode, programs::{linux_tool, system}, who::Who};
use serde_json::Value;
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::windows::named_pipe::ClientOptions, time::{sleep, timeout}};

pub const DOCKER: &str = "com.docker.backend.exe";
/// Lists every process: its number and its words, each after a tab.
const LIST: &str = r"for p in /proc/[0-9]*; do printf '%s\t' ${p#/proc/}; tr '\000\012' '\011 ' <$p/cmdline; echo; done 2>/dev/null";

/// Asks Docker's engine, which answers on a pipe with these names.
async fn docker(method: &str, path: &str) -> Option<Value> {
    // Tokio lets the other side learn who asks, but not act as this service.
    let mut pipe = ["docker_engine", "dockerDesktopLinuxEngine"].iter().find_map(|name| ClientOptions::new().open(format!(r"\\.\pipe\{name}")).ok())?;
    let ask = async {
        pipe.write_all(format!("{method} {path} HTTP/1.0\r\nHost: docker\r\nContent-Length: 0\r\n\r\n").as_bytes()).await.ok()?;
        let mut answer = Vec::new();
        // The pipe may end with an error once everything was read.
        let _ = (&mut pipe).take(8_000_000).read_to_end(&mut answer).await;
        let body = answer.windows(4).position(|four| four == b"\r\n\r\n")? + 4;
        answer.starts_with(b"HTTP/1.0 2").then(|| serde_json::from_slice(&answer[body..]).unwrap_or_default())
    };
    timeout(Duration::from_secs(20), ask).await.ok()?
}

async fn containers() -> Vec<Value> {
    docker("GET", "/containers/json").await.and_then(|list| list.as_array().cloned()).unwrap_or_default()
}

fn ports(container: &Value) -> impl Iterator<Item = u16> {
    container["Ports"].as_array().into_iter().flatten().filter_map(|port| port["PublicPort"].as_u64()).map(|port| port as u16)
}

/// The container that answers at this port of the laptop.
pub async fn container_at(port: u16) -> Option<String> {
    containers().await.iter().find(|one| ports(one).any(|public| public == port)).and_then(|one| one["Id"].as_str().map(str::to_owned))
}

/// Docker does not start a container again that was stopped this way, whatever its restart setting.
pub async fn stop_container(id: &str) {
    docker("POST", &format!("/containers/{id}/stop?t=5")).await;
}

/// The AI tool in what `docker top` says.
fn tool_in(top: &Value) -> Option<&'static str> {
    top["Processes"].as_array()?.iter().filter_map(|row| row.as_array()?.last()?.as_str()).find_map(|command| linux_tool(command.split_whitespace()))
}

/// Stops containers in which an AI tool or a local model runs, whatever the image is called.
/// shortcut: the whole container is stopped, also when the tool was only started inside one that does other work
pub async fn watch_docker(agent: Arc<Agent>) {
    loop {
        sleep(Duration::from_secs(15)).await;
        if !agent.limits_programs() {
            continue;
        }
        // Docker itself runs as the person who started it.
        let Some(who) = system::processes().iter().find(|(_, (_, name))| name.eq_ignore_ascii_case(DOCKER)).and_then(|(pid, _)| system::process(*pid)) else { continue };
        for container in containers().await {
            let Some(id) = container["Id"].as_str() else { continue };
            if ports(&container).any(|port| agent.checks_with(port)) {
                continue;
            }
            let Some(name) = docker("GET", &format!("/containers/{id}/top?ps_args=-eo%20pid,args")).await.as_ref().and_then(tool_in) else { continue };
            if agent.outside_program(&who, &format!("{name} in Docker")) == Mode::Block {
                stop_container(id).await;
            }
        }
    }
}

/// Which of the listed processes of a distribution to end.
pub fn to_end(agent: &Agent, who: &Who, list: &str) -> Vec<u32> {
    // The company's checking model may itself run in WSL, where its port says nothing about its process.
    let checks = agent.local_checks();
    let listeners = system::listeners();
    let check_in_linux = checks.iter().any(|port| !listeners.iter().any(|(at, pid)| at.port() == *port && system::process(*pid).is_some_and(|who| !who.process.eq_ignore_ascii_case("wslrelay.exe"))));
    list.lines()
        .filter_map(|line| {
            let (pid, words) = line.split_once('\t')?;
            let name = linux_tool(words.split('\t').filter(|word| !word.is_empty()))?;
            if check_in_linux && ["Ollama", "llama.cpp", "vLLM", "SGLang"].contains(&name) {
                return None;
            }
            // Named like the program, so that "Never opened" holds in Linux too.
            let file = words.split('\t').next()?.rsplit('/').next()?;
            let inside = Who { user: who.user.clone(), process: file.into(), path: String::new() };
            (agent.outside_program(&inside, &format!("{name} in WSL")) == Mode::Block).then(|| pid.parse().ok())?
        })
        .collect()
}

/// Runs `wsl.exe`, which only works as the person whose distributions they are.
async fn wsl(args: &[&str]) -> Option<String> {
    let program = PathBuf::from(std::env::var_os("ProgramFiles")?).join(r"WSL\wsl.exe");
    let mut command = std::process::Command::new(program);
    command.args(args).env("WSL_UTF8", "1").stdin(std::process::Stdio::null());
    let output = tokio::task::spawn_blocking(move || command.output()).await.ok()?.ok()?;
    output.status.success().then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Shows the agent what runs in the distributions that are awake, and ends what it says. A sleeping one is not woken.
/// shortcut: a person can end this helper, though the web stays closed to WSL; run it from the service with the person's token if that matters
pub async fn watch_wsl(http: reqwest::Client) {
    loop {
        sleep(Duration::from_secs(30)).await;
        let Some(running) = wsl(&["--list", "--running", "--quiet"]).await else { continue };
        for name in running.lines().map(str::trim).filter(|name| !name.is_empty() && !name.starts_with("docker-desktop")) {
            let Some(list) = wsl(&["-d", name, "-u", "root", "-e", "sh", "-c", LIST]).await else { continue };
            let Ok(reply) = http.post(format!("http://{}/linux", crate::agent::OWN_HOST)).header("x-cordon", "1").body(list).send().await else { continue };
            let end: Vec<u32> = reply.json().await.unwrap_or_default();
            if !end.is_empty() {
                let end: Vec<_> = end.iter().map(u32::to_string).collect();
                wsl(&["-d", name, "-u", "root", "-e", "sh", "-c", &format!("kill -9 {}", end.join(" "))]).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_ai_tools_in_containers_whatever_the_image_is_called() {
        let top = |commands: &[&str]| serde_json::json!({ "Titles": ["PID", "COMMAND"], "Processes": commands.iter().map(|c| vec!["1", c]).collect::<Vec<_>>() });
        assert_eq!(tool_in(&top(&["sh /start.sh", "/bin/ollama serve"])), Some("Ollama"));
        assert_eq!(tool_in(&top(&["/sbin/docker-init -- python -m services.main", "postgres: checkpointer", "minio server /data"])), None);
        assert_eq!(tool_in(&Value::Null), None);
    }
}
