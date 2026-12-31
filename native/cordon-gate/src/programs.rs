//! Ends AI programs that run outside the Cordon app. The agent refuses their traffic as well, so a
//! renamed or unknown program still gets nowhere.
use crate::{agent::Agent, policy::Mode};
use serde_json::Value;
use std::{collections::{HashMap, HashSet}, net::SocketAddr, path::{Path, PathBuf}, sync::Arc, time::{Duration, Instant, SystemTime}};

pub struct Program {
    pub name: &'static str,
    /// File names in lower case, without `.exe`.
    files: &'static [&'static str],
    /// The product name inside the file, which stays when the file is renamed.
    products: &'static [&'static str],
    /// Who signed it. Only makers whose every program is an AI program.
    signers: &'static [&'static str],
}

const fn program(name: &'static str, files: &'static [&'static str], products: &'static [&'static str], signers: &'static [&'static str]) -> Program {
    Program { name, files, products, signers }
}

const PROGRAMS: &[Program] = &[
    program("Claude Code", &[], &["claude code"], &[]),
    program("Claude", &["claude"], &["claude"], &["anthropic, pbc"]),
    program("Codex", &["codex", "codex-tui", "codex-x86_64-pc-windows-msvc", "codex-aarch64-pc-windows-msvc"], &["codex"], &[]),
    program("ChatGPT", &["chatgpt", "chatgpt atlas"], &["chatgpt", "chatgpt atlas"], &["openai, l.l.c.", "openai, llc", "openai opco, llc", "openai"]),
    program("Antigravity", &["antigravity", "antigravity ide", "agy"], &["antigravity", "antigravity ide"], &[]),
    program("Gemini", &["gemini"], &["gemini", "gemini cli"], &[]),
    program("Cursor", &["cursor", "cursor-agent"], &["cursor"], &["anysphere, inc.", "anysphere, inc"]),
    program("Windsurf", &["windsurf", "devin"], &["windsurf", "devin"], &["exafunction, inc.", "exafunction, inc", "cognition ai, inc."]),
    program("Kiro", &["kiro", "kiro-cli"], &["kiro"], &[]),
    program("Trae", &["trae"], &["trae"], &[]),
    program("Zed", &["zed"], &["zed"], &["zed industries, inc."]),
    program("GitHub Copilot", &["copilot", "copilot-launcher", "copilot-runtime"], &["github copilot", "github copilot cli"], &[]),
    program("Microsoft Copilot", &["mscopilot", "m365copilot"], &["microsoft copilot", "copilot"], &[]),
    program("Perplexity", &["perplexity", "comet"], &["perplexity", "comet"], &["perplexity ai, inc.", "perplexity ai"]),
    program("Grok", &["grok"], &["grok"], &["x.ai corp", "x.ai llc"]),
    program("T3 Code", &["t3 code", "t3 code (beta)"], &["t3 code", "t3 code (beta)"], &["t3 tools inc"]),
    program("OpenCode", &["opencode"], &["opencode"], &["anomaly innovations, inc"]),
    program("Goose", &["goose", "goosed"], &["goose"], &[]),
    program("Amp", &["amp"], &["amp"], &[]),
    program("Muse Code", &["muse"], &["muse code"], &[]),
    program("DeepSeek", &["deepseek"], &["deepseek"], &[]),
    program("Kimi", &["kimi"], &["kimi", "kimi code"], &[]),
    program("Doubao", &["doubao"], &["doubao"], &[]),
    program("Ollama", &["ollama", "ollama app"], &["ollama"], &["ollama inc."]),
    program("LM Studio", &["lm studio", "lms"], &["lm studio"], &["element labs, inc.", "element labs inc."]),
    program("Jan", &["jan"], &["jan"], &["menlo research pte. ltd."]),
    program("GPT4All", &["gpt4all"], &["gpt4all"], &["nomic, inc."]),
    program("Msty", &["msty", "mstystudio"], &["msty", "msty studio"], &[]),
    program("AnythingLLM", &["anythingllm"], &["anythingllm"], &["mintplex labs inc."]),
    program("Cherry Studio", &["cherry studio"], &["cherry studio"], &[]),
    program("Chatbox", &["chatbox"], &["chatbox"], &[]),
    program("KoboldCpp", &["koboldcpp"], &["koboldcpp"], &[]),
    program("llama.cpp", &["llama-server", "llama-cli", "llama-run", "llamafile", "com.docker.llama-server"], &[], &[]),
];

/// What a file says about itself.
#[derive(Default)]
pub struct Label {
    pub product: String,
    pub signer: String,
    pub bytes: u64,
}

pub fn identify(file: &str, label: &Label) -> Option<&'static Program> {
    let file = file.to_ascii_lowercase();
    let file = file.strip_suffix(".exe").unwrap_or(&file);
    let (product, signer) = (label.product.trim().to_ascii_lowercase(), label.signer.trim().to_ascii_lowercase());
    let find = |matches: &dyn Fn(&Program) -> bool| PROGRAMS.iter().find(|program| matches(program));
    // A product name is the best evidence. Common words as file names count only when nothing speaks against them.
    find(&|p| p.products.contains(&product.as_str()))
        .or_else(|| if product.is_empty() { find(&|p| p.files.contains(&file)) } else { None })
        .or_else(|| find(&|p| !signer.is_empty() && p.signers.iter().any(|name| signer.starts_with(name))))
        // shortcut: Antigravity's `agy.exe` says only that Google signed it, so its size (319 MB) tells it from Google's small tools
        .or_else(|| if product.is_empty() && signer == "google llc" && label.bytes > 100_000_000 { find(&|p| p.name == "Antigravity") } else { None })
}

/// Programs that run other people's scripts, and AI tools by the script or module they are started with.
const RUNNERS: &[&str] = &["node", "bun", "deno", "python", "pythonw", "python3", "py"];
const SCRIPTS: &[(&str, &str)] = &[
    ("\\@google\\gemini-cli\\", "Gemini"),
    ("\\@openai\\codex\\", "Codex"),
    ("\\@anthropic-ai\\claude-code\\", "Claude Code"),
    ("\\@github\\copilot\\", "GitHub Copilot"),
    ("\\@qwen-code\\qwen-code\\", "Qwen Code"),
    ("\\@sourcegraph\\amp\\", "Amp"),
    ("\\pi-coding-agent\\", "Pi"),
    ("\\opencode-ai\\", "OpenCode"),
    ("\\scripts\\aider", "Aider"),
    ("\\scripts\\interpreter", "Open Interpreter"),
];
const MODULES: &[(&str, &str)] = &[("aider", "Aider"), ("interpreter", "Open Interpreter"), ("vllm", "vLLM"), ("llama_cpp", "llama.cpp"), ("sglang", "SGLang")];

/// The AI tool a runner such as Node.js was started with.
fn script(file: &str, command: &str) -> Option<&'static str> {
    let file = file.to_ascii_lowercase();
    if !RUNNERS.contains(&file.strip_suffix(".exe").unwrap_or(&file)) {
        return None;
    }
    started_with(arguments(command).into_iter().skip(1))
}

fn started_with(mut words: impl Iterator<Item = String>) -> Option<&'static str> {
    // Only the script itself counts, so an editor or `npm install` that names such a tool goes on.
    while let Some(word) = words.next() {
        if word == "-m" {
            let module = words.next()?;
            return MODULES.iter().find(|(name, _)| module == *name || module.strip_prefix(name).is_some_and(|rest| rest.starts_with('.'))).map(|(_, tool)| *tool);
        }
        if !word.starts_with('-') {
            let word = word.replace('/', "\\");
            return SCRIPTS.iter().find(|(part, _)| word.contains(part)).map(|(_, tool)| *tool);
        }
    }
    None
}

/// The AI tool behind a command in Linux, where files say nothing about who made them.
pub fn linux_tool<'a>(words: impl Iterator<Item = &'a str>) -> Option<&'static str> {
    let named = |word: &str| {
        let file = word.rsplit('/').next().unwrap_or(word);
        // `zed` is also the event service of the ZFS file system.
        identify(file, &Label::default()).map(|program| program.name).filter(|name| *name != "Zed").or_else(|| MODULES.iter().find(|(name, _)| *name == file).map(|(_, tool)| *tool))
    };
    let words: Vec<String> = words.map(str::to_lowercase).collect();
    let first = words.first()?;
    // `python3.12` runs scripts as `python` does.
    let runner = first.rsplit('/').next()?.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    if !RUNNERS.contains(&runner) {
        return named(first);
    }
    // A script is often a link in a folder of programs, such as `/usr/bin/gemini`.
    started_with(words.iter().skip(1).cloned()).or_else(|| words[1..].iter().find(|word| !word.starts_with('-')).filter(|_| !words.contains(&"-m".into())).and_then(|word| named(word)))
}

/// The words of a command in lower case, without their quotes.
fn arguments(command: &str) -> Vec<String> {
    let (mut words, mut quoted) = (vec![String::new()], false);
    for c in command.chars() {
        match c {
            '"' => quoted = !quoted,
            c if c.is_whitespace() && !quoted => words.push(String::new()),
            c => words.last_mut().unwrap().extend(c.to_lowercase()),
        }
    }
    words.retain(|word| !word.is_empty());
    words
}

/// Whether an answer to `/v1/models` is a list of AI models.
fn lists_models(answer: &Value) -> bool {
    answer["data"].as_array().is_some_and(|models| models.iter().any(|model| model["id"].is_string() && (model["object"] == "model" || answer["object"] == "list")))
}

/// Asks a program that waits for connections whether it offers AI models. Whatever its name is, a local model must
/// answer this for other programs to use it.
async fn offers_models(http: &reqwest::Client, at: SocketAddr) -> bool {
    let Ok(mut answer) = http.get(format!("http://{at}/v1/models")).timeout(Duration::from_secs(5)).send().await else { return false };
    let mut body = Vec::new();
    while let Ok(Some(part)) = answer.chunk().await {
        body.extend_from_slice(&part);
        if body.len() > 1_000_000 {
            return false;
        }
    }
    serde_json::from_slice(&body).is_ok_and(|answer| lists_models(&answer))
}

/// When to ask, in seconds after a program began to listen. A large model takes a while to load.
const ASK_AFTER: [u64; 4] = [0, 10, 60, 300];
/// These pass connections on for others, and ending them would end much more than a model.
/// shortcut: a model in WSL is ended by its name only (see `linux.rs`), so a renamed one goes on
const RELAYS: &[&str] = &["wslrelay.exe", "svchost.exe"];

/// Ends unknown programs that offer AI models on this computer, except the model Cordon checks with.
async fn watch_servers(agent: Arc<Agent>, only: Option<PathBuf>) {
    let http = crate::ai::local_client();
    let mut asked: HashMap<(SocketAddr, u32), (Instant, usize)> = HashMap::new();
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        if !agent.limits_programs() {
            asked.clear();
            continue;
        }
        let listeners = system::listeners();
        asked.retain(|at, _| listeners.contains(at));
        let all = system::processes();
        for (at, pid) in listeners {
            let (since, times) = asked.entry((at, pid)).or_insert((Instant::now(), 0));
            if pid == std::process::id() || agent.checks_with(at.port()) || ASK_AFTER.get(*times).is_none_or(|after| since.elapsed().as_secs() < *after) {
                continue;
            }
            *times += 1;
            let Some(who) = system::process(pid).filter(|who| !who.path.is_empty()) else { continue };
            if only.as_ref().is_some_and(|folder| !Path::new(&who.path).starts_with(folder)) || RELAYS.iter().any(|name| who.process.eq_ignore_ascii_case(name)) || under_cordon(pid, &all, |app| agent.is_app(app)) {
                continue;
            }
            let (agent, http) = (agent.clone(), http.clone());
            tokio::spawn(async move {
                // The number may belong to another program by the time the answer is here.
                if !offers_models(&http, at).await || system::process(pid).as_ref() != Some(&who) {
                    return;
                }
                // Docker answers for its containers, and only the one with the model has to go.
                #[cfg(windows)]
                if who.process.eq_ignore_ascii_case(crate::linux::DOCKER) {
                    if let Some(id) = crate::linux::container_at(at.port()).await
                        && agent.outside_program(&who, "Local AI model in Docker") == Mode::Block
                    {
                        crate::linux::stop_container(&id).await;
                    }
                    return;
                }
                if agent.outside_program(&who, "Local AI model") == Mode::Block {
                    system::end(pid);
                }
            });
        }
    }
}

/// Whether `pid` runs under the Cordon app, which starts the same tools with its own check around them.
/// `is_app` tells the app from another program with its name.
/// shortcut: a copy of the whole app folder with another `Cordon.exe` keeps a tool alive, though its traffic is refused; sign the app to close that
fn under_cordon(pid: u32, all: &HashMap<u32, (u32, String)>, is_app: impl Fn(u32) -> bool) -> bool {
    let mut at = pid;
    for _ in 0..32 {
        let Some((parent, name)) = all.get(&at) else { return false };
        // Its own name says nothing about who started it.
        if at != pid && name.eq_ignore_ascii_case("Cordon.exe") && is_app(at) {
            return true;
        }
        if *parent == at || *parent == 0 {
            return false;
        }
        at = *parent;
    }
    false
}

/// Looks at every new process once, and at AI programs until they are gone. `only` limits it to programs in one folder, for tests on a
/// computer where other AI programs must keep running.
/// shortcut: once a second, so a short command can finish first; its traffic is refused either way
pub async fn watch(agent: Arc<Agent>, only: Option<PathBuf>) {
    tokio::spawn(watch_servers(agent.clone(), only.clone()));
    let mut seen: HashSet<u32> = HashSet::new();
    let mut known: HashMap<String, (Option<SystemTime>, Option<&'static Program>)> = HashMap::new();
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        if !agent.limits_programs() {
            seen.clear();
            continue;
        }
        let all = system::processes();
        seen.retain(|pid| all.contains_key(pid));
        for pid in all.keys().copied().collect::<Vec<_>>() {
            if !seen.insert(pid) {
                continue;
            }
            let Some(who) = system::process(pid).filter(|who| !who.path.is_empty()) else { continue };
            if only.as_ref().is_some_and(|folder| !Path::new(&who.path).starts_with(folder)) {
                continue;
            }
            let changed = std::fs::metadata(&who.path).and_then(|file| file.modified()).ok();
            let program = match known.get(&who.path) {
                Some((at, program)) if *at == changed => *program,
                _ => {
                    let program = identify(&who.process, &system::label(&who.path));
                    known.insert(who.path.clone(), (changed, program));
                    program
                }
            };
            let name = program.map(|program| program.name).or_else(|| script(&who.process, &system::command_line(pid).unwrap_or_default()));
            let Some(name) = name.filter(|_| !under_cordon(pid, &all, |app| agent.is_app(app))) else { continue };
            // Looked at again next time, since the policy may turn stricter while it runs.
            seen.remove(&pid);
            if agent.outside_program(&who, name) == Mode::Block {
                system::end(pid);
            }
        }
    }
}

#[cfg(windows)]
pub mod system {
    use super::Label;
    pub use crate::who::system::{command_line, listeners, process};
    use crate::who::system::Closing;
    use std::{collections::HashMap, ffi::c_void};
    use windows::{
        Win32::{
            Security::Cryptography::{
                CERT_CONTEXT, CERT_FIND_SUBJECT_CERT, CERT_INFO, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE, CMSG_SIGNER_INFO,
                CMSG_SIGNER_INFO_PARAM, CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext, CertGetNameStringW, CryptMsgClose, CryptMsgGetParam, CryptQueryObject, HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
            },
            Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW},
            System::{
                Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS},
                Threading::{OpenProcess, PROCESS_TERMINATE, TerminateProcess},
            },
        },
        core::HSTRING,
    };

    /// Every process: its parent and its file name.
    pub fn processes() -> HashMap<u32, (u32, String)> {
        let mut all = HashMap::new();
        // SAFETY: the entry carries its own size and outlives the calls; the handle is closed on drop.
        unsafe {
            let Ok(list) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).map(Closing) else { return all };
            let mut entry = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
            let mut more = Process32FirstW(list.0, &mut entry).is_ok();
            while more {
                let length = entry.szExeFile.iter().position(|c| *c == 0).unwrap_or(0);
                all.insert(entry.th32ProcessID, (entry.th32ParentProcessID, String::from_utf16_lossy(&entry.szExeFile[..length])));
                more = Process32NextW(list.0, &mut entry).is_ok();
            }
        }
        all
    }

    pub fn end(pid: u32) {
        // SAFETY: the handle is closed on drop.
        unsafe {
            if let Ok(process) = OpenProcess(PROCESS_TERMINATE, false, pid).map(Closing) {
                let _ = TerminateProcess(process.0, 1);
            }
        }
    }

    pub fn label(path: &str) -> Label {
        let bytes = std::fs::metadata(path).map(|file| file.len()).unwrap_or(0);
        let path = HSTRING::from(path);
        Label { bytes, product: product(&path).unwrap_or_default(), signer: signer(&path).unwrap_or_default() }
    }

    fn product(path: &HSTRING) -> Option<String> {
        // SAFETY: Windows fills `data` up to the size it asked for, and both results point into it.
        unsafe {
            let size = GetFileVersionInfoSizeW(path, None);
            let mut data = vec![0u8; size as usize];
            GetFileVersionInfoW(path, None, size, data.as_mut_ptr().cast()).ok()?;
            let value = |name: &str| {
                let (mut at, mut length) = (std::ptr::null_mut::<c_void>(), 0u32);
                VerQueryValueW(data.as_ptr().cast(), &HSTRING::from(name), &mut at, &mut length).as_bool().then_some((at, length as usize)).filter(|(at, length)| !at.is_null() && *length > 0)
            };
            let (languages, _) = value(r"\VarFileInfo\Translation")?;
            let [language, page] = *languages.cast::<[u16; 2]>();
            let (text, length) = value(&format!(r"\StringFileInfo\{language:04x}{page:04x}\ProductName"))?;
            Some(String::from_utf16_lossy(std::slice::from_raw_parts(text.cast::<u16>(), length)).trim_end_matches('\0').trim().to_owned())
        }
    }

    /// The name in the file's signature. It is not verified: a forged one can only get a file blocked.
    fn signer(path: &HSTRING) -> Option<String> {
        let encoding = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
        // SAFETY: every result is checked before use, and what Windows opened is closed at the end.
        unsafe {
            let (mut store, mut message) = (HCERTSTORE::default(), std::ptr::null_mut::<c_void>());
            CryptQueryObject(CERT_QUERY_OBJECT_FILE, path.as_ptr().cast(), CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_BINARY, 0, None, None, None, Some(&mut store), Some(&mut message), None).ok()?;
            let mut size = 0u32;
            let mut name = None;
            if CryptMsgGetParam(message, CMSG_SIGNER_INFO_PARAM, 0, None, &mut size).is_ok() {
                let mut info = vec![0u64; size as usize / 8 + 1];
                if CryptMsgGetParam(message, CMSG_SIGNER_INFO_PARAM, 0, Some(info.as_mut_ptr().cast()), &mut size).is_ok() {
                    let signer = &*info.as_ptr().cast::<CMSG_SIGNER_INFO>();
                    let wanted = CERT_INFO { Issuer: signer.Issuer, SerialNumber: signer.SerialNumber, ..Default::default() };
                    let found: *mut CERT_CONTEXT = CertFindCertificateInStore(store, encoding, 0, CERT_FIND_SUBJECT_CERT, Some((&raw const wanted).cast()), None);
                    if !found.is_null() {
                        let mut text = [0u16; 256];
                        let length = CertGetNameStringW(found, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut text)) as usize;
                        name = Some(String::from_utf16_lossy(&text[..length.saturating_sub(1)]));
                        let _ = CertFreeCertificateContext(Some(found));
                    }
                }
            }
            let _ = CryptMsgClose(Some(message));
            let _ = CertCloseStore(Some(store), 0);
            name
        }
    }
}

#[cfg(not(windows))]
mod system {
    use super::Label;
    use std::collections::HashMap;

    pub fn processes() -> HashMap<u32, (u32, String)> {
        HashMap::new()
    }
    pub fn process(_: u32) -> Option<crate::who::Who> {
        None
    }
    pub fn listeners() -> Vec<(std::net::SocketAddr, u32)> {
        Vec::new()
    }
    pub fn command_line(_: u32) -> Option<String> {
        None
    }
    pub fn end(_: u32) {}
    pub fn label(_: &str) -> Label {
        Label::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_ai_programs_by_name_product_or_signer() {
        let named = |file: &str, product: &str, signer: &str| identify(file, &Label { product: product.into(), signer: signer.into(), bytes: 319_000_000 }).map(|p| p.name);
        assert_eq!(named("codex.exe", "", ""), Some("Codex"));
        assert_eq!(named("notes.exe", "Claude Code", "Anthropic, PBC"), Some("Claude Code"));
        assert_eq!(named("notes.exe", "", "Anthropic, PBC"), Some("Claude"));
        assert_eq!(named("calc.exe", "Antigravity", ""), Some("Antigravity"));
        assert_eq!(named("notes.exe", "", "Google LLC"), Some("Antigravity"));
        assert!(identify("adb.exe", &Label { signer: "Google LLC".into(), bytes: 6_000_000, ..Default::default() }).is_none());
        assert_eq!(named("codex.exe", "", "OpenAI OpCo, LLC"), Some("Codex"));
        assert_eq!(named("T3 Code (Beta).exe", "T3 Code (Beta)", "T3 Tools Inc"), Some("T3 Code"));
        assert_eq!(named("Cordon.exe", "Cordon", ""), None);
        assert_eq!(named("goose.exe", "Goose Accounting 2024", "Goose Ltd"), None, "another product with a common name");
        assert_eq!(named("git.exe", "Git", "GitHub, Inc."), None);
        assert_eq!(named("chrome.exe", "Google Chrome", "Google LLC"), None);
    }

    #[test]
    fn knows_ai_tools_inside_node_and_python() {
        assert_eq!(script("node.exe", r#""C:\Program Files\nodejs\node.exe" --max-old-space-size=8192 "C:\Users\a b\npm\node_modules\@google\gemini-cli\bundle\gemini.js" -p hello"#), Some("Gemini"));
        assert_eq!(script("node.exe", "node C:/x/node_modules/@openai/codex/bin/codex.js"), Some("Codex"));
        assert_eq!(script("python.exe", "python -u -m vllm.entrypoints.openai.api_server"), Some("vLLM"));
        assert_eq!(script("node.exe", r"node C:\npm\bin\npm-cli.js install C:\x\@google\gemini-cli\"), None);
        assert_eq!(script("code.exe", r"code C:\x\@google\gemini-cli\readme.md"), None);
        assert_eq!(script("python.exe", "python -m aiderlike"), None);
        assert_eq!(script("node.exe", ""), None);
    }

    #[test]
    fn knows_ai_tools_in_linux() {
        let tool = |command: &str| linux_tool(command.split(' '));
        for (command, name) in [
            ("/usr/local/bin/ollama serve", "Ollama"),
            ("claude --resume", "Claude"),
            ("node /usr/lib/node_modules/@openai/codex/bin/codex.js", "Codex"),
            ("/usr/bin/node /usr/bin/gemini -p hello", "Gemini"),
            ("/opt/venv/bin/python3.12 -m vllm.entrypoints.openai.api_server --port 8000", "vLLM"),
            ("/home/a/.venv/bin/python /home/a/.venv/bin/vllm serve", "vLLM"),
            ("/app/llama-server -m model.gguf", "llama.cpp"),
        ] {
            assert_eq!(tool(command), Some(name), "{command}");
        }
        for command in ["npm install @openai/codex", "node /app/server.js", "python3 -m http.server", "python3 -m pytest /src/ollama", "vim /etc/ollama", "/sbin/zed -F", "ssh -L 11434:127.0.0.1:11434 host", "bash", ""] {
            assert_eq!(tool(command), None, "{command}");
        }
    }

    #[test]
    fn knows_a_list_of_models() {
        assert!(lists_models(&serde_json::json!({ "object": "list", "data": [{ "id": "Qwen4-35B", "object": "model" }] })));
        assert!(!lists_models(&serde_json::json!({ "data": [{ "id": "user-7" }] })));
        assert!(!lists_models(&serde_json::json!({ "object": "list", "data": [] })) && !lists_models(&serde_json::json!("ok")));
    }

    #[cfg(windows)]
    #[test]
    fn finds_who_listens_and_how_it_was_started() {
        for host in ["127.0.0.1:0", "[::1]:0"] {
            let Ok(listener) = std::net::TcpListener::bind(host) else { continue };
            assert!(system::listeners().contains(&(listener.local_addr().unwrap(), std::process::id())), "{host}");
        }
        assert!(system::command_line(std::process::id()).unwrap().contains("cordon_gate"));
    }

    #[test]
    fn leaves_what_the_app_started() {
        let all = HashMap::from([(1, (0, "explorer.exe".into())), (2, (1, "Cordon.exe".into())), (3, (2, "node.exe".into())), (4, (3, "claude.exe".into())), (5, (1, "claude.exe".into())), (6, (6, "odd.exe".into()))]);
        let under = |pid| under_cordon(pid, &all, |_| true);
        assert!(under(4) && !under(5) && !under(6) && !under(99));
        assert!(!under(2), "a renamed tool");
        assert!(!under_cordon(4, &all, |_| false), "another program with the app's name");
    }

    #[cfg(windows)]
    #[test]
    fn reads_a_program_and_its_parent() {
        let system = std::env::var("SystemRoot").unwrap();
        assert!(system::label(&format!(r"{system}\explorer.exe")).product.contains("Windows"));
        let all = system::processes();
        assert!(all[&std::process::id()].1.starts_with("cordon_gate"));
    }
}
