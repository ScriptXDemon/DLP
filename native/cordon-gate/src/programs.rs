//! Ends AI programs that run outside the Cordon app. The agent refuses their traffic as well, so a
//! renamed or unknown program still gets nowhere.
use crate::{agent::Agent, policy::Mode};
use std::{collections::{HashMap, HashSet}, path::{Path, PathBuf}, sync::Arc, time::{Duration, SystemTime}};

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
    program("llama.cpp", &["llama-server", "llama-cli", "llama-run", "llamafile"], &[], &[]),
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

/// Whether `pid` runs under the Cordon app, which starts the same tools with its own check around them.
/// shortcut: goes by the name `Cordon.exe`; a renamed parent keeps a tool alive but the agent still refuses its traffic
fn under_cordon(pid: u32, all: &HashMap<u32, (u32, String)>) -> bool {
    let mut at = pid;
    for _ in 0..32 {
        let Some((parent, name)) = all.get(&at) else { return false };
        if name.eq_ignore_ascii_case("Cordon.exe") {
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
            let Some(program) = program.filter(|_| !under_cordon(pid, &all)) else { continue };
            // Looked at again next time, since the policy may turn stricter while it runs.
            seen.remove(&pid);
            if agent.outside_program(&who, program.name) == Mode::Block {
                system::end(pid);
            }
        }
    }
}

#[cfg(windows)]
mod system {
    use super::Label;
    pub use crate::who::system::process;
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
    fn leaves_what_the_app_started() {
        let all = HashMap::from([(1, (0, "explorer.exe".into())), (2, (1, "Cordon.exe".into())), (3, (2, "node.exe".into())), (4, (3, "claude.exe".into())), (5, (1, "claude.exe".into())), (6, (6, "odd.exe".into()))]);
        assert!(under_cordon(4, &all));
        assert!(!under_cordon(5, &all) && !under_cordon(6, &all) && !under_cordon(99, &all));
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
