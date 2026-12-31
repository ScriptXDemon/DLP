//! Puts the agent on a Windows laptop: service, certificate, proxy settings, notices, updates.
use crate::service::{Config, default_dir, read_json};
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

const SERVICE: &str = "CordonAgent";
const APP_ID: &str = "Cordon.Agent";
const ROOT_NAME: &str = "Cordon privacy gate";
const BYPASS: &str = "<local>;localhost;127.0.0.1";
const BLOCK: &str = "DefaultConnectionSettings";
const LOCAL: &str = "localhost,127.0.0.1,::1";
const POLICY: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings";
const INTERNET: [&str; 2] = [
    r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings",
    r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Internet Settings",
];
const FIREFOX: &str = r"HKLM\SOFTWARE\Policies\Mozilla\Firefox";
/// Browsers that would otherwise take another proxy from their command line.
const BROWSERS: [&str; 3] = [r"HKLM\SOFTWARE\Policies\Google\Chrome", r"HKLM\SOFTWARE\Policies\Microsoft\Edge", r"HKLM\SOFTWARE\Policies\BraveSoftware\Brave"];
const RUN: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
const ENVIRONMENT: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment";
const VARIABLES: [&str; 6] = ["HTTPS_PROXY", "NO_PROXY", "NODE_USE_ENV_PROXY", "NODE_EXTRA_CA_CERTS", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"];

/// A Windows tool and what it is given.
type Step = Vec<String>;

fn step(parts: &[&str]) -> Step {
    parts.iter().map(|part| (*part).to_owned()).collect()
}

fn number(key: &str, name: &str, value: &str) -> Step {
    step(&["reg", "add", key, "/v", name, "/t", "REG_DWORD", "/d", value, "/f"])
}

fn words(key: &str, name: &str, value: &str) -> Step {
    step(&["reg", "add", key, "/v", name, "/t", "REG_SZ", "/d", value, "/f"])
}

fn remove(key: &str, name: &str) -> Step {
    step(&["reg", "delete", key, "/v", name, "/f"])
}

/// Programs and files everyone may read; the data folder is for the service alone.
pub fn home() -> PathBuf {
    std::env::var_os("ProgramFiles").map_or_else(|| PathBuf::from("/opt"), PathBuf::from).join("Cordon")
}

fn program() -> PathBuf {
    home().join("cordon-agent.exe")
}

/// Whether this process is the installed agent, the only one that may change the laptop.
pub fn is_installed() -> bool {
    std::env::current_exe().is_ok_and(|exe| exe == program())
}

/// Closed: a fixed proxy, so nothing passes while the agent is down. Open: a script that the
/// agent serves, which Windows ignores while the agent is down.
fn proxy_steps(port: u16, closed: bool) -> Vec<Step> {
    let address = format!("127.0.0.1:{port}");
    let script = format!("http://{address}/proxy.pac");
    let mut steps = vec![number(POLICY, "ProxySettingsPerUser", "0")];
    for key in INTERNET {
        steps.push(number(key, "ProxyEnable", if closed { "1" } else { "0" }));
        steps.push(words(key, "ProxyServer", &address));
        steps.push(words(key, "ProxyOverride", BYPASS));
        steps.push(if closed { remove(key, "AutoConfigURL") } else { words(key, "AutoConfigURL", &script) });
        let block = if closed { settings_block(3, &address, BYPASS, "") } else { settings_block(5, "", "", &script) };
        steps.push(step(&["reg", "add", &format!(r"{key}\Connections"), "/v", BLOCK, "/t", "REG_BINARY", "/d", &block, "/f"]));
    }
    // Named here too, so a browser does not depend on what Windows tells it.
    let mode = if closed { format!(r#"{{"ProxyMode":"fixed_servers","ProxyServer":"{address}"}}"#) } else { format!(r#"{{"ProxyMode":"pac_script","ProxyPacUrl":"{script}"}}"#) };
    steps.extend(BROWSERS.map(|browser| words(browser, "ProxySettings", &mode)));
    steps
}

/// What Windows goes by for the whole computer; it does not read the single values next to it. In
/// hexadecimal: version, counter, flags (1 direct, 2 proxy, 4 script), then each text after its length.
fn settings_block(flags: u32, proxy: &str, bypass: &str, script: &str) -> String {
    let mut block: Vec<u8> = [0x46, 1, flags].into_iter().flat_map(u32::to_le_bytes).collect();
    for text in [proxy, bypass, script] {
        block.extend((text.len() as u32).to_le_bytes());
        block.extend(text.as_bytes());
    }
    block.extend([0; 32]);
    block.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn proxy_script(port: u16) -> String {
    format!("function FindProxyForURL(url, host) {{\n  if (isPlainHostName(host) || host === \"127.0.0.1\") return \"DIRECT\";\n  return \"PROXY 127.0.0.1:{port}; DIRECT\";\n}}\n")
}

fn install_steps(dir: &Path, port: u16, closed: bool) -> Vec<Step> {
    let (exe, dir, bundle) = (program().display().to_string(), dir.display().to_string(), home().join("ca-bundle.pem").display().to_string());
    let mut steps = vec![
        step(&["certutil", "-f", "-addstore", "Root", &format!(r"{dir}\cordon-root.crt")]),
        step(&["sc", "create", SERVICE, "binPath=", &format!("\"{exe}\" agent service --data-dir \"{dir}\""), "start=", "auto", "DisplayName=", "Cordon Agent"]),
        step(&["sc", "failure", SERVICE, "reset=", "60", "actions=", "restart/1000/restart/1000/restart/5000"]),
        step(&["sc", "failureflag", SERVICE, "1"]),
        step(&["sc", "start", SERVICE]),
    ];
    steps.extend(proxy_steps(port, closed));
    // Firefox keeps its own list of trusted certificates unless told otherwise.
    steps.push(number(&format!(r"{FIREFOX}\Certificates"), "ImportEnterpriseRoots", "1"));
    steps.push(words(&format!(r"{FIREFOX}\Proxy"), "Mode", "system"));
    steps.push(number(&format!(r"{FIREFOX}\Proxy"), "Locked", "1"));
    for browser in BROWSERS {
        steps.push(number(browser, "QuicAllowed", "0"));
    }
    // Command-line tools read these instead of the Windows settings.
    let proxy = format!("http://127.0.0.1:{port}");
    for (name, value) in VARIABLES.iter().zip([proxy.as_str(), LOCAL, "1", &bundle, &bundle, &bundle]) {
        steps.push(step(&["setx", name, value, "/M"]));
    }
    steps.push(words(&format!(r"HKLM\SOFTWARE\Classes\AppUserModelId\{APP_ID}"), "DisplayName", "Cordon"));
    steps.push(words(RUN, "CordonNotices", &format!("conhost.exe --headless \"{exe}\" agent notify --port {port}")));
    steps
}

fn uninstall_steps() -> Vec<Step> {
    // Connections first: a laptop must never be left pointing at a proxy that is gone.
    let mut steps = vec![remove(POLICY, "ProxySettingsPerUser")];
    for key in INTERNET {
        steps.push(number(key, "ProxyEnable", "0"));
        steps.extend(["ProxyServer", "ProxyOverride", "AutoConfigURL"].map(|name| remove(key, name)));
        steps.push(remove(&format!(r"{key}\Connections"), BLOCK));
    }
    steps.extend(VARIABLES.map(|name| remove(ENVIRONMENT, name)));
    steps.push(remove(&format!(r"{FIREFOX}\Certificates"), "ImportEnterpriseRoots"));
    steps.extend(["Mode", "Locked"].map(|name| remove(&format!(r"{FIREFOX}\Proxy"), name)));
    steps.extend(BROWSERS.iter().flat_map(|browser| ["ProxySettings", "QuicAllowed"].map(|name| remove(browser, name))));
    steps.push(remove(RUN, "CordonNotices"));
    steps.push(step(&["reg", "delete", &format!(r"HKLM\SOFTWARE\Classes\AppUserModelId\{APP_ID}"), "/f"]));
    steps.push(step(&["sc", "stop", SERVICE]));
    steps.push(step(&["sc", "delete", SERVICE]));
    steps.push(step(&["certutil", "-delstore", "Root", ROOT_NAME]));
    steps
}

const WSL: &str = r"HKLM\SOFTWARE\Policies\WSL";
/// The new WSL only, which obeys the rest; its firewall cannot be turned off; and it shares this laptop's network,
/// so that Windows' proxy setting, the agent, holds in it as well.
/// The firewall rules do not hold in Windows Sandbox, so that gets no network.
const LINUX_VALUES: [(&str, &str, &str); 5] = [
    (WSL, "AllowInboxWSL", "0"),
    (WSL, "AllowFirewallUserSetting", "0"),
    (WSL, "AllowNetworkingModeUserSetting", "0"),
    (WSL, "DefaultNetworkingMode", "3"),
    (r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Sandbox", "AllowNetworking", "0"),
];
const LINUX_SET: &str = "linux-set.json";
/// What puts a VirtualBox or VMware machine on the network beside Windows. Their other mode goes through a program.
const BRIDGES: &str = "-Name * -ComponentID oracle_VBoxNetLwf,vmware_bridge -ErrorAction SilentlyContinue";
/// The internet: everything but loopback, company networks and link-local addresses, as in `direct.rs`.
const OUTSIDE: &str = "'0.0.0.0-9.255.255.255','11.0.0.0-126.255.255.255','128.0.0.0-169.253.255.255','169.255.0.0-172.15.255.255','172.32.0.0-192.167.255.255','192.169.0.0-255.255.255.255','::2-fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff','fe00::-fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff','fec0::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'";

fn powershell(script: &str) -> Result<String, String> {
    perform(&step(&[r"WindowsPowerShell\v1.0\powershell", "-NoProfile", "-NonInteractive", "-Command", script]))
}

/// Closes the web to WSL and other virtual machines, whose traffic passes no Windows program and so no filter of
/// `direct.rs`. Windows keeps the rules when the agent is gone, so they are taken back here.
pub fn close_linux(dir: &Path, closed: bool) -> Result<(), String> {
    let kept = dir.join(LINUX_SET);
    let mut ours: Vec<(String, String)> = read_json(&kept).unwrap_or_default();
    if !closed {
        if !kept.exists() {
            return Ok(());
        }
        powershell(&format!("Remove-NetFirewallHyperVRule -Name Cordon-TCP,Cordon-UDP -ErrorAction SilentlyContinue; Enable-NetAdapterBinding {BRIDGES}; exit 0"))?;
        ours.iter().for_each(|(key, name)| drop(perform(&remove(key, name))));
        return std::fs::remove_file(&kept).map_err(|e| e.to_string());
    }
    // Written first, so that a stop halfway is taken back as well.
    crate::service::write_json(&kept, &ours)?;
    let mut set = |key: &str, name: &str, value: &str| {
        // What the company set itself stays.
        if ours.iter().any(|own| own.0 == key && own.1 == name) || perform(&step(&["reg", "query", key, "/v", name])).is_ok() {
            return Ok(());
        }
        ours.push((key.into(), name.into()));
        crate::service::write_json(&kept, &ours)?;
        perform(&number(key, name, value)).map(drop)
    };
    for (key, name, value) in LINUX_VALUES {
        set(key, name, value)?;
    }
    let rules = format!(
        "$ErrorActionPreference='Stop'; Disable-NetAdapterBinding {BRIDGES}; Remove-NetFirewallHyperVRule -Name Cordon-TCP,Cordon-UDP -ErrorAction SilentlyContinue; \
         foreach ($p in 'TCP','UDP') {{ New-NetFirewallHyperVRule -Name Cordon-$p -DisplayName 'Cordon: web only through the agent' -Direction Outbound -Action Block -Protocol $p -RemotePorts 80,443 -RemoteAddresses {OUTSIDE} | Out-Null }}"
    );
    // A Windows without this firewall cannot close WSL's web, so there WSL itself is closed.
    powershell(&rules).map(drop).or_else(|error| set(WSL, "AllowWSL", "0").and(Err(error)))
}

/// By full path, since this runs with every right and must not pick up a planted program.
fn perform(step: &Step) -> Result<String, String> {
    let system = std::env::var_os("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from).join("System32");
    let output = std::process::Command::new(system.join(format!("{}.exe", step[0]))).args(&step[1..]).output().map_err(|e| format!("{} did not start: {e}", step[0]))?;
    let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    if output.status.success() { Ok(text) } else { Err(format!("{}: {text} {}", step.join(" "), String::from_utf8_lossy(&output.stderr).trim())) }
}

fn read_value(key: &str, name: &str) -> Option<String> {
    let text = perform(&step(&["reg", "query", key, "/v", name])).ok()?;
    let line = text.lines().find(|line| line.trim_start().starts_with(name))?;
    line.split_once("REG_SZ").or_else(|| line.split_once("REG_EXPAND_SZ")).map(|(_, value)| value.trim().to_owned())
}

fn lock_folder(dir: &Path) -> Result<(), String> {
    let dir = dir.display().to_string();
    perform(&step(&["icacls", &dir, "/setowner", "*S-1-5-32-544", "/T", "/Q"]))?;
    perform(&step(&["icacls", &dir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "/Q"])).map(drop)
}

pub async fn install(args: &[String]) -> Result<(), String> {
    let option = |flag: &str| args.iter().position(|arg| arg == flag).and_then(|at| args.get(at + 1)).cloned();
    let dir = default_dir();
    let existing: Config = read_json(&dir.join("agent.json")).unwrap_or_default();
    let closed = !args.iter().any(|arg| arg == "--fail-open");
    let steps = install_steps(&dir, existing.port, closed);
    if args.iter().any(|arg| arg == "--dry-run") {
        steps.iter().for_each(|step| println!("{}", step.join(" ")));
        return Ok(());
    }
    if !cfg!(windows) {
        return Err("Only Windows laptops are supported.".into());
    }
    perform(&step(&["net", "session"])).map_err(|_| "Run this as an administrator.")?;
    let fresh = !program().exists();
    if fresh {
        // shortcut: no chaining to another company proxy; add an upstream option when a customer has one
        let ours = format!("http://127.0.0.1:{}", existing.port);
        if let Some(other) = read_value(ENVIRONMENT, "HTTPS_PROXY").filter(|value| *value != ours) {
            return Err(format!("This laptop already uses the proxy {other}. Remove it first; Cordon cannot pass traffic on to another proxy."));
        }
        // Any user may create folders here, so nothing found before the first install is trusted.
        if dir.exists() {
            std::fs::remove_dir_all(&dir).map_err(|e| format!("Cannot clear {}: {e}", dir.display()))?;
        }
    } else {
        let _ = perform(&step(&["sc", "stop", SERVICE]));
        let _ = perform(&step(&["sc", "delete", SERVICE]));
        std::thread::sleep(std::time::Duration::from_secs(3));
    }
    std::fs::create_dir_all(&dir).and_then(|()| std::fs::create_dir_all(home())).map_err(|e| e.to_string())?;
    lock_folder(&dir)?;
    if let Some((console, token)) = option("--console").zip(option("--token")) {
        crate::service::enroll(&dir, &console, &token).await?;
    }
    if let Some(key) = option("--update-key") {
        let config: Config = read_json(&dir.join("agent.json"))?;
        crate::service::write_json(&dir.join("agent.json"), &Config { update_key: key, ..config })?;
    }
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    if me != program() {
        std::fs::copy(&me, program()).map_err(|e| format!("Cannot copy the program: {e}"))?;
    }
    crate::service::authority(&dir)?;
    publish(&dir, existing.port)?;
    for step in &steps {
        let deletes = step.iter().any(|part| part == "delete");
        if let Err(error) = perform(step)
            && !deletes
        {
            // Half an install could cut the laptop off, so undo all of it.
            uninstall_steps().iter().for_each(|step| drop(perform(step)));
            return Err(format!("Nothing was installed. {error}"));
        }
    }
    println!("Installed. Programs that are already open use Cordon after they restart.");
    Ok(())
}

/// Command-line tools of every user read the certificates from here.
pub fn publish(dir: &Path, port: u16) -> Result<(), String> {
    std::fs::write(home().join("port.txt"), port.to_string()).map_err(|e| e.to_string())?;
    std::fs::copy(dir.join("ca-bundle.pem"), home().join("ca-bundle.pem")).map(drop).map_err(|e| format!("Cannot copy the certificates: {e}"))
}

pub async fn uninstall(args: &[String]) -> Result<(), String> {
    let password = args.iter().position(|arg| arg == "--password").and_then(|at| args.get(at + 1));
    let dir = default_dir();
    crate::service::allowed(&dir, password.map(String::as_str))?;
    if args.iter().any(|arg| arg == "--dry-run") {
        uninstall_steps().iter().for_each(|step| println!("{}", step.join(" ")));
        return Ok(());
    }
    perform(&step(&["net", "session"])).map_err(|_| "Run this as an administrator.")?;
    crate::service::leave(&dir).await;
    let _ = close_linux(&dir, false);
    // Every step runs, whatever the ones before it did. Most errors mean it was already gone.
    uninstall_steps().iter().for_each(|step| drop(perform(step)));
    std::thread::sleep(std::time::Duration::from_secs(2));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(home());
    println!("Removed. Restart open programs.");
    Ok(())
}

/// Follows a change of the fail-open setting made in the console.
pub fn follow_setting(port: u16, closed: bool) {
    if is_installed() {
        proxy_steps(port, closed).iter().for_each(|step| drop(perform(step)));
    }
}

// Updates: a console offers them, and only the holder of the release key can make them.

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2).filter_map(|i| u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()).collect()
}

fn newer(offered: &str, own: &str) -> bool {
    let parts = |version: &str| version.split('.').map(|part| part.parse::<u64>().unwrap_or(0)).collect::<Vec<_>>();
    parts(offered) > parts(own)
}

fn signed_text(version: &str, digest: &str) -> String {
    format!("cordon-agent\n{version}\n{digest}")
}

/// Whether `file` is the release the offer describes, made by the holder of `key`.
pub fn genuine(key: &str, offer: &Value, file: &[u8]) -> bool {
    let (version, signature) = (offer["version"].as_str().unwrap_or(""), offer["signature"].as_str().unwrap_or(""));
    let digest = crate::console::store::hex(&Sha256::digest(file));
    UnparsedPublicKey::new(&ED25519, bytes(key)).verify(signed_text(version, &digest).as_bytes(), &bytes(signature)).is_ok()
}

pub fn wanted(offer: &Value) -> bool {
    offer["version"].as_str().is_some_and(|version| newer(version, env!("CARGO_PKG_VERSION")))
}

/// Swaps the program and ends this process; Windows starts the new one a second later.
pub fn replace(file: &[u8], version: &str) -> Result<(), String> {
    let (own, new, old) = (program(), home().join("cordon-agent.new.exe"), home().join("cordon-agent.old.exe"));
    std::fs::write(&new, file).map_err(|e| e.to_string())?;
    let said = std::process::Command::new(&new).args(["agent", "version"]).output().map_err(|e| format!("The update does not start: {e}"))?;
    if String::from_utf8_lossy(&said.stdout).trim() != version {
        return Err("The update does not report the version it was signed as.".into());
    }
    let _ = std::fs::remove_file(&old);
    std::fs::rename(&own, &old).map_err(|e| e.to_string())?;
    if let Err(error) = std::fs::rename(&new, &own) {
        let _ = std::fs::rename(&old, &own);
        return Err(error.to_string());
    }
    // shortcut: a version that starts and then fails is not rolled back, add a health check before the first wide rollout
    std::process::exit(3);
}

/// `release-key --out <file>` once, then `release --key <file> --exe <file> --version <x.y.z> --out <folder>`.
pub fn release(command: &str, args: &[String]) -> Result<(), String> {
    let option = |flag: &str| args.iter().position(|arg| arg == flag).and_then(|at| args.get(at + 1)).ok_or(format!("{flag} is missing"));
    let public = |pair: &Ed25519KeyPair| crate::console::store::hex(pair.public_key().as_ref());
    if command == "release-key" {
        let made = Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new()).map_err(|_| "No key could be made.")?;
        let path = PathBuf::from(option("--out")?);
        if path.exists() {
            return Err("That file exists. Laptops trust the key they were installed with, so it is not replaced.".into());
        }
        std::fs::write(&path, made.as_ref()).map_err(|e| e.to_string())?;
        let pair = Ed25519KeyPair::from_pkcs8(made.as_ref()).map_err(|_| "No key could be made.")?;
        println!("Keep {} secret. Install laptops with --update-key {}", path.display(), public(&pair));
        return Ok(());
    }
    let key = std::fs::read(option("--key")?).map_err(|e| e.to_string())?;
    let pair = Ed25519KeyPair::from_pkcs8(&key).map_err(|_| "That is not a release key.")?;
    let (file, version, out) = (std::fs::read(option("--exe")?).map_err(|e| e.to_string())?, option("--version")?, PathBuf::from(option("--out")?));
    let digest = crate::console::store::hex(&Sha256::digest(&file));
    let signature = crate::console::store::hex(pair.sign(signed_text(version, &digest).as_bytes()).as_ref());
    std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
    std::fs::write(out.join("cordon-agent.exe"), &file).map_err(|e| e.to_string())?;
    crate::service::write_json(&out.join("cordon-agent.json"), &json!({ "version": version, "signature": signature }))
}

#[cfg(windows)]
pub mod system {
    use super::{APP_ID, SERVICE};
    use std::{path::PathBuf, sync::{OnceLock, atomic::{AtomicIsize, Ordering}}, time::Duration};
    use windows::{
        Data::Xml::Dom::XmlDocument,
        UI::Notifications::{ToastNotification, ToastNotificationManager},
        Win32::System::Services::{
            RegisterServiceCtrlHandlerW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE,
            SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
        },
        core::{HSTRING, PCWSTR, PWSTR},
    };

    static FOLDER: OnceLock<PathBuf> = OnceLock::new();
    static STATUS: AtomicIsize = AtomicIsize::new(0);

    fn tell(state: SERVICE_STATUS_CURRENT_STATE) {
        let status = SERVICE_STATUS { dwServiceType: SERVICE_WIN32_OWN_PROCESS, dwCurrentState: state, dwControlsAccepted: SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN, ..Default::default() };
        // SAFETY: the handle came from RegisterServiceCtrlHandlerW and lives as long as the process.
        let _ = unsafe { SetServiceStatus(SERVICE_STATUS_HANDLE(STATUS.load(Ordering::Relaxed) as *mut _), &status) };
    }

    unsafe extern "system" fn control(code: u32) {
        if code == SERVICE_CONTROL_STOP || code == SERVICE_CONTROL_SHUTDOWN {
            tell(SERVICE_STOPPED);
            std::process::exit(0);
        }
    }

    unsafe extern "system" fn start(_: u32, _: *mut PWSTR) {
        let name = HSTRING::from(SERVICE);
        // SAFETY: `name` outlives the call and `control` has the expected signature.
        let Ok(handle) = (unsafe { RegisterServiceCtrlHandlerW(PCWSTR(name.as_ptr()), Some(control)) }) else { return };
        STATUS.store(handle.0 as isize, Ordering::Relaxed);
        tell(SERVICE_RUNNING);
        let dir = FOLDER.get().cloned().unwrap_or_else(crate::service::default_dir);
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("runtime");
        let result = runtime.block_on(crate::service::run(dir.clone(), None, None));
        // A service has no screen, so the reason goes where `diagnose` finds it.
        let _ = std::fs::write(dir.join("last-error.txt"), format!("{result:?}"));
        // Leaving without telling Windows makes it start the service again.
        std::process::exit(1);
    }

    pub fn service(dir: PathBuf) -> Result<(), String> {
        let _ = FOLDER.set(dir);
        let mut name: Vec<u16> = SERVICE.encode_utf16().chain([0]).collect();
        let table = [SERVICE_TABLE_ENTRYW { lpServiceName: PWSTR(name.as_mut_ptr()), lpServiceProc: Some(start) }, SERVICE_TABLE_ENTRYW::default()];
        // SAFETY: the table ends with an empty entry and outlives the call.
        unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }.map_err(|e| format!("Only Windows starts the service: {e}"))
    }

    fn toast(title: &str, lines: &str, page: &str) -> windows::core::Result<()> {
        let escape = |text: &str| text.replace('&', "&amp;").replace('<', "&lt;").replace('"', "&quot;");
        let xml = XmlDocument::new()?;
        xml.LoadXml(&HSTRING::from(format!(
            r#"<toast activationType="protocol" launch="{page}"><visual><binding template="ToastGeneric"><text>{}</text><text>{}</text></binding></visual><actions><action content="See details" activationType="protocol" arguments="{page}"/></actions></toast>"#,
            escape(title),
            escape(lines),
            page = escape(page),
        )))?;
        ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(APP_ID))?.Show(&ToastNotification::CreateToastNotification(&xml)?)
    }

    /// Runs as the signed-in person, since a service cannot show anything.
    pub async fn notify(port: u16) -> Result<(), String> {
        let proxy = reqwest::Proxy::http(format!("http://127.0.0.1:{port}")).map_err(|e| e.to_string())?;
        let http = reqwest::Client::builder().proxy(proxy).timeout(Duration::from_secs(5)).build().map_err(|e| e.to_string())?;
        let mut last = None;
        let sites = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let (sender, mut copies) = tokio::sync::mpsc::unbounded_channel::<serde_json::Value>();
        let known = sites.clone();
        std::thread::spawn(move || {
            crate::clipboard::watch(
                |host| known.lock().unwrap().iter().any(|site| crate::policy::site_matches(site, host, "")),
                |host, text| drop(sender.send(serde_json::json!({ "host": host, "text": text }))),
            );
        });
        // Asking takes longer than the notices may.
        tokio::spawn(crate::linux::watch_wsl(http.clone()));
        let own = http.clone();
        tokio::spawn(async move {
            while let Some(copy) = copies.recv().await {
                let _ = own.post(format!("http://{}/copied", crate::agent::OWN_HOST)).header("x-cordon", "1").json(&copy).send().await;
            }
        });
        loop {
            let address = format!("http://{}/notices?after={}", crate::agent::OWN_HOST, last.unwrap_or(0));
            let reply = http.get(address).header("x-cordon", "1").send().await;
            if let Ok(reply) = reply
                && let Ok(answer) = reply.json::<serde_json::Value>().await
            {
                *sites.lock().unwrap() = serde_json::from_value(answer["sites"].clone()).unwrap_or_default();
                let newest = answer["last"].as_u64().unwrap_or(0);
                // The first answer only says where to start; its notices are old. So are all after a restart.
                for notice in answer["notices"].as_array().into_iter().flatten().filter(|_| last.is_some()) {
                    let text = |key: &str| notice[key].as_str().unwrap_or("").to_owned();
                    let lines: Vec<_> = notice["lines"].as_array().into_iter().flatten().filter_map(|line| line.as_str()).take(3).collect();
                    let _ = toast(&text("title"), &lines.join("\n"), &text("page"));
                }
                last = Some(newest);
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everything_installed_is_removed_again() {
        let steps = |list: Vec<Step>| list.iter().map(|step| step.join(" ")).collect::<Vec<_>>();
        let removed = steps(uninstall_steps());
        for step in install_steps(Path::new(r"C:\ProgramData\Cordon"), 47_600, false) {
            let gone = match step[0].as_str() {
                "reg" if step[1] == "add" && step[4] == "ProxyEnable" => format!("reg add {} /v ProxyEnable /t REG_DWORD /d 0 /f", step[2]),
                "reg" if step[2].contains("AppUserModelId") => format!("reg delete {} /f", step[2]),
                "reg" => format!("reg delete {} /v {} /f", step[2], step[4]),
                "setx" => format!("reg delete {ENVIRONMENT} /v {} /f", step[1]),
                "sc" => format!("sc delete {SERVICE}"),
                _ => format!("certutil -delstore Root {ROOT_NAME}"),
            };
            assert!(removed.contains(&gone), "{step:?}");
        }
    }

    #[test]
    fn a_closed_laptop_has_no_way_around_and_an_open_one_does() {
        let closed = proxy_steps(47_600, true);
        assert!(closed.iter().any(|s| s.contains(&"ProxyEnable".to_owned()) && s.contains(&"1".to_owned())));
        assert!(!closed.iter().any(|s| s[1] == "add" && s.contains(&"AutoConfigURL".to_owned())));
        // "127.0.0.1:47600" is 15 bytes long; Windows 11 took this very block on a test computer.
        assert!(closed.iter().any(|s| s.contains(&"REG_BINARY".to_owned()) && s.iter().any(|part| part.starts_with("4600000001000000030000000f0000003132372e302e302e313a3437363030"))));
        assert!(closed.iter().any(|s| s.iter().any(|part| part == r#"{"ProxyMode":"fixed_servers","ProxyServer":"127.0.0.1:47600"}"#)));
        assert!(proxy_steps(47_600, false).iter().any(|s| s.contains(&"http://127.0.0.1:47600/proxy.pac".to_owned())));
    }

    #[test]
    fn takes_only_newer_releases_signed_by_the_key() {
        let folder = std::env::temp_dir().join(format!("cordon-release-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let text = |path: PathBuf| path.display().to_string();
        std::fs::write(folder.join("a.exe"), b"program").unwrap();
        release("release-key", &["--out".into(), text(folder.join("key"))]).unwrap();
        release("release", &["--key".into(), text(folder.join("key")), "--exe".into(), text(folder.join("a.exe")), "--version".into(), "9.1.0".into(), "--out".into(), text(folder.join("out"))]).unwrap();
        let offer: Value = serde_json::from_slice(&std::fs::read(folder.join("out/cordon-agent.json")).unwrap()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(&std::fs::read(folder.join("key")).unwrap()).unwrap();
        std::fs::remove_dir_all(&folder).unwrap();
        let key = crate::console::store::hex(pair.public_key().as_ref());
        assert!(genuine(&key, &offer, b"program") && wanted(&offer));
        assert!(!genuine(&key, &offer, b"another program"));
        assert!(!genuine(&key, &json!({ "version": "9.2.0", "signature": offer["signature"] }), b"program"));
        assert!(!genuine(&"00".repeat(32), &offer, b"program"));
        assert!(!wanted(&json!({ "version": "0.0.9" })));
        assert!(newer("1.10.0", "1.9.9"));
    }
}
