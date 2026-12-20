//! Where running AgentLeash proxies and the app announce themselves. See
//! docs/superpowers/specs/2026-12-20-desktop-app-contract.md.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// One running `agentleash run` proxy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Instance {
    pub pid: u32,
    pub port: u16,
    pub name: String,
    pub policy: Option<String>,
    pub audit: Option<String>,
    pub started: String,
    /// Per-run secret for the proxy's approval server (header x-agentleash-secret).
    /// Absent in files written by older versions.
    #[serde(default)]
    pub secret: String,
}

/// The secret of the running proxy whose approval server listens on `port`, if any.
pub fn secret_for_port(port: u16) -> Option<String> {
    list_instances()
        .into_iter()
        .rev()
        .find(|i| i.port == port && !i.secret.is_empty())
        .map(|i| i.secret)
}

/// Written by the app while it runs, so proxies can reach it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HubFile {
    pub port: u16,
    pub token: String,
    pub pid: u32,
}

/// Removes the instance file when dropped.
#[derive(Debug)]
pub struct Registration(pub PathBuf);

impl Drop for Registration {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// `<home>/.agentleash`, or `$AGENTLEASH_HOME` when set (and not empty).
pub fn data_dir() -> PathBuf {
    if let Some(p) = std::env::var_os("AGENTLEASH_HOME") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    home.join(".agentleash")
}

fn instances_dir() -> PathBuf {
    data_dir().join("instances")
}

fn hub_path() -> PathBuf {
    data_dir().join("hub.json")
}

/// Writes through a temp file and renames, so readers never see a half-written file.
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

pub fn register(inst: &Instance) -> std::io::Result<Registration> {
    let path = instances_dir().join(format!("{}.json", inst.pid));
    let json = serde_json::to_vec_pretty(inst).map_err(std::io::Error::other)?;
    write_atomic(&path, &json)?;
    Ok(Registration(path))
}

/// Running instances, oldest first; stale files (dead pid, unparsable) are deleted and skipped.
pub fn list_instances() -> Vec<Instance> {
    let Ok(rd) = std::fs::read_dir(instances_dir()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue; // locked or vanished: leave it alone
        };
        match serde_json::from_str::<Instance>(&text) {
            Ok(inst) if pid_alive(inst.pid) => {
                // A reused pid with nothing listening on the port is not a running proxy: leave it out
                // (the file stays; it is cleaned up once the pid is gone).
                if port_listening(inst.port) {
                    out.push(inst);
                }
            }
            _ => {
                let _ = std::fs::remove_file(&path);
            }
        }
    }
    out.sort_by(|a, b| a.started.cmp(&b.started).then(a.pid.cmp(&b.pid)));
    out
}

fn port_listening(port: u16) -> bool {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(300)).is_ok()
}

#[cfg(windows)]
pub fn pid_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    const STILL_ACTIVE: u32 = 259;
    if pid == 0 {
        return false;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            // Alive but not ours to open (e.g. elevated).
            return GetLastError() == ERROR_ACCESS_DENIED;
        }
        let mut code = 0u32;
        let ok = GetExitCodeProcess(h, &mut code);
        CloseHandle(h);
        ok != 0 && code == STILL_ACTIVE
    }
}

#[cfg(not(windows))]
pub fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if Path::new("/proc/self").exists() {
        return Path::new(&format!("/proc/{pid}")).exists();
    }
    std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn write_hub_file(h: &HubFile) -> std::io::Result<()> {
    let json = serde_json::to_vec_pretty(h).map_err(std::io::Error::other)?;
    write_atomic(&hub_path(), &json)
}

pub fn read_hub_file() -> Option<HubFile> {
    let text = std::fs::read_to_string(hub_path()).ok()?;
    serde_json::from_str(&text).ok()
}

pub fn remove_hub_file() {
    // Only remove our own: another app instance may have taken over the file.
    if let Some(h) = read_hub_file() {
        if h.pid != std::process::id() {
            return;
        }
    }
    let _ = std::fs::remove_file(hub_path());
}
