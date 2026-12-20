//! Proxy-side helpers: find the app and bring it to the front. See
//! docs/superpowers/specs/2026-12-20-desktop-app-contract.md.

use crate::registry::{self, HubFile};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::Duration;

/// `agentleash-app(.exe)` next to the running exe, if it exists.
pub fn app_exe() -> Option<PathBuf> {
    let me = std::env::current_exe().ok()?;
    let name = if cfg!(windows) { "agentleash-app.exe" } else { "agentleash-app" };
    let p = me.parent()?.join(name);
    p.is_file().then_some(p)
}

/// The running app's hub.json, if the app is alive and answering.
pub fn hub_alive() -> Option<HubFile> {
    let h = registry::read_hub_file()?;
    if !registry::pid_alive(h.pid) {
        return None;
    }
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, h.port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(500)).ok()?;
    Some(h)
}

/// Start the app detached, with no console window, asking it to show itself.
fn spawn_app(exe: &PathBuf) -> bool {
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--show")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
        cmd.creation_flags(0x0000_0008 | 0x0000_0200 | 0x0800_0000);
    }
    cmd.spawn().is_ok()
}

/// Show the running app, or start it. True if the app was reached or launched.
pub async fn show_app() -> bool {
    if let Some(h) = hub_alive() {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, h.port));
        let host = format!("127.0.0.1:{}", h.port);
        let r = crate::approval::http_request(
            addr,
            "POST",
            "/api/show",
            Some("{}"),
            &[("x-agentleash-token", h.token.as_str()), ("Host", host.as_str())],
        )
        .await;
        if matches!(r, Ok((200, _))) {
            return true;
        }
    }
    match app_exe() {
        Some(exe) => spawn_app(&exe),
        None => false,
    }
}

/// Fire-and-forget `show_app` from synchronous code (runs on its own thread).
pub fn show_app_detached() {
    std::thread::spawn(|| {
        if let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
            rt.block_on(show_app());
        }
    });
}
