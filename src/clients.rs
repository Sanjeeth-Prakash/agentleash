//! Finds AI clients and their MCP servers, and protects or unprotects one server at a time without prompts.
//! See docs/superpowers/specs/2026-12-20-desktop-app-contract.md.
//!
//! The public functions work on the real client configs. Everything real happens in `scan_paths`,
//! `protect_in` and `unprotect_in`, which take the config files and folders as arguments so tests can
//! use copies.

use crate::wrap::{self, ClientConfig, WrapOptions};
use anyhow::{anyhow, bail, Context};
use serde::Serialize;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone, Serialize)]
pub struct ServerStatus {
    pub name: String,
    pub scope: Option<String>,
    pub protected: bool,
    /// "stdio" or "remote"
    pub kind: String,
    /// Short display string; never environment values.
    pub command: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClientStatus {
    /// claude-desktop, claude-code, cursor or vscode
    pub client: String,
    pub display: String,
    pub path: String,
    pub found: bool,
    pub servers: Vec<ServerStatus>,
    pub error: Option<String>,
}

/// Everything `protect_in` needs besides the config itself.
#[derive(Debug, Clone)]
pub struct ProtectCtx {
    /// Where policies and audit logs live.
    pub data_dir: PathBuf,
    /// The `agentleash` program written into the config.
    pub exe: PathBuf,
    /// Approval ports other configs already use.
    pub avoid_ports: Vec<u16>,
    /// How long to wait for the server to list its tools.
    pub probe_timeout: Duration,
}

fn display_name(client: &str) -> &'static str {
    match client {
        "claude-desktop" => "Claude Desktop",
        "claude-code" => "Claude Code",
        "cursor" => "Cursor",
        "vscode" => "VS Code",
        _ => "Other",
    }
}

/// Same rule as `registry::data_dir()`: `$AGENTLEASH_HOME`, else `<home>/.agentleash`.
fn data_dir() -> PathBuf {
    if let Some(p) = std::env::var_os("AGENTLEASH_HOME").filter(|p| !p.is_empty()) {
        return PathBuf::from(p);
    }
    std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map_or_else(|| PathBuf::from("."), PathBuf::from)
        .join(".agentleash")
}

fn read_json(path: &Path) -> anyhow::Result<Value> {
    let text = std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    serde_json::from_str(text.trim_start_matches('\u{feff}')).map_err(|e| {
        anyhow!("{} is not plain JSON ({e}); edit it by hand or remove comments first", path.display())
    })
}

/// True for an argument that looks like a package or script name (`@scope/pkg`, `server-filesystem`,
/// `mcp-server.js`) and not like a URL, a `key=value` pair or a token.
fn arg_is_showable(a: &str) -> bool {
    if a.is_empty() || a.len() > 40 || a.starts_with('-') || a.contains('=') {
        return false;
    }
    if !a.chars().all(|c| c.is_ascii_alphanumeric() || "_.@/-".contains(c)) {
        return false;
    }
    let l = a.to_lowercase();
    if ["ghp_", "gho_", "ghu_", "ghs_", "github_pat", "xox", "sk-", "akia", "eyj", "glpat", "npm_"]
        .iter()
        .any(|p| l.starts_with(p))
    {
        return false;
    }
    if ["token", "key", "secret", "password", "auth"].iter().any(|w| l.contains(w)) {
        return false;
    }
    // Long, mixed letters and digits, no separators: looks like a token.
    let plain = !a.contains(['.', '/', '-', '@']);
    let has_letter = a.chars().any(|c| c.is_ascii_alphabetic());
    let has_digit = a.chars().any(|c| c.is_ascii_digit());
    !(a.len() >= 16 && plain && has_letter && has_digit)
}

/// Short, secret-free description of a server entry.
fn describe(entry: &Value) -> String {
    fn short(s: &str) -> String {
        s.chars().take(60).collect()
    }
    // A wrapped entry shows the original command (everything after `--`).
    let (cmd, args): (Option<String>, Vec<String>) = {
        let own_cmd = entry.get("command").and_then(Value::as_str).map(str::to_string);
        let own_args: Vec<String> = entry
            .get("args")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
            .unwrap_or_default();
        if wrap::is_wrapped(entry) {
            match own_args.iter().position(|a| a == "--") {
                Some(p) if p + 1 < own_args.len() => (Some(own_args[p + 1].clone()), own_args[p + 2..].to_vec()),
                _ => (own_cmd, own_args),
            }
        } else {
            (own_cmd, own_args)
        }
    };
    match cmd {
        Some(c) => {
            let base = c.rsplit(['/', '\\']).next().unwrap_or(&c).to_string();
            let mut out = short(&base);
            // Arguments can carry secrets (tokens, keys, URLs with keys); show only ones that look like
            // a package or script name.
            for a in args.iter().filter(|a| arg_is_showable(a)).take(2) {
                out.push(' ');
                out.push_str(&short(a.rsplit(['/', '\\']).next().filter(|s| !s.is_empty()).unwrap_or(a)));
            }
            out
        }
        None => {
            // Only scheme and host: the rest of a URL can hold an API key.
            let url = ["url", "serverUrl"].iter().find_map(|k| entry.get(*k).and_then(Value::as_str));
            match url {
                Some(u) => {
                    let (scheme, rest) = u.split_once("://").unwrap_or(("", u));
                    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
                    let host = host.rsplit('@').next().unwrap_or(host);
                    if scheme.is_empty() { short(host) } else { format!("{scheme}://{}", short(host)) }
                }
                None => "(no command)".into(),
            }
        }
    }
}

fn servers_of(map: &Value, scope: Option<&str>, out: &mut Vec<ServerStatus>) {
    let Some(map) = map.as_object() else { return };
    for (name, entry) in map {
        let remote = entry.get("command").and_then(Value::as_str).is_none();
        out.push(ServerStatus {
            name: name.clone(),
            scope: scope.map(str::to_string),
            protected: wrap::is_wrapped(entry),
            kind: if remote { "remote" } else { "stdio" }.into(),
            command: describe(entry),
        });
    }
}

/// Lists the given clients' servers. Reads only; never returns environment values.
pub fn scan_paths(clients: &[ClientConfig]) -> Vec<ClientStatus> {
    clients
        .iter()
        .map(|c| {
            let mut st = ClientStatus {
                client: c.name.to_string(),
                display: display_name(c.name).to_string(),
                path: c.path.to_string_lossy().into_owned(),
                found: c.path.exists(),
                servers: vec![],
                error: None,
            };
            if !st.found {
                return st;
            }
            match read_json(&c.path) {
                Ok(root) => {
                    if let Some(m) = root.get(c.key) {
                        servers_of(m, None, &mut st.servers);
                    }
                    if c.name == "claude-code" {
                        if let Some(projects) = root.get("projects").and_then(Value::as_object) {
                            for (p, pv) in projects {
                                if let Some(m) = pv.get("mcpServers") {
                                    servers_of(m, Some(p), &mut st.servers);
                                }
                            }
                        }
                    }
                }
                Err(e) => st.error = Some(e.to_string()),
            }
            st
        })
        .collect()
}

pub fn scan() -> Vec<ClientStatus> {
    scan_paths(&wrap::known_clients())
}

/// The server list that `scope` selects: `(container, key)`.
fn section_mut<'a>(
    root: &'a mut Value,
    cfg: &'a ClientConfig,
    scope: Option<&str>,
) -> anyhow::Result<(&'a mut Value, &'a str)> {
    match scope {
        None => Ok((root, cfg.key)),
        Some(p) => {
            if cfg.name != "claude-code" {
                bail!("{} has no per-project servers", display_name(cfg.name));
            }
            let v = root
                .get_mut("projects")
                .and_then(|x| x.get_mut(p))
                .ok_or_else(|| anyhow!("project `{p}` is not in {}", cfg.path.display()))?;
            Ok((v, "mcpServers"))
        }
    }
}

fn entry_of<'a>(sec: &'a Value, key: &str, server: &str, cfg: &ClientConfig) -> anyhow::Result<&'a Value> {
    sec.get(key)
        .and_then(|m| m.get(server))
        .filter(|e| e.is_object())
        .ok_or_else(|| anyhow!("server `{server}` is not in {}", cfg.path.display()))
}

/// Used in policy file names; matches `agentleash wrap` so both leave the same files.
fn label(cfg: &ClientConfig, scope: Option<&str>) -> String {
    match scope {
        None => cfg.name.to_string(),
        Some(p) => {
            let mut h: u32 = 2166136261;
            for b in p.bytes() {
                h = (h ^ u32::from(b)).wrapping_mul(16777619);
            }
            format!("{}-p{h:08x}", cfg.name)
        }
    }
}

/// Only one config edit at a time in this process, from the fresh read to the rename.
static CONFIG_EDIT: std::sync::Mutex<()> = std::sync::Mutex::new(());
static TMP_COUNTER: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Writes `root` over `path`: backup first, then a temp file and a rename.
fn save(path: &Path, root: &Value) -> anyhow::Result<PathBuf> {
    // Work on the real file even if the config is a symlink.
    let target = std::fs::canonicalize(path)
        .map(|p| {
            let s = p.to_string_lossy().into_owned();
            match s.strip_prefix(r"\\?\") {
                Some(rest) if !rest.starts_with("UNC") => PathBuf::from(rest),
                _ => p,
            }
        })
        .unwrap_or_else(|_| path.to_path_buf());
    let backup = wrap::backup_path(&target);
    wrap::make_backup(&target, &backup).with_context(|| format!("could not back up {}", target.display()))?;
    let n = TMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = PathBuf::from(format!("{}.agentleash-tmp-{}-{n}", target.display(), std::process::id()));
    wrap::write_private(&tmp, (serde_json::to_string_pretty(root)? + "\n").as_bytes())?;
    if let Ok(meta) = std::fs::metadata(&target) {
        let _ = std::fs::set_permissions(&tmp, meta.permissions());
    }
    if let Err(e) = std::fs::rename(&tmp, &target) {
        let _ = std::fs::remove_file(&tmp);
        bail!("could not replace {} ({e}). Nothing was changed; backup at {}", target.display(), backup.display());
    }
    Ok(backup)
}

fn env_pairs(entry: &Value) -> Vec<(String, String)> {
    entry
        .get("env")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| match v {
            Value::String(s) => Some((k.clone(), s.clone())),
            Value::Number(n) => Some((k.clone(), n.to_string())),
            Value::Bool(b) => Some((k.clone(), b.to_string())),
            _ => None,
        })
        .collect()
}

/// Puts AgentLeash in front of one server of `cfg`.
pub async fn protect_in(
    cfg: &ClientConfig,
    scope: Option<&str>,
    server: &str,
    ctx: &ProtectCtx,
) -> anyhow::Result<String> {
    if !cfg.path.exists() {
        bail!("{} not found at {}", display_name(cfg.name), cfg.path.display());
    }
    // First look: is there anything to do, and what must be started to read its tools?
    let mut root = read_json(&cfg.path)?;
    let (sec, key) = section_mut(&mut root, cfg, scope)?;
    let entry = entry_of(sec, key, server, cfg)?;
    if wrap::is_wrapped(entry) {
        return Ok(format!("`{server}` is already protected"));
    }
    let Some(command) = entry.get("command").and_then(Value::as_str) else {
        bail!("`{server}` is a remote (URL) server; AgentLeash can only protect local servers that run as a command");
    };
    let mut full = vec![command.to_string()];
    full.extend(
        entry.get("args").and_then(Value::as_array).into_iter().flatten().filter_map(|a| a.as_str().map(str::to_string)),
    );
    let env = env_pairs(entry);

    // Starting the server can take a while; no file lock is held meanwhile.
    let (tools, probe_note) = match wrap::probe_tools(&full, &env, ctx.probe_timeout).await {
        Ok(t) if t.is_empty() => (t, "the server lists no tools; every tool needs approval".to_string()),
        Ok(t) => {
            let n = t.len();
            (t, format!("{n} tools read"))
        }
        Err(e) => (vec![], format!("could not read its tools ({e}); every tool needs approval until you edit the policy")),
    };

    // The client may have rewritten its config meanwhile (Claude Code does, constantly): re-read and
    // apply the change to the fresh copy.
    let _edit = CONFIG_EDIT.lock().unwrap_or_else(|e| e.into_inner());
    let mut root = read_json(&cfg.path)?;
    let (sec, key) = section_mut(&mut root, cfg, scope)?;
    if wrap::is_wrapped(entry_of(sec, key, server, cfg)?) {
        return Ok(format!("`{server}` is already protected"));
    }
    let o = WrapOptions {
        exe: ctx.exe.to_string_lossy().into_owned(),
        data_dir: ctx.data_dir.clone(),
        client: label(cfg, scope),
        only: vec![server.to_string()],
        first_port: 7878,
        avoid_ports: ctx.avoid_ports.clone(),
    };
    let (wrapped, _) = wrap::wrap_value(sec, key, &o, &mut |_, _| tools.clone());
    let w = wrapped.first().ok_or_else(|| anyhow!("`{server}` could not be protected (no command to wrap)"))?;
    std::fs::create_dir_all(&ctx.data_dir)?;
    if wrap::policy_needs_writing(&w.policy_path, &w.policy_text) {
        std::fs::write(&w.policy_path, &w.policy_text)?;
    }
    let backup = save(&cfg.path, &root)?;
    Ok(format!(
        "`{server}` is now protected ({probe_note}). Restart {} to apply. Policy: {}. Backup: {} (keeps your last 3 backups)",
        display_name(cfg.name),
        w.policy_path.display(),
        backup.display()
    ))
}

/// Takes AgentLeash out of one server of `cfg`.
pub fn unprotect_in(cfg: &ClientConfig, scope: Option<&str>, server: &str) -> anyhow::Result<String> {
    let _edit = CONFIG_EDIT.lock().unwrap_or_else(|e| e.into_inner());
    if !cfg.path.exists() {
        bail!("{} not found at {}", display_name(cfg.name), cfg.path.display());
    }
    let mut root = read_json(&cfg.path)?;
    let (sec, key) = section_mut(&mut root, cfg, scope)?;
    entry_of(sec, key, server, cfg)?;
    let restored = wrap::unwrap_value(sec, key, &[server.to_string()]);
    if restored.is_empty() {
        return Ok(format!("`{server}` was not protected"));
    }
    let backup = save(&cfg.path, &root)?;
    Ok(format!(
        "`{server}` is no longer protected. Restart {} to apply. Backup: {} (keeps your last 3 backups)",
        display_name(cfg.name),
        backup.display()
    ))
}

fn find_client(client: &str) -> anyhow::Result<ClientConfig> {
    wrap::known_clients()
        .into_iter()
        .find(|c| c.name == client)
        .ok_or_else(|| anyhow!("unknown client `{client}` (expected claude-desktop, claude-code, cursor or vscode)"))
}

/// Ports used by already wrapped servers in any known client config.
pub fn ports_in_use() -> Vec<u16> {
    let mut avoid = Vec::new();
    for c in wrap::known_clients() {
        if let Ok(v) = read_json(&c.path) {
            avoid.extend(wrap::used_ports(&v, c.key));
            if let Some(projects) = v.get("projects").and_then(Value::as_object) {
                for pv in projects.values() {
                    avoid.extend(wrap::used_ports(pv, "mcpServers"));
                }
            }
        }
    }
    // Proxies running right now, and anything else already listening where we would pick.
    avoid.extend(crate::registry::list_instances().iter().map(|i| i.port));
    // Probe the candidate ports in parallel (a closed port can take a moment to refuse on Windows).
    let listening: Vec<u16> = std::thread::scope(|s| {
        let handles: Vec<_> = (7878u16..7978)
            .map(|p| {
                s.spawn(move || {
                    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], p));
                    std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(150)).is_ok().then_some(p)
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().ok().flatten()).collect()
    });
    avoid.extend(listening);
    avoid
}

pub async fn protect(client: &str, scope: Option<&str>, server: &str) -> anyhow::Result<String> {
    let cfg = find_client(client)?;
    let ctx = ProtectCtx {
        data_dir: data_dir(),
        exe: cli_exe()?,
        avoid_ports: ports_in_use(),
        probe_timeout: Duration::from_secs(25),
    };
    protect_in(&cfg, scope, server, &ctx).await
}

pub async fn unprotect(client: &str, scope: Option<&str>, server: &str) -> anyhow::Result<String> {
    let cfg = find_client(client)?;
    unprotect_in(&cfg, scope, server)
}

/// The `agentleash` program next to the running exe (the app is `agentleash-app`).
pub fn cli_exe() -> anyhow::Result<PathBuf> {
    let me = std::env::current_exe()?;
    let name = if cfg!(windows) { "agentleash.exe" } else { "agentleash" };
    let stem = me.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    if stem == "agentleash" {
        return Ok(me);
    }
    let sibling = me.with_file_name(name);
    if sibling.is_file() {
        Ok(sibling)
    } else {
        bail!("{name} was not found next to the app ({}); reinstall AgentLeash", sibling.display())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn d(args: Value) -> String {
        describe(&json!({"command": "npx", "args": args}))
    }

    #[test]
    fn secret_looking_arguments_are_never_shown() {
        for bad in [
            "https://hooks.slack.com/services/T000/B000/XXXXXXXX",
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            "sk-proj-abcdef1234567890",
            "AKIAIOSFODNN7EXAMPLE",
            "eyJhbGciOiJIUzI1NiJ9",
            "a1b2c3d4e5f6a7b8c9d0e1f2",
            "xoxb-123-456",
            "API_KEY=abc",
            "--token",
        ] {
            let out = d(json!(["-y", "@scope/pkg", bad]));
            assert_eq!(out, "npx pkg", "leaked or hid wrongly for {bad}: {out}");
        }
    }

    #[test]
    fn package_and_script_names_are_shown() {
        assert_eq!(d(json!(["-y", "@modelcontextprotocol/server-filesystem"])), "npx server-filesystem");
        assert_eq!(d(json!(["mcp-server.js"])), "npx mcp-server.js");
        assert_eq!(d(json!(["server-filesystem", "docs"])), "npx server-filesystem docs");
    }
}
