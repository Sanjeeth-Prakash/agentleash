//! `agentleash wrap` / `unwrap`: put agentleash in front of the MCP servers in an AI client's
//! config (and take it out again), with a starter policy written from each server's real tool list.

use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolClass {
    /// Reads or looks things up.
    Safe,
    /// Changes something, sends something or runs something.
    Risky,
    Unknown,
}

const RISKY: [&str; 40] = [
    "send", "delete", "remove", "create", "write", "edit", "update", "move", "rename", "run", "exec",
    "execute", "shell", "post", "publish", "upload", "drop", "kill", "deploy", "commit", "push", "set",
    "add", "modify", "reply", "forward", "transfer", "pay", "install", "start", "stop", "patch",
    "put", "insert", "clear", "reset", "merge", "approve", "invite", "share",
];
const SAFE: [&str; 21] = [
    "get", "list", "read", "search", "find", "fetch", "view", "show", "describe", "query", "lookup",
    "check", "stat", "info", "count", "browse", "tree", "directory", "status", "whoami", "ping",
];

/// Splits `readFile`, `read_file` and `read-file` into lower-case words.
fn tokens(name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for c in name.chars() {
        if !c.is_alphanumeric() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            prev_lower = false;
            continue;
        }
        if c.is_uppercase() && prev_lower && !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
        prev_lower = c.is_lowercase();
        cur.extend(c.to_lowercase());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Anything that might change something wins over "read", so `read_and_delete` is risky.
pub fn classify(tool: &str) -> ToolClass {
    let t = tokens(tool);
    if t.iter().any(|w| RISKY.contains(&w.as_str())) {
        ToolClass::Risky
    } else if t.iter().any(|w| SAFE.contains(&w.as_str())) {
        ToolClass::Safe
    } else {
        ToolClass::Unknown
    }
}

/// A starter policy: reads are allowed, everything else needs a human, and after suspicious content
/// has been read the risky tools are blocked outright.
pub fn starter_policy(server: &str, tools: &[String]) -> String {
    let mut s = format!(
        "# Starter policy for `{server}`, written by `agentleash wrap` from the server's own tool list.\n\
         # Reads are allowed; anything that changes, sends or runs something waits for your approval.\n\
         # Edit freely. Tools not listed here need approval.\n\
         default = \"approve\"\n"
    );
    for t in tools {
        let key = serde_json::to_string(t).unwrap_or_else(|_| "\"?\"".into());
        match classify(t) {
            ToolClass::Safe => s.push_str(&format!("\n[tool.{key}]\naction = \"allow\"\n")),
            ToolClass::Risky | ToolClass::Unknown => s.push_str(&format!(
                "\n[tool.{key}]\naction = \"approve\"\nwhen_tainted = \"deny\"\n"
            )),
        }
    }
    s
}

#[derive(Debug, Clone)]
pub struct WrapOptions {
    /// Full path of the agentleash program to put in the client's config.
    pub exe: String,
    /// Where policies and audit logs live.
    pub data_dir: PathBuf,
    /// Client name (used in file names).
    pub client: String,
    /// If not empty, only these server names are wrapped.
    pub only: Vec<String>,
    /// Each wrapped server gets its own approval port, counting up from here.
    pub first_port: u16,
}

#[derive(Debug, Clone)]
pub struct Wrapped {
    pub name: String,
    pub policy_path: PathBuf,
    pub policy_text: String,
    pub audit_path: PathBuf,
    pub port: u16,
}

fn safe_file_part(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect()
}

fn is_ours(entry: &Value) -> bool {
    let cmd = entry.get("command").and_then(|c| c.as_str()).unwrap_or("");
    // Either kind of slash, whatever system this runs on: the config may name a Windows path.
    let file = cmd.rsplit(['/', '\\']).next().unwrap_or("");
    let stem = file.strip_suffix(".exe").or_else(|| file.strip_suffix(".EXE")).unwrap_or(file).to_lowercase();
    stem == "agentleash"
        && entry
            .get("args")
            .and_then(|a| a.as_array())
            .is_some_and(|a| a.first().and_then(|f| f.as_str()) == Some("run") && a.iter().any(|x| x == "--"))
}

/// Rewrites every stdio server under `root[key]` to run through agentleash. `tools_for(name, entry)`
/// supplies the tool names used to write each starter policy. Returns what was wrapped and the names
/// of entries that were left alone (no `command`, such as remote URL servers).
pub fn wrap_value(
    root: &mut Value,
    key: &str,
    o: &WrapOptions,
    tools_for: &mut dyn FnMut(&str, &Value) -> Vec<String>,
) -> (Vec<Wrapped>, Vec<String>) {
    let mut wrapped = Vec::new();
    let mut skipped = Vec::new();
    let Some(servers) = root.get_mut(key).and_then(|s| s.as_object_mut()) else {
        return (wrapped, skipped);
    };
    let mut port = o.first_port;
    for (name, entry) in servers.iter_mut() {
        if !o.only.is_empty() && !o.only.contains(name) {
            continue;
        }
        if is_ours(entry) {
            continue;
        }
        let Some(command) = entry.get("command").and_then(|c| c.as_str()).map(str::to_string) else {
            skipped.push(name.clone());
            continue;
        };
        let orig_args: Vec<Value> = entry
            .get("args")
            .and_then(|a| a.as_array())
            .cloned()
            .unwrap_or_default();
        let tools = tools_for(name, entry);
        let base = format!("{}-{}", safe_file_part(&o.client), safe_file_part(name));
        let w = Wrapped {
            name: name.clone(),
            policy_path: o.data_dir.join(format!("{base}.policy.toml")),
            policy_text: starter_policy(name, &tools),
            audit_path: o.data_dir.join(format!("{base}.audit.jsonl")),
            port,
        };
        let mut args: Vec<Value> = vec![
            json!("run"),
            json!("--policy"),
            json!(w.policy_path.to_string_lossy()),
            json!("--audit"),
            json!(w.audit_path.to_string_lossy()),
            json!("--approval-addr"),
            json!(format!("127.0.0.1:{port}")),
            json!("--"),
            json!(command),
        ];
        args.extend(orig_args);
        if let Some(obj) = entry.as_object_mut() {
            obj.insert("command".into(), json!(o.exe));
            obj.insert("args".into(), Value::Array(args));
        }
        port += 1;
        wrapped.push(w);
    }
    (wrapped, skipped)
}

/// Puts the original command and arguments back for every server that agentleash wraps.
pub fn unwrap_value(root: &mut Value, key: &str) -> Vec<String> {
    let mut restored = Vec::new();
    let Some(servers) = root.get_mut(key).and_then(|s| s.as_object_mut()) else {
        return restored;
    };
    for (name, entry) in servers.iter_mut() {
        if !is_ours(entry) {
            continue;
        }
        let args: Vec<Value> = entry["args"].as_array().cloned().unwrap_or_default();
        let Some(pos) = args.iter().position(|a| a == "--") else {
            continue;
        };
        let rest = &args[pos + 1..];
        let Some(cmd) = rest.first() else { continue };
        if let Some(obj) = entry.as_object_mut() {
            obj.insert("command".into(), cmd.clone());
            if rest.len() > 1 {
                obj.insert("args".into(), Value::Array(rest[1..].to_vec()));
            } else {
                obj.shift_remove("args");
            }
        }
        restored.push(name.clone());
    }
    restored
}

/// Starts the server, asks it for its tools and stops it. Used to write a policy that names the
/// real tools. Errors (server missing, no answer in time) mean "write a policy without names".
pub async fn probe_tools(
    cmd: &[String],
    env: &[(String, String)],
    timeout: Duration,
) -> anyhow::Result<Vec<String>> {
    let (program, args) = cmd.split_first().ok_or_else(|| anyhow::anyhow!("empty command"))?;
    #[cfg(windows)]
    let resolved = std::env::var("PATH")
        .ok()
        .and_then(|p| crate::proxy::resolve_with_extensions(program, &p));
    #[cfg(not(windows))]
    let resolved: Option<PathBuf> = None;
    let prog: &std::ffi::OsStr = resolved
        .as_deref()
        .map_or(std::ffi::OsStr::new(program), |p| p.as_os_str());
    let mut child = tokio::process::Command::new(prog)
        .args(args)
        .envs(env.iter().map(|(k, v)| (k, v)))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    #[cfg(windows)]
    let _job = child.raw_handle().and_then(crate::jobobject::KillOnClose::adopt);
    let mut stdin = child.stdin.take().ok_or_else(|| anyhow::anyhow!("no stdin"))?;
    let mut out = BufReader::new(child.stdout.take().ok_or_else(|| anyhow::anyhow!("no stdout"))?);
    let work = async {
        let init = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
            "protocolVersion":"2025-06-18","capabilities":{},
            "clientInfo":{"name":"agentleash-wrap","version":env!("CARGO_PKG_VERSION")}}});
        stdin.write_all(format!("{init}\n").as_bytes()).await?;
        let mut names: Vec<String> = Vec::new();
        let mut asked_list = false;
        let mut line = String::new();
        loop {
            line.clear();
            if out.read_line(&mut line).await? == 0 {
                anyhow::bail!("server closed before listing tools");
            }
            let Ok(v) = serde_json::from_str::<Value>(line.trim()) else { continue };
            let id = v.get("id").and_then(|i| i.as_i64());
            if id == Some(1) && !asked_list {
                stdin
                    .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
                    .await?;
                asked_list = true;
                let req = json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}});
                stdin.write_all(format!("{req}\n").as_bytes()).await?;
            } else if id == Some(2) || id == Some(3) {
                if let Some(arr) = v.pointer("/result/tools").and_then(|t| t.as_array()) {
                    names.extend(arr.iter().filter_map(|t| t["name"].as_str().map(str::to_string)));
                } else if v.get("error").is_some() {
                    anyhow::bail!("server refused tools/list");
                }
                let cursor = v.pointer("/result/nextCursor").and_then(|c| c.as_str()).map(str::to_string);
                match &cursor {
                    Some(c) if names.len() < 2000 => {
                        let req = json!({"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"cursor":c}});
                        stdin.write_all(format!("{req}\n").as_bytes()).await?;
                    }
                    _ => return Ok(names),
                }
            }
        }
    };
    let res = tokio::time::timeout(timeout, work)
        .await
        .map_err(|_| anyhow::anyhow!("server did not list its tools in time"))?;
    drop(stdin);
    let _ = child.kill().await;
    res
}

/// One AI client's config file.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub name: &'static str,
    pub path: PathBuf,
    /// Key that holds the server list.
    pub key: &'static str,
}

/// Where each supported client keeps its MCP servers on this machine.
pub fn known_clients() -> Vec<ClientConfig> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from);
    let Some(home) = home else { return vec![] };
    let app_support: PathBuf = if cfg!(windows) {
        std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_else(|| home.join("AppData/Roaming"))
    } else if cfg!(target_os = "macos") {
        home.join("Library/Application Support")
    } else {
        home.join(".config")
    };
    vec![
        ClientConfig {
            name: "claude-desktop",
            path: app_support.join("Claude").join("claude_desktop_config.json"),
            key: "mcpServers",
        },
        ClientConfig { name: "claude-code", path: home.join(".claude.json"), key: "mcpServers" },
        ClientConfig { name: "cursor", path: home.join(".cursor").join("mcp.json"), key: "mcpServers" },
        ClientConfig {
            name: "vscode",
            path: app_support.join("Code").join("User").join("mcp.json"),
            key: "servers",
        },
    ]
}

