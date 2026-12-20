use agentleash::approval::{self, ApprovalQueue, CSRF_HEADER, DEFAULT_ADDR};
use agentleash::audit::{verify, AuditLog};
use agentleash::policy::Policy;
use agentleash::proxy::{run, ProxyConfig};
use anyhow::{bail, Context};
use clap::{Parser, Subcommand};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::BufReader;

#[derive(Parser)]
#[command(
    name = "agentleash",
    version,
    about = "Policy, approval and audit gateway for AI agents and MCP tools"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a tool server behind the gateway: `agentleash run --policy p.toml -- <server command...>`
    Run {
        /// Path to the TOML policy file (required: there is no "allow everything" mode).
        #[arg(long)]
        policy: PathBuf,
        /// Where to write the tamper-evident audit log.
        #[arg(long, default_value = "agentleash-audit.jsonl")]
        audit: PathBuf,
        /// Loopback address for the approval page and API.
        #[arg(long, default_value = DEFAULT_ADDR)]
        approval_addr: SocketAddr,
        /// Seconds to wait for a human before a held call is denied.
        #[arg(long, default_value_t = 120)]
        approval_timeout_secs: u64,
        /// Do not show a desktop notification when a call is waiting for approval.
        #[arg(long)]
        no_notify: bool,
        /// Open the approval page in your browser when a call starts waiting and the page is not
        /// already open (a fallback for when notifications are switched off).
        #[arg(long)]
        open_browser: bool,
        #[arg(last = true, required = true)]
        server_cmd: Vec<String>,
    },
    /// Put AgentLeash in front of the MCP servers in your AI clients' configs (asks before changing anything).
    Wrap {
        /// Only these clients: claude-desktop, claude-code, cursor, vscode (default: every one found).
        #[arg(long = "client")]
        clients: Vec<String>,
        /// Only these server names (default: every local server).
        #[arg(long = "server")]
        servers: Vec<String>,
        /// A specific config file instead of the known clients.
        #[arg(long)]
        config: Option<PathBuf>,
        /// Key holding the servers in `--config` (`mcpServers`, or `servers` for VS Code).
        #[arg(long, default_value = "mcpServers")]
        key: String,
        /// Do not start each server to read its tool list; every tool then needs approval.
        #[arg(long)]
        no_probe: bool,
        /// Do not ask for confirmation.
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Undo `wrap`: restore the original commands in your AI clients' configs.
    Unwrap {
        #[arg(long = "client")]
        clients: Vec<String>,
        #[arg(long = "server")]
        servers: Vec<String>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long, default_value = "mcpServers")]
        key: String,
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Check that an audit log has not been edited or truncated in the middle.
    Verify { file: PathBuf },
    /// List calls waiting for approval.
    Pending {
        #[arg(long, default_value = DEFAULT_ADDR)]
        approval_addr: SocketAddr,
    },
    /// Approve a waiting call by id.
    Approve {
        id: u64,
        #[arg(long, default_value = DEFAULT_ADDR)]
        approval_addr: SocketAddr,
    },
    /// Deny a waiting call by id.
    Deny {
        id: u64,
        #[arg(long, default_value = DEFAULT_ADDR)]
        approval_addr: SocketAddr,
    },
}

/// The secret of the running proxy listening on `addr`, from its instance file.
fn proxy_secret(addr: SocketAddr) -> anyhow::Result<String> {
    agentleash::registry::secret_for_port(addr.port()).with_context(|| {
        format!(
            "no running AgentLeash proxy with an approval secret found for {addr}: it is not running, \
             or it was started by an older version (restart it with this version)"
        )
    })
}

async fn decide(addr: SocketAddr, id: u64, approve: bool) -> anyhow::Result<()> {
    let secret = proxy_secret(addr)?;
    let body = format!("{{\"approve\":{approve}}}");
    let (status, text) = approval::http_request(
        addr,
        "POST",
        &format!("/api/decide/{id}"),
        Some(&body),
        &[(CSRF_HEADER, "1"), (approval::SECRET_HEADER, secret.as_str())],
    )
    .await?;
    match status {
        401 => bail!("the proxy rejected the secret (it was restarted?); try again"),
        204 => {
            println!("{} call {id}", if approve { "approved" } else { "denied" });
            Ok(())
        }
        404 => bail!("no pending call with id {id} (already decided or timed out)"),
        s => bail!("unexpected response {s}: {text}"),
    }
}

fn confirm(question: &str) -> bool {
    use std::io::Write;
    print!("{question} [y/N] ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).is_ok() && matches!(line.trim().to_lowercase().as_str(), "y" | "yes")
}

/// Reads the tool list of every local server under `root[key]` that will be wrapped.
async fn probe_section(
    root: &serde_json::Value,
    key: &str,
    servers: &[String],
) -> std::collections::HashMap<String, Vec<String>> {
    use std::io::Write;
    let mut tool_lists = std::collections::HashMap::new();
    let Some(map) = root.get(key).and_then(|s| s.as_object()) else {
        return tool_lists;
    };
    for (name, entry) in map {
        if (!servers.is_empty() && !servers.contains(name)) || agentleash::wrap::is_wrapped(entry) {
            continue;
        }
        let Some(cmd) = entry.get("command").and_then(|c| c.as_str()) else { continue };
        let mut full = vec![cmd.to_string()];
        full.extend(
            entry
                .get("args")
                .and_then(|a| a.as_array())
                .into_iter()
                .flatten()
                .filter_map(|a| a.as_str().map(str::to_string)),
        );
        let env: Vec<(String, String)> = entry
            .get("env")
            .and_then(|e| e.as_object())
            .into_iter()
            .flatten()
            .filter_map(|(k, v)| match v {
                serde_json::Value::String(s) => Some((k.clone(), s.clone())),
                serde_json::Value::Number(n) => Some((k.clone(), n.to_string())),
                serde_json::Value::Bool(b) => Some((k.clone(), b.to_string())),
                _ => None,
            })
            .collect();
        print!("  reading tools from `{name}` ... ");
        let _ = std::io::stdout().flush();
        match agentleash::wrap::probe_tools(&full, &env, Duration::from_secs(60)).await {
            Ok(tools) => {
                println!("{} tools", tools.len());
                tool_lists.insert(name.clone(), tools);
            }
            Err(e) => println!("could not ({e}); every tool will need approval"),
        }
    }
    tool_lists
}

/// Shared by `wrap` and `unwrap`: find configs, show the plan, ask, back up, write.
async fn wrap_cmd(
    clients: Vec<String>,
    servers: Vec<String>,
    config: Option<PathBuf>,
    key: String,
    mut no_probe: bool,
    yes: bool,
    wrapping: bool,
) -> anyhow::Result<()> {
    use agentleash::wrap::{known_clients, unwrap_value, wrap_value, ClientConfig, WrapOptions, Wrapped};
    let targets: Vec<ClientConfig> = match config {
        Some(path) => {
            let key: &'static str = Box::leak(key.into_boxed_str());
            vec![ClientConfig { name: "custom", path, key }]
        }
        None => known_clients()
            .into_iter()
            .filter(|c| clients.is_empty() || clients.iter().any(|n| n == c.name))
            .filter(|c| c.path.exists())
            .collect(),
    };
    if targets.is_empty() && !wrapping && clients.is_empty() {
        // Nothing was ever wrapped if no client has a config, so there is nothing to undo.
        println!("No AI client config found, so there is nothing to restore.");
        return Ok(());
    }
    if targets.is_empty() {
        bail!("no AI client config found (looked for Claude Desktop, Claude Code, Cursor, VS Code). Use --config <file> to point at one.");
    }
    let mut failed = 0usize;
    let exe = std::env::current_exe()?.to_string_lossy().into_owned();
    let data_dir = agentleash::registry::data_dir();
    // Ports already taken by wrapped servers in any known client config, so none is handed out twice.
    // That includes ports something is listening on right now (such as other running proxies).
    let mut avoid: Vec<u16> = agentleash::clients::ports_in_use();
    if wrapping && !no_probe && !yes {
        println!("To write rules from each server's real tool list, AgentLeash starts each local server briefly.");
        if !confirm("Start them now?") {
            no_probe = true;
            println!("Skipping that: every tool will need approval until you edit the policy.");
        }
    }
    for t in targets {
        println!("\n{} ({})", t.name, t.path.display());
        let text = std::fs::read_to_string(&t.path).with_context(|| format!("cannot read {}", t.path.display()))?;
        let mut root: serde_json::Value = match serde_json::from_str(text.trim_start_matches('\u{feff}')) {
            Ok(v) => v,
            Err(e) => {
                println!("  skipped: not plain JSON ({e}). Comments in the file? Edit it by hand or use --config on a copy.");
                continue;
            }
        };
        let original = root.clone();
        let mut changed_names: Vec<String> = Vec::new();
        let mut policies: Vec<Wrapped> = Vec::new();
        // The top-level server list, plus (for Claude Code) the per-project lists.
        let mut sections: Vec<(String, Option<String>)> = vec![(t.name.to_string(), None)];
        if t.name == "claude-code" {
            if let Some(projects) = root.get("projects").and_then(|p| p.as_object()) {
                for (pname, pv) in projects {
                    if pv.get("mcpServers").and_then(|m| m.as_object()).is_some_and(|m| !m.is_empty()) {
                        let mut h: u32 = 2166136261;
                        for b in pname.bytes() {
                            h = (h ^ u32::from(b)).wrapping_mul(16777619);
                        }
                        sections.push((format!("{}-p{h:08x}", t.name), Some(pname.clone())));
                    }
                }
            }
        }
        for (label, project) in sections {
            let (sec_root, sec_key): (&mut serde_json::Value, &str) = match &project {
                None => (&mut root, t.key),
                Some(p) => match root.get_mut("projects").and_then(|x| x.get_mut(p.as_str())) {
                    Some(v) => (v, "mcpServers"),
                    None => continue,
                },
            };
            if wrapping {
                let tool_lists = if no_probe { Default::default() } else { probe_section(sec_root, sec_key, &servers).await };
                let opts = WrapOptions { exe: exe.clone(), data_dir: data_dir.clone(), client: label, only: servers.clone(), first_port: 7878, avoid_ports: avoid.clone() };
                let (wrapped, skipped) = wrap_value(sec_root, sec_key, &opts, &mut |n, _| tool_lists.get(n).cloned().unwrap_or_default());
                for s in skipped {
                    println!("  left alone: `{s}` (remote or not a local command)");
                }
                avoid.extend(wrapped.iter().map(|w| w.port));
                changed_names.extend(wrapped.iter().map(|w| w.name.clone()));
                policies.extend(wrapped);
            } else {
                changed_names.extend(unwrap_value(sec_root, sec_key, &servers));
            }
        }
        if changed_names.is_empty() {
            println!("  nothing to {}", if wrapping { "wrap" } else { "unwrap" });
            continue;
        }
        for n in &changed_names {
            println!("  {} `{n}`", if wrapping { "will wrap" } else { "will restore" });
        }
        if root == original {
            continue;
        }
        if !yes && !confirm(&format!("Change {}?", t.path.display())) {
            println!("  not changed");
            continue;
        }
        // Work on the real file even if the config is a symlink, and keep its permissions
        // (a private config must not become world-readable).
        let target = std::fs::canonicalize(&t.path)
            .map(|p| {
                // Windows returns `\\?\C:\...`; show and use the ordinary form.
                let s = p.to_string_lossy().into_owned();
                match s.strip_prefix(r"\\?\") {
                    Some(rest) if !rest.starts_with("UNC") => PathBuf::from(rest),
                    _ => p,
                }
            })
            .unwrap_or_else(|_| t.path.clone());
        let backup = agentleash::wrap::backup_path(&target);
        agentleash::wrap::make_backup(&target, &backup)?;
        if wrapping {
            std::fs::create_dir_all(&data_dir)?;
            for w in &policies {
                if agentleash::wrap::policy_needs_writing(&w.policy_path, &w.policy_text) {
                    std::fs::write(&w.policy_path, &w.policy_text)?;
                }
            }
        }
        let tmp = PathBuf::from(format!("{}.agentleash-tmp", target.display()));
        agentleash::wrap::write_private(&tmp, (serde_json::to_string_pretty(&root)? + "\n").as_bytes())?;
        if let Ok(meta) = std::fs::metadata(&target) {
            let _ = std::fs::set_permissions(&tmp, meta.permissions());
        }
        if let Err(e) = std::fs::rename(&tmp, &target) {
            let _ = std::fs::remove_file(&tmp);
            println!("  could not replace the file ({e}). Is it read-only? Nothing was changed; the backup is at {}", backup.display());
            failed += 1;
            continue;
        }
        println!("  done. Backup: {} (keeps your last 3 backups)", backup.display());
        for w in &policies {
            println!("  `{}`: approvals at http://127.0.0.1:{}/  policy: {}", w.name, w.port, w.policy_path.display());
        }
    }
    if failed > 0 {
        bail!("{failed} config file(s) could not be changed");
    }
    println!("\nRestart the AI client for this to take effect.");
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Stdout is reserved for MCP traffic, so logs go to stderr.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
    match Cli::parse().command {
        Command::Run {
            policy,
            audit,
            approval_addr,
            approval_timeout_secs,
            no_notify,
            open_browser,
            server_cmd,
        } => {
            // Load everything that can fail before starting the approval server.
            let policy_path = policy.clone();
            let audit_path = audit.clone();
            let policy = Policy::from_file(&policy)?;
            let audit = AuditLog::open(&audit)?;
            let secret = approval::generate_secret()?;
            let queue = ApprovalQueue::new(Duration::from_secs(approval_timeout_secs));
            let info = approval::DashboardInfo {
                audit_path: Some(audit_path.clone()),
                policy_path: Some(policy_path.clone()),
                timeout_secs: approval_timeout_secs,
                secret: secret.clone(),
            };
            if !no_notify || open_browser {
                let url = format!("http://{approval_addr}/?secret={secret}");
                let last = std::sync::Mutex::new(None::<std::time::Instant>);
                let watched = queue.clone();
                queue.on_request(move |info, waiting| {
                    // One notification every few seconds is enough, even if a flood arrives.
                    let mut l = last.lock().unwrap();
                    if l.is_some_and(|t| t.elapsed() < Duration::from_secs(3)) {
                        return;
                    }
                    *l = Some(std::time::Instant::now());
                    if !no_notify {
                        let (title, body) = agentleash::notify::message(&info.tool, waiting);
                        agentleash::notify::desktop(&title, &body, &url);
                    }
                    // Only if nobody is already looking at the page (it polls every few seconds).
                    if open_browser && !watched.page_open_recently(Duration::from_secs(15)) {
                        // With the desktop app installed, show it; otherwise use the browser.
                        if agentleash::launch::app_exe().is_some() {
                            agentleash::launch::show_app_detached();
                        } else {
                            agentleash::notify::open_browser(&url);
                        }
                    }
                });
            }
            let server = tokio::spawn(approval::serve_with_info(
                queue.clone(),
                approval_addr,
                info,
            ));
            // Fail at startup, not on the first held call, if the approval page cannot start.
            tokio::time::sleep(Duration::from_millis(100)).await;
            if server.is_finished() {
                server.await??;
                bail!("approval server stopped unexpectedly");
            }
            eprintln!("AgentLeash: approvals at http://{approval_addr}/ (open it from the AgentLeash app or the notification: it needs this run's secret)");
            // Announce this proxy to the desktop app; the file is removed when the guard drops.
            // (process::exit below skips Drop, so we also remove it explicitly before exiting.)
            let name = policy_path
                .file_stem()
                .and_then(|s| s.to_str())
                .map(|s| s.trim_end_matches(".policy").to_string())
                .or_else(|| {
                    server_cmd
                        .first()
                        .and_then(|c| std::path::Path::new(c).file_stem())
                        .and_then(|s| s.to_str())
                        .map(str::to_string)
                })
                .unwrap_or_else(|| "server".into());
            let registration = match agentleash::registry::register(&agentleash::registry::Instance {
                pid: std::process::id(),
                port: approval_addr.port(),
                name,
                policy: Some(policy_path.display().to_string()),
                audit: Some(audit_path.display().to_string()),
                started: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                secret: secret.clone(),
            }) {
                Ok(r) => Some(r),
                Err(e) => {
                    eprintln!("AgentLeash: could not register with the app ({e}); continuing");
                    None
                }
            };
            let cfg = ProxyConfig {
                server_cmd,
                policy: Some(policy),
                audit: Some(audit),
                approvals: Some(queue),
                ..Default::default()
            };
            let result = run(cfg, BufReader::new(tokio::io::stdin()), tokio::io::stdout()).await;
            // Exit explicitly: tokio's stdin reader thread would otherwise keep the process alive
            // after the tool server has gone away.
            drop(registration);
            match result {
                Ok(()) => std::process::exit(0),
                Err(e) => {
                    eprintln!("Error: {e:#}");
                    std::process::exit(1);
                }
            }
        }
        Command::Wrap {
            clients,
            servers,
            config,
            key,
            no_probe,
            yes,
        } => wrap_cmd(clients, servers, config, key, no_probe, yes, true).await,
        Command::Unwrap {
            clients,
            servers,
            config,
            key,
            yes,
        } => wrap_cmd(clients, servers, config, key, true, yes, false).await,
        Command::Verify { file } => match verify(&file) {
            Ok(n) => {
                println!("OK: {n} entries, chain intact");
                Ok(())
            }
            Err(e) => {
                eprintln!("FAILED: {e}");
                std::process::exit(1);
            }
        },
        Command::Pending { approval_addr } => {
            let secret = proxy_secret(approval_addr)?;
            let (status, body) = approval::http_request(
                approval_addr,
                "GET",
                "/api/pending",
                None,
                &[(approval::SECRET_HEADER, secret.as_str())],
            )
            .await?;
            if status != 200 {
                bail!("unexpected response {status}");
            }
            let items: Vec<serde_json::Value> =
                serde_json::from_str(&body).context("bad response")?;
            if items.is_empty() {
                println!("nothing waiting");
            }
            for it in items {
                println!(
                    "#{}  {}  {}  ({})",
                    it["id"],
                    it["tool"].as_str().unwrap_or("?"),
                    it["arguments"],
                    it["reason"].as_str().unwrap_or("")
                );
            }
            Ok(())
        }
        Command::Approve { id, approval_addr } => decide(approval_addr, id, true).await,
        Command::Deny { id, approval_addr } => decide(approval_addr, id, false).await,
    }
}
