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
        /// Also open the approval page in your browser when a call starts waiting.
        #[arg(long)]
        open_browser: bool,
        #[arg(last = true, required = true)]
        server_cmd: Vec<String>,
    },
    /// Put agentleash in front of the MCP servers in your AI clients' configs (asks before changing anything).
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

async fn decide(addr: SocketAddr, id: u64, approve: bool) -> anyhow::Result<()> {
    let body = format!("{{\"approve\":{approve}}}");
    let (status, text) = approval::http_request(
        addr,
        "POST",
        &format!("/api/decide/{id}"),
        Some(&body),
        &[(CSRF_HEADER, "1")],
    )
    .await?;
    match status {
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

/// Shared by `wrap` and `unwrap`: find configs, show the plan, ask, back up, write.
async fn wrap_cmd(
    clients: Vec<String>,
    servers: Vec<String>,
    config: Option<PathBuf>,
    key: String,
    no_probe: bool,
    yes: bool,
    wrapping: bool,
) -> anyhow::Result<()> {
    use agentleash::wrap::{known_clients, unwrap_value, wrap_value, ClientConfig, WrapOptions};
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
    if targets.is_empty() {
        bail!("no AI client config found (looked for Claude Desktop, Claude Code, Cursor, VS Code). Use --config <file> to point at one.");
    }
    let exe = std::env::current_exe()?.to_string_lossy().into_owned();
    let data_dir = {
        let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")).map(PathBuf::from);
        home.unwrap_or_else(|| PathBuf::from(".")).join(".agentleash")
    };
    let mut port = 7878u16;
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
        let (changed_names, policies): (Vec<String>, Vec<agentleash::wrap::Wrapped>) = if wrapping {
            // Ask each server for its tool list first (needs the async runtime).
            let mut tool_lists = std::collections::HashMap::new();
            if !no_probe {
                if let Some(map) = root.get(t.key).and_then(|s| s.as_object()) {
                    for (name, entry) in map {
                        if !servers.is_empty() && !servers.contains(name) {
                            continue;
                        }
                        let Some(cmd) = entry.get("command").and_then(|c| c.as_str()) else { continue };
                        if cmd.to_lowercase().contains("agentleash") {
                            continue;
                        }
                        let mut full = vec![cmd.to_string()];
                        full.extend(entry.get("args").and_then(|a| a.as_array()).into_iter().flatten().filter_map(|a| a.as_str().map(str::to_string)));
                        let env: Vec<(String, String)> = entry.get("env").and_then(|e| e.as_object()).into_iter().flatten().filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string()))).collect();
                        print!("  reading tools from `{name}` ... ");
                        use std::io::Write;
                        let _ = std::io::stdout().flush();
                        match agentleash::wrap::probe_tools(&full, &env, Duration::from_secs(60)).await {
                            Ok(tools) => {
                                println!("{} tools", tools.len());
                                tool_lists.insert(name.clone(), tools);
                            }
                            Err(e) => println!("could not ({e}); every tool will need approval"),
                        }
                    }
                }
            }
            let opts = WrapOptions { exe: exe.clone(), data_dir: data_dir.clone(), client: t.name.into(), only: servers.clone(), first_port: port };
            let (wrapped, skipped) = wrap_value(&mut root, t.key, &opts, &mut |n, _| tool_lists.get(n).cloned().unwrap_or_default());
            for s in skipped {
                println!("  left alone: `{s}` (remote or not a local command)");
            }
            port += wrapped.len() as u16;
            (wrapped.iter().map(|w| w.name.clone()).collect(), wrapped)
        } else {
            (unwrap_value(&mut root, t.key), vec![])
        };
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
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
        let backup = PathBuf::from(format!("{}.agentleash-backup-{stamp}", t.path.display()));
        std::fs::copy(&t.path, &backup)?;
        if wrapping {
            std::fs::create_dir_all(&data_dir)?;
            for w in &policies {
                if !w.policy_path.exists() {
                    std::fs::write(&w.policy_path, &w.policy_text)?;
                }
            }
        }
        let tmp = PathBuf::from(format!("{}.agentleash-tmp", t.path.display()));
        std::fs::write(&tmp, serde_json::to_string_pretty(&root)? + "\n")?;
        std::fs::rename(&tmp, &t.path)?;
        println!("  done. Backup: {}", backup.display());
        for w in &policies {
            println!("  `{}`: approvals at http://127.0.0.1:{}/  policy: {}", w.name, w.port, w.policy_path.display());
        }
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
            let queue = ApprovalQueue::new(Duration::from_secs(approval_timeout_secs));
            let info = approval::DashboardInfo {
                audit_path: Some(audit_path.clone()),
                policy_path: Some(policy_path.clone()),
                timeout_secs: approval_timeout_secs,
            };
            if !no_notify || open_browser {
                let url = format!("http://{approval_addr}/");
                let last = std::sync::Mutex::new(None::<std::time::Instant>);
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
                    if open_browser {
                        agentleash::notify::open_browser(&url);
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
            eprintln!("agentleash: approvals at http://{approval_addr}/");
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
            let (status, body) =
                approval::http_request(approval_addr, "GET", "/api/pending", None, &[]).await?;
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
