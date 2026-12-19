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
        #[arg(last = true, required = true)]
        server_cmd: Vec<String>,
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
