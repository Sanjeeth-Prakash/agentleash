use agentleash::audit::{verify, AuditLog};
use agentleash::policy::Policy;
use agentleash::proxy::{run, ProxyConfig};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tokio::io::BufReader;

#[derive(Parser)]
#[command(name = "agentleash", version, about = "Policy, approval and audit gateway for AI agents and MCP tools")]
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
        #[arg(last = true, required = true)]
        server_cmd: Vec<String>,
    },
    /// Check that an audit log has not been edited or truncated in the middle.
    Verify { file: PathBuf },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Stdout is reserved for MCP traffic, so logs go to stderr.
    tracing_subscriber::fmt().with_writer(std::io::stderr).init();
    match Cli::parse().command {
        Command::Run { policy, audit, server_cmd } => {
            let cfg = ProxyConfig {
                server_cmd,
                policy: Some(Policy::from_file(&policy)?),
                audit: Some(AuditLog::open(&audit)?),
                ..Default::default()
            };
            run(cfg, BufReader::new(tokio::io::stdin()), tokio::io::stdout()).await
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
    }
}
