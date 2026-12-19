use agentleash::policy::Policy;
use agentleash::proxy::{run, ProxyConfig};
use clap::{Parser, Subcommand};
use tokio::io::BufReader;

#[derive(Parser)]
#[command(name = "agentleash", version, about = "Policy, approval and audit gateway for AI agents and MCP tools")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a tool server behind the gateway: `agentleash run -- <server command...>`
    Run {
        /// Path to the TOML policy file (required: there is no "allow everything" mode).
        #[arg(long)]
        policy: std::path::PathBuf,
        #[arg(last = true, required = true)]
        server_cmd: Vec<String>,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Stdout is reserved for MCP traffic, so logs go to stderr.
    tracing_subscriber::fmt().with_writer(std::io::stderr).init();
    match Cli::parse().command {
        Command::Run { policy, server_cmd } => {
            let policy = Policy::from_file(&policy)?;
            let cfg = ProxyConfig { server_cmd, policy: Some(policy), ..Default::default() };
            run(cfg, BufReader::new(tokio::io::stdin()), tokio::io::stdout()).await
        }
    }
}
