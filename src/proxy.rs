//! The pump between the agent (client) and the tool server (child process).

use crate::audit::{AuditEntry, AuditLog};
use crate::mcp;
use crate::policy::{Decision, Policy, SessionState};
use anyhow::{anyhow, Context, Result};
use serde_json::Value;
use std::collections::HashSet;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;

#[derive(Debug, Clone, Default)]
pub struct ProxyConfig {
    /// The tool server command and its arguments.
    pub server_cmd: Vec<String>,
    /// Extra environment variables for the tool server.
    pub env: Vec<(String, String)>,
    /// Policy to enforce on `tools/call`. `None` means pass everything through (tests only; the CLI requires one).
    pub policy: Option<Policy>,
    /// Where decisions are recorded. `None` disables auditing (tests only; the CLI always sets one).
    pub audit: Option<AuditLog>,
}

type Pending = Arc<Mutex<HashSet<String>>>;

/// Runs the gateway until the client closes its input or the server exits.
pub async fn run<R, W>(cfg: ProxyConfig, mut client_in: R, mut client_out: W) -> Result<()>
where
    R: AsyncBufRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (program, args) = cfg.server_cmd.split_first().ok_or_else(|| anyhow!("no server command given"))?;
    let mut child = Command::new(program)
        .args(args)
        .envs(cfg.env.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("failed to start tool server `{program}`"))?;
    let mut server_in = child.stdin.take().context("server stdin")?;
    let mut server_out = BufReader::new(child.stdout.take().context("server stdout")?);

    // Single writer to the client so both directions can send to it.
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    let writer = tokio::spawn(async move {
        while let Some(line) = rx.recv().await {
            if client_out.write_all(line.as_bytes()).await.is_err()
                || client_out.write_all(b"\n").await.is_err()
                || client_out.flush().await.is_err()
            {
                break;
            }
        }
    });

    let pending: Pending = Arc::new(Mutex::new(HashSet::new()));
    let state = Arc::new(Mutex::new(SessionState::new()));

    // server -> client
    let mut s2c = {
        let tx = tx.clone();
        let pending = pending.clone();
        tokio::spawn(async move {
            let mut line = String::new();
            loop {
                line.clear();
                match server_out.read_line(&mut line).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                let text = line.trim_end_matches(['\r', '\n']);
                if text.is_empty() {
                    continue;
                }
                if let Ok(v) = serde_json::from_str::<Value>(text) {
                    if v.get("method").is_none() {
                        if let Some(id) = v.get("id") {
                            pending.lock().unwrap().remove(&id.to_string());
                        }
                    }
                }
                let _ = tx.send(text.to_string());
            }
        })
    };

    // client -> server
    let pending_c = pending.clone();
    let tx_c = tx.clone();
    let policy = cfg.policy.clone();
    let state_c = state.clone();
    let audit = cfg.audit.clone();
    let c2s = async move {
        let mut line = String::new();
        loop {
            line.clear();
            if client_in.read_line(&mut line).await? == 0 {
                break;
            }
            let text = line.trim_end_matches(['\r', '\n']);
            if text.is_empty() {
                continue;
            }
            let Ok(v) = serde_json::from_str::<Value>(text) else {
                tracing::warn!("dropping non-JSON line from client");
                continue;
            };
            if let (Some(policy), Some(call)) = (&policy, mcp::parse_tool_call(text)) {
                let decision = policy.decide(&call, &mut state_c.lock().unwrap());
                let (rule, verdict, reason) = match &decision {
                    Decision::Allow { rule } => (rule.as_str(), "allow", String::new()),
                    Decision::Deny { rule, reason } => (rule.as_str(), "deny", reason.clone()),
                    // Approve is treated as deny until the approval queue exists (Task 4).
                    Decision::Approve { rule, reason } => (rule.as_str(), "deny", reason.clone()),
                };
                // Fail closed: if the decision cannot be recorded, the call does not go through.
                let logged = match &audit {
                    Some(log) => log
                        .append(AuditEntry::now("call", &call.name, rule, verdict, &call.arguments, &reason))
                        .map_err(|e| tracing::error!("audit write failed: {e}"))
                        .is_ok(),
                    None => true,
                };
                if !logged {
                    let _ = tx_c.send(mcp::blocked_response(&call.id, "audit log unavailable"));
                    continue;
                }
                if verdict == "deny" {
                    let _ = tx_c.send(mcp::blocked_response(&call.id, &reason));
                    continue;
                }
            }
            if v.get("method").is_some() {
                if let Some(id) = v.get("id") {
                    pending_c.lock().unwrap().insert(id.to_string());
                }
            }
            if server_in.write_all(text.as_bytes()).await.is_err()
                || server_in.write_all(b"\n").await.is_err()
                || server_in.flush().await.is_err()
            {
                break; // server is gone; the other branch reports pending calls
            }
        }
        drop(server_in); // close the server's stdin so it can exit cleanly
        Ok::<(), anyhow::Error>(())
    };
    let mut c2s = Box::pin(c2s);

    let result = tokio::select! {
        r = &mut c2s => {
            let _ = (&mut s2c).await; // drain the server's remaining output
            r
        }
        _ = &mut s2c => {
            // The server exited before the client was done.
            let ids: Vec<String> = pending.lock().unwrap().drain().collect();
            for id in &ids {
                let id: Value = serde_json::from_str(id).unwrap_or(Value::Null);
                let _ = tx.send(mcp::error_response(&id, "tool server exited unexpectedly"));
            }
            if ids.is_empty() {
                Ok(())
            } else {
                Err(anyhow!("tool server exited with {} call(s) pending", ids.len()))
            }
        }
    };

    let _ = child.kill().await;
    drop(c2s);
    drop(tx);
    let _ = writer.await;
    result
}
