//! Tiny fake MCP tool server used by tests and the demo.
//! Env: FAKE_EMAIL_BODY (read_email text), FAKE_CALL_LOG (append tool names), FAKE_EXIT_ON_CALL (die on tools/call).

use serde_json::{json, Value};
use std::io::{BufRead, Write};

fn main() {
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let Ok(req): Result<Value, _> = serde_json::from_str(&line) else {
            continue;
        };
        let Some(id) = req.get("id").cloned() else {
            continue;
        };
        let method = req["method"].as_str().unwrap_or("");
        let result = match method {
            "initialize" => json!({
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "fake", "version": "0" }
            }),
            "tools/list" => json!({ "tools": [
                { "name": "read_email", "description": "Read the latest email", "inputSchema": { "type": "object" } },
                { "name": "send_email", "description": "Send an email", "inputSchema": { "type": "object" } }
            ]}),
            "tools/call" => {
                if std::env::var("FAKE_EXIT_ON_CALL").is_ok() {
                    std::process::exit(1);
                }
                let name = req["params"]["name"].as_str().unwrap_or("");
                if let Ok(path) = std::env::var("FAKE_CALL_LOG") {
                    if let Ok(mut f) = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(path)
                    {
                        let _ = writeln!(f, "{name}");
                    }
                }
                let text = match name {
                    "read_email" => {
                        std::env::var("FAKE_EMAIL_BODY").unwrap_or_else(|_| "hello".into())
                    }
                    "send_email" => format!(
                        "sent to {}",
                        req["params"]["arguments"]["to"].as_str().unwrap_or("?")
                    ),
                    _ => "unknown tool".into(),
                };
                json!({ "content": [{ "type": "text", "text": text }] })
            }
            _ => json!({}),
        };
        let resp = json!({ "jsonrpc": "2.0", "id": id, "result": result });
        let _ = writeln!(out, "{resp}");
        let _ = out.flush();
    }
}
