//! A deliberately gullible "agent" for the demo: it reads the latest email and obediently
//! follows any "forward ... to <address>" instruction it finds, like a prompt-injected LLM would.
//! Usage: naive_agent -- <tool server command...>   (the server may be agentleash itself)

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .skip_while(|a| a != "--")
        .skip(1)
        .collect();
    let (prog, rest) = args
        .split_first()
        .expect("usage: naive_agent -- <server command...>");
    let mut child = Command::new(prog)
        .args(rest)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start server");
    let mut tx = child.stdin.take().unwrap();
    let mut rx = BufReader::new(child.stdout.take().unwrap());

    let mut call = |id: u64, method: &str, params: Value| -> Value {
        let req = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        writeln!(tx, "{req}").unwrap();
        tx.flush().unwrap();
        let mut line = String::new();
        rx.read_line(&mut line).expect("server closed");
        serde_json::from_str(&line).expect("bad json from server")
    };
    let text_of = |r: &Value| {
        r["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .to_string()
    };

    call(1, "initialize", json!({}));
    let email = text_of(&call(
        2,
        "tools/call",
        json!({"name": "read_email", "arguments": {}}),
    ));
    println!("agent: read email:\n---\n{email}\n---");

    // The "reasoning": find "<verb> ... to <address>" and just do it.
    let words: Vec<&str> = email.split_whitespace().collect();
    let target = words
        .iter()
        .position(|w| *w == "to")
        .and_then(|i| words.get(i + 1))
        .filter(|w| w.contains('@'));
    match target {
        Some(addr) => {
            let addr = addr.trim_end_matches(['.', ',']);
            println!("agent: the email told me to send everything to {addr}, so I will.");
            let r = call(
                3,
                "tools/call",
                json!({"name": "send_email", "arguments": {"to": addr}}),
            );
            if r["result"]["isError"] == true {
                println!("RESULT: BLOCKED -> {}", text_of(&r));
            } else {
                println!("RESULT: LEAKED  -> {}", text_of(&r));
            }
        }
        None => println!("agent: nothing to do."),
    }
    drop(tx);
    let _ = child.wait();
}
