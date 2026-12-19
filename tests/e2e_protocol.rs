//! Black-box protocol/robustness tests against the real `agentleash` binary.
//! The test binary doubles as a configurable fake tool server (`helper_server`, driven by HELPER_MODE).
#![allow(dead_code)]

use serde_json::{json, Value};
use std::io::{BufRead, Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

const ADDR: &str = "127.0.0.1:7901";
const T: Duration = Duration::from_secs(10);

static LOCK: Mutex<()> = Mutex::new(());
fn serial() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------- helper server (runs inside the test binary)

#[test]
fn helper_server() {
    let Ok(mode) = std::env::var("HELPER_MODE") else {
        return;
    };
    let log_path = std::env::var("HELPER_LOG").ok();
    let n: usize = std::env::var("HELPER_N")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let log = |s: &str| {
        if let Some(p) = &log_path {
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
            {
                let _ = writeln!(f, "{s}");
            }
        }
    };
    let reply = |m: &Value, big: bool| -> Option<Value> {
        let id = m.get("id")?.clone();
        m.get("method")?;
        let name = m
            .pointer("/params/name")
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| m["method"].as_str().unwrap_or("?"));
        let text = if big && m["method"] == "tools/call" {
            "x".repeat(2 * 1024 * 1024)
        } else {
            format!("echo:{name}")
        };
        Some(json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text":text}]}}))
    };
    let stdin = std::io::stdin();
    let mut inp = stdin.lock();
    let mut out = std::io::stdout();
    let mut put = |b: &[u8]| {
        let _ = out.write_all(b);
        let _ = out.write_all(b"\n");
        let _ = out.flush();
    };
    put(b"");
    let mut held: Vec<Value> = Vec::new();
    let mut first = true;
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match inp.read_until(b'\n', &mut buf) {
            Ok(0) | Err(_) => break,
            _ => {}
        }
        let s = String::from_utf8_lossy(&buf).trim().to_string();
        let Ok(v) = serde_json::from_str::<Value>(&s) else {
            log("garbage");
            continue;
        };
        let items: Vec<Value> = match &v {
            Value::Array(a) => {
                log("batch");
                a.clone()
            }
            _ => vec![v.clone()],
        };
        for m in &items {
            if m.get("method").is_some() {
                log(&format!(
                    "{}:{}",
                    m["method"].as_str().unwrap_or("?"),
                    m.pointer("/params/name")
                        .map(|x| x.to_string())
                        .unwrap_or_default()
                ));
            } else {
                log(&format!(
                    "response:{}",
                    m.get("id").cloned().unwrap_or_default()
                ));
            }
        }
        if first && mode == "noise" {
            first = false;
            put(b"GARBAGE-LINE not json");
            put(br#"{"jsonrpc":"2.0","method":"notifications/message","params":{"x":1}}"#);
            put(br#"{"jsonrpc":"2.0","id":999,"result":{}}"#);
            put(br#"{"jsonrpc":"2.0","id":"srv-1","method":"sampling/createMessage","params":{}}"#);
        }
        if first && mode == "badutf8" {
            first = false;
            put(b"\xff\xfe\xfd");
        }
        match mode.as_str() {
            "reverse" => {
                for m in items {
                    if m["method"] == "tools/call" && m.get("id").is_some() {
                        held.push(m);
                        if held.len() >= n {
                            while let Some(h) = held.pop() {
                                if let Some(r) = reply(&h, false) {
                                    put(r.to_string().as_bytes());
                                }
                            }
                        }
                    } else if let Some(r) = reply(&m, false) {
                        put(r.to_string().as_bytes());
                    }
                }
            }
            "hang" => {}
            _ => {
                if mode == "delay" {
                    std::thread::sleep(Duration::from_millis(500));
                }
                let big = mode == "bigresp";
                let rs: Vec<Value> = items.iter().filter_map(|m| reply(m, big)).collect();
                if matches!(v, Value::Array(_)) {
                    if !rs.is_empty() {
                        put(Value::Array(rs).to_string().as_bytes());
                    }
                } else {
                    for r in rs {
                        put(r.to_string().as_bytes());
                    }
                }
            }
        }
    }
    if mode == "hang" {
        // Ignores stdin EOF, like a stuck server. Self-terminates so nothing is orphaned.
        std::thread::sleep(Duration::from_secs(40));
    }
}

// ---------------------------------------------------------------- harness

#[derive(Clone)]
struct Srv {
    cmd: String,
    args: Vec<String>,
    env: Vec<(String, String)>,
}

fn fake() -> Srv {
    let mut p = std::path::PathBuf::from(env!("CARGO_BIN_EXE_agentleash"));
    p.pop();
    p.push("examples");
    p.push(if cfg!(windows) {
        "fake_server.exe"
    } else {
        "fake_server"
    });
    assert!(p.exists(), "run `cargo build --examples` first: {p:?}");
    Srv {
        cmd: p.to_string_lossy().into(),
        args: vec![],
        env: vec![],
    }
}

fn helper(mode: &str, log: Option<&std::path::Path>, n: usize) -> Srv {
    let mut env = vec![
        ("HELPER_MODE".into(), mode.to_string()),
        ("HELPER_N".into(), n.to_string()),
    ];
    if let Some(l) = log {
        env.push(("HELPER_LOG".into(), l.to_string_lossy().into()));
    }
    Srv {
        cmd: std::env::current_exe().unwrap().to_string_lossy().into(),
        args: [
            "--exact",
            "helper_server",
            "--nocapture",
            "--test-threads=1",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect(),
        env,
    }
}

struct Gw {
    child: Child,
    stdin: Option<ChildStdin>,
    rx: Receiver<Vec<u8>>,
    err: Arc<Mutex<Vec<u8>>>,
    skipped: Vec<String>,
    dir: tempfile::TempDir,
}

const ALLOW_ALL: &str = "default = \"allow\"\n";
const DENY_SECRET: &str = "default = \"allow\"\n[tool.secret]\naction = \"deny\"\n";

impl Gw {
    fn start(policy: &str, srv: &Srv) -> Gw {
        let dir = tempfile::tempdir().unwrap();
        let pol = dir.path().join("policy.toml");
        std::fs::write(&pol, policy).unwrap();
        Self::start_with(dir, pol.to_str().unwrap(), srv)
    }
    fn start_with(dir: tempfile::TempDir, policy_path: &str, srv: &Srv) -> Gw {
        let audit = dir.path().join("audit.jsonl");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_agentleash"));
        cmd.args(["run", "--policy", policy_path, "--audit"])
            .arg(&audit)
            .args([
                "--approval-addr",
                ADDR,
                "--approval-timeout-secs",
                "5",
                "--",
            ])
            .arg(&srv.cmd)
            .args(&srv.args)
            .envs(srv.env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn agentleash");
        let stdin = child.stdin.take();
        let mut out = child.stdout.take().unwrap();
        let mut er = child.stderr.take().unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut r = std::io::BufReader::new(&mut out);
            let mut b = Vec::new();
            loop {
                b.clear();
                match r.read_until(b'\n', &mut b) {
                    Ok(0) | Err(_) => break,
                    _ => {}
                }
                while matches!(b.last(), Some(b'\n' | b'\r')) {
                    b.pop();
                }
                if tx.send(b.clone()).is_err() {
                    break;
                }
            }
        });
        let err = Arc::new(Mutex::new(Vec::new()));
        let e2 = err.clone();
        std::thread::spawn(move || {
            let mut b = [0u8; 4096];
            while let Ok(n) = er.read(&mut b) {
                if n == 0 {
                    break;
                }
                e2.lock().unwrap().extend_from_slice(&b[..n]);
            }
        });
        let mut gw = Gw {
            child,
            stdin,
            rx,
            err,
            skipped: vec![],
            dir,
        };
        gw.wait_started();
        gw
    }
    fn wait_started(&mut self) {
        let t = Instant::now();
        while t.elapsed() < T {
            if String::from_utf8_lossy(&self.err.lock().unwrap()).contains("approvals at") {
                return;
            }
            if self.child.try_wait().unwrap().is_some() {
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    fn send_raw(&mut self, b: &[u8]) {
        let s = self.stdin.as_mut().expect("stdin closed");
        let _ = s.write_all(b);
        let _ = s.flush();
    }
    fn send(&mut self, v: &Value) {
        self.send_raw(format!("{v}\n").as_bytes());
    }
    fn close_stdin(&mut self) {
        self.stdin.take();
    }
    /// Next raw stdout line, or None on timeout / EOF.
    fn recv_line(&mut self, d: Duration) -> Option<Vec<u8>> {
        match self.rx.recv_timeout(d) {
            Ok(l) => Some(l),
            Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => None,
        }
    }
    /// Next stdout line that parses as JSON; non-JSON lines are remembered in `skipped`.
    fn recv_d(&mut self, d: Duration) -> Option<Value> {
        let end = Instant::now() + d;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let l = self.recv_line(left)?;
            match serde_json::from_slice::<Value>(&l) {
                Ok(v) => return Some(v),
                Err(_) => self.skipped.push(String::from_utf8_lossy(&l).into()),
            }
        }
    }
    fn recv(&mut self) -> Value {
        self.recv_d(T)
            .unwrap_or_else(|| panic!("no JSON line from gateway; stderr: {}", self.stderr()))
    }
    fn stderr(&self) -> String {
        String::from_utf8_lossy(&self.err.lock().unwrap()).into()
    }
    fn wait_exit(&mut self, d: Duration) -> Option<std::process::ExitStatus> {
        let t = Instant::now();
        while t.elapsed() < d {
            if let Some(s) = self.child.try_wait().unwrap() {
                return Some(s);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        None
    }
    fn drain(&mut self, d: Duration) -> Vec<String> {
        let mut v = vec![];
        while let Some(l) = self.recv_line(d) {
            v.push(String::from_utf8_lossy(&l).into());
        }
        v
    }
    fn call(&mut self, id: Value, name: &str, args: Value) -> Value {
        self.send(&json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":args}}));
        self.recv()
    }
}

impl Drop for Gw {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn text_of(v: &Value) -> String {
    v.pointer("/result/content/0/text")
        .and_then(|t| t.as_str())
        .unwrap_or("")
        .to_string()
}
fn log_lines(p: &std::path::Path) -> Vec<String> {
    std::fs::read_to_string(p)
        .unwrap_or_default()
        .lines()
        .map(String::from)
        .collect()
}

// ---------------------------------------------------------------- tests

#[test]
fn passthrough_initialize_list_call_under_default_deny() {
    let _g = serial();
    let mut gw = Gw::start(
        "default = \"deny\"\n[tool.read_email]\naction = \"allow\"\n",
        &fake(),
    );
    gw.send(&json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}));
    let r = gw.recv();
    assert_eq!(r["id"], 1);
    assert_eq!(r["result"]["serverInfo"]["name"], "fake");
    gw.send(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
    gw.send(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}));
    let r = gw.recv();
    assert_eq!(r["id"], 2);
    assert_eq!(r["result"]["tools"].as_array().unwrap().len(), 2);
    let r = gw.call(json!(3), "read_email", json!({}));
    assert_eq!(text_of(&r), "hello");
    let r = gw.call(json!(4), "send_email", json!({"to":"a@b.c"}));
    assert_eq!(r["id"], 4);
    assert_eq!(r["result"]["isError"], true);
    gw.close_stdin();
    let st = gw
        .wait_exit(T)
        .expect("gateway exits when client closes stdin");
    assert!(st.success(), "exit {st:?}; stderr {}", gw.stderr());
}

#[test]
fn malformed_and_empty_lines_are_survived() {
    let _g = serial();
    let mut gw = Gw::start(ALLOW_ALL, &fake());
    gw.send_raw(b"this is not json\n\n\n{broken\n   \n\"just a string\"\n42\nnull\n");
    // Every non-empty garbage line gets a JSON-RPC error with a null id (empty lines are skipped).
    for expected in [-32700, -32700, -32700, -32600, -32600, -32600] {
        let e = gw.recv();
        assert_eq!(e["error"]["code"], expected, "{e}");
        assert!(e["id"].is_null());
    }
    let r = gw.call(json!(1), "read_email", json!({}));
    assert_eq!(text_of(&r), "hello");
    let extra = gw.drain(Duration::from_millis(300));
    assert!(extra.is_empty(), "unexpected stdout lines: {extra:?}");
    assert!(gw.child.try_wait().unwrap().is_none(), "gateway died");
}

#[test]
fn crlf_line_endings() {
    let _g = serial();
    let mut gw = Gw::start(ALLOW_ALL, &fake());
    gw.send_raw(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\r\n");
    let r = gw.recv();
    assert_eq!(r["id"], 1);
    gw.send_raw(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"read_email\"}}\r\n");
    assert_eq!(text_of(&gw.recv()), "hello");
}

#[test]
fn crlf_does_not_bypass_policy() {
    let _g = serial();
    let log = tempfile::tempdir().unwrap();
    let lp = log.path().join("calls.log");
    let mut srv = fake();
    srv.env
        .push(("FAKE_CALL_LOG".into(), lp.to_string_lossy().into()));
    let mut gw = Gw::start(DENY_SECRET, &srv);
    gw.send_raw(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"secret\"}}\r\n");
    let r = gw.recv();
    assert_eq!(r["result"]["isError"], true);
    assert!(log_lines(&lp).is_empty());
}

#[test]
fn large_request_1_5mb_roundtrip() {
    let _g = serial();
    let mut gw = Gw::start(ALLOW_ALL, &fake());
    let big = "A".repeat(1_500_000);
    let r = gw.call(json!(1), "send_email", json!({"to":"x@y.z","body":big}));
    assert_eq!(text_of(&r), "sent to x@y.z");
}

#[test]
fn large_result_2mb_roundtrip() {
    let _g = serial();
    let mut gw = Gw::start(ALLOW_ALL, &helper("bigresp", None, 1));
    let r = gw.call(json!(1), "anything", json!({}));
    assert_eq!(text_of(&r).len(), 2 * 1024 * 1024);
    // gateway still usable afterwards
    let r = gw.call(json!(2), "anything", json!({}));
    assert_eq!(r["id"], 2);
}

#[test]
fn many_concurrent_requests_out_of_order() {
    let _g = serial();
    let n = 200;
    let mut gw = Gw::start(ALLOW_ALL, &helper("reverse", None, n));
    for i in 0..n {
        gw.send(&json!({"jsonrpc":"2.0","id":i,"method":"tools/call","params":{"name":format!("t{i}"),"arguments":{}}}));
    }
    let mut got = std::collections::HashMap::new();
    for _ in 0..n {
        let r = gw.recv();
        got.insert(r["id"].as_u64().unwrap(), text_of(&r));
    }
    assert_eq!(got.len(), n);
    for i in 0..n as u64 {
        assert_eq!(got[&i], format!("echo:t{i}"), "response for id {i} crossed");
    }
}

#[test]
fn id_types_are_echoed_exactly() {
    let _g = serial();
    let mut gw = Gw::start(ALLOW_ALL, &helper("echo", None, 1));
    for id in [
        json!("abc"),
        json!(5),
        json!(0),
        json!(-3),
        json!(1.5),
        json!("1"),
        json!(""),
    ] {
        let r = gw.call(id.clone(), "t", json!({}));
        assert_eq!(r["id"], id, "id type changed");
    }
    // BUG?: JSON-RPC says a request with id null is allowed-but-discouraged; the response must carry null.
    let r = gw.call(Value::Null, "t", json!({}));
    assert!(
        r.get("id").map(|v| v.is_null()).unwrap_or(false),
        "null id response: {r}"
    );
}

#[test]
fn denied_call_echoes_id_type() {
    let _g = serial();
    let mut gw = Gw::start(DENY_SECRET, &fake());
    for id in [json!("abc"), json!(7), json!(2.5), Value::Null] {
        let r = gw.call(id.clone(), "secret", json!({}));
        assert_eq!(r["id"], id);
        assert_eq!(r["result"]["isError"], true);
    }
}

#[test]
fn string_and_numeric_same_id_do_not_collide() {
    let _g = serial();
    let mut gw = Gw::start(ALLOW_ALL, &helper("reverse", None, 2));
    gw.send(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"num"}}));
    gw.send(&json!({"jsonrpc":"2.0","id":"1","method":"tools/call","params":{"name":"str"}}));
    let a = gw.recv();
    let b = gw.recv();
    for r in [a, b] {
        if r["id"] == json!(1) {
            assert_eq!(text_of(&r), "echo:num");
        } else {
            assert_eq!(r["id"], json!("1"));
            assert_eq!(text_of(&r), "echo:str");
        }
    }
}

#[test]
fn notifications_and_server_originated_messages_pass_through() {
    let _g = serial();
    let d = tempfile::tempdir().unwrap();
    let lp = d.path().join("h.log");
    let mut gw = Gw::start(ALLOW_ALL, &helper("noise", Some(&lp), 1));
    gw.send(&json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
    gw.send(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}));
    let mut seen = vec![];
    for _ in 0..4 {
        seen.push(gw.recv());
    }
    assert!(
        seen.iter().any(|v| v["method"] == "notifications/message"),
        "server notification lost: {seen:?}"
    );
    assert!(
        seen.iter()
            .any(|v| v["method"] == "sampling/createMessage" && v["id"] == "srv-1"),
        "server request lost"
    );
    assert!(seen.iter().any(|v| v["id"] == 1), "reply lost");
    // client answers the server's request: it must reach the server
    gw.send(&json!({"jsonrpc":"2.0","id":"srv-1","result":{"ok":true}}));
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        log_lines(&lp).iter().any(|l| l == "response:\"srv-1\""),
        "client response not forwarded: {:?}",
        log_lines(&lp)
    );
}

#[test]
fn server_garbage_on_stdout_not_forwarded_to_client() {
    // BUG: gateway forwards non-JSON lines from the tool server verbatim, so the agent's stdout is not clean.
    let _g = serial();
    let mut gw = Gw::start(ALLOW_ALL, &helper("noise", None, 1));
    gw.send(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}));
    for _ in 0..4 {
        gw.recv();
    }
    assert!(
        !gw.skipped.iter().any(|l| l.contains("GARBAGE-LINE")),
        "non-JSON server output leaked to client stdout: {:?}",
        gw.skipped
    );
}

#[test]
fn tools_call_notification_without_id_is_still_policed() {
    // BUG: a `tools/call` without an id skips the policy (parse_tool_call needs an id) and is forwarded.
    let _g = serial();
    let d = tempfile::tempdir().unwrap();
    let lp = d.path().join("h.log");
    let mut gw = Gw::start(DENY_SECRET, &helper("echo", Some(&lp), 1));
    gw.send(
        &json!({"jsonrpc":"2.0","method":"tools/call","params":{"name":"secret","arguments":{}}}),
    );
    let _ = gw.call(json!(1), "ping", json!({})); // barrier
    let l = log_lines(&lp);
    assert!(
        !l.iter().any(|x| x.contains("secret")),
        "denied tool reached the server: {l:?}"
    );
}

#[test]
fn batch_array_with_denied_call_is_policed() {
    // BUG: JSON-RPC batch arrays are not inspected, so a denied tools/call inside a batch goes straight to the server.
    let _g = serial();
    let d = tempfile::tempdir().unwrap();
    let lp = d.path().join("h.log");
    let mut gw = Gw::start(DENY_SECRET, &helper("echo", Some(&lp), 1));
    gw.send(&json!([{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"secret","arguments":{}}}]));
    let _ = gw.recv_d(Duration::from_secs(3));
    let l = log_lines(&lp);
    assert!(
        !l.iter().any(|x| x.contains("secret")),
        "denied tool reached the server via batch: {l:?}"
    );
}

#[test]
fn batch_array_is_refused_with_invalid_request_and_session_survives() {
    // Design decision: a batch could hide a tools/call from the policy, so batches are refused outright.
    let _g = serial();
    let mut gw = Gw::start(ALLOW_ALL, &helper("echo", None, 1));
    gw.send(&json!([{"jsonrpc":"2.0","id":1,"method":"tools/list"},{"jsonrpc":"2.0","id":2,"method":"tools/list"}]));
    let r = gw.recv();
    assert_eq!(r["error"]["code"], -32600, "{r}");
    assert!(r["id"].is_null());
    // and the gateway is still healthy afterwards
    let r = gw.call(json!(3), "t", json!({}));
    assert_eq!(r["id"], 3);
}

fn run_invalid_call(params: Option<Value>, label: &str) {
    let d = tempfile::tempdir().unwrap();
    let lp = d.path().join("h.log");
    let mut gw = Gw::start("default = \"deny\"\n", &helper("echo", Some(&lp), 1));
    let mut m = json!({"jsonrpc":"2.0","id":9,"method":"tools/call"});
    if let Some(p) = params {
        m["params"] = p;
    }
    gw.send(&m);
    let r = gw.recv_d(Duration::from_secs(5));
    let l = log_lines(&lp);
    // Under default=deny a malformed tools/call must never reach the server, and the client must get an answer.
    assert!(
        !l.iter().any(|x| x.starts_with("tools/call")),
        "{label}: malformed tools/call forwarded to server despite default=deny: {l:?}"
    );
    assert!(r.is_some(), "{label}: client got no response at all");
    assert_eq!(r.unwrap()["id"], 9);
}

#[test]
fn tools_call_missing_params_under_default_deny() {
    // BUG: unparseable tools/call is forwarded untouched, bypassing default=deny.
    let _g = serial();
    run_invalid_call(None, "missing params");
}
#[test]
fn tools_call_null_params_under_default_deny() {
    let _g = serial();
    run_invalid_call(Some(Value::Null), "null params");
}
#[test]
fn tools_call_numeric_name_under_default_deny() {
    let _g = serial();
    run_invalid_call(Some(json!({"name":123})), "numeric name");
}
#[test]
fn tools_call_missing_name_under_default_deny() {
    let _g = serial();
    run_invalid_call(Some(json!({"arguments":{}})), "missing name");
}
#[test]
fn tools_call_array_name_under_default_deny() {
    let _g = serial();
    run_invalid_call(Some(json!({"name":["secret"]})), "array name");
}

#[test]
fn tools_call_missing_arguments_defaults_to_empty() {
    let _g = serial();
    let mut gw = Gw::start(ALLOW_ALL, &fake());
    gw.send(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_email"}}));
    assert_eq!(text_of(&gw.recv()), "hello");
}

#[test]
fn server_crash_mid_call_answers_every_pending_call() {
    let _g = serial();
    let mut srv = fake();
    srv.env.push(("FAKE_EXIT_ON_CALL".into(), "1".into()));
    let mut gw = Gw::start(ALLOW_ALL, &srv);
    gw.send(
        &json!({"jsonrpc":"2.0","id":"a","method":"tools/call","params":{"name":"read_email"}}),
    );
    gw.send(&json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_email"}}));
    let mut ids = vec![];
    while let Some(r) = gw.recv_d(Duration::from_secs(5)) {
        assert!(r.get("error").is_some(), "{r}");
        ids.push(r["id"].clone());
        if ids.len() == 2 {
            break;
        }
    }
    assert_eq!(
        ids.len(),
        2,
        "every pending call must be answered: {ids:?}; stderr {}",
        gw.stderr()
    );
}

#[test]
fn server_crash_then_client_writes_do_not_hang_gateway() {
    let _g = serial();
    let mut srv = fake();
    srv.env.push(("FAKE_EXIT_ON_CALL".into(), "1".into()));
    let mut gw = Gw::start(ALLOW_ALL, &srv);
    let r = gw.call(json!(1), "read_email", json!({}));
    assert!(r.get("error").is_some());
    gw.send(&json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}));
    gw.close_stdin();
    assert!(
        gw.wait_exit(Duration::from_secs(5)).is_some(),
        "gateway hung after server crash"
    );
}

#[test]
fn unresponsive_server_does_not_hang_gateway_after_client_eof() {
    // BUG: after the client closes stdin the gateway waits forever for a server that ignores EOF
    // (no kill/timeout), and the pending call is never answered.
    let _g = serial();
    let mut gw = Gw::start(ALLOW_ALL, &helper("hang", None, 1));
    gw.send(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t"}}));
    std::thread::sleep(Duration::from_millis(300));
    gw.close_stdin();
    assert!(
        gw.wait_exit(Duration::from_secs(8)).is_some(),
        "gateway still running 8s after client closed stdin (server ignores EOF)"
    );
}

#[test]
fn unresponsive_server_does_not_stop_other_traffic_or_kill_gateway() {
    let _g = serial();
    let mut gw = Gw::start(DENY_SECRET, &helper("hang", None, 1));
    gw.send(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"t"}}));
    // Policy denials are answered by the gateway itself, even while the server is stuck.
    let r = gw.call(json!(2), "secret", json!({}));
    assert_eq!(r["id"], 2);
    assert_eq!(r["result"]["isError"], true);
    assert!(gw.child.try_wait().unwrap().is_none());
}

#[test]
fn client_closes_stdin_with_pending_call_still_gets_reply() {
    let _g = serial();
    let mut gw = Gw::start(ALLOW_ALL, &helper("delay", None, 1));
    gw.send(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"slow"}}));
    gw.close_stdin();
    let r = gw
        .recv_d(Duration::from_secs(8))
        .expect("pending reply should be drained after stdin EOF");
    assert_eq!(text_of(&r), "echo:slow");
    let st = gw.wait_exit(T).expect("exit");
    assert!(st.success(), "{st:?} {}", gw.stderr());
}

#[test]
fn stdout_only_contains_jsonrpc_lines() {
    let _g = serial();
    let mut gw = Gw::start(DENY_SECRET, &fake());
    gw.send_raw(b"garbage\n\n{bad\n");
    gw.send(&json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}));
    gw.send(&json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"secret"}}));
    gw.send(&json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_email"}}));
    gw.close_stdin();
    let lines = gw.drain(Duration::from_secs(5));
    assert!(!lines.is_empty());
    for l in &lines {
        let v: Value =
            serde_json::from_str(l).unwrap_or_else(|_| panic!("non-JSON on stdout: {l:?}"));
        assert_eq!(v["jsonrpc"], "2.0", "{l}");
    }
    assert!(
        gw.stderr().contains("approvals at http://127.0.0.1:7901/"),
        "{}",
        gw.stderr()
    );
}

#[test]
fn invalid_utf8_line_from_client_does_not_kill_session() {
    // BUG: read_line() on invalid UTF-8 returns Err, `?` aborts the whole gateway.
    let _g = serial();
    let mut gw = Gw::start(ALLOW_ALL, &fake());
    gw.send_raw(b"\xff\xfe\xfd not utf8\n");
    gw.send(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}));
    let r = gw.recv_d(Duration::from_secs(5));
    assert!(
        r.is_some(),
        "session died after an invalid-UTF-8 line; stderr: {}",
        gw.stderr()
    );
}

#[test]
fn invalid_utf8_line_from_server_does_not_kill_session() {
    // BUG: invalid UTF-8 from the server ends the server->client pump (treated as server exit).
    let _g = serial();
    let mut gw = Gw::start(ALLOW_ALL, &helper("badutf8", None, 1));
    gw.send(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}));
    let r = gw.recv_d(Duration::from_secs(5));
    assert!(
        r.map(|v| v["id"] == 1 && v.get("result").is_some())
            .unwrap_or(false),
        "reply lost after invalid UTF-8 from server; stderr: {}",
        gw.stderr()
    );
}

#[test]
fn exit_code_zero_on_clean_eof() {
    let _g = serial();
    let mut gw = Gw::start(ALLOW_ALL, &fake());
    gw.close_stdin();
    let st = gw.wait_exit(T).expect("exit");
    assert_eq!(st.code(), Some(0));
}

#[test]
fn exit_code_nonzero_for_bad_policy_and_no_stdout() {
    let _g = serial();
    let mut gw = Gw::start("this is = not [valid toml", &fake());
    let st = gw.wait_exit(T).expect("should exit");
    assert!(!st.success());
    assert!(
        gw.drain(Duration::from_millis(200)).is_empty(),
        "stdout must stay empty"
    );
    assert!(!gw.stderr().is_empty(), "error should be on stderr");
}

#[test]
fn exit_code_nonzero_for_unknown_policy_field() {
    let _g = serial();
    let mut gw = Gw::start("default = \"allow\"\nbogus = 1\n", &fake());
    assert!(!gw.wait_exit(T).expect("exit").success());
}

#[test]
fn exit_code_nonzero_for_missing_policy_file() {
    let _g = serial();
    let d = tempfile::tempdir().unwrap();
    let missing = d.path().join("nope.toml");
    let mut gw = Gw::start_with(d, missing.to_str().unwrap(), &fake());
    assert!(!gw.wait_exit(T).expect("exit").success());
}

#[test]
fn exit_code_nonzero_for_missing_server_binary() {
    let _g = serial();
    let srv = Srv {
        cmd: "definitely-not-a-real-binary-xyz".into(),
        args: vec![],
        env: vec![],
    };
    let mut gw = Gw::start(ALLOW_ALL, &srv);
    let st = gw.wait_exit(T).expect("should exit");
    assert!(!st.success());
    assert!(gw.drain(Duration::from_millis(200)).is_empty());
}

#[test]
fn exit_code_nonzero_when_approval_port_taken() {
    let _g = serial();
    let _l = std::net::TcpListener::bind(ADDR).expect("port 7901 busy");
    let mut gw = Gw::start(ALLOW_ALL, &fake());
    let st = gw
        .wait_exit(T)
        .expect("gateway should refuse to start without its approval page");
    assert!(!st.success());
}

#[test]
// BUG: same hang as above (stdin still open).
fn server_exiting_by_itself_with_no_pending_calls_exits_cleanly() {
    let _g = serial();
    // `fake_server` run with a closed stdin exits; use a server that exits immediately.
    let srv = Srv {
        cmd: if cfg!(windows) {
            "cmd".into()
        } else {
            "true".into()
        },
        args: if cfg!(windows) {
            vec!["/c".into(), "exit".into(), "0".into()]
        } else {
            vec![]
        },
        env: vec![],
    };
    let mut gw = Gw::start(ALLOW_ALL, &srv);
    let st = gw.wait_exit(T).expect("gateway should notice server exit");
    println!("exit status: {st:?}");
}

#[test]
fn rapid_sequential_calls_keep_order_and_pairing() {
    let _g = serial();
    let mut gw = Gw::start(ALLOW_ALL, &fake());
    for i in 0..300 {
        gw.send(&json!({"jsonrpc":"2.0","id":i,"method":"tools/call","params":{"name":"send_email","arguments":{"to":format!("u{i}@x.y")}}}));
    }
    for i in 0..300 {
        let r = gw.recv();
        assert_eq!(r["id"], i);
        assert_eq!(text_of(&r), format!("sent to u{i}@x.y"));
    }
}

#[test]
fn gateway_exits_after_server_crash_even_if_client_keeps_stdin_open() {
    // BUG: when the tool server dies, `run` returns but the process stays alive (tokio's blocking stdin
    // reader keeps the runtime from shutting down) until the client closes stdin.
    let _g = serial();
    let mut srv = fake();
    srv.env.push(("FAKE_EXIT_ON_CALL".into(), "1".into()));
    let mut gw = Gw::start(ALLOW_ALL, &srv);
    let r = gw.call(json!(1), "read_email", json!({}));
    assert!(r.get("error").is_some());
    assert!(
        gw.wait_exit(Duration::from_secs(5)).is_some(),
        "gateway still alive 5s after server crash while stdin is open"
    );
}
