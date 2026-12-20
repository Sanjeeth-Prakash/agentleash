
const SECRET: &str = "test-secret-0123456789abcdef";

/// Like the library's `http_request`, but always sends the per-run secret.
async fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: Option<&str>,
    headers: &[(&str, &str)],
) -> anyhow::Result<(u16, String)> {
    let mut h = headers.to_vec();
    h.push(("x-agentleash-secret", SECRET));
    raw_request(addr, method, path, body, &h).await
}

mod common;

use agentleash::approval::{http_request as raw_request, serve_listener, ApprovalQueue, CSRF_HEADER};
use agentleash::audit::AuditLog;
use agentleash::policy::Policy;
use agentleash::proxy::{run, ProxyConfig};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpListener;

const POLICY: &str = "default = \"deny\"\n[tool.send_email]\naction = \"approve\"\n[tool.read_email]\naction = \"allow\"\n";

struct Setup {
    client: common::Client,
    addr: SocketAddr,
    gateway: tokio::task::JoinHandle<anyhow::Result<()>>,
    calls_log: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

async fn setup(timeout_ms: u64) -> Setup {
    let dir = tempfile::tempdir().unwrap();
    let calls_log = dir.path().join("calls.log");
    let queue = ApprovalQueue::new(Duration::from_millis(timeout_ms));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_listener(queue.clone(), listener, SECRET));
    let (client, gr, gw) = common::pair();
    let cfg = ProxyConfig {
        server_cmd: vec![common::fake_server()],
        env: vec![(
            "FAKE_CALL_LOG".into(),
            calls_log.to_string_lossy().into_owned(),
        )],
        policy: Some(Policy::from_toml(POLICY).unwrap()),
        audit: Some(AuditLog::open(&dir.path().join("audit.jsonl")).unwrap()),
        approvals: Some(queue),
        ..Default::default()
    };
    let gateway = tokio::spawn(run(cfg, gr, gw));
    Setup {
        client,
        addr,
        gateway,
        calls_log,
        _dir: dir,
    }
}

fn send_email(id: u64) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":"send_email","arguments":{"to":"a@acme.com"}}})
}

async fn wait_pending(addr: SocketAddr) -> u64 {
    for _ in 0..100 {
        let (_, body) = http_request(addr, "GET", "/api/pending", None, &[])
            .await
            .unwrap();
        let v: Vec<Value> = serde_json::from_str(&body).unwrap();
        if let Some(p) = v.first() {
            return p["id"].as_u64().unwrap();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("nothing pending");
}

#[tokio::test]
async fn approved_call_reaches_server_only_after_approval() {
    let mut s = setup(10_000).await;
    s.client.send(send_email(1)).await;
    let id = wait_pending(s.addr).await;
    assert!(
        !s.calls_log.exists(),
        "must not reach the server before approval"
    );

    // Other traffic is not blocked while a call waits.
    s.client.send(json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_email","arguments":{}}})).await;
    let r = s.client.recv().await;
    assert_eq!(r["id"], 2);

    http_request(
        s.addr,
        "POST",
        &format!("/api/decide/{id}"),
        Some(r#"{"approve":true}"#),
        &[(CSRF_HEADER, "1")],
    )
    .await
    .unwrap();
    let r = s.client.recv().await;
    assert_eq!(r["id"], 1);
    assert_eq!(r["result"]["content"][0]["text"], "sent to a@acme.com");

    drop(s.client);
    s.gateway.await.unwrap().unwrap();
}

#[tokio::test]
async fn denied_call_never_reaches_server() {
    let mut s = setup(10_000).await;
    s.client.send(send_email(1)).await;
    let id = wait_pending(s.addr).await;
    http_request(
        s.addr,
        "POST",
        &format!("/api/decide/{id}"),
        Some(r#"{"approve":false}"#),
        &[(CSRF_HEADER, "1")],
    )
    .await
    .unwrap();
    let r = s.client.recv().await;
    assert_eq!(r["result"]["isError"], true);
    drop(s.client);
    s.gateway.await.unwrap().unwrap();
    assert!(!s.calls_log.exists());
}

#[tokio::test]
async fn unanswered_call_times_out_and_never_reaches_server() {
    let mut s = setup(300).await;
    s.client.send(send_email(1)).await;
    let r = s.client.recv().await;
    assert_eq!(r["result"]["isError"], true);
    assert!(r["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("timed out"));
    drop(s.client);
    s.gateway.await.unwrap().unwrap();
    assert!(!s.calls_log.exists());
}

#[tokio::test]
async fn client_leaving_while_call_waits_shuts_down_promptly() {
    let mut s = setup(60_000).await;
    s.client.send(send_email(1)).await;
    wait_pending(s.addr).await;
    drop(s.client);
    let done = tokio::time::timeout(Duration::from_secs(5), s.gateway).await;
    assert!(
        done.is_ok(),
        "gateway should not hang waiting for approval after the client left"
    );
}

#[tokio::test]
async fn cancelled_call_leaves_the_queue_and_never_runs() {
    let mut s = setup(60_000).await;
    s.client.send(send_email(7)).await;
    let id = wait_pending(s.addr).await;
    s.client
        .send(json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}))
        .await;
    // The held call disappears from the queue.
    let mut gone = false;
    for _ in 0..100 {
        let (_, body) = http_request(s.addr, "GET", "/api/pending", None, &[])
            .await
            .unwrap();
        let v: Vec<Value> = serde_json::from_str(&body).unwrap();
        if v.is_empty() {
            gone = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(gone, "cancelled call still pending");
    // Approving it now does nothing.
    let (status, _) = http_request(
        s.addr,
        "POST",
        &format!("/api/decide/{id}"),
        Some(r#"{"approve":true}"#),
        &[(CSRF_HEADER, "1")],
    )
    .await
    .unwrap();
    assert_eq!(status, 404);
    drop(s.client);
    s.gateway.await.unwrap().unwrap();
    assert!(!s.calls_log.exists(), "cancelled call reached the server");
}

#[tokio::test]
async fn reusing_an_id_while_a_call_is_held_is_refused_and_does_not_cancel_the_first() {
    let mut s = setup(60_000).await;
    s.client.send(send_email(5)).await;
    let id = wait_pending(s.addr).await;
    s.client.send(send_email(5)).await;
    let r = s.client.recv().await;
    assert_eq!(r["id"], 5);
    assert_eq!(r["result"]["isError"], true);
    // the first call is still waiting and can be approved
    http_request(
        s.addr,
        "POST",
        &format!("/api/decide/{id}"),
        Some(r#"{"approve":true}"#),
        &[(CSRF_HEADER, "1")],
    )
    .await
    .unwrap();
    let r = s.client.recv().await;
    assert_eq!(r["id"], 5);
    assert_eq!(r["result"]["content"][0]["text"], "sent to a@acme.com");
    drop(s.client);
    s.gateway.await.unwrap().unwrap();
}
