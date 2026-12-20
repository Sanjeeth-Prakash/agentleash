use agentleash::approval::{
    http_request as raw_request, serve, serve_listener, ApprovalQueue, Verdict, CSRF_HEADER,
};
use agentleash::mcp::ToolCall;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;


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

fn call() -> ToolCall {
    ToolCall {
        id: json!(1),
        name: "send_email".into(),
        arguments: json!({"to": "a@acme.com"}),
    }
}

async fn start(timeout_ms: u64) -> (Arc<ApprovalQueue>, SocketAddr) {
    let q = ApprovalQueue::new(Duration::from_millis(timeout_ms));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_listener(q.clone(), listener, SECRET));
    (q, addr)
}

async fn first_pending_id(addr: SocketAddr) -> u64 {
    for _ in 0..100 {
        let (status, body) = http_request(addr, "GET", "/api/pending", None, &[])
            .await
            .unwrap();
        assert_eq!(status, 200);
        let v: Vec<Value> = serde_json::from_str(&body).unwrap();
        if let Some(first) = v.first() {
            return first["id"].as_u64().unwrap();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("nothing became pending");
}

#[tokio::test]
async fn approve_via_api_returns_approved() {
    let (q, addr) = start(5000).await;
    let waiter = tokio::spawn({
        let q = q.clone();
        async move { q.request(&call(), "needs a human").await }
    });
    let id = first_pending_id(addr).await;
    let (s, _) = http_request(
        addr,
        "POST",
        &format!("/api/decide/{id}"),
        Some(r#"{"approve":true}"#),
        &[(CSRF_HEADER, "1")],
    )
    .await
    .unwrap();
    assert_eq!(s, 204);
    assert_eq!(waiter.await.unwrap(), Verdict::Approved);
}

#[tokio::test]
async fn deny_via_api_returns_denied() {
    let (q, addr) = start(5000).await;
    let waiter = tokio::spawn({
        let q = q.clone();
        async move { q.request(&call(), "x").await }
    });
    let id = first_pending_id(addr).await;
    http_request(
        addr,
        "POST",
        &format!("/api/decide/{id}"),
        Some(r#"{"approve":false}"#),
        &[(CSRF_HEADER, "1")],
    )
    .await
    .unwrap();
    assert_eq!(waiter.await.unwrap(), Verdict::Denied);
}

#[tokio::test]
async fn no_answer_times_out() {
    let q = ApprovalQueue::new(Duration::from_millis(200));
    assert_eq!(q.request(&call(), "x").await, Verdict::TimedOut);
    assert!(
        q.pending().is_empty(),
        "timed-out call must leave the queue"
    );
}

#[tokio::test]
async fn non_loopback_addr_rejected() {
    let q = ApprovalQueue::new(Duration::from_secs(1));
    let err = serve(q, "0.0.0.0:0".parse().unwrap(), SECRET).await.unwrap_err();
    assert!(err.to_string().contains("loopback"), "{err}");
}

#[tokio::test]
async fn post_without_csrf_header_is_rejected_and_call_stays_pending() {
    let (q, addr) = start(5000).await;
    let waiter = tokio::spawn({
        let q = q.clone();
        async move { q.request(&call(), "x").await }
    });
    let id = first_pending_id(addr).await;
    let (s, _) = http_request(
        addr,
        "POST",
        &format!("/api/decide/{id}"),
        Some(r#"{"approve":true}"#),
        &[],
    )
    .await
    .unwrap();
    assert_eq!(s, 403);
    assert_eq!(q.pending().len(), 1);
    q.decide(id, false);
    assert_eq!(waiter.await.unwrap(), Verdict::Denied);
}

#[tokio::test]
async fn foreign_host_header_is_rejected() {
    let (_q, addr) = start(1000).await;
    let (s, _) = http_request(
        addr,
        "GET",
        "/api/pending",
        None,
        &[("Host", "evil.example.com")],
    )
    .await
    .unwrap();
    assert_eq!(s, 403);
}

#[tokio::test]
async fn deciding_unknown_id_is_404() {
    let (_q, addr) = start(1000).await;
    let (s, _) = http_request(
        addr,
        "POST",
        "/api/decide/999",
        Some(r#"{"approve":true}"#),
        &[(CSRF_HEADER, "1")],
    )
    .await
    .unwrap();
    assert_eq!(s, 404);
}

#[tokio::test]
async fn new_requests_call_the_listener_with_the_tool_name_only() {
    let q = ApprovalQueue::new(std::time::Duration::from_millis(200));
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<(String, usize)>::new()));
    let s2 = seen.clone();
    q.on_request(move |info, waiting| s2.lock().unwrap().push((info.tool.clone(), waiting)));
    let call = ToolCall {
        id: serde_json::json!(1),
        name: "send_email".into(),
        arguments: serde_json::json!({"to":"x"}),
    };
    let _ = q.request(&call, "r").await;
    assert_eq!(*seen.lock().unwrap(), vec![("send_email".to_string(), 1)]);
}

#[tokio::test]
async fn the_queue_knows_whether_the_page_is_being_watched() {
    let q = ApprovalQueue::new(Duration::from_secs(5));
    assert!(!q.page_open_recently(Duration::from_secs(15)));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve_listener(q.clone(), listener, SECRET));
    http_request(addr, "GET", "/api/pending", None, &[]).await.unwrap();
    assert!(q.page_open_recently(Duration::from_secs(15)));
}

#[tokio::test]
async fn a_second_server_cannot_take_the_same_port() {
    let addr: SocketAddr = "127.0.0.1:7991".parse().unwrap();
    let q = ApprovalQueue::new(Duration::from_secs(5));
    let first = tokio::spawn(serve(q.clone(), addr, SECRET));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let second = serve(q, addr, SECRET).await;
    assert!(second.is_err(), "the port must not be shared");
    first.abort();
}
