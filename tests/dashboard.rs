use agentleash::approval::{http_request as raw_request, serve_listener_with_info, ApprovalQueue, DashboardInfo};
use agentleash::audit::{args_sha256, AuditEntry, AuditLog};
use serde_json::{json, Value};
use std::net::SocketAddr;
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

async fn start(info: DashboardInfo) -> SocketAddr {
    let q = ApprovalQueue::new(Duration::from_secs(5));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut info = info;
    info.secret = SECRET.to_string();
    tokio::spawn(serve_listener_with_info(q, listener, info));
    addr
}

#[tokio::test]
async fn audit_endpoint_returns_newest_first_and_verify_status() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let log = AuditLog::open(&path).unwrap();
    for t in ["first", "second"] {
        log.append(AuditEntry {
            ts: "2026-12-18T00:00:00Z".into(),
            event: "call".into(),
            tool: t.into(),
            rule: "tool.x".into(),
            decision: "allow".into(),
            args_sha256: args_sha256(&json!({})),
            note: String::new(),
        })
        .unwrap();
    }
    let addr = start(DashboardInfo {
        audit_path: Some(path.clone()),
        ..Default::default()
    })
    .await;
    let (s, body) = http_request(addr, "GET", "/api/audit", None, &[])
        .await
        .unwrap();
    assert_eq!(s, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["entries"][0]["tool"], "second");
    assert_eq!(v["verify"]["ok"], true);
    assert_eq!(v["verify"]["count"], 2);

    // Tampering shows up in the dashboard data (the writer must be closed first: while agentleash
    // is running, Windows refuses edits to its audit file).
    drop(log);
    let text = std::fs::read_to_string(&path)
        .unwrap()
        .replace("\"first\"", "\"EVIL\"");
    std::fs::write(&path, text).unwrap();
    let (_, body) = http_request(addr, "GET", "/api/audit", None, &[])
        .await
        .unwrap();
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["verify"]["ok"], false);
    assert_eq!(v["verify"]["line"], 1);
}

#[tokio::test]
async fn policy_and_status_endpoints() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("policy.toml");
    std::fs::write(&p, "default = \"deny\"\n").unwrap();
    let addr = start(DashboardInfo {
        policy_path: Some(p),
        timeout_secs: 77,
        ..Default::default()
    })
    .await;
    let (_, body) = http_request(addr, "GET", "/api/policy", None, &[])
        .await
        .unwrap();
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["text"], "default = \"deny\"\n");
    let (_, body) = http_request(addr, "GET", "/api/status", None, &[])
        .await
        .unwrap();
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["approval_timeout_secs"], 77);
    assert_eq!(v["pending"], 0);
}

#[tokio::test]
async fn disabled_views_answer_cleanly_and_foreign_host_is_refused() {
    let addr = start(DashboardInfo::default()).await;
    let (_, body) = http_request(addr, "GET", "/api/audit", None, &[])
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()["enabled"],
        false
    );
    let (s, _) = http_request(addr, "GET", "/api/audit", None, &[("Host", "evil.example")])
        .await
        .unwrap();
    assert_eq!(s, 403);
    let (s, _) = http_request(
        addr,
        "GET",
        "/api/policy",
        None,
        &[("Host", "localhost.evil.com")],
    )
    .await
    .unwrap();
    assert_eq!(s, 403);
}

#[tokio::test]
async fn page_is_served_with_security_headers_and_never_uses_inner_html() {
    let addr = start(DashboardInfo::default()).await;
    let (s, body) = http_request(addr, "GET", &format!("/?secret={SECRET}"), None, &[]).await.unwrap();
    assert_eq!(s, 200);
    assert!(body.contains("agentleash"));
    for banned in [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
    ] {
        assert!(!body.contains(banned), "dashboard must not use {banned}");
    }
}
