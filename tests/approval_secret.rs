use agentleash::approval::{
    generate_secret, http_request, serve_listener, ApprovalQueue, Verdict, CSRF_HEADER,
    SECRET_HEADER,
};
use agentleash::mcp::ToolCall;
use agentleash::registry::{register, Instance};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

const SECRET: &str = "per-run-secret-0123456789abcdef0123456789abcdef";

async fn start(secret: &str) -> (Arc<ApprovalQueue>, SocketAddr) {
    let q = ApprovalQueue::new(Duration::from_secs(10));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let secret = secret.to_string();
    let q2 = q.clone();
    tokio::spawn(async move { serve_listener(q2, l, &secret).await });
    (q, addr)
}

fn call() -> ToolCall {
    ToolCall { id: json!(1), name: "send_email".into(), arguments: json!({"to": "a@acme.com"}) }
}

#[tokio::test]
async fn api_requires_the_secret() {
    let (_q, addr) = start(SECRET).await;
    for path in ["/api/pending", "/api/status", "/api/audit", "/api/policy"] {
        let (s, b) = http_request(addr, "GET", path, None, &[]).await.unwrap();
        assert_eq!(s, 401, "{path} without secret");
        assert!(b.contains("secret"), "{b}");
        let (s, _) = http_request(addr, "GET", path, None, &[(SECRET_HEADER, "wrong")]).await.unwrap();
        assert_eq!(s, 401, "{path} with wrong secret");
        // A prefix of the right secret is not enough.
        let (s, _) = http_request(addr, "GET", path, None, &[(SECRET_HEADER, &SECRET[..10])]).await.unwrap();
        assert_eq!(s, 401);
        let (s, _) = http_request(addr, "GET", path, None, &[(SECRET_HEADER, SECRET)]).await.unwrap();
        assert_eq!(s, 200, "{path} with right secret");
    }
    // The secret in the query string is not accepted on the API.
    let (s, _) = http_request(addr, "GET", &format!("/api/pending?secret={SECRET}"), None, &[]).await.unwrap();
    assert_eq!(s, 401);
}

#[tokio::test]
async fn decide_needs_secret_and_csrf_header() {
    let (q, addr) = start(SECRET).await;
    let q2 = q.clone();
    let waiter = tokio::spawn(async move { q2.request(&call(), "r").await });
    let id = loop {
        if let Some(p) = q.pending().first() {
            break p.id;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let path = format!("/api/decide/{id}");
    let body = Some(r#"{"approve":true}"#);
    let (s, _) = http_request(addr, "POST", &path, body, &[(CSRF_HEADER, "1")]).await.unwrap();
    assert_eq!(s, 401);
    let (s, _) = http_request(addr, "POST", &path, body, &[(SECRET_HEADER, "nope"), (CSRF_HEADER, "1")]).await.unwrap();
    assert_eq!(s, 401);
    let (s, _) = http_request(addr, "POST", &path, body, &[(SECRET_HEADER, SECRET)]).await.unwrap();
    assert_eq!(s, 403, "csrf header still required");
    assert_eq!(q.pending().len(), 1, "nothing was decided yet");
    let (s, _) = http_request(addr, "POST", &path, body, &[(SECRET_HEADER, SECRET), (CSRF_HEADER, "1")]).await.unwrap();
    assert_eq!(s, 204);
    assert_eq!(waiter.await.unwrap(), Verdict::Approved);
}

#[tokio::test]
async fn empty_server_secret_refuses_everything() {
    let (_q, addr) = start("").await;
    let (s, _) = http_request(addr, "GET", "/api/pending", None, &[(SECRET_HEADER, "")]).await.unwrap();
    assert_eq!(s, 401);
    let (s, _) = http_request(addr, "GET", "/?secret=", None, &[]).await.unwrap();
    assert_eq!(s, 401);
}

#[tokio::test]
async fn bad_host_and_origin_are_forbidden_even_with_the_secret() {
    let (_q, addr) = start(SECRET).await;
    let port = addr.port();
    for host in ["evil.example".to_string(), format!("evil.example:{port}"), "127.0.0.1".to_string(), format!("127.0.0.1:{}", port.wrapping_add(1))] {
        let (s, _) = http_request(addr, "GET", "/api/pending", None, &[("Host", &host), (SECRET_HEADER, SECRET)]).await.unwrap();
        assert_eq!(s, 403, "Host {host}");
    }
    let (s, _) = http_request(addr, "GET", "/api/pending", None, &[("Origin", "https://evil.example"), (SECRET_HEADER, SECRET)]).await.unwrap();
    assert_eq!(s, 403);
    let ok = format!("http://localhost:{port}");
    let (s, _) = http_request(addr, "GET", "/api/pending", None, &[("Host", &format!("localhost:{port}")), ("Origin", &ok), (SECRET_HEADER, SECRET)]).await.unwrap();
    assert_eq!(s, 200);
}

#[tokio::test]
async fn page_injects_the_secret_exactly_once() {
    let (_q, addr) = start(SECRET).await;
    let (s, _) = http_request(addr, "GET", "/", None, &[]).await.unwrap();
    assert_eq!(s, 401);
    let (s, _) = http_request(addr, "GET", "/?secret=wrong", None, &[]).await.unwrap();
    assert_eq!(s, 401);
    let (s, body) = http_request(addr, "GET", &format!("/?secret={SECRET}"), None, &[]).await.unwrap();
    assert_eq!(s, 200);
    assert_eq!(body.matches(SECRET).count(), 1, "secret must appear once");
    assert!(!body.contains("__AL_SECRET__"), "placeholder left behind");
}

#[tokio::test]
async fn page_is_not_cached_and_sends_no_referrer() {
    let (_q, addr) = start(SECRET).await;
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    s.write_all(format!("GET /?secret={SECRET} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.unwrap();
    let t = String::from_utf8_lossy(&buf).to_lowercase();
    let head = t.split("\r\n\r\n").next().unwrap();
    assert!(head.contains("cache-control: no-store"), "{head}");
    assert!(head.contains("referrer-policy: no-referrer"), "{head}");
}

#[test]
fn generated_secrets_are_256_bit_hex_and_distinct() {
    let a = generate_secret().unwrap();
    let b = generate_secret().unwrap();
    assert_eq!(a.len(), 64);
    assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
    assert_ne!(a, b);
}

/// `agentleash pending/approve/deny` read the secret from the proxy's instance file.
#[tokio::test(flavor = "multi_thread")]
async fn cli_finds_the_secret_in_the_instance_file() {
    let home = tempfile::tempdir().unwrap();
    std::env::set_var("AGENTLEASH_HOME", home.path());
    let (q, addr) = start(SECRET).await;
    let bin = env!("CARGO_BIN_EXE_agentleash");
    let run = |args: Vec<String>| {
        let home = home.path().to_path_buf();
        async move {
            tokio::task::spawn_blocking(move || {
                std::process::Command::new(bin)
                    .args(args)
                    .env("AGENTLEASH_HOME", home)
                    .output()
                    .unwrap()
            })
            .await
            .unwrap()
        }
    };
    let a = addr.to_string();

    // No instance file: clear error, nothing is decided.
    let out = run(vec!["pending".into(), "--approval-addr".into(), a.clone()]).await;
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("not running"), "{:?}", out);

    // An instance file from an older version (no secret) is not enough either.
    let inst = Instance {
        pid: std::process::id(),
        port: addr.port(),
        name: "t".into(),
        policy: None,
        audit: None,
        started: "2026-12-20T00:00:00Z".into(),
        secret: String::new(),
    };
    let reg = register(&inst).unwrap();
    let out = run(vec!["pending".into(), "--approval-addr".into(), a.clone()]).await;
    assert!(!out.status.success());
    drop(reg);

    let reg = register(&Instance { secret: SECRET.into(), ..inst }).unwrap();
    let q2 = q.clone();
    let waiter = tokio::spawn(async move { q2.request(&call(), "r").await });
    let id = loop {
        if let Some(p) = q.pending().first() {
            break p.id;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let out = run(vec!["pending".into(), "--approval-addr".into(), a.clone()]).await;
    assert!(out.status.success(), "{:?}", out);
    assert!(String::from_utf8_lossy(&out.stdout).contains("send_email"));
    let out = run(vec!["approve".into(), id.to_string(), "--approval-addr".into(), a]).await;
    assert!(out.status.success(), "{:?}", out);
    assert_eq!(waiter.await.unwrap(), Verdict::Approved);
    drop(reg);
    let _: Value = json!(null);
}
