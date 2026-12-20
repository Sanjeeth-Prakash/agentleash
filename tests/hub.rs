use agentleash::approval::http_request;
use agentleash::hub::{serve, Hub};
use agentleash::registry::{register, Instance, Registration};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

const TOKEN: &str = "test-token-123";

// AGENTLEASH_HOME is process-wide, so tests run one at a time.
static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Env {
    _g: tokio::sync::MutexGuard<'static, ()>,
    _dir: tempfile::TempDir,
    children: Vec<Child>,
    regs: Vec<Registration>,
}

impl Drop for Env {
    fn drop(&mut self) {
        self.regs.clear();
        for c in &mut self.children {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

async fn env() -> Env {
    let g = LOCK.lock().await;
    let dir = tempfile::tempdir().unwrap();
    std::env::set_var("AGENTLEASH_HOME", dir.path());
    Env { _g: g, _dir: dir, children: vec![], regs: vec![] }
}

/// A live process whose pid can stand in for a proxy pid.
fn sleeper() -> Child {
    #[cfg(windows)]
    let mut c = Command::new("ping");
    #[cfg(windows)]
    c.args(["-n", "120", "127.0.0.1"]);
    #[cfg(not(windows))]
    let mut c = Command::new("sleep");
    #[cfg(not(windows))]
    c.arg("120");
    c.stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap()
}

#[derive(Clone, Default)]
struct Fake {
    pending: Value,
    audit: Value,
    decisions: Arc<Mutex<Vec<(u64, bool)>>>,
}

async fn fake_proxy(pending: Value, audit: Value) -> (SocketAddr, Arc<Mutex<Vec<(u64, bool)>>>) {
    let fake = Fake { pending, audit, ..Default::default() };
    let decisions = fake.decisions.clone();
    let app = Router::new()
        .route("/api/pending", get(|State(f): State<Fake>| async move { Json(f.pending) }))
        .route("/api/audit", get(|State(f): State<Fake>| async move { Json(f.audit) }))
        .route(
            "/api/decide/{id}",
            post(|State(f): State<Fake>, headers: axum::http::HeaderMap, Path(id): Path<u64>, Json(b): Json<Value>| async move {
                assert!(headers.contains_key("x-agentleash"));
                assert_eq!(headers.get("x-agentleash-secret").map(|v| v.as_bytes()), Some(&b"hub-test-secret"[..]));
                if id == 99 {
                    return StatusCode::NOT_FOUND;
                }
                f.decisions.lock().unwrap().push((id, b["approve"].as_bool().unwrap()));
                StatusCode::NO_CONTENT
            }),
        )
        .with_state(fake);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (addr, decisions)
}

fn add_instance(env: &mut Env, pid: u32, port: u16, name: &str, started: &str) {
    let inst = Instance {
        pid,
        port,
        name: name.into(),
        policy: None,
        audit: None,
        started: started.into(),
        secret: "hub-test-secret".into(),
    };
    env.regs.push(register(&inst).unwrap());
}

async fn start_hub() -> SocketAddr {
    let hub = Hub::new(TOKEN.into());
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(serve(hub, l));
    addr
}

async fn get_api(addr: SocketAddr, path: &str) -> (u16, Value) {
    let (s, b) = http_request(addr, "GET", path, None, &[("x-agentleash-token", TOKEN)]).await.unwrap();
    (s, serde_json::from_str(&b).unwrap_or(Value::Null))
}

async fn post_api(addr: SocketAddr, path: &str, body: &str) -> (u16, Value) {
    let (s, b) = http_request(addr, "POST", path, Some(body), &[("x-agentleash-token", TOKEN)]).await.unwrap();
    (s, serde_json::from_str(&b).unwrap_or(Value::Null))
}

fn pend(id: u64, tool: &str) -> Value {
    json!({"id": id, "tool": tool, "arguments": {"a": 1}, "reason": "needs approval"})
}

#[tokio::test]
async fn token_is_required() {
    let _e = env().await;
    let addr = start_hub().await;
    let (s, _) = http_request(addr, "GET", "/api/status", None, &[]).await.unwrap();
    assert_eq!(s, 401);
    let (s, _) = http_request(addr, "GET", "/api/status", None, &[("x-agentleash-token", "nope")]).await.unwrap();
    assert_eq!(s, 401);
    let (s, _) = http_request(addr, "GET", "/api/status", None, &[("x-agentleash-token", "test-token-12")]).await.unwrap();
    assert_eq!(s, 401);
    let (s, v) = get_api(addr, "/api/status").await;
    assert_eq!(s, 200);
    assert_eq!(v["pending"], 0);
    assert_eq!(v["instances"], 0);
    // Token in the query string is not accepted for the API.
    let (s, _) = http_request(addr, "GET", &format!("/api/status?token={TOKEN}"), None, &[]).await.unwrap();
    assert_eq!(s, 401);
    // POSTs need it too.
    let (s, _) = http_request(addr, "POST", "/api/show", Some("{}"), &[]).await.unwrap();
    assert_eq!(s, 401);
}

#[tokio::test]
async fn page_needs_token_and_embeds_it() {
    let _e = env().await;
    let addr = start_hub().await;
    let (s, _) = http_request(addr, "GET", "/", None, &[]).await.unwrap();
    assert_eq!(s, 401);
    let (s, _) = http_request(addr, "GET", "/?token=wrong", None, &[]).await.unwrap();
    assert_eq!(s, 401);
    let (s, body) = http_request(addr, "GET", &format!("/?token={TOKEN}"), None, &[]).await.unwrap();
    assert_eq!(s, 200);
    assert!(!body.contains("__AL_TOKEN__") || !include_str!("../src/app.html").contains("__AL_TOKEN__"));
    if include_str!("../src/app.html").contains("__AL_TOKEN__") {
        assert!(body.contains(TOKEN));
    }
}

#[tokio::test]
async fn bad_host_and_origin_rejected() {
    let _e = env().await;
    let addr = start_hub().await;
    let tok = ("x-agentleash-token", TOKEN);
    for host in ["evil.com", "127.0.0.1", "127.0.0.1:1", "localhost.evil.com:80", "evil.com:80"] {
        let (s, _) = http_request(addr, "GET", "/api/status", None, &[("Host", host), tok]).await.unwrap();
        assert_eq!(s, 403, "host {host}");
        let (s, _) = http_request(addr, "GET", &format!("/?token={TOKEN}"), None, &[("Host", host)]).await.unwrap();
        assert_eq!(s, 403, "page host {host}");
    }
    let lh = format!("localhost:{}", addr.port());
    let (s, _) = http_request(addr, "GET", "/api/status", None, &[("Host", &lh), tok]).await.unwrap();
    assert_eq!(s, 200);
    for origin in ["http://evil.com", "http://127.0.0.1:1", "https://127.0.0.1", "null"] {
        let (s, _) = http_request(addr, "POST", "/api/show", Some("{}"), &[("Origin", origin), tok]).await.unwrap();
        assert_eq!(s, 403, "origin {origin}");
    }
    let ok_origin = format!("http://127.0.0.1:{}", addr.port());
    let (s, _) = http_request(addr, "POST", "/api/show", Some("{}"), &[("Origin", &ok_origin), tok]).await.unwrap();
    assert_eq!(s, 200);
}

#[tokio::test]
async fn security_headers_and_no_cors() {
    let _e = env().await;
    let addr = start_hub().await;
    // http_request only returns the body, so use a raw request.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut st = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET /api/status HTTP/1.1\r\nHost: {addr}\r\nx-agentleash-token: {TOKEN}\r\nConnection: close\r\n\r\n"
    );
    st.write_all(req.as_bytes()).await.unwrap();
    let mut raw = String::new();
    st.read_to_string(&mut raw).await.unwrap();
    let low = raw.to_lowercase();
    assert!(low.contains("content-security-policy: default-src 'self'"));
    assert!(low.contains("cache-control: no-store"));
    assert!(low.contains("x-frame-options: deny"));
    assert!(!low.contains("access-control-allow"));
}

#[tokio::test]
async fn oversized_post_rejected() {
    let _e = env().await;
    let addr = start_hub().await;
    let big = format!("{{\"pad\":\"{}\"}}", "x".repeat(200_000));
    let (s, _) = http_request(addr, "POST", "/api/decide", Some(&big), &[("x-agentleash-token", TOKEN)]).await.unwrap();
    assert_eq!(s, 413);
    let (s, _) = post_api(addr, "/api/decide", "not json").await;
    assert_eq!(s, 400);
}

#[tokio::test]
async fn pending_aggregates_and_decide_routes_to_right_proxy() {
    let mut e = env().await;
    let (a, a_dec) = fake_proxy(json!([pend(2, "b"), pend(1, "a")]), json!({})).await;
    let (b, b_dec) = fake_proxy(json!([pend(1, "z")]), json!({})).await;
    let c1 = sleeper();
    let c2 = sleeper();
    let (p1, p2) = (c1.id(), c2.id());
    e.children.push(c1);
    e.children.push(c2);
    add_instance(&mut e, p1, a.port(), "alpha", "2026-12-20T00:00:01Z");
    add_instance(&mut e, p2, b.port(), "beta", "2026-12-20T00:00:02Z");
    let addr = start_hub().await;

    let (s, v) = get_api(addr, "/api/pending").await;
    assert_eq!(s, 200);
    let arr = v.as_array().unwrap();
    assert_eq!(arr.len(), 3);
    assert_eq!((arr[0]["server"].as_str(), arr[0]["id"].as_u64()), (Some("alpha"), Some(1)));
    assert_eq!(arr[1]["id"], 2);
    assert_eq!((arr[2]["server"].as_str(), arr[2]["pid"].as_u64()), (Some("beta"), Some(p2 as u64)));
    assert_eq!(arr[2]["arguments"], json!({"a": 1}));

    let (_, st) = get_api(addr, "/api/status").await;
    assert_eq!((st["pending"].clone(), st["instances"].clone()), (json!(3), json!(2)));
    let (_, inst) = get_api(addr, "/api/instances").await;
    assert_eq!(inst.as_array().unwrap().len(), 2);
    assert_eq!(inst[0]["name"], "alpha");

    // Same id (1) exists on both proxies: pid must pick the right one.
    let (s, v) = post_api(addr, "/api/decide", &format!("{{\"pid\":{p2},\"id\":1,\"approve\":false}}")).await;
    assert_eq!((s, v["ok"].clone(), v["message"].clone()), (200, json!(true), json!("denied")));
    assert_eq!(*b_dec.lock().unwrap(), vec![(1, false)]);
    assert!(a_dec.lock().unwrap().is_empty());
    let (s, v) = post_api(addr, "/api/decide", &format!("{{\"pid\":{p1},\"id\":2,\"approve\":true}}")).await;
    assert_eq!((s, v["message"].clone()), (200, json!("approved")));
    assert_eq!(*a_dec.lock().unwrap(), vec![(2, true)]);

    // Unknown pid, and a call the proxy no longer has.
    let (s, v) = post_api(addr, "/api/decide", "{\"pid\":1,\"id\":1,\"approve\":true}").await;
    assert_eq!((s, v["ok"].clone()), (404, json!(false)));
    let (s, _) = post_api(addr, "/api/decide", &format!("{{\"pid\":{p1},\"id\":99,\"approve\":true}}")).await;
    assert_eq!(s, 404);
}

#[tokio::test]
async fn dead_proxy_is_skipped_without_hanging() {
    let mut e = env().await;
    let (a, _) = fake_proxy(json!([pend(5, "t")]), json!({})).await;
    // A port with nothing listening.
    let dead_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    // A proxy that accepts but never answers.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_port = silent.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            if let Ok((s, _)) = silent.accept().await {
                held.push(s);
            }
        }
    });
    let (c1, c2, c3) = (sleeper(), sleeper(), sleeper());
    let pids = [c1.id(), c2.id(), c3.id()];
    e.children.extend([c1, c2, c3]);
    add_instance(&mut e, pids[0], dead_port, "dead", "2026-12-20T00:00:01Z");
    add_instance(&mut e, pids[1], silent_port, "silent", "2026-12-20T00:00:02Z");
    add_instance(&mut e, pids[2], a.port(), "live", "2026-12-20T00:00:03Z");
    let addr = start_hub().await;
    let t = std::time::Instant::now();
    let (s, v) = get_api(addr, "/api/pending").await;
    assert_eq!(s, 200);
    assert_eq!(v.as_array().unwrap().len(), 1);
    assert_eq!(v[0]["server"], "live");
    assert!(t.elapsed() < std::time::Duration::from_secs(8), "took {:?}", t.elapsed());
    let (s, v) = post_api(addr, "/api/decide", &format!("{{\"pid\":{},\"id\":1,\"approve\":true}}", pids[0])).await;
    // A proxy whose port is not listening is not a running proxy any more.
    assert_eq!((s, v["ok"].clone()), (404, json!(false)));
}

#[tokio::test]
async fn activity_merges_newest_first_with_chains() {
    let mut e = env().await;
    let a1 = json!({"entries": [
        {"ts":"2026-12-20T10:00:00Z","event":"call","tool":"x","decision":"allow","rule":"r","note":""},
        {"ts":"2026-12-20T08:00:00Z","event":"call","tool":"old","decision":"deny","rule":"r","note":""}],
        "verify": {"ok": true, "count": 2}, "enabled": true});
    let a2 = json!({"entries": [
        {"ts":"2026-12-20T09:00:00Z","event":"call","tool":"y","decision":"allow","rule":"r","note":""}],
        "verify": {"ok": false, "line": 1, "reason": "chain broken"}, "enabled": true});
    let (p1a, _) = fake_proxy(json!([]), a1).await;
    let (p2a, _) = fake_proxy(json!([]), a2).await;
    let (c1, c2) = (sleeper(), sleeper());
    let (q1, q2) = (c1.id(), c2.id());
    e.children.extend([c1, c2]);
    add_instance(&mut e, q1, p1a.port(), "one", "2026-12-20T00:00:01Z");
    add_instance(&mut e, q2, p2a.port(), "two", "2026-12-20T00:00:02Z");
    let addr = start_hub().await;
    let (s, v) = get_api(addr, "/api/activity?limit=2").await;
    assert_eq!(s, 200);
    let es = v["entries"].as_array().unwrap();
    assert_eq!(es.len(), 2);
    assert_eq!((es[0]["tool"].as_str(), es[0]["server"].as_str()), (Some("x"), Some("one")));
    assert_eq!((es[1]["tool"].as_str(), es[1]["pid"].as_u64()), (Some("y"), Some(q2 as u64)));
    let ch = v["chains"].as_array().unwrap();
    assert_eq!(ch.len(), 2);
    let broken = ch.iter().find(|c| c["server"] == "two").unwrap();
    assert_eq!((broken["ok"].clone(), broken["reason"].clone()), (json!(false), json!("chain broken")));
    let good = ch.iter().find(|c| c["server"] == "one").unwrap();
    assert_eq!((good["ok"].clone(), good["count"].clone(), good["reason"].clone()), (json!(true), json!(2), Value::Null));
}

#[tokio::test]
async fn show_calls_callback() {
    let _e = env().await;
    let hub = Hub::new(TOKEN.into());
    let n = Arc::new(Mutex::new(0u32));
    let n2 = n.clone();
    hub.set_show_callback(move || *n2.lock().unwrap() += 1);
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(serve(hub, l));
    let (s, v) = post_api(addr, "/api/show", "{}").await;
    assert_eq!((s, v["ok"].clone()), (200, json!(true)));
    assert_eq!(*n.lock().unwrap(), 1);
}

#[tokio::test]
async fn unknown_path_is_404_json() {
    let _e = env().await;
    let addr = start_hub().await;
    let (s, v) = get_api(addr, "/api/nope").await;
    assert_eq!(s, 404);
    assert_eq!(v["ok"], false);
}
