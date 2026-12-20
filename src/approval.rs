//! Human approval for held tool calls: an in-memory queue plus a small loopback-only web page/API.

use crate::mcp::ToolCall;
use anyhow::{bail, Context, Result};
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

pub const DEFAULT_ADDR: &str = "127.0.0.1:7878";
/// Most calls that may wait for a human at once; further calls are denied.
const MAX_WAITING: usize = 100;
/// POST requests must carry this header. Browsers cannot add it cross-site without a CORS
/// preflight, which this server never grants, so a random web page cannot approve calls.
pub const CSRF_HEADER: &str = "x-agentleash";
/// Every /api request must carry the per-run secret in this header.
pub const SECRET_HEADER: &str = "x-agentleash-secret";

/// A fresh random 256-bit secret (64 hex chars) from the OS CSPRNG.
pub fn generate_secret() -> Result<String> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("cannot get random bytes: {e}"))?;
    Ok(hex::encode(b))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = (a.len() ^ b.len()) as u8;
    let n = a.len().max(b.len());
    for i in 0..n {
        diff |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0);
    }
    diff == 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Approved,
    Denied,
    TimedOut,
}

#[derive(Debug, Clone, Serialize)]
pub struct PendingInfo {
    pub id: u64,
    pub tool: String,
    pub arguments: Value,
    pub reason: String,
}

#[derive(Debug)]
struct Waiting {
    info: PendingInfo,
    tx: oneshot::Sender<bool>,
}

type Listener = Arc<dyn Fn(&PendingInfo, usize) + Send + Sync>;

impl std::fmt::Debug for ApprovalQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ApprovalQueue")
    }
}

pub struct ApprovalQueue {
    listener: Mutex<Option<Listener>>,
    /// When the approval page last asked for the pending list (it polls while open).
    last_seen: Mutex<Option<std::time::Instant>>,
    timeout: Duration,
    next_id: AtomicU64,
    waiting: Mutex<HashMap<u64, Waiting>>,
}

struct RemoveOnDrop<'a> {
    queue: &'a ApprovalQueue,
    id: u64,
}

impl Drop for RemoveOnDrop<'_> {
    fn drop(&mut self) {
        self.queue.waiting.lock().unwrap().remove(&self.id);
    }
}

impl ApprovalQueue {
    pub fn new(timeout: Duration) -> Arc<ApprovalQueue> {
        Arc::new(ApprovalQueue {
            listener: Mutex::new(None),
            last_seen: Mutex::new(None),
            timeout,
            next_id: AtomicU64::new(1),
            waiting: Mutex::new(HashMap::new()),
        })
    }

    /// Calls `f(info, how_many_are_waiting)` whenever a new call starts waiting for a human
    /// (used for desktop notifications). It must be quick and must not block.
    pub fn on_request(&self, f: impl Fn(&PendingInfo, usize) + Send + Sync + 'static) {
        *self.listener.lock().unwrap() = Some(Arc::new(f));
    }

    /// Holds `call` until a human decides, or until the timeout (which counts as a denial).
    pub async fn request(&self, call: &ToolCall, reason: &str) -> Verdict {
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        if self.waiting.lock().unwrap().len() >= MAX_WAITING {
            return Verdict::Denied; // a flooding agent cannot grow the queue without bound
        }
        let (tx, rx) = oneshot::channel();
        let info = PendingInfo {
            id,
            tool: call.name.clone(),
            arguments: call.arguments.clone(),
            reason: reason.into(),
        };
        let (shown, waiting_now) = {
            let mut w = self.waiting.lock().unwrap();
            let shown = info.clone();
            w.insert(id, Waiting { info, tx });
            (shown, w.len())
        };
        let listener = self.listener.lock().unwrap().clone();
        if let Some(f) = listener {
            f(&shown, waiting_now);
        }
        // If this future is dropped (the agent cancelled the call), the entry must leave the
        // queue so nobody can approve a call that is no longer wanted.
        let _guard = RemoveOnDrop { queue: self, id };
        match tokio::time::timeout(self.timeout, rx).await {
            Ok(Ok(true)) => Verdict::Approved,
            Ok(_) => Verdict::Denied,
            Err(_) => Verdict::TimedOut,
        }
    }

    /// True if the approval page asked for the pending list within `within` (so someone is looking).
    pub fn page_open_recently(&self, within: Duration) -> bool {
        self.last_seen
            .lock()
            .unwrap()
            .is_some_and(|t| t.elapsed() < within)
    }

    pub fn pending(&self) -> Vec<PendingInfo> {
        let mut v: Vec<_> = self
            .waiting
            .lock()
            .unwrap()
            .values()
            .map(|w| w.info.clone())
            .collect();
        v.sort_by_key(|p| p.id);
        v
    }

    /// Returns false if no such call is waiting (already decided or timed out).
    pub fn decide(&self, id: u64, approve: bool) -> bool {
        match self.waiting.lock().unwrap().remove(&id) {
            Some(w) => w.tx.send(approve).is_ok(),
            None => false,
        }
    }
}

/// Binds `addr`. On Windows the socket is made exclusive first (`SO_EXCLUSIVEADDRUSE`), so another
/// program cannot bind the same port and answer in our place.
fn bind_exclusive(addr: SocketAddr) -> std::io::Result<TcpListener> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{setsockopt, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, SOCKET};
        let socket = if addr.is_ipv4() { tokio::net::TcpSocket::new_v4()? } else { tokio::net::TcpSocket::new_v6()? };
        let on: u32 = 1;
        // SAFETY: the socket handle is valid for the duration of the call and `on` outlives it.
        let rc = unsafe {
            setsockopt(socket.as_raw_socket() as SOCKET, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (&raw const on).cast(), 4)
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        socket.bind(addr)?;
        socket.listen(1024)
    }
    #[cfg(not(windows))]
    {
        let std_listener = std::net::TcpListener::bind(addr)?;
        std_listener.set_nonblocking(true)?;
        TcpListener::from_std(std_listener)
    }
}

/// Binds `addr` (loopback only) and serves the approval page and API until the process ends.
pub async fn serve(queue: Arc<ApprovalQueue>, addr: SocketAddr, secret: &str) -> Result<()> {
    if !addr.ip().is_loopback() {
        bail!("approval server must bind to a loopback address, got {addr}");
    }
    let listener = bind_exclusive(addr)
        .with_context(|| format!("cannot bind approval server on {addr}"))?;
    serve_listener(queue, listener, secret).await
}

/// What the dashboard may show besides pending approvals.
#[derive(Debug, Clone, Default)]
pub struct DashboardInfo {
    pub audit_path: Option<PathBuf>,
    pub policy_path: Option<PathBuf>,
    pub timeout_secs: u64,
    /// Per-run secret required on every /api request. Empty = every /api request is refused.
    pub secret: String,
}

#[derive(Clone)]
struct AppState {
    queue: Arc<ApprovalQueue>,
    info: Arc<DashboardInfo>,
}

#[derive(Clone)]
struct Guard {
    secret: Arc<String>,
    port: u16,
}

impl axum::extract::FromRef<AppState> for Arc<ApprovalQueue> {
    fn from_ref(s: &AppState) -> Self {
        s.queue.clone()
    }
}

impl axum::extract::FromRef<AppState> for Arc<DashboardInfo> {
    fn from_ref(s: &AppState) -> Self {
        s.info.clone()
    }
}

/// Like [`serve`], with the dashboard's audit and policy views enabled.
pub async fn serve_with_info(
    queue: Arc<ApprovalQueue>,
    addr: SocketAddr,
    info: DashboardInfo,
) -> Result<()> {
    if !addr.ip().is_loopback() {
        bail!("approval server must bind to a loopback address, got {addr}");
    }
    let listener = bind_exclusive(addr)
        .with_context(|| format!("cannot bind approval server on {addr}"))?;
    serve_listener_with_info(queue, listener, info).await
}

pub async fn serve_listener(
    queue: Arc<ApprovalQueue>,
    listener: TcpListener,
    secret: &str,
) -> Result<()> {
    let info = DashboardInfo {
        secret: secret.to_string(),
        ..Default::default()
    };
    serve_listener_with_info(queue, listener, info).await
}

pub async fn serve_listener_with_info(
    queue: Arc<ApprovalQueue>,
    listener: TcpListener,
    info: DashboardInfo,
) -> Result<()> {
    let local = listener.local_addr()?;
    if !local.ip().is_loopback() {
        bail!("approval server must bind to a loopback address");
    }
    let guard = Guard {
        secret: Arc::new(info.secret.clone()),
        port: local.port(),
    };
    let app = Router::new()
        .route("/", get(page))
        .route("/api/pending", get(list_pending))
        .route("/api/status", get(api_status))
        .route("/api/audit", get(api_audit))
        .route("/api/policy", get(api_policy))
        .route("/api/decide/{id}", post(decide))
        .layer(middleware::from_fn_with_state(guard, check_request))
        .layer(middleware::from_fn(security_headers))
        .with_state(AppState {
            queue,
            info: Arc::new(info),
        });
    axum::serve(listener, app).await?;
    Ok(())
}

/// Stops other sites framing the page (clickjacking) and limits what the page itself may load.
async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(
        "x-frame-options",
        axum::http::HeaderValue::from_static("DENY"),
    );
    h.insert(
        "content-security-policy",
        axum::http::HeaderValue::from_static(
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; font-src data:; img-src data:; \
             connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        ),
    );
    h.insert(
        "cache-control",
        axum::http::HeaderValue::from_static("no-store"),
    );
    h.insert(
        "x-content-type-options",
        axum::http::HeaderValue::from_static("nosniff"),
    );
    h.insert(
        "referrer-policy",
        axum::http::HeaderValue::from_static("no-referrer"),
    );
    resp
}

/// `host` must be "127.0.0.1:<port>", "localhost:<port>" or "[::1]:<port>" with the port we are bound to.
fn host_ok(host: &str, port: u16) -> bool {
    let Some((name, p)) = host.rsplit_once(':') else {
        return false;
    };
    matches!(name, "127.0.0.1" | "localhost" | "[::1]") && p.parse::<u16>().is_ok_and(|p| p == port)
}

fn json_err(status: StatusCode, msg: &str) -> Response {
    (status, Json(serde_json::json!({ "ok": false, "message": msg }))).into_response()
}

/// Host (DNS rebinding), Origin and, for /api, the per-run secret. No CORS headers are ever sent.
async fn check_request(State(g): State<Guard>, req: Request, next: Next) -> Response {
    let headers = req.headers();
    let host = headers.get("host").and_then(|h| h.to_str().ok()).unwrap_or("");
    if !host_ok(host, g.port) {
        return json_err(StatusCode::FORBIDDEN, "forbidden host");
    }
    if let Some(o) = headers.get("origin") {
        let ok = o.to_str().is_ok_and(|o| {
            o.strip_prefix("http://").is_some_and(|h| host_ok(h, g.port))
        });
        if !ok {
            return json_err(StatusCode::FORBIDDEN, "forbidden origin");
        }
    }
    if req.uri().path().starts_with("/api/") {
        let given = headers
            .get(SECRET_HEADER)
            .map(|v| v.as_bytes())
            .unwrap_or(b"");
        if g.secret.is_empty() || !ct_eq(given, g.secret.as_bytes()) {
            return json_err(StatusCode::UNAUTHORIZED, "missing or wrong secret");
        }
    }
    next.run(req).await
}

async fn list_pending(State(q): State<Arc<ApprovalQueue>>) -> Json<Vec<PendingInfo>> {
    *q.last_seen.lock().unwrap() = Some(std::time::Instant::now());
    Json(q.pending())
}

#[derive(Deserialize)]
struct DecideBody {
    approve: bool,
}

async fn decide(
    State(q): State<Arc<ApprovalQueue>>,
    Path(id): Path<u64>,
    headers: HeaderMap,
    Json(body): Json<DecideBody>,
) -> Response {
    let cross_site = headers
        .get("sec-fetch-site")
        .is_some_and(|s| s.as_bytes() == b"cross-site");
    if cross_site {
        return (StatusCode::FORBIDDEN, "cross-site request refused").into_response();
    }
    if !headers.contains_key(CSRF_HEADER) {
        return (StatusCode::FORBIDDEN, "missing x-agentleash header").into_response();
    }
    if q.decide(id, body.approve) {
        StatusCode::NO_CONTENT.into_response()
    } else {
        (StatusCode::NOT_FOUND, "no such pending call").into_response()
    }
}

async fn page(
    State(info): State<Arc<DashboardInfo>>,
    axum::extract::Query(q): axum::extract::Query<HashMap<String, String>>,
) -> Response {
    let given = q.get("secret").map(String::as_str).unwrap_or("");
    if info.secret.is_empty() || !ct_eq(given.as_bytes(), info.secret.as_bytes()) {
        return json_err(StatusCode::UNAUTHORIZED, "missing or wrong secret");
    }
    let mut resp = Html(PAGE.replace("__AL_SECRET__", &info.secret)).into_response();
    resp.headers_mut().insert(
        "cache-control",
        axum::http::HeaderValue::from_static("no-store"),
    );
    resp
}

// The page is a static file. Everything an untrusted agent controls (tool names, arguments, results)
// is only ever inserted with textContent, never as HTML.
const PAGE: &str = include_str!("dashboard.html");

/// Minimal HTTP/1.1 client used by the CLI and tests (avoids pulling in a full HTTP client crate).
/// Returns (status code, body). A `Host` header is added unless one is supplied.
pub async fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: Option<&str>,
    headers: &[(&str, &str)],
) -> Result<(u16, String)> {
    let mut stream = TcpStream::connect(addr)
        .await
        .with_context(|| format!("cannot reach approval server at {addr}"))?;
    let mut req = format!("{method} {path} HTTP/1.1\r\nConnection: close\r\n");
    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
        req.push_str(&format!("Host: {addr}\r\n"));
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            b.len()
        ));
    }
    req.push_str("\r\n");
    if let Some(b) = body {
        req.push_str(b);
    }
    stream.write_all(req.as_bytes()).await?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await?;
    let text = String::from_utf8_lossy(&raw);
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .context("malformed HTTP response")?;
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    Ok((status, body))
}

async fn api_status(
    State(q): State<Arc<ApprovalQueue>>,
    State(info): State<Arc<DashboardInfo>>,
) -> Json<Value> {
    Json(serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "pending": q.pending().len(),
        "approval_timeout_secs": info.timeout_secs,
        "audit_enabled": info.audit_path.is_some(),
        "policy_enabled": info.policy_path.is_some(),
    }))
}

/// Newest-first audit entries (at most 500) plus the result of verifying the whole chain.
async fn api_audit(State(info): State<Arc<DashboardInfo>>) -> Json<Value> {
    let Some(path) = info.audit_path.clone() else {
        return Json(
            serde_json::json!({ "entries": [], "verify": { "ok": true, "count": 0 }, "enabled": false }),
        );
    };
    let result = tokio::task::spawn_blocking(move || {
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let mut entries: Vec<Value> = text
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .collect();
        entries.reverse();
        entries.truncate(500);
        let verify = match crate::audit::verify(&path) {
            Ok(n) => serde_json::json!({ "ok": true, "count": n }),
            Err(e) => serde_json::json!({ "ok": false, "line": e.line, "reason": e.reason }),
        };
        serde_json::json!({ "entries": entries, "verify": verify, "enabled": true })
    })
    .await
    .unwrap_or_else(|_| serde_json::json!({ "entries": [], "verify": { "ok": false, "reason": "read failed" }, "enabled": true }));
    Json(result)
}

async fn api_policy(State(info): State<Arc<DashboardInfo>>) -> Json<Value> {
    let Some(path) = &info.policy_path else {
        return Json(serde_json::json!({ "enabled": false }));
    };
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| format!("cannot read policy: {e}"));
    Json(serde_json::json!({ "enabled": true, "path": path.display().to_string(), "text": text }))
}
