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

#[derive(Debug)]
pub struct ApprovalQueue {
    timeout: Duration,
    next_id: AtomicU64,
    waiting: Mutex<HashMap<u64, Waiting>>,
}

impl ApprovalQueue {
    pub fn new(timeout: Duration) -> Arc<ApprovalQueue> {
        Arc::new(ApprovalQueue {
            timeout,
            next_id: AtomicU64::new(1),
            waiting: Mutex::new(HashMap::new()),
        })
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
        self.waiting
            .lock()
            .unwrap()
            .insert(id, Waiting { info, tx });
        match tokio::time::timeout(self.timeout, rx).await {
            Ok(Ok(true)) => Verdict::Approved,
            Ok(_) => Verdict::Denied,
            Err(_) => {
                self.waiting.lock().unwrap().remove(&id);
                Verdict::TimedOut
            }
        }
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

/// Binds `addr` (loopback only) and serves the approval page and API until the process ends.
pub async fn serve(queue: Arc<ApprovalQueue>, addr: SocketAddr) -> Result<()> {
    if !addr.ip().is_loopback() {
        bail!("approval server must bind to a loopback address, got {addr}");
    }
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("cannot bind approval server on {addr}"))?;
    serve_listener(queue, listener).await
}

pub async fn serve_listener(queue: Arc<ApprovalQueue>, listener: TcpListener) -> Result<()> {
    if !listener.local_addr()?.ip().is_loopback() {
        bail!("approval server must bind to a loopback address");
    }
    let app = Router::new()
        .route("/", get(page))
        .route("/api/pending", get(list_pending))
        .route("/api/decide/{id}", post(decide))
        .layer(middleware::from_fn(check_host))
        .layer(middleware::from_fn(security_headers))
        .with_state(queue);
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
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; \
             connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        ),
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

fn origin_is_loopback(origin: &str) -> bool {
    let rest = origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
        .unwrap_or("");
    let host = if let Some(r) = rest.strip_prefix('[') {
        r.split(']').next().unwrap_or("")
    } else {
        rest.split([':', '/']).next().unwrap_or("")
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

/// Blocks DNS-rebinding: only requests addressed to a loopback host name are served.
async fn check_host(req: Request, next: Next) -> Response {
    let host = req
        .headers()
        .get("host")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    let name = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host.split(':').next().unwrap_or("")
    };
    if matches!(name, "127.0.0.1" | "localhost" | "::1") {
        next.run(req).await
    } else {
        (StatusCode::FORBIDDEN, "forbidden host").into_response()
    }
}

async fn list_pending(State(q): State<Arc<ApprovalQueue>>) -> Json<Vec<PendingInfo>> {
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
    let foreign_origin = headers
        .get("origin")
        .is_some_and(|o| !o.to_str().is_ok_and(origin_is_loopback));
    let cross_site = headers
        .get("sec-fetch-site")
        .is_some_and(|s| s.as_bytes() == b"cross-site");
    if foreign_origin || cross_site {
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

async fn page() -> Html<&'static str> {
    Html(PAGE)
}

// Tool names and arguments come from an untrusted agent, so the page only ever uses textContent.
const PAGE: &str = r#"<!doctype html>
<html><head><meta charset="utf-8"><title>agentleash approvals</title>
<style>
 body{font-family:system-ui,sans-serif;max-width:720px;margin:2rem auto;padding:0 1rem}
 .card{border:1px solid #ccc;border-radius:8px;padding:1rem;margin:1rem 0}
 pre{background:#f4f4f4;padding:.5rem;overflow:auto;white-space:pre-wrap}
 button{padding:.4rem 1rem;margin-right:.5rem;font-size:1rem;cursor:pointer}
</style></head>
<body><h1>agentleash</h1><p>Calls waiting for your decision:</p><div id="list">Nothing waiting.</div>
<script>
async function decide(id, approve){
  await fetch('/api/decide/'+id,{method:'POST',headers:{'content-type':'application/json','x-agentleash':'1'},body:JSON.stringify({approve})});
  refresh();
}
async function refresh(){
  const items = await (await fetch('/api/pending')).json();
  const list = document.getElementById('list');
  list.replaceChildren();
  if(!items.length){ list.textContent='Nothing waiting.'; return; }
  for(const it of items){
    const card=document.createElement('div'); card.className='card';
    const h=document.createElement('strong'); h.textContent='#'+it.id+'  '+it.tool; card.appendChild(h);
    const r=document.createElement('div'); r.textContent=it.reason; card.appendChild(r);
    const pre=document.createElement('pre'); pre.textContent=JSON.stringify(it.arguments,null,2); card.appendChild(pre);
    for(const [label,val] of [['Approve',true],['Deny',false]]){
      const b=document.createElement('button'); b.textContent=label; b.onclick=()=>decide(it.id,val); card.appendChild(b);
    }
    list.appendChild(card);
  }
}
refresh(); setInterval(refresh,1000);
</script></body></html>"#;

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
