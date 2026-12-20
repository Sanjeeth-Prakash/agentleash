//! The app's local hub: aggregates approvals and audit logs from every running proxy and serves the app page and
//! API. See docs/superpowers/specs/2026-12-20-desktop-app-contract.md.

use crate::approval::{http_request, CSRF_HEADER, SECRET_HEADER};
use crate::registry::{self, Instance};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Query, Request, State};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const PAGE: &str = include_str!("app.html");
const MAX_BODY: usize = 64 * 1024;
/// How long one proxy gets to answer before it is skipped.
const PROXY_TIMEOUT: Duration = Duration::from_secs(3);
const CSP: &str = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; \
                   font-src 'self' data:; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'";

#[derive(Debug, Clone, Serialize)]
pub struct PendingItem {
    pub pid: u32,
    pub server: String,
    pub id: u64,
    pub tool: String,
    pub arguments: Value,
    pub reason: String,
}

type ShowCb = Arc<dyn Fn() + Send + Sync>;

/// Counter and first-seen number of each held call.
type SeenOrder = (u64, std::collections::HashMap<(u32, u64), u64>);

/// Cheap to clone.
#[derive(Clone)]
pub struct Hub {
    token: Arc<String>,
    /// Port the hub listens on; set by [`serve`]. 0 = unknown (any port accepted for Host/Origin).
    port: Arc<AtomicU16>,
    show: Arc<Mutex<Option<ShowCb>>>,
    /// Order in which each held call (pid, id) was first seen, so the list is oldest first across proxies.
    seen: Arc<Mutex<SeenOrder>>,
}

impl Hub {
    pub fn new(token: String) -> Hub {
        Hub {
            token: Arc::new(token),
            port: Arc::new(AtomicU16::new(0)),
            show: Arc::new(Mutex::new(None)),
            seen: Arc::new(Mutex::new((0, std::collections::HashMap::new()))),
        }
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn set_show_callback(&self, f: impl Fn() + Send + Sync + 'static) {
        *self.show.lock().unwrap() = Some(Arc::new(f));
    }

    /// Tell the hub which port it is served on (done by [`serve`]); enables the exact Host/Origin port check.
    pub fn set_port(&self, port: u16) {
        self.port.store(port, Ordering::SeqCst);
    }

    /// Held calls of every live proxy; a proxy that is dead or slow is skipped. Oldest first.
    pub async fn pending(&self) -> Vec<PendingItem> {
        let instances = registry::list_instances();
        let mut set = tokio::task::JoinSet::new();
        for (idx, inst) in instances.into_iter().enumerate() {
            set.spawn(async move { (idx, fetch_pending(&inst).await) });
        }
        let mut groups: Vec<(usize, Vec<PendingItem>)> = Vec::new();
        while let Some(r) = set.join_next().await {
            if let Ok(g) = r {
                groups.push(g);
            }
        }
        groups.sort_by_key(|(i, _)| *i);
        let mut items: Vec<PendingItem> = groups.into_iter().flat_map(|(_, v)| v).collect();
        let mut guard = self.seen.lock().unwrap();
        let (next, seen) = &mut *guard;
        let live: std::collections::HashSet<(u32, u64)> = items.iter().map(|p| (p.pid, p.id)).collect();
        seen.retain(|k, _| live.contains(k));
        for p in &items {
            seen.entry((p.pid, p.id)).or_insert_with(|| {
                *next += 1;
                *next
            });
        }
        items.sort_by_key(|p| seen.get(&(p.pid, p.id)).copied().unwrap_or(u64::MAX));
        items
    }

    pub fn router(&self) -> Router {
        let api = Router::new()
            .route("/api/status", get(api_status))
            .route("/api/instances", get(api_instances))
            .route("/api/pending", get(api_pending))
            .route("/api/decide", post(api_decide))
            .route("/api/activity", get(api_activity))
            .route("/api/clients", get(api_clients))
            .route("/api/protect", post(api_protect))
            .route("/api/unprotect", post(api_unprotect))
            .route("/api/show", post(api_show));
        Router::new()
            .route("/", get(page))
            .merge(api)
            .fallback(|| async { err(StatusCode::NOT_FOUND, "not found") })
            .layer(DefaultBodyLimit::max(MAX_BODY))
            .layer(middleware::from_fn_with_state(self.clone(), guard))
            .layer(middleware::from_fn(security_headers))
            .with_state(self.clone())
    }
}

/// Serves the hub on `listener` (must be loopback) until the process ends.
pub async fn serve(hub: Hub, listener: tokio::net::TcpListener) -> anyhow::Result<()> {
    let addr = listener.local_addr()?;
    if !addr.ip().is_loopback() {
        anyhow::bail!("hub must bind to a loopback address, got {addr}");
    }
    hub.set_port(addr.port());
    axum::serve(listener, hub.router()).await?;
    Ok(())
}

// ---------- security ----------

fn err(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({"ok": false, "message": msg}))).into_response()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = (a.len() ^ b.len()) as u8;
    let n = a.len().max(b.len());
    for i in 0..n {
        diff |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0);
    }
    diff == 0
}

/// `host` is "127.0.0.1:<port>" or "localhost:<port>" (port must match once known).
fn host_ok(host: &str, port: u16) -> bool {
    let Some((name, p)) = host.rsplit_once(':') else {
        return false;
    };
    if name != "127.0.0.1" && name != "localhost" {
        return false;
    }
    match p.parse::<u16>() {
        Ok(p) => port == 0 || p == port,
        Err(_) => false,
    }
}

fn origin_ok(origin: &str, port: u16) -> bool {
    origin
        .strip_prefix("http://")
        .is_some_and(|h| host_ok(h, port))
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert("cache-control", HeaderValue::from_static("no-store"));
    h.insert("x-frame-options", HeaderValue::from_static("DENY"));
    h.insert("content-security-policy", HeaderValue::from_static(CSP));
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    resp
}

/// Host, Origin and (for /api) token checks. No CORS headers are ever sent.
async fn guard(State(hub): State<Hub>, req: Request, next: Next) -> Response {
    let port = hub.port.load(Ordering::SeqCst);
    let headers = req.headers();
    let host = headers.get("host").and_then(|h| h.to_str().ok()).unwrap_or("");
    if !host_ok(host, port) {
        return err(StatusCode::FORBIDDEN, "forbidden host");
    }
    if let Some(o) = headers.get("origin") {
        if !o.to_str().is_ok_and(|o| origin_ok(o, port)) {
            return err(StatusCode::FORBIDDEN, "forbidden origin");
        }
    }
    if req.uri().path().starts_with("/api/") {
        let given = headers
            .get("x-agentleash-token")
            .map(|v| v.as_bytes())
            .unwrap_or(b"");
        if !ct_eq(given, hub.token.as_bytes()) {
            return err(StatusCode::UNAUTHORIZED, "missing or wrong token");
        }
    }
    next.run(req).await
}

async fn page(State(hub): State<Hub>, Query(q): Query<HashMap<String, String>>) -> Response {
    let given = q.get("token").map(String::as_str).unwrap_or("");
    if !ct_eq(given.as_bytes(), hub.token.as_bytes()) {
        return err(StatusCode::UNAUTHORIZED, "missing or wrong token");
    }
    Html(PAGE.replace("__AL_TOKEN__", &hub.token)).into_response()
}

// ---------- talking to proxies ----------

fn proxy_addr(inst: &Instance) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, inst.port))
}

async fn proxy_call(
    inst: &Instance,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Option<(u16, String)> {
    tokio::time::timeout(
        PROXY_TIMEOUT,
        http_request(proxy_addr(inst), method, path, body, &[(CSRF_HEADER, "1"), (SECRET_HEADER, inst.secret.as_str())]),
    )
    .await
    .ok()?
    .ok()
}

async fn fetch_pending(inst: &Instance) -> Vec<PendingItem> {
    let Some((200, body)) = proxy_call(inst, "GET", "/api/pending", None).await else {
        return Vec::new();
    };
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&body) else {
        return Vec::new();
    };
    let mut out: Vec<PendingItem> = items
        .iter()
        .filter_map(|v| {
            Some(PendingItem {
                pid: inst.pid,
                server: inst.name.clone(),
                id: v.get("id")?.as_u64()?,
                tool: v.get("tool")?.as_str()?.to_string(),
                arguments: v.get("arguments").cloned().unwrap_or(Value::Null),
                reason: v.get("reason").and_then(Value::as_str).unwrap_or("").to_string(),
            })
        })
        .collect();
    out.sort_by_key(|p| p.id);
    out
}

// ---------- API ----------

async fn api_status(State(hub): State<Hub>) -> Json<Value> {
    let instances = registry::list_instances().len();
    let pending = hub.pending().await.len();
    Json(json!({"version": env!("CARGO_PKG_VERSION"), "pending": pending, "instances": instances}))
}

async fn api_instances() -> Json<Value> {
    let v: Vec<Value> = registry::list_instances()
        .into_iter()
        .map(|i| json!({"pid": i.pid, "name": i.name, "port": i.port, "policy": i.policy, "audit": i.audit}))
        .collect();
    Json(Value::Array(v))
}

async fn api_pending(State(hub): State<Hub>) -> Json<Vec<PendingItem>> {
    Json(hub.pending().await)
}

#[derive(Deserialize)]
struct DecideBody {
    pid: u32,
    id: u64,
    approve: bool,
}

async fn api_decide(body: Bytes) -> Response {
    let Ok(b) = serde_json::from_slice::<DecideBody>(&body) else {
        return err(StatusCode::BAD_REQUEST, "bad request body");
    };
    let Some(inst) = registry::list_instances().into_iter().find(|i| i.pid == b.pid) else {
        return err(StatusCode::NOT_FOUND, "no such running proxy");
    };
    let payload = json!({"approve": b.approve}).to_string();
    match proxy_call(&inst, "POST", &format!("/api/decide/{}", b.id), Some(&payload)).await {
        Some((204 | 200, _)) => Json(json!({
            "ok": true,
            "message": if b.approve { "approved" } else { "denied" }
        }))
        .into_response(),
        Some((404, _)) => err(StatusCode::NOT_FOUND, "no such pending call (already answered or timed out)"),
        Some((s, _)) => err(StatusCode::BAD_GATEWAY, &format!("proxy answered {s}")),
        None => err(StatusCode::BAD_GATEWAY, "proxy did not answer"),
    }
}

async fn api_activity(Query(q): Query<HashMap<String, String>>) -> Json<Value> {
    let limit = q
        .get("limit")
        .and_then(|l| l.parse::<usize>().ok())
        .unwrap_or(300)
        .clamp(1, 2000);
    let mut set = tokio::task::JoinSet::new();
    for inst in registry::list_instances() {
        set.spawn(async move {
            let r = proxy_call(&inst, "GET", "/api/audit", None).await;
            (inst, r)
        });
    }
    let mut entries: Vec<Value> = Vec::new();
    let mut chains: Vec<(u32, Value)> = Vec::new();
    while let Some(r) = set.join_next().await {
        let Ok((inst, Some((200, body)))) = r else { continue };
        let Ok(v) = serde_json::from_str::<Value>(&body) else { continue };
        if let Some(es) = v.get("entries").and_then(Value::as_array) {
            for e in es {
                let mut e = e.clone();
                if let Some(o) = e.as_object_mut() {
                    o.insert("server".into(), json!(inst.name));
                    o.insert("pid".into(), json!(inst.pid));
                    entries.push(e);
                }
            }
        }
        let ver = v.get("verify").cloned().unwrap_or(Value::Null);
        let ok = ver.get("ok").and_then(Value::as_bool).unwrap_or(true);
        chains.push((
            inst.pid,
            json!({
                "server": inst.name, "pid": inst.pid, "ok": ok,
                "count": ver.get("count").and_then(Value::as_u64).unwrap_or(0),
                "reason": if ok { Value::Null } else { ver.get("reason").cloned().unwrap_or(Value::Null) },
            }),
        ));
    }
    let ts = |e: &Value| e.get("ts").and_then(Value::as_str).unwrap_or("").to_string();
    // Newest first; the sort is stable, so reverse first to put later entries of the same second ahead.
    entries.reverse();
    entries.sort_by_key(|e| std::cmp::Reverse(ts(e)));
    entries.truncate(limit);
    chains.sort_by_key(|(pid, _)| *pid);
    let chains: Vec<Value> = chains.into_iter().map(|(_, c)| c).collect();
    Json(json!({"entries": entries, "chains": chains}))
}

async fn api_clients() -> Response {
    match tokio::task::spawn_blocking(crate::clients::scan).await {
        Ok(c) => Json(c).into_response(),
        Err(_) => err(StatusCode::INTERNAL_SERVER_ERROR, "scan failed"),
    }
}

#[derive(Deserialize)]
struct ProtectBody {
    client: String,
    #[serde(default)]
    scope: Option<String>,
    server: String,
}

async fn protect_like(body: Bytes, protect: bool) -> Response {
    let Ok(b) = serde_json::from_slice::<ProtectBody>(&body) else {
        return err(StatusCode::BAD_REQUEST, "bad request body");
    };
    let r = if protect {
        crate::clients::protect(&b.client, b.scope.as_deref(), &b.server).await
    } else {
        crate::clients::unprotect(&b.client, b.scope.as_deref(), &b.server).await
    };
    match r {
        Ok(m) => Json(json!({"ok": true, "message": m})).into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, &format!("{e:#}")),
    }
}

async fn api_protect(body: Bytes) -> Response {
    protect_like(body, true).await
}

async fn api_unprotect(body: Bytes) -> Response {
    protect_like(body, false).await
}

async fn api_show(State(hub): State<Hub>) -> Json<Value> {
    let cb = hub.show.lock().unwrap().clone();
    if let Some(cb) = cb {
        cb();
    }
    Json(json!({"ok": true}))
}
