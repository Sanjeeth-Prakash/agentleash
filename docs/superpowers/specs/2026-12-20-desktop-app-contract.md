# AgentLeash desktop app: shared contract (phase 1)

Goal: double-click an app, see your AI clients and their tool servers, switch protection on or off with a button,
and answer approval prompts inside the app (no browser, no PowerShell). Windows first. The command-line
program and its browser dashboard keep working unchanged.

## Pieces and who owns which file

| Piece | Files | What it does |
|---|---|---|
| Registry + hub | `src/registry.rs`, `src/hub.rs`, `tests/registry.rs`, `tests/hub.rs` | Instances register themselves; the hub aggregates their approvals and audit logs and serves the app's local API and page |
| Clients | `src/clients.rs`, `tests/clients.rs` | Finds AI clients and their servers; protect/unprotect one server without prompts |
| App page | `src/app.html` | The single-page UI shown inside the window (Connect, Approvals, Activity) |
| Native window | `src/bin/app.rs` | Window (WebView), tray icon, always-on-top pop-up, single instance |
| Proxy side | `src/launch.rs`, the `run` path of `src/main.rs`, `tests/launch.rs` | Registers each running proxy; when a call needs approval and nobody is looking, shows the app instead of the browser |

Nobody edits another piece's files, `Cargo.toml` or `.github/`. Ask the lead (the main session) instead.
`Cargo.toml` already has the Windows-only dependencies `wry`, `tao`, `tray-icon`, `image`.

## Data folder

`registry::data_dir()` is `<home>/.agentleash`. If the environment variable `AGENTLEASH_HOME` is set, that folder is
used instead (tests use it to stay isolated). Files:

- `<data>/instances/<pid>.json`: one per running proxy (`agentleash run`). Content = `registry::Instance` as JSON.
  Written when the proxy's approval server is listening, removed when it exits. A file whose pid is not alive is stale
  and is deleted by `list_instances()`.
- `<data>/hub.json`: written by the app while it runs. Content = `registry::HubFile` `{port, token, pid}`.

## Hub HTTP API (served by the app on `127.0.0.1:<random port>`)

Every `/api/*` request needs the header `x-agentleash-token: <token>` (constant-time compare). `GET /?token=<token>`
returns the app page with the text `__AL_TOKEN__` replaced by the token (the page keeps it in `window.__AL_TOKEN__`
and sends it on every call). Other rules: the `Host` header must be `127.0.0.1:<port>` or `localhost:<port>`; if an
`Origin` header is present it must be `http://127.0.0.1:<port>` or `http://localhost:<port>`; no CORS headers;
`Cache-Control: no-store`; `X-Frame-Options: DENY`; `Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'`.
Bodies are JSON. Errors are `{"ok":false,"message":"..."}` with a 4xx/5xx status.

| Method and path | Body | Response |
|---|---|---|
| `GET /api/status` | | `{"version":"0.2.0","pending":N,"instances":N}` |
| `GET /api/instances` | | `[{"pid":1234,"name":"playwright","port":7878,"policy":"C:\\..\\p.toml","audit":"C:\\..\\a.jsonl"}]` |
| `GET /api/pending` | | `[{"pid":1234,"server":"playwright","id":3,"tool":"browser_close","arguments":{...},"reason":"policy requires human approval"}]` oldest first |
| `POST /api/decide` | `{"pid":1234,"id":3,"approve":true}` | `{"ok":true,"message":"approved"}` |
| `GET /api/activity?limit=300` | | `{"entries":[{"ts":"..","event":"call","tool":"x","decision":"allow","rule":"tool.x","note":"","server":"playwright","pid":1234}],"chains":[{"server":"playwright","pid":1234,"ok":true,"count":12,"reason":null}]}` entries newest first, merged across instances |
| `GET /api/clients` | | `[ClientStatus]` (see below) |
| `POST /api/protect` | `{"client":"claude-code","scope":null,"server":"playwright"}` | `{"ok":true,"message":"..."}` (can take 30 s: it starts the server once to read its tools) |
| `POST /api/unprotect` | same | `{"ok":true,"message":"..."}` |
| `POST /api/show` | | `{"ok":true}` and calls the show callback so the window comes to the front |

The hub talks to each proxy over the proxy's own approval API (`GET /api/pending`, `POST /api/decide/{id}` with
`{"approve":bool}`, `GET /api/audit`), using `approval::http_request` and the header `x-agentleash: 1`.

## Rust interfaces (stubs exist, fill them in)

```rust
// registry.rs
pub struct Instance { pub pid: u32, pub port: u16, pub name: String, pub policy: Option<String>, pub audit: Option<String>, pub started: String }
pub struct HubFile { pub port: u16, pub token: String, pub pid: u32 }
pub fn data_dir() -> PathBuf;
pub fn register(inst: &Instance) -> std::io::Result<Registration>; // Registration removes the file on drop
pub fn list_instances() -> Vec<Instance>;
pub fn pid_alive(pid: u32) -> bool;
pub fn write_hub_file(h: &HubFile) -> std::io::Result<()>;
pub fn read_hub_file() -> Option<HubFile>;
pub fn remove_hub_file();

// hub.rs
pub struct PendingItem { pub pid: u32, pub server: String, pub id: u64, pub tool: String, pub arguments: Value, pub reason: String }
pub struct Hub; // cheap to clone
impl Hub {
    pub fn new(token: String) -> Hub;
    pub fn token(&self) -> &str;
    pub fn set_show_callback(&self, f: impl Fn() + Send + Sync + 'static);
    pub async fn pending(&self) -> Vec<PendingItem>;
    pub fn router(&self) -> axum::Router;
}
pub async fn serve(hub: Hub, listener: tokio::net::TcpListener) -> anyhow::Result<()>;

// clients.rs
pub struct ServerStatus { pub name: String, pub scope: Option<String>, pub protected: bool, pub kind: String, pub command: String }
pub struct ClientStatus { pub client: String, pub display: String, pub path: String, pub found: bool, pub servers: Vec<ServerStatus>, pub error: Option<String> }
pub fn scan() -> Vec<ClientStatus>;
pub async fn protect(client: &str, scope: Option<&str>, server: &str) -> anyhow::Result<String>;
pub async fn unprotect(client: &str, scope: Option<&str>, server: &str) -> anyhow::Result<String>;
pub fn cli_exe() -> anyhow::Result<PathBuf>;

// launch.rs
pub fn app_exe() -> Option<PathBuf>;
pub fn hub_alive() -> Option<HubFile>;
pub async fn show_app() -> bool;
```

`ServerStatus.kind` is `"stdio"` or `"remote"`; `command` is a short display string (never environment values).
`scope` is `null` for user-level servers and the project path for Claude Code's per-project servers. Remote (URL)
servers are listed but cannot be protected. `client` is one of `claude-desktop`, `claude-code`, `cursor`, `vscode`.

## Behaviour rules

- Protecting a server = what `agentleash wrap --client X --server Y` does (starter policy from the server's real
  tool list, backup of the config, entry rewritten to run through `agentleash.exe run ...`). The program path written
  into the config is `clients::cli_exe()` (the `agentleash` exe next to the app), never the app exe.
- The wrapped entry keeps `--open-browser`. With the app installed, `launch::show_app()` replaces the browser step.
- A held call must never be silently approved. If nothing answers, it times out and is denied (existing behaviour).
- Desktop notifications from the proxy stay as they are (people with notifications on still get toasts).
- Never log or return environment variable values from client configs.
- Keep every file compiling at all times; write whole files in one go where you can.
- Use your own `CARGO_TARGET_DIR` (given in your brief) so builds do not collide.
