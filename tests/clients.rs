mod common;

use agentleash::clients::{cli_exe, protect_in, scan_paths, unprotect_in, ProtectCtx};
use agentleash::wrap::ClientConfig;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::time::Duration;

struct Env {
    dir: tempfile::TempDir,
}

impl Env {
    fn new() -> Env {
        Env { dir: tempfile::tempdir().unwrap() }
    }
    fn data(&self) -> PathBuf {
        self.dir.path().join("data")
    }
    fn ctx(&self) -> ProtectCtx {
        ProtectCtx {
            data_dir: self.data(),
            exe: PathBuf::from("C:\\apps\\agentleash.exe"),
            avoid_ports: vec![],
            probe_timeout: Duration::from_secs(20),
        }
    }
    fn cfg(&self, name: &'static str, key: &'static str, content: &Value) -> ClientConfig {
        let path = self.dir.path().join(format!("{name}.json"));
        std::fs::write(&path, serde_json::to_string_pretty(content).unwrap()).unwrap();
        ClientConfig { name, path, key }
    }
}

fn read(path: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn sample() -> Value {
    json!({
        "theme": "dark",
        "mcpServers": {
            "mail": {"command": common::fake_server(), "args": ["--x"], "env": {"API_TOKEN": "s3cret-value"}},
            "remote": {"url": "https://example.com/mcp?key=topsecret"},
            "other": {"command": "npx", "args": ["-y", "pkg"]}
        },
        "projects": {
            "C:\\proj\\a": {"mcpServers": {"pmail": {"command": common::fake_server()}}, "keep": 1},
            "C:\\proj\\b": {"mcpServers": {}}
        },
        "tail": [1, 2, 3]
    })
}

fn backups(cfg: &ClientConfig) -> usize {
    let prefix = format!("{}.agentleash-backup", cfg.path.file_name().unwrap().to_string_lossy());
    std::fs::read_dir(cfg.path.parent().unwrap())
        .unwrap()
        .filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with(&prefix))
        .count()
}

#[test]
fn scan_lists_servers_scopes_and_never_leaks_env() {
    let e = Env::new();
    let cfg = e.cfg("claude-code", "mcpServers", &sample());
    let missing = ClientConfig { name: "cursor", path: e.dir.path().join("nope.json"), key: "mcpServers" };
    let bad_path = e.dir.path().join("bad.json");
    std::fs::write(&bad_path, "{ // comment").unwrap();
    let bad = ClientConfig { name: "vscode", path: bad_path, key: "servers" };

    let out = scan_paths(&[cfg, missing, bad]);
    let cc = &out[0];
    assert!(cc.found && cc.error.is_none());
    assert_eq!(cc.display, "Claude Code");
    let names: Vec<(&str, Option<&str>)> = cc.servers.iter().map(|s| (s.name.as_str(), s.scope.as_deref())).collect();
    assert_eq!(
        names,
        vec![("mail", None), ("remote", None), ("other", None), ("pmail", Some("C:\\proj\\a"))]
    );
    assert_eq!(cc.servers[0].kind, "stdio");
    assert_eq!(cc.servers[1].kind, "remote");
    assert!(cc.servers.iter().all(|s| !s.protected));
    assert!(!out[1].found && out[1].servers.is_empty());
    assert!(out[2].found && out[2].error.is_some());

    let dump = serde_json::to_string(&out).unwrap();
    assert!(!dump.contains("s3cret-value") && !dump.contains("topsecret"), "{dump}");
}

#[tokio::test]
async fn protect_rewrites_only_that_entry_and_is_idempotent() {
    let e = Env::new();
    let cfg = e.cfg("claude-desktop", "mcpServers", &sample());
    let before = read(&cfg.path);

    let msg = protect_in(&cfg, None, "mail", &e.ctx()).await.unwrap();
    assert!(msg.contains("2 tools read"), "{msg}");

    let after = read(&cfg.path);
    let entry = &after["mcpServers"]["mail"];
    assert_eq!(entry["command"], "C:\\apps\\agentleash.exe");
    let args: Vec<&str> = entry["args"].as_array().unwrap().iter().map(|a| a.as_str().unwrap()).collect();
    assert_eq!(args[0], "run");
    assert!(args.contains(&"--open-browser"));
    let dash = args.iter().position(|a| *a == "--").unwrap();
    assert_eq!(args[dash + 1], common::fake_server());
    assert_eq!(args[dash + 2], "--x");
    assert_eq!(entry["env"], before["mcpServers"]["mail"]["env"]);

    // everything else untouched, key order included
    for k in ["theme", "projects", "tail"] {
        assert_eq!(after[k], before[k]);
    }
    assert_eq!(after["mcpServers"]["remote"], before["mcpServers"]["remote"]);
    assert_eq!(after["mcpServers"]["other"], before["mcpServers"]["other"]);
    let keys = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    assert_eq!(keys(&after), keys(&before));
    assert_eq!(keys(&after["mcpServers"]), keys(&before["mcpServers"]));

    // backup holds the original, and the starter policy names the real tools
    assert_eq!(backups(&cfg), 1);
    let policy = std::fs::read_to_string(e.data().join("claude-desktop-mail.policy.toml")).unwrap();
    assert!(policy.contains("[tool.\"read_email\"]") && policy.contains("[tool.\"send_email\"]"), "{policy}");
    assert!(policy.contains("action = \"allow\""));

    // again: nothing changes, no new backup
    let again = protect_in(&cfg, None, "mail", &e.ctx()).await.unwrap();
    assert!(again.contains("already protected"));
    assert_eq!(read(&cfg.path), after);
    assert_eq!(backups(&cfg), 1);

    // scan sees it as protected, with the original command, no env
    let st = &scan_paths(std::slice::from_ref(&cfg))[0];
    let s = st.servers.iter().find(|s| s.name == "mail").unwrap();
    assert!(s.protected);
    assert!(s.command.contains("fake_server"), "{}", s.command);
    assert!(!serde_json::to_string(st).unwrap().contains("s3cret-value"));

    // unprotect restores the original exactly
    let msg = unprotect_in(&cfg, None, "mail").unwrap();
    assert!(msg.contains("no longer protected"), "{msg}");
    assert_eq!(read(&cfg.path), before);
    assert!(unprotect_in(&cfg, None, "mail").unwrap().contains("was not protected"));
    assert_eq!(read(&cfg.path), before);
}

#[tokio::test]
async fn project_scope_servers_are_protected_separately() {
    let e = Env::new();
    let cfg = e.cfg("claude-code", "mcpServers", &sample());
    let before = read(&cfg.path);
    protect_in(&cfg, Some("C:\\proj\\a"), "pmail", &e.ctx()).await.unwrap();
    let after = read(&cfg.path);
    assert_eq!(after["mcpServers"], before["mcpServers"]);
    assert_eq!(after["projects"]["C:\\proj\\a"]["keep"], 1);
    assert_eq!(after["projects"]["C:\\proj\\a"]["mcpServers"]["pmail"]["command"], "C:\\apps\\agentleash.exe");
    let st = &scan_paths(std::slice::from_ref(&cfg))[0];
    let s = st.servers.iter().find(|s| s.name == "pmail").unwrap();
    assert!(s.protected && s.scope.as_deref() == Some("C:\\proj\\a"));

    unprotect_in(&cfg, Some("C:\\proj\\a"), "pmail").unwrap();
    assert_eq!(read(&cfg.path), before);

    assert!(protect_in(&cfg, Some("C:\\nope"), "pmail", &e.ctx()).await.is_err());
    let other = e.cfg("cursor", "mcpServers", &sample());
    assert!(protect_in(&other, Some("C:\\proj\\a"), "pmail", &e.ctx()).await.is_err());
}

#[tokio::test]
async fn remote_and_missing_servers_are_refused_without_touching_the_file() {
    let e = Env::new();
    let cfg = e.cfg("cursor", "mcpServers", &sample());
    let before = std::fs::read_to_string(&cfg.path).unwrap();
    let err = protect_in(&cfg, None, "remote", &e.ctx()).await.unwrap_err().to_string();
    assert!(err.contains("remote"), "{err}");
    assert!(!err.contains("topsecret"));
    let err = protect_in(&cfg, None, "ghost", &e.ctx()).await.unwrap_err().to_string();
    assert!(err.contains("ghost"), "{err}");
    assert!(unprotect_in(&cfg, None, "ghost").is_err());
    assert_eq!(std::fs::read_to_string(&cfg.path).unwrap(), before);
    assert_eq!(backups(&cfg), 0);
}

#[tokio::test]
async fn unreachable_server_still_gets_a_safe_policy() {
    let e = Env::new();
    let content = json!({"servers": {"broken": {"command": "definitely-not-a-real-program-xyz"}}});
    let cfg = e.cfg("vscode", "servers", &content);
    let msg = protect_in(&cfg, None, "broken", &e.ctx()).await.unwrap();
    assert!(msg.contains("could not read its tools"), "{msg}");
    assert_eq!(read(&cfg.path)["servers"]["broken"]["command"], "C:\\apps\\agentleash.exe");
    let policy = std::fs::read_to_string(e.data().join("vscode-broken.policy.toml")).unwrap();
    assert!(policy.contains("default = \"approve\""));
    unprotect_in(&cfg, None, "broken").unwrap();
    assert_eq!(read(&cfg.path), content);
}

#[tokio::test]
async fn each_protected_server_gets_its_own_port() {
    let e = Env::new();
    let content = json!({"mcpServers": {
        "a": {"command": common::fake_server()}, "b": {"command": common::fake_server()}}});
    let cfg = e.cfg("cursor", "mcpServers", &content);
    let mut ctx = e.ctx();
    ctx.avoid_ports = vec![7878];
    protect_in(&cfg, None, "a", &ctx).await.unwrap();
    protect_in(&cfg, None, "b", &ctx).await.unwrap();
    let after = read(&cfg.path);
    let ports = agentleash::wrap::used_ports(&after, "mcpServers");
    assert_eq!(ports.len(), 2);
    assert_ne!(ports[0], ports[1]);
    assert!(!ports.contains(&7878));
}

#[test]
fn cli_exe_is_never_the_app() {
    if let Ok(p) = cli_exe() {
        let stem = p.file_stem().unwrap().to_string_lossy().into_owned();
        assert_eq!(stem, "agentleash");
    }
}
