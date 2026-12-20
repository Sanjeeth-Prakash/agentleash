use agentleash::registry::*;
use std::sync::Mutex;

// AGENTLEASH_HOME is process-wide, so these tests run one at a time.
static LOCK: Mutex<()> = Mutex::new(());

fn isolate() -> (std::sync::MutexGuard<'static, ()>, tempfile::TempDir) {
    let g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    std::env::set_var("AGENTLEASH_HOME", dir.path());
    (g, dir)
}

/// Something listening on a port, so an instance on it counts as running.
fn listener() -> (std::net::TcpListener, u16) {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    (l, port)
}

fn inst(pid: u32, port: u16, started: &str) -> Instance {
    Instance {
        pid,
        port,
        name: format!("srv{pid}"),
        policy: Some("p.toml".into()),
        audit: None,
        started: started.into(),
        secret: "s3cret".into(),
    }
}

#[test]
fn data_dir_honours_env() {
    let (_g, dir) = isolate();
    assert_eq!(data_dir(), dir.path());
}

#[test]
fn register_lists_and_drop_removes() {
    let (_g, dir) = isolate();
    let (_l, port) = listener();
    let me = inst(std::process::id(), port, "2026-12-20T00:00:00Z");
    let reg = register(&me).unwrap();
    assert_eq!(list_instances(), vec![me.clone()]);
    assert!(dir.path().join("instances").join(format!("{}.json", me.pid)).exists());
    drop(reg);
    assert!(list_instances().is_empty());
}

#[test]
fn stale_and_garbage_files_are_deleted() {
    let (_g, dir) = isolate();
    let inst_dir = dir.path().join("instances");
    std::fs::create_dir_all(&inst_dir).unwrap();
    // A pid that cannot be alive.
    let dead = inst(4_294_967_000, 7000, "2026-12-20T00:00:00Z");
    std::fs::write(inst_dir.join("4294967000.json"), serde_json::to_string(&dead).unwrap()).unwrap();
    std::fs::write(inst_dir.join("junk.json"), "{not json").unwrap();
    let (_l, port) = listener();
    let _reg = register(&inst(std::process::id(), port, "2026-12-20T00:00:01Z")).unwrap();
    let got = list_instances();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].pid, std::process::id());
    assert!(!inst_dir.join("4294967000.json").exists());
    assert!(!inst_dir.join("junk.json").exists());
}

#[test]
fn live_pid_with_nothing_listening_is_not_listed() {
    let (_g, _dir) = isolate();
    let port = {
        let (l, p) = listener();
        drop(l);
        p
    };
    let _reg = register(&inst(std::process::id(), port, "2026-12-20T00:00:00Z")).unwrap();
    assert!(list_instances().is_empty());
}

#[test]
fn pid_alive_basics() {
    assert!(pid_alive(std::process::id()));
    assert!(!pid_alive(0));
    assert!(!pid_alive(4_294_967_000));
}

#[test]
fn hub_file_roundtrip() {
    let (_g, _dir) = isolate();
    assert!(read_hub_file().is_none());
    let h = HubFile { port: 4242, token: "abc".into(), pid: std::process::id() };
    write_hub_file(&h).unwrap();
    assert_eq!(read_hub_file(), Some(h));
    remove_hub_file();
    assert!(read_hub_file().is_none());
    remove_hub_file(); // idempotent
}

#[test]
fn remove_hub_file_keeps_another_apps_file() {
    let (_g, _dir) = isolate();
    let other = HubFile { port: 4243, token: "xyz".into(), pid: std::process::id().wrapping_add(1) };
    write_hub_file(&other).unwrap();
    remove_hub_file();
    assert_eq!(read_hub_file(), Some(other));
}

#[test]
fn old_instance_file_without_secret_still_parses() {
    let old = r#"{"pid":1,"port":2,"name":"x","policy":null,"audit":null,"started":"t"}"#;
    let inst: Instance = serde_json::from_str(old).unwrap();
    assert_eq!(inst.secret, "");
}

#[test]
fn secret_for_port_finds_the_instance_secret() {
    let (_g, _dir) = isolate();
    let (_l, port) = listener();
    let mut i = inst(std::process::id(), port, "2026-12-20T00:00:00Z");
    i.secret = "abc123".into();
    let _reg = register(&i).unwrap();
    assert_eq!(secret_for_port(port).as_deref(), Some("abc123"));
    assert_eq!(secret_for_port(port.wrapping_add(1)), None);
}
