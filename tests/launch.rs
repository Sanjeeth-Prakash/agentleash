use agentleash::{launch, registry};
use axum::{http::HeaderMap, routing::post, Router};
use std::sync::{Arc, Mutex};

// AGENTLEASH_HOME is process-global, so these tests run one at a time.
static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn write_hub(home: &std::path::Path, port: u16, pid: u32, token: &str) {
    std::fs::create_dir_all(home).unwrap();
    std::fs::write(
        home.join("hub.json"),
        serde_json::json!({"port": port, "token": token, "pid": pid}).to_string(),
    )
    .unwrap();
}

async fn fake_hub(seen: Arc<Mutex<Vec<String>>>) -> u16 {
    let app = Router::new().route(
        "/api/show",
        post(move |h: HeaderMap| {
            let seen = seen.clone();
            async move {
                let t = h
                    .get("x-agentleash-token")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                seen.lock().unwrap().push(t);
                axum::Json(serde_json::json!({"ok": true}))
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    port
}

#[tokio::test]
async fn hub_alive_and_show_app_post_token() {
    let _g = LOCK.lock().await;
    let dir = tempfile::tempdir().unwrap();
    std::env::set_var("AGENTLEASH_HOME", dir.path());
    let seen = Arc::new(Mutex::new(vec![]));
    let port = fake_hub(seen.clone()).await;
    write_hub(dir.path(), port, std::process::id(), "tok123");
    let h = launch::hub_alive().expect("hub alive");
    assert_eq!(h.port, port);
    assert!(launch::show_app().await);
    assert_eq!(*seen.lock().unwrap(), vec!["tok123".to_string()]);
}

#[tokio::test]
async fn hub_not_alive_without_file_or_with_dead_port() {
    let _g = LOCK.lock().await;
    let dir = tempfile::tempdir().unwrap();
    std::env::set_var("AGENTLEASH_HOME", dir.path());
    assert!(launch::hub_alive().is_none());
    // Live pid but nothing listening.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = l.local_addr().unwrap().port();
    drop(l);
    write_hub(dir.path(), dead, std::process::id(), "t");
    assert!(launch::hub_alive().is_none());
    // No app exe next to the test binary, so show_app reports false.
    if launch::app_exe().is_none() {
        assert!(!launch::show_app().await);
    }
}

#[tokio::test]
async fn hub_with_stale_pid_is_not_alive() {
    let _g = LOCK.lock().await;
    let dir = tempfile::tempdir().unwrap();
    std::env::set_var("AGENTLEASH_HOME", dir.path());
    let seen = Arc::new(Mutex::new(vec![]));
    let port = fake_hub(seen.clone()).await;
    // A pid that is certainly not running.
    let pid = (1..)
        .map(|i| 4_000_000_000u32 - i)
        .find(|p| !registry::pid_alive(*p))
        .unwrap();
    write_hub(dir.path(), port, pid, "t");
    assert!(launch::hub_alive().is_none());
}
