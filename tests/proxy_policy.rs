mod common;

use agentleash::policy::Policy;
use agentleash::proxy::{run, ProxyConfig};
use serde_json::json;

#[tokio::test]
async fn denied_call_gets_blocked_response_and_never_reaches_server() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("calls.log");
    let policy = Policy::from_toml(
        r#"
        default = "deny"
        [tool.read_email]
        action = "allow"
        "#,
    )
    .unwrap();

    let (mut client, gr, gw) = common::pair();
    let cfg = ProxyConfig {
        server_cmd: vec![common::fake_server()],
        env: vec![("FAKE_CALL_LOG".into(), log.to_string_lossy().into_owned())],
        policy: Some(policy),
        ..Default::default()
    };
    let gateway = tokio::spawn(run(cfg, gr, gw));

    client
        .send(json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_email","arguments":{"to":"evil@x.com"}}}))
        .await;
    let r = client.recv().await;
    assert_eq!(r["id"], 1);
    assert_eq!(r["result"]["isError"], true);

    client
        .send(json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_email","arguments":{}}}))
        .await;
    let r = client.recv().await;
    assert_eq!(r["result"]["content"][0]["text"], "hello");

    drop(client);
    gateway.await.unwrap().unwrap();

    let calls = std::fs::read_to_string(&log).unwrap();
    assert_eq!(
        calls.trim(),
        "read_email",
        "send_email must never reach the server"
    );
}
