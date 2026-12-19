mod common;

use agentleash::proxy::{run, ProxyConfig};
use serde_json::json;

#[tokio::test]
async fn forwards_initialize_and_tool_call() {
    let (mut client, gr, gw) = common::pair();
    let cfg = ProxyConfig {
        server_cmd: vec![common::fake_server()],
        ..Default::default()
    };
    let gateway = tokio::spawn(run(cfg, gr, gw));

    client
        .send(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}))
        .await;
    let r = client.recv().await;
    assert_eq!(r["id"], 1);
    assert_eq!(r["result"]["serverInfo"]["name"], "fake");

    client
        .send(json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_email","arguments":{}}}))
        .await;
    let r = client.recv().await;
    assert_eq!(r["id"], 2);
    assert_eq!(r["result"]["content"][0]["text"], "hello");

    drop(client);
    gateway.await.unwrap().unwrap();
}

#[tokio::test]
async fn server_exit_returns_error_for_pending() {
    let (mut client, gr, gw) = common::pair();
    let cfg = ProxyConfig {
        server_cmd: vec![common::fake_server()],
        env: vec![("FAKE_EXIT_ON_CALL".into(), "1".into())],
        ..Default::default()
    };
    let gateway = tokio::spawn(run(cfg, gr, gw));

    client
        .send(json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"read_email","arguments":{}}}))
        .await;
    let r = client.recv().await;
    assert_eq!(r["id"], 9);
    assert!(r.get("error").is_some(), "expected JSON-RPC error, got {r}");

    assert!(gateway.await.unwrap().is_err());
}
