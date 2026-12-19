mod common;

use agentleash::audit::{verify, AuditLog};
use agentleash::policy::Policy;
use agentleash::proxy::{run, ProxyConfig};
use serde_json::json;

#[tokio::test]
async fn every_decision_is_logged_and_chain_verifies() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    let policy =
        Policy::from_toml("default = \"deny\"\n[tool.read_email]\naction = \"allow\"\n").unwrap();

    let (mut client, gr, gw) = common::pair();
    let cfg = ProxyConfig {
        server_cmd: vec![common::fake_server()],
        policy: Some(policy),
        audit: Some(AuditLog::open(&path).unwrap()),
        ..Default::default()
    };
    let gateway = tokio::spawn(run(cfg, gr, gw));

    client
        .send(json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_email","arguments":{}}}))
        .await;
    client.recv().await;
    client
        .send(json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"send_email","arguments":{"to":"evil@x.com"}}}))
        .await;
    client.recv().await;
    drop(client);
    gateway.await.unwrap().unwrap();

    assert_eq!(verify(&path).unwrap(), 2);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains("evil@x.com"), "arguments must not be stored");
    assert!(text.contains("\"decision\":\"deny\"") && text.contains("\"decision\":\"allow\""));
}
