mod common;

use agentleash::policy::{Action, Decision, Policy, SessionState};
use agentleash::wrap::{
    classify, probe_tools, starter_policy, unwrap_value, wrap_value, ToolClass, WrapOptions,
};
use serde_json::{json, Value};
use std::path::PathBuf;

fn opts() -> WrapOptions {
    WrapOptions {
        exe: "C:\\bin\\agentleash.exe".into(),
        data_dir: PathBuf::from("C:\\data"),
        client: "cursor".into(),
        only: vec![],
        first_port: 7878,
    }
}

#[test]
fn tools_are_classified_by_what_they_do() {
    for n in ["read_file", "list_directory", "get_file_info", "searchFiles", "fetch", "directory_tree"] {
        assert_eq!(classify(n), ToolClass::Safe, "{n}");
    }
    for n in [
        "send_email", "delete_file", "write_file", "create_entities", "runCommand", "read_and_delete",
        "move_file", "post_message",
    ] {
        assert_eq!(classify(n), ToolClass::Risky, "{n}");
    }
    assert_eq!(classify("frobnicate"), ToolClass::Unknown);
}

#[test]
fn starter_policy_is_valid_and_behaves() {
    let toml = starter_policy("gmail", &["read_email".into(), "send_email".into(), "weird".into()]);
    let p = Policy::from_toml(&toml).unwrap();
    let call = |n: &str| agentleash::mcp::ToolCall {
        id: json!(1),
        name: n.into(),
        arguments: json!({}),
    };
    let mut st = SessionState::new();
    assert!(matches!(p.decide(&call("read_email"), &mut st), Decision::Allow { .. }));
    assert!(matches!(p.decide(&call("send_email"), &mut st), Decision::Approve { .. }));
    assert!(matches!(p.decide(&call("weird"), &mut st), Decision::Approve { .. }));
    assert!(matches!(p.decide(&call("unlisted"), &mut st), Decision::Approve { .. }));
    st.tainted = true;
    assert!(matches!(p.decide(&call("send_email"), &mut st), Decision::Deny { .. }));
    assert!(matches!(p.decide(&call("read_email"), &mut st), Decision::Allow { .. }));
    let _ = Action::Allow;
}

fn sample() -> Value {
    json!({
        "theme": "dark",
        "mcpServers": {
            "fs": {"command": "npx", "args": ["-y", "server-filesystem", "C:\\docs"], "env": {"A": "1"}},
            "remote": {"url": "https://example.com/mcp"},
            "mail": {"command": "node", "args": ["mail.js"]}
        }
    })
}

#[test]
fn wrap_rewrites_stdio_servers_and_unwrap_restores_exactly() {
    let mut v = sample();
    let original = v.clone();
    let (wrapped, skipped) = wrap_value(&mut v, "mcpServers", &opts(), &mut |_, _| vec![]);
    assert_eq!(wrapped.len(), 2);
    assert_eq!(skipped.len(), 1); // the url entry
    let fs = &v["mcpServers"]["fs"];
    assert_eq!(fs["command"], "C:\\bin\\agentleash.exe");
    let args: Vec<&str> = fs["args"].as_array().unwrap().iter().map(|a| a.as_str().unwrap()).collect();
    assert_eq!(args[0], "run");
    let dd = args.iter().position(|a| *a == "--").unwrap();
    assert_eq!(&args[dd + 1..], ["npx", "-y", "server-filesystem", "C:\\docs"]);
    assert_eq!(fs["env"]["A"], "1");
    assert_eq!(v["theme"], "dark");
    assert_eq!(v["mcpServers"]["remote"], original["mcpServers"]["remote"]);

    // wrapping twice changes nothing
    let again = v.clone();
    let (w2, _) = wrap_value(&mut v, "mcpServers", &opts(), &mut |_, _| vec![]);
    assert!(w2.is_empty());
    assert_eq!(v, again);

    let restored = unwrap_value(&mut v, "mcpServers");
    assert_eq!(restored.len(), 2);
    assert_eq!(v, original);
}

#[test]
fn only_filter_and_ports_and_file_names() {
    let mut v = sample();
    let mut o = opts();
    o.only = vec!["mail".into()];
    let (wrapped, _) = wrap_value(&mut v, "mcpServers", &o, &mut |_, _| vec!["send_mail".into()]);
    assert_eq!(wrapped.len(), 1);
    assert_eq!(wrapped[0].name, "mail");
    assert_eq!(v["mcpServers"]["fs"]["command"], "npx");
    assert!(wrapped[0].policy_path.to_string_lossy().contains("cursor-mail"));
    assert!(wrapped[0].policy_text.contains("send_mail"));
    let mut v = sample();
    let (w, _) = wrap_value(&mut v, "mcpServers", &opts(), &mut |_, _| vec![]);
    assert_ne!(w[0].port, w[1].port);
}

#[test]
fn vscode_style_key_works() {
    let mut v = json!({"servers": {"a": {"type": "stdio", "command": "node", "args": ["a.js"]}}});
    let (w, _) = wrap_value(&mut v, "servers", &opts(), &mut |_, _| vec![]);
    assert_eq!(w.len(), 1);
    assert_eq!(v["servers"]["a"]["type"], "stdio");
    unwrap_value(&mut v, "servers");
    assert_eq!(v["servers"]["a"]["command"], "node");
}

#[tokio::test]
async fn probe_lists_tools_from_a_real_server() {
    let tools = probe_tools(&[common::fake_server()], &[], std::time::Duration::from_secs(20))
        .await
        .unwrap();
    assert!(!tools.is_empty());
    assert!(probe_tools(&["definitely-not-a-program-xyz".into()], &[], std::time::Duration::from_secs(5))
        .await
        .is_err());
}
