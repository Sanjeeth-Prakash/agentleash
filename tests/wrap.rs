mod common;

use agentleash::policy::{Action, Decision, Policy, SessionState};
use agentleash::wrap::{
    backup_path, classify, probe_tools, starter_policy, unwrap_value, wrap_value, ToolClass, WrapOptions,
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
        avoid_ports: vec![],
    }
}

#[test]
fn tools_are_classified_by_what_they_do() {
    for n in ["read_file", "list_directory", "get_file_info", "directory_tree", "whoami"] {
        assert_eq!(classify(n), ToolClass::Safe, "{n}");
    }
    // Network or query tools are never auto-allowed.
    for n in ["fetch", "browse", "http_get", "web_view", "get_url", "searchFiles", "query_db", "fetch_url"] {
        assert_eq!(classify(n), ToolClass::Unknown, "{n}");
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
    // Allowed reads need approval once suspicious content has been read.
    assert!(matches!(p.decide(&call("read_email"), &mut st), Decision::Approve { .. }));
    assert!(toml.contains("when_tainted = \"approve\""));
    let fetchy = Policy::from_toml(&starter_policy("web", &["fetch".into(), "http_get".into()])).unwrap();
    let mut st2 = SessionState::new();
    assert!(matches!(fetchy.decide(&call("fetch"), &mut st2), Decision::Approve { .. }));
    assert!(matches!(fetchy.decide(&call("http_get"), &mut st2), Decision::Approve { .. }));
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

    let restored = unwrap_value(&mut v, "mcpServers", &[]);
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
    unwrap_value(&mut v, "servers", &[]);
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

#[test]
fn different_server_names_never_share_policy_or_audit_files() {
    let mut v = json!({"mcpServers": {
        "a/b": {"command": "node"}, "a_b": {"command": "node"}, "..": {"command": "node"},
        "日本": {"command": "node"}, "語": {"command": "node"},
        "x".repeat(300): {"command": "node"}
    }});
    let (w, _) = wrap_value(&mut v, "mcpServers", &opts(), &mut |_, _| vec![]);
    assert_eq!(w.len(), 6);
    let mut seen = std::collections::HashSet::new();
    for x in &w {
        assert!(seen.insert(x.policy_path.clone()), "policy path reused: {:?}", x.policy_path);
        assert!(seen.insert(x.audit_path.clone()), "audit path reused");
        let name = x.policy_path.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.len() < 100, "file name too long: {name}");
        assert!(!name.contains(".."), "{name}");
    }
}

#[test]
fn ports_skip_ones_already_in_use() {
    let mut v = sample();
    let (first, _) = wrap_value(&mut v, "mcpServers", &opts(), &mut |_, _| vec![]);
    assert_eq!(first.len(), 2);
    // a new server is added later and wrap runs again: it must not reuse 7878 or 7879
    v["mcpServers"]["new"] = json!({"command": "node", "args": ["n.js"]});
    let (second, _) = wrap_value(&mut v, "mcpServers", &opts(), &mut |_, _| vec![]);
    assert_eq!(second.len(), 1);
    assert!(![first[0].port, first[1].port].contains(&second[0].port));
    // and ports other configs use can be avoided too
    let mut v2 = json!({"mcpServers": {"s": {"command": "node"}}});
    let mut o = opts();
    o.avoid_ports = vec![7878, 7879];
    let (w, _) = wrap_value(&mut v2, "mcpServers", &o, &mut |_, _| vec![]);
    assert_eq!(w[0].port, 7880);
}

#[test]
fn backup_path_never_overwrites_an_existing_backup() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("c.json");
    std::fs::write(&cfg, "{}").unwrap();
    let a = backup_path(&cfg);
    std::fs::write(&a, "first").unwrap();
    let b = backup_path(&cfg);
    assert_ne!(a, b);
    std::fs::write(&b, "second").unwrap();
    assert_ne!(backup_path(&cfg), b);
    assert_eq!(std::fs::read_to_string(&a).unwrap(), "first");
}

#[test]
fn unwrap_can_be_limited_to_named_servers() {
    let mut v = sample();
    wrap_value(&mut v, "mcpServers", &opts(), &mut |_, _| vec![]);
    let restored = unwrap_value(&mut v, "mcpServers", &["mail".to_string()]);
    assert_eq!(restored, vec!["mail".to_string()]);
    assert_eq!(v["mcpServers"]["mail"]["command"], "node");
    assert_eq!(v["mcpServers"]["fs"]["command"], "C:\\bin\\agentleash.exe");
}

#[test]
fn hostile_tool_lists_still_give_a_valid_policy() {
    let tools: Vec<String> = vec![
        "a".into(), "a".into(), "del\u{7f}ete".into(), "new\nline".into(), "q\"uote".into(),
        "back\\slash".into(), "tab\there".into(), "".into(), "日本語".into(),
    ];
    let toml = starter_policy("evil\nname = \"x\"\n[tool.hack]\naction = \"allow\"", &tools);
    let p = Policy::from_toml(&toml).expect("policy must parse");
    let call = |n: &str| agentleash::mcp::ToolCall { id: json!(1), name: n.into(), arguments: json!({}) };
    let mut st = SessionState::new();
    assert!(!matches!(p.decide(&call("hack"), &mut st), Decision::Allow { .. }), "server name injected a rule");
    assert!(matches!(p.decide(&call("a"), &mut st), Decision::Approve { .. } | Decision::Allow { .. }));
}

#[test]
fn backups_are_pruned_to_the_newest_three_and_written_privately() {
    use agentleash::wrap::{make_backup, prune_backups};
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("cfg.json");
    std::fs::write(&cfg, "{\"secret\":1}").unwrap();
    let other = dir.path().join("other.json.agentleash-backup-1");
    std::fs::write(&other, "x").unwrap();
    for i in 0..6 {
        let b = dir.path().join(format!("cfg.json.agentleash-backup-{}", 100 + i));
        make_backup(&cfg, &b).unwrap();
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "{\"secret\":1}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&b).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let mut left: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with("cfg.json.agentleash-backup-"))
        .collect();
    left.sort();
    assert_eq!(
        left,
        ["cfg.json.agentleash-backup-103", "cfg.json.agentleash-backup-104", "cfg.json.agentleash-backup-105"]
    );
    assert!(other.exists(), "another file's backup must not be touched");
    assert!(cfg.exists());
    prune_backups(&cfg, 3);
}
