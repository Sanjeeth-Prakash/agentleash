use agentleash::mcp::ToolCall;
use agentleash::policy::{Decision, Policy, SessionState};
use serde_json::{json, Value};

const POLICY: &str = r#"
default = "deny"

[tool.read_email]
action = "allow"

[tool.send_email]
action = "approve"
arg_allow = { to = ["*@acme.com"] }
rate_limit_per_hour = 5
when_tainted = "deny"

[tool.ping]
action = "allow"
rate_limit_per_hour = 5
"#;

fn call(name: &str, args: Value) -> ToolCall {
    ToolCall {
        id: json!(1),
        name: name.into(),
        arguments: args,
    }
}

#[test]
fn unknown_tool_uses_default_deny() {
    let p = Policy::from_toml(POLICY).unwrap();
    let d = p.decide(
        &call("delete_everything", json!({})),
        &mut SessionState::new(),
    );
    assert!(
        matches!(d, Decision::Deny { ref rule, .. } if rule == "default"),
        "{d:?}"
    );
}

#[test]
fn allow_rule_allows() {
    let p = Policy::from_toml(POLICY).unwrap();
    let d = p.decide(&call("read_email", json!({})), &mut SessionState::new());
    assert!(
        matches!(d, Decision::Allow { ref rule } if rule == "tool.read_email"),
        "{d:?}"
    );
}

#[test]
fn arg_allow_blocks_other_domain() {
    let p = Policy::from_toml(POLICY).unwrap();
    let mut s = SessionState::new();
    let bad = p.decide(&call("send_email", json!({"to": "x@evil.com"})), &mut s);
    assert!(matches!(bad, Decision::Deny { .. }), "{bad:?}");
    let good = p.decide(&call("send_email", json!({"to": "a@acme.com"})), &mut s);
    assert!(matches!(good, Decision::Approve { .. }), "{good:?}");
}

#[test]
fn missing_or_non_string_constrained_arg_is_denied() {
    let p = Policy::from_toml(POLICY).unwrap();
    let mut s = SessionState::new();
    assert!(matches!(
        p.decide(&call("send_email", json!({})), &mut s),
        Decision::Deny { .. }
    ));
    assert!(matches!(
        p.decide(&call("send_email", json!({"to": 5})), &mut s),
        Decision::Deny { .. }
    ));
}

#[test]
fn rate_limit_denies_sixth_call_in_hour() {
    let p = Policy::from_toml(POLICY).unwrap();
    let mut s = SessionState::new();
    for _ in 0..5 {
        assert!(matches!(
            p.decide(&call("ping", json!({})), &mut s),
            Decision::Allow { .. }
        ));
    }
    let sixth = p.decide(&call("ping", json!({})), &mut s);
    assert!(matches!(sixth, Decision::Deny { .. }), "{sixth:?}");
}

#[test]
fn when_tainted_overrides_action() {
    let p = Policy::from_toml(POLICY).unwrap();
    let mut s = SessionState::new();
    s.tainted = true;
    let d = p.decide(&call("send_email", json!({"to": "a@acme.com"})), &mut s);
    assert!(matches!(d, Decision::Deny { .. }), "{d:?}");
}

#[test]
fn invalid_toml_is_error() {
    assert!(Policy::from_toml("this is = not [valid").is_err());
    assert!(Policy::from_toml("[tool.x]\naction = \"maybe\"").is_err());
}

#[test]
fn unicode_tool_name_does_not_panic() {
    let p = Policy::from_toml(POLICY).unwrap();
    let d = p.decide(
        &call("réad_émail\u{202e}💥", json!({"a": "ü"})),
        &mut SessionState::new(),
    );
    assert!(matches!(d, Decision::Deny { .. }));
}

#[test]
fn arg_allow_accepts_arrays_only_if_every_element_matches() {
    let p = Policy::from_toml(POLICY).unwrap();
    let ok = p.decide(
        &call("send_email", json!({"to":["a@acme.com","b@acme.com"]})),
        &mut SessionState::new(),
    );
    assert!(matches!(ok, Decision::Approve { .. }), "{ok:?}");
    for bad in [
        json!({"to":["a@acme.com","evil@evil.io"]}),
        json!({"to":[]}),
        json!({"to":["a@acme.com", 5]}),
        json!({"to":[["a@acme.com"]]}),
    ] {
        let d = p.decide(&call("send_email", bad.clone()), &mut SessionState::new());
        assert!(matches!(d, Decision::Deny { .. }), "{bad} -> {d:?}");
    }
}
