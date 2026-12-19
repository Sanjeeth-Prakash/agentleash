use agentleash::audit::{args_sha256, verify, AuditEntry, AuditLog};
use serde_json::json;

fn entry(tool: &str, args: serde_json::Value) -> AuditEntry {
    AuditEntry {
        ts: "2026-12-18T00:00:00Z".into(),
        event: "call".into(),
        tool: tool.into(),
        rule: format!("tool.{tool}"),
        decision: "allow".into(),
        args_sha256: args_sha256(&args),
        note: String::new(),
    }
}

fn three(path: &std::path::Path) {
    let log = AuditLog::open(path).unwrap();
    for t in ["a", "b", "c"] {
        log.append(entry(t, json!({"n": t}))).unwrap();
    }
}

#[test]
fn append_then_verify_ok() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("audit.jsonl");
    three(&p);
    assert_eq!(verify(&p).unwrap(), 3);
}

#[test]
fn empty_or_missing_log_verifies_as_zero_or_errors_clearly() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("empty.jsonl");
    std::fs::write(&p, "").unwrap();
    assert_eq!(verify(&p).unwrap(), 0);
    assert!(verify(&dir.path().join("nope.jsonl")).is_err());
}

#[test]
fn edited_line_fails_verify_with_line_number() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("audit.jsonl");
    three(&p);
    let text = std::fs::read_to_string(&p)
        .unwrap()
        .replace("\"tool\":\"b\"", "\"tool\":\"EVIL\"");
    std::fs::write(&p, text).unwrap();
    let err = verify(&p).unwrap_err();
    assert_eq!(err.line, 2, "{err:?}");
}

#[test]
fn deleted_middle_line_fails_verify() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("audit.jsonl");
    three(&p);
    let text = std::fs::read_to_string(&p).unwrap();
    let kept: Vec<&str> = text
        .lines()
        .enumerate()
        .filter(|(i, _)| *i != 1)
        .map(|(_, l)| l)
        .collect();
    std::fs::write(&p, kept.join("\n") + "\n").unwrap();
    assert_eq!(verify(&p).unwrap_err().line, 2);
}

#[test]
fn truncated_last_line_fails_verify() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("audit.jsonl");
    three(&p);
    let text = std::fs::read_to_string(&p).unwrap();
    std::fs::write(&p, &text[..text.len() - 30]).unwrap();
    assert_eq!(verify(&p).unwrap_err().line, 3);
}

#[test]
fn reopen_continues_chain() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("audit.jsonl");
    three(&p);
    let log = AuditLog::open(&p).unwrap();
    log.append(entry("d", json!({}))).unwrap();
    assert_eq!(verify(&p).unwrap(), 4);
}

#[test]
fn entry_never_contains_argument_text() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("audit.jsonl");
    let log = AuditLog::open(&p).unwrap();
    log.append(entry("send_email", json!({"body": "SECRET123"})))
        .unwrap();
    let text = std::fs::read_to_string(&p).unwrap();
    assert!(!text.contains("SECRET123"));
    assert!(text.contains(&args_sha256(&json!({"body": "SECRET123"}))));
}

#[test]
fn a_second_writer_on_the_same_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.jsonl");
    let first = AuditLog::open(&path).unwrap();
    let err = AuditLog::open(&path).unwrap_err().to_string();
    assert!(err.contains("already in use"), "{err}");
    // Reading while the writer is open still works.
    first
        .append(AuditEntry::now("call", "t", "r", "allow", &serde_json::json!({}), ""))
        .unwrap();
    assert_eq!(agentleash::audit::verify(&path).unwrap(), 1);
    drop(first);
    AuditLog::open(&path).unwrap();
}
