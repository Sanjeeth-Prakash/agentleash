use agentleash::notify::message;

#[test]
fn message_has_only_a_cleaned_tool_name() {
    let (title, body) = message("send_email", 1);
    assert!(title.contains("approval"));
    assert!(body.contains("send_email"));
    let (_, evil) = message("x\n\u{1b}[31m\0'; Remove-Item *; '", 1);
    assert!(!evil.chars().any(|c| c.is_control()));
    let (_, long) = message(&"a".repeat(500), 1);
    assert!(long.len() < 200);
    let (_, many) = message("t", 3);
    assert!(many.contains('3'));
    assert!(message("", 1).1.contains("a tool"));
}
