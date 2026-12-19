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

#[test]
fn message_strips_direction_tricks_and_markup() {
    let (_, b) = message("safe\u{202e}txt.exe <b>bold</b> & <a href=x>y</a>", 1);
    for bad in ['\u{202e}', '<', '>', '&'] {
        assert!(!b.contains(bad), "{bad:?} survived: {b}");
    }
    let (_, b) = message("zero\u{200b}width\u{feff}", 1);
    assert!(!b.contains('\u{200b}') && !b.contains('\u{feff}'));
}
