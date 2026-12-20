use agentleash::wrap::policy_needs_writing;

const WITH_TOOLS: &str = "default = \"approve\"\n\n[tool.read_email]\naction = \"allow\"\n";

fn file(text: &str) -> tempfile::NamedTempFile {
    let f = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(f.path(), text).unwrap();
    f
}

#[test]
fn missing_file_is_written() {
    let dir = tempfile::tempdir().unwrap();
    assert!(policy_needs_writing(&dir.path().join("nope.toml"), WITH_TOOLS));
}

#[test]
fn untouched_starter_without_tools_is_replaced() {
    let f = file("# starter\ndefault = \"approve\"\n");
    assert!(policy_needs_writing(f.path(), WITH_TOOLS));
}

#[test]
fn a_policy_with_rules_is_kept() {
    let f = file("default = \"approve\"\n\n[tool.send_email]\naction = \"deny\"\n");
    assert!(!policy_needs_writing(f.path(), WITH_TOOLS));
}

#[test]
fn nothing_new_to_write_keeps_the_file() {
    let f = file("default = \"approve\"\n");
    assert!(!policy_needs_writing(f.path(), "default = \"approve\"\n"));
}
