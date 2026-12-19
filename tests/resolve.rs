use agentleash::proxy::resolve_with_extensions;

#[test]
fn finds_cmd_shims_and_prefers_exe() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("npx.cmd"), "@echo off").unwrap();
    std::fs::write(dir.path().join("both.cmd"), "").unwrap();
    std::fs::write(dir.path().join("both.exe"), "").unwrap();
    let path = std::env::join_paths([dir.path()]).unwrap();
    let path = path.to_string_lossy();
    assert_eq!(
        resolve_with_extensions("npx", &path).unwrap(),
        dir.path().join("npx.cmd")
    );
    assert_eq!(
        resolve_with_extensions("both", &path).unwrap(),
        dir.path().join("both.exe")
    );
    assert!(resolve_with_extensions("missing", &path).is_none());
    assert!(resolve_with_extensions("npx.cmd", &path).is_none());
    let full = dir.path().join("npx");
    assert_eq!(
        resolve_with_extensions(full.to_str().unwrap(), "").unwrap(),
        dir.path().join("npx.cmd")
    );
}
