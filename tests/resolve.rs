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

#[test]
fn dotted_names_are_resolved_and_relative_path_entries_ignored() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("python3.11.exe"), "").unwrap();
    std::fs::write(dir.path().join("evil.cmd"), "").unwrap();
    let abs = std::env::join_paths([dir.path()]).unwrap();
    assert_eq!(
        resolve_with_extensions("python3.11", &abs.to_string_lossy()).unwrap(),
        dir.path().join("python3.11.exe")
    );
    // a relative or empty PATH entry must not pick up a file from the current directory
    let old = std::env::current_dir().unwrap();
    std::env::set_current_dir(dir.path()).unwrap();
    let r = resolve_with_extensions("evil", ".");
    let r2 = resolve_with_extensions("evil", "");
    std::env::set_current_dir(old).unwrap();
    assert!(r.is_none() && r2.is_none());
}
