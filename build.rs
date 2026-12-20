// Gives the Windows app program the AgentLeash logo as its file icon.
fn main() {
    println!("cargo:rerun-if-changed=assets/app.rc");
    println!("cargo:rerun-if-changed=assets/app-icon.ico");
    #[cfg(windows)]
    {
        let _ = embed_resource::compile_for("assets/app.rc", ["agentleash-app"], embed_resource::NONE);
    }
}
