fn main() {
    println!("cargo:rerun-if-changed=../ui/dist");
    println!("cargo:rerun-if-changed=tauri.conf.json");
    println!("cargo:rerun-if-changed=icons/sshbay.ico");
    println!("cargo:rerun-if-changed=icons/128x128.png");
    println!("cargo:rerun-if-changed=icons/32x32.png");
    // tauri-build embeds the application manifest into binaries only. Integration tests that
    // link the Tauri runtime (for example through AppState) then load Common Controls v5 and
    // fail with STATUS_ENTRYPOINT_NOT_FOUND. Declare the v6 dependency for test targets only.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-tests=/MANIFEST:EMBED");
        println!(
            "cargo:rustc-link-arg-tests=/MANIFESTDEPENDENCY:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'"
        );
    }
    // When compiled as a library dependency (`sshbay_lib`) inside a wrapper application,
    // ignore any parent `TAURI_CONFIG` overlay whose relative paths belong to the wrapper crate.
    if std::env::var_os("CARGO_PRIMARY_PACKAGE").is_none() {
        std::env::remove_var("TAURI_CONFIG");
    }
    tauri_build::build()
}
