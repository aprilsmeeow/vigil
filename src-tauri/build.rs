fn main() {
    // Guard against shipping a dev-mode binary: without `custom-protocol`, a release
    // build loads the dev server (http://127.0.0.1:5173) and shows
    // "can't reach this page" on Windows. This is what broke the 1.0-1.2 releases,
    // which were built with plain `cargo xwin build --release`.
    let release = std::env::var("PROFILE").as_deref() == Ok("release");
    let custom_protocol = std::env::var_os("CARGO_FEATURE_CUSTOM_PROTOCOL").is_some();
    let allow_dev = std::env::var_os("VIGIL_ALLOW_DEV_RELEASE").is_some();
    println!("cargo:rerun-if-env-changed=VIGIL_ALLOW_DEV_RELEASE");
    if release && !custom_protocol && !allow_dev {
        panic!("Release build without the `custom-protocol` feature: the app would try to load the dev server instead of the bundled UI. Build releases with `npm run build:release` (or `npx tauri build --features custom-protocol ...`), which enables it.");
    }
    tauri_build::build()
}
