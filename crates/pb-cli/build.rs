use std::env;

fn main() {
    println!("cargo:rerun-if-env-changed=PB_RS_VERSION");

    // Release builds pass the version computed by the release workflow. Local
    // builds fall back to the workspace package version.
    let version = env::var("PB_RS_VERSION")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.0.0".to_string()));
    let version = version.trim().trim_start_matches('v').to_string();

    println!("cargo:rustc-env=PB_RS_VERSION={version}");
}
