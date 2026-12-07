#!/bin/bash
# Run in rust:1-bookworm on the build machine, never on the deployment host.
set -euo pipefail
mkdir -p /tmp/agent2api-tls-check/src native-tls-out
cat > /tmp/agent2api-tls-check/Cargo.toml <<'EOF'
[package]
name = "agent2api-tls-check"
version = "0.1.0"
edition = "2021"

[dependencies]
axum = "=0.8.9"
tokio = { version = "1", features = ["rt-multi-thread", "macros", "time", "net", "io-util", "sync", "signal"] }
tokio-rustls = { version = "=0.26.5", default-features = false, features = ["ring", "tls12"] }
reqwest = { version = "=0.12.28", default-features = false, features = ["rustls-tls"] }
tempfile = "3"
libc = "0.2"
EOF
cat > /tmp/agent2api-tls-check/src/lib.rs <<'EOF'
mod logging {
    pub(crate) fn log(prefix: &str, message: &str) { eprintln!("{prefix} {message}"); }
}
#[path = "/source/desktop-tauri/src-tauri/server/src/server/tls.rs"]
mod tls;
EOF
cargo test --manifest-path /tmp/agent2api-tls-check/Cargo.toml \
    --target-dir /source/.native-tls-cache/test-target -- --nocapture
(cd desktop-tauri/src-tauri && cargo build --locked --release -p agent2api-server)
cp "$CARGO_TARGET_DIR/release/agent2api-server" /source/native-tls-out/
