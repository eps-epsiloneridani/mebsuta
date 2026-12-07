//! Crate and dependency version introspection.
//!
//! Exists so the rustls/ring/rcgen dependency set is genuinely compiled and
//! linked into the binary (not merely listed in `Cargo.toml`), and to give
//! operators a way to report exact versions for the CVE rebuild contract in
//! AGENTS.md. `ring` and `rcgen` expose no runtime version string; they are
//! exercised by the `--selftest` path instead (`ring` hashing, `rcgen`
//! certificate generation).

/// The crate version, from the build manifest.
pub fn crate_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// The `git describe` string embedded at build time (see `build.rs`), or an
/// empty string when built outside a git checkout (e.g. from the source
/// tarball). Deterministic: derived only from the git revision, never a
/// timestamp or host path.
pub fn git_describe() -> &'static str {
    option_env!("MEBSUTA_GIT_DESCRIBE").unwrap_or("")
}

/// The TLS protocol versions compiled into the linked rustls.
pub fn rustls_tls_versions() -> Vec<String> {
    rustls::ALL_VERSIONS
        .iter()
        .map(|v| format!("{v:?}"))
        .collect()
}
