//! Build-time version stamping (PLAN.md milestone 7, §Version stamping).
//!
//! Embeds `git describe` output into the binary via the `MEBSUTA_GIT_DESCRIBE`
//! env var so `mebsuta --version` reports the exact revision it was built from.
//! Deliberately deterministic: only the git revision string is embedded — no
//! build timestamp, hostname, or absolute path — so a rebuild from the same
//! commit (clean tree, same tags) produces a byte-identical binary. Building
//! from the source tarball (no `.git`) leaves the stamp empty and `--version`
//! falls back to the crate version alone.

use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?;
    let s = s.trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn main() {
    // Re-run the build script when the git state changes so the stamp stays
    // fresh during development. (Cargo does not recurse into directories for
    // `rerun-if-changed`, so this is best-effort; release builds start from a
    // clean checkout and run this script unconditionally anyway.)
    println!("cargo:rerun-if-changed=.git/HEAD");
    println!("cargo:rerun-if-changed=.git/refs");
    println!("cargo:rerun-if-changed=.git/index");

    // `--always` falls back to the short hash for untagged commits; `--dirty`
    // appends `-dirty` so a release built from a non-clean tree is visibly
    // marked. An empty value means "not built from a git checkout".
    let describe = git(&["describe", "--tags", "--always", "--dirty"]).unwrap_or_default();
    println!("cargo:rustc-env=MEBSUTA_GIT_DESCRIBE={describe}");
}
