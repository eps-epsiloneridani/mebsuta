//! CLI smoke tests, run against the built binary (AGENTS.md: integration tests
//! run against the built binary, not mocks).

use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_mebsuta"))
}

fn write_temp(name: &str, contents: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("mebsuta_cli_{}_{name}", std::process::id()));
    std::fs::write(&path, contents).unwrap();
    path
}

#[test]
fn version_flag_prints_crate_version() {
    let out = bin().arg("--version").output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("mebsuta "), "got: {stdout:?}");
    assert!(
        stdout.contains(env!("CARGO_PKG_VERSION")),
        "got: {stdout:?}"
    );
}

#[test]
fn help_flag_lists_commands() {
    let out = bin().arg("--help").output().unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("--version"));
    assert!(stdout.contains("check"));
}

#[test]
fn check_accepts_minimal_config() {
    let path = write_temp(
        "valid.toml",
        "[server]\ndefault_site = \"example.com\"\n\n[[sites]]\nhostname = \"example.com\"\ndocroot = \"/srv/gemini/example.com\"\n",
    );
    let out = bin()
        .arg("check")
        .arg("--config")
        .arg(&path)
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("config OK"));
}

#[test]
fn check_rejects_unknown_field() {
    let path = write_temp(
        "unknown.toml",
        "[server]\ndefault_site = \"example.com\"\nbogus = true\n\n[[sites]]\nhostname = \"example.com\"\ndocroot = \"/srv\"\n",
    );
    let out = bin()
        .arg("check")
        .arg("--config")
        .arg(&path)
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(!out.status.success());
}

#[test]
fn check_rejects_missing_default_site() {
    let path = write_temp(
        "missing.toml",
        "[server]\n\n[[sites]]\nhostname = \"example.com\"\ndocroot = \"/srv\"\n",
    );
    let out = bin()
        .arg("check")
        .arg("--config")
        .arg(&path)
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("default_site"));
}

#[test]
fn serve_with_missing_config_exits_nonzero() {
    // Milestone 2: `serve` loads a config and fails fast (nonzero) when none
    // exists, rather than the milestone-1 "binds nothing" placeholder.
    let missing =
        std::env::temp_dir().join(format!("mebsuta_cli_missing_{}.toml", std::process::id()));
    let _ = std::fs::remove_file(&missing);
    let out = bin()
        .arg("serve")
        .arg("--config")
        .arg(&missing)
        .output()
        .unwrap();
    assert!(!out.status.success());
}

#[test]
fn selftest_generates_cert_and_reports_fingerprint() {
    let out = bin().arg("--selftest").output().unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("subject: CN=localhost"), "got: {stdout:?}");
    assert!(stdout.contains("sha256:  "), "got: {stdout:?}");
    assert!(stdout.contains("selftest: OK"), "got: {stdout:?}");
}
