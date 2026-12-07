//! Release/packaging checks (PLAN.md milestone 7, §11.4 "release acceptance").
//!
//! These assert that the files an operator or release builder depends on are
//! present and coherent, so a missing/regressed packaging artifact fails CI
//! rather than failing at release time. Paths are resolved relative to the
//! crate manifest dir (the repository root).

use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn systemd_unit_is_present_and_hardened() {
    let unit = std::fs::read_to_string(root().join("packaging/mebsuta.service"))
        .expect("packaging/mebsuta.service must exist");
    // The live-validated hardening surface (PLAN.md §9.1). Missing any of these
    // means a release is shipping a unit weaker than the deployed one.
    for directive in [
        "DynamicUser=yes",
        "StateDirectory=mebsuta",
        "ConfigurationDirectory=mebsuta",
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "MemoryDenyWriteExecute=yes",
        "SystemCallArchitectures=native",
    ] {
        assert!(
            unit.contains(directive),
            "unit must set {directive:?}:\n{unit}"
        );
    }
}

#[test]
fn example_config_is_valid_toml_and_parses() {
    let path = root().join("packaging/config.toml.example");
    // Load through the server's own loader (strict parse), then validate with
    // the same pipeline startup uses. Docroots are not stat'd at check time,
    // so the example's /srv/gemini need not exist on the build host.
    let config = mebsuta::Config::load(&path).expect("config example must load");
    let validated = config.validate().expect("config example must validate");
    assert_eq!(validated.sites.len(), 1, "example should define one site");
}

#[test]
fn release_script_is_present_and_executable() {
    let path = root().join("packaging/release.sh");
    assert!(path.exists(), "packaging/release.sh must exist");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_ne!(mode & 0o111, 0, "release.sh must be executable");
    }
}

#[test]
fn docs_are_present() {
    for rel in ["README.md", "docs/mebsuta.8", "AGENTS.md", "PLAN.md"] {
        assert!(
            root().join(rel).exists(),
            "required documentation file {rel:?} is missing"
        );
    }
}
