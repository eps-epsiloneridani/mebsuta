//! `mebsuta` command-line interface and process exit codes.
//!
//! Command surface (PLAN.md §8): `serve`, `check`, `cert show`, `cert check`,
//! `cert rotate`. Milestone 2 implements `serve` (TLS listener with per-vhost
//! stable self-signed identities), `check`, `--version`/`--help`, and the hidden
//! `--selftest` crypto spike. The `cert` subcommands arrive in a later milestone.
//!
//! Exit codes: 0 on success, 1 on any load/validation error.

use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "\
mebsuta — Gemini protocol server (one static Rust binary)

USAGE:
    mebsuta [serve] [--config PATH]
    mebsuta check --config PATH
    mebsuta --version | --help

COMMANDS:
    serve            Start the TLS server (TLS 1.2/1.3, per-vhost self-signed certs)
    check            Validate a configuration file and exit

OPTIONS:
    --config PATH    Path to config.toml (default /etc/mebsuta/config.toml)
    -V, --version    Print the crate version and exit
    -h, --help       Print this help and exit
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("mebsuta: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let mut i = 0;
    let mut command: Option<String> = None;
    let mut config_path: Option<String> = None;

    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--version" | "-V" => {
                let describe = mebsuta::version::git_describe();
                if describe.is_empty() {
                    println!("mebsuta {}", mebsuta::version::crate_version());
                } else {
                    println!("mebsuta {} ({describe})", mebsuta::version::crate_version());
                }
                return Ok(());
            }
            "--help" | "-h" => {
                print!("{USAGE}");
                return Ok(());
            }
            "--selftest" => return selftest(),
            "--config" => {
                i += 1;
                let value = args
                    .get(i)
                    .ok_or_else(|| "--config requires a path argument".to_string())?;
                config_path = Some(value.clone());
            }
            "serve" | "check" => command = Some(arg.to_string()),
            other => return Err(format!("unknown argument `{other}`\n\n{USAGE}")),
        }
        i += 1;
    }

    let default_config = "/etc/mebsuta/config.toml".to_string();

    match command.as_deref() {
        Some("check") => {
            let path = config_path.unwrap_or(default_config);
            check(&path)
        }
        Some("serve") | None => {
            let path = config_path.unwrap_or(default_config);
            serve(&path)
        }
        Some(_) => unreachable!("command variants are validated above"),
    }
}

fn check(path: &str) -> Result<(), String> {
    let path = Path::new(path);
    let config = mebsuta::config::Config::load(path).map_err(|e| e.to_string())?;
    let validated = config.validate().map_err(|errors| {
        let mut msg = format!(
            "{}: validation failed with {} error(s):",
            path.display(),
            errors.len()
        );
        for e in &errors {
            msg.push_str(&format!("\n  - {e}"));
        }
        msg
    })?;
    println!(
        "config OK: {} site(s); default site {:?}",
        validated.sites.len(),
        validated.server.default_site
    );
    Ok(())
}

/// Start the server: load and validate config, build per-vhost identities (which
/// fail startup loudly on corrupt certificates), bind every listen address, and
/// serve until SIGTERM/SIGINT (SIGHUP reloads).
fn serve(path: &str) -> Result<(), String> {
    let path = Path::new(path);
    let config = mebsuta::config::Config::load(path).map_err(|e| e.to_string())?;
    let validated = config
        .validate()
        .map_err(|errors| format!("{}: validation failed: {errors:?}", path.display()))?;

    let server = mebsuta::Server::bind(&validated, path).map_err(|e| e.to_string())?;

    // `Server::run` emits the structured startup event (listen addrs, sites,
    // workers, queue) and runs until SIGTERM/SIGINT (SIGHUP reloads).
    server.run().map_err(|e| e.to_string())
}

/// Hidden `--selftest`: prove the rustls/ring/rcgen stack compiles, links, and
/// runs inside the static binary. Generates a throwaway self-signed ECDSA
/// P-256 certificate in memory and reports its subject and SHA-256 fingerprint.
fn selftest() -> Result<(), String> {
    use mebsuta::tls::cert;
    let identity = cert::generate_self_signed("localhost").map_err(|e| e.to_string())?;
    println!("selftest: generated self-signed ECDSA P-256 certificate (in memory)");
    println!("subject: CN={}", identity.subject_cn);
    println!("sha256:  {}", identity.fingerprint);
    println!(
        "rustls:  {}",
        mebsuta::version::rustls_tls_versions().join(", ")
    );
    println!("selftest: OK");
    Ok(())
}
