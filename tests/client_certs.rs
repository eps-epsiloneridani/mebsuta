//! Client-certificate authorization and validity integration tests (PLAN.md
//! §3 rows 99–103): the full 60/61/62/20 matrix and protected-prefix scope,
//! run against the built binary with a rustls client that presents a real
//! (self-signed) client identity.

mod support;

use std::path::Path;

use time::{Duration, OffsetDateTime};

use support::{dns_name, free_port, handshake_with_client_cert, spawn_toml, temp_dir};

const HOST: &str = "example.com";

/// Build a config with one site whose `/private/` prefix is protected by the
/// given SHA-256 fingerprint allowlist (already `sha256:`-prefixed entries).
fn protected_config(state_dir: &Path, port: u16, docroot: &Path, allowlist: &[String]) -> String {
    let mut entries = String::new();
    for fp in allowlist {
        entries.push_str(&format!("  \"{fp}\",\n"));
    }
    format!(
        "[server]\nlisten = [\"127.0.0.1:{port}\"]\ndefault_site = \"{HOST}\"\nstate_dir = \"{}\"\n\n\
         [[sites]]\nhostname = \"{HOST}\"\ndocroot = \"{}\"\n\n\
         [[sites.protected]]\nprefix = \"/private/\"\nallowed_client_certificates = [\n{entries}]\n",
        state_dir.display(),
        docroot.display(),
    )
}

/// Spawn a server protecting `/private/` with a single approved fingerprint.
fn spawn_protected(allowlist: &[String]) -> (support::ServerHandle, std::path::PathBuf) {
    let state_dir = temp_dir("mebsuta_client_certs");
    let root = temp_dir("mebsuta_client_certs_root");
    std::fs::write(root.join("index.gmi"), "public\n").unwrap();
    std::fs::create_dir_all(root.join("private").join("deep")).unwrap();
    std::fs::write(root.join("private").join("index.gmi"), "secret\n").unwrap();
    std::fs::write(
        root.join("private").join("deep").join("index.gmi"),
        "deep\n",
    )
    .unwrap();

    let port = free_port();
    let cfg = protected_config(&state_dir, port, &root, allowlist);
    let srv = spawn_toml(&cfg, state_dir, port);
    (srv, root)
}

fn uri(port: u16, path: &str) -> String {
    format!("gemini://{HOST}:{port}{path}")
}

#[test]
fn client_cert_status_matrix() {
    // Approve one specific certificate, then prove every status class: absent
    // → 60, unapproved → 61, expired → 62, not-yet-valid → 62, approved → 20.
    let (approved_cert, approved_key) = support::client_identity();
    let approved_fp = support::fingerprint(approved_cert.as_ref());
    let (srv, _root) = spawn_protected(&[format!("sha256:{approved_fp}")]);

    // No certificate → 60 (P §Status 60).
    assert_eq!(
        support::get(srv.addr, HOST, "/private/"),
        b"60 Client certificate required\r\n"
    );

    // Valid but unapproved certificate → 61 (P §Status 61).
    let (other_cert, other_key) = support::client_identity();
    let mut tls = handshake_with_client_cert(dns_name(HOST), srv.addr, other_cert, other_key);
    assert_eq!(
        support::request(&mut tls, &uri(srv.addr.port(), "/private/")),
        b"61 Certificate not authorized\r\n"
    );

    // Expired certificate → 62 (distinguishable message).
    let now = OffsetDateTime::now_utc();
    let (expired_cert, expired_key) =
        support::client_identity_validity(now - Duration::days(2), now - Duration::days(1));
    let mut tls = handshake_with_client_cert(dns_name(HOST), srv.addr, expired_cert, expired_key);
    assert_eq!(
        support::request(&mut tls, &uri(srv.addr.port(), "/private/")),
        b"62 Certificate expired\r\n"
    );

    // Not-yet-valid certificate → 62 (distinguishable message).
    let (future_cert, future_key) =
        support::client_identity_validity(now + Duration::days(1), now + Duration::days(2));
    let mut tls = handshake_with_client_cert(dns_name(HOST), srv.addr, future_cert, future_key);
    assert_eq!(
        support::request(&mut tls, &uri(srv.addr.port(), "/private/")),
        b"62 Certificate not yet valid\r\n"
    );

    // Approved certificate → 20 (serves the protected content).
    let mut tls = handshake_with_client_cert(dns_name(HOST), srv.addr, approved_cert, approved_key);
    assert_eq!(
        support::request(&mut tls, &uri(srv.addr.port(), "/private/")),
        b"20 text/gemini; charset=utf-8\r\nsecret\n"
    );
}

#[test]
fn client_cert_prefix_scope() {
    // A protected prefix is segment-aware: the same certificate authorises
    // everything at or below `/private/`, while unrelated public paths stay
    // public and other protected subpaths still reject an unapproved cert.
    let (approved_cert, approved_key) = support::client_identity();
    let approved_fp = support::fingerprint(approved_cert.as_ref());
    let (srv, _root) = spawn_protected(&[format!("sha256:{approved_fp}")]);

    // Public path needs no certificate.
    assert_eq!(
        support::get(srv.addr, HOST, "/"),
        b"20 text/gemini; charset=utf-8\r\npublic\n"
    );

    // The approved certificate works at the prefix root and below it.
    let mut tls = handshake_with_client_cert(
        dns_name(HOST),
        srv.addr,
        approved_cert.clone(),
        approved_key.clone_key(),
    );
    assert_eq!(
        support::request(&mut tls, &uri(srv.addr.port(), "/private/deep/")),
        b"20 text/gemini; charset=utf-8\r\ndeep\n"
    );

    // An unapproved certificate is still refused below the prefix.
    let (other_cert, other_key) = support::client_identity();
    let mut tls = handshake_with_client_cert(dns_name(HOST), srv.addr, other_cert, other_key);
    assert_eq!(
        support::request(&mut tls, &uri(srv.addr.port(), "/private/deep/")),
        b"61 Certificate not authorized\r\n"
    );

    // The approved certificate is not required (or consulted) for public paths.
    let mut tls = handshake_with_client_cert(dns_name(HOST), srv.addr, approved_cert, approved_key);
    assert_eq!(
        support::request(&mut tls, &uri(srv.addr.port(), "/")),
        b"20 text/gemini; charset=utf-8\r\npublic\n"
    );
}
