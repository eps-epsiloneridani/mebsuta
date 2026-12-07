//! TLS integration tests: handshake against the running listener, TOFU
//! certificate stability across restart, SNI routing, and fail-loud startup on a
//! corrupt certificate. These run against the built binary (AGENTS.md) with a
//! test-only TOFU client (PLAN.md §11.2).

mod support;

use std::path::PathBuf;

use support::{dns_name, fingerprint, handshake, ip_name, request, temp_dir};

const DEFAULT: &str = "example.com";

/// Two empty docroots (one per site) so the server can start; the TLS tests
/// only assert certificate selection, not file serving.
fn docroots() -> (PathBuf, PathBuf) {
    (temp_dir("mebsuta_tls_a"), temp_dir("mebsuta_tls_b"))
}

/// Build a sites slice borrowing the two docroots.
fn sites<'a>(
    a: &'a std::path::Path,
    b: &'a std::path::Path,
) -> [(&'a str, &'a std::path::Path); 2] {
    [("example.com", a), ("other.example", b)]
}

/// The DER certificate the server persisted for `host` under `state_dir`, for
/// byte-for-byte comparison with what the server presented on the wire.
fn on_disk_cert_der(state_dir: &std::path::Path, host: &str) -> Vec<u8> {
    use rustls::pki_types::pem::PemObject;
    let pem = std::fs::read(state_dir.join("certs").join(host).join("cert.pem")).unwrap();
    rustls::pki_types::CertificateDer::from_pem_slice(&pem)
        .unwrap()
        .as_ref()
        .to_vec()
}

fn assert_tls12_or_13(version: rustls::ProtocolVersion) {
    assert!(
        version == rustls::ProtocolVersion::TLSv1_2 || version == rustls::ProtocolVersion::TLSv1_3,
        "unexpected negotiated version: {version:?}"
    );
}

#[test]
fn handshake_serves_vhost_cert_and_response() {
    let (a, b) = docroots();
    let sites = sites(&a, &b);
    let srv = support::ServerHandle::spawn(&sites, DEFAULT);

    let (hs, mut tls) = handshake(dns_name("example.com"), srv.addr);
    assert_tls12_or_13(hs.version);

    // The served certificate is byte-identical to example.com's persisted cert:
    // this asserts SPKI, subject CN, SAN, and fingerprint all match the vhost.
    let expected = on_disk_cert_der(&srv.state_dir, "example.com");
    assert_eq!(
        hs.cert_der, expected,
        "served cert must match the vhost cert"
    );

    // Complete the exchange: the default site's empty docroot serves 51.
    let response = request(&mut tls, &support::gemini_uri(srv.addr, "example.com", "/"));
    assert_eq!(
        response, b"51 Not found\r\n",
        "empty docroot response bytes"
    );
}

#[test]
fn tofu_restart_preserves_cert_fingerprint() {
    let state_dir = std::env::temp_dir().join(format!("mebsuta_tofu_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state_dir);
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let (a, b) = docroots();
    let sites = sites(&a, &b);

    let first = {
        let srv = support::ServerHandle::spawn_at(state_dir.clone(), port, &sites, DEFAULT);
        let (hs, _) = handshake(dns_name("example.com"), srv.addr);
        let fp = fingerprint(&hs.cert_der);
        // Kill the process but keep the state directory, so the restart reuses
        // the same persisted identity.
        srv.into_killed();
        fp
    };

    // Restart on the same state_dir.
    let second = {
        let srv = support::ServerHandle::spawn_at(state_dir.clone(), port, &sites, DEFAULT);
        let (hs, _) = handshake(dns_name("example.com"), srv.addr);
        fingerprint(&hs.cert_der)
    };

    assert_eq!(
        first, second,
        "certificate fingerprint must be stable across restart (TOFU contract)"
    );

    let _ = std::fs::remove_dir_all(&state_dir);
}

#[test]
fn sni_known_vhost_serves_its_cert() {
    let (a, b) = docroots();
    let sites = sites(&a, &b);
    let srv = support::ServerHandle::spawn(&sites, DEFAULT);
    let (hs, _) = handshake(dns_name("other.example"), srv.addr);
    assert_eq!(
        hs.cert_der,
        on_disk_cert_der(&srv.state_dir, "other.example"),
        "SNI other.example must serve other.example's cert"
    );
}

#[test]
fn sni_unknown_vhost_serves_default_cert() {
    let (a, b) = docroots();
    let sites = sites(&a, &b);
    let srv = support::ServerHandle::spawn(&sites, DEFAULT);
    let (hs, _) = handshake(dns_name("unknown.example"), srv.addr);
    assert_eq!(
        hs.cert_der,
        on_disk_cert_der(&srv.state_dir, "example.com"),
        "unknown SNI must fall back to the default vhost's cert"
    );
}

#[test]
fn no_sni_serves_default_cert() {
    let (a, b) = docroots();
    let sites = sites(&a, &b);
    let srv = support::ServerHandle::spawn(&sites, DEFAULT);
    let (hs, _) = handshake(ip_name(), srv.addr);
    assert_eq!(
        hs.cert_der,
        on_disk_cert_der(&srv.state_dir, "example.com"),
        "no SNI must fall back to the default vhost's cert"
    );
}

#[test]
fn corrupt_cert_fails_startup_loudly() {
    let state_dir: PathBuf =
        std::env::temp_dir().join(format!("mebsuta_corrupt_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&state_dir);

    // Pre-populate the auto-mode cert store with garbage.
    let cert_dir = state_dir.join("certs").join("example.com");
    std::fs::create_dir_all(&cert_dir).unwrap();
    std::fs::write(
        cert_dir.join("cert.pem"),
        b"-----BEGIN CERTIFICATE-----\n%%%not-valid-pem%%%\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    std::fs::write(cert_dir.join("key.pem"), b"[REDACTED PRIVATE KEY]\n").unwrap();

    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let (a, b) = docroots();
    let sites = sites(&a, &b);

    let out = support::serve_output(&state_dir, port, &sites, DEFAULT);
    assert!(
        !out.status.success(),
        "serve must exit nonzero on a corrupt certificate"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("certificate") || stderr.contains("cert"),
        "error should name the certificate problem; got: {stderr}"
    );

    let _ = std::fs::remove_dir_all(&state_dir);
}
