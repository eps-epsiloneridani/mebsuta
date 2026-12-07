//! Shared integration-test helpers: spawn the built `mebsuta` binary on an
//! ephemeral port and drive it with a rustls client that uses a test-only TOFU
//! certificate verifier (PLAN.md §11.2). The shipped server never uses this
//! verifier; it exists only so tests can complete a handshake with a self-signed
//! certificate and capture what the server presented.

#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};

/// A spawned `mebsuta serve` process.
pub struct ServerHandle {
    child: Child,
    pub addr: SocketAddr,
    pub state_dir: PathBuf,
    pub config_path: PathBuf,
}

impl ServerHandle {
    /// Spawn on a fresh ephemeral port and state directory.
    pub fn spawn(sites: &[(&str, &Path)], default: &str) -> ServerHandle {
        let state_dir = unique_dir("mebsuta_tls");
        let port = free_port();
        Self::spawn_at(state_dir, port, sites, default)
    }

    /// Spawn on a *fixed* state directory and port (used by the TOFU-restart test).
    pub fn spawn_at(
        state_dir: PathBuf,
        port: u16,
        sites: &[(&str, &Path)],
        default: &str,
    ) -> ServerHandle {
        let config = config_toml(sites, default, &state_dir, port);
        spawn_toml(&config, state_dir, port)
    }
}

/// Spawn a server from a raw TOML config string (already containing the listen
/// address/port and state_dir), on a fixed state directory and port.
pub fn spawn_toml(config: &str, state_dir: PathBuf, port: u16) -> ServerHandle {
    let config_path = state_dir.join("config.toml");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::write(&config_path, config).unwrap();

    let stderr_file = state_dir.join("stderr.log");
    let stderr = std::fs::File::create(&stderr_file).unwrap();
    let stdout_file = state_dir.join("stdout.log");
    let stdout = std::fs::File::create(&stdout_file).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_mebsuta"))
        .arg("serve")
        .arg("--config")
        .arg(&config_path)
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .expect("spawn mebsuta serve");

    let mut handle = ServerHandle {
        child,
        addr: SocketAddr::from(([127, 0, 0, 1], port)),
        state_dir,
        config_path,
    };
    handle.wait_ready();
    handle
}

impl ServerHandle {
    /// Poll until the listener accepts a TCP connection or the child exits.
    fn wait_ready(&mut self) {
        for _ in 0..200 {
            if TcpStream::connect(self.addr).is_ok() {
                return;
            }
            if let Ok(Some(status)) = self.child.try_wait() {
                let log = self.state_dir.join("stderr.log");
                let err = std::fs::read_to_string(&log).unwrap_or_default();
                panic!("mebsuta serve exited early ({status}): {err}");
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        panic!("mebsuta serve did not become ready at {}", self.addr);
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.state_dir);
    }
}

impl ServerHandle {
    /// Kill the child and return the state directory *without* deleting it, so a
    /// subsequent `spawn_at` on the same directory reuses the persisted
    /// identities (the TOFU-restart test). `Drop` then becomes a no-op.
    pub fn into_killed(mut self) -> PathBuf {
        let _ = self.child.kill();
        let _ = self.child.wait();
        std::mem::take(&mut self.state_dir)
    }

    /// The child process id (for sending signals in reload tests).
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Send a signal to the child (e.g. `libc::SIGHUP` for reload).
    pub fn signal(&self, sig: libc::c_int) {
        unsafe {
            libc::kill(self.child.id() as libc::pid_t, sig);
        }
    }

    /// The server's structured JSON stdout log, for asserting log format and
    /// redaction (PLAN.md §10).
    pub fn read_stdout(&self) -> String {
        std::fs::read_to_string(self.state_dir.join("stdout.log")).unwrap_or_default()
    }
}

/// Run `mebsuta serve` to completion and return its output — for the corrupt-cert
/// fail-loud test, where startup must exit nonzero without binding.
pub fn serve_output(state_dir: &Path, port: u16, sites: &[(&str, &Path)], default: &str) -> Output {
    let config_path = state_dir.join("config.toml");
    std::fs::create_dir_all(state_dir).unwrap();
    std::fs::write(&config_path, config_toml(sites, default, state_dir, port)).unwrap();
    Command::new(env!("CARGO_BIN_EXE_mebsuta"))
        .arg("serve")
        .arg("--config")
        .arg(&config_path)
        .output()
        .expect("run mebsuta serve")
}

/// A capturing, accept-anything server-certificate verifier (test-only TOFU).
#[derive(Debug)]
struct CapturingVerifier {
    captured: Arc<Mutex<Option<Vec<u8>>>>,
}

impl ServerCertVerifier for CapturingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        *self.captured.lock().unwrap() = Some(end_entity.as_ref().to_vec());
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
        ]
    }
}

/// The result of a completed TLS handshake against the running server.
pub struct Handshake {
    pub version: rustls::ProtocolVersion,
    pub cert_der: Vec<u8>,
}

/// Connect, complete a TLS handshake, and return the negotiated version and the
/// DER certificate the server presented. `server_name` controls the SNI: a
/// [`ServerName::DnsName`] sends SNI, an [`ServerName::IpAddress`] sends none
/// (P §Server Name Indication: clients SHOULD omit SNI for IP literals).
pub fn handshake(
    server_name: ServerName<'static>,
    addr: SocketAddr,
) -> (Handshake, StreamOwned<ClientConnection, TcpStream>) {
    let captured: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    let verifier = CapturingVerifier {
        captured: Arc::clone(&captured),
    };
    let config = Arc::new(
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth(),
    );
    let conn = ClientConnection::new(config, server_name).expect("build client connection");
    let stream = TcpStream::connect(addr).expect("connect to server");
    let mut tls = StreamOwned::new(conn, stream);

    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .expect("complete handshake");
    }

    let version = tls.conn.protocol_version().expect("negotiated version");
    let cert_der = captured
        .lock()
        .unwrap()
        .clone()
        .expect("verifier captured the server certificate");

    (Handshake { version, cert_der }, tls)
}

/// Generate a self-signed ECDSA P-256 client certificate + private key for
/// tests that exercise the client-certificate path (protected routes).
pub fn client_identity() -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let now = time::OffsetDateTime::now_utc();
    client_identity_validity(now - time::Duration::days(1), now + time::Duration::days(1))
}

/// Generate a self-signed ECDSA P-256 client certificate with an explicit
/// validity window, for the 61/62 (authorized/expired/not-yet-valid) matrix.
pub fn client_identity_validity(
    not_before: time::OffsetDateTime,
    not_after: time::OffsetDateTime,
) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .expect("generate client key pair");
    let mut params = rcgen::CertificateParams::default();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "test-client");
    params.is_ca = rcgen::IsCa::NoCa;
    params.not_before = not_before;
    params.not_after = not_after;
    let cert = params.self_signed(&key).expect("self-sign client cert");
    let cert_der = cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    (cert_der, key_der)
}

/// Connect and complete a TLS handshake, presenting a client certificate. Used
/// to exercise the optional client-auth path on protected routes. Returns the
/// negotiated TLS session.
pub fn handshake_with_client_cert(
    server_name: ServerName<'static>,
    addr: SocketAddr,
    cert_der: CertificateDer<'static>,
    key_der: PrivateKeyDer<'static>,
) -> StreamOwned<ClientConnection, TcpStream> {
    let captured: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    let verifier = CapturingVerifier {
        captured: Arc::clone(&captured),
    };
    let config = Arc::new(
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_client_auth_cert(vec![cert_der], key_der)
            .expect("build client config with client cert"),
    );
    let conn = ClientConnection::new(config, server_name).expect("build client connection");
    let stream = TcpStream::connect(addr).expect("connect to server");
    let mut tls = StreamOwned::new(conn, stream);
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .expect("complete handshake with client cert");
    }
    tls
}

/// Send a request and read the full response until close_notify/EOF.
pub fn request(tls: &mut StreamOwned<ClientConnection, TcpStream>, uri: &str) -> Vec<u8> {
    tls.write_all(format!("{uri}\r\n").as_bytes()).unwrap();
    tls.flush().unwrap();
    read_to_eof(tls)
}

/// Send a request and read the full response, additionally reporting whether the
/// connection closed *cleanly* — i.e. the server sent TLS `close_notify` before
/// closing (rustls returns `Ok(0)` on the final read) rather than truncating the
/// TCP connection (which rustls surfaces as `UnexpectedEof`). Used to pin
/// P §Closing connections / PLAN.md §3 row 86.
pub fn request_with_close(
    tls: &mut StreamOwned<ClientConnection, TcpStream>,
    uri: &str,
) -> (Vec<u8>, bool) {
    tls.write_all(format!("{uri}\r\n").as_bytes()).unwrap();
    tls.flush().unwrap();
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut clean = false;
    loop {
        match tls.read(&mut tmp) {
            Ok(0) => {
                clean = true;
                break;
            }
            Ok(n) => out.extend_from_slice(&tmp[..n]),
            Err(e) => {
                assert_eq!(
                    e.kind(),
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected TLS read error: {e}"
                );
                break;
            }
        }
    }
    (out, clean)
}

/// Send arbitrary raw bytes (the caller supplies any line terminator) and read
/// the full response. Used for oversize / bad-framing negative tests.
pub fn send_raw(tls: &mut StreamOwned<ClientConnection, TcpStream>, bytes: &[u8]) -> Vec<u8> {
    tls.write_all(bytes).unwrap();
    tls.flush().unwrap();
    read_to_eof(tls)
}

fn read_to_eof(tls: &mut StreamOwned<ClientConnection, TcpStream>) -> Vec<u8> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match tls.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&tmp[..n]),
            Err(_) => break,
        }
    }
    out
}

/// A DNS-name [`ServerName`] (sends SNI).
pub fn dns_name(name: &str) -> ServerName<'static> {
    ServerName::try_from(name.to_string()).expect("valid DNS server name")
}

/// An IP [`ServerName`] (rustls sends no SNI for it).
pub fn ip_name() -> ServerName<'static> {
    ServerName::from(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
}

/// The SHA-256 fingerprint of a DER certificate, using the library's ring-backed
/// hasher (no hand-rolled digest in tests either).
pub fn fingerprint(der: &[u8]) -> String {
    mebsuta::tls::cert::fingerprint_sha256(der).to_string()
}

/// A full Gemini URI against `addr` for the given host/path (port included).
pub fn gemini_uri(addr: SocketAddr, host: &str, path: &str) -> String {
    format!("gemini://{host}:{}{path}", addr.port())
}

/// Connect (SNI = `host`) and request `path`, returning the raw response bytes.
pub fn get(addr: SocketAddr, host: &str, path: &str) -> Vec<u8> {
    let (_, mut tls) = handshake(dns_name(host), addr);
    request(&mut tls, &gemini_uri(addr, host, path))
}

/// Create a fresh temporary directory under the system temp dir.
pub fn temp_dir(label: &str) -> PathBuf {
    unique_dir(label)
}

fn config_toml(sites: &[(&str, &Path)], default: &str, state_dir: &Path, port: u16) -> String {
    let mut out = format!(
        "[server]\nlisten = [\"127.0.0.1:{port}\"]\ndefault_site = \"{default}\"\nstate_dir = \"{}\"\n\n",
        state_dir.display()
    );
    for (host, docroot) in sites {
        out.push_str(&format!(
            "[[sites]]\nhostname = \"{host}\"\ndocroot = \"{}\"\n\n",
            docroot.display()
        ));
    }
    out
}

/// A process-wide port allocator: returns a unique port per test thread without
/// the `bind("127.0.0.1:0")`-then-release TOCTOU race, where a just-released
/// ephemeral port could be reallocated to a concurrent test thread and cause a
/// bind collision in the server (a "Connection refused" flake). The base keeps
/// clear of the Linux ephemeral range and common services; the atomic counter
/// guarantees intra-process uniqueness (cargo runs one test binary at a time,
/// so there is no cross-binary contention).
static NEXT_PORT: AtomicU16 = AtomicU16::new(0);

pub fn free_port() -> u16 {
    const BASE: u16 = 20000;
    const RANGE: u16 = 10000;
    BASE + NEXT_PORT.fetch_add(1, Ordering::Relaxed) % RANGE
}

fn unique_dir(label: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("{label}_{}_{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}
