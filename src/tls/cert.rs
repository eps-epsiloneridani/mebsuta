//! Server certificate generation, fingerprinting, and the on-disk identity store.
//!
//! Public surface (PLAN.md §8):
//! - `ServerIdentity::load_auto(site, state_dir)` — auto-mode load-or-generate
//! - `ServerIdentity::load_existing(hostname, cert_path, key_path)` — files-mode load
//! - `generate_self_signed(hostname)` — in-memory generation (used by `--selftest`)
//! - `fingerprint_sha256(&CertificateDer) -> Fingerprint` — DER fingerprint
//!
//! Stability is the server half of the Gemini TOFU contract (P §TLS Server
//! certificate validation: a client pins the first certificate's fingerprint and
//! warns if it changes before expiry). Generated identities are written once and
//! reused on every subsequent start; a changed certificate is an operator action,
//! never automatic.

use std::path::{Path, PathBuf};

use rcgen::{CertificateParams, DnType, Ia5String, IsCa, KeyPair, SanType};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use time::{Duration, OffsetDateTime};

/// A SHA-256 fingerprint of a DER-encoded certificate, as lowercase hex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint(pub String);

impl std::fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// An error from certificate loading or generation.
#[derive(Debug)]
pub struct CertError(String);

impl std::fmt::Display for CertError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "certificate error: {}", self.0)
    }
}

impl std::error::Error for CertError {}

impl From<rcgen::Error> for CertError {
    fn from(e: rcgen::Error) -> Self {
        CertError(e.to_string())
    }
}

/// A freshly generated self-signed identity, held in memory only (`--selftest`).
pub struct SelfSignedIdentity {
    /// DER-encoded X.509 certificate.
    pub cert_der: Vec<u8>,
    /// Subject common name as encoded in the certificate.
    pub subject_cn: String,
    /// SHA-256 fingerprint of the DER certificate.
    pub fingerprint: Fingerprint,
}

/// A persisted or generated per-vhost server identity: certificate, private key,
/// subject CN, and fingerprint. The private key is held as PKCS#8 DER.
#[derive(Debug)]
pub struct ServerIdentity {
    /// DER-encoded X.509 certificate.
    pub cert_der: CertificateDer<'static>,
    /// DER-encoded private key (any rustls-supported encoding: PKCS#1/SEC1/PKCS#8).
    pub key_der: PrivateKeyDer<'static>,
    /// Subject common name (the configured hostname).
    pub subject_cn: String,
    /// SHA-256 fingerprint of the DER certificate.
    pub fingerprint: Fingerprint,
}

impl ServerIdentity {
    /// Auto mode: load the identity for `hostname` from `state_dir`, generating
    /// and persisting it on first run. Reuses the persisted identity on every
    /// later start (TOFU stability; a changed cert is never automatic).
    pub fn load_auto(hostname: &str, state_dir: &Path) -> Result<Self, CertError> {
        let (cert_path, key_path) = auto_paths(hostname, state_dir);
        match (cert_path.exists(), key_path.exists()) {
            (true, true) => Self::load_existing(hostname, &cert_path, &key_path),
            (false, false) => Self::generate_and_persist(hostname, &cert_path, &key_path),
            _ => Err(CertError(format!(
                "incomplete certificate state for {hostname:?}: exactly one of {} / {} exists; \
                 remove both to regenerate, or restore the missing file",
                cert_path.display(),
                key_path.display()
            ))),
        }
    }

    /// Files mode: load an operator-supplied cert/key pair, failing loudly on any
    /// unreadable, corrupt, mismatched, or insecurely-permissioned material.
    pub fn load_existing(
        hostname: &str,
        cert_path: &Path,
        key_path: &Path,
    ) -> Result<Self, CertError> {
        use std::os::unix::fs::MetadataExt;

        // Private keys must not be group- or world-readable (PLAN.md §4.3: 0600).
        let key_meta = std::fs::metadata(key_path)
            .map_err(|e| CertError(format!("cannot stat key {}: {e}", key_path.display())))?;
        let mode = key_meta.mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(CertError(format!(
                "key {} has mode {mode:03o}; expected 0600 (no group/other access)",
                key_path.display()
            )));
        }

        let cert_pem = std::fs::read(cert_path)
            .map_err(|e| CertError(format!("cannot read cert {}: {e}", cert_path.display())))?;
        let key_pem = std::fs::read(key_path)
            .map_err(|e| CertError(format!("cannot read key {}: {e}", key_path.display())))?;

        let cert_der = CertificateDer::from_pem_slice(&cert_pem)
            .map_err(|e| CertError(format!("cannot parse cert {}: {e}", cert_path.display())))?;
        let key_der = PrivateKeyDer::from_pem_slice(&key_pem)
            .map_err(|e| CertError(format!("cannot parse key {}: {e}", key_path.display())))?;

        // Fail loud on a cert that does not parse as X.509 or whose public key
        // does not match the private key: rustls validates both in
        // `with_single_cert`. A throwaway config is built here purely to check.
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der.clone_key())
            .map_err(|e| {
                CertError(format!(
                    "invalid certificate/key pair for {hostname:?}: {e}"
                ))
            })?;

        Ok(ServerIdentity {
            fingerprint: fingerprint_sha256(cert_der.as_ref()),
            subject_cn: hostname.to_string(),
            cert_der,
            key_der,
        })
    }

    /// Generate a self-signed ECDSA P-256 identity and persist it atomically.
    ///
    /// The private key is PKCS#8 PEM mode 0600 in a mode-0700 directory; the
    /// certificate is mode 0644. Writes go through a temporary file in the same
    /// directory, fsync, then atomic rename, so an interrupted write can never
    /// destroy a previous identity (PLAN.md §4.3).
    pub fn generate_and_persist(
        hostname: &str,
        cert_path: &Path,
        key_path: &Path,
    ) -> Result<Self, CertError> {
        let (cert, key_pair) = generate_cert(hostname)?;

        let cert_pem = cert.pem();
        let key_pem = key_pair.serialize_pem();

        atomic_write(key_path, key_pem.as_bytes(), 0o600)
            .map_err(|e| CertError(format!("cannot write key {}: {e}", key_path.display())))?;
        atomic_write(cert_path, cert_pem.as_bytes(), 0o644)
            .map_err(|e| CertError(format!("cannot write cert {}: {e}", cert_path.display())))?;

        Ok(ServerIdentity {
            cert_der: cert.der().clone(),
            key_der: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der())),
            subject_cn: hostname.to_string(),
            fingerprint: fingerprint_sha256(cert.der().as_ref()),
        })
    }

    /// Build a rustls `ServerConfig` serving this identity with no client auth.
    ///
    /// Uses rustls's process-default crypto provider. Only the `ring` feature is
    /// enabled (AGENTS.md: no aws-lc-rs), so the provider is ring, and the safe
    /// default protocol versions are TLS 1.3 + 1.2.
    pub fn to_server_config(&self) -> Result<std::sync::Arc<rustls::ServerConfig>, CertError> {
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![self.cert_der.clone()], self.key_der.clone_key())
            .map_err(|e| CertError(format!("invalid certificate/key pair: {e}")))?;
        Ok(std::sync::Arc::new(config))
    }

    /// Build a rustls `ServerConfig` serving this identity with an *optional*
    /// client-certificate request (for sites with protected prefixes, PLAN.md
    /// §4.4). The verifier accepts any end-entity identity while preserving
    /// proof-of-possession checks; authorisation is a request-layer concern.
    pub fn to_server_config_with_client_auth(
        &self,
        verifier: std::sync::Arc<dyn rustls::server::danger::ClientCertVerifier>,
    ) -> Result<std::sync::Arc<rustls::ServerConfig>, CertError> {
        let config = rustls::ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![self.cert_der.clone()], self.key_der.clone_key())
            .map_err(|e| CertError(format!("invalid certificate/key pair: {e}")))?;
        Ok(std::sync::Arc::new(config))
    }
}

/// The auto-mode certificate/key paths for a hostname under `state_dir`.
pub fn auto_paths(hostname: &str, state_dir: &Path) -> (PathBuf, PathBuf) {
    let dir = state_dir.join("certs").join(normalize_hostname(hostname));
    (dir.join("cert.pem"), dir.join("key.pem"))
}

/// Normalize a hostname for the certificate store directory name and TLS
/// lookups: lowercase ASCII and strip a trailing root dot. Full IDNA/A-label
/// normalisation is out of scope (PLAN.md §6.3); config validation normalises
/// hostnames before they reach the TLS layer.
pub fn normalize_hostname(hostname: &str) -> String {
    hostname.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Generate a throwaway self-signed ECDSA P-256 certificate for `hostname`.
///
/// The private key is dropped when this function returns; only the certificate
/// DER, subject, and fingerprint are retained (used by `--selftest`).
pub fn generate_self_signed(hostname: &str) -> Result<SelfSignedIdentity, CertError> {
    let (cert, _key_pair) = generate_cert(hostname)?;

    let der = cert.der().as_ref().to_vec();
    let fingerprint = fingerprint_sha256(&der);
    let subject_cn = match cert.params().distinguished_name.get(&DnType::CommonName) {
        Some(rcgen::DnValue::Utf8String(s)) => s.clone(),
        _ => hostname.to_string(),
    };

    Ok(SelfSignedIdentity {
        cert_der: der,
        subject_cn,
        fingerprint,
    })
}

/// Generate a self-signed ECDSA P-256 certificate plus its key pair.
///
/// Subject CN = `hostname`, SAN = the DNS name, 30-year validity beginning five
/// minutes before now (clock-skew tolerance). The signature algorithm is fixed
/// by the P-256 key pair (`PKCS_ECDSA_P256_SHA256`), not a params field.
fn generate_cert(hostname: &str) -> Result<(rcgen::Certificate, KeyPair), CertError> {
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, hostname);
    params.is_ca = IsCa::NoCa;

    let dns = Ia5String::try_from(hostname)
        .map_err(|e| CertError(format!("invalid DNS name {hostname:?}: {e:?}")))?;
    params.subject_alt_names.push(SanType::DnsName(dns));

    // 30-year validity per the milestone-2 brief (PLAN.md §4.3 names 10 years;
    // the brief's 30 years is recorded as a deviation in PLAN.md §12).
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::minutes(5);
    params.not_after = now + Duration::days(365 * 30);

    let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let cert = params.self_signed(&key_pair)?;

    Ok((cert, key_pair))
}

/// Compute the SHA-256 fingerprint of a DER-encoded certificate.
///
/// Hashing is delegated to `ring` (no hand-rolled digest); only the lowercase
/// hex serialisation is local.
pub fn fingerprint_sha256(der: &[u8]) -> Fingerprint {
    let digest = ring::digest::digest(&ring::digest::SHA256, der);
    Fingerprint(hex_encode(digest.as_ref()))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Write `contents` to `path` atomically: temp file in the same directory,
/// fsync, rename, directory fsync. The parent directory is created mode 0700.
fn atomic_write(path: &Path, contents: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("path has no parent directory"))?;
    std::fs::create_dir_all(dir)?;
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));

    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    let tmp = dir.join(format!(".{file_name}.tmp.{}", std::process::id()));

    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)?;
    f.write_all(contents)?;
    f.sync_all()?;
    drop(f);

    std::fs::rename(&tmp, path)?;

    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mebsuta_cert_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn generated_key_is_0600_and_cert_is_0644() {
        use std::os::unix::fs::MetadataExt;
        let dir = tmpdir("modes");
        let (cert, key) = auto_paths("example.com", &dir);
        let id = ServerIdentity::generate_and_persist("example.com", &cert, &key).unwrap();

        assert_eq!(std::fs::metadata(&key).unwrap().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(&cert).unwrap().mode() & 0o777, 0o644);
        assert_eq!(id.subject_cn, "example.com");
        assert_eq!(id.fingerprint.to_string().len(), 64);
    }

    #[test]
    fn reload_preserves_fingerprint_and_der() {
        let dir = tmpdir("stable");
        let (cert, key) = auto_paths("example.com", &dir);
        let first = ServerIdentity::generate_and_persist("example.com", &cert, &key).unwrap();
        let second = ServerIdentity::load_existing("example.com", &cert, &key).unwrap();
        assert_eq!(first.fingerprint, second.fingerprint);
        assert_eq!(first.cert_der.as_ref(), second.cert_der.as_ref());
        // Files are not rewritten by a load (TOFU: no silent regeneration).
        let third = ServerIdentity::load_auto("example.com", &dir).unwrap();
        assert_eq!(first.fingerprint, third.fingerprint);
    }

    #[test]
    fn load_auto_generates_then_reuses() {
        let dir = tmpdir("auto");
        let first = ServerIdentity::load_auto("example.com", &dir).unwrap();
        let second = ServerIdentity::load_auto("example.com", &dir).unwrap();
        assert_eq!(first.fingerprint, second.fingerprint);
        let (cert, key) = auto_paths("example.com", &dir);
        assert!(cert.exists() && key.exists());
    }

    #[test]
    fn load_rejects_corrupt_cert() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmpdir("corrupt");
        let (cert, key) = auto_paths("example.com", &dir);
        std::fs::create_dir_all(cert.parent().unwrap()).unwrap();
        std::fs::write(
            &cert,
            b"-----BEGIN CERTIFICATE-----\nnot-base64!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        std::fs::write(
            &key,
            b"-----BEGIN PRIVATE KEY-----\nnot-base64!\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        // Keep the key 0600 so we exercise the *certificate* parse failure, not
        // the (separately tested) permission rejection.
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        let err = ServerIdentity::load_existing("example.com", &cert, &key).unwrap_err();
        assert!(err.to_string().contains("parse"), "got: {err}");
    }

    #[test]
    fn load_rejects_world_readable_key() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmpdir("worldread");
        let (cert, key) = auto_paths("example.com", &dir);
        ServerIdentity::generate_and_persist("example.com", &cert, &key).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = ServerIdentity::load_existing("example.com", &cert, &key).unwrap_err();
        assert!(err.to_string().contains("0600"), "got: {err}");
    }

    #[test]
    fn load_rejects_mismatched_key() {
        let dir = tmpdir("mismatch");
        let (cert_a, key_a) = auto_paths("example.com", &dir);
        ServerIdentity::generate_and_persist("example.com", &cert_a, &key_a).unwrap();
        // Generate a *different* key for the same cert.
        let (_cert_b, key_b) = generate_cert("other.example").unwrap();
        atomic_write(&key_a, key_b.serialize_pem().as_bytes(), 0o600).unwrap();
        let err = ServerIdentity::load_existing("example.com", &cert_a, &key_a).unwrap_err();
        assert!(err.to_string().contains("invalid"), "got: {err}");
    }

    #[test]
    fn load_auto_rejects_incomplete_state() {
        let dir = tmpdir("partial");
        let (cert, _key) = auto_paths("example.com", &dir);
        std::fs::create_dir_all(cert.parent().unwrap()).unwrap();
        std::fs::write(&cert, b"whatever").unwrap();
        let err = ServerIdentity::load_auto("example.com", &dir).unwrap_err();
        assert!(err.to_string().contains("incomplete"), "got: {err}");
    }
}
