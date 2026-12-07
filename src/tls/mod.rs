//! TLS termination: ClientHello selection and per-site rustls configs.
//!
//! Public surface (PLAN.md §8):
//! - `TlsManager::new(&ValidatedConfig) -> Result<Self, TlsError>`
//! - `TlsManager::accept(TcpStream) -> Result<TlsSession, TlsError>`
//!
//! SNI selects the per-vhost certificate. P §Server Name Indication requires
//! client and server to support SNI and clients to send it for hostname URLs,
//! but does not define a server-side fallback for an absent or unknown name, so
//! the default-vhost policy below is a local design decision (PLAN.md §2.4, §5,
//! §7.1 step 2): unknown or absent SNI selects the default site's certificate so
//! a Gemini error can still be served.

use std::collections::HashMap;
use std::net::TcpStream;
use std::sync::Arc;

use rustls::server::danger::ClientCertVerifier;
use rustls::server::Acceptor;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use crate::config::ValidatedConfig;

use self::cert::{normalize_hostname, Fingerprint, ServerIdentity};

pub mod cert;
pub mod client;

/// A TLS configuration/accept error.
#[derive(Debug)]
pub struct TlsError(pub String);

impl std::fmt::Display for TlsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TlsError {}

impl From<cert::CertError> for TlsError {
    fn from(e: cert::CertError) -> Self {
        TlsError(e.to_string())
    }
}

/// A TLS session whose handshake has not yet been completed. The caller finishes
/// the handshake and then reads one request / writes one response.
pub struct TlsSession {
    pub tls: StreamOwned<ServerConnection, TcpStream>,
    /// The SNI server name the client sent, if any.
    pub sni: Option<String>,
    /// The normalized hostname whose certificate was selected.
    pub selected_host: String,
}

/// Manages per-site TLS configuration and SNI-based selection.
pub struct TlsManager {
    /// normalized hostname -> per-site rustls `ServerConfig`.
    by_host: HashMap<String, Arc<ServerConfig>>,
    /// The normalized default-site hostname (used for unknown/absent SNI).
    default_host: String,
    /// normalized hostname -> certificate fingerprint, for startup logging/tests.
    pub fingerprints: HashMap<String, Fingerprint>,
}

impl TlsManager {
    /// Build per-vhost identities and TLS configurations from a validated config.
    ///
    /// This is the point where a corrupt, unreadable, or mismatched certificate
    /// fails startup loudly: every site's identity is loaded (or generated and
    /// persisted) before the listener binds.
    pub fn new(config: &ValidatedConfig) -> Result<Self, TlsError> {
        // Install the process-default crypto provider (ring) so the client-cert
        // verifier can delegate proof-of-possession signature checks to it. A
        // `ServerConfig::builder()` call installs the default if unset.
        let _ = rustls::ServerConfig::builder();

        let mut by_host = HashMap::new();
        let mut fingerprints = HashMap::new();

        let client_verifier = if config.sites.iter().any(|s| !s.protected.is_empty()) {
            Some(Self::accept_any_client_verifier()?)
        } else {
            None
        };

        for site in &config.sites {
            let identity = match site.tls.mode.as_str() {
                "files" => {
                    let cert_path = site.tls.cert_path.as_ref().ok_or_else(|| {
                        TlsError(format!(
                            "site {:?} uses tls mode \"files\" but has no cert_path",
                            site.hostname
                        ))
                    })?;
                    let key_path = site.tls.key_path.as_ref().ok_or_else(|| {
                        TlsError(format!(
                            "site {:?} uses tls mode \"files\" but has no key_path",
                            site.hostname
                        ))
                    })?;
                    ServerIdentity::load_existing(&site.hostname, cert_path, key_path)?
                }
                _ => ServerIdentity::load_auto(&site.hostname, &config.server.state_dir)?,
            };

            let host = normalize_hostname(&site.hostname);
            // A site with protected prefixes requests an optional client
            // certificate (PLAN.md §4.4); every other site does not.
            let server_config = if site.protected.is_empty() {
                identity.to_server_config()?
            } else {
                identity.to_server_config_with_client_auth(
                    client_verifier.as_ref().cloned().ok_or_else(|| {
                        TlsError("client-cert verifier not built for a protected site".into())
                    })?,
                )?
            };
            fingerprints.insert(host.clone(), identity.fingerprint.clone());
            by_host.insert(host, server_config);
        }

        let default_host = normalize_hostname(&config.server.default_site);
        if !by_host.contains_key(&default_host) {
            return Err(TlsError(format!(
                "default site {:?} has no TLS configuration",
                config.server.default_site
            )));
        }

        Ok(TlsManager {
            by_host,
            default_host,
            fingerprints,
        })
    }

    /// Build the crate-private accept-any client-certificate verifier using the
    /// process-default crypto provider (installed above).
    fn accept_any_client_verifier() -> Result<Arc<dyn ClientCertVerifier>, TlsError> {
        let provider = rustls::crypto::CryptoProvider::get_default()
            .cloned()
            .ok_or_else(|| TlsError("no process-default crypto provider installed".into()))?;
        Ok(Arc::new(client::AcceptAnyClientVerifier::new(provider)))
    }

    /// Read the ClientHello from `stream` and select the per-vhost certificate by
    /// SNI, returning a session ready for handshake completion.
    ///
    /// SNI policy (see module docs): a present, known SNI selects that vhost's
    /// config; an unknown or absent SNI selects the default vhost's config.
    ///
    /// `deadline` bounds the whole ClientHello read (PLAN.md §5 whole-transaction
    /// deadline): the read timeout is refreshed to the remaining budget before
    /// each `read_tls`, so a peer dribbling the ClientHello cannot extend the
    /// handshake indefinitely.
    pub fn accept(
        &self,
        mut stream: TcpStream,
        deadline: std::time::Instant,
    ) -> Result<TlsSession, TlsError> {
        let mut acceptor = Acceptor::default();
        let accepted = loop {
            let remaining = deadline
                .checked_duration_since(std::time::Instant::now())
                .ok_or_else(|| TlsError("TLS handshake deadline exceeded".into()))?;
            let _ = stream.set_read_timeout(Some(remaining));
            match acceptor.read_tls(&mut stream) {
                Ok(0) => return Err(TlsError("connection closed before ClientHello".into())),
                Ok(_) => {}
                Err(e) => return Err(TlsError(format!("TLS read error: {e}"))),
            }
            match acceptor.accept() {
                Ok(Some(accepted)) => break accepted,
                Ok(None) => continue,
                Err((err, mut alert)) => {
                    let _ = alert.write_all(&mut stream);
                    return Err(TlsError(format!("TLS handshake rejected: {err}")));
                }
            }
        };

        let sni = accepted.client_hello().server_name().map(str::to_owned);
        let host = match sni.as_deref() {
            Some(name) => {
                let norm = normalize_hostname(name);
                if self.by_host.contains_key(&norm) {
                    norm
                } else {
                    self.default_host.clone()
                }
            }
            None => self.default_host.clone(),
        };

        let config = self
            .by_host
            .get(&host)
            .cloned()
            .ok_or_else(|| TlsError(format!("no TLS config for {host:?}")))?;

        let conn = accepted
            .into_connection(config)
            .map_err(|(err, _alert)| TlsError(format!("TLS handshake error: {err}")))?;

        Ok(TlsSession {
            tls: StreamOwned::new(conn, stream),
            sni,
            selected_host: host,
        })
    }
}
