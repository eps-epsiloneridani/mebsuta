//! Isolated optional-self-signed client-certificate verifier and X.509 status.
//!
//! Public surface (PLAN.md §8):
//! - `ClientIdentity::inspect(peer_der, now) -> Result<ClientIdentity, CertInvalid>`
//!
//! The custom rustls `ClientCertVerifier` remains crate-private and is the only
//! `dangerous()` configuration in the project (PLAN.md §4.4). It accepts any
//! end-entity client identity — including self-signed certificates — rather
//! than requiring WebPKI roots, while still delegating TLS 1.2/1.3 handshake
//! signature verification to the process crypto provider so proof of
//! possession is preserved (PLAN.md §4.4). Request-layer X.509 validity
//! classification (62) and SHA-256 allowlist authorisation (61) are performed
//! here and in the router; this module classifies a *presented, TLS-complete*
//! certificate as valid or not (P §Status 62).
//!
//! This module is deliberately narrow, documented per accepted/rejected
//! condition, and receives dedicated review and tests.

use std::sync::Arc;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, Error, SignatureScheme};

use time::OffsetDateTime;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;

use crate::tls::cert::Fingerprint;

/// A parsed peer client-certificate identity (for 60/61/62 evaluation).
#[derive(Debug, Clone)]
pub struct ClientIdentity {
    /// DER-encoded end-entity certificate.
    pub der: Vec<u8>,
    /// SHA-256 fingerprint of the DER certificate (lowercase hex).
    pub fingerprint: Fingerprint,
}

impl ClientIdentity {
    /// Build an identity from the peer's end-entity DER. Pure and infallible:
    /// presence plus the SHA-256 fingerprint are the only properties derived.
    pub fn from_der(der: &[u8]) -> Self {
        ClientIdentity {
            der: der.to_vec(),
            fingerprint: crate::tls::cert::fingerprint_sha256(der),
        }
    }

    /// Inspect a peer end-entity DER at `now`, classifying X.509 validity.
    ///
    /// A certificate that parses at the request layer but whose `notBefore`/
    /// `notAfter` window does not contain `now` is invalid (P §Status 62); a
    /// temporally valid certificate yields the identity for allowlist
    /// authorisation (61 or 20). A DER that cannot be parsed as X.509 maps to
    /// [`CertInvalid::Malformed`] — the documented fallback for the rare case
    /// where a certificate completes the TLS handshake but fails request-layer
    /// X.509 parsing (PLAN.md §2.6).
    pub fn inspect(der: &[u8], now: OffsetDateTime) -> Result<ClientIdentity, CertInvalid> {
        let (_, cert) = X509Certificate::from_der(der).map_err(|_| CertInvalid::Malformed)?;
        let validity = cert.validity();
        let not_before = validity.not_before.to_datetime();
        let not_after = validity.not_after.to_datetime();
        if now < not_before {
            return Err(CertInvalid::NotYetValid);
        }
        if now > not_after {
            return Err(CertInvalid::Expired);
        }
        Ok(ClientIdentity::from_der(der))
    }
}

/// Why a presented client certificate is not valid (P §Status 62).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertInvalid {
    /// `notBefore` is after `now`.
    NotYetValid,
    /// `notAfter` is before `now`.
    Expired,
    /// The DER could not be parsed as X.509 at the request layer.
    Malformed,
}

/// The client-certificate result for a connection: absent (60), invalid (62),
/// or temporally valid and subject to allowlist authorisation (61 or 20).
#[derive(Debug, Clone)]
pub enum ClientCert {
    /// No client certificate was presented (P §Status 60).
    Absent,
    /// A certificate was presented but is not valid (P §Status 62).
    Invalid(CertInvalid),
    /// A temporally valid certificate (proceed to allowlist, 61 or 20).
    Valid(ClientIdentity),
}

/// A client-certificate verifier that accepts any end-entity identity while
/// still verifying TLS handshake signatures (proof of possession).
#[derive(Debug)]
pub struct AcceptAnyClientVerifier {
    provider: Arc<CryptoProvider>,
}

impl AcceptAnyClientVerifier {
    /// Build the verifier around the process-default crypto provider (ring, per
    /// AGENTS.md — only the `ring` feature is enabled). `TlsManager` installs
    /// the default provider before calling this.
    pub fn new(provider: Arc<CryptoProvider>) -> Self {
        AcceptAnyClientVerifier { provider }
    }
}

impl ClientCertVerifier for AcceptAnyClientVerifier {
    /// Offer to accept a client certificate (optional: a missing certificate is
    /// surfaced as 60 at the request layer, not as a handshake failure).
    fn offer_client_auth(&self) -> bool {
        true
    }

    /// Optional client auth: a client that sends no certificate still completes
    /// the handshake, and the protected-path handler returns 60.
    fn client_auth_mandatory(&self) -> bool {
        false
    }

    /// No WebPKI roots are sent (Gemini client certs are TOFU-pinned by the
    /// operator, not signed by a public CA).
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    /// Accept any end-entity certificate. rustls has already parsed the DER; a
    /// certificate that fails TLS-level parsing never reaches this method
    /// (documented PLAN.md §2.6 boundary — 62 is impossible then). Request-layer
    /// X.509 validity is [`ClientIdentity::inspect`]'s job, not this verifier's.
    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        Ok(ClientCertVerified::assertion())
    }

    /// Delegate TLS 1.2 CertificateVerify signature checking to the provider:
    /// this is the proof-of-possession check that must NOT be skipped even
    /// though the certificate chain is not WebPKI-validated.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    /// Delegate TLS 1.3 CertificateVerify signature checking to the provider
    /// (proof of possession).
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::Duration;

    /// Generate a self-signed client cert with the given validity window and
    /// return its DER (validity is the only property these tests need).
    fn cert_with_validity(not_before: OffsetDateTime, not_after: OffsetDateTime) -> Vec<u8> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::default();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "inspect-test");
        params.is_ca = rcgen::IsCa::NoCa;
        params.not_before = not_before;
        params.not_after = not_after;
        params
            .self_signed(&key)
            .unwrap()
            .der()
            .clone()
            .as_ref()
            .to_vec()
    }

    #[test]
    fn inspect_accepts_temporally_valid_cert() {
        let now = OffsetDateTime::now_utc();
        let der = cert_with_validity(now - Duration::days(1), now + Duration::days(1));
        let id = ClientIdentity::inspect(&der, now).unwrap();
        assert_eq!(id.fingerprint.to_string().len(), 64);
    }

    #[test]
    fn inspect_rejects_expired_cert() {
        let now = OffsetDateTime::now_utc();
        let der = cert_with_validity(now - Duration::days(2), now - Duration::days(1));
        assert_eq!(
            ClientIdentity::inspect(&der, now).unwrap_err(),
            CertInvalid::Expired
        );
    }

    #[test]
    fn inspect_rejects_not_yet_valid_cert() {
        let now = OffsetDateTime::now_utc();
        let der = cert_with_validity(now + Duration::days(1), now + Duration::days(2));
        assert_eq!(
            ClientIdentity::inspect(&der, now).unwrap_err(),
            CertInvalid::NotYetValid
        );
    }

    #[test]
    fn inspect_rejects_garbage_der() {
        let now = OffsetDateTime::now_utc();
        assert_eq!(
            ClientIdentity::inspect(b"not-a-certificate", now).unwrap_err(),
            CertInvalid::Malformed
        );
    }
}
