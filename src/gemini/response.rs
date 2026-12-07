//! Checked response statuses and header encoding (P §Responses).
//!
//! `Status` is the closed set of Gemini status codes; no `from_u16` path may
//! emit an undefined value. `Response` pairs a status with a validated, safe
//! meta string and an optional body. `encode_header` produces the canonical
//! `<STATUS><SPACE><META><CRLF>` byte sequence used for *every* response
//! (PLAN.md §2.1): mebsuta never emits an empty meta, never emits a header
//! without CRLF, and rejects BOM/CR/LF/control characters and meta over 1024
//! bytes (O §3.1) before a socket write.

use std::fmt;

/// The closed set of Gemini response status codes (P §Status codes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    /// 10 — input expected.
    Input = 10,
    /// 11 — sensitive input expected.
    SensitiveInput = 11,
    /// 20 — success.
    Success = 20,
    /// 30 — temporary redirect.
    RedirectTemporary = 30,
    /// 31 — permanent redirect.
    RedirectPermanent = 31,
    /// 40 — temporary failure.
    TemporaryFailure = 40,
    /// 41 — server unavailable.
    ServerUnavailable = 41,
    /// 42 — CGI error (codec-supported; not emitted).
    CgiError = 42,
    /// 43 — proxy error (codec-supported; not emitted).
    ProxyError = 43,
    /// 44 — slow down.
    SlowDown = 44,
    /// 50 — permanent failure.
    PermanentFailure = 50,
    /// 51 — not found.
    NotFound = 51,
    /// 52 — gone.
    Gone = 52,
    /// 53 — proxy request refused.
    ProxyRequestRefused = 53,
    /// 59 — bad request.
    BadRequest = 59,
    /// 60 — client certificate required.
    ClientCertificateRequired = 60,
    /// 61 — certificate not authorized.
    CertificateNotAuthorized = 61,
    /// 62 — certificate not valid.
    CertificateNotValid = 62,
}

impl Status {
    /// The two-digit numeric code as a `u8` (10–62).
    pub fn code(self) -> u8 {
        self as u8
    }
}

/// A response body. Only [`Status::Success`] may carry a file (P §Success);
/// every other status is [`Body::Empty`].
#[derive(Debug)]
pub enum Body {
    /// No body (all non-20 responses).
    Empty,
    /// A regular file to stream after the header, in bounded chunks.
    File { file: std::fs::File },
}

/// An error from meta validation or header construction.
#[derive(Debug, Clone)]
pub struct ResponseError(pub String);

impl fmt::Display for ResponseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ResponseError {}

/// A Gemini response: status, validated meta, optional body.
#[derive(Debug)]
pub struct Response {
    pub status: Status,
    pub meta: String,
    pub body: Body,
}

impl Response {
    /// 20 success with the given MIME-type meta (P §Success). The meta must be
    /// a `type/subtype` media type; the caller attaches the body separately.
    pub fn success(mime: impl Into<String>) -> Self {
        let meta = mime.into();
        debug_assert!(
            meta.contains('/'),
            "success meta must be a MIME type (type/subtype)"
        );
        Response {
            status: Status::Success,
            meta,
            body: Body::Empty,
        }
    }

    /// 30 (temporary) or 31 (permanent) redirect with a nonempty URI-reference
    /// target (P §Redirection).
    pub fn redirect(permanent: bool, target: impl Into<String>) -> Self {
        Response {
            status: if permanent {
                Status::RedirectPermanent
            } else {
                Status::RedirectTemporary
            },
            meta: target.into(),
            body: Body::Empty,
        }
    }

    /// 40 temporary failure (transient I/O etc.).
    pub fn temporary_failure() -> Self {
        Response {
            status: Status::TemporaryFailure,
            meta: "Temporary failure".to_string(),
            body: Body::Empty,
        }
    }

    /// 50 permanent failure (codec-supported; not normally emitted).
    pub fn permanent_failure() -> Self {
        Response {
            status: Status::PermanentFailure,
            meta: "Permanent failure".to_string(),
            body: Body::Empty,
        }
    }

    /// 51 not found (missing resource/index, disallowed file type).
    pub fn not_found() -> Self {
        Response {
            status: Status::NotFound,
            meta: "Not found".to_string(),
            body: Body::Empty,
        }
    }

    /// 52 gone (P §Status 52: the resource is no longer available and will not
    /// be available again; cf HTTP 410).
    pub fn gone() -> Self {
        Response {
            status: Status::Gone,
            meta: "Gone".to_string(),
            body: Body::Empty,
        }
    }

    /// 53 proxy request refused (P §Status 53: a request for a resource at a
    /// domain not served by this server; this server does not proxy).
    pub fn proxy_refused() -> Self {
        Response {
            status: Status::ProxyRequestRefused,
            meta: "Proxy request refused".to_string(),
            body: Body::Empty,
        }
    }

    /// 59 bad request (P §Status 59: a malformed request, or one that violates
    /// a constraint in the Requests section).
    pub fn bad_request() -> Self {
        Response {
            status: Status::BadRequest,
            meta: "Bad request".to_string(),
            body: Body::Empty,
        }
    }

    /// 41 server unavailable (P §Status 41: "The server is unavailable due to
    /// overload or maintenance"). Emitted for connections accepted during a
    /// graceful drain (PLAN.md §5, §3 row 96).
    pub fn server_unavailable() -> Self {
        Response {
            status: Status::ServerUnavailable,
            meta: "Server unavailable".to_string(),
            body: Body::Empty,
        }
    }

    /// 44 slow down (P §Status 44: "Rate limiting is in effect", i.e. the
    /// client is being rate-limited and should retry later; cf HTTP 429).
    /// Emitted by the per-IP token bucket (PLAN.md §5, §3 row 96).
    pub fn slow_down() -> Self {
        Response {
            status: Status::SlowDown,
            meta: "Slow down".to_string(),
            body: Body::Empty,
        }
    }

    /// 60 client certificate required (P §Client certificates: "The requested
    /// resource requires a client certificate to access. If the request was
    /// made without a certificate, it should be repeated with one."). The meta
    /// message is fixed and reveals no config paths or stored fingerprints
    /// (PLAN.md §3 row 103).
    pub fn client_certificate_required() -> Self {
        Response {
            status: Status::ClientCertificateRequired,
            meta: "Client certificate required".to_string(),
            body: Body::Empty,
        }
    }

    /// 61 certificate not authorized (P §Client certificates: "The supplied
    /// certificate was not authorised to access the requested resource."). The
    /// authorisation policy is milestone 5; this constructor exists so the
    /// status is representable and byte-exact today.
    pub fn certificate_not_authorized() -> Self {
        Response {
            status: Status::CertificateNotAuthorized,
            meta: "Certificate not authorized".to_string(),
            body: Body::Empty,
        }
    }

    /// 62 certificate not valid (P §Client certificates: "The supplied
    /// certificate was not valid" — expired, not yet valid, or otherwise
    /// request-detectably invalid). Validity classification is milestone 5.
    pub fn certificate_not_valid() -> Self {
        Response {
            status: Status::CertificateNotValid,
            meta: "Certificate not valid".to_string(),
            body: Body::Empty,
        }
    }

    /// 62 certificate expired (P §Client certificates). A distinguishable 62
    /// message per PLAN.md §3 row 103.
    pub fn certificate_expired() -> Self {
        Response {
            status: Status::CertificateNotValid,
            meta: "Certificate expired".to_string(),
            body: Body::Empty,
        }
    }

    /// 62 certificate not yet valid (P §Client certificates). A distinguishable
    /// 62 message per PLAN.md §3 row 103.
    pub fn certificate_not_yet_valid() -> Self {
        Response {
            status: Status::CertificateNotValid,
            meta: "Certificate not yet valid".to_string(),
            body: Body::Empty,
        }
    }

    /// 10/11 input expected with a validated nonempty prompt (P §Input).
    pub fn input(prompt: impl Into<String>, sensitive: bool) -> Self {
        Response {
            status: if sensitive {
                Status::SensitiveInput
            } else {
                Status::Input
            },
            meta: prompt.into(),
            body: Body::Empty,
        }
    }

    /// Attach a file body to a 20 response (returns `Err` on any other status).
    pub fn with_file(mut self, file: std::fs::File) -> Result<Self, ResponseError> {
        if self.status != Status::Success {
            return Err(ResponseError(
                "only a 20 success response may carry a body".to_string(),
            ));
        }
        self.body = Body::File { file };
        Ok(self)
    }

    /// Encode the response header as `<STATUS><SPACE><META><CRLF>` bytes.
    ///
    /// This is the single point where a meta string becomes wire bytes, and it
    /// validates before constructing: the meta must be nonempty, ≤1024 bytes,
    /// valid UTF-8 (guaranteed by `String`), free of BOM/CR/LF/control
    /// characters, and — for success — contain a `/` (a media type).
    pub fn encode_header(&self) -> Result<Vec<u8>, ResponseError> {
        validate_meta(self.status, &self.meta)?;

        let mut out = Vec::with_capacity(self.meta.len() + 5);
        out.extend_from_slice(format!("{:02}", self.status.code()).as_bytes());
        out.push(b' ');
        out.extend_from_slice(self.meta.as_bytes());
        out.push(b'\r');
        out.push(b'\n');
        Ok(out)
    }
}

/// Validate a meta string against the response-header rules.
///
/// * nonempty — mebsuta emits `SP meta` for every response (PLAN.md §2.1);
/// * ≤ 1024 bytes (O §3.1);
/// * no leading BOM, no CR/LF, no control characters (P §Responses);
/// * success meta must be a media type (`type/subtype`, P §Success).
fn validate_meta(status: Status, meta: &str) -> Result<(), ResponseError> {
    if meta.is_empty() {
        return Err(ResponseError("response meta must not be empty".to_string()));
    }
    if meta.len() > 1024 {
        return Err(ResponseError(format!(
            "response meta exceeds 1024 bytes ({} bytes)",
            meta.len()
        )));
    }
    if meta.starts_with('\u{feff}') {
        return Err(ResponseError(
            "response meta must not begin with a byte-order mark".to_string(),
        ));
    }
    for ch in meta.chars() {
        if ch == '\r' || ch == '\n' {
            return Err(ResponseError(
                "response meta must not contain CR or LF".to_string(),
            ));
        }
        if ch.is_control() {
            return Err(ResponseError(
                "response meta must not contain control characters".to_string(),
            ));
        }
    }
    if status == Status::Success && !meta.contains('/') {
        return Err(ResponseError(
            "success meta must be a media type (type/subtype)".to_string(),
        ));
    }
    // P §Redirection: redirect targets are URI-references and SHOULD NOT carry
    // a fragment (PLAN.md §3 row 93 forbids them). Directory-slash redirects
    // never include one; config validation already rejects them in redirect
    // rules, so this is a belt-and-suspenders codec check.
    if matches!(
        status,
        Status::RedirectTemporary | Status::RedirectPermanent
    ) && meta.contains('#')
    {
        return Err(ResponseError(
            "redirect meta must not contain a fragment".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_success_header_exactly() {
        let r = Response::success("text/gemini; charset=utf-8");
        assert_eq!(
            r.encode_header().unwrap(),
            b"20 text/gemini; charset=utf-8\r\n"
        );
    }

    #[test]
    fn encodes_not_found_header_exactly() {
        assert_eq!(
            Response::not_found().encode_header().unwrap(),
            b"51 Not found\r\n"
        );
    }

    #[test]
    fn encodes_gone_header_exactly() {
        assert_eq!(Response::gone().encode_header().unwrap(), b"52 Gone\r\n");
    }

    #[test]
    fn encodes_proxy_refused_header_exactly() {
        assert_eq!(
            Response::proxy_refused().encode_header().unwrap(),
            b"53 Proxy request refused\r\n"
        );
    }

    #[test]
    fn encodes_bad_request_header_exactly() {
        assert_eq!(
            Response::bad_request().encode_header().unwrap(),
            b"59 Bad request\r\n"
        );
    }

    #[test]
    fn encodes_redirect_header_exactly() {
        assert_eq!(
            Response::redirect(true, "/dir/").encode_header().unwrap(),
            b"31 /dir/\r\n"
        );
        assert_eq!(
            Response::redirect(false, "/dir/").encode_header().unwrap(),
            b"30 /dir/\r\n"
        );
    }

    #[test]
    fn encodes_rate_limit_and_cert_statuses_exactly() {
        assert_eq!(
            Response::slow_down().encode_header().unwrap(),
            b"44 Slow down\r\n"
        );
        assert_eq!(
            Response::client_certificate_required()
                .encode_header()
                .unwrap(),
            b"60 Client certificate required\r\n"
        );
        assert_eq!(
            Response::certificate_not_authorized()
                .encode_header()
                .unwrap(),
            b"61 Certificate not authorized\r\n"
        );
        assert_eq!(
            Response::certificate_not_valid().encode_header().unwrap(),
            b"62 Certificate not valid\r\n"
        );
    }

    #[test]
    fn encodes_input_prompt_exactly() {
        assert_eq!(
            Response::input("Enter your name", false)
                .encode_header()
                .unwrap(),
            b"10 Enter your name\r\n"
        );
        assert_eq!(
            Response::input("Enter your name", true)
                .encode_header()
                .unwrap(),
            b"11 Enter your name\r\n"
        );
    }

    #[test]
    fn encodes_unicode_input_prompt_exactly() {
        // P §Input: the prompt is a UTF-8 string sent verbatim in the meta. The
        // header is the two-digit status, SP, the UTF-8 prompt bytes, CRLF.
        assert_eq!(
            Response::input("パスワードを入力", false)
                .encode_header()
                .unwrap(),
            "10 パスワードを入力\r\n".as_bytes()
        );
    }

    #[test]
    fn rejects_empty_input_prompt() {
        // An empty prompt is rejected by the shared meta validation before a
        // socket write (mebsuta never emits `10 \r\n`).
        assert!(Response::input("", false).encode_header().is_err());
    }

    #[test]
    fn rejects_redirect_meta_with_fragment() {
        let r = Response::redirect(true, "/x#frag");
        assert!(r.encode_header().is_err());
    }

    #[test]
    fn rejects_empty_meta() {
        let r = Response {
            status: Status::NotFound,
            meta: String::new(),
            body: Body::Empty,
        };
        assert!(r.encode_header().is_err());
    }

    #[test]
    fn rejects_meta_over_1024_bytes() {
        let r = Response {
            status: Status::NotFound,
            meta: "x".repeat(1025),
            body: Body::Empty,
        };
        assert!(r.encode_header().is_err());
    }

    #[test]
    fn accepts_meta_exactly_1024_bytes() {
        let r = Response {
            status: Status::NotFound,
            meta: "x".repeat(1024),
            body: Body::Empty,
        };
        // 2 status digits + SP + 1024 meta bytes + CRLF = 1029.
        assert_eq!(r.encode_header().unwrap().len(), 1029);
    }

    #[test]
    fn rejects_meta_with_crlf() {
        for meta in ["a\rb", "a\nb", "a\r\nb"] {
            let r = Response {
                status: Status::NotFound,
                meta: meta.to_string(),
                body: Body::Empty,
            };
            assert!(
                r.encode_header().is_err(),
                "meta {meta:?} should be rejected"
            );
        }
    }

    #[test]
    fn rejects_meta_with_bom() {
        let r = Response {
            status: Status::NotFound,
            meta: "\u{feff}oops".to_string(),
            body: Body::Empty,
        };
        assert!(r.encode_header().is_err());
    }

    #[test]
    fn rejects_meta_with_control_characters() {
        for meta in ["a\u{0}b", "a\u{1f}b", "a\u{7f}b", "a\u{9}b"] {
            let r = Response {
                status: Status::NotFound,
                meta: meta.to_string(),
                body: Body::Empty,
            };
            assert!(
                r.encode_header().is_err(),
                "meta {meta:?} should be rejected"
            );
        }
    }

    #[test]
    fn success_meta_requires_media_type() {
        let r = Response {
            status: Status::Success,
            meta: "not-a-mime".to_string(),
            body: Body::Empty,
        };
        assert!(r.encode_header().is_err());
    }

    #[test]
    fn only_success_can_carry_a_file() {
        assert!(Response::not_found().with_file(temp_file()).is_err());
        assert!(Response::success("text/plain")
            .with_file(temp_file())
            .is_ok());
    }

    #[test]
    fn every_defined_status_encodes() {
        // All 18 statuses must encode to a valid two-digit header (no undefined
        // status, no panic, no empty meta).
        let cases: &[(Status, String)] = &[
            (Status::Input, "prompt".into()),
            (Status::SensitiveInput, "prompt".into()),
            (Status::Success, "text/plain".into()),
            (Status::RedirectTemporary, "/x".into()),
            (Status::RedirectPermanent, "/x".into()),
            (Status::TemporaryFailure, "temporary".into()),
            (Status::ServerUnavailable, "unavailable".into()),
            (Status::CgiError, "cgi".into()),
            (Status::ProxyError, "proxy".into()),
            (Status::SlowDown, "slow".into()),
            (Status::PermanentFailure, "permanent".into()),
            (Status::NotFound, "not found".into()),
            (Status::Gone, "gone".into()),
            (Status::ProxyRequestRefused, "refused".into()),
            (Status::BadRequest, "bad".into()),
            (Status::ClientCertificateRequired, "required".into()),
            (Status::CertificateNotAuthorized, "unauthorized".into()),
            (Status::CertificateNotValid, "invalid".into()),
        ];
        for (status, meta) in cases {
            let r = Response {
                status: *status,
                meta: meta.clone(),
                body: Body::Empty,
            };
            let bytes = r.encode_header().unwrap();
            assert!(bytes.ends_with(b"\r\n"));
            assert_eq!(&bytes[0..2], format!("{:02}", status.code()).as_bytes());
            assert_eq!(bytes[2], b' ');
        }
    }

    fn temp_file() -> std::fs::File {
        let path = std::env::temp_dir().join(format!("mebsuta_resp_{}.tmp", std::process::id()));
        std::fs::File::create(path).unwrap()
    }
}
