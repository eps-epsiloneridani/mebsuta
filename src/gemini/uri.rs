//! Absolute-URI parsing, authority checks, path normalisation, safe segments.
//!
//! The parser is byte-exact and hostile-input-first (PLAN.md §7.2). It retains
//! the raw bytes, rejects userinfo/fragments/BOM/non-ASCII, requires the
//! `gemini` scheme and a served port, runs the RFC 3986 literal dot-segment
//! state machine on the *raw* path (rejecting traversal above the URI root
//! rather than clamping), then percent-decodes each segment exactly once and
//! rejects decoded separators, control characters, and dot segments.
//!
//! Hand-rolled rather than built on the `url` crate: the `url` crate treats
//! `gemini` as a non-special scheme and therefore neither lowercases nor
//! normalises the host, and the plan's own algorithm (§7.2 steps 2–5) operates
//! on the raw path before any library normalisation. See PLAN.md §12.

use crate::gemini::{Response, Status};

/// A parsed, normalised Gemini absolute request URI.
#[derive(Debug, Clone)]
pub struct RequestUri {
    /// The original raw URI bytes (before CRLF), retained for byte-exact work.
    pub raw: Vec<u8>,
    /// Normalised host (lowercase ASCII, no trailing dot).
    pub host: String,
    /// Effective port (1965 when absent).
    pub port: u16,
    /// Percent-decoded, dot-segment-removed, validated path segments.
    pub segments: Vec<String>,
    /// Whether the raw path ended in `/` (or was empty, which maps to `/`).
    pub trailing_slash: bool,
    /// Raw query string (undecoded), distinguishing `None` from `Some("")`.
    pub query: Option<String>,
}

impl RequestUri {
    /// The normalised path with its trailing slash, e.g. `/`, `/foo`, `/foo/`.
    /// Used for gone-path matching and (percent-encoded) for slash redirects.
    pub fn normalized_path(&self) -> String {
        format_normalized_path(&self.segments, self.trailing_slash)
    }

    /// Parse a raw request URI (already CRLF-stripped and size-bounded) into a
    /// normalised [`RequestUri`]. `local_port` is the listener's bound port;
    /// an effective port that differs from it is a proxy request (53).
    pub fn parse(raw: &[u8], local_port: u16) -> Result<RequestUri, UriError> {
        if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
            return Err(UriError::BadRequest(
                "request must not begin with a byte-order mark",
            ));
        }
        if raw.iter().any(|&b| b >= 0x80) {
            return Err(UriError::BadRequest("request URI must be ASCII"));
        }
        // Printable ASCII only: no raw space, CR, LF, or other control bytes
        // (RFC 3986; a space or control character must be percent-encoded).
        if raw.iter().any(|&b| b < 0x21 || b == 0x7F) {
            return Err(UriError::BadRequest(
                "request URI contains a space or control character",
            ));
        }
        if raw.contains(&b'#') {
            return Err(UriError::BadRequest(
                "request URI must not contain a fragment",
            ));
        }

        // Scheme: everything before the first `://`.
        let scheme_end = raw
            .windows(3)
            .position(|w| w == b"://")
            .ok_or(UriError::BadRequest("request is not an absolute URI"))?;
        let scheme = &raw[..scheme_end];
        if !valid_scheme(scheme) {
            return Err(UriError::BadRequest("invalid URI scheme"));
        }
        if !scheme.eq_ignore_ascii_case(b"gemini") {
            return Err(UriError::ProxyRefused(
                "request is not for the gemini scheme",
            ));
        }

        let rest = &raw[scheme_end + 3..];

        // Authority: up to the first `/` or `?`.
        let auth_end = rest
            .iter()
            .position(|&b| b == b'/' || b == b'?')
            .unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        let tail = &rest[auth_end..];

        if authority.contains(&b'@') {
            return Err(UriError::BadRequest("userinfo is not allowed"));
        }

        let (host, port) = parse_authority(authority)?;
        let effective_port = port.unwrap_or(1965);
        if effective_port != local_port {
            return Err(UriError::ProxyRefused(
                "request is for a port not served by this connection",
            ));
        }

        let (raw_path, query) = split_query(tail)?;
        let (segments, trailing_slash) = normalize_raw_path(raw_path)?;

        Ok(RequestUri {
            raw: raw.to_vec(),
            host,
            port: effective_port,
            segments,
            trailing_slash,
            query,
        })
    }

    /// A 53 or 59 response for the corresponding [`UriError`].
    pub fn error_response(err: &UriError) -> Response {
        match err {
            UriError::BadRequest(_) => Response::bad_request(),
            UriError::ProxyRefused(_) => Response::proxy_refused(),
        }
    }
}

/// A URI parse error, mapped to a response status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UriError {
    /// Malformed request (P §Status 59).
    BadRequest(&'static str),
    /// Unserved scheme/authority/port (P §Status 53).
    ProxyRefused(&'static str),
}

impl UriError {
    /// The response status this error maps to.
    pub fn status(&self) -> Status {
        match self {
            UriError::BadRequest(_) => Status::BadRequest,
            UriError::ProxyRefused(_) => Status::ProxyRequestRefused,
        }
    }
}

fn valid_scheme(scheme: &[u8]) -> bool {
    if scheme.is_empty() {
        return false;
    }
    if !scheme[0].is_ascii_alphabetic() {
        return false;
    }
    scheme[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
}

/// Split `authority` into a normalised host and optional port.
fn parse_authority(authority: &[u8]) -> Result<(String, Option<u16>), UriError> {
    if authority.is_empty() {
        return Err(UriError::BadRequest("request has no authority/host"));
    }

    let (host_bytes, port_bytes): (&[u8], Option<&[u8]>) = if authority[0] == b'[' {
        // IPv6 literal: [..]:port
        let close = authority
            .iter()
            .position(|&b| b == b']')
            .ok_or(UriError::BadRequest("unterminated IPv6 literal"))?;
        let host = &authority[1..close];
        let rest = &authority[close + 1..];
        if rest.is_empty() {
            (host, None)
        } else if rest[0] == b':' {
            (host, Some(&rest[1..]))
        } else {
            return Err(UriError::BadRequest("malformed authority"));
        }
    } else if let Some(pos) = authority.iter().rposition(|&b| b == b':') {
        // A port is a trailing colon followed only by ASCII digits.
        let port_part = &authority[pos + 1..];
        if port_part.is_empty() || !port_part.iter().all(|b| b.is_ascii_digit()) {
            return Err(UriError::BadRequest("malformed authority"));
        }
        (&authority[..pos], Some(port_part))
    } else {
        (authority, None)
    };

    if host_bytes.is_empty() {
        return Err(UriError::BadRequest("request has no host"));
    }

    let host =
        std::str::from_utf8(host_bytes).map_err(|_| UriError::BadRequest("host is not ASCII"))?;
    let port = match port_bytes {
        Some(p) => {
            let s = std::str::from_utf8(p).map_err(|_| UriError::BadRequest("invalid port"))?;
            Some(
                s.parse::<u16>()
                    .map_err(|_| UriError::BadRequest("invalid port"))?,
            )
        }
        None => None,
    };

    Ok((normalize_host(host), port))
}

/// Normalise a hostname for authority comparison: strip trailing dots and
/// lowercase ASCII. Full IDNA/A-label normalisation is milestone 4.
pub fn normalize_host(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// Split the post-authority tail into a raw path and raw query.
fn split_query(tail: &[u8]) -> Result<(&[u8], Option<String>), UriError> {
    if tail.is_empty() {
        return Ok((b"", None));
    }
    if tail[0] == b'?' {
        let q = String::from_utf8(tail[1..].to_vec())
            .map_err(|_| UriError::BadRequest("query is not ASCII"))?;
        return Ok((b"", Some(q)));
    }
    match tail.iter().position(|&b| b == b'?') {
        Some(pos) => {
            let q = String::from_utf8(tail[pos + 1..].to_vec())
                .map_err(|_| UriError::BadRequest("query is not ASCII"))?;
            Ok((&tail[..pos], Some(q)))
        }
        None => Ok((tail, None)),
    }
}

/// Format decoded segments plus a trailing-slash flag into a normalised path
/// string (`/`, `/foo`, `/foo/`). Shared by [`RequestUri::normalized_path`] and
/// gone-path normalisation in the static-file handler.
pub fn format_normalized_path(segments: &[String], trailing_slash: bool) -> String {
    let mut s = String::from("/");
    s.push_str(&segments.join("/"));
    if trailing_slash && !segments.is_empty() {
        s.push('/');
    }
    s
}

/// Normalise a raw path (already stripped of query, may be empty for `/`):
/// remove literal dot segments (rejecting `..` above root) and percent-decode
/// each remaining segment exactly once.
pub fn normalize_raw_path(raw_path: &[u8]) -> Result<(Vec<String>, bool), UriError> {
    // An empty path is equivalent to `/` (P §Overview item 3).
    let raw_path: &[u8] = if raw_path.is_empty() { b"/" } else { raw_path };
    let trailing_slash = raw_path.ends_with(b"/");

    let mut literal: Vec<&[u8]> = Vec::new();
    for seg in raw_path.split(|&b| b == b'/') {
        if seg.is_empty() {
            continue;
        }
        if seg == b"." {
            continue;
        }
        if seg == b".." {
            if literal.pop().is_none() {
                return Err(UriError::BadRequest(
                    "dot-segment traverses above the URI root",
                ));
            }
            continue;
        }
        literal.push(seg);
    }

    let mut segments = Vec::with_capacity(literal.len());
    for seg in literal {
        segments.push(decode_segment(seg)?);
    }
    Ok((segments, trailing_slash))
}

/// Percent-decode one raw path segment exactly once, rejecting invalid `%`
/// triplets, non-UTF-8 output, control characters, separators, and dot segments.
fn decode_segment(seg: &[u8]) -> Result<String, UriError> {
    let mut out = Vec::with_capacity(seg.len());
    let mut i = 0;
    while i < seg.len() {
        if seg[i] == b'%' {
            if i + 2 >= seg.len() {
                return Err(UriError::BadRequest("truncated percent-encoding"));
            }
            let hi = hex(seg[i + 1]).ok_or(UriError::BadRequest("invalid percent-encoding"))?;
            let lo = hex(seg[i + 2]).ok_or(UriError::BadRequest("invalid percent-encoding"))?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(seg[i]);
            i += 1;
        }
    }

    let s = String::from_utf8(out).map_err(|_| UriError::BadRequest("path is not valid UTF-8"))?;
    for ch in s.chars() {
        if ch.is_control() || ch == '/' || ch == '\\' {
            return Err(UriError::BadRequest(
                "decoded path segment contains a forbidden character",
            ));
        }
    }
    if s == "." || s == ".." {
        return Err(UriError::BadRequest("encoded dot segment"));
    }
    Ok(s)
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Percent-encode a segment's bytes for redirect targets: escape everything not
/// in the RFC 3986 "unreserved" set (`A-Z a-z 0-9 - . _ ~`).
pub fn percent_encode_segment(seg: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(seg.len());
    for &b in seg.as_bytes() {
        let unreserved =
            b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_' || b == b'~';
        if unreserved {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

/// Build a path-absolute reference from decoded segments, percent-encoding each
/// one. Used for the 31 directory-slash redirect target.
pub fn encode_segments(segments: &[String]) -> String {
    let mut s = String::from("/");
    let mut first = true;
    for seg in segments {
        if !first {
            s.push('/');
        }
        s.push_str(&percent_encode_segment(seg));
        first = false;
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const PORT: u16 = 1965;

    fn parse(raw: &str) -> Result<RequestUri, UriError> {
        RequestUri::parse(raw.as_bytes(), PORT)
    }

    fn bad(raw: &str) -> UriError {
        parse(raw).unwrap_err()
    }

    #[test]
    fn parses_basic_uri() {
        let u = parse("gemini://example.com/foo/bar.gmi").unwrap();
        assert_eq!(u.host, "example.com");
        assert_eq!(u.port, 1965);
        assert_eq!(u.segments, vec!["foo", "bar.gmi"]);
        assert!(!u.trailing_slash);
        assert_eq!(u.query, None);
    }

    #[test]
    fn empty_path_is_root() {
        let u = parse("gemini://example.com").unwrap();
        assert!(u.segments.is_empty());
        assert!(u.trailing_slash);
        assert_eq!(u.normalized_path(), "/");
    }

    #[test]
    fn slash_path_is_root() {
        let u = parse("gemini://example.com/").unwrap();
        assert!(u.segments.is_empty());
        assert!(u.trailing_slash);
    }

    #[test]
    fn normalizes_host_case_and_trailing_dot() {
        assert_eq!(
            parse("gemini://EXAMPLE.com./x").unwrap().host,
            "example.com"
        );
    }

    #[test]
    fn defaults_port_and_accepts_explicit_port() {
        assert_eq!(parse("gemini://example.com/x").unwrap().port, 1965);
        assert_eq!(parse("gemini://example.com:1965/x").unwrap().port, 1965);
    }

    #[test]
    fn wrong_port_is_proxy_refused() {
        assert_eq!(
            parse("gemini://example.com:9999/x").unwrap_err().status(),
            Status::ProxyRequestRefused
        );
    }

    #[test]
    fn non_gemini_scheme_is_proxy_refused() {
        assert_eq!(
            parse("http://example.com/x").unwrap_err().status(),
            Status::ProxyRequestRefused
        );
    }

    #[test]
    fn uppercase_gemini_scheme_is_accepted() {
        assert!(parse("GEMINI://example.com/x").is_ok());
    }

    #[test]
    fn removes_dot_segments() {
        let u = parse("gemini://example.com/a/../b.gmi").unwrap();
        assert_eq!(u.segments, vec!["b.gmi"]);
        let u = parse("gemini://example.com/a/./b.gmi").unwrap();
        assert_eq!(u.segments, vec!["a", "b.gmi"]);
    }

    #[test]
    fn rejects_parent_traversal() {
        assert_eq!(
            bad("gemini://example.com/../secret").status(),
            Status::BadRequest
        );
        assert_eq!(
            bad("gemini://example.com/../../secret").status(),
            Status::BadRequest
        );
    }

    #[test]
    fn rejects_encoded_traversal() {
        assert_eq!(
            bad("gemini://example.com/%2e%2e/secret").status(),
            Status::BadRequest
        );
        assert_eq!(
            bad("gemini://example.com/%2E%2E/secret").status(),
            Status::BadRequest
        );
        assert_eq!(
            bad("gemini://example.com/..%2fsecret").status(),
            Status::BadRequest
        );
        assert_eq!(
            bad("gemini://example.com/..%2Fsecret").status(),
            Status::BadRequest
        );
    }

    #[test]
    fn rejects_encoded_separators() {
        assert_eq!(
            bad("gemini://example.com/a%2fb").status(),
            Status::BadRequest
        );
        assert_eq!(
            bad("gemini://example.com/a%2Fb").status(),
            Status::BadRequest
        );
        assert_eq!(
            bad("gemini://example.com/a%5cb").status(),
            Status::BadRequest
        );
    }

    #[test]
    fn rejects_encoded_nul_and_controls() {
        assert_eq!(
            bad("gemini://example.com/a%00b").status(),
            Status::BadRequest
        );
        assert_eq!(
            bad("gemini://example.com/a%0ab").status(),
            Status::BadRequest
        );
    }

    #[test]
    fn plus_is_literal_not_space() {
        let u = parse("gemini://example.com/a+b.gmi").unwrap();
        assert_eq!(u.segments, vec!["a+b.gmi"]);
    }

    #[test]
    fn decodes_space() {
        let u = parse("gemini://example.com/a%20b.gmi").unwrap();
        assert_eq!(u.segments, vec!["a b.gmi"]);
    }

    #[test]
    fn decodes_utf8_segment() {
        let u = parse("gemini://example.com/caf%C3%A9.gmi").unwrap();
        assert_eq!(u.segments, vec!["café.gmi"]);
    }

    #[test]
    fn rejects_invalid_percent_encoding() {
        assert_eq!(
            bad("gemini://example.com/a%2g").status(),
            Status::BadRequest
        );
        assert_eq!(bad("gemini://example.com/a%2").status(), Status::BadRequest);
        assert_eq!(bad("gemini://example.com/a%").status(), Status::BadRequest);
    }

    #[test]
    fn rejects_double_encoded_slash_becomes_literal() {
        // `%252f` decodes once to `%2f` (a literal "%2f"), which is a valid name.
        let u = parse("gemini://example.com/a%252fb").unwrap();
        assert_eq!(u.segments, vec!["a%2fb"]);
    }

    #[test]
    fn rejects_userinfo() {
        assert_eq!(
            bad("gemini://user@example.com/x").status(),
            Status::BadRequest
        );
        assert_eq!(bad("gemini://@example.com/x").status(), Status::BadRequest);
    }

    #[test]
    fn rejects_fragment() {
        assert_eq!(
            bad("gemini://example.com/x#frag").status(),
            Status::BadRequest
        );
        assert_eq!(bad("gemini://example.com/x#").status(), Status::BadRequest);
    }

    #[test]
    fn preserves_query() {
        let u = parse("gemini://example.com/search?hello").unwrap();
        assert_eq!(u.query.as_deref(), Some("hello"));
        assert_eq!(u.segments, vec!["search"]);
    }

    #[test]
    fn preserves_empty_query() {
        let u = parse("gemini://example.com/search?").unwrap();
        assert_eq!(u.query.as_deref(), Some(""));
    }

    #[test]
    fn rejects_missing_scheme() {
        assert_eq!(bad("example.com/x").status(), Status::BadRequest);
        assert_eq!(bad("/just/a/path").status(), Status::BadRequest);
    }

    #[test]
    fn rejects_missing_host() {
        assert_eq!(bad("gemini:///x").status(), Status::BadRequest);
    }

    #[test]
    fn rejects_non_ascii_bytes() {
        assert_eq!(
            bad("gemini://ex\u{ff}ample.com/x").status(),
            Status::BadRequest
        );
    }

    #[test]
    fn rejects_bom() {
        let mut raw = b"\xEF\xBB\xBFgemini://example.com/".to_vec();
        assert_eq!(
            RequestUri::parse(&raw, PORT).unwrap_err().status(),
            Status::BadRequest
        );
        raw.drain(..3);
        assert!(RequestUri::parse(&raw, PORT).is_ok());
    }

    #[test]
    fn ipv6_literal_authority() {
        let u = parse("gemini://[::1]:1965/x").unwrap();
        assert_eq!(u.host, "::1");
        assert_eq!(u.port, 1965);
    }

    #[test]
    fn ipv4_literal_authority() {
        // An IPv4 literal host is accepted as a host string (routing to a
        // literal-IP default site is a config concern; the parser must not
        // reject it). No reverse DNS is performed.
        let u = parse("gemini://127.0.0.1/x").unwrap();
        assert_eq!(u.host, "127.0.0.1");
        assert_eq!(u.port, 1965);
        assert_eq!(u.segments, vec!["x"]);
    }

    #[test]
    fn trailing_slash_detection() {
        assert!(parse("gemini://example.com/dir/").unwrap().trailing_slash);
        assert!(!parse("gemini://example.com/dir").unwrap().trailing_slash);
    }

    #[test]
    fn percent_encode_round_trip() {
        // Percent-encode escapes everything not "unreserved"; decoding the
        // re-encoded form must recover the original (with no raw separators,
        // which a single path segment can never legitimately contain).
        let s = "a b+c%d".to_string();
        let enc = percent_encode_segment(&s);
        assert!(!enc.contains('/') && !enc.contains('\\'));
        let decoded = decode_segment(enc.as_bytes()).unwrap();
        assert_eq!(decoded, "a b+c%d");
        // The re-encoded form escapes the space and keeps the path-absolute
        // leading slash only.
        assert_eq!(encode_segments(&["a b".to_string()]), "/a%20b");
    }

    #[test]
    fn encode_segments_builds_path_absolute_reference() {
        assert_eq!(encode_segments(&[]), "/");
        assert_eq!(encode_segments(&["foo".to_string()]), "/foo");
        assert_eq!(
            encode_segments(&["a b".to_string(), "c".to_string()]),
            "/a%20b/c"
        );
    }
}
