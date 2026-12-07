//! Bounded CRLF request reader (P §Requests).
//!
//! Reads exactly one request line — an absolute URI terminated by CRLF — and
//! parses it into a [`Request`]. The URI MUST NOT exceed 1024 bytes; exactly
//! 1024 is accepted and byte 1025 before CRLF produces a 59 (P §Requests).
//! Bytes after the first CRLF are ignored (the connection closes after the
//! response). Bare LF, bare CR, premature EOF, a leading BOM, and non-UTF-8
//! input are all 59-class errors.

use std::io::Read;

use super::uri::{RequestUri, UriError};

/// The maximum URI length in bytes (P §Requests).
pub const MAX_URI_BYTES: usize = 1024;
/// Read buffer cap: 1024 URI bytes + CRLF + one byte to distinguish the
/// boundary (PLAN.md §3 row 81).
const READ_CAP: usize = MAX_URI_BYTES + 3;

/// A parsed Gemini request line (one absolute URI + CRLF).
#[derive(Debug, Clone)]
pub struct Request {
    pub uri: RequestUri,
}

/// A request read/parse failure.
#[derive(Debug)]
pub enum RequestError {
    /// Malformed request — a 59 response is still possible.
    BadRequest(&'static str),
    /// The URI violated a parse rule (maps to 53 or 59).
    Uri(UriError),
    /// A transport-level error (peer gone); no response is possible.
    Io(std::io::Error),
}

impl RequestError {
    /// Whether the peer is still present and a response can be written.
    pub fn is_transport(&self) -> bool {
        matches!(self, RequestError::Io(_))
    }
}

impl Request {
    /// Read one bounded request line and parse it. Returns `Ok` on a complete,
    /// syntactically valid request; `Err(RequestError)` otherwise.
    pub fn read_from<R: Read>(reader: &mut R, local_port: u16) -> Result<Request, RequestError> {
        let mut buf = [0u8; READ_CAP];
        let mut n = 0usize;

        loop {
            if n >= READ_CAP {
                // No CRLF within the cap: either the URI exceeds 1024 bytes or
                // the line never terminates. Both are 59 (P §Requests).
                return Err(RequestError::BadRequest(
                    "request line too long or unterminated",
                ));
            }
            match reader.read(&mut buf[n..n + 1]) {
                Ok(0) => {
                    if n == 0 {
                        // Peer closed before sending anything: not a request.
                        return Err(RequestError::Io(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "connection closed before request",
                        )));
                    }
                    return Err(RequestError::BadRequest("request ended before CRLF"));
                }
                Ok(_) => {
                    n += 1;
                    if n >= 2 && buf[n - 2] == b'\r' && buf[n - 1] == b'\n' {
                        break;
                    }
                    if buf[n - 1] == b'\n' {
                        // Bare LF without preceding CR.
                        return Err(RequestError::BadRequest("request line must end with CRLF"));
                    }
                }
                Err(e) => return Err(RequestError::Io(e)),
            }
        }

        // `n - 2` is the URI length (excluding CRLF). Byte 1025 before CRLF
        // is rejected; exactly 1024 is accepted.
        let uri_len = n - 2;
        if uri_len > MAX_URI_BYTES {
            return Err(RequestError::BadRequest("request URI exceeds 1024 bytes"));
        }
        let uri_bytes = &buf[..uri_len];

        let uri = RequestUri::parse(uri_bytes, local_port).map_err(RequestError::Uri)?;
        Ok(Request { uri })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PORT: u16 = 1965;

    fn read(bytes: &[u8]) -> Result<Request, RequestError> {
        let mut reader = std::io::Cursor::new(bytes.to_vec());
        Request::read_from(&mut reader, PORT)
    }

    #[test]
    fn parses_valid_request() {
        let r = read(b"gemini://example.com/foo\r\n").unwrap();
        assert_eq!(r.uri.host, "example.com");
        assert_eq!(r.uri.segments, vec!["foo"]);
    }

    #[test]
    fn accepts_exactly_1024_byte_uri() {
        // 1024 bytes of URI: gemini://example.com/ + padding to 1024.
        let mut uri = b"gemini://example.com/".to_vec();
        while uri.len() < 1024 {
            uri.push(b'a');
        }
        assert_eq!(uri.len(), 1024);
        let mut line = uri;
        line.extend_from_slice(b"\r\n");
        assert!(read(&line).is_ok());
    }

    #[test]
    fn rejects_1025_byte_uri() {
        let mut uri = b"gemini://example.com/".to_vec();
        while uri.len() < 1025 {
            uri.push(b'a');
        }
        assert_eq!(uri.len(), 1025);
        let mut line = uri;
        line.extend_from_slice(b"\r\n");
        match read(&line) {
            Err(RequestError::BadRequest(_)) => {}
            other => panic!("expected BadRequest, got {other:?}"),
        }
    }

    #[test]
    fn ignores_bytes_after_crlf() {
        let r = read(b"gemini://example.com/\r\nEXTRA JUNK").unwrap();
        assert!(r.uri.segments.is_empty());
    }

    #[test]
    fn rejects_bare_lf() {
        assert!(matches!(
            read(b"gemini://example.com/\n"),
            Err(RequestError::BadRequest(_))
        ));
    }

    #[test]
    fn rejects_bare_cr() {
        assert!(matches!(
            read(b"gemini://example.com/\r"),
            Err(RequestError::BadRequest(_))
        ));
    }

    #[test]
    fn rejects_premature_eof() {
        assert!(matches!(
            read(b"gemini://example.com/f"),
            Err(RequestError::BadRequest(_))
        ));
    }

    #[test]
    fn rejects_empty_connection_as_io() {
        assert!(matches!(read(b""), Err(RequestError::Io(_))));
    }

    #[test]
    fn rejects_bom() {
        // The BOM is detected by the URI parser and surfaced as a Uri error.
        assert!(matches!(
            read(b"\xEF\xBB\xBFgemini://example.com/\r\n"),
            Err(RequestError::Uri(_))
        ));
    }

    #[test]
    fn maps_uri_error_through() {
        assert!(matches!(
            read(b"gemini://example.com/%2e%2e/secret\r\n"),
            Err(RequestError::Uri(_))
        ));
    }

    #[test]
    fn fragmented_reads_are_reassembled() {
        // Read one byte at a time through a tiny buffer; the reader must still
        // assemble the full line. Cursor already yields one byte per read call
        // when the destination is 1 byte, so this exercises the loop.
        let r = read(b"gemini://example.com/ok\r\n").unwrap();
        assert_eq!(r.uri.segments, vec!["ok"]);
    }
}
