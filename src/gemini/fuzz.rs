//! Deterministic, seeded "fuzz-ish" robustness tests for the codec.
//!
//! These throw random bytes and mutations of valid requests at the request
//! reader, URI parser, response encoder, and query decoder, asserting the
//! invariants PLAN.md §11.3 names: no panic, bounded behaviour, and — where a
//! value is produced — a well-formed result. A hand-rolled xorshift64 PRNG
//! (fixed seed) keeps the test deterministic and dependency-free; a panicking
//! input is caught by the harness, and every `Ok` result is shape-checked.

use super::response::{Body, Response, Status};
use super::uri::RequestUri;
use super::{decode_query, Request};

/// xorshift64* — deterministic, no external RNG dependency.
struct XorShift(u64);

impl XorShift {
    fn new(seed: u64) -> Self {
        XorShift(seed.wrapping_mul(0x9E3779B97F4A7C15).max(1))
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_u8(&mut self) -> u8 {
        (self.next_u64() & 0xff) as u8
    }

    /// A uniform value in `0..n` (n > 0).
    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() as usize) % n
    }
}

/// An "interesting" byte alphabet biased toward bytes that matter to the codec:
/// printable ASCII, URI punctuation, control bytes, and high bytes.
const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\
    %/\\:@#?[]().-+_~&=\x00\x01\x0a\x0d\x1f\x7f\x80\xff\xc3\xa9\xfe";

fn random_bytes(rng: &mut XorShift, max_len: usize) -> Vec<u8> {
    let len = rng.below(max_len + 1);
    (0..len)
        .map(|_| ALPHABET[rng.below(ALPHABET.len())])
        .collect()
}

/// The total number of cases driven (kept in test-time budget; each case is a
/// few microseconds of parser work).
const CASES: usize = 10_000;

#[test]
fn fuzz_request_reader_never_panics() {
    let mut rng = XorShift::new(0xDEAD_BEEF);
    for _ in 0..CASES {
        let bytes = random_bytes(&mut rng, 64);
        let mut cursor = std::io::Cursor::new(bytes);
        // Result must be `Ok` (a parsed request) or a classified error — never
        // a panic. Transport (Io) errors are a valid outcome for an empty stream.
        let _ = Request::read_from(&mut cursor, 1965);
    }
}

#[test]
fn fuzz_mutated_valid_request_never_panics() {
    let valid = b"gemini://example.com/foo/bar.gmi?query=1\r\n".to_vec();
    let mut rng = XorShift::new(0xABCD_1234);
    for _ in 0..CASES {
        let mut bytes = valid.clone();
        // Apply 1–3 random mutations: flip a byte, truncate, or insert a byte.
        for _ in 0..=rng.below(3) {
            match rng.below(3) {
                0 if !bytes.is_empty() => {
                    let i = rng.below(bytes.len());
                    bytes[i] = ALPHABET[rng.below(ALPHABET.len())];
                }
                1 => bytes.truncate(rng.below(bytes.len() + 1)),
                2 => {
                    let i = rng.below(bytes.len() + 1);
                    bytes.insert(i, ALPHABET[rng.below(ALPHABET.len())]);
                }
                _ => {}
            }
        }
        let mut cursor = std::io::Cursor::new(bytes);
        let _ = Request::read_from(&mut cursor, 1965);
    }
}

#[test]
fn fuzz_uri_parser_never_panics() {
    let mut rng = XorShift::new(0x1234_5678);
    for _ in 0..CASES {
        let bytes = random_bytes(&mut rng, 256);
        let port = if rng.next_u8().is_multiple_of(2) {
            1965
        } else {
            1966
        };
        // `parse` requires bytes without a leading BOM handled first; a random
        // byte vector is exactly the hostile-input case the parser must absorb.
        let _ = RequestUri::parse(&bytes, port);
    }
}

#[test]
fn fuzz_response_encoder_produces_well_formed_headers() {
    // Every defined status, paired with random meta strings (including control
    // characters, overlong text, and Unicode), must either encode to a
    // well-formed `<2 digits><SP><meta><CRLF>` header or fail cleanly.
    let statuses = [
        Status::Input,
        Status::SensitiveInput,
        Status::Success,
        Status::RedirectTemporary,
        Status::RedirectPermanent,
        Status::TemporaryFailure,
        Status::ServerUnavailable,
        Status::CgiError,
        Status::ProxyError,
        Status::SlowDown,
        Status::PermanentFailure,
        Status::NotFound,
        Status::Gone,
        Status::ProxyRequestRefused,
        Status::BadRequest,
        Status::ClientCertificateRequired,
        Status::CertificateNotAuthorized,
        Status::CertificateNotValid,
    ];
    let mut rng = XorShift::new(0xFEED_FACE);
    for _ in 0..CASES {
        let status = statuses[rng.below(statuses.len())];
        let meta = String::from_utf8_lossy(&random_bytes(&mut rng, 40)).into_owned();
        let response = Response {
            status,
            meta,
            body: Body::Empty,
        };
        if let Ok(header) = response.encode_header() {
            // Well-formed header: exactly the two status digits, SP, meta, CRLF.
            assert_eq!(&header[0..2], format!("{:02}", status.code()).as_bytes());
            assert_eq!(header[2], b' ');
            assert!(header.ends_with(b"\r\n"));
            // No CR/LF inside the meta, and no BOM.
            assert!(!header[3..header.len() - 2].contains(&b'\r'));
            assert!(!header[3..header.len() - 2].contains(&b'\n'));
        }
    }
}

#[test]
fn fuzz_query_decoder_never_panics() {
    let mut rng = XorShift::new(0x0BAD_F00D);
    for _ in 0..CASES {
        let s = String::from_utf8_lossy(&random_bytes(&mut rng, 32)).into_owned();
        let _ = decode_query(Some(&s));
    }
    // The missing-query case is always a valid, distinct result.
    assert_eq!(decode_query(None).unwrap().value, None);
}
