//! Gemini 1x input/query decoding (P §Input expected).
//!
//! Public surface (PLAN.md §8):
//! - `decode_query(raw: Option<&str>) -> Result<DecodedInput, InputError>`
//!
//! Percent-decodes the raw query exactly once, preserving the distinction
//! between a missing query (`None`) and an empty query (`Some("")`), treating
//! `+` as a literal plus (NOT form-urlencoding), and recognising `%0A` and
//! `%0D%0A` as input line breaks (decoded to `\n` and `\r\n` respectively).
//! The result is validated UTF-8; a malformed `%` triplet or non-UTF-8 output
//! is an [`InputError`].

/// A decoded input query, distinguishing missing from empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedInput {
    /// `None` = no query component; `Some(text)` = decoded query (may be empty).
    pub value: Option<String>,
}

/// A query-decoding failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputError {
    /// A `%` not followed by two hex digits (truncated or invalid triplet).
    InvalidPercentEncoding,
    /// The decoded bytes are not valid UTF-8.
    NotUtf8,
}

impl std::fmt::Display for InputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InputError::InvalidPercentEncoding => f.write_str("invalid percent-encoding in query"),
            InputError::NotUtf8 => f.write_str("query is not valid UTF-8"),
        }
    }
}

impl std::error::Error for InputError {}

/// Percent-decode a query exactly once (P §Input expected).
///
/// * `None` → [`DecodedInput { value: None }`] (no query component);
/// * `Some("")` → `value: Some("")` (a trailing `?`);
/// * `Some(q)` → `q` percent-decoded once, `+` left literal, `%0A`/`%0D%0A`
///   decoded to their newline bytes.
pub fn decode_query(raw: Option<&str>) -> Result<DecodedInput, InputError> {
    match raw {
        None => Ok(DecodedInput { value: None }),
        Some(query) => {
            let decoded = percent_decode_once(query.as_bytes())?;
            let text = String::from_utf8(decoded).map_err(|_| InputError::NotUtf8)?;
            Ok(DecodedInput { value: Some(text) })
        }
    }
}

/// Percent-decode one query exactly once. Every byte that is not `%` is copied
/// verbatim (so `+` stays `+`, P §Input expected); a `%` must be followed by two
/// hex digits.
fn percent_decode_once(bytes: &[u8]) -> Result<Vec<u8>, InputError> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(InputError::InvalidPercentEncoding);
            }
            let hi = hex(bytes[i + 1]).ok_or(InputError::InvalidPercentEncoding)?;
            let lo = hex(bytes[i + 2]).ok_or(InputError::InvalidPercentEncoding)?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dec(raw: &str) -> Result<DecodedInput, InputError> {
        decode_query(Some(raw))
    }

    #[test]
    fn missing_query_is_none() {
        assert_eq!(decode_query(None).unwrap().value, None);
    }

    #[test]
    fn empty_query_is_some_empty() {
        assert_eq!(dec("").unwrap().value.as_deref(), Some(""));
    }

    #[test]
    fn decodes_space() {
        assert_eq!(dec("a%20b").unwrap().value.as_deref(), Some("a b"));
    }

    #[test]
    fn plus_is_literal() {
        assert_eq!(dec("a+b").unwrap().value.as_deref(), Some("a+b"));
    }

    #[test]
    fn decodes_utf8() {
        assert_eq!(dec("caf%C3%A9").unwrap().value.as_deref(), Some("café"));
    }

    #[test]
    fn decodes_lf_line_break() {
        assert_eq!(dec("a%0Ab").unwrap().value.as_deref(), Some("a\nb"));
    }

    #[test]
    fn decodes_crlf_line_break() {
        assert_eq!(dec("a%0D%0Ab").unwrap().value.as_deref(), Some("a\r\nb"));
    }

    #[test]
    fn rejects_truncated_percent() {
        assert_eq!(dec("a%2"), Err(InputError::InvalidPercentEncoding));
        assert_eq!(dec("a%"), Err(InputError::InvalidPercentEncoding));
    }

    #[test]
    fn rejects_invalid_percent() {
        assert_eq!(dec("a%zz"), Err(InputError::InvalidPercentEncoding));
        assert_eq!(dec("a%2g"), Err(InputError::InvalidPercentEncoding));
    }

    #[test]
    fn rejects_invalid_utf8() {
        assert_eq!(dec("a%FF"), Err(InputError::NotUtf8));
    }
}
