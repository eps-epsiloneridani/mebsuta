//! Gemini protocol codec — request/response framing, statuses, URIs, input.
//!
//! Public surface (PLAN.md §8): `Request`, `Response`, `Status`, `RequestUri`,
//! `Body`. The request reader, URI normaliser, response encoder, and query
//! decoder are byte-exact and boundary-tested.

mod input;
mod request;
mod response;
mod uri;

pub use input::{decode_query, DecodedInput, InputError};
pub use request::{Request, RequestError};
pub use response::{Body, Response, ResponseError, Status};
pub use uri::{
    encode_segments, format_normalized_path, normalize_host, normalize_raw_path,
    percent_encode_segment, RequestUri, UriError,
};

#[cfg(test)]
mod fuzz;
