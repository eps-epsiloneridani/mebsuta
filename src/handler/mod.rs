//! Handler abstraction for request → response.
//!
//! Planned public surface (PLAN.md §8):
//! - `Handler::handle(&self, &Request, &ClientIdentity) -> Response`
//!
//! Deliberately not an async trait hierarchy; the small surface exists to test
//! all response classes without a dynamic application framework (PLAN.md §8).
//! Milestone 3 implements `static_files`; the trait-based `Handler` surface
//! stays a thin seam for future input endpoints.

pub mod static_files;

/// A request handler producing a response.
pub trait Handler {
    fn handle(
        &self,
        request: &crate::gemini::Request,
        identity: &crate::tls::client::ClientIdentity,
    ) -> crate::gemini::Response;
}
