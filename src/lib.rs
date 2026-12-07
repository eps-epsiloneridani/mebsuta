//! # mebsuta
//!
//! A Gemini protocol origin server shipped as one statically linked Linux
//! binary: rustls + ring for TLS, rcgen for self-signed certificates, blocking
//! std threads with a bounded worker pool, and TOML-configured virtual hosts.
//!
//! The build plan is `PLAN.md` at the repository root; the working conventions
//! are `AGENTS.md`. Milestone 4 implements full vhosts, configuration, reload,
//! and the bounded worker pool.

pub mod config;
pub mod gemini;
pub mod handler;
pub mod logging;
pub mod mime;
pub mod router;
pub mod server;
pub mod tls;
pub mod version;

pub use config::{Config, ConfigError, ValidatedConfig};
pub use gemini::{Response, Status};
pub use router::Router;
pub use server::Server;
