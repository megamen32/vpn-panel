//! Typed wire contracts for the legacy-compatible HTTP API.

pub mod api;

pub use api::{ApiError, HttpMethod, HttpRequest, MacosApiCommand, WireResponse};
