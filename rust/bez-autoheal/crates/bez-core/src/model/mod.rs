//! Shared typed state used by policies, view models, and adapters.

pub mod endpoints;
pub mod network;
pub mod route_catalog;

pub use endpoints::{Endpoint, EndpointAvailability, EndpointId, EndpointRole};
pub use network::{NetworkIdentity, NetworkService, NetworkSnapshot};

pub mod infrastructure;
