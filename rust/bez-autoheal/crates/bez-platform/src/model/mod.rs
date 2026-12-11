//! Shared typed state used by policies, view models, and adapters.

pub mod config;
pub mod endpoints;
pub mod history;
pub mod network;
pub mod route_catalog;
pub mod tunnels;

pub use config::{SecretRef, SecureConfig, Token};
pub use endpoints::{Endpoint, EndpointAvailability, EndpointId, EndpointRole};
pub use history::{RecoveryHistory, RecoveryReport, TransitionRecord};
pub use network::{NetworkIdentity, NetworkService, NetworkSnapshot};
pub use tunnels::{ActiveTunnelObservation, ConnectionSnapshot, TunnelModel};

pub mod infrastructure;
