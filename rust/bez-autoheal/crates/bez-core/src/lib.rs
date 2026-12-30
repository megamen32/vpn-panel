//! The decisions of BezVPN: data in, data out.
//!
//! Nothing here reads a file, a clock, the network or the environment, and
//! nothing here starts a process. The caller observes, asks, and carries out
//! the answer. `tests/purity.rs` keeps it that way.

pub mod control;
pub mod diagnostics;
pub mod digest;
pub mod failover;
pub mod journal;
pub mod model;
pub mod network_memory;
pub mod policy;
pub mod probe_plan;
pub mod route_choice;
pub mod route_gain;
pub mod selector;
