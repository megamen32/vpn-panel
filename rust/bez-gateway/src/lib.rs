//! Pure part of the home gateway. Nothing here reads files, the clock or
//! the network: `compose` turns two subscription documents into one Xray
//! configuration, `step` decides what the supervisor does next.
pub mod compose;
pub mod dns;
pub mod health;
// Compile just the shared pure rule, without pulling the desktop planner
// into the small-device gateway. This crate is built from the repository.
#[path = "../../bez-autoheal/crates/bez-domain/src/gain.rs"]
mod gain;
pub mod names;
pub mod pick;
pub mod step;
