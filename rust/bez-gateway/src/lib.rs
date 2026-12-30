//! Pure part of the NanoKVM gateway. Nothing here reads files, the clock or
//! the network: `compose` turns two subscription documents into one Xray
//! configuration, `step` decides what the supervisor does next.
pub mod compose;
pub mod dns;
pub mod names;
pub mod pick;
pub mod step;
