//! Which sites do not answer when an application opens them directly.
//!
//! The input is the beginning of HTTPS connections as the network card sees
//! them: SYN, ClientHello and the first reply. The content of a connection is
//! never needed and the kernel filter does not even copy it. The output is a
//! name of a site that looks unreachable. It is a suspicion, not a decision:
//! the repair compares the direct way with the VPN before it changes a route.
//!
//! `filter` is the program for the kernel, `packets` reads one packet, `tls`
//! and `names` find the name of a site, `stalls` remembers and decides,
//! `doubt` counts them, `queue` says which site to check next, `report` carries names from the
//! administrator's part to the program of the person.

pub mod doubt;
pub mod filter;
pub mod names;
pub mod packets;
pub mod queue;
pub mod report;
pub mod stalls;
pub mod tls;

/// The port on which the BezVPN Smart DNS answers this computer.
pub const SMART_DNS_PORT: u16 = 28153;

/// Where the packet was seen: the bytes in front of the IP header differ.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    Ethernet,
    /// The loopback of macOS: four bytes with the family of the address.
    Loopback,
}

impl Link {
    pub const fn header(self) -> usize {
        match self {
            Self::Ethernet => 14,
            Self::Loopback => 4,
        }
    }
}
