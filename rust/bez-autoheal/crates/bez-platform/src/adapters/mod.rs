//! Platform side effects behind typed plans.

pub mod macos_live;
pub mod macos_network;
pub mod macos_privileges;
pub mod macos_smart_dns;
pub mod macos_user_cli;
pub mod macos_xray;
pub mod windows;

pub mod tailscale_smart;

pub mod egress_guard;

pub mod infrastructure;

#[cfg(windows)]
pub mod windows_native;

#[cfg(windows)]
pub mod windows_network;
#[cfg(windows)]
pub mod windows_proxy;

#[cfg(any(windows, test))]
mod updater_spawn_receipt;

#[cfg(windows)]
mod updater_handoff_receipt;
