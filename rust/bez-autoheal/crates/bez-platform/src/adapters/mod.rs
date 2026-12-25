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

// Their text and tables are pure and tested everywhere; the files they read
// exist only on Linux.
#[cfg(unix)]
pub mod linux_network;
#[cfg(unix)]
pub mod linux_process;
#[cfg(unix)]
pub mod linux_proxy;
#[cfg(unix)]
pub mod linux_service;

#[cfg(windows)]
pub mod windows_doors;
#[cfg(windows)]
pub mod windows_native;

#[cfg(windows)]
pub mod windows_network;
#[cfg(windows)]
pub mod windows_proxy;
#[cfg(windows)]
mod windows_registry;
#[cfg(windows)]
pub mod windows_service;
