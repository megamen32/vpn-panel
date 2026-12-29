//! Platform side effects behind typed plans.

pub mod android_network;
pub mod macos_live;
pub mod macos_smart_dns;
pub mod macos_user_cli;
pub mod macos_xray;

pub mod tailscale_smart;

pub mod egress_guard;

pub mod infrastructure;
pub mod proxy_ownership;
// Its decisions and files are tested everywhere; the settings are of a Mac.
#[cfg(target_os = "macos")]
pub mod mac_network;
#[cfg(unix)]
pub mod mac_proxy;
#[cfg(target_os = "macos")]
pub mod mac_services;
#[cfg(target_os = "macos")]
pub mod macos_bpf;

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
pub mod windows_desktop;
#[cfg(windows)]
pub mod windows_doors;
#[cfg(windows)]
pub mod windows_launcher;
#[cfg(windows)]
pub mod windows_native;

#[cfg(windows)]
pub mod windows_network;
#[cfg(windows)]
pub mod windows_proxy;
#[cfg(windows)]
pub mod windows_registry;
#[cfg(windows)]
pub mod windows_service;
