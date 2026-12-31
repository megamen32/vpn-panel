//! The part that touches the device: files, processes, sockets and the clock.
mod device;
mod install;
mod kvm_panel;
mod protected_metadata;
mod serve;

use device::{Failure, Home};
use std::path::PathBuf;

const HELP: &str = "bez-gateway: home DNS gateway for NanoKVM

  install        read the subscription link from standard input and set everything up
  uninstall      remove the gateway and bring back what was there before
  run            keep Xray running (started by the system)
  status         show in plain words whether the home network is served
  kvm-status     return read-only typed status for Sipeed
  verify-protected-metadata  silent exact filesystem metadata check
  kvm-install-panel opt in to restoring the static Sipeed panel
  render         print the configuration made from the stored subscription (has keys)

The folder is /opt/bezvpn; BEZ_HOME changes it.";

fn main() {
    let command = std::env::args().nth(1).unwrap_or_default();
    if command == "verify-protected-metadata" {
        // This special read-only command deliberately never opens a Home,
        // configuration, network or installer, and emits no diagnostics.
        let verified = protected_metadata::verify_cli(std::env::args_os().skip(2).collect());
        std::process::exit(if verified { 0 } else { 1 });
    }
    let home = Home(std::env::var_os("BEZ_HOME").map_or("/opt/bezvpn".into(), PathBuf::from));
    let result: Result<(), Failure> = match command.as_str() {
        "run" => serve::run(&home),
        "install" => install::install(&home),
        "uninstall" => install::uninstall(&home),
        "status" => serve::status(&home),
        "kvm-status" => kvm_panel::status(&home),
        "kvm-install-panel" => kvm_panel::install(&home),
        "render" => serve::render(&home),
        "version" | "--version" => {
            println!("{}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ => Err(HELP.into()),
    };
    if let Err(message) = result {
        eprintln!("{message}");
        std::process::exit(1);
    }
}
