//! The part that touches the device: files, processes, sockets and the clock.
mod device;
mod install;
mod kvm;
mod serve;

use device::{Failure, Home};
use std::path::PathBuf;

const HELP: &str = "bez-gateway: home DNS gateway for Linux devices

  install        read the subscription link from standard input and set everything up
  uninstall      remove the gateway and bring back what was there before
  run            keep Xray running (started by the system)
  status         show in plain words whether the home network is served
  render         print the configuration made from the stored subscription (has keys)

The folder is /opt/bezvpn; BEZ_HOME changes it.";

fn main() {
    let home = Home(std::env::var_os("BEZ_HOME").map_or("/opt/bezvpn".into(), PathBuf::from));
    let command = std::env::args().nth(1).unwrap_or_default();
    let result: Result<(), Failure> = match command.as_str() {
        "run" => serve::run(&home),
        "install" => install::install(&home),
        "uninstall" => install::uninstall(&home),
        "status" => serve::status(&home),
        "kvm-install-web" => kvm::enable(&home),
        "kvm-remove-web" => kvm::remove(&home),
        "kvm-status" => kvm::status(&home),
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
