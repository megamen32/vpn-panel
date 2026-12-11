//! macOS network-service adapter.
//!
//! The adapter keeps platform effects at the edge. Callers build a typed
//! [`NetworkChange`] first, then this module turns it into the existing native
//! `network-services` command invocation. No service-selection policy lives
//! here.

use crate::model::network::{NetworkService, ProxyPorts};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const DEFAULT_HTTP_PORT: u16 = 28_109;
pub const DEFAULT_SOCKS_PORT: u16 = 28_108;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MacNetworkPaths {
    pub network_tool: PathBuf,
    pub smart_dns_helper: PathBuf,
    pub port_state: PathBuf,
}

impl MacNetworkPaths {
    pub fn new(
        network_tool: impl Into<PathBuf>,
        smart_dns_helper: impl Into<PathBuf>,
        port_state: impl Into<PathBuf>,
    ) -> Self {
        Self {
            network_tool: network_tool.into(),
            smart_dns_helper: smart_dns_helper.into(),
            port_state: port_state.into(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProxyMode {
    Http,
    Socks,
    Off,
}

impl ProxyMode {
    fn as_arg(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Socks => "socks",
            Self::Off => "off",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DnsMode {
    Auto,
    Custom(Vec<IpAddr>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NetworkChange {
    Proxy {
        service_id: String,
        mode: ProxyMode,
        port: u16,
    },
    Dns {
        service_id: String,
        mode: DnsMode,
    },
    RestoreProxies,
    Authorize {
        cli_path: PathBuf,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedCommand {
    pub program: PathBuf,
    pub args: Vec<OsString>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommandOutput {
    pub status: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub trait CommandRunner {
    fn run(&self, command: &PreparedCommand) -> Result<CommandOutput, io::Error>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ProcessCommandRunner;

impl CommandRunner for ProcessCommandRunner {
    fn run(&self, command: &PreparedCommand) -> Result<CommandOutput, io::Error> {
        let output = Command::new(&command.program)
            .args(&command.args)
            .output()?;
        Ok(CommandOutput {
            status: output.status.code(),
            stdout: output.stdout,
            stderr: output.stderr,
        })
    }
}

#[derive(Debug)]
pub enum MacNetworkError {
    InvalidPlan(String),
    CommandSpawn {
        program: PathBuf,
        message: String,
    },
    CommandFailed {
        program: PathBuf,
        status: Option<i32>,
        stderr: String,
    },
    InvalidJson {
        message: String,
    },
    InvalidPort {
        key: String,
        value: String,
    },
    StateRead {
        path: PathBuf,
        message: String,
    },
}

impl std::fmt::Display for MacNetworkError {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPlan(message) => write!(output, "invalid macOS network plan: {message}"),
            Self::CommandSpawn { program, message } => {
                write!(output, "cannot run {}: {message}", program.display())
            }
            Self::CommandFailed {
                program,
                status,
                stderr,
            } => write!(
                output,
                "{} failed with status {:?}: {}",
                program.display(),
                status,
                stderr.trim()
            ),
            Self::InvalidJson { message } => {
                write!(output, "invalid macOS network service JSON: {message}")
            }
            Self::InvalidPort { key, value } => {
                write!(output, "invalid {key} proxy port: {value}")
            }
            Self::StateRead { path, message } => {
                write!(
                    output,
                    "cannot read network state {}: {message}",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for MacNetworkError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkServicesSnapshot {
    pub services: Vec<NetworkService>,
    pub scoped_dns: bool,
    pub ports: ProxyPorts,
}

pub fn prepare_change(
    paths: &MacNetworkPaths,
    change: &NetworkChange,
) -> Result<PreparedCommand, MacNetworkError> {
    let mut args = Vec::new();
    match change {
        NetworkChange::Proxy {
            service_id,
            mode,
            port,
        } => {
            validate_service_id(service_id)?;
            if *port == 0 {
                return Err(MacNetworkError::InvalidPlan(
                    "proxy port must be between 1 and 65535".to_owned(),
                ));
            }
            args.extend([
                OsString::from("proxy"),
                OsString::from(service_id),
                OsString::from(mode.as_arg()),
                OsString::from(port.to_string()),
            ]);
        }
        NetworkChange::Dns { service_id, mode } => {
            validate_service_id(service_id)?;
            args.extend([OsString::from("dns"), OsString::from(service_id)]);
            match mode {
                DnsMode::Auto => args.push(OsString::from("auto")),
                DnsMode::Custom(addresses) => {
                    if addresses.is_empty() || addresses.len() > 16 {
                        return Err(MacNetworkError::InvalidPlan(
                            "custom DNS requires 1 to 16 addresses".to_owned(),
                        ));
                    }
                    args.push(OsString::from("custom"));
                    args.extend(
                        addresses
                            .iter()
                            .map(ToString::to_string)
                            .map(OsString::from),
                    );
                }
            }
        }
        NetworkChange::RestoreProxies => args.push(OsString::from("restore-proxies")),
        NetworkChange::Authorize { cli_path } => {
            if cli_path.as_os_str().is_empty() {
                return Err(MacNetworkError::InvalidPlan(
                    "privilege setup CLI path is empty".to_owned(),
                ));
            }
            return Ok(PreparedCommand {
                program: PathBuf::from("/usr/bin/osascript"),
                args: authorize_arguments(cli_path),
            });
        }
    }
    Ok(PreparedCommand {
        program: paths.network_tool.clone(),
        args,
    })
}

pub fn authorize_arguments(cli_path: &Path) -> Vec<OsString> {
    let command = format!(
        "{} setup-privileges",
        shell_quote(&cli_path.to_string_lossy())
    );
    [
        "-e",
        "on run argv",
        "-e",
        "tell application \"Terminal\"",
        "-e",
        "activate",
        "-e",
        "do script (item 1 of argv)",
        "-e",
        "end tell",
        "-e",
        "end run",
    ]
    .into_iter()
    .map(OsString::from)
    .chain([OsString::from(command)])
    .collect()
}

pub fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

pub fn parse_services(output: &[u8]) -> Result<Vec<NetworkService>, MacNetworkError> {
    serde_json::from_slice(output).map_err(|error| MacNetworkError::InvalidJson {
        message: error.to_string(),
    })
}

pub fn parse_port_state(contents: &str) -> Result<ProxyPorts, MacNetworkError> {
    let port = |key: &str, fallback: u16| {
        contents
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{key}=")))
            .map_or(Ok(fallback), |value| {
                value
                    .parse::<u16>()
                    .ok()
                    .filter(|port| *port != 0)
                    .ok_or_else(|| MacNetworkError::InvalidPort {
                        key: key.to_owned(),
                        value: value.to_owned(),
                    })
            })
    };
    Ok(ProxyPorts {
        http: port("http", DEFAULT_HTTP_PORT)?,
        socks: port("socks", DEFAULT_SOCKS_PORT)?,
    })
}

pub fn scoped_dns_from_helper(contents: &str) -> bool {
    contents.contains("\"sync-hosts\"")
}

pub struct MacNetworkAdapter<R = ProcessCommandRunner> {
    paths: MacNetworkPaths,
    runner: R,
}

impl MacNetworkAdapter<ProcessCommandRunner> {
    pub fn new(paths: MacNetworkPaths) -> Self {
        Self {
            paths,
            runner: ProcessCommandRunner,
        }
    }
}

impl<R: CommandRunner> MacNetworkAdapter<R> {
    pub fn with_runner(paths: MacNetworkPaths, runner: R) -> Self {
        Self { paths, runner }
    }

    pub fn read_services(&self) -> Result<Vec<NetworkService>, MacNetworkError> {
        let command = PreparedCommand {
            program: self.paths.network_tool.clone(),
            args: vec![OsString::from("list")],
        };
        let output = self.run(&command)?;
        parse_services(&output.stdout)
    }

    pub fn read_snapshot(&self) -> Result<NetworkServicesSnapshot, MacNetworkError> {
        let services = self.read_services()?;
        let helper = read_optional_state_file(&self.paths.smart_dns_helper)?;
        let ports = parse_port_state(&read_optional_state_file(&self.paths.port_state)?)?;
        Ok(NetworkServicesSnapshot {
            services,
            scoped_dns: scoped_dns_from_helper(&helper),
            ports,
        })
    }

    pub fn apply(&self, command: &PreparedCommand) -> Result<CommandOutput, MacNetworkError> {
        self.run(command)
    }

    fn run(&self, command: &PreparedCommand) -> Result<CommandOutput, MacNetworkError> {
        let output = self
            .runner
            .run(command)
            .map_err(|error| MacNetworkError::CommandSpawn {
                program: command.program.clone(),
                message: error.to_string(),
            })?;
        if output.status == Some(0) {
            return Ok(output);
        }
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        Err(MacNetworkError::CommandFailed {
            program: command.program.clone(),
            status: output.status,
            stderr,
        })
    }
}

fn validate_service_id(service_id: &str) -> Result<(), MacNetworkError> {
    if service_id.is_empty() {
        return Err(MacNetworkError::InvalidPlan(
            "network service id is empty".to_owned(),
        ));
    }
    Ok(())
}

fn read_optional_state_file(path: &Path) -> Result<String, MacNetworkError> {
    match fs::read_to_string(path) {
        Ok(contents) => Ok(contents),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(String::new()),
        Err(error) => Err(MacNetworkError::StateRead {
            path: path.to_owned(),
            message: error.to_string(),
        }),
    }
}
