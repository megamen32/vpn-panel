//! Windows-specific effects for the rootless Bez client.
//!
//! The caller prepares files, process commands, registry commands, and proxy
//! values.  This module validates and applies that prepared plan.  It does
//! not download assets, choose a profile, inspect the environment, or invoke
//! a shell implicitly.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const DEFAULT_SOCKS_PORT: u16 = 10_808;
pub const DEFAULT_HTTP_PORT: u16 = 10_809;
pub const DEFAULT_WEB_PORT: u16 = 28_110;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WindowsProfile {
    Smart,
    All,
}

impl WindowsProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Smart => "smart",
            Self::All => "all",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WindowsClientPaths {
    pub app_dir: PathBuf,
    pub bin_dir: PathBuf,
    pub cli_path: PathBuf,
    pub xray_binary: PathBuf,
    pub config_path: PathBuf,
    pub state_path: PathBuf,
    pub proxy_snapshot_path: PathBuf,
    pub daemon_path: PathBuf,
    pub log_path: PathBuf,
    pub error_log_path: PathBuf,
    pub web_log_path: PathBuf,
}

impl WindowsClientPaths {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        app_dir: impl Into<PathBuf>,
        bin_dir: impl Into<PathBuf>,
        cli_path: impl Into<PathBuf>,
        xray_binary: impl Into<PathBuf>,
        config_path: impl Into<PathBuf>,
        state_path: impl Into<PathBuf>,
        proxy_snapshot_path: impl Into<PathBuf>,
        daemon_path: impl Into<PathBuf>,
        log_path: impl Into<PathBuf>,
        error_log_path: impl Into<PathBuf>,
        web_log_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            app_dir: app_dir.into(),
            bin_dir: bin_dir.into(),
            cli_path: cli_path.into(),
            xray_binary: xray_binary.into(),
            config_path: config_path.into(),
            state_path: state_path.into(),
            proxy_snapshot_path: proxy_snapshot_path.into(),
            daemon_path: daemon_path.into(),
            log_path: log_path.into(),
            error_log_path: error_log_path.into(),
            web_log_path: web_log_path.into(),
        }
    }

    pub fn files(&self) -> [&Path; 11] {
        [
            &self.app_dir,
            &self.bin_dir,
            &self.cli_path,
            &self.xray_binary,
            &self.config_path,
            &self.state_path,
            &self.proxy_snapshot_path,
            &self.daemon_path,
            &self.log_path,
            &self.error_log_path,
            &self.web_log_path,
        ]
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WindowsProxyPlan {
    pub http_port: u16,
    pub socks_port: u16,
    pub bypass: String,
}

impl WindowsProxyPlan {
    pub fn new(http_port: u16, socks_port: u16, bypass: impl Into<String>) -> Self {
        Self {
            http_port,
            socks_port,
            bypass: bypass.into(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WindowsProxySettings {
    pub enabled: bool,
    pub server: Option<String>,
    pub auto_config_url: Option<String>,
    pub bypass: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WindowsProxySnapshot {
    pub enabled: bool,
    pub server: Option<String>,
    pub auto_config_url: Option<String>,
    pub bypass: Option<String>,
}

pub fn enabled_proxy_settings(
    plan: &WindowsProxyPlan,
) -> Result<WindowsProxySettings, WindowsAdapterError> {
    validate_proxy_plan(plan)?;
    Ok(WindowsProxySettings {
        enabled: true,
        server: Some(format!(
            "http=127.0.0.1:{};https=127.0.0.1:{};socks=127.0.0.1:{}",
            plan.http_port, plan.http_port, plan.socks_port
        )),
        auto_config_url: None,
        bypass: Some(plan.bypass.clone()),
    })
}

pub fn restored_proxy_settings(snapshot: WindowsProxySnapshot) -> WindowsProxySettings {
    WindowsProxySettings {
        enabled: snapshot.enabled,
        server: snapshot.server,
        auto_config_url: snapshot.auto_config_url,
        bypass: snapshot.bypass,
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedFile {
    pub path: PathBuf,
    pub contents: Vec<u8>,
}

impl PreparedFile {
    pub fn new(path: impl Into<PathBuf>, contents: Vec<u8>) -> Self {
        Self {
            path: path.into(),
            contents,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedCommand {
    pub program: PathBuf,
    pub args: Vec<OsString>,
}

impl PreparedCommand {
    pub fn new(program: impl Into<PathBuf>, args: impl IntoIterator<Item = OsString>) -> Self {
        Self {
            program: program.into(),
            args: args.into_iter().collect(),
        }
    }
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommandOutput {
    pub status: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WindowsEffect {
    CreateDirectory(PathBuf),
    WriteFile(PreparedFile),
    RemoveFile(PathBuf),
    Run(PreparedCommand),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WindowsApplyPlan {
    pub effects: Vec<WindowsEffect>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WindowsApplyReceipt {
    pub directories_created: usize,
    pub files_written: usize,
    pub files_removed: usize,
    pub commands_run: usize,
}

#[derive(Debug)]
pub enum WindowsAdapterError {
    InvalidPlan(&'static str),
    DirectoryCreate {
        path: PathBuf,
        source: io::Error,
    },
    FileWrite {
        path: PathBuf,
        source: io::Error,
    },
    FileRemove {
        path: PathBuf,
        source: io::Error,
    },
    CommandSpawn {
        program: PathBuf,
        source: io::Error,
    },
    CommandFailed {
        program: PathBuf,
        status: Option<i32>,
        stderr: String,
    },
    PartialApply {
        effect_index: usize,
        receipt: WindowsApplyReceipt,
        source: Box<Self>,
    },
}

impl std::fmt::Display for WindowsAdapterError {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPlan(reason) => write!(output, "invalid Windows adapter plan: {reason}"),
            Self::DirectoryCreate { path, source } => {
                write!(output, "cannot create {}: {source}", path.display())
            }
            Self::FileWrite { path, source } => {
                write!(output, "cannot write {}: {source}", path.display())
            }
            Self::FileRemove { path, source } => {
                write!(output, "cannot remove {}: {source}", path.display())
            }
            Self::CommandSpawn { program, source } => {
                write!(output, "cannot run {}: {source}", program.display())
            }
            Self::CommandFailed {
                program,
                status,
                stderr,
            } => write!(
                output,
                "{} failed with status {status:?}: {}",
                program.display(),
                stderr.trim()
            ),
            Self::PartialApply {
                effect_index,
                receipt,
                source,
            } => write!(
                output,
                "Windows plan failed at effect {effect_index} after {receipt:?}: {source}"
            ),
        }
    }
}

impl std::error::Error for WindowsAdapterError {}

pub fn validate_client_paths(paths: &WindowsClientPaths) -> Result<(), WindowsAdapterError> {
    if paths.files().iter().any(|path| !path.is_absolute()) {
        return Err(WindowsAdapterError::InvalidPlan(
            "client paths must be absolute",
        ));
    }
    Ok(())
}

pub fn validate_proxy_plan(plan: &WindowsProxyPlan) -> Result<(), WindowsAdapterError> {
    if plan.http_port == 0 || plan.socks_port == 0 {
        return Err(WindowsAdapterError::InvalidPlan(
            "proxy ports must be between 1 and 65535",
        ));
    }
    if plan.bypass.is_empty() {
        return Err(WindowsAdapterError::InvalidPlan("proxy bypass is empty"));
    }
    Ok(())
}

pub fn validate_plan(plan: &WindowsApplyPlan) -> Result<(), WindowsAdapterError> {
    for effect in &plan.effects {
        match effect {
            WindowsEffect::CreateDirectory(path) => {
                if path.as_os_str().is_empty() || !path.is_absolute() {
                    return Err(WindowsAdapterError::InvalidPlan(
                        "directory paths must be absolute",
                    ));
                }
            }
            WindowsEffect::WriteFile(file) => {
                if file.path.as_os_str().is_empty() || !file.path.is_absolute() {
                    return Err(WindowsAdapterError::InvalidPlan(
                        "file paths must be absolute",
                    ));
                }
            }
            WindowsEffect::RemoveFile(path) => {
                if path.as_os_str().is_empty() || !path.is_absolute() {
                    return Err(WindowsAdapterError::InvalidPlan(
                        "file paths must be absolute",
                    ));
                }
            }
            WindowsEffect::Run(command) => {
                if command.program.as_os_str().is_empty() {
                    return Err(WindowsAdapterError::InvalidPlan("command program is empty"));
                }
            }
        }
    }
    Ok(())
}

pub struct WindowsAdapter<R = ProcessCommandRunner> {
    runner: R,
}

impl WindowsAdapter<ProcessCommandRunner> {
    pub fn new() -> Self {
        Self {
            runner: ProcessCommandRunner,
        }
    }
}

impl Default for WindowsAdapter<ProcessCommandRunner> {
    fn default() -> Self {
        Self::new()
    }
}

impl<R: CommandRunner> WindowsAdapter<R> {
    pub fn with_runner(runner: R) -> Self {
        Self { runner }
    }

    pub fn apply(
        &self,
        plan: &WindowsApplyPlan,
    ) -> Result<WindowsApplyReceipt, WindowsAdapterError> {
        validate_plan(plan)?;
        let mut receipt = WindowsApplyReceipt {
            directories_created: 0,
            files_written: 0,
            files_removed: 0,
            commands_run: 0,
        };

        for (effect_index, effect) in plan.effects.iter().enumerate() {
            let result = match effect {
                WindowsEffect::CreateDirectory(path) => fs::create_dir_all(path)
                    .map(|()| receipt.directories_created += 1)
                    .map_err(|source| WindowsAdapterError::DirectoryCreate {
                        path: path.clone(),
                        source,
                    }),
                WindowsEffect::WriteFile(file) => fs::write(&file.path, &file.contents)
                    .map(|()| receipt.files_written += 1)
                    .map_err(|source| WindowsAdapterError::FileWrite {
                        path: file.path.clone(),
                        source,
                    }),
                WindowsEffect::RemoveFile(path) => fs::remove_file(path)
                    .or_else(|error| {
                        if error.kind() == io::ErrorKind::NotFound {
                            Ok(())
                        } else {
                            Err(error)
                        }
                    })
                    .map(|()| receipt.files_removed += 1)
                    .map_err(|source| WindowsAdapterError::FileRemove {
                        path: path.clone(),
                        source,
                    }),
                WindowsEffect::Run(command) => self.run(command).map(|_| receipt.commands_run += 1),
            };

            if let Err(source) = result {
                return Err(WindowsAdapterError::PartialApply {
                    effect_index,
                    receipt,
                    source: Box::new(source),
                });
            }
        }

        Ok(receipt)
    }

    fn run(&self, command: &PreparedCommand) -> Result<CommandOutput, WindowsAdapterError> {
        let output =
            self.runner
                .run(command)
                .map_err(|source| WindowsAdapterError::CommandSpawn {
                    program: command.program.clone(),
                    source,
                })?;
        if output.status == Some(0) {
            return Ok(output);
        }
        Err(WindowsAdapterError::CommandFailed {
            program: command.program.clone(),
            status: output.status,
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}

/// Exact per-user native proxy state, including PAC/autodetection flags.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NativeProxySettings {
    pub flags: u32,
    pub server: String,
    pub bypass: String,
    pub auto_config_url: String,
}
/// A route changed by another client after activation is no longer ours.
pub fn restore_owned_native_proxy(
    current: &NativeProxySettings,
    applied: &NativeProxySettings,
    previous: &NativeProxySettings,
) -> NativeProxySettings {
    let route_owned = current.flags == applied.flags
        && current.server == applied.server
        && current.auto_config_url == applied.auto_config_url;
    if !route_owned {
        return current.clone();
    }
    NativeProxySettings {
        flags: previous.flags,
        server: previous.server.clone(),
        bypass: if current.bypass == applied.bypass {
            previous.bypass.clone()
        } else {
            current.bypass.clone()
        },
        auto_config_url: previous.auto_config_url.clone(),
    }
}
#[cfg(test)]
mod native_proxy_ownership_tests {
    use super::*;
    fn settings() -> (NativeProxySettings, NativeProxySettings) {
        let before = NativeProxySettings {
            flags: 9,
            server: "before:8080".into(),
            bypass: "<local>".into(),
            auto_config_url: String::new(),
        };
        let applied = NativeProxySettings {
            flags: 3,
            server: "http=127.0.0.1:10809;https=127.0.0.1:10809".into(),
            bypass: "<local>;localhost".into(),
            auto_config_url: String::new(),
        };
        (before, applied)
    }
    #[test]
    fn windows_proxy_ownership_keeps_an_external_v2box_route_and_mode() {
        let (before, applied) = settings();
        let current = NativeProxySettings {
            server: "http=127.0.0.1:2080".into(),
            ..applied.clone()
        };
        assert_eq!(
            restore_owned_native_proxy(&current, &applied, &before),
            current
        );
    }
    #[test]
    fn windows_proxy_ownership_restores_pac_and_keeps_user_bypass_edits() {
        let (mut before, applied) = settings();
        before.flags = 5;
        before.auto_config_url = "https://example.test/proxy.pac".into();
        let current = NativeProxySettings {
            bypass: "*.corp.example".into(),
            ..applied.clone()
        };
        let expected = NativeProxySettings {
            bypass: current.bypass.clone(),
            ..before.clone()
        };
        assert_eq!(
            restore_owned_native_proxy(&current, &applied, &before),
            expected
        );
        assert_eq!(
            restore_owned_native_proxy(&applied, &applied, &before),
            before
        );
    }
    #[test]
    fn windows_proxy_ownership_does_not_override_external_pac_enable() {
        let (before, applied) = settings();
        let current = NativeProxySettings {
            flags: 5,
            auto_config_url: "https://example.test/new.pac".into(),
            ..applied.clone()
        };
        assert_eq!(
            restore_owned_native_proxy(&current, &applied, &before),
            current
        );
    }
}
