//! Transitional platform adapter. Never emulate a successful live operation
//! by writing a second, disconnected CLI state file.
use crate::commands::Command;
use std::io;
use std::process::Command as ProcessCommand;

#[derive(Debug)]
pub enum LegacyCommandError {
    Io(io::Error),
    Invalid(String),
}

impl std::fmt::Display for LegacyCommandError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "platform adapter I/O error: {error}"),
            Self::Invalid(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for LegacyCommandError {}

impl From<io::Error> for LegacyCommandError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

pub fn execute(
    command: Command,
    arguments: &[String],
) -> Result<Option<String>, LegacyCommandError> {
    let Some(cli) = std::env::var_os("BEZ_NATIVE_CLI") else {
        return match command {
            Command::Status | Command::Web => Ok(None),
            _ => Err(LegacyCommandError::Invalid(
                "platform adapter is not configured; no operation applied".into(),
            )),
        };
    };
    let output = ProcessCommand::new("/bin/bash")
        .arg(cli)
        .args(arguments)
        .env("BEZ_RUST_ADAPTER", "1")
        .output()?;
    if !output.status.success() {
        return Err(LegacyCommandError::Invalid(
            String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        ));
    }
    Ok(Some(String::from_utf8_lossy(&output.stdout).into_owned()))
}
