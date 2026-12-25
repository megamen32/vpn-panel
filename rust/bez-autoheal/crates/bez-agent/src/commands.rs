use std::fmt;

use bez_platform::line_state::LineStrategy;
use bez_runtime::lines::LinePatch;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Version,
    Endpoint(EndpointCommand),
    Telemetry(TelemetryCommand),
    Web,
    Status,
    Proxy,
    Unproxy,
    SmartDnsHealthSettings,
    DiagnosticsMeasurements(DiagnosticsMeasurementsInput),
    Line(LineCommand),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineCommand {
    List,
    Status,
    Show(String),
    Create(LineDefinitionInput),
    Update(String, LinePatch),
    Select(String),
    Disable(String),
    Delete(String),
    Check(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineDefinitionInput {
    pub id: String,
    pub domains: Vec<String>,
    pub candidate_endpoints: Vec<String>,
    pub strategy: LineStrategy,
    pub fallback_endpoint: Option<String>,
    pub enabled: bool,
    pub selected_endpoint: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointCommand {
    Status,
    List,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelemetryCommand {
    On,
    Off,
    Status,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticsMeasurementsInput {
    pub network_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandParseError {
    MissingArgument {
        command: String,
        expected: &'static str,
    },
    UnexpectedArguments {
        command: String,
        arguments: Vec<String>,
    },
    InvalidValue {
        command: String,
        value: String,
        expected: &'static str,
    },
}

impl fmt::Display for CommandParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingArgument { command, expected } => {
                write!(formatter, "bezvpn {command}: expected {expected}")
            }
            Self::UnexpectedArguments { command, arguments } => {
                write!(
                    formatter,
                    "bezvpn {command}: unexpected arguments {arguments:?}"
                )
            }
            Self::InvalidValue {
                command,
                value,
                expected,
            } => write!(
                formatter,
                "bezvpn {command}: invalid value {value:?}, expected {expected}"
            ),
        }
    }
}

impl std::error::Error for CommandParseError {}

/// What the bare program answers without a set up client. Everything else is
/// the client's own command, or no command at all: `None`.
pub fn parse_command(arguments: &[String]) -> Result<Option<Command>, CommandParseError> {
    let Some(command) = arguments.first().map(String::as_str) else {
        return Ok(None);
    };
    let tail = &arguments[1..];

    match command {
        "version" | "--version" => no_arguments(command, tail, Command::Version),
        "endpoint" => return Ok(parse_endpoint(tail)),
        "telemetry" => parse_telemetry(tail),
        "web" => no_arguments(command, tail, Command::Web),
        "status" => no_arguments(command, tail, Command::Status),
        "proxy" => no_arguments(command, tail, Command::Proxy),
        "unproxy" => no_arguments(command, tail, Command::Unproxy),
        "smart-dns-health-settings" => no_arguments(command, tail, Command::SmartDnsHealthSettings),
        "diagnostics-measurements" => parse_diagnostics_measurements(tail),
        "line" => parse_line(tail),
        _ => return Ok(None),
    }
    .map(Some)
}

fn parse_line(tail: &[String]) -> Result<Command, CommandParseError> {
    let Some(action) = tail.first().map(String::as_str) else {
        return Ok(Command::Line(LineCommand::List));
    };
    let args = &tail[1..];
    let command = format!("line {action}");
    match action {
        "list" if args.is_empty() => Ok(Command::Line(LineCommand::List)),
        "status" if args.is_empty() => Ok(Command::Line(LineCommand::Status)),
        "show" => one_line_id(&command, args).map(|id| Command::Line(LineCommand::Show(id))),
        "select" => one_line_id(&command, args).map(|id| Command::Line(LineCommand::Select(id))),
        "disable" => one_line_id(&command, args).map(|id| Command::Line(LineCommand::Disable(id))),
        "delete" => one_line_id(&command, args).map(|id| Command::Line(LineCommand::Delete(id))),
        "check" => one_line_id(&command, args).map(|id| Command::Line(LineCommand::Check(id))),
        "create" => parse_line_create(args).map(|input| Command::Line(LineCommand::Create(input))),
        "update" => {
            parse_line_update(args).map(|(id, patch)| Command::Line(LineCommand::Update(id, patch)))
        }
        _ => Err(invalid(
            &command,
            action,
            "list, status, show, create, update, select, disable, delete or check",
        )),
    }
}

fn one_line_id(command: &str, args: &[String]) -> Result<String, CommandParseError> {
    match args {
        [id] if bez_platform::policy::site_rules::valid_group_id(id) => Ok(id.clone()),
        [] => Err(CommandParseError::MissingArgument {
            command: command.into(),
            expected: "line id",
        }),
        [id] => Err(invalid(command, id, "a safe non-empty line id")),
        _ => Err(unexpected(command, args)),
    }
}

fn parse_line_create(args: &[String]) -> Result<LineDefinitionInput, CommandParseError> {
    let id = args
        .first()
        .ok_or(CommandParseError::MissingArgument {
            command: "line create".into(),
            expected: "line id",
        })?
        .clone();
    if id.is_empty() {
        return Err(invalid("line create", &id, "a safe non-empty line id"));
    }
    let flags = parse_line_flags("line create", &args[1..])?;
    let candidates = flags.candidates.ok_or(CommandParseError::MissingArgument {
        command: "line create".into(),
        expected: "--candidates",
    })?;
    Ok(LineDefinitionInput {
        id,
        domains: flags.domains.unwrap_or_default(),
        candidate_endpoints: candidates,
        strategy: flags.strategy.unwrap_or(LineStrategy::LeastPing),
        fallback_endpoint: flags.fallback,
        enabled: flags.enabled.unwrap_or(true),
        selected_endpoint: flags.selected,
    })
}

fn parse_line_update(args: &[String]) -> Result<(String, LinePatch), CommandParseError> {
    let id = args
        .first()
        .ok_or(CommandParseError::MissingArgument {
            command: "line update".into(),
            expected: "line id",
        })?
        .clone();
    let flags = parse_line_flags("line update", &args[1..])?;
    Ok((
        id,
        LinePatch {
            domains: flags.domains,
            candidate_endpoints: flags.candidates,
            strategy: flags.strategy,
            fallback_endpoint: flags.fallback.map(Some),
            selected_endpoint: flags.selected.map(Some),
            enabled: flags.enabled,
        },
    ))
}

#[derive(Default)]
struct LineFlags {
    domains: Option<Vec<String>>,
    candidates: Option<Vec<String>>,
    strategy: Option<LineStrategy>,
    fallback: Option<String>,
    enabled: Option<bool>,
    selected: Option<String>,
}

fn parse_line_flags(command: &str, args: &[String]) -> Result<LineFlags, CommandParseError> {
    let mut flags = LineFlags::default();
    let mut index = 0;
    while index < args.len() {
        let current = &args[index];
        let (key, inline) = current
            .split_once('=')
            .map_or((current.as_str(), None), |(key, value)| {
                (key, Some(value.to_owned()))
            });
        let value = if let Some(value) = inline {
            value
        } else {
            index += 1;
            args.get(index)
                .cloned()
                .ok_or(CommandParseError::MissingArgument {
                    command: command.into(),
                    expected: "flag value",
                })?
        };
        match key {
            "--domains" => flags.domains = Some(csv(&value)),
            "--candidates" => flags.candidates = Some(csv(&value)),
            "--strategy" => {
                flags.strategy = Some(match value.as_str() {
                    "least-ping" => LineStrategy::LeastPing,
                    "max-speed" => LineStrategy::MaxSpeed,
                    _ => return Err(invalid(command, &value, "least-ping or max-speed")),
                })
            }
            "--fallback" => flags.fallback = Some(value),
            "--selected" => flags.selected = Some(value),
            "--enabled" => {
                flags.enabled = Some(match value.as_str() {
                    "true" => true,
                    "false" => false,
                    _ => return Err(invalid(command, &value, "true or false")),
                })
            }
            _ => return Err(invalid(command, current, "line option")),
        }
        index += 1;
    }
    Ok(flags)
}

fn csv(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

fn no_arguments<T>(command: &str, tail: &[String], value: T) -> Result<T, CommandParseError> {
    if tail.is_empty() {
        Ok(value)
    } else {
        Err(CommandParseError::UnexpectedArguments {
            command: command.to_owned(),
            arguments: tail.to_vec(),
        })
    }
}

/// Choosing a server is the client's own command.
fn parse_endpoint(tail: &[String]) -> Option<Command> {
    match tail.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] | ["status"] => Some(Command::Endpoint(EndpointCommand::Status)),
        ["list"] => Some(Command::Endpoint(EndpointCommand::List)),
        _ => None,
    }
}

fn parse_telemetry(tail: &[String]) -> Result<Command, CommandParseError> {
    match tail {
        [] => Ok(Command::Telemetry(TelemetryCommand::Status)),
        [action] if action == "status" => Ok(Command::Telemetry(TelemetryCommand::Status)),
        [action] => match action.as_str() {
            "on" => Ok(Command::Telemetry(TelemetryCommand::On)),
            "off" => Ok(Command::Telemetry(TelemetryCommand::Off)),
            _ => Err(invalid("telemetry", action, "on, off or status")),
        },
        _ => Err(unexpected("telemetry", tail)),
    }
}

fn parse_diagnostics_measurements(tail: &[String]) -> Result<Command, CommandParseError> {
    match tail {
        [] => Ok(Command::DiagnosticsMeasurements(
            DiagnosticsMeasurementsInput { network_key: None },
        )),
        [flag, value] if flag == "--network-key" => {
            non_empty("diagnostics-measurements", value, "a non-empty network key")?;
            Ok(Command::DiagnosticsMeasurements(
                DiagnosticsMeasurementsInput {
                    network_key: Some(value.clone()),
                },
            ))
        }
        [value] if value.strip_prefix("--network-key=").is_some() => {
            let network_key = value.strip_prefix("--network-key=").unwrap_or_default();
            non_empty(
                "diagnostics-measurements",
                network_key,
                "a non-empty network key",
            )?;
            Ok(Command::DiagnosticsMeasurements(
                DiagnosticsMeasurementsInput {
                    network_key: Some(network_key.to_owned()),
                },
            ))
        }
        _ => Err(unexpected("diagnostics-measurements", tail)),
    }
}

fn non_empty(command: &str, value: &str, expected: &'static str) -> Result<(), CommandParseError> {
    if value.is_empty() {
        Err(invalid(command, value, expected))
    } else {
        Ok(())
    }
}

fn invalid(command: &str, value: &str, expected: &'static str) -> CommandParseError {
    CommandParseError::InvalidValue {
        command: command.to_owned(),
        value: value.to_owned(),
        expected,
    }
}

fn unexpected(command: &str, arguments: &[String]) -> CommandParseError {
    CommandParseError::UnexpectedArguments {
        command: command.to_owned(),
        arguments: arguments.to_vec(),
    }
}

#[cfg(test)]
mod tests;
