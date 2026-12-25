use std::fmt;

use bez_platform::line_state::LineStrategy;
use bez_runtime::lines::LinePatch;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Interactive,
    BootstrapInstall,
    Version,
    Install,
    Activate(Activation),
    Custom(CustomCommand),
    RoutesRefresh,
    SiteRulesRefresh,
    PolicySync,
    ExitCountry(ExitCountryInput),
    Endpoint(EndpointCommand),
    Telemetry(TelemetryCommand),
    Web,
    Update,
    Upgrade,
    AutoUpdate(AutoUpdateCommand),
    Off,
    Status,
    Logs,
    Check,
    Cline,
    Proxy,
    ProxyMode(ProxyModeCommand),
    Profile(Profile),
    ProfileApply(ProfileApplyInput),
    Connection(ConnectionMode),
    Unproxy,
    Vpn(VpnCommand),
    ServicePrepare,
    SmartDnsHealth(SmartDnsHealthCommand),
    SmartDnsHealthSettings,
    DiagnosticsMeasurements(DiagnosticsMeasurementsInput),
    ServiceSmartDns(ServiceName),
    ServiceDnsRestore(ServiceName),
    SetupPrivileges,
    Hosts(HostsCommand),
    Network(NetworkCommand),
    Heal(HealCommand),
    Codex(CodexInput),
    Line(LineCommand),
    Unknown {
        name: String,
        arguments: Vec<String>,
    },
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Activation {
    pub profile: Profile,
    pub scope: ActivationScope,
    pub offline: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Smart,
    All,
    Ru,
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivationScope {
    Local,
    Global,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CustomCommand {
    Activate(ActivationScope),
    Policy(CustomPolicyAction),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustomPolicyAction {
    Show,
    Path,
    Edit,
    Web,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitCountryInput {
    pub profile: Profile,
    pub country: String,
    pub ai_settings_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndpointCommand {
    Status,
    List,
    Auto(EndpointStrategy),
    Pin(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointStrategy {
    LeastPing,
    MaxSpeed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelemetryCommand {
    On,
    Off,
    Status,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoUpdateCommand {
    On,
    Off,
    Status,
    Check,
    Now,
    Reconcile,
    Run,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyModeCommand {
    Get,
    Set(ProxyTransport),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyTransport {
    Http,
    Socks,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionMode {
    Off,
    Global,
    Http,
    Socks,
    Vpn,
    SmartDns,
    Local,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VpnCommand {
    On(VpnBackend),
    Off,
    Status,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VpnBackend {
    Auto,
    Xray,
    SingBox,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmartDnsHealthCommand {
    Get,
    Set(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagnosticsMeasurementsInput {
    pub network_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostsCommand {
    Status,
    Sync,
    Select(HostsEdge),
    Off,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostsEdge {
    Vpn2,
    Vusa,
    Fin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkCommand {
    Status,
    Brief,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealCommand {
    Status,
    On,
    Off,
    Test { url: String },
    Replay { har: String },
    Drop { host: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileApplyInput {
    pub profile: Profile,
    pub stage: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceName(pub String);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodexInput {
    pub arguments: Vec<String>,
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
                write!(formatter, "bez {command}: expected {expected}")
            }
            Self::UnexpectedArguments { command, arguments } => {
                write!(
                    formatter,
                    "bez {command}: unexpected arguments {arguments:?}"
                )
            }
            Self::InvalidValue {
                command,
                value,
                expected,
            } => write!(
                formatter,
                "bez {command}: invalid value {value:?}, expected {expected}"
            ),
        }
    }
}

impl std::error::Error for CommandParseError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandOutput {
    Empty,
    Text(String),
    Lines(Vec<String>),
    Json(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandResult {
    pub output: CommandOutput,
}

pub fn format_result(result: &CommandResult) -> String {
    match &result.output {
        CommandOutput::Empty => String::new(),
        CommandOutput::Text(text) | CommandOutput::Json(text) => text.clone(),
        CommandOutput::Lines(lines) => lines.join("\n"),
    }
}

pub fn parse_command(arguments: &[String]) -> Result<Command, CommandParseError> {
    let Some(command) = arguments.first().map(String::as_str) else {
        return Ok(Command::Interactive);
    };
    let tail = &arguments[1..];

    match command {
        "bootstrap-install" if arguments.len() == 1 => Ok(Command::BootstrapInstall),
        "version" | "--version" => no_arguments(command, tail, Command::Version),
        "install" => no_arguments(command, tail, Command::Install),
        "smart" | "all" | "full" | "ru" => parse_activation(command, tail),
        "custom" => parse_custom(tail),
        "routes-refresh" => no_arguments(command, tail, Command::RoutesRefresh),
        "site-rules-refresh" => no_arguments(command, tail, Command::SiteRulesRefresh),
        "policy-sync" => no_arguments(command, tail, Command::PolicySync),
        "exit-country" => parse_exit_country(tail),
        "endpoint" => parse_endpoint(tail),
        "telemetry" => parse_telemetry(tail),
        "web" => no_arguments(command, tail, Command::Web),
        "update" => no_arguments(command, tail, Command::Update),
        "upgrade" => no_arguments(command, tail, Command::Upgrade),
        "auto-update" => parse_auto_update(tail),
        "off" => no_arguments(command, tail, Command::Off),
        "status" => no_arguments(command, tail, Command::Status),
        "logs" => no_arguments(command, tail, Command::Logs),
        "check" => no_arguments(command, tail, Command::Check),
        "cline" => no_arguments(command, tail, Command::Cline),
        "proxy" => no_arguments(command, tail, Command::Proxy),
        "proxy-mode" => parse_proxy_mode(tail),
        "profile" => parse_profile_command(tail),
        "profile-apply" => parse_profile_apply(tail),
        "connection" | "tray-connection" => parse_connection(tail),
        "unproxy" => no_arguments(command, tail, Command::Unproxy),
        "vpn" => parse_vpn(tail),
        "service-prepare" => no_arguments(command, tail, Command::ServicePrepare),
        "smart-dns-health" => parse_smart_dns_health(tail),
        "smart-dns-health-settings" if tail.is_empty() => Ok(Command::SmartDnsHealthSettings),
        "diagnostics-measurements" => parse_diagnostics_measurements(tail),
        "service-smart-dns" => parse_service_name(command, tail, true),
        "service-dns-restore" => parse_service_name(command, tail, false),
        "setup-privileges" => no_arguments(command, tail, Command::SetupPrivileges),
        "hosts" => parse_hosts(tail),
        "network" => parse_network(tail),
        "heal" => parse_heal(tail),
        "codex" => Ok(Command::Codex(CodexInput {
            arguments: tail.to_vec(),
        })),
        "line" => parse_line(tail),
        _ => Ok(Command::Unknown {
            name: command.to_owned(),
            arguments: tail.to_vec(),
        }),
    }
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

fn parse_activation(command: &str, tail: &[String]) -> Result<Command, CommandParseError> {
    let profile = match command {
        "smart" => Profile::Smart,
        "all" | "full" => Profile::All,
        "ru" => Profile::Ru,
        _ => unreachable!("activation command is matched before parsing"),
    };
    let mut scope = ActivationScope::Global;
    let mut offline = false;
    for argument in tail {
        match argument.as_str() {
            "--offline" => offline = true,
            "--local" | "--no-system-proxy" => scope = ActivationScope::Local,
            "--global" => scope = ActivationScope::Global,
            _ => {
                return Err(CommandParseError::InvalidValue {
                    command: command.to_owned(),
                    value: argument.clone(),
                    expected: "--offline, --local, --no-system-proxy or --global",
                })
            }
        }
    }
    Ok(Command::Activate(Activation {
        profile,
        scope,
        offline,
    }))
}

fn parse_custom(tail: &[String]) -> Result<Command, CommandParseError> {
    match tail {
        [] => Ok(Command::Custom(CustomCommand::Activate(
            ActivationScope::Global,
        ))),
        [action] => match action.as_str() {
            "local" => Ok(Command::Custom(CustomCommand::Activate(
                ActivationScope::Local,
            ))),
            "global" => Ok(Command::Custom(CustomCommand::Activate(
                ActivationScope::Global,
            ))),
            "show" => Ok(Command::Custom(CustomCommand::Policy(
                CustomPolicyAction::Show,
            ))),
            "path" => Ok(Command::Custom(CustomCommand::Policy(
                CustomPolicyAction::Path,
            ))),
            "edit" => Ok(Command::Custom(CustomCommand::Policy(
                CustomPolicyAction::Edit,
            ))),
            "web" => Ok(Command::Custom(CustomCommand::Policy(
                CustomPolicyAction::Web,
            ))),
            _ => Err(invalid(
                "custom",
                action,
                "local, global, show, path, edit or web",
            )),
        },
        _ => Err(unexpected("custom", tail)),
    }
}

fn parse_exit_country(tail: &[String]) -> Result<Command, CommandParseError> {
    if tail.len() < 2 {
        return Err(CommandParseError::MissingArgument {
            command: "exit-country".into(),
            expected: "PROFILE COUNTRY [LEGACY_AI_SETTINGS_JSON]",
        });
    }
    if tail.len() > 3 {
        return Err(unexpected("exit-country", tail));
    }
    let profile = parse_profile(&tail[0], "exit-country")?;
    if profile == Profile::All && tail[0] == "full" {
        return Err(invalid(
            "exit-country",
            &tail[0],
            "smart, all, ru or custom",
        ));
    }
    non_empty("exit-country", &tail[1], "country|auto")?;
    if let Some(legacy) = tail.get(2) {
        non_empty("exit-country", legacy, "legacy settings JSON")?;
    }
    Ok(Command::ExitCountry(ExitCountryInput {
        profile,
        country: tail[1].clone(),
        ai_settings_json: tail.get(2).cloned().unwrap_or_else(|| "null".into()),
    }))
}

fn parse_endpoint(tail: &[String]) -> Result<Command, CommandParseError> {
    match tail {
        [] => Ok(Command::Endpoint(EndpointCommand::Status)),
        [action] if action == "status" => Ok(Command::Endpoint(EndpointCommand::Status)),
        [action] if action == "list" => Ok(Command::Endpoint(EndpointCommand::List)),
        [action] if action == "auto" => Ok(Command::Endpoint(EndpointCommand::Auto(
            EndpointStrategy::LeastPing,
        ))),
        [action, strategy] if action == "auto" => {
            let strategy = match strategy.as_str() {
                "leastping" => EndpointStrategy::LeastPing,
                "maxspeed" => EndpointStrategy::MaxSpeed,
                _ => return Err(invalid("endpoint auto", strategy, "leastping or maxspeed")),
            };
            Ok(Command::Endpoint(EndpointCommand::Auto(strategy)))
        }
        [endpoint] => {
            non_empty("endpoint", endpoint, "endpoint name")?;
            Ok(Command::Endpoint(EndpointCommand::Pin(endpoint.clone())))
        }
        _ => Err(unexpected("endpoint", tail)),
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

fn parse_auto_update(tail: &[String]) -> Result<Command, CommandParseError> {
    let action = tail.first().map(String::as_str).unwrap_or("status");
    let command = match action {
        "on" => AutoUpdateCommand::On,
        "off" => AutoUpdateCommand::Off,
        "status" => AutoUpdateCommand::Status,
        "check" => AutoUpdateCommand::Check,
        "now" => AutoUpdateCommand::Now,
        "reconcile" => AutoUpdateCommand::Reconcile,
        "run" => AutoUpdateCommand::Run,
        _ => {
            return Err(invalid(
                "auto-update",
                action,
                "on, off, status, check, now, reconcile or run",
            ))
        }
    };
    if tail.len() > 1 {
        return Err(unexpected("auto-update", tail));
    }
    Ok(Command::AutoUpdate(command))
}

fn parse_proxy_mode(tail: &[String]) -> Result<Command, CommandParseError> {
    match tail {
        [] => Ok(Command::ProxyMode(ProxyModeCommand::Get)),
        [mode] => {
            let mode = match mode.as_str() {
                "http" => ProxyTransport::Http,
                "socks" => ProxyTransport::Socks,
                _ => return Err(invalid("proxy-mode", mode, "http or socks")),
            };
            Ok(Command::ProxyMode(ProxyModeCommand::Set(mode)))
        }
        _ => Err(unexpected("proxy-mode", tail)),
    }
}

fn parse_profile_command(tail: &[String]) -> Result<Command, CommandParseError> {
    match tail {
        [profile] => Ok(Command::Profile(parse_profile(profile, "profile")?)),
        [] => Err(CommandParseError::MissingArgument {
            command: "profile".into(),
            expected: "smart, full, all, ru or custom",
        }),
        _ => Err(unexpected("profile", tail)),
    }
}

fn parse_profile_apply(tail: &[String]) -> Result<Command, CommandParseError> {
    match tail {
        [profile, stage] => {
            non_empty("profile-apply", stage, "staging directory")?;
            Ok(Command::ProfileApply(ProfileApplyInput {
                profile: parse_profile(profile, "profile-apply")?,
                stage: stage.clone(),
            }))
        }
        [] | [_] => Err(CommandParseError::MissingArgument {
            command: "profile-apply".into(),
            expected: "PROFILE STAGING_DIRECTORY",
        }),
        _ => Err(unexpected("profile-apply", tail)),
    }
}

fn parse_connection(tail: &[String]) -> Result<Command, CommandParseError> {
    match tail {
        [mode] => {
            let mode = match mode.as_str() {
                "off" => ConnectionMode::Off,
                "global" => ConnectionMode::Global,
                "http" => ConnectionMode::Http,
                "socks" => ConnectionMode::Socks,
                "vpn" => ConnectionMode::Vpn,
                "smart-dns" => ConnectionMode::SmartDns,
                "local" => ConnectionMode::Local,
                _ => {
                    return Err(invalid(
                        "connection",
                        mode,
                        "off, global, http, socks, vpn, smart-dns or local",
                    ))
                }
            };
            Ok(Command::Connection(mode))
        }
        [] => Err(CommandParseError::MissingArgument {
            command: "connection".into(),
            expected: "off, global, http, socks, vpn, smart-dns or local",
        }),
        _ => Err(unexpected("connection", tail)),
    }
}

fn parse_vpn(tail: &[String]) -> Result<Command, CommandParseError> {
    let action = tail.first().map(String::as_str).unwrap_or("status");
    match action {
        "status" if tail.len() == 1 || tail.is_empty() => Ok(Command::Vpn(VpnCommand::Status)),
        "off" if tail.len() == 1 => Ok(Command::Vpn(VpnCommand::Off)),
        "on" if tail.len() == 1 || tail.len() == 2 => {
            let backend = match tail.get(1).map(String::as_str).unwrap_or("auto") {
                "auto" => VpnBackend::Auto,
                "xray" => VpnBackend::Xray,
                "sing-box" => VpnBackend::SingBox,
                value => return Err(invalid("vpn on", value, "auto, xray or sing-box")),
            };
            Ok(Command::Vpn(VpnCommand::On(backend)))
        }
        _ => Err(unexpected("vpn", tail)),
    }
}

fn parse_smart_dns_health(tail: &[String]) -> Result<Command, CommandParseError> {
    match tail {
        [action] if action == "get" => Ok(Command::SmartDnsHealth(SmartDnsHealthCommand::Get)),
        [action, settings] if action == "set" => {
            non_empty("smart-dns-health set", settings, "settings JSON")?;
            Ok(Command::SmartDnsHealth(SmartDnsHealthCommand::Set(
                settings.clone(),
            )))
        }
        [action] => Err(invalid(
            "smart-dns-health",
            action,
            "get or set SETTINGS_JSON",
        )),
        [] => Err(CommandParseError::MissingArgument {
            command: "smart-dns-health".into(),
            expected: "get or set SETTINGS_JSON",
        }),
        _ => Err(unexpected("smart-dns-health", tail)),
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

fn parse_service_name(
    command: &str,
    tail: &[String],
    allow_empty: bool,
) -> Result<Command, CommandParseError> {
    match tail {
        [service] => {
            if !allow_empty {
                non_empty(command, service, "network service")?;
            }
            let value = ServiceName(service.clone());
            if command == "service-smart-dns" {
                Ok(Command::ServiceSmartDns(value))
            } else {
                Ok(Command::ServiceDnsRestore(value))
            }
        }
        [] => Err(CommandParseError::MissingArgument {
            command: command.into(),
            expected: "network service",
        }),
        _ => Err(unexpected(command, tail)),
    }
}

fn parse_hosts(tail: &[String]) -> Result<Command, CommandParseError> {
    match tail {
        [] => Ok(Command::Hosts(HostsCommand::Status)),
        [action] if action == "status" => Ok(Command::Hosts(HostsCommand::Status)),
        [action] if action == "sync" => Ok(Command::Hosts(HostsCommand::Sync)),
        [action] if action == "off" => Ok(Command::Hosts(HostsCommand::Off)),
        [edge] => {
            let edge = match edge.as_str() {
                "vpn2" => HostsEdge::Vpn2,
                "vusa" => HostsEdge::Vusa,
                "fin" => HostsEdge::Fin,
                _ => {
                    return Err(invalid(
                        "hosts",
                        edge,
                        "status, sync, vpn2, vusa, fin or off",
                    ))
                }
            };
            Ok(Command::Hosts(HostsCommand::Select(edge)))
        }
        _ => Err(unexpected("hosts", tail)),
    }
}

fn parse_network(tail: &[String]) -> Result<Command, CommandParseError> {
    match tail {
        [] => Ok(Command::Network(NetworkCommand::Status)),
        [mode] if mode == "--brief" => Ok(Command::Network(NetworkCommand::Brief)),
        _ => Err(unexpected("network", tail)),
    }
}

fn parse_heal(tail: &[String]) -> Result<Command, CommandParseError> {
    match tail {
        [] => Ok(Command::Heal(HealCommand::Status)),
        [action] if action == "status" || action == "list" => {
            Ok(Command::Heal(HealCommand::Status))
        }
        [action] if action == "on" => Ok(Command::Heal(HealCommand::On)),
        [action] if action == "off" => Ok(Command::Heal(HealCommand::Off)),
        [action, value] if action == "test" => {
            non_empty("heal test", value, "HTTPS URL")?;
            Ok(Command::Heal(HealCommand::Test { url: value.clone() }))
        }
        [action, value] if action == "replay" => {
            non_empty("heal replay", value, "HAR file")?;
            Ok(Command::Heal(HealCommand::Replay { har: value.clone() }))
        }
        [action, value] if action == "drop" => {
            non_empty("heal drop", value, "host")?;
            Ok(Command::Heal(HealCommand::Drop {
                host: value.clone(),
            }))
        }
        [action] => Err(invalid(
            "heal",
            action,
            "on, off, status, list, test URL, replay HAR or drop HOST",
        )),
        _ => Err(unexpected("heal", tail)),
    }
}

fn parse_profile(value: &str, command: &str) -> Result<Profile, CommandParseError> {
    match value {
        "smart" => Ok(Profile::Smart),
        "all" | "full" => Ok(Profile::All),
        "ru" => Ok(Profile::Ru),
        "custom" => Ok(Profile::Custom),
        _ => Err(invalid(command, value, "smart, all, full, ru or custom")),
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
mod tests {
    use super::*;

    fn parse(arguments: &[&str]) -> Command {
        parse_command(
            &arguments
                .iter()
                .map(|value| (*value).into())
                .collect::<Vec<_>>(),
        )
        .expect("command should parse")
    }

    #[test]
    fn preserves_activation_aliases_and_scope_flags() {
        assert_eq!(
            parse(&["full", "--local"]),
            Command::Activate(Activation {
                profile: Profile::All,
                scope: ActivationScope::Local,
                offline: false,
            })
        );
        assert_eq!(
            parse(&["ru", "--offline", "--global"]),
            Command::Activate(Activation {
                profile: Profile::Ru,
                scope: ActivationScope::Global,
                offline: true,
            })
        );
    }

    #[test]
    fn applies_old_defaults() {
        assert_eq!(parse(&[]), Command::Interactive);
        assert_eq!(
            parse(&["endpoint"]),
            Command::Endpoint(EndpointCommand::Status)
        );
        assert_eq!(
            parse(&["auto-update"]),
            Command::AutoUpdate(AutoUpdateCommand::Status)
        );
        assert_eq!(parse(&["vpn"]), Command::Vpn(VpnCommand::Status));
        assert_eq!(parse(&["hosts"]), Command::Hosts(HostsCommand::Status));
        assert_eq!(parse(&["heal", "list"]), Command::Heal(HealCommand::Status));
    }

    #[test]
    fn keeps_opaque_json_and_forwarded_codex_arguments_typed() {
        assert_eq!(
            parse(&["smart-dns-health", "set", "{\"mode\":\"warn\"}"]),
            Command::SmartDnsHealth(SmartDnsHealthCommand::Set("{\"mode\":\"warn\"}".into(),))
        );
        assert_eq!(
            parse(&["codex", "--model", "example"]),
            Command::Codex(CodexInput {
                arguments: vec!["--model".into(), "example".into()],
            })
        );
        assert_eq!(
            parse(&["smart-dns-health-settings"]),
            Command::SmartDnsHealthSettings
        );
    }

    #[test]
    fn parses_diagnostics_measurements_network_filter_forms() {
        assert_eq!(
            parse(&["diagnostics-measurements"]),
            Command::DiagnosticsMeasurements(DiagnosticsMeasurementsInput { network_key: None })
        );
        assert_eq!(
            parse(&["diagnostics-measurements", "--network-key", "wifi-red"]),
            Command::DiagnosticsMeasurements(DiagnosticsMeasurementsInput {
                network_key: Some("wifi-red".into()),
            })
        );
        assert_eq!(
            parse(&["diagnostics-measurements", "--network-key=wifi-red"]),
            Command::DiagnosticsMeasurements(DiagnosticsMeasurementsInput {
                network_key: Some("wifi-red".into()),
            })
        );
    }

    #[test]
    fn rejects_invalid_diagnostics_measurements_arguments() {
        assert!(matches!(
            parse_command(&[
                "diagnostics-measurements".into(),
                "--network-key".into(),
                "".into()
            ]),
            Err(CommandParseError::InvalidValue { .. })
        ));
        assert!(matches!(
            parse_command(&["diagnostics-measurements".into(), "--unexpected".into()]),
            Err(CommandParseError::UnexpectedArguments { .. })
        ));
    }

    #[test]
    fn rejects_malformed_known_commands_and_keeps_unknown_dispatch_explicit() {
        assert!(matches!(
            parse_command(&["vpn".into(), "on".into(), "unexpected".into()]),
            Err(CommandParseError::InvalidValue { .. })
        ));
        assert_eq!(
            parse(&["future-command"]),
            Command::Unknown {
                name: "future-command".into(),
                arguments: vec![],
            }
        );
    }

    #[test]
    fn main_country_command_does_not_require_legacy_ai_payload() {
        assert!(
            matches!(parse(&["exit-country","smart","auto"]), Command::ExitCountry(value) if value.ai_settings_json == "null")
        );
    }

    #[test]
    fn parses_line_management_commands_with_stable_status_entrypoint() {
        assert_eq!(parse(&["line", "list"]), Command::Line(LineCommand::List));
        assert_eq!(
            parse(&["line", "status"]),
            Command::Line(LineCommand::Status)
        );
        assert_eq!(
            parse(&["line", "show", "main"]),
            Command::Line(LineCommand::Show("main".into()))
        );
        assert_eq!(
            parse(&["line", "show", "bez-ai-us"]),
            Command::Line(LineCommand::Show("bez-ai-us".into()))
        );
    }

    #[test]
    fn formats_results_without_side_effects() {
        assert_eq!(
            format_result(&CommandResult {
                output: CommandOutput::Lines(vec!["first".into(), "second".into()]),
            }),
            "first\nsecond"
        );
        assert_eq!(
            format_result(&CommandResult {
                output: CommandOutput::Json("{\"ok\":true}".into()),
            }),
            "{\"ok\":true}"
        );
    }
}
