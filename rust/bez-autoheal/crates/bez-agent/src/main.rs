pub mod browser_recovery;
pub mod commands;
mod desktop_dns_bundle;
pub mod gateway_cli;
pub mod legacy;
pub mod native_cli;
pub mod runtime_cli;
pub mod web;

use bez_domain::{
    ActiveLease, CandidateState, NetworkContext, NetworkKind, SelectorCapability, SelectorState,
    State,
};
use bez_platform::adapters::macos_live::DesktopSnapshot;
use bez_platform::adapters::macos_user_cli::{self, TelemetryAction};
use bez_platform::line_state::{Line, LineState, LineStore};
use bez_probes::SocksProbeExecutor;
use bez_runtime::lines::{
    plan_check, plan_create, plan_delete, plan_disable, plan_select, plan_update,
};
use bez_runtime::{
    health, EnvironmentNetworkIdentityAdapter, Runtime, RuntimeConfig, XraySelectorAdapter,
    XraySupervisorAdapter,
};
use bez_telemetry::LogSink;
use clap::{Parser, Subcommand};
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Parser)]
#[command(name = "bez", about = "Unified low-memory Rust autoheal controller")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start the one-process controller.
    Run {
        #[arg(long)]
        observe_only: bool,
        /// Separate loopback port for an isolated observe-only canary.
        #[arg(long, default_value_t = web::DEFAULT_WEB_PORT)]
        web_port: u16,
    },
    /// Serve the installed desktop UI independently of the background probe loop.
    Serve {
        #[arg(long, default_value_t = web::DEFAULT_WEB_PORT)]
        port: u16,
        #[arg(long, hide = true, requires = "passive_stop_sha")]
        passive_lease: Option<String>,
        #[arg(long, hide = true, requires = "passive_lease")]
        passive_stop_sha: Option<String>,
    },
    /// Print the current bootstrap state and invariants.
    Status,
    /// Explain the probe contract without touching a live route.
    Probe {
        #[arg(default_value = "codex")]
        service: String,
    },
    /// Check that the local runtime can be composed.
    Doctor,
    /// Show telemetry dimensions and delivery constraints.
    Telemetry,
    /// Print the install boundary. Installation is intentionally an adapter step.
    Install,
    /// Emit the canonical managed hosts block as JSON.
    HostsPlan {
        #[arg(long, default_value = "vusa")]
        edge: String,
        #[arg(long)]
        address: String,
    },
    /// Resolve a domain through the canonical Smart DNS policy.
    SmartRoute { host: String },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    if let Some(output) = desktop_dns_bundle::check(&arguments, std::io::stdin().lock())? {
        print!("{output}");
        return Ok(());
    }
    if let Some(message) = native_cli::smart_dns_unavailable(cfg!(windows), &arguments) {
        return Err(message.into());
    }
    if let Some(result) = browser_recovery::dispatch(&arguments) {
        return result.map_err(|error| -> Box<dyn std::error::Error> { error });
    }
    tracing_subscriber::fmt()
        .with_env_filter("bez_agent=info")
        .with_target(false)
        .try_init()
        .ok();

    if let Some(output) = bez_plan::execute(&arguments, std::io::stdin().lock())? {
        print!("{output}");
        return Ok(());
    }
    if let Some(output) = gateway_cli::execute(&arguments).await? {
        print!("{output}");
        return Ok(());
    }
    if cfg!(any(target_os = "macos", windows))
        && std::env::var_os("BEZ_DESKTOP_STATE_DIR").is_none()
    {
        let path = native_cli::state_dir().map_err(|e| -> Box<dyn std::error::Error> { e })?;
        std::env::set_var("BEZ_DESKTOP_STATE_DIR", &path);
    }
    if runtime_cli::supports(&arguments) {
        let output =
            runtime_cli::execute(&arguments).map_err(|e| -> Box<dyn std::error::Error> { e })?;
        print!("{output}");
        return Ok(());
    }
    if native_cli::available() && arguments.first().map(String::as_str) == Some("codex") {
        native_cli::launch_codex(&arguments[1..])
            .map_err(|error| -> Box<dyn std::error::Error> { error })?;
        return Ok(());
    }
    if native_cli::supports(&arguments) {
        let output =
            native_cli::execute(&arguments).map_err(|e| -> Box<dyn std::error::Error> { e })?;
        print!("{output}");
        return Ok(());
    }
    if arguments.first().map(String::as_str) == Some("smart-dns-config") {
        print_smart_dns_config(&arguments[1..])?;
        return Ok(());
    }
    if dispatch_typed_command(&arguments)? {
        return Ok(());
    }

    let cli = Cli::parse();
    match cli.command {
        Command::Run {
            observe_only,
            web_port,
        } => run_agent(observe_only, web_port).await?,
        Command::Serve { port, passive_lease, passive_stop_sha } => {
            if let (Some(lease), Some(stop_sha)) = (passive_lease, passive_stop_sha) {
                #[cfg(target_os = "macos")]
                {
                    if port != web::DEFAULT_WEB_PORT { return Err("passive recovery requires the fixed desktop port".into()); }
                    let witness=native_cli::authorize_passive_expiry(&lease,&stop_sha).map_err(|error| -> Box<dyn std::error::Error> { error })?;
                    web::passive_expiry::serve(port, || witness.still_matches()).await?;
                }
                #[cfg(not(target_os = "macos"))]
                { let _=(lease,stop_sha); return Err("passive recovery requires macOS".into()); }
            } else {
                #[cfg(target_os = "macos")]
                native_cli::require_desktop_start_without_stop().map_err(|error| -> Box<dyn std::error::Error> { error })?;
                serve_desktop(port).await?;
            }
        },
        Command::Status => print_status()?,
        Command::Probe { service } => print_probe(&service),
        Command::Doctor => print_doctor(),
        Command::Telemetry => print_telemetry(),
        Command::Install => print_install(),
        Command::HostsPlan { edge, address } => print_hosts_plan(&edge, &address)?,
        Command::SmartRoute { host } => print_smart_route(&host)?,
    }
    Ok(())
}

fn print_smart_dns_config(arguments: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut platform = None;
    let mut cache = None;
    let mut socks_port = None;
    let mut go_resolver = None;
    let mut index = 0;
    while index < arguments.len() {
        let value = arguments[index].as_str();
        let target = match value {
            "--platform" => &mut platform,
            "--cache" => &mut cache,
            "--socks-port" => &mut socks_port,
            "--go-resolver" => &mut go_resolver,
            _ => return Err(format!("unknown smart-dns-config argument: {value}").into()),
        };
        index += 1;
        let argument = arguments
            .get(index)
            .ok_or_else(|| format!("missing value for {value}"))?;
        *target = Some(argument.clone());
        index += 1;
    }
    let platform = platform.ok_or("missing --platform")?;
    let cache = cache.ok_or("missing --cache")?;
    let socks_port = socks_port.ok_or("missing --socks-port")?.parse::<u16>()?;
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input)?;
    let payload: serde_json::Value = serde_json::from_str(&input)?;
    use bez_platform::policy::smart_dns::{
        compile_smart_dns_config, compile_smart_dns_go_transport,
    };
    let cache = std::path::Path::new(&cache);
    let config = match go_resolver {
        Some(endpoint) => compile_smart_dns_go_transport(
            &payload,
            &platform,
            cache,
            socks_port,
            endpoint.parse()?,
        )?,
        None => compile_smart_dns_config(&payload, &platform, cache, socks_port)?,
    };
    println!("{}", serde_json::to_string(&config)?);
    Ok(())
}

fn dispatch_typed_command(arguments: &[String]) -> Result<bool, Box<dyn std::error::Error>> {
    if arguments.is_empty() {
        return Ok(false);
    }
    if matches!(
        arguments.first().map(String::as_str),
        Some("help" | "--help" | "-h")
    ) {
        if std::env::var_os("BEZ_NATIVE_CLI").is_some() {
            let legacy_args = vec!["help".to_owned()];
            if let Some(output) = legacy::execute(
                commands::Command::Unknown {
                    name: "help".into(),
                    arguments: vec![],
                },
                &legacy_args,
            )? {
                print!("{output}");
            }
            return Ok(true);
        }
        if arguments[0] == "help" {
            use clap::CommandFactory;
            Cli::command().print_help()?;
            println!();
            return Ok(true);
        }
        return Ok(false);
    }
    // Preserve the installed Bash CLI's human-readable default contract.
    // New typed native JSON is opt-in and does not invoke the platform bridge.
    let json_args = arguments.iter().map(String::as_str).collect::<Vec<_>>();
    let force_json = matches!(
        json_args.as_slice(),
        ["status", "--json"] | ["endpoint", "status", "--json"] | ["endpoint", "list", "--json"]
    );
    let parsed = if force_json {
        &arguments[..arguments.len() - 1]
    } else {
        arguments
    };
    // Native lifecycle and read-only tools must not be swallowed by the
    // compatibility parser's Unknown variant, even without a platform adapter.
    if matches!(
        arguments.first().map(String::as_str),
        Some(
            "run"
                | "serve"
                | "--help"
                | "-h"
                | "help"
                | "probe"
                | "doctor"
                | "hosts-plan"
                | "smart-route"
        )
    ) {
        return Ok(false);
    }
    let command = match commands::parse_command(parsed) {
        Ok(command) => command,
        Err(_) => return Ok(false),
    };
    match command {
        commands::Command::Version => {
            // The installed Bash CLI and auto-updater consume a plain version
            // string (without a "bez " prefix). Preserve that wire contract.
            println!("{}", native_cli::release_version());
            Ok(true)
        }
        commands::Command::Status => {
            if !force_json && std::env::var_os("BEZ_NATIVE_CLI").is_some() {
                if let Some(output) = legacy::execute(commands::Command::Status, arguments)? {
                    print!("{output}");
                }
            } else {
                print_status()?;
            }
            Ok(true)
        }
        commands::Command::Endpoint(
            commands::EndpointCommand::Status | commands::EndpointCommand::List,
        ) => {
            if !force_json && std::env::var_os("BEZ_NATIVE_CLI").is_some() {
                if let Some(output) = legacy::execute(command, arguments)? {
                    print!("{output}");
                }
                return Ok(true);
            }
            let wants_list = matches!(
                command,
                commands::Command::Endpoint(commands::EndpointCommand::List)
            );
            if let Some(desktop) = native_desktop_snapshot()? {
                let mut value = serde_json::json!({
                    "schema": "bez.native.endpoint.v1",
                    "selected": desktop.selected_endpoint,
                    "active": serde_json::Value::Null,
                    "activeVerified": false,
                    "strategy": if desktop.selected_endpoint == "auto-maxspeed" {
                        "maxspeed"
                    } else { "leastping" }
                });
                if wants_list {
                    let path = std::env::var_os("BEZ_XRAY_CONFIG")
                        .map(PathBuf::from)
                        .or_else(|| {
                            std::env::var_os("BEZ_DESKTOP_STATE_DIR")
                                .map(PathBuf::from)
                                .or_else(|| {
                                    std::env::var_os("HOME").map(|home| {
                                        PathBuf::from(home)
                                            .join("Library/Application Support/BezVPN")
                                    })
                                })
                                .map(|dir| dir.join("config.json"))
                        })
                        .ok_or("missing native Xray configuration path")?;
                    let candidates = bez_probes::xray_config::read_probe_map(&path)?
                        .into_keys()
                        .collect::<Vec<_>>();
                    value["candidates"] = serde_json::json!(candidates);
                }
                println!("{}", serde_json::to_string_pretty(&value)?);
            } else if let Some(output) = legacy::execute(command, arguments)? {
                println!("{output}");
            }
            Ok(true)
        }
        commands::Command::Telemetry(action) => {
            if let Some(dir) = native_desktop_state_dir() {
                let action = match action {
                    commands::TelemetryCommand::On => TelemetryAction::On,
                    commands::TelemetryCommand::Off => TelemetryAction::Off,
                    commands::TelemetryCommand::Status => TelemetryAction::Status,
                };
                println!("{}", macos_user_cli::telemetry(&dir, action)?);
            } else if let Some(output) =
                legacy::execute(commands::Command::Telemetry(action), arguments)?
            {
                print!("{output}");
            }
            Ok(true)
        }
        commands::Command::Proxy => {
            if let Some(desktop) = native_desktop_snapshot()? {
                println!("{}", macos_user_cli::proxy_exports(&desktop));
            } else if let Some(output) = legacy::execute(commands::Command::Proxy, arguments)? {
                print!("{output}");
            }
            Ok(true)
        }
        commands::Command::Unproxy => {
            println!("{}", macos_user_cli::unproxy_exports());
            Ok(true)
        }
        commands::Command::Web => {
            if let Some(output) = legacy::execute(commands::Command::Web, arguments)? {
                print!("{output}");
            } else {
                print_web_preview()?;
            }
            Ok(true)
        }
        commands::Command::DiagnosticsMeasurements(input) => {
            print_diagnostics_measurements(input.network_key.as_deref())?;
            Ok(true)
        }
        commands::Command::SmartDnsHealthSettings => {
            print_smart_dns_health_settings()?;
            Ok(true)
        }
        commands::Command::Line(line_command) => {
            print_line_command(line_command)?;
            Ok(true)
        }
        command => {
            if let Some(output) = legacy::execute(command, arguments)? {
                println!("{output}");
            }
            Ok(true)
        }
    }
}

fn print_smart_dns_health_settings() -> Result<(), Box<dyn std::error::Error>> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input)?;
    let value: serde_json::Value = serde_json::from_str(&input)?;
    let object = value
        .as_object()
        .ok_or("Smart DNS health settings must be a JSON object")?;
    let allowed = [
        "mode",
        "timeout",
        "attempts",
        "retryDelay",
        "interval",
        "grace",
    ];
    if object.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err("Smart DNS health settings contain an unknown field".into());
    }
    let defaults = serde_json::json!({
        "mode": "warn",
        "timeout": 12,
        "attempts": 2,
        "retryDelay": 1,
        "interval": 60,
        "grace": 2
    });
    let mut normalized = defaults.as_object().cloned().ok_or("invalid defaults")?;
    normalized.extend(object.clone());
    let mode = normalized
        .get("mode")
        .and_then(serde_json::Value::as_str)
        .ok_or("invalid Smart DNS mode")?;
    if !matches!(mode, "off" | "warn" | "strict") {
        return Err("invalid Smart DNS mode".into());
    }
    for (field, low, high) in [
        ("timeout", 2, 25),
        ("attempts", 1, 3),
        ("retryDelay", 0, 5),
        ("interval", 15, 600),
        ("grace", 0, 10),
    ] {
        let value = normalized
            .get(field)
            .and_then(serde_json::Value::as_i64)
            .ok_or_else(|| format!("invalid Smart DNS value: {field}"))?;
        if !(low..=high).contains(&value) {
            return Err(format!("invalid Smart DNS value: {field}").into());
        }
    }
    let timeout = normalized["timeout"].as_i64().unwrap_or_default();
    let attempts = normalized["attempts"].as_i64().unwrap_or_default();
    let retry_delay = normalized["retryDelay"].as_i64().unwrap_or_default();
    let grace = normalized["grace"].as_i64().unwrap_or_default();
    if mode == "strict" && 2 * timeout * attempts + retry_delay * (attempts - 1) + grace > 85 {
        return Err("strict Smart DNS health budget must be at most 85 seconds".into());
    }
    println!("{}", serde_json::to_string(&normalized)?);
    Ok(())
}

fn print_line_command(command: commands::LineCommand) -> Result<(), Box<dyn std::error::Error>> {
    let store = LineStore::new(line_state_path());
    let state = load_line_state(&store)?;
    let dry_run = std::env::var("BEZ_LINE_DRY_RUN").ok().as_deref() == Some("1");
    match command {
        commands::LineCommand::List => println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "generation": state.generation,
                "selectedLine": state.selected_line,
                "lines": state.lines,
            }))?
        ),
        commands::LineCommand::Status => {
            let receipt = if store.receipt_path.exists() {
                Some(serde_json::from_slice::<
                    bez_platform::line_state::LineReceipt,
                >(&fs::read(&store.receipt_path)?)?)
            } else {
                None
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "generation": state.generation,
                    "selectedLine": state.selected_line,
                    "lines": state.lines,
                    "receipt": receipt,
                }))?
            );
        }
        commands::LineCommand::Show(id) => {
            let line = state
                .lines
                .get(&id)
                .ok_or_else(|| format!("unknown line: {id}"))?;
            println!("{}", serde_json::to_string_pretty(line)?);
        }
        commands::LineCommand::Create(input) => {
            let mut line = Line::new(input.id);
            line.domains = input.domains;
            line.candidate_endpoints = input.candidate_endpoints;
            line.strategy = input.strategy;
            line.fallback_endpoint = input.fallback_endpoint;
            line.enabled = input.enabled;
            line.selected_endpoint = input.selected_endpoint;
            apply_line_plan(&store, plan_create(state, line)?, dry_run)?;
        }
        commands::LineCommand::Update(id, patch) => {
            apply_line_plan(&store, plan_update(state, &id, patch)?, dry_run)?;
        }
        commands::LineCommand::Select(id) => {
            apply_line_plan(&store, plan_select(state, &id)?, dry_run)?;
        }
        commands::LineCommand::Disable(id) => {
            apply_line_plan(&store, plan_disable(state, &id)?, dry_run)?;
        }
        commands::LineCommand::Delete(id) => {
            apply_line_plan(&store, plan_delete(state, &id)?, dry_run)?;
        }
        commands::LineCommand::Check(id) => {
            let healthy = std::env::var("BEZ_LINE_CHECK_HEALTH").ok().as_deref() != Some("false");
            apply_line_plan(&store, plan_check(state, &id, healthy)?, dry_run)?;
        }
    }
    Ok(())
}

fn load_line_state(store: &LineStore) -> Result<LineState, Box<dyn std::error::Error>> {
    if let Ok(fixture) = std::env::var("BEZ_LINE_FIXTURE_JSON") {
        let mut state: LineState = serde_json::from_str(&fixture)?;
        state.normalize()?;
        return Ok(state);
    }
    Ok(store.load()?)
}

fn apply_line_plan(
    store: &LineStore,
    plan: bez_runtime::lines::LinePlan,
    dry_run: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let selector_confirmed = match plan.selector_change.as_ref() {
        None => true,
        Some(_change) if dry_run => true,
        Some(change) => {
            std::env::var("BEZ_LINE_SELECTOR_READBACK")
                .ok()
                .map(|value| (!value.is_empty()).then_some(value))
                == Some(change.next_endpoint.clone())
        }
    };
    let operation = format!("{:?}", plan.operation).to_ascii_lowercase();
    let receipt = store.save(
        &plan.before,
        &plan.after,
        &operation,
        selector_confirmed,
        dry_run,
    )?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "operation": plan.operation,
            "dryRun": dry_run,
            "selectorConfirmed": selector_confirmed,
            "receipt": receipt,
        }))?
    );
    Ok(())
}

fn line_state_path() -> PathBuf {
    if let Ok(path) = std::env::var("BEZ_LINE_STATE_PATH") {
        return PathBuf::from(path);
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    if cfg!(target_os = "macos") {
        home.join("Library/Application Support/BezVPN/line-state.json")
    } else {
        home.join(".config/bez/line-state.json")
    }
}

fn print_hosts_plan(edge: &str, address: &str) -> Result<(), Box<dyn std::error::Error>> {
    let input = bez_platform::policy::hosts::HostsInput::parse(edge, address)?;
    let plan = bez_platform::policy::hosts::hosts_plan(input);
    println!("{}", serde_json::to_string(&plan)?);
    Ok(())
}

fn print_smart_route(host: &str) -> Result<(), Box<dyn std::error::Error>> {
    let infrastructure = bez_platform::adapters::infrastructure::load_infrastructure()?;
    let policy = bez_platform::policy::smart_dns::default_smart_dns_policy_with_infrastructure(
        &infrastructure,
    )?;
    let smart_dns = bez_platform::policy::smart_dns::plan_smart_dns_route(host, &policy)?;
    let route = serde_json::json!({
        "host": host,
        "scopes": bez_platform::all_scopes_route(host),
        "smartDns": smart_dns,
        "canonicalDomainsMatch": bez_platform::managed_domains_match(),
    });
    println!("{}", serde_json::to_string(&route)?);
    Ok(())
}

fn print_diagnostics_measurements(
    network_key: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input)?;
    let request: bez_platform::ui::dashboard::DiagnosticsMeasurementsRequest =
        serde_json::from_slice(&input)?;
    let measurements = bez_platform::ui::dashboard::endpoint_measurements(&request, network_key);
    println!("{}", serde_json::to_string(&measurements)?);
    Ok(())
}

fn print_web_preview() -> Result<(), Box<dyn std::error::Error>> {
    let request = web::WebRequest {
        method: web::HttpMethod::Get,
        host: "127.0.0.1".into(),
        target: "/".into(),
        csrf_token: None,
    };
    let routed = web::route_request(&request, "bootstrap-csrf")?;
    let view = web::DashboardViewModel {
        version: env!("CARGO_PKG_VERSION").into(),
        connection: "Xray выключен".into(),
        profile: "Smart".into(),
        endpoint: "не определён".into(),
        endpoints: Vec::new(),
        notice: Some("Рендеринг Rust view model".into()),
    };
    let pac = web::PacViewModel {
        direct_domains: Vec::new(),
        proxy_domains: vec!["chatgpt.com".into(), "openai.com".into()],
        blocked_domains: Vec::new(),
        http_port: web::DEFAULT_HTTP_PROXY_PORT,
        socks_port: web::DEFAULT_SOCKS_PROXY_PORT,
    };
    let response = web::render_get(web::GetRoute::Dashboard, &view, None, &pac);
    println!(
        "{}",
        serde_json::json!({
            "route": format!("{routed:?}"),
            "status": response.status.number(),
            "contentType": response.content_type.value(),
            "bodyBytes": response.body.len(),
        })
    );
    Ok(())
}

async fn serve_desktop(port: u16) -> Result<(), Box<dyn std::error::Error>> {
    // Capture the previous updater before binding: its wait_web cannot finish
    // before this read. Adoption itself runs after that worker has exited.
    #[cfg(target_os = "macos")]
    let mut reconciler = native_cli::MacRuntimeReconciler::observe();
    let state = std::sync::Arc::new(tokio::sync::RwLock::new(bootstrap_state(true)));
    let (sender, _commands) = tokio::sync::mpsc::channel(64);
    let csrf = std::env::var("BEZ_WEB_CSRF")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or(native_cli::secure_token().map_err(|e| -> Box<dyn std::error::Error> { e })?);
    let server = web::WebServer::bind(("127.0.0.1", port), state, sender, csrf).await?;
    println!("local desktop API bound to {}", server.local_addr()?);
    let (_shutdown, receiver) = tokio::sync::oneshot::channel();
    #[cfg(windows)]
    let maintenance = tokio::spawn(async {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        loop {
            interval.tick().await;
            // A previous explicit request is required. This only supervises
            // our engine; it never rewrites another client's proxy or DNS.
            let _ = tokio::task::spawn_blocking(native_cli::resume_requested_connection).await;
        }
    });
    #[cfg(target_os = "macos")]
    let maintenance = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            interval.tick().await;
            // Passive collection is capped and off-path; reconciliation never waits for it.
            native_cli::schedule_traffic_sample();
            match tokio::task::spawn_blocking(move || {
                // Recover a terminated browser transaction before consumers are
                // reconciled. The same mutation lock skips active native hosts.
                if native_cli::recover_browser_transaction().is_ok() {
                    reconciler.poll();
                }
                reconciler
            })
            .await
            {
                Ok(value) => reconciler = value,
                Err(error) => {
                    eprintln!("native consumer reconciliation failed: {error}");
                    break;
                }
            }
        }
    });
    tokio::select! {
        result = server.run(receiver) => result?,
        result = tokio::signal::ctrl_c() => result?,
    }
    #[cfg(any(target_os = "macos", windows))]
    maintenance.abort();
    Ok(())
}

async fn run_agent(observe_only: bool, web_port: u16) -> Result<(), Box<dyn std::error::Error>> {
    if !observe_only && web_port != web::DEFAULT_WEB_PORT {
        return Err("alternate web port is restricted to observe-only canaries".into());
    }
    // A macOS Xray config can contain separate main and AI balancers. Do not
    // grant a single-scope selector authority over the union of their routes.
    if !observe_only && std::env::var_os("BEZ_XRAY_CONFIG").is_some() {
        return Err(
            "multi-scope Xray config requires observe-only until scoped selection is wired".into(),
        );
    }
    let state = bootstrap_state(observe_only);
    let policy = bez_domain::Policy::default();
    let config = RuntimeConfig {
        node_name: "bootstrap-node".into(),
        tick_interval: Duration::from_secs(5),
        ..RuntimeConfig::default()
    };
    let probe = SocksProbeExecutor::from_env().map_err(|error| {
        format!(
            "real probe adapter is not configured: {error}; set BEZ_SOCKS_ENDPOINTS to a JSON map of candidate to local SOCKS address"
        )
    })?;
    let candidates = probe.candidate_ids();
    let selector = if observe_only {
        None
    } else {
        Some(
            XraySelectorAdapter::from_env()
                .map_err(|error| format!("active Xray selector is not configured: {error}"))?,
        )
    };
    let (runtime, sender) = Runtime::new(
        state.clone(),
        policy,
        config,
        probe,
        selector.unwrap_or_else(|| {
            // Observe-only still needs a concrete adapter because the runtime
            // type is intentionally monomorphic. It cannot change a route.
            XraySelectorAdapter::from_env().unwrap_or_else(|_| XraySelectorAdapter::disabled())
        }),
        XraySupervisorAdapter::from_env().unwrap_or_else(|_| XraySupervisorAdapter::disabled()),
        LogSink,
    );
    let runtime = runtime.with_network_identity(EnvironmentNetworkIdentityAdapter);
    let web = web::WebServer::bind(
        ("127.0.0.1", web_port),
        runtime.state_handle(),
        sender.clone(),
        std::env::var("BEZ_WEB_CSRF")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or(
                native_cli::secure_token().map_err(|e| -> Box<dyn std::error::Error> { e })?,
            ),
    )
    .await
    .map_err(|error| format!("cannot bind local web API: {error}"))?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    println!("local web API bound to {}", web.local_addr()?);
    let web_task = tokio::spawn(web.run(shutdown_rx));
    for id in candidates {
        sender
            .send(bez_domain::Command::AddCandidate {
                candidate: CandidateState::new(id),
            })
            .await?;
    }
    sender.send(bez_domain::Command::Tick { now_ms: 1 }).await?;
    println!(
        "bez-agent started in {} mode; real local SOCKS probes and Xray selector acknowledgements are enabled",
        if observe_only {
            "observe-only"
        } else {
            "active"
        }
    );
    let runtime_task = tokio::spawn(runtime.run());
    supervise_tasks(runtime_task, web_task, shutdown_tx).await
}

async fn supervise_tasks(
    mut runtime_task: tokio::task::JoinHandle<Result<(), bez_runtime::RuntimeError>>,
    mut web_task: tokio::task::JoinHandle<std::io::Result<()>>,
    shutdown_tx: tokio::sync::oneshot::Sender<()>,
) -> Result<(), Box<dyn std::error::Error>> {
    tokio::select! {
        runtime_result = &mut runtime_task => {
            let _ = shutdown_tx.send(());
            let web_result = tokio::time::timeout(Duration::from_secs(2), &mut web_task)
                .await
                .map_err(|_| "local web API shutdown timed out")?
                .map_err(|error| format!("local web API task failed: {error}"))?;
            web_result?;
            runtime_result
                .map_err(|error| format!("runtime task failed: {error}"))??;
        }
        web_result = &mut web_task => {
            runtime_task.abort();
            let _ = tokio::time::timeout(Duration::from_secs(2), &mut runtime_task).await;
            let web_result = web_result
                .map_err(|error| format!("local web API task failed: {error}"))?;
            return match web_result {
                Ok(()) => Err("local web API stopped unexpectedly".into()),
                Err(error) => Err(format!("local web API failed: {error}").into()),
            };
        }
    }
    Ok(())
}

fn bootstrap_state(observe_only: bool) -> State {
    let active_candidate = if std::env::var_os("BEZ_XRAY_CONFIG").is_some() {
        None
    } else {
        std::env::var("BEZ_ACTIVE_CANDIDATE")
            .ok()
            .filter(|id| !id.is_empty())
    };
    let now_ms = bez_runtime::unix_ms();
    let network = NetworkContext {
        kind: NetworkKind::Unknown,
        interface: "unknown".into(),
        fingerprint: "bootstrap".into(),
        mtu: None,
        ipv6: false,
    };
    let selector = SelectorState {
        capabilities: vec![
            SelectorCapability::NewConnectionsOnly,
            SelectorCapability::ConnectionPinning,
            SelectorCapability::AtomicAck,
        ],
        selected: active_candidate.clone(),
        generation: 1,
        pending_generation: None,
    };
    let mut state = State::new(network, selector, observe_only);
    state.active = active_candidate.map(|candidate| ActiveLease {
        candidate,
        generation: 1,
        since_ms: now_ms,
        expires_at_ms: now_ms.saturating_add(300_000),
        active_streams: 0,
        stream_failures: 0,
    });
    state
}

/// Prefer the typed installed-client readback over a fabricated bootstrap
/// snapshot; fixture-only runtimes can retain the original diagnostic view.
fn native_desktop_state_dir() -> Option<PathBuf> {
    std::env::var_os("BEZ_DESKTOP_STATE_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            if cfg!(target_os = "macos") {
                std::env::var_os("HOME")
                    .map(|home| PathBuf::from(home).join("Library/Application Support/BezVPN"))
                    .filter(|dir| dir.join("state").is_file())
            } else {
                None
            }
        })
}

fn native_desktop_snapshot() -> Result<Option<DesktopSnapshot>, Box<dyn std::error::Error>> {
    native_desktop_state_dir()
        .map(|root| {
            DesktopSnapshot::read(&root)
                .map_err(|error| -> Box<dyn std::error::Error> { Box::new(error) })
        })
        .transpose()
}

fn print_status() -> Result<(), Box<dyn std::error::Error>> {
    if let Some(desktop) = native_desktop_snapshot()? {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "schema": "bez.native.status.v1",
                "connection": desktop.observed_connection(),
                "desktop": desktop,
                "health": {
                    "source": "installed-macos-readback",
                    "socksListening": desktop.socks_listening
                }
            }))?
        );
        return Ok(());
    }
    let state = bootstrap_state(true);
    let config = RuntimeConfig::default();
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "health": health(&state, &config),
            "state": state,
        }))?
    );
    Ok(())
}

fn print_probe(service: &str) {
    println!("service={service}");
    println!("probe classes: tcp, tls, http, codex_upload, telegram_mtproto");
    println!("codex_upload: stream bounded 16 KiB chunks; expected unauthenticated status 401");
    println!("rule: probe failure is not a user stream disconnect");
}

fn print_doctor() {
    println!("ok: one bounded event loop");
    println!("ok: active path and candidate scouting are separate");
    println!("ok: state transitions are pure and generation guarded");
    println!("ok: selector changes require acknowledgement and have rollback");
    println!("ok: telemetry is bounded in RAM and must use a capped spool");
    println!("next: wire real selector/probe/network adapters through bez-runtime");
}

fn print_telemetry() {
    println!("dimensions: node, network_kind, interface, candidate, generation, probe_kind");
    println!("network profiles are isolated: wired, wifi, cellular4g, cellular5g, unknown");
    println!("events: probe results, stream disconnects, selector switches, rollback");
    println!("delivery: bounded ring -> batch -> OTLP/HTTPS; capped JSONL spool on failure");
}

fn print_install() {
    println!("install boundary: one bez-agent service plus one thin bez CLI socket client");
    println!(
        "platform adapters: Clash/sing-box, systemd/container supervisor, OS network identity"
    );
    println!("migration order: shadow -> Codex probe -> selector adapter -> Ubuntu/HAOS cutover");
}

#[cfg(test)]
mod tests {
    use super::dispatch_typed_command;
    use super::supervise_tasks;
    use std::time::Duration;

    #[test]
    fn leaves_run_lifecycle_for_clap() {
        let arguments = vec!["run".to_owned(), "--observe-only".to_owned()];

        assert!(!dispatch_typed_command(&arguments).expect("dispatch should succeed"));
    }

    #[tokio::test]
    async fn web_task_failure_terminates_runtime_supervision() {
        let runtime_task = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(30)).await;
            Ok::<(), bez_runtime::RuntimeError>(())
        });
        let web_task = tokio::spawn(async {
            Err::<(), std::io::Error>(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "listener failed",
            ))
        });
        let (shutdown_tx, _shutdown_rx) = tokio::sync::oneshot::channel();

        let error = supervise_tasks(runtime_task, web_task, shutdown_tx)
            .await
            .expect_err("web failure must terminate supervision");
        assert!(error.to_string().contains("local web API failed"));
    }
}
