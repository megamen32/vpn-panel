//! Async effect interpreter.
//!
//! The runtime has one event loop and bounded probe fan-out. It never contains
//! healing policy: policy is in bez-domain and all I/O is behind adapters.

use async_trait::async_trait;
use bez_domain::{
    reduce, Command, Effect, ErrorClass, NetworkContext, NetworkKind, Policy, State, TelemetryEvent,
};
use bez_probes::{candidate_probe_specs, ProbeExecutor, ProbeRequest};
use bez_telemetry::{TelemetryBatch, TelemetryBuffer, TelemetryError, TelemetrySink};
use serde::Serialize;
use std::path::PathBuf;
use std::process::Command as ProcessCommand;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::sync::{mpsc, RwLock, Semaphore};
use tokio::time;

#[cfg(unix)]
pub mod guarded_start_driver;
#[cfg(unix)]
pub mod guarded_start_journal;
pub mod lines;
pub mod macos_selector;

pub use macos_selector::{
    prepare_selection, verify_commit, verify_rollback, PreparedSelection, SelectionOutcome,
    SelectionRequest, SelectorConfigInput, SelectorObservation, SelectorPlanError,
};

#[derive(Debug, Error)]
pub enum AdapterError {
    #[error("selector adapter failed: {0}")]
    Selector(String),
    #[error("supervisor adapter failed: {0}")]
    Supervisor(String),
    #[error("network identity adapter failed: {0}")]
    Network(String),
}

impl AdapterError {
    fn error_class(&self) -> ErrorClass {
        match self {
            Self::Selector(_) => ErrorClass::SelectorAck,
            Self::Supervisor(_) => ErrorClass::Unknown,
            Self::Network(_) => ErrorClass::Unknown,
        }
    }
}

#[async_trait]
pub trait SelectorAdapter: Send + Sync {
    async fn prepare(&self, candidate: &str, generation: u64) -> Result<(), AdapterError>;
    async fn commit(&self, candidate: &str, generation: u64) -> Result<(), AdapterError>;
    async fn rollback(&self, previous: Option<&str>, generation: u64) -> Result<(), AdapterError>;
}

#[async_trait]
pub trait SupervisorAdapter: Send + Sync {
    async fn reconnect(&self, candidate: &str, generation: u64) -> Result<(), AdapterError>;
    async fn restart(&self, reason: &str) -> Result<(), AdapterError>;
}

#[async_trait]
pub trait NetworkIdentityAdapter: Send + Sync {
    async fn current(&self) -> Result<NetworkContext, AdapterError>;
}

#[derive(Clone, Debug)]
pub struct RuntimeConfig {
    pub probe_concurrency: usize,
    pub tick_interval: Duration,
    pub adapter_timeout: Duration,
    pub telemetry_batch_size: usize,
    pub telemetry_capacity: usize,
    pub node_name: String,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            probe_concurrency: 4,
            tick_interval: Duration::from_secs(5),
            adapter_timeout: Duration::from_secs(5),
            telemetry_batch_size: 100,
            telemetry_capacity: 2_000,
            node_name: "unknown".into(),
        }
    }
}

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("runtime command channel closed")]
    CommandChannelClosed,
    #[error("telemetry failed: {0}")]
    Telemetry(#[from] TelemetryError),
    #[error("adapter failed: {0}")]
    Adapter(#[from] AdapterError),
}

pub struct Runtime<P, S, V, T>
where
    P: ProbeExecutor + 'static,
    S: SelectorAdapter + 'static,
    V: SupervisorAdapter + 'static,
    T: TelemetrySink + 'static,
{
    state: State,
    state_store: Arc<RwLock<State>>,
    policy: Policy,
    config: RuntimeConfig,
    probe: Arc<P>,
    selector: Arc<S>,
    supervisor: Arc<V>,
    telemetry_sink: Arc<T>,
    network_identity: Arc<dyn NetworkIdentityAdapter>,
    telemetry: Arc<Mutex<TelemetryBuffer>>,
    sequence: u64,
    command_rx: mpsc::Receiver<Command>,
    command_tx: mpsc::Sender<Command>,
    semaphore: Arc<Semaphore>,
    round_in_flight: Arc<AtomicBool>,
    active_probe_in_flight: Arc<AtomicBool>,
    round_sequence: Arc<AtomicU64>,
}

impl<P, S, V, T> Runtime<P, S, V, T>
where
    P: ProbeExecutor + 'static,
    S: SelectorAdapter + 'static,
    V: SupervisorAdapter + 'static,
    T: TelemetrySink + 'static,
{
    pub fn new(
        state: State,
        policy: Policy,
        config: RuntimeConfig,
        probe: P,
        selector: S,
        supervisor: V,
        telemetry_sink: T,
    ) -> (Self, mpsc::Sender<Command>) {
        let (command_tx, command_rx) = mpsc::channel(256);
        let semaphore = Arc::new(Semaphore::new(config.probe_concurrency.max(1)));
        let runtime = Self {
            state: state.clone(),
            state_store: Arc::new(RwLock::new(state.clone())),
            policy,
            telemetry: Arc::new(Mutex::new(TelemetryBuffer::new(config.telemetry_capacity))),
            sequence: 0,
            command_rx,
            command_tx: command_tx.clone(),
            semaphore,
            round_in_flight: Arc::new(AtomicBool::new(false)),
            active_probe_in_flight: Arc::new(AtomicBool::new(false)),
            round_sequence: Arc::new(AtomicU64::new(unix_ms())),
            config,
            probe: Arc::new(probe),
            selector: Arc::new(selector),
            supervisor: Arc::new(supervisor),
            telemetry_sink: Arc::new(telemetry_sink),
            network_identity: Arc::new(EnvironmentNetworkIdentityAdapter),
        };
        (runtime, command_tx)
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    /// Shared read-only state for the local control-plane HTTP runtime.
    pub fn state_handle(&self) -> Arc<RwLock<State>> {
        Arc::clone(&self.state_store)
    }

    pub fn with_network_identity<N>(mut self, adapter: N) -> Self
    where
        N: NetworkIdentityAdapter + 'static,
    {
        self.network_identity = Arc::new(adapter);
        self
    }

    pub async fn run(mut self) -> Result<(), RuntimeError> {
        let mut ticker = time::interval(self.config.tick_interval);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    match time::timeout(
                        self.config.adapter_timeout,
                        self.network_identity.current(),
                    ).await {
                        Ok(Ok(context)) => self.apply(Command::ObserveNetwork { context }).await?,
                        Ok(Err(error)) => tracing::debug!(%error, "network identity unavailable"),
                        Err(_) => tracing::debug!("network identity probe timed out"),
                    }
                    self.apply(Command::Tick { now_ms: unix_ms() }).await?;
                    self.flush_telemetry(false).await?;
                }
                command = self.command_rx.recv() => {
                    match command {
                        Some(command) => self.apply(command).await?,
                        None => return Err(RuntimeError::CommandChannelClosed),
                    }
                }
                signal = tokio::signal::ctrl_c() => {
                    if signal.is_ok() {
                        self.flush_telemetry(true).await?;
                        return Ok(());
                    }
                }
            }
        }
    }

    pub async fn apply(&mut self, command: Command) -> Result<(), RuntimeError> {
        let transition = reduce(self.state.clone(), command, &self.policy);
        self.state = transition.state;
        *self.state_store.write().await = self.state.clone();
        for effect in transition.effects {
            self.execute(effect).await?;
        }
        Ok(())
    }

    async fn execute(&mut self, effect: Effect) -> Result<(), RuntimeError> {
        match effect {
            Effect::ScheduleActiveProbe {
                candidate,
                generation,
                network,
            } => {
                self.schedule_active_probe(candidate, generation, network);
            }
            Effect::ScheduleProbeRound {
                candidates,
                network,
            } => {
                self.schedule_probe_round(candidates, network);
            }
            Effect::PrepareSelector {
                candidate,
                generation,
            } => {
                let result = match time::timeout(
                    self.config.adapter_timeout,
                    self.selector.prepare(&candidate, generation),
                )
                .await
                {
                    Ok(result) => result,
                    Err(_) => Err(AdapterError::Selector("prepare timeout".into())),
                };
                self.command_tx
                    .send(Command::SelectorAck {
                        generation,
                        ok: result.is_ok(),
                        error: result.as_ref().err().map(AdapterError::error_class),
                    })
                    .await
                    .map_err(|_| RuntimeError::CommandChannelClosed)?;
            }
            Effect::CommitSelector {
                candidate,
                generation,
            } => {
                let result = match time::timeout(
                    self.config.adapter_timeout,
                    self.selector.commit(&candidate, generation),
                )
                .await
                {
                    Ok(result) => result,
                    Err(_) => Err(AdapterError::Selector("commit timeout".into())),
                };
                self.command_tx
                    .send(Command::CommitAck {
                        generation,
                        ok: result.is_ok(),
                        error: result.as_ref().err().map(AdapterError::error_class),
                    })
                    .await
                    .map_err(|_| RuntimeError::CommandChannelClosed)?;
            }
            Effect::RollbackSelector {
                previous,
                generation,
            } => {
                let result = match time::timeout(
                    self.config.adapter_timeout,
                    self.selector.rollback(previous.as_deref(), generation),
                )
                .await
                {
                    Ok(result) => result,
                    Err(_) => Err(AdapterError::Selector("rollback timeout".into())),
                };
                if let Err(error) = result {
                    self.record_adapter_error("selector_rollback_failed", &error, None, generation);
                } else {
                    self.record_adapter_event("selector_rollback_succeeded", None, generation);
                }
            }
            Effect::ReconnectActive {
                candidate,
                generation,
            } => {
                let result = match time::timeout(
                    self.config.adapter_timeout,
                    self.supervisor.reconnect(&candidate, generation),
                )
                .await
                {
                    Ok(result) => result,
                    Err(_) => Err(AdapterError::Supervisor("reconnect timeout".into())),
                };
                if let Err(error) = result {
                    self.record_adapter_error(
                        "active_reconnect_failed",
                        &error,
                        Some(candidate),
                        generation,
                    );
                } else {
                    self.record_adapter_event(
                        "active_reconnect_succeeded",
                        Some(candidate),
                        generation,
                    );
                }
            }
            Effect::RestartAdapter { reason } => {
                let result = match time::timeout(
                    self.config.adapter_timeout,
                    self.supervisor.restart(&reason),
                )
                .await
                {
                    Ok(result) => result,
                    Err(_) => Err(AdapterError::Supervisor("restart timeout".into())),
                };
                if let Err(error) = result {
                    self.record_adapter_error(
                        "adapter_restart_failed",
                        &error,
                        None,
                        self.state.selector.generation,
                    );
                } else {
                    self.record_adapter_event(
                        "adapter_restart_succeeded",
                        None,
                        self.state.selector.generation,
                    );
                }
            }
            Effect::Telemetry(mut event) => {
                event.node = self.config.node_name.clone();
                if let Ok(mut telemetry) = self.telemetry.lock() {
                    telemetry.push(event);
                }
            }
        }
        Ok(())
    }

    fn schedule_probe_round(&self, candidates: Vec<String>, network: NetworkContext) {
        if self
            .round_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let kinds = self.policy.required_probe_kinds.clone();
        let generation = self.state.selector.generation;
        let round_id = self.next_round_id();
        let executor = Arc::clone(&self.probe);
        let sender = self.command_tx.clone();
        let semaphore = Arc::clone(&self.semaphore);
        let round_in_flight = Arc::clone(&self.round_in_flight);
        tokio::spawn(async move {
            let mut joins = tokio::task::JoinSet::new();
            for candidate in candidates {
                let specs = candidate_probe_specs(&candidate, &network, &kinds);
                let round_total = specs.len().max(1) as u8;
                for spec in specs {
                    let executor = Arc::clone(&executor);
                    let sender = sender.clone();
                    let semaphore = Arc::clone(&semaphore);
                    let network = network.clone();
                    joins.spawn(async move {
                        let permit = semaphore.acquire_owned().await.ok()?;
                        let candidate_id = spec.candidate.clone();
                        let network_fingerprint = spec.network_fingerprint.clone();
                        let probe_kind = spec.kind;
                        let timeout_ms = spec.timeout_ms;
                        let request = ProbeRequest {
                            spec,
                            network,
                            generation,
                        };
                        let result = time::timeout(
                            Duration::from_millis(timeout_ms),
                            executor.execute(request),
                        )
                        .await;
                        drop(permit);
                        let command = match result {
                            Ok(Ok(mut observation)) => {
                                if observation.observed_at_ms == 0 {
                                    observation.observed_at_ms = unix_ms();
                                }
                                observation.round_id = round_id;
                                observation.round_total = round_total;
                                Command::ProbeResult(observation)
                            }
                            Ok(Err(error)) => Command::ProbeResult(bez_domain::ProbeObservation {
                                candidate: candidate_id,
                                network_fingerprint,
                                kind: probe_kind,
                                round_id,
                                round_total,
                                ok: false,
                                latency_ms: None,
                                error: Some(error.error_class()),
                                observed_at_ms: unix_ms(),
                                generation,
                            }),
                            Err(_) => Command::ProbeResult(bez_domain::ProbeObservation {
                                candidate: candidate_id,
                                network_fingerprint,
                                kind: probe_kind,
                                round_id,
                                round_total,
                                ok: false,
                                latency_ms: None,
                                error: Some(ErrorClass::Timeout),
                                observed_at_ms: unix_ms(),
                                generation,
                            }),
                        };
                        let _ = sender.send(command).await;
                        Some(())
                    });
                }
            }
            while joins.join_next().await.is_some() {}
            round_in_flight.store(false, Ordering::Release);
        });
    }

    fn schedule_active_probe(&self, candidate: String, generation: u64, network: NetworkContext) {
        if self
            .active_probe_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let specs = candidate_probe_specs(&candidate, &network, &self.policy.active_probe_kinds);
        let round_id = self.next_round_id();
        let round_total = specs.len().max(1) as u8;
        let executor = Arc::clone(&self.probe);
        let sender = self.command_tx.clone();
        let active_probe_in_flight = Arc::clone(&self.active_probe_in_flight);
        tokio::spawn(async move {
            for spec in specs {
                let candidate_id = spec.candidate.clone();
                let network_fingerprint = spec.network_fingerprint.clone();
                let probe_kind = spec.kind;
                let timeout_ms = spec.timeout_ms;
                let request = ProbeRequest {
                    spec,
                    network: network.clone(),
                    generation,
                };
                let result =
                    time::timeout(Duration::from_millis(timeout_ms), executor.execute(request))
                        .await;
                let command = match result {
                    Ok(Ok(mut observation)) => {
                        if observation.observed_at_ms == 0 {
                            observation.observed_at_ms = unix_ms();
                        }
                        observation.round_id = round_id;
                        observation.round_total = round_total;
                        Command::ProbeResult(observation)
                    }
                    Ok(Err(error)) => Command::ProbeResult(bez_domain::ProbeObservation {
                        candidate: candidate_id,
                        network_fingerprint,
                        kind: probe_kind,
                        round_id,
                        round_total,
                        ok: false,
                        latency_ms: None,
                        error: Some(error.error_class()),
                        observed_at_ms: unix_ms(),
                        generation,
                    }),
                    Err(_) => Command::ProbeResult(bez_domain::ProbeObservation {
                        candidate: candidate_id,
                        network_fingerprint,
                        kind: probe_kind,
                        round_id,
                        round_total,
                        ok: false,
                        latency_ms: None,
                        error: Some(ErrorClass::Timeout),
                        observed_at_ms: unix_ms(),
                        generation,
                    }),
                };
                let _ = sender.send(command).await;
            }
            active_probe_in_flight.store(false, Ordering::Release);
        });
    }

    fn next_round_id(&self) -> u64 {
        self.round_sequence
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                Some(current.saturating_add(1))
            })
            .unwrap_or(u64::MAX)
    }

    fn record_adapter_error(
        &self,
        kind: &str,
        error: &AdapterError,
        candidate: Option<String>,
        generation: u64,
    ) {
        tracing::warn!(%error, kind, "adapter action failed; runtime remains alive");
        if let Ok(mut telemetry) = self.telemetry.lock() {
            telemetry.push(TelemetryEvent {
                at_ms: unix_ms(),
                node: self.config.node_name.clone(),
                network: self.state.network.kind,
                interface: self.state.network.interface.clone(),
                network_fingerprint: self.state.network.fingerprint.clone(),
                candidate,
                generation,
                kind: kind.to_string(),
                latency_ms: None,
                error: Some(error.error_class()),
                reason: None,
            });
        }
    }

    fn record_adapter_event(&self, kind: &str, candidate: Option<String>, generation: u64) {
        if let Ok(mut telemetry) = self.telemetry.lock() {
            telemetry.push(TelemetryEvent {
                at_ms: unix_ms(),
                node: self.config.node_name.clone(),
                network: self.state.network.kind,
                interface: self.state.network.interface.clone(),
                network_fingerprint: self.state.network.fingerprint.clone(),
                candidate,
                generation,
                kind: kind.to_string(),
                latency_ms: None,
                error: None,
                reason: None,
            });
        }
    }

    async fn flush_telemetry(&mut self, force: bool) -> Result<(), RuntimeError> {
        let events = {
            let mut buffer = self.telemetry.lock().expect("telemetry mutex poisoned");
            buffer.drain(if force {
                usize::MAX
            } else {
                self.config.telemetry_batch_size.max(1)
            })
        };
        if events.is_empty() {
            return Ok(());
        }
        let batch = TelemetryBatch {
            schema_version: 1,
            sequence_start: self.sequence,
            events,
        };
        let retry = batch.events.clone();
        match self.telemetry_sink.send(batch).await {
            Ok(()) => {
                self.sequence = self.sequence.saturating_add(retry.len() as u64);
            }
            Err(error) => {
                if let Ok(mut buffer) = self.telemetry.lock() {
                    buffer.prepend(retry);
                }
                tracing::warn!(%error, "telemetry sink unavailable; events requeued");
            }
        }
        Ok(())
    }

    pub fn status_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(&self.state)
    }
}

pub fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Selector adapter for the Xray RoutingService CLI.
///
/// Xray remains the owner of the routing configuration and its process
/// lifecycle. Rust only performs the documented `bo` override and verifies it
/// through `bi` before acknowledging the reducer transition.
#[derive(Clone, Debug)]
pub struct XraySelectorAdapter {
    binary: PathBuf,
    api: String,
    balancer: String,
}

impl XraySelectorAdapter {
    pub fn disabled() -> Self {
        Self {
            binary: PathBuf::from("/nonexistent/bez-xray-disabled"),
            api: "127.0.0.1:0".into(),
            balancer: "disabled".into(),
        }
    }

    pub fn from_env() -> Result<Self, AdapterError> {
        let balancer = std::env::var("BEZ_XRAY_BALANCER")
            .map_err(|_| AdapterError::Selector("BEZ_XRAY_BALANCER is required".into()))?;
        if !is_safe_xray_label(&balancer) {
            return Err(AdapterError::Selector("invalid Xray balancer label".into()));
        }
        let binary = std::env::var_os("BEZ_XRAY_BIN")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/usr/local/bin/xray"));
        let api = std::env::var("BEZ_XRAY_API").unwrap_or_else(|_| "127.0.0.1:10085".into());
        if !is_safe_xray_label(&api) {
            return Err(AdapterError::Selector("invalid Xray API address".into()));
        }
        Ok(Self {
            binary,
            api,
            balancer,
        })
    }

    async fn invoke(&self, args: Vec<String>) -> Result<String, AdapterError> {
        let binary = self.binary.clone();
        tokio::task::spawn_blocking(move || {
            let output = ProcessCommand::new(binary)
                .args(args)
                .output()
                .map_err(|error| {
                    AdapterError::Selector(format!("xray api unavailable: {error}"))
                })?;
            if !output.status.success() {
                return Err(AdapterError::Selector(format!(
                    "xray api failed with status {}",
                    output.status
                )));
            }
            String::from_utf8(output.stdout).map_err(|error| {
                AdapterError::Selector(format!("xray api returned invalid UTF-8: {error}"))
            })
        })
        .await
        .map_err(|error| AdapterError::Selector(format!("xray api worker failed: {error}")))?
    }

    async fn selected(&self) -> Result<Option<String>, AdapterError> {
        let output = self
            .invoke(vec![
                "api".into(),
                "bi".into(),
                format!("--server={}", self.api),
                self.balancer.clone(),
            ])
            .await?;
        Ok(parse_selected_override(&output))
    }

    async fn set_override(&self, candidate: Option<&str>) -> Result<(), AdapterError> {
        let mut args = vec![
            "api".into(),
            "bo".into(),
            format!("--server={}", self.api),
            "-b".into(),
            self.balancer.clone(),
        ];
        match candidate {
            Some(candidate) => args.push(candidate.into()),
            None => args.push("-r".into()),
        }
        self.invoke(args).await.map(|_| ())
    }
}

#[async_trait]
impl SelectorAdapter for XraySelectorAdapter {
    async fn prepare(&self, candidate: &str, _generation: u64) -> Result<(), AdapterError> {
        if !is_safe_xray_label(candidate) {
            return Err(AdapterError::Selector("invalid Xray outbound label".into()));
        }
        let _ = self.selected().await?;
        Ok(())
    }

    async fn commit(&self, candidate: &str, _generation: u64) -> Result<(), AdapterError> {
        if !is_safe_xray_label(candidate) {
            return Err(AdapterError::Selector("invalid Xray outbound label".into()));
        }
        self.set_override(Some(candidate)).await?;
        match self.selected().await? {
            Some(selected) if selected == candidate => Ok(()),
            Some(selected) => Err(AdapterError::Selector(format!(
                "Xray acknowledged a different outbound: {selected}"
            ))),
            None => Err(AdapterError::Selector(
                "Xray returned no selector override".into(),
            )),
        }
    }

    async fn rollback(&self, previous: Option<&str>, _generation: u64) -> Result<(), AdapterError> {
        if let Some(previous) = previous {
            if !is_safe_xray_label(previous) {
                return Err(AdapterError::Selector(
                    "invalid rollback outbound label".into(),
                ));
            }
        }
        self.set_override(previous).await?;
        if self.selected().await?.as_deref() == previous {
            Ok(())
        } else {
            Err(AdapterError::Selector(
                "Xray rollback verification failed".into(),
            ))
        }
    }
}

fn is_safe_xray_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b':' | b'_' | b'-'))
}

fn parse_selected_override(output: &str) -> Option<String> {
    let mut in_override = false;
    for line in output.lines() {
        let trimmed = line.trim();
        let section = trimmed.strip_prefix("- ").unwrap_or(trimmed);
        if section.starts_with("Selecting Override") {
            in_override = true;
            continue;
        }
        if in_override && section.starts_with("Selects") {
            in_override = false;
            continue;
        }
        if in_override {
            let mut fields = section.split_whitespace();
            if fields.next() == Some("1") {
                return fields.next().map(str::to_owned);
            }
        }
    }
    None
}

#[derive(Clone, Debug)]
pub struct XraySupervisorAdapter {
    selector: XraySelectorAdapter,
}

impl XraySupervisorAdapter {
    pub fn from_env() -> Result<Self, AdapterError> {
        Ok(Self {
            selector: XraySelectorAdapter::from_env()?,
        })
    }

    pub fn disabled() -> Self {
        Self {
            selector: XraySelectorAdapter::disabled(),
        }
    }
}

#[async_trait]
impl SupervisorAdapter for XraySupervisorAdapter {
    async fn reconnect(&self, candidate: &str, generation: u64) -> Result<(), AdapterError> {
        self.selector
            .commit(candidate, generation)
            .await
            .map_err(|error| AdapterError::Supervisor(error.to_string()))
    }

    async fn restart(&self, _reason: &str) -> Result<(), AdapterError> {
        Err(AdapterError::Supervisor(
            "Xray restart requires the owning service manager and is not implicit".into(),
        ))
    }
}

#[derive(Clone, Debug, Default)]
pub struct EnvironmentNetworkIdentityAdapter;

#[async_trait]
impl NetworkIdentityAdapter for EnvironmentNetworkIdentityAdapter {
    async fn current(&self) -> Result<NetworkContext, AdapterError> {
        let fingerprint = std::env::var("BEZ_NETWORK_FINGERPRINT")
            .map_err(|_| AdapterError::Network("BEZ_NETWORK_FINGERPRINT is required".into()))?;
        let interface = std::env::var("BEZ_NETWORK_INTERFACE")
            .map_err(|_| AdapterError::Network("BEZ_NETWORK_INTERFACE is required".into()))?;
        let kind = match std::env::var("BEZ_NETWORK_KIND").as_deref() {
            Ok("wired") => NetworkKind::Wired,
            Ok("wifi") => NetworkKind::Wifi,
            Ok("cellular4g") => NetworkKind::Cellular4g,
            Ok("cellular5g") => NetworkKind::Cellular5g,
            Ok("unknown") | Err(_) => NetworkKind::Unknown,
            Ok(other) => {
                return Err(AdapterError::Network(format!(
                    "unsupported BEZ_NETWORK_KIND={other}"
                )))
            }
        };
        if fingerprint == "unknown" || interface.is_empty() {
            return Err(AdapterError::Network(
                "network identity must be sanitized and non-empty".into(),
            ));
        }
        Ok(NetworkContext {
            kind,
            interface,
            fingerprint,
            mtu: None,
            ipv6: false,
        })
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct RuntimeHealth {
    pub state: String,
    pub active_generation: Option<u64>,
    pub active_candidate: Option<String>,
    pub network: String,
    pub probe_concurrency: usize,
    pub observe_only: bool,
}

pub fn health(state: &State, config: &RuntimeConfig) -> RuntimeHealth {
    RuntimeHealth {
        state: if state.pending_switch.is_some() {
            "switching"
        } else if state.active.is_some() {
            "active"
        } else {
            "scouting"
        }
        .into(),
        active_generation: state.active.as_ref().map(|active| active.generation),
        active_candidate: state.active.as_ref().map(|active| active.candidate.clone()),
        network: format!("{:?}", state.network.kind).to_lowercase(),
        probe_concurrency: config.probe_concurrency,
        observe_only: state.observe_only,
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_selected_override, SelectorAdapter, XraySelectorAdapter};
    use std::path::PathBuf;

    #[test]
    fn parses_xray_selector_override() {
        let output =
            "  - Selecting Override:\n    1 to-de-httpupgrade  \n  - Selects:\n    1 to-us-cdn2\n";
        assert_eq!(
            parse_selected_override(output).as_deref(),
            Some("to-de-httpupgrade")
        );
    }

    #[test]
    fn missing_override_is_distinct_from_selected_outbound() {
        let output = "Balancer: bez-all\nSelecting Override:\n  -\nSelects:\n  1 to-us-cdn2\n";
        assert_eq!(parse_selected_override(output), None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn xray_adapter_commits_and_rolls_back_through_cli() {
        use std::os::unix::fs::PermissionsExt;
        let _fork_gate = crate::guarded_start_journal::TEST_JOURNAL_FORK_GATE
            .lock()
            .await;
        let root = std::env::temp_dir().join(format!("bez-xray-adapter-{}", std::process::id()));
        let script = root.with_extension("sh");
        let state = root.with_extension("state");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nif [ \"$2\" = bi ]; then value=$(cat '{}'); printf 'Selecting Override:\\n  1 %s\\n' \"$value\"; exit 0; fi\nif [ \"$2\" = bo ]; then for last do :; done; [ \"$last\" = -r ] && : > '{}' || printf '%s' \"$last\" > '{}'; exit 0; fi\nexit 1\n",
                state.display(),
                state.display(),
                state.display()
            ),
        )
        .expect("write fake xray");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700))
            .expect("chmod fake xray");
        let adapter = XraySelectorAdapter {
            binary: PathBuf::from(&script),
            api: "127.0.0.1:10085".into(),
            balancer: "bez-all".into(),
        };
        adapter
            .commit("to-de-httpupgrade", 1)
            .await
            .expect("commit");
        assert_eq!(
            adapter.selected().await.expect("read selection").as_deref(),
            Some("to-de-httpupgrade")
        );
        adapter
            .rollback(Some("to-us-cdn2"), 2)
            .await
            .expect("rollback");
        assert_eq!(
            adapter.selected().await.expect("read rollback").as_deref(),
            Some("to-us-cdn2")
        );
        let _ = std::fs::remove_file(script);
        let _ = std::fs::remove_file(state);
    }
}
