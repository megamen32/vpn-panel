//! Pure view models for the Bez macOS dashboard.
//!
//! The old dashboard mixed data preparation with DOM rendering and HTTP
//! requests.  This module keeps the data contract while returning typed,
//! render-neutral values.  It deliberately has no clock, process, network, or
//! filesystem dependency.

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub type EndpointId = String;
pub type GroupId = String;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DashboardError {
    EmptyField(&'static str),
    InvalidField {
        field: &'static str,
        reason: &'static str,
    },
    NonFiniteField(&'static str),
}

impl fmt::Display for DashboardError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyField(field) => write!(formatter, "dashboard field {field} is empty"),
            Self::InvalidField { field, reason } => {
                write!(formatter, "dashboard field {field} is invalid: {reason}")
            }
            Self::NonFiniteField(field) => {
                write!(formatter, "dashboard field {field} is not finite")
            }
        }
    }
}

impl std::error::Error for DashboardError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EndpointMode {
    Auto,
    Manual,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EndpointStrategy {
    Leastping,
    Maxspeed,
    Balanced,
}

impl EndpointStrategy {
    pub fn label(self) -> &'static str {
        match self {
            Self::Leastping => "Auto Ping",
            Self::Maxspeed => "Auto Speed",
            Self::Balanced => "Авто",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HistorySort {
    Auto,
    Ping,
    Speed,
    Reliability,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TransportInput {
    pub network: String,
    pub security: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ActiveRouteInput {
    pub tag: EndpointId,
    pub role: String,
    pub primary: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EndpointInput {
    pub mode: EndpointMode,
    pub selected: Option<EndpointId>,
    pub strategy: Option<EndpointStrategy>,
    /// Legacy `endpoint.active`: balancer/group key to selected route.
    pub active: BTreeMap<GroupId, EndpointId>,
    pub candidates: Vec<EndpointId>,
    pub routes: Vec<ActiveRouteInput>,
    pub transports: BTreeMap<EndpointId, TransportInput>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EndpointMeasurementInput {
    pub reachable: Option<bool>,
    pub checked_at: Option<String>,
    pub error: Option<String>,
    pub latency_ms: Option<f64>,
    pub speed_mbps: Option<f64>,
    pub speed_checked_at: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticsMeasurementsRequest {
    #[serde(default)]
    pub runs: Vec<DiagnosticsRunInput>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticsRunInput {
    #[serde(default)]
    pub error: Option<String>,
    #[serde(rename = "networkChanged", default)]
    pub network_changed: bool,
    #[serde(default)]
    pub network: Option<DiagnosticsNetworkInput>,
    #[serde(rename = "finishedAt", default)]
    pub finished_at: Option<String>,
    #[serde(default)]
    pub results: Vec<DiagnosticsSampleInput>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticsNetworkInput {
    #[serde(default)]
    pub key: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticsSampleInput {
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub reachable: Option<bool>,
    #[serde(default)]
    pub ok: Option<bool>,
    #[serde(rename = "checkedAt", default)]
    pub checked_at: Option<String>,
    #[serde(rename = "speedCheckedAt", default)]
    pub speed_checked_at: Option<String>,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(rename = "latencyMs", default)]
    pub latency_ms: Option<f64>,
    #[serde(rename = "speedMbps", default)]
    pub speed_mbps: Option<f64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticsMeasurementView {
    pub reachable: Option<bool>,
    #[serde(rename = "checkedAt")]
    pub checked_at: Option<String>,
    pub error: Option<String>,
    #[serde(rename = "latencyMs")]
    pub latency_ms: Option<i64>,
    #[serde(rename = "speedMbps")]
    pub speed_mbps: Option<f64>,
    #[serde(rename = "speedCheckedAt")]
    pub speed_checked_at: Option<String>,
}

fn diagnostics_network_key(run: &DiagnosticsRunInput) -> &str {
    if run.network_changed {
        return "unknown";
    }
    match run
        .network
        .as_ref()
        .and_then(|network| network.key.as_deref())
    {
        Some(key) if key != "unknown" => key,
        _ => "unknown",
    }
}

fn diagnostics_run_failed(run: &DiagnosticsRunInput) -> bool {
    run.error.as_deref().is_some_and(|error| !error.is_empty())
}

fn median_latency(values: &mut [f64]) -> Option<i64> {
    if values.is_empty() {
        return None;
    }
    values.sort_by(|left, right| left.partial_cmp(right).unwrap_or(Ordering::Equal));
    let middle = values.len() / 2;
    let median = if values.len() % 2 == 1 {
        values[middle]
    } else {
        (values[middle - 1] + values[middle]) / 2.0
    };
    Some(median.round() as i64)
}

/// Reproduce the legacy `endpoint_measurements` fallback used by web-ui.py.
pub fn endpoint_measurements(
    request: &DiagnosticsMeasurementsRequest,
    network_key: Option<&str>,
) -> BTreeMap<EndpointId, DiagnosticsMeasurementView> {
    let mut measurements = BTreeMap::new();
    for run in &request.runs {
        let run_network = diagnostics_network_key(run);
        if diagnostics_run_failed(run)
            || network_key.is_some_and(|key| key == "unknown" || run_network != key)
        {
            continue;
        }
        let mut by_endpoint: BTreeMap<&str, Vec<&DiagnosticsSampleInput>> = BTreeMap::new();
        for sample in &run.results {
            if let Some(endpoint) = sample.endpoint.as_deref().filter(|value| !value.is_empty()) {
                by_endpoint.entry(endpoint).or_default().push(sample);
            }
        }
        for (endpoint, samples) in by_endpoint {
            let measurement = measurements
                .entry(endpoint.to_owned())
                .or_insert_with(DiagnosticsMeasurementView::default);
            if measurement.reachable.is_none() {
                let states: Vec<bool> = samples
                    .iter()
                    .filter_map(|sample| sample.reachable.or(sample.ok))
                    .collect();
                if !states.is_empty() {
                    measurement.reachable = Some(states.iter().any(|state| *state));
                    measurement.checked_at = samples
                        .iter()
                        .filter_map(|sample| {
                            sample.checked_at.as_deref().or(run.finished_at.as_deref())
                        })
                        .max()
                        .map(str::to_owned);
                    if measurement.reachable == Some(false) {
                        measurement.error = samples
                            .iter()
                            .find_map(|sample| {
                                sample.error.as_deref().filter(|error| !error.is_empty())
                            })
                            .map(str::to_owned)
                            .or_else(|| Some("Ошибка проверки".to_owned()));
                    }
                    let mut latencies: Vec<f64> = samples
                        .iter()
                        .filter_map(|sample| sample.latency_ms)
                        .collect();
                    measurement.latency_ms = median_latency(&mut latencies);
                }
            }
            for sample in samples {
                if sample.speed_mbps.is_some_and(|speed| speed > 0.0) {
                    let checked_at = sample
                        .speed_checked_at
                        .as_deref()
                        .or(sample.checked_at.as_deref())
                        .or(run.finished_at.as_deref());
                    if checked_at.is_some_and(|stamp| {
                        measurement
                            .speed_checked_at
                            .as_deref()
                            .is_none_or(|current| stamp > current)
                    }) {
                        measurement.speed_mbps = sample.speed_mbps;
                        measurement.speed_checked_at = checked_at.map(str::to_owned);
                    }
                }
            }
        }
    }
    measurements
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CandidateView {
    pub tag: EndpointId,
    pub roles: Vec<String>,
    pub active: bool,
    pub primary: bool,
    pub pinned: bool,
    pub reachable: Option<bool>,
    pub latency_ms: Option<f64>,
    pub speed_mbps: Option<f64>,
    pub transport: Option<TransportInput>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EndpointView {
    pub mode_label: String,
    pub current_label: String,
    pub primary: Option<EndpointId>,
    pub extra_routes: Vec<String>,
    pub candidates: Vec<CandidateView>,
}

fn validate_text(value: &str, field: &'static str) -> Result<(), DashboardError> {
    if value.trim().is_empty() {
        Err(DashboardError::EmptyField(field))
    } else {
        Ok(())
    }
}

fn validate_number(value: Option<f64>, field: &'static str) -> Result<(), DashboardError> {
    if value.is_some_and(|number| !number.is_finite()) {
        Err(DashboardError::NonFiniteField(field))
    } else {
        Ok(())
    }
}

pub fn endpoint_view(
    input: &EndpointInput,
    measurements: &BTreeMap<EndpointId, EndpointMeasurementInput>,
    running: bool,
) -> Result<EndpointView, DashboardError> {
    let mut tags = Vec::new();
    let mut seen = BTreeSet::new();
    if input.mode == EndpointMode::Manual {
        if let Some(selected) = &input.selected {
            validate_text(selected, "endpoint.selected")?;
            if seen.insert(selected.clone()) {
                tags.push(selected.clone());
            }
        }
    }
    for route in &input.routes {
        validate_text(&route.tag, "endpoint.routes.tag")?;
        if seen.insert(route.tag.clone()) {
            tags.push(route.tag.clone());
        }
    }
    for candidate in &input.candidates {
        validate_text(candidate, "endpoint.candidates")?;
        if seen.insert(candidate.clone()) {
            tags.push(candidate.clone());
        }
    }

    let primary = input
        .routes
        .iter()
        .find(|route| route.primary)
        .map(|route| route.tag.clone());
    let active_tags: BTreeSet<_> = input
        .routes
        .iter()
        .map(|route| route.tag.as_str())
        .collect();
    let candidates = tags
        .into_iter()
        .map(|tag| {
            let routes = input.routes.iter().filter(|route| route.tag == tag);
            let roles = routes.clone().map(|route| route.role.clone()).collect();
            let active = active_tags.contains(tag.as_str());
            let primary = routes.clone().any(|route| route.primary);
            let measurement = measurements.get(&tag);
            Ok(CandidateView {
                pinned: input.mode == EndpointMode::Manual && input.selected.as_ref() == Some(&tag),
                tag: tag.clone(),
                roles,
                active,
                primary,
                reachable: measurement.and_then(|item| item.reachable),
                latency_ms: measurement.and_then(|item| item.latency_ms),
                speed_mbps: measurement.and_then(|item| item.speed_mbps),
                transport: input.transports.get(&tag).cloned(),
            })
        })
        .collect::<Result<Vec<_>, DashboardError>>()?;

    let strategy = input.strategy.unwrap_or(EndpointStrategy::Leastping);
    let mode_label = match input.mode {
        EndpointMode::Manual => "Ручной выбор".to_owned(),
        EndpointMode::Auto => strategy.label().to_owned(),
    };
    let current_label = format!(
        "{} · {}",
        if running {
            "Активный режим"
        } else {
            "Сохранённый режим"
        },
        mode_label
    );
    let extra_routes = input
        .routes
        .iter()
        .filter(|route| !route.primary)
        .map(|route| format!("{} — {}", route.role, route.tag))
        .collect();

    Ok(EndpointView {
        mode_label,
        current_label,
        primary,
        extra_routes,
        candidates,
    })
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SmartDnsInput {
    pub configured: bool,
    pub running: bool,
    pub per_service: bool,
    pub last_error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VpnInput {
    pub installed: bool,
    pub running: bool,
    pub backend: Option<String>,
    pub interface: Option<String>,
    pub native_available: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProxyInput {
    pub http: String,
    pub socks: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VpnView {
    pub fact: String,
    pub detail: String,
    pub switch_target: Option<String>,
}

pub fn vpn_view(input: &VpnInput) -> VpnView {
    if !input.installed {
        return VpnView {
            fact: "Не установлен".to_owned(),
            detail: "Компоненты туннеля не установлены".to_owned(),
            switch_target: None,
        };
    }
    if !input.running {
        return VpnView {
            fact: "Выключен".to_owned(),
            detail: "Туннель выключен".to_owned(),
            switch_target: None,
        };
    }
    let xray = input.backend.as_deref() == Some("xray");
    VpnView {
        fact: if xray { "Xray TUN" } else { "sing-box TUN" }.to_owned(),
        detail: if xray {
            format!(
                "Xray · {}",
                input
                    .interface
                    .as_deref()
                    .unwrap_or("неизвестный интерфейс")
            )
        } else {
            "sing-box → Xray".to_owned()
        },
        switch_target: input.native_available.then(|| {
            if xray {
                "sing-box".to_owned()
            } else {
                "Xray".to_owned()
            }
        }),
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DashboardInput {
    pub running: bool,
    pub profile: String,
    pub connection: ConnectionInput,
    pub smart_dns: SmartDnsInput,
    pub vpn: VpnInput,
    pub proxy: ProxyInput,
    pub endpoint: EndpointInput,
    pub measurements: BTreeMap<EndpointId, EndpointMeasurementInput>,
    pub route_history: RouteHistoryInput,
    pub group_names: BTreeMap<GroupId, String>,
    pub group_strategies: BTreeMap<GroupId, EndpointStrategy>,
    pub selected_group: Option<GroupId>,
    pub history_sort: HistorySort,
    pub selected_route: Option<EndpointId>,
    pub show_all_history: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DashboardView {
    pub running: bool,
    pub profile: String,
    pub profile_label: String,
    pub connection: ConnectionView,
    pub endpoint: EndpointView,
    pub route_history: RouteHistoryView,
    pub measurements: BTreeMap<EndpointId, EndpointMeasurementInput>,
    pub proxy: ProxyInput,
    pub vpn: VpnView,
}

pub fn dashboard_view(input: DashboardInput) -> Result<DashboardView, DashboardError> {
    validate_text(&input.profile, "profile")?;
    for measurement in input.measurements.values() {
        validate_number(measurement.latency_ms, "measurements.latency_ms")?;
        validate_number(measurement.speed_mbps, "measurements.speed_mbps")?;
    }
    let profile_label = match input.profile.as_str() {
        "smart" => "Smart",
        "full" => "Full",
        "custom" => "Custom",
        "ru" => "Except RU",
        value => value,
    }
    .to_owned();
    let connection = connection_view(
        input.running,
        &input.connection,
        &input.smart_dns,
        &input.vpn,
    );
    let endpoint = endpoint_view(&input.endpoint, &input.measurements, input.running)?;
    let route_history = route_history_view(
        &input.route_history,
        &input.group_names,
        &input.group_strategies,
        &input.endpoint,
        input.selected_group.as_deref(),
        input.history_sort,
        input.selected_route.as_deref(),
        input.show_all_history,
    )?;
    Ok(DashboardView {
        running: input.running,
        profile: input.profile,
        profile_label,
        connection,
        endpoint,
        route_history,
        measurements: input.measurements,
        proxy: input.proxy,
        vpn: vpn_view(&input.vpn),
    })
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConnectionInput {
    pub scope: String,
    pub active_proxy: Option<String>,
    pub connection: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConnectionView {
    pub status: String,
    pub active: bool,
    pub mode_help: String,
}

pub fn connection_view(
    running: bool,
    input: &ConnectionInput,
    smart_dns: &SmartDnsInput,
    vpn: &VpnInput,
) -> ConnectionView {
    let mut status = if running {
        if vpn.running {
            "VPN-туннель включён".to_owned()
        } else if matches!(input.active_proxy.as_deref(), Some("http" | "socks")) {
            format!(
                "Global · системный {}",
                input
                    .active_proxy
                    .as_deref()
                    .unwrap_or_default()
                    .to_uppercase()
            )
        } else if input.scope == "local" {
            "Local · прокси для приложений".to_owned()
        } else if input.active_proxy.as_deref() == Some("off") {
            "Global · системный прокси выключен".to_owned()
        } else {
            "Статус системного прокси неизвестен".to_owned()
        }
    } else {
        "Xray выключен".to_owned()
    };
    if smart_dns.configured && (smart_dns.running || !smart_dns.per_service) {
        status = if smart_dns.running {
            "Smart DNS · системный DNS".to_owned()
        } else {
            "Smart DNS · требуется проверка".to_owned()
        };
    }
    if let Some(error) = smart_dns
        .last_error
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        status.push_str(" · Smart DNS: ");
        status.push_str(error);
    }
    let mode_help = match input.connection.as_deref() {
        Some("vpn") => "Весь трафик Mac идёт через VPN, а режим маршрутизации выбирает правила внутри туннеля.",
        Some("global") => match input.active_proxy.as_deref() {
            Some("off") => "Системный прокси Bez выключен.",
            Some(_) => "macOS использует прокси Bez.",
            None => "Не удалось определить состояние системного прокси.",
        },
        Some("smart-dns") => "Выбранные домены разрешаются локальным DNS и перенаправляются через Xray. Это не полный VPN для всего трафика.",
        Some("local") => "HTTP и SOCKS доступны только приложениям, где они настроены вручную.",
        _ => "Bez не проксирует трафик.",
    }
    .to_owned();
    let active = (input.connection.as_deref() == Some("smart-dns"))
        || ((!smart_dns.configured || smart_dns.per_service)
            && running
            && (vpn.running
                || input.scope == "local"
                || matches!(input.active_proxy.as_deref(), Some("http" | "socks"))));
    ConnectionView {
        status,
        active,
        mode_help,
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HistoryMetricInput {
    pub median: Option<f64>,
    pub tail: Option<f64>,
    pub score: Option<f64>,
    pub fresh: Option<bool>,
    pub ready: Option<bool>,
    pub last_measured_at: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HistoryRowInput {
    pub endpoint: EndpointId,
    pub ping: Option<HistoryMetricInput>,
    pub speed: Option<HistoryMetricInput>,
    pub reliability: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HistoryDecisionInput {
    pub active: Option<EndpointId>,
    pub strategy: Option<EndpointStrategy>,
    pub status: Option<String>,
    pub reason: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HistoryPointInput {
    pub at: f64,
    pub value: Option<f64>,
    pub failed: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HistorySeriesInput {
    pub network_key: String,
    pub group: GroupId,
    pub endpoint: EndpointId,
    pub from: f64,
    pub to: f64,
    pub ping: Vec<HistoryPointInput>,
    pub speed: Vec<HistoryPointInput>,
    pub reach: Vec<HistoryPointInput>,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct ChartPoint {
    pub at: f64,
    pub value: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ChartView {
    pub points: Vec<ChartPoint>,
    pub failures: Vec<f64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RouteHistoryInput {
    pub network_key: String,
    pub network_label: String,
    pub ranking_source: String,
    pub ranking: BTreeMap<GroupId, BTreeMap<EndpointId, HistoryRowInput>>,
    pub decisions: BTreeMap<GroupId, HistoryDecisionInput>,
    pub activity_24h: Option<ActivityInput>,
    pub decision_at: Option<String>,
    pub decision_source: String,
    pub auto_checking: bool,
    pub auto_enabled: bool,
    pub auto_strategy: Option<EndpointStrategy>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ActivityInput {
    pub rounds: u64,
    pub errors: u64,
    pub bytes: Option<u64>,
    pub bytes_known: u64,
    pub switches: u64,
    pub emergency: u64,
    pub reports: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MetricView {
    pub value: Option<f64>,
    pub tail: Option<f64>,
    pub percent: Option<f64>,
    pub stale: bool,
    pub ready: bool,
    pub last_measured_at: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HistoryRowView {
    pub endpoint: EndpointId,
    pub ping: MetricView,
    pub speed: MetricView,
    pub reliability: MetricView,
    pub active: bool,
    pub selected: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HistoryTableView {
    pub group: GroupId,
    pub rows: Vec<HistoryRowView>,
    pub total_rows: usize,
    pub ping_scale: f64,
    pub speed_scale: f64,
    pub selected: Option<EndpointId>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RouteHistoryView {
    pub network_key: String,
    pub network_label: String,
    pub ranking_source: String,
    pub groups: Vec<GroupId>,
    pub table: Option<HistoryTableView>,
    pub decision: Option<HistoryDecisionInput>,
    pub activity: Option<ActivityInput>,
    pub decision_at: Option<String>,
    pub decision_source: String,
    pub auto_checking: bool,
    pub auto_enabled: bool,
    pub auto_strategy: Option<EndpointStrategy>,
}

fn valid_number(value: Option<f64>) -> bool {
    value.is_some_and(|number| number.is_finite() && number >= 0.0)
}

pub fn nice_scale(maximum: f64) -> f64 {
    if !maximum.is_finite() || maximum <= 0.0 {
        return 1.0;
    }
    let unit = 10_f64.powf(maximum.log10().floor());
    let scaled = maximum / unit;
    [1.0, 2.0, 2.5, 5.0, 10.0]
        .into_iter()
        .find(|value| *value >= scaled)
        .unwrap_or(10.0)
        * unit
}

fn metric_view(metric: Option<&HistoryMetricInput>, scale: f64, reliability: bool) -> MetricView {
    let value = metric.and_then(|item| if reliability { item.score } else { item.median });
    MetricView {
        value,
        tail: metric.and_then(|item| item.tail),
        percent: value.map(|item| (item / scale * 100.0).clamp(0.0, 100.0)),
        stale: metric.is_some_and(|item| item.fresh == Some(false)),
        ready: metric.is_none_or(|item| item.ready != Some(false)),
        last_measured_at: metric.and_then(|item| item.last_measured_at.clone()),
    }
}

fn history_value(
    row: &HistoryRowInput,
    sort: HistorySort,
    strategy: Option<EndpointStrategy>,
) -> Option<f64> {
    match if sort == HistorySort::Auto {
        match strategy {
            Some(EndpointStrategy::Maxspeed) => HistorySort::Speed,
            _ => HistorySort::Ping,
        }
    } else {
        sort
    } {
        HistorySort::Reliability => row.reliability,
        HistorySort::Ping => row.ping.as_ref().and_then(|item| {
            if sort == HistorySort::Auto {
                item.score
            } else {
                item.median
            }
        }),
        HistorySort::Speed => row.speed.as_ref().and_then(|item| {
            if sort == HistorySort::Auto {
                item.score
            } else {
                item.median
            }
        }),
        HistorySort::Auto => None,
    }
}

pub fn sorted_history_rows(
    rows: &BTreeMap<EndpointId, HistoryRowInput>,
    sort: HistorySort,
    strategy: Option<EndpointStrategy>,
) -> Vec<HistoryRowInput> {
    let mut values: Vec<_> = rows.values().cloned().collect();
    let mode = if sort == HistorySort::Auto {
        match strategy {
            Some(EndpointStrategy::Maxspeed) => HistorySort::Speed,
            _ => HistorySort::Ping,
        }
    } else {
        sort
    };
    values.sort_by(|left, right| {
        let a = history_value(left, sort, strategy);
        let b = history_value(right, sort, strategy);
        match (valid_number(a), valid_number(b)) {
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (true, true) => {
                if sort == HistorySort::Auto {
                    let a_ready = left_metric_ready(left, mode);
                    let b_ready = left_metric_ready(right, mode);
                    if a_ready != b_ready {
                        return b_ready.cmp(&a_ready);
                    }
                }
                let ordering = if mode == HistorySort::Ping {
                    a.partial_cmp(&b).unwrap_or(Ordering::Equal)
                } else {
                    b.partial_cmp(&a).unwrap_or(Ordering::Equal)
                };
                ordering.then_with(|| left.endpoint.cmp(&right.endpoint))
            }
            (false, false) => left.endpoint.cmp(&right.endpoint),
        }
    });
    values
}

fn left_metric_ready(row: &HistoryRowInput, mode: HistorySort) -> bool {
    match mode {
        HistorySort::Ping => row
            .ping
            .as_ref()
            .is_none_or(|item| item.ready != Some(false)),
        HistorySort::Speed => row
            .speed
            .as_ref()
            .is_none_or(|item| item.ready != Some(false)),
        HistorySort::Reliability | HistorySort::Auto => true,
    }
}

pub fn history_table(
    group: &str,
    rows: &BTreeMap<EndpointId, HistoryRowInput>,
    sort: HistorySort,
    strategy: Option<EndpointStrategy>,
    active: Option<&str>,
    selected: Option<&str>,
    show_all: bool,
) -> Result<HistoryTableView, DashboardError> {
    validate_text(group, "route_history.group")?;
    for row in rows.values() {
        validate_text(&row.endpoint, "route_history.endpoint")?;
        for metric in [&row.ping, &row.speed].into_iter().flatten() {
            validate_number(metric.median, "route_history.median")?;
            validate_number(metric.tail, "route_history.tail")?;
            validate_number(metric.score, "route_history.score")?;
        }
        validate_number(row.reliability, "route_history.reliability")?;
    }
    let sorted = sorted_history_rows(rows, sort, strategy);
    let ping_max = sorted
        .iter()
        .flat_map(|row| {
            row.ping
                .as_ref()
                .into_iter()
                .flat_map(|metric| [metric.median, metric.tail])
        })
        .flatten()
        .filter(|value| value.is_finite() && *value >= 0.0)
        .fold(0.0, f64::max);
    let speed_max = sorted
        .iter()
        .flat_map(|row| {
            row.speed
                .as_ref()
                .into_iter()
                .flat_map(|metric| [metric.median, metric.tail])
        })
        .flatten()
        .filter(|value| value.is_finite() && *value >= 0.0)
        .fold(0.0, f64::max);
    let mut visible = if show_all {
        sorted.clone()
    } else {
        sorted.iter().take(6).cloned().collect()
    };
    if !show_all {
        if let Some(active) = active {
            if !visible.iter().any(|row| row.endpoint == active) {
                if let Some(incumbent) = sorted.iter().find(|row| row.endpoint == active) {
                    visible.push(incumbent.clone());
                }
            }
        }
    }
    let rows = visible
        .iter()
        .map(|row| HistoryRowView {
            endpoint: row.endpoint.clone(),
            ping: metric_view(row.ping.as_ref(), nice_scale(ping_max), false),
            speed: metric_view(row.speed.as_ref(), nice_scale(speed_max), false),
            reliability: MetricView {
                value: row.reliability.map(|value| value * 100.0),
                tail: None,
                percent: row
                    .reliability
                    .map(|value| (value * 100.0).clamp(0.0, 100.0)),
                stale: false,
                ready: true,
                last_measured_at: None,
            },
            active: active == Some(row.endpoint.as_str()),
            selected: selected == Some(row.endpoint.as_str()),
        })
        .collect();
    Ok(HistoryTableView {
        group: group.to_owned(),
        rows,
        total_rows: sorted.len(),
        ping_scale: nice_scale(ping_max),
        speed_scale: nice_scale(speed_max),
        selected: selected.map(str::to_owned),
    })
}

#[allow(clippy::too_many_arguments)]
pub fn route_history_view(
    input: &RouteHistoryInput,
    group_names: &BTreeMap<GroupId, String>,
    group_strategies: &BTreeMap<GroupId, EndpointStrategy>,
    endpoint: &EndpointInput,
    selected_group: Option<&str>,
    sort: HistorySort,
    selected_route: Option<&str>,
    show_all: bool,
) -> Result<RouteHistoryView, DashboardError> {
    validate_text(&input.network_key, "route_history.network_key")?;
    let mut group_ids: BTreeSet<GroupId> = input.ranking.keys().cloned().collect();
    group_ids.extend(endpoint.active.keys().cloned());
    group_ids.extend(input.decisions.keys().cloned());
    group_ids.extend(group_names.keys().cloned());
    let mut groups: Vec<_> = group_ids.into_iter().collect();
    groups.sort_by(|left, right| {
        let main_order = |group: &str| match group {
            "bez-de" | "bez-all" | "manual" => 0,
            _ => 1,
        };
        main_order(left).cmp(&main_order(right)).then_with(|| {
            group_names
                .get(left)
                .unwrap_or(left)
                .cmp(group_names.get(right).unwrap_or(right))
                .then_with(|| left.cmp(right))
        })
    });
    let group = selected_group
        .filter(|value| groups.iter().any(|item| item == value))
        .map(str::to_owned)
        .or_else(|| groups.first().cloned());
    let table = group
        .as_deref()
        .and_then(|value| input.ranking.get(value))
        .map(|rows| {
            let active = endpoint
                .active
                .get(group.as_deref().unwrap())
                .map(String::as_str)
                .or_else(|| {
                    input
                        .decisions
                        .get(group.as_deref().unwrap())
                        .and_then(|item| item.active.as_deref())
                });
            history_table(
                group.as_deref().unwrap(),
                rows,
                sort,
                input
                    .decisions
                    .get(group.as_deref().unwrap())
                    .and_then(|item| item.strategy)
                    .or_else(|| group_strategies.get(group.as_deref().unwrap()).copied())
                    .or(input.auto_strategy),
                active,
                selected_route,
                show_all,
            )
        })
        .transpose()?;
    Ok(RouteHistoryView {
        network_key: input.network_key.clone(),
        network_label: input.network_label.clone(),
        ranking_source: input.ranking_source.clone(),
        groups,
        table,
        decision: group
            .as_deref()
            .and_then(|value| input.decisions.get(value).cloned()),
        activity: input.activity_24h.clone(),
        decision_at: input.decision_at.clone(),
        decision_source: input.decision_source.clone(),
        auto_checking: input.auto_checking,
        auto_enabled: input.auto_enabled,
        auto_strategy: input.auto_strategy,
    })
}

pub fn chart_view(series: &[HistoryPointInput], from: f64, to: f64) -> ChartView {
    if !from.is_finite() || !to.is_finite() || to < from {
        return ChartView {
            points: Vec::new(),
            failures: Vec::new(),
        };
    }
    let mut points: Vec<_> = series
        .iter()
        .filter_map(|point| {
            let value = point.value?;
            (point.at.is_finite()
                && value.is_finite()
                && value >= 0.0
                && point.at >= from
                && point.at <= to)
                .then_some(ChartPoint {
                    at: point.at,
                    value,
                })
        })
        .collect();
    points.sort_by(|left, right| left.at.partial_cmp(&right.at).unwrap_or(Ordering::Equal));
    let mut failures: Vec<_> = series
        .iter()
        .filter(|point| point.failed && point.at.is_finite() && point.at >= from && point.at <= to)
        .map(|point| point.at)
        .collect();
    failures.sort_by(|left, right| left.partial_cmp(right).unwrap_or(Ordering::Equal));
    ChartView { points, failures }
}

pub fn chart_points(series: &[HistoryPointInput], from: f64, to: f64) -> Vec<ChartPoint> {
    chart_view(series, from, to).points
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AutoHealInput {
    pub enabled: bool,
    pub speed_limit_mib_per_hour: u64,
    pub accounted_mib: f64,
    pub next_slot_at: Option<String>,
    pub state: AutoHealStateInput,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AutoHealStateInput {
    pub status: String,
    pub healing: bool,
    pub detail: Option<String>,
    pub last_switch: Option<RouteSwitchInput>,
    pub last_rollback_error_at: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RouteSwitchInput {
    pub from: EndpointId,
    pub to: EndpointId,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AutoHealView {
    pub enabled: bool,
    pub status: String,
    pub budget: String,
    pub next_slot_at: Option<String>,
    pub healing: bool,
}

pub fn auto_heal_view(input: &AutoHealInput) -> Result<AutoHealView, DashboardError> {
    validate_number(Some(input.accounted_mib), "auto_heal.accounted_mib")?;
    let mut status = if input.enabled {
        "Фоновая проверка включена".to_owned()
    } else {
        "Фоновая проверка выключена".to_owned()
    };
    if input.state.status == "manual" {
        status = "Закреплён ручной маршрут".to_owned();
    } else if input.state.healing {
        status = "Ищу рабочий endpoint…".to_owned();
    } else if input.state.status == "healthy" {
        status = format!(
            "Работает · {}",
            input
                .state
                .detail
                .as_deref()
                .unwrap_or("HTTP probe успешен")
        );
    } else if input.state.status == "not-applicable" {
        status = input
            .state
            .detail
            .clone()
            .unwrap_or_else(|| "Проверочные URL не отличаются от прямого маршрута".to_owned());
    } else if input.state.status == "switched" {
        if let Some(change) = &input.state.last_switch {
            status = format!("Переключено: {} → {}", change.from, change.to);
        }
    } else if matches!(
        input.state.status.as_str(),
        "unavailable" | "degraded" | "error"
    ) {
        status = input
            .state
            .detail
            .clone()
            .unwrap_or_else(|| "Нет подтверждённого работоспособного маршрута".to_owned());
    }
    if let Some(at) = &input.state.last_rollback_error_at {
        status.push_str(&format!(
            " · Предыдущий возврат маршрута не подтверждён ({at})"
        ));
    }
    let mut budget = if input.speed_limit_mib_per_hour == 0 {
        "Без лимита".to_owned()
    } else {
        format!("Лимит {} МиБ/ч", input.speed_limit_mib_per_hour)
    };
    budget.push_str(&format!(
        " · За последний час зарезервировано {} МиБ (до 1 МиБ на попытку)",
        input.accounted_mib
    ));
    if let Some(next_slot_at) = &input.next_slot_at {
        budget.push_str(&format!(" · Можно мерить снова после {next_slot_at}"));
    }
    budget.push_str(" · 0 — отключить лимит");
    Ok(AutoHealView {
        enabled: input.enabled,
        status,
        budget,
        next_slot_at: input.next_slot_at.clone(),
        healing: input.state.healing,
    })
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticResultInput {
    pub endpoint: EndpointId,
    pub group: String,
    #[serde(default)]
    pub group_name: Option<String>,
    pub reachable: Option<bool>,
    pub latency_ms: Option<f64>,
    pub exit_ip: Option<String>,
    pub speed_mbps: Option<f64>,
    pub checked_at: Option<String>,
    pub samples: Option<u64>,
    pub succeeded: Option<u64>,
    pub error: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DiagnosticSort {
    Endpoint,
    Group,
    Status,
    LatencyMs,
    ExitIp,
    SpeedMbps,
    CheckedAt,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SortDirection {
    Asc,
    Desc,
}

pub fn sorted_diagnostics(
    rows: &[DiagnosticResultInput],
    key: DiagnosticSort,
    direction: SortDirection,
) -> Vec<DiagnosticResultInput> {
    let mut sorted = rows.to_vec();
    sorted.sort_by(|left, right| {
        let ordering = match key {
            DiagnosticSort::Endpoint => left.endpoint.cmp(&right.endpoint),
            DiagnosticSort::Group => left.group.cmp(&right.group),
            DiagnosticSort::Status => right.reachable.cmp(&left.reachable),
            DiagnosticSort::LatencyMs => compare_optional(left.latency_ms, right.latency_ms),
            DiagnosticSort::ExitIp => left.exit_ip.cmp(&right.exit_ip),
            DiagnosticSort::SpeedMbps => compare_optional(left.speed_mbps, right.speed_mbps),
            DiagnosticSort::CheckedAt => left.checked_at.cmp(&right.checked_at),
        };
        let ordering = match direction {
            SortDirection::Asc => ordering,
            SortDirection::Desc => ordering.reverse(),
        };
        ordering.then_with(|| left.endpoint.cmp(&right.endpoint))
    });
    sorted
}

fn compare_optional(left: Option<f64>, right: Option<f64>) -> Ordering {
    match (left, right) {
        (Some(left), Some(right)) => left.partial_cmp(&right).unwrap_or(Ordering::Equal),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticRowView {
    pub endpoint: EndpointId,
    pub group: String,
    pub status: String,
    pub healthy: bool,
    pub latency_ms: Option<f64>,
    pub exit_ip: Option<String>,
    pub speed_mbps: Option<f64>,
    pub checked_at: Option<String>,
}

pub fn diagnostic_rows(
    rows: &[DiagnosticResultInput],
    sort: DiagnosticSort,
    direction: SortDirection,
) -> Result<Vec<DiagnosticRowView>, DashboardError> {
    for row in rows {
        validate_text(&row.endpoint, "diagnostic.endpoint")?;
        validate_number(row.latency_ms, "diagnostic.latency_ms")?;
        validate_number(row.speed_mbps, "diagnostic.speed_mbps")?;
    }
    Ok(sorted_diagnostics(rows, sort, direction)
        .into_iter()
        .map(|row| {
            let healthy = row.reachable.unwrap_or(false);
            let status = match (row.samples, row.succeeded) {
                (Some(samples), Some(succeeded)) if samples > 0 => {
                    format!("{succeeded}/{samples} успешно")
                }
                _ if healthy => "Работает".to_owned(),
                _ => row.error.unwrap_or_else(|| "Ошибка".to_owned()),
            };
            DiagnosticRowView {
                endpoint: row.endpoint,
                group: row
                    .group_name
                    .unwrap_or_else(|| diagnostic_group_label(&row.group)),
                status,
                healthy,
                latency_ms: row.latency_ms,
                exit_ip: row.exit_ip,
                speed_mbps: row.speed_mbps,
                checked_at: row.checked_at,
            }
        })
        .collect())
}

pub fn diagnostic_group_label(group: &str) -> String {
    match group {
        "bez-de" => "Smart",
        "bez-all" => "Full",
        "bez-us" => "US",
        "other" => "Другие",
        "" => "—",
        value => value,
    }
    .to_owned()
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SmartDnsHealthInput {
    pub mode: String,
    pub timeout: u64,
    pub attempts: u64,
    pub retry_delay: u64,
    pub interval: u64,
    pub grace: u64,
    pub needs_privileges: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SmartDnsHealthView {
    pub mode: String,
    pub timeout: u64,
    pub attempts: u64,
    pub retry_delay: u64,
    pub interval: u64,
    pub grace: u64,
    pub editable: bool,
    pub notice: Option<String>,
}

pub fn smart_dns_health_view(input: SmartDnsHealthInput) -> SmartDnsHealthView {
    SmartDnsHealthView {
        mode: input.mode,
        timeout: input.timeout,
        attempts: input.attempts,
        retry_delay: input.retry_delay,
        interval: input.interval,
        grace: input.grace,
        editable: !input.needs_privileges,
        notice: input.needs_privileges.then_some(
            "Для обновления системной части один раз выполните bez setup-privileges.".to_owned(),
        ),
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UpdateInput {
    pub current_version: String,
    pub dashboard_version: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub auto_update_enabled: bool,
    pub checked_at: Option<String>,
    pub state: String,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UpdateView {
    pub current_version: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub auto_update_enabled: bool,
    pub checked_at: Option<String>,
    pub state: String,
    pub error: Option<String>,
}

pub fn update_view(input: UpdateInput) -> Result<UpdateView, DashboardError> {
    validate_text(&input.current_version, "update.current_version")?;
    validate_text(&input.dashboard_version, "update.dashboard_version")?;
    Ok(UpdateView {
        current_version: input.current_version,
        latest_version: input.latest_version,
        update_available: input.update_available,
        auto_update_enabled: input.auto_update_enabled,
        checked_at: input.checked_at,
        state: input.state,
        error: input.error,
    })
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SiteRuleInput {
    pub host: String,
    pub route: String,
    pub source: String,
    pub group: Option<String>,
    pub target: Option<String>,
    pub override_route: Option<String>,
    pub active_route: Option<EndpointId>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SiteRuleView {
    pub host: String,
    pub route: String,
    pub route_label: String,
    pub source_label: String,
    pub group: Option<String>,
    pub target: Option<String>,
    pub override_route: Option<String>,
    pub active_route: Option<EndpointId>,
}

pub fn site_rule_view(input: &SiteRuleInput) -> Result<SiteRuleView, DashboardError> {
    validate_text(&input.host, "site_rule.host")?;
    let route_label = match input.route.as_str() {
        "proxy" => "Через VPN",
        "direct" => "Напрямую",
        "block" => "Заблокирован",
        "conditional" => "Зависит от IP, протокола или сетевого правила",
        _ => {
            return Err(DashboardError::InvalidField {
                field: "site_rule.route",
                reason: "unknown route",
            })
        }
    };
    let source_label = if let Some(group) = input.group.as_deref() {
        format!("группа «{group}»")
    } else {
        match input.source.as_str() {
            "site" => "ваше правило".to_owned(),
            "group" | "profile" => "правила текущего профиля".to_owned(),
            _ => {
                return Err(DashboardError::InvalidField {
                    field: "site_rule.source",
                    reason: "unknown source",
                })
            }
        }
    };
    Ok(SiteRuleView {
        host: input.host.clone(),
        route: input.route.clone(),
        route_label: route_label.to_owned(),
        source_label,
        group: input.group.clone(),
        target: input.target.clone(),
        override_route: input.override_route.clone(),
        active_route: input.active_route.clone(),
    })
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SiteGroupInput {
    pub id: Option<GroupId>,
    #[serde(default = "group_enabled_default")]
    pub enabled: bool,
    #[serde(default, rename = "routingTag")]
    pub routing_tag: Option<String>,
    pub name: String,
    pub domains: Vec<String>,
    pub country: String,
    pub strategy: EndpointStrategy,
    pub check: Option<String>,
    pub max_latency_ms: Option<f64>,
    pub min_speed_mbps: Option<f64>,
}

fn group_enabled_default() -> bool {
    true
}

pub fn validate_site_group(input: &SiteGroupInput) -> Result<(), DashboardError> {
    validate_text(&input.name, "site_group.name")?;
    if input.name.trim().chars().count() > 80 {
        return Err(DashboardError::InvalidField {
            field: "site_group.name",
            reason: "maximum length is 80",
        });
    }
    if input.domains.is_empty() || input.domains.len() > 128 {
        return Err(DashboardError::InvalidField {
            field: "site_group.domains",
            reason: "expected 1 to 128 domains",
        });
    }
    validate_text(&input.country, "site_group.country")?;
    for domain in &input.domains {
        validate_text(domain, "site_group.domains")?;
    }
    if input
        .max_latency_ms
        .is_some_and(|value| !(value.is_finite() && 0.0 < value && value <= 60_000.0))
    {
        return Err(DashboardError::InvalidField {
            field: "site_group.max_latency_ms",
            reason: "must be between 0 and 60000",
        });
    }
    if input
        .min_speed_mbps
        .is_some_and(|value| !(value.is_finite() && 0.0 < value && value <= 100_000.0))
    {
        return Err(DashboardError::InvalidField {
            field: "site_group.min_speed_mbps",
            reason: "must be between 0 and 100000",
        });
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SiteGroupView {
    pub id: Option<GroupId>,
    pub enabled: bool,
    pub routing_tag: Option<String>,
    pub status_label: String,
    pub name: String,
    pub domain_count: usize,
    pub country: String,
    pub country_label: String,
    pub strategy: EndpointStrategy,
    pub strategy_label: String,
    pub check: Option<String>,
    pub max_latency_ms: Option<f64>,
    pub min_speed_mbps: Option<f64>,
}

pub fn site_group_views(
    groups: &[SiteGroupInput],
    country_labels: &BTreeMap<String, String>,
) -> Result<Vec<SiteGroupView>, DashboardError> {
    groups
        .iter()
        .map(|group| {
            validate_site_group(group)?;
            let country_label = country_labels
                .get(&group.country)
                .cloned()
                .unwrap_or_else(|| group.country.to_uppercase());
            Ok(SiteGroupView {
                id: group.id.clone(),
                enabled: group.enabled,
                routing_tag: group.routing_tag.clone(),
                status_label: if group.enabled {
                    "Включена"
                } else {
                    "Выключена · основной маршрут"
                }
                .into(),
                name: group.name.trim().to_owned(),
                domain_count: group.domains.len(),
                country: group.country.clone(),
                country_label,
                strategy: group.strategy,
                strategy_label: match group.strategy {
                    EndpointStrategy::Leastping => "По задержке",
                    EndpointStrategy::Maxspeed => "По скорости",
                    EndpointStrategy::Balanced => "Задержка и скорость",
                }
                .to_owned(),
                check: group.check.clone(),
                max_latency_ms: group.max_latency_ms,
                min_speed_mbps: group.min_speed_mbps,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn routing_group_views_keep_disabled_preferences_and_legacy_enabled_default() {
        let raw = serde_json::json!({"id":"bez-ai-us","routingTag":"bez-ai-us",
            "name":"Работа","domains":["chatgpt.com"],"country":"us","strategy":"maxspeed",
            "check":"chatgpt","max_latency_ms":850,"min_speed_mbps":5});
        let mut group: SiteGroupInput = serde_json::from_value(raw).unwrap();
        assert!(group.enabled);
        group.enabled = false;
        let views = site_group_views(&[group], &BTreeMap::new()).unwrap();
        assert!(!views[0].enabled);
        assert_eq!(views[0].routing_tag.as_deref(), Some("bez-ai-us"));
        assert_eq!(views[0].status_label, "Выключена · основной маршрут");
        assert_eq!(views[0].min_speed_mbps, Some(5.0));
        assert_eq!(diagnostic_group_label("bez-ai-us"), "bez-ai-us");
    }

    fn run(network_key: Option<&str>, results: Vec<DiagnosticsSampleInput>) -> DiagnosticsRunInput {
        DiagnosticsRunInput {
            network: network_key.map(|key| DiagnosticsNetworkInput {
                key: Some(key.to_owned()),
            }),
            finished_at: Some("2026-12-05T10:00:00Z".to_owned()),
            results,
            ..DiagnosticsRunInput::default()
        }
    }

    fn sample(
        endpoint: &str,
        reachable: Option<bool>,
        checked_at: Option<&str>,
        latency_ms: Option<f64>,
        speed_mbps: Option<f64>,
        speed_checked_at: Option<&str>,
    ) -> DiagnosticsSampleInput {
        DiagnosticsSampleInput {
            endpoint: Some(endpoint.to_owned()),
            reachable,
            checked_at: checked_at.map(str::to_owned),
            latency_ms,
            speed_mbps,
            speed_checked_at: speed_checked_at.map(str::to_owned),
            ..DiagnosticsSampleInput::default()
        }
    }

    #[test]
    fn endpoint_measurements_preserves_fallback_and_latest_speed() {
        let request = DiagnosticsMeasurementsRequest {
            runs: vec![run(
                Some("wifi-red"),
                vec![
                    sample(
                        "de-http",
                        Some(false),
                        Some("2026-12-05T09:00:00Z"),
                        Some(10.0),
                        Some(5.0),
                        Some("2026-12-05T09:01:00Z"),
                    ),
                    DiagnosticsSampleInput {
                        error: Some("timeout".to_owned()),
                        ..sample(
                            "de-http",
                            Some(false),
                            Some("2026-12-05T09:02:00Z"),
                            Some(14.0),
                            Some(7.0),
                            Some("2026-12-05T09:03:00Z"),
                        )
                    },
                ],
            )],
        };
        let output = endpoint_measurements(&request, Some("wifi-red"));
        let measurement = output.get("de-http").expect("endpoint result");
        assert_eq!(measurement.reachable, Some(false));
        assert_eq!(
            measurement.checked_at.as_deref(),
            Some("2026-12-05T09:02:00Z")
        );
        assert_eq!(measurement.error.as_deref(), Some("timeout"));
        assert_eq!(measurement.latency_ms, Some(12));
        assert_eq!(measurement.speed_mbps, Some(7.0));
        assert_eq!(
            measurement.speed_checked_at.as_deref(),
            Some("2026-12-05T09:03:00Z")
        );
    }

    #[test]
    fn endpoint_measurements_filters_network_and_failed_runs() {
        let mut failed = run(
            Some("wifi-red"),
            vec![sample("failed", Some(true), None, None, None, None)],
        );
        failed.error = Some("interrupted".to_owned());
        let request = DiagnosticsMeasurementsRequest {
            runs: vec![
                run(
                    Some("wifi-blue"),
                    vec![sample("blue", Some(true), None, None, None, None)],
                ),
                run(
                    None,
                    vec![sample("unknown", Some(true), None, None, None, None)],
                ),
                failed,
            ],
        };
        let output = endpoint_measurements(&request, Some("wifi-red"));
        assert!(output.is_empty());
        let output = endpoint_measurements(&request, None);
        assert!(output.contains_key("blue"));
        assert!(output.contains_key("unknown"));
        assert!(!output.contains_key("failed"));
    }

    #[test]
    fn endpoint_measurements_matches_legacy_first_reachability_and_speed_fallback() {
        let first = DiagnosticsRunInput {
            finished_at: Some("2026-12-05T10:00:00Z".to_owned()),
            results: vec![DiagnosticsSampleInput {
                ok: Some(false),
                ..sample("de-http", None, None, Some(20.0), Some(4.0), None)
            }],
            ..run(
                Some("wifi-red"),
                vec![DiagnosticsSampleInput {
                    ok: Some(false),
                    ..DiagnosticsSampleInput::default()
                }],
            )
        };
        let second = run(
            Some("wifi-red"),
            vec![sample(
                "de-http",
                Some(true),
                Some("2026-12-05T11:00:00Z"),
                Some(8.0),
                Some(9.0),
                Some("2026-12-05T11:01:00Z"),
            )],
        );
        let output = endpoint_measurements(
            &DiagnosticsMeasurementsRequest {
                runs: vec![first, second],
            },
            None,
        );
        let measurement = output.get("de-http").expect("endpoint result");
        assert_eq!(measurement.reachable, Some(false));
        assert_eq!(
            measurement.checked_at.as_deref(),
            Some("2026-12-05T10:00:00Z")
        );
        assert_eq!(measurement.latency_ms, Some(20));
        assert_eq!(measurement.speed_mbps, Some(9.0));
        assert_eq!(
            measurement.speed_checked_at.as_deref(),
            Some("2026-12-05T11:01:00Z")
        );
        assert_eq!(measurement.error.as_deref(), Some("Ошибка проверки"));
    }

    #[test]
    fn endpoint_measurements_serializes_legacy_field_names() {
        let output = endpoint_measurements(
            &DiagnosticsMeasurementsRequest {
                runs: vec![run(
                    Some("wifi-red"),
                    vec![sample(
                        "de-http",
                        Some(true),
                        Some("2026-12-05T10:00:00Z"),
                        Some(12.0),
                        Some(6.5),
                        Some("2026-12-05T10:01:00Z"),
                    )],
                )],
            },
            None,
        );
        let value = serde_json::to_value(output).expect("measurement JSON");
        assert_eq!(
            value["de-http"]
                .as_object()
                .expect("measurement object")
                .keys()
                .cloned()
                .collect::<Vec<_>>(),
            vec![
                "checkedAt",
                "error",
                "latencyMs",
                "reachable",
                "speedCheckedAt",
                "speedMbps",
            ]
        );
    }
}
