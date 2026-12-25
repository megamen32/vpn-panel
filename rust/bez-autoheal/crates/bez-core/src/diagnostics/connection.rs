//! Pure connection-diagnostics model for the macOS BezVPN client.
//!
//! The platform adapter owns curl, DNS, clocks, and concurrency. It converts
//! those observations into [`ProbeObservation`] values. This module only
//! classifies observations and builds the JSON-compatible report consumed by
//! the existing dashboard.

use serde::{Deserialize, Serialize};
use std::fmt;

const DEFAULT_HTTP_CODES: &[u16] = &[200];

/// The three checks emitted by the legacy connection comparison endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticProbe {
    SmartDns,
    Socks,
    Upstream,
}

impl DiagnosticProbe {
    pub fn is_upstream(self) -> bool {
        matches!(self, Self::Upstream)
    }
}

/// The state strings used by the existing diagnostic payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DiagnosticState {
    Ok,
    Limited,
    Skipped,
    Error,
}

/// The result of validating the exact DNS response in the platform adapter.
///
/// Packet parsing is deliberately outside this module. The adapter may use
/// any safe DNS parser, but it must pass the result explicitly.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsReplyStatus {
    Valid,
    Invalid,
}

/// Timing fields already converted by the platform adapter to milliseconds.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticTiming {
    #[serde(rename = "totalMs")]
    pub total_ms: Option<u64>,
    #[serde(rename = "dnsMs")]
    pub dns_ms: Option<u64>,
    #[serde(rename = "tcpMs")]
    pub tcp_ms: Option<u64>,
    #[serde(rename = "tlsMs")]
    pub tls_ms: Option<u64>,
    #[serde(rename = "firstByteMs")]
    pub first_byte_ms: Option<u64>,
}

/// Side-effect-free observation of one completed or failed probe.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProbeObservation {
    pub http_code: Option<u16>,
    pub timing: Option<DiagnosticTiming>,
    /// curl's process exit status. Zero means that curl completed normally.
    pub curl_exit_code: i32,
    #[serde(default)]
    pub dns_reply: Option<DnsReplyStatus>,
}

/// Typed input for classifying one row.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticProbeInput {
    pub probe: DiagnosticProbe,
    pub label: String,
    /// HTTP statuses accepted by this check. `None` preserves the legacy
    /// default of 200.
    pub accepted_http_codes: Option<Vec<u16>>,
    pub observation: ProbeObservation,
}

impl DiagnosticProbeInput {
    pub fn default_http_codes() -> Vec<u16> {
        vec![200]
    }

    fn accepted_http_codes(&self) -> &[u16] {
        self.accepted_http_codes
            .as_deref()
            .unwrap_or(DEFAULT_HTTP_CODES)
    }
}

/// Classification used for failed transport or protocol observations.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionError {
    DnsResolution,
    ConnectionFailed,
    Timeout,
    Tls,
    Certificate,
    SocksRejected,
    CurlExit(i32),
    InvalidDnsResponse,
    MissingHttpStatus,
}

impl ConnectionError {
    pub fn detail(&self) -> String {
        match self {
            Self::DnsResolution => "Имя сайта не разрешилось.".to_owned(),
            Self::ConnectionFailed => "Не удалось установить соединение.".to_owned(),
            Self::Timeout => "Истекло время ожидания.".to_owned(),
            Self::Tls => "Ошибка TLS.".to_owned(),
            Self::Certificate => "Ошибка сертификата TLS.".to_owned(),
            Self::SocksRejected => "SOCKS отклонил соединение.".to_owned(),
            Self::CurlExit(code) => format!("Ошибка curl {code}"),
            Self::InvalidDnsResponse => "DNS-сервер не вернул успешный ответ на запрос.".to_owned(),
            Self::MissingHttpStatus => "Не удалось выполнить проверку.".to_owned(),
        }
    }
}

impl fmt::Display for ConnectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.detail())
    }
}

impl std::error::Error for ConnectionError {}

/// Pure result of applying the legacy precedence rules to one observation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProbeClassification {
    Ok,
    Limited(u16),
    Error(ConnectionError),
}

/// Classify a curl exit status using the messages preserved by the old owner.
pub fn classify_curl_exit(exit_code: i32) -> Result<(), ConnectionError> {
    match exit_code {
        0 => Ok(()),
        6 => Err(ConnectionError::DnsResolution),
        7 => Err(ConnectionError::ConnectionFailed),
        28 => Err(ConnectionError::Timeout),
        35 => Err(ConnectionError::Tls),
        60 => Err(ConnectionError::Certificate),
        97 => Err(ConnectionError::SocksRejected),
        code => Err(ConnectionError::CurlExit(code)),
    }
}

/// Apply the same precedence as the legacy compare probe.
pub fn classify_probe(input: &DiagnosticProbeInput) -> ProbeClassification {
    let observation = &input.observation;

    if !input.probe.is_upstream() {
        if let Some(code) = observation.http_code {
            if !input.accepted_http_codes().contains(&code) && (100..=599).contains(&code) {
                return ProbeClassification::Limited(code);
            }
        }
    }

    if let Err(error) = classify_curl_exit(observation.curl_exit_code) {
        return ProbeClassification::Error(error);
    }

    if input.probe.is_upstream() {
        if observation.http_code == Some(200)
            && observation.dns_reply == Some(DnsReplyStatus::Valid)
        {
            ProbeClassification::Ok
        } else {
            ProbeClassification::Error(ConnectionError::InvalidDnsResponse)
        }
    } else if observation
        .http_code
        .is_some_and(|code| input.accepted_http_codes().contains(&code))
    {
        ProbeClassification::Ok
    } else {
        ProbeClassification::Error(ConnectionError::MissingHttpStatus)
    }
}

/// One row in the public diagnostic report.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticRow {
    pub id: DiagnosticProbe,
    pub label: String,
    pub state: DiagnosticState,
    pub detail: String,
    #[serde(rename = "httpCode")]
    pub http_code: Option<u16>,
    #[serde(rename = "totalMs")]
    pub total_ms: Option<u64>,
    #[serde(rename = "dnsMs")]
    pub dns_ms: Option<u64>,
    #[serde(rename = "tcpMs")]
    pub tcp_ms: Option<u64>,
    #[serde(rename = "tlsMs")]
    pub tls_ms: Option<u64>,
    #[serde(rename = "firstByteMs")]
    pub first_byte_ms: Option<u64>,
}

impl DiagnosticRow {
    fn with_state(input: &DiagnosticProbeInput, state: DiagnosticState, detail: String) -> Self {
        let timing = input.observation.timing.clone().unwrap_or_default();
        Self {
            id: input.probe,
            label: input.label.clone(),
            state,
            detail,
            http_code: input.observation.http_code,
            total_ms: timing.total_ms,
            dns_ms: timing.dns_ms,
            tcp_ms: timing.tcp_ms,
            tls_ms: timing.tls_ms,
            first_byte_ms: timing.first_byte_ms,
        }
    }

    pub fn from_classification(
        input: &DiagnosticProbeInput,
        classification: ProbeClassification,
    ) -> Self {
        match classification {
            ProbeClassification::Ok => {
                let code = input.observation.http_code.unwrap_or(200);
                Self::with_state(
                    input,
                    DiagnosticState::Ok,
                    if input.probe.is_upstream() {
                        "Получен ответ DNS через HTTPS.".to_owned()
                    } else {
                        format!("Проверочный адрес ответил HTTP {code}.")
                    },
                )
            }
            ProbeClassification::Limited(code) => Self::with_state(
                input,
                DiagnosticState::Limited,
                format!("HTTPS доступен, проверочный адрес вернул HTTP {code}."),
            ),
            ProbeClassification::Error(error) => {
                Self::with_state(input, DiagnosticState::Error, error.detail())
            }
        }
    }
}

pub fn classify_probe_row(input: &DiagnosticProbeInput) -> DiagnosticRow {
    DiagnosticRow::from_classification(input, classify_probe(input))
}

pub fn skipped_row(
    probe: DiagnosticProbe,
    label: impl Into<String>,
    detail: impl Into<String>,
) -> DiagnosticRow {
    DiagnosticRow {
        id: probe,
        label: label.into(),
        state: DiagnosticState::Skipped,
        detail: detail.into(),
        http_code: None,
        total_ms: None,
        dns_ms: None,
        tcp_ms: None,
        tls_ms: None,
        first_byte_ms: None,
    }
}

/// The complete report returned by the existing comparison endpoint.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticReport {
    #[serde(rename = "smartDnsActive")]
    pub smart_dns_active: bool,
    #[serde(rename = "testedAt")]
    pub tested_at: String,
    pub rows: Vec<DiagnosticRow>,
}

pub fn diagnostic_report(
    smart_dns_active: bool,
    tested_at: impl Into<String>,
    rows: Vec<DiagnosticRow>,
) -> DiagnosticReport {
    DiagnosticReport {
        smart_dns_active,
        tested_at: tested_at.into(),
        rows,
    }
}
