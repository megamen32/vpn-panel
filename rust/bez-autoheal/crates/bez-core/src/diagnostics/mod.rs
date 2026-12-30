//! Pure diagnostic reports and classifications.

pub mod checks;
pub mod connection;
pub mod lane;
pub mod site;

pub use connection::{
    classify_curl_exit, classify_probe, classify_probe_row, diagnostic_report, DiagnosticProbe,
    DiagnosticProbeInput, DiagnosticReport, DiagnosticRow, DiagnosticState,
};
