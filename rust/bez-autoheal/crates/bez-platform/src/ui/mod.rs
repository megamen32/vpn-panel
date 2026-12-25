//! Render-neutral UI view models.

pub mod dashboard;
pub mod desktop_status;
pub mod geo_auto_status;
pub mod transition;
pub mod tray;

pub use dashboard::{
    endpoint_measurements, DiagnosticsMeasurementView, DiagnosticsMeasurementsRequest,
};
