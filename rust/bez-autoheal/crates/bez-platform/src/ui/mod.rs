//! Render-neutral UI view models.

pub mod dashboard;
pub mod desktop_status;
pub mod geo_auto_status;
pub mod transition;
pub mod tray;

pub use dashboard::{
    dashboard_view, endpoint_measurements, DashboardInput, DashboardView,
    DiagnosticsMeasurementView, DiagnosticsMeasurementsRequest,
};
pub use tray::{build_tray_view, TrayInput, TrayView};
