//! Read-only catalog activation preview. Mount explicitly with trusted panel sources.
use crate::{
    admin_users_http::{admit_admin, AdminUsersService},
    service_catalog_draft_reader::{read_draft_with_legacy_catalog, LegacyServiceCompilePools},
};
use axum::{
    body::Body,
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::Response,
    routing::get,
    Router,
};
use bez_domain::service_catalog::{plan, PlanRequest};
use serde_json::{json, Value};
use std::{future::Future, io, path::PathBuf};

#[cfg(target_os = "linux")]
mod fresh_sources;
#[cfg(target_os = "linux")]
mod write_http;
#[cfg(target_os = "linux")]
pub use write_http::catalog_draft_write_router;
#[cfg(target_os = "linux")]
pub(crate) use fresh_sources::{generation_manifest, read_startup_manifest, GenerationOwner};
#[cfg(feature="subscription-pg-sqlx")]
pub(crate) use fresh_sources::read_owned_json;
#[cfg(target_os = "linux")]
pub(crate) use fresh_sources::{captured_generation_digest,guarded_catalog_refresh};
#[cfg(target_os = "linux")]
pub use fresh_sources::{project_admin_display,
    publish_catalog_generation, capture_catalog_sources, publish_catalog_sources, refresh_catalog_sources, save_catalog_draft, catalog_owner_handoff, CatalogOwnerHandoff, CatalogGenerationPublishError, CatalogDraftWriter, CatalogPlanGenerationSource, CatalogAdminPageInput,
    CatalogPlanSnapshotPaths, FreshServiceCatalogPlanSources,
};

pub struct ServiceCatalogPlanInput {
    pub catalog: Value,
    pub targets: Value,
    pub active_public_dns_edge_id: String,
}

pub trait ServiceCatalogPlanSource: Clone + Send + Sync + 'static {
    fn read_inputs(&self) -> impl Future<Output = Result<ServiceCatalogPlanInput, ()>> + Send;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidServiceCatalogPlanSources;

#[derive(Clone)]
pub struct SavedServiceCatalogPlanSources {
    draft: PathBuf,
    edge_state: PathBuf,
    approved_legacy: Option<Value>,
    targets: Value,
}

impl SavedServiceCatalogPlanSources {
    /// Target capabilities must be prepared from the panel's authoritative
    /// Smart Edge source, in its established target order. No secure config
    /// or deployment credentials are collected by this read adapter.
    pub fn new(
        draft: PathBuf,
        edge_state: PathBuf,
        approved_legacy: Option<Value>,
        targets: Value,
    ) -> Result<Self, InvalidServiceCatalogPlanSources> {
        if !draft.is_absolute()
            || !edge_state.is_absolute()
            || !targets.as_array().is_some_and(|rows| {
                rows.iter()
                    .all(|target| target["id"].as_str().is_some_and(|id| !id.is_empty()))
            })
        {
            return Err(InvalidServiceCatalogPlanSources);
        }
        Ok(Self {
            draft,
            edge_state,
            approved_legacy,
            targets,
        })
    }
}

fn active_edge_id(targets: &Value, state: Option<&Value>) -> String {
    const DEFAULT_EDGE: &str = "vusa";
    let requested = match state.and_then(|snapshot| snapshot.get("activeEdgeId")) {
        Some(id) => id.as_str().unwrap_or(""),
        None => DEFAULT_EDGE,
    };
    let mut ids = targets
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| row["id"].as_str());
    ids.clone()
        .find(|id| *id == requested)
        .or_else(|| ids.next())
        .unwrap_or(DEFAULT_EDGE)
        .to_owned()
}

impl ServiceCatalogPlanSource for SavedServiceCatalogPlanSources {
    async fn read_inputs(&self) -> Result<ServiceCatalogPlanInput, ()> {
        let path = self.draft.clone();
        let fallback = self.approved_legacy.clone();
        let draft = tokio::task::spawn_blocking(move || {
            read_draft_with_legacy_catalog(
                &path,
                fallback.as_ref(),
                &LegacyServiceCompilePools {
                    default_pool_ids: &["vpn2"],
                    local_pool_ids: &["vpn2"],
                    vusa_pool_ids: &["vusa"],
                },
            )
        })
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
        let state = match tokio::fs::read(&self.edge_state).await {
            Ok(bytes) => {
                let value =
                    serde_json::from_str(&String::from_utf8_lossy(&bytes)).map_err(|_| ())?;
                Some(value)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(_) => return Err(()),
        };
        Ok(ServiceCatalogPlanInput {
            catalog: draft.catalog().clone(),
            active_public_dns_edge_id: active_edge_id(&self.targets, state.as_ref()),
            targets: self.targets.clone(),
        })
    }
}

fn activation_plan(input: ServiceCatalogPlanInput) -> Result<Value, ()> {
    let request: PlanRequest = serde_json::from_value(json!({
        "catalog": input.catalog,
        "environment": {
            "activePublicDnsEdgeId": input.active_public_dns_edge_id,
            "targets": input.targets,
        },
    }))
    .map_err(|_| ())?;
    let result = plan(&request).map_err(|_| ())?;
    result.get("activationPlan").cloned().ok_or(())
}

pub fn service_catalog_plan_router<Admin, Sources>(admin: Admin, sources: Sources) -> Router
where
    Admin: AdminUsersService,
    Sources: ServiceCatalogPlanSource,
{
    Router::new()
        .route(
            "/api/admin/service-catalog/plan",
            get(preview::<Admin, Sources>),
        )
        .with_state((admin, sources))
}

async fn preview<Admin, Sources>(
    State((admin, sources)): State<(Admin, Sources)>,
    headers: HeaderMap,
) -> Response
where
    Admin: AdminUsersService,
    Sources: ServiceCatalogPlanSource,
{
    if let Err(denial) = admit_admin(&admin, &headers).await {
        return denial;
    }
    let (status, body) = match sources.read_inputs().await.and_then(activation_plan) {
        Ok(plan) => (StatusCode::OK, plan),
        Err(()) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({"error":"service catalog plan unavailable"}),
        ),
    };
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .body(Body::from(body.to_string()))
        .expect("static response metadata")
}
