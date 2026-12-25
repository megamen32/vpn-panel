//! Native draft owner, on the same locked generation as preview and refresh.
use super::CatalogGenerationPublishError::*;
use super::{
    form, generation_input, read_input, CatalogGenerationPublishError, GenerationOwner, Location,
};
use crate::service_catalog_plan_http::{activation_plan, ServiceCatalogPlanInput};
use bez_domain::service_catalog::{plan_draft_save_revision, DraftSaveRevisionDecision};
use serde_json::{json, Value};
use std::{
    io::Read,
    path::{Path, PathBuf},
};

/// Operator-only native write boundary. The future authenticated HTTP adapter
/// must admit the admin before invoking this operation. The explicit native owner
/// manifest is mandatory. The input is the existing service-editor form plus an
/// explicit wall-clock observation; no raw catalog, secure config or target
/// overrides are accepted.
pub fn save_catalog_draft(
    manifest: &Path,
    input: impl Read,
) -> Result<Value, CatalogGenerationPublishError> {
    let value = read_input(input)?;
    let fields = value
        .as_object()
        .filter(|fields| fields.len() == 2)
        .ok_or(InvalidForm)?;
    let form = fields.get("form").ok_or(InvalidForm)?;
    let now = fields
        .get("now")
        .and_then(Value::as_str)
        .ok_or(InvalidForm)?;
    save_form(manifest, None, form, now)
}

/// Startup binds this writer to the same generation name as the preview. A
/// later manifest replacement cannot silently send writes to a different file.
#[derive(Clone)]
pub struct CatalogDraftWriter {
    manifest: PathBuf,
    generation: String,
}

impl CatalogDraftWriter {
    pub(crate) fn new(manifest: PathBuf, generation: String) -> Self {
        Self {
            manifest,
            generation,
        }
    }

    pub(crate) fn expected_revision(form: &Value) -> Result<&str, CatalogGenerationPublishError> {
        form::expected_revision(form).map_err(|_| InvalidForm)
    }

    /// The HTTP adapter has already admitted the admin and checked origin.
    pub(crate) fn save_form(
        &self,
        form: &Value,
        now: &str,
    ) -> Result<Value, CatalogGenerationPublishError> {
        save_form(&self.manifest, Some(&self.generation), form, now)
    }
}

fn save_form(
    manifest: &Path,
    bound_generation: Option<&str>,
    form: &Value,
    now: &str,
) -> Result<Value, CatalogGenerationPublishError> {
    let expected = form::expected_revision(form).map_err(|_| InvalidForm)?;
    let location = Location::open(manifest)?;
    if location.owner != GenerationOwner::Native
        || bound_generation
            .is_some_and(|expected| location.generation.to_str().ok() != Some(expected))
    {
        return Err(InvalidManifest);
    }
    let mut observation = location.current()?;
    let admitted = generation_input(observation.clone()).map_err(|_| InvalidObservation)?;
    let mut edited = form::edit(&admitted.catalog, form).map_err(|_| InvalidForm)?;
    // Matches Node's target capability admission. A valid but deferred
    // activation plan is still an editable draft; only invalid inputs fail.
    activation_plan(ServiceCatalogPlanInput {
        catalog: edited.clone(),
        targets: admitted.targets,
        active_public_dns_edge_id: admitted.active_public_dns_edge_id,
    })
    .map_err(|_| InvalidForm)?;
    let current = if observation["draft"].is_null() {
        None
    } else {
        Some(
            observation["draft"]["updatedAt"]
                .as_str()
                .ok_or(InvalidObservation)?,
        )
    };
    let decision = plan_draft_save_revision(current, expected, current.is_none(), now)
        .map_err(|_| InvalidForm)?;
    match decision {
        DraftSaveRevisionDecision::Ready { updated_at } => {
            edited["updatedAt"] = json!(updated_at);
            observation["draft"] = edited;
            location.write(observation)?;
            Ok(json!({"status":"saved","updatedAt":updated_at}))
        }
        DraftSaveRevisionDecision::Conflict { current_revision } => {
            Ok(json!({"status":"conflict","currentRevision":current_revision}))
        }
    }
}
