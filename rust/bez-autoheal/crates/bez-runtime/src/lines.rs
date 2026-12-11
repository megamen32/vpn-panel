use bez_platform::line_state::{Line, LineHealth, LineState, LineStateError, LineStrategy};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LineOperation {
    Create,
    Update,
    Select,
    Disable,
    Delete,
    Check,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinePatch {
    pub domains: Option<Vec<String>>,
    pub candidate_endpoints: Option<Vec<String>>,
    pub strategy: Option<LineStrategy>,
    pub fallback_endpoint: Option<Option<String>>,
    pub selected_endpoint: Option<Option<String>>,
    pub enabled: Option<bool>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinePlan {
    pub operation: LineOperation,
    pub before: LineState,
    pub after: LineState,
    pub selector_change: Option<SelectorChange>,
    pub rollback_state: LineState,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SelectorChange {
    pub line_id: String,
    pub previous_endpoint: Option<String>,
    pub next_endpoint: Option<String>,
    pub generation: u64,
}

pub fn plan_create(mut state: LineState, mut line: Line) -> Result<LinePlan, LineStateError> {
    let before = state.clone();
    line.normalize();
    line.validate()?;
    if state.lines.contains_key(&line.id) {
        return Err(LineStateError::InvalidLineId(format!(
            "line already exists: {}",
            line.id
        )));
    }
    let id = line.id.clone();
    state.generation = state.generation.saturating_add(1);
    line.generation = state.generation;
    line.revision = format!("create-{}", state.generation);
    state.lines.insert(id, line);
    finish_plan(LineOperation::Create, before, state, None)
}

pub fn plan_update(
    mut state: LineState,
    id: &str,
    patch: LinePatch,
) -> Result<LinePlan, LineStateError> {
    let before = state.clone();
    let line = state
        .lines
        .get_mut(id)
        .ok_or_else(|| LineStateError::UnknownLine(id.into()))?;
    let previous = line.selected_endpoint.clone();
    if let Some(domains) = patch.domains {
        line.domains = domains;
    }
    if let Some(endpoints) = patch.candidate_endpoints {
        line.candidate_endpoints = endpoints;
    }
    if let Some(strategy) = patch.strategy {
        line.strategy = strategy;
    }
    if let Some(fallback) = patch.fallback_endpoint {
        line.fallback_endpoint = fallback;
    }
    if let Some(selected) = patch.selected_endpoint {
        line.selected_endpoint = selected;
    }
    if let Some(enabled) = patch.enabled {
        line.enabled = enabled;
    }
    line.normalize();
    line.validate()?;
    state.generation = state.generation.saturating_add(1);
    line.generation = state.generation;
    line.revision = format!("update-{}", state.generation);
    let next = line.selected_endpoint.clone();
    let selector = (previous != next).then(|| SelectorChange {
        line_id: id.into(),
        previous_endpoint: previous,
        next_endpoint: next,
        generation: state.generation,
    });
    finish_plan(LineOperation::Update, before, state, selector)
}

pub fn plan_select(mut state: LineState, id: &str) -> Result<LinePlan, LineStateError> {
    let before = state.clone();
    let line = state
        .lines
        .get(id)
        .ok_or_else(|| LineStateError::UnknownLine(id.into()))?;
    let next = line
        .selected_endpoint
        .clone()
        .or_else(|| line.fallback_endpoint.clone())
        .or_else(|| line.candidate_endpoints.first().cloned())
        .ok_or_else(|| LineStateError::NoCandidates(id.into()))?;
    if !line.enabled {
        return Err(LineStateError::InvalidLineId(format!(
            "line is disabled: {id}"
        )));
    }
    let previous = state
        .selected_line
        .as_ref()
        .and_then(|selected| state.lines.get(selected))
        .and_then(|line| line.selected_endpoint.clone());
    state.selected_line = Some(id.into());
    state.generation = state.generation.saturating_add(1);
    state
        .lines
        .get_mut(id)
        .expect("line exists")
        .selected_endpoint = Some(next.clone());
    state.lines.get_mut(id).expect("line exists").generation = state.generation;
    state.lines.get_mut(id).expect("line exists").revision = format!("select-{}", state.generation);
    let generation = state.generation;
    finish_plan(
        LineOperation::Select,
        before,
        state,
        Some(SelectorChange {
            line_id: id.into(),
            previous_endpoint: previous,
            next_endpoint: Some(next),
            generation,
        }),
    )
}

pub fn plan_disable(mut state: LineState, id: &str) -> Result<LinePlan, LineStateError> {
    let before = state.clone();
    let line = state
        .lines
        .get_mut(id)
        .ok_or_else(|| LineStateError::UnknownLine(id.into()))?;
    let previous = line.selected_endpoint.clone();
    line.enabled = false;
    state.generation = state.generation.saturating_add(1);
    line.generation = state.generation;
    line.revision = format!("disable-{}", state.generation);
    let selector = if state.selected_line.as_deref() == Some(id) {
        state.selected_line = None;
        Some(SelectorChange {
            line_id: id.into(),
            previous_endpoint: previous,
            next_endpoint: None,
            generation: state.generation,
        })
    } else {
        None
    };
    finish_plan(LineOperation::Disable, before, state, selector)
}

pub fn plan_delete(mut state: LineState, id: &str) -> Result<LinePlan, LineStateError> {
    let before = state.clone();
    let line = state
        .lines
        .remove(id)
        .ok_or_else(|| LineStateError::UnknownLine(id.into()))?;
    state.generation = state.generation.saturating_add(1);
    let selector = if state.selected_line.as_deref() == Some(id) {
        state.selected_line = None;
        Some(SelectorChange {
            line_id: id.into(),
            previous_endpoint: line.selected_endpoint,
            next_endpoint: None,
            generation: state.generation,
        })
    } else {
        None
    };
    finish_plan(LineOperation::Delete, before, state, selector)
}

pub fn plan_check(
    mut state: LineState,
    id: &str,
    healthy: bool,
) -> Result<LinePlan, LineStateError> {
    let before = state.clone();
    let line = state
        .lines
        .get_mut(id)
        .ok_or_else(|| LineStateError::UnknownLine(id.into()))?;
    line.health_status = if healthy {
        LineHealth::Healthy
    } else {
        LineHealth::Failed
    };
    state.generation = state.generation.saturating_add(1);
    line.generation = state.generation;
    line.revision = format!("check-{}", state.generation);
    finish_plan(LineOperation::Check, before, state, None)
}

fn finish_plan(
    operation: LineOperation,
    before: LineState,
    mut after: LineState,
    selector_change: Option<SelectorChange>,
) -> Result<LinePlan, LineStateError> {
    after.normalize()?;
    Ok(LinePlan {
        operation,
        before: before.clone(),
        after,
        selector_change,
        rollback_state: before,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn line(id: &str, endpoint: &str) -> Line {
        Line {
            id: id.into(),
            candidate_endpoints: vec![endpoint.into()],
            ..Line::new(id)
        }
    }

    #[test]
    fn create_update_select_disable_delete_and_check_are_plannable() {
        let state = LineState::default();
        let created = plan_create(state, line("main", "de-a")).expect("create");
        let updated = plan_update(
            created.after,
            "main",
            LinePatch {
                domains: Some(vec!["openai.com".into()]),
                candidate_endpoints: None,
                strategy: Some(LineStrategy::MaxSpeed),
                fallback_endpoint: None,
                selected_endpoint: None,
                enabled: None,
            },
        )
        .expect("update");
        let selected = plan_select(updated.after, "main").expect("select");
        let checked = plan_check(selected.after, "main", true).expect("check");
        let disabled = plan_disable(checked.after, "main").expect("disable");
        let deleted = plan_delete(disabled.after, "main").expect("delete");
        assert!(deleted.after.lines.is_empty());
    }

    #[test]
    fn historical_group_identity_has_the_ordinary_line_lifecycle() {
        let created = plan_create(LineState::default(), line("bez-ai-us", "us-a")).unwrap();
        assert!(created.after.lines.contains_key("bez-ai-us"));
        let disabled = plan_disable(created.after, "bez-ai-us").unwrap();
        assert!(!disabled.after.lines["bez-ai-us"].enabled);
        assert_eq!(
            disabled.after.lines["bez-ai-us"].candidate_endpoints,
            vec!["us-a"]
        );
        let deleted = plan_delete(disabled.after, "bez-ai-us").unwrap();
        assert!(!deleted.after.lines.contains_key("bez-ai-us"));
    }
}
