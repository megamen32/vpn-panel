//! Detached update DTO for the existing admin API JSON PATCH and HTML form.
use crate::session_admission::{Role, SessionPrincipal};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpdateMode {
    JsonPatch,
    HtmlForm,
}

pub enum EnabledInput {
    Bool(bool),
    Text(String),
}

pub enum EndpointIds {
    One(String),
    Many(Vec<String>),
}

/// Shape after the transport has checked JSON types and stripped unknown keys.
/// No Debug or serialization: password bytes must stay out of logs.
#[derive(Default)]
pub struct UpdateInput {
    pub login: Option<String>,
    pub display_name: Option<String>,
    pub password: Option<String>,
    pub enabled: Option<EnabledInput>,
    pub endpoint_ids: Option<EndpointIds>,
}

pub struct UpdateCommand {
    pub login: Option<String>,
    pub display_name: Option<String>,
    pub password: Option<String>,
    pub enabled: Option<bool>,
    pub endpoint_ids: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpdateError {
    Unauthorized,
    InvalidLogin,
    InvalidDisplayName,
    InvalidEnabled,
}

/// Accept only a principal from the trusted enabled/unexpired session store.
/// This does not read or write an account or produce a success HTTP response.
pub fn plan_update(
    principal: Option<&SessionPrincipal>,
    mode: UpdateMode,
    input: UpdateInput,
) -> Result<UpdateCommand, UpdateError> {
    if principal.map(|value| value.role) != Some(Role::Admin) {
        return Err(UpdateError::Unauthorized);
    }
    if input.login.as_deref() == Some("") {
        return Err(UpdateError::InvalidLogin);
    }
    if input.display_name.as_deref() == Some("") {
        return Err(UpdateError::InvalidDisplayName);
    }
    let enabled = match (mode, input.enabled) {
        (_, Some(EnabledInput::Bool(value))) => Some(value),
        (UpdateMode::HtmlForm, None) => Some(false),
        (UpdateMode::JsonPatch, None) => None,
        (mode, Some(EnabledInput::Text(value))) if value == "true" || value == "false" => {
            if mode == UpdateMode::HtmlForm {
                Some(value == "true")
            } else {
                None
            }
        }
        (_, Some(EnabledInput::Text(_))) => return Err(UpdateError::InvalidEnabled),
    };
    let endpoint_ids = match input.endpoint_ids {
        None => Vec::new(),
        Some(EndpointIds::One(id)) if id.is_empty() => Vec::new(),
        Some(EndpointIds::One(id)) => vec![id],
        Some(EndpointIds::Many(ids)) => ids,
    };
    Ok(UpdateCommand {
        login: input.login,
        display_name: input.display_name,
        password: input.password.filter(|value| !value.is_empty()),
        enabled,
        endpoint_ids,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor(role: Role) -> SessionPrincipal {
        SessionPrincipal {
            account_id: "fixture".into(),
            role,
        }
    }

    #[test]
    fn rejects_before_validation_unless_trusted_admin() {
        let user = actor(Role::User);
        let admin = actor(Role::Admin);
        for principal in [None, Some(&user)] {
            assert!(matches!(
                plan_update(
                    principal,
                    UpdateMode::JsonPatch,
                    UpdateInput {
                        login: Some("".into()),
                        ..UpdateInput::default()
                    }
                ),
                Err(UpdateError::Unauthorized)
            ));
        }
        assert!(matches!(
            plan_update(
                Some(&admin),
                UpdateMode::JsonPatch,
                UpdateInput {
                    login: Some("".into()),
                    ..UpdateInput::default()
                }
            ),
            Err(UpdateError::InvalidLogin)
        ));
        assert!(matches!(
            plan_update(
                Some(&admin),
                UpdateMode::JsonPatch,
                UpdateInput {
                    display_name: Some("".into()),
                    ..UpdateInput::default()
                }
            ),
            Err(UpdateError::InvalidDisplayName)
        ));
        assert!(matches!(
            plan_update(
                Some(&admin),
                UpdateMode::HtmlForm,
                UpdateInput {
                    enabled: Some(EnabledInput::Text("TRUE".into())),
                    ..UpdateInput::default()
                }
            ),
            Err(UpdateError::InvalidEnabled)
        ));
    }

    #[test]
    fn preserves_legacy_mode_semantics_and_endpoint_order() {
        let admin = actor(Role::Admin);
        for (mode, text, expect) in [
            (UpdateMode::JsonPatch, Some("false"), None),
            (UpdateMode::JsonPatch, Some("true"), None),
            (UpdateMode::JsonPatch, None, None),
            (UpdateMode::HtmlForm, Some("true"), Some(true)),
            (UpdateMode::HtmlForm, Some("false"), Some(false)),
            (UpdateMode::HtmlForm, None, Some(false)),
        ] {
            let input = UpdateInput {
                login: Some(" fixture ".into()),
                password: Some("".into()),
                enabled: text.map(|value| EnabledInput::Text(value.into())),
                endpoint_ids: Some(EndpointIds::Many(vec!["z".into(), "".into(), "z".into()])),
                ..UpdateInput::default()
            };
            let plan = plan_update(Some(&admin), mode, input).expect("authorized fixture");
            assert_eq!(plan.login.as_deref(), Some(" fixture "));
            assert!(plan.password.is_none());
            assert_eq!(plan.enabled, expect);
            assert_eq!(plan.endpoint_ids, ["z", "", "z"]);
        }
        for mode in [UpdateMode::JsonPatch, UpdateMode::HtmlForm] {
            let plan = plan_update(
                Some(&admin),
                mode,
                UpdateInput {
                    enabled: Some(EnabledInput::Bool(false)),
                    endpoint_ids: Some(EndpointIds::One("".into())),
                    ..UpdateInput::default()
                },
            )
            .expect("authorized fixture");
            assert_eq!(plan.enabled, Some(false));
            assert!(plan.endpoint_ids.is_empty());
        }
    }
}
