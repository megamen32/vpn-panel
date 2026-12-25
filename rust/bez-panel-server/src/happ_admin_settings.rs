//! Pure local Happ settings merge. No provider, session or database authority.
use serde_json::Value;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SettingsError {
    InvalidBody,
    InvalidStoredSettings,
    InvalidKey,
    WrongTarget,
}
pub fn merge_happ_settings(old: &Value, body: &Value) -> Result<Value, SettingsError> {
    let mut result = old
        .as_object()
        .cloned()
        .ok_or(SettingsError::InvalidStoredSettings)?;
    let fields = body.as_object().ok_or(SettingsError::InvalidBody)?;
    for (field, value) in fields {
        if let Some(key) = field.strip_prefix("happ_") {
            if key == "__proto__" {
                return Err(SettingsError::InvalidKey);
            }
            let value = match value.as_str() {
                Some("true") => Value::Bool(true),
                Some("false") => Value::Bool(false),
                _ => value.clone(),
            };
            result.insert(key.to_owned(), value);
        }
    }
    Ok(Value::Object(result))
}
/// Source adapter supplies this from one already-admitted target row.
pub struct BoundSettings<'a> {
    pub account_id: &'a str,
    pub updated_at: &'a str,
    pub settings: &'a Value,
}
pub struct SettingsPlan<'a> {
    pub target_id: &'a str,
    pub observed_updated_at: &'a str,
    pub old_settings: &'a Value,
    pub next: Value,
}
pub fn plan_settings<'a>(
    target: &str,
    bound: BoundSettings<'a>,
    body: &Value,
) -> Result<SettingsPlan<'a>, SettingsError> {
    if target != bound.account_id {
        return Err(SettingsError::WrongTarget);
    }
    Ok(SettingsPlan {
        target_id: bound.account_id,
        observed_updated_at: bound.updated_at,
        old_settings: bound.settings,
        next: merge_happ_settings(bound.settings, body)?,
    })
}
