//! Pure projection of the existing test-plan.json for the native test center.
//! This accepts caller-supplied bytes only. No path, SSH, runner, credential,
//! process, DB or file-write authority is opened here.
use serde_json::{json, Map, Value};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidTestPlan;

#[derive(Debug, Clone, PartialEq)]
pub struct AdminTestPlan {
    pub http_checks: Vec<Value>,
    pub test_targets: Vec<Value>,
}

fn copy_strings(input: &Value, fields: &[&str]) -> Result<Map<String, Value>, InvalidTestPlan> {
    let source = input.as_object().ok_or(InvalidTestPlan)?;
    let mut result = Map::new();
    for field in fields {
        let value = source
            .get(*field)
            .and_then(Value::as_str)
            .ok_or(InvalidTestPlan)?;
        result.insert((*field).into(), json!(value));
    }
    if let Some(enabled) = source.get("enabled").and_then(Value::as_bool) {
        result.insert("enabled".into(), json!(enabled));
    }
    Ok(result)
}

fn check(row: &Value) -> Result<Value, InvalidTestPlan> {
    copy_strings(row, &["id", "label", "url", "group"]).map(Value::Object)
}

fn target(row: &Value) -> Result<Value, InvalidTestPlan> {
    let mut fields = copy_strings(row, &["id", "label", "runner", "sshHost", "mode", "engine"])?;
    if !matches!(fields["runner"].as_str(), Some("ssh" | "android-adb"))
        || !matches!(
            fields["mode"].as_str(),
            Some("docker" | "native" | "android")
        )
        || !matches!(fields["engine"].as_str(), Some("xray" | "singbox"))
    {
        return Err(InvalidTestPlan);
    }
    // Preserve Node's integer rule, including values above TCP's 65535.
    // This is a read projection, never a transport authorization. Refuse
    // values beyond JS safe integer rather than invent a rounded port.
    let port = row
        .get("sshPort")
        .and_then(Value::as_f64)
        .ok_or(InvalidTestPlan)?;
    if port.fract() != 0.0 || !(1.0..=9_007_199_254_740_991.0).contains(&port) {
        return Err(InvalidTestPlan);
    }
    fields.insert("sshPort".into(), json!(port as u64));
    Ok(Value::Object(fields))
}

fn project_array(
    plan: &Value,
    key: &str,
    project: fn(&Value) -> Result<Value, InvalidTestPlan>,
) -> Result<Vec<Value>, InvalidTestPlan> {
    plan.get(key)
        .and_then(Value::as_array)
        .ok_or(InvalidTestPlan)?
        .iter()
        .map(project)
        .collect()
}

pub fn project_plan(plan: &Value) -> Result<AdminTestPlan, InvalidTestPlan> {
    Ok(AdminTestPlan {
        http_checks: project_array(plan, "httpChecks", check)?,
        test_targets: project_array(plan, "testTargets", target)?,
    })
}

pub fn target_error(plan: &AdminTestPlan, targets: Option<&[String]>) -> Option<String> {
    let targets = targets?;
    if targets.is_empty() {
        return Some("select at least one test target".into());
    }
    let unknown = targets
        .iter()
        .filter(|id| {
            !plan.test_targets.iter().any(|target| {
                target.get("id").and_then(Value::as_str) == Some(id.as_str())
                    && target.get("enabled").and_then(Value::as_bool) != Some(false)
            })
        })
        .map(String::as_str)
        .collect::<Vec<_>>();
    (!unknown.is_empty()).then(|| format!("unknown test target: {}", unknown.join(", ")))
}

/// Inspect a hypothetical plan and selection using the same pure parser and
/// validator. No plan is stored and the output intentionally omits unknown
/// keys including credentials. Malformed input does not echo any fields.
pub fn inspect(input: &Value) -> Value {
    let result = (|| {
        let plan = project_plan(input.get("plan").ok_or(InvalidTestPlan)?)?;
        let targets = input
            .get("targets")
            .map(|v| {
                v.as_array()
                    .ok_or(InvalidTestPlan)?
                    .iter()
                    .map(|id| id.as_str().map(str::to_owned).ok_or(InvalidTestPlan))
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?;
        let error = target_error(&plan, targets.as_deref());
        Ok::<_, InvalidTestPlan>(
            json!({"httpChecks":plan.http_checks,"testTargets":plan.test_targets,"error":error}),
        )
    })();
    result.unwrap_or_else(|_| json!({"invalid":true}))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn disabled_and_duplicates_follow_legacy_selection() {
        let plan=project_plan(&json!({"httpChecks":[],"testTargets":[
            {"id":"a","label":"A","runner":"ssh","sshHost":"fixture.invalid","sshPort":22,"mode":"native","engine":"xray","enabled":false},
            {"id":"b","label":"B","runner":"ssh","sshHost":"fixture.invalid","sshPort":22,"mode":"native","engine":"xray"}
        ]})).unwrap();
        assert_eq!(target_error(&plan, None), None);
        assert_eq!(
            target_error(&plan, Some(&[])),
            Some("select at least one test target".into())
        );
        assert_eq!(target_error(&plan, Some(&["b".into(), "b".into()])), None);
        assert_eq!(
            target_error(&plan, Some(&["a".into(), "missing".into(), "a".into()])),
            Some("unknown test target: a, missing, a".into())
        );
    }
}
