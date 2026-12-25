//! Pure bounded endpoint-health ingestion plan. Retain Node's received-count
//! result and skip nonempty error rows; integer fields must fit the actual PG schema.
use serde_json::{json, Value};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidHealth;
pub struct HealthRow {
    pub endpoint: String,
    pub latency: Option<i32>,
    pub speed: Option<f64>,
    pub exit_ip: Option<String>,
    pub pass: i32,
    pub fail: i32,
    pub sites: Value,
}
pub struct HealthBatch {
    pub received: usize,
    pub rows: Vec<HealthRow>,
}
fn finite(v: &Value) -> Result<f64, InvalidHealth> {
    v.as_f64().filter(|n| n.is_finite()).ok_or(InvalidHealth)
}
fn num(v: &Value, key: &str, nullable: bool) -> Result<Option<f64>, InvalidHealth> {
    match v.get(key) {
        None => Ok(None),
        Some(Value::Null) if nullable => Ok(None),
        Some(v) => finite(v).map(Some),
    }
}
fn text<'a>(v: &'a Value, key: &str, nullable: bool) -> Result<Option<&'a str>, InvalidHealth> {
    match v.get(key) {
        None => Ok(None),
        Some(Value::Null) if nullable => Ok(None),
        Some(v) => v.as_str().map(Some).ok_or(InvalidHealth),
    }
}
fn int(n: f64) -> Result<i32, InvalidHealth> {
    if n.fract() != 0.0 || n < i32::MIN as f64 || n > i32::MAX as f64 {
        return Err(InvalidHealth);
    }
    Ok(n as i32)
}
fn js_num(n: f64) -> Value {
    if n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_991.0 {
        json!(n as i64)
    } else {
        json!(n)
    }
}
fn parse_sites(row: &Value) -> Result<Value, InvalidHealth> {
    let Some(v) = row.get("sites") else {
        return Ok(json!([]));
    };
    let mut out = Vec::new();
    for site in v.as_array().ok_or(InvalidHealth)? {
        let label = site
            .get("label")
            .and_then(Value::as_str)
            .ok_or(InvalidHealth)?;
        let code = site
            .get("code")
            .and_then(Value::as_str)
            .ok_or(InvalidHealth)?;
        let ms = finite(site.get("ms").ok_or(InvalidHealth)?)?;
        let ok = site
            .get("ok")
            .and_then(Value::as_bool)
            .ok_or(InvalidHealth)?;
        out.push(json!({"label":label,"code":code,"ms":js_num(ms),"ok":ok}));
    }
    Ok(Value::Array(out))
}
pub fn plan_health(body: &Value) -> Result<HealthBatch, InvalidHealth> {
    let source = body
        .get("results")
        .and_then(Value::as_array)
        .ok_or(InvalidHealth)?;
    let mut rows = Vec::new();
    for v in source {
        let endpoint = text(v, "endpoint", false)?.ok_or(InvalidHealth)?;
        // Zod validates all fields before the legacy error-row skip.
        let latency = num(v, "latency_ms", true)?;
        let speed = num(v, "speed_mbps", true)?;
        let exit_ip = text(v, "exit_ip", true)?.map(str::to_owned);
        let pass = num(v, "pass", false)?.unwrap_or(0.0);
        let fail = num(v, "fail", false)?.unwrap_or(0.0);
        let sites = parse_sites(v)?;
        if text(v, "error", false)?.is_some_and(|s| !s.is_empty()) {
            continue;
        }
        rows.push(HealthRow {
            endpoint: endpoint.into(),
            latency: latency.map(int).transpose()?,
            speed,
            exit_ip,
            pass: int(pass)?,
            fail: int(fail)?,
            sites,
        });
    }
    Ok(HealthBatch {
        received: source.len(),
        rows,
    })
}
