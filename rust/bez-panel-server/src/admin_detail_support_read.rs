//! Target-bound read-only support telemetry; all queries run inside caller's snapshot.
use crate::presentation_admin_detail_support::{
    self, DeviceRow, LastAction, ReportRow, Reports, SupportRow,
};
use serde_json::Value;
use sqlx::{types::Json, PgConnection, Row};

const REPORTS: &str = r#"
SELECT installation::text AS installation,
 to_char(checked_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS checked_at,
 strategy,samples
FROM public.bez_endpoint_reports r WHERE r.account_id=$1
ORDER BY r.checked_at DESC LIMIT 20
"#;
const DEVICES: &str = r#"
SELECT installation::text AS installation,state,
 to_char(last_seen AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS last_seen_iso,
 last_seen>now()-interval '5 minutes' AS online
FROM public.bez_device_status WHERE account_id=$1 AND last_seen>now()-interval '30 days'
ORDER BY last_seen DESC LIMIT 20
"#;
const SUPPORT: &str = r#"
SELECT d.device_id,d.installation::text AS installation,d.device_state,
 to_char(d.consent_until AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS consent_until_iso,
 d.lease_until>now() AND d.consent_until>now() AS available,
 (SELECT jsonb_build_object('action',r.action,'result',r.result,
    'claimed',r.claimed_at IS NOT NULL,'expired',r.expires_at<=now())
  FROM public.bez_support_requests r
  WHERE r.account_id=d.account_id AND r.device_id=d.device_id ORDER BY r.created_at DESC LIMIT 1) AS last_request
FROM public.bez_support_devices d
WHERE d.account_id=$1 AND d.last_seen>now()-interval '7 days'
ORDER BY d.last_seen DESC LIMIT 20
"#;
struct Device {
    installation: String,
    state: Value,
    last_seen_iso: String,
    online: bool,
}
struct Report {
    installation: String,
    checked_at_iso: String,
    strategy: String,
    samples: Value,
}
struct Support {
    installation: String,
    device_id: String,
    state: Value,
    available: bool,
    consent_until_iso: Option<String>,
    last: Option<Value>,
}
pub(crate) struct SupportSnapshot {
    devices: Vec<Device>,
    reports: Vec<Report>,
    support: Vec<Support>,
}
pub(crate) async fn read_support(
    conn: &mut PgConnection,
    target: i64,
) -> Result<SupportSnapshot, sqlx::Error> {
    let reports = sqlx::query(REPORTS)
        .bind(target)
        .fetch_all(&mut *conn)
        .await?
        .into_iter()
        .map(|r| {
            Ok(Report {
                installation: r.try_get("installation")?,
                checked_at_iso: r.try_get("checked_at")?,
                strategy: r.try_get("strategy")?,
                samples: r.try_get::<Json<Value>, _>("samples")?.0,
            })
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?;
    let devices = sqlx::query(DEVICES)
        .bind(target)
        .fetch_all(&mut *conn)
        .await?
        .into_iter()
        .map(|r| {
            Ok(Device {
                installation: r.try_get("installation")?,
                state: r.try_get::<Json<Value>, _>("state")?.0,
                last_seen_iso: r.try_get("last_seen_iso")?,
                online: r.try_get("online")?,
            })
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?;
    let support = sqlx::query(SUPPORT)
        .bind(target)
        .fetch_all(&mut *conn)
        .await?
        .into_iter()
        .map(|r| {
            Ok(Support {
                installation: r.try_get("installation")?,
                device_id: r.try_get("device_id")?,
                state: r.try_get::<Json<Value>, _>("device_state")?.0,
                available: r.try_get::<Option<bool>, _>("available")?.unwrap_or(false),
                consent_until_iso: r.try_get("consent_until_iso")?,
                last: r
                    .try_get::<Option<Json<Value>>, _>("last_request")?
                    .map(|v| v.0),
            })
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?;
    Ok(SupportSnapshot {
        devices,
        reports,
        support,
    })
}
fn valid_utc_datetime(s: &str) -> bool {
    // Zod datetime() requires ISO 4-digit calendar date and UTC Z, optional decimal seconds.
    let b = s.as_bytes();
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b.last() != Some(&b'Z')
    {
        return false;
    }
    let parse = |a: usize, z: usize| {
        s.get(a..z)
            .filter(|v| v.bytes().all(|c| c.is_ascii_digit()))
            .and_then(|v| v.parse::<u32>().ok())
    };
    let (Some(year), Some(month), Some(day), Some(h), Some(m), Some(sec)) = (
        parse(0, 4),
        parse(5, 7),
        parse(8, 10),
        parse(11, 13),
        parse(14, 16),
        parse(17, 19),
    ) else {
        return false;
    };
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => return false,
    };
    if day == 0 || day > days || h > 23 || m > 59 || sec > 59 {
        return false;
    }
    b.len() == 20
        || (b.len() > 21 && b[19] == b'.' && b[20..b.len() - 1].iter().all(u8::is_ascii_digit))
}
impl SupportSnapshot {
    pub(crate) fn render(&self, account: &str) -> Option<String> {
        let devices = self
            .devices
            .iter()
            .map(|r| DeviceRow {
                installation: &r.installation,
                state: &r.state,
                last_seen_iso: &r.last_seen_iso,
                online: r.online,
            })
            .collect::<Vec<_>>();
        let reports = self
            .reports
            .iter()
            .map(|r| ReportRow {
                installation: &r.installation,
                checked_at_iso: &r.checked_at_iso,
                strategy: &r.strategy,
                samples: &r.samples,
            })
            .collect::<Vec<_>>();
        let support = self
            .support
            .iter()
            .map(|r| {
                let last = match r.last.as_ref() {
                    None => None,
                    Some(l) => Some(LastAction {
                        action: l.get("action")?.as_str()?,
                        result: l.get("result")?.as_str(),
                        claimed: l.get("claimed")?.as_bool()?,
                        expired: l.get("expired")?.as_bool()?,
                    }),
                };
                Some(SupportRow {
                    installation: &r.installation,
                    device_id: &r.device_id,
                    state: &r.state,
                    available: r.available,
                    consent_until_iso: r.consent_until_iso.as_deref(),
                    last,
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Some(presentation_admin_detail_support::support_card(
            account,
            Some(Reports {
                devices: &devices,
                reports: &reports,
                support: &support,
            }),
            valid_utc_datetime,
        ))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn iso_date_validation() {
        for (s, v) in [
            ("2024-02-29T00:00:00Z", true),
            ("2023-02-29T00:00:00Z", false),
            ("2026-01-02T03:04:05.000Z", true),
            ("2026-01-02T03:04:05.Z", false),
            ("2026-01-02T24:04:05Z", false),
            ("2026-01-02T03:04:05+00:00", false),
            ("2026-01-02T03:04:60Z", false),
        ] {
            assert_eq!(valid_utc_datetime(s), v, "{s}")
        }
    }
}
