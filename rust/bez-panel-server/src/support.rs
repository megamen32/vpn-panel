use super::*;
use serde_json::Value;
use sha2::Digest;

fn uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}
fn key(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn fields(v: &Value, names: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|m| m.keys().all(|k| names.contains(&k.as_str())))
}
fn timestamp(v: &Value) -> Option<i64> {
    let s = v.as_str()?;
    s.ends_with('Z')
        .then(|| {
            chrono::DateTime::parse_from_rfc3339(s)
                .ok()
                .map(|t| t.timestamp_millis())
        })
        .flatten()
}
fn route_name(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        (1..=96).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    })
}
fn connection(v: &Value) -> bool {
    matches!(
        v.as_str(),
        Some("local" | "http" | "socks" | "vpn" | "smart-dns" | "off" | "global" | "unknown")
    )
}
/// The latest failure as a fixed code. Free text could name a site, so it is refused.
fn last_error(v: &Value) -> bool {
    fields(v, &["code", "mode", "at"])
        && matches!(
            v["code"].as_str(),
            Some("no-internet" | "no-exit" | "chosen-exit" | "path" | "engine" | "mode-failed")
        )
        && connection(&v["mode"])
        && timestamp(&v["at"]).is_some()
}
fn state(v: &Value) -> bool {
    fields(
        v,
        &[
            "platform",
            "version",
            "running",
            "profile",
            "connection",
            "strategy",
            "activeRoutes",
            "diagnostics",
            "arch",
            "lastError",
        ],
    ) && matches!(v["platform"].as_str(), Some("macos" | "windows" | "linux"))
        && v.get("arch")
            .is_none_or(|a| matches!(a.as_str(), Some("arm64" | "x64")))
        && v.get("lastError").is_none_or(last_error)
        && v["version"].as_str().is_some_and(|s| {
            (2..=4).contains(&s.split('.').count())
                && s.split('.')
                    .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        })
        && v["running"].is_boolean()
        && matches!(
            v["profile"].as_str(),
            Some("smart" | "all" | "ru" | "custom" | "full" | "except-ru" | "unknown")
        )
        && connection(&v["connection"])
        && v.get("strategy").is_none_or(|s| {
            matches!(
                s.as_str(),
                Some("leastping" | "maxspeed" | "balanced" | "manual" | "unknown")
            )
        })
        && v.get("activeRoutes").is_none_or(|a| {
            a.as_array().is_some_and(|a| {
                a.len() <= 24
                    && a.iter().all(|r| {
                        fields(r, &["group", "endpoint"])
                            && route_name(&r["group"])
                            && route_name(&r["endpoint"])
                    })
            })
        })
        && v.get("diagnostics").is_none_or(|d| {
            fields(d, &["status", "lastCheck"])
                && matches!(
                    d["status"].as_str(),
                    Some(
                        "healthy"
                            | "degraded"
                            | "unavailable"
                            | "error"
                            | "unknown"
                            | "disabled"
                            | "stopped"
                            | "manual"
                    )
                )
                && d.get("lastCheck")
                    .is_some_and(|t| t.is_null() || timestamp(t).is_some())
        })
}
fn receipt(v: &Value) -> bool {
    fields(v, &["id", "result"])
        && v["id"].as_str().is_some_and(uuid)
        && matches!(
            v["result"].as_str(),
            Some("applied" | "accepted" | "failed" | "declined")
        )
}
fn error(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({"error":msg}))).into_response()
}
pub(super) async fn client(State(c): State<Shared>, req: Request) -> Reply {
    let poll = req.uri().path().ends_with("/poll");
    let revoke = req.uri().path().ends_with("/revoke");
    let token = bearer(req.headers()).unwrap_or("").to_owned();
    let unauthorized = || error(StatusCode::UNAUTHORIZED, "unauthorized");
    let account = if poll {
        let Some(id) = device_report::account(&c, &token).await? else {
            return Ok(unauthorized());
        };
        Some(id)
    } else {
        None
    };
    let Json(v) = Json::<Value>::from_request(req, &())
        .await
        .map_err(|e| e.status())?;
    let installation = v["installation"].as_str().unwrap_or("");
    let raw = v["deviceKey"].as_str().unwrap_or("");
    let valid = uuid(installation)
        && if poll {
            key(raw)
                && fields(
                    &v,
                    &[
                        "installation",
                        "deviceKey",
                        "state",
                        "consentUntil",
                        "receipt",
                    ],
                )
                && state(&v["state"])
                && timestamp(&v["consentUntil"]).is_some()
                && v.get("receipt").is_none_or(receipt)
        } else if revoke {
            key(raw) && fields(&v, &["installation", "deviceKey"])
        } else {
            fields(&v, &["installation", "state"]) && state(&v["state"])
        };
    if !valid {
        return Ok(error(
            StatusCode::BAD_REQUEST,
            if poll {
                "invalid support request"
            } else if revoke {
                "invalid revoke"
            } else {
                "invalid status"
            },
        ));
    }
    let id = match account {
        Some(id) => id,
        None => match device_report::account(&c, &token).await? {
            Some(id) => id,
            None => return Ok(unauthorized()),
        },
    };
    let db = &c.store.db;
    let accepted = || (StatusCode::ACCEPTED, Json(json!({"ok":true}))).into_response();
    if !poll && !revoke {
        sqlx::query("INSERT INTO bez_device_status(account_id,installation,state,last_seen) VALUES($1,$2::text::uuid,$3::text::jsonb,now()) ON CONFLICT(account_id,installation) DO UPDATE SET state=excluded.state,last_seen=now() WHERE bez_device_status.last_seen<now()-interval '15 seconds'").bind(id).bind(installation).bind(v["state"].to_string()).execute(db).await.map_err(|_|UNAVAILABLE)?;
        return Ok(accepted());
    }
    let device = hex::encode(Sha256::digest(raw));
    if revoke {
        sqlx::query("WITH revoked AS (UPDATE bez_support_devices SET consent_until=now(),lease_until=now() WHERE account_id=$1 AND device_id=$2 AND installation=$3::text::uuid RETURNING account_id,device_id)
            UPDATE bez_support_requests r SET result='declined',finished_at=now() FROM revoked d WHERE r.account_id=d.account_id AND r.device_id=d.device_id AND r.claimed_at IS NULL AND r.finished_at IS NULL").bind(id).bind(device).bind(installation).execute(db).await.map_err(|_|UNAVAILABLE)?;
        return Ok(accepted());
    }
    let until = timestamp(&v["consentUntil"]).ok_or(StatusCode::BAD_REQUEST)?;
    let now = UNIX_EPOCH.elapsed().map_err(|_| UNAVAILABLE)?.as_millis() as i64;
    if !(1..=3660000).contains(&(until - now)) {
        return Ok(error(
            StatusCode::FORBIDDEN,
            "local support consent expired",
        ));
    }
    let mut tx = db.begin().await.map_err(|_| UNAVAILABLE)?;
    let admitted=sqlx::query("INSERT INTO bez_support_devices(account_id,device_id,installation,device_state,consent_until,lease_until,last_seen)
        VALUES($1,$2,$3::text::uuid,$4::text::jsonb,$5::text::timestamptz,least($5::text::timestamptz,now()+interval '90 seconds'),now())
        ON CONFLICT(account_id,device_id) DO UPDATE SET device_state=excluded.device_state,last_seen=now(),lease_until=least(bez_support_devices.consent_until,excluded.lease_until)
        WHERE bez_support_devices.installation=excluded.installation AND bez_support_devices.consent_until>now()")
        .bind(id).bind(&device).bind(installation).bind(v["state"].to_string()).bind(v["consentUntil"].as_str()).execute(&mut *tx).await.map_err(|_|UNAVAILABLE)?;
    if admitted.rows_affected() == 0 {
        return Ok(error(
            StatusCode::FORBIDDEN,
            "support session revoked or installation mismatch",
        ));
    }
    if let Some(r) = v.get("receipt") {
        sqlx::query("UPDATE bez_support_requests SET result=$4,finished_at=now() WHERE account_id=$1 AND device_id=$2 AND id=$3::text::uuid AND claimed_at IS NOT NULL AND finished_at IS NULL").bind(id).bind(&device).bind(r["id"].as_str()).bind(r["result"].as_str()).execute(&mut *tx).await.map_err(|_|UNAVAILABLE)?;
    }
    let row=sqlx::query_as::<_,(String,String,String)>("UPDATE bez_support_requests SET claimed_at=now() WHERE id=(SELECT r.id FROM bez_support_requests r JOIN bez_support_devices d USING(account_id,device_id)
        WHERE r.account_id=$1 AND r.device_id=$2 AND d.installation=$3::text::uuid AND d.lease_until>now() AND d.consent_until>now() AND r.claimed_at IS NULL AND r.finished_at IS NULL AND r.expires_at>now() ORDER BY r.created_at LIMIT 1 FOR UPDATE OF r SKIP LOCKED)
        RETURNING id::text,action,to_char(expires_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.MS\"Z\"')").bind(id).bind(&device).bind(installation).fetch_optional(&mut *tx).await.map_err(|_|UNAVAILABLE)?;
    tx.commit().await.map_err(|_| UNAVAILABLE)?;
    Ok(Json(json!({"request":row.map(|(id,action,expires)|json!({"id":id,"action":action,"expiresAt":expires}))})).into_response())
}
fn windows_supported(action: &str) -> Option<bool> {
    match action {
        "check" | "repair" | "update" | "connection-http" | "profile-smart" | "profile-full" => {
            Some(true)
        }
        "connection-socks"
        | "connection-smart-dns"
        | "connection-vpn"
        | "auto-speed"
        | "auto-ping"
        | "auto-balanced" => Some(false),
        _ => None,
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Action {
    action: String,
}
pub(super) async fn admin(
    State(c): State<Shared>,
    Path((account, device)): Path<(String, String)>,
    req: Request,
) -> Reply {
    if req
        .headers()
        .get(header::ORIGIN)
        .and_then(|h| h.to_str().ok())
        != Some(c.base.trim_end_matches('/'))
    {
        return Ok((StatusCode::FORBIDDEN, "Origin rejected").into_response());
    }
    let Some(actor) = read_session(&c.store, sid(req.headers()))
        .await?
        .filter(|a| a.role == Role::Admin)
    else {
        return Ok((StatusCode::FORBIDDEN, "Admin required").into_response());
    };
    let admin = actor.account_id.parse::<i64>().map_err(|_| UNAVAILABLE)?;
    let invalid = || (StatusCode::BAD_REQUEST, "Invalid action").into_response();
    let Some(id) = account
        .parse::<i64>()
        .ok()
        .filter(|i| *i > 0 && i.to_string() == account && key(&device))
    else {
        return Ok(invalid());
    };
    let body = if req
        .headers()
        .get(header::CONTENT_TYPE)
        .is_some_and(|v| v.as_bytes().starts_with(b"application/json"))
    {
        Json::<Action>::from_request(req, &())
            .await
            .ok()
            .map(|v| v.0)
    } else {
        Form::<Action>::from_request(req, &())
            .await
            .ok()
            .map(|v| v.0)
    };
    let Some(Action { action }) = body else {
        return Ok(invalid());
    };
    let Some(windows) = windows_supported(&action) else {
        return Ok(invalid());
    };
    let mut tx = c.store.db.begin().await.map_err(|_| UNAVAILABLE)?;
    sqlx::query(
        "SELECT 1 FROM bez_support_devices WHERE account_id=$1 AND device_id=$2 FOR UPDATE",
    )
    .bind(id)
    .bind(&device)
    .execute(&mut *tx)
    .await
    .map_err(|_| UNAVAILABLE)?;
    let inserted=sqlx::query("INSERT INTO bez_support_requests(id,account_id,device_id,admin_id,action,expires_at)
        SELECT gen_random_uuid(),d.account_id,d.device_id,$3,$4,least(d.consent_until,now()+interval '120 seconds') FROM bez_support_devices d JOIN accounts a ON a.id=d.account_id
        WHERE d.account_id=$1 AND d.device_id=$2 AND a.enabled AND d.consent_until>now() AND d.lease_until>now() AND (d.device_state->>'platform'='macos' OR $5)
        AND NOT EXISTS(SELECT 1 FROM bez_support_requests r WHERE r.account_id=d.account_id AND r.device_id=d.device_id AND r.finished_at IS NULL AND r.expires_at>now()) ON CONFLICT DO NOTHING").bind(id).bind(device).bind(admin).bind(action).bind(windows).execute(&mut *tx).await.map_err(|_|UNAVAILABLE)?;
    tx.commit().await.map_err(|_| UNAVAILABLE)?;
    if inserted.rows_affected() == 0 {
        return Ok((
            StatusCode::CONFLICT,
            "Device not consenting, offline, or a request is already pending",
        )
            .into_response());
    }
    Ok((
        StatusCode::FOUND,
        [(header::LOCATION, format!("/admin/users/{id}"))],
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    // Protects: reports from every client version are accepted, and a report
    // can never carry free text, a site or an address.
    use super::*;

    fn report() -> Value {
        json!({"platform":"macos","version":"1.4.4","running":true,"profile":"smart","connection":"vpn"})
    }
    fn with(name: &str, value: Value) -> Value {
        let mut report = report();
        report[name] = value;
        report
    }

    #[test]
    fn accepts_old_and_new_clients() {
        assert!(state(&report()));
        assert!(state(&with("strategy", json!("balanced"))));
        assert!(state(&with("platform", json!("linux"))));
        assert!(state(&with("arch", json!("arm64"))));
        assert!(state(&with(
            "lastError",
            json!({"code":"no-exit","mode":"global","at":"2026-12-24T14:20:00Z"})
        )));
    }

    #[test]
    fn refuses_anything_outside_the_fixed_lists() {
        for report in [
            with("site", json!("example.com")),
            with("arch", json!("mips")),
            with("lastError", json!("example.com")),
            with(
                "lastError",
                json!({"code":"example.com","mode":"vpn","at":"2026-12-24T14:20:00Z"}),
            ),
            with(
                "lastError",
                json!({"code":"path","mode":"vpn","at":"yesterday"}),
            ),
            with(
                "lastError",
                json!({"code":"path","mode":"vpn","at":"2026-12-24T14:20:00Z","message":"x"}),
            ),
            with("lastError", json!({"code":"path","mode":"vpn"})),
        ] {
            assert!(!state(&report), "{report}");
        }
    }
}
