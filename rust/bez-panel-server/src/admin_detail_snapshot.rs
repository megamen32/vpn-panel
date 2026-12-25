//! Admin detail snapshot. Role admission is done by the HTTP boundary.
//! All target data and existing ranking evidence use one repeatable-read transaction.
use crate::{
    account_composed_source::{with_slots, ApprovedAccountSettings},
    account_slot_scope::{load_ordered_in_transaction, OrderedAccountEndpoint},
    admin_detail_support_read::{read_support, SupportSnapshot},
    admin_user_context_sqlx::AdminContextScope,
    admin_user_detail_display::{
        project_detail, read_bound_in_transaction, BoundDetail, DetailClock, DetailDisplay,
    },
    presentation::admin_detail_frame::{
        admin_detail_frame, endpoint_checkboxes, AdminDetailFrame, EndpointView, HealthView,
        SiteView, SlotView, TokenFrame,
    },
    presentation_admin_detail_services::{dns_section, happ_section, DnsView, HappView, HwidView},
    subscription_token::EndpointScope,
};
use serde_json::Value;
use sqlx::{types::Json, PgPool, Row};
use std::cmp::Ordering;

const PROFILES:&str="select e.id from public.client_profiles cp join public.endpoints e on e.id=cp.endpoint_id where cp.client_id=$1 order by e.sort_order,e.id";
const ENDPOINTS: &str = "select id,label,kind,enabled from public.endpoints order by sort_order,id";
const HEALTH: &str = r#"select endpoint_id,latency_ms,pass_count,fail_count,sites,
 case when isfinite(checked_at) then floor(extract(epoch from checked_at)*1000)::bigint end as checked_at_ms,
 case when isfinite(checked_at) then (floor(extract(epoch from checked_at))*1000)::bigint end as legacy_checked_at_ms
 from public.endpoint_health order by endpoint_id"#;
const HAPP_SETTINGS: &str = "select happ_settings from public.happ_installs where account_id=$1";
const HWIDS:&str="select id::text as id,hwid,device_name,device_model,os_version,app_version,case when isfinite(last_seen_at) then floor(extract(epoch from last_seen_at)*1000)::bigint end as last_seen_ms from public.happ_hwids where account_id=$1 order by last_seen_at desc";
struct EndpointData {
    id: String,
    label: String,
    kind: String,
    enabled: bool,
}
struct SiteData {
    label: String,
    code: Option<String>,
    ms: Option<i32>,
    ok: bool,
}
struct HealthData {
    endpoint_id: String,
    latency: Option<i32>,
    passed: u32,
    failed: u32,
    checked_at_ms: Option<i64>,
    legacy_checked_at_ms: Option<i64>,
    sites: Vec<SiteData>,
}
struct HwidData {
    id: String,
    hwid: String,
    device_name: Option<String>,
    device_model: Option<String>,
    os_version: Option<String>,
    app_version: Option<String>,
    last_seen_ms: Option<i64>,
}
struct HappData {
    settings: Value,
    hwids: Vec<HwidData>,
}
pub(crate) struct AdminDetailSnapshot {
    bound: BoundDetail,
    profiles: Vec<String>,
    endpoints: Vec<EndpointData>,
    health: Vec<HealthData>,
    happ: Option<HappData>,
    support: SupportSnapshot,
    assigned: Vec<OrderedAccountEndpoint>,
    now_ms: i64,
}
fn protocol() -> sqlx::Error {
    sqlx::Error::Protocol("invalid native admin detail snapshot".into())
}
fn sites(value: Value) -> Result<Vec<SiteData>, sqlx::Error> {
    let Some(rows) = value.as_array() else {
        return Err(protocol());
    };
    rows.iter()
        .map(|r| {
            Ok(SiteData {
                label: r
                    .get("label")
                    .and_then(Value::as_str)
                    .ok_or_else(protocol)?
                    .to_owned(),
                code: match r.get("code") {
                    None | Some(Value::Null) => None,
                    Some(v) => Some(v.as_str().ok_or_else(protocol)?.to_owned()),
                },
                ms: match r.get("ms") {
                    None | Some(Value::Null) => None,
                    Some(v) => Some(
                        i32::try_from(v.as_i64().ok_or_else(protocol)?).map_err(|_| protocol())?,
                    ),
                },
                ok: r.get("ok").and_then(Value::as_bool).ok_or_else(protocol)?,
            })
        })
        .collect()
}
fn system_ms() -> Result<i64, sqlx::Error> {
    let ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| protocol())?
        .as_millis();
    i64::try_from(ms).map_err(|_| protocol())
}
pub(crate) async fn load_detail(
    pool: &PgPool,
    target: &str,
) -> Result<Option<AdminDetailSnapshot>, sqlx::Error> {
    // Legacy PostgreSQL bigint admission accepts leading zeros and a plus
    // sign. Canonicalize before all downstream paths/credentials, never
    // interpolate the raw URL segment into a form.
    let id = target.trim_ascii().parse::<i64>().map_err(|_| protocol())?;
    if id <= 0 {
        return Ok(None);
    }
    let canonical = id.to_string();
    let mut tx = pool.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SET LOCAL search_path TO pg_catalog, public")
        .execute(&mut *tx)
        .await?;
    let conn = &mut *tx;
    let Some(bound) = read_bound_in_transaction(conn, &canonical).await? else {
        return Ok(None);
    };
    if bound.account_id() != canonical {
        return Err(protocol());
    }
    let client = bound.client_id();
    let profiles = sqlx::query_scalar::<_, String>(PROFILES)
        .bind(client)
        .fetch_all(&mut *conn)
        .await?;
    let endpoints = sqlx::query(ENDPOINTS)
        .fetch_all(&mut *conn)
        .await?
        .into_iter()
        .map(|r| {
            Ok(EndpointData {
                id: r.try_get("id")?,
                label: r.try_get("label")?,
                kind: r.try_get("kind")?,
                enabled: r.try_get("enabled")?,
            })
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?;
    let health = sqlx::query(HEALTH)
        .fetch_all(&mut *conn)
        .await?
        .into_iter()
        .map(|r| {
            Ok(HealthData {
                endpoint_id: r.try_get("endpoint_id")?,
                latency: r.try_get("latency_ms")?,
                passed: u32::try_from(r.try_get::<i32, _>("pass_count")?)
                    .map_err(|_| protocol())?,
                failed: u32::try_from(r.try_get::<i32, _>("fail_count")?)
                    .map_err(|_| protocol())?,
                checked_at_ms: r.try_get("checked_at_ms")?,
                legacy_checked_at_ms: r.try_get("legacy_checked_at_ms")?,
                sites: sites(r.try_get::<Json<Value>, _>("sites")?.0)?,
            })
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?;
    let happ = if let Some(h) = bound.view().happ.as_ref() {
        let Json(settings) = sqlx::query_scalar::<_, Json<Value>>(HAPP_SETTINGS)
            .bind(id)
            .fetch_one(&mut *conn)
            .await?;
        if !settings.is_object() {
            return Err(protocol());
        }
        let hwids = sqlx::query(HWIDS)
            .bind(id)
            .fetch_all(&mut *conn)
            .await?
            .into_iter()
            .map(|r| {
                Ok(HwidData {
                    id: r.try_get("id")?,
                    hwid: r.try_get("hwid")?,
                    device_name: r.try_get("device_name")?,
                    device_model: r.try_get("device_model")?,
                    os_version: r.try_get("os_version")?,
                    app_version: r.try_get("app_version")?,
                    last_seen_ms: r.try_get("last_seen_ms")?,
                })
            })
            .collect::<Result<Vec<_>, sqlx::Error>>()?;
        if usize::try_from(h.registered).ok() != Some(hwids.len()) {
            return Err(protocol());
        }
        Some(HappData { settings, hwids })
    } else {
        None
    };
    let support = read_support(conn, id).await?;
    let assigned =
        if bound.view().account_enabled && bound.view().client_enabled && bound.token().is_some() {
            let scope = match bound.view().scope {
                AdminContextScope::All => EndpointScope::All,
                AdminContextScope::Working => EndpointScope::Working,
            };
            load_ordered_in_transaction(conn, client, scope, system_ms).await?
        } else {
            vec![]
        };
    let now_ms = system_ms()?;
    tx.commit().await?;
    Ok(Some(AdminDetailSnapshot {
        bound,
        profiles,
        endpoints,
        health,
        happ,
        support,
        assigned,
        now_ms,
    }))
}
impl AdminDetailSnapshot {
    pub(crate) fn render(
        &self,
        settings: &ApprovedAccountSettings<fn(&str, &str) -> Ordering>,
        provider_code: &str,
        clock: &DetailClock,
    ) -> Option<String> {
        let bound = &self.bound;
        let context = bound.view();
        let id = bound.account_id();
        let active = if context.account_enabled && context.client_enabled {
            bound.token().map(|t| (id, t, bound.xray_uuid()))
        } else {
            None
        };
        let detail = project_detail(
            id,
            bound,
            active,
            provider_code,
            &settings.base_url,
            settings.publication,
            clock,
        )?;
        self.render_projected(settings, detail)
    }
    pub(crate) fn now_ms(&self) -> i64 {
        self.now_ms
    }
    fn render_projected(
        &self,
        settings: &ApprovedAccountSettings<fn(&str, &str) -> Ordering>,
        detail: DetailDisplay,
    ) -> Option<String> {
        let b = &self.bound;
        let ctx = b.view();
        let id = b.account_id();
        let endpoints = self
            .endpoints
            .iter()
            .map(|e| EndpointView {
                id: &e.id,
                label: &e.label,
                kind: &e.kind,
                enabled: e.enabled,
            })
            .collect::<Vec<_>>();
        let site_rows = self
            .health
            .iter()
            .map(|h| {
                h.sites
                    .iter()
                    .map(|s| SiteView {
                        label: &s.label,
                        code: s.code.as_deref(),
                        ms: s.ms,
                        ok: s.ok,
                    })
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        let health = self
            .health
            .iter()
            .zip(&site_rows)
            .map(|(h, s)| HealthView {
                endpoint_id: &h.endpoint_id,
                latency: h.latency,
                passed: h.passed,
                failed: h.failed,
                checked_at_ms: h.checked_at_ms,
                legacy_checked_at_ms: h.legacy_checked_at_ms,
                sites: s,
            })
            .collect::<Vec<_>>();
        let profiles = self.profiles.iter().map(String::as_str).collect::<Vec<_>>();
        let catalog = settings
            .built_in_order
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        let checkboxes = endpoint_checkboxes(&endpoints, &profiles, &health, &catalog, self.now_ms);
        let dns = dns_section(
            id,
            detail.dns.as_ref().map(|d| DnsView {
                client_id: &d.client_id,
                enabled: d.enabled,
                mobileconfig: d.mobileconfig.as_deref(),
            }),
        )
        .ok()?;
        let hwids = self
            .happ
            .as_ref()
            .map(|h| {
                h.hwids
                    .iter()
                    .map(|r| HwidView {
                        id: &r.id,
                        hwid: &r.hwid,
                        device_name: r.device_name.as_deref(),
                        device_model: r.device_model.as_deref(),
                        os_version: r.os_version.as_deref(),
                        app_version: r.app_version.as_deref(),
                        last_seen_ms: r.last_seen_ms,
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let happ = match (ctx.happ.as_ref(), self.happ.as_ref()) {
            (None, None) => None,
            (Some(h), Some(data)) => Some(HappView {
                install_code: b.happ_install_code()?,
                install_deeplink: detail.happ_install_deeplink.as_deref()?,
                subscription_deeplink: detail
                    .token
                    .as_ref()
                    .map(|t| t.happ_sub_deeplink.as_str())
                    .unwrap_or(""),
                status: h.status,
                limit: h.limit,
                hwids: &hwids,
                settings: &data.settings,
                now_ms: self.now_ms,
            }),
            _ => return None,
        };
        let happ = happ_section(id, happ).ok()?;
        let support = self.support.render(id)?;
        let token = match detail.token.as_ref() {
            None => None,
            Some(t) => Some(TokenFrame {
                raw: b.token()?,
                subscription: &t.subscription,
                managed_v2box: &t.managed_v2box,
                v2box_deeplink: &t.v2box_deeplink,
                happ_sub_deeplink: &t.happ_sub_deeplink,
                legacy_macos: &t.legacy_macos,
                xray_macos: &t.xray_macos,
                legacy_windows: &t.legacy_windows,
                desktop: t.desktop_install.view(),
            }),
        };
        let render = |slots: &[SlotView<'_>]| {
            admin_detail_frame(AdminDetailFrame {
                account_id: id,
                login: &ctx.login,
                display_name: &ctx.display_name,
                uuid: b.xray_uuid(),
                account_enabled: ctx.account_enabled,
                client_enabled: ctx.client_enabled,
                working_scope: ctx.scope == AdminContextScope::Working,
                routing_enabled: ctx.happ_routing_enabled,
                endpoint_html: &checkboxes,
                dns_html: &dns,
                happ_html: &happ,
                support_html: &support,
                token,
                slots,
            })
            .ok()
        };
        if detail.slots_visible {
            with_slots(settings, &self.assigned, b.xray_uuid(), |slots| {
                let views = slots
                    .iter()
                    .map(|s| SlotView {
                        label: s.label(),
                        url: s.url(),
                        reason: s.reason(),
                    })
                    .collect::<Vec<_>>();
                render(&views)
            })
            .ok()?
        } else if self.assigned.is_empty() {
            render(&[])
        } else {
            None
        }
    }
}
