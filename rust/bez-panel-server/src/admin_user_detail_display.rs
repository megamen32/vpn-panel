//! Admin detail target credential projection. Separate narrow read, never the overview.
use crate::{
    account_install::{
        prepare_install, AccountInstall, ApprovedInstallerBase, InstallerPublication,
    },
    admin_user_context_sqlx::{project, AdminUserContext, AdminUserContextUnavailable},
    install_grant::{issue, Platform, TTL_SECONDS},
    session_admission::{read_session, require_role, Admission, Role},
    session_sqlx::SqlxSessionStore,
    subscription_hysteria2::encoded,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use sqlx::{postgres::PgRow, PgPool, Row};
use url::Url;
const DETAIL_CONTEXT: &str = r#"
select a.id::text as bound_account_id, vc.xray_uuid::text as bound_xray_uuid, vc.id as bound_client_id,
       (select st.token from subscription_tokens st where st.client_id=vc.id and st.enabled=true order by st.created_at desc limit 1) as bound_token,
       dns.client_id as bound_dns_client_id, hi.install_code as bound_happ_install_code,
       a.login, a.display_name, a.enabled as account_enabled, vc.enabled as client_enabled,
       a.routing_enabled, a.endpoint_scope, dns.enabled as smart_dns_enabled,
       hi.status as happ_status, hi.install_limit as happ_limit,
       case when hi.account_id is not null then
         (select count(*) from happ_hwids hw where hw.account_id = a.id)
       end as happ_registered,
       coalesce((
         select jsonb_agg(jsonb_build_object(
           'label', e.label, 'kind', e.kind, 'enabled', e.enabled,
           'health', case when h.endpoint_id is not null then jsonb_build_object(
             'passed', h.pass_count, 'failed', h.fail_count,
             'checkedAt', case when isfinite(h.checked_at)
               then to_char(h.checked_at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') end,
             'checkedAtMs', case when isfinite(h.checked_at)
               then floor(extract(epoch from h.checked_at) * 1000)::bigint end
           ) end
         ) order by e.sort_order, e.id)
         from client_profiles cp
         join endpoints e on e.id = cp.endpoint_id
         left join endpoint_health h on h.endpoint_id = e.id
         where cp.client_id = vc.id
       ), '[]'::jsonb)::text as assigned_endpoints
from accounts a
join vpn_clients vc on vc.account_id = a.id
left join smart_dns_clients dns on dns.account_id = a.id
left join happ_installs hi on hi.account_id = a.id
where a.role = 'user' and a.id = ($1::text)::bigint
"#;

// No Debug or public constructor: token and UUID are only read in one bound database row.
pub struct BoundDetail {
    client_id: i64,
    account_id: String,
    xray_uuid: String,
    token: Option<String>,
    dns_client_id: Option<String>,
    happ_install_code: Option<String>,
    context: AdminUserContext,
}
impl BoundDetail {
    #[cfg(all(feature = "native-login-runtime", target_os = "linux"))]
    pub(crate) fn client_id(&self) -> i64 {
        self.client_id
    }
    #[cfg(all(feature = "native-login-runtime", target_os = "linux"))]
    pub(crate) fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }
    #[cfg(all(feature = "native-login-runtime", target_os = "linux"))]
    pub(crate) fn xray_uuid(&self) -> &str {
        &self.xray_uuid
    }
    #[cfg(all(feature = "native-login-runtime", target_os = "linux"))]
    pub(crate) fn happ_install_code(&self) -> Option<&str> {
        self.happ_install_code.as_deref()
    }

    pub fn account_id(&self) -> &str {
        &self.account_id
    }
    pub fn view(&self) -> &AdminUserContext {
        &self.context
    }
    fn from_row(row: &PgRow) -> Option<Self> {
        Some(Self {
            client_id: row.try_get("bound_client_id").ok()?,
            account_id: row.try_get("bound_account_id").ok()?,
            xray_uuid: row.try_get("bound_xray_uuid").ok()?,
            token: row.try_get("bound_token").ok()?,
            dns_client_id: row.try_get("bound_dns_client_id").ok()?,
            happ_install_code: row.try_get("bound_happ_install_code").ok()?,
            context: project(row)?,
        })
    }
}

#[cfg(all(feature = "native-login-runtime", target_os = "linux"))]
pub(crate) async fn read_bound_in_transaction(
    conn: &mut sqlx::PgConnection,
    target: &str,
) -> Result<Option<BoundDetail>, sqlx::Error> {
    let row = sqlx::query(DETAIL_CONTEXT)
        .bind(target)
        .fetch_optional(conn)
        .await?;
    row.map(|r| {
        BoundDetail::from_row(&r)
            .ok_or_else(|| sqlx::Error::Protocol("invalid native admin detail row".into()))
    })
    .transpose()
}
pub enum AdminDetailOutcome {
    Forbidden,
    NotFound,
    Available(BoundDetail),
}
pub struct SqlxAdminDetailReader {
    pool: PgPool,
    sessions: SqlxSessionStore,
}
impl SqlxAdminDetailReader {
    pub fn from_pools(detail: PgPool, session: PgPool) -> Self {
        Self {
            pool: detail,
            sessions: SqlxSessionStore::from_pool(session),
        }
    }
    pub async fn load(
        &self,
        cookie: Option<&str>,
        target: &str,
    ) -> Result<AdminDetailOutcome, AdminUserContextUnavailable> {
        let session = read_session(&self.sessions, cookie)
            .await
            .map_err(|_| AdminUserContextUnavailable)?;
        if require_role(session.map(|p| p.role), Role::Admin, None) != Admission::Allow {
            return Ok(AdminDetailOutcome::Forbidden);
        }
        let row = sqlx::query(DETAIL_CONTEXT)
            .bind(target)
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| AdminUserContextUnavailable)?;
        match row {
            None => Ok(AdminDetailOutcome::NotFound),
            Some(row) => BoundDetail::from_row(&row)
                .map(AdminDetailOutcome::Available)
                .ok_or(AdminUserContextUnavailable),
        }
    }
}
pub struct DetailClock {
    pub now: u64,
    pub legacy_mac_nonce: [u8; 16],
    pub desktop_mac_nonce: [u8; 16],
    pub desktop_win_nonce: [u8; 16],
}
pub struct DetailTokenDisplay {
    pub subscription: String,
    pub managed_v2box: String,
    pub v2box_deeplink: String,
    pub happ_sub_deeplink: String,
    pub legacy_macos: String,
    pub legacy_windows: String,
    pub xray_macos: String,
    pub desktop_install: AccountInstall,
}
pub struct DetailDnsDisplay {
    pub client_id: String,
    pub enabled: bool,
    pub doh: String,
    pub dot: String,
    pub mobileconfig: Option<String>,
}
pub struct DetailDisplay {
    pub slots_visible: bool,
    pub token: Option<DetailTokenDisplay>,
    pub dns: Option<DetailDnsDisplay>,
    pub happ_install_deeplink: Option<String>,
}
fn safe_inline(value: &str) -> bool {
    value
        .chars()
        .all(|c| !c.is_control() && !matches!(c, '\'' | '\\' | '\u{2028}' | '\u{2029}'))
}
fn positive_id(v: &str) -> bool {
    !v.is_empty()
        && !v.starts_with('0')
        && v.bytes().all(|c| c.is_ascii_digit())
        && v.parse::<i64>().is_ok_and(|n| n > 0)
}
pub(crate) struct LegacyTokenLinks {
    pub subscription: String,
    pub managed_v2box: String,
    pub legacy_macos: String,
    pub legacy_windows: String,
    pub xray_macos: String,
}
pub(crate) fn legacy_token_links(
    base: &str,
    target: &str,
    t: &str,
    now: u64,
    nonce: [u8; 16],
) -> Option<LegacyTokenLinks> {
    ApprovedInstallerBase::parse(base)?;
    if !positive_id(target) || t.is_empty() || !safe_inline(t) {
        return None;
    }
    let raw = base;
    let subscription = format!("{raw}/sub/{}/plain", encoded(t, false));
    let managed_v2box = format!("{raw}/sub/{}/happ-json", encoded(t, false));
    let mut legacy_url = Url::parse(base).ok()?.join("/install/macos.sh").ok()?;
    legacy_url.query_pairs_mut().append_pair("token", t);
    let legacy_macos = format!("curl -fsSL '{}' | zsh", legacy_url);
    let legacy_windows = format!(
        "iwr -useb -Headers @{{Authorization='Bearer {t}'}} '{raw}/install/bez-windows' | iex"
    );
    let grant = issue(Platform::Macos, target, t, now, TTL_SECONDS, nonce)?;
    let parsed = Url::parse(base).ok()?;
    let endpoint = parsed
        .join(&format!(
            "{}/install/bez",
            parsed.path().trim_end_matches('/')
        ))
        .ok()?;
    let xray_macos=format!("(set -o pipefail && curl -q -fsSL --proto '=https' -H 'Authorization: Bearer {grant}' '{}' | /bin/bash -s -- bootstrap-install)",endpoint.as_str().replace('\'',"'\\''"));
    Some(LegacyTokenLinks {
        subscription,
        managed_v2box,
        legacy_macos,
        legacy_windows,
        xray_macos,
    })
}

pub fn project_detail(
    target: &str,
    bound: &BoundDetail,
    active_bundle: Option<(&str, &str, &str)>,
    provider_code: &str,
    base: &str,
    publication: InstallerPublication,
    clock: &DetailClock,
) -> Option<DetailDisplay> {
    if bound.client_id <= 0 || target != bound.account_id() || !positive_id(target) {
        return None;
    }
    let context = bound.view();
    let expected = if context.account_enabled && context.client_enabled {
        bound
            .token
            .as_deref()
            .map(|t| (target, t, bound.xray_uuid.as_str()))
    } else {
        None
    };
    if active_bundle != expected
        || bound.dns_client_id.is_some() != context.smart_dns_enabled.is_some()
        || bound.happ_install_code.is_some() != context.happ.is_some()
    {
        return None;
    }
    let approved = ApprovedInstallerBase::parse(base)?;
    let raw = base.trim_end_matches('/');
    let token = match bound.token.as_deref() {
        None => None,
        Some(t) => {
            if t.is_empty() || !safe_inline(t) {
                return None;
            }
            let LegacyTokenLinks {
                subscription,
                managed_v2box,
                legacy_macos,
                legacy_windows,
                xray_macos,
            } = legacy_token_links(raw, target, t, clock.now, clock.legacy_mac_nonce)?;
            let v2box_deeplink = format!(
                "v2box://install-sub?url={}&name=BezVPN",
                encoded(&managed_v2box, false)
            );
            let happ_sub_deeplink = format!(
                "happ://subscription-url/add/{}",
                URL_SAFE_NO_PAD.encode(&managed_v2box)
            );
            let desktop_install = prepare_install(
                approved,
                publication,
                target,
                t,
                clock.now,
                clock.desktop_mac_nonce,
                clock.desktop_win_nonce,
            )?;
            Some(DetailTokenDisplay {
                subscription,
                managed_v2box,
                v2box_deeplink,
                happ_sub_deeplink,
                legacy_macos,
                legacy_windows,
                xray_macos,
                desktop_install,
            })
        }
    };
    let dns = match bound.dns_client_id.as_deref() {
        None => None,
        Some(c) => {
            if c.len() != 48
                || !c
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            {
                return None;
            }
            let enabled = context.smart_dns_enabled == Some(true);
            Some(DetailDnsDisplay {
                client_id: c.into(),
                enabled,
                doh: format!("https://dns.example.com/dns-query/{c}"),
                dot: format!("{c}.dns.example.com"),
                mobileconfig: if enabled {
                    bound
                        .token
                        .as_deref()
                        .map(|t| format!("{raw}/sub/{t}/smart-dns.mobileconfig"))
                } else {
                    None
                },
            })
        }
    };
    let happ_install_deeplink = match bound.happ_install_code.as_deref() {
        None => None,
        Some(code) => {
            if !safe_inline(code) || !safe_inline(provider_code) || code.is_empty() {
                return None;
            }
            Some(format!("happ://install/{provider_code}/{code}"))
        }
    };
    Some(DetailDisplay {
        slots_visible: expected.is_some(),
        token,
        dns,
        happ_install_deeplink,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin_user_context_sqlx::AdminContextScope;
    fn fixture() -> BoundDetail {
        BoundDetail {
            client_id: 70,
            account_id: "7".into(),
            xray_uuid: "00000000-0000-4000-8000-000000000007".into(),
            token: Some("fixture_A-123".into()),
            dns_client_id: Some("ab".repeat(24)),
            happ_install_code: None,
            context: AdminUserContext {
                login: "fixture<name".into(),
                display_name: "Fixture A".into(),
                account_enabled: false,
                client_enabled: true,
                happ_routing_enabled: false,
                scope: AdminContextScope::Working,
                smart_dns_enabled: Some(true),
                happ: None,
                assigned_endpoints: vec![],
            },
        }
    }
    fn render(
        target: &str,
        bound: &BoundDetail,
        bundle: Option<(&str, &str, &str)>,
    ) -> Option<DetailDisplay> {
        project_detail(
            target,
            bound,
            bundle,
            "fixtureProvider",
            "https://panel.fixture.invalid/nested",
            InstallerPublication {
                macos_arm64: false,
                macos_x64: false,
                windows_x64: false,
                windows_arm64: false,
            },
            &DetailClock {
                now: 1_700_000_000,
                legacy_mac_nonce: [1; 16],
                desktop_mac_nonce: [2; 16],
                desktop_win_nonce: [3; 16],
            },
        )
    }
    #[test]
    fn disabled_target_retains_own_commands_and_no_slots_exact_node() {
        let bound = fixture();
        let display = render("7", &bound, None).unwrap();
        assert!(!display.slots_visible);
        let t = display.token.unwrap();
        let o: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/admin-detail-display-oracle.json"
        ))
        .unwrap();
        for (k, v) in [
            ("sub", t.subscription.as_str()),
            ("managed", t.managed_v2box.as_str()),
            ("happ", t.happ_sub_deeplink.as_str()),
            ("v2box", t.v2box_deeplink.as_str()),
            ("xray", t.xray_macos.as_str()),
            ("desktopMac", t.desktop_install.view().macos_command),
            ("desktopWin", t.desktop_install.view().windows_command),
            ("legacyMac", t.legacy_macos.as_str()),
            ("legacyWin", t.legacy_windows.as_str()),
        ] {
            assert_eq!(Some(v), o[k].as_str(), "fixture {k}");
        }
        assert_eq!(
            display.dns.unwrap().mobileconfig.as_deref(),
            Some("https://panel.fixture.invalid/nested/sub/fixture_A-123/smart-dns.mobileconfig")
        );
    }
    #[test]
    fn target_bundle_identity_is_bound_and_missing_token_hides_display() {
        let mut b = fixture();
        let own_uuid = b.xray_uuid.clone();
        assert!(render("8", &b, None).is_none());
        assert!(render("7", &b, Some(("7", "fixture_A-123", &own_uuid))).is_none());
        b.context.account_enabled = true;
        assert!(render("7", &b, Some(("8", "fixture_A-123", &own_uuid))).is_none());
        assert!(render("7", &b, Some(("7", "different", &own_uuid))).is_none());
        assert!(render("7", &b, Some(("7", "fixture_A-123", "different"))).is_none());
        assert!(render("7", &b, None).is_none());
        assert!(
            render("7", &b, Some(("7", "fixture_A-123", &own_uuid)))
                .unwrap()
                .slots_visible
        );
        b.token = None;
        let display = render("7", &b, None).unwrap();
        assert!(display.token.is_none());
        assert!(display.dns.unwrap().mobileconfig.is_none());
        b.dns_client_id = None;
        assert!(render("7", &b, None).is_none());
    }
}
