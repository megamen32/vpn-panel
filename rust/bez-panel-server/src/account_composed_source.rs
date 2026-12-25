//! Concrete account page source for explicitly composed native runtimes.
//! No default route or source discovery: the host must supply all inputs.

use crate::{
    account_bundle_sqlx::SqlxAccountBundleSource,
    account_install::{
        prepare_install, AccountInstall, ApprovedInstallerBase, InstallerPublication,
    },
    account_link_slots::{link_slots, AccountLinkSlot, ApprovedSlotEndpoint, ApprovedSlotSettings},
    account_pages_http::{
        AccountLinksSource, AccountPageSnapshot, AccountPageSource, AccountPageUnavailable,
        UserAccountLinks,
    },
    account_slot_scope::OrderedAccountEndpoint,
    presentation::{
        AccountDnsLabel, AccountDnsProfileLink, AccountDnsView, AccountPageView,
        AccountQrReference, AccountSubscription, AuthorizedAccountView,
    },
    subscription_hysteria2::encoded,
    subscription_mobileconfig::http::SmartDnsClient,
    subscription_sqlx::ExistingScopePolicy,
    subscription_vless::VlessDefaults,
};
use sqlx::PgPool;
use std::{cmp::Ordering, sync::Arc};

#[derive(Clone)]
pub struct ApprovedAccountSettings<C> {
    pub base_url: String,
    pub built_in_order: Vec<String>,
    pub default_flow: String,
    pub default_sni: String,
    pub default_fingerprint: String,
    pub default_fragment: Option<String>,
    pub locale_cmp: C,
    /// Snapshot from the approved publication reader, refreshed by the host;
    /// do not hash all installer files inside an account request.
    pub publication: InstallerPublication,
}

pub struct InstallRequestInputs {
    pub now: u64,
    pub macos_nonce: [u8; 16],
    pub windows_nonce: [u8; 16],
}

impl InstallRequestInputs {
    #[cfg(feature = "native-login-runtime")]
    pub fn from_system() -> Result<Self, AccountPageUnavailable> {
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AccountPageUnavailable)?
            .as_secs();
        let mut macos_nonce = [0; 16];
        let mut windows_nonce = [0; 16];
        getrandom::getrandom(&mut macos_nonce).map_err(|_| AccountPageUnavailable)?;
        getrandom::getrandom(&mut windows_nonce).map_err(|_| AccountPageUnavailable)?;
        Ok(Self {
            now,
            macos_nonce,
            windows_nonce,
        })
    }
}

pub struct SqlxAccountPageSource<S, C, I> {
    source: Arc<SqlxAccountBundleSource<S>>,
    settings: Arc<ApprovedAccountSettings<C>>,
    request_inputs: Arc<I>,
}

impl<S, C, I> Clone for SqlxAccountPageSource<S, C, I> {
    fn clone(&self) -> Self {
        Self {
            source: self.source.clone(),
            settings: self.settings.clone(),
            request_inputs: self.request_inputs.clone(),
        }
    }
}

impl<S: ExistingScopePolicy, C, I> SqlxAccountPageSource<S, C, I> {
    pub fn new(
        primary: PgPool,
        scope: S,
        settings: ApprovedAccountSettings<C>,
        request_inputs: I,
    ) -> Result<Self, AccountPageUnavailable> {
        ApprovedInstallerBase::parse(&settings.base_url).ok_or(AccountPageUnavailable)?;
        // Canonical application public base has no trailing slash: links are
        // assembled exactly as the regular endpoint would assemble them.
        if !settings.base_url.starts_with("https://") || settings.base_url.ends_with('/') {
            return Err(AccountPageUnavailable);
        }
        Ok(Self {
            source: Arc::new(SqlxAccountBundleSource::new(primary, scope)),
            settings: Arc::new(settings),
            request_inputs: Arc::new(request_inputs),
        })
    }
}

pub struct SqlxAccountPageSnapshot<C> {
    display_name: String,
    base: Arc<ApprovedAccountSettings<C>>,
    token: String,
    xray_uuid: String,
    endpoints: Vec<OrderedAccountEndpoint>,
    smart_dns: Option<SmartDnsClient>,
    install: AccountInstall,
}

pub(crate) fn with_slots<C, T>(
    settings: &ApprovedAccountSettings<C>,
    endpoints: &[OrderedAccountEndpoint],
    xray_uuid: &str,
    consume: impl FnOnce(Vec<AccountLinkSlot<'_>>) -> T,
) -> Result<T, AccountPageUnavailable>
where
    C: Fn(&str, &str) -> Ordering,
{
    let catalog: Vec<_> = settings.built_in_order.iter().map(String::as_str).collect();
    let assigned = endpoints
        .iter()
        .map(|row| {
            let e = &row.assigned;
            Ok(ApprovedSlotEndpoint {
                id: &e.id,
                label: &e.label,
                address: &e.address,
                port: u16::try_from(e.port).map_err(|_| AccountPageUnavailable)?,
                kind: &e.kind,
                enabled: e.enabled,
                sort_order: e.sort_order,
                config: &e.config,
                query: row
                    .query
                    .iter()
                    .map(|(key, value)| (key.as_str(), value.as_str()))
                    .collect(),
            })
        })
        .collect::<Result<Vec<_>, AccountPageUnavailable>>()?;
    let slots = link_slots(
        &assigned,
        xray_uuid,
        &ApprovedSlotSettings {
            built_in_order: &catalog,
            defaults: VlessDefaults {
                flow: &settings.default_flow,
                sni: &settings.default_sni,
                fingerprint: &settings.default_fingerprint,
                fragment: settings.default_fragment.as_deref(),
            },
            locale_order: &settings.locale_cmp,
        },
    );
    Ok(consume(slots))
}

fn subscription_plain_url(base: &str, credential: &str) -> String {
    format!("{base}/sub/{}/plain", encoded(credential, false))
}

impl<C: Fn(&str, &str) -> Ordering + Send + Sync + 'static> AccountPageSnapshot
    for SqlxAccountPageSnapshot<C>
{
    fn with_view<T>(
        &self,
        consume: impl FnOnce(AuthorizedAccountView<'_>) -> T,
    ) -> Result<T, AccountPageUnavailable> {
        with_slots(&self.base, &self.endpoints, &self.xray_uuid, |slots| {
            let views = slots
                .iter()
                .map(|slot| slot.view().map_err(|_| AccountPageUnavailable))
                .collect::<Result<Vec<_>, _>>()?;
            let url = subscription_plain_url(&self.base.base_url, &self.token);
            let dns_url = format!(
                "{}/sub/{}/smart-dns.mobileconfig",
                self.base.base_url, self.token
            );
            let dns = match self.smart_dns.as_ref() {
                None => AccountDnsView::Absent,
                Some(dns) if !dns.enabled => AccountDnsView::Disabled,
                Some(dns) => AccountDnsView::EnabledWithProfile {
                    profile: AccountDnsProfileLink::parse(&dns_url)
                        .map_err(|_| AccountPageUnavailable)?,
                    label: AccountDnsLabel::parse(&dns.client_id)
                        .map_err(|_| AccountPageUnavailable)?,
                },
            };
            let qr = AccountQrReference::parse(&self.token).map_err(|_| AccountPageUnavailable)?;
            let subscription =
                AccountSubscription::parse(&url, Some(qr)).map_err(|_| AccountPageUnavailable)?;
            Ok(consume(AuthorizedAccountView {
                account: AccountPageView {
                    display_name: &self.display_name,
                    slots: &views,
                },
                dns,
                subscription,
                desktop: Some(self.install.view()),
            }))
        })?
    }
}

impl<S, C, I> AccountPageSource for SqlxAccountPageSource<S, C, I>
where
    S: ExistingScopePolicy<Endpoint = OrderedAccountEndpoint> + Send + 'static,
    C: Fn(&str, &str) -> Ordering + Send + Sync + 'static,
    I: Fn() -> Result<InstallRequestInputs, AccountPageUnavailable> + Send + Sync + 'static,
{
    type Snapshot = SqlxAccountPageSnapshot<C>;

    async fn load_account(
        &self,
        account_id: &str,
    ) -> Result<Option<Self::Snapshot>, AccountPageUnavailable> {
        let Some(row) = self
            .source
            .load_for_admitted_account(account_id)
            .await
            .map_err(|_| AccountPageUnavailable)?
        else {
            return Ok(None);
        };
        let inputs = (self.request_inputs)()?;
        let base =
            ApprovedInstallerBase::parse(&self.settings.base_url).ok_or(AccountPageUnavailable)?;
        let install = prepare_install(
            base,
            self.settings.publication,
            account_id,
            &row.token,
            inputs.now,
            inputs.macos_nonce,
            inputs.windows_nonce,
        )
        .ok_or(AccountPageUnavailable)?;
        Ok(Some(SqlxAccountPageSnapshot {
            display_name: row.display_name,
            base: self.settings.clone(),
            token: row.token,
            xray_uuid: row.xray_uuid,
            endpoints: row.endpoints,
            smart_dns: row.smart_dns,
            install,
        }))
    }
}

impl<S, C, I> AccountLinksSource for SqlxAccountPageSource<S, C, I>
where
    S: ExistingScopePolicy<Endpoint = OrderedAccountEndpoint> + Send + 'static,
    C: Fn(&str, &str) -> Ordering + Send + Sync + 'static,
    I: Fn() -> Result<InstallRequestInputs, AccountPageUnavailable> + Send + Sync + 'static,
{
    async fn load_links(
        &self,
        account_id: &str,
    ) -> Result<Option<UserAccountLinks>, AccountPageUnavailable> {
        let Some(row) = self
            .source
            .load_links_for_admitted_account(account_id)
            .await
            .map_err(|_| AccountPageUnavailable)?
        else {
            return Ok(None);
        };
        let url = subscription_plain_url(&self.settings.base_url, &row.token);
        with_slots(&self.settings, &row.endpoints, &row.xray_uuid, |slots| {
            UserAccountLinks::from_projected_slots(&url, &slots)
        })
        .map(Some)
    }
}
