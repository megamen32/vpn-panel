//! Detached native Happ JSON composition. The caller owns the primary and policy.
#[path = "subscription_happ_manual_profiles.rs"]
pub mod manual;
#[path = "subscription_happ_routing.rs"]
pub mod routing;

use crate::{
    subscription_happ_json::{
        http::{happ_json_subscription_router, QualityTarget},
        ManualProfile, PreparedAuto,
    },
    subscription_happ_quality::{sqlx::SqlxHappQuality, Quality, Target},
    subscription_pg_port::AccountDetails,
    subscription_sqlx::{
        ApprovedHappRouting, AuthoritativeHappMetadata, ExistingPlainDelivery, HappAnnounceInputs,
        PlainSubscriptionHttpEffects, SqlxHappMetadataPolicy, SqlxSubscriptionPorts,
        SubscriptionDeviceHeaders, SubscriptionEffectFailure, SubscriptionHttpEffects,
    },
    subscription_sqlx_http::{
        ranking::{snapshots::SqlxSubscriptionScope, AssignedEndpoint},
        HappJsonSqlxEffects,
    },
    subscription_token::ScopedBundle,
};
use axum::{http::HeaderMap, Router};
use sqlx::PgPool;
use std::{cmp::Ordering, future::Future};

/// Existing policy owner: load approved policy and prepare profile documents
/// from the already scoped endpoints and corresponding measured quality.
pub trait ApprovedHappJsonProfiles: Send + Sync {
    fn prepare_profiles<'a>(
        &'a self,
        scope: &'a ScopedBundle<AccountDetails, AssignedEndpoint>,
        quality: &[Quality<'a>],
    ) -> impl Future<
        Output = Result<(PreparedAuto, Vec<ManualProfile<'a>>), SubscriptionEffectFailure>,
    > + Send;
}

struct HappJsonEffects<R, I, D, P> {
    text: SubscriptionHttpEffects<SqlxHappMetadataPolicy<AuthoritativeHappMetadata<R, I>>, D>,
    quality: SqlxHappQuality,
    profiles: P,
}

impl<R, I, D, P> PlainSubscriptionHttpEffects<AssignedEndpoint> for HappJsonEffects<R, I, D, P>
where
    R: ApprovedHappRouting,
    I: HappAnnounceInputs,
    D: ExistingPlainDelivery<AssignedEndpoint>,
    P: ApprovedHappJsonProfiles,
{
    async fn metadata(&self, account: &AccountDetails) -> Result<HeaderMap, ()> {
        self.text.metadata(account).await
    }

    async fn capture_hwid(
        &self,
        account: &AccountDetails,
        device: &SubscriptionDeviceHeaders,
    ) -> Result<(), ()> {
        self.text.capture_hwid(account, device).await
    }

    fn enabled(&self, endpoint: &AssignedEndpoint) -> bool {
        self.text.enabled(endpoint)
    }

    fn format_links(&self, account: &AccountDetails, endpoint: &AssignedEndpoint) -> Vec<String> {
        self.text.format_links(account, endpoint)
    }
}

impl<R, I, D, P> HappJsonSqlxEffects<AssignedEndpoint> for HappJsonEffects<R, I, D, P>
where
    R: ApprovedHappRouting,
    I: HappAnnounceInputs,
    D: ExistingPlainDelivery<AssignedEndpoint>,
    P: ApprovedHappJsonProfiles,
{
    async fn prepare_happ_json<'a>(
        &'a self,
        scope: &'a ScopedBundle<AccountDetails, AssignedEndpoint>,
        target: QualityTarget,
    ) -> Result<(PreparedAuto, Vec<ManualProfile<'a>>), ()> {
        let target = match target {
            QualityTarget::AllNetworks => None,
            QualityTarget::ExternalMac => Some(Target::Mac),
            QualityTarget::ExternalWirelessAndroid => Some(Target::Android),
            QualityTarget::LanServer44 => Some(Target::Lan),
        };
        let quality = self
            .quality
            .load_scoped(scope, target)
            .await
            .map_err(|_| ())?;
        self.profiles
            .prepare_profiles(scope, &quality)
            .await
            .map_err(|_| ())
    }
}

/// Creates one callable route; never mounts startup, picks defaults or opens a pool.
pub fn native_happ_json_sqlx_router<C, L, R, I, D, P>(
    primary: &PgPool,
    scope: SqlxSubscriptionScope<C, L>,
    metadata: AuthoritativeHappMetadata<R, I>,
    delivery: D,
    profiles: P,
) -> Router
where
    C: Fn() -> Result<i64, sqlx::Error> + Send + Sync + 'static,
    L: Fn(&str, &str) -> Ordering + Send + Sync + 'static,
    R: ApprovedHappRouting + 'static,
    I: HappAnnounceInputs + 'static,
    D: ExistingPlainDelivery<AssignedEndpoint> + 'static,
    P: ApprovedHappJsonProfiles + 'static,
{
    let effects = HappJsonEffects {
        text: SubscriptionHttpEffects {
            metadata: SqlxHappMetadataPolicy::new(primary, metadata),
            delivery,
        },
        quality: SqlxHappQuality::new(primary),
        profiles,
    };
    happ_json_subscription_router(SqlxSubscriptionPorts::from_primary(
        primary.clone(),
        scope,
        effects,
    ))
}
