//! Candidate DB reads for the existing /account bundle. Caller supplies the
//! authoritative primary and the existing scope policy, and must already have
//! admitted the session's account. This module does not mount a route.

use super::{
    mobileconfig_producer::read_smart_dns_client, production::canonical_subscription_id,
    ExistingScopePolicy,
};
use crate::{
    subscription_mobileconfig::http::SmartDnsClient, subscription_pg_port::ASSIGNED_ENDPOINTS_SQL,
    subscription_token::EndpointScope,
};
use sqlx::{PgPool, Row};

const ACCOUNT_BUNDLE_SQL: &str = "select
       a.display_name,
       a.endpoint_scope,
       vc.id::text as client_id,
       vc.xray_uuid::text as xray_uuid,
       (
         select st.token from subscription_tokens st
         where st.client_id = vc.id and st.enabled = true
         order by st.created_at desc limit 1
       ) as token
     from accounts a
     join vpn_clients vc on vc.account_id = a.id
     where a.id = $1 and a.enabled = true and vc.enabled = true";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccountBundleUnavailable;

/// Carries live subscription material when used by an admitted caller. Do
/// not format in logs or return directly as an HTTP DTO.
pub struct ScopedAccountBundle<Endpoint> {
    pub display_name: String,
    pub token: String,
    pub xray_uuid: String,
    pub endpoints: Vec<Endpoint>,
    pub smart_dns: Option<SmartDnsClient>,
}

/// Scoped legacy bundle before any Smart DNS or installer work.
pub(crate) struct ScopedAccountLinksBundle<Endpoint> {
    pub display_name: String,
    pub token: String,
    pub xray_uuid: String,
    pub endpoints: Vec<Endpoint>,
}

#[derive(Clone)]
pub struct SqlxAccountBundleSource<Scope> {
    primary: PgPool,
    scope: Scope,
}

impl<Scope: ExistingScopePolicy> SqlxAccountBundleSource<Scope> {
    pub fn new(primary: PgPool, scope: Scope) -> Self {
        Self { primary, scope }
    }

    /// The scoped operation never touches subscription last-used timestamps.
    /// No row means the eligible VPN client or its newest enabled token did
    /// not exist; a read failure or unqualified scope is not a missing bundle.
    pub async fn load_for_admitted_account(
        &self,
        account_id: &str,
    ) -> Result<Option<ScopedAccountBundle<Scope::Endpoint>>, AccountBundleUnavailable> {
        let Some(row) = self.load_links_for_admitted_account(account_id).await? else {
            return Ok(None);
        };
        let smart_dns = read_smart_dns_client(&self.primary, account_id)
            .await
            .map_err(|_| AccountBundleUnavailable)?;
        Ok(Some(ScopedAccountBundle {
            display_name: row.display_name,
            token: row.token,
            xray_uuid: row.xray_uuid,
            endpoints: row.endpoints,
            smart_dns,
        }))
    }

    pub(crate) async fn load_links_for_admitted_account(
        &self,
        account_id: &str,
    ) -> Result<Option<ScopedAccountLinksBundle<Scope::Endpoint>>, AccountBundleUnavailable> {
        self.read_links(account_id)
            .await
            .map_err(|_| AccountBundleUnavailable)
    }

    async fn read_links(
        &self,
        account_id: &str,
    ) -> Result<Option<ScopedAccountLinksBundle<Scope::Endpoint>>, sqlx::Error> {
        let id = canonical_subscription_id(account_id)?;
        let Some(row) = sqlx::query(ACCOUNT_BUNDLE_SQL)
            .bind(id)
            .fetch_optional(&self.primary)
            .await?
        else {
            return Ok(None);
        };
        let Some(token) = row
            .try_get::<Option<String>, _>("token")?
            .filter(|t| !t.is_empty())
        else {
            return Ok(None);
        };
        let client_id: String = row.try_get("client_id")?;
        let endpoints = self
            .scope
            .load_ordered(
                &self.primary,
                ASSIGNED_ENDPOINTS_SQL,
                &client_id,
                decode_scope(row.try_get("endpoint_scope")?)?,
            )
            .await?;
        Ok(Some(ScopedAccountLinksBundle {
            display_name: row.try_get("display_name")?,
            token,
            xray_uuid: row.try_get("xray_uuid")?,
            endpoints,
        }))
    }
}

fn decode_scope(value: &str) -> Result<EndpointScope, sqlx::Error> {
    match value {
        "all" => Ok(EndpointScope::All),
        "working" => Ok(EndpointScope::Working),
        _ => Err(sqlx::Error::Protocol(
            "invalid canonical endpoint scope".into(),
        )),
    }
}
