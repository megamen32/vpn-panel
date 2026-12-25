//! Explicit native admin page startup on the current approved catalog
//! generation and the same policy owner as check/delivery. No route/probe write.
use crate::{
    admin_users_http::AdminUsersService,
    service_catalog_plan_http::{read_startup_manifest, CatalogPlanGenerationSource},
    smart_dns_delivery_http::SmartDnsDeliveryConfig,
    smart_dns_page_clock::RuntimeRestrictedSyntax,
    smart_dns_page_http::{smart_dns_candidate_router, SmartDnsPageLoadError},
    smart_dns_page_native_read::{
        NativeSmartDnsContextPort, NativeSmartDnsDraft, NativeSmartDnsPageContext,
        NativeSmartDnsPageRead, NativeSmartDnsRestricted,
    },
    smart_dns_page_query::{page_notices, parse_page_query, SmartDnsPageQuery},
    smart_dns_policy_reader::PreparedSmartDnsPolicy,
    smart_dns_restricted_status::{read_restricted_services_status, restricted_status_page_view},
};
use serde_json::Value;
use std::{
    io,
    path::{Path, PathBuf},
};

pub struct PageRuntimeConfig {
    geo_directory: PathBuf,
    restricted_status: PathBuf,
}
pub fn load_manifest(path: &Path) -> io::Result<PageRuntimeConfig> {
    let invalid = || io::Error::other("invalid staged Smart DNS page manifest");
    let value = read_startup_manifest(path).map_err(|_| invalid())?;
    let fields = value
        .as_object()
        .filter(|fields| fields.len() == 3)
        .ok_or_else(invalid)?;
    if fields.get("schemaVersion").and_then(Value::as_u64) != Some(1) {
        return Err(invalid());
    }
    let path = |key| -> io::Result<PathBuf> {
        let value = PathBuf::from(
            fields
                .get(key)
                .and_then(Value::as_str)
                .ok_or_else(invalid)?,
        );
        if !value.is_absolute() || value.as_os_str().as_encoded_bytes().contains(&0) {
            return Err(invalid());
        }
        Ok(value)
    };
    Ok(PageRuntimeConfig {
        geo_directory: path("geoDirectory")?,
        restricted_status: path("restrictedStatusFile")?,
    })
}
#[derive(Clone)]
struct PageContext {
    source: CatalogPlanGenerationSource,
    restricted_status: PathBuf,
}
impl NativeSmartDnsContextPort for PageContext {
    type Query = SmartDnsPageQuery;
    fn validate_query(&self, query: Option<&str>) -> Result<Self::Query, SmartDnsPageLoadError> {
        parse_page_query(query).map_err(|_| SmartDnsPageLoadError::InvalidQuery)
    }
    async fn prepare_context(
        &self,
        query: Self::Query,
        policy: &PreparedSmartDnsPolicy<'_>,
    ) -> Result<NativeSmartDnsPageContext, SmartDnsPageLoadError> {
        use SmartDnsPageLoadError::Unavailable;
        let snapshot = self
            .source
            .read_admin_page()
            .await
            .map_err(|_| Unavailable)?;
        let (observed_at, now_ms) =
            crate::runtime_delivery::current_observation().ok_or(Unavailable)?;
        let status =
            read_restricted_services_status(&self.restricted_status, &RuntimeRestrictedSyntax)
                .await;
        let restricted = restricted_status_page_view(snapshot.restricted_catalog, status, now_ms);
        let (check, route_error) = page_notices(&query, policy.rules());
        Ok(NativeSmartDnsPageContext {
            observed_at,
            control_direct_cidrs: Some(snapshot.control_direct_cidrs),
            draft: NativeSmartDnsDraft {
                catalog: snapshot.catalog,
                targets: snapshot.targets,
            },
            smart_edge: snapshot.smart_edge,
            restricted: NativeSmartDnsRestricted {
                view: restricted.view,
                status_error: restricted.status_warning.map(str::to_owned),
                now_ms: restricted.now_ms,
                generated_ms: restricted.generated_ms,
            },
            check,
            route_error,
            edge_message: query.edge_message,
            edge_error: query.edge_error,
        })
    }
}
pub async fn mount<A: AdminUsersService>(
    admin: A,
    source: CatalogPlanGenerationSource,
    delivery: &SmartDnsDeliveryConfig,
    config: PageRuntimeConfig,
) -> io::Result<axum::Router> {
    // Require actual v2 display source before binding any listener. Every
    // request then rereads the same complete generation after admin admission.
    source
        .read_admin_page()
        .await
        .map_err(|_| io::Error::other("approved catalog admin display is unavailable"))?;
    let (files, policy) = delivery
        .page_sources(config.geo_directory)
        .map_err(|_| io::Error::other("invalid page policy sources"))?;
    let context = PageContext {
        source,
        restricted_status: config.restricted_status,
    };
    Ok(smart_dns_candidate_router(NativeSmartDnsPageRead::new(
        admin, context, files, policy,
    )))
}
