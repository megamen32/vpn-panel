//! Read-only composition of explicitly supplied Smart DNS candidate sources.
//! No default paths, environment lookups, writes, probes or production mount.
use crate::{
    admin_users_http::AdminUsersService,
    presentation::{SmartDnsDraft, SmartDnsNotices, SmartDnsPageSectionsInput, SmartDnsRestricted},
    session_admission::SessionPrincipal,
    smart_dns_delivery_status::read_delivery_status,
    smart_dns_geo_catalog::inspect_geo_catalog,
    smart_dns_page_http::{PreparedSmartDnsPage, SmartDnsPageLoadError, SmartDnsPageService},
    smart_dns_policy_reader::{read_smart_dns_policy, PreparedSmartDnsPolicy, TrustedPolicyInputs},
};
use bez_domain::routing_policy::RoutingRule;
use serde_json::{json, Value};
use std::{future::Future, path::PathBuf};

#[derive(Clone)]
pub struct NativeSmartDnsPageFiles {
    policy: PathBuf,
    geo_directory: PathBuf,
    delivery_status: PathBuf,
    delivery_enabled: bool,
}

impl NativeSmartDnsPageFiles {
    pub fn new(
        policy: PathBuf,
        geo_directory: PathBuf,
        delivery_status: PathBuf,
        delivery_enabled: bool,
    ) -> Result<Self, SmartDnsPageLoadError> {
        if ![&policy, &geo_directory, &delivery_status]
            .into_iter()
            .all(|path| path.is_absolute())
        {
            return Err(SmartDnsPageLoadError::Unavailable);
        }
        Ok(Self {
            policy,
            geo_directory,
            delivery_status,
            delivery_enabled,
        })
    }
}

/// Trusted policy configuration is always passed deliberately by the caller.
#[derive(Clone)]
pub struct NativeSmartDnsPolicyInputs {
    pub default_rules: Vec<RoutingRule>,
    pub protected_proxy_suffixes: Vec<String>,
    pub openai_lan_suffixes: Vec<String>,
    pub openai_lan_domains: Vec<String>,
    pub control_direct_cidrs: Vec<String>,
}

/// Empty catalog and target lists are allowed only as genuine supplied data.
pub struct NativeSmartDnsDraft {
    pub catalog: Value,
    pub targets: Value,
}

pub struct NativeSmartDnsRestricted {
    pub view: Value,
    pub status_error: Option<String>,
    pub now_ms: i64,
    pub generated_ms: Option<i64>,
}

/// Remaining inputs are owned by the caller's authorized loader, not defaults.
pub struct NativeSmartDnsPageContext {
    pub observed_at: String,
    pub control_direct_cidrs: Option<Vec<String>>,
    pub draft: NativeSmartDnsDraft,
    pub smart_edge: Value,
    pub restricted: NativeSmartDnsRestricted,
    pub check: Option<Value>,
    pub route_error: Option<String>,
    pub edge_message: Option<String>,
    pub edge_error: Option<String>,
}

/// The parser sees untrusted query text after trusted admission but before file
/// reads, and the prepared loader receives the same normalized policy snapshot.
pub trait NativeSmartDnsContextPort: Clone + Send + Sync + 'static {
    type Query: Send;
    fn validate_query(&self, query: Option<&str>) -> Result<Self::Query, SmartDnsPageLoadError>;
    fn prepare_context(
        &self,
        query: Self::Query,
        policy: &PreparedSmartDnsPolicy<'_>,
    ) -> impl Future<Output = Result<NativeSmartDnsPageContext, SmartDnsPageLoadError>> + Send;
}

#[derive(Clone)]
pub struct NativeSmartDnsPageRead<A, S> {
    auth: A,
    supplied: S,
    files: NativeSmartDnsPageFiles,
    policy: NativeSmartDnsPolicyInputs,
}

impl<A, S> NativeSmartDnsPageRead<A, S> {
    pub fn new(
        auth: A,
        supplied: S,
        files: NativeSmartDnsPageFiles,
        policy: NativeSmartDnsPolicyInputs,
    ) -> Self {
        Self {
            auth,
            supplied,
            files,
            policy,
        }
    }
}

impl<A: AdminUsersService, S: NativeSmartDnsContextPort> AdminUsersService
    for NativeSmartDnsPageRead<A, S>
{
    async fn eligible_session(&self, cookie: &str) -> Result<Option<SessionPrincipal>, ()> {
        self.auth.eligible_session(cookie).await
    }
    async fn list_users(&self) -> Result<Vec<Value>, ()> {
        self.auth.list_users().await
    }
}

pub struct NativePreparedSmartDnsPage {
    revision: String,
    rules_editor: Value,
    delivery: Value,
    geo_catalog: Value,
    context: NativeSmartDnsPageContext,
}

impl PreparedSmartDnsPage for NativePreparedSmartDnsPage {
    fn sections(&self) -> SmartDnsPageSectionsInput<'_> {
        let context = &self.context;
        SmartDnsPageSectionsInput {
            draft: SmartDnsDraft::Loaded {
                catalog: &context.draft.catalog,
                targets: &context.draft.targets,
            },
            delivery: Some(&self.delivery),
            check: context.check.as_ref(),
            revision: Some(&self.revision),
            restricted: SmartDnsRestricted {
                view: Some(&context.restricted.view),
                status_error: context.restricted.status_error.as_deref(),
                now_ms: context.restricted.now_ms,
                generated_ms: context.restricted.generated_ms,
            },
            smart_edge: Some(&context.smart_edge),
            rules_editor: Some(&self.rules_editor),
            geo_catalog: Some(&self.geo_catalog),
            notices: SmartDnsNotices {
                route_error: context.route_error.as_deref(),
                edge_message: context.edge_message.as_deref(),
                edge_error: context.edge_error.as_deref(),
            },
        }
    }
}

fn context_is_present(context: &NativeSmartDnsPageContext) -> bool {
    !context.observed_at.is_empty()
        && context.draft.catalog.is_object()
        && context.draft.targets.is_array()
        && context.smart_edge.is_object()
        && context.restricted.view["catalog"].is_object()
        && context
            .restricted
            .view
            .get("status")
            .is_some_and(|status| status.is_null() || status.is_object())
}

fn refs(values: &[String]) -> Vec<&str> {
    values.iter().map(String::as_str).collect()
}

impl<A: AdminUsersService, S: NativeSmartDnsContextPort> SmartDnsPageService
    for NativeSmartDnsPageRead<A, S>
{
    type Prepared = NativePreparedSmartDnsPage;

    async fn load_smart_dns_page(
        &self,
        query: Option<&str>,
    ) -> Result<Self::Prepared, SmartDnsPageLoadError> {
        use SmartDnsPageLoadError::Unavailable;
        let query = self.supplied.validate_query(query)?;
        let protected = refs(&self.policy.protected_proxy_suffixes);
        let openai_suffixes = refs(&self.policy.openai_lan_suffixes);
        let openai_domains = refs(&self.policy.openai_lan_domains);
        let observed = read_smart_dns_policy(
            &self.files.policy,
            TrustedPolicyInputs {
                default_rules: &self.policy.default_rules,
                protected_proxy_suffixes: &protected,
                openai_lan_suffixes: &openai_suffixes,
                openai_lan_domains: &openai_domains,
            },
        )
        .await
        .map_err(|_| Unavailable)?;
        let policy = observed
            .prepare_canonical_revision()
            .map_err(|_| Unavailable)?;
        let context = self.supplied.prepare_context(query, &policy).await?;
        if !context_is_present(&context) {
            return Err(Unavailable);
        }
        let revision = policy.revision();
        let rule_texts = policy
            .rules()
            .iter()
            .map(|rule| rule.text.as_str())
            .collect::<Vec<_>>();
        let geo = inspect_geo_catalog(&self.files.geo_directory, &rule_texts, &context.observed_at)
            .await
            .map_err(|_| Unavailable)?;
        let delivery = read_delivery_status(
            &self.files.delivery_status,
            revision,
            self.files.delivery_enabled,
            &context.observed_at,
        )
        .await
        .map_err(|_| Unavailable)?;
        let rules_editor = json!({
            "rules": policy.rules(), "revision":revision,
            "protectedSuffixes":protected,
            "controlCidrs":context.control_direct_cidrs.as_ref().unwrap_or(&self.policy.control_direct_cidrs),
        });
        Ok(NativePreparedSmartDnsPage {
            revision: revision.to_owned(),
            rules_editor,
            delivery,
            geo_catalog: geo.to_json(),
            context,
        })
    }
}

/// Prepared display facts supplied by the caller. Smart Edge must come from an
/// authoritative redacted source; this adapter neither probes it nor infers health.
#[derive(Clone)]
pub struct NativeSmartDnsSavedFacts {
    pub observed_at: String,
    pub now_ms: i64,
    pub approved_legacy_catalog: Option<Value>,
    pub default_pool_ids: Vec<String>,
    pub local_pool_ids: Vec<String>,
    pub vusa_pool_ids: Vec<String>,
    pub draft_targets: Value,
    pub restricted_catalog: Value,
    pub redacted_smart_edge: Value,
}

#[derive(Clone)]
pub struct NativeSmartDnsSavedContext<S> {
    draft: PathBuf,
    restricted_status: PathBuf,
    facts: NativeSmartDnsSavedFacts,
    syntax: S,
}

impl<S> NativeSmartDnsSavedContext<S> {
    pub fn new(
        draft: PathBuf,
        restricted_status: PathBuf,
        facts: NativeSmartDnsSavedFacts,
        syntax: S,
    ) -> Result<Self, SmartDnsPageLoadError> {
        let edge = &facts.redacted_smart_edge;
        if !draft.is_absolute()
            || !restricted_status.is_absolute()
            || facts.observed_at.is_empty()
            || !facts.draft_targets.is_array()
            || !facts.restricted_catalog.is_object()
            || !edge["targets"].is_array()
            || !edge["targetsPath"].is_string()
            || !edge["state"]["activeEdgeId"].is_string()
        {
            return Err(SmartDnsPageLoadError::Unavailable);
        }
        Ok(Self {
            draft,
            restricted_status,
            facts,
            syntax,
        })
    }
}

impl<S> NativeSmartDnsContextPort for NativeSmartDnsSavedContext<S>
where
    S: crate::smart_dns_restricted_status::RestrictedStatusSyntax + Clone + Send + Sync + 'static,
{
    type Query = ();

    fn validate_query(&self, query: Option<&str>) -> Result<Self::Query, SmartDnsPageLoadError> {
        // This saved source cannot produce a current domain verdict.
        match query {
            None | Some("") => Ok(()),
            Some(_) => Err(SmartDnsPageLoadError::InvalidQuery),
        }
    }

    async fn prepare_context(
        &self,
        _: (),
        _policy: &PreparedSmartDnsPolicy<'_>,
    ) -> Result<NativeSmartDnsPageContext, SmartDnsPageLoadError> {
        use crate::service_catalog_draft_reader::{
            read_draft_with_legacy_catalog, LegacyServiceCompilePools,
        };
        use crate::smart_dns_restricted_status::{
            read_restricted_services_status, restricted_status_page_view,
        };

        // Keep the existing synchronous file reader off the async executor.
        let path = self.draft.clone();
        let fallback = self.facts.approved_legacy_catalog.clone();
        let default = self.facts.default_pool_ids.clone();
        let local = self.facts.local_pool_ids.clone();
        let vusa = self.facts.vusa_pool_ids.clone();
        let draft = tokio::task::spawn_blocking(move || {
            read_draft_with_legacy_catalog(
                &path,
                fallback.as_ref(),
                &LegacyServiceCompilePools {
                    default_pool_ids: &refs(&default),
                    local_pool_ids: &refs(&local),
                    vusa_pool_ids: &refs(&vusa),
                },
            )
        })
        .await
        .map_err(|_| SmartDnsPageLoadError::Unavailable)?
        .map_err(|_| SmartDnsPageLoadError::Unavailable)?;
        let observed = read_restricted_services_status(&self.restricted_status, &self.syntax).await;
        let restricted = restricted_status_page_view(
            self.facts.restricted_catalog.clone(),
            observed,
            self.facts.now_ms,
        );
        Ok(NativeSmartDnsPageContext {
            observed_at: self.facts.observed_at.clone(),
            control_direct_cidrs:None,
            draft: NativeSmartDnsDraft {
                catalog: draft.catalog().clone(),
                targets: self.facts.draft_targets.clone(),
            },
            smart_edge: self.facts.redacted_smart_edge.clone(),
            restricted: NativeSmartDnsRestricted {
                view: restricted.view,
                status_error: restricted.status_warning.map(str::to_owned),
                now_ms: restricted.now_ms,
                generated_ms: restricted.generated_ms,
            },
            check: None,
            route_error: None,
            edge_message: None,
            edge_error: None,
        })
    }
}
