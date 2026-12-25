//! Pure compiler and non-mutating activation preview for the service catalog.
//! The caller owns persistence and the canonical schema validation; this core
//! checks the admitted routing inputs independently before returning a plan.
pub mod active_projection;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
pub struct PlanRequest {
    catalog: Catalog,
    environment: Environment,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Catalog {
    schema_version: u8,
    updated_at: String,
    services: Vec<Service>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Environment {
    targets: Vec<Target>,
    active_public_dns_edge_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Target {
    id: String,
    #[serde(default)]
    public_dns_edge: bool,
    #[serde(default)]
    lan_egress: bool,
    lan_balancer_tag: Option<String>,
    dedicated_public_dns_profile: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Service {
    id: String,
    #[serde(default, deserialize_with = "present_boolean")]
    enabled: Option<bool>,
    domains: Vec<Domain>,
    work_in: WorkIn,
    route_to: Route,
}

fn present_boolean<'de, D: Deserializer<'de>>(input: D) -> Result<Option<bool>, D::Error> {
    bool::deserialize(input).map(Some)
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum WorkIn {
    LanOnly,
    External,
    Both,
}

impl WorkIn {
    fn scopes(&self) -> &'static [Scope] {
        match self {
            Self::LanOnly => &[Scope::Lan],
            Self::External => &[Scope::External],
            Self::Both => &[Scope::Lan, Scope::External],
        }
    }
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "lowercase")]
enum Scope {
    Lan,
    External,
}

impl Scope {
    fn name(self) -> &'static str {
        match self {
            Self::Lan => "lan",
            Self::External => "external",
        }
    }
}

#[derive(Deserialize)]
struct Domain {
    #[serde(rename = "match")]
    kind: DomainMatch,
    value: String,
}

#[derive(Clone, Copy, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "lowercase")]
enum DomainMatch {
    Exact,
    Suffix,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum Route {
    Direct,
    VpsPool {
        #[serde(rename = "allowedVpsIds")]
        allowed_vps_ids: Vec<String>,
        #[serde(rename = "onNoHealthyTarget")]
        on_no_healthy_target: Fallback,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Fallback {
    Servfail,
    Direct,
}

#[derive(Clone, Copy)]
enum Deferral {
    MultiVps,
    InactiveEdge,
    ExternalPool,
    DirectFallback,
    LanExact,
}

impl Deferral {
    fn code(self) -> &'static str {
        match self {
            Self::MultiVps => "multi-vps-selector-unavailable",
            Self::InactiveEdge => "public-target-not-active",
            Self::ExternalPool => "external-only-pool-unavailable",
            Self::DirectFallback => "direct-fallback-unavailable",
            Self::LanExact => "lan-exact-proxy-unrepresentable",
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Self::MultiVps => "multi-VPS selection is unavailable",
            Self::InactiveEdge => "its public target is not the active DNS edge",
            Self::ExternalPool => "external-only pool activation is unavailable",
            Self::DirectFallback => "direct fallback activation is unavailable",
            Self::LanExact => "OpenWrt dnsmasq local/address rules also match subdomains; exact LAN proxy matching is not representable",
        }
    }
}

type Targets<'a> = BTreeMap<&'a str, &'a Target>;

struct Pending<'a> {
    service: &'a Service,
    scope: Scope,
    domain: &'a Domain,
}

struct Resolved<'a> {
    pending: Pending<'a>,
    route: Value,
    binding: Result<Value, Deferral>,
}

fn normalized_domain(domain: &str) -> bool {
    domain.len() <= 253
        && domain.contains('.')
        && domain.split('.').all(|label| {
            let bytes = label.as_bytes();
            let alnum = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
            !bytes.is_empty()
                && bytes.len() <= 63
                && bytes.first().is_some_and(alnum)
                && bytes.last().is_some_and(alnum)
                && bytes.iter().all(|byte| alnum(byte) || *byte == b'-')
        })
}

mod draft;
pub use draft::{
    admit_service_catalog_draft, lower_legacy_service_catalog, plan_draft_save_revision,
    DraftAdmissionError, DraftSaveRevisionDecision, LegacyServiceCompilePools,
};

fn validate_catalog_header(catalog: &Catalog) -> Result<(), &'static str> {
    if catalog.schema_version != 2 || catalog.updated_at.trim().is_empty() {
        return Err("unsupported service catalog schema or missing revision");
    }
    Ok(())
}

#[derive(Default)]
struct CatalogShapes<'a> {
    ids: BTreeSet<&'a String>,
    domains: BTreeSet<(DomainMatch, &'a String)>,
}

impl<'a> CatalogShapes<'a> {
    fn validate_service(&mut self, service: &'a Service) -> Result<(), &'static str> {
        if !service.id.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        }) || !self.ids.insert(&service.id)
            || service.domains.is_empty()
        {
            return Err("invalid or duplicate service definition");
        }
        for domain in &service.domains {
            if !normalized_domain(&domain.value)
                || !self.domains.insert((domain.kind, &domain.value))
            {
                return Err("invalid or conflicting service domain");
            }
        }
        if let Route::VpsPool {
            allowed_vps_ids, ..
        } = &service.route_to
        {
            let unique = allowed_vps_ids.iter().collect::<BTreeSet<_>>();
            if allowed_vps_ids.is_empty()
                || unique.len() != allowed_vps_ids.len()
                || unique.iter().any(|id| id.trim().is_empty())
            {
                return Err("service VPS pool must be non-empty and contain unique IDs");
            }
        }
        Ok(())
    }
}

fn validate_routing(catalog: &Catalog, targets: &Targets<'_>) -> Result<(), &'static str> {
    validate_catalog_header(catalog)?;
    let mut shapes = CatalogShapes::default();
    for service in &catalog.services {
        shapes.validate_service(service)?;
        let scopes = service.work_in.scopes();
        let Route::VpsPool {
            allowed_vps_ids, ..
        } = &service.route_to
        else {
            continue;
        };
        for id in allowed_vps_ids {
            let target = targets
                .get(id.as_str())
                .ok_or("service references unknown VPS")?;
            if scopes.contains(&Scope::External) && !target.public_dns_edge {
                return Err("service VPS does not support public DNS");
            }
            if scopes.contains(&Scope::Lan)
                && (!target.lan_egress
                    || target.lan_balancer_tag.as_deref().is_none_or(str::is_empty))
            {
                return Err("service VPS does not support LAN egress");
            }
        }
    }
    Ok(())
}

fn lexical_compare(left: &str, right: &str) -> Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

fn compare_rules(left: &Pending<'_>, right: &Pending<'_>) -> Ordering {
    left.scope
        .cmp(&right.scope)
        .then_with(|| left.domain.kind.cmp(&right.domain.kind))
        .then_with(|| match left.domain.kind {
            DomainMatch::Exact => Ordering::Equal,
            DomainMatch::Suffix => right.domain.value.len().cmp(&left.domain.value.len()),
        })
        .then_with(|| lexical_compare(&left.domain.value, &right.domain.value))
        .then_with(|| lexical_compare(&left.service.id, &right.service.id))
}

fn compile_route(route: &Route) -> Value {
    match route {
        Route::Direct => json!({ "kind": "direct" }),
        Route::VpsPool {
            allowed_vps_ids,
            on_no_healthy_target,
        } => {
            let mut ids = allowed_vps_ids.iter().collect::<Vec<_>>();
            ids.sort_by(|left, right| lexical_compare(left, right));
            json!({
                "kind": "vps-pool",
                "allowedVpsIds": ids,
                "selection": "fastest-healthy",
                "onNoHealthyTarget": on_no_healthy_target,
            })
        }
    }
}

fn resolve_binding(
    pending: &Pending<'_>,
    targets: &Targets<'_>,
    active: Option<&str>,
) -> Result<Value, Deferral> {
    let Route::VpsPool {
        allowed_vps_ids,
        on_no_healthy_target,
    } = &pending.service.route_to
    else {
        return Ok(json!({ "kind": "direct" }));
    };
    if matches!(pending.service.work_in, WorkIn::External) {
        return Err(Deferral::ExternalPool);
    }
    if matches!(on_no_healthy_target, Fallback::Direct) {
        return Err(Deferral::DirectFallback);
    }
    if allowed_vps_ids.len() > 1 {
        return Err(Deferral::MultiVps);
    }
    if pending.scope == Scope::Lan && pending.domain.kind == DomainMatch::Exact {
        return Err(Deferral::LanExact);
    }
    let target_id = allowed_vps_ids[0].as_str();
    // validate_routing guarantees the singleton target and LAN tag exist.
    let target = targets[target_id];
    if pending.scope == Scope::Lan {
        return Ok(
            json!({ "kind": "lan-balancer", "targetId": target_id, "balancerTag": target.lan_balancer_tag }),
        );
    }
    if Some(target_id) == active {
        return Ok(json!({ "kind": "public-active-edge", "targetId": target_id }));
    }
    if matches!(pending.service.work_in, WorkIn::Both)
        && target.dedicated_public_dns_profile.as_deref() == Some("vusa")
    {
        return Ok(
            json!({ "kind": "public-edge-profile", "targetId": target_id, "profileId": "vusa" }),
        );
    }
    Err(Deferral::InactiveEdge)
}

fn rule_value(rule: &Resolved<'_>) -> Value {
    let pending = &rule.pending;
    let activation = match &rule.binding {
        Ok(binding) => json!({ "state": "ready", "binding": binding }),
        Err(code) => json!({ "state": "deferred", "code": code.code() }),
    };
    json!({
        "serviceId": pending.service.id,
        "scope": pending.scope,
        "match": pending.domain.kind,
        "domain": pending.domain.value,
        "route": rule.route,
        "activation": activation,
    })
}

fn diagnostic(rule: &Resolved<'_>, full: bool) -> Option<Value> {
    let code = rule.binding.as_ref().err()?;
    let pending = &rule.pending;
    let service_id = &pending.service.id;
    let domain = &pending.domain.value;
    let scope = pending.scope.name();
    if !full {
        return Some(
            json!({ "code": code.code(), "serviceId": service_id, "scope": scope, "domain": domain }),
        );
    }
    let message = if matches!(code, Deferral::LanExact) {
        format!(
            "{service_id} lan exact proxy rule for {domain} is deferred because {}",
            code.reason()
        )
    } else {
        format!(
            "{service_id} {scope} rule for {domain} is deferred because {}",
            code.reason()
        )
    };
    Some(json!({
        "severity": "deferred", "code": code.code(), "serviceId": service_id,
        "scope": scope, "domain": domain, "message": message,
    }))
}

pub fn plan(request: &PlanRequest) -> Result<Value, &'static str> {
    let catalog = &request.catalog;
    let active = request.environment.active_public_dns_edge_id.as_deref();
    let targets = request
        .environment
        .targets
        .iter()
        .map(|target| (target.id.as_str(), target))
        .collect();
    validate_routing(catalog, &targets)?;
    let mut pending = catalog
        .services
        .iter()
        .filter(|service| service.enabled != Some(false))
        .flat_map(|service| {
            service.work_in.scopes().iter().flat_map(move |&scope| {
                service.domains.iter().map(move |domain| Pending {
                    service,
                    scope,
                    domain,
                })
            })
        })
        .collect::<Vec<_>>();
    pending.sort_by(compare_rules);
    let rules = pending
        .into_iter()
        .map(|pending| Resolved {
            route: compile_route(&pending.service.route_to),
            binding: resolve_binding(&pending, &targets, active),
            pending,
        })
        .collect::<Vec<_>>();
    let diagnostics = rules
        .iter()
        .filter_map(|rule| diagnostic(rule, true))
        .collect::<Vec<_>>();
    let ready = diagnostics.is_empty();
    let route_count = if ready {
        rules
            .iter()
            .map(|rule| (rule.pending.domain.kind, &rule.pending.domain.value))
            .collect::<BTreeSet<_>>()
            .len()
    } else {
        0
    };
    Ok(json!({
        "compiled": {
            "schemaVersion": 1, "sourceCatalogUpdatedAt": catalog.updated_at, "activePublicDnsEdgeId": active,
            "rules": rules.iter().map(rule_value).collect::<Vec<_>>(), "diagnostics": diagnostics, "activationReady": ready,
        },
        "activationPlan": {
            "schemaVersion": 1, "draftRevision": catalog.updated_at, "activePublicDnsEdgeId": active,
            "status": if ready { "ready" } else { "blocked" }, "routeCount": route_count,
            "diagnostics": rules.iter().filter_map(|rule| diagnostic(rule, false)).collect::<Vec<_>>(),
        }
    }))
}
