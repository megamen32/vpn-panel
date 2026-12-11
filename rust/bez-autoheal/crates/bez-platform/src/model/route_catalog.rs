//! Client-visible configured route topology.
//!
//! Declared inventory is useful for preferences and diagnostics. It is not a
//! measured public egress and must never authorize a geographic admission guard.
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteCatalog {
    pub schema: u32,
    pub revision: String,
    pub routes: Vec<CatalogRoute>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CatalogRoute {
    pub id: String,
    pub label: String,
    pub transport: String,
    pub entry: RouteEntry,
    pub declared: DeclaredExit,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RouteEntry {
    pub address: String,
    pub port: u16,
    pub vps_id: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeclaredExit {
    pub exit_vps_id: Option<String>,
    pub exit_country: Option<String>,
    pub expected_exit_ipv4: Vec<String>,
    pub expected_exit_ipv6: Vec<String>,
    pub relay: Option<bool>,
    pub protocol_scope: String,
}

impl RouteCatalog {
    pub fn from_json(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > 1_048_576 {
            return Err("route catalog exceeds the size limit".into());
        }
        let catalog: Self = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
        catalog.validate()?;
        Ok(catalog)
    }

    pub fn validate(&self) -> Result<(), String> {
        use std::collections::BTreeSet;
        use std::net::{Ipv4Addr, Ipv6Addr};
        let identity = |value: &str| {
            !value.is_empty()
                && value.len() <= 96
                && value.as_bytes()[0].is_ascii_alphanumeric()
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        };
        if self.schema != 1 {
            return Err("unsupported route catalog schema".into());
        }
        if self.revision.len() != 64
            || !self
                .revision
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err("invalid route catalog revision".into());
        }
        if self.routes.len() > 1024 {
            return Err("route catalog exceeds the route limit".into());
        }
        let mut identities = BTreeSet::new();
        for route in &self.routes {
            if !identity(&route.id) || !identity(&route.transport) || !identities.insert(&route.id)
            {
                return Err("invalid or duplicate route catalog identity".into());
            }
            if route.label.len() > 512
                || route.entry.port == 0
                || route.entry.address.is_empty()
                || route.entry.address.len() > 253
                || route
                    .entry
                    .address
                    .chars()
                    .any(|ch| ch.is_whitespace() || "/@?#".contains(ch))
            {
                return Err("invalid route catalog entry".into());
            }
            for vps in [&route.entry.vps_id, &route.declared.exit_vps_id]
                .into_iter()
                .flatten()
            {
                if !identity(vps) {
                    return Err("invalid route catalog VPS identity".into());
                }
            }
            if route.declared.exit_country.as_ref().is_some_and(|country| {
                country.len() != 2 || !country.bytes().all(|byte| byte.is_ascii_uppercase())
            }) {
                return Err("invalid route catalog country".into());
            }
            if route.declared.protocol_scope != "tcp-primary" {
                return Err("unsupported route catalog protocol scope".into());
            }
            if route.declared.expected_exit_ipv4.len() > 32
                || route.declared.expected_exit_ipv6.len() > 32
                || route
                    .declared
                    .expected_exit_ipv4
                    .iter()
                    .any(|ip| ip.parse::<Ipv4Addr>().is_err())
                || route
                    .declared
                    .expected_exit_ipv6
                    .iter()
                    .any(|ip| ip.parse::<Ipv6Addr>().is_err())
            {
                return Err("invalid route catalog address family".into());
            }
        }
        if self.content_revision()? != self.revision {
            return Err("route catalog revision does not match its content".into());
        }
        Ok(())
    }

    pub fn content_revision(&self) -> Result<String, String> {
        #[derive(Serialize)]
        struct Content<'a> {
            schema: u32,
            routes: &'a [CatalogRoute],
        }
        let bytes = serde_json::to_vec(&Content {
            schema: self.schema,
            routes: &self.routes,
        })
        .map_err(|error| error.to_string())?;
        Ok(crate::runtime_update::hash_bytes(&bytes))
    }

    pub fn validate_binding(&self, revision: &str) -> Result<(), String> {
        self.validate()?;
        if self.revision != revision {
            return Err("route catalog does not match the fetched configuration".into());
        }
        Ok(())
    }

    pub fn route(&self, id: &str) -> Option<&CatalogRoute> {
        self.routes.iter().find(|route| route.id == id)
    }

    /// An exact metadata lookup. A present catalog never falls back to tag guesses.
    pub fn declared_country(&self, id: &str) -> Option<&str> {
        self.route(id)?.declared.exit_country.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture() -> RouteCatalog {
        let mut catalog: RouteCatalog = serde_json::from_value(json!({
            "schema": 1,
            "revision": "",
            "routes": [{
                "id": "renamed-route",
                "label": "German exit",
                "transport": "hysteria2",
                "entry": {"address":"192.0.2.21","port":24444,"vpsId":"finland"},
                "declared": {
                    "exitVpsId":"vpn2","exitCountry":"DE",
                    "expectedExitIpv4":["198.51.100.22"],"expectedExitIpv6":[],
                    "relay":true,"protocolScope":"tcp-primary"
                }
            }]
        }))
        .unwrap();
        catalog.revision = catalog.content_revision().unwrap();
        catalog
    }

    fn assert_invalid(mut catalog: RouteCatalog) {
        catalog.revision = catalog.content_revision().unwrap();
        assert!(catalog.validate().is_err());
    }

    #[test]
    fn catalog_round_trip_and_exact_lookup_keep_inventory_separate_from_observations() {
        let catalog = fixture();
        // Golden digest emitted by the TypeScript server catalog builder.
        // Shared contract: tests/bez-route-catalog-golden.test.ts.
        assert_eq!(
            catalog.revision,
            "a6b6cec1b63e0ff0f79bfb2807679cba2dd04c16bbc4ffdf2454972c3585062f"
        );
        let decoded = RouteCatalog::from_json(&serde_json::to_vec(&catalog).unwrap()).unwrap();
        assert_eq!(decoded, catalog);
        assert_eq!(decoded.declared_country("renamed-route"), Some("DE"));
        assert_eq!(decoded.declared_country("renamed-route-more"), None);
        assert_eq!(decoded.declared_country("us-hysteria2"), None);
        let wire = serde_json::to_value(&decoded).unwrap();
        assert_eq!(wire["routes"][0]["entry"]["vpsId"], "finland");
        assert!(wire["routes"][0].get("observed").is_none());
        assert_eq!(
            wire["routes"][0]["declared"]["protocolScope"],
            "tcp-primary"
        );
    }

    #[test]
    fn unknown_country_stays_unknown_even_for_a_familiar_route_name() {
        let mut catalog = fixture();
        catalog.routes[0].id = "us-hysteria2".into();
        catalog.routes[0].declared.exit_country = None;
        catalog.routes[0].declared.exit_vps_id = None;
        catalog.routes[0].declared.expected_exit_ipv4.clear();
        catalog.revision = catalog.content_revision().unwrap();
        assert!(catalog.validate().is_ok());
        assert_eq!(catalog.declared_country("us-hysteria2"), None);
    }

    #[test]
    fn malformed_catalogs_cannot_supply_a_country_or_stale_route_binding() {
        let mut wrong_schema = fixture();
        wrong_schema.schema = 2;
        assert_invalid(wrong_schema);
        let mut duplicate = fixture();
        duplicate.routes.push(duplicate.routes[0].clone());
        assert_invalid(duplicate);
        let mut bad_country = fixture();
        bad_country.routes[0].declared.exit_country = Some("de".into());
        assert_invalid(bad_country);
        let mut bad_family = fixture();
        bad_family.routes[0].declared.expected_exit_ipv4 = vec!["2001:db8::1".into()];
        assert_invalid(bad_family);
        let mut bad_scope = fixture();
        bad_scope.routes[0].declared.protocol_scope = "all-traffic".into();
        assert_invalid(bad_scope);
        let mut unsafe_address = fixture();
        unsafe_address.routes[0].entry.address = "user:secret@example.com".into();
        assert_invalid(unsafe_address);
    }

    #[test]
    fn revision_validates_content_and_configuration_binding() {
        let catalog = fixture();
        assert!(catalog.validate_binding(&catalog.revision).is_ok());
        assert!(catalog.validate_binding(&"a".repeat(64)).is_err());
        let mut changed = catalog;
        changed.routes[0].entry.port = 443;
        assert!(changed.validate().is_err());
    }

    #[test]
    fn catalog_rejects_unknown_fields_instead_of_accepting_an_observed_claim() {
        let mut wire = serde_json::to_value(fixture()).unwrap();
        wire["routes"][0]["observed"] = json!({"exitCountry":"US"});
        assert!(RouteCatalog::from_json(&serde_json::to_vec(&wire).unwrap()).is_err());
    }
}
