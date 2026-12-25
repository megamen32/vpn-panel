use serde_json::{json, Value};
use std::collections::BTreeSet;
const INVENTORY: &str = include_str!("production_route_inventory.json");
const CLIENT_VERSION: &str = "1.4.3";
const CONDITIONAL: &[&str] = &[
    "GET /admin",
    "GET /api/admin/geo-auto/status",
    "GET /admin/smart-dns",
    "GET /admin/xray-policy",
    "GET /admin/endpoints",
    "GET /admin/tests",
    "GET /admin/users/:id",
    "POST /api/admin/login",
    "GET /api/admin/users",
    "POST /api/admin/users",
    "GET /api/admin/smart-dns/delivery",
    "POST /api/admin/xray-policy",
    "GET /api/admin/service-catalog/plan",
    "POST /api/admin/service-catalog",
    "GET /api/admin/smart-dns/check",
    "GET /admin/smart-dns/allowlist",
    "POST /api/admin/smart-dns/allowlist/add",
    "POST /api/admin/smart-dns/allowlist/remove",
    "POST /api/admin/users/:id/smart-dns/generate",
    "POST /api/admin/users/:id/smart-dns/toggle",
    "POST /api/admin/users/:id/routing/toggle",
    "POST /api/admin/users/:id/update",
    "PATCH /api/admin/users/:id",
    "POST /api/admin/users/:id/rotate-token",
    "POST /api/admin/users/:id/endpoint-scope",
    "GET /api/admin/users/:id/links",
    "GET /api/admin/endpoint-health",
    "GET /api/admin/vpn-tests/runs",
    "GET /api/admin/vpn-tests/runs/:runId",
    "GET /api/admin/vpn-tests/endpoints/:endpointId/summary",
    "GET /api/admin/vpn-tests/runs/:runId/artifact",
    "PATCH /api/admin/endpoint-health/targets/:targetId",
    "GET /api/admin/probe/results",
    "POST /api/admin/users/:id/happ/settings",
];
const FIXTURE: &[&str] = &[
    "DELETE /api/admin/users/:id",
    "POST /api/admin/endpoint-health",
    "POST /api/admin/probe/run",
    "GET /api/admin/probe/status",
    "GET /api/admin/probe/logs",
];
/// Static source inventory is not runtime admission. No caller-supplied receipt
/// or config can make this preflight successful until a real qualified owner,
/// version/artifact identity, and installed route acceptance are implemented.
pub fn report(expected: &str) -> Result<Value, &'static str> {
    let v: Value = serde_json::from_str(INVENTORY).map_err(|_| "invalid inventory")?;
    if v["schemaVersion"] != 1 || v["explicitGetIncludesHead"] != true {
        return Err("unsupported inventory");
    }
    let input = v["routes"].as_array().ok_or("missing routes")?;
    let mut keys = BTreeSet::new();
    let mut conditional = BTreeSet::new();
    let mut fixture = BTreeSet::new();
    let mut out = Vec::new();
    let mut public = 0;
    let mut internal = 0;
    let mut admin = 0;
    for r in input {
        let listener = r["listener"].as_str().ok_or("listener")?;
        let method = r["method"].as_str().ok_or("method")?;
        let path = r["path"].as_str().ok_or("path")?;
        let direct = r["directAdmin"].as_bool().ok_or("admin")?;
        if !matches!(method, "GET" | "POST" | "PATCH" | "DELETE" | "PUT")
            || !path.starts_with('/')
            || !keys.insert((listener, method, path))
        {
            return Err("invalid or duplicate route");
        }
        match listener {
            "public" => public += 1,
            "internal-lan" if !direct => internal += 1,
            _ => return Err("invalid listener"),
        }
        if direct {
            admin += 1;
        }
        let pair = format!("{method} {path}");
        let evidence = if direct && CONDITIONAL.contains(&pair.as_str()) {
            conditional.insert(pair);
            "conditional-native-admin"
        } else if direct && FIXTURE.contains(&pair.as_str()) {
            fixture.insert(pair);
            "fixture-only-admin"
        } else {
            "production-unqualified"
        };
        out.push(
            json!({"listener":listener,"method":method,"path":path,"source":r["source"],
            "directAdmin":direct,"evidence":evidence,"productionQualified":false}),
        );
    }
    if (public, internal, admin, conditional.len(), fixture.len())
        != (132, 1, 93, CONDITIONAL.len(), FIXTURE.len())
    {
        return Err("inventory or classified coverage changed");
    }
    let mut blockers = vec![
        "actual-production-route-receipts-missing",
        "secure-owner-handoff-unqualified",
        "legacy-draft-generation-production-fence-unqualified",
        "production-db-and-external-owner-admission-unqualified",
        "public-and-internal-listener-package-parity-unqualified",
        "version-artifact-platform-rollback-receipts-missing",
    ];
    if expected != CLIENT_VERSION {
        blockers.push("client-version-mismatch");
    }
    Ok(
        json!({"ready":false,"expectedClientVersion":expected,"clientVersion":CLIENT_VERSION,
        "publicExplicit":public,"internalExplicit":internal,"directAdminExplicit":admin,
        "conditionalAdmin":conditional.len(),"fixtureOnlyAdmin":fixture.len(),"productionQualified":0,
        "explicitGetIncludesHead":true,"sourceDigests":v["sourceDigests"],"blockers":blockers,"routes":out}),
    )
}
