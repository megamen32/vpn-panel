`panel-parity.test.ts` runs the Rust server with `subscription-pg-sqlx` and a disposable PostgreSQL cluster. Set `BEZ_PANEL_BINARY` to the built executable. The same run exercises the catalog form with a synthetic admin session.

`panel-http.json` holds the normalized responses in `questions` order. Inspect one with `jq '.[3]' tests/fixtures/panel-http.json`. The initial capture used only the synthetic accounts and nodes on e98a5657. Two explicit expectations replace environmental or obsolete behavior:

- Xray embeds the single fixture domain from `ru-domains.json`.
- The Happ catch-all selects `bez-all` without a conflicting direct outbound.

It stays uncompressed: names of an installation inside an archive escape the check that guards publication.

Review policy, routing and client group changes against individual responses before updating expectations. Never record a live subscription.

Remaining TypeScript dependencies for cleanup: `smart-dns-policy` supplies `DEFAULT_SMART_DNS_POLICY`, `migrations` runs `runMigrations` and `syncCatalogFromSecureConfig`, `secure-config` runs `loadSecureConfig`, and `service-catalog` supplies only the `ServiceCatalog` type. None computes expected responses.
