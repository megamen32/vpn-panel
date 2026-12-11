# Private infrastructure configuration

The Rust client reads the same version 1 JSON document as the panel. The public
source and binary contain only `config/infrastructure.example.json`. Credentials
such as `clientId` are not deserialized into the Rust endpoint metadata model.

## Selecting a configuration

Set `VPN_PANEL_INFRA_CONFIG` to an operator-owned file. On Unix its mode must
deny access to group and other users, for example `0600`. An explicit missing,
unreadable, malformed, oversized, or insecure file is an error. It never falls
back to the example.

Without that environment variable, a repository checkout looks for
`private/infrastructure.json`. Outside a checkout the client looks for
`/etc/vpn-panel/infrastructure.json`. When the default private file is absent,
the compiled public example is used.

The private directory is excluded from public publication. Keep the example
synthetic; do not copy production values into it.

## Shared inputs

- `vpsRegistry` supplies endpoint IDs, aliases, hostnames, addresses, transport
  ports, and relay references. Legacy IDs keep their serialized form; arbitrary
  additional IDs are supported. Duplicate IDs, dangling relays, cycles, and
  invalid endpoint fields are rejected.
- `app` supplies the fixed client login and optional Happ provider default.
- `catalog` supplies endpoint order and retired endpoint IDs. An explicit
  secure configuration takes precedence over an infrastructure default.
- `routing.directDomains` and `routing.directSuffixes` add private control-plane
  direct rules to the Smart DNS policy.
- `routing.protectedControlDomains` protects operator control domains and their
  parent zones from Tailscale Smart DNS takeover.
- `routing.controlDirectCidrs` adds explicit control-plane direct routes; absence
  means no private control-IP exception.
- `routing.homeNetwork` supplies `probeAddress`, `cidr`, and `gateway` for home
  network diagnostics. No home subnet is guessed when it is absent.
- `routing.tailscaleGateway` supplies the initial Tailscale Smart gateway when
  no persisted client configuration exists. Existing selected client settings
  continue to take precedence.

## API boundaries

`model::infrastructure::InfrastructureConfig::from_json` is pure. Its
`endpoint_registry` and `canonical_endpoint_id` methods operate on the supplied
catalog. `model::endpoints::endpoint_registry()` returns the public example
catalog and performs no filesystem access.

Use `adapters::infrastructure::load_infrastructure` at an I/O boundary.
`SecureConfig::from_json_with_infrastructure` applies a selected deployment's
catalog and provider default without putting credentials in endpoint metadata.
The native Smart Route command and Tailscale Smart lifecycle load the selected
infrastructure through this adapter.

A harmless readback can be performed with a synthetic or operator-owned config:

```sh
VPN_PANEL_INFRA_CONFIG=/etc/vpn-panel/infrastructure.json \
  bez smart-route control.example.org
```

This command prints the route plan; it does not change networking.
