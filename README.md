# VPN Panel / Bez

## Road to BezVPN 1.6.0

We plan to move to public-first development one component at a time.
Today this repository is a sanitized mirror. Keep sending pull requests here.
As each component moves, its changes will land here first. We plan to run CI
on every public push and build releases from verified public commits.
Deployment settings, credentials and operator infrastructure will stay private.

VPN Panel combines a web control panel, configurable VPN endpoint catalogs,
subscriptions, connection diagnostics, Smart DNS policy and native client
components. Bez is the Rust client/runtime workspace used by the desktop and
networking tools.

## Product components

- **Panel and subscriptions:** TypeScript / Fastify, PostgreSQL, client profiles,
  endpoint health, routing policy and subscription formats.
- **Native runtime:** a Rust workspace for network policy, DNS, Tailscale, native
  commands, desktop integration and platform adapters.
- **Smart edge:** reusable Home Assistant add-on, routing and DNS components,
  deployment templates and operator diagnostics.
- **Configuration:** a versioned infrastructure document, a separate credential
  document and environment overrides. Every deployment template in this public
  repository contains synthetic example values.

## Local development

Use Node.js 22 or later. A PostgreSQL database and a private credential document
are needed when running the panel. Unit tests use local fixtures.

    npm ci
    npm test
    npm run build

Linux fixture tests use PowerShell. Set BEZ_PWSH if it is not installed at
/usr/bin/pwsh. The Rust workspace is in rust/bez-autoheal; its CI file pins the
supported toolchain and runs formatting, clippy and tests.

## Configure an installation

Start with config/infrastructure.example.json and edit a copy outside the
repository. It defines the application URL, endpoint inventory, ordering,
relay topology, network-map labels and private control-domain policy.

    chmod 600 /path/to/infrastructure.json
    export VPN_PANEL_INFRA_CONFIG=/path/to/infrastructure.json
    export VPN_PANEL_SECURE_CONFIG=/path/to/secure.json
    export DATABASE_URL=postgresql://localhost/vpn_panel
    npm run migrate
    npm start

Provide real database credentials through your environment or secret manager.
The sample addresses are reserved documentation addresses and are not usable
VPN servers. There are no bundled production keys, subscriptions or operator
accounts. See [configuration](docs/configuration.md) for the separation between
topology, credentials and runtime environment.

The public sample is sufficient for tests and development. Production
configuration is validated; an explicitly selected missing, malformed or
insecure file is rejected instead of silently selecting a different inventory.

## Continuous integration

CI runs in this public repository on standard GitHub-hosted runners. It checks
Node/TypeScript, Rust and the Home Assistant image without any private checkout,
production credentials or access to an operator network. Container publication
is a separate explicit release action.

Submit changes through a pull request. For mirrored components, maintainers integrate changes
into the source repository and regenerate this public mirror. Never add real deployment inventories,
private keys, database dumps, subscription URLs, access tokens or operational
logs to a contribution. The source is licensed under [MIT](LICENSE).
