# Infrastructure configuration

The product source, tests, and build workflows can be public. An operator's hosts, addresses, client identities, bootstrap DNS map, deployment roles, and personal display overrides belong in a separate JSON file.

## Select a configuration

Set `VPN_PANEL_INFRA_CONFIG` to the path of a version 1 infrastructure file. If unset, the TypeScript service uses `private/infrastructure.json` beside the project, when present, then the bundled `config/infrastructure.example.json`. The example contains demonstration addresses and is not a production deployment.

Keep a private file owner-readable only:

```sh
cp config/infrastructure.example.json /your/private/location/infrastructure.json
chmod 600 /your/private/location/infrastructure.json
export VPN_PANEL_INFRA_CONFIG=/your/private/location/infrastructure.json
```

Edit the file before starting the service. Missing files, invalid JSON, duplicate VPS identities, unknown relay references, unsupported schema versions, and loose permissions on a private configuration fail startup. Errors name the file without printing its contents. Restart consumers after configuration changes.

Git stores regular files as 0644. After checking out a private configuration, apply `chmod 600` before starting a service. Never include private configuration or plaintext replacement rules in a public export.

## Build the deployment files

`deploy/`, `infra/`, `scripts/` and `src/` carry documentation addresses such as `10.77.0.10` and `vpn2.example.com`. A second private file says what they are in the real installation:

```json
{"version": 1, "values": {"10.77.0.10": "172.20.0.1", "example.com": "your-domain.test"}}
```

`scripts/render-operator.py` writes a separate tree with the real values, and deployment runs from that tree:

```sh
scripts/render-operator.py --values /your/private/location/operator-values.json \
  --overlay /your/private/location/files --output /srv/vpn-release
```

One entry covers the plain value, its escaped forms in regular expressions and its form with dashes. `--overlay` is optional and lays installation-only files, such as the list of servers, over the tree with their permissions. Files under `private/` are never copied from the checkout. Keep both private. In these folders use `example.org` when a script really means the public example site, because `example.com` stands for the operator's domain.

## Legacy server-100 SmartDNS rollback

`deploy-smartdns-unified.sh` reads `private/smartdns-static-a.json` from the
rendered tree. Put the file at `private/smartdns-static-a.json` **relative to
the directory passed to `--overlay`**, or set `VPN_PANEL_SMARTDNS_STATIC_A`
to an explicit path. The file replaces both `staticA` and `staticAExclude`
in full; the source configuration's `staticASuffix` is preserved. Only
`--dry-run` can fall back to `config/smartdns-static-a.example.json`.

## Fields

| Field | Purpose |
| --- | --- |
| `version` | Schema version, currently 1. |
| `app` | Public base URL, fixed bootstrap account name, optional Happ provider identity. |
| `catalog` | Product, mobile, diagnostic, fallback, subscription, and retirement lists. |
| `vpsRegistry` | VPS identities, aliases, countries, transport addresses, relay relationships, and deployment metadata. |
| `macosIpByHost` | Operator-controlled bootstrap DNS map for macOS clients. |
| `smartEdgePresets` | Explicit edge targets, local listeners, SNI routes, and capabilities. |
| `regionalRelays` | Public address and names of the regional relays. |
| `networkMap` | LAN/router/resolver addresses, the standby edge (`standbyEdgeAddress`), the computer whose measurements count as local (`testHostAddress`), local services, labels, and explanatory paths. |
| `announceNameOverrides` | Optional personal display names. An empty object uses ordinary account display names. |
| `routing` | Independent policy lists for native routing, protected control domains and CIDRs, subscription bootstrap exceptions, private DNS suffixes, and optional Tailscale/home-network settings. |

The full runnable shape is in `config/infrastructure.example.json`. Arrays replace complete lists; they are not silently merged with an operator-specific built-in catalog. Existing stable role identifiers remain supported, and the TypeScript VPS registry accepts additional configured identities.

The protected `secure.json` selected by `VPN_PANEL_SECURE_CONFIG` continues to hold runtime keys, tokens, and VPS credentials. `DATABASE_URL` and other existing environment variables retain their precedence. Production credentials are never needed by public builds.

The Rust model accepts the same versioned JSON through its infrastructure adapter. Its pure parsing API does not read files or environment variables; consumers choose a protected configuration at their adapter boundary.

`routing.controlDirectCidrs` is the protected direct-route list shared by generated subscriptions, the macOS policy API, installer, route exclusions, and routing editor. An empty or omitted list creates no control-address rule. Multiple CIDRs stay in one ordered bypass rule; the editor displays and searches each address. `routing.additionalPrivilegeDirectCidrs` is an optional macOS helper allowlist extension and does not add subscription bypass rules. `routing.privateDnsSuffixes` identifies operator-only DNS suffixes for the SmartDNS configuration.

`catalog.additionalDeclaredExits` lists external TCP exits as `{id, countryCode, publicIp}` without treating them as managed VPS instances or claiming a UDP exit. Its public default is empty. `app.bootstrapFallbackIp` and `app.bootstrapFallbackHosts` optionally allow a direct-IP retry for an operator-controlled panel hostname; the public example leaves this disabled. The installer uses `app.fixedClientLogin` for its initial profile and `routing.homeNetwork` for physical-LAN detection. An absent home-network configuration never guesses that a client is on the operator LAN.
