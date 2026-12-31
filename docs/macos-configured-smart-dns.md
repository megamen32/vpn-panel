# Explicit desktop routing configuration

Save `routing-profile.json` in the BezVPN desktop state directory
(`~/Library/Application Support/BezVPN` by default), for example:

```json
{"profile":"standalone","policy":"smart","dns_integration":"dns_tun"}
```

`bez connection configured --plan` previews the plan without changing network
settings. `bez connection configured` applies a supported plan through the
existing desktop connection and rollback lifecycle. If the file is absent,
this entry point defaults to standalone Smart with DNS + TUN. A present
configuration must name a role; unknown keys and values are errors.

macOS currently advertises only the standalone Smart DNS + TUN action for
this entry point. DNS-only would need a resolver and a usable data path for
its selected destinations; a gateway never falls back to changing host DNS.
The legacy VPN command is not an alias for configured Full: its routing policy
is selected separately. Unsupported combinations fail before network changes.
Activation requires the existing installed Smart routing policy (select it
with `bez profile smart`). Existing commands and profiles are not migrated
implicitly.
