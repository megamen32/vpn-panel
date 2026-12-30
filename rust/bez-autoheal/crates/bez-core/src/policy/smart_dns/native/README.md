# macOS resolver adapter

`Resolver::new(payload, snapshot)` takes the existing ordered macOS policy and a private JSON array of names (`[]` on first start). It reuses the Rust compiler in memory. No external DNS executable or config file is needed. Keep the old binary cache separate for rollback. This format does not import it; flush stale DNS answers on migration.

Bind loopback port 28153 for UDP and TCP. Pass one datagram or one complete length-prefixed frame to `query(packet, tcp)`; repeat per TCP connection. Reject malformed input. Only single IN questions with ordinary ASCII labels and optional OPT are supported.

* `Reply`: write bytes as returned.
* `Persist`: serialize allocations across both transports. Atomically save and sync the snapshot, replace the resolver using that snapshot and the same policy, then send the framed or raw reply. On failure withhold the reply. Never recycle slots on reload. Use `reverse` for the fake range; reject missing mappings. Shared 203.0.113.1 still requires the existing selected Host/SNI check.
* `Forward`: ask outside the lock that guards the names, many questions at once over kept connections, so that local answers never wait for the network. POST the raw bytes as application/dns-message to `/dns-query` using `DOH` (literal IP, verified TLS hostname), direct outside TUN, no redirects, system lookup or local fallback. Require successful HTTP and DNS media type, cap at 65535 bytes, call `upstream_reply` with the original raw bytes and client transport. UDP responses over 512 bytes request TCP retry. Fail closed on errors.

Keep the existing post-resolution private/reserved destination rejection for Sites, Xray egress selection and media routes in the adapter. Direct answers may include LAN addresses. This core does not install routes or change discovery, network services or administrator rollback.
