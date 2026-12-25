# Native text subscriptions: cutover and archive map

This delta is code-only. No fixture was executed and no route was mounted.
The owner can explicitly construct text_subscription_router for plain,
v2ray and Happ text. All three share admission, a single usage touch,
scoped endpoint selection, routing metadata, best-effort capture, and
existing link generation. The factory does not create its own pool.

The SQLx scoped provider loads assigned rows on the supplied primary using
the exact bound assignment statement and order, then delegates decoding,
existing health/scores, and all/working rank/filter policy to the owner.
It invents no fallback. The Happ metadata adapter constructs only the
legacy title, interval, routing-enable, optional verified routing link,
provider ID, and announcement. As in Fastify, the Happ body reads routing
policy separately after capture; the metadata result is not a cache for
that read. The fixture extension describes both byte formats and this
order and is reserved for the common validation run.

## Proposed archive map (no whole TS files eligible in this lane)

- src/server.ts: eligible replacement candidates after a separately
  reviewed native cutover are the three GET handlers /sub/:token/plain,
  /sub/:token/v2ray, /sub/:token/happ and the private helpers happHeaders
  and captureHwid. They are still active and other routes reuse the
  helpers. Do not move or delete the file, helpers, or routes now.
- src/subscriptions.ts: exact text-facing candidates are plainSubscription,
  v2raySubscription, hysteria2Link, and the VLESS-producing vlessLink
  branch; bundleByToken and endpointsForClient remain active until the
  trusted primary pool and existing full scope policy are wired and
  validated. vlessLink also has an independent alternate Hysteria2 UI
  branch; linkSlots, account/address ranking, Happ JSON, Sing-box, Xray,
  and other shared consumers remain. Do not move the whole file.
- No active code will import an archive. Before archiving any TS unit,
  verify there is no remaining active source, test/reference or build
  dependency. Keep the existing Fastify path installed as rollback until
  explicit owner approval of runtime cutover.

This patch does not change TLS, auth, the cookie/SSO boundary, secrets,
primary-pool configuration, production logging or deployment. The owner
must preserve redaction in outer middleware, the exact capture policy,
ranked scope, and the approved routing/announcement producers before
choosing any public mount. SQLx over the disposable socket does not prove
production TLS or channel binding.
