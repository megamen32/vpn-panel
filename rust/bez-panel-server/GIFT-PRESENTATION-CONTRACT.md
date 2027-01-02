# Optional gift presentation

![Illustrative Happ and device views with synthetic text](gift-presentation-preview.svg)

The Rust panel adds presentation to the existing subscription, not another
subscription or login. Today Happ gets `profile-title: BezVPN` and a UTF-8
`announce: base64:…` greeting, plus provider/routing/refresh headers. There is
no independent tip field in the current panel: the daily tip and optional
signature go in the same `announce`. The festive title uses the existing
`base64:` title convention for UTF-8. Happ controls its own UI and refresh
timing; this is a text treatment, not a custom Happ theme.

## Private account data

The optional `accounts.subscription_gift` JSONB column is owned by the operator.
Use a parameterized update restricted to the intended account ID and read the
row back. No public/admin API or account export is added. Setting it to SQL
`NULL` or `{}` restores the standard experience. Example with synthetic copy:

```json
{
  "name": "Гость",
  "hints": ["Откройте страницу устройства, чтобы проверить связь."],
  "festive_through": "2027-01-08",
  "signature": "Тестовая подпись"
}
```

The greeting is rendered by the existing calendar/weekday greeting corpus in
`config/greetings.json`, not a separate set of personal texts. When a name is
provided, it overrides the ordinary account name and selects the existing
templates that contain `{name}`. Gift selection is stable for the account and
Moscow day within the ordinary time-of-day/calendar category. Up to 14 optional
hints rotate once per Moscow calendar day, with the same selection for every
request that day. Name and
signature are limited to 80 Unicode characters; each hint to 160. Blank,
overlong or control-character text is ignored. The theme is active through
the supplied `YYYY-MM-DD` in Moscow time (inclusive) and stops on the first
request at or after the next midnight, without a write or restart. The name,
tips and signature remain until removed. Use the operator-designated signature
for the real gifts; do not check private copy or assigned accounts into Git.

## Device consumer: `bez-kvm-page`

On the gateway, inspect the response to the account's existing HTTPS
`GET /sub/<token>/plain`. The response body remains exactly the line list
used before; the usual subscription authentication, revocation and no-store
policy apply. If present, `bez-gift-v1` is `base64:` followed by standard
Base64 of one small UTF-8 JSON object, e.g.:

```json
{
  "greeting": "Гость, пусть январь начнётся с хорошей вести.",
  "hint": "Откройте страницу устройства, чтобы проверить связь.",
  "signature": "Тестовая подпись",
  "festive_until_ms": 1799442000000
}
```

Every field is optional. `festive_until_ms` is the exclusive UTC Unix
millisecond deadline (Moscow midnight) and should be checked when rendering
even if the gateway cannot refresh. No field or no valid header: display
the normal panel or omit that part. Only render strings as text, never HTML.
Expose only these display fields via the authenticated local status path,
never the subscription URL, token or raw headers in browser code or logs.
Absence after a successful refresh clears any previous gift. Do not fetch
the subscription directly from the browser. Other formats do not carry the
board header; no routing payload or subscription body is changed.
