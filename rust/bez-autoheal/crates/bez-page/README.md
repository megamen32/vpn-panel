# Shared Bez page

Serve \`bez_page::render(session_csrf_token, android_wording)\` as HTML from the
same origin as the APIs. The crate embeds the page, styles, scripts and icon;
it does not own HTTP routes, sessions, permissions, or platform services.
\`bez-agent\` uses it at both \`/\` and \`/advanced\`. This step does not change
\`bez-panel-server\` routes.

The page reads optional UI features from \`GET /api/v1/contract\`:

\`\`\`json
{
  "page": {
    "sections": ["site-check", "paths"],
    "controls": ["path-pin"]
  }
}
\`\`\`

The names are the values of \`data-bez-section\` and \`data-bez-control\` in the
template, plus the same names used by its scripts (e.g. the dynamic Path pin
button). An omitted feature is not shown. Some features are nested: for
example enabling the tutorial also needs the site check; settings sections
need the Settings page. The dashboard shell is shared; it still expects the
client-compatible \`/api/v1/state\` and \`/api/status\` responses. Advertise a
feature only when the corresponding API and response shape are implemented.
Existing runtime-dependent controls still read the state capabilities,
and the HTTP owner must enforce authorization independently.
