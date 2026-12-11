import assert from "node:assert/strict";
import test from "node:test";
import { userDetailPage } from "../src/pages.js";
import { allowlistPage, smartDnsBaseUrl } from "../src/smart-dns-allowlist.js";

const baseUrl = "https://vpn.example.com";

function renderUserPage(): string {
  return userDetailPage({
    user: {
      account_id: "14",
      login: "Oleg",
      display_name: "Oleg",
      enabled: true,
      token: "subscription-token",
      xray_uuid: "uuid-value",
    } as never,
    endpoints: [],
    health: [],
    slots: [],
    happInstall: null,
    hwids: [],
    smartDnsClient: null,
    baseUrl,
    secure: { vps_list: [], happ: { provider_code: "test" } } as never,
  });
}

test("the destructive actions of a client card live in a danger zone", () => {
  const html = renderUserPage();

  assert.match(html, /<h3>Danger zone<\/h3>/);
  assert.match(html, /id="danger-confirm"/);
  assert.match(html, /askDanger\('delete'/);
  assert.match(html, /askDanger\('rotate'/);
  // The old Russian labels are gone: the admin UI is English only.
  assert.doesNotMatch(html, /data-legacy-/);
});

test("the client card does not delete on a single bare confirmation", () => {
  const html = renderUserPage();

  // A native confirm next to a harmless button was the reported problem:
  // the deletion now asks for a second, explicit step.
  assert.doesNotMatch(html, /confirm\('Delete this user\?'\)/);
  assert.match(html, /Yes, delete the account/);
  assert.match(html, /irreversible/i);
});

test("the rotation explains that the issued links stop working", () => {
  const html = renderUserPage();

  assert.match(html, /Rotating the token invalidates every link/);
});

test("the allow-list talks to the gateway next to the panel", () => {
  const previous = process.env.SMART_DNS_URL;
  delete process.env.SMART_DNS_URL;
  try {
    assert.equal(smartDnsBaseUrl(), "http://127.0.0.1:8053");
    assert.doesNotMatch(smartDnsBaseUrl(), /server-44/);
  } finally {
    if (previous !== undefined) process.env.SMART_DNS_URL = previous;
  }
});

test("removing an allow-list entry asks for a confirmation", () => {
  const html = allowlistPage({
    status: null,
    message: null,
    detectedIp: "203.0.113.10",
    entries: [
      {
        ip: "203.0.113.10",
        until: Date.now() + 3600000,
        permanent: false,
        lastSeen: Date.now(),
        source: "public-udp",
      },
    ],
    ttlMs: 86400000,
    serverNow: Date.now(),
    panelBaseUrl: "http://127.0.0.1:8053",
  });

  assert.match(html, /onsubmit="return confirm\(/);
  assert.match(html, /Remove the access for/);
});
