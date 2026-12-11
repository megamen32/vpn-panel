// Regression tests for the network engineer's review of the SmartDNS
// allow-list page (/admin/smart-dns/allowlist). They assert on the *rendered
// HTML*, because the whole complaint was about what the live page says:
// "permanent" that isn't permanent, a relative countdown without a date, a
// type column that always reads "auto", a free-text source tag, a silent
// revocation and a quick-add button that offers a loopback address.

import assert from "node:assert/strict";
import test from "node:test";
import { allowlistPage, classifyIp, formatLocalTime } from "../src/smart-dns-allowlist.js";

const SERVER_NOW = new Date("2026-10-21T12:00:00Z").getTime();
const HOUR = 3600 * 1000;
const DAY = 24 * HOUR;

const AUTO_ENTRY = {
  ip: "45.86.66.10",
  until: SERVER_NOW + 23 * HOUR + 57 * 60 * 1000,
  permanent: false,
  lastSeen: SERVER_NOW - 2 * 60 * 1000,
  source: "public-udp:client-1",
};

const MANUAL_ENTRY = {
  ip: "45.86.66.11",
  until: 0,
  permanent: true,
  lastSeen: SERVER_NOW - 5 * 60 * 1000,
  idleMs: 5 * 60 * 1000,
  inactivityMs: 30 * DAY,
  expiresAt: SERVER_NOW - 5 * 60 * 1000 + 30 * DAY,
  source: "panel:manual",
};

const LEGACY_ENTRY = {
  ip: "45.86.66.12",
  until: SERVER_NOW + HOUR,
  permanent: false,
  lastSeen: 0,
  source: "legacy-manual-tag",
};

function render(overrides: Partial<Parameters<typeof allowlistPage>[0]> = {}): string {
  return allowlistPage({
    status: null,
    message: null,
    detectedIp: "45.86.66.10",
    entries: [AUTO_ENTRY, MANUAL_ENTRY, LEGACY_ENTRY],
    ttlMs: 24 * HOUR,
    serverNow: SERVER_NOW,
    panelBaseUrl: "http://127.0.0.1:8053",
    ...overrides,
  });
}

test("the page never promises a permanent record", () => {
  const html = render();

  // The old copy called the manual entries "permanent" while the very same
  // sentence said they are dropped after 30 days of inactivity.
  assert.doesNotMatch(html, /permanent/i);
  assert.match(html, /temporary/);
  assert.match(html, /removed after 30d without traffic/);
});

test("the table shows the absolute expiry next to the relative countdown", () => {
  const html = render();

  // auto-seeded entry: relative "23h 57m" plus the absolute moment
  assert.match(html, /23h 57m/);
  assert.match(html, new RegExp(escapeRegExp(formatLocalTime(AUTO_ENTRY.until))));
  // temporary manual entry: the projected removal date, not a bare window
  assert.match(html, /29d 23h/);
  assert.match(html, new RegExp(escapeRegExp(formatLocalTime(MANUAL_ENTRY.expiresAt))));
  // and the absolute dates really look like dates
  assert.match(html, /\d{4}-\d{2}-\d{2} \d{2}:\d{2}/);
});

test("every row carries a readable type instead of a bare auto tag", () => {
  const html = render();

  assert.match(html, /auto-seeded/);
  assert.match(html, />manual</);
  assert.doesNotMatch(html, /<span class="tag">auto<\/span>/);
});

test("the source is a fixed select, not a free-text field", () => {
  const html = render();

  assert.match(html, /<select[^>]*name="source"/);
  assert.match(html, /<option value="panel:manual">/);
  assert.match(html, /<option value="auto">/);
  assert.match(html, /<option value="panel">/);
  // the old free-text "Source tag" input is gone
  assert.doesNotMatch(html, /placeholder="manual"/);
  assert.doesNotMatch(html, /<input class="input" name="source"/);
});

test("the quick-add forms post an explicit source so the gateway picks the right kind", () => {
  const html = render();

  assert.match(html, /name="source" value="auto"/);
  assert.match(html, /name="source" value="panel:manual"/);
});

test("already saved arbitrary sources stay readable", () => {
  const html = render();

  assert.match(html, /legacy-manual-tag/);
});

test("quick add is hidden when the detected address is a loopback", () => {
  const html = render({ detectedIp: "127.0.0.1" });

  assert.doesNotMatch(html, /Add my current IP/);
  assert.doesNotMatch(html, /name="ip" value="127\.0\.0\.1"/);
  assert.match(html, /loopback/);
  // the admin is told why the shortcut is gone and what to do instead
  assert.match(html, /quick add is hidden/);
  assert.match(html, /Add the public IP of the router manually below/);
});

test("quick add is hidden for a private address too", () => {
  const html = render({ detectedIp: "192.168.1.10" });

  assert.doesNotMatch(html, /Add my current IP/);
  assert.match(html, /private \(RFC1918\) address/);
});

test("quick add is offered when the detected address is public", () => {
  const html = render({ detectedIp: "45.86.66.10" });

  assert.match(html, /Add my current IP \(auto-seeded, 24h TTL\)/);
  assert.match(html, /Add my current IP as a temporary manual entry/);
  assert.match(html, /auto-removed after 30d without traffic/i);
});

test("the revocation confirmation names the address it removes", () => {
  const html = render();

  assert.match(html, /onsubmit="return confirm\(/);
  assert.match(html, /confirm\(&quot;[^"]*45\.86\.66\.10/);
  assert.match(html, /confirm\(&quot;[^"]*45\.86\.66\.11/);
  assert.match(html, /confirm\(&quot;[^"]*45\.86\.66\.12/);
});

test("the address scope is classified the way the gateway sees it", () => {
  assert.equal(classifyIp("127.0.0.1"), "loopback");
  assert.equal(classifyIp("::1"), "loopback");
  assert.equal(classifyIp("::ffff:127.0.0.1"), "loopback");
  assert.equal(classifyIp("192.168.1.10"), "private");
  assert.equal(classifyIp("10.77.2.45"), "private");
  assert.equal(classifyIp("172.16.4.4"), "private");
  assert.equal(classifyIp("169.254.10.10"), "reserved");
  assert.equal(classifyIp("100.64.0.1"), "reserved");
  assert.equal(classifyIp("203.0.113.7"), "reserved");
  assert.equal(classifyIp("fd00::1"), "private");
  assert.equal(classifyIp("fe80::1"), "reserved");
  assert.equal(classifyIp("45.86.66.10"), "public");
  assert.equal(classifyIp("2606:4700::1111"), "public");
  assert.equal(classifyIp("not-an-ip"), "invalid");
});

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
