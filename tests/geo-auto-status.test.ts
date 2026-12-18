import { readFileSync } from "node:fs";
import test from "node:test";
import assert from "node:assert/strict";
import { adminPage } from "../src/pages.js";
import { fetchGeoAutoStatus, geoAutoDisplay, parseGeoAutoStatus } from "../src/geo-auto-status.js";

function payload() {
  const timestamp = Math.floor(Date.now() / 1000) - 60;
  const candidates = [
    { id: "proxy5:secret-host:3128", type: "proxy5", country: "US", eligible: true, latency_ms: 84.6, stability: 0.95, last_success: timestamp },
    { id: "de-vps-private-address", type: "vps", country: "DE", eligible: true, latency_ms: 120, stability: 0.8, last_success: timestamp },
  ];
  const groups = Object.fromEntries(["US", "DE", "FI", "WORLD"].map((id) => [id, {
    ready: id === "US" || id === "DE",
    selected: id === "US" ? candidates[0].id : id === "DE" ? candidates[1].id : null,
    candidates: id === "US" ? [candidates[0]] : id === "DE" ? [candidates[1]] : [],
  }]));
  return { schemaVersion: 1, mode: "geo-auto", stale: false, updatedAt: timestamp, groups };
}

test("parses geo-auto groups and strips candidate identifiers and addresses", () => {
  const parsed = parseGeoAutoStatus(payload());
  assert.ok(parsed);
  assert.equal(parsed.groups.US.selected?.transport, "proxy5");
  assert.equal(parsed.groups.US.selected?.latencyMs, 84.6);
  assert.equal(parsed.groups.US.selected?.stability, 0.95);
  assert.ok(parsed.groups.US.selected?.lastSuccess);
  assert.equal(parsed.groups.FI.ready, false);
  assert.equal(JSON.stringify(parsed).includes("secret-host"), false);
  assert.equal(JSON.stringify(parsed).includes("private-address"), false);
});

test("rejects unsupported schema, invalid scores, and a ready group without selection", () => {
  const wrongVersion = payload();
  wrongVersion.schemaVersion = 2;
  assert.equal(parseGeoAutoStatus(wrongVersion), null);
  const invalidScore = payload();
  invalidScore.groups.US.candidates[0].stability = 1.5;
  assert.equal(parseGeoAutoStatus(invalidScore), null);
  const inconsistent = payload();
  inconsistent.groups.US.selected = null;
  assert.equal(parseGeoAutoStatus(inconsistent), null);
});

test("rejects more than 1000 candidates in one controller group", () => {
  const tooMany = payload();
  tooMany.groups.US = {
    ready: false, selected: null,
    candidates: Array.from({ length: 1001 }, (_, index) => ({
      id: "candidate-" + index, type: "vps", country: "US", eligible: false,
      latency_ms: null, stability: 0, last_success: null,
    })),
  };
  assert.equal(parseGeoAutoStatus(tooMany), null);
});

test("marks a future controller updatedAt stale and labels the timestamp honestly", () => {
  const future = parseGeoAutoStatus({ ...payload(), stale: false, updatedAt: Date.now() / 1000 + 3600 });
  assert.ok(future);
  assert.equal(future.freshness, "stale");
  assert.match(geoAutoDisplay(future).freshness, /время обновления из будущего/);
});

test("renders truthful Russian selected-route and stale state", () => {
  const parsed = parseGeoAutoStatus({ ...payload(), stale: true });
  assert.ok(parsed);
  const view = geoAutoDisplay(parsed);
  assert.match(view.freshness, /^Данные устарели; последнее обновление /);
  assert.match(view.groups[0].selected, /США · Proxy5/);
  assert.equal(view.groups[0].latency, "85 мс");
  assert.equal(view.groups[0].stability, "Успешность/стабильность 95%");
  assert.match(view.groups[0].candidates, /проверено/);
  assert.match(view.groups[2].selected, /Нет доступного маршрута/);
});

test("renders controller 404 as unavailable without inventing route values", () => {
  const view = geoAutoDisplay({ available: false, freshness: "unknown", updatedAt: null, groups: null, reason: "http_error", httpStatus: 404 });
  assert.ok(view.freshness.includes("пока не предоставляет статус (404)"));
  for (const group of view.groups) {
    assert.equal(group.selected, "Нет данных");
    assert.equal(group.latency, "—");
    assert.equal(group.stability, "—");
    assert.equal(group.candidates, "Кандидаты: нет данных");
  }
});

test("admin page renders all four geo-auto groups and sanitized status", () => {
  const parsed = parseGeoAutoStatus(payload());
  assert.ok(parsed);
  const html = adminPage({ users: [], endpoints: [], health: [], baseUrl: "", totalDevices: 0, geoAuto: geoAutoDisplay(parsed) });
  assert.match(html, /id="admin-geo-auto"/);
  for (const group of ["US", "DE", "FI", "WORLD"]) assert.ok(html.includes(`data-geo-group="${group}"`));
  assert.ok(html.includes("Германия · VPS"));
  assert.equal(html.includes("secret-host"), false);
  assert.equal(html.includes("private-address"), false);
});

test("fetch converts controller 404 and timeout into honest unavailable results", async () => {
  const missing = await fetchGeoAutoStatus(async () => new Response("", { status: 404 }));
  assert.equal(missing.available, false);
  if (!missing.available) assert.equal(missing.reason, "http_error");

  const timedOut = await fetchGeoAutoStatus((_input, init) => new Promise((_resolve, reject) => {
    init?.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")), { once: true });
  }), 5);
  assert.equal(timedOut.available, false);
  if (!timedOut.available) assert.equal(timedOut.reason, "timeout");
});

test("shared Rust migration fixture preserves the live TypeScript wire contract", (context) => {
  const fixture = JSON.parse(readFileSync(new URL("./fixtures/geo-auto-parity.json", import.meta.url), "utf8"));
  context.mock.method(Date, "now", () => fixture.now * 1000);
  const empty = {ready: false, selected: null, candidates: []};
  const source = () => ({schemaVersion: 1, mode: "geo-auto", stale: false, updatedAt: fixture.now - 60,
    groups: {US: {ready: true, selected: fixture.candidate.id, candidates: [{...fixture.candidate}]}, DE: empty, FI: empty, WORLD: empty}});
  for (const scenario of fixture.cases) {
    const input = source();
    const candidate = input.groups.US.candidates[0];
    Object.assign(candidate, scenario.candidate);
    for (const key of scenario.removeCandidate ?? []) delete candidate[key];
    if (scenario.duplicate) input.groups.US.candidates.push({...candidate});
    Object.assign(input.groups.US, scenario.group);
    Object.assign(input, scenario.top);
    for (const key of scenario.removeTop ?? []) delete (input as Record<string, unknown>)[key];
    const parsed = parseGeoAutoStatus(input);
    if (scenario.invalid) {
      assert.equal(parsed, null, scenario.name);
    } else {
      assert.ok(parsed, scenario.name);
      assert.equal(parsed.freshness, scenario.freshness, scenario.name);
      assert.equal(parsed.groups.US.ready, scenario.ready, scenario.name);
      assert.equal(parsed.groups.US.selected !== null, scenario.selected, scenario.name);
      assert.equal(JSON.stringify(parsed).includes("test-internal-id"), false, scenario.name);
    }
  }
  const input = source();
  input.groups.US = {ready: false, selected: null, candidates: fixture.ordering.candidates};
  const parsed = parseGeoAutoStatus(input);
  assert.ok(parsed);
  const shown = geoAutoDisplay(parsed).groups[0].candidates;
  assert.match(shown, /VPS 3, Proxy5 2 \(готовых 4\)/);
  assert.match(shown, /NL · Proxy5 · 60 мс · успех 100% · время проверки из будущего; SE · VPS · 60 мс [^;]+; GB · VPS · 160 мс/);
  assert.deepEqual(shown.match(/(?:NL|SE|GB|FR|US) ·/g)?.map((segment) => segment.slice(0, 2)), fixture.ordering.projectedCountries);
});
