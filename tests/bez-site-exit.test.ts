// Protects: a person sees which country a site sees, a closed group says why,
// and one tap forbids a country without losing the other bans.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

const page = readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/web/assets/advanced.html", import.meta.url), "utf8");
const source = page.slice(page.indexOf("/* site-exit:start */"), page.indexOf("/* site-exit:end */"));
const plain = <T>(value: T): T => JSON.parse(JSON.stringify(value));
const { groupExit, groupWithCountry } = runInNewContext(source + "\n({groupExit,groupWithCountry})", { Intl });
const guarded = { id: "ai", egressGuard: { denyCountries: ["RU"], unknown: "block" } };
const verdict = (row: object) => ({ guard: { groups: [{ id: "ai", ...row }] }, routes: {} });

test("a checked exit is named by its country", () => {
  assert.deepEqual(plain(groupExit(guarded, verdict({ state: "allowed", observation: { country: "FI", fresh: true } }))), { text: "Сайты видят: Финляндия", closed: false });
  const expired = groupExit(guarded, verdict({ state: "allowed", observation: { country: "FI", fresh: false } }));
  assert.equal(expired.closed, true);
  assert.doesNotMatch(expired.text, /Финляндия/);
});
test("a closed group says why", () => {
  const denied = groupExit(guarded, verdict({ state: "blocked", reason: "observed-egress-denied", route: null, observation: null }));
  assert.equal(denied.closed, true);
  assert.match(denied.text, /под вашим запретом/);
  assert.match(groupExit(guarded, verdict({ state: "blocked", reason: "egress-unknown-or-stale" })).text, /не проверена страна/);
  assert.equal(groupExit(guarded, verdict({})).closed, true);
});
test("a group without a ban shows the route that carries it, or nothing", () => {
  const egress = { guard: { groups: [] }, routes: { "de-tcp": { country: "DE", fresh: true }, "us-tcp": { country: "US", fresh: false } } };
  assert.equal(groupExit({ id: "a", routingTag: "bez-video" }, egress, [{ group: "bez-video", tag: "de-tcp" }]).text, "Сайты видят: Германия");
  assert.match(groupExit({ id: "a" }, egress, [{ group: "bez-user-a", tag: "us-tcp" }]).text, /прошлой проверке.*Соединенные Штаты|прошлой проверке.*США/i);
  assert.equal(groupExit({ id: "a" }, egress, []), null);
  assert.equal(groupExit({ id: "a" }, null, {}), null);
  assert.equal(groupExit({ ...guarded, enabled: false }, egress, []), null);
});
test("one country is forbidden and allowed without touching the others", () => {
  assert.deepEqual(plain(groupWithCountry({ id: "a", name: "ИИ" }, "RU", true)), { id: "a", name: "ИИ", egressGuard: { denyCountries: ["RU"], unknown: "block" } });
  const two = { id: "a", egressGuard: { denyCountries: ["CN", "RU"], unknown: "block" } };
  assert.deepEqual(plain(groupWithCountry(two, "RU", false)).egressGuard.denyCountries, ["CN"]);
  assert.equal(plain(groupWithCountry(guarded, "RU", false)).egressGuard, null);
  const networks = { id: "a", egressGuard: { denyCountries: ["RU"], denyIps: ["203.0.113.0/24"], unknown: "block" } };
  assert.deepEqual(plain(groupWithCountry(networks, "RU", false)).egressGuard, { denyCountries: [], denyIps: ["203.0.113.0/24"], unknown: "block" });
});

test("a group of one country keeps its condition and says why it is closed", () => {
  const only = { id: "only-us", egressGuard: { allowCountries: ["US"], denyCountries: ["RU"], unknown: "block" } };
  assert.deepEqual(plain(groupWithCountry(only, "RU", false)).egressGuard, { allowCountries: ["US"], denyCountries: [], unknown: "block" });
  const egress = { guard: { groups: [{ id: "only-us", state: "blocked", reason: "observed-egress-denied" }] } };
  assert.match(groupExit(only, egress, []).text, /не в нужной стране/);
});
