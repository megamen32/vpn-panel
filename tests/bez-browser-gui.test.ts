import test from "node:test";
import assert from "node:assert/strict";
import { BEZ_DESKTOP_CONTRACT } from "../src/bez-desktop-contract.js";
import { BEZ_DASHBOARD_HTML } from "../src/bez-web-ui.js";

function pageFunction(name: string, bindings: Record<string, unknown> = {}) {
  const marker = "function " + name + "(";
  let start = BEZ_DASHBOARD_HTML.indexOf(marker);
  assert.ok(start >= 0, name + " is available in the shared dashboard");
  if (BEZ_DASHBOARD_HTML.slice(start - 6, start) === "async ") start -= 6;
  const end = BEZ_DASHBOARD_HTML.indexOf("\n}", start) + 2;
  assert.ok(end > start, name + " has a complete body");
  return new Function(...Object.keys(bindings), BEZ_DASHBOARD_HTML.slice(start, end) + ";return " + name)(...Object.values(bindings));
}
function state(overrides: Record<string, unknown> = {}) {
  return {
    running: true, connection: "global", routing: {mode: "smart"},
    capabilities: {actions: ["browser-integration", "heal"]},
    autoHeal: {enabled: true},
    browserRecovery: {supported: true, registrationSupported: true, registered: true, managed: true, enabled: false},
    ...overrides,
  };
}

test("browser GUI actions require explicit booleans in the shared contract", () => {
  for (const action of ["browser-integration", "heal"]) {
    assert.deepEqual((BEZ_DESKTOP_CONTRACT.actions as Record<string, unknown>)[action], {value: "boolean"});
  }
});

test("browser GUI uses actual heal policy and preserves unknown state", () => {
  const view = pageFunction("browserRecoveryView");
  const disabled = view(state(), false);
  assert.equal(disabled.enabled, false);
  assert.equal(disabled.toggleDisabled, false);
  assert.match(disabled.status, /выключено/);
  const unknown = view(state({browserRecovery: {supported: true, registrationSupported: true, registered: true, managed: true, enabled: null}}), false);
  assert.equal(unknown.enabled, null);
  assert.equal(unknown.toggleDisabled, true);
  assert.match(unknown.status, /Не удалось|неизвестно/);
  const unknownRegistration = view(state({browserRecovery: {supported: true, registrationSupported: true, registered: null, managed: null, enabled: false}}), false);
  assert.equal(unknownRegistration.registrationDisabled, true);
  assert.equal(unknownRegistration.toggleDisabled, true);
});

test("browser GUI preserves foreign registration and separates platform capabilities", () => {
  const view = pageFunction("browserRecoveryView");
  const foreign = view(state({browserRecovery: {supported: true, registrationSupported: true, registered: true, managed: false, enabled: false}}), false);
  assert.equal(foreign.registrationDisabled, true);
  assert.equal(foreign.toggleDisabled, true);
  assert.match(foreign.registrationStatus, /другая|изменена/);
  const cleanup = view(state({browserRecovery: {supported: true, registrationSupported: true, registered: false, managed: false, enabled: true}}), false);
  assert.equal(cleanup.toggleDisabled, false, "enabled recovery can always be switched off through its supported action");
  const linux = view(state({capabilities: {actions: ["browser-integration"]}, browserRecovery: {supported: false, registrationSupported: true, registered: false, managed: false, enabled: null}}), false);
  assert.equal(linux.visible, true);
  assert.equal(linux.recoveryVisible, false);
  assert.equal(linux.registrationDisabled, false);
  assert.equal(view(state({capabilities: {actions: []}}), false).visible, false);
  const busy = view(state(), true);
  assert.equal(busy.registrationDisabled, true);
  assert.equal(busy.toggleDisabled, true);
});

test("browser GUI gives connection guidance without claiming extension installation", () => {
  const view = pageFunction("browserRecoveryView");
  const enabled = {...state().browserRecovery, enabled: true};
  assert.match(view(state({connection: "local", browserRecovery: enabled}), false).status, /Global|Smart DNS/);
  assert.match(view(state({routing: {mode: "full"}, browserRecovery: enabled}), false).status, /Smart/);
  assert.doesNotMatch(view(state({browserRecovery: enabled}), false).status, /расширение (установлено|подключено)/i);
  assert.match(BEZ_DASHBOARD_HTML, /При выключении временные правила удаляются/);
  assert.match(BEZ_DASHBOARD_HTML, /id="browser-heal-toggle"/);
  assert.match(BEZ_DASHBOARD_HTML, /id="browser-link"/);
});

test("browser GUI renders unknown recovery as indeterminate and disabled", () => {
  const nodes: Record<string, any> = {};
  const render = pageFunction("renderBrowserRecovery", {
    $: (id: string) => nodes[id] ??= {attributes: {}, setAttribute(k: string, v: string) {this.attributes[k] = v;}},
    busy: false, browserRecoveryView: pageFunction("browserRecoveryView"),
  });
  render(state({browserRecovery: {supported: true, registrationSupported: true, registered: true, managed: true, enabled: null}}));
  assert.equal(nodes["browser-heal-toggle"].indeterminate, true);
  assert.equal(nodes["browser-heal-toggle"].disabled, true);
  render(state());
  assert.equal(nodes["browser-heal-toggle"].indeterminate, false);
  assert.equal(nodes["browser-heal-toggle"].checked, false);
});

test("browser GUI sends existing authenticated actions and renders only returned state", async () => {
  const requests: unknown[] = [], rendered: any[] = [], notices: string[] = [];
  const returned = state();
  const change = pageFunction("changeBrowserRecovery", {
    busy: false, current: state(), setBusy: () => {}, showNotice: (_id: string, text: string) => notices.push(text), refresh: async () => {},
    request: async (path: string, payload: unknown) => {requests.push([path, payload]); return {ok: true, state: returned};},
    render: (snapshot: unknown) => rendered.push(snapshot),
  });
  await change("heal", true);
  await change("browser-integration", true);
  assert.deepEqual(requests, [
    ["/api/v1/actions", {action: "heal", value: true}],
    ["/api/v1/actions", {action: "browser-integration", value: true}],
  ]);
  assert.equal(rendered[0].browserRecovery.enabled, false, "requested true must not replace the actual returned false");
  assert.ok(notices.includes("Восстановление выключено."));
  assert.ok(!notices.includes("Восстановление включено в Bez."));
  const failed = pageFunction("changeBrowserRecovery", {
    busy: false, current: state(), setBusy: () => {}, showNotice: () => {}, refresh: async () => {},
    request: async () => {throw Error("registration conflict");},
    render: () => assert.fail("a rejected action must not manufacture state"),
  });
  await failed("browser-integration", true);
});
