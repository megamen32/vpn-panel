import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";
import { macosBezWebUiPython } from "../src/macos-installer.js";

const pages = [
  ["generated page", macosBezWebUiPython("https://bez.invalid")],
  ["native page", readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/web/assets/advanced.html", import.meta.url), "utf8")],
] as const;

const shipped = pages[1][1];

type Node = { hidden: boolean; disabled: boolean; textContent: string; className: string; children: Node[]; attributes: Record<string, string>; dataset: Record<string, string>; classes: Set<string> };
const node = (): Node => {
  const value: Node = { hidden: false, disabled: false, textContent: "", className: "", children: [], attributes: {}, dataset: {}, classes: new Set() };
  return Object.assign(value, {
    setAttribute: (name: string, attribute: string) => { value.attributes[name] = attribute; },
    getAttribute: (name: string) => value.attributes[name] ?? null,
    replaceChildren: (...children: Node[]) => { value.children = children; },
    addEventListener: () => {},
    checked: false, indeterminate: false,
    classList: { toggle: (name: string, on: boolean) => on ? value.classes.add(name) : value.classes.delete(name) },
  });
};

function fixture(source: string) {
  const start = source.indexOf("/* merged-ui:start */");
  const end = source.indexOf("/* merged-ui:end */", start);
  assert.ok(start >= 0 && end > start, "the single page must carry the merged dashboard pieces");
  const nodes = new Map<string, Node>();
  const get = (id: string) => { if (!nodes.has(id)) nodes.set(id, node()); return nodes.get(id)!; };
  const api = runInNewContext(source.slice(start, end) + "\n({renderTransition, renderPacFacts, renderWsl, renderBrowserRecovery})", {
    document: { getElementById: get, createElement: node },
    request: async () => ({}), sectionNotice: (id: string, text: string) => { get(id).textContent = text; },
    applyDesktopCapabilities: () => {}, bezDesktopState: null, changingConnection: false,
    setInterval, clearInterval,
  });
  return { api, get };
}

for (const [name, source] of pages) {
  test(name + " shows each connection-change stage instead of an unknown state", () => {
    const { api, get } = fixture(source);
    const visible = api.renderTransition({
      active: true, stage: "connecting", statusLabel: "Bez: Подключение — Режим: VPN",
      steps: [
        { stage: "disconnecting", label: "Отключение", state: "done" },
        { stage: "connecting", label: "Подключение", state: "current" },
        { stage: "verifying", label: "Проверка", state: "pending" },
      ],
    });
    assert.equal(visible, true);
    assert.equal(get("transition-steps").hidden, false);
    assert.deepEqual(get("transition-steps").children.map(step => [step.textContent, step.className]), [
      ["Отключение", "stage-step done"], ["Подключение", "stage-step current"], ["Проверка", "stage-step pending"],
    ]);
    assert.equal(get("status-text").textContent, "Bez: Подключение — Режим: VPN");
    assert.equal(api.renderTransition(null), false);
    assert.equal(get("transition-steps").hidden, true);
  });

  test(name + " keeps the PAC/WPAD facts and hides WSL where the client cannot do it", () => {
    const { api, get } = fixture(source);
    api.renderPacFacts({ proxyDiagnostics: { pac: "external", wpad: true, conflict: true } });
    assert.equal(get("fact-pac").textContent, "Сторонний PAC / WPAD вкл.");
    assert.equal(get("pac-warning").hidden, false);
    api.renderWsl({ capabilities: { actions: [] } });
    assert.equal(get("wsl-section").hidden, true);
    api.renderWsl({ capabilities: { actions: ["wsl-integration"] }, wsl: { status: "off", enabled: false } });
    assert.equal(get("wsl-section").hidden, false);
    assert.equal(get("wsl-toggle").textContent, "Включить для WSL");
  });
}

const chrome = (over: Record<string, unknown> = {}, extension: Record<string, unknown> = { state: "works", title: "Расширение работает", detail: "" }) => ({
  capabilities: { actions: ["browser-integration", "browser-extension-folder", "heal"] }, routing: { mode: "smart" }, running: true, connection: "vpn",
  browserRecovery: { supported: true, registered: true, managed: true, enabled: true, folder: "/home/me/BezVPN-Chrome", extension }, ...over,
});
test("the Chrome block follows what the extension itself said, not the registration", () => {
  const { api, get } = fixture(shipped);
  api.renderBrowserRecovery({ capabilities: { actions: [] } });
  assert.equal(get("browser-recovery-section").hidden, true);
  api.renderBrowserRecovery(chrome({}, { state: "not-installed", title: "Осталось добавить расширение в Chrome", detail: "Минута." }));
  assert.equal(get("browser-recovery-section").hidden, false);
  assert.equal(get("browser-steps").hidden, false);
  assert.equal(get("browser-link").hidden, true);
  assert.equal(get("browser-folder-path").textContent, "/home/me/BezVPN-Chrome");
  assert.equal(get("browser-registration-status").textContent, "Осталось добавить расширение в Chrome");
  api.renderBrowserRecovery(chrome({}, { state: "not-prepared", title: "Расширение не установлено", detail: "" }));
  assert.equal(get("browser-link").hidden, false);
  assert.equal(get("browser-steps").hidden, true);
  api.renderBrowserRecovery(chrome());
  assert.equal(get("browser-registration-status").textContent, "Расширение работает");
  assert.equal(get("browser-dot").dataset.tone, "works");
  for (const id of ["browser-steps", "browser-link", "browser-steps-toggle", "browser-keep"]) assert.equal(get(id).hidden, true, id);
  assert.equal((get("browser-heal-toggle") as unknown as { checked: boolean }).checked, true);
});
test("the steps open only when asked for once the extension has been seen", () => {
  const { api, get } = fixture(shipped);
  const quiet = chrome({}, { state: "silent", title: "Расширение молчит", detail: "" });
  api.renderBrowserRecovery(chrome({}, { state: "not-installed", title: "", detail: "" }));
  api.renderBrowserRecovery(quiet);
  assert.equal(get("browser-steps").hidden, true, "the open steps of a missing extension are not a wish");
  api.renderBrowserRecovery(quiet, true);
  assert.equal(get("browser-steps").hidden, false);
  api.renderBrowserRecovery(quiet);
  assert.equal(get("browser-steps").hidden, false, "a refresh keeps the choice");
  api.renderBrowserRecovery(quiet, false);
  assert.equal(get("browser-steps").hidden, true);
});
test("the Chrome block names the one thing that still stops it", () => {
  const { api, get } = fixture(shipped);
  const status = (over: Record<string, unknown>) => { api.renderBrowserRecovery(chrome(over)); return get("browser-recovery-status").textContent; };
  assert.match(status({}), /^Работает при любом способе подключения/);
  assert.match(status({ routing: { mode: "full" } }), /профиле Smart/);
  assert.match(status({ connection: "local" }), /Подключить Chrome к BezVPN/);
  assert.match(status({ running: false }), /когда BezVPN подключится/);
});
