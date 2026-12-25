import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";
import { macosBezWebUiPython } from "../src/macos-installer.js";

const pages = [
  ["generated page", macosBezWebUiPython("https://bez.invalid")],
  ["native page", readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/web/assets/advanced.html", import.meta.url), "utf8")],
] as const;

type Node = { hidden: boolean; disabled: boolean; textContent: string; className: string; children: Node[]; attributes: Record<string, string>; classes: Set<string> };
const node = (): Node => {
  const value: Node = { hidden: false, disabled: false, textContent: "", className: "", children: [], attributes: {}, classes: new Set() };
  return Object.assign(value, {
    setAttribute: (name: string, attribute: string) => { value.attributes[name] = attribute; },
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
  const api = runInNewContext(source.slice(start, end) + "\n({renderTransition, renderPacFacts, renderWsl, renderBrowserRecovery, headerStatus})", {
    document: { getElementById: get, createElement: node },
    request: async () => ({}), sectionNotice: (id: string, text: string) => { get(id).textContent = text; },
    applyDesktopCapabilities: () => {}, bezDesktopState: null, changingConnection: false,
    setInterval, clearInterval,
  });
  return { api, get };
}

for (const [name, source] of pages) {
  test(name + " does not call Local mode running for the whole computer", () => {
    const { api } = fixture(source);
    const local = api.headerStatus({running: true, scope: "local", activeProxy: "off", vpn: {running: false}});
    assert.equal(local.ok, false);
    assert.match(local.text, /браузер идёт мимо Bez/);
    assert.deepEqual({...api.headerStatus({running: true, scope: "global", activeProxy: "http", vpn: {running: false}})}, {text: "Bez запущен", ok: true});
    assert.deepEqual({...api.headerStatus({running: true, scope: "local", activeProxy: "off", vpn: {running: true}})}, {text: "Bez запущен", ok: true});
    assert.deepEqual({...api.headerStatus({running: false, scope: "local"})}, {text: "Bez выключен", ok: false});
  });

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

  test(name + " keeps the Chrome site recovery controls from the old dashboard", () => {
    const { api, get } = fixture(source);
    api.renderBrowserRecovery({ capabilities: { actions: [] } });
    assert.equal(get("browser-recovery-section").hidden, true);
    api.renderBrowserRecovery({
      capabilities: { actions: ["browser-integration", "heal"] }, routing: { mode: "smart" }, running: true, connection: "vpn",
      browserRecovery: { supported: true, registered: true, managed: true, enabled: true },
    });
    assert.equal(get("browser-recovery-section").hidden, false);
    assert.equal(get("browser-link").textContent, "Отключить связь");
    assert.equal(get("browser-registration-status").textContent, "Связь с клиентом настроена.");
    assert.equal(get("browser-recovery-status").textContent, "Восстановление включено в Bez.");
    assert.equal((get("browser-heal-toggle") as unknown as { checked: boolean }).checked, true);
  });
}
