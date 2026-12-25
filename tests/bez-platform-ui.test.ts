import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";
import { macosBezWebUiPython } from "../src/macos-installer.js";
import { BEZ_DASHBOARD_HTML } from "../src/bez-web-ui.js";

const pages = [
  ["generated Advanced", macosBezWebUiPython("https://bez.invalid")],
  ["native Advanced", readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/web/assets/advanced.html", import.meta.url), "utf8")],
  ["shared dashboard", BEZ_DASHBOARD_HTML],
] as const;

type Button = Node & { querySelector: (selector: string) => Node; classList: { toggle: (name: string, on: boolean) => void }; marks: Set<string> };
type Node = { hidden: boolean; disabled: boolean; textContent: string; dataset: Record<string, string> };
function fixture(source: string, request: (path: string) => Promise<unknown> = async () => { throw Error("unexpected request"); }) {
  const start = source.indexOf("/* shared-desktop-capabilities:start */");
  const end = source.indexOf("/* shared-desktop-capabilities:end */", start);
  assert.ok(start >= 0 && end > start, "the shipped page must use the native capability contract");
  const nodes = new Map<string, Node>();
  const get = (id: string) => {
    if (!nodes.has(id)) nodes.set(id, { hidden: false, disabled: false, textContent: "", dataset: {} });
    return nodes.get(id)!;
  };
  const connections = ["off", "local", "global", "vpn", "smart-dns"];
  const buttons = connections.map(value => { 
    const node = get("mode-" + value) as Button;
    node.dataset.connection = value;
    get(value + "-description").textContent = "usual " + value;
    node.querySelector = () => get(value + "-description");
    node.marks = new Set();
    node.classList = { toggle: (name, on) => { if (on) node.marks.add(name); else node.marks.delete(name); } };
    return node;
  });
  const document = {
    getElementById: get,
    querySelectorAll(selector: string) {
      if (selector === ".mode-tab[data-connection]") return buttons;
      if (selector === 'a[href="#hosts"]') return [get("hosts-link")];
      if (selector === 'a[href="#networks"]') return [get("networks-link")];
      throw Error("unexpected selector: " + selector);
    },
  };
  const api = runInNewContext(source.slice(start, end) + "\n({apply:applyDesktopCapabilities,load:loadDesktopCapabilities,supports:bezDesktopSupports})", { document, request });
  return { api, get, buttons };
}
const windows = {
  platform: "windows", network: { available: false },
  capabilities: { connections: ["off", "local", "global"], actions: ["connection", "profile", "off", "auto-update"] },
};
const full = {
  platform: "macos-arm64", network: { available: true },
  capabilities: { connections: ["off", "local", "global", "vpn", "smart-dns"], actions: ["connection", "hosts-target"] },
};

for (const [name, source] of pages) {
  test(name + " exposes only supported Windows connections and hides unavailable OS actions", () => {
    const ui = fixture(source);
    ui.api.apply(null);
    assert.ok(ui.buttons.every(node => node.hidden && node.disabled));
    ui.api.apply(windows);
    for (const value of ["off", "local", "global"]) {
      assert.equal(ui.get("mode-" + value).hidden, false);
      assert.equal(ui.get("mode-" + value).disabled, false);
    }
    for (const id of ["mode-vpn", "mode-smart-dns", "vpn-inline", "vpn-on", "vpn-off", "vpn-switch", "mode-recommendation", "connection-compare", "connection-compare-hint", "smart-dns-health-settings", "hosts", "hosts-link", "networks", "networks-link"])
      assert.equal(ui.get(id).hidden, true, id);
    assert.equal(ui.get("fact-vpn").textContent, "Недоступен на этой платформе");
    assert.match(ui.get("client-label").textContent, /Windows/);
    for (const button of ui.buttons) button.disabled = false;
    ui.api.apply(undefined, false);
    assert.equal(ui.get("mode-vpn").disabled, true, "clearing a busy operation cannot enable an unsupported connection");
  });

  test(name + " follows capabilities instead of hardcoding available features by OS name", () => {
    const ui = fixture(source);
    ui.api.apply(windows);
    ui.api.apply({ ...full, platform: "windows" });
    assert.ok(ui.buttons.every(node => !node.hidden && !node.disabled));
    for (const id of ["hosts", "hosts-link", "networks", "networks-link", "mode-recommendation", "connection-compare"])
      assert.equal(ui.get(id).hidden, false, id);
    for (const button of ui.buttons) button.disabled = button.dataset.connection !== "off";
    ui.api.apply(undefined, true);
    assert.equal(ui.get("mode-off").disabled, false, "the existing stop escape stays usable during a connection change");
    assert.equal(ui.get("mode-global").disabled, true);
    ui.api.apply(undefined, false);
    assert.equal(ui.get("mode-global").disabled, false);
  });

  test(name + " coalesces capability reads and retries a failed or malformed response", async () => {
    const calls: string[] = [];
    let response: unknown = { capabilities: {} };
    const ui = fixture(source, async path => { calls.push(path); return response; });
    const failed = await Promise.allSettled([ui.api.load(), ui.api.load()]);
    assert.equal(calls.length, 1);
    assert.ok(failed.every(result => result.status === "rejected"));
    assert.equal(ui.api.supports("connections", "vpn"), false);
    response = windows;
    await ui.api.load();
    await ui.api.load();
    assert.deepEqual(calls, ["/api/v1/state", "/api/v1/state"]);
    assert.equal(ui.api.supports("connections", "global"), true);
    assert.equal(ui.api.supports("connections", "vpn"), false);
  });
}

// Protects: a mode that this computer cannot use now says why, and becomes an
// ordinary one again as soon as it can be used.
test("native Advanced explains an unavailable mode instead of hiding it", () => {
  const ui = fixture(pages[1][1]);
  const reason = "Полному VPN один раз нужен пароль администратора";
  ui.api.apply({ ...windows, capabilities: { ...windows.capabilities, unavailable: { vpn: reason } } });
  const vpn = ui.get("mode-vpn") as Button;
  assert.deepEqual([vpn.hidden, vpn.disabled, vpn.marks.has("unavailable")], [false, true, true]);
  assert.equal(ui.get("vpn-description").textContent, reason);
  assert.equal(ui.get("fact-vpn").textContent, reason);
  assert.equal(ui.get("mode-smart-dns").hidden, true, "no reason, no button");
  ui.api.apply(full);
  assert.deepEqual([vpn.hidden, vpn.disabled, vpn.marks.has("unavailable")], [false, false, false]);
  assert.equal(ui.get("vpn-description").textContent, "usual vpn");
});
