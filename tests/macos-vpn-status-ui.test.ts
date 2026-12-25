import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";
import { macosBezWebUiPython } from "../src/macos-installer.js";

const sources = [
  ["canonical Advanced page", macosBezWebUiPython("https://bez.invalid")],
  ["embedded Rust Advanced page", readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/web/assets/advanced.html", import.meta.url), "utf8")],
] as const;

class Element {
  textContent = "";
  hidden = false;
  disabled = false;
  open = false;
  value = "";
  dataset: Record<string, string> = {};
  classes = new Set<string>();
  attributes = new Map<string, string>();
  classList = {
    toggle: (name: string, value: boolean) => value ? this.classes.add(name) : this.classes.delete(name),
  };
  parentElement = { classList: this.classList };
  setAttribute(name: string, value: string) { this.attributes.set(name, value); }
}

function render(source: string, vpn: Record<string, unknown>) {
  const start = source.indexOf("function render(data) {");
  const end = source.indexOf("\nfunction renderAutoHeal(", start);
  assert.ok(start >= 0 && end > start, "the shipped dashboard renderer must be present");
  const nodes = new Map<string, Element>();
  const element = (id: string) => {
    if (!nodes.has(id)) nodes.set(id, new Element());
    return nodes.get(id)!;
  };
  const noOp = () => {};
  runInNewContext(source.slice(start, end) + "\nrender(data);", {
    document: { getElementById: element, querySelectorAll: () => [] },
    data: {
      running: true, profile: "smart", scope: "global", activeProxy: null,
      connection: vpn.running === true && vpn.readbackAvailable !== false ? "vpn" : "unknown",
      vpn, proxy: { http: "127.0.0.1:28109", socks: "127.0.0.1:28108" },
      smartDns: { configured: false }, endpoint: {}, measurements: {},
    },
    current: null, activePage: "advanced", quickBusy: false, changingConnection: false,
    updateView: false, profileNames: { smart: "Smart" },
    renderSupport: noOp, renderExitCountry: noOp, renderRouteHistory: noOp,
    renderDashboardQuality: noOp, sectionNotice: noOp, refreshXrayPolicy: noOp,
    updateLatestEndpointChecks: noOp, renderEndpoints: noOp,
    renderModeGuidance: noOp, renderCustomStatus: noOp, applyDesktopCapabilities: noOp,
    renderPacFacts: noOp, renderWsl: noOp, renderBrowserRecovery: noOp, renderTransition: () => false, watchTransition: noOp, bezDesktopState: null,
    headerStatus: (state: {running: boolean}) => ({text: state.running ? "Bez запущен" : "Bez выключен", ok: state.running}),
  });
  return element;
}

for (const [name, source] of sources) {
  test(name + " distinguishes unknown VPN readback from a stopped tunnel", () => {
    for (const vpn of [
      { running: null, state: "unknown", readbackAvailable: false },
      { running: null, state: "unavailable", readbackAvailable: false },
      { running: false, state: "unknown", readbackAvailable: false },
      { running: true, state: "running", readbackAvailable: false },
      { running: null, state: "error", error: "Tunnel readback failed" },
    ]) {
      const node = render(source, { installed: true, nativeAvailable: true, ...vpn });
      assert.equal(node("fact-vpn").textContent, "Состояние неизвестно");
      assert.match(node("vpn-text").textContent, /неизвестно|недоступна|Не удалось проверить/);
      assert.doesNotMatch(node("vpn-text").textContent, /выключен|не установлены/i);
      if ("error" in vpn) assert.ok(node("vpn-text").textContent.includes(vpn.error));
      assert.equal(node("vpn-dot").classes.has("running"), false);
      assert.equal(node("vpn-switch").hidden, true);
      assert.equal(node("vpn-on").hidden, true);
      assert.equal(node("vpn-off").hidden, false, "explicit cleanup remains available");
      assert.equal(node("vpn-inline").hidden, false, "the unknown-state controls are visible");
      assert.doesNotMatch(node("mode-help").textContent, /Bez не проксирует трафик/);
    }
  });

  test(name + " preserves observed running, stopped and legacy VPN states", () => {
    for (const state of ["off", "configured"]) {
      const node = render(source, { running: false, state, readbackAvailable: true, installed: true });
      assert.equal(node("fact-vpn").textContent, "Выключен");
      assert.equal(node("vpn-text").textContent, "Туннель выключен");
      assert.equal(node("vpn-dot").classes.has("running"), false);
      assert.equal(node("vpn-on").hidden, false);
      assert.equal(node("vpn-off").hidden, true);
    }
    for (const backend of ["xray", "sing-box"]) {
      const node = render(source, { running: true, state: "running", readbackAvailable: true,
        backend, interface: "utun7", installed: true, nativeAvailable: true });
      assert.equal(node("fact-vpn").textContent, backend === "xray" ? "Xray TUN" : "sing-box TUN");
      assert.equal(node("vpn-text").textContent, backend === "xray" ? "Xray · utun7" : "sing-box → Xray");
      assert.equal(node("vpn-dot").classes.has("running"), true);
      assert.equal(node("vpn-on").hidden, true);
      assert.equal(node("vpn-off").hidden, false);
      assert.equal(node("vpn-switch").hidden, false);
    }
    const legacy = render(source, { running: false, installed: false });
    assert.equal(legacy("fact-vpn").textContent, "Не установлен");
    assert.equal(legacy("vpn-text").textContent, "Компоненты туннеля не установлены");
  });
}
