import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import vm from "node:vm";
import ts from "typescript";
import type { DbPool } from "../src/db.js";
import {
  renderLanSmartEdgeWithTelegramTproxy,
  withRegionalFiHysteria2TelegramLane,
  withRegionalFiTelegramLane,
} from "../src/lan-smart-edge.js";
import { runMigrations } from "../src/migrations.js";
import { loadTelegramTransparentLaneConfig } from "../src/telegram-transparent-lane.js";
import { server88FixtureConfig } from "./fixtures/server88-config.js";

test("preserved FI Telegram lanes retain US fallback and win over the generic US group", async () => {
  const base = await server88FixtureConfig();
  const before = JSON.stringify(base);
  const regional = {
    outbounds: [
      { tag: "to-fi-reality", protocol: "vless", streamSettings: { sockopt: { dialerProxy: "to-fi-ssh-dialer" } } },
      { tag: "to-fi-ssh-dialer", protocol: "socks" },
      { tag: "to-fi-hysteria2", protocol: "hysteria2" },
      { tag: "unrelated-diagnostic", protocol: "blackhole" },
    ],
  };
  const telegram = await loadTelegramTransparentLaneConfig();
  for (const [render, first, expectedFi] of [
    [withRegionalFiTelegramLane, "to-fi-reality", ["to-fi-reality", "to-fi-ssh-dialer"]],
    [withRegionalFiHysteria2TelegramLane, "to-fi-hysteria2", ["to-fi-hysteria2"]],
  ] as const) {
    const result = render(base, regional) as typeof base;
    const selected = result.routing.balancers.find((item) => item.tag === "telegram-auto")!;
    assert.deepEqual(selected.selector, [first, "to-us-reality", "to-us-cdn", "to-us-cdn2", "to-us-xhttp-h2"]);
    assert.equal(selected.fallbackTag, first);
    assert.deepEqual(result.outbounds.filter((item) => item.tag.startsWith("to-fi-")).map((item) => item.tag), expectedFi);
    assert.equal(result.outbounds.some((item) => item.tag === "unrelated-diagnostic"), false);
    assert.equal(result.observatory.probeUrl, "https://t.me/s/telegram");
    const edge = renderLanSmartEdgeWithTelegramTproxy(result, "192.0.2.44", telegram);
    assert.equal(edge.routing.rules.find((rule) => rule.inboundTag?.includes("in-tproxy-telegram"))?.balancerTag, "telegram-auto");
    assert.throws(() => render(base, { outbounds: [] }), /requires/);
    assert.throws(() => render({ ...base, routing: { ...base.routing, balancers: [] } }, regional), /US fallback/);
  }
  assert.equal(JSON.stringify(base), before);
});

test("endpoint-report migration keeps account and installation identity and accepted strategies", async () => {
  const queries: string[] = [];
  await runMigrations({ query: async (sql: string) => { queries.push(sql); return { rows: [] }; } } as unknown as DbPool);
  const ddl = queries.join("\n").match(/create table if not exists bez_endpoint_reports \([\s\S]*?\n    \);/)?.[0];
  assert.ok(ddl);
  assert.match(ddl, /account_id bigint not null references accounts\(id\) on delete cascade/);
  assert.match(ddl, /installation uuid not null/);
  assert.match(ddl, /primary key \(account_id, installation\)/);
  assert.match(ddl, /strategy in \('leastping', 'maxspeed'\)/);
  assert.match(ddl, /samples jsonb not null/);
});

test("persistent owner stop blocks start, reload and scope rebuild, including unknown running state", async () => {
  const source = await readFile(new URL("./fixtures/router-owner-stop.ts", import.meta.url), "utf8");
  const ast = ts.createSourceFile("router-desync.ts", source, ts.ScriptTarget.ES2022, true);
  const names = ["ownerDisabledDesync", "rebuildScopeSet", "runRouterDesyncAction"];
  const declarations = ast.statements.filter((node): node is ts.FunctionDeclaration =>
    ts.isFunctionDeclaration(node) && Boolean(node.name && names.includes(node.name.text)));
  assert.equal(declarations.length, names.length);
  const code = ts.transpileModule(declarations.map((node) => node.getText(ast).replace(/^export /, "")).join("\n"), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.None },
  }).outputText;
  const calls: string[] = [];
  let flag: "present" | "ENOENT" | "EACCES" = "present";
  const context = vm.createContext({
    readFile: async () => {
      if (flag !== "present") throw Object.assign(new Error("fixture"), { code: flag });
      return Buffer.from("disabled");
    },
    readRouterDesyncStatus: async () => ({ serviceRunning: false, plan: { tableName: "zapret" } }),
    routerRead: async (command: string) => { calls.push(command); return ""; },
    routerExec: async (command: string) => { calls.push(command); return { code: 0, stderr: "" }; },
    audit: async () => undefined,
    setTimeout: (callback: () => void) => { callback(); return 0; },
    RESTART_TIMEOUT_MS: 60_000, WRITE_TIMEOUT_MS: 30_000,
  });
  const functions = vm.runInContext(code + "\n({ownerDisabledDesync,rebuildScopeSet,runRouterDesyncAction})", context) as {
    ownerDisabledDesync(): Promise<boolean>;
    rebuildScopeSet(plan: { rebuild: string; tableName?: string }, running: boolean | null): Promise<string>;
    runRouterDesyncAction(action: string, actor: string): Promise<{ ok: boolean; message: string }>;
  };
  for (const action of ["start", "reload"]) {
    const result = await functions.runRouterDesyncAction(action, "fixture");
    assert.equal(result.ok, false);
    assert.match(result.message, /disabled by the owner/);
  }
  assert.match(await functions.rebuildScopeSet({ rebuild: "delete-table-restart" }, true), /disabled by the owner/);
  assert.match(await functions.rebuildScopeSet({ rebuild: "create-ipset" }, true), /disabled by the owner/);
  assert.equal(calls.length, 0);
  assert.equal((await functions.runRouterDesyncAction("stop", "fixture")).ok, true);
  assert.match(calls.pop()!, /zapret stop/);
  flag = "EACCES";
  assert.equal(await functions.ownerDisabledDesync(), true);
  flag = "ENOENT";
  assert.equal(await functions.ownerDisabledDesync(), false);
  assert.match(await functions.rebuildScopeSet({ rebuild: "delete-table-restart" }, null), /stopped/);
  assert.match(await functions.rebuildScopeSet({ rebuild: "delete-table-restart" }, false), /stopped/);
  assert.equal(calls.length, 0);
  await functions.rebuildScopeSet({ rebuild: "delete-table-restart", tableName: "zapret" }, true);
  assert.match(calls[0], /nft delete table inet zapret.*zapret restart/);
});

test("preserved deployment assets retain owner stop, current Telegram group and the required FI forward unit", async () => {
  for (const suffix of ["service", "timer"]) {
    const unit = await readFile(new URL("../deploy/server-100/systemd/vpn-panel-router-desync-refresh." + suffix, import.meta.url), "utf8");
    assert.match(unit, /^ConditionPathExists=!\/etc\/vpn-panel\/router-desync-disabled$/m);
  }
  const yaml = await readFile(new URL("../deploy/haos/transparent-smart-edge-addon/config.yaml", import.meta.url), "utf8");
  const version = /^version: "(\d+)\.(\d+)\.(\d+)"$/m.exec(yaml);
  assert.ok(version, "the release version must be explicit");
  assert.ok(Number(version[1]) > 0 || (Number(version[1]) === 0 && (Number(version[2]) > 1 || (Number(version[2]) === 1 && Number(version[3]) >= 36))),
    "the release must retain the Telegram fix from 0.1.36");
  assert.match(yaml, /^  telegram_outbound_tag: "telegram-auto"$/m);
  const script = await readFile(new URL("../scripts/deploy-server44-lan-smart-edge.sh", import.meta.url), "utf8");
  assert.match(script, /LAN_SMART_EDGE_INCLUDE_FI=1 LAN_SMART_EDGE_FI_MODE=reality/);
  assert.match(script, /vpn-fi-ssh-via-us-to-server44\.service/);
  const unit = await readFile(new URL("../deploy/server-100/systemd/vpn-fi-ssh-via-us-to-server44.service", import.meta.url), "utf8");
  assert.match(unit, /^Requires=vpn-fi-ssh-via-us\.service$/m);
  assert.match(unit, /-o ExitOnForwardFailure=yes.*-R 127\.0\.0\.1:14220:127\.0\.0\.1:14220 server-44/);
});
