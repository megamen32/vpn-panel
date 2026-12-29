import { readFile, writeFile } from "node:fs/promises";
import assert from "node:assert/strict";
import type { ServiceCatalog } from "../src/service-catalog.js";

const catalog: ServiceCatalog = {
  schemaVersion: 2,
  updatedAt: "2024-01-01T00:00:00Z",
  description: "draft",
  services: [
    {
      id: "telegram",
      label: "Telegram",
      enabled: true,
      domains: [{ match: "suffix", value: "telegram.org" }],
      workIn: "both",
      routeTo: { kind: "vps-pool", allowedVpsIds: ["vpn2"], onNoHealthyTarget: "direct" },
    },
  ],
};

export async function checkCatalog(base: string, file: string) {
  await writeFile(file, JSON.stringify(catalog));
  const read = async (): Promise<ServiceCatalog> => JSON.parse(await readFile(file, "utf8"));
  const url = `${base}/api/admin/service-catalog`;
  const headers = { cookie: "DEMO-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKL" };
  const submit = async (fields: string, status: number) => {
    const body = new URLSearchParams(fields);
    body.set("revision", (await read()).updatedAt);
    body.set("serviceId", "telegram");
    const response = await fetch(url, { method: "POST", headers, body, redirect: "manual" });
    assert.equal(response.status, status, `${fields}: ${await response.text()}`);
    if (status === 303) assert.equal(response.headers.get("location"), "/admin/smart-dns#service-catalog");
    return (await read()).services[0];
  };
  assert.equal((await fetch(`${url}/plan`, { headers })).status, 200);
  const service = await submit("enabled=on&workInLan=on&workInExternal=on&routeKind=vps-pool&allowedVpsIds=vusa&allowedVpsIds=vpn2", 303);
  assert.equal(service.workIn, "both");
  assert.deepEqual(service.routeTo, { kind: "vps-pool", allowedVpsIds: ["vusa", "vpn2"], onNoHealthyTarget: "direct" });
  assert.equal(service.enabled, true);

  const direct = await submit("workInLan=on&routeKind=direct&allowedVpsIds=vusa", 303);
  assert.equal(direct.workIn, "lan-only");
  assert.deepEqual(direct.routeTo, { kind: "direct" });
  assert.equal(direct.enabled, false);
  const before = await read();
  await submit("routeKind=direct", 400);
  assert.deepEqual(await read(), before);
}
