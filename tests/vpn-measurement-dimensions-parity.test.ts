import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { ZodError } from "zod";
import { fileURLToPath } from "node:url";
import { getInfrastructureConfig } from "../src/infrastructure-config.js";
import { parseVpnTestEvent } from "../src/vpn-test-telemetry.js";

process.env.VPN_PANEL_INFRA_CONFIG = fileURLToPath(new URL("../config/infrastructure.example.json", import.meta.url));

const field = (value: string): string | boolean | null | undefined => {
  if (value === "-") return undefined;
  if (value === "!null") return null;
  if (value === "!bool") return true;
  return value;
};

function errorClass(error: ZodError): string {
  const issue = error.issues[0];
  const field = issue?.path.at(-1);
  if (field === "networkClass") return "bad-network-class";
  if (field === "wireMethod") return "bad-wire-method";
  if (field === "executionHostAddress") return "bad-address-type";
  if (field === "executionLocality") return "bad-locality-value";
  const message = issue?.message ?? "";
  const wireClass = /requires networkClass ([^,]+),/.exec(message)?.[1];
  if (wireClass) return "wire-class:" + wireClass;
  if (message.includes("must be supplied together")) return "incomplete-pair";
  const locality = /execution locality must be (local|non-local) for /.exec(message)?.[1];
  if (locality) return "locality:" + locality;
  throw error;
}

test("actual server measurement parser matches the Rust ingress dimension corpus", async () => {
  const text = await readFile(new URL("../rust/bez-autoheal/fixtures/server-measurement-dimensions.tsv", import.meta.url), "utf8");
  for (const line of text.trimEnd().split("\n").slice(1)) {
    const [label, wireMethod, networkClass, address, locality, expected] = line.split("\t");
    const symbolicAddress = field(address);
    const executionHostAddress = typeof symbolicAddress === "string" && symbolicAddress.startsWith("fake-local")
      ? symbolicAddress.replace(/^fake-local/, getInfrastructureConfig().networkMap.testHostAddress) : symbolicAddress;
    const target = {
      id: "fixture", networkClass, client: "xray", accessMethod: "http-proxy", wireMethod,
      hostRole: "mac", executionHostAddress, executionLocality: field(locality),
      // A newer collector's unrelated metadata must pass through unchanged.
      collectorExtra: "synthetic",
    };
    let actual: string;
    try {
      const parsed = parseVpnTestEvent({
        schemaVersion: 1, eventId: "fixture", runId: "fixture", sequence: 1,
        timestamp: "2026-01-01T00:00:00Z", type: "run_started", profile: "health", target, payload: {},
      });
      assert.equal(parsed.target.collectorExtra, "synthetic");
      actual = "ok:" + parsed.target.networkClass + "/" + (parsed.target.executionLocality ?? "-");
    } catch (error) {
      if (!(error instanceof ZodError)) throw error;
      actual = errorClass(error);
    }
    assert.equal(actual, expected, label);
  }
});
