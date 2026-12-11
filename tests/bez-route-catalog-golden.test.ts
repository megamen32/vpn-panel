import test from "node:test";
import assert from "node:assert/strict";
import { useInfrastructureFixture } from "./infrastructure-fixture.js";
import type { Endpoint } from "../src/types.js";

// Keep this independent deployment aligned with the Rust route catalog fixture.
useInfrastructureFixture(config => {
  const entry = config.vpsRegistry.find(item => item.id === "finland");
  const exit = config.vpsRegistry.find(item => item.id === "vpn2");
  assert.ok(entry && exit);
  entry.publicIp = "192.0.2.21";
  exit.publicIp = "198.51.100.22";
  exit.countryCode = "DE";
});
const { buildRouteCatalog } = await import("../src/bez-route-catalog.js");

test("server catalog digest matches the Rust generic route fixture", () => {
  const endpoint: Endpoint = {
    id: "renamed-route", label: "German exit", kind: "hysteria2",
    address: "192.0.2.21", port: 24444, profile_id: "renamed-route",
    enabled: true, sort_order: 0,
    config: { public_catalog: true, exit_vps_id: "vpn2", relay_entry: true },
  };
  const catalog = buildRouteCatalog({ endpoints: [endpoint] });
  assert.equal(catalog.revision, "a6b6cec1b63e0ff0f79bfb2807679cba2dd04c16bbc4ffdf2454972c3585062f");
});
