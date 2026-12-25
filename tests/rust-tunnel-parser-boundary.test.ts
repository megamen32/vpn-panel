import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import test from "node:test";

test("the retired TypeScript utun parser is not part of the application sources", () => {
  assert.equal(existsSync(new URL("../src/active-tunnels.ts", import.meta.url)), false);
});
