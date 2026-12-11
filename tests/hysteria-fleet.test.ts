import test from "node:test";
import assert from "node:assert/strict";
import { forEachFleetTarget } from "../scripts/hysteria-fleet.mjs";

test("one unreachable server does not prevent synchronization of the other server", () => {
  const attempted: string[] = [];
  const failures = forEachFleetTarget(["usa", "finland"], (target: string) => {
    attempted.push(target);
    if (target === "usa") throw new Error("connection failed");
  });
  assert.deepEqual(attempted, ["usa", "finland"]);
  assert.equal(failures.length, 1);
  assert.match(failures[0].message, /connection failed/);
});
