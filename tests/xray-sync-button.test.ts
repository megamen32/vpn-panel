import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

test("Xray Sync reports a rejected 503 and does not reload", async () => {
  const page = await readFile(new URL("../rust/bez-panel-server/src/sessions/vps_page.rs", import.meta.url), "utf8");
  const button = page.split("\n").find(line => line.includes("onclick=") && line.includes("/api/admin/vps/xray/sync-clients"));
  assert.ok(button);
  const template = button.match(/onclick="([^"]+)"/)?.[1];
  assert.ok(template);
  // format! renders doubled braces as the actual JavaScript braces.
  const handler = template.replaceAll("{{", "{").replaceAll("}}", "}");
  const run = new Function("postJson", "vpsQ", "showToast", "alert", "setTimeout", "location",
    `return ${handler};`);
  const alerts: string[] = [];
  let reloaded = false;
  await run(
    async (url: string) => {
      assert.equal(url, "/api/admin/vps/xray/sync-clients?vps=fixture");
      throw new Error("503 unavailable");
    },
    () => "?vps=fixture",
    () => { throw new Error("unexpected success"); },
    (message: string) => alerts.push(message),
    (callback: () => void) => callback(),
    { reload: () => { reloaded = true; } },
  );
  assert.deepEqual(alerts, ["Error: 503 unavailable"]);
  assert.equal(reloaded, false);
});
