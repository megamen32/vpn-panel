import { test } from "node:test";
import assert from "node:assert/strict";
import { smartDnsModeClients, smartDnsModeClientId } from "../src/smart-dns-modes.js";

test("both DNS modes retain the existing identity and expose a distinct selective identity", () => {
  const id = "a".repeat(48);
  const modes = smartDnsModeClients({ account_id: "1", login: "u", display_name: "U", client_id: id, enabled: true });
  assert.equal(modes[0].clientId, id);
  assert.equal(modes[0].mode, "non_ru_via_proxy");
  assert.equal(modes[0].defaultRoute, "proxy");
  assert.equal(modes[1].clientId, `smart-${id}`);
  assert.equal(modes[1].mode, "smart");
  assert.equal(modes[1].defaultRoute, "direct");
  assert.ok(modes[1].clientId.length <= 63);
  assert.equal(smartDnsModeClientId(id, "smart"), modes[1].clientId);
});
