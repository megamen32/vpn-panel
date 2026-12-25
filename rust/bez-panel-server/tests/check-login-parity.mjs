// Frozen presentation contract from the exact retired TypeScript renderer in ed63579.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";

const escapedError = "A < B & \"C\" 'D' > E __BEZ_LOGIN_ACTION_45B4__";
export const loginFixtures = [
  ["admin", "", 40330, "4b712696ab2393e014162e5ecae843f36a707e5d1b95c7a94b9966850d71fdc2"],
  ["admin", "bad credentials", 40428, "bb467e8f05a296e9b964862babc06c272a0b7e31cedef8f5abe945ca33d8289f"],
  ["user", "", 40306, "205151a3267914c3136cfd1b76519ceb7940522947c2aee7394c35432f69f3e0"],
  ["user", "bad credentials", 40404, "0da9cb509f68c6451e4e6f1330d66c400bff0699e8667b446bb6cbd74de75294"],
];
const rustOnly = [
  ["admin", escapedError, 40486, "5e5ca15b5433047915527dbe668165d103771a7dbddc0980a9220a93072f7c20"],
  ["user", escapedError, 40462, "0de18f293ac38fef4d03d793eaa04adb213a96f01dac5205fb1f73b206e68a24"],
];
export const loginAssets = [
  ["login-body", 843, "e11e9183f926105b80cd97dbde408bf9c9ba951cfc1700b6596bf77428366417"],
  ["page-shell", 39571, "32c97639c3be7d2443c7dce7b9a4752cbc95b935d7e96340c5a53f1009b12582"],
];
function assertBytes(html, size, hash, label) {
  assert.equal(html.length, size, label);
  assert.equal(createHash("sha256").update(html).digest("hex"), hash, label);
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  for (const [asset, size, hash] of loginAssets) {
    const html = await readFile(new URL("../src/presentation_assets/" + asset + ".html", import.meta.url));
    assertBytes(html, size, hash, asset);
  }
  const executable = process.argv[2];
  if (executable) {
    for (const [kind, error, size, hash] of [...loginFixtures, ...rustOnly]) {
      assertBytes(execFileSync(executable, [kind, error]), size, hash, kind + ":" + error);
    }
  }
  console.log("Canonical login assets preserve the frozen legacy contract.");
}
