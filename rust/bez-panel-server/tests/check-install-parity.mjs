import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { pathToFileURL } from "node:url";

// Frozen from the original installPage on 5d01d07, not regenerated from a new renderer.
export const installFixtures = [
  ["https://bez-install-origin-fixture.invalid", 46047, "6ffb076611c31aeee6db320e237ef7cc004b8804a733bb1db8fad100351cf76f"],
  ["https://example.invalid/", 46009, "9890c9e98303f10c6e83ade171886d809b03c68c79b5e308a34c95bdb206a95a"],
  ["https://example.invalid:8443/prefix&name///", 46051, "41a0e1d057e40fcab1473af76c9299c6c8aa413263ba0a75a321fd91f5666645"],
  ["http://[::1]:8080/", 45997, "f7cbd0a0539e52b1b45ee2fe85069664af52a79d488539515dfbe425fc0c15b3"],
  ["https://example.invalid/a%20b", 46021, "e7109d072126f5830e1e1d617099e27944be5f76410cd3da8c355896a00e5b6b"],
  ["HTTPS://EXAmple.Invalid./A;B", 46019, "45f61ef7f7f261faad17eb477f3591f9875cff50b73102008b4ace979bbcadcc"],
];
export const invalidInstallOrigins = [
  "", "ftp://example.invalid", "https://user@example.invalid", "https://example.invalid/?p=1",
  "https://example.invalid/path#ref", "https://example.invalid/quote'", "https://example.invalid/\"quote",
  "https://example.invalid/&#39;", "https://example.invalid/a b", "https://example.invalid/a\n",
  "https://example.invalid/\\path", "https://example.invalid/%no", "https://example.invalid:65536",
  "https://[fe80::a%eth0]/", "https://-host.invalid", "https://host.invalid./..%2", "https://host.invalid//\n",
];

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const marker = installFixtures[0][0];
  const template = await readFile(new URL("../src/presentation_assets/install.html", import.meta.url));
  assert.equal(template.toString().split(marker).length, 3);
  assert.equal(template.length, installFixtures[0][1]);
  assert.equal(createHash("sha256").update(template).digest("hex"), installFixtures[0][2]);
  const executable = process.argv[2];
  if (executable) {
    for (const [origin, bytes, sha] of installFixtures) {
      const html = execFileSync(executable, [origin]);
      assert.equal(html.length, bytes, origin);
      assert.equal(createHash("sha256").update(html).digest("hex"), sha, origin);
    }
    for (const origin of invalidInstallOrigins) {
      const rejected = spawnSync(executable, [origin]);
      assert.equal(rejected.status, 2, JSON.stringify(origin));
      assert.equal(rejected.stdout.length, 0, JSON.stringify(origin));
    }
  }
  console.log("Install template preserves the frozen legacy HTML; supplied Rust renderer also checked when present.");
}
