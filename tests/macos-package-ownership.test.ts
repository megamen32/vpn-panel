import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

const CLIENT_TOKEN = "client-token";
const buildScript = fileURLToPath(new URL("../scripts/build-desktop-installers.mjs", import.meta.url));

test("the macOS package installs the payload as root with readable modes", async () => {
  const source = await readFile(buildScript, "utf8");
  // The recommended ownership maps the system domain to root:wheel. "preserve"
  // would archive the ownership of the builder and break the trust gate.
  assert.match(source, /"--ownership","recommended"/);
  assert.doesNotMatch(source, /"--ownership","preserve/);
  assert.match(source, /normalizePayloadModes\(payload\)/);
  assert.match(source, /await chmod\(full,\(mode&0o111\)\?0o755:0o644\)/);
  // Extended attributes would be archived as AppleDouble files.
  assert.match(source, /"\/usr\/bin\/xattr",\["-cr",payload\]/);
});
