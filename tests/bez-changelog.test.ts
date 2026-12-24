import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { BEZ_CLIENT_VERSION } from "../src/bez-version.js";

// A client version is released only with its own changelog section.
test("CHANGELOG.md has a section for the current client version", () => {
  const changelog = readFileSync(new URL("../CHANGELOG.md", import.meta.url), "utf8");
  const heading = new RegExp("^## " + BEZ_CLIENT_VERSION.replaceAll(".", "\\.") + " — ", "m");
  assert.match(changelog, heading, "Add a '## " + BEZ_CLIENT_VERSION + " — <date>' section to CHANGELOG.md");
});
