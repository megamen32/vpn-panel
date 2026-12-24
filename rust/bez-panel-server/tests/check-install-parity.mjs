// Compare the neutral Rust renderer with the exact legacy markup functions.
// No live HTTP listener, application import, credentials or installation.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";
import { stripTypeScriptTypes } from "node:module";

const htmlSrc = new URL("../../../src/html.ts", import.meta.url);
const pagesSrc = new URL("../../../src/pages.ts", import.meta.url);
const snapshot = new URL("../src/presentation_assets/install.html", import.meta.url);
const marker = "https://bez-install-origin-fixture.invalid";
const [layoutSource, pageSource] = await Promise.all([
  readFile(htmlSrc, "utf8"),
  readFile(pagesSrc, "utf8"),
]);

function exactFunction(source, start, end) {
  const beginning = source.indexOf(start);
  assert.notEqual(beginning, -1, start);
  const boundary = end === null ? source.length : source.indexOf(end, beginning + start.length);
  assert.notEqual(boundary, -1, end);
  return source.slice(beginning, boundary).trim();
}

const escape = exactFunction(layoutSource, "export function escapeHtml(", "export function sidebarHtml(");
const shell = exactFunction(layoutSource, "export function page(", null);
const install = exactFunction(pageSource, "export function installPage(", "function endpointCheckboxes(");
const pureSource = stripTypeScriptTypes([escape, shell, install].join("\n"));
const legacy = await import("data:text/javascript;base64," + Buffer.from(pureSource).toString("base64"));
const expected = legacy.installPage(marker);
assert.equal(expected.split(marker).length, 3);

if (process.argv[2] === "--refresh-snapshot") {
  await writeFile(snapshot, expected, "utf8");
} else {
  assert.equal(await readFile(snapshot, "utf8"), expected);
  const executable = process.argv[2];
  if (executable) {
    for (const base of [
      "https://example.invalid/",
      "https://example.invalid:8443/prefix&name///",
      "http://[::1]:8080/",
      "https://example.invalid/a%20b",
    ]) {
      assert.equal(execFileSync(executable, [base], { encoding: "utf8" }), legacy.installPage(base), base);
    }
    console.log("Rust install output matches legacy for all four configured base URLs.");
  } else {
    console.log("Install template matches the legacy rendering byte-for-byte.");
  }
}
