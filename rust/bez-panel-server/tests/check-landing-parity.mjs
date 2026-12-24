// Compare the neutral Rust fixture with the actual legacy markup functions.
// No live Fastify listener, app import, secrets or production configuration.
import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { stripTypeScriptTypes } from "node:module";

const htmlSrc = new URL("../../../src/html.ts", import.meta.url);
const pagesSrc = new URL("../../../src/pages.ts", import.meta.url);
const snapshot = new URL("../src/presentation_assets/landing.html", import.meta.url);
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
const landing = exactFunction(pageSource, "export function landingPage(", "/** Public, token-safe");
const pureSource = stripTypeScriptTypes([escape, shell, landing].join("\n"));
const legacy = await import("data:text/javascript;base64," + Buffer.from(pureSource).toString("base64"));
const expected = legacy.landingPage("https://example.invalid/");
assert.equal(legacy.landingPage("https://example.invalid/<script>"), expected);
assert.equal(legacy.landingPage("https://other.invalid////"), expected);
assert.ok(!expected.includes("example.invalid"));

if (process.argv[2] === "--refresh-snapshot") {
  await writeFile(snapshot, expected, "utf8");
} else {
  assert.equal(await readFile(snapshot, "utf8"), expected);
  console.log("Landing HTML matches the legacy rendering byte-for-byte.");
}
