// Compare pure Rust login presentation with the exact legacy renderers.
// Synthetic strings only; does not import handlers or submit forms.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";
import { stripTypeScriptTypes } from "node:module";

const htmlSrc = new URL("../../../src/html.ts", import.meta.url);
const pagesSrc = new URL("../../../src/pages.ts", import.meta.url);
const shellFile = new URL("../src/presentation_assets/page-shell.html", import.meta.url);
const bodyFile = new URL("../src/presentation_assets/login-body.html", import.meta.url);
const titleMarker = "__BEZ_PAGE_TITLE_45B4__";
const bodyMarker = "__BEZ_PAGE_BODY_45B4__";
const errorMarker = "__BEZ_LOGIN_FIXTURE_ERROR_45B4__";
const [htmlSource, pageSource] = await Promise.all([readFile(htmlSrc, "utf8"), readFile(pagesSrc, "utf8")]);

function exactFunction(source, start, end) {
  const beginning = source.indexOf(start);
  assert.notEqual(beginning, -1, start);
  const boundary = end === null ? source.length : source.indexOf(end, beginning + start.length);
  assert.notEqual(boundary, -1, end);
  return source.slice(beginning, boundary).trim();
}

async function pureModule(functions) {
  const js = stripTypeScriptTypes(functions.join("\n"));
  return import("data:text/javascript;base64," + Buffer.from(js).toString("base64"));
}

const escape = exactFunction(htmlSource, "export function escapeHtml(", "export function sidebarHtml(");
const shell = exactFunction(htmlSource, "export function page(", null);
const login = exactFunction(pageSource, "export function loginPage(", "/** Public product entry point;");
const legacy = await pureModule([escape, shell, login]);
const bodyCapture = await pureModule([escape, "const page=(_title, body)=>body;", login]);
const expectedShell = legacy.page(titleMarker, bodyMarker);
assert.equal(expectedShell.split(titleMarker).length, 2);
assert.equal(expectedShell.split(bodyMarker).length, 2);

const sourceBody = bodyCapture.loginPage("admin", errorMarker);
const errorStart = sourceBody.indexOf('<div class="tag tag-error"');
const errorEnd = sourceBody.indexOf("</div>", errorStart) + "</div>".length;
assert.ok(errorStart >= 0);
assert.ok(sourceBody.slice(errorStart, errorEnd).includes(errorMarker));
const expectedBody = (sourceBody.slice(0,errorStart) + "__BEZ_LOGIN_ERROR_45B4__" + sourceBody.slice(errorEnd))
  .replace("BezVPN Admin", "__BEZ_LOGIN_TITLE_45B4__")
  .replace("Administrative access", "__BEZ_LOGIN_SUBTITLE_45B4__")
  .replace("/api/admin/login", "__BEZ_LOGIN_ACTION_45B4__");

if (process.argv[2] === "--refresh-snapshot") {
  await Promise.all([writeFile(shellFile, expectedShell), writeFile(bodyFile, expectedBody)]);
} else {
  assert.equal(await readFile(shellFile, "utf8"), expectedShell);
  assert.equal(await readFile(bodyFile, "utf8"), expectedBody);
  const executable = process.argv[2];
  if (executable) {
    for (const kind of ["admin", "user"]) {
      for (const error of ["", "Try again", "A < B & \"C\" 'D' > E __BEZ_LOGIN_ACTION_45B4__"]) {
        assert.equal(execFileSync(executable, [kind, error], {encoding:"utf8"}), legacy.loginPage(kind, error));
      }
    }
    console.log("Both Rust modes match all six synthetic legacy outputs byte-for-byte.");
  }
}
