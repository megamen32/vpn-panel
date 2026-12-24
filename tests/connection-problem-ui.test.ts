// Protects: a person sees one sentence about a broken connection on the page
// served by the client, and the sentence disappears once the connection works.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

const page = readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/web/assets/advanced.html", import.meta.url), "utf8");

test("the client page shows why the connection failed until it recovers", () => {
  const start = page.indexOf("function renderConnectionProblem(");
  const source = page.slice(start, page.indexOf("\n}", start) + 2);
  const box = { textContent: "", hidden: true };
  const show = (check: unknown) => runInNewContext(source + "\nrenderConnectionProblem(check);", {
    check, document: { getElementById: () => box },
  });
  show({ message: "Серверы VPN не отвечают. Обычный интернет возвращён." });
  assert.equal(box.hidden, false);
  assert.match(box.textContent, /^Серверы VPN не отвечают/);
  show({ message: null });
  assert.equal(box.hidden, true);
  show(undefined);
  assert.equal(box.textContent, "");
  assert.equal(page.match(/id="connection-problem"/g)?.length, 1);
});
