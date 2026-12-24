import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
// @ts-expect-error The extension is plain JavaScript.
import { HELLO_PAUSE_MS, HELLO_RETRY_MS, createPresence, helloDue, versionToLoad } from "../browser/bez-recovery/presence.js";

test("the extension speaks at most once an hour, but at once when its rights change", () => {
  assert.equal(helloDue(undefined, 5), true);
  assert.equal(helloDue(1000, 1000 + HELLO_PAUSE_MS - 1), false);
  assert.equal(helloDue(1000, 1000 + HELLO_PAUSE_MS), true);
  assert.equal(helloDue(1000, 1001, true), true);
  assert.equal(helloDue(2000, 1000), true, "a clock that went back");
});

test("another version in the folder is loaded once and never in a loop", () => {
  const reply = { version: 1, id: "h", ok: true, extensionVersion: "0.4.0" };
  assert.equal(versionToLoad(reply, "h", "0.3.0", undefined), "0.4.0");
  assert.equal(versionToLoad(reply, "h", "0.4.0", undefined), null);
  assert.equal(versionToLoad(reply, "h", "0.3.0", "0.4.0"), null);
  for (const bad of [null, { ...reply, id: "x" }, { ...reply, ok: false }, { ...reply, extensionVersion: "../x" }, { version: 1, id: "h", ok: true }])
    assert.equal(versionToLoad(bad, "h", "0.3.0", undefined), null);
});

const worker = (reply: (request: any) => unknown) => {
  const seen = { sent: [] as any[], last: undefined as number | undefined, attempted: undefined as string | undefined, reloads: 0 };
  const hello = createPresence({
    now: () => 10_000_000, version: "0.3.0", hasSiteAccess: async () => false,
    loadLast: async () => seen.last, saveLast: async (at: number) => { seen.last = at; },
    loadAttempted: async () => seen.attempted, saveAttempted: async (value: string) => { seen.attempted = value; },
    nativeMessage: async (request: any) => { seen.sent.push(request); return reply(request); },
    reload: () => { seen.reloads++; },
  });
  return { seen, hello };
};

test("it tells its version and rights, and loads the renewed files", async () => {
  const { seen, hello } = worker(({ id }) => ({ version: 1, id, ok: true, status: "ready", extensionVersion: "0.4.0" }));
  await hello();
  assert.deepEqual(seen.sent[0].extension, { version: "0.3.0", siteAccess: false });
  assert.deepEqual(Object.keys(seen.sent[0]).sort(), ["extension", "id", "op", "version"]);
  assert.equal(seen.reloads, 1);
  await hello(true);
  assert.equal(seen.reloads, 1);
});

test("a client that is not there or is older is asked again in minutes, not at every page", async () => {
  for (const reply of [() => { throw new Error("no host"); }, ({ id }: any) => ({ version: 1, id, ok: false, status: "invalid_request" })]) {
    const { seen, hello } = worker(reply);
    await hello();
    await hello();
    assert.equal(seen.sent.length, 1);
    assert.equal(helloDue(seen.last, 10_000_000 + HELLO_RETRY_MS - 1), false);
    assert.equal(helloDue(seen.last, 10_000_000 + HELLO_RETRY_MS), true);
    assert.equal(seen.reloads, 0);
  }
});

test("every opened page may ask, whatever keeps the worker alive", () => {
  const source = readFileSync("browser/bez-recovery/background.js", "utf8");
  const committed = source.slice(source.indexOf("webNavigation.onCommitted"), source.indexOf("historyChanged"));
  assert.match(committed, /frameId === 0\) void hello\(\)/);
});
