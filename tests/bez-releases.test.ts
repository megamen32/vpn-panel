// Protects: a published version is open to everybody, an interrupted download
// goes on, and nothing outside the published folder can be asked for.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import Fastify from "fastify";
import { continuedFrom, registerReleaseRoutes } from "../src/bez-releases.js";

test("a published version is given as it lies", async () => {
  const root = await mkdtemp(join(tmpdir(), "bez-releases-"));
  const sum = "a".repeat(64);
  await mkdir(join(root, "linux-x64"));
  await mkdir(join(root, "files"));
  await writeFile(join(root, "linux-x64/release.json"), "{ }\n");
  await writeFile(join(root, "linux-x64/release.sig"), "aa\n");
  await writeFile(join(root, "linux-x64/secret"), "secret");
  await writeFile(join(root, "files", sum), "0123456789");
  const app = Fastify();
  registerReleaseRoutes(app, root);
  const get = (url: string, range?: string) => app.inject({ url: `/install/bezvpn/${url}`, headers: range ? { range } : {} });
  try {
    assert.equal((await get("linux-x64/release.json")).body, "{ }\n");
    assert.equal((await get("linux-x64/release.sig")).body, "aa\n");
    assert.equal((await get(`files/${sum}`)).body, "0123456789");
    const rest = await get(`files/${sum}`, "bytes=4-");
    assert.deepEqual([rest.statusCode, rest.body, rest.headers["content-range"]], [206, "456789", "bytes 4-9/10"]);
    for (const url of ["linux-x64/secret", "macos-x64/release.json", "unknown/release.json", `files/${"b".repeat(64)}`, "files/..%2Flinux-x64%2Fsecret"]) {
      assert.equal((await get(url)).statusCode, 404, url);
    }
  } finally {
    await app.close();
    await rm(root, { recursive: true, force: true });
  }
});

test("only the rest of a file is a range", () => {
  assert.equal(continuedFrom("bytes=4-", 10), 4);
  for (const range of [undefined, "bytes=0-", "bytes=10-", "bytes=-4", "bytes=1-2", "bytes=1-,3-"]) assert.equal(continuedFrom(range, 10), null);
});
