import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

test("Android emulator update instructions produce two distinct APKs", async () => {
  const readme = await readFile(new URL("../mobile/README.md", import.meta.url), "utf8");
  assert.match(readme, /x86_64-linux-android/);
  const commands = readme.split("\n").map(line => line.trim())
    .filter(line => line.startsWith("ANDROID_HOME=") && line.includes("BEZ_VERSION_CODE="));
  assert.equal(commands.length, 2);
  const builds = commands.map(command => {
    const words = command.split(/\s+/);
    const value = (name: string) => words.find(word => word.startsWith(`${name}=`))?.slice(name.length + 1);
    assert.equal(value("BEZ_MOBILE_ARCH"), "x64");
    assert.ok(value("BEZ_RELEASE_VERSION"));
    assert.match(words.at(-2) ?? "", /(?:^|\/)build\.sh$/);
    return {
      output: words.at(-1),
      version: value("BEZ_RELEASE_VERSION"),
      arch: value("BEZ_MOBILE_ARCH"),
      code: Number(value("BEZ_VERSION_CODE")),
    };
  });
  assert.notDeepEqual(
    [builds[0].output, builds[0].version, builds[0].arch],
    [builds[1].output, builds[1].version, builds[1].arch],
  );
  assert.ok(builds[0].code < builds[1].code);
});
