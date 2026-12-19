import assert from "node:assert/strict";
import test from "node:test";
import * as runtime from "../scripts/build-native-runtime.mjs";

type Removal = (p: string, options: {recursive: boolean, force: boolean, maxRetries: number, retryDelay: number}) => Promise<void>;
type Cleanup = () => Promise<void>;
const stage = "/owned-output/windows-x64/.stage-for-this-build";

test("native staging preserves the primary failure if cleanup remains EBUSY", async () => {
  const identityFailure = Object.assign(new Error("runtime verify failed"), { code: "EIDENTITY" });
  const denied = Object.assign(new Error("stage is busy"), { code: "EBUSY" });
  const warnings: unknown[] = [];
  let removals = 0;
  const remove: Removal = async (target, options) => {
    assert.equal(target, stage);
    assert.deepEqual(options, {recursive:true, force:true, maxRetries:4, retryDelay:150});
    ++removals;
    throw denied;
  };
  await assert.rejects(runtime.withRuntimeStage(stage, async () => { throw identityFailure; }, {
    remove,
    reportCleanupError: (e: unknown) => warnings.push(e),
  }), (error) => error === identityFailure);
  assert.equal(removals, 1);
  assert.deepEqual(warnings, [denied]);
});

test("successful reuse fails after bounded cleanup cannot remove its own stage", async () => {
  const denied = Object.assign(new Error("stage is busy"), { code: "EBUSY" });
  let removals = 0;
  const remove: Removal = async () => { ++removals; throw denied; };
  await assert.rejects(runtime.withRuntimeStage(stage, async (clean: Cleanup) => {
    await clean();
    return "verified existing runtime";
  }, { remove }), (error) => error === denied);
  assert.equal(removals, 1);
});

test("successful atomic publication does not remove a destination or stage", async () => {
  const remove: Removal = async () => { assert.fail("published output must not be deleted"); };
  assert.equal(await runtime.withRuntimeStage(stage, async () => "published", { remove }), "published");
});

test("failed executable probe keeps its phase, stderr and original cause through cleanup", async () => {
  const childFailure = Object.assign(new Error("command timed out"), { stderr: "native diagnostic" });
  await assert.rejects(runtime.withRuntimeStage(stage, () => runtime.runNativeProbe("identity probe", async () => {
    throw childFailure;
  }), {
    remove: async () => { throw Object.assign(new Error("busy"), { code: "EBUSY" }); },
    reportCleanupError: () => undefined,
  }), (error: unknown) => {
    assert.ok(error instanceof Error);
    assert.match(error.message, /identity probe failed: command timed out/);
    assert.equal(error.cause, childFailure);
    assert.equal((error as Error & {stderr: string}).stderr, "native diagnostic");
    return true;
  });
});
