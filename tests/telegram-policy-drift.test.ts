import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { plannerBinary } from "./helpers/bez-plan.ts";

test("Telegram policies repair partial state without dropping runtime addresses", () => {
  execFileSync("python3", ["tests/test_telegram_policy_drift.py"], {
    cwd: fileURLToPath(new URL("../", import.meta.url)), encoding: "utf8", stdio: "pipe", timeout: 150000,
    env: { ...process.env, BEZ_PLAN_BIN: plannerBinary(),
      BEZ_PLAN_ADAPTER: fileURLToPath(new URL("../deploy/shared/bez-plan-adapter.sh", import.meta.url)) },
  });
});
