import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { plannerBinary } from "./helpers/bez-plan.ts";

const root = fileURLToPath(new URL("../", import.meta.url));
const plannerEnv = () => ({ ...process.env, BEZ_PLAN_BIN: plannerBinary(),
  BEZ_PLAN_ADAPTER: fileURLToPath(new URL("../deploy/shared/bez-plan-adapter.sh", import.meta.url)) });

test("native Telegram health verifies real MTProto frames and safe owner decisions", { timeout: 180000 }, () => {
  execFileSync("python3", ["-B", "tests/test_telegram_mtproto_health.py"], { cwd: root, stdio: "pipe", timeout: 150000, env: plannerEnv() });
});

test("Telegram local structural recovery remains bounded and separate from upstream health", { timeout: 180000 }, () => {
  execFileSync("python3", ["-B", "tests/test-telegram-self-heal.py"], { cwd: root, stdio: "pipe", timeout: 150000, env: plannerEnv() });
});
