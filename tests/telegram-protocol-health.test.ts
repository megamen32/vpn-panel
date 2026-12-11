import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";

const root = fileURLToPath(new URL("../", import.meta.url));

test("native Telegram health verifies real MTProto frames and safe owner decisions", { timeout: 30000 }, () => {
  execFileSync("python3", ["-B", "tests/test_telegram_mtproto_health.py"], { cwd: root, stdio: "pipe", timeout: 25000 });
});

test("Telegram local structural recovery remains bounded and separate from upstream health", { timeout: 30000 }, () => {
  execFileSync("python3", ["-B", "tests/test-telegram-self-heal.py"], { cwd: root, stdio: "pipe", timeout: 25000 });
});
