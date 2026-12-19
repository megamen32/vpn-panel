import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { test } from "node:test";

const workflow = new URL("../.github/workflows/bez-native-macos.yml", import.meta.url);

test("macOS native acceptance runs on both public runner architectures, without applying DNS", () => {
  const text = readFileSync(workflow, "utf8");
  assert.match(text, /if: github\.event\.repository\.private == false/);
  assert.match(text, /runner: macos-15-intel\s+arch: x86_64/);
  assert.match(text, /runner: macos-15\s+arch: arm64/);
  assert.match(text, /cargo \+1\.82\.0 test --locked -p bez-agent --bin bez-native-dns desktop_dns_plan/);
  assert.match(text, /cargo \+1\.82\.0 test --locked -p bez-agent --test runtime_entrypoint/);
  assert.match(text, /node scripts\/stage-standalone-smart-dns-go\.mjs --commit "\$GITHUB_SHA"/);
  assert.doesNotMatch(text, /\b(sudo|networksetup|launchctl|gh release|git push)\b|secrets\./);
});
