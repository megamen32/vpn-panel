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

test("macOS times each native check and caches only architecture-pinned dependencies", () => {
  const text = readFileSync(workflow,"utf8");
  assert.match(text,/uses: actions\/cache@v4/);
  assert.match(text,/key: bez-macos-cargo-registry-v1-\$\{\{ matrix\.arch \}\}-rust-1\.82\.0-\$\{\{ hashFiles\('rust\/bez-autoheal\/Cargo\.lock'\) \}\}/);
  const cache=text.split("uses: actions/cache@v4")[1].split("\n      - ")[0];
  assert.match(cache,/~\/\.cargo\/registry\/cache/);
  assert.match(cache,/~\/\.cargo\/registry\/index/);
  assert.doesNotMatch(cache,/restore-keys|\/target|credentials|registry\/src/);
  for (const [label, command] of [
    ["Install pinned Rust for native acceptance","rustup toolchain install 1.82.0 --profile minimal"],
    ["Test native desktop DNS plan","cargo +1.82.0 test --locked -p bez-agent --bin bez-native-dns desktop_dns_plan"],
    ["Test native runtime entrypoint","cargo +1.82.0 test --locked -p bez-agent --test runtime_entrypoint"],
    ["Test native Go DNS transport","cargo +1.82.0 test --locked -p bez-platform --test smart_dns_go_transport"],
    ["Test native runtime update","cargo +1.82.0 test --locked -p bez-platform --lib runtime_update"],
  ]) {
    const block=text.split("- name: "+label+"\n")[1]?.split("\n      - ")[0];
    assert.ok(block?.includes(command),label);
  }
});
