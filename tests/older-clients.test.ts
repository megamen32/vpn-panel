import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { windowsDesktopPowerShell } from "../src/windows-desktop.js";

// Protects: clients before 1.5.0 take the way to the new one that the panel gives
// them, once, and stay whole when something on that way fails.
const folder = new URL("../rust/bez-panel-server/src/transition/", import.meta.url);
const script = (name: string) => readFileSync(new URL(name, folder), "utf8")
  .replace("__BEZ_VERSION__", "1.5.0").replace("__BEZ_SITE__", "https://panel.example").replace("__BEZ_PERSONAL_TOKEN__", "a-token");

/** A Mac of a few files: every tool that the script calls writes down its words. */
function mac(options: { answer?: string; background?: boolean; password?: boolean; refuse?: boolean; hindered?: boolean; account?: string } = {}) {
  const root = mkdtempSync(path.join(tmpdir(), "bez-older-")), tools = path.join(root, "tools"), home = path.join(root, "home");
  const state = path.join(home, "Library/Application Support/BezVPN"), client = path.join(root, "client");
  mkdirSync(tools); mkdirSync(state, { recursive: true });
  const tool = (name: string, body: string) => {
    writeFileSync(path.join(tools, name), `#!/bin/bash\nprintf '%s %s\\n' ${name} "$*" >> "${root}/log"\n${body}\n`);
    chmodSync(path.join(tools, name), 0o755);
  };
  tool("uname", "echo Darwin");
  tool("id", "echo 501");
  tool("sysctl", "echo 1");
  tool("curl", `while [[ $1 != -o ]]; do shift; done; printf %s '${options.answer ?? "xar!package"}' > "$2"`);
  tool("sudo", options.password ? "exit 1" : `[[ $2 == true ]] && exit 0; shift; exec "$@"`);
  tool("osascript", options.refuse ? "exit 1" : `if [[ "$*" == *installer* ]]; then "${tools}/installer"; fi`);
  // The package puts the client for everybody and, unless the lock of the
  // earlier client is in its way, the command of this person.
  const command = path.join(home, ".local/bin/bezvpn");
  writeFileSync(path.join(root, "new-client"), `#!/bin/bash
[[ $1 == runtime ]] && { echo '{"version":"1.5.0"}'; exit; }
echo "client $*" >> "${root}/log"
[[ $1 != setup ]] || { mkdir -p "${path.dirname(command)}"; cp "$0" "${command}"; }
`, { mode: 0o755 });
  tool("installer", `cp "${root}/new-client" "${client}"
if flock -n "${root}/lock" true && ${!options.hindered}; then "${client}" setup --package; fi`);
  if (options.account) writeFileSync(path.join(state, "native-client.json"), options.account);
  const file = path.join(root, "bez");
  writeFileSync(file, script("bez.sh")
    .replace('CLIENT="/Library/Application Support/BezVPN/runtime/bezvpn"', `CLIENT="${client}"`)
    .replaceAll(/\/usr\/(?:s?bin)\/(curl|sudo|osascript|installer|sysctl)/g, `${tools}/$1`));
  // The earlier client starts it with its own lock held.
  const held = `exec 9<>"${root}/lock"; flock 9; export BEZ_RUNTIME_LOCK_FD=9; bash "$@"; exit $?`;
  const start = (...words: string[]) => spawnSync("bash", ["-c", held, "bez", file, ...words], {
    encoding: "utf8", timeout: 20_000,
    env: { PATH: `${tools}:/usr/bin:/bin`, HOME: home, ...(options.background ? { XPC_SERVICE_NAME: "com.bezrabotnyi.bez-auto-update" } : {}) },
  });
  const log = () => existsSync(path.join(root, "log")) ? readFileSync(path.join(root, "log"), "utf8") : "";
  const account = () => { try { return readFileSync(path.join(state, "native-client.json"), "utf8"); } catch { return ""; } };
  return { start, log, account, end: () => rmSync(root, { recursive: true, force: true }) };
}

test("an earlier Mac client becomes the new one and keeps its account", () => {
  const here = mac();
  try {
    const done = here.start("update");
    assert.equal(done.status, 0, done.stderr);
    assert.equal(done.stderr, "");
    assert.deepEqual(JSON.parse(here.account()), { schema: "bez.native.client.v1", baseUrl: "https://panel.example", configToken: "a-token", version: "1.5.0" });
    assert.match(here.log(), /curl .*https:\/\/panel\.example\/install\/bez-package\/macos-arm64\n/);
    assert.match(here.log(), /client update\n/);
    assert.doesNotMatch(here.log(), /a-token/);
    // Once is enough, and its command leads to the new client from now on.
    const before = here.log().match(/^installer/gm)?.length;
    assert.equal(here.start("upgrade").status, 0);
    assert.equal(here.log().match(/^installer/gm)?.length, before);
    assert.equal(here.start("version").stdout, "1.5.0\n");
    assert.equal(here.start("connection", "global").status, 0);
    assert.match(here.log(), /client connection global\n/);
  } finally { here.end(); }
});

test("the package is not hindered by the earlier client and is finished when something else hinders it", () => {
  for (const hindered of [false, true]) {
    const here = mac({ hindered });
    try {
      assert.equal(here.start("update").status, 0);
      assert.deepEqual(here.log().match(/^client setup.*$/gm), [hindered ? "client setup" : "client setup --package"]);
    } finally { here.end(); }
  }
});

test("an account that is there already stays", () => {
  const here = mac({ account: "{\"their\":\"own\"}" });
  try {
    assert.equal(here.start("update").status, 0);
    assert.equal(here.account(), "{\"their\":\"own\"}");
  } finally { here.end(); }
});

test("without a person at the button the Mac is asked once a day", () => {
  const here = mac({ background: true, password: true, refuse: true });
  try {
    for (let time = 0; time < 3; time++) assert.notEqual(here.start("update").status, 0);
    assert.equal(here.log().match(/^osascript/gm)?.length, 1);
    assert.doesNotMatch(here.log(), /curl/);
  } finally { here.end(); }
});

test("a wrong file or a refused password changes nothing", () => {
  for (const options of [{ answer: "<html>" }, { password: true, refuse: true }]) {
    const here = mac(options);
    try {
      const done = here.start("update");
      assert.notEqual(done.status, 0);
      assert.match(done.stderr, /прежняя версия осталась/);
      assert.doesNotMatch(here.log(), /client /);
    } finally { here.end(); }
  }
});

test("the earlier Windows client accepts the script", () => {
  const root = mkdtempSync(path.join(tmpdir(), "bez-older-windows-"));
  try {
    const pwsh = process.env.BEZ_PWSH || (process.platform === "win32" ? "powershell.exe" : "/usr/bin/pwsh");
    const next = path.join(root, "next.ps1"), check = path.join(root, "check.ps1");
    writeFileSync(next, script("bez-windows.ps1"));
    const accepts = windowsDesktopPowerShell().match(/^function Assert-BezUpgradeCandidate[\s\S]*?^}/m)?.[0];
    assert.ok(accepts);
    writeFileSync(check, `$ErrorActionPreference='Stop'\n$BaseUrl='https://panel.example';$ConfigToken='a-token'\n${accepts}\nAssert-BezUpgradeCandidate $args[0]\nWrite-Output 'accepted'\n`);
    const done = spawnSync(pwsh, ["-NoProfile", "-NonInteractive", "-File", check, next], { encoding: "utf8", timeout: 60_000 });
    assert.equal(done.status, 0, done.error?.message ?? done.stderr);
    assert.match(done.stdout, /accepted/);
  } finally { rmSync(root, { recursive: true, force: true }); }
});
