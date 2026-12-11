import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, chmodSync, existsSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { macosPrivilegeSetupShell } from "../src/macos-privileges.js";

const quote = (s: string) => "'" + s.replaceAll("'", "'\\''") + "'";
function runSmartHelper(args: string[], writable = false) {
  const root = mkdtempSync(join(tmpdir(), "bez-tailscale-helper-"));
  try {
    const library = join(root, "Library"), support = join(library, "Application Support", "BezVPN");
    const runtime = join(support, "runtime"), record = join(root, "argv"), body = join(root, "body");
    mkdirSync(runtime, { recursive: true, mode: 0o755 });
    const native = join(runtime, "bez-native-dns");
    writeFileSync(native, "#!/bin/bash\nprintf '%s\\n' \"$@\" > " + quote(record) + "\ncat > " + quote(body) + "\n", { mode: 0o755 });
    if (writable) chmodSync(native, 0o777);
    const fixtures = "id(){ if [[ \"$1\" == -u ]]; then echo 0; else command id \"$@\"; fi; }\n" +
      "stat(){ local target=\"${!#}\"; printf '0:%s\\n' \"$(command stat -c '%a' \"$target\")\"; }\n";
    const shell = macosPrivilegeSetupShell("#!/bin/bash\nexit 0\n", ["127.0.0.0/8"]);
    const helper = shell.split("<<'BEZ_HELPER'\n")[1].split("\nBEZ_HELPER\n")[0]
      .replaceAll("/Library", library).replaceAll("__BEZ_PROXY_UID__", "501");
    const input = JSON.stringify({ gateway: "100.64.77.10", domains: ["claude.ai"] });
    const result = spawnSync("/bin/bash", ["-c", fixtures + helper, "helper", ...args],
      { input, encoding: "utf8", timeout: 3000 });
    return { ...result, argv: existsSync(record) ? readFileSync(record, "utf8").trim().split("\n") : null,
      body: existsSync(body) ? readFileSync(body, "utf8") : null, input };
  } finally { rmSync(root, { recursive: true, force: true }); }
}
test("Smart Tailscale helper binds the installer account and passes only fixed native actions", () => {
  for (const action of ["status", "plan", "apply", "restore"]) {
    const fixed = "tailscale-smart-" + action;
    const r = runSmartHelper([fixed]);
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(r.argv, [fixed, "--owner-uid", "501"]);
    assert.equal(r.body, r.input);
  }
});
test("Smart Tailscale helper rejects caller-selected owner and writable privileged broker", () => {
  for (const args of [["tailscale-smart-apply", "--owner-uid", "502"], ["tailscale-smart-apply --owner-uid 502"], ["tailscale-smart-shell"]]) {
    const r = runSmartHelper(args);
    assert.notEqual(r.status, 0);
    assert.equal(r.argv, null);
  }
  const r = runSmartHelper(["tailscale-smart-apply"], true);
  assert.notEqual(r.status, 0);
  assert.equal(r.argv, null);
});
