import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { bezMacInstallerScript, macosPackagePostinstall } from "../src/macos-installer.js";
import { macosPrivilegeSetupShell } from "../src/macos-privileges.js";
import { macosPackageRuntimeGuardShell } from "../src/macos-package-runtime.js";

const CLIENT_TOKEN = "client-token";
const buildScript = fileURLToPath(new URL("../scripts/build-desktop-installers.mjs", import.meta.url));

test("a rejected package names the exact defect and the repair", () => {
  assert.match(macosPackageRuntimeGuardShell, /bez_package_runtime_diagnose\(\)/);
  assert.match(macosPackageRuntimeGuardShell, /объект пакета принадлежит не root/);
  assert.match(macosPackageRuntimeGuardShell, /sudo chown -R root:wheel '\/Library\/Application Support\/BezVPN'/);

  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  assert.match(script, /bez_package_runtime_diagnose "\$BEZ_RUNTIME_DIR"/);
});

test("the trust gate accepts a root owned private directory the user cannot traverse", () => {
  // A traversal error must not reject the package: the desktop user cannot
  // reach such a directory and cannot modify it either.
  assert.match(macosPackageRuntimeGuardShell, /-print -quit 2>\/dev\/null \|\| true/);
  assert.match(macosPackageRuntimeGuardShell, /-type l -print0 2>\/dev\/null \|\| true/);
  assert.doesNotMatch(macosPackageRuntimeGuardShell, /-print -quit"\) \|\| return 1/);
  // A link that stays inside the package survives an untraversable parent.
  assert.match(macosPackageRuntimeGuardShell, /case "\$current" in "\$root"\/\*\) return 0 ;; \*\) return 1 ;; esac/);
  // Every readable entry must still be root owned and free of group or other write.
  assert.match(macosPackageRuntimeGuardShell, /! -user 0 -o/);
  assert.match(macosPackageRuntimeGuardShell, /-perm -020 -o -perm -002/);
});

test("native controllers bypass the interpreter and Python rollback disables bytecode", () => {
  const postinstall = macosPackagePostinstall();
  const helper = postinstall.split("<<'BEZ_HELPER'\n")[1].split("\nBEZ_HELPER\n")[0];
  assert.match(helper, /exec "\$support\/runtime\/bez-native-xray" lend --owner-uid/);
  assert.match(helper, /exec "\$support\/runtime\/bez-native-dns" "\$\{1#dns-\}" --owner-uid/);
  assert.doesNotMatch(helper, /python|native-xray\.py|smart-dns\.py/);

  const script = bezMacInstallerScript("https://vpn.example.com", CLIENT_TOKEN);
  assert.match(script, /NATIVE_RUNNER="\/Library\/Application Support\/BezVPN\/runtime\/bez-native-xray"/);
  assert.match(script, /args = \[runner, "run", binary, config\]/);
  const rollbackPlist = script.slice(script.indexOf("write_web_python_rollback_plist()"), script.indexOf("\nloaded() {"));
  assert.match(rollbackPlist, /<string>\$BEZ_PYTHON<\/string><string>-B<\/string>/);
});

test("the package installer repairs the runtime ownership before the trust gate", () => {
  const postinstall = macosPackagePostinstall();
  assert.match(postinstall, /chown root:wheel "\$support"/);
  assert.match(postinstall, /chown -Rh root:wheel "\$support\/runtime"/);
  assert.match(postinstall, /-type d -exec \/bin\/chmod 755/);
  // The privileged journal keeps its private modes and is never re-owned here.
  assert.doesNotMatch(postinstall, /chown[^\n]*proxy-state/);
  assert.doesNotMatch(postinstall, /chmod[^\n]*proxy-state/);
});

test("the user triggered setup never re-owns a package it does not install", () => {
  const setup = macosPrivilegeSetupShell("echo hosts", ["203.0.113.1"]);
  assert.doesNotMatch(setup, /chown -Rh root:wheel "\$support\/runtime"/);
  assert.doesNotMatch(setup, /chown root:wheel "\$support"/);
  assert.match(setup, /package ownership repair runs from the package installer only/);
});

test("the macOS package installs the payload as root with readable modes", async () => {
  const source = await readFile(buildScript, "utf8");
  // The recommended ownership maps the system domain to root:wheel. "preserve"
  // would archive the ownership of the builder and break the trust gate.
  assert.match(source, /"--ownership","recommended"/);
  assert.doesNotMatch(source, /"--ownership","preserve/);
  assert.match(source, /normalizePayloadModes\(payload\)/);
  assert.match(source, /await chmod\(full,\(mode&0o111\)\?0o755:0o644\)/);
  // Extended attributes would be archived as AppleDouble files.
  assert.match(source, /"\/usr\/bin\/xattr",\["-cr",payload\]/);
});
