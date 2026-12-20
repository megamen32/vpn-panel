import {createHash} from "node:crypto";
import {test} from "node:test";
import assert from "node:assert/strict";
import {existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync} from "node:fs";
import {spawnSync} from "node:child_process";
import {join} from "node:path";
import {tmpdir} from "node:os";
import {windowsSmartDnsPowerShell, windowsSmartDnsPackage} from "../src/windows-smart-dns.js";

const sha256=(contents:string):string=>createHash("sha256").update(contents).digest("hex");

test("package asset bytes and runtime id match the existing provisioner", () => {
  const bundle = windowsSmartDnsPackage("amd64");
  const script = windowsSmartDnsPowerShell();
  assert.equal(bundle.manifest.schema, "bez.smartdns.package.v1");
  assert.match(bundle.manifest.runtimeId, /^[0-9a-f]{24}$/);
  assert.ok(script.includes(bundle.manifest.runtimeId));
  assert.deepEqual(Object.keys(bundle.assets), ["worker.ps1","compiler.py","policy.py"]);
  for (const [name,text] of Object.entries(bundle.assets)) {
    assert.equal(bundle.manifest.assets[name as keyof typeof bundle.assets], sha256(text));
    assert.ok(script.includes(Buffer.from(text).toString("base64")));
  }
});

test("architecture-specific package identifies both fixed pinned archives", () => {
  const x64 = windowsSmartDnsPackage("amd64").manifest;
  const arm64 = windowsSmartDnsPackage("arm64").manifest;
  assert.equal(x64.runtimeId, arm64.runtimeId);
  assert.equal(x64.arch, "amd64");
  assert.equal(arm64.arch, "arm64");
  for (const kind of ["singBox","python"] as const) {
    for (const manifest of [x64,arm64]) {
      assert.match(manifest.dependencies[kind].sha256, /^[0-9a-f]{64}$/);
      assert.match(manifest.dependencies[kind].url, /^https:\/\//);
      assert.ok(manifest.dependencies[kind].url.includes(manifest.arch));
    }
    assert.notEqual(x64.dependencies[kind].sha256,arm64.dependencies[kind].sha256);
  }
  assert.throws(()=>windowsSmartDnsPackage("x86"), /architecture/);
});

test("build CLI stages fixed identities without overwriting an existing directory", () => {
  const parent = mkdtempSync(join(tmpdir(),"bez-dns-package-test-"));
  const out = join(parent,"windows-arm64");
  const spawn = (...args:string[]) => spawnSync(process.execPath, [
    ...process.execArgv, "scripts/stage-windows-smart-dns.ts", ...args,
  ], {encoding:"utf8"});
  try {
    assert.notEqual(spawn("x86",out).status,0);
    assert.ok(!existsSync(out));
    const made=spawn("arm64",out);
    assert.equal(made.status,0,made.stderr);
    const bundle=windowsSmartDnsPackage("arm64");
    assert.deepEqual(readdirSync(out).sort(), ["compiler.py","manifest.json","policy.py","worker.ps1"]);
    assert.deepEqual(JSON.parse(readFileSync(join(out,"manifest.json"),"utf8")),bundle.manifest);
    for(const [name,bytes] of Object.entries(bundle.assets)) {
      assert.equal(readFileSync(join(out,name),"utf8"),bytes);
    }
    writeFileSync(join(out,"marker"),"unchanged");
    assert.notEqual(spawn("amd64",out).status,0);
    assert.equal(readFileSync(join(out,"marker"),"utf8"),"unchanged");
  } finally { rmSync(parent,{recursive:true,force:true}); }
});

test("opt-in native admission preview binds exact v1 Windows identity and package inventory", () => {
  const parent = mkdtempSync(join(tmpdir(),"bez-dns-release-test-"));
  const out = join(parent,"win-preview");
  const release = join(parent,"runtime-manifest.json");
  const nativeManifest = {schema:"bez.runtime.v1",platform:"windows-arm64",sourceCommit:"1".repeat(40),version:"1.4.3",
    artifacts:Object.fromEntries(["bez","bez-tray","bez-native-xray","bez-native-dns"].map(name=>[name,{bytes:1,sha256:"2".repeat(64)}]))};
  const freshManifest = JSON.stringify(nativeManifest);
  const digest = sha256(freshManifest);
  const spawn = (...args:string[]) => spawnSync(process.execPath, [
    ...process.execArgv, "scripts/stage-windows-smart-dns.ts", ...args,
  ], {encoding:"utf8"});
  try {
    writeFileSync(release,freshManifest);
    assert.notEqual(spawn("amd64",out,"--preview-native-release",release,digest).status,0);
    assert.ok(!existsSync(out));
    assert.notEqual(spawn("arm64",out,"--preview-native-release",release,"0".repeat(64)).status,0);
    assert.ok(!existsSync(out));
    const legacy = join(parent,"legacy-with-extra.json");
    const augmentedManifest = JSON.stringify({...nativeManifest,artifacts:{...nativeManifest.artifacts,
      "smart-dns-worker":{bytes:1,sha256:"3".repeat(64)}}});
    writeFileSync(legacy,augmentedManifest);
    assert.notEqual(spawn("arm64",out,"--preview-native-release",legacy,sha256(augmentedManifest)).status,0);
    assert.ok(!existsSync(out));
    const amd64Manifest = JSON.stringify({...nativeManifest,platform:"windows-x64"});
    writeFileSync(legacy,amd64Manifest);
    const amd64 = join(parent,"x64-preview");
    const x64 = spawn("amd64",amd64,"--preview-native-release",legacy,sha256(amd64Manifest));
    assert.equal(x64.status,0,x64.stderr);
    assert.deepEqual(JSON.parse(readFileSync(join(amd64,"native-admission-preview.json"),"utf8")).vendorArchivePins,
      windowsSmartDnsPackage("amd64").manifest.dependencies);
    const made=spawn("arm64",out,"--preview-native-release",release,digest);
    assert.equal(made.status,0,made.stderr);
    assert.deepEqual(readdirSync(out).sort(), ["compiler.py","manifest.json","native-admission-preview.json","policy.py","worker.ps1"]);
    const previewPath = join(out,"native-admission-preview.json");
    const previewText = readFileSync(previewPath,"utf8");
    const preview = JSON.parse(previewText);
    assert.equal(preview.schema,"bez.windows.smartdns.admission-preview.v1");
    assert.equal(preview.activation,"not-authorized");
    assert.deepEqual(preview.nativeRelease,{platform:"windows-arm64",sourceCommit:"1".repeat(40),version:"1.4.3",manifestSha256:digest});
    assert.deepEqual(preview.vendorArchivePins,windowsSmartDnsPackage("arm64").manifest.dependencies);
    assert.deepEqual(Object.keys(preview.assets), ["worker.ps1","compiler.py","policy.py"]);
    for(const [name, fact] of Object.entries(preview.assets) as [string,{sha256:string;bytes:number}][]) {
      const asset = readFileSync(join(out,name),"utf8");
      assert.deepEqual(fact,{sha256:sha256(asset),bytes:Buffer.byteLength(asset)});
    }
    const verify = () => spawn("--verify-native-release",out,release,digest);
    assert.equal(verify().status,0);
    writeFileSync(join(out,"unreviewed.ps1"),"extra");
    assert.notEqual(verify().status,0);
    rmSync(join(out,"unreviewed.ps1"));
    writeFileSync(previewPath,JSON.stringify({...preview,activation:"approved"}));
    assert.notEqual(verify().status,0);
    writeFileSync(previewPath,previewText);
    writeFileSync(join(out,"worker.ps1"),"tampered");
    assert.notEqual(verify().status,0);
    // The independently pinned native manifest itself never changes.
    assert.equal(readFileSync(release,"utf8"),freshManifest);
  } finally { rmSync(parent,{recursive:true,force:true}); }
});
