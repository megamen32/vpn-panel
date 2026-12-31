import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, stat } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { loadSmartDnsPolicy, saveSmartDnsPolicy, smartDnsPolicyRevision, SmartDnsPolicyConflictError, normalizeSmartDnsPolicy } from "../src/smart-dns-policy.js";
import type { RoutingRule } from "../src/routing-rules.js";

const rule = (name: string): RoutingRule => ({id: name, text: name + ".example", match: "exact", through: ["direct"], conditions: ["internalDns", "externalDns"]});
const receipt = (revision: string) => ({revision, targets: {haos: {appliedPolicyRevision: revision}, standby: {appliedPolicyRevision: revision}}});

test("policy revision describes normalized content, not edit time or supplied revision", () => {
  const a = normalizeSmartDnsPolicy({rules:[rule("one")], updatedAt:"2026-01-01", revision:"0".repeat(64)});
  const b = normalizeSmartDnsPolicy({rules:[rule("one")], updatedAt:"2026-12-01"});
  assert.match(a.revision!, /^[a-f0-9]{64}$/);
  assert.equal(a.revision, b.revision);
  assert.equal(a.revision, smartDnsPolicyRevision(a));
  assert.notEqual(a.revision, normalizeSmartDnsPolicy({rules:[rule("two")]}).revision);
});

test("concurrent saves with one base revision commit exactly one edit and keep valid private JSON", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "smartdns-cas-"));
  const file = path.join(dir, "policy.json");
  try {
    const base = await saveSmartDnsPolicy({rules:[rule("base")]}, file);
    const results = await Promise.allSettled([
      saveSmartDnsPolicy({...base, rules:[...base.rules, rule("a")]}, file),
      saveSmartDnsPolicy({...base, rules:[...base.rules, rule("b")]}, file),
    ]);
    assert.equal(results.filter(r => r.status === "fulfilled").length, 1);
    const rejected = results.find(r => r.status === "rejected") as PromiseRejectedResult;
    assert.ok(rejected.reason instanceof SmartDnsPolicyConflictError);
    const raw = JSON.parse(await readFile(file, "utf8"));
    assert.equal(raw.revision, (await loadSmartDnsPolicy(file)).revision);
    assert.equal(raw.rules.filter((r: RoutingRule) => r.id === "a" || r.id === "b").length, 1);
    assert.equal((await stat(file)).mode & 0o777, 0o600);
    await assert.rejects(saveSmartDnsPolicy({...base, rules:[]}, file), SmartDnsPolicyConflictError);
    assert.deepEqual(JSON.parse(await readFile(file, "utf8")), raw);
  } finally { await rm(dir, {recursive:true, force:true}); }
});

test("atomic save follows a compatibility symlink without replacing it", async () => {
  const {symlink,lstat} = await import("node:fs/promises");
  const dir = await mkdtemp(path.join(os.tmpdir(),"smartdns-link-"));
  const file = path.join(dir,"policy.json"), alias = path.join(dir,"legacy.json");
  try {
    const base = await saveSmartDnsPolicy({rules:[rule("base")]},file);
    await symlink("policy.json",alias);
    const saved = await saveSmartDnsPolicy({...base,rules:[...base.rules,rule("new")]},alias);
    assert.ok((await lstat(alias)).isSymbolicLink());
    assert.equal((await loadSmartDnsPolicy(file)).revision,saved.revision);
  } finally {await rm(dir,{recursive:true,force:true});}
});
