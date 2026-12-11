import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, stat } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { loadSmartDnsPolicy, saveSmartDnsPolicy, smartDnsPolicyRevision, SmartDnsPolicyConflictError, normalizeSmartDnsPolicy } from "../src/smart-dns-policy.js";
import { HaosPolicyDelivery, parsePolicyReceipt } from "../src/haos-policy-sync.js";
import { smartDnsPage } from "../src/pages.js";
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

test("plain success text and partial or stale target receipts cannot mark a policy applied", () => {
  const revision = "a".repeat(64);
  assert.throws(() => parsePolicyReceipt("POLICY APPLY OK", revision));
  assert.throws(() => parsePolicyReceipt("POLICY_RECEIPT " + JSON.stringify({revision, targets:{haos:{appliedPolicyRevision:revision}}}), revision));
  assert.throws(() => parsePolicyReceipt("POLICY_RECEIPT " + JSON.stringify(receipt("b".repeat(64))), revision));
  assert.deepEqual(parsePolicyReceipt("log\nPOLICY_RECEIPT " + JSON.stringify(receipt(revision)), revision), receipt(revision));
});

test("delivery serializes work, coalesces queued edits and does not acknowledge the obsolete revision", async () => {
  const first = "a".repeat(64), second = "b".repeat(64), newest = "c".repeat(64);
  let desired = first;
  let release!: () => void;
  let entered!: () => void;
  const started = new Promise<void>(resolve => {entered = resolve;});
  const gate = new Promise<void>(resolve => {release = resolve;});
  const calls:string[] = [];
  let active = 0, maximum = 0;
  const states: any[] = [];
  const delivery = new HaosPolicyDelivery({
    loadRevision: async () => desired,
    persist: async state => {states.push(structuredClone(state));},
    apply: async revision => {
      active++; maximum = Math.max(maximum, active); calls.push(revision);
      if (revision === first) {entered(); await gate;}
      active--;
      return {ok:true, output:"verified", receipt:receipt(revision)};
    },
  });
  await delivery.enqueue(first); await started;
  desired = second; await delivery.enqueue(second);
  desired = newest; await delivery.enqueue(newest);
  release(); await delivery.idle();
  assert.equal(maximum, 1);
  assert.deepEqual(calls, [first,newest]);
  assert.equal(delivery.status?.state, "applied");
  assert.equal(delivery.status?.desiredRevision, newest);
  assert.ok(!states.some(s => s.state === "applied" && s.desiredRevision !== newest));
});

test("delivery failure remains visible and the rendered page does not claim applied", async () => {
  const revision = "d".repeat(64);
  const delivery = new HaosPolicyDelivery({loadRevision:async()=>revision, persist:async()=>{}, apply:async()=>({ok:false,output:"rejected reload"})});
  await delivery.enqueue(revision); await delivery.idle();
  assert.equal(delivery.status?.state, "failed");
  const policy = normalizeSmartDnsPolicy({rules:[rule("page")]});
  const html = smartDnsPage({policy, deliveryStatus:{...delivery.status!, desiredRevision:policy.revision!}});
  assert.match(html, /Policy delivery/);
  assert.match(html, /Delivery failed/);
  assert.match(html, /name="revision"/);
  assert.equal(html.match(/id="policy-delivery-state">([^<]+)/)?.[1], "Delivery failed");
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

test("an edit arriving during receipt revalidation cannot be acknowledged by the older apply", async () => {
  const a = "a".repeat(64), b = "b".repeat(64);
  let desired = a, reads = 0;
  let entered!:()=>void, release!:()=>void;
  const checking = new Promise<void>(resolve => {entered=resolve;});
  const gate = new Promise<void>(resolve => {release=resolve;});
  const saved:any[] = [];
  const delivery = new HaosPolicyDelivery({
    loadRevision:async () => {
      reads++;
      if (reads === 2) {const snapshot=desired;entered();await gate;return snapshot;}
      return desired;
    },
    persist:async state => {saved.push(structuredClone(state));},
    apply:async revision => ({ok:true,output:"verified",receipt:receipt(revision)}),
  });
  await delivery.enqueue(a); await checking;
  desired = b; await delivery.enqueue(b); release(); await delivery.idle();
  assert.ok(saved.filter(state=>state.state==="applied").every(state =>
    state.targets.haos.appliedPolicyRevision === state.desiredRevision && state.desiredRevision === b));
});

test("deploy exporter refuses a missing canonical file instead of exporting default rules", async () => {
  const {execFile} = await import("node:child_process");
  const {promisify} = await import("node:util");
  const dir = await mkdtemp(path.join(os.tmpdir(),"smartdns-export-"));
  try {
    await assert.rejects(promisify(execFile)(path.resolve("node_modules/.bin/tsx"),
      ["src/cli/export-smart-dns-policy.ts","--file",path.join(dir,"missing.json"),"--revision"]));
  } finally {await rm(dir,{recursive:true,force:true});}
});

test("restart resumes a persisted unfinished delivery and confirms both targets", async () => {
  const {writeFile} = await import("node:fs/promises");
  const {resumeHaosSmartDnsPolicyDelivery,loadHaosPolicyDeliveryStatus} = await import("../src/haos-policy-sync.js");
  const dir = await mkdtemp(path.join(os.tmpdir(),"smartdns-resume-"));
  const file=path.join(dir,"policy.json"), stateFile=path.join(dir,"delivery.json"), script=path.join(dir,"apply.sh");
  const names=["VPN_PANEL_SMART_DNS_POLICY","VPN_PANEL_SMART_DNS_DELIVERY_STATUS","VPN_PANEL_HAOS_POLICY_SCRIPT","VPN_PANEL_HAOS_POLICY_SYNC"];
  const before = names.map(name => process.env[name]);
  try {
    const policy=await saveSmartDnsPolicy({rules:[rule("resume")]},file);
    await writeFile(stateFile,JSON.stringify({desiredRevision:policy.revision,state:"applying",requestedAt:"2026-01-01T00:00:00Z",updatedAt:"2026-01-01T00:00:00Z"}));
    await writeFile(script, 'printf \'POLICY_RECEIPT {"revision":"%s","targets":{"haos":{"appliedPolicyRevision":"%s"},"standby":{"appliedPolicyRevision":"%s"}}}\\n\' "$VPN_PANEL_EXPECTED_POLICY_REVISION" "$VPN_PANEL_EXPECTED_POLICY_REVISION" "$VPN_PANEL_EXPECTED_POLICY_REVISION"\n');
    process.env.VPN_PANEL_SMART_DNS_POLICY=file;
    process.env.VPN_PANEL_SMART_DNS_DELIVERY_STATUS=stateFile;
    process.env.VPN_PANEL_HAOS_POLICY_SCRIPT=script;
    process.env.VPN_PANEL_HAOS_POLICY_SYNC="1";
    await resumeHaosSmartDnsPolicyDelivery();
    const status=await loadHaosPolicyDeliveryStatus(policy);
    assert.equal(status.state,"applied");
    assert.equal(status.targets?.haos.appliedPolicyRevision,policy.revision);
    assert.equal(status.targets?.standby.appliedPolicyRevision,policy.revision);
  } finally {
    names.forEach((name,index)=>{if(before[index]===undefined)delete process.env[name];else process.env[name]=before[index];});
    await rm(dir,{recursive:true,force:true});
  }
});
