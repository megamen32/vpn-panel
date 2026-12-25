import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, readdir, rm } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import { createPublicMacUpdateChannel, PublicMacUpdateError } from "../scripts/bez-public-macos-update.mjs";

const REPO="megamen32/vpn-panel-public";
const API="https://api.github.com/repos/"+REPO;
const RELEASE="https://github.com/"+REPO+"/releases";
const ORIGINAL="https://release-assets.githubusercontent.com/github-production-release-asset/42/00000000-0000-0000-0000-000000000042?synthetic=only";
const trust={teamId:"TESTTEAM00",installerSigner:"Developer ID Installer: Fixture Only (TESTTEAM00)"};
const bytes=Buffer.from("synthetic package bytes, not a macOS installer");
const digest=createHash("sha256").update(bytes).digest("hex");
const releaseFor=(version, kinds=["arm64","x64"])=>({
  draft:false,prerelease:false,tag_name:"v"+version,html_url:RELEASE+"/tag/v"+version,
  assets:kinds.map(kind=>{
    const name="Bez-"+version+"-macos-"+kind+".pkg";
    return { name,state:"uploaded",browser_download_url:RELEASE+"/download/v"+version+"/"+name,
      size:bytes.length,digest:"sha256:"+digest};
  }),
});
const repoFor=(fields={})=>({full_name:REPO,private:false,id:42,...fields});
const error=(code)=>(value)=>value instanceof PublicMacUpdateError && value.code===code;

function rig({repo=repoFor(),release=releaseFor("1.4.4"),redirect=ORIGINAL, body=bytes,
  redirectedAgain=false, verificationFailure}={}) {
  const events=[];
  const request=async(url,options)=>{
    events.push({kind:"GET",url,options});
    assert.equal(options.method,"GET");
    assert.equal(options.redirect,"manual");
    assert.equal(options.credentials,"omit");
    assert.equal(options.referrerPolicy,"no-referrer");
    assert.deepEqual(Object.keys(options.headers).sort(),["Accept","User-Agent"]);
    if(url===API) return Response.json(repo);
    if(url===API+"/releases/latest") return Response.json(release);
    if(url.startsWith(RELEASE+"/download/")) {
      return redirect ? new Response(null,{status:302,headers:{Location:redirect}})
        : new Response(body);
    }
    assert.equal(url,redirect);
    return redirectedAgain ? new Response(null,{status:302,headers:{Location:ORIGINAL}}) : new Response(body);
  };
  const verifyPackage=async(file,plan,pin)=>{
    events.push({kind:"verify",platform:plan.platform,pin});
    assert.deepEqual(await readFile(file),bytes);
    if(verificationFailure) throw verificationFailure;
  };
  return {events, channel:createPublicMacUpdateChannel({request,verifyPackage})};
}

async function temp(t) {
  const projectTemp=path.resolve(".tmp");
  await mkdir(projectTemp,{recursive:true});
  const directory=await mkdtemp(path.join(projectTemp,"bez-macos-public-fixture-"));
  t.after(()=>rm(directory,{recursive:true,force:true}));
  return directory;
}

test("private or different repositories stop before fetching release metadata",async()=>{
  for (const repo of [repoFor({private:true}),repoFor({full_name:"megamen32/bez"})]) {
    const {events,channel}=rig({repo});
    await assert.rejects(channel.check({installedVersion:"1.4.3",architecture:"arm64"}),error("repository-not-public"));
    assert.deepEqual(events.map(row=>row.url),[API]);
  }
});

test("strict stable version and explicit architecture cannot downgrade or select the wrong platform",async()=>{
  const {channel}=rig();
  assert.equal((await channel.check({installedVersion:"1.4.3",architecture:"arm64"})).asset,"Bez-1.4.4-macos-arm64.pkg");
  assert.equal((await channel.check({installedVersion:"1.4.3",architecture:"x86_64"})).asset,"Bez-1.4.4-macos-x64.pkg");
  assert.equal((await channel.check({installedVersion:"1.4.4",architecture:"x64"})).state,"current");
  assert.equal((await channel.check({installedVersion:"1.5.0",architecture:"arm64"})).state,"older-than-installed");
  await assert.rejects(channel.check({installedVersion:"1.04.3",architecture:"arm64"}),error("invalid-version"));
  await assert.rejects(channel.check({installedVersion:"1.4.3",architecture:"i386"}),error("unsupported-architecture"));
});

test("universal is optional, not default, and missing packages do not fall back to another repository",async()=>{
  const {channel}=rig({release:releaseFor("1.4.4",["universal"])});
  assert.equal((await channel.check({installedVersion:"1.4.3",architecture:"arm64"})).asset,"Bez-1.4.4-macos-universal.pkg");
  const missing=rig({release:releaseFor("1.4.4",["x64"])}).channel;
  await assert.rejects(missing.check({installedVersion:"1.4.3",architecture:"arm64"}),error("missing-platform-package"));
});

test("unsigned artifact metadata, duplicate names, cross-repository or wrong scheme URLs fail closed",async()=>{
  for (const change of [
    (r)=>{r.assets[0].digest=null;},
    (r)=>{r.assets.push({...r.assets[0]});},
    (r)=>{r.assets[0].browser_download_url=r.assets[0].browser_download_url.replace(REPO,"megamen32/bez");},
    (r)=>{r.assets[0].browser_download_url=r.assets[0].browser_download_url.replace("https:","http:");},
  ]) {
    const release=releaseFor("1.4.4",["arm64","universal"]);
    change(release);
    const {channel}=rig({release});
    await assert.rejects(channel.check({installedVersion:"1.4.3",architecture:"arm64"}),error("invalid-platform-package-metadata"));
  }
  const prerelease=rig({release:{...releaseFor("1.4.4"),prerelease:true}}).channel;
  await assert.rejects(prerelease.check({installedVersion:"1.4.3",architecture:"arm64"}),error("invalid-stable-release"));
});

test("one repository-bound CDN redirect, exact hash, then signer/platform verification, then local handoff",async(t)=>{
  const {events,channel}=rig();
  const candidate=await channel.check({installedVersion:"1.4.3",architecture:"arm64"});
  const receipt=await channel.prepare(candidate,{directory:await temp(t),trust});
  assert.equal(receipt.version,"1.4.4");
  assert.equal(receipt.sha256,digest);
  assert.deepEqual(await readFile(receipt.path),bytes);
  assert.deepEqual(events.map(event=>event.kind),["GET","GET","GET","GET","verify"]);
  assert.equal(events.at(-1).platform,"macos-arm64");
  assert.deepEqual(events.at(-1).pin,trust);
});

test("unexpected CDN origin, repository, non-canonical path or another redirect never reaches verifier",async(t)=>{
  const directory=await temp(t);
  for (const redirect of [
    ORIGINAL.replace("https:","http:"),
    ORIGINAL.replace(".githubusercontent.com",".example.invalid"),
    // The asset path is /github-production-release-asset/<repo>/<uuid>.
    ORIGINAL.replace("/github-production-release-asset/42/","/github-production-release-asset/99/"),
    ORIGINAL.replace("/github-production-release-asset/42/","/github-production-release-asset/anything/../42/"),
    ORIGINAL.replace("/github-production-release-asset/42/","/github-production-release-asset/42/extra/"),
  ]) {
    assert.notEqual(redirect,ORIGINAL);
    const {events,channel}=rig({redirect});
    const candidate=await channel.check({installedVersion:"1.4.3",architecture:"arm64"});
    await assert.rejects(channel.prepare(candidate,{directory,trust}),error("invalid-release-redirect"));
    assert.ok(!events.some(event=>event.kind==="verify"));
  }
  const {events,channel}=rig({redirectedAgain:true});
  const candidate=await channel.check({installedVersion:"1.4.3",architecture:"arm64"});
  await assert.rejects(channel.prepare(candidate,{directory,trust}),error("package-download-unavailable"));
  assert.ok(!events.some(event=>event.kind==="verify"));
  assert.deepEqual(await readdir(directory),[]);
});

test("bad digest, missing pinned signer, fabricated candidate and failed signature do not return a package",async(t)=>{
  const directory=await temp(t);
  const bytesWithWrongHash=Buffer.from(bytes);
  bytesWithWrongHash[0]^=1;
  const bad=rig({body:bytesWithWrongHash});
  const badCandidate=await bad.channel.check({installedVersion:"1.4.3",architecture:"arm64"});
  await assert.rejects(bad.channel.prepare(badCandidate,{directory,trust:{}}),error("signer-policy-not-configured"));
  await assert.rejects(bad.channel.prepare({...badCandidate},{directory,trust}),error("untrusted-update-plan"));
  await assert.rejects(bad.channel.prepare(badCandidate,{directory,trust}),error("package-hash-mismatch"));
  assert.ok(!bad.events.some(event=>event.kind==="verify"));
  const rejected=rig({verificationFailure:new PublicMacUpdateError("package-signature-rejected")});
  const target=await rejected.channel.check({installedVersion:"1.4.3",architecture:"arm64"});
  await assert.rejects(rejected.channel.prepare(target,{directory,trust}),error("package-signature-rejected"));
  assert.deepEqual(await readdir(directory),[]);
});
