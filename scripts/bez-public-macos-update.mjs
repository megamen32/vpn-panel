import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { lstat, mkdtemp, open, readFile, realpath, rm } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const exec = promisify(execFile);
const OWNER = "megamen32";
const REPOSITORY = "vpn-panel-public";
const REPO = OWNER + "/" + REPOSITORY;
const API = "https://api.github.com/repos/" + REPO;
const RELEASE_BASE = "https://github.com/" + REPO + "/releases";
const ID = "com.bezrabotnyi.bez";
const APP_ID = ID + ".setup";
const MAC_PAYLOAD = ["Applications", "Bez.app"];
const RUNTIME = ["Library", "Application Support", "BezVPN", "runtime"];
const MANIFEST_BINS = ["bez", "bez-tray", "bez-native-xray", "bez-native-dns"];
const ARCHITECTURE_BINS = [...MANIFEST_BINS, "xray", "sing-box", "network-services", "smart-dns-preferences", "bez-network-control"];
const MAX_METADATA = 1024 * 1024;
const MAX_PACKAGE = 512 * 1024 * 1024;
const VERSION = /^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$/;
const SHA256 = /^[a-f0-9]{64}$/;
const COMMIT = /^[a-f0-9]{40}$/;
const REDIRECT = new Set([301, 302, 303, 307, 308]);

export class PublicMacUpdateError extends Error {
  constructor(code) {
    super("Bez public Mac update: " + code);
    this.name = "PublicMacUpdateError";
    this.code = code;
  }
}
function requireValue(condition, code) {
  if (!condition) throw new PublicMacUpdateError(code);
}

function versionParts(text) {
  const match=typeof text==="string" && VERSION.exec(text);
  requireValue(match, "invalid-version");
  return match.slice(1).map(Number);
}
function compareVersions(left,right) {
  const a=versionParts(left),b=versionParts(right);
  return a.map((n,i)=>n-b[i]).find((n)=>n!==0) ?? 0;
}
function platform(arch) {
  if (arch==="arm64") return { release:"arm64", macho:"arm64" };
  if (arch==="x64" || arch==="x86_64") return { release:"x64", macho:"x86_64" };
  throw new PublicMacUpdateError("unsupported-architecture");
}
function signerPolicy(input) {
  const { teamId, installerSigner } = input ?? {};
  requireValue(typeof teamId==="string" && /^[A-Z0-9]{10}$/.test(teamId)
    && typeof installerSigner==="string" && installerSigner.startsWith("Developer ID Installer: ")
    && installerSigner.endsWith(" ("+teamId+")") && !/[\x00-\x1f\x7f]/.test(installerSigner),
    "signer-policy-not-configured");
  return Object.freeze({teamId,installerSigner});
}

async function publicRequest(request,url,accept,limitMs=15_000) {
  try {
    return await request(url,{
      method:"GET",
      redirect:"manual",
      credentials:"omit",
      referrerPolicy:"no-referrer",
      headers:{ Accept:accept, "User-Agent":"Bez-public-macos-update" },
      signal:AbortSignal.timeout(limitMs),
    });
  } catch {
    // Don't report Location, network credentials or a signed CDN query.
    throw new PublicMacUpdateError("public-download-unavailable");
  }
}

async function publicJson(request,url) {
  const response=await publicRequest(request,url,"application/vnd.github+json");
  requireValue(response.status===200 && !response.redirected && (!response.url || response.url===url) && response.body,"public-metadata-unavailable");
  const chunks=[];
  let size=0;
  try {
    for await (const chunk of response.body) {
      size+=chunk.byteLength;
      requireValue(size<=MAX_METADATA,"public-metadata-too-large");
      chunks.push(Buffer.from(chunk));
    }
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch(error) {
    if (error instanceof PublicMacUpdateError) throw error;
    throw new PublicMacUpdateError("invalid-public-metadata");
  }
}

function releasePlan(repo,release,installed,arch) {
  requireValue(repo?.full_name===REPO && repo.private===false
    && Number.isSafeInteger(repo.id) && repo.id>0, "repository-not-public");
  requireValue(release?.draft===false && release.prerelease===false
    && typeof release.tag_name==="string" && release.tag_name.startsWith("v"),"invalid-stable-release");
  const version=release.tag_name.slice(1);
  const comparison=compareVersions(version,installed);
  requireValue(release.html_url===RELEASE_BASE+"/tag/v"+version,"unexpected-release-url");
  if (comparison<=0) return {state:comparison===0?"current":"older-than-installed",version};

  requireValue(Array.isArray(release.assets),"missing-platform-package");
  for (const kind of [arch.release,"universal"]) {
    const name="Bez-"+version+"-macos-"+kind+".pkg";
    const assets=release.assets.filter((asset)=>asset?.name===name);
    if (assets.length===0) continue;
    const asset=assets[0],url=RELEASE_BASE+"/download/v"+version+"/"+name;
    requireValue(assets.length===1 && asset.state==="uploaded" && asset.browser_download_url===url
      && Number.isSafeInteger(asset.size) && asset.size>0 && asset.size<=MAX_PACKAGE
      && typeof asset.digest==="string" && asset.digest.startsWith("sha256:")
      && SHA256.test(asset.digest.slice(7)), "invalid-platform-package-metadata");
    return {state:"available",version,name,url,size:asset.size,sha256:asset.digest.slice(7),repoId:repo.id,
      platform:"macos-"+kind,macho:arch.macho,universal:kind==="universal"};
  }
  throw new PublicMacUpdateError("missing-platform-package");
}

function checkedAssetRedirect(raw,repoId) {
  requireValue(typeof raw==="string" && raw.length<=8192 && !/[\r\n#]/.test(raw),"invalid-release-redirect");
  let url;
  try { url=new URL(raw); }
  catch { throw new PublicMacUpdateError("invalid-release-redirect"); }
  const supplied = /^https:\/\/release-assets\.githubusercontent\.com(\/[^?#]*)/.exec(raw);
  requireValue(url.protocol==="https:" && url.hostname==="release-assets.githubusercontent.com"
    && url.port==="" && !url.username && !url.password && !url.hash && supplied?.[1]===url.pathname
    && new RegExp("^/github-production-release-asset/"+repoId+"/[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$").test(url.pathname),
    "invalid-release-redirect");
  return url.href;
}

async function download(request,plan,target) {
  let expectedUrl=plan.url;
  let response=await publicRequest(request,expectedUrl,"application/octet-stream",180_000);
  if (REDIRECT.has(response.status)) {
    requireValue(!response.redirected,"invalid-release-redirect");
    requireValue(!response.url || response.url===expectedUrl,"invalid-release-redirect");
    expectedUrl=checkedAssetRedirect(response.headers.get("location"),plan.repoId);
    await response.body?.cancel();
    response=await publicRequest(request,expectedUrl,"application/octet-stream",180_000);
  }
  requireValue(response.status===200 && !response.redirected && (!response.url || response.url===expectedUrl) && response.body,"package-download-unavailable");
  const hash=createHash("sha256");
  let size=0;
  const output=await open(target,"wx",0o600);
  try {
    for await (const chunk of response.body) {
      const bytes=Buffer.from(chunk);
      size+=bytes.length;
      requireValue(size<=plan.size,"package-length-mismatch");
      await output.writeFile(bytes);
      hash.update(bytes);
    }
    await output.sync();
  } finally { await output.close(); }
  requireValue(size===plan.size,"package-length-mismatch");
  requireValue(hash.digest("hex")===plan.sha256,"package-hash-mismatch");
}

async function regularPath(root,segments) {
  const file=path.join(root,...segments);
  const stat=await lstat(file);
  requireValue(stat.isFile() && await realpath(file)===file,"unexpected-package-layout");
  return file;
}
async function hashFile(file,limit) {
  const handle=await open(file,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try {
    const stat=await handle.stat();
    requireValue(stat.isFile() && stat.size<=limit,"unexpected-package-layout");
    const hash=createHash("sha256");
    let bytes=0;
    for await (const chunk of handle.createReadStream({autoClose:false})) {
      bytes+=chunk.length;
      requireValue(bytes<=limit,"unexpected-package-layout");
      hash.update(chunk);
    }
    return {bytes,sha256:hash.digest("hex")};
  } finally { await handle.close(); }
}

async function execute(file,args,errorCode) {
  try {
    return await exec(file,args,{
      timeout:120_000,maxBuffer:1024*1024,
      env:{ PATH:"/usr/bin:/usr/sbin:/bin", LANG:"C", LC_ALL:"C", XML_CATALOG_FILES:"" },
    });
  } catch { throw new PublicMacUpdateError(errorCode); }
}

async function expectArchitecture(file,plan) {
  const {stdout}=await execute("/usr/bin/lipo",["-archs",file],"invalid-package-architecture");
  const available=new Set(stdout.trim().split(/\s+/));
  requireValue(available.has(plan.macho)
    && (!plan.universal || available.has("arm64") && available.has("x86_64")),"invalid-package-architecture");
}

/** Extract for verification only. The Apple package installer is never run. */
async function verifyMacPackage(file,plan,policy,inspection) {
  requireValue(process.platform==="darwin","macos-verification-required");
  const sig=await execute("/usr/sbin/pkgutil",["--check-signature",file],"package-signature-rejected");
  const signer=/^\s*1\.\s+([^\r\n]+)$/m.exec(sig.stdout)?.[1]?.trim();
  requireValue(signer===policy.installerSigner
    && /^\s*Status: signed by a certificate trusted by (?:macOS|Mac OS X)\b/im.test(sig.stdout),
    "package-signature-rejected");
  const gate=await execute("/usr/sbin/spctl",["--assess","--type","install","--verbose=4",file],
    "package-notarization-rejected");
  requireValue(/^source=Notarized Developer ID\s*$/m.test(gate.stdout+"\n"+gate.stderr),
    "package-notarization-rejected");
  await execute("/usr/sbin/pkgutil",["--expand-full",file,inspection],"unexpected-package-layout");

  const root=await realpath(inspection);
  const info=await regularPath(root,["PackageInfo"]);
  const attr=async(name)=> (await execute("/usr/bin/xmllint",["--nonet","--xpath","string(/pkg-info/@"+name+")",info],
    "unexpected-package-layout")).stdout.trim();
  requireValue(await attr("identifier")===ID && await attr("version")===plan.version
    && await attr("install-location")==="/","unexpected-package-layout");

  const app=path.join(root,"Payload",...MAC_PAYLOAD);
  const plist=await regularPath(root,["Payload",...MAC_PAYLOAD,"Contents","Info.plist"]);
  const plistValue=async(name)=>(await execute("/usr/bin/plutil",["-extract",name,"raw","-o","-",plist],
    "unexpected-package-layout")).stdout.trim();
  requireValue(await plistValue("CFBundleIdentifier")===APP_ID && await plistValue("CFBundleShortVersionString")===plan.version
    && await plistValue("CFBundleExecutable")==="Bez","unexpected-package-layout");
  const requirement='anchor apple generic and identifier "'+APP_ID+'" and certificate leaf[subject.OU] = "'+policy.teamId+'"';
  await execute("/usr/bin/codesign",["--verify","--strict","--deep","-R",requirement,app],"app-signature-rejected");
  await expectArchitecture(await regularPath(root,["Payload",...MAC_PAYLOAD,"Contents","MacOS","Bez"]),plan);

  const runtimeManifest=await regularPath(root,["Payload",...RUNTIME,"runtime-manifest.json"]);
  requireValue((await lstat(runtimeManifest)).size<=8192,"unexpected-package-layout");
  let manifest;
  try { manifest=JSON.parse(await readFile(runtimeManifest,"utf8")); }
  catch { throw new PublicMacUpdateError("unexpected-package-layout"); }
  requireValue(manifest?.schema==="bez.runtime.v1" && manifest.version===plan.version
    && manifest.platform===plan.platform && COMMIT.test(manifest.sourceCommit??""),"unexpected-package-layout");
  for(const name of ARCHITECTURE_BINS) {
    const executable=await regularPath(root,["Payload",...RUNTIME,name]);
    await expectArchitecture(executable,plan);
    if (MANIFEST_BINS.includes(name)) {
      const expected=manifest.artifacts?.[name];
      const bytes=await hashFile(executable,MAX_PACKAGE);
      requireValue(expected && bytes.bytes===expected.bytes && bytes.sha256===expected.sha256,
        "runtime-hash-mismatch");
    }
  }
}

/**
 * Standalone manual channel from the public VPN Panel monorepo. The only
 * transport is fixed public HTTPS GET; never supply a private config client.
 * check() validates public metadata, prepare() returns a local verified pkg.
 * Neither method installs or opens anything. Test ports are explicitly
 * injected, not runtime switches controlled by the published release.
 */
export function createPublicMacUpdateChannel({request=globalThis.fetch, verifyPackage=verifyMacPackage}={}) {
  const issued=new WeakMap();
  return Object.freeze({
    async check({installedVersion, architecture}) {
      versionParts(installedVersion);
      const arch=platform(architecture);
      const repo=await publicJson(request,API);
      requireValue(repo?.full_name===REPO && repo.private===false,"repository-not-public");
      const release=await publicJson(request,API+"/releases/latest");
      const plan=releasePlan(repo,release,installedVersion,arch);
      const result=Object.freeze({
        state:plan.state,version:plan.version,
        ...(plan.state==="available"?{asset:plan.name,sha256:plan.sha256}:{}),
      });
      if(plan.state==="available") issued.set(result,plan);
      return result;
    },
    async prepare(candidate,{directory,trust}) {
      const plan=issued.get(candidate);
      requireValue(plan,"untrusted-update-plan");
      const policy=signerPolicy(trust);
      let workspace;
      try {
        workspace=await mkdtemp(path.join(await realpath(directory),"bez-public-update-"));
        const file=path.join(workspace,plan.name),inspection=path.join(workspace,"inspection");
        await download(request,plan,file);
        await verifyPackage(file,plan,policy,inspection);
        const receipt=await hashFile(file,MAX_PACKAGE);
        requireValue(receipt.bytes===plan.size && receipt.sha256===plan.sha256,"package-changed-after-verification");
        await rm(inspection,{recursive:true,force:true});
        return Object.freeze({path:file,version:plan.version,sha256:plan.sha256});
      } catch(error) {
        if(workspace) await rm(workspace,{recursive:true,force:true}).catch(()=>{});
        if(error instanceof PublicMacUpdateError) throw error;
        throw new PublicMacUpdateError("package-verification-failed");
      }
    },
  });
}

async function cli(args) {
  const [action,installedVersion,architecture,directory,teamId,installerSigner]=args;
  if (!((action==="check" && args.length===3)||(action==="prepare" && args.length===6))) {
    throw new PublicMacUpdateError("usage: check VERSION ARCH | prepare VERSION ARCH DIRECTORY TEAMID 'Developer ID Installer: NAME (TEAMID)'");
  }
  if(action==="prepare") {
    requireValue(process.platform==="darwin","macos-verification-required");
    signerPolicy({teamId,installerSigner});
  }
  const channel=createPublicMacUpdateChannel();
  const candidate=await channel.check({installedVersion,architecture});
  const result=action==="prepare" && candidate.state==="available"
    ? {state:"verified",...await channel.prepare(candidate,{directory,trust:{teamId,installerSigner}})}
    :candidate;
  process.stdout.write(JSON.stringify(result)+"\n");
}

if(process.argv[1] && path.resolve(process.argv[1])===fileURLToPath(import.meta.url)) {
  try { await cli(process.argv.slice(2)); }
  catch(error) {
    process.stderr.write((error instanceof PublicMacUpdateError?error.message:"Bez public Mac update: failed")+"\n");
    process.exitCode=1;
  }
}
