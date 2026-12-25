import type { FastifyInstance } from "fastify";
import type { DbPool } from "./db.js";
import { accountForCredentials, accountFromRequest } from "./auth.js";
import { bundleByAccount } from "./subscriptions.js";
import { issueMacosInstallGrant, issueWindowsInstallGrant } from "./macos-install-grant.js";
import { BEZ_CLIENT_VERSION } from "./bez-version.js";
import { z } from "zod";
import { createHash } from "node:crypto";
import { createReadStream, existsSync, statSync, readFileSync } from "node:fs";
import { mkdtemp, writeFile, copyFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { promisify } from "node:util";
import { execFile } from "node:child_process";

const run = promisify(execFile);
export const desktopPlatforms = ["macos-arm64", "macos-x64", "windows-x64", "windows-arm64", "linux-x64", "linux-arm64"] as const;
export type DesktopPlatform = typeof desktopPlatforms[number];
const platformSchema = z.enum(desktopPlatforms);
/** Systems whose installer signs in with a file of its own. Linux has only links. */
const activatedSchema = platformSchema.exclude(["linux-x64", "linux-arm64"]);
/** The file of a version for a system. The program was called Bez before 1.5.0. */
export function installerFilename(version: string, platform: DesktopPlatform): string {
  const [major, minor] = version.split(".").map(Number) as [number, number];
  const linux = platform.startsWith("linux"), named = linux || major > 1 || (major === 1 && minor >= 5);
  return (named ? "BezVPN-" : "Bez-") + version + "-" + platform + (linux ? ".tar.gz" : platform.startsWith("macos") ? ".pkg" : ".exe");
}
export const desktopInstallerFilename = (platform: DesktopPlatform) => installerFilename(BEZ_CLIENT_VERSION, platform);

export function desktopInstallerPath(platform: DesktopPlatform): string {
  const root = process.env.BEZ_DESKTOP_INSTALLERS_DIR;
  return resolve(root || join(process.cwd(), "desktop-installers"), BEZ_CLIENT_VERSION, desktopInstallerFilename(platform));
}
const verifiedArtifacts=new Map<string,string>();
export function desktopInstallerAvailable(platform: DesktopPlatform): boolean {
  try {
    const file=desktopInstallerPath(platform),metadata=file+".json";
    const info=statSync(file),receiptInfo=statSync(metadata);
    if(!info.isFile()||!receiptInfo.isFile()||receiptInfo.size>8192)return false;
    const fingerprint=[info.size,info.mtimeMs,info.ctimeMs,receiptInfo.size,receiptInfo.mtimeMs,receiptInfo.ctimeMs].join(":");
    if(verifiedArtifacts.get(file)===fingerprint)return true;
    const receipt=JSON.parse(readFileSync(metadata,"utf8"));
    if(receipt.schema!=="bez.desktop.installer.v1"||receipt.platform!==platform||receipt.version!==BEZ_CLIENT_VERSION||
      receipt.file!==desktopInstallerFilename(platform)||receipt.size!==info.size||!/^[0-9a-f]{40}$/.test(receipt.sourceCommit||"")||
      createHash("sha256").update(readFileSync(file)).digest("hex")!==receipt.sha256)return false;
    if(verifiedArtifacts.size>=16)verifiedArtifacts.clear();
    verifiedArtifacts.set(file,fingerprint);return true;
  } catch { return false; }
}
function noStore(reply: any) {
  return reply.header("cache-control", "private, no-store").header("referrer-policy", "no-referrer").header("x-content-type-options", "nosniff");
}
function issue(platform: DesktopPlatform, accountId: string, token: string) {
  return platform.startsWith("macos") ? issueMacosInstallGrant(accountId, token) : issueWindowsInstallGrant(accountId, token);
}
/** What an installed client needs of an account. */
export function clientProvision(baseUrl: string, configToken: string) {
  return {schema:"bez.native.provision.v1",version:BEZ_CLIENT_VERSION,baseUrl:new URL(baseUrl).origin,configToken};
}
export function registerDesktopInstallerRoutes(app: FastifyInstance, deps: {pool: DbPool; baseUrl: string}) {
  // Bounded per-address throttling plus a global concurrency bound for scrypt.
  const attempts = new Map<string, {start: number; count: number}>();
  let authenticating = 0;
  let packaging = 0;
  const activation = z.object({login:z.string().min(1).max(128), password:z.string().min(1).max(1024), platform:activatedSchema.or(z.literal("client"))}).strict();
  app.post("/install/bez-activate", {bodyLimit:8192}, async (request, reply) => {
    noStore(reply);
    const parsed = activation.safeParse(request.body);
    if (!parsed.success) return reply.code(400).send({error:"Invalid credentials or platform"});
    const now = Date.now();
    for (const [key, value] of attempts) if (now - value.start >= 60000) attempts.delete(key);
    const key = request.ip;
    let counter = attempts.get(key);
    if (!counter) {
      if (attempts.size >= 4096) return reply.code(429).send({error:"Try again later"});
      counter = {start:now,count:0};
      attempts.set(key,counter);
    }
    if (counter.count >= 12 || authenticating >= 4) {
      return reply.code(429).header("retry-after","60").send({error:"Try again later"});
    }
    counter.count++;
    authenticating++;
    try {
      const data = parsed.data;
      const account = await accountForCredentials(deps.pool,data.login,data.password,"user");
      const bundle = account ? await bundleByAccount(deps.pool,account.id) : null;
      if (!account || !bundle) return reply.code(401).send({error:"Incorrect login or password, or account unavailable"});
      // An installed client signs in from its own page and needs no installer.
      if (data.platform === "client") return clientProvision(deps.baseUrl,bundle.token);
      return {grant:issue(data.platform,account.id,bundle.token),platform:data.platform,version:BEZ_CLIENT_VERSION};
    } finally { authenticating--; }
  });
  app.get("/install/bez-package/:platform", async (request,reply) => {
    const platform = platformSchema.safeParse((request.params as {platform?:string}).platform);
    if (!platform.success) return reply.code(404).send("Unknown platform");
    if (!desktopInstallerAvailable(platform.data)) return reply.code(404).send("Installer not published for this version");
    return noStore(reply).type("application/octet-stream").header("content-disposition",'attachment; filename="'+desktopInstallerFilename(platform.data)+'"').send(createReadStream(desktopInstallerPath(platform.data)));
  });
  app.post("/api/user/bez-installer/:platform/:account", {bodyLimit:4096}, async (request,reply) => {
    noStore(reply);
    const params = request.params as {platform:string;account:string};
    const platform = activatedSchema.safeParse(params.platform);
    if (!platform.success) return reply.code(404).send("Unknown platform");
    // A cross-origin page must not be able to cause a credential-bearing download.
    if (request.headers.origin !== new URL(deps.baseUrl).origin) return reply.code(403).send("Origin rejected");
    const caller = await accountFromRequest(deps.pool,request);
    if (!caller) return reply.code(401).send("Sign in first");
    const id = params.account === "self" ? caller.id : params.account;
    if (!/^[1-9][0-9]{0,18}$/.test(id) || (caller.role !== "admin" && id !== caller.id)) return reply.code(403).send("Access denied");
    if (!desktopInstallerAvailable(platform.data)) return reply.code(404).send("Installer not published for this version");
    if (packaging >= 2) return reply.code(429).send("Try again later");
    const bundle = await bundleByAccount(deps.pool,id);
    if (!bundle) return reply.code(404).send("VPN account unavailable");
    if (packaging >= 2) return reply.code(429).send("Try again later");
    packaging++;
    let dir: string | undefined;
    try {
      dir = await mkdtemp(join(tmpdir(),"bez-personal-"));
      const name = desktopInstallerFilename(platform.data);
      const mac = platform.data.startsWith("macos");
      const activationName = mac ? "Activate.bezactivation" : "activation.bezactivation";
      await copyFile(desktopInstallerPath(platform.data),join(dir,name));
      await writeFile(join(dir,activationName),JSON.stringify({platform:platform.data,version:BEZ_CLIENT_VERSION,grant:issue(platform.data,id,bundle.token)})+"\n",{mode:0o600});
      // ZIP preserves the signature of the generic installer; no password is embedded.
      const archive = join(dir,"personal.zip");
      await run("zip",["-q","-0","-j",archive,join(dir,name),join(dir,activationName)],{timeout:30000});
      const stream = createReadStream(archive);
      const cleanupDir = dir;
      stream.once("close",()=>{void rm(cleanupDir,{recursive:true,force:true});});
      reply.raw.once("close",()=>stream.destroy());
      dir = undefined;
      const login = bundle.login.replace(/[^a-zA-Z0-9_.-]/g,"_").slice(0,50);
      return reply.type("application/zip").header("content-disposition",'attachment; filename="BezVPN-'+login+'-'+platform.data+'.zip"').send(stream);
    } finally {
      packaging--;
      if (dir) await rm(dir,{recursive:true,force:true});
    }
  });
}
