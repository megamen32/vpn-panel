#!/usr/bin/env node
// Native compatibility-only package. Never sign, install, launch or publish.
import {execFileSync} from "node:child_process";
import {createHash} from "node:crypto";
import {copyFile,lstat,mkdir,readFile,readdir,rm} from "node:fs/promises";
import {join,resolve} from "node:path";
import {pathToFileURL} from "node:url";
import {assertMachO} from "./stage-standalone-smart-dns-go.mjs";

const id="com.bezrabotnyi.bez-go-dns-ci-fixture";
const binary="bez-smart-dns-go";
const names=[binary,"candidate.json"].sort();
const targets={"macos-arm64":"arm64","macos-x64":"amd64"};
const version="0.0.0";
async function regular(path,limit,executable=false) {
  const st=await lstat(path);
  if (!st.isFile() || st.isSymbolicLink() || st.size<=0 || st.size>limit || (executable && !(st.mode&0o111))) {
    throw Error("not a bounded regular fixture file");
  }
  return readFile(path);
}
export async function verifyPayload(dir,commit,platform,sourceReceipt) {
  const directory=await lstat(dir);
  if (!directory.isDirectory() || !/^[0-9a-f]{40}$/.test(commit) || !Object.hasOwn(targets,platform)
     || (await readdir(dir)).sort().join(",")!==names.join(",")) throw Error("Go package fixture has invalid identity or entries");
  const receipt=await regular(join(dir,"candidate.json"),4096);
  if (!sourceReceipt.equals(receipt)) throw Error("package receipt differs from staged receipt");
  const meta=JSON.parse(receipt);
  if (Object.keys(meta).sort().join(",")!=="artifact,goVersion,platform,runtimeAdmitted,schema,sourceCommit"
      || meta.schema!=="bez.smart-dns-go.candidate.v1" || meta.sourceCommit!==commit || meta.platform!==platform
      || meta.goVersion!=="go1.26.4" || meta.runtimeAdmitted!==false || !meta.artifact
      || Object.keys(meta.artifact).sort().join(",")!=="bytes,name,sha256" || meta.artifact.name!==binary) {
    throw Error("invalid build-only Go receipt");
  }
  const bytes=await regular(join(dir,binary),16*1024*1024,true);
  assertMachO(bytes,targets[platform]);
  if (meta.artifact.bytes!==bytes.length || meta.artifact.sha256!==createHash("sha256").update(bytes).digest("hex")) {
    throw Error("Go asset does not match staged digest");
  }
}

async function check(candidate,commit,platform,out) {
  if (process.platform!=="darwin" || !candidate || !out) throw Error("requires a native macOS runner and a new output directory");
  const receipt=await regular(join(candidate,"candidate.json"),4096);
  await verifyPayload(candidate,commit,platform,receipt);
  await mkdir(out,{mode:0o700});
  const payload=join(out,"root");
  await mkdir(payload);
  for (const name of names) await copyFile(join(candidate,name),join(payload,name));
  const pkg=join(out,"compatibility-only.pkg");
  const expanded=join(out,"expanded");
  const call=(cmd,args)=>execFileSync(cmd,args,{timeout:60_000,stdio:"pipe",maxBuffer:512*1024});
  try {
    call("/usr/bin/pkgbuild",["--root",payload,"--identifier",id,"--version",version,"--install-location","/","--ownership","recommended",pkg]);
    call("/usr/sbin/pkgutil",["--expand-full",pkg,expanded]);
    const info=(await regular(join(expanded,"PackageInfo"),16*1024)).toString("utf8");
    const header=/<pkg-info\b[^>]*>/.exec(info)?.[0] ?? "";
    if (!header.includes(`identifier="${id}"`) || !header.includes(`version="${version}"`)) throw Error("unexpected fixture package identity");
    await verifyPayload(join(expanded,"Payload"),commit,platform,receipt);
    console.log("Unsigned package compatibility verified; no runtime admission.");
  } finally {
    await rm(out,{recursive:true,force:true});
  }
}

if (process.argv[1] && import.meta.url===pathToFileURL(resolve(process.argv[1])).href) {
  const [candidate,commit,platform,out,...extra]=process.argv.slice(2);
  if (extra.length) throw Error("expected CANDIDATE COMMIT PLATFORM NEW_OUTPUT");
  await check(candidate,commit,platform,out);
}
