import {open,readFile,readdir,mkdir,lstat,writeFile} from "node:fs/promises";
import {constants} from "node:fs";
import {createHash} from "node:crypto";
import path from "node:path";
const computers=["macos-arm64","macos-x64","windows-arm64","windows-x64"];
const platforms=[...computers,"linux-arm64","linux-x64"];
const since150=version=>{const [major,minor]=version.split(".").map(Number);return major>1||major===1&&minor>=5;};
/** Everything a version has to publish. Linux joined in 1.5.0. */
export const releasePlatforms=version=>since150(version)?platforms:computers;
/** The file of a version for a system. The program was called Bez before 1.5.0. */
export const packageName=(version,platform)=>(since150(version)||platform.startsWith("linux")?"BezVPN-":"Bez-")+version+"-"+platform+(platform.startsWith("linux")?".tar.gz":platform.startsWith("macos")?".pkg":".exe");
/** Since 1.5.0 a client takes only what is signed by a key it knows, so a version
 * without a key would be the last one that people get by themselves. */
export async function requireUpdateKey(root,version){
 if(!releasePlatforms(version).includes("linux-x64"))return;
 const keys=await readFile(path.join(root,"rust/bez-autoheal/assets/release-keys.txt"),"utf8");
 if(!keys.split("\n").some(line=>/^[0-9a-f]{64}$/.test(line.split("#")[0].trim())))throw Error("No update key in release-keys.txt: the clients of this version could never update");
}
/** The platforms named for one release; undefined means all the version has. */
export function installerPlatforms(list){
 if(list===undefined)return undefined;
 const names=String(list).split(",").map(name=>name.trim()).filter(Boolean);
 if(!names.length||names.some(name=>!platforms.includes(name))||new Set(names).size!==names.length)throw Error("Unknown or repeated desktop installer platform");
 return platforms.filter(name=>names.includes(name));
}
export function validateDesktopSourceProvenance(value,commit){
 const keys=["schema","canonicalRepository","canonicalCommit","publicRepository","publicCommit","publicTree",
  "exportTreeSha256","exportReceiptSha256","validationReceiptSha256","publicationReceiptSha256"];
 if(!value||Object.keys(value).sort().join()!==keys.sort().join()
   ||value.schema!=="bez.desktop.source-provenance.v1"||value.canonicalRepository!=="megamen32/vpn-panel"
   ||value.canonicalCommit!==commit||value.publicRepository!=="megamen32/vpn-panel"
   ||![value.canonicalCommit,value.publicCommit,value.publicTree].every(v=>typeof v==="string"&&/^[0-9a-f]{40}$/.test(v))
   ||![value.exportTreeSha256,value.exportReceiptSha256,value.validationReceiptSha256,value.publicationReceiptSha256]
      .every(v=>typeof v==="string"&&/^[0-9a-f]{64}$/.test(v)))throw Error("Invalid desktop source provenance");
 return value.publicCommit;
}
async function regular(file,limit){
 const handle=await open(file,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
 try{
  const info=await handle.stat();
  if(!info.isFile()||info.size>limit)throw Error("Installer input must be a bounded regular file");
  const chunks=[];let total=0;
  while(total<=limit){
   const chunk=Buffer.alloc(Math.min(65536,limit+1-total));
   const {bytesRead}=await handle.read(chunk,0,chunk.length,null);
   if(!bytesRead)return Buffer.concat(chunks,total);
   total+=bytesRead;
   if(total>limit)throw Error("Installer input exceeds its bound");
   chunks.push(chunk.subarray(0,bytesRead));
  }
  throw Error("Installer input exceeds its bound");
 }finally{await handle.close();}
}
export async function verifyDesktopInstallers(source,{commit,version,publicSource,platforms:required=releasePlatforms(version)}){
 const requested=installerPlatforms(required.join(','));
 const allowed=new Set([commit]);
 if(publicSource!==undefined)allowed.add(validateDesktopSourceProvenance(publicSource,commit));
 const directory=path.join(path.resolve(source),version);
 if(!(await lstat(directory)).isDirectory())throw Error("Installer directory must be ordinary");
 const receipts=(await readdir(directory)).filter(name=>requested.some(platform=>name===packageName(version,platform)+".json"));
 const found=new Set(),verified=[];
 for(const name of receipts){
  const raw=await regular(path.join(directory,name),8192),receipt=JSON.parse(raw.toString("utf8"));
  if(!platforms.includes(receipt.platform))throw Error("Installer source receipt mismatch");
  if(receipt.testBuild!==undefined)throw Error("An installer of a test is not for people: "+receipt.platform);
  const expected=packageName(version,receipt.platform);
  if(receipt.schema!=="bez.desktop.installer.v1"||!allowed.has(receipt.sourceCommit)||receipt.version!==version||receipt.file!==expected||name!==expected+".json"||found.has(receipt.platform))throw Error("Installer source receipt mismatch");
  const bytes=await regular(path.join(directory,expected),256*1024*1024);
  if(bytes.length!==receipt.size||createHash("sha256").update(bytes).digest("hex")!==receipt.sha256)throw Error("Installer artifact hash mismatch");
  found.add(receipt.platform);
  verified.push({name,receipt,raw});
 }
 if(requested.some(platform=>!found.has(platform)))throw Error(required.length===releasePlatforms(version).length?"All desktop installers are required":"Every requested desktop installer is required");
 return verified;
}
export async function copyDesktopInstallers(source,destination,options){
 const {version}=options,directory=path.join(path.resolve(source),version);
 const verified=await verifyDesktopInstallers(source,options);
 const target=path.join(destination,"desktop-installers",version);await mkdir(target,{recursive:true});
 for(const {name,receipt,raw} of verified){
  const bytes=await regular(path.join(directory,receipt.file),256*1024*1024);
  if(bytes.length!==receipt.size||createHash("sha256").update(bytes).digest("hex")!==receipt.sha256)throw Error("Installer artifact hash mismatch during copy");
  // Write exactly the verified bytes and original receipt, retaining its real
  // private/public sourceCommit even if a source file changes after this read.
  await writeFile(path.join(target,name),raw);
  await writeFile(path.join(target,receipt.file),bytes);
 }
 return verified.map(v=>v.receipt.platform).sort();
}
