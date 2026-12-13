import {open,readdir,mkdir,lstat,writeFile} from "node:fs/promises";
import {constants} from "node:fs";
import {createHash} from "node:crypto";
import path from "node:path";
const platforms=["macos-arm64","macos-x64","windows-arm64","windows-x64"];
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
export async function verifyDesktopInstallers(source,{commit,version,publicSource}){
 const allowed=new Set([commit]);
 if(publicSource!==undefined)allowed.add(validateDesktopSourceProvenance(publicSource,commit));
 const directory=path.join(path.resolve(source),version);
 if(!(await lstat(directory)).isDirectory())throw Error("Installer directory must be ordinary");
 const receipts=(await readdir(directory)).filter(name=>/^Bez-[0-9.]+-(macos|windows)-(arm64|x64)\.(pkg|exe)\.json$/.test(name));
 const found=new Set(),verified=[];
 for(const name of receipts){
  const raw=await regular(path.join(directory,name),8192),receipt=JSON.parse(raw.toString("utf8"));
  const expected="Bez-"+version+"-"+receipt.platform+(receipt.platform?.startsWith("macos")?".pkg":".exe");
  if(receipt.schema!=="bez.desktop.installer.v1"||!allowed.has(receipt.sourceCommit)||receipt.version!==version||!platforms.includes(receipt.platform)||receipt.file!==expected||name!==expected+".json"||found.has(receipt.platform))throw Error("Installer source receipt mismatch");
  const bytes=await regular(path.join(directory,expected),256*1024*1024);
  if(bytes.length!==receipt.size||createHash("sha256").update(bytes).digest("hex")!==receipt.sha256)throw Error("Installer artifact hash mismatch");
  found.add(receipt.platform);
  verified.push({name,receipt,raw});
 }
 if(platforms.some(platform=>!found.has(platform)))throw Error("All four desktop installers are required");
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
