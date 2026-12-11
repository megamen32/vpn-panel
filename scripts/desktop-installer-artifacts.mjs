import {readFile,readdir,mkdir,copyFile} from "node:fs/promises";
import {createHash} from "node:crypto";
import path from "node:path";
const platforms=["macos-arm64","macos-x64","windows-arm64","windows-x64"];
export async function copyDesktopInstallers(source,destination,{commit,version}){
 const directory=path.join(path.resolve(source),version);
 const receipts=(await readdir(directory)).filter(name=>/^Bez-[0-9.]+-(macos|windows)-(arm64|x64)\.(pkg|exe)\.json$/.test(name));
 const found=new Set();
 for(const name of receipts){
  const receipt=JSON.parse(await readFile(path.join(directory,name),"utf8"));
  const expected="Bez-"+version+"-"+receipt.platform+(receipt.platform?.startsWith("macos")?".pkg":".exe");
  if(receipt.schema!=="bez.desktop.installer.v1"||receipt.sourceCommit!==commit||receipt.version!==version||!platforms.includes(receipt.platform)||receipt.file!==expected||name!==expected+".json"||found.has(receipt.platform))throw Error("Installer source receipt mismatch");
  const bytes=await readFile(path.join(directory,expected));
  if(bytes.length!==receipt.size||createHash("sha256").update(bytes).digest("hex")!==receipt.sha256)throw Error("Installer artifact hash mismatch");
  found.add(receipt.platform);
 }
 if(platforms.some(platform=>!found.has(platform)))throw Error("All four desktop installers are required");
 const target=path.join(destination,"desktop-installers",version);await mkdir(target,{recursive:true});
 for(const name of receipts){
  await copyFile(path.join(directory,name),path.join(target,name));
  await copyFile(path.join(directory,name.slice(0,-5)),path.join(target,name.slice(0,-5)));
 }
 return [...found].sort();
}
