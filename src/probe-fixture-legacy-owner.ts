/** Synthetic fixture only: no production probe script or configured host. */
import {lstat,mkdir,realpath,rmdir} from "node:fs/promises";
import path from "node:path";

export async function acquireLegacyProbeFixture(root:string):Promise<()=>Promise<void>>{
  if(!path.isAbsolute(root)||!["/tmp","/var/tmp"].includes(path.dirname(root))||
     !path.basename(root).startsWith("bezvpn-probe-owner-fixture-")||await realpath(root)!==root) {
    throw new Error("invalid probe fixture root");
  }
  const stat=await lstat(root);
  if(!stat.isDirectory()||stat.uid!==process.getuid?.()||(stat.mode&0o7777)!==0o700)throw new Error("unsafe probe fixture root");
  const lock=path.join(root,"probe.fixture-legacy-lock"), marker=path.join(root,"probe.fixture-native-owner");
  await mkdir(lock,{mode:0o700});
  const held=await lstat(lock);
  const release=async()=>{
    const current=await lstat(lock).catch(()=>undefined);
    if(current?.isDirectory()&&current.ino===held.ino&&current.dev===held.dev)await rmdir(lock);
  };
  try{
    try{await lstat(marker);throw new Error("native probe fixture owner active")}
    catch(error:unknown){if((error as NodeJS.ErrnoException).code!=="ENOENT")throw error}
    return release;
  }catch(error){await release();throw error}
}
