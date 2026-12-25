/** Disposable legacy writer compatibility bridge. Not registered by the live
 * server. The fixed path is created only by the Rust fence integration fixture.
 * No general secure config writer or production ownership is granted here. */
import { constants as C } from "node:fs";
import { open, mkdir, lstat, realpath, readdir, rename, unlink, rmdir, readFile } from "node:fs/promises";
import type { FileHandle } from "node:fs/promises";
import { createHash, randomBytes } from "node:crypto";
const LEASE=".secure.legacy-lease";
const MARKER=".secure.native-owner";
const CANDIDATE=".secure.legacy-candidate";
const JOURNAL=".secure.transaction";
const MAX=1024*1024;
type Boundary="before"|"pending"|"committed";
const sha=(v:Buffer)=>createHash("sha256").update(v).digest("hex");
function deny():never {throw new Error("secure fixture owner admission denied");}
function missing(e:unknown){return (e as NodeJS.ErrnoException).code==="ENOENT";}
async function absent(p:string):Promise<boolean>{try{await lstat(p);return false;}catch(e){if(missing(e))return true;throw e;}}
async function directory(root:string):Promise<FileHandle>{
    if(process.platform!=="linux" || !/^\/tmp\/bezvpn-legacy-fence-[A-Za-z0-9]{6}$/.test(root) || await realpath(root)!==root) deny();
    const f=await open(root,C.O_RDONLY|C.O_DIRECTORY|C.O_NOFOLLOW|C.O_NONBLOCK);
    try{const s=await f.stat({bigint:true});if(!s.isDirectory()|| s.uid!==BigInt(process.getuid!()) || (s.mode&0o777n)!==0o700n)deny();return f;}
    catch(e){await f.close();throw e;}
}
function pinned(f:FileHandle,n:string){return `/proc/self/fd/${f.fd}/${n}`;}
async function sameDirectory(f:FileHandle,named:string){
    const a=await f.stat({bigint:true}),b=await lstat(named,{bigint:true});
    if(!b.isDirectory()||a.dev!==b.dev||a.ino!==b.ino||a.uid!==b.uid||(b.mode&0o777n)!==0o700n)deny();
}
async function bounded(p:string,limit=MAX):Promise<Buffer>{
    const f=await open(p,C.O_RDONLY|C.O_NOFOLLOW|C.O_NONBLOCK);
    try{
       const s=await f.stat();if(!s.isFile()||s.nlink!==1||s.uid!==process.getuid!()||(s.mode&0o077)!==0||s.size>limit)deny();
       const b=Buffer.alloc(limit+1);let n=0;
       while(n<b.length){const got=await f.read(b,n,b.length-n,n);if(got.bytesRead===0)break;n+=got.bytesRead;}
       if(n>limit||n!==s.size)deny();return b.subarray(0,n);
    }finally{await f.close();}
}
async function writeNew(p:string,raw:Buffer){
    const f=await open(p,C.O_WRONLY|C.O_CREAT|C.O_EXCL|C.O_NOFOLLOW|C.O_NONBLOCK,0o600);
    try{await f.writeFile(raw);await f.sync();}finally{await f.close();}
}
async function legacyAllowed(f:FileHandle){
    for(const name of [MARKER,MARKER+".pending",JOURNAL,JOURNAL+".pending",".secure.json.pending",CANDIDATE+".pending"])if(!await absent(pinned(f,name)))deny();
}
async function processIdentity(){
    const stat=await readFile("/proc/self/stat","utf8");
    const startTicks=stat.slice(stat.lastIndexOf(") ")+2).trim().split(/\s+/)[19];
    const bootId=(await readFile("/proc/sys/kernel/random/boot_id","utf8")).trim();
    if(!/^\d+$/.test(startTicks)||!/^[-a-f0-9]{36}$/.test(bootId))deny();
    return {startTicks,bootId};
}
export async function assertFixtureLegacyOwner(root:string){
    const dir=await directory(root);
    try{await sameDirectory(dir,root);await legacyAllowed(dir);if(!await absent(pinned(dir,LEASE))||!await absent(pinned(dir,CANDIDATE)))deny();await bounded(pinned(dir,"secure.json"));}
    finally{await dir.close();}
}
/** An admitted snapshot for a later explicit CAS, not authority to write. */
export async function readFixtureLegacySecure(root:string):Promise<Buffer>{
    const dir=await directory(root);
    try{
       await sameDirectory(dir,root);await legacyAllowed(dir);
       if(!await absent(pinned(dir,LEASE))||!await absent(pinned(dir,CANDIDATE)))deny();
       const raw=await bounded(pinned(dir,"secure.json"));
       await sameDirectory(dir,root);await legacyAllowed(dir);
       if(!await absent(pinned(dir,LEASE))||!await absent(pinned(dir,CANDIDATE)))deny();
       return raw;
    }finally{await dir.close();}
}
function backupName(revision:string):string{
    if(!/^[a-f0-9]{64}$/.test(revision))deny();
    return ".secure.legacy-backup-"+revision;
}
/** Read only an owner-created, exact-digest private fixture backup. */
export async function readFixtureLegacyBackup(root:string,revision:string):Promise<Buffer>{
    const dir=await directory(root);
    try{
       await sameDirectory(dir,root);await legacyAllowed(dir);
       const raw=await bounded(pinned(dir,backupName(revision)));
       if(sha(raw)!==revision)deny();return raw;
    }finally{await dir.close();}
}
export async function writeFixtureLegacySecure(root:string,expected:string,next:Buffer,observe: (b:Boundary)=>Promise<void>=async()=>{}, preservePreimage=false):Promise<void>{
    if(!/^[a-f0-9]{64}$/.test(expected)||next.length>MAX)deny();
    JSON.parse(next.toString("utf8"));
    const dir=await directory(root);let lease:FileHandle|undefined,receipt:Buffer|undefined,release=false;
    const leasePath=pinned(dir,LEASE);
    try{
        await sameDirectory(dir,root);
        await mkdir(leasePath,{mode:0o700}); // any existing lease, even stale or malformed, denies
        lease=await open(leasePath,C.O_RDONLY|C.O_DIRECTORY|C.O_NOFOLLOW|C.O_NONBLOCK);
        const identity=await dir.stat({bigint:true});
        receipt=Buffer.from(JSON.stringify({schemaVersion:1,kind:"legacy",rootDev:identity.dev.toString(),rootIno:identity.ino.toString(),pid:process.pid,
            ...await processIdentity(),nonce:randomBytes(16).toString("hex"),before:expected,after:sha(next)}));
        await writeNew(pinned(lease,"owner.json"),receipt);
        await lease.sync();await dir.sync();
        release=true; // no secure bytes have been mutated; own lease may be released
        await sameDirectory(dir,root);await sameDirectory(lease,leasePath);await legacyAllowed(dir);
        const actual=await bounded(pinned(dir,"secure.json"));
        if(!await absent(pinned(dir,CANDIDATE))||sha(actual)!==expected)deny();
        await observe("before");
        if(actual.equals(next)){
            await sameDirectory(dir,root);await sameDirectory(lease,leasePath);await legacyAllowed(dir);
            if(!(await bounded(pinned(dir,"secure.json"))).equals(next))deny();
            return;
        }
        // After the first candidate write, uncertainty leaves the durable owner
        // receipt in place for explicit exact-process recovery, never a timer.
        release=false;
        if(preservePreimage){
            const backup=pinned(dir,backupName(expected));
            if(await absent(backup))await writeNew(backup,actual);
            else if(!(await bounded(backup)).equals(actual))deny();
            await dir.sync();
        }
        await writeNew(pinned(dir,CANDIDATE),next);await dir.sync();
        await observe("pending");
        await sameDirectory(dir,root);await sameDirectory(lease,leasePath);await legacyAllowed(dir);
        if(sha(await bounded(pinned(dir,"secure.json")))!==expected || sha(await bounded(pinned(dir,CANDIDATE)))!==sha(next))deny();
        await rename(pinned(dir,CANDIDATE),pinned(dir,"secure.json"));
        await dir.sync();
        if(sha(await bounded(pinned(dir,"secure.json")))!==sha(next))deny();
        await observe("committed");release=true;
    }finally{
        try{
            if(release&&lease&&receipt){
                await sameDirectory(dir,root);await sameDirectory(lease,leasePath);
                if(!(await bounded(pinned(lease,"owner.json"),4096)).equals(receipt)||(await readdir(leasePath)).join(",")!=="owner.json")deny();
                await unlink(pinned(lease,"owner.json"));await lease.sync();await rmdir(leasePath);await dir.sync();
            }
        }finally{if(lease)await lease.close();await dir.close();}
    }
}
