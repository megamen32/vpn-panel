import {execFile} from "node:child_process";
import {createHash} from "node:crypto";
import {constants} from "node:fs";
import {mkdtemp,open,rm,writeFile} from "node:fs/promises";
import {promisify} from "node:util";
import {join} from "node:path";
import {assertMachO} from "../stage-standalone-smart-dns-go.mjs";

const name = "bez-smart-dns-go";
const architectures = {"macos-x64":"amd64","macos-arm64":"arm64"};
const maxBinary = 16 * 1024 * 1024;

function assertMonterey(bytes,arch){
 assertMachO(bytes,arch);
 const count=bytes.readUInt32LE(16),end=32+bytes.readUInt32LE(20);
 let offset=32, minimum;
 for(let i=0;i<count;i++){
  if(offset+8>end)throw Error("truncated Mach-O load command");
  const kind=bytes.readUInt32LE(offset),size=bytes.readUInt32LE(offset+4);
  if(size<8||offset+size>end)throw Error("invalid Mach-O load command");
  if(kind===0x32||kind===0x24){ // LC_BUILD_VERSION / LC_VERSION_MIN_MACOSX
   if(minimum!==undefined||size<(kind===0x32?24:16)
       ||(kind===0x32&&bytes.readUInt32LE(offset+8)!==1))throw Error("ambiguous macOS deployment target");
   minimum=bytes.readUInt32LE(offset+(kind===0x32?12:8));
  }
  offset+=size;
 }
 if(offset!==end||!minimum||minimum>0x000c0000)throw Error("Go DNS candidate requires macOS newer than Monterey 12.0 or has no deployment target");
}

async function boundedRegular(path,limit){
 const file=await open(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
 try{
  const info=await file.stat(),{size}=info;
  if(!info.isFile()||size<1||size>limit)throw Error("invalid staged Go DNS file");
  const bytes=Buffer.alloc(size);
  const {bytesRead}=await file.read(bytes,0,size,0);
  if(bytesRead!==size||(await file.stat()).size!==size)throw Error("staged Go DNS file changed");
  return bytes;
 }finally{await file.close();}
}

export async function copyMacosGoDnsCandidate({stage,runtime,commit,platform}){
 const arch=architectures[platform];
 if(!Object.hasOwn(architectures,platform)||!/^[0-9a-f]{40}$/.test(commit??""))throw Error("exact macOS Go DNS package identity required");
 const source=await boundedRegular(join(stage,"candidate.json"),4096);
 const proof=JSON.parse(source);
 const bytes=await boundedRegular(join(stage,name),maxBinary);
 assertMonterey(bytes,arch);
 if(proof?.schema!=="bez.smart-dns-go.candidate.v1"||proof.sourceCommit!==commit
    ||proof.platform!==platform||proof.goVersion!=="go1.26.4"||proof.runtimeAdmitted!==false
    ||proof.artifact?.name!==name||proof.artifact.bytes!==bytes.length
    ||proof.artifact.sha256!==createHash("sha256").update(bytes).digest("hex")){
  throw Error("Go DNS stage receipt does not match exact package bytes/identity");
 }
 // Neither this receipt nor placement grants runtime authority. Write only
 // these two known files; never import a configuration or an admission seal.
 const candidate={schema:proof.schema,sourceCommit:commit,platform,goVersion:proof.goVersion,
   artifact:{name,bytes:bytes.length,sha256:proof.artifact.sha256},runtimeAdmitted:false};
 await writeFile(join(runtime,name),bytes,{flag:"wx",mode:0o755});
 await writeFile(join(runtime,name+".candidate.json"),JSON.stringify(candidate,null,2)+"\n",
    {flag:"wx",mode:0o644});
 return candidate;
}

export async function stageMacosGoDnsPackageCandidate(
 {root,work,runtime,commit,platform},stageProcess=promisify(execFile),
){
 const scratch=await mkdtemp(join(work,"go-dns-candidate-"));
 try{
  const stage=join(scratch,"stage");
  await stageProcess(process.execPath,[join(root,"scripts/stage-standalone-smart-dns-go.mjs"),
    "--commit",commit,"--platform",platform,"--out",stage],{timeout:210000,maxBuffer:2*1024*1024});
  return await copyMacosGoDnsCandidate({stage,runtime,commit,platform});
 }finally{await rm(scratch,{recursive:true,force:true});}
}
