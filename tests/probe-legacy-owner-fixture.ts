import {spawn} from "node:child_process";
import {acquireLegacyProbeFixture} from "../src/probe-fixture-legacy-owner.js";
const root=process.argv[2];
if(!root)throw Error("fixture root required");
const release=await acquireLegacyProbeFixture(root);
try{
  const child=spawn("/bin/sh",["-c","printf 'legacy-synthetic\\n'; /bin/sleep 3"],{cwd:root,env:{},stdio:["ignore","ignore","ignore"]});
  if(!child.pid)throw Error("synthetic spawn failed");
  process.stdout.write("READY\n");
  const code=await new Promise<number|null>((resolve,reject)=>{child.once("close",resolve);child.once("error",reject)});
  if(code!==0)throw Error("synthetic child failed");
}finally{await release()}
