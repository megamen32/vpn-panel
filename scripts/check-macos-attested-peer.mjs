// Disposable native fixture; never gates product or substitutes for pre-exec denial.
import {spawnSync} from "node:child_process";
import {copyFileSync,mkdtempSync,rmSync} from "node:fs";
import {join,resolve} from "node:path";
import {fileURLToPath,pathToFileURL} from "node:url";
import {parseCodeDirectoryHash} from "./check-macos-launch-requirement.mjs";

const required = "match-a:allow:1\nmatch-b:allow:1\ncross-a:deny:0\ncross-b:deny:0\n";
export function parsePeerReceipt(receipt) {
  if (receipt !== required) throw Error("incomplete or unexpected attested peer fixture receipt");
}

export function nativeToolFailure(phase, executable, child, scratch) {
  function bounded(value, maxLength) {
    const text = String(value ?? "").replace(/[\x00-\x08\x0b-\x1f\x7f]/g, "?");
    return (scratch ? text.replaceAll(scratch, "<fixture>") : text).slice(0,maxLength).trim();
  }
  const outcome = child.error ? bounded(child.error.message,256) :
    (child.status === null ? "signal="+child.signal : "exit="+child.status);
  const stderr = bounded(child.stderr,2048);
  return Error("attested peer fixture "+phase+" ("+executable+"): "+outcome+(stderr ? "\n"+stderr : ""));
}

function main() {
  const arch = process.arch === "x64" ? "x86_64" : process.arch;
  if (process.platform !== "darwin" || process.argv[2] !== arch || !["x86_64","arm64"].includes(arch)) {
    throw Error("native Intel/ARM macOS fixture required");
  }
  // UNIX sun_path is limited to 104 bytes. mkdtemp makes the directory private.
  const root = mkdtempSync("/tmp/bez-peer-");
  function run(phase,file,args) {
    const child = spawnSync(file,args,{timeout:20_000,encoding:"utf8",maxBuffer:8192});
    if (child.error || child.status !== 0) throw nativeToolFailure(phase,file,child,root);
    return child;
  }
  try {
    const c = fileURLToPath(new URL("./desktop/MacAttestedPeerFixture.c",import.meta.url));
    const harness = join(root,"harness");
    run("compile","/usr/bin/xcrun",["clang","-arch",arch,"-Wall","-Wextra","-Werror",c,"-framework","Security","-framework","CoreFoundation","-o",harness]);
    const peers = ["a","b"].map((letter)=>{
      const file = join(root,"peer-"+letter);
      copyFileSync(harness,file);
      run("sign test binary","/usr/bin/codesign",["--force","--sign","-","--identifier","com.bezrabotnyi.fixture.attested-"+letter,file]);
      const hash = parseCodeDirectoryHash(run("read test CDHash","/usr/bin/codesign",["-d","--verbose=4",file]).stderr);
      return {file,hash};
    });
    if (peers[0].hash === peers[1].hash) throw Error("attested peer fixture identities are not distinct");
    const cases = [["match-a",0,0],["match-b",1,1],["cross-a",0,1],["cross-b",1,0]];
    const receipts = cases.map(([name,peer,required]) => {
      const expected = 'cdhash H"'+peers[required].hash+'"';
      const child = spawnSync(harness,[join(root,name),name,peers[peer].file,expected],{
        timeout:10_000,encoding:"utf8",maxBuffer:8192
      });
      const receipt = new RegExp("^"+name+":(allow:1|deny:0|unknown:0)\\n$");
      return !child.error && child.status === 0 && receipt.test(child.stdout) ?
        child.stdout : name+":unknown:0\n";
    }).join("");
    process.stderr.write(receipts);
    parsePeerReceipt(receipts);
    console.log("Attested XNU socket peer fixture passed; no pre-exec guarantee.");
  } finally { rmSync(root,{recursive:true,force:true}); }
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main();
