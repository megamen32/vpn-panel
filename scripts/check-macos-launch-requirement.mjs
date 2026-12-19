// Compatibility-only: no entitlement, product identity, service, or network.
import {spawnSync} from "node:child_process";
import {mkdtempSync,writeFileSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join,resolve} from "node:path";
import {fileURLToPath,pathToFileURL} from "node:url";

const expected = "match-a:ran\nmatch-b:ran\ncross-a:denied\ncross-b:denied\n";
export function parseReceipt(stdout) {
  if (stdout !== expected) throw Error("incomplete or unexpected launch constraint fixture receipt");
}

export function parseCodeDirectoryHash(output) {
  const values=output.split(/\r?\n/).filter(line=>line.startsWith("CDHash="));
  if (values.length!==1 || !/^CDHash=[0-9a-f]{40}$/.test(values[0])) {
    throw Error("exact CDHash is unavailable or ambiguous");
  }
  return values[0].slice(7);
}

export function caseDiagnostics(stderr) {
  return stderr.split(/\r?\n/).filter(line=>
    /^fixture-case=(match|cross)-[ab] started=(true|false) status=(none|-?[0-9]{1,10}) marker=(true|false) terminal=(exit|signal|run-error|not-started)( verdict=(ran|denied|unexpected-run|unknown))?$/.test(line) ||
    /^fixture-disk=(match|cross)-[ab] verdict=(match|mismatch|unknown)$/.test(line)
  ).slice(0,8).join("\n");
}

function main() {
  const arch = process.arch === "x64" ? "x86_64" : process.arch;
  if (process.platform !== "darwin" || process.argv[2] !== arch || !["x86_64","arm64"].includes(arch)) {
    throw Error("native Intel/ARM macOS fixture required");
  }
  const root=mkdtempSync(join(tmpdir(),"bez-launch-fixture-"));
  function run(file,args,timeout=60_000,diagnostics=false) {
    const child=spawnSync(file,args,{timeout,encoding:"utf8",maxBuffer:128*1024});
    if (child.error) throw child.error;
    if (child.status !== 0) {
      const stderr=diagnostics==="receipt" ? caseDiagnostics(child.stderr) : child.stderr;
      throw Error(`fixture command failed: ${file} / ${child.status ?? child.signal}\n${stderr}`);
    }
    return diagnostics===true ? child.stderr : child.stdout;
  }
  try {
    const c=join(root,"fixture.c");
    writeFileSync(c,`#include <stdio.h>
int main(int argc, char **argv) {
  if (argc != 2) return 1;
  FILE *f = fopen(argv[1], "wx");
  if (!f) return 2;
  return fclose(f) != 0;
}
`);
    const hashes=[];
    for (const label of ["a","b"]) {
      const file=join(root,"fixture-"+label);
      run("/usr/bin/xcrun",["clang","-arch",arch,c,"-o",file]);
      // Bare ad-hoc labels are intentionally only fixture inputs, never trust.
      run("/usr/bin/codesign",["--force","--sign","-","--identifier","com.bezrabotnyi.fixture.launch-"+label,file]);
      hashes.push(parseCodeDirectoryHash(run("/usr/bin/codesign",["-d","--verbose=4",file],60_000,true)));
    }
    const swift=fileURLToPath(new URL("./desktop/MacLaunchRequirementFixture.swift",import.meta.url));
    const harness=join(root,"harness");
    run("/usr/bin/xcrun",["swiftc","-target",`${arch}-apple-macos14.4`,swift,"-o",harness]);
    if (hashes[0]===hashes[1]) throw Error("fixture executables do not have distinct code identities");
    parseReceipt(run(harness,[root,...hashes],20_000,"receipt"));
    console.log("Launch requirement fixture only: two positives and two crossed denials.");
  } finally { rmSync(root,{recursive:true,force:true}); }
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main();
