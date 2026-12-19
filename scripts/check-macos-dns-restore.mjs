import {spawnSync} from "node:child_process";
import {createHash} from "node:crypto";
import {mkdtempSync,readFileSync,rmSync,statSync,writeFileSync} from "node:fs";
import {join,resolve} from "node:path";
import {pathToFileURL} from "node:url";

export function renderNativeRestoreFixture(adapter,core,fixture) {
  const marker = "export const macosSmartDnsPreferences = String.raw"+String.fromCharCode(96);
  const fragments = adapter.split(marker);
  const port = core.match(/BEZ_SMART_DNS_PORTS = \{ macos: ([0-9]+),/)?.[1];
  const swift = fragments[1]?.split("\nguard (3...4).contains(CommandLine.arguments.count)")[0];
  const placeholder = "$" + "{BEZ_DNS_RESOLVER_PORT}";
  if (fragments.length !== 2 || !port || !swift?.includes(placeholder) || !swift.includes("preferencesID")) {
    throw Error("cannot assemble exact production DNS preferences implementation");
  }
  return swift.replaceAll(placeholder, port) + "\n" + fixture.replaceAll("__BEZ_FIXTURE_DNS_PORT__",port);
}

function main() {
  const arch=process.arch==="x64" ? "x86_64" : process.arch;
  if (process.platform!=="darwin" || process.argv[2]!==arch || !["x86_64","arm64"].includes(arch)) {
    throw Error("native Intel/ARM macOS fixture required");
  }
  if (process.env.GITHUB_ACTIONS!=="true" || process.env.RUNNER_ENVIRONMENT!=="github-hosted" ||
      !["refs/heads/acceptance/macos-dns-restore","refs/heads/acceptance/macos-owned-network-restore"].includes(process.env.GITHUB_REF)) {
    throw Error("disposable hosted DNS restore runner required");
  }
  const read=(name)=>readFileSync(new URL("../"+name,import.meta.url),"utf8");
  function run(phase,file,args) {
    const child=spawnSync(file,args,{timeout:30_000,encoding:"utf8",maxBuffer:8192});
    if (child.error || child.status!==0) throw Error(phase+": "+(child.error?.message ?? child.stderr).slice(0,2000));
    return child.stdout;
  }
  function defaultNetwork() {
    // Read-only witness; no repair operations on the runner are permitted.
    const plist=readFileSync("/Library/Preferences/SystemConfiguration/preferences.plist");
    const route=run("read default route","/sbin/route",["-n","get","default"]);
    const selected=route.split("\n").filter((line)=>/^\s*(gateway|interface):/.test(line));
    if (selected.length!==2) throw Error("default route readback unavailable");
    return createHash("sha256").update(plist).update(selected.join("\n")).digest("hex");
  }
  const directory=mkdtempSync("/tmp/bez-dns-restore-");
  let before;
  try {
    const owner=statSync(directory);
    if (owner.uid!==process.getuid() || (owner.mode & 0o077)!==0) throw Error("fixture directory ownership");
    before=defaultNetwork();
    const swift=join(directory,"private-fixture.swift"), executable=join(directory,"restore-fixture");
    writeFileSync(swift,renderNativeRestoreFixture(
      read("src/macos-smart-dns.ts"),read("src/bez-smart-dns-core.ts"),
      read("scripts/desktop/MacDnsRestoreFixture.swift")
    ));
    run("compile fixture","/usr/bin/xcrun",["swiftc","-target",arch+"-apple-macos12.0",swift,"-o",executable]);
    const receipt=run("restore fixture","/usr/bin/sudo",["-n","--",executable,directory]);
    if (receipt!=="explicit-preimage:restored\nmissing-preimage:restored\n") {
      throw Error("missing preimage receipt");
    }
    process.stdout.write(receipt);
  } finally {
    rmSync(directory,{recursive:true,force:true});
    if (before && defaultNetwork()!==before) throw Error("runner default network changed");
  }
  process.stdout.write("default-network:unchanged\n");
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main();
