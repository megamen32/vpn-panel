import {test} from "node:test";
import assert from "node:assert/strict";
import {createHash} from "node:crypto";
import {spawnSync} from "node:child_process";
import {existsSync,mkdirSync,mkdtempSync,readFileSync,readdirSync,readlinkSync,realpathSync,renameSync,rmSync,symlinkSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {macosSetupRecoveryPython} from "../src/macos-setup-recovery.js";

const sha=(x:Buffer|string)=>createHash("sha256").update(x).digest("hex");
test("a killed installer can be replayed by another process without restoring a foreign file or clearing STOP",()=>{
  const root=mkdtempSync(join(realpathSync(tmpdir()),"bez-setup-replay-"));
  try {
    const cliDir=join(root,"bin"), app=join(root,"app"), stage=join(cliDir,".bez-setup.Abc123XY");
    mkdirSync(stage,{recursive:true,mode:0o700}); mkdirSync(app,{mode:0o700});
    const cli=join(cliDir,"bez"), config=join(app,"native-client.json"), plist=join(app,"web.plist");
    const stop=join(root,"STOP.json");
    writeFileSync(stop,"explicit owner STOP",{mode:0o600});
    writeFileSync(join(cliDir,"legacy"),"legacy launcher",{mode:0o700});
    symlinkSync("./legacy",cli); symlinkSync("./legacy",join(stage,"file-0"));
    writeFileSync(config,"old config",{mode:0o600}); writeFileSync(join(stage,"file-1"),"old config",{mode:0o600});
    const before=Buffer.from(["bez.setup.preimage.v1",String(process.getuid!()),sha("candidate launcher"),"1","0","0","0","0","0","0","absent","","link","./legacy",cli,"file",sha("old config"),config,"absent","",plist,""].join("\0"));
    writeFileSync(join(stage,"preimage-v1"),before,{mode:0o600});
    const args=[cliDir,app,".bez-setup.Abc123XY",sha(before),cli,config,plist];
    const writer=macosSetupRecoveryPython.replace("\nif __name__ == \"__main__\":\n    main()\n","") + String.raw
`
root, args = Path(sys.argv[1]), sys.argv[2:]
with desktop_lock(Path(args[1]), None):
    for target, content in zip(args[4:], [b"candidate launcher",b"candidate config",b"candidate plist"]):
        target = Path(target)
        prepared = target.parent / ".prepared"
        prepared.write_bytes(content)
        os.chmod(prepared, 0o600)
        replace_acknowledged(args, prepared, target)
    os.kill(os.getpid(), 9)
`;
    const killed = spawnSync("python3",["-I","-c",writer,root,...args],{encoding:"utf8"});
    assert.equal(killed.signal,"SIGKILL",killed.stderr);
    assert.equal(readFileSync(cli,"utf8"),"candidate launcher");
    assert.equal(readFileSync(config,"utf8"),"candidate config");
    const invoke=(passed:string[])=>spawnSync("python3",["-I","-c",macosSetupRecoveryPython,"recover",...passed],{encoding:"utf8"});
    const bad=invoke(args.map((a,i)=>i===3?"f".repeat(64):a));
    assert.notEqual(bad.status,0);
    // Same bytes from a different owner generation are foreign, too.
    const foreign = join(app,"foreign");
    writeFileSync(foreign,"candidate plist",{mode:0o600});
    const owned = join(app,"owned");
    renameSync(plist,owned); renameSync(foreign,plist);
    assert.notEqual(invoke(args).status,0);
    assert.equal(readFileSync(config,"utf8"),"candidate config");
    renameSync(owned,plist);
    const recovered=invoke(args);
    assert.equal(recovered.status,0,recovered.stderr);
    assert.equal(readlinkSync(cli),"./legacy");
    assert.equal(readFileSync(config,"utf8"),"old config");
    assert.equal(existsSync(plist),false);
    assert.equal(readFileSync(stop,"utf8"),"explicit owner STOP");
    assert.ok(readdirSync(stage).includes("preimage-v1"));
    assert.deepEqual(JSON.parse(invoke(args).stdout),{restored:0,alreadyBefore:3,unacknowledged:0,servicesRestarted:false});
  } finally { rmSync(root,{recursive:true,force:true}); }
});
