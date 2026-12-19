import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, writeFileSync, rmSync, chmodSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { createHash } from "node:crypto";

test("the installer authorizes fixed guarded effects only with all exact root-approved bytes", () => {
  const shell = readFileSync(new URL("../src/macos-privileges.ts", import.meta.url), "utf8");
  const check = shell.match(/check_watchdog_effect_approval\(\) \{[\s\S]*?\n\}/)?.[0];
  assert.ok(check, "actual installer guarded effects admission function exists");
  const grant = shell.split("\n").find(line => line.includes("NOPASSWD:") && line.includes("dns-guarded-on"));
  assert.match(grant, /^  printf '%s ALL=\(root\) NOPASSWD: %s native-watchdog-fd, %s dns-guarded-on\\n'/);
  const dir = mkdtempSync(join(tmpdir(),"bez-guarded-package-"));
  const approval=join(dir,"effect"), routes=join(dir,"routes"), enrollment=join(dir,"enrollment"), staged=join(dir,"policy");
  const watch = "a".repeat(64), normal = "b".repeat(64), policy = '{"ownerUid":501}\n';
  const policyHash = createHash("sha256").update(policy).digest("hex");
  const content = 'bez.native-watchdog-effects.v1\n501:'+watch+':'+policyHash+':'+normal+'\n';
  const write = (p,b) => {writeFileSync(p,b,{mode:0o600}); chmodSync(p,0o600)};
  try {
    write(approval,content);write(routes,"bez.native-route-scope.v1\n501:"+normal+"\n");
    write(enrollment,"bez.native-watchdog-enrollment.v1\n");write(staged,policy);
    const run=(uid, hash, packageApproved="1", owner="0")=>{
      const shim = 'set -euo pipefail\nstat() { [[ "$2" != "%z" ]] || { wc -c < "$3" | tr -d " "; return; }; printf "%s:600:1\\n" "$OWNER"; }\n';
      return spawnSync("/bin/bash",["-c",shim+check+'\ncheck_watchdog_effect_approval "$APPROVAL" "$ROUTES" "$ENROLLMENT" "$STAGED" "$FIX_UID" "$WATCH" "$PACKAGE_APPROVED"'],{env:{...process.env,APPROVAL:approval,ROUTES:routes,ENROLLMENT:enrollment,STAGED:staged,FIX_UID:String(uid),WATCH:hash,PACKAGE_APPROVED:packageApproved,OWNER:owner},encoding:"utf8"}).status;
    };
    assert.equal(run(501,watch),0);
    assert.notEqual(run(502,watch),0);
    assert.notEqual(run(501,"c".repeat(64)),0);
    assert.notEqual(run(501,watch,"0"),0);
    assert.notEqual(run(501,watch,"1","501"),0);
    write(staged,policy+" "); assert.notEqual(run(501,watch),0); write(staged,policy);
    write(routes,"bez.native-route-scope.v1\n501:"+"c".repeat(64)+"\n"); assert.notEqual(run(501,watch),0);
    write(routes,"bez.native-route-scope.v1\n501:"+normal+"\n");
    rmSync(enrollment); assert.notEqual(run(501,watch),0);
  } finally { rmSync(dir,{recursive:true,force:true}); }
});
