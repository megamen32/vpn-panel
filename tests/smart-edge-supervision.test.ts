import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import test from "node:test";

const source=readFileSync("deploy/haos/transparent-smart-edge-addon/rootfs/usr/bin/run.sh","utf8");

test("AutoHeal nonzero exit is retried and never terminates the VPN supervisor",()=>{
  const start=source.indexOf("        while true; do",source.indexOf('route_health_pid=""'));
  const end=source.indexOf("\n        done",start)+14;
  assert.ok(start>=0 && end>start);
  const loop=source.slice(start,end).replaceAll("/usr/bin/route-health.sh","worker");
  const shell=[
    "set -euo pipefail",
    "n=0",
    "worker(){ n=$((n+1)); echo run:$n; if ((n<3)); then return 143; fi; return 0; }",
    "sleep(){ if ((n>=3)); then exit 0; fi; }",
    loop,
  ].join("\n");
  const result=spawnSync("bash",["-c",shell],{encoding:"utf8",timeout:3000});
  assert.equal(result.status,0,result.stdout+result.stderr);
  assert.match(result.stdout,/run:3/);
  const wait=source.slice(source.indexOf('child_pids=('));
  assert.doesNotMatch(wait,/child_pids\+=\("\$route_health_pid"\)/);
});
