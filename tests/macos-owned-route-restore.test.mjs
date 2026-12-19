import test from "node:test";
import assert from "node:assert/strict";
import { exactHostRoute, mayRestoreAbsent, isConfirmedAbsent, describeRoute } from "../scripts/check-macos-owned-route-restore.mjs";

test("exact Darwin route readback ignores covering/default entries, never duplicates or foreign replacements", () => {
  const dst="198.18.254.249", base="default 192.0.2.1 UGScg en0\n198.18/15 link#9 UC en5\n";
  const own=dst+" 127.0.0.1 UGHS lo0\n";
  const foreign=dst+" 192.0.2.2 UGHS en0\n";
  assert.equal(isConfirmedAbsent(exactHostRoute(base,dst)),true);
  assert.equal(isConfirmedAbsent(exactHostRoute(base+foreign,dst)),false);
  const post=exactHostRoute(base+own,dst);
  assert.equal(mayRestoreAbsent(post,exactHostRoute(base+own,dst)),true);
  assert.equal(mayRestoreAbsent(post,exactHostRoute(base+foreign,dst)),false);
  assert.equal(mayRestoreAbsent(post,exactHostRoute(base+dst+" link#1 UHS lo0\n",dst)),false);
  assert.equal(mayRestoreAbsent(post,exactHostRoute(base+own+foreign,dst)),false);
  assert.equal(isConfirmedAbsent(exactHostRoute(base+own+foreign,dst)),false);
  assert.equal(isConfirmedAbsent(exactHostRoute(base+dst+" invalid\n",dst)),false);
});

test("an unrecognized route reports only a bounded ownership classification", () => {
  assert.deepEqual(describeRoute({state:"present",prefix:"10.10.1.1",gateway:"127.0.0.1",flags:"UHS",iface:"lo0"}),
    {state:"present",interface:"loopback",gateway:"loopback",flags:"UHS"});
  assert.deepEqual(describeRoute({state:"present",prefix:"10.10.1.1",gateway:"203.0.113.1",flags:"!!LONG",iface:"private123"}),
    {state:"present",interface:"not-loopback",gateway:"other",flags:"unrecognized"});
});
