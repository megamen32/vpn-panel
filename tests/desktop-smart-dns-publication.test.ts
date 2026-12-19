import test from "node:test";
import assert from "node:assert/strict";
import type { RoutingRule } from "../src/routing-rules.js";
import { desktopRuleDigest, projectDesktopSmartDnsPolicy } from "../src/desktop-smart-dns-publication.js";

const publicRule: RoutingRule = {id:"public-a",text:"public-domain.example.com",match:"suffix",through:["vpn2"],conditions:["externalDns","internalDns","vpn"]};
const privateRule: RoutingRule = {id:"secret-lan",text:"intranet.example.com",match:"exact",through:["direct"],conditions:["internalDns","vpn"]};
const publicToo: RoutingRule = {...publicRule,id:"public-b",text:"override.public-domain.example.com",match:"exact",through:["vusa"]};
const receipt=(...rows:RoutingRule[])=>({accountId:"account-a",orderedRuleDigests:rows.map(desktopRuleDigest)});

test("no receipt, wrong account, wrong order, stale rule and duplicate approval fail closed",()=>{
  const rules=[publicRule,privateRule,publicToo];
  assert.equal(projectDesktopSmartDnsPolicy("account-a",{rules},null),null);
  assert.equal(projectDesktopSmartDnsPolicy(null,{rules},receipt(publicRule)),null);
  assert.equal(projectDesktopSmartDnsPolicy("account-b",{rules},receipt(publicRule)),null);
  assert.equal(projectDesktopSmartDnsPolicy("account-a",{rules},receipt(publicToo,publicRule)),null);
  assert.equal(projectDesktopSmartDnsPolicy("account-a",{rules},receipt(publicRule,publicRule)),null);
  assert.equal(projectDesktopSmartDnsPolicy("account-a",{rules},receipt({...publicRule,through:["direct"]})),null);
  assert.equal(projectDesktopSmartDnsPolicy("account-a",{rules:[...rules, publicRule]},receipt(publicRule)),null);
});

test("only explicit reviewed external rules survive, without LAN metadata or global revision",()=>{
  const canonical={rules:[publicRule,privateRule,publicToo],clients:[{secret:"client-registry"}],account:"foreign",revision:"private-revision"};
  const approved=receipt(publicRule,publicToo);
  const projected=projectDesktopSmartDnsPolicy("account-a",canonical,approved);
  assert.deepEqual(Object.keys(projected ?? {}).sort(),["revision","rules"]);
  assert.deepEqual(projected?.rules,[
    {...publicRule,conditions:["externalDns"]},{...publicToo,conditions:["externalDns"]},
  ]);
  assert.match(projected?.revision ?? "",/^[0-9a-f]{64}$/);
  assert.equal(projected?.revision,projectDesktopSmartDnsPolicy("account-a",{...canonical,revision:"different",rules:[
    {...privateRule,text:"new-private.example.com"},publicRule,publicToo,
  ]},approved)?.revision);
});

test("LAN-only or well-known local selectors are rejected even if a receipt lists them",()=>{
  for (const row of [privateRule,...["router","printer.local","edge.lan","lan","server.home.arpa","foo.internal","127.0.0.1"].map(text=>({...publicRule,text}))]){
    assert.equal(projectDesktopSmartDnsPolicy("account-a",{rules:[row]},receipt(row)),null);
  }
});
