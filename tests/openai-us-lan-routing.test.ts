import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { checkSmartDnsRoute, DEFAULT_SMART_DNS_POLICY, normalizeSmartDnsPolicy } from '../src/smart-dns-policy.js';
import { compileDnsRoutingRules } from '../src/routing-rules.js';
import { plannerBinary } from './helpers/bez-plan.ts';

const addon = 'deploy/haos/transparent-smart-edge-addon';
const generator = path.resolve(addon, 'rootfs/usr/bin/configure-runtime-inbounds.sh');
type Config = Record<string, any>;
function fixture(): Config {
  return {
    inbounds: [{type:'http',tag:'transparent-edge-http',listen:'127.0.0.1',listen_port:23128}],
    outbounds: [
      {type:'direct',tag:'direct'},
      {type:'vless',tag:'us-one',server:'us-one.invalid',server_port:443},
      {type:'vless',tag:'us-two',server:'us-two.invalid',server_port:443},
      {type:'vless',tag:'de-one',server:'de.invalid',server_port:443},
      {type:'vless',tag:'fi-one',server:'fi.invalid',server_port:443},
      {type:'urltest',tag:'us-regional',outbounds:['us-one','us-two']},
      {type:'urltest',tag:'de-regional',outbounds:['de-one']},
      {type:'urltest',tag:'fi-regional',outbounds:['fi-one']},
      {type:'urltest',tag:'world-auto',outbounds:['fi-one','de-one','us-one','us-two']},
    ], route:{rules:[],final:'world-auto'},
  };
}
function render(source = fixture(), ai = true, clashApi = '127.0.0.1:9095', homeSpeed = false): Config {
  const temp = mkdtempSync(path.join(os.tmpdir(), 'openai-us-lan-'));
  try {
    writeFileSync(path.join(temp,'input.json'),JSON.stringify(source));
    writeFileSync(path.join(temp,'users.json'),JSON.stringify({users:[{username:'synthetic',password:'offline-only'}]}));
    execFileSync('bash',[generator,path.join(temp,'input.json'),path.join(temp,'output.json'),
      'false','12555','us-regional','true','3127','us-regional','true','3128','de-regional',
      'true','3126','fi-regional','true','3130','direct','true','3125','world-auto',
      path.join(temp,'users.json'),String(ai)],{stdio:'pipe',timeout:10000,env:{...process.env,CLASH_API_ADDRESS:clashApi,HOME_SPEED_SELECTION_ENABLED:String(homeSpeed)}});
    return JSON.parse(readFileSync(path.join(temp,'output.json'),'utf8'));
  } finally {rmSync(temp,{recursive:true,force:true});}
}
function route(config:Config,inbound:string,host:string):string {
  for (const r of config.route.rules) {
    if (r.inbound && !r.inbound.includes(inbound)) continue;
    if (r.domain && !r.domain.includes(host)) continue;
    if (r.domain_suffix && !r.domain_suffix.some((d:string)=>host===d||host.endsWith('.'+d))) continue;
    return r.action==='reject'?'reject':r.outbound;
  }
  return config.route.final;
}

test('home speed steering changes only eligible ordinary catch-alls',()=>{
  const base = fixture();
  base.route.rules = [{inbound:['transparent-edge-http'],domain_suffix:['direct.invalid'],outbound:'direct'}];
  for (const leaf of base.outbounds.filter((o:Config)=>o.type==='vless')) {
    leaf.uuid = '00000000-0000-4000-8000-000000000001';
    leaf.tls = {enabled:true,utls:{enabled:true}};
    leaf.transport = {type:'ws'};
  }
  const before = render(base);
  const after = render(base,true,'127.0.0.1:9095',true);
  assert.equal(route(before,'lan-world-http','ordinary.invalid'),'world-auto');
  for (const [inbound,tag] of [
    ['transparent-edge-http','home-speed-world-auto'],
    ['lan-world-http','home-speed-world-auto'],
    ['wan-world-http','home-speed-world-auto'],
    ['lan-us-http','home-speed-us-regional'],
    ['wan-us-http','home-speed-us-regional'],
    ['lan-de-http','de-regional'],
    ['lan-fi-http','fi-regional'],
    ['lan-ru-http','direct'],
  ]) assert.equal(route(after,inbound,'ordinary.invalid'),tag);
  assert.equal(route(after,'transparent-edge-http','direct.invalid'),'direct');
  assert.equal(route(after,'transparent-edge-http','chatgpt.com'),route(before,'transparent-edge-http','chatgpt.com'));
  assert.deepEqual(after.inbounds,before.inbounds);
  const selector = after.outbounds.find((o:Config)=>o.tag==='home-speed-us-regional');
  assert.deepEqual(selector.outbounds,['us-one','us-two']);
  assert.equal(selector.type,'selector');
  assert.equal(selector.interrupt_exist_connections,false);
  assert.equal(after.outbounds.find((o:Config)=>o.tag==='us-regional').type,'urltest');
  const temp = mkdtempSync(path.join(os.tmpdir(), 'home-speed-validator-'));
  try {
    const file = path.join(temp,'runtime.json');
    writeFileSync(file,JSON.stringify(after));
    execFileSync('bash',[path.join(addon,'rootfs/usr/bin/validate-singbox-config.sh'),file,
      '23128','world-auto','us-regional','true','3127','us-regional','true','3128','de-regional',
      'true','3126','fi-regional','true','3130','direct','true','3125','world-auto','true'],
      {env:{...process.env,SING_BOX_BIN:'/bin/true'},timeout:10000});
  } finally {rmSync(temp,{recursive:true,force:true});}
});

test('home speed worker probes exact leaves and confirms the shared planner effect',()=>{
  const base = fixture();
  base.outbounds.find((o:Config)=>o.tag==='world-auto').outbounds=['de-one'];
  const config = render(base,true,'127.0.0.1:9095',true);
  const temp = mkdtempSync(path.join(os.tmpdir(), 'home-speed-'));
  try {
    const configPath = path.join(temp,'runtime.json');
    writeFileSync(configPath,JSON.stringify(config));
    const ports = ['us-one','us-two'].map(leaf=>{
      const rule = config.route.rules.find((r:Config)=>r.outbound===leaf&&r.inbound?.[0]?.startsWith('openai-us-probe-'));
      return config.inbounds.find((i:Config)=>i.tag===rule.inbound[0]).listen_port;
    });
    const output = execFileSync('bash',['-ec',String.raw`
      fixture_curl() {
        local route="${'${*: -1}'}"
        case "$route" in
          */proxies)
            jq -cn --arg now "$(cat "$state_dir/active")" '{proxies:{"home-speed-us-regional":{type:"Selector",all:["us-one","us-two"],now:$now}}}'
            ;;
          */proxies/home-speed-us-regional)
            if [[ " $* " == *' -X PUT '* ]]; then
              [[ " $* " == *'{"name":"us-two"}'* ]] || return 1
              printf 'us-two' >"$state_dir/active"
            else
              jq -cn --arg now "$(cat "$state_dir/active")" '{now:$now}'
            fi
            ;;
          */generate_204)
            if [[ " $* " == *"127.0.0.1:$OLD_PORT "* ]]; then printf '204 0.050'
            elif [[ " $* " == *"127.0.0.1:$NEW_PORT "* ]]; then printf '204 0.400'
            else return 1; fi
            ;;
          *'bytes=1048576')
            if [[ " $* " == *"127.0.0.1:$OLD_PORT "* ]]; then printf '200 0.050 14.001 92106'; return 28
            elif [[ " $* " == *"127.0.0.1:$NEW_PORT "* ]]; then printf '200 0.400 0.900 1048576'
            else return 1; fi
            ;;
          *) return 1 ;;
        esac
      }
      date() { printf '%s\n' "$fixture_clock"; }
      source "$1"
      printf 'us-one' >"$state_dir/active"
      fixture_clock=1
      round speed
      [[ "$(cat "$state_dir/active")" == us-one ]]
      fixture_clock=2
      round speed
      [[ "$(cat "$state_dir/active")" == us-two ]]
    `,'test',path.join(addon,'rootfs/usr/bin/home-speed-health.sh')],{
      env:{...process.env,CURL_BIN:'fixture_curl',BEZ_PLAN_BIN:plannerBinary(),BEZ_PLAN_ADAPTER:path.resolve('deploy/shared/bez-plan-adapter.sh'),
        HOME_SPEED_RUNTIME:configPath,HOME_SPEED_STATE_DIR:temp,OLD_PORT:String(ports[0]),NEW_PORT:String(ports[1])},
      encoding:'utf8',timeout:15000
    });
    assert.match(output,/home-speed-us-regional changed .*readback confirmed/);
  } finally {rmSync(temp,{recursive:true,force:true});}
});

test('OpenAI LAN DNS enters the managed AI proxy edge',()=>{
  const rules=compileDnsRoutingRules(DEFAULT_SMART_DNS_POLICY.rules,'internalDns');
  const rule=rules.find(r=>r.match==='suffix'&&r.text==='chatgpt.com');
  assert.deepEqual(rule?.through,['vusa']);
  assert.equal(checkSmartDnsRoute('ws.chatgpt.com',DEFAULT_SMART_DNS_POLICY).localRoute,'proxy');
});
test('legacy direct overrides do not bypass health-based LAN proxy selection',()=>{
  const policy=normalizeSmartDnsPolicy({rules:[{id:'old',text:'api.openai.com',match:'exact',through:['direct'],conditions:['internalDns','externalDns']}]});
  assert.equal(checkSmartDnsRoute('api.openai.com',policy).localRoute,'proxy');
  assert.equal(checkSmartDnsRoute('api.openai.com',policy).publicRoute,'direct');
});
test('OpenAI-specific rule precedes world and country LAN catch-alls',()=>{
  const c=render();
  for(const inbound of ['transparent-edge-http','lan-world-http','lan-fi-http','lan-de-http','lan-us-http','lan-ru-http']) {
    assert.equal(route(c,inbound,'chatgpt.com'),'openai-codex-route',inbound);
    assert.equal(route(c,inbound,'gemini.google.com'),'openai-us-route',inbound);
    assert.equal(route(c,inbound,'generativelanguage.googleapis.com'),'openai-us-route',inbound);
    assert.equal(route(c,inbound,'ws.chatgpt.com'),'openai-codex-route',inbound);
    assert.equal(route(c,inbound,'files.oaiusercontent.com'),'openai-us-route',inbound);
  }
  const group=c.outbounds.find((x:Config)=>x.tag==='openai-us-route');
  assert.equal(group?.type,'selector');
  assert.deepEqual(group?.outbounds,['openai-us-blocked','us-one','us-two','fi-one','de-one']);
});
test('other LAN and WAN traffic keeps existing regional/direct behavior',()=>{
  const c=render();
  assert.equal(route(c,'lan-world-http','example.org'),'world-auto');
  assert.equal(route(c,'lan-fi-http','example.org'),'fi-regional');
  assert.equal(route(c,'lan-ru-http','printer.lan'),'direct');
  assert.equal(route(c,'wan-fi-http','chatgpt.com'),'fi-regional');
  assert.equal(route(c,'wan-world-http','chatgpt.com'),'world-auto');
  assert.equal(route(c,'lan-fi-http','notchatgpt.com'),'fi-regional');
});
test('absent US region still permits configured healthy FI/DE candidates',()=>{
  const c=fixture(); c.outbounds=c.outbounds.filter((x:Config)=>!x.tag.startsWith('us-'));
  c.outbounds.find((x:Config)=>x.tag==='world-auto').outbounds=['fi-one','de-one'];
  const output=render(c);
  assert.equal(route(output,'transparent-edge-http','chatgpt.com'),'openai-codex-route');
  assert.deepEqual(output.outbounds.find((x:Config)=>x.tag==='openai-us-route').outbounds,
    ['openai-us-blocked','fi-one','de-one']);
  assert.equal(route(output,'lan-fi-http','example.org'),'fi-regional');
});
test('OpenAI routing is independent from optional generic AI selector',()=>{
  const c=render(fixture(),false);
  assert.equal(route(c,'lan-world-http','chatgpt.com'),'openai-codex-route');
  assert.equal(c.outbounds.some((x:Config)=>x.tag==='ai-route'),false);
});

test('US group is blocked at startup, and health inbounds are private and bypass that block',()=>{
  const c=render();
  const group=c.outbounds.find((x:Config)=>x.tag==='openai-us-route');
  const codex=c.outbounds.find((x:Config)=>x.tag==='openai-codex-route');
  assert.equal(codex.default,'openai-us-route');
  assert.deepEqual(codex.outbounds,['openai-us-route',...group.outbounds.slice(1)]);
  assert.equal(codex.interrupt_exist_connections,false);
  assert.equal(group.default,'openai-us-blocked');
  assert.equal(group.interrupt_exist_connections,false);
  assert.equal(route(c,'openai-us-block-in','chatgpt.com'),'reject');
  for(const inbound of c.inbounds.filter((x:Config)=>x.tag.startsWith('openai-us-'))) {
    assert.equal(inbound.listen,'127.0.0.1');
    assert.ok(inbound.listen_port>18100);
  }
  assert.equal(route(c,'openai-us-probe-0','chatgpt.com'),'us-one');
  assert.equal(route(c,'openai-us-probe-1','chatgpt.com'),'us-two');
});
test('direct, dangling and cyclic members cannot enter the tunnel fallback pool',()=>{
  for(const members of [['us-one','fi-one'],['direct'],['us-missing'],['us-regional']]) {
    const source=fixture();
    source.outbounds.find((x:Config)=>x.tag==='us-regional').outbounds=members;
    const c=render(source);
    assert.equal(route(c,'lan-world-http','chatgpt.com'),'openai-codex-route');
    const selected=c.outbounds.find((x:Config)=>x.tag==='openai-us-route').outbounds;
    assert.ok(selected.includes('fi-one'));
    for(const forbidden of ['direct','us-missing','us-regional'])assert.ok(!selected.includes(forbidden));
  }
});
test('rendering twice is idempotent and does not duplicate private listeners',()=>{
  const one=render(),two=render(one);
  assert.deepEqual(two,one);
  assert.equal(new Set(two.inbounds.map((x:Config)=>x.tag)).size,two.inbounds.length);
});
test('17 tunnel probes skip the actual Clash port and preserve the previous 14 listeners',()=>{
  function many(count:number):Config {
    const c=fixture();
    const leaves=Array.from({length:count},(_,i)=>({
      type:'vless',tag:'tunnel-'+i,server:'tunnel.invalid',server_port:443,
    }));
    c.outbounds=c.outbounds.filter((o:Config)=>o.type!=='vless');
    c.outbounds.push(...leaves);
    for(const tag of ['us-regional','fi-regional','de-regional','world-auto']) {
      c.outbounds.find((o:Config)=>o.tag===tag).outbounds=leaves.map(o=>o.tag);
    }
    return c;
  }
  const api='127.0.0.1:19095';
  const before=render(many(14),true,api), after=render(many(17),true,api);
  const probes=(c:Config)=>c.inbounds.filter((i:Config)=>i.tag.startsWith('openai-us-probe-'));
  assert.deepEqual(probes(after).slice(0,14),probes(before));
  assert.deepEqual(probes(after).map((i:Config)=>i.listen_port),
    [...Array.from({length:14},(_,i)=>19081+i),19096,19097,19098]);
  assert.equal(after.experimental.clash_api.external_controller,api);
  assert.ok(!after.inbounds.some((i:Config)=>i.listen_port===19095));
  assert.equal(new Set(after.inbounds.map((i:Config)=>i.listen_port)).size,after.inbounds.length);
  assert.deepEqual(render(after,true,api),after);
});
test('private probe allocator skips occupied inbound ports without changing their owners',()=>{
  const source=fixture();
  const existing={type:'http',tag:'other-private-health',listen:'127.0.0.1',listen_port:19082};
  source.inbounds.push(existing,{type:'http',tag:'occupied-block-port',listen:'127.0.0.1',listen_port:19080});
  const output=render(source);
  assert.deepEqual(output.inbounds.find((i:Config)=>i.tag===existing.tag),existing);
  assert.equal(output.inbounds.find((i:Config)=>i.tag==='openai-us-block-in').listen_port,19081);
  assert.equal(output.outbounds.find((o:Config)=>o.tag==='openai-us-blocked').server_port,19081);
  assert.deepEqual(output.inbounds.filter((i:Config)=>i.tag.startsWith('openai-us-probe-')).map((i:Config)=>i.listen_port),
    [19083,19084,19085,19086]);
  assert.deepEqual(render(output),output);
});
test('LAN-only policy keeps public/VPN and local names unchanged and survives normalization',()=>{
  const p=normalizeSmartDnsPolicy(DEFAULT_SMART_DNS_POLICY);
  const again=normalizeSmartDnsPolicy(p);
  assert.deepEqual(again.rules,p.rules);
  for(const host of ['api.openai.com','ws.chatgpt.com','files.oaiusercontent.com','setup.workos.com']) {
    const r=checkSmartDnsRoute(host,p);
    assert.equal(r.localRoute,'proxy');
    assert.equal(r.publicRoute,checkSmartDnsRoute(host,DEFAULT_SMART_DNS_POLICY).publicRoute);
  }
  assert.equal(checkSmartDnsRoute('printer.lan',p).localRoute,'direct');
  assert.equal(checkSmartDnsRoute('nas.local',p).localRoute,'direct');
  assert.equal(checkSmartDnsRoute('chatgpt.com.attacker.invalid',p).localRoute,'direct');
});

const mockCurl = [
  '#!/usr/bin/env node',
  'const fs=require("node:fs"); const args=process.argv.slice(2); const url=args.at(-1);',
  'const file=process.env.OPENAI_MOCK; const cfg=JSON.parse(fs.readFileSync(file,"utf8"));',
  'const events=cfg.events||[]; events.push({url,args}); cfg.events=events;',
  'function save(){fs.writeFileSync(file,JSON.stringify(cfg));}',
  'if(url.endsWith("/proxies/ai-route")){save();console.log(JSON.stringify({now:"fi-regional"}));process.exit(0);}',
  'if(url.endsWith("/proxies/openai-us-route")){',
  ' if(args.includes("PUT")){if(cfg.refusePut){save();process.exit(22);} const body=JSON.parse(args[args.indexOf("-d")+1]); if(!cfg.allowed.includes(body.name)){save();process.exit(22);} if(!cfg.ignorePut)cfg.now=body.name; save();process.exit(0);}',
  ' save();console.log(JSON.stringify({now:cfg.now}));process.exit(0);}',
  'const proxy=args[args.indexOf("-x")+1];const port=proxy.split(":").at(-1);const lane=cfg.lanes[port];save();',
  'if(!lane||lane.timeout)process.exit(28);',
  'if(url==="https://www.cloudflare.com/cdn-cgi/trace"){if(lane.geoError)process.exit(22);console.log("loc="+lane.country);process.exit(0);}',
  'if(url!=="https://chatgpt.com/robots.txt")process.exit(4);',
  'console.log(String(lane.status)+" "+String(lane.time));',
].join('\n');
function runHealth(lanes:Config, now='openai-us-blocked', options:Config={}):Config {
  const temp=mkdtempSync(path.join(os.tmpdir(),'openai-health-'));
  try {
    const config=render(options.source || fixture());
    writeFileSync(path.join(temp,'runtime.json'),JSON.stringify(config));
    writeFileSync(path.join(temp,'mock.json'),JSON.stringify({now,lanes,...options,allowed:config.outbounds.find((x:Config)=>x.tag==='openai-us-route').outbounds}));
    writeFileSync(path.join(temp,'curl'),mockCurl,{mode:0o700});
    if(options.healthSeed)writeFileSync(path.join(temp,'health.json'),JSON.stringify(options.healthSeed));
    const stdout=execFileSync('bash',[path.resolve(addon,'rootfs/usr/bin/route-health.sh')],{
      cwd:process.cwd(),timeout:15000,encoding:'utf8',env:{...process.env,
        BEZ_PLAN_BIN:plannerBinary(),BEZ_PLAN_ADAPTER:path.resolve('deploy/shared/bez-plan-adapter.sh'),
        ROUTE_HEALTH_PROBE_JOBS:'1',CURL_BIN:path.join(temp,'curl'),OPENAI_MOCK:path.join(temp,'mock.json'),
        ROUTE_HEALTH_ONCE:'true',ROUTE_HEALTH_AI_ENABLED:'false',ROUTE_HEALTH_TELEGRAM_ENABLED:'false',
        ROUTE_HEALTH_STATE:path.join(temp,'generic.json'),
        ROUTE_HEALTH_OPENAI_CONFIG:path.join(temp,'runtime.json'),
        ROUTE_HEALTH_OPENAI_STATE:path.join(temp,'health.json'),
        OPTIONS_PATH:path.join(temp,'no-options.json'),
      }});
    return {api:JSON.parse(readFileSync(path.join(temp,'mock.json'),'utf8')),
      health:JSON.parse(readFileSync(path.join(temp,'health.json'),'utf8')),stdout};
  } finally {rmSync(temp,{recursive:true,force:true});}
}
const healthy=(time=0.2)=>({country:'US',status:200,time});
test('existing health worker selects the fastest actual US/OpenAI healthy exit',()=>{
  const r=runHealth({'19081':healthy(0.8),'19082':healthy(0.1)});
  assert.equal(r.api.now,'us-two');
  assert.equal(r.health.chosen,'us-two');
  assert.equal(r.health.available,true);
  assert.equal(r.health.selection_verified,true);
  assert.equal(r.health.country,'US');
  assert.equal(r.api.events.filter((e:Config)=>e.args.includes('-x')&&e.url==='https://chatgpt.com/robots.txt').length,5);
  assert.ok(r.api.events.every((e:Config)=>!JSON.stringify(e).includes(':3126')));
});
test('selects a faster Finnish exit even under a US-looking tag',()=>{
  const r=runHealth({'19081':{country:'FI',status:200,time:0.01},'19082':healthy(0.5)});
  assert.equal(r.api.now,'us-one');
  assert.equal(r.health.lanes['us-one'].ok_streak,1);
  assert.equal(r.health.lanes['us-one'].country,'FI');
});
test('confirmed rejection across all routes closes the selector',()=>{
  const r=runHealth({'19081':{country:'US',status:403,time:0.01},'19082':{country:'US',status:403,time:0.02}},'us-one');
  assert.equal(r.api.now,'openai-us-blocked');
  assert.equal(r.health.available,false);
  assert.equal(r.health.selection_verified,true);
  assert.match(r.stdout,/available=False/);
});
test('timeouts and unsuccessful OpenAI probes cannot fabricate a healthy proxy exit',()=>{
  const r=runHealth({'19081':{timeout:true},'19082':{country:'unknown',status:503,time:0.01}});
  assert.equal(r.api.now,'openai-us-blocked');
  assert.equal(r.health.available,false);
  assert.equal(r.api.events.some((e:Config)=>e.args.includes('PUT')),false);
});
test('failed selector update is not reported as a verified selection',()=>{
  const r=runHealth({'19081':healthy(),'19082':healthy(0.4)},'openai-us-blocked',{refusePut:true});
  assert.equal(r.api.now,'openai-us-blocked');
  assert.equal(r.health.selection_verified,false);
  assert.notEqual(r.health.chosen,'us-one');
});
test('accepted selector request without matching readback is not success',()=>{
  const r=runHealth({'19081':healthy(),'19082':healthy(0.4)},'openai-us-blocked',{ignorePut:true});
  assert.equal(r.api.now,'openai-us-blocked');
  assert.equal(r.health.selection_verified,false);
});

test('healthy current US exit does not flap for a five-percent latency improvement',()=>{
  const r=runHealth({'19081':healthy(0.2),'19082':healthy(0.19)},'us-one',{healthSeed:{
    chosen:'us-one',lanes:{'us-one':{ewma_ms:200,ok_streak:3,err_streak:0},'us-two':{ewma_ms:190,ok_streak:3,err_streak:0}}
  }});
  assert.equal(r.api.now,'us-one');
  assert.equal(r.health.chosen,'us-one');
  assert.equal(r.api.events.some((e:Config)=>e.args.includes('PUT')),false);
});
test('missing or malformed geography does not penalize a working fast tunnel',()=>{
  const r=runHealth({'19081':{country:'US=FI',status:200,time:0.01},'19082':healthy(0.8)});
  assert.equal(r.api.now,'us-one');
  assert.equal(r.health.country,'unknown');
});
test('a slower US exit keeps a faster Finnish route selected',()=>{
  const r=runHealth({'19081':healthy(1.2),'19082':{timeout:true},
    '19083':{country:'FI',status:200,time:0.02},'19084':{country:'DE',status:200,time:0.03}},'fi-one');
  assert.equal(r.api.now,'fi-one');
  assert.equal(r.health.country,'FI');
  assert.equal(r.health.preference,'kept-address');
  assert.equal(r.health.selection_verified,true);
});
test('unhealthy US falls back immediately to the fastest healthy non-US tunnel',()=>{
  const r=runHealth({'19081':{country:'US',status:403,time:0.01},'19082':{timeout:true},
    '19083':{country:'FI',status:200,time:0.15},'19084':{country:'DE',status:200,time:0.30}},'us-one');
  assert.equal(r.api.now,'fi-one');
  assert.equal(r.health.country,'FI');
  assert.equal(r.health.fallback,null);
  assert.equal(r.health.available,true);
});
test('Germany is used when both US and Finland fail',()=>{
  const r=runHealth({'19081':{timeout:true},'19082':{timeout:true},
    '19083':{country:'FI',timeout:true},'19084':{country:'DE',status:200,time:0.35}},'fi-one');
  assert.equal(r.api.now,'de-one');
  assert.equal(r.health.country,'DE');
  assert.equal(r.health.fallback,null);
});
test('US recovery preserves a working faster Finnish route and its history',()=>{
  const r=runHealth({'19081':healthy(1.5),'19082':{timeout:true},
    '19083':{country:'FI',status:200,time:0.05},'19084':{timeout:true}},'fi-one',{healthSeed:{
      chosen:'fi-one',country:'FI',fallback:true,lanes:{
        'us-one':{ewma_ms:30000,ok_streak:0,err_streak:2,country:'US'},
        'fi-one':{ewma_ms:50,ok_streak:4,err_streak:0,country:'FI'},
      }}});
  assert.equal(r.api.now,'fi-one');
  assert.equal(r.health.country,'FI');
  assert.equal(r.health.fallback,null);
  assert.equal(r.health.lanes['fi-one'].ok_streak,5);
});
test('one faster measurement waits for the next independent round',()=>{
  const r=runHealth({'19081':healthy(0.9),'19082':{timeout:true},
    '19083':{country:'FI',status:200,time:0.02},'19084':{country:'DE',status:200,time:0.01}},'us-one');
  assert.equal(r.api.now,'us-one');
  assert.equal(r.api.events.some((e:Config)=>e.args.includes('PUT')),false);
});
test('any existing world tunnel may be a fallback, not just FI or DE',()=>{
  const source=fixture();
  source.outbounds.push({type:'vless',tag:'sg-one',server:'sg.invalid',server_port:443});
  source.outbounds.find((x:Config)=>x.tag==='world-auto').outbounds.push('sg-one');
  const r=runHealth({'19081':{timeout:true},'19082':{timeout:true},'19083':{timeout:true},'19084':{timeout:true},
    '19085':{country:'SG',status:200,time:0.4}},'openai-us-blocked',{source});
  assert.equal(r.api.now,'sg-one');
  assert.equal(r.health.country,'SG');
  assert.equal(r.health.fallback,null);
});
test('geographic labels do not overrule measured performance',()=>{
  const r=runHealth({'19081':{country:'DE',status:200,time:0.01},'19082':{timeout:true},
    '19083':{country:'US',status:200,time:0.5},'19084':{timeout:true}});
  assert.equal(r.api.now,'us-one');
  assert.equal(r.health.country,'DE');
  assert.equal(r.health.fallback,null);
});
test('missing country evidence may use a healthy tunnel as fallback but cannot claim US',()=>{
  const r=runHealth({'19081':{geoError:true,status:200,time:0.2},'19082':{timeout:true},
    '19083':{timeout:true},'19084':{timeout:true}});
  assert.equal(r.api.now,'us-one');
  assert.equal(r.health.country,'unknown');
  assert.equal(r.health.fallback,null);
});
test('provider-wide capacity preserves the active route without confirming a new one',()=>{
  const r=runHealth({'19081':{country:'US',status:429,time:0.1},'19082':{status:503,time:0.1}},'us-one');
  assert.equal(r.api.now,'us-one');
  assert.equal(r.api.events.some((e:Config)=>e.args.includes('PUT')),false);
  assert.equal(r.health.available,false);
});
test('a hard local failure and provider capacity elsewhere retain the selector',()=>{
  const r=runHealth({'19081':{timeout:true},'19082':{status:429,time:0.1}},'us-one');
  assert.equal(r.api.now,'us-one');
  assert.equal(r.api.events.some((e:Config)=>e.args.includes('PUT')),false);
  assert.equal(r.health.available,false);
});
test('no tunnel candidates still rejects rather than treating direct as a VPN',()=>{
  const source=fixture();
  source.outbounds=source.outbounds.filter((x:Config)=>x.type==='direct');
  const c=render(source);
  assert.equal(route(c,'lan-world-http','chatgpt.com'),'reject');
  assert.equal(c.outbounds.some((x:Config)=>x.tag==='openai-us-route'),false);
});
