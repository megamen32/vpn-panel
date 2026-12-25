import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const dir = mkdtempSync(join(tmpdir(), "bezvpn-announce-"));
try {
  assert.equal(new Date().getTimezoneOffset(), 0, "oracle must run with TZ=UTC");
  const source = fileURLToPath(new URL("../../../../../config/infrastructure.example.json", import.meta.url));
  const path = join(dir, "infrastructure.json");
  const config = JSON.parse(readFileSync(source, "utf8"));
  const overrides = {Override:"Эмма 💡", empty:"", pattern:"[$&][$1][$$][$`][$'][{weekday}]"};
  writeFileSync(path, JSON.stringify({...config, announceNameOverrides:overrides}), {mode:0o600});
  process.env.VPN_PANEL_INFRA_CONFIG = path;
  const { GREETING_POOLS } = await import("../../../../../src/greetings.ts");
  const { personalizedAnnounce, announceHeader } = await import("../../../../../src/subscriptions.ts");

  const full = process.argv.includes("--full");
  const pools = structuredClone(GREETING_POOLS);
  if (!full) for (const k of Object.keys(pools)) {
    assert.ok(pools[k].length > 0);
    // Keep actual ordered source lines, while exercising non-addressed and replacement shapes explicitly.
    pools[k] = [pools[k][0], "no-name "+k, "до {name} середина {name} / {weekday} "+k];
    GREETING_POOLS[k] = pools[k];
  }
  // Existing general fallback is reachable if a time bucket is absent.
  if (!full) pools.evening = GREETING_POOLS.evening = [];

  const specs = [
    ["Override","not used", 2,7,[0.12,0.99999,0.3]],
    ["override","Тест по регистру",2,6,[0.12,0,0.3]],
    ["empty","Имя при пустой настройке",2,22,[0.12,0.9,0.3]],
    ["pattern","not used",3,12,[0.12,0.99999,0.3]],
    ["ordinary","День", 1,11,[0.2,0.399999,0.9]],
    ["ordinary","День", 1,11,[0.2,0.4,0.9]],
    ["ordinary","День", 5,17,[0.2,0.399999,0.9]],
    ["ordinary","День", 5,17,[0.2,0.4,0.9]],
    ["ordinary","День", 6,5,[0.2,0.599999,0.9]],
    ["ordinary","День", 0,20,[0.2,0.6,0.9]],
    ["oLeG","Имя", 3,21,[0.699999,0.9,0.4]],
    ["oLeG","Имя", 3,21,[0.7,0.119999,0.9]],
    ["ordinary","Имя", 2,7,[0.119999,0.9,0.4]],
  ];
  const cases = specs.map(([login,display,weekday,hour,draws]) => {
    const now = new Date(Date.UTC(2026,0,4+weekday,hour));
    assert.equal(now.getDay(), weekday);
    let used = 0;
    const random = Math.random;
    try {
      Math.random = () => { assert.ok(used < draws.length); return draws[used++]; };
      return {login,display,weekday,hour,draws,header:announceHeader(personalizedAnnounce(display,login,now)),unused:draws.length-used};
    } finally { Math.random = random; }
  });
  console.log(JSON.stringify({overrides, ...(!full && {pools}), cases}, null, 2));
} finally { rmSync(dir,{recursive:true,force:true}); }
