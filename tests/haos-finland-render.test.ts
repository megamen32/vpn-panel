import assert from "node:assert/strict";
import { createPrivateKey, createPublicKey, randomBytes } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { chmod, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import test, { before } from "node:test";

process.env.VPN_PANEL_INFRA_CONFIG = path.resolve("config/infrastructure.example.json");
const target = process.env.CARGO_TARGET_DIR || path.resolve(".tmp/haos-target");
const renderer = process.env.HAOS_SMART_EDGE_TRANSPORT_RENDERER || path.join(target, "debug/bp-haos");
before(() => {
  if (!process.env.HAOS_SMART_EDGE_TRANSPORT_RENDERER) {
    execFileSync("cargo", ["build", "--locked", "--manifest-path", "rust/bez-panel-server/Cargo.toml",
      "--target-dir", target, "--bin", "bp-haos"]);
  }
});

test("HAOS transport renders every newly enabled lane and remains idempotent", async () => {
  await mkdir(".tmp", { recursive: true });
  const dir = await mkdtemp(path.resolve(".tmp/haos-lanes-"));
  try {
    const secure = path.join(dir, "secure.json");
    await writeFile(secure, JSON.stringify({ nodes: [], server_configs: {
      "regional-relays": { fi_connect_address: "198.51.100.10", fi_relay_uuid: "test-uuid", fi_public_key: "test-key", fi_short_id: "test-id" }
    } }));
    await chmod(secure, 0o600);
    const render = (input: object) => {
      const result = spawnSync(renderer, [], {
        input: JSON.stringify(input), encoding: "utf8",
        env: { ...process.env, DATABASE_URL: "", VPN_PANEL_SECURE_CONFIG: secure }
      });
      assert.equal(result.status, 0, result.stderr);
      return JSON.parse(result.stdout);
    };
    const base = { outbounds: [
      { type: "vless", tag: "de-cdn" },
      { type: "vless", tag: "de-httpupgrade" },
      { type: "urltest", tag: "de-regional", outbounds: ["de-cdn", "de-httpupgrade"] },
      { type: "vless", tag: "us-cdn" },
      { type: "vless", tag: "us-httpupgrade" },
      { type: "urltest", tag: "us-regional", outbounds: ["us-cdn", "us-httpupgrade"] },
    ], route: { final: "de-regional" } };
    const first = render(base);
    assert.deepEqual(first.outbounds.find((o: any) => o.tag === "direct"), { type: "direct", tag: "direct" });
    assert.equal(first.outbounds.find((o: any) => o.tag === "fi-helsinki").type, "vless");
    // The owner directive keeps world-auto on every available panel VPS:
    // the German lane, the Finnish lane and every US lane leaf together.
    const members = ["de-cdn", "de-httpupgrade", "fi-helsinki", "us-cdn", "us-httpupgrade"];
    assert.deepEqual(first.outbounds.find((o: any) => o.tag === "world-auto"), {
      type: "urltest",
      tag: "world-auto",
      outbounds: members,
      url: "https://www.gstatic.com/generate_204",
      interval: "30s",
    });
    assert.deepEqual(first.outbounds.find((o: any) => o.tag === "telegram-auto"), {
      type: "urltest",
      tag: "telegram-auto",
      outbounds: ["de-cdn", "de-httpupgrade", "fi-helsinki"],
      url: "https://t.me/s/telegram",
      interval: "30s",
    });
    assert.deepEqual(first.route.rules[0], {
      inbound: ["transparent-edge-http"],
      domain_suffix: ["telegram.org", "telegram.me", "t.me", "tdesktop.com", "telesco.pe", "telegra.ph"],
      outbound: "telegram-auto",
    });
    assert.equal(first.route.final, "world-auto");
    assert.deepEqual(first.outbounds[0], base.outbounds[0]);
    assert.deepEqual(render(first), first);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("HAOS transport adds the dedicated authenticated Telegram smart-US outbound without exposing private key", async () => {
  await mkdir(".tmp", { recursive: true });
  const dir = await mkdtemp(path.resolve(".tmp/haos-telegram-proxy5-"));
  try {
    const secure = path.join(dir, "secure.json");
    const privateBytes = randomBytes(32);
    const privateKey = privateBytes.toString("base64url");
    const pkcs8 = Buffer.concat([Buffer.from("302e020100300506032b656e04220420", "hex"), privateBytes]);
    const expectedPublic = createPublicKey(createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" }))
      .export({ format: "der", type: "spki" }).subarray(-32).toString("base64url");
    await writeFile(secure, JSON.stringify({ nodes: [], server_configs: {
      "regional-relays": {
        fi_connect_address: "198.51.100.10", fi_relay_uuid: "test-fi-uuid", fi_public_key: "test-fi-key", fi_short_id: "test-fi-short",
        private_key: privateKey, short_ids: ["test-short"], relay_uuid: "not-used", server_names: ["smart-us.runet.example.com"],
        telegram_proxy5_client: { id: "dedicated-uuid", email: "telegram-proxy5", flow: "xtls-rprx-vision" },
      }
    } }));
    await chmod(secure, 0o600);
    const result = spawnSync(renderer, [], {
      input: JSON.stringify({ outbounds: [
        { type: "vless", tag: "de-cdn", server: "de.example", server_port: 443, tls: { enabled: true, utls: { enabled: true } }, transport: { type: "ws" } },
        { type: "urltest", tag: "de-regional", outbounds: ["de-cdn"] },
        { type: "vless", tag: "us-cdn", server: "us.example", server_port: 443, uuid: "pool", tls: { enabled: true, utls: { enabled: true } }, transport: { type: "ws" } },
        { type: "urltest", tag: "us-regional", outbounds: ["us-cdn"] },
      ] }), encoding: "utf8", env: { ...process.env, DATABASE_URL: "", VPN_PANEL_SECURE_CONFIG: secure },
    });
    assert.equal(result.status, 0, result.stderr);
    const output = JSON.parse(result.stdout);
    const outbound = output.outbounds.find((item: any) => item.tag === "telegram-proxy5-panel");
    assert.equal(outbound.server, "10.77.0.11");
    assert.equal(outbound.server_port, 23447);
    assert.equal(outbound.uuid, "dedicated-uuid");
    assert.equal(outbound.tls.reality.public_key, expectedPublic);
    assert.equal(JSON.stringify(output).includes(privateKey), false);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("HAOS transport builds the Finland CDN lane once the front exists", async () => {
  await mkdir(".tmp", { recursive: true });
  const dir = await mkdtemp(path.resolve(".tmp/haos-fi-cdn-"));
  try {
    const secure = path.join(dir, "secure.json");
    await writeFile(secure, JSON.stringify({ nodes: [], server_configs: {
      "regional-relays": {
        fi_connect_address: "198.51.100.10", fi_relay_uuid: "test-uuid",
        fi_public_key: "test-key", fi_short_id: "test-id",
        fi_cdn_address: "fi-cdn.example.net", fi_cdn2_address: "fi-cdn2.example.net",
      }
    } }));
    await chmod(secure, 0o600);
    const render = (input: object) => {
      const result = spawnSync(renderer, [], {
        input: JSON.stringify(input), encoding: "utf8",
        env: { ...process.env, DATABASE_URL: "", VPN_PANEL_SECURE_CONFIG: secure }
      });
      assert.equal(result.status, 0, result.stderr);
      return JSON.parse(result.stdout);
    };
    const fiTags = ["fi-helsinki", "fi-cdn", "fi-cdn2", "fi-regional"];
    const base = { outbounds: [
      { type: "vless", tag: "de-cdn" },
      { type: "urltest", tag: "de-regional", outbounds: ["de-cdn"] },
      { type: "vless", tag: "us-cdn" },
      { type: "urltest", tag: "us-regional", outbounds: ["us-cdn"] },
      // Stale leaves from an earlier render must not survive into the runtime.
      ...fiTags.map((tag) => ({ type: "urltest", tag, outbounds: ["stale"] })),
    ], route: { final: "de-regional", rules: [
      { inbound: ["lan-fi-http", "wan-fi-http"], outbound: "fi-helsinki" },
      { inbound: ["lan-us-http"], outbound: "us-regional" },
    ] } };
    const first = render(base);
    const byTag = (tag: string) => first.outbounds.find((o: any) => o.tag === tag);
    assert.deepEqual(byTag("fi-cdn"), {
      type: "vless", tag: "fi-cdn", server: "fi-cdn.example.net", server_port: 443,
      connect_timeout: "10s", uuid: "test-uuid",
      tls: { enabled: true, server_name: "fi-vpn.example.com", utls: { enabled: true, fingerprint: "ios" } },
      transport: { type: "ws", path: "/cdn-ws", headers: { Host: "fi-cdn.example.net" } },
    });
    assert.equal(byTag("fi-cdn2").transport.path, "/cdn2-ws");
    assert.equal(byTag("fi-cdn2").connect_timeout, "10s");
    assert.deepEqual(byTag("fi-regional").outbounds, ["fi-helsinki", "fi-cdn", "fi-cdn2"]);
    assert.deepEqual(byTag("world-auto").outbounds, ["de-cdn", "fi-helsinki", "fi-cdn", "fi-cdn2", "us-cdn"]);
    // sing-box urltest groups cannot nest: every world-auto member must be a leaf.
    for (const member of byTag("world-auto").outbounds) {
        assert.equal(byTag(member).type, "vless", member);
    }
    assert.equal(byTag("world-auto").outbounds.includes("fi-regional"), false);
    assert.equal(byTag("telegram-auto").outbounds.includes("fi-regional"), false);
    assert.equal(byTag("telegram-auto").outbounds.includes("fi-helsinki"), true);
    assert.equal(first.route.rules.find((r: any) => r.outbound === "fi-helsinki"), undefined);
    assert.deepEqual(first.route.rules[1], { inbound: ["lan-fi-http", "wan-fi-http"], outbound: "fi-regional" });
    assert.equal(first.outbounds.filter((o: any) => fiTags.includes(o.tag)).length, 4);
    assert.deepEqual(render(first), first);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("HAOS adds the configured US Hysteria 2 leaf to OpenAI candidates without changing European traffic", async () => {
  await mkdir(".tmp", { recursive: true });
  const dir = await mkdtemp(path.resolve(".tmp/haos-us-hy2-"));
  try {
    const secure = path.join(dir, "secure.json");
    const settings = { nodes: [{
      id: "us-hysteria2", kind: "hysteria2", enabled: true,
      address: "198.51.100.20", port: 24443, query: { sni: "us.example.test" },
    }], server_configs: { "regional-relays": {
      fi_connect_address: "198.51.100.10", fi_relay_uuid: "test-fi-uuid",
      fi_public_key: "test-fi-key", fi_short_id: "test-fi-id",
      us_hysteria_auth: "test-private-us-auth",
    } } };
    const save = async () => { await writeFile(secure, JSON.stringify(settings)); await chmod(secure, 0o600); };
    const render = (input: object) => spawnSync(renderer, [], {
      input: JSON.stringify(input), encoding: "utf8",
      env: { ...process.env, DATABASE_URL: "", VPN_PANEL_SECURE_CONFIG: secure },
    });
    await save();
    const base = { outbounds: [
      { type: "vless", tag: "de-cdn" },
      { type: "urltest", tag: "de-regional", outbounds: ["de-cdn"] },
      { type: "vless", tag: "us-cdn", custom: "preserved" },
      { type: "urltest", tag: "us-regional", outbounds: ["us-cdn"], interval: "10s" },
    ], route: { rules: [{ inbound: ["lan-us-http"], outbound: "us-regional" }] } };
    const result = render(base);
    assert.equal(result.status, 0, result.stderr);
    const first = JSON.parse(result.stdout);
    const byTag = (tag: string) => first.outbounds.find((o: any) => o.tag === tag);
    assert.deepEqual(byTag("us-hysteria2"), {
      type: "hysteria2", tag: "us-hysteria2", server: "198.51.100.20",
      server_port: 24443, password: "test-private-us-auth",
      tls: { enabled: true, server_name: "us.example.test", alpn: ["h3"] },
    });
    assert.deepEqual(byTag("us-regional"), { ...base.outbounds[3], outbounds: ["us-cdn", "us-hysteria2"] });
    assert.deepEqual(byTag("us-cdn"), base.outbounds[2]);
    assert.deepEqual(byTag("de-regional"), base.outbounds[1]);
    assert.deepEqual(byTag("world-auto").outbounds, ["de-cdn", "fi-helsinki", "us-cdn", "us-hysteria2"]);
    assert.deepEqual(byTag("telegram-auto").outbounds, ["de-cdn", "fi-helsinki"]);
    const repeated = render(first);
    assert.equal(repeated.status, 0, repeated.stderr);
    assert.deepEqual(JSON.parse(repeated.stdout), first);

    settings.nodes[0].enabled = false;
    await save();
    const disabled = render(first);
    assert.equal(disabled.status, 0, disabled.stderr);
    const without = JSON.parse(disabled.stdout);
    assert.equal(without.outbounds.some((o: any) => o.tag === "us-hysteria2"), false);
    assert.deepEqual(without.outbounds.find((o: any) => o.tag === "us-regional").outbounds, ["us-cdn"]);

    settings.nodes[0].enabled = true;
    settings.server_configs["regional-relays"].us_hysteria_auth = "";
    await save();
    const unauthenticated = render(base);
    assert.notEqual(unauthenticated.status, 0);
    assert.match(unauthenticated.stderr, /missing required US Hysteria 2 credential/);
    assert.equal(unauthenticated.stdout, "");
  } finally { await rm(dir, { recursive: true, force: true }); }
});
test("HAOS renders the canonical Cloudflare US front without bypassing the CDN", async () => {
  await mkdir(".tmp", { recursive: true });
  const dir = await mkdtemp(path.resolve(".tmp/haos-us-cf-"));
  try {
    const secure = path.join(dir, "secure.json");
    const settings = { nodes: [{
      id: "us-cloudflare", kind: "vless-ws", enabled: true,
      address: "cdn.example.test", port: 443,
      query: { security: "tls", type: "ws", path: "/cdn-ws", host: "cdn.example.test", sni: "cdn.example.test", fp: "chrome", alpn: "http/1.1" },
    }], server_configs: { "regional-relays": {
      fi_connect_address: "198.51.100.10", fi_relay_uuid: "test-fi-uuid",
      fi_public_key: "test-fi-key", fi_short_id: "test-fi-id",
    } } };
    const save = async () => { await writeFile(secure, JSON.stringify(settings)); await chmod(secure, 0o600); };
    const render = (input: object) => spawnSync(renderer, [], {
      input: JSON.stringify(input), encoding: "utf8",
      env: { ...process.env, DATABASE_URL: "", VPN_PANEL_SECURE_CONFIG: secure },
    });
    await save();
    const base = { outbounds: [
      { type: "vless", tag: "de-cdn" },
      { type: "urltest", tag: "de-regional", outbounds: ["de-cdn"] },
      { type: "vless", tag: "us-cdn", server: "198.51.100.20", uuid: "test-existing-machine-uuid" },
      { type: "urltest", tag: "us-regional", outbounds: ["us-cdn"] },
    ] };
    const result = render(base);
    assert.equal(result.status, 0, result.stderr);
    const first = JSON.parse(result.stdout);
    const byTag = (tag: string) => first.outbounds.find((o: any) => o.tag === tag);
    assert.deepEqual(byTag("us-cloudflare"), {
      type: "vless", tag: "us-cloudflare", server: "cdn.example.test", server_port: 443,
      uuid: "test-existing-machine-uuid",
      tls: { enabled: true, server_name: "cdn.example.test", utls: { enabled: true, fingerprint: "chrome" }, alpn: ["http/1.1"] },
      transport: { type: "ws", path: "/cdn-ws", headers: { Host: "cdn.example.test" } },
    });
    assert.deepEqual(byTag("us-regional").outbounds, ["us-cdn", "us-cloudflare"]);
    assert.deepEqual(byTag("us-cdn"), base.outbounds[2]);
    assert.deepEqual(byTag("world-auto").outbounds, ["de-cdn", "fi-helsinki", "us-cdn", "us-cloudflare"]);
    const repeated = render(first);
    assert.equal(repeated.status, 0, repeated.stderr);
    assert.deepEqual(JSON.parse(repeated.stdout), first);
    settings.nodes[0].enabled = false;
    await save();
    const disabled = render(first);
    assert.equal(disabled.status, 0, disabled.stderr);
    const without = JSON.parse(disabled.stdout);
    assert.equal(without.outbounds.some((o: any) => o.tag === "us-cloudflare"), false);
    assert.deepEqual(without.outbounds.find((o: any) => o.tag === "us-regional").outbounds, ["us-cdn"]);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("re-render keeps installed regional AUTO leaves and does not grow Telegram candidates", async () => {
  await mkdir(".tmp", { recursive: true });
  const dir = await mkdtemp(path.resolve(".tmp/haos-regional-auto-"));
  try {
    const secure = path.join(dir, "secure.json");
    await writeFile(secure, JSON.stringify({ nodes: [], server_configs: { "regional-relays": {
      fi_connect_address: "198.51.100.10", fi_relay_uuid: "test-fi-uuid",
      fi_public_key: "test-fi-key", fi_short_id: "test-fi-id",
    } } }), { mode: 0o600 });
    const leaves = [["de", 23444], ["us", 23446], ["fi", 23448]].map(([region, port]) => ({
      type: "vless", tag: region + "-panel-auto", server: "10.77.0.11", server_port: port,
      uuid: "725f1bd0-f105-4a49-84de-c0d189af9149", flow: "xtls-rprx-vision",
      tls: { enabled: true, server_name: region + ".example.test",
        utls: { enabled: true, fingerprint: "chrome" },
        reality: { enabled: true, public_key: Buffer.alloc(32, 1).toString("base64url"), short_id: "aabb" } },
    }));
    const input = { outbounds: [
      { type: "vless", tag: "de-cdn", uuid: "original-de" },
      { type: "vless", tag: "us-cdn", uuid: "original-us" },
      { type: "urltest", tag: "de-regional", outbounds: ["de-cdn", "de-panel-auto"] },
      { type: "urltest", tag: "us-regional", outbounds: ["us-cdn", "us-panel-auto"] },
      ...leaves,
    ], route: { rules: [
      { inbound: ["lan-ru-http"], outbound: "direct" },
      { inbound: ["lan-fi-http"], outbound: "fi-helsinki" },
    ] } };
    const render = (source: object) => {
      const result = spawnSync(renderer, [], {
        input: JSON.stringify(source), encoding: "utf8",
        env: { ...process.env, DATABASE_URL: "", VPN_PANEL_SECURE_CONFIG: secure },
      });
      assert.equal(result.status, 0, result.stderr);
      return JSON.parse(result.stdout);
    };
    const first = render(input);
    const byTag = (tag: string) => first.outbounds.find((outbound: any) => outbound.tag === tag);
    assert.deepEqual(byTag("telegram-auto").outbounds, ["de-cdn", "fi-helsinki"]);
    assert.deepEqual(byTag("world-auto").outbounds, ["de-cdn", "fi-helsinki", "us-cdn", "de-panel-auto", "us-panel-auto", "fi-panel-auto"]);
    assert.deepEqual(byTag("fi-regional").outbounds, ["fi-helsinki", "fi-panel-auto"]);
    assert.deepEqual(first.route.rules.find((rule: any) => rule.inbound?.includes("lan-ru-http")), input.route.rules[0]);
    assert.deepEqual(first.route.rules.find((rule: any) => rule.inbound?.includes("lan-fi-http")),
      { inbound: ["lan-fi-http"], outbound: "fi-regional" });
    assert.deepEqual(render(first), first);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("the explicit renderer reports parse failures without echoing protected input", async () => {
  const dir = await mkdtemp(path.join(".tmp", "haos-auto-cli-"));
  try {
    const source = path.join(dir, "private.json");
    await writeFile(source, "{private-secret-marker", { mode: 0o600 });
    const result = spawnSync(renderer, [], { input: "{}", encoding: "utf8",
      env: { ...process.env, DATABASE_URL: "", VPN_PANEL_SECURE_CONFIG: source } });
    assert.notEqual(result.status, 0);
    assert.equal(result.stdout, "");
    assert.match(result.stderr, /invalid secure config/);
    assert.equal(result.stderr.includes("private-secret-marker"), false);
  } finally { await rm(dir, { recursive: true, force: true }); }
});
