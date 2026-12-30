import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { access, readFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";

const protectedPolicy = path.resolve("deploy/smartdns/protected-policy.json");
const unifiedDeployment = path.resolve("scripts/deploy-smartdns-unified.sh");
const typeScriptPolicy = path.resolve("src/smart-dns-policy.ts");

test("deployment script consumes only canonical rules after generating its config", async () => {
  const script = await readFile(unifiedDeployment, "utf8");
  const generatedConfig = script.indexOf('> "$work_dir/config.json"');
  const canonicalProjection = script.indexOf(".rules = $policy[0].rules");

  assert.ok(generatedConfig >= 0, "deployment script must generate config.json");
  assert.ok(canonicalProjection >= 0, "deployment script must project canonical rules into config.json");
  assert.doesNotMatch(script, /sync-smartdns-protected-policy\.py/);
});

test("deployment script prints a restore and restart rollback command", async () => {
  const script = await readFile(unifiedDeployment, "utf8");

  assert.match(script, /Rollback command: sudo cp -a \/usr\/local\/bin\/smartdns\.bak_\$timestamp/);
  assert.match(script, /sudo systemctl daemon-reload && sudo systemctl restart smart-dns\.service/);
});

test("deployment script syncs runtime clients from the active VPN Panel listener", async () => {
  const script = await readFile(unifiedDeployment, "utf8");

  const unit = await readFile("deploy/bez-panel-server.service", "utf8");
  assert.match(unit, /^ExecStart=\S+\/bez-panel-server \S+ 30139 /m);
  assert.match(script, /\.sync\.url = "http:\/\/127\.0\.0\.1:30139\/api\/internal\/smart-dns\/clients"/);
  assert.doesNotMatch(script, /\.sync\.url = "http:\/\/127\.0\.0\.1:30129\/api\/internal\/smart-dns\/clients"/);
  assert.doesNotMatch(script, /\.sync\.url = "http:\/\/127\.0\.0\.1:3129\/api\/internal\/smart-dns\/clients"/);
});

test("deployment keeps whose rules the server follows", async () => {
  const script = await readFile(unifiedDeployment, "utf8");
  const steps = script.match(/\| \(\(\.sync\.url \/\/ ""\)[^]*?else \. end\n/)?.[0];
  assert.ok(steps, "deployment script must keep the author");
  const deployed = (url?: string) =>
    execFileSync("jq", ["-r", `. ${steps} | .sync.url`], { input: JSON.stringify({ sync: { url } }), encoding: "utf8" }).trim();
  const bare = "http://127.0.0.1:30139/api/internal/smart-dns/clients";
  assert.equal(deployed("http://127.0.0.1:1/clients?author=K7QM4TXD9R2H"), `${bare}?author=K7QM4TXD9R2H`);
  assert.equal(deployed("http://127.0.0.1:1/clients?a=1&author=K7QM4TXD9R2H"), `${bare}?author=K7QM4TXD9R2H`);
  assert.equal(deployed("http://127.0.0.1:1/clients"), bare);
  assert.equal(deployed(undefined), bare);
});

test("protected suffixes are declared in the shared machine-readable policy", async () => {
  const source = JSON.parse(await readFile(protectedPolicy, "utf8")) as { proxyOnlySuffixes: unknown };

  assert.deepEqual(source.proxyOnlySuffixes, ["ua", "hailuo.ai"]);
});

test("TypeScript normalization loads the shared protected policy", async () => {
  const typeScriptSource = await readFile(typeScriptPolicy, "utf8");

  assert.match(typeScriptSource, /deploy\/smartdns\/protected-policy\.json/);
});

test("the retired protected-policy helper stays retired", async () => {
  // The helper worked on legacy config fields that the Go gateway no longer
  // reads, so it could never change anything. The protected suffixes are
  // enforced in the policy layer, which is the only writer of the rules.
  await assert.rejects(() => access(path.resolve("scripts/sync-smartdns-protected-policy.py")));
});

test("the panel unit resolves Smart Edge state and deployment files from its release root", async () => {
  const unit = await readFile("deploy/bez-panel-server.service", "utf8");
  const service = unit.split("[Service]")[1].split(/\n\[/)[0];
  const root = service.match(/^EnvironmentFile=-([^\n]+)\/release\/version\.env$/m)?.[1];
  assert.ok(root && path.isAbsolute(root), "missing absolute release/version.env path");
  const cwd = service.match(/^WorkingDirectory=(.+)$/m)?.[1] ?? "/";

  for (const file of ["data/smart-edge-state.json", "data/smart-edge-targets.json"]) {
    assert.equal(path.resolve(cwd, file), path.join(root, file));
  }
  // Resolve deployed assets against the checkout, including in isolated CI archives.
  for (const file of ["scripts/smartedge-go/go.mod", "infra/smart-edge/smart-edge.service"]) {
    const relative = path.relative(root, path.resolve(cwd, file));
    assert.equal(relative, file);
    await access(relative);
  }
});
