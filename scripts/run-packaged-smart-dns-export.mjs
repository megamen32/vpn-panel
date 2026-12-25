import { execFileSync } from "node:child_process";
import { lstat, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { verifyPanelNativeValidatorPackage } from "./stage-panel-linux-validator.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
const protectedPolicy = "deploy/smartdns/protected-policy.json";
const openAiPolicy = "deploy/haos/transparent-smart-edge-addon/rootfs/etc/transparent-smart-edge/openai-us-policy.json";

function getGit(args) {
  return execFileSync("git", args, { cwd: root, timeout: 5000, maxBuffer: 128 * 1024 });
}

function exportArguments(input) {
  const valid = [];
  for (let cursor = 0; cursor < input.length; cursor++) {
    const argument = input[cursor];
    if (argument === "--revision") {
      valid.push(argument);
    } else if (argument === "--file" && input[cursor + 1]) {
      valid.push(argument, input[++cursor]);
    } else {
      throw new Error("expected only --file PATH and --revision");
    }
  }
  return valid;
}

async function ordinaryDirectory(dir) {
  return (await lstat(dir).catch(error => {
    if (error.code !== "ENOENT") throw error;
  }))?.isDirectory() === true;
}

async function requiredPackage() {
  const dist = path.join(root, "dist");
  const artifact = path.join(dist, "native-panel");
  for (const dir of [dist, artifact, path.join(artifact, "bin")]) {
    if (!await ordinaryDirectory(dir)) {
      throw new Error("verified native panel package is not provisioned in the checkout");
    }
  }
  return artifact;
}

async function checkedAuthority(relative, revision) {
  const local = path.join(root, relative);
  const info = await lstat(local);
  if (!info.isFile() || info.size === 0 || info.size > 128 * 1024
      || !(await readFile(local)).equals(getGit(["show", revision + ":" + relative]))) {
    throw new Error("Smart DNS authority file differs from the verified checkout");
  }
  return local;
}

try {
  const args = exportArguments(process.argv.slice(2));
  const artifact = await requiredPackage();
  const revision = getGit(["rev-parse", "HEAD"]).toString("utf8").trim();
  const [protectedPath, openAiPath] = await Promise.all([
    checkedAuthority(protectedPolicy, revision), checkedAuthority(openAiPolicy, revision),
  ]);
  await verifyPanelNativeValidatorPackage({ root, artifact });
  if (getGit(["rev-parse", "HEAD"]).toString("utf8").trim() !== revision) {
    throw new Error("panel checkout changed during export preflight");
  }
  const policy = process.env.VPN_PANEL_SMART_DNS_POLICY;
  const env = policy === undefined ? {} : { VPN_PANEL_SMART_DNS_POLICY: policy };
  const rendered = execFileSync(path.join(artifact, "bin", "bez-plan"), [
    "smart-dns-policy-export-file", "--protected-policy", protectedPath,
    "--openai-lan-policy", openAiPath, ...args,
  ], { env, encoding: "utf8", timeout: 15_000, maxBuffer: 16 * 1024 * 1024,
    stdio: ["ignore", "pipe", "pipe"] });
  process.stdout.write(rendered);
} catch (error) {
  console.error("native Smart DNS export: " + error.message);
  process.exitCode = 1;
}
