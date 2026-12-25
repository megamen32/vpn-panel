import { execFileSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { verifyPanelNativeValidatorPackage } from "./stage-panel-linux-validator.mjs";

const protectedPolicy = "deploy/smartdns/protected-policy.json";
const openAiPolicy = "deploy/haos/transparent-smart-edge-addon/rootfs/etc/transparent-smart-edge/openai-us-policy.json";

async function trustedAuthority(root, revision, relativePath) {
  const local = path.join(root, relativePath);
  const committed = execFileSync("git", ["show", revision + ":" + relativePath], {
    cwd: root, timeout: 5000, maxBuffer: 128 * 1024,
  });
  if (!(await readFile(local)).equals(committed)) {
    throw new Error("OpenWrt authority file differs from the verified checkout");
  }
  return local;
}

try {
  const [root, artifact, policy, output, extra] = process.argv.slice(2);
  if (!root || !artifact || !policy || !output || extra !== undefined ||
      !path.isAbsolute(artifact) || !path.isAbsolute(policy) || !path.isAbsolute(output)) {
    throw new Error("expected an absolute package, explicit saved policy and local output path");
  }
  if (process.platform !== "linux" || !process.getuid || process.getuid() === 0 || process.geteuid?.() === 0) {
    throw new Error("run the selected native OpenWrt package as an unprivileged user");
  }
  const revision = execFileSync("git", ["rev-parse", "HEAD"], {
    cwd: root, timeout: 5000, maxBuffer: 1024, encoding: "utf8",
  }).trim();
  const authorities = await Promise.all([protectedPolicy, openAiPolicy]
    .map(file => trustedAuthority(root, revision, file)));
  await verifyPanelNativeValidatorPackage({ root, artifact });
  const result = execFileSync(path.join(artifact, "bin", "bez-plan"), [
    "openwrt-dns-policy-file", "--policy", policy, "--protected-policy", authorities[0],
    "--openai-lan-policy", authorities[1], "--output", output,
  ], { cwd: root, env: {}, encoding: "utf8", timeout: 15_000, maxBuffer: 128 * 1024,
    stdio: ["ignore", "pipe", "pipe"] });
  process.stdout.write(result);
} catch (error) {
  console.error("native OpenWrt package: " + error.message);
  process.exitCode = 1;
}
