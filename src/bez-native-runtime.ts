import type { FastifyInstance, FastifyRequest } from "fastify";
import { createHash } from "node:crypto";
import { lstat, open, readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { z } from "zod";

export const nativeRuntimeArtifacts = ["bez", "bez-tray", "bez-native-xray", "bez-native-dns"] as const;
export function nativeRuntimeArtifactFilename(platform: string, name: typeof nativeRuntimeArtifacts[number]): string {
  return platform.startsWith("windows-") ? name + ".exe" : name;
}
export const nativeRuntimePlatforms = ["macos-arm64", "macos-x64", "windows-arm64", "windows-x64", "linux-arm64", "linux-x64"] as const;
const maxBinary = 128 * 1024 * 1024;
const artifact = z.object({ sha256: z.string().regex(/^[0-9a-f]{64}$/), bytes: z.number().int().positive().max(maxBinary) }).strict();
export const nativeRuntimeManifest = z.object({
  schema: z.literal("bez.runtime.v1"),
  sourceCommit: z.string().regex(/^[0-9a-f]{40}$/),
  version: z.string().regex(/^\d{1,10}\.\d{1,10}\.\d{1,10}$/),
  platform: z.enum(nativeRuntimePlatforms),
  artifacts: z.object({ bez: artifact, "bez-tray": artifact, "bez-native-xray": artifact, "bez-native-dns": artifact }).strict(),
}).strict();
export type NativeRuntimeManifest = z.infer<typeof nativeRuntimeManifest>;

async function regular(filename: string, limit: number) {
  const stat = await lstat(filename);
  if (!stat.isFile() || stat.size <= 0 || stat.size > limit) throw Error("invalid runtime artifact");
  return stat;
}
async function directory(filename: string) {
  const stat = await lstat(filename);
  if (!stat.isDirectory()) throw Error("invalid runtime directory");
}
async function readManifest(filename: string): Promise<NativeRuntimeManifest> {
  await regular(filename, 16_384);
  return nativeRuntimeManifest.parse(JSON.parse(await readFile(filename, "utf8")));
}

/** A complete immutable release, addressed by source commit, never a shell-only update. */
export function registerNativeRuntimeRoutes(app: FastifyInstance, deps: {
  authorize: (request: FastifyRequest) => Promise<boolean>;
  root?: string;
}) {
  const root = resolve(deps.root || process.env.BEZ_NATIVE_RUNTIMES_DIR || join(process.cwd(), "native-runtimes"));
  const verified = new Map<string, string>();
  // A Mac before 1.4.5 cannot install a version with other root programs by its
  // button: it gets 1.4.5 first. Since 1.4.5 a client says which version asks.
  // REMOVE_AFTER(2027-06-30), the same in rust/bez-panel-server/src/runtime.rs.
  async function pointer(platform: string, says: boolean) {
    if (says || !platform.startsWith("macos-")) return "current.json";
    return await lstat(join(root, platform, "bridge.json")).then(() => "bridge.json", () => "current.json");
  }
  async function load(platform: string, commit?: string, says = true) {
    await directory(root);
    const platformRoot = join(root, platform);
    await directory(platformRoot);
    const current = commit ? null : await readManifest(join(platformRoot, await pointer(platform, says)));
    const revision = commit || current!.sourceCommit;
    const release = join(platformRoot, revision);
    await directory(release);
    const manifest = await readManifest(join(release, "runtime-manifest.json"));
    if (manifest.platform !== platform || manifest.sourceCommit !== revision
        || current && JSON.stringify(current) !== JSON.stringify(manifest)) throw Error("release receipt mismatch");
    const facts = await Promise.all(nativeRuntimeArtifacts.map(async name => {
      const file = join(release, nativeRuntimeArtifactFilename(platform, name)), stat = await regular(file, maxBinary);
      return { file, name, stat, key: [stat.dev, stat.ino, stat.size, stat.mtimeMs, stat.ctimeMs].join(":") };
    }));
    const fingerprint = JSON.stringify(manifest) + facts.map(f => f.key).join("|");
    if (verified.get(release) !== fingerprint) {
      for (const {file, name, stat} of facts) {
        const expected = manifest.artifacts[name];
        if (stat.size !== expected.bytes) throw Error("runtime artifact size mismatch");
        const handle = await open(file, "r");
        try {
          const hash = createHash("sha256");
          for await (const chunk of handle.createReadStream({autoClose: false})) hash.update(chunk);
          if (hash.digest("hex") !== expected.sha256) throw Error("runtime artifact digest mismatch");
        } finally { await handle.close(); }
      }
      if (verified.size >= 32) verified.clear();
      verified.set(release, fingerprint);
    }
    return {manifest, release};
  }
  app.get("/install/bez/runtime/:platform/manifest.json", async (request, reply) => {
    reply.header("cache-control", "private, no-store").header("x-content-type-options", "nosniff");
    if (!await deps.authorize(request)) return reply.code(401).send({error: "unauthorized"});
    const input = z.object({platform: z.enum(nativeRuntimePlatforms)}).safeParse(request.params);
    if (!input.success) return reply.code(404).send({error: "unknown runtime platform"});
    try {
      const {manifest} = await load(input.data.platform, undefined, Object.hasOwn(request.query as object, "from"));
      return reply.send(manifest);
    } catch { return reply.code(503).send({error: "complete native runtime is not published"}); }
  });
  app.get("/install/bez/runtime/:platform/:commit/:artifact", async (request, reply) => {
    reply.header("cache-control", "private, no-store").header("x-content-type-options", "nosniff");
    if (!await deps.authorize(request)) return reply.code(401).send({error: "unauthorized"});
    const input = z.object({platform: z.enum(nativeRuntimePlatforms), commit: z.string().regex(/^[0-9a-f]{40}$/), artifact: z.enum(nativeRuntimeArtifacts)}).safeParse(request.params);
    if (!input.success) return reply.code(404).send({error: "unknown runtime artifact"});
    try {
      const {manifest, release} = await load(input.data.platform, input.data.commit);
      const filename = join(release, nativeRuntimeArtifactFilename(input.data.platform, input.data.artifact));
      // A bounded verified buffer closes the verification/read race and keeps a
      // request independent from any later current.json publication.
      const bytes = await readFile(filename);
      const expected = manifest.artifacts[input.data.artifact];
      if (bytes.length !== expected.bytes || createHash("sha256").update(bytes).digest("hex") !== expected.sha256) throw Error("changed artifact");
      return reply.type("application/octet-stream")
        .header("content-length", bytes.length)
        .header("x-bez-source-commit", manifest.sourceCommit)
        .header("x-content-sha256", expected.sha256)
        .send(bytes);
    } catch { return reply.code(503).send({error: "verified native artifact is unavailable"}); }
  });
}
