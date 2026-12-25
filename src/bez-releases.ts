import type { FastifyInstance, FastifyReply } from "fastify";
import { createReadStream } from "node:fs";
import { lstat, readFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { nativeRuntimePlatforms } from "./bez-native-runtime.js";

const largestList = 64 * 1024;

/** Where an interrupted download goes on from: `bytes=N-`, nothing else. */
export function continuedFrom(range: string | undefined, size: number): number | null {
  const start = Number(/^bytes=(\d{1,12})-$/.exec(range ?? "")?.[1] ?? NaN);
  return start > 0 && start < size ? start : null;
}

/**
 * Published versions of BezVPN, laid out by `bez-release-sign pack`. Anybody
 * may take them: they are signed, and the same files lie in the public release.
 */
export function registerReleaseRoutes(app: FastifyInstance, folder?: string) {
  const root = resolve(folder || process.env.BEZ_RELEASES_DIR || join(process.cwd(), "releases"));
  const plain = async (path: string) => {
    const stat = await lstat(path).catch(() => null);
    return stat?.isFile() ? stat.size : null;
  };
  const absent = (reply: FastifyReply) => reply.code(404).header("cache-control", "no-store").send({ error: "not published" });

  app.get("/install/bezvpn/:platform/:list", async (request, reply) => {
    const { platform, list } = request.params as { platform: string; list: string };
    if (!(nativeRuntimePlatforms as readonly string[]).includes(platform) || !["release.json", "release.sig"].includes(list)) return absent(reply);
    const path = join(root, platform, list);
    const size = await plain(path);
    if (size === null || size > largestList) return absent(reply);
    return reply.type(list.endsWith(".json") ? "application/json" : "text/plain")
      .header("cache-control", "no-store").header("x-content-type-options", "nosniff").send(await readFile(path));
  });

  app.get("/install/bezvpn/files/:sum", async (request, reply) => {
    const { sum } = request.params as { sum: string };
    if (!/^[0-9a-f]{64}$/.test(sum)) return absent(reply);
    const path = join(root, "files", sum);
    const size = await plain(path);
    if (size === null) return absent(reply);
    const start = continuedFrom(request.headers.range, size) ?? 0;
    if (start) reply.code(206).header("content-range", `bytes ${start}-${size - 1}/${size}`);
    return reply.type("application/octet-stream").header("content-length", size - start)
      .header("accept-ranges", "bytes").header("x-content-type-options", "nosniff")
      .header("cache-control", "public, max-age=31536000, immutable").send(createReadStream(path, { start }));
  });
}
