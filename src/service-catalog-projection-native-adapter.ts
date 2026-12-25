import { execFile } from "node:child_process";
import { isAbsolute } from "node:path";
import { z } from "zod";
import type { ServiceRoutingProjection } from "./service-catalog-activation.js";

const metadata = z.object({
  schemaVersion: z.literal(1),
  sourceCatalogRevision: z.string().min(1),
  activePublicDnsEdgeId: z.string().min(1),
});
const direct = z.object({ kind: z.literal("direct") }).strict();
const projectionResponse = metadata.extend({
  domains: z.array(z.object({
    serviceId: z.string().min(1),
    match: z.enum(["exact", "suffix"]),
    domain: z.string().min(1),
    lan: z.union([direct, z.object({
      kind: z.literal("proxy"), targetId: z.string().min(1), balancerTag: z.string().min(1),
    }).strict()]).optional(),
    external: z.union([direct, z.object({
      kind: z.literal("proxy"), targetId: z.string().min(1), profileId: z.enum(["public", "vusa"]),
    }).strict()]).optional(),
  }).strict()),
}).strict();

const lanRuleSchema = z.object({
  domainRule: z.string().startsWith("domain:"),
  balancerTag: z.string().min(1),
}).strict();
const lanProgramSchema = z.object({ projection: projectionResponse, lanRules: z.array(lanRuleSchema) }).strict();
export type ServiceCatalogLanRule = Readonly<z.infer<typeof lanRuleSchema>>;

function execute(binary: string, input: string, withLanRules = false): Promise<string> {
  const failed = () => new Error("native active service catalog projection failed");
  const env = process.platform === "win32" && process.env.SystemRoot
    ? { SystemRoot: process.env.SystemRoot }
    : {};
  return new Promise((resolve, reject) => {
    const child = execFile(binary, ["service-catalog-projection", "--json", ...(withLanRules ? ["--with-lan-rules"] : [])], {
      encoding: "utf8", shell: false, windowsHide: true, timeout: 3000,
      maxBuffer: 1024 * 1024, killSignal: "SIGKILL", env,
    }, (error, stdout) => {
      if (error) reject(failed());
      else resolve(stdout);
    });
    child.stdin?.once("error", () => {
      child.kill("SIGKILL");
      reject(failed());
    });
    child.stdin?.end(input, "utf8");
  });
}

function decodeJson(text: string): unknown {
  try { return JSON.parse(text) as unknown; }
  catch { throw new Error("invalid native active service catalog projection"); }
}

function ensureProjectionIdentity(input: string, output: ServiceRoutingProjection): void {
  const submitted = metadata.safeParse(decodeJson(input));
  if (!submitted.success || submitted.data.sourceCatalogRevision !== output.sourceCatalogRevision
    || submitted.data.activePublicDnsEdgeId !== output.activePublicDnsEdgeId) {
    throw new Error("invalid native active service catalog projection");
  }
}

function ensureBoundedInput(raw: string, plannerBinary: string): void {
  if (!isAbsolute(plannerBinary)) throw new Error("native active service catalog projection requires an absolute executable path");
  if (Buffer.byteLength(raw) > 256 * 1024) throw new Error("native active service catalog projection exceeds 256 KiB");
}

/** Bounded process/wire boundary. Semantic projection validation is in Rust. */
export async function validateNativeActiveProjection(raw: string, plannerBinary: string): Promise<ServiceRoutingProjection> {
  ensureBoundedInput(raw, plannerBinary);
  const parsed = projectionResponse.safeParse(decodeJson(await execute(plannerBinary, raw)));
  if (!parsed.success) throw new Error("invalid native active service catalog projection");
  ensureProjectionIdentity(raw, parsed.data);
  return parsed.data;
}

/** Lower the active LAN projection without handing the planner an Xray config. */
export async function planNativeActiveLanRules(raw: string, plannerBinary: string): Promise<z.infer<typeof lanProgramSchema>> {
  ensureBoundedInput(raw, plannerBinary);
  const parsed = lanProgramSchema.safeParse(decodeJson(await execute(plannerBinary, raw, true)));
  if (!parsed.success) throw new Error("invalid native active service catalog LAN rules");
  const { projection, lanRules } = parsed.data;
  ensureProjectionIdentity(raw, projection);
  const proxies = projection.domains.filter(({ lan }) => lan?.kind === "proxy");
  if (proxies.length !== lanRules.length || !proxies.every(({ domain, match, lan }, index) =>
    match === "suffix" && lan?.kind === "proxy" && lan.balancerTag === lanRules[index].balancerTag
      && `domain:${domain}` === lanRules[index].domainRule)) {
    throw new Error("invalid native active service catalog LAN rules");
  }
  return parsed.data;
}
