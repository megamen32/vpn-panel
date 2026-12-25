import { execFile } from "node:child_process";
import { isAbsolute } from "node:path";
import { z } from "zod";

import { buildServiceCatalogActivationPlan, type ServiceCatalogActivationPlan } from "./service-catalog-activation-plan.js";
import type { ServiceCatalogCompileEnvironment } from "./service-catalog-compiler.js";
import { validateServiceCatalog, validateServiceTargetCapabilities, type ServiceCatalog } from "./service-catalog.js";

const inputLimit = 256 * 1024;
const outputLimit = 2 * 1024 * 1024;
const timeoutMs = 3000;

const diagnostic = z.object({
  serviceId: z.string().min(1),
  scope: z.enum(["lan", "external"]),
  domain: z.string().min(1),
  code: z.enum([
    "multi-vps-selector-unavailable", "public-target-not-active", "external-only-pool-unavailable",
    "direct-fallback-unavailable", "lan-exact-proxy-unrepresentable",
  ]),
}).strict();

const response = z.object({
  activationPlan: z.object({
    schemaVersion: z.literal(1),
    draftRevision: z.string().min(1),
    activePublicDnsEdgeId: z.string().nullable(),
    status: z.enum(["ready", "blocked"]),
    routeCount: z.number().int().nonnegative(),
    diagnostics: z.array(diagnostic),
  }).strict(),
});

function requestBody(catalog: ServiceCatalog, environment: ServiceCatalogCompileEnvironment): string {
  return JSON.stringify({
    catalog: {
      schemaVersion: catalog.schemaVersion,
      updatedAt: catalog.updatedAt,
      services: catalog.services.map(({ id, enabled, domains, workIn, routeTo }) =>
        ({ id, enabled, domains, workIn, routeTo })),
    },
    environment: {
      activePublicDnsEdgeId: environment.activePublicDnsEdgeId,
      targets: environment.targets.map(({ id, publicDnsEdge, lanEgress, lanBalancerTag, dedicatedPublicDnsProfile }) =>
        ({ id, publicDnsEdge, lanEgress, lanBalancerTag, dedicatedPublicDnsProfile })),
    },
  });
}

function runPlanner(binary: string, input: string): Promise<string> {
  const failed = () => new Error("native service catalog planner failed");
  const env = process.platform === "win32" && process.env.SystemRoot
    ? { SystemRoot: process.env.SystemRoot }
    : {};
  return new Promise((resolve, reject) => {
    const child = execFile(binary, ["service-catalog-plan", "--json"], {
      encoding: "utf8", shell: false, windowsHide: true, timeout: timeoutMs, maxBuffer: outputLimit,
      env, killSignal: "SIGKILL",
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

function decodePlan(output: string, revision: string, activeEdge: string | null): ServiceCatalogActivationPlan {
  const invalid = () => new Error("invalid native service catalog activation plan");
  let value: unknown;
  try {
    value = JSON.parse(output) as unknown;
  } catch {
    throw invalid();
  }
  const parsed = response.safeParse(value);
  if (!parsed.success) throw invalid();
  const plan = parsed.data.activationPlan;
  if (plan.draftRevision !== revision || plan.activePublicDnsEdgeId !== activeEdge
    || (plan.status === "ready") !== (plan.diagnostics.length === 0)
    || (plan.status === "blocked" && plan.routeCount !== 0)) throw invalid();
  return plan;
}

/** Switch only when the caller provides a configured, absolute planner path.
 * Admission remains at the canonical TypeScript boundary and a configured
 * planner failure never falls back to the legacy implementation. */
export async function planServiceCatalogActivation(
  catalog: ServiceCatalog,
  environment: ServiceCatalogCompileEnvironment,
  plannerBinary?: string,
): Promise<ServiceCatalogActivationPlan> {
  if (plannerBinary === undefined) return buildServiceCatalogActivationPlan(catalog, environment);
  if (!isAbsolute(plannerBinary)) throw new Error("native service catalog planner requires an absolute executable path");
  const admitted = validateServiceCatalog(catalog);
  validateServiceTargetCapabilities(admitted, [...environment.targets]);
  const input = requestBody(admitted, environment);
  if (Buffer.byteLength(input) > inputLimit) throw new Error("native service catalog plan input exceeds 256 KiB");
  return decodePlan(await runPlanner(plannerBinary, input), admitted.updatedAt, environment.activePublicDnsEdgeId);
}
