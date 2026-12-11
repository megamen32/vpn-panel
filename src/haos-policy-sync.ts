import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import { writeJsonAtomically } from "./atomic-json.js";
import { loadSmartDnsPolicy, smartDnsPolicyPath, smartDnsPolicyRevision, type SmartDnsPolicy } from "./smart-dns-policy.js";

const execFileAsync = promisify(execFile);
const REVISION = /^[a-f0-9]{64}$/;
export interface PolicyReceipt {
  revision: string;
  targets: Record<"haos" | "standby", {appliedPolicyRevision:string}>;
}
export interface HaosPolicySyncResult { ok:boolean; output:string; receipt?:PolicyReceipt; }
export interface HaosPolicyDeliveryStatus {
  desiredRevision: string;
  state: "pending" | "applying" | "applied" | "failed" | "disabled";
  requestedAt: string;
  updatedAt: string;
  appliedAt?: string;
  targets?: PolicyReceipt["targets"];
  error?: string;
}
export function parsePolicyReceipt(output: string, expected: string): PolicyReceipt {
  if (!REVISION.test(expected)) throw new Error("invalid expected policy revision");
  const line = output.split(/\r?\n/).filter(line => line.startsWith("POLICY_RECEIPT ")).at(-1);
  if (!line) throw new Error("deployment returned no verified policy receipt");
  const receipt = JSON.parse(line.slice("POLICY_RECEIPT ".length)) as PolicyReceipt;
  if (receipt.revision !== expected || !["haos", "standby"].every(name =>
    receipt.targets?.[name as "haos" | "standby"]?.appliedPolicyRevision === expected)) {
    throw new Error("HAOS and standby have not both acknowledged the requested policy revision");
  }
  return {revision:expected, targets:{haos:{appliedPolicyRevision:expected},standby:{appliedPolicyRevision:expected}}};
}
export async function applyHaosSmartDnsPolicy(revision?:string): Promise<HaosPolicySyncResult> {
  try {
    const expected = revision ?? smartDnsPolicyRevision(await loadSmartDnsPolicy());
    if (!REVISION.test(expected)) throw new Error("invalid expected policy revision");
    const {stdout} = await execFileAsync("bash",
      [process.env.VPN_PANEL_HAOS_POLICY_SCRIPT || path.resolve(process.cwd(),"scripts/deploy-haos-transparent-smart-edge.sh"), "--apply-policy"],
      {cwd:process.cwd(),timeout:120000,maxBuffer:1024*1024,
       env:{...process.env,VPN_PANEL_EXPECTED_POLICY_REVISION:expected}});
    const receipt = parsePolicyReceipt(stdout, expected);
    return {ok:true,output:"HAOS and standby acknowledged the requested policy revision",receipt};
  } catch (error) {
    // Do not publish shell output: it may contain private transport diagnostics.
    return {ok:false,output:error instanceof Error && !("stdout" in error)
      ? error.message : "Policy deployment failed; inspect the deployment log on the control plane."};
  }
}
interface DeliveryDependencies {
  loadRevision: () => Promise<string>;
  apply: (revision:string) => Promise<HaosPolicySyncResult>;
  persist: (state:HaosPolicyDeliveryStatus) => Promise<void>;
}
export class HaosPolicyDelivery {
  private desired: string | undefined;
  private running: Promise<void> | undefined;
  private current: HaosPolicyDeliveryStatus | undefined;
  private writes: Promise<void> = Promise.resolve();
  constructor(private readonly dependencies: DeliveryDependencies) {}
  get status(): HaosPolicyDeliveryStatus | undefined { return this.current ? structuredClone(this.current) : undefined; }
  private persist(): Promise<void> {
    const snapshot = this.status!;
    const operation = this.writes.catch(() => {}).then(() => this.dependencies.persist(snapshot));
    this.writes = operation;
    return operation;
  }
  async enqueue(revision:string): Promise<void> {
    if (!REVISION.test(revision)) throw new Error("invalid desired policy revision");
    this.desired = revision;
    const now = new Date().toISOString();
    this.current = {desiredRevision:revision,state:"pending",requestedAt:now,updatedAt:now};
    await this.persist();
    this.start();
  }
  private start(): void {
    if (this.running) return;
    this.running = this.drain().catch(error => {
      console.error("SmartDNS delivery state could not be persisted:", error instanceof Error ? error.message : "unknown error");
    }).finally(() => {
      this.running = undefined;
      if (this.desired) this.start();
    });
  }
  async idle(): Promise<void> { while (this.running) await this.running; await this.writes; }
  private async drain(): Promise<void> {
    while (this.desired) {
      let revision = this.desired;
      this.desired = undefined;
      try {
        const latest = await this.dependencies.loadRevision();
        if (latest !== revision) {
          revision = latest;
          this.current = {...this.current!,desiredRevision:latest,state:"pending",updatedAt:new Date().toISOString()};
        }
        // A newer enqueue may have arrived while loadRevision was awaiting.
        if (this.desired && this.desired !== revision) continue;
        this.current = {...this.current!,desiredRevision:revision,state:"applying",updatedAt:new Date().toISOString()};
        await this.persist();
        const result = await this.dependencies.apply(revision);
        if (this.desired || this.current.desiredRevision !== revision) continue;
        const stillDesired = await this.dependencies.loadRevision();
        if (this.desired || this.current.desiredRevision !== revision) continue;
        if (stillDesired !== revision) {this.desired = stillDesired; continue;}
        if (!result.ok || !result.receipt) throw new Error(result.output || "No policy receipt");
        const verified = parsePolicyReceipt("POLICY_RECEIPT " + JSON.stringify(result.receipt), revision);
        const now = new Date().toISOString();
        this.current = {...this.current,state:"applied",targets:verified.targets,appliedAt:now,updatedAt:now};
        await this.persist();
      } catch (error) {
        if (this.desired || this.current?.desiredRevision !== revision) continue;
        this.current = {...this.current!,state:"failed",updatedAt:new Date().toISOString(),
          error:error instanceof Error ? error.message : "Policy delivery failed"};
        await this.persist();
      }
    }
  }
}
export function haosPolicyDeliveryStatusPath(): string {
  return process.env.VPN_PANEL_SMART_DNS_DELIVERY_STATUS || smartDnsPolicyPath() + ".delivery.json";
}
const delivery = new HaosPolicyDelivery({
  loadRevision:async () => smartDnsPolicyRevision(await loadSmartDnsPolicy()),
  apply:applyHaosSmartDnsPolicy,
  persist:status => writeJsonAtomically(haosPolicyDeliveryStatusPath(),status),
});
export async function syncHaosSmartDnsPolicy(policy?:SmartDnsPolicy): Promise<void> {
  if (process.env.VPN_PANEL_HAOS_POLICY_SYNC === "0") return;
  await delivery.enqueue(smartDnsPolicyRevision(policy ?? await loadSmartDnsPolicy()));
}
export async function loadHaosPolicyDeliveryStatus(policy:SmartDnsPolicy): Promise<HaosPolicyDeliveryStatus> {
  const revision = smartDnsPolicyRevision(policy), now = new Date().toISOString();
  const unknown:HaosPolicyDeliveryStatus = {desiredRevision:revision,state:"pending",requestedAt:now,updatedAt:now};
  if (process.env.VPN_PANEL_HAOS_POLICY_SYNC === "0") return {...unknown,state:"disabled"};
  try {
    const value = JSON.parse(await readFile(haosPolicyDeliveryStatusPath(),"utf8")) as HaosPolicyDeliveryStatus;
    if (value.desiredRevision !== revision) return unknown;
    if (!["pending","applying","applied","failed","disabled"].includes(value.state)) throw new Error("invalid delivery state");
    if (value.state === "applied") parsePolicyReceipt("POLICY_RECEIPT " + JSON.stringify({revision,targets:value.targets}),revision);
    return value;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return unknown;
    return {...unknown,state:"failed",error:"Could not verify the saved delivery receipt"};
  }
}
/** Resume interrupted existing jobs; a fresh panel startup never deploys implicitly. */
export async function resumeHaosSmartDnsPolicyDelivery(): Promise<void> {
  if (process.env.VPN_PANEL_HAOS_POLICY_SYNC === "0") return;
  try { await readFile(haosPolicyDeliveryStatusPath(),"utf8"); }
  catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") return; throw error; }
  const policy = await loadSmartDnsPolicy();
  if ((await loadHaosPolicyDeliveryStatus(policy)).state !== "applied") {
    await syncHaosSmartDnsPolicy(policy);
    await delivery.idle();
  }
}
