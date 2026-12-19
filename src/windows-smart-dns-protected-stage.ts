import { createHash } from "node:crypto";
import { windowsSmartDnsPackage } from "./windows-smart-dns.js";

const sha = (bytes: Buffer) => createHash("sha256").update(bytes).digest("hex");
const LIMIT = 128 * 1024 * 1024;

export interface ProtectedStage {
  write(name: string, bytes: Buffer): Promise<void>;
  read(name: string, maximumBytes: number): Promise<Buffer>;
  /** Atomically commit the owned directory including its receipt, or leave it unpublished. */
  commit(): Promise<void>;
  /** Discard only the uncommitted directory owned by this transaction. */
  discard(): Promise<void>;
}
export type AcquireProtectedStage = () => Promise<ProtectedStage>;

/** Canary transaction. The privileged caller, not this interface, must prove protected ownership. */
export async function sealStage(
  files: Readonly<Record<string, Buffer>>, receipt: Buffer, acquire: AcquireProtectedStage,
): Promise<void> {
  const snapshot = Object.entries(files).map(([name, value]) => {
    if (!/^[a-z][a-z0-9-]*\.[a-z0-9]+$/.test(name) || name === "receipt.json" ||
        value.length === 0 || value.length > LIMIT) throw Error("invalid stage asset");
    return [name, Buffer.from(value)] as const;
  });
  const expectedReceipt = Buffer.from(receipt);
  const stage = await acquire();
  try {
    for (const [name, bytes] of [...snapshot, ["receipt.json", expectedReceipt] as const]) {
      await stage.write(name, Buffer.from(bytes));
      if (!(await stage.read(name, bytes.length)).equals(bytes)) throw Error("protected stage readback mismatch");
    }
    await stage.commit();
  } catch (error) {
    try { await stage.discard(); }
    catch (cleanup) { throw new AggregateError([error,cleanup],"protected stage failed and cleanup did not complete"); }
    throw error;
  }
}

/** Fixed assets and compiled architecture pins only. Staging is not installation or execution approval. */
export async function stageWindowsSmartDns(
  arch: string, archives: Readonly<{singBox: Buffer; python: Buffer}>, acquire: AcquireProtectedStage,
): Promise<void> {
  const pkg = windowsSmartDnsPackage(arch);
  const verified = (kind: "singBox" | "python") => {
    const source = archives[kind];
    if (!source.length || source.length > LIMIT) throw Error("invalid vendor archive size");
    const bytes = Buffer.from(source);
    if (sha(bytes) !== pkg.manifest.dependencies[kind].sha256) throw Error("vendor archive digest mismatch");
    return bytes;
  };
  const assets = {
    ...Object.fromEntries(Object.entries(pkg.assets).map(([name, text]) => [name, Buffer.from(text)])),
    "sing-box.zip": verified("singBox"),
    "python.zip": verified("python"),
  };
  const receipt = Buffer.from(JSON.stringify({
    schema: "bez.windows.smartdns.stage-receipt.v1",
    arch: pkg.manifest.arch, runtimeId: pkg.manifest.runtimeId, activation: "not-authorized",
    files: Object.fromEntries(Object.entries(assets).map(([name,bytes]) => [name,{bytes:bytes.length,sha256:sha(bytes)}])),
  }) + "\n");
  await sealStage(assets,receipt,acquire);
}
