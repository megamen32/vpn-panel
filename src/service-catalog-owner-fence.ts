import path from "node:path";
import {lstat,mkdir,realpath,rmdir} from "node:fs/promises";

/** A persistent native-owner fence and a shared short-lived mutation lock.
 * ENOENT alone means absent; stale locks and unexpected entries fail closed.
 * Updated legacy packages must be deployed before native handoff. */
export class ServiceCatalogOwnerConflictError extends Error {
  readonly code = "SERVICE_CATALOG_OWNER_CONFLICT";
  constructor(message: string) { super(message); this.name = "ServiceCatalogOwnerConflictError"; }
}
function missing(error: unknown): boolean {
  return (error as NodeJS.ErrnoException | undefined)?.code === "ENOENT";
}
async function canonicalDraft(filePath: string): Promise<string> {
  const resolved=path.resolve(filePath);
  try { return path.join(await realpath(path.dirname(resolved)),path.basename(resolved)); }
  catch(error) { if(missing(error)) return resolved; throw error; }
}
function ownerPaths(draft: string) {
  return { fence:draft+".native-owner", lock:draft+".owner-lock" };
}
async function denyExisting(filename: string,message: string): Promise<void> {
  try { await lstat(filename); }
  catch(error) { if(missing(error)) return; throw error; }
  throw new ServiceCatalogOwnerConflictError(message);
}
async function assertFenceAbsent(draft: string): Promise<void> {
  await denyExisting(ownerPaths(draft).fence,"native catalog owner fence is active");
}
/** Startup must not restart the legacy owner once a durable fence exists. */
export async function assertLegacyCatalogOwner(filePath: string): Promise<void> {
  const draft=await canonicalDraft(filePath);
  await assertFenceAbsent(draft);
  await denyExisting(ownerPaths(draft).lock,"catalog owner lock is held");
}
/** Exclusive interprocess lock paired with the native handoff tool.
 * Use mkdir rather than platform-specific process locks for the transition.
 * A killed writer leaves a fail-closed lock requiring verified owner recovery. */
export async function withLegacyCatalogOwnerLock<T>(
  filePath: string, operation: (canonicalPath: string) => Promise<T>,
): Promise<T> {
  await mkdir(path.dirname(path.resolve(filePath)),{recursive:true});
  const draft=await canonicalDraft(filePath);
  const {lock}=ownerPaths(draft);
  try { await mkdir(lock,{mode:0o700}); }
  catch(error) {
    if((error as NodeJS.ErrnoException | undefined)?.code==="EEXIST") {
      throw new ServiceCatalogOwnerConflictError("catalog owner lock is held");
    }
    throw error;
  }
  try {
    await assertFenceAbsent(draft);
    return await operation(draft);
  } finally { await rmdir(lock); }
}
