import { link, mkdir, open, rm, unlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { stageWindowsSmartDns, type AcquireProtectedStage } from "./windows-smart-dns-protected-stage.js";

/**
 * Build/canary only, under a caller-owned scratch parent. POSIX modes do not
 * establish Windows DACL ownership and this output cannot authorize activation.
 */
export function offlineWindowsDnsStage(directory: string): AcquireProtectedStage {
  return async () => {
    await mkdir(directory,{mode:0o700});
    let state: "open" | "committed" | "discarded" = "open";
    const target = (name: string) => {
      if (state !== "open" || !/^[a-z][a-z0-9-]*\.[a-z0-9]+$/.test(name)) throw Error("invalid offline stage operation");
      return join(directory,name === "receipt.json" ? ".pending-receipt" : name);
    };
    return {
      async write(name,bytes) { await writeFile(target(name),bytes,{flag:"wx",mode:0o600}); },
      async read(name,maximumBytes) {
        const handle = await open(target(name),"r");
        try {
          const info = await handle.stat();
          if (!info.isFile() || info.size !== maximumBytes) throw Error("offline stage readback size mismatch");
          const buffer = Buffer.alloc(maximumBytes);
          let offset=0;
          while (offset < buffer.length) {
            const {bytesRead}=await handle.read(buffer,offset,buffer.length-offset,offset);
            if (!bytesRead) throw Error("offline stage short read");
            offset+=bytesRead;
          }
          return buffer;
        } finally { await handle.close(); }
      },
      async commit() {
        const pending = target("receipt.json");
        await link(pending,join(directory,"receipt.json"));
        state = "committed";
        // Publication already happened; a cleanup problem cannot roll it back.
        await unlink(pending).catch(()=>{});
      },
      async discard() {
        if (state !== "open") throw Error("only an open offline stage is discardable");
        await rm(directory,{recursive:true});
        state = "discarded";
      },
    };
  };
}

export function stageWindowsSmartDnsOffline(
  arch: string, archives: Readonly<{singBox: Buffer; python: Buffer}>, directory: string,
) {
  return stageWindowsSmartDns(arch,archives,offlineWindowsDnsStage(directory));
}
