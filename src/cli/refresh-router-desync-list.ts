// Refresh the router's DPI desync scope.
//
// Run by the systemd timer on the panel host. The scope is derived from the
// router's live zapret config: the filter mode, the IPSET_HOOK, the files the
// hook reads and the router-side resolver that fills them. The panel writes
// only the fleet edge addresses; the resolved service addresses belong to the
// router's own resolver, which is triggered from here.

import { refreshRouterDesyncList } from "../router-desync.js";

async function main(): Promise<void> {
  const result = await refreshRouterDesyncList({ actor: "system:router-desync-refresh" });
  for (const step of result.steps ?? []) {
    console.log(`- ${step}`);
  }
  if (!result.ok) {
    console.error(result.message);
    process.exitCode = 1;
    return;
  }
  console.log(
    [
      `mode: ${result.mode}`,
      `list file: ${result.listFile} (${result.listKind})`,
      `addresses: ${result.addresses}`,
      `domains: ${result.domains}`,
      `result: ${result.message}`,
    ].join(" | "),
  );
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.stack ?? error.message : String(error));
  process.exitCode = 1;
});
