// Evaluated only in the mocked VM in bez-runtime-reconcile.test.ts.
async function ownerDisabledDesync(): Promise<boolean> {
  try {
    await readFile("/etc/vpn-panel/router-desync-disabled");
    return true;
  } catch (error: unknown) {
    return (error as NodeJS.ErrnoException).code !== "ENOENT";
  }
}

async function rebuildScopeSet(plan: RouterDesyncPlan, serviceRunning: boolean | null): Promise<string> {
  if (await ownerDisabledDesync()) return "desync is disabled by the owner";
  if (plan.rebuild === "delete-table-restart") {
    if (serviceRunning !== true) {
      return "the desync is stopped — the scope files are updated, the live set is rebuilt on the next start";
    }
    const { code, stderr } = await routerExec(
      `nft delete table inet ${plan.tableName} 2>/dev/null; /etc/init.d/zapret restart`,
      "",
      RESTART_TIMEOUT_MS,
    );
    if (code !== 0) {
      throw new Error(`the router could not rebuild the scope set: ${(stderr || "").trim() || `exit ${code}`}`);
    }
    return `rebuilt the scope set (nft table deleted, zapret restarted — the desync dropped for a couple of seconds)`;
  }
  if (plan.rebuild === "create-ipset") {
    await routerExec("/opt/zapret/ipset/create_ipset.sh >/dev/null 2>&1 || true", "", WRITE_TIMEOUT_MS);
    return "reloaded the scope set with zapret's own script";
  }
  return "the running nfqws re-reads the list file on change";
}

export async function runRouterDesyncAction(action: RouterDesyncAction, actor: string): Promise<RouterDesyncActionResult> {
  const before = await readRouterDesyncStatus();
  if (action !== "stop" && await ownerDisabledDesync()) {
    return { ok: false, action, message: "desync is disabled by the owner", before, after: before };
  }
  const command = action === "start" ? "start" : action === "stop" ? "stop" : "restart";
  try {
    // A start must not reuse a stale scope set: zapret fills the set only when
    // the nft table does not exist yet, so the table is deleted before the
    // start and the hook fills the set from the current files.
    const prefix = action === "start" ? `nft delete table inet ${before.plan?.tableName || "zapret"} 2>/dev/null; ` : "";
    await routerRead(`${prefix}/etc/init.d/zapret ${command} 2>&1 || true`, 60_000);
    await new Promise((resolve) => setTimeout(resolve, 2000));
    const after = await readRouterDesyncStatus();
    const message = `zapret ${command}: ${after.serviceRunning ? "running" : "stopped"}`;
    await audit({ actor, action, ok: true, before, after, message });
    return { ok: true, action, message, before, after };
  } catch (error: unknown) {
    const message = error instanceof Error ? error.message : String(error);
    await audit({ actor, action, ok: false, before, after: before, message });
    return { ok: false, action, message, before, after: before };
  }
}
