// Keep the router in the state the panel defines.
//
// The router is a thin node: it applies what the panel sends. The panel host
// is the strong node, so this job runs here, on a timer, and repairs the
// router instead of letting the router watch itself.

import { convergeRouterLan, inspectRouterLan } from "../router-converge.js";

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const check = args.includes("--check");
  const asJson = args.includes("--json");

  if (check) {
    const state = await inspectRouterLan();
    const pending = [
      ...state.firewallDiff.missing.map((name) => `redirect ${name}`),
      ...state.firewallDiff.changed.map((item) => `redirect ${item.section}.${item.field}`),
      ...(state.policyChanged ? [`policy ${state.domains.length} domains`] : []),
      ...(state.settingsChanged.length ? [`dns ${state.settingsChanged.join(",")}`] : []),
    ];
    if (asJson) {
      console.log(JSON.stringify({ ok: true, domains: state.domains.length, pending }, null, 2));
      return;
    }
    console.log(`domains: ${state.domains.length}`);
    console.log(`upstream: ${state.requiredSettings.server}`);
    console.log(pending.length ? `pending: ${pending.join(", ")}` : "pending: nothing — the router matches the panel");
    return;
  }

  const result = await convergeRouterLan();
  for (const step of result.steps) {
    console.log(`- ${step}`);
  }
  if (!result.ok) {
    console.error(result.message);
    process.exitCode = 1;
    return;
  }
  if (asJson) {
    console.log(JSON.stringify(result, null, 2));
    return;
  }
  console.log(
    [
      `domains: ${result.domains}`,
      `policy file: ${result.policyFile}`,
      `upstream: ${result.upstream}`,
      `result: ${result.message}`,
    ].join(" | "),
  );
}

main().catch((error: unknown) => {
  console.error(error instanceof Error ? error.stack ?? error.message : String(error));
  process.exitCode = 1;
});
