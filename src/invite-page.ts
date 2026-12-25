import { readFileSync } from "node:fs";
import type { InviteState } from "./bez-invites.js";

/** One page for both servers, it lies with the newer one. */
const page = readFileSync(new URL("../rust/bez-panel-server/src/presentation_assets/join.html", import.meta.url), "utf8");

export function invitePage(state: InviteState, installers: readonly string[]): string {
  return page.replace("__STATE__", state).replace("__READY__", installers.join(" "));
}
