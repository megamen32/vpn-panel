import { readFileSync } from "node:fs";
import type { InviteState } from "./bez-invites.js";

/** One page for both servers, it lies with the newer one. */
const asset = (name: string) => readFileSync(new URL("../rust/bez-panel-server/src/presentation_assets/" + name, import.meta.url), "utf8");
const page = asset("join.html").replace("__CHOOSE__", () => asset("choose.js"));

export function invitePage(state: InviteState, installers: readonly string[]): string {
  return page.replace("__STATE__", state).replace("__READY__", installers.join(" ")).replace("__SETTINGS__", "");
}
