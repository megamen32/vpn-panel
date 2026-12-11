import { access } from "node:fs/promises";
import { loadSmartDnsPolicy, smartDnsPolicyPath } from "../smart-dns-policy.js";
const args = process.argv.slice(2);
let file:string|undefined, revisionOnly = false;
for (let index = 0; index < args.length; index++) {
  if (args[index] === "--revision") revisionOnly = true;
  else if (args[index] === "--file" && args[index+1]) file = args[++index];
  else throw new Error("Usage: export-smart-dns-policy [--revision] [--file PATH]");
}
const source = file ?? smartDnsPolicyPath();
// Deployment must never silently replace an absent canonical policy with defaults.
await access(source);
const policy = await loadSmartDnsPolicy(source);
process.stdout.write((revisionOnly ? policy.revision : JSON.stringify(policy)) + "\n");
