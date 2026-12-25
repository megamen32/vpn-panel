// Says "I am here" to the client the way the Chrome extension does it: starts the
// program that the file for Chrome names and gives it one message.
// Usage: node browser-host.mjs PLACE_OF_THE_FILE; prints the answer.
import { spawnSync } from "node:child_process";
import fs from "node:fs";

const { path, allowed_origins: [origin] } = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const text = Buffer.from(JSON.stringify({ version: 1, id: "check", op: "hello", extension: { version: "0.3.0", siteAccess: true } }));
const length = Buffer.alloc(4);
length.writeUInt32LE(text.length);
// Chrome on Windows names its window as well.
const words = process.platform === "win32" ? [origin, "--parent-window=0"] : [origin];
const { status, stdout, stderr, error } = spawnSync(path, words, { input: Buffer.concat([length, text]), timeout: 15_000, windowsHide: true });
if (error || status !== 0) throw error ?? Error(`${path}: ${status} ${stderr}`);
if (stdout.readUInt32LE(0) !== stdout.length - 4) throw Error("the length of the answer is wrong");
console.log(stdout.subarray(4).toString());
