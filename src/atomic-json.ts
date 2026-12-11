import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdir, open, rename, stat, unlink } from "node:fs/promises";
import path from "node:path";

/** Durable replacement: readers see the previous or complete next document. */
export async function writeJsonAtomically(file: string, value: unknown): Promise<void> {
  const directory = path.dirname(file);
  await mkdir(directory, {recursive:true, mode:0o750});
  const mode = await stat(file).then(info => info.mode & 0o777, error => {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return 0o600;
    throw error;
  });
  const temporary = path.join(directory, "." + path.basename(file) + "." + randomUUID() + ".tmp");
  try {
    const handle = await open(temporary, "wx", mode);
    try { await handle.writeFile(JSON.stringify(value, null, 2) + "\n"); await handle.sync(); }
    finally { await handle.close(); }
    await rename(temporary, file);
    const dir = await open(directory, "r");
    try { await dir.sync(); } finally { await dir.close(); }
  } finally { await unlink(temporary).catch(error => { if (error.code !== "ENOENT") throw error; }); }
}

/** Linux control-plane lock, released by the kernel even if this process dies. */
export async function withFileLock<T>(file: string, action: () => Promise<T>): Promise<T> {
  await mkdir(path.dirname(file), {recursive:true, mode:0o750});
  const child = spawn("flock", ["--exclusive", "--timeout", "10", file, process.execPath, "-e",
    "process.stdout.write('locked\\n');process.stdin.resume();"], {stdio:["pipe","pipe","pipe"]});
  let diagnostic = "";
  child.stderr.setEncoding("utf8").on("data", (chunk: string) => {diagnostic = (diagnostic + chunk).slice(-500);});
  const closed = new Promise<number|null>((resolve) => { child.once("close", resolve); child.once("error", () => resolve(null)); });
  try {
    await new Promise<void>((resolve, reject) => {
      let output = "";
      child.stdout.setEncoding("utf8").on("data", (chunk:string) => {
        output += chunk;
        if (output.includes("locked\n")) resolve();
      });
      child.once("error", reject);
      child.once("close", code => reject(new Error("policy lock unavailable (" + code + "): " + diagnostic)));
    });
    return await action();
  } finally { child.stdin.end(); await closed; }
}
