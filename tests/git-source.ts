import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

let made: string | undefined;

/** A Git repository with the files of `dir`. A checkout is used as it is; an
 * exported tree without .git (git archive, as the test gate runs it) gets a
 * one-commit repository of its own files, so tests that clone or grep the
 * sources see the same files in both cases. */
export function gitSourceRepo(dir: string): string {
  if (spawnSync("git", ["-C", dir, "rev-parse", "--git-dir"], { stdio: "ignore" }).status === 0) return dir;
  if (made) return made;
  const temp = mkdtempSync(join(tmpdir(), "bez-git-source-"));
  const git = (...args: string[]) => execFileSync("git", ["--git-dir", join(temp, ".git"), "--work-tree", dir, ...args], { stdio: "ignore" });
  execFileSync("git", ["init", "-q", temp], { stdio: "ignore" });
  git("add", "-A");
  git("-c", "user.name=test", "-c", "user.email=test@example.invalid", "commit", "-q", "--no-verify", "-m", "exported tree");
  process.on("exit", () => rmSync(temp, { recursive: true, force: true }));
  made = temp;
  return temp;
}
